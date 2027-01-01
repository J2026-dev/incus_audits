"""Event-bound audit guard, incident lifecycle and loopback API regressions.

Only temporary SQLite and synthetic data are used. Every model invocation is
mocked; no AI provider, production controller, SSH host or Incus is contacted.
"""
import copy
import itertools
import json
from pathlib import Path
import tempfile
from threading import Event, Thread
import time
import unittest
from unittest.mock import patch

from audit import administrators, auth, inspection, risk_audit, store as s
from audit import services as service_module
from audit.services import Services
from controller import Controller
from test_inspection import evidence as process_evidence
import test_management_api as management_fixture


UUID = '11111111-1111-4111-8111-111111111111'
OTHER_UUID = '22222222-2222-4222-8222-222222222222'
NODE_NAME = 'synthetic-risk-node'
TARGET = 'p/synthetic'
AI_ENV = dict(AI_ENABLED='true', AI_BASE_URL='https://synthetic.invalid/v1',
              AI_MODEL='synthetic-model', AI_API_KEY='synthetic-key')


class BindingFixture(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.path = Path(folder.name) / 'risk.sqlite3'
        self.ts = 2_000_000_000
        clock = patch('audit.store.now', side_effect=lambda: self.ts)
        clock.start()
        self.addCleanup(clock.stop)
        s.init(self.path)
        self.instance = dict(project='p', name='synthetic', uuid=UUID,
                             status='Running', inspect_capable=True, cpu=300)
        with s.connect(self.path, True) as db:
            self.token = s.enroll(db, s.issue(db, NODE_NAME))
            self.other_token = s.enroll(db, s.issue(db, 'synthetic-other-node'))
            s.configure(db, {f'alert_{kind}': int(kind == 'cpu') for kind in s.ALERT_KINDS})
        self.report()
        self.event_id = self.events()[0]['id']
        self.revision = self.node()['management_revision']
        self.payload = dict(id=1, target=TARGET, level='snapshot', event=self.event_id,
                            uuid=UUID, node_revision=self.revision)
        self.service = Services(self.path, AI_ENV)

    def node(self, ident=1):
        with s.connect(self.path) as db:
            return dict(db.execute('SELECT * FROM nodes WHERE id=?', (ident,)).fetchone())

    def events(self, ident=1):
        with s.connect(self.path) as db:
            return s.records(db, 'SELECT * FROM events WHERE node=? ORDER BY id', (ident,))

    def report(self, *instances, token=None, sampled=None):
        self.ts += 1
        with s.connect(self.path, True) as db:
            return s.report(db, token or self.token,
                            dict(instances=list(instances) if instances else [self.instance],
                                 sampled=self.ts if sampled is None else sampled,
                                 version='synthetic', arch='synthetic'), response=True)

    def validate(self, payload=None):
        with s.connect(self.path) as db:
            return risk_audit.validate(db, copy.deepcopy(self.payload if payload is None else payload))

    def sql(self, statement, args=()):
        with s.connect(self.path, True) as db:
            db.execute(statement, args)

    def snapshot(self, rows):
        self.sql('UPDATE nodes SET snapshot=? WHERE id=1', (json.dumps(rows),))

    def complete_inspection(self):
        with s.connect(self.path, True) as db:
            job = inspection.enqueue(db, dict(id=1, target=TARGET, uuid=UUID))
        self.report()
        with s.connect(self.path, True) as db:
            inspection.result(db, self.token, dict(id=job['id'], ok=True, evidence=process_evidence(self.ts)))
        return job['id']

    def report_count(self):
        with s.connect(self.path) as db:
            return db.execute('SELECT count(*) FROM reports').fetchone()[0]


class Guard(BindingFixture):
    def test_valid_binding_and_legacy_absent_fields(self):
        self.validate()
        self.validate(dict(id=1, target=TARGET, level='snapshot'))
        self.validate({})  # The guard does not replace the caller's schema validation.

    def test_optional_group_is_all_or_nothing(self):
        base = dict(id=1, target=TARGET, level='snapshot')
        for count in (1, 2):
            for keys in itertools.combinations(sorted(risk_audit.FIELDS), count):
                with self.subTest(fields=keys), self.assertRaises(ValueError):
                    self.validate(base | {key: self.payload[key] for key in keys})

    def test_strict_ids_and_identity_types(self):
        changes = [dict(event=value) for value in (True, False, 0, -1, 1.5, '1', None, 2**53 + 1)]
        changes += [dict(id=value) for value in (True, 0, -1, '1', None)]
        changes += [dict(uuid=value) for value in ('', None, True, [], {}, 'invalid',
                    '00000000-0000-0000-0000-000000000000')]
        changes += [dict(node_revision=value) for value in (None, '', True, [], {}, 'a' * 31, 'a' * 33)]
        for change in changes:
            with self.subTest(change=change), self.assertRaises(ValueError):
                self.validate(self.payload | change)

    def test_each_event_binding_component_is_checked(self):
        for change in (dict(event=999999), dict(id=2), dict(target='p/other'), dict(uuid=OTHER_UUID),
                       dict(node_revision='f' * 32)):
            with self.subTest(change=change), self.assertRaises(ValueError):
                self.validate(self.payload | change)

    def test_same_uuid_on_another_online_node_does_not_transfer_event_binding(self):
        self.report(token=self.other_token)
        other = self.node(2)
        with self.assertRaises(ValueError):
            self.validate(self.payload | dict(id=2, node_revision=other['management_revision']))
        own_event = self.events(2)[0]
        self.validate(self.payload | dict(id=2, event=own_event['id'], node_revision=other['management_revision']))

    def test_legacy_event_identity_is_not_inferred_from_current_snapshot(self):
        for uuid, revision in ((None, None), (None, self.revision), (UUID, None)):
            with self.subTest(uuid=uuid, revision=revision):
                self.sql('UPDATE events SET uuid=?,node_revision=? WHERE id=?', (uuid, revision, self.event_id))
                with self.assertRaises(ValueError):
                    self.validate()
        row = self.events()[0]
        self.assertEqual((row['uuid'], row['node_revision']), (UUID, None))

    def test_host_event_cannot_be_used_as_container_evidence(self):
        self.sql("UPDATE events SET target='',kind='offline',uuid=NULL WHERE id=?", (self.event_id,))
        with self.assertRaises(ValueError):
            self.validate()
        with self.assertRaises(ValueError):
            self.validate(self.payload | dict(target=''))

    def test_closed_and_acknowledged_events_still_bind_current_identity(self):
        self.sql('UPDATE events SET ack=? WHERE id=?', (self.ts, self.event_id))
        self.validate()
        self.sql("UPDATE events SET ended=?,end_reason='disabled' WHERE id=?", (self.ts, self.event_id))
        self.validate()
        self.sql('UPDATE events SET end_reason=NULL WHERE id=?', (self.event_id,))
        self.validate()

    def test_identity_changed_history_cannot_be_reopened_by_matching_uuid(self):
        self.sql("UPDATE events SET ended=?,end_reason='identity_changed' WHERE id=?", (self.ts, self.event_id))
        with self.assertRaises(ValueError):
            self.validate()

    def test_offline_unseen_missing_or_stale_sample_is_rejected(self):
        node = self.node()
        for seen, sampled in ((None, self.ts), (self.ts - 61, self.ts),
                              (self.ts, None), (self.ts, self.ts - 61), (self.ts, self.ts + 61)):
            with self.subTest(seen=seen, sampled=sampled):
                self.sql('UPDATE nodes SET seen=?,sampled=? WHERE id=1', (seen, sampled))
                with self.assertRaises(ValueError):
                    self.validate()
        self.sql('UPDATE nodes SET seen=?,sampled=? WHERE id=1', (node['seen'], node['sampled']))
        self.validate()
        self.sql('DELETE FROM nodes WHERE id=1')
        with self.assertRaises(ValueError):
            self.validate()

    def test_pending_rebind_is_checked_even_before_revision_changes(self):
        with s.connect(self.path, True) as db:
            s.pairing_code(db, NODE_NAME)
        with self.assertRaises(ValueError):
            self.validate()
        self.sql('UPDATE pairing SET expires=? WHERE name=?', (self.ts, NODE_NAME))
        self.validate()  # An expired pairing row is not a pending rebind.

    def test_other_node_pairing_does_not_block_this_event(self):
        with s.connect(self.path, True) as db:
            s.pairing_code(db, 'synthetic-other-node')
        self.validate()

    def test_snapshot_must_contain_exact_unique_running_identity(self):
        for rows in ([], [self.instance | dict(uuid=OTHER_UUID)], [self.instance | dict(name='renamed')],
                     [self.instance | dict(status='Stopped')],
                     [self.instance, self.instance | dict(name='duplicate')],
                     [self.instance, self.instance | dict(uuid=OTHER_UUID)],
                     [{key: value for key, value in self.instance.items() if key != 'uuid'}]):
            with self.subTest(rows=rows):
                self.snapshot(rows)
                with self.assertRaises(ValueError):
                    self.validate()
        self.snapshot([self.instance | dict(inspect_capable=False)])
        self.validate()  # Explicit metrics audits do not require process permission.

    def test_guard_is_read_only_and_does_not_mutate_request(self):
        data = copy.deepcopy(self.payload)
        with s.connect(self.path) as db:
            db.execute('PRAGMA query_only=ON')
            before = tuple(db.iterdump())
            risk_audit.validate(db, data)
            self.assertEqual(tuple(db.iterdump()), before)
        self.assertEqual(data, self.payload)


class IncidentLifecycle(BindingFixture):
    def test_report_creates_identity_evidence_and_same_uuid_accumulates(self):
        original = self.events()[0]
        self.assertEqual((original['uuid'], original['node_revision']), (UUID, self.revision))
        self.report()
        current = self.events()[0]
        self.assertEqual(current['id'], original['id'])
        self.assertEqual(current['hits'], original['hits'] + 1)
        self.assertEqual(current['first'], original['first'])
        self.assertEqual(current['last'], self.ts)
        self.assertEqual(len(self.events()), 1)

    def test_different_uuid_closes_old_event_without_false_recovery(self):
        self.report(self.instance | dict(uuid=OTHER_UUID))
        first, second = self.events()
        self.assertEqual((first['id'], first['uuid'], first['node_revision']),
                         (self.event_id, UUID, self.revision))
        self.assertEqual((first['end_reason'], first['ended']), ('identity_changed', self.ts))
        self.assertEqual(second['uuid'], OTHER_UUID)
        self.assertIsNone(second['ended'])
        with self.assertRaises(ValueError):
            self.validate()
        self.validate(self.payload | dict(event=second['id'], uuid=OTHER_UUID))

    def test_legacy_unknown_uuid_is_not_backfilled_by_new_report(self):
        self.sql('UPDATE events SET uuid=NULL,node_revision=NULL WHERE id=?', (self.event_id,))
        self.report()
        first, second = self.events()
        self.assertIsNone(first['uuid'])
        self.assertIsNone(first['node_revision'])
        self.assertEqual(first['end_reason'], 'identity_changed')
        self.assertEqual((second['uuid'], second['node_revision']), (UUID, self.revision))

    def test_config_revision_requires_new_valid_report_then_updates_active_binding(self):
        with s.connect(self.path, True) as db:
            s.rotate_node_revision(db, 1)
        revision = self.node()['management_revision']
        with self.assertRaises(ValueError):
            self.validate()
        with self.assertRaises(ValueError):
            self.validate(self.payload | dict(node_revision=revision))
        self.report()
        current = self.events()[0]
        self.assertEqual(current['id'], self.event_id)
        self.assertEqual(current['node_revision'], revision)
        self.validate(self.payload | dict(node_revision=revision))
        with self.assertRaises(ValueError):
            self.validate()  # A form opened before the config change stays stale.

    def test_closed_history_keeps_original_binding_on_later_reports(self):
        self.report(self.instance | dict(cpu=0))
        ended = self.events()[0]
        self.assertIsNotNone(ended['ended'])
        with s.connect(self.path, True) as db:
            s.rotate_node_revision(db, 1)
        self.report()
        first, second = self.events()
        self.assertEqual(first, ended)
        self.assertNotEqual(second['node_revision'], first['node_revision'])

    def test_stale_report_does_not_refresh_event_revision(self):
        with s.connect(self.path, True) as db:
            s.rotate_node_revision(db, 1)
        before = self.events()
        self.report(sampled=self.node()['sampled'])
        self.assertEqual(self.events(), before)
        with self.assertRaises(ValueError):
            self.validate(self.payload | dict(node_revision=self.node()['management_revision']))

    def test_rebind_closes_all_active_node_events_but_not_other_nodes(self):
        self.report(token=self.other_token)
        with s.connect(self.path, True) as db:
            node = db.execute('SELECT * FROM nodes WHERE id=1').fetchone()
            cfg = s.settings(db) | dict(alert_offline=1)
            s.transition(db, node, '', 'offline', 'Synthetic outage', '中风险', self.ts, cfg)
        other_before = self.events(2)
        with s.connect(self.path, True) as db:
            s.rebind(db, dict(id=1, confirm=NODE_NAME))
        self.assertTrue(self.events())
        self.assertTrue(all(e['ended'] == self.ts and e['end_reason'] == 'identity_changed' for e in self.events()))
        self.assertEqual(self.events(2), other_before)
        with self.assertRaises(ValueError):
            self.validate(self.payload | dict(node_revision=self.node()['management_revision']))

    def test_enroll_closes_events_reported_while_rebind_pending(self):
        with s.connect(self.path, True) as db:
            code = s.rebind(db, dict(id=1, confirm=NODE_NAME))
        self.report()  # The old token can still report before redemption; no guard may accept it.
        during = self.events()[-1]
        self.assertIsNone(during['ended'])
        with self.assertRaises(ValueError):
            self.validate(self.payload | dict(event=during['id'], node_revision=during['node_revision']))
        with s.connect(self.path, True) as db:
            new_token = s.enroll(db, code)
        self.assertTrue(all(e['end_reason'] == 'identity_changed' for e in self.events()))
        self.report(token=new_token)
        current = self.events()[-1]
        self.assertNotEqual(current['node_revision'], during['node_revision'])
        with self.assertRaises(ValueError):
            self.validate(self.payload | dict(event=during['id'], node_revision=current['node_revision']))
        self.validate(self.payload | dict(event=current['id'], node_revision=current['node_revision']))

    def test_nullable_migration_does_not_infer_legacy_event_uuid(self):
        # Recreate only this table as a pre-identity schema, then run the real migration.
        self.sql('DROP TABLE events')
        self.sql('''CREATE TABLE events(id INTEGER PRIMARY KEY,node INTEGER,host TEXT,target TEXT,
                    kind TEXT,severity TEXT,detail TEXT,first INTEGER,last INTEGER,hits INTEGER DEFAULT 1,
                    ack INTEGER,ended INTEGER,end_reason TEXT)''')
        self.sql('''INSERT INTO events(id,node,host,target,kind,severity,detail,first,last)
                    VALUES(1,1,?,?,?,?,?,?,?)''',
                 (NODE_NAME, TARGET, 'cpu', '中风险', 'Synthetic legacy evidence', self.ts, self.ts))
        s.init(self.path)
        row = self.events()[0]
        self.assertIsNone(row['uuid'])
        self.assertIsNone(row['node_revision'])
        with self.assertRaises(ValueError):
            self.validate()


class Analyze(BindingFixture):
    def test_all_metric_scopes_and_process_submit_only_after_valid_guard(self):
        job = self.complete_inspection()
        with patch('audit.services.model_review', return_value='Synthetic report') as model:
            for level in ('snapshot', 'hour', 'day', 'process'):
                payload = self.payload | dict(level=level)
                if level == 'process':
                    payload['inspection'] = job
                with self.subTest(level=level):
                    before = model.call_count
                    self.service.analyze(payload)
                    self.assertEqual(model.call_count, before + 1)
                    self.assertFalse(self.service.ai_lock.locked())
        self.assertEqual(self.report_count(), 4)

    def test_legacy_normal_audit_schema_stays_compatible(self):
        with patch('audit.services.model_review', return_value='Synthetic report') as model:
            self.service.analyze(dict(id=1, target=TARGET, level='snapshot'))
        model.assert_called_once()
        self.assertEqual(self.report_count(), 1)

    def test_partial_binding_never_calls_model_or_saves_report(self):
        base = dict(id=1, target=TARGET, level='snapshot')
        with patch('audit.services.model_review') as model:
            for count in (1, 2):
                for keys in itertools.combinations(sorted(risk_audit.FIELDS), count):
                    if set(keys) == {'uuid', 'node_revision'}:
                        continue  # This is the complete ordinary metric binding, not a risk request.
                    with self.subTest(fields=keys), self.assertRaises(ValueError):
                        self.service.analyze(base | {key: self.payload[key] for key in keys})
            model.assert_not_called()
        self.assertEqual(self.report_count(), 0)
        self.assertFalse(self.service.ai_lock.locked())

    def test_rejected_event_identity_never_calls_model_or_saves_report(self):
        with patch('audit.services.model_review') as model:
            for change in (dict(event=999999), dict(uuid=OTHER_UUID), dict(node_revision='f' * 32),
                           dict(id=2), dict(target='p/other')):
                with self.subTest(change=change), self.assertRaises(ValueError):
                    self.service.analyze(self.payload | change)
            model.assert_not_called()
        self.assertEqual(self.report_count(), 0)
        self.assertFalse(self.service.ai_lock.locked())

    def test_replacement_after_dialog_open_is_not_sent_to_model(self):
        self.report(self.instance | dict(uuid=OTHER_UUID))
        with patch('audit.services.model_review') as model, self.assertRaises(ValueError):
            self.service.analyze(self.payload)
        model.assert_not_called()
        self.assertEqual(self.report_count(), 0)

    def test_pending_rebind_is_not_sent_to_model(self):
        with s.connect(self.path, True) as db:
            s.pairing_code(db, NODE_NAME)
        with patch('audit.services.model_review') as model, self.assertRaises(ValueError):
            self.service.analyze(self.payload)
        model.assert_not_called()
        self.assertEqual(self.report_count(), 0)

    def test_event_and_metric_evidence_use_the_same_transaction(self):
        guard = risk_audit.validate
        evidence = service_module.evidence
        seen = {}

        def checked(db, data):
            self.assertTrue(db.in_transaction)
            seen['db'] = db
            return guard(db, data)

        def selected(db, *args, **kwargs):
            self.assertIs(db, seen['db'])
            self.assertTrue(db.in_transaction)
            return evidence(db, *args, **kwargs)

        with patch.object(risk_audit, 'validate', side_effect=checked) as check, \
                patch('audit.services.evidence', side_effect=selected) as select, \
                patch('audit.services.model_review', return_value='Synthetic report') as model:
            self.service.analyze(self.payload)
        check.assert_called_once()
        select.assert_called_once()
        model.assert_called_once()

    def test_concurrent_replacement_cannot_mix_evidence_after_guard_snapshot(self):
        guard = risk_audit.validate

        def replace_after_validation(db, data):
            result = guard(db, data)
            # WAL permits this separate write to commit while the original read
            # snapshot remains open. This exercises a real request-time race,
            # not just a dashboard re-read or an in-memory comparison.
            with s.connect(self.path, True) as writer:
                writer.execute('UPDATE nodes SET snapshot=? WHERE id=1',
                               (json.dumps([self.instance | dict(uuid=OTHER_UUID, cpu=987)]),))
                s.rotate_node_revision(writer, 1)
            return result

        with patch.object(risk_audit, 'validate', side_effect=replace_after_validation), \
                patch('audit.services.model_review', return_value='Synthetic report') as model:
            self.service.analyze(self.payload)
        model.assert_called_once()
        self.assertEqual(model.call_args.args[2]['current']['cpu'], 300)
        self.assertEqual(json.loads(self.node()['snapshot'])[0]['cpu'], 987)

    def test_process_evidence_and_guard_share_transaction(self):
        job = self.complete_inspection()
        guard, load = risk_audit.validate, inspection.for_analysis
        seen = {}

        def checked(db, data):
            seen['db'] = db
            return guard(db, data)

        def selected(db, *args):
            self.assertIs(db, seen['db'])
            self.assertTrue(db.in_transaction)
            return load(db, *args)

        with patch.object(risk_audit, 'validate', side_effect=checked), \
                patch('audit.services.inspection.for_analysis', side_effect=selected) as read, \
                patch('audit.services.model_review', return_value='Synthetic report') as model:
            self.service.analyze(self.payload | dict(level='process', inspection=job))
        read.assert_called_once()
        model.assert_called_once()

    def test_process_rebind_after_collection_never_calls_model(self):
        job = self.complete_inspection()
        with s.connect(self.path, True) as db:
            s.rebind(db, dict(id=1, confirm=NODE_NAME))
        with patch('audit.services.model_review') as model, self.assertRaises(ValueError):
            self.service.analyze(self.payload | dict(level='process', inspection=job))
        model.assert_not_called()
        self.assertEqual(self.report_count(), 0)


class HTTP(BindingFixture):
    # Reuse only request/login helpers, without inheriting unrelated test cases.
    request = management_fixture.ManagementAPI.request
    login = management_fixture.ManagementAPI.login

    @classmethod
    def setUpClass(cls):
        cls.password_hash = auth.encode(management_fixture.PASSWORD)

    def setUp(self):
        super().setUp()
        self.api = Controller(self.path, '127.0.0.1', 0, AI_ENV | dict(ADMIN_PASSWORD_HASH=self.password_hash))
        self.addCleanup(self.api.server_close)
        with s.connect(self.path, True) as db:
            for username, permissions in (('reader', []), ('auditor', ['audit']), ('backup', ['backup'])):
                administrators.change(db, ('create', username, False, permissions, self.password_hash))
        serving = Thread(target=self.api.serve_forever, kwargs={'poll_interval': 0.01}, daemon=True)
        serving.start()
        self.addCleanup(serving.join, 5)
        self.addCleanup(self.api.shutdown)
        self.origin = f'http://127.0.0.1:{self.api.server_port}'
        self.full = self.login('incus')
        self.reader = self.login('reader')
        self.auditor = self.login('auditor')
        self.backup = self.login('backup')
        self.inspection_payload = {key: value for key, value in self.payload.items() if key != 'level'}

    def jobs(self):
        with s.connect(self.path) as db:
            return s.records(db, 'SELECT * FROM inspection_jobs')

    def test_no_session_or_missing_audit_permission_cannot_submit_either_route(self):
        with patch('audit.services.model_review') as model:
            for route, data in (('audit', self.payload), ('inspection', self.inspection_payload)):
                for cookie, expected in ((None, 401), (self.reader, 403), (self.backup, 403)):
                    with self.subTest(route=route, expected=expected):
                        self.request(route, expected, data, cookie)
                self.request(route, 401, data, headers={'Authorization': 'Bearer ' + self.token})
            model.assert_not_called()
        self.assertEqual(self.jobs(), [])
        self.assertEqual(self.report_count(), 0)

    def audit_terminal(self, job, cookie):
        deadline = time.monotonic() + 8
        while time.monotonic() < deadline:
            result = self.request('audit/status', 200, {'id': job['id']}, cookie)[0]
            if result['status'] != 'running':
                return result
            time.sleep(.02)
        self.fail('audit did not finish')

    def test_background_is_bound_to_the_submitter_without_reposting(self):
        dashboard = self.request('dashboard', 200, None, self.auditor, method='GET')[0]
        self.assertTrue(dashboard['audit_background'])
        payload = self.payload | {'background': True}
        started, finish = Event(), Event()

        def wait_for_model(*args, **kwargs):
            kwargs['ai_trace'].mark('headers')
            started.set()
            if not finish.wait(10):
                raise TimeoutError
            return {'choices': [{'message': {'content': 'synthetic result'}}]}

        with patch('audit.services.request', side_effect=wait_for_model) as model:
            job = self.request('audit', 202, payload, self.auditor)[0]
            try:
                self.assertTrue(started.wait(3))
                self.assertEqual(job['status'], 'running')
                self.assertNotEqual(job['request_id'], job['id'])
                self.assertRegex(job['id'], '^[0-9a-f]{32}$')
                self.assertEqual(model.call_args.args[2]['X-Client-Request-Id'], job['request_id'])
                query = {'id': job['id']}
                for who, status in ((None, 401), (self.reader, 403), (self.full, 400)):
                    self.request('audit/status', status, query, who)
                self.request('audit/status', 400, {'id': job['request_id']}, self.auditor)
                self.request('audit/status', 400, query | {'retry': True}, self.auditor)
                poll = self.request('audit/status', 200, query, self.auditor)[0]
                self.assertEqual((poll['status'], poll['stage']), ('running', 'headers'))
                self.assertNotIn('report_id', poll)
                self.request('audit', 400, payload, self.full)  # busy, not a second billable call
                self.assertTrue(self.api.services.ai_lock.locked())
                with s.connect(self.path, True) as db:
                    s.put(db, 'unrelated_write', 5)
                    db.execute('INSERT INTO reports(ts,host,target,level,body) VALUES(?,?,?,?,?)',
                               (self.ts, NODE_NAME, TARGET, 'snapshot', 'other report'))
            finally:
                finish.set()
            done = self.audit_terminal(job, self.auditor)
            self.assertEqual(done, self.audit_terminal(job, self.auditor))
            self.assertEqual(done['ai_trace']['request_id'], job['request_id'])
            self.assertEqual((done['status'], done['ai_status'], done['report_id']), ('succeeded', 'succeeded', 2))
            for hidden in ('synthetic result', AI_ENV['AI_API_KEY'], AI_ENV['AI_BASE_URL'], TARGET):
                self.assertNotIn(hidden, str(done))
            with s.connect(self.path) as db:
                row, = list(db.execute("SELECT actor, outcome FROM operations WHERE action='audit' AND actor='auditor'"))
                self.assertEqual(tuple(row), ('auditor', 'applied'))
            model.assert_called_once()
            self.assertFalse(self.api.services.ai_lock.locked())
            self.ts += 1801  # Durable receipts outlive the old half-hour in-memory limit.
            self.assertEqual(done, self.request('audit/status', 200, query, self.auditor)[0])

    def test_background_rejects_stale_targets_and_invalid_inputs_before_returning_a_ticket(self):
        payload = self.payload | {'background': True}
        with patch('audit.services.request') as model:
            for bad in (dict(event=999999), dict(uuid=OTHER_UUID), dict(background=1), dict(background='true'),
                        dict(level='process'), dict(node_revision='0' * 32)):
                self.request('audit', 400, payload | bad, self.auditor)
            self.request('audit', 403, payload, self.reader)
            self.assertFalse(self.api.services.ai_lock.locked())
            model.assert_not_called()

    def test_background_metric_timeout_and_storage_failures_are_distinct(self):
        payload = self.payload | {'background': True}
        with patch('audit.services.request', side_effect=TimeoutError('private-exception')) as model:
            job = self.request('audit', 202, payload, self.auditor)[0]
            result = self.audit_terminal(job, self.auditor)
            self.assertEqual(result['status'], 'failed')
            self.assertEqual(result['ai_error']['code'], 'timeout')
            self.assertNotIn('report_id', result)
            self.assertNotIn('private-exception', str(result))
            model.assert_called_once()
        with patch('audit.services.request', return_value={'choices': [{'message': {'content': 'ok'}}]}) as model, \
                patch('audit.services.s.log', side_effect=RuntimeError('private-exception')):
            job = self.request('audit', 202, payload, self.auditor)[0]
            result = self.audit_terminal(job, self.auditor)
            self.assertEqual(result['status'], 'failed')
            self.assertNotIn('ai_status', result)
            self.assertNotIn('report_id', result)
            self.assertNotIn('private-exception', str(result))
            model.assert_called_once()
        self.assertEqual(self.report_count(), 0)
        with s.connect(self.path) as db:
            self.assertEqual(db.execute("SELECT count(*) FROM operations WHERE action='audit' AND outcome='failed'").fetchone()[0], 2)

    def test_background_worker_start_failure_releases_capacity_without_contacting_relay(self):
        with s.connect(self.path) as db:
            account = administrators.account(db, 'auditor')
            owner = (account['id'], account['revision'])
        with patch('audit.services.request') as model, patch('audit.ai_jobs.threading.Thread.start', side_effect=RuntimeError):
            with self.assertRaises(RuntimeError):
                self.service.analyze(self.payload, background=(owner, {}))
            model.assert_not_called()
            self.assertFalse(self.service.ai_lock.locked())
            self.assertEqual(self.service.audit_jobs._entries, {})
            self.assertEqual(self.service.audit_jobs.history(owner, {})['items'], [])

    def test_valid_auditor_can_submit_event_bound_metrics(self):
        with patch('audit.services.model_review', return_value='Synthetic report') as model:
            self.request('audit', 200, self.payload, self.auditor)
        model.assert_called_once()
        self.assertEqual(self.report_count(), 1)

    def test_valid_inspection_strips_event_and_shares_guard_transaction(self):
        guard, enqueue = risk_audit.validate, inspection.enqueue
        seen = {}

        def checked(db, data):
            self.assertTrue(db.in_transaction)
            self.assertEqual(data['node_revision'], self.revision)
            seen['db'] = db
            return guard(db, data)

        def queued(db, data):
            self.assertIs(db, seen['db'])
            self.assertEqual(data, dict(id=1, target=TARGET, uuid=UUID))
            return enqueue(db, data)

        with patch.object(risk_audit, 'validate', side_effect=checked) as check, \
                patch('controller.inspection.enqueue', side_effect=queued) as queue:
            self.request('inspection', 200, self.inspection_payload, self.auditor)
        check.assert_called_once()
        queue.assert_called_once()
        self.assertEqual(len(self.jobs()), 1)

    def test_legacy_non_event_inspection_stays_compatible(self):
        data = {key: value for key, value in self.inspection_payload.items() if key != 'event'}
        self.request('inspection', 200, data, self.auditor)
        self.assertEqual(len(self.jobs()), 1)

    def test_wrong_event_rejected_before_enqueue_and_external_io(self):
        with patch('controller.inspection.enqueue') as enqueue, patch('audit.services.model_review') as model:
            self.request('inspection', 400, self.inspection_payload | dict(event=999999), self.auditor)
            self.request('audit', 400, self.payload | dict(event=999999), self.auditor)
            enqueue.assert_not_called()
            model.assert_not_called()
        self.assertEqual(self.jobs(), [])
        self.assertEqual(self.report_count(), 0)

    def test_identity_race_after_dashboard_read_is_rejected_on_both_routes(self):
        # Fetch the old page, then accept a replacement report before POST.
        self.request('dashboard', 200, None, self.auditor, method='GET')
        self.report(self.instance | dict(uuid=OTHER_UUID))
        with patch('audit.services.model_review') as model:
            self.request('inspection', 400, self.inspection_payload, self.auditor)
            self.request('audit', 400, self.payload, self.auditor)
            model.assert_not_called()
        self.assertEqual(self.jobs(), [])

    def test_stale_revision_and_partial_binding_never_fall_back(self):
        with patch('audit.services.model_review') as model:
            self.request('inspection', 409, self.inspection_payload | dict(node_revision='f' * 32), self.auditor)
            self.request('audit', 400, self.payload | dict(node_revision='f' * 32), self.auditor)
            for key in ('uuid', 'node_revision'):
                self.request('audit', 400, {k: v for k, v in self.payload.items() if k != key}, self.auditor)
            self.request('inspection', 400, {k: v for k, v in self.inspection_payload.items() if k != 'uuid'}, self.auditor)
            model.assert_not_called()
        self.assertEqual(self.jobs(), [])

    def test_revoked_account_session_cannot_submit_cached_form(self):
        with s.connect(self.path, True) as db:
            administrators.change(db, ('update', 'auditor', False, [], None))
        with patch('audit.services.model_review') as model:
            self.request('audit', 401, self.payload, self.auditor)
            self.request('inspection', 401, self.inspection_payload, self.auditor)
            newly_signed = self.login('auditor')
            self.request('audit', 403, self.payload, newly_signed)
            self.request('inspection', 403, self.inspection_payload, newly_signed)
            model.assert_not_called()
        self.assertEqual(self.jobs(), [])


if __name__ == '__main__':
    unittest.main()
