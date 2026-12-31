"""Independent live-progress contracts; SQLite and mocked I/O only, no servers."""
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager, redirect_stderr
from copy import deepcopy
from dataclasses import replace
from email.message import Message
import io
import itertools
import json
from pathlib import Path
import socket
import tempfile
import threading
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch
from uuid import uuid4

import agent_backup as engine
import controller
import remote_backup_worker as worker
from audit import remote_backup as remote, store as s
from audit.database import dump_postgres, initialize
from backup_status import (TIMELINE_MAX_MS, TIMELINE_PHASES, validate_backup_progress,
                           validate_backup_timeline)

if __package__:
    from .test_agent_backup import Fixture, TARGET
else:
    from test_agent_backup import Fixture, TARGET


PRIVATE = 'private-token https://private.invalid/secret /srv/private <script>'
IDENT = '11111111-1111-4111-8111-111111111111'
UUID = '22222222-2222-4222-8222-222222222222'


def progress(seq=1, phase='preflight', status='running', elapsed_ms=0):
    return dict(version=1, seq=seq, phase=phase, status=status, elapsed_ms=elapsed_ms)


class ProgressValidation(unittest.TestCase):
    def test_exact_schema_and_no_sensitive_extras(self):
        valid = progress()
        cases = [None, True, False, 1, [], (), {}, PRIVATE]
        cases += [{k: v for k, v in valid.items() if k != missing} for missing in valid]
        cases += [dict(valid, **{key: PRIVATE}) for key in
                  ('raw_error', 'url', 'path', 'uuid', 'object_name', 'size_bytes', 'token', 'started_at')]
        for raw in cases:
            with self.subTest(raw=raw), self.assertRaises(ValueError) as error:
                validate_backup_progress(raw)
            self.assertNotIn(PRIVATE, str(error.exception))

    def test_strict_integers_and_inclusive_bounds(self):
        for key, invalid in (
                ('version', [None, True, False, 0, 2, 1.0, '1', [], {}]),
                ('seq', [None, True, False, 0, 65, -1, 1.0, '1', [], {}]),
                ('elapsed_ms', [None, True, False, -1, TIMELINE_MAX_MS + 1, 0.0, '0', [], {}])):
            for value in invalid:
                with self.subTest(key=key, value=value), self.assertRaises(ValueError):
                    validate_backup_progress(dict(progress(), **{key: value}))
        for seq in (1, 64):
            for elapsed in (0, TIMELINE_MAX_MS):
                value = progress(seq=seq, elapsed_ms=elapsed)
                self.assertEqual(validate_backup_progress(value), value)

    def test_phase_status_and_skip_rules(self):
        for phase in TIMELINE_PHASES:
            for status in ('running', 'confirmed', 'failed', 'uncertain', 'skipped'):
                with self.subTest(phase=phase, status=status):
                    value = progress(phase=phase, status=status)
                    if status == 'skipped' and phase not in ('stop', 'recovery', 'cleanup'):
                        with self.assertRaises(ValueError):
                            validate_backup_progress(value)
                    else:
                        self.assertEqual(validate_backup_progress(value), value)
        for key in ('phase', 'status'):
            for value in (None, True, False, 0, [], {}, '', PRIVATE, 'not_attempted', 'pending'):
                with self.subTest(key=key, value=value), self.assertRaises(ValueError):
                    validate_backup_progress(dict(progress(), **{key: value}))

    def test_returns_detached_value(self):
        raw = progress()
        value = validate_backup_progress(raw)
        self.assertIsNot(value, raw)
        value['phase'] = 'cleanup'
        self.assertEqual(raw, progress())


class ProgressStorage(unittest.TestCase):
    def setUp(self):
        self.folder = self.enterContext(tempfile.TemporaryDirectory())
        self.path = Path(self.folder) / 'progress.sqlite3'
        self.ts = 2_000_000_000
        self.enterContext(patch.object(s, 'now', side_effect=lambda: self.ts))
        # Fail immediately if any tested path accidentally tries network I/O.
        self.enterContext(patch.object(socket, 'create_connection', side_effect=AssertionError('offline only')))
        s.init(self.path)
        with s.connect(self.path, True) as db:
            self.token = s.enroll(db, s.issue(db, 'node'))
            self.other = s.enroll(db, s.issue(db, 'other'))
        self.request = dict(node=None, target=None, uuid=None, status='', hours=24, before=None, limit=100)

    def update(self, function, *args, **kwargs):
        with s.connect(self.path, True) as db:
            return function(db, *args, **kwargs)

    def job(self, **changes):
        values = dict(id=str(uuid4()), node=1, target='p/ct', uuid=UUID, allow_stop=0, status='claimed',
                      created=self.ts, expires=self.ts + 300, claimed=self.ts, finished=None,
                      error=None, artifact=None, timeline=None, progress=None, progress_at=None)
        values.update(changes)
        self.update(lambda db: db.execute(
            f'INSERT INTO remote_backup_jobs({",".join(values)}) VALUES({",".join("?" for _ in values)})',
            tuple(values.values())))
        return values['id']

    def row(self, ident):
        with s.connect(self.path) as db:
            return dict(db.execute('SELECT * FROM remote_backup_jobs WHERE id=?', (ident,)).fetchone())

    def dump(self):
        with s.connect(self.path) as db:
            return tuple(db.iterdump())

    def record(self, ident, value=None, token=None):
        return self.update(remote.record_progress, token or self.token,
                           dict(id=ident, progress=progress() if value is None else value))

    def projections(self, ident):
        with s.connect(self.path) as db:
            db.execute('PRAGMA query_only=ON')
            row = db.execute('SELECT * FROM remote_backup_jobs WHERE id=?', (ident,)).fetchone()
            history = next(row for row in remote.listing(db, self.request)['rows'] if row['id'] == ident)
            nodes = [dict(id=1, seen=self.ts, sampled=self.ts, interval=15,
                          instances=[dict(project='p', name='ct', uuid=UUID)])]
            remote.enrich(db, nodes, self.ts)
            return remote._summary(row, self.ts), history, nodes[0]['instances'][0]['remote_backup']

    def test_real_claim_then_progress_changes_only_two_metadata_columns(self):
        instance = dict(project='p', name='ct', uuid=UUID, status='Stopped', ban=False)
        self.update(s.report, self.token, dict(sampled=self.ts, instances=[instance], version='test', arch='test'))
        self.assertEqual(self.update(remote.claim, self.token, {'ready': True}), {'job': None})
        queued = self.update(remote.enqueue, dict(id=1, target='p/ct', uuid=UUID, confirm='p/ct', allow_stop=False))
        self.assertNotIn('progress', queued)
        job = self.update(remote.claim, self.token, {'ready': True})['job']
        before = self.row(job['id'])
        self.assertEqual(self.record(job['id']), {'ok': True})
        saved = self.row(job['id'])
        self.assertEqual({k: v for k, v in saved.items() if k not in ('progress', 'progress_at')},
                         {k: v for k, v in before.items() if k not in ('progress', 'progress_at')})
        self.assertEqual(json.loads(saved['progress']), progress())
        self.assertLessEqual(len(saved['progress'].encode()), 1024)
        self.assertEqual(saved['progress_at'], self.ts)
        for value in self.projections(job['id']):
            self.assertEqual(value['progress'], progress())
            self.assertEqual(value['progress_at'], self.ts)
        self.assertEqual(self.update(remote.claim, self.token, {'ready': True}), {'job': None})

    def test_idempotence_stale_ignore_and_conflict_preserve_entire_database(self):
        ident = self.job()
        value = progress(3, 'export', 'running', 10)
        self.record(ident, value)
        before = self.dump()
        self.ts += 1
        for raw in (value, dict(reversed(list(value.items()))), progress(1), progress(2, 'cleanup', 'failed', 100)):
            self.assertEqual(self.record(ident, raw), {'ok': True})
            self.assertEqual(self.dump(), before)
        for change in (dict(phase='cleanup'), dict(status='failed'), dict(elapsed_ms=11)):
            with self.subTest(change=change), self.assertRaises(ValueError):
                self.record(ident, dict(value, **change))
            self.assertEqual(self.dump(), before)

    def test_new_sequence_allows_gaps_but_never_phase_or_elapsed_rollback(self):
        ident = self.job()
        self.record(ident, progress(2, 'export', 'running', 10))
        before = self.dump()
        for value in (progress(3, 'snapshot', 'confirmed', 11), progress(3, 'export', 'confirmed', 9)):
            with self.subTest(value=value), self.assertRaises(ValueError):
                self.record(ident, value)
            self.assertEqual(self.dump(), before)
        for value in (progress(4, 'export', 'confirmed', 10), progress(64, 'cleanup', 'uncertain', TIMELINE_MAX_MS)):
            self.ts += 1
            self.assertEqual(self.record(ident, value), {'ok': True})
            self.assertEqual(json.loads(self.row(ident)['progress']), value)
            self.assertEqual(self.row(ident)['progress_at'], self.ts)

    def test_authentication_ownership_rotation_and_unknown_id_never_write(self):
        ident = self.job()
        for job, token in ((ident, self.other), (ident, 'revoked'), (str(uuid4()), self.token)):
            before = self.dump()
            with self.subTest(job=job, token=token), self.assertRaises(s.Denied):
                self.record(job, token=token)
            self.assertEqual(self.dump(), before)
        self.update(lambda db: db.execute('UPDATE nodes SET hash=? WHERE id=1', (s.digest('new'),)))
        before = self.dump()
        with self.assertRaises(s.Denied):
            self.record(ident)
        self.assertEqual(self.dump(), before)

    def test_only_real_unfinished_unexpired_claims_are_accepted_without_expiring(self):
        cases = [dict(status=status) for status in ('pending', 'failed', 'succeeded', 'uncertain', 'expired')]
        cases += [dict(claimed=None), dict(claimed=self.ts + 1), dict(finished=self.ts),
                  dict(claimed=self.ts - remote.RESULT_SECONDS), dict(claimed=self.ts - remote.RESULT_SECONDS - 1)]
        for change in cases:
            ident = self.job(**change)
            before = self.dump()
            with self.subTest(change=change), self.assertRaises(ValueError), \
                    patch.object(remote, '_expire', side_effect=AssertionError('must not expire')):
                self.record(ident)
            self.assertEqual(self.dump(), before)
        ident = self.job(claimed=self.ts - remote.RESULT_SECONDS + 1)
        self.assertEqual(self.record(ident), {'ok': True})

    def test_exact_envelope_and_bad_progress_do_not_create_or_claim(self):
        ident = self.job()
        valid = dict(id=ident, progress=progress())
        cases = [None, [], True, {}, dict(valid, raw_error=PRIVATE), dict(valid, status='claimed'),
                 dict(id=ident), dict(progress=progress()), dict(valid, progress=PRIVATE)]
        cases += [dict(valid, id=value) for value in (None, True, 1, [], {}, PRIVATE)]
        cases += [dict(valid, progress=dict(progress(), **change)) for change in
                  (dict(seq=True), dict(seq=65), dict(elapsed_ms=False), dict(status='not_attempted'),
                   dict(phase='preflight', status='skipped'), dict(raw_error=PRIVATE))]
        for data in cases:
            before = self.dump()
            with self.subTest(data=data), self.assertRaises(ValueError):
                self.update(remote.record_progress, self.token, data)
            self.assertEqual(self.dump(), before)

    def test_projections_omit_missing_corrupt_sensitive_or_invalid_times(self):
        bad_raw = [None, '', PRIVATE, '{broken', 'null', 'true', '[]', '{}', json.dumps(PRIVATE),
                   json.dumps(dict(progress(), seq=True)), json.dumps(dict(progress(), raw_error=PRIVATE)),
                   json.dumps(dict(progress(), phase='preflight', status='skipped')),
                   json.dumps(progress()) + ' ' * 1024, b'private-token',
                   '[' * 1200 + '0' + ']' * 1200,
                   json.dumps(progress()).replace('"seq": 1', '"seq": 1, "seq": 2')]
        for raw in bad_raw:
            with self.subTest(raw=raw):
                ident = self.job(progress=raw, progress_at=self.ts)
                before = self.dump()
                for value in self.projections(ident):
                    self.assertNotIn('progress', value)
                    self.assertNotIn('progress_at', value)
                    self.assertNotIn('private-token', json.dumps(value))
                self.assertEqual(self.dump(), before)
        for received in (None, -1, self.ts - 1, self.ts + 1, str(self.ts), 1.5):
            # SQLite coerces integer-looking text; test the projection itself
            # for strict types as well as real persisted missing/bad values.
            row = self.row(self.job(progress=json.dumps(progress())))
            row['progress_at'] = received
            summary = remote._summary(row, self.ts)
            self.assertNotIn('progress', summary)
            self.assertNotIn('progress_at', summary)
        row = self.row(self.job())
        del row['progress']
        del row['progress_at']
        self.assertNotIn('progress', remote._summary(row, self.ts))

    def test_finished_or_expired_jobs_never_project_live_metadata(self):
        for change in ([dict(status=status, finished=self.ts) for status in
                        ('succeeded', 'failed', 'uncertain', 'expired')] +
                       [dict(status='pending', claimed=None), dict(claimed=None),
                        dict(claimed=self.ts + 1), dict(finished=self.ts),
                        dict(claimed=self.ts - remote.RESULT_SECONDS)]):
            ident = self.job(progress=json.dumps(progress()), progress_at=self.ts, **change)
            before = self.dump()
            for value in self.projections(ident):
                self.assertNotIn('progress', value)
                self.assertNotIn('progress_at', value)
            self.assertEqual(self.dump(), before)

    def test_result_is_independent_and_late_idempotent_progress_is_rejected(self):
        ident = self.job()
        self.record(ident)
        payload = dict(id=ident, status='failed', error='backup_failed')
        self.assertEqual(self.update(remote.result, self.token, payload), {'ok': True})
        before = self.dump()
        for value in (progress(), progress(2, 'cleanup', 'confirmed', 1)):
            with self.assertRaises(ValueError):
                self.record(ident, value)
            self.assertEqual(self.dump(), before)
        for value in self.projections(ident):
            self.assertNotIn('progress', value)
        self.assertEqual(self.update(remote.result, self.token, payload), {'ok': True})
        self.assertEqual(self.dump(), before)

    def test_concurrent_progress_writes_preserve_maximum_sequence_and_result_wins(self):
        ident = self.job()
        with ThreadPoolExecutor(max_workers=8) as pool:
            replies = list(pool.map(lambda seq: self.record(ident, progress(seq, 'export', 'running', seq)),
                                    (2, 8, 4, 7, 3, 6, 1, 5)))
        self.assertEqual(replies, [{'ok': True}] * 8)
        self.assertEqual(json.loads(self.row(ident)['progress']), progress(8, 'export', 'running', 8))

        def late_progress():
            try:
                return self.record(ident, progress(9, 'cleanup', 'confirmed', 9))
            except ValueError:
                return None

        with ThreadPoolExecutor(max_workers=2) as pool:
            results = [pool.submit(late_progress), pool.submit(
                self.update, remote.result, self.token, dict(id=ident, status='failed', error='backup_failed'))]
            for result in results:
                result.result()
        self.assertEqual(self.row(ident)['status'], 'failed')
        self.assertEqual(self.row(ident)['finished'], self.ts)
        self.assertTrue(all('progress' not in value for value in self.projections(ident)))

    def test_http_dispatch_authenticates_and_writes_under_existing_transaction_without_server(self):
        ident = self.job()

        def handler_for(token, raw):
            handler = object.__new__(controller.Handler)
            handler.server = SimpleNamespace(path=self.path, demo=False)
            handler.path, handler.command = '/api/v1/backup/progress', 'POST'
            handler.headers = Message()
            for key, value in (('Content-Length', str(len(raw))), ('Content-Type', 'application/json'),
                               ('Authorization', 'Bearer ' + token)):
                handler.headers[key] = value
            handler.rfile = io.BytesIO(raw)
            handler.transport = Mock(return_value='https')
            handler.send = Mock()
            return handler

        body = json.dumps(dict(id=ident, progress=progress())).encode()
        handler = handler_for(self.token, body)
        with patch.object(remote, 'claim', side_effect=AssertionError('must not claim')), \
                patch.object(remote, 'result', side_effect=AssertionError('must not finish')), \
                patch.object(remote, '_expire', side_effect=AssertionError('must not expire')):
            handler.dispatch()
        handler.send.assert_called_once_with({'ok': True})
        self.assertEqual(json.loads(self.row(ident)['progress']), progress())
        before = self.dump()
        for token in (self.other, 'revoked'):
            with self.subTest(token=token), self.assertRaises(s.Denied):
                handler_for(token, body).dispatch()
            self.assertEqual(self.dump(), before)
        duplicate = body.replace(b'"seq": 1', b'"seq": 1, "seq": 2')
        with self.assertRaises(ValueError):
            handler_for(self.token, duplicate).dispatch()
        self.assertEqual(self.dump(), before)


class ProgressMigration(unittest.TestCase):
    def test_postgres_archive_still_excludes_remote_job_and_worker_data(self):
        with patch('audit.database.subprocess.run') as run:
            dump_postgres('offline-placeholder.dump')
        args = run.call_args_list[0].args[0]
        self.assertIn('--exclude-table-data=public.remote_backup_jobs', args)
        self.assertIn('--exclude-table-data=public.remote_backup_workers', args)

    def test_fresh_and_legacy_migration_nullable_columns_and_preserved_rows(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / 'legacy.sqlite3'
            legacy = remote.SCHEMA.replace(',\n progress TEXT,progress_at BIGINT', '')
            self.assertNotEqual(legacy, remote.SCHEMA)
            initialize(path, s.SCHEMA + legacy)
            with s.connect(path, True) as db:
                db.execute('INSERT INTO remote_backup_jobs(id,node,target,uuid,allow_stop,status,created,expires) '
                           'VALUES(?,?,?,?,?,?,?,?)', (IDENT, 1, 'p/ct', UUID, 0, 'pending', 10, 310))
                before = dict(db.execute('SELECT * FROM remote_backup_jobs').fetchone())
            s.init(path)
            s.init(path)
            with s.connect(path) as db:
                self.assertEqual(dict(db.execute('SELECT * FROM remote_backup_jobs').fetchone()),
                                 dict(before, progress=None, progress_at=None))
                columns = {row['name']: row for row in db.execute('PRAGMA table_info(remote_backup_jobs)')}
                for key, dtype in (('progress', 'TEXT'), ('progress_at', 'BIGINT')):
                    self.assertEqual(columns[key]['type'], dtype)
                    self.assertEqual(columns[key]['notnull'], 0)
                    self.assertIsNone(columns[key]['dflt_value'])
            fresh = Path(folder) / 'fresh.sqlite3'
            initialize(fresh, s.SCHEMA + remote.SCHEMA)
            with s.connect(fresh) as db:
                fields = {row['name']: row['type'] for row in db.execute('PRAGMA table_info(remote_backup_jobs)')}
                self.assertEqual((fields['progress'], fields['progress_at']), ('TEXT', 'BIGINT'))


class ProgressEngine(unittest.TestCase):
    def test_running_and_stopped_events_follow_final_timeline(self):
        for initial in ('Running', 'Stopped'):
            with self.subTest(initial=initial):
                fixture = Fixture(self, initial)
                events = []
                with patch.object(engine.time, 'monotonic_ns', side_effect=itertools.count(0, 1_000_000)):
                    result = fixture.go(observer=events.append)
                self.assertTrue(result.ok)
                validate_backup_timeline(result.timeline, outcome='succeeded')
                expected = []
                for row in result.timeline['stages']:
                    if row['status'] != 'skipped':
                        expected.append((row['phase'], 'running'))
                    expected.append((row['phase'], row['status']))
                self.assertEqual([(row['phase'], row['status']) for row in events], expected)
                self.assertEqual([row['seq'] for row in events], list(range(1, len(events) + 1)))
                self.assertEqual([row['elapsed_ms'] for row in events], sorted(row['elapsed_ms'] for row in events))
                for value in events:
                    self.assertEqual(validate_backup_progress(value), value)
                    self.assertNotIn(TARGET.name, json.dumps(value))

    def test_observer_interrupt_at_every_event_preserves_actions_result_and_timeline(self):
        reference = Fixture(self)
        values = []
        with patch.object(engine.time, 'monotonic_ns', return_value=0):
            baseline = reference.go(observer=values.append)
        for failing in range(len(values)):
            with self.subTest(failing=failing):
                fixture = Fixture(self)
                seen = []

                def observe(value):
                    seen.append(value)
                    if len(seen) == failing + 1:
                        raise KeyboardInterrupt(PRIVATE)

                with patch.object(engine.time, 'monotonic_ns', return_value=0):
                    result = fixture.go(observer=observe)
                self.assertTrue(result.ok)
                self.assertEqual(result.timeline, baseline.timeline)
                self.assertEqual(fixture.events, reference.events)
                self.assertEqual(fixture.query_count, reference.query_count)
                self.assertEqual(len(seen), failing + 1)

    def test_observer_cannot_break_recovery_cleanup_or_change_failure_results(self):
        for fault in ('export', 'invalid_export', 'recovery', 'cleanup', 'preflight'):
            with self.subTest(fault=fault):
                fixture = Fixture(self)
                if fault == 'export':
                    fixture.after_export = Mock(side_effect=engine.BackupError('incus_timeout'))
                elif fault == 'invalid_export':
                    fixture.payload = b'invalid'
                elif fault == 'recovery':
                    fixture.after_start = Mock(side_effect=engine.BackupError('incus_timeout'))
                elif fault == 'preflight':
                    fixture.config = replace(fixture.config, enabled=False)
                if fault == 'cleanup':
                    @contextmanager
                    def broken_stage(root):
                        with fixture.stage(root) as directory:
                            yield directory
                        raise OSError(PRIVATE)
                    self.enterContext(patch.object(engine, '_stage', side_effect=broken_stage))
                events = []
                result = fixture.go(observer=events.append)
                self.assertFalse(result.ok)
                if fault == 'invalid_export':
                    self.assertIn(('export', 'failed'), [(v['phase'], v['status']) for v in events])
                    self.assertEqual(fixture.actions(), ['stop', 'snapshot', 'export', 'start'])
                elif fault in ('export', 'recovery', 'cleanup'):
                    phase = 'recovery' if fault == 'recovery' else fault
                    self.assertIn((phase, 'uncertain'), [(v['phase'], v['status']) for v in events])
                else:
                    self.assertEqual([(v['phase'], v['status']) for v in events],
                                     [('preflight', 'running'), ('preflight', 'failed'), ('cleanup', 'skipped')])
                for value in events:
                    validate_backup_progress(value)
                    self.assertNotIn(PRIVATE, json.dumps(value))

    def test_mutating_or_noncallable_observer_cannot_change_final_timeline(self):
        for observer in (42, Mock(side_effect=SystemExit(PRIVATE)),
                         lambda value: value.update(phase=PRIVATE, seq=0)):
            fixture = Fixture(self)
            result = fixture.go(observer=observer)
            self.assertTrue(result.ok)
            validate_backup_timeline(result.timeline, outcome='succeeded')
            self.assertNotIn(PRIVATE, json.dumps(result.timeline))

    def test_callback_faults_during_error_finally_preserve_uncertainty_and_recovery_count(self):
        for operation in ('snapshot', 'export', 'recovery'):
            results, actions, traces = [], [], []
            for broken in (False, True):
                fixture = Fixture(self)
                hook = {'snapshot': 'after_snapshot', 'export': 'after_export', 'recovery': 'after_start'}[operation]
                setattr(fixture, hook, Mock(side_effect=engine.BackupError('incus_timeout')))
                seen = []

                def observer(value):
                    seen.append(value)
                    if broken and value['phase'] == 'cleanup':
                        raise KeyboardInterrupt(PRIVATE)

                with patch.object(engine.time, 'monotonic_ns', return_value=0):
                    results.append(fixture.go(observer=observer))
                actions.append(fixture.actions())
                traces.append(seen)
            left, right = results
            self.assertEqual((left.error, left.recovery_error, left.cleanup_error, left.manual_reconcile),
                             (right.error, right.recovery_error, right.cleanup_error, right.manual_reconcile))
            self.assertEqual(left.timeline, right.timeline)
            self.assertEqual(actions[0], actions[1])
            self.assertEqual(actions[1].count('start'), 1 if operation == 'recovery' else 0)
            self.assertEqual(traces[1][-1]['phase'], 'cleanup')


class ProgressWorker(unittest.TestCase):
    def setUp(self):
        self.pair = dict(url='https://controller.invalid', token='private-worker-token')
        self.job = dict(id=IDENT, target='p/ct', uuid=UUID, allow_stop=False)
        self.config = engine.BackupConfig('/private/staging', engine.WebDAVConfig(
            'https://dav.invalid/backups', 'user', 'private-password'), enabled=True)
        self.artifact = dict(object_name='ia-backup-' + 'a' * 64 + '.tar.gz', size_bytes=123, sha256='b' * 64)
        self.success = engine.BackupResult(ok=True, snapshot='confirmed', export='confirmed', upload='confirmed',
                                           **self.artifact)
        self.enterContext(patch.object(worker, 'read_pairing', return_value=(self.pair, 'same')))
        self.enterContext(patch.object(worker, '_ready_config', return_value=self.config))
        self.enterContext(patch.object(worker, 'probe_local_incus', return_value='/verified/incus.socket'))
        self.enterContext(patch.object(socket, 'create_connection', side_effect=AssertionError('offline only')))
        self.post = self.enterContext(patch.object(worker, '_post', side_effect=[{'job': self.job}, {'ok': True}]))
        self.stderr = self.enterContext(io.StringIO())
        self.enterContext(redirect_stderr(self.stderr))

    def test_blocked_transport_never_blocks_backup_result_or_replays_pending_events(self):
        started, release = threading.Event(), threading.Event()
        captured = []
        calls = []

        def post(pair, data):
            calls.append(deepcopy(data))
            started.set()
            release.wait(3)
            return {'ok': True}

        def backup(config, target, *, allow_stop, incus_socket, observer=None):
            captured.append(observer.__self__)
            observer(progress())
            self.assertTrue(started.wait(2))
            observer(progress(2, 'export', 'running', 10))
            observer(progress(3, 'recovery', 'confirmed', 20))
            self.assertEqual(captured[0].pending.qsize(), 1)
            return self.success

        with patch.object(worker, 'run_backup', backup), patch.object(worker, '_post_progress', side_effect=post):
            try:
                self.assertEqual(worker._worker_once(), 0)
                self.assertFalse(release.is_set())
                sender, = captured
                self.assertTrue(sender.thread.daemon)
                self.assertTrue(sender.thread.is_alive())
                self.assertTrue(sender.stopped.is_set())
                self.assertTrue(sender.pending.empty())
                self.assertEqual(len(calls), 1)
                self.post.assert_called_with(self.pair, worker.RESULT,
                                            dict(id=IDENT, status='succeeded', error=None, artifact=self.artifact))
            finally:
                release.set()
                if captured:
                    captured[0].thread.join(timeout=2)
        self.assertEqual(len(calls), 1)
        self.assertEqual(self.stderr.getvalue(), '')

    def test_first_error_or_unsupported_ack_stops_all_later_events_without_logs(self):
        for reply in (OSError(PRIVATE), TimeoutError(PRIVATE), KeyboardInterrupt(PRIVATE),
                      None, {'ok': False}, {'ok': 1}, {'ok': True, 'raw_error': PRIVATE}):
            with self.subTest(reply=repr(reply)):
                sender = worker._ProgressSender(self.pair, IDENT)
                with patch.object(worker, '_post_progress', side_effect=[reply]) as post:
                    sender.offer(progress())
                    self.assertTrue(sender.stopped.wait(2))
                    sender.offer(progress(2, 'cleanup', 'confirmed', 1))
                    sender.thread.join(timeout=2)
                    post.assert_called_once_with(self.pair, dict(id=IDENT, progress=progress()))
                    self.assertTrue(sender.pending.empty())
        self.assertEqual(self.stderr.getvalue(), '')

    def test_single_slot_discards_old_event_and_close_discards_the_latest(self):
        with patch.object(worker.threading, 'Thread') as thread:
            sender = worker._ProgressSender(self.pair, IDENT)
            for seq in range(1, 20):
                sender.offer(progress(seq))
                self.assertEqual(sender.pending.qsize(), 1)
            self.assertEqual(sender.pending.get_nowait(), progress(19))
            thread.assert_called_once_with(target=sender._send, name='backup-progress', daemon=True)
            sender.offer(progress(20))
            sender.close()
            sender.offer(progress(21))
            self.assertTrue(sender.pending.empty())

    def test_telemetry_initialization_and_close_faults_preserve_success(self):
        for method in ('init', 'close'):
            self.post.side_effect = [{'job': self.job}, {'ok': True}]
            self.post.reset_mock()
            sender = Mock()
            if method == 'close':
                sender.close.side_effect = KeyboardInterrupt(PRIVATE)
            with patch.object(worker, '_ProgressSender', side_effect=KeyboardInterrupt(PRIVATE) if method == 'init'
                              else None, return_value=sender), \
                    patch.object(worker, 'run_backup', return_value=self.success) as backup:
                self.assertEqual(worker._worker_once(), 0)
                backup.assert_called_once()
                self.assertEqual(self.post.call_args.args[2]['status'], 'succeeded')

    def test_explicit_engine_observer_and_legacy_opaque_adapters_are_each_called_once(self):
        observer = Mock()
        seen = []

        def modern(config, target, *, allow_stop, incus_socket, observer=None):
            seen.append(observer)
            return self.success

        with patch.object(worker, 'run_backup', modern):
            self.assertIs(worker._run_observed_backup(self.config, TARGET, allow_stop=False,
                                                      incus_socket='/socket', observer=observer), self.success)
        self.assertEqual(seen, [observer])
        with patch.object(worker, 'run_backup', return_value=self.success) as legacy:
            worker._run_observed_backup(self.config, TARGET, allow_stop=False, incus_socket='/socket', observer=observer)
            legacy.assert_called_once_with(self.config, TARGET, allow_stop=False, incus_socket='/socket')
        count = []

        def broken(config, target, *, allow_stop, incus_socket, observer=None):
            count.append(1)
            raise TypeError(PRIVATE)

        with patch.object(worker, 'run_backup', broken), self.assertRaises(TypeError):
            worker._run_observed_backup(self.config, TARGET, allow_stop=False, incus_socket='/socket', observer=observer)
        self.assertEqual(count, [1])


class ProgressTransport(unittest.TestCase):
    def test_short_timeout_response_limit_exact_route_and_close(self):
        pair = dict(url='https://controller.invalid:8443', token='private-token')
        connection = Mock()
        response = connection.getresponse.return_value
        response.status, response.read.return_value = 200, b'{"ok":true}'
        with patch.object(worker.http.client, 'HTTPSConnection', return_value=connection) as connect:
            self.assertEqual(worker._post_progress(pair, dict(id=IDENT, progress=progress())), {'ok': True})
        connect.assert_called_once_with('controller.invalid', 8443, timeout=2)
        self.assertEqual(connection.request.call_args.args[:2], ('POST', '/api/v1/backup/progress'))
        self.assertEqual(json.loads(connection.request.call_args.args[2]), dict(id=IDENT, progress=progress()))
        response.read.assert_called_once_with(1025)
        connection.close.assert_called_once()

    def test_unsupported_http_and_bounded_response_fail_once_without_redirects(self):
        for status, body in ((404, b''), (405, b''), (501, b''), (302, b''),
                             (200, b'x' * 1025), (200, PRIVATE.encode())):
            connection = Mock()
            connection.getresponse.return_value.status = status
            connection.getresponse.return_value.read.return_value = body
            with self.subTest(status=status, size=len(body)), \
                    patch.object(worker.http.client, 'HTTPSConnection', return_value=connection), \
                    self.assertRaises(ValueError):
                worker._post_progress(dict(url='https://controller.invalid', token='private-token'), {})
            connection.request.assert_called_once()
            connection.close.assert_called_once()

    def test_invalid_origins_never_open_connections(self):
        urls = ['http://remote.invalid', 'https://user:password@controller.invalid',
                'https://controller.invalid/path', 'https://controller.invalid?', 'https://controller.invalid#',
                'https://controller.invalid\\path', 'https://controller.invalid:0',
                'https://controller.invalid:65536', 'https://controller.invalid\n', '', None]
        with patch.object(worker.http.client, 'HTTPSConnection') as https, \
                patch.object(worker.http.client, 'HTTPConnection') as http:
            for url in urls:
                with self.subTest(url=url), self.assertRaises(ValueError):
                    worker._post_progress(dict(url=url, token='private-token'), {})
            https.assert_not_called()
            http.assert_not_called()

    def test_route_uses_agent_bearer_boundary(self):
        self.assertIn('/api/v1/backup/progress', controller.AGENT_ROUTES)
        self.assertNotIn('backup/progress', controller.WEB_PERMISSIONS)


if __name__ == '__main__':
    unittest.main()
