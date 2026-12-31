"""Offline contract tests for optional, final backup timeline metadata."""
from contextlib import redirect_stderr
from copy import deepcopy
from dataclasses import asdict, replace
import io
import json
from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import unittest
from unittest.mock import call, patch
from urllib.error import HTTPError
from uuid import uuid4

from agent_backup import BackupConfig, BackupResult, BackupTarget, WebDAVConfig
from audit import remote_backup as backup, store as s
from audit.database import initialize
from backup_status import validate_backup_timeline
import remote_backup_worker as worker


PHASES = ('preflight', 'stop', 'snapshot', 'export', 'recovery', 'upload', 'cleanup')
MAX_MS = 52 * 3600 * 1000
PRIVATE = '<script>alert("private-token")</script> https://private.invalid /srv/private'


def timeline(outcome='succeeded', *, zero=False, stopped=False):
    states = dict.fromkeys(PHASES, 'confirmed')
    states.update(stop='confirmed' if stopped else 'skipped',
                  recovery='confirmed' if stopped else 'skipped')
    if outcome == 'failed':
        states.update(preflight='failed', stop='not_attempted', snapshot='not_attempted',
                      export='not_attempted', recovery='not_attempted', upload='not_attempted', cleanup='skipped')
    elif outcome == 'uncertain':
        states.update(upload='uncertain')
    rows = []
    for index, phase in enumerate(PHASES):
        start, finish = (0, 0) if zero else (index * 10, index * 10 + 5)
        if states[phase] == 'not_attempted':
            start = finish = None
        rows.append(dict(phase=phase, status=states[phase], started_ms=start, finished_ms=finish))
    return dict(version=1, duration_ms=0 if zero else 70, stages=rows)


class TimelineValidation(unittest.TestCase):
    def reject(self, raw, *, outcome=None):
        with self.assertRaises(ValueError) as error:
            validate_backup_timeline(raw, outcome=outcome)
        self.assertNotIn(PRIVATE, str(error.exception))
        self.assertNotIn('private-token', str(error.exception))

    def test_valid_outcomes_and_deeply_detached_rows(self):
        for outcome in ('succeeded', 'failed', 'uncertain'):
            for zero in (False, True):
                with self.subTest(outcome=outcome, zero=zero):
                    raw = timeline(outcome, zero=zero)
                    before = deepcopy(raw)
                    result = validate_backup_timeline(raw, outcome=outcome)
                    self.assertEqual(result, before)
                    self.assertIsNot(result, raw)
                    self.assertIsNot(result['stages'], raw['stages'])
                    for row, original in zip(result['stages'], raw['stages']):
                        self.assertIsNot(row, original)
                    result['stages'][0]['status'] = 'uncertain'
                    self.assertEqual(raw, before)
        self.assertEqual(validate_backup_timeline(timeline(stopped=True), outcome='succeeded'),
                         timeline(stopped=True))
        self.assertEqual(validate_backup_timeline(timeline(), outcome=None), timeline())

    def test_exact_envelope_version_and_strict_duration_types(self):
        for raw in (None, True, False, 1, 'timeline', [], (), {}, list(timeline().items())):
            with self.subTest(raw=raw):
                self.reject(raw)
        for key in timeline():
            raw = timeline()
            del raw[key]
            with self.subTest(missing=key):
                self.reject(raw)
        for version in (None, True, False, 0, 2, -1, 1.0, '1', [], {}):
            with self.subTest(version=version):
                self.reject(dict(timeline(), version=version))
        for duration in (None, True, False, -1, MAX_MS + 1, 70.0, '70', [], {}):
            with self.subTest(duration=duration):
                self.reject(dict(timeline(), duration_ms=duration))
        raw = timeline()
        raw['duration_ms'] = MAX_MS
        raw['stages'][-1]['finished_ms'] = MAX_MS
        self.assertEqual(validate_backup_timeline(raw), raw)
        for outcome in ('success', 'confirmed', 'partial', '', True, False, 0, [], {}):
            with self.subTest(outcome=outcome):
                self.reject(timeline(), outcome=outcome)

    def test_seven_ordered_stages_and_exact_row_fields(self):
        for rows in (None, True, {}, (), tuple(timeline()['stages']), [],
                     timeline()['stages'][:-1], timeline()['stages'] + [timeline()['stages'][-1]],
                     list(reversed(timeline()['stages']))):
            with self.subTest(rows=rows):
                self.reject(dict(timeline(), stages=rows))
        for index in range(7):
            for value in (None, True, [], (), PRIVATE):
                raw = timeline()
                raw['stages'][index] = value
                with self.subTest(index=index, row=value):
                    self.reject(raw)
            for key in ('phase', 'status', 'started_ms', 'finished_ms'):
                raw = timeline()
                del raw['stages'][index][key]
                with self.subTest(index=index, missing=key):
                    self.reject(raw)
            for phase in (None, True, 1, [], {}, PRIVATE, PHASES[(index + 1) % 7]):
                raw = timeline()
                raw['stages'][index]['phase'] = phase
                with self.subTest(index=index, phase=phase):
                    self.reject(raw)
        raw = timeline()
        raw['stages'][2], raw['stages'][3] = raw['stages'][3], raw['stages'][2]
        self.reject(raw)

    def test_terminal_statuses_and_per_phase_skip_rules(self):
        for index, phase in enumerate(PHASES):
            for status in (None, True, False, 0, [], {}, '', 'running', 'pending', 'Confirmed', PRIVATE):
                raw = timeline()
                raw['stages'][index]['status'] = status
                with self.subTest(phase=phase, status=status):
                    self.reject(raw)
            for status in ('confirmed', 'failed', 'uncertain'):
                raw = timeline()
                raw['stages'][index]['status'] = status
                self.assertEqual(validate_backup_timeline(raw), raw)
            raw = timeline()
            raw['stages'][index].update(status='skipped')
            if phase in ('stop', 'recovery', 'cleanup'):
                self.assertEqual(validate_backup_timeline(raw), raw)
            else:
                self.reject(raw)
            raw['stages'][index].update(status='not_attempted', started_ms=None, finished_ms=None)
            if phase in ('preflight', 'cleanup'):
                self.reject(raw)
            else:
                self.assertEqual(validate_backup_timeline(raw), raw)

    def test_relative_integer_offsets_and_nonoverlap(self):
        for index in range(7):
            for key in ('started_ms', 'finished_ms'):
                for value in (None, True, False, -1, 1.0, '1', [], {}, MAX_MS + 1):
                    raw = timeline()
                    raw['stages'][index][key] = value
                    with self.subTest(index=index, key=key, value=value):
                        self.reject(raw)
            raw = timeline()
            raw['stages'][index]['finished_ms'] = raw['stages'][index]['started_ms'] - 1
            self.reject(raw)
            raw = timeline()
            raw['stages'][index]['finished_ms'] = raw['duration_ms'] + 1
            self.reject(raw)
            if index:
                raw = timeline()
                previous = raw['stages'][index - 1]['finished_ms']
                raw['stages'][index]['started_ms'] = previous - 1
                self.reject(raw)
                raw['stages'][index]['started_ms'] = previous
                self.assertEqual(validate_backup_timeline(raw), raw)
        for key in ('started_ms', 'finished_ms'):
            for value in (0, True, False):
                raw = timeline('failed')
                raw['stages'][2][key] = value
                self.reject(raw)
        raw = timeline('failed')
        raw['stages'][-1]['started_ms'] = 4  # Earlier executed phase still constrains gaps.
        self.reject(raw)

    def test_success_requires_matching_stop_recovery_and_confirmed_backup(self):
        for index, phase in enumerate(PHASES):
            for state in ('failed', 'uncertain', 'not_attempted', 'skipped'):
                raw = timeline()
                raw['stages'][index]['status'] = state
                if state == 'not_attempted':
                    raw['stages'][index].update(started_ms=None, finished_ms=None)
                if phase in ('stop', 'recovery') and state == 'skipped':
                    continue
                with self.subTest(phase=phase, state=state):
                    self.reject(raw, outcome='succeeded')
        for index in (1, 4):
            raw = timeline()
            raw['stages'][index]['status'] = 'confirmed'
            self.reject(raw, outcome='succeeded')

    def test_failed_cannot_report_executed_backup_or_stop(self):
        for index in (1, 2, 3, 4, 5):
            for status in ('confirmed', 'failed', 'uncertain'):
                raw = timeline('failed')
                raw['stages'][index].update(status=status, started_ms=index * 10, finished_ms=index * 10 + 5)
                with self.subTest(phase=PHASES[index], status=status):
                    self.reject(raw, outcome='failed')
        for status in ('failed', 'uncertain'):
            raw = timeline('failed')
            raw['stages'][-1]['status'] = status
            self.reject(raw, outcome='failed')
        raw = timeline('failed')
        for index in (1, 4):
            raw['stages'][index].update(status='skipped', started_ms=index * 10, finished_ms=index * 10)
        self.assertEqual(validate_backup_timeline(raw, outcome='failed'), raw)

    def test_extra_sensitive_fields_and_xss_are_rejected_without_mutation(self):
        for key in ('extra', 'path', 'url', 'token', 'raw_error', 'uuid', 'size_bytes', 'sha256',
                    'object_name', 'started_at', 'finished_at', 'duration', PRIVATE):
            for index in (None, *range(7)):
                raw = timeline()
                target = raw if index is None else raw['stages'][index]
                target[key] = PRIVATE
                before = deepcopy(raw)
                with self.subTest(key=key, index=index):
                    self.reject(raw)
                    self.assertEqual(raw, before)


class TimelineStorage(unittest.TestCase):
    def setUp(self):
        folder = TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.path = Path(folder.name) / 'timeline.sqlite3'
        self.ts = 2_000_000_000
        self.enterContext(patch.object(s, 'now', side_effect=lambda: self.ts))
        s.init(self.path)
        with s.connect(self.path, True) as db:
            self.token = s.enroll(db, s.issue(db, 'node'))
            self.other = s.enroll(db, s.issue(db, 'other'))
        self.instance = dict(project='p', name='ct', status='Stopped', uuid=str(uuid4()), ban=False)
        self.artifact = dict(object_name='ia-backup-' + 'a' * 64 + '.tar.gz',
                             size_bytes=123, sha256='b' * 64)
        self.update(s.report, self.token, dict(sampled=self.ts, instances=[self.instance],
                                             version='test', arch='test'), response=True)
        self.request = dict(node=None, target=None, uuid=None, status='', hours=24, before=None, limit=100)

    def update(self, function, *args, **kwargs):
        with s.connect(self.path, True) as db:
            return function(db, *args, **kwargs)

    def job(self, **changes):
        values = dict(id=str(uuid4()), node=1, target='p/ct', uuid=self.instance['uuid'],
                      allow_stop=0, status='succeeded', created=self.ts, expires=self.ts + 300,
                      claimed=self.ts - 10, finished=self.ts, error=None,
                      artifact=json.dumps(self.artifact), timeline=None)
        values.update(changes)
        with s.connect(self.path, True) as db:
            db.execute(f'INSERT INTO remote_backup_jobs({",".join(values)}) '
                       f'VALUES({",".join("?" for _ in values)})', tuple(values.values()))
        return values['id']

    def record(self, ident, value, *, token=None):
        return self.update(backup.record_timeline, self.token if token is None else token,
                           dict(id=ident, timeline=value))

    def row(self, ident):
        with s.connect(self.path) as db:
            return dict(db.execute('SELECT * FROM remote_backup_jobs WHERE id=?', (ident,)).fetchone())

    def dump(self):
        with s.connect(self.path) as db:
            return tuple(db.iterdump())

    def listing(self):
        with s.connect(self.path) as db:
            db.execute('PRAGMA query_only=ON')
            return backup.listing(db, self.request)

    def projections(self, ident):
        history = next(row for row in self.listing()['rows'] if row['id'] == ident)
        with s.connect(self.path) as db:
            db.execute('PRAGMA query_only=ON')
            node = next(node for node in s.dashboard(db)['nodes'] if node['id'] == 1)
        latest = node['instances'][0]['remote_backup']
        self.assertEqual(latest['id'], ident)
        return history, latest

    def test_real_claim_result_then_separate_optional_receipt(self):
        self.assertEqual(self.update(backup.claim, self.token, {'ready': True}), {'job': None})
        queued = self.update(backup.enqueue, dict(id=1, target='p/ct', confirm='p/ct',
                                                 uuid=self.instance['uuid'], allow_stop=False))
        self.assertNotIn('timeline', queued)
        claimed = self.update(backup.claim, self.token, {'ready': True})['job']
        self.assertEqual(claimed, dict(id=queued['id'], target='p/ct', uuid=self.instance['uuid'], allow_stop=False))
        self.assertEqual(self.update(backup.result, self.token,
                                    dict(id=claimed['id'], status='succeeded', error=None, artifact=self.artifact)),
                         {'ok': True})
        self.assertTrue(all('timeline' not in row for row in self.projections(claimed['id'])))
        original = self.row(claimed['id'])
        self.assertEqual(self.record(claimed['id'], timeline()), {'ok': True})
        saved = self.row(claimed['id'])
        self.assertEqual({key: value for key, value in saved.items() if key != 'timeline'},
                         {key: value for key, value in original.items() if key != 'timeline'})
        self.assertEqual(json.loads(saved['timeline']), timeline())
        for row in self.projections(claimed['id']):
            self.assertEqual(row['timeline'], timeline())

    def test_all_three_finished_outcomes_accept_matching_timeline(self):
        for status in ('succeeded', 'failed', 'uncertain'):
            with self.subTest(status=status):
                ident = self.job(status=status, error={'succeeded': None, 'failed': 'backup_failed',
                                                      'uncertain': 'needs_review'}[status])
                self.assertEqual(self.record(ident, timeline(status)), {'ok': True})
                for row in self.projections(ident):
                    self.assertEqual(row['timeline'], timeline(status))

    def test_authentication_node_ownership_and_missing_job_cannot_write(self):
        ident = self.job()
        cases = ((ident, self.other), (ident, 'revoked-private-token'), (str(uuid4()), self.token))
        for job, token in cases:
            before = self.dump()
            with self.subTest(job=job, token=token), self.assertRaises(s.Denied):
                self.record(job, timeline(), token=token)
            self.assertEqual(self.dump(), before)
        self.update(lambda db: db.execute('UPDATE nodes SET hash=? WHERE id=1', (s.digest('rotated'),)))
        with self.assertRaises(s.Denied):
            self.record(ident, timeline())
        self.assertIsNone(self.row(ident)['timeline'])

    def test_only_actually_claimed_finished_terminal_jobs_accept(self):
        cases = [dict(status=status) for status in ('pending', 'claimed', 'expired', 'cancelled')]
        cases += [dict(status=status, claimed=None) for status in ('succeeded', 'failed', 'uncertain')]
        cases += [dict(status=status, finished=None) for status in ('succeeded', 'failed', 'uncertain')]
        for changes in cases:
            ident = self.job(**changes)
            before = self.dump()
            status = changes['status']
            with self.subTest(changes=changes), self.assertRaises(ValueError):
                self.record(ident, timeline(status if status in ('failed', 'uncertain') else 'succeeded'))
            self.assertEqual(self.dump(), before)

    def test_first_receipt_window_includes_zero_and_300_seconds_only(self):
        for age in (-1, 0, 299, 300, 301, 3600):
            ident = self.job(finished=self.ts - age)
            before = self.row(ident)
            with self.subTest(age=age):
                if 0 <= age <= 300:
                    self.assertEqual(self.record(ident, timeline()), {'ok': True})
                else:
                    with self.assertRaises(ValueError):
                        self.record(ident, timeline())
                    self.assertEqual(self.row(ident), before)

    def test_frozen_receipt_canonical_idempotence_even_after_window(self):
        ident = self.job()
        self.record(ident, timeline())
        before = self.dump()
        self.ts += 301
        reordered = dict(reversed(list(timeline().items())))
        reordered['stages'] = [dict(reversed(list(row.items()))) for row in reordered['stages']]
        self.assertEqual(self.record(ident, reordered), {'ok': True})
        self.assertEqual(self.dump(), before)
        for replacement in (timeline(zero=True), timeline(stopped=True), dict(timeline(), duration_ms=71), None):
            with self.subTest(replacement=replacement), self.assertRaises(ValueError):
                self.record(ident, replacement)
            self.assertEqual(self.dump(), before)
        with self.assertRaises(s.Denied):
            self.record(ident, timeline(), token=self.other)
        self.assertEqual(self.dump(), before)

    def test_invalid_timeline_and_outcome_mismatch_never_reserve_slot(self):
        ident = self.job()
        bad_stage = timeline()
        bad_stage['stages'][0]['raw_error'] = PRIVATE
        for value in (None, True, {}, [], dict(timeline(), version=True), dict(timeline(), version=2),
                      dict(timeline(), path=PRIVATE), bad_stage, timeline('failed'), timeline('uncertain')):
            before = self.dump()
            with self.subTest(value=value), self.assertRaises(ValueError):
                self.record(ident, value)
            self.assertEqual(self.dump(), before)
        self.assertEqual(self.record(ident, timeline()), {'ok': True})
        failed = self.job(status='failed', error='backup_failed')
        with self.assertRaises(ValueError):
            self.record(failed, timeline())
        self.assertIsNone(self.row(failed)['timeline'])

    def test_endpoint_exact_body_and_uuid_do_not_change_database(self):
        ident = self.job()
        valid = dict(id=ident, timeline=timeline())
        cases = [{key: value for key, value in valid.items() if key != missing} for missing in valid]
        cases += [dict(valid, **{key: PRIVATE}) for key in ('status', 'artifact', 'token', 'url', 'raw_error')]
        cases += [dict(valid, id=value) for value in (None, True, False, 1, '', PRIVATE, [], {})]
        for data in cases:
            before = self.dump()
            with self.subTest(data=data), self.assertRaises(ValueError):
                self.update(backup.record_timeline, self.token, data)
            self.assertEqual(self.dump(), before)

    def test_old_rows_omit_metadata_and_valid_zero_timeline_is_projected(self):
        for status in ('succeeded', 'failed', 'uncertain'):
            ident = self.job(status=status)
            for row in self.projections(ident):
                self.assertNotIn('timeline', row)
        ident = self.job(timeline=json.dumps(timeline(zero=True)))
        for row in self.projections(ident):
            self.assertEqual(row['timeline'], timeline(zero=True))
            self.assertIs(type(row['timeline']['duration_ms']), int)

    def test_corrupt_sensitive_and_outcome_mismatched_metadata_is_omitted(self):
        extra_stage = timeline()
        extra_stage['stages'][2]['url'] = PRIVATE
        invalid = [None, '', '{broken', PRIVATE, 'null', 'true', '[]', '{}', json.dumps(PRIVATE),
                   json.dumps(dict(timeline(), raw_error=PRIVATE)), json.dumps(extra_stage),
                   json.dumps(dict(timeline(), version=2)), json.dumps(dict(timeline(), duration_ms=True)),
                   json.dumps(timeline('failed')), json.dumps(timeline('uncertain')),
                     '[' * 1200 + '0' + ']' * 1200,
                   json.dumps(timeline()) + ' ' * 4097, b'private-token']
        for raw in invalid:
            with self.subTest(raw=raw):
                ident = self.job(timeline=raw)
                before = self.dump()
                for row in self.projections(ident):
                    self.assertNotIn('timeline', row)
                    self.assertNotIn('private-token', json.dumps(row))
                    self.assertNotIn('<script>', json.dumps(row))
                self.assertEqual(self.dump(), before)
        ident = self.job(status='failed', timeline=json.dumps(timeline()))
        self.assertTrue(all('timeline' not in row for row in self.projections(ident)))
        for status in ('pending', 'claimed', 'expired'):
            ident = self.job(status=status, timeline=json.dumps(timeline()))
            self.assertTrue(all('timeline' not in row for row in self.projections(ident)))

    def test_history_projection_is_select_only_without_expiry_or_maintenance(self):
        self.job(timeline=json.dumps(timeline()))
        pending = self.job(status='pending', claimed=None, finished=None, expires=self.ts)
        claimed = self.job(status='claimed', claimed=self.ts - backup.RESULT_SECONDS, finished=None)
        with s.connect(self.path) as db:
            before = tuple(db.iterdump())
            changes = db.total_changes
            db.execute('PRAGMA query_only=ON')
            statements = []
            db.set_trace_callback(statements.append)
            with patch.object(backup, '_expire', side_effect=AssertionError('must not expire')), \
                 patch.object(backup, 'maintain', side_effect=AssertionError('must not maintain')):
                for status in ('', 'pending', 'claimed', 'succeeded', 'failed', 'uncertain', 'expired'):
                    result = backup.listing(db, self.request | {'status': status})
                    if not status:
                        rows = {row['id']: row for row in result['rows']}
                        self.assertEqual(rows[pending]['status'], 'expired')
                        self.assertEqual(rows[claimed]['status'], 'uncertain')
                        self.assertNotIn('timeline', rows[claimed])
            db.set_trace_callback(None)
            self.assertTrue(statements)
            self.assertTrue(all(sql.lstrip().upper().startswith('SELECT ') for sql in statements))
            self.assertEqual(db.total_changes, changes)
            self.assertEqual(tuple(db.iterdump()), before)


class TimelineWorker(unittest.TestCase):
    def setUp(self):
        self.ident = '11111111-1111-4111-8111-111111111111'
        self.uuid = '22222222-2222-4222-8222-222222222222'
        self.pair = dict(url='https://controller.invalid', token='private-worker-token')
        self.job = dict(id=self.ident, target='default/test-ct', uuid=self.uuid, allow_stop=False)
        self.config = BackupConfig('/private/staging', WebDAVConfig('https://dav.invalid/backup',
                                                                   'user', 'private-password'), enabled=True)
        self.artifact = dict(object_name='ia-backup-' + 'a' * 64 + '.tar.gz', size_bytes=123, sha256='b' * 64)
        self.success = BackupResult(ok=True, snapshot='confirmed', export='confirmed', upload='confirmed',
                                    timeline=timeline(), **self.artifact)
        self.enterContext(patch.object(worker, 'read_pairing', return_value=(self.pair, 'same')))
        self.enterContext(patch.object(worker, '_authorized', return_value=True))
        self.enterContext(patch.object(worker, 'control_disabled', return_value=True))
        self.enterContext(patch.object(worker, 'load_config', return_value=self.config))
        self.enterContext(patch.object(worker, 'probe_local_incus', return_value='/verified/incus.socket'))
        self.post = self.enterContext(patch.object(worker.agent, 'post'))
        self.engine = self.enterContext(patch.object(worker, 'run_backup', return_value=self.success))
        self.stderr = io.StringIO()
        self.enterContext(redirect_stderr(self.stderr))
        self.responses({'job': self.job}, {'ok': True}, {'ok': True})

    def responses(self, *values):
        self.post.reset_mock(side_effect=True)
        self.post.side_effect = values
        self.engine.reset_mock(side_effect=True)
        self.engine.return_value = self.success
        self.stderr.seek(0)
        self.stderr.truncate(0)

    def expected_result(self, status='succeeded', error=None):
        value = dict(id=self.ident, status=status, error=error)
        if status == 'succeeded':
            value['artifact'] = self.artifact
        return value

    def assert_posts(self, payload, value=None):
        expected = [call(self.pair['url'], worker.CLAIM, self.pair['token'], {'ready': True}),
                    call(self.pair['url'], worker.RESULT, self.pair['token'], payload)]
        if value is not None:
            expected.append(call(self.pair['url'], worker.TIMELINE, self.pair['token'],
                                 dict(id=self.ident, timeline=value)))
        self.assertEqual(self.post.call_args_list, expected)
        self.engine.assert_called_once_with(replace(self.config, agent_control_disabled=True,
                                                    exclusive_maintenance=True),
                                             BackupTarget('default', 'test-ct', self.uuid),
                                             allow_stop=False, incus_socket='/verified/incus.socket')

    def assert_private_log_omitted(self):
        for private in (PRIVATE, 'private-token', 'private-worker-token', 'private-password',
                        '/private/staging', self.pair['url']):
            self.assertNotIn(private, self.stderr.getvalue())

    def test_legacy_result_without_timeline_attribute_keeps_exact_two_requests(self):
        fields = asdict(self.success)
        fields.pop('timeline')
        self.engine.return_value = SimpleNamespace(**fields)
        self.assertEqual(worker._worker_once(), 0)
        self.assert_posts(self.expected_result())
        self.assertEqual(self.stderr.getvalue(), '')

    def test_optional_none_keeps_exact_legacy_result_body(self):
        self.engine.return_value = replace(self.success, timeline=None)
        self.assertEqual(worker._worker_once(), 0)
        self.assert_posts(self.expected_result())
        self.assertEqual(set(self.post.call_args.args[3]), {'id', 'status', 'error', 'artifact'})

    def test_valid_receipt_is_sent_only_after_result_returns_successfully(self):
        events = []

        def post(url, path, token, body):
            events.append(path)
            self.assertEqual((url, token), (self.pair['url'], self.pair['token']))
            if path == worker.CLAIM:
                self.assertEqual(body, {'ready': True})
                return {'job': self.job}
            if path == worker.RESULT:
                self.assertEqual(body, self.expected_result())
                self.assertNotIn('timeline', body)
                events.append('result-confirmed')
                return {'ok': True}
            self.assertEqual(events, [worker.CLAIM, worker.RESULT, 'result-confirmed', worker.TIMELINE])
            self.assertEqual(body, dict(id=self.ident, timeline=timeline()))
            return {'ok': True}

        self.post.side_effect = post
        before = deepcopy(self.success.timeline)
        self.assertEqual(worker._worker_once(), 0)
        self.assert_posts(self.expected_result(), timeline())
        self.assertEqual(worker.TIMELINE, '/api/v1/backup/timeline')
        self.assertEqual(self.success.timeline, before)
        self.assertIsNot(self.post.call_args.args[3]['timeline'], self.success.timeline)
        self.assertEqual(self.stderr.getvalue(), '')

    def test_success_failed_uncertain_each_keep_their_original_result(self):
        cases = [(self.success, 'succeeded', None),
                 (BackupResult(error='preflight', timeline=timeline('failed')), 'failed', 'backup_failed'),
                 (BackupResult(snapshot='confirmed', export='uncertain', timeline=timeline('uncertain')),
                  'uncertain', 'needs_review')]
        for result, status, error in cases:
            with self.subTest(status=status):
                self.responses({'job': self.job}, {'ok': True}, {'ok': True})
                self.engine.return_value = result
                self.assertEqual(worker._worker_once(), 0)
                self.assert_posts(self.expected_result(status, error), timeline(status))

    def test_invalid_optional_receipt_is_omitted_without_changing_success(self):
        bad_order = timeline()
        bad_order['stages'].reverse()
        bad_stage = timeline()
        bad_stage['stages'][0]['raw_error'] = PRIVATE
        invalid = (None, True, [], {}, PRIVATE, dict(timeline(), version=2), dict(timeline(), version=True),
                   dict(timeline(), duration_ms=False), dict(timeline(), duration_ms=MAX_MS + 1),
                   dict(timeline(), token=PRIVATE), bad_stage, bad_order, timeline('failed'), timeline('uncertain'))
        for value in invalid:
            with self.subTest(value=value):
                self.responses({'job': self.job}, {'ok': True})
                self.engine.return_value = replace(self.success, timeline=value)
                self.assertEqual(worker._worker_once(), 0)
                self.assert_posts(self.expected_result())
                self.assert_private_log_omitted()

    def test_validator_runtime_error_preserves_original_success_result(self):
        with patch.object(worker, 'validate_backup_timeline', side_effect=RuntimeError(PRIVATE)) as validator:
            self.assertEqual(worker._worker_once(), 0)
        validator.assert_called_once_with(self.success.timeline, outcome='succeeded')
        self.assert_posts(self.expected_result())
        self.assertEqual(self.post.call_args.args[3], dict(id=self.ident, status='succeeded', error=None,
                                                          artifact=self.artifact))
        self.assert_private_log_omitted()

    def test_optional_validation_interrupt_preserves_original_success_result(self):
        with patch.object(worker, 'validate_backup_timeline', side_effect=KeyboardInterrupt):
            self.assertEqual(worker._worker_once(), 0)
        self.assert_posts(self.expected_result())
        self.assertEqual(self.stderr.getvalue(), '')

    def test_unsupported_backend_and_timeline_packet_loss_are_best_effort_once(self):
        errors = [HTTPError('https://private.invalid', code, PRIVATE, {}, None) for code in (404, 405, 501)]
        errors += [OSError(PRIVATE), TimeoutError(PRIVATE), RuntimeError(PRIVATE), KeyboardInterrupt()]
        for error in errors:
            with self.subTest(error=type(error).__name__, code=getattr(error, 'code', None)):
                self.responses({'job': self.job}, {'ok': True}, error)
                self.assertEqual(worker._worker_once(), 0)
                self.assert_posts(self.expected_result(), timeline())
                self.assertEqual(self.stderr.getvalue(), 'remote_backup_timeline_unconfirmed\n')
                self.assert_private_log_omitted()

    def test_result_response_loss_never_posts_timeline_or_retries_backup(self):
        for error in (OSError(PRIVATE), TimeoutError(PRIVATE), HTTPError('https://private.invalid', 503, PRIVATE, {}, None)):
            with self.subTest(error=type(error).__name__):
                self.responses({'job': self.job}, error)
                self.assertEqual(worker._worker_once(), 1)
                self.assert_posts(self.expected_result())
                self.assertEqual(self.stderr.getvalue(), 'remote_backup_result_unconfirmed\n')
                self.assert_private_log_omitted()

    def test_malformed_result_ack_never_posts_timeline_or_retries(self):
        for acknowledgment in (None, True, [], {}, {'ok': False}, {'ok': 1}, {'ok': 'true'},
                               {'ok': True, 'extra': PRIVATE}, {'error': PRIVATE}):
            with self.subTest(acknowledgment=acknowledgment):
                self.responses({'job': self.job}, acknowledgment)
                self.assertEqual(worker._worker_once(), 1)
                self.assert_posts(self.expected_result())
                self.assertEqual(self.stderr.getvalue(), 'remote_backup_result_unconfirmed\n')
                self.assert_private_log_omitted()

    def test_malformed_timeline_ack_does_not_change_result_or_retry(self):
        for acknowledgment in (None, True, [], {}, {'ok': False}, {'ok': 1}, {'ok': 'true'},
                               {'ok': True, 'extra': PRIVATE}, {'error': PRIVATE}):
            with self.subTest(acknowledgment=acknowledgment):
                self.responses({'job': self.job}, {'ok': True}, acknowledgment)
                self.assertEqual(worker._worker_once(), 0)
                self.assert_posts(self.expected_result(), timeline())
                self.assertEqual(self.stderr.getvalue(), 'remote_backup_timeline_unconfirmed\n')
                self.assert_private_log_omitted()

    def test_engine_exception_posts_uncertain_result_without_timeline(self):
        self.responses({'job': self.job}, {'ok': True})
        self.engine.side_effect = RuntimeError(PRIVATE)
        self.assertEqual(worker._worker_once(), 0)
        self.assert_posts(self.expected_result('uncertain', 'needs_review'))
        self.assert_private_log_omitted()

    def test_no_job_or_lost_claim_never_runs_backup_or_posts_metadata(self):
        for response, code, log in (({'job': None}, 0, ''),
                                     (OSError(PRIVATE), 1, 'remote_backup_claim_unconfirmed\n')):
            with self.subTest(response=response):
                self.responses(response)
                self.assertEqual(worker._worker_once(), code)
                self.post.assert_called_once_with(self.pair['url'], worker.CLAIM, self.pair['token'], {'ready': True})
                self.engine.assert_not_called()
                self.assertEqual(self.stderr.getvalue(), log)
                self.assert_private_log_omitted()


class TimelineMigration(unittest.TestCase):
    def setUp(self):
        folder = TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.path = Path(folder.name) / 'migration.sqlite3'

    def test_fresh_schema_declares_nullable_text_column(self):
        initialize(self.path, s.SCHEMA + backup.SCHEMA)
        with s.connect(self.path) as db:
            column, = [row for row in db.execute('PRAGMA table_info(remote_backup_jobs)') if row['name'] == 'timeline']
            self.assertEqual(column['type'], 'TEXT')
            self.assertEqual(column['notnull'], 0)
            self.assertIsNone(column['dflt_value'])

    def test_store_init_upgrades_legacy_schema_preserving_rows_and_is_repeatable(self):
        legacy_schema = backup.SCHEMA.replace(',timeline TEXT', '')
        self.assertNotEqual(legacy_schema, backup.SCHEMA)
        initialize(self.path, s.SCHEMA + legacy_schema)
        ident = str(uuid4())
        with s.connect(self.path, True) as db:
            self.assertNotIn('timeline', {row['name'] for row in db.execute('PRAGMA table_info(remote_backup_jobs)')})
            db.execute('INSERT INTO remote_backup_jobs(id,node,target,uuid,allow_stop,status,created,expires,claimed,finished) '
                       'VALUES(?,?,?,?,?,?,?,?,?,?)',
                       (ident, 1, 'p/ct', str(uuid4()), 0, 'succeeded', 100, 400, 101, 102))
            before = dict(db.execute('SELECT * FROM remote_backup_jobs').fetchone())
        s.init(self.path)
        with s.connect(self.path, True) as db:
            migrated = dict(db.execute('SELECT * FROM remote_backup_jobs').fetchone())
            self.assertEqual(migrated, dict(before, timeline=None))
            self.assertNotIn('timeline', backup._summary(migrated, 103))
            db.execute('UPDATE remote_backup_jobs SET timeline=? WHERE id=?', (json.dumps(timeline()), ident))
        s.init(self.path)
        s.init(self.path)
        with s.connect(self.path) as db:
            columns = [row['name'] for row in db.execute('PRAGMA table_info(remote_backup_jobs)')]
            self.assertEqual(columns.count('timeline'), 1)
            migrated = dict(db.execute('SELECT * FROM remote_backup_jobs').fetchone())
            self.assertEqual({key: value for key, value in migrated.items() if key != 'timeline'}, before)
            self.assertEqual(backup._summary(migrated, 103)['timeline'], timeline())


if __name__ == '__main__':
    unittest.main()
