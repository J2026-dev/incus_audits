"""Tests for the business-backup command boundary (no real tenant operation)."""
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
from uuid import uuid4

from audit import control, notify, remote_backup as backup, store as s


class RemoteBackups(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.path = Path(folder.name) / 'audit.db'
        self.ts = 1000000
        clock = patch('audit.store.now', side_effect=lambda: self.ts)
        clock.start()
        self.addCleanup(clock.stop)
        s.init(self.path)
        with s.connect(self.path, True) as db:
            self.token = s.enroll(db, s.issue(db, 'node'))
            self.other = s.enroll(db, s.issue(db, 'other'))
        self.instance = dict(project='p', name='ct', status='Stopped', uuid=str(uuid4()), ban=False)
        self.data = dict(id=1, target='p/ct', confirm='p/ct', uuid=self.instance['uuid'], allow_stop=False)
        self.artifact = dict(object_name='ia-backup-' + 'a' * 64 + '.tar.gz', size_bytes=123, sha256='b' * 64)
        self.report(self.instance)

    def update(self, call, *args, **kwargs):
        with s.connect(self.path, True) as db:
            return call(db, *args, **kwargs)

    def report(self, *instances):
        self.ts += 1
        return self.update(s.report, self.token, dict(sampled=self.ts, instances=list(instances),
                                                      version='test', arch='test'), response=True)

    def claim(self, ready=True, token=None):
        return self.update(backup.claim, token or self.token, {'ready': ready})['job']

    def enqueue(self, **changes):
        return self.update(backup.enqueue, self.data | changes)

    def result(self, job, *, token=None, **changes):
        return self.update(backup.result, token or self.token, dict(id=job['id'], status='succeeded',
                                                                    error=None, artifact=self.artifact) | changes)

    def node(self):
        with s.connect(self.path) as db:
            return next(n for n in s.dashboard(db)['nodes'] if n['id'] == 1)

    def notices(self):
        with s.connect(self.path) as db:
            return s.records(db, 'SELECT * FROM outbox ORDER BY id')

    def test_telegram_terminal_receipts_opt_in_exactly_once_and_private(self):
        self.claim()
        self.enqueue()
        self.result(self.claim())
        self.assertEqual(self.notices(), [])  # opt-in, no history replay
        self.update(s.put, notify.BACKUP_ENABLED, 1)
        for status, error in (('succeeded', None), ('failed', 'backup_failed'), ('uncertain', 'needs_review')):
            self.enqueue()
            job = self.claim()
            payload = dict(id=job['id'], status=status, error=error)
            if status == 'succeeded':
                payload['artifact'] = self.artifact
            with self.assertRaises(s.Denied):
                self.update(backup.result, self.other, payload)
            for _ in range(2):
                self.assertEqual(self.update(backup.result, self.token, payload), {'ok': True})
        rows = self.notices()
        self.assertEqual([row['kind'] for row in rows], ['tg_backup:succeeded', 'tg_backup:failed', 'tg_backup:uncertain'])
        text, sent = notify.batch(rows, {'TG_TOKEN': 'synthetic-token'}, 'plain')
        self.assertEqual(sent, rows)
        for value in ('备份成功', '不代表已验证可恢复', '备份失败', '备份结果未确认', 'p/ct'):
            self.assertIn(value, text)
        for value in (job['id'], self.instance['uuid'], self.artifact['object_name'], self.artifact['sha256']):
            self.assertNotIn(value, text)

    def test_telegram_expiry_preflight_and_missing_result_are_distinct_and_once(self):
        self.update(s.put, notify.BACKUP_ENABLED, 1)
        self.claim()
        self.enqueue()
        self.ts += backup.START_SECONDS
        self.update(backup.maintain, self.ts)
        self.report(self.instance)
        self.claim()
        self.enqueue()
        self.report(self.instance | {'status': 'Running'})
        self.assertIsNone(self.claim())  # claim-side preflight rejected before work
        self.report(self.instance)
        self.enqueue()
        job = self.claim()
        self.ts += backup.RESULT_SECONDS
        self.update(backup.maintain, self.ts)
        self.update(backup.maintain, self.ts)
        with self.assertRaises(ValueError):
            self.result(job)
        rows = self.notices()
        self.assertEqual([row['kind'] for row in rows], ['tg_backup:expired', 'tg_backup:failed', 'tg_backup:uncertain'])
        self.assertIn('任务过期，未被领取', notify.alert(rows[0]))
        self.assertIn('未通过备份前置检查', notify.alert(rows[1]))
        self.assertIn('备份结果未确认', notify.alert(rows[2]))

    def test_bound_one_shot_claim_and_idempotent_result(self):
        with self.assertRaises(ValueError):
            self.enqueue()
        self.assertIsNone(self.claim())
        self.assertTrue(self.node()['remote_backup_ready'])
        pending = self.enqueue()
        self.assertTrue(self.node()['remote_backup_busy'])
        self.assertEqual(self.node()['instances'][0]['remote_backup'], pending)
        self.assertIsNone(self.claim(token=self.other))
        with self.assertRaises(ValueError):
            self.result(pending)
        with ThreadPoolExecutor(max_workers=2) as pool:
            claims = list(pool.map(lambda _: self.claim(), range(2)))
        job, = filter(None, claims)
        self.assertEqual(job, dict(id=pending['id'], target='p/ct', uuid=self.instance['uuid'], allow_stop=False))
        with self.assertRaises(s.Denied):
            self.result(job, token=self.other)
        with self.assertRaises(ValueError):
            self.result(job, artifact=self.artifact | {'url': 'https://example.invalid'})
        with self.assertRaises(ValueError):
            self.result(job, artifact=self.artifact | {'object_name': '../secret.tar.gz'})
        for _ in range(2):
            self.assertEqual(self.result(job), {'ok': True})
        with self.assertRaises(ValueError):
            self.result(job, artifact=self.artifact | {'size_bytes': 124})
        self.assertFalse(self.node()['remote_backup_busy'])
        self.assertEqual(self.node()['instances'][0]['remote_backup']['artifact'], self.artifact)
        second = self.enqueue()  # same second still shows newest
        self.assertEqual(self.node()['instances'][0]['remote_backup'], second)

    def test_stale_or_revoked_worker_and_expired_request(self):
        self.claim()
        self.ts += backup.READY_SECONDS
        self.report(self.instance)
        with self.assertRaises(ValueError):
            self.enqueue()
        self.claim()
        self.enqueue()
        self.assertIsNone(self.claim(ready=False))
        self.assertFalse(self.node()['remote_backup_ready'])
        self.ts += backup.START_SECONDS
        self.report(self.instance)
        self.assertIsNone(self.claim())
        self.assertEqual(self.node()['instances'][0]['remote_backup']['status'], 'expired')

    def test_claim_rechecks_target_and_stop_permission(self):
        self.claim()
        for changes in ({'allow_stop': 1}, {'confirm': 'ct'}, {'target': '../ct'}, {'uuid': str(uuid4())},
                        {'webdav': 'https://example.invalid'}):
            with self.subTest(changes=changes), self.assertRaises(ValueError):
                self.enqueue(**changes)
        self.enqueue()
        self.report(self.instance | {'status': 'Running'})
        self.assertIsNone(self.claim())
        self.assertEqual(self.node()['instances'][0]['remote_backup']['error'], 'preflight')
        with self.assertRaises(ValueError):
            self.enqueue()
        self.enqueue(allow_stop=True)
        self.report(self.instance | {'uuid': str(uuid4())})
        self.assertIsNone(self.claim())
        self.assertNotIn('remote_backup', self.node()['instances'][0])
        self.report(self.instance | {'status': 'Running'})
        self.enqueue(allow_stop=True)
        self.assertIs(self.claim()['allow_stop'], True)

    def test_lost_claim_is_never_reissued_and_late_success_not_assumed(self):
        self.claim()
        pending = self.enqueue()
        self.claim()  # response lost
        self.assertIsNone(self.claim())
        for call in (s.rebind, s.update_node):
            with self.assertRaises(ValueError):
                self.update(call, dict(id=1, confirm='node'))
        self.ts += backup.RESULT_SECONDS
        self.report(self.instance)
        self.assertIsNone(self.claim())
        with self.assertRaises(ValueError):
            self.result(pending)
        self.assertEqual(self.node()['instances'][0]['remote_backup']['status'], 'uncertain')
        code = self.update(s.rebind, dict(id=1, confirm='node'))
        self.assertIsNone(self.claim())
        new = self.update(s.enroll, code)
        with self.assertRaises(s.Denied):
            self.claim()
        self.assertIsNone(self.claim(token=new))

    def test_manual_claim_resamples_its_five_minute_deadline(self):
        self.claim()
        job = self.enqueue()
        deadline = job['created'] + backup.START_SECONDS
        self.ts = deadline - 2
        self.report(self.instance)
        snapshot = backup._snapshot

        def at_deadline(*args):
            self.ts = deadline
            return snapshot(*args)

        with patch.object(backup, '_snapshot', side_effect=at_deadline):
            self.assertIsNone(self.claim())
        self.assertEqual(self.node()['instances'][0]['remote_backup'],
                         job | dict(status='expired', finished=deadline, error='not_claimed'))

    def test_timeout_projection_and_persistence_use_the_same_claim_deadline(self):
        self.update(s.put, notify.BACKUP_ENABLED, 1)
        self.claim()
        self.enqueue()
        job = self.claim()
        deadline = self.ts + backup.RESULT_SECONDS
        query = dict(node=1, target=None, uuid=None, status='', hours=168, before=None, limit=1)

        def history():
            with s.connect(self.path) as db:
                return backup.listing(db, query)['rows'][0]

        self.ts = deadline - 1
        self.assertEqual(history()['status'], 'claimed')
        self.ts = deadline
        projected = history()
        self.assertEqual((projected['status'], projected['finished']), ('uncertain', deadline))
        with self.assertRaises(ValueError):
            self.result(job)
        self.ts = deadline + 45
        self.update(backup.maintain, self.ts)
        self.update(backup.maintain, self.ts)
        self.assertEqual(history(), projected)
        with self.assertRaises(ValueError):
            self.result(job)
        row, = self.notices()
        self.assertEqual((row['kind'], row['ts']), ('tg_backup:uncertain', deadline))

    def test_result_during_rollback_has_nonnegative_duration_and_stable_replay(self):
        self.update(s.put, notify.BACKUP_ENABLED, 1)
        self.claim()
        self.enqueue()
        job = self.claim()
        claimed = self.ts
        self.ts -= 10
        self.assertEqual(self.result(job), {'ok': True})
        self.ts = claimed + 5
        self.assertEqual(self.result(job), {'ok': True})
        self.assertEqual(self.node()['instances'][0]['remote_backup']['finished'], claimed)
        row, = self.notices()
        self.assertEqual((row['kind'], row['ts']), ('tg_backup:succeeded', claimed))

    def test_control_and_backup_refuse_concurrent_work(self):
        self.claim()
        self.enqueue()
        control_request = {k: self.data[k] for k in ('id', 'target', 'uuid', 'confirm')} | {'action': 'ban'}
        capable = self.instance | {'ban_capable': True}
        self.report(capable)
        with self.assertRaisesRegex(ValueError, '业务备份'):
            self.update(control.enqueue, control_request)
        self.assertIsNone(self.claim())  # revalidation aborts pending backup
        control_task = self.update(control.enqueue, control_request)
        self.assertEqual(self.report(capable)['command']['id'], control_task['id'])
        self.report(self.instance)
        with self.assertRaises(ValueError):
            self.enqueue()


if __name__ == '__main__':
    unittest.main()
