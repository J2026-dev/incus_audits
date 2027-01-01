"""Controller restore contracts; no actual Incus or external WebDAV."""
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
from uuid import uuid4

from audit import remote_backup as backup, remote_restore as restore, operations, store as s


class RestoreQueue(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.path = Path(temp.name) / 'test.db'
        self.ts = 2_000_000_000
        clock = patch('audit.store.now', side_effect=lambda: self.ts)
        clock.start()
        self.addCleanup(clock.stop)
        s.init(self.path)
        self.token = self.write(lambda db: s.enroll(db, s.issue(db, 'node')))
        self.other = self.write(lambda db: s.enroll(db, s.issue(db, 'other')))
        self.uuid = str(uuid4())
        self.report()
        self.write(backup.claim, self.token, {'ready': True})
        self.source = self.write(backup.enqueue, dict(id=1, target='p/ct', uuid=self.uuid, confirm='p/ct', allow_stop=False))['id']
        self.write(backup.claim, self.token, {'ready': True})
        self.artifact = dict(object_name='ia-backup-' + 'a' * 64 + '.tar.gz', size_bytes=100, sha256='b' * 64)
        self.write(backup.result, self.token, dict(id=self.source, status='succeeded', error=None, artifact=self.artifact))

    def write(self, func, *args):
        with s.connect(self.path, True) as db:
            return func(db, *args)

    def report(self, extra=None):
        self.ts += 1
        rows = [dict(project='p', name='ct', uuid=self.uuid, status='Stopped', ban=False)]
        if extra:
            rows.append(extra)
        return self.write(s.report, self.token, dict(sampled=self.ts, version='test', arch='test', instances=rows))

    def ready(self, **changes):
        return self.write(restore.claim, self.token, dict(ready=True, project='recovery', pool='safe') | changes)

    def enqueue(self, **changes):
        return self.write(restore.enqueue, dict(id=1, source_job=self.source, new_name='copy', confirm='recovery/copy') | changes)

    def history(self, **changes):
        with s.connect(self.path) as db:
            return restore.listing(db, dict(node=None, before=None, limit=25) | changes)

    def review(self, token=None):
        return self.write(restore.reconcile, token or self.token, {'confirm': 'RECONCILE RESTORE'})

    def rows(self):
        with s.connect(self.path) as db:
            return {row['id']: dict(row) for row in db.execute('SELECT * FROM remote_restore_jobs')}

    def seed_job(self, status, *, node=1, finished=None, reviewed=None):
        """Synthetic queue states only; never submit an Incus operation."""
        ident = str(uuid4())
        claimed = self.ts - 10 if status in ('claimed', 'uncertain', 'succeeded') else None
        error = {'uncertain': 'needs_review', 'failed': 'preflight', 'expired': 'not_claimed'}.get(status)
        uuid = str(uuid4()) if status == 'succeeded' else None
        self.write(lambda db: db.execute(
            'INSERT INTO remote_restore_jobs(id,node,source_job,source_uuid,artifact,target,pool,status,'
            'created,expires,claimed,finished,error,uuid,reviewed) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)',
            (ident, node, self.source, self.uuid, json.dumps(self.artifact), 'recovery/copy-' + ident,
             'safe', status, self.ts - 20, self.ts + backup.START_SECONDS, claimed, finished, error, uuid, reviewed)))
        return ident

    def test_independent_ready_and_exact_confirmation(self):
        with self.assertRaises(ValueError):
            self.enqueue()
        self.ready()
        for delta in ({'confirm': 'copy'}, {'new_name': '../copy'}, {'id': 2}, {'url': 'https://example.invalid'}):
            with self.subTest(delta=delta), self.assertRaises(ValueError):
                self.enqueue(**delta)
        job = self.enqueue()
        self.assertEqual(job['target'], 'recovery/copy')
        with self.assertRaises(ValueError):
            self.enqueue(new_name='another', confirm='recovery/another')
        with s.connect(self.path) as db:
            self.assertTrue(backup.busy(db, 1, self.ts))
        claim = self.ready()['job']
        self.assertEqual(claim, dict(id=job['id'], source_job=self.source, source_uuid=self.uuid,
                                     artifact=self.artifact, target='recovery/copy'))
        self.assertIsNone(self.ready()['job'])  # lost claim never replayed
        for func in (s.rebind, s.update_node):
            with self.assertRaises(ValueError):
                self.write(func, dict(id=1, confirm='node'))

    def test_node_and_new_identity_result_binding(self):
        self.ready()
        job = self.enqueue()
        self.ready()
        data = dict(id=job['id'], status='succeeded', error=None, uuid=str(uuid4()))
        with self.assertRaises(s.Denied):
            self.write(restore.result, self.other, data)
        for delta in ({'uuid': self.uuid}, {'uuid': None}, {'error': 'private detail'}, {'start': True}):
            with self.subTest(delta=delta), self.assertRaises(ValueError):
                self.write(restore.result, self.token, data | delta)
        for _ in range(2):
            self.assertEqual(self.write(restore.result, self.token, data), {'ok': True})
        with self.assertRaises(ValueError):
            self.write(restore.result, self.token, data | {'uuid': str(uuid4())})
        row, = self.history()['rows']
        self.assertEqual(row['uuid'], data['uuid'])
        self.assertNotIn('artifact', row)
        self.assertNotIn('hash', row)

    def test_success_consumes_readiness_but_replay_keeps_a_new_poll(self):
        self.ready()
        job = self.enqueue()
        self.assertEqual(self.ready()['job']['id'], job['id'])
        data = dict(id=job['id'], status='succeeded', error=None, uuid=str(uuid4()))
        self.write(restore.claim, self.other, dict(ready=True, project='other-project', pool='safe'))

        def workers():
            with s.connect(self.path) as db:
                return {row['node']: row['seen'] for row in db.execute('SELECT node,seen FROM remote_restore_workers')}

        before = workers()
        self.assertEqual(self.write(restore.result, self.token, data), {'ok': True})
        self.assertEqual(workers(), {2: before[2]})
        with s.connect(self.path) as db:
            self.assertEqual(restore.options(db, {'id': 1}), dict(ready=False, project=None, pool=None, busy=False))
        with self.assertRaises(ValueError):
            self.enqueue(new_name='another', confirm='recovery/another')
        self.ts += 1
        self.assertIsNone(self.ready()['job'])
        self.assertEqual(self.write(restore.result, self.token, data), {'ok': True})
        self.assertEqual(workers(), {1: self.ts, 2: before[2]})
        self.assertEqual(self.enqueue(new_name='another', confirm='recovery/another')['status'], 'pending')

    def test_failed_result_does_not_consume_readiness(self):
        self.ready()
        job = self.enqueue()
        self.ready()
        data = dict(id=job['id'], status='failed', error='preflight', uuid=None)
        self.assertEqual(self.write(restore.result, self.token, data), {'ok': True})
        self.assertEqual(self.enqueue(new_name='another', confirm='recovery/another')['status'], 'pending')

    def test_result_during_rollback_cannot_finish_before_claim(self):
        self.ready()
        job = self.enqueue()
        self.ready()
        claimed = self.ts
        self.ts -= 1
        data = dict(id=job['id'], status='succeeded', error=None, uuid=str(uuid4()))
        self.assertEqual(self.write(restore.result, self.token, data), {'ok': True})
        self.ts = claimed + 5
        self.assertEqual(self.write(restore.result, self.token, data), {'ok': True})
        row = self.rows()[job['id']]
        self.assertEqual((row['finished'], row['claimed']), (claimed, claimed))

    def test_timeout_deadline_survives_delayed_maintenance_and_local_review(self):
        job = self.seed_job('claimed')
        maintained_first = self.seed_job('claimed', node=2)
        deadline = self.rows()[job]['claimed'] + backup.RESULT_SECONDS
        self.ts = deadline - 1
        self.assertEqual(self.history(node=1)['rows'][0]['status'], 'claimed')
        self.ts = deadline
        projected = self.history(node=1)['rows'][0]
        self.assertEqual((projected['status'], projected['finished']), ('uncertain', deadline))
        data = dict(id=job, status='succeeded', error=None, uuid=str(uuid4()))
        with self.assertRaises(ValueError):
            self.write(restore.result, self.token, data)
        # Review one overdue claim before maintenance and one after it.
        self.ts += 45
        self.review()
        self.assertEqual(self.rows()[job]['finished'], deadline)
        self.write(restore.maintain, self.ts)
        self.assertEqual(self.rows()[maintained_first]['finished'], deadline)
        self.review(self.other)
        self.assertEqual(self.rows()[maintained_first]['finished'], deadline)
        self.assertEqual(self.rows()[job]['finished'], projected['finished'])
        with self.assertRaises(ValueError):
            self.write(restore.result, self.token, data)

    def test_retained_source_and_project_change_preflight(self):
        self.ready()
        with self.assertRaises(ValueError):
            self.enqueue(source_job=str(uuid4()))
        job = self.enqueue()
        self.assertIsNone(self.ready(project='other')['job'])
        self.assertEqual(self.history()['rows'][0]['error'], 'preflight')
        with self.assertRaises(ValueError):
            self.enqueue()  # same name remains reserved for reconciliation
        self.ready(project='recovery')
        self.write(lambda db: db.execute('UPDATE remote_backup_jobs SET finished=? WHERE id=?',
                                        (self.ts - backup.HISTORY_SECONDS - 1, self.source)))
        with self.assertRaises(ValueError):
            self.enqueue(new_name='fresh', confirm='recovery/fresh')

    def test_expiry_read_only_pagination_and_stale_worker(self):
        self.ready()
        job = self.enqueue()
        self.ts += backup.START_SECONDS
        row, = self.history()['rows']
        self.assertEqual(row['status'], 'expired')
        with s.connect(self.path) as db:
            self.assertEqual(db.execute('SELECT status FROM remote_restore_jobs').fetchone()[0], 'pending')
            self.assertFalse(restore.options(db, {'id': 1})['ready'])
        self.assertEqual(self.history(before=row['seq'])['rows'], [])
        self.report()
        self.assertIsNone(self.ready()['job'])
        job2 = self.enqueue(new_name='next', confirm='recovery/next')
        self.ready()
        self.ts += backup.RESULT_SECONDS
        self.assertEqual(self.history()['rows'][0]['status'], 'uncertain')
        with self.assertRaises(ValueError):
            self.write(restore.result, self.token, dict(id=job2['id'], status='succeeded', error=None, uuid=str(uuid4())))

    def test_claim_expiring_during_artifact_validation_is_not_delivered(self):
        self.ready()
        job = self.enqueue()
        deadline = job['created'] + backup.START_SECONDS
        self.ts = deadline - 2
        self.report()  # Fresh inventory; start the claim one second before expiry.
        validate = backup._artifact

        def at_deadline(value):
            self.ts = deadline
            return validate(value)

        with patch.object(backup, '_artifact', side_effect=at_deadline) as validation:
            self.assertIsNone(self.ready()['job'])
        validation.assert_called_once_with(self.artifact)
        row = self.rows()[job['id']]
        self.assertEqual((row['status'], row['claimed'], row['finished'], row['error']),
                         ('expired', None, deadline, 'not_claimed'))

    def test_claim_rollback_during_artifact_validation_leaves_job_for_next_poll(self):
        self.ready()
        job = self.enqueue()
        self.ts += 5
        validate = backup._artifact

        def rollback(value):
            self.ts -= 1  # Inside the TTL, but before this claim started.
            return validate(value)

        with patch.object(backup, '_artifact', side_effect=rollback):
            self.assertIsNone(self.ready()['job'])
        row = self.rows()[job['id']]
        self.assertEqual((row['status'], row['claimed']), ('pending', None))

        def forward(value):
            self.ts += 1
            return validate(value)

        with patch.object(backup, '_artifact', side_effect=forward):
            self.assertEqual(self.ready()['job']['id'], job['id'])
        self.assertEqual(self.rows()[job['id']]['claimed'], self.ts)

    def test_target_race_and_backup_exclusion(self):
        self.ready()
        self.enqueue()
        with self.assertRaises(ValueError):
            self.write(backup.enqueue, dict(id=1, target='p/ct', uuid=self.uuid, confirm='p/ct', allow_stop=False))
        self.report(dict(project='recovery', name='copy', uuid=str(uuid4()), status='Stopped', ban=False))
        self.assertIsNone(self.ready()['job'])
        self.assertEqual(self.history()['rows'][0]['status'], 'failed')

    def test_operations_preserve_result_without_payload(self):
        self.ready()
        job = self.enqueue()
        self.write(lambda db: operations.record(db, self.ts, 'owner', 'restore/request', node=1,
                                                target='recovery/copy', job=job['id'], outcome='queued'))
        self.ready()
        self.write(restore.result, self.token, dict(id=job['id'], status='uncertain', error='needs_review', uuid=None))
        self.write(operations.preserve_result, self.ts, 'restore/request', job['id'])
        with self.assertRaises(ValueError):
            self.write(s.rebind, dict(id=1, confirm='node'))
        self.review()
        self.write(s.rebind, dict(id=1, confirm='node'))
        with s.connect(self.path) as db:
            row, = operations.listing(db, self.ts)['operations']
            self.assertEqual(row['status'], 'uncertain')
            self.assertNotIn('sha256', json.dumps(row))
            self.assertEqual(restore.listing(db, dict(node=1, before=None, limit=25))['rows'], [])

    def test_uncertain_result_blocks_backup_restore_and_node_changes(self):
        self.ready()
        job = self.enqueue()
        self.assertIsNone(job['reviewed'])
        self.ready()
        data = dict(id=job['id'], status='uncertain', error='needs_review', uuid=None)
        for _ in range(2):
            self.assertEqual(self.write(restore.result, self.token, data), {'ok': True})
        with s.connect(self.path) as db:
            self.assertTrue(restore.busy(db, 1, self.ts))
            self.assertTrue(backup.busy(db, 1, self.ts))
            self.assertTrue(restore.options(db, {'id': 1})['busy'])
        self.assertIsNone(self.ready()['job'])
        with self.assertRaises(ValueError):
            self.enqueue(new_name='next', confirm='recovery/next')
        with self.assertRaises(ValueError):
            self.write(backup.enqueue, dict(id=1, target='p/ct', uuid=self.uuid, confirm='p/ct', allow_stop=False))
        with self.assertRaises(ValueError):
            self.write(restore.require_no_claim, 1)
        for func in (s.rebind, s.update_node):
            with self.assertRaises(ValueError):
                self.write(func, dict(id=1, confirm='node'))
        row, = self.history()['rows']
        self.assertEqual(row['status'], 'uncertain')
        self.assertIsNone(row['reviewed'])

    def test_overdue_claim_is_busy_even_before_expiry_is_persisted(self):
        self.ready()
        job = self.enqueue()
        self.ready()
        self.ts += backup.RESULT_SECONDS
        self.assertEqual(self.rows()[job['id']]['status'], 'claimed')
        with s.connect(self.path) as db:
            self.assertTrue(restore.busy(db, 1, self.ts))
        row, = self.history()['rows']
        self.assertEqual(row['status'], 'uncertain')
        self.assertIsNone(row['reviewed'])
        self.write(restore.maintain, self.ts)
        self.assertEqual(self.rows()[job['id']]['status'], 'uncertain')
        with s.connect(self.path) as db:
            self.assertTrue(backup.busy(db, 1, self.ts))
        with self.assertRaises(ValueError):
            self.write(restore.require_no_claim, 1)

    def test_uncertainty_blocks_claim_of_existing_pending_jobs(self):
        self.seed_job('uncertain', finished=self.ts)
        pending = self.seed_job('pending')
        backup_id = str(uuid4())
        self.write(lambda db: db.execute(
            'INSERT INTO remote_backup_jobs(id,node,target,uuid,allow_stop,status,created,expires) '
            'VALUES(?,?,?,?,?,?,?,?)',
            (backup_id, 1, 'p/ct', self.uuid, 0, 'pending', self.ts, self.ts + backup.START_SECONDS)))
        self.assertIsNone(self.ready()['job'])
        self.assertIsNone(self.write(backup.claim, self.token, {'ready': True})['job'])
        self.assertEqual(self.rows()[pending]['status'], 'pending')
        with s.connect(self.path) as db:
            row = db.execute('SELECT status,claimed FROM remote_backup_jobs WHERE id=?', (backup_id,)).fetchone()
            self.assertEqual((row['status'], row['claimed']), ('pending', None))

    def test_offline_claim_review_is_not_success_and_is_idempotent(self):
        self.ready()
        job = self.enqueue()
        self.ready()
        claimed = self.rows()[job['id']]['claimed']
        self.ts += backup.READY_SECONDS + 1000
        reviewed_at = self.ts
        self.assertEqual(self.review(), {'ok': True})
        row = self.rows()[job['id']]
        self.assertEqual((row['status'], row['error'], row['finished'], row['reviewed']),
                         ('uncertain', 'needs_review', reviewed_at, reviewed_at))
        self.assertEqual(row['claimed'], claimed)
        self.assertIsNone(row['uuid'])
        with s.connect(self.path) as db:
            self.assertFalse(restore.busy(db, 1, self.ts))
            self.assertFalse(backup.busy(db, 1, self.ts))
        self.write(restore.require_no_claim, 1)
        self.ts += 100
        self.assertEqual(self.review(), {'ok': True})
        self.assertEqual(self.rows()[job['id']], row)
        self.assertEqual(self.history()['rows'][0]['reviewed'], reviewed_at)
        self.write(s.rebind, dict(id=1, confirm='node'))

    def test_review_cancels_all_pending_and_preserves_other_terminal_states(self):
        pending = self.seed_job('pending')
        expired_pending = self.seed_job('pending')
        self.write(lambda db: db.execute('UPDATE remote_restore_jobs SET expires=? WHERE id=?',
                                        (self.ts - 1, expired_pending)))
        claimed = self.seed_job('claimed')
        uncertain = self.seed_job('uncertain', finished=self.ts - 5)
        reviewed = self.seed_job('uncertain', finished=self.ts - 6, reviewed=self.ts - 4)
        terminal = [self.seed_job(status, finished=self.ts - 3) for status in ('succeeded', 'failed', 'expired')]
        foreign = self.seed_job('claimed', node=2)
        before = self.rows()
        self.assertEqual(self.review(), {'ok': True})
        after = self.rows()
        for ident in (pending, expired_pending):
            row = after[ident]
            self.assertEqual((row['status'], row['error'], row['finished']), ('failed', 'preflight', self.ts))
            self.assertIsNone(row['claimed'])
            self.assertIsNone(row['reviewed'])
        self.assertEqual(after[claimed]['finished'], self.ts)
        self.assertEqual(after[uncertain]['finished'], self.ts - 5)
        for ident in (claimed, uncertain):
            self.assertEqual((after[ident]['status'], after[ident]['error'], after[ident]['reviewed']),
                             ('uncertain', 'needs_review', self.ts))
        for ident in (*terminal, reviewed, foreign):
            self.assertEqual(after[ident], before[ident])
        self.ts += 1
        self.assertEqual(self.review(), {'ok': True})
        self.assertEqual(self.rows(), after)
        self.report()
        self.assertIsNone(self.ready()['job'])  # Neither cancelled pending task is redelivered.

    def test_review_is_current_token_scoped_and_requires_exact_confirmation(self):
        first = self.seed_job('claimed')
        second = self.seed_job('claimed', node=2)
        before = self.rows()
        for data in (None, [], {}, {'confirm': None}, {'confirm': True},
                     {'confirm': 'RECONCILE RESTORE '}, {'confirm': 'reconcile restore'},
                     {'confirm': 'RECONCILE RESTORE', 'node': 1},
                     {'confirm': 'RECONCILE RESTORE', 'status': 'succeeded'}):
            with self.subTest(data=data), self.assertRaises(ValueError):
                self.write(restore.reconcile, self.token, data)
            self.assertEqual(self.rows(), before)
        with self.assertRaises(s.Denied):
            self.review('not-a-current-pairing-token')
        self.assertEqual(self.rows(), before)
        self.assertEqual(self.review(self.other), {'ok': True})
        after = self.rows()
        self.assertEqual(after[first], before[first])
        self.assertEqual((after[second]['status'], after[second]['reviewed']), ('uncertain', self.ts))
        with s.connect(self.path) as db:
            self.assertTrue(restore.busy(db, 1, self.ts))
            self.assertFalse(restore.busy(db, 2, self.ts))

    def test_review_rejects_rebind_pending_without_mutating_tasks(self):
        self.seed_job('claimed')
        self.seed_job('pending')
        self.write(s.pairing_code, 'node')  # Existing pairing issued before this interlock upgrade.
        before = self.rows()
        with self.assertRaises(ValueError):
            self.review()
        self.assertEqual(self.rows(), before)
        self.ts += 600  # Expired pairing requests do not permanently prevent local reconciliation.
        self.assertEqual(self.review(), {'ok': True})

    def test_replaced_pairing_token_cannot_review_current_node(self):
        code = self.write(s.rebind, dict(id=1, confirm='node'))
        current_token = self.write(s.enroll, code)
        self.seed_job('claimed')
        before = self.rows()
        with self.assertRaises(s.Denied):
            self.review(self.token)
        self.assertEqual(self.rows(), before)
        self.assertEqual(self.review(current_token), {'ok': True})
        row, = self.rows().values()
        self.assertEqual((row['status'], row['reviewed']), ('uncertain', self.ts))

    def test_reviewed_uncertainty_reserves_name_and_rejects_late_success(self):
        self.ready()
        job = self.enqueue()
        self.ready()
        self.review()
        before = self.rows()[job['id']]
        for payload in (dict(status='succeeded', error=None, uuid=str(uuid4())),
                        dict(status='failed', error='restore_failed', uuid=None)):
            with self.subTest(payload=payload), self.assertRaises(ValueError):
                self.write(restore.result, self.token, dict(id=job['id']) | payload)
        self.assertEqual(self.write(restore.result, self.token,
                                   dict(id=job['id'], status='uncertain', error='needs_review', uuid=None)), {'ok': True})
        self.assertEqual(self.rows()[job['id']], before)
        self.ready()
        with self.assertRaises(ValueError):
            self.enqueue()  # Review never releases this possibly created instance's name.
        next_job = self.enqueue(new_name='next', confirm='recovery/next')
        self.assertEqual(self.ready()['job']['id'], next_job['id'])
        self.assertIsNone(self.ready()['job'])

    def test_retention_never_clears_uncertainty_or_reserved_names(self):
        unreviewed = self.seed_job('uncertain', finished=self.ts - 10)
        reviewed = self.seed_job('uncertain', finished=self.ts - 10, reviewed=self.ts - 5)
        claimed = self.seed_job('claimed')
        terminal = self.seed_job('failed', finished=self.ts - 10)
        self.ts += backup.HISTORY_SECONDS + backup.RESULT_SECONDS + 1
        self.write(restore.maintain, self.ts)
        rows = self.rows()
        self.assertNotIn(terminal, rows)
        self.assertEqual(set(rows), {unreviewed, reviewed, claimed})
        self.assertEqual(rows[claimed]['status'], 'uncertain')
        self.assertIsNone(rows[claimed]['reviewed'])
        with s.connect(self.path) as db:
            self.assertTrue(restore.busy(db, 1, self.ts))
        self.review()
        self.ts += backup.HISTORY_SECONDS + 1
        self.write(restore.maintain, self.ts)
        self.assertEqual(set(self.rows()), {unreviewed, reviewed, claimed})
        with s.connect(self.path) as db:
            self.assertFalse(restore.busy(db, 1, self.ts))

    def test_review_transaction_rolls_back_all_state_changes_together(self):
        self.seed_job('claimed')
        self.seed_job('pending')
        before = self.rows()
        with self.assertRaises(RuntimeError):
            with s.connect(self.path, True) as db:
                self.assertEqual(restore.reconcile(db, self.token, {'confirm': 'RECONCILE RESTORE'}), {'ok': True})
                raise RuntimeError('synthetic transaction abort')
        self.assertEqual(self.rows(), before)
        with s.connect(self.path) as db:
            self.assertTrue(restore.busy(db, 1, self.ts))

    def test_review_without_restore_jobs_is_a_noop(self):
        self.assertEqual(self.review(), {'ok': True})
        self.ts += 1
        self.assertEqual(self.review(), {'ok': True})
        self.assertEqual(self.rows(), {})


if __name__ == '__main__':
    unittest.main()
