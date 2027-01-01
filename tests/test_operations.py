"""Operation history tests: initialize the published schemas without store.init()."""
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch
from uuid import uuid4

from audit import control, inspection, operations as ops, remote_backup, remote_restore, remote_archive, backup_schedules, store
from audit.database import connect, initialize


class OperationsTest(unittest.TestCase):
    ts = 2_000_000_000

    def setUp(self):
        tmp = TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.path = str(Path(tmp.name) / 'operations.sqlite3')
        initialize(self.path, store.SCHEMA + remote_backup.SCHEMA + remote_restore.SCHEMA
                   + remote_archive.SCHEMA + backup_schedules.SCHEMA + ops.SCHEMA)

    def list_at(self, ts=None):
        with connect(self.path) as db:
            db.execute('PRAGMA query_only=ON')
            return ops.listing(db, self.ts if ts is None else ts)['operations']

    def job(self, db, table, action, *, job=None, node=1, target='p/ct', status='pending',
            expires=None, delivered=None, finished=None, command='ban'):
        job = job or str(uuid4())
        data = dict(id=job, node=node, target=target, uuid=str(uuid4()), status=status,
                    created=self.ts, expires=self.ts + 300 if expires is None else expires,
                    finished=finished, error='private job error')
        if table == 'commands':
            data.update(action=command, delivered=delivered)
        elif table == 'inspection_jobs':
            data.update(delivered=delivered, evidence='private process evidence')
        elif table == 'remote_backup_jobs':
            data.update(allow_stop=0, claimed=delivered, artifact='private backup object')
        values = ','.join('?' for _ in data)
        db.execute(f'INSERT INTO {table}({",".join(data)}) VALUES({values})', tuple(data.values()))
        ops.record(db, self.ts, 'owner', action, node=node, node_name='node', target=target,
                   job=job, outcome='queued')
        return job

    def test_archive_claim_lost_during_long_outage_preserves_expiry_after_pruning(self):
        job, expires = str(uuid4()), self.ts + 180
        with connect(self.path, True) as db:
            db.execute('INSERT INTO remote_archive_jobs(id,node,scope,node_revision,owner,owner_revision,action,'
                       'status,created,expires,claimed) VALUES(?,?,?,?,?,?,?,?,?,?,?)',
                       (job, 1, 'a' * 64, 'rev', 'owner', 'v1', 'list', 'claimed', self.ts, expires, self.ts))
            ops.record(db, self.ts, 'owner', 'backup/archive/request', node=1, job=job, outcome='queued')
        self.assertEqual(self.list_at(expires - 1)[0]['status'], 'claimed')
        self.assertEqual(self.list_at(expires)[0]['status'], 'expired')
        after = expires + remote_archive.HISTORY_SECONDS + 1
        with connect(self.path, True) as db:
            ops.maintain(db, after, retention_days=90)
            remote_archive.maintain(db, after)
            self.assertIsNone(db.execute('SELECT id FROM remote_archive_jobs').fetchone())
        entry, = self.list_at(after)
        self.assertEqual((entry['status'], entry['finished']), ('expired', expires))

    def test_fixed_actions_outcomes_and_minimal_output(self):
        with connect(self.path, True) as db:
            for action in ('control', 'control/ban', 'control/unban', 'node', 'node/rename', 'node/interval',
                           'node/revoke', 'administrators', 'administrators/create', 'administrators/update',
                           'administrators/delete', 'root/passwd', 'pair', 'pair/cancel', 'backup', 'backup/request'):
                ops.record(db, self.ts, 'root', action)
            job = str(uuid4())
            ops.record(db, self.ts, 'alice', '/api/v1/node/rename', node=4, node_name='旧节点', target='新节点')
            ops.record(db, self.ts, 'alice', 'inspection', node=True, node_name={'token': 'secret'},
                       target='invalid\nsecret', job=job, outcome='rejected')
            ops.record(db, self.ts, 'alice', 'integrations', job=job, outcome='failed')
            ops.record(db, self.ts, 'alice', 'control', job='not a UUID', outcome='queued')
            for args in ((self.ts, 'alice', 'settings/arbitrary'), (self.ts, 'alice', '/api/v1/report'),
                         (self.ts, 'bad\nactor', 'settings'), (self.ts, 'alice', None)):
                with self.assertRaises(ValueError):
                    ops.record(db, *args)
            with self.assertRaises(ValueError):
                ops.record(db, self.ts, 'alice', 'settings', outcome='private failure detail')
        queued, failed, rejected, renamed, *_ = self.list_at()
        self.assertEqual(renamed, dict(id=renamed['id'], ts=self.ts, actor='alice', action='node/rename',
                                       node=4, node_name='旧节点', target='新节点', job=None,
                                       outcome='applied', finished=None, status=None))
        self.assertEqual((rejected['outcome'], rejected['status'], rejected['finished']), ('rejected', None, None))
        self.assertTrue(all(rejected[key] is None for key in ('node', 'node_name', 'target', 'job')))
        self.assertEqual((failed['outcome'], failed['job'], failed['status']), ('failed', None, None))
        self.assertEqual((queued['outcome'], queued['job'], queued['status']), ('queued', None, 'unknown'))

    def test_status_is_live_and_does_not_leak_job_payloads(self):
        with connect(self.path, True) as db:
            command = self.job(db, 'commands', 'control/ban')
            inspect = self.job(db, 'inspection_jobs', 'inspection', delivered=self.ts)
            backup = self.job(db, 'remote_backup_jobs', 'backup/request', status='claimed', delivered=self.ts)
        latest = {item['job']: item for item in self.list_at()}
        self.assertEqual([latest[j]['status'] for j in (command, inspect, backup)], ['pending', 'sent', 'claimed'])
        self.assertTrue(all(item['finished'] is None for item in latest.values()))
        expiry = self.ts + 300
        latest = {item['job']: item for item in self.list_at(expiry)}
        self.assertEqual([(latest[j]['status'], latest[j]['finished']) for j in (command, inspect)],
                         [('expired', expiry), ('expired', expiry)])
        deadline = self.ts + remote_backup.RESULT_SECONDS
        latest = {item['job']: item for item in self.list_at(deadline)}
        self.assertEqual((latest[backup]['status'], latest[backup]['finished']), ('uncertain', deadline))
        with connect(self.path, True) as db:
            # Reading an expiry did not mutate or freeze any of the results.
            self.assertEqual(db.execute('SELECT status FROM commands').fetchone()[0], 'pending')
            self.assertEqual(db.execute('SELECT status FROM remote_backup_jobs').fetchone()[0], 'claimed')
            for table, job, status in (('commands', command, 'succeeded'), ('inspection_jobs', inspect, 'cancelled'),
                                       ('remote_backup_jobs', backup, 'failed')):
                db.execute(f'UPDATE {table} SET status=?,finished=? WHERE id=?', (status, expiry - 1, job))
        records = self.list_at(expiry + 1)
        self.assertEqual([(item['job'], item['status'], item['finished']) for item in reversed(records)],
                         [(command, 'succeeded', expiry - 1), (inspect, 'cancelled', expiry - 1),
                          (backup, 'failed', expiry - 1)])
        self.assertTrue(all(item['outcome'] == 'queued' for item in records))
        self.assertNotIn('private', json.dumps(records))
        self.assertTrue(all(not {'error', 'artifact', 'evidence', 'uuid'} & item.keys() for item in records))

    def test_same_job_id_is_scoped_to_family_node_target_and_manual_action(self):
        job = str(uuid4())
        with connect(self.path, True) as db:
            self.job(db, 'commands', 'control/ban', job=job, status='succeeded', finished=self.ts)
            self.job(db, 'inspection_jobs', 'inspection', job=job, target='p/other')
            for action, node, target in (('control/unban', 1, 'p/ct'), ('control/ban', 2, 'p/ct'),
                                         ('control/ban', 1, 'p/other'), ('backup/request', 1, 'p/ct')):
                ops.record(db, self.ts, 'owner', action, node=node, target=target, job=job, outcome='queued')
            self.job(db, 'commands', 'control', command='auto_ban', node=2,
                     status='succeeded', finished=self.ts)
        self.assertEqual([r['status'] for r in reversed(self.list_at())], ['succeeded', 'pending'] + ['unknown'] * 5)

    def test_normal_cleanup_retains_due_results_without_recreating_jobs(self):
        with connect(self.path, True) as db:
            command = self.job(db, 'commands', 'control/ban', status='succeeded', finished=self.ts)
            inspect = self.job(db, 'inspection_jobs', 'inspection', status='failed', finished=self.ts)
            backup = self.job(db, 'remote_backup_jobs', 'backup/request', expires=self.ts + 1)
            before = self.ts + inspection.RETENTION
            ops.maintain(db, before)
            inspection.maintain(db, before)
            self.assertEqual(db.execute('SELECT count(*) FROM inspection_jobs').fetchone()[0], 0)
            after = self.ts + max(control.RETENTION, remote_backup.HISTORY_SECONDS) + 2
            ops.maintain(db, after)
            control.maintain(db, after)
            remote_backup.maintain(db, after)
            ops.maintain(db, after)
            for table in ('commands', 'inspection_jobs', 'remote_backup_jobs'):
                self.assertEqual(db.execute(f'SELECT count(*) FROM {table}').fetchone()[0], 0)
        latest = {item['job']: item for item in self.list_at(after)}
        self.assertEqual([(latest[j]['status'], latest[j]['finished']) for j in (command, inspect, backup)],
                         [('succeeded', self.ts), ('failed', self.ts), ('expired', self.ts + 1)])

    def test_aged_backup_claim_keeps_its_actual_deadline_after_pruning(self):
        with connect(self.path, True) as db:
            backup = self.job(db, 'remote_backup_jobs', 'backup/request', status='claimed', delivered=self.ts)
        deadline = self.ts + remote_backup.RESULT_SECONDS
        after = deadline + remote_backup.HISTORY_SECONDS + 1
        expected = ('uncertain', deadline)
        before = next(item for item in self.list_at(after) if item['job'] == backup)
        self.assertEqual((before['status'], before['finished']), expected)
        with connect(self.path, True) as db:
            remote_backup.maintain(db, after)
            self.assertIsNone(db.execute('SELECT id FROM remote_backup_jobs').fetchone())
        remaining = next(item for item in self.list_at(after) if item['job'] == backup)
        self.assertEqual((remaining['status'], remaining['finished']), expected)

    def test_heartbeat_cleanup_preserves_inspection_results_at_retention_boundary(self):
        with connect(self.path, True) as db:
            success = self.job(db, 'inspection_jobs', 'inspection', status='succeeded', finished=self.ts)
            cancelled = self.job(db, 'inspection_jobs', 'inspection', status='succeeded', finished=self.ts)
            expires = self.ts + 1
            pending = self.job(db, 'inspection_jobs', 'inspection', expires=expires)
            boundary = self.ts + inspection.RETENTION
            inspection.maintain(db, boundary - 1)
            self.assertEqual(db.execute('SELECT count(*) FROM inspection_jobs').fetchone()[0], 3)
            self.assertEqual(db.execute('SELECT count(*) FROM operations WHERE job_status IS NOT NULL').fetchone()[0], 0)
            # This job can still lose its evidence before TTL deletes it.
            db.execute("UPDATE inspection_jobs SET status='cancelled',evidence=NULL WHERE id=?", (cancelled,))
            # Heartbeat opportunistic pruning can run first, even on another node.
            with patch.object(store, 'now', return_value=boundary):
                inspection.dispatch(db, 99, [], deliver=False)
            self.assertEqual(db.execute('SELECT id FROM inspection_jobs').fetchone()[0], pending)
            self.assertEqual(db.execute('SELECT count(*) FROM inspection_jobs').fetchone()[0], 1)
            ops.maintain(db, boundary)
        entries = {item['job']: (item['status'], item['finished']) for item in self.list_at(boundary)}
        self.assertEqual(entries, {success: ('succeeded', self.ts), cancelled: ('cancelled', self.ts),
                                   pending: ('expired', expires)})
        with connect(self.path, True) as db:
            inspection.maintain(db, boundary + 1)
            self.assertIsNone(db.execute('SELECT id FROM inspection_jobs').fetchone())
        self.assertEqual({item['job']: (item['status'], item['finished']) for item in self.list_at(boundary + 1)}, entries)
        self.assertNotIn('private process evidence', json.dumps(self.list_at(boundary + 1)))

    def test_restore_or_clear_without_snapshot_does_not_replay_or_assume_success(self):
        with connect(self.path, True) as db:
            self.job(db, 'commands', 'control/ban', delivered=self.ts)
            job = self.job(db, 'inspection_jobs', 'inspection', status='succeeded', finished=self.ts)
            self.job(db, 'remote_backup_jobs', 'backup/request', status='claimed', delivered=self.ts)
            ops.maintain(db, self.ts + 1)
            # Evidence success is not immutable and must not be cached early.
            db.execute("UPDATE inspection_jobs SET status='cancelled' WHERE id=?", (job,))
        self.assertEqual([r['status'] for r in self.list_at(self.ts + 1)], ['claimed', 'cancelled', 'sent'])
        with connect(self.path, True) as db:
            control.clear_node(db, 1)
            inspection.clear_node(db, 1)
            remote_backup.clear_node(db, 1)
            ops.maintain(db, self.ts + 2)
        self.assertEqual([(r['outcome'], r['status'], r['finished']) for r in self.list_at(self.ts + 2)],
                         [('queued', 'unknown', None)] * 3)
        with connect(self.path, True) as db:
            for table in ('commands', 'inspection_jobs', 'remote_backup_jobs'):
                self.assertEqual(db.execute(f'SELECT count(*) FROM {table}').fetchone()[0], 0)

    def test_preserve_node_keeps_only_linked_terminal_results_before_clear(self):
        with connect(self.path, True) as db:
            command = self.job(db, 'commands', 'control/ban', status='succeeded', finished=self.ts)
            inspect = self.job(db, 'inspection_jobs', 'inspection', status='succeeded', finished=self.ts)
            backup = self.job(db, 'remote_backup_jobs', 'backup/request', status='uncertain', finished=self.ts)
            sent = self.job(db, 'commands', 'control/ban', target='p/sent', delivered=self.ts)
            claimed = self.job(db, 'remote_backup_jobs', 'backup/request', target='p/claimed',
                               status='claimed', delivered=self.ts)
            missing = str(uuid4())
            ops.record(db, self.ts, 'owner', 'inspection', node=1, job=missing, outcome='queued')
            other = self.job(db, 'commands', 'control/ban', node=2, status='failed', finished=self.ts)
            # preserve_node sees the latest persisted state, not the original ACK.
            db.execute("UPDATE inspection_jobs SET status='cancelled' WHERE id=?", (inspect,))
            ops.preserve_node(db, self.ts + 1, 1)
            control.clear_node(db, 1)
            inspection.clear_node(db, 1)
            remote_backup.clear_node(db, 1)
            control.clear_node(db, 2)
        latest = {r['job']: (r['status'], r['finished']) for r in self.list_at(self.ts + 1)}
        self.assertEqual(latest, {command: ('succeeded', self.ts), inspect: ('cancelled', self.ts),
                                  backup: ('uncertain', self.ts), sent: ('unknown', None),
                                  claimed: ('unknown', None), missing: ('unknown', None), other: ('unknown', None)})

    def test_preserve_result_copies_only_immutable_results_and_is_idempotent(self):
        with connect(self.path, True) as db:
            command = self.job(db, 'commands', 'control/ban', status='succeeded', finished=self.ts)
            ops.record(db, self.ts, 'another', 'control', job=command, outcome='queued')
            backup = self.job(db, 'remote_backup_jobs', 'backup/request', status='failed', finished=self.ts)
            inspect = self.job(db, 'inspection_jobs', 'inspection', status='succeeded', finished=self.ts)
            failed = self.job(db, 'inspection_jobs', 'inspection', status='failed', finished=self.ts)
            changes = db.total_changes
            ops.preserve_result(db, self.ts, 'control/unban', command)
            ops.preserve_result(db, self.ts, 'inspection', inspect)
            self.assertEqual(db.total_changes, changes)
            ops.preserve_result(db, self.ts, 'control', command.upper())
            ops.preserve_result(db, self.ts, 'backup/request', backup)
            ops.preserve_result(db, self.ts, 'inspection', failed)
            self.assertEqual(db.total_changes, changes + 4)
            for action, job in (('control', command), ('backup/request', backup),
                                ('inspection', inspect), ('inspection', failed)):
                ops.preserve_result(db, self.ts + 1, action, job)
            self.assertEqual(db.total_changes, changes + 4)
            control.clear_node(db, 1)
            remote_backup.clear_node(db, 1)
            inspection.clear_node(db, 1)
        self.assertEqual([(r['job'], r['status'], r['finished']) for r in self.list_at(self.ts + 1)],
                         [(failed, 'failed', self.ts), (inspect, 'unknown', None), (backup, 'failed', self.ts),
                          (command, 'succeeded', self.ts), (command, 'succeeded', self.ts)])

    def test_retention_boundary_and_stable_bounded_order(self):
        retention_days = 120  # A non-default policy catches any fixed 90-day cutoff.
        cutoff = self.ts - retention_days * 86400
        with connect(self.path, True) as db:
            store.put(db, 'operations_days', retention_days)
            ops.record(db, cutoff + 1, 'owner', 'settings')
            ops.record(db, cutoff, 'owner', 'settings')
        # Reads list persisted rows; only maintenance enforces the policy.
        self.assertEqual([r['ts'] for r in self.list_at()], [cutoff + 1, cutoff])
        with connect(self.path, True) as db:
            ops.maintain(db, self.ts)
            self.assertEqual([r[0] for r in db.execute('SELECT ts FROM operations')], [cutoff + 1])
            for n in range(ops.LIMIT + 5):
                ops.record(db, self.ts, 'owner', 'settings', target=str(n))
            self.assertEqual(db.execute('SELECT count(*) FROM operations').fetchone()[0], ops.LIMIT + 6)
        self.assertEqual([int(item['target']) for item in self.list_at()], list(range(ops.LIMIT + 4, 4, -1)))


if __name__ == '__main__':
    unittest.main()
