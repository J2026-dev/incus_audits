"""Independent safety invariants; in-memory SQLite and synthetic inventories only.

Run: python -B -m unittest discover -s tests -p test_data_cleanup_review.py -v
No HTTP server, network, Incus operation, persistent database or subprocess is used.
"""
import json
import sqlite3
import unittest
from unittest.mock import patch

import agent
from audit import (abuse, data_cleanup as cleanup, downsample, host_history, operations,
                   pool_history, remote_backup, remote_restore, storage, store as s)


class CleanupReview(unittest.TestCase):
    def setUp(self):
        self.ts = 2_000_000_000
        clock = patch.object(s, 'now', return_value=self.ts)
        clock.start()
        self.addCleanup(clock.stop)
        scope_clock = patch.object(storage, 'now', return_value=self.ts)
        scope_clock.start()
        self.addCleanup(scope_clock.stop)
        self.db = sqlite3.connect(':memory:')
        self.db.row_factory = sqlite3.Row
        self.addCleanup(self.db.close)
        for module in (s, abuse, host_history, pool_history, operations,
                       remote_backup, remote_restore, cleanup, downsample):
            self.db.executescript(module.SCHEMA)
        for node, seen in ((1, self.ts), (2, self.ts - 1000)):
            self.db.execute(
                'INSERT INTO nodes(id,name,created,seen,sampled,snapshot,management_revision,host_epoch) '
                'VALUES(?,?,?,?,?,?,?,?)',
                (node, 'synthetic-' + str(node), self.ts - 2000, seen, self.ts - 2,
                 json.dumps([dict(project='p', name='present')]), 'revision-' + str(node), 'epoch-' + str(node)))
            cleanup.capture(self.db, node, self.ts - 2, True)
        self.db.execute('INSERT INTO samples(ts,node,target,metrics,host_epoch) VALUES(?,?,?,?,?)',
                        (self.ts - 100, 1, 'p/removed', '{}', 'epoch-1'))
        self.db.commit()

    def preview(self, mode='history', node=1):
        with self.db:
            return cleanup.preview(self.db, dict(mode=mode, node=node, before=self.ts))

    def clean(self, preview):
        payload = {key: preview[key] for key in ('mode', 'node', 'before', 'counts', 'token')}
        with self.db:
            return cleanup.clean(self.db, payload | {'confirm': '清除历史'})

    def test_global_orphan_cleanup_preserves_skipped_node_observations(self):
        with self.db:
            self.db.execute(
                'INSERT INTO abuse_observations(node,uuid,target,sampled) VALUES(?,?,?,?)',
                (2, 'synthetic-uuid', 'p/present', self.ts - 1000))
        preview = self.preview('orphans', node=0)
        self.assertEqual([row['node'] for row in preview['skipped']], [2])
        self.assertEqual(preview['counts']['samples'], 1)
        self.clean(preview)
        self.assertEqual(self.db.execute(
            'SELECT count(*) FROM abuse_observations WHERE node=2').fetchone()[0], 1,
            'A node shown as skipped must retain its live safety observation state')

    def test_history_cleanup_preserves_restored_admission_budget_without_command(self):
        # Controller snapshots retain abuse cases while excluding command queues.
        # This terminal case is the only remaining daily/spacing budget evidence.
        with self.db:
            self.db.execute(
                'INSERT INTO abuse_cases(id,node,target,uuid,created,finished,status,policy,context,ai_status) '
                'VALUES(?,?,?,?,?,?,?,?,?,?)',
                ('synthetic-case', 1, 'p/present', 'synthetic-uuid', self.ts - 100,
                 self.ts - 90, 'succeeded', json.dumps(abuse.default_policy()), '{}', 'disabled'))
        before = abuse.safety_budget(self.db, 1, self.ts)
        self.assertEqual((before['recent'], before['daily']), (1, 1))
        self.clean(self.preview())
        self.assertEqual(abuse.safety_budget(self.db, 1, self.ts), before,
                         'Deleting display history must not replenish automatic-action safety budgets')

    def test_history_confirmation_is_invalid_after_node_revision_changes(self):
        preview = self.preview()
        with self.db:
            self.db.execute("UPDATE nodes SET management_revision='replacement' WHERE id=1")
        with self.assertRaisesRegex(ValueError, '重新预览'):
            self.clean(preview)

    def test_incomplete_inventory_cannot_justify_absence(self):
        with self.db:
            cleanup.capture(self.db, 1, self.ts - 2, False)
        preview = self.preview('orphans')
        self.assertEqual(sum(preview['counts'].values()), 0)
        self.assertEqual([row['node'] for row in preview['skipped']], [1])
        self.clean(preview)
        self.assertEqual(self.db.execute('SELECT count(*) FROM samples').fetchone()[0], 1)

    def test_cleanup_preserves_claimed_and_uncertain_restore_reservations(self):
        with self.db:
            for index, (status, reviewed) in enumerate(
                    (('claimed', None), ('uncertain', None), ('uncertain', self.ts - 5))):
                self.db.execute(
                    'INSERT INTO remote_restore_jobs(id,node,source_job,source_uuid,artifact,target,pool,'
                    'status,created,expires,claimed,finished,reviewed) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)',
                    ('restore-' + str(index), 1, 'source', 'uuid', '{}', 'recovery/copy-' + str(index),
                     'safe', status, self.ts - 1000, self.ts - 900, self.ts - 950,
                     None if status == 'claimed' else self.ts - 800, reviewed))
        original = [tuple(row) for row in self.db.execute('SELECT * FROM remote_restore_jobs ORDER BY id')]
        self.assertTrue(remote_restore.busy(self.db, 1, self.ts))
        for mode, node in (('history', 1), ('orphans', 0), ('logs', 0)):
            with self.subTest(mode=mode):
                self.clean(self.preview(mode, node))
                self.assertEqual([tuple(row) for row in self.db.execute(
                    'SELECT * FROM remote_restore_jobs ORDER BY id')], original)
                self.assertTrue(remote_restore.busy(self.db, 1, self.ts))


class InventoryReview(unittest.TestCase):
    def test_cluster_member_must_be_explicit_even_for_empty_inventory(self):
        for member in (None, ''):
            info = dict(auth='trusted', environment=dict(
                server='incus', server_clustered=True, server_name=member))
            with self.subTest(member=member):
                self.assertFalse(agent.complete_inventory(info, [], []))


if __name__ == '__main__':
    unittest.main()
