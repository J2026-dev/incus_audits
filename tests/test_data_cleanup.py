"""Disposable controller history only; no Incus commands or real deletion."""
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import agent
from audit import data_cleanup as cleanup, services, store as s


class Cleanup(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.path = Path(folder.name) / 'cleanup.sqlite3'
        s.init(self.path)
        with s.connect(self.path, True) as db:
            # Also works while the additive schema migration is being integrated.
            for statement in cleanup.SCHEMA.split(';'):
                if statement.strip():
                    db.execute(statement)
            self.ts = s.now()
            epoch = 'epoch-one'
            db.execute('INSERT INTO nodes(id,name,created,seen,sampled,interval,snapshot,management_revision,host_epoch) '
                       'VALUES(?,?,?,?,?,?,?,?,?)',
                       (1, 'test-node', self.ts-100, self.ts, self.ts, 15,
                        json.dumps([dict(project='p', name='present')]), 'revision-one', epoch))
            cleanup.capture(db, 1, self.ts, True)
            for target in ('p/present', 'p/removed'):
                db.execute('INSERT INTO samples(ts,node,target,metrics,host_epoch) VALUES(?,?,?,?,?)',
                           (self.ts-20, 1, target, '{"cpu":1}', epoch))
            db.execute('INSERT INTO samples(ts,node,target,metrics) VALUES(?,?,?,?)',
                       (self.ts-20, 2, 'p/removed', '{"cpu":1}'))
            db.execute('INSERT INTO events(node,target,first,last,ended,host_epoch) VALUES(?,?,?,?,?,?)',
                       (1, 'p/removed', self.ts-50, self.ts-30, self.ts-30, epoch))
            db.execute('INSERT INTO events(node,target,first,last,host_epoch) VALUES(?,?,?,?,?)',
                       (1, 'p/removed', self.ts-15, self.ts-15, epoch))

    def preview(self, mode='history', node=1, before=None):
        with s.connect(self.path) as db:
            return cleanup.preview(db, dict(mode=mode, node=node, before=before))

    def delete(self, preview):
        with s.connect(self.path, True) as db:
            return cleanup.clean(db, {k: preview[k] for k in ('mode','node','start','before','counts','token')} |
                                 {'confirm':'清除历史'})

    def count(self, table):
        with s.connect(self.path) as db:
            return db.execute(f'SELECT count(*) FROM {table}').fetchone()[0]

    def test_history_scope_keeps_active_and_other_node(self):
        preview = self.preview()
        self.assertEqual(preview['counts']['samples'], 2)
        self.assertEqual(preview['counts']['events'], 1)
        self.assertEqual(self.delete(preview)['deleted'], preview['counts'])
        self.assertEqual(self.count('samples'), 1)
        self.assertEqual(self.count('events'), 1)
        self.assertEqual(self.count('nodes'), 1)

    def test_orphans_only_absent_targets_and_not_node_aggregates(self):
        preview = self.preview('orphans')
        self.assertEqual(preview['counts'], dict(samples=1, history_rollups=0, events=1, reports=0))
        self.delete(preview)
        with s.connect(self.path) as db:
            self.assertEqual(db.execute('SELECT target FROM samples WHERE node=1').fetchone()[0], 'p/present')
        self.assertEqual(self.count('events'), 1)

    def test_orphans_dont_consider_missing_old_uuid_at_present_name(self):
        with s.connect(self.path, True) as db:
            db.execute('UPDATE samples SET metrics=? WHERE node=1 AND target=?', ('{"uuid":"old"}', 'p/present'))
        self.assertEqual(self.preview('orphans')['counts']['samples'], 1)

    def test_unverifiable_or_missing_node_skips_orphans(self):
        for field, value in [('seen', 1), ('sampled', 1), ('sampled', self.ts+100),
                             ('snapshot', '{}'), ('host_epoch', None)]:
            with self.subTest(field=field,value=value):
                with s.connect(self.path, True) as db:
                    original = db.execute(f'SELECT {field} FROM nodes WHERE id=1').fetchone()[0]
                    db.execute(f'UPDATE nodes SET {field}=? WHERE id=1', (value,))
                preview = self.preview('orphans')
                self.assertEqual(sum(preview['counts'].values()), 0)
                self.assertTrue(preview['skipped'])
                with s.connect(self.path, True) as db:
                    db.execute(f'UPDATE nodes SET {field}=? WHERE id=1', (original,))
        with s.connect(self.path, True) as db:
            cleanup.capture(db,1,self.ts,False)
        self.assertEqual(self.preview('orphans')['counts']['samples'],0)
        self.assertTrue(self.preview('orphans',2)['skipped'])

    def test_counts_equal_but_contents_changed_rejects(self):
        preview = self.preview()
        with s.connect(self.path, True) as db:
            db.execute('UPDATE samples SET metrics=? WHERE node=1', ('{"cpu":2}',))
        with self.assertRaisesRegex(ValueError,'重新预览'):
            self.delete(preview)
        self.assertEqual(self.count('samples'),3)

    def test_same_count_orphan_target_reappears_rejects(self):
        preview = self.preview('orphans')
        with s.connect(self.path, True) as db:
            db.execute('UPDATE nodes SET snapshot=? WHERE id=1',
                       (json.dumps([dict(project='p', name='removed')]),))
        with self.assertRaisesRegex(ValueError,'重新预览'):
            self.delete(preview)
        self.assertEqual(self.count('samples'),3)

    def test_node_revision_changed_rejects_orphan_preview(self):
        preview = self.preview('orphans')
        with s.connect(self.path, True) as db:
            db.execute("UPDATE nodes SET management_revision='new' WHERE id=1")
        with self.assertRaisesRegex(ValueError,'重新预览'):
            self.delete(preview)

    def test_new_complete_report_same_targets_does_not_invalidate(self):
        preview = self.preview('orphans')
        with s.connect(self.path, True) as db:
            db.execute('UPDATE nodes SET sampled=? WHERE id=1', (self.ts+1,))
            cleanup.capture(db,1,self.ts+1,True)
        self.delete(preview)

    def test_old_data_at_revoked_node_can_be_deleted_by_history_not_orphan(self):
        self.assertEqual(self.preview(node=2)['counts']['samples'],1)
        self.delete(self.preview(node=2))
        self.assertEqual(self.count('samples'),2)

    def test_orphans_only_delete_history_from_current_host_after_rebind(self):
        name, target = 'rebound-node', 'p/retired'
        running = dict(project='p', name='retired', status='Running', cpu=300)
        service = services.Services(self.path, dict(AI_ENABLED='true', AI_MODEL='synthetic',
                                                    AI_BASE_URL='https://synthetic.invalid/v1', AI_API_KEY='synthetic'))
        ts = self.ts

        def report(token, *instances):
            nonlocal ts
            ts += 15
            with s.connect(self.path, True) as db:
                s.report(db, token, dict(instances=list(instances), sampled=ts, version='test',
                                         arch='test', inventory_complete=True))

        def epochs(table):
            with s.connect(self.path) as db:
                return [row[0] for row in db.execute(f'SELECT host_epoch FROM {table} WHERE node=? AND target=?',
                                                     (node, target))]

        with patch.object(s, 'now', side_effect=lambda: ts), \
                patch.object(services, 'model_review', return_value='Synthetic report'):
            with s.connect(self.path, True) as db:
                old_token = s.enroll(db, s.issue(db, name))
                node = db.execute('SELECT id FROM nodes WHERE name=?', (name,)).fetchone()[0]
            report(old_token, running)
            service.analyze(dict(id=node, target=target, level='snapshot'))
            with s.connect(self.path, True) as db:
                old_epoch = db.execute('SELECT host_epoch FROM nodes WHERE id=?', (node,)).fetchone()[0]
                old_event, ended = db.execute('SELECT id,ended FROM events WHERE node=? AND target=?',
                                              (node, target)).fetchone()
                self.assertIsNone(ended)
                ts += 15
                new_token = s.enroll(db, s.rebind(db, dict(id=node, confirm=name)))
                ended_at_rebind = ts
                # Legacy rows were never stamped, even though the node ID and target match.
                db.execute('INSERT INTO samples(ts,node,target,metrics) VALUES(?,?,?,?)',
                           (self.ts, node, target, '{}'))
                db.execute('INSERT INTO events(node,target,first,last,ended) VALUES(?,?,?,?,?)',
                           (node, target, self.ts, self.ts, self.ts))
                db.execute('INSERT INTO reports(ts,host,target,level,body,node) VALUES(?,?,?,?,?,?)',
                           (self.ts, name, target, 'snapshot', 'Legacy report', node))
            report(new_token, running)
            service.analyze(dict(id=node, target=target, level='snapshot'))
            report(new_token)  # Absence closes the new host's event.
            report(new_token)  # The event's end must precede the inventory cutoff.
            with s.connect(self.path) as db:
                new_epoch = db.execute('SELECT host_epoch FROM nodes WHERE id=?', (node,)).fetchone()[0]
            self.assertTrue(old_epoch)
            self.assertTrue(new_epoch)
            self.assertNotEqual(old_epoch, new_epoch)
            counts = dict(samples=1, history_rollups=0, events=1, reports=1)
            for table in ('samples', 'events', 'reports'):
                with self.subTest(table=table, phase='before'):
                    self.assertCountEqual(epochs(table), [old_epoch, new_epoch, None])

            preview = self.preview('orphans', node=node)
            self.assertEqual(preview['skipped'], [])
            self.assertEqual(preview['counts'], counts)
            self.assertEqual(self.delete(preview)['deleted'], counts)
            for table in ('samples', 'events', 'reports'):
                with self.subTest(table=table, phase='after'):
                    self.assertCountEqual(epochs(table), [old_epoch, None])
            with s.connect(self.path) as db:
                old = db.execute('SELECT ended,end_reason FROM events WHERE id=?', (old_event,)).fetchone()
                self.assertEqual(tuple(old), (ended_at_rebind, 'identity_changed'))

    def test_token_expiry_tamper_and_confirmation(self):
        original = self.preview()
        with patch('audit.store.now', return_value=self.ts+cleanup.TOKEN_TTL+2):
            with self.assertRaisesRegex(ValueError,'重新预览'):
                self.delete(original)
        for key, value in [('token', original['token'][:-1]+'x'), ('counts', {}), ('before', None)]:
            with self.subTest(key=key), self.assertRaises(ValueError):
                self.delete(original | {key:value})
        with s.connect(self.path,True) as db, self.assertRaises(ValueError):
            cleanup.clean(db, {k:original[k] for k in ('mode','node','start','before','counts','token')} | {'confirm':'yes'})
        self.assertEqual(self.count('samples'),3)

    def test_budget_failure_never_partially_deletes(self):
        preview = self.preview()
        with patch.object(cleanup,'MAX_ROWS',1), self.assertRaisesRegex(ValueError,'安全预算'):
            self.delete(preview)
        self.assertEqual(self.count('samples'),3)

    def test_bounded_time_range_and_tampered_start(self):
        before = self.ts - 10
        start = self.ts - 20
        with s.connect(self.path, True) as db:
            for ts in (start-1, before):
                db.execute('INSERT INTO samples(ts,node,target,metrics) VALUES(?,?,?,?)',
                           (ts, 1, 'p/present', '{}'))
        with s.connect(self.path) as db:
            preview = cleanup.preview(db, dict(mode='history',node=1,start=start,before=before))
        self.assertEqual(preview['counts']['samples'], 2)
        with self.assertRaisesRegex(ValueError, '重新预览'):
            self.delete(preview | {'start':start-1})
        self.delete(preview)
        self.assertEqual(self.count('samples'), 3)

    def test_orphan_keeps_explicit_identity_after_rename(self):
        uuid = '91a6be27-b58c-4f64-95c4-1fc4f0767858'
        with s.connect(self.path, True) as db:
            db.execute('UPDATE nodes SET snapshot=? WHERE id=1',
                       (json.dumps([dict(project='p',name='present',uuid=uuid)]),))
            db.execute('UPDATE samples SET metrics=? WHERE node=1 AND target=?',
                       (json.dumps(dict(uuid=uuid)), 'p/removed'))
            db.execute('UPDATE events SET uuid=? WHERE node=1 AND target=?', (uuid, 'p/removed'))
        self.assertEqual(sum(self.preview('orphans')['counts'].values()), 0)

    def rollup(self, db, target, first, last, *, node=1, epoch='epoch-one', **metrics):
        db.execute('INSERT INTO history_rollups(node,host_epoch,target,first_ts,last_ts,step,metrics) '
                   'VALUES(?,?,?,?,?,300,?)', (node, epoch, target, first, last, json.dumps(metrics)))

    def test_rollups_require_full_span_and_signed_contents(self):
        start, before = self.ts - 500, self.ts - 400
        with s.connect(self.path, True) as db:
            self.rollup(db, '', start, start + 10)
            self.rollup(db, 'p/c', start + 20, before - 1)
            self.rollup(db, 'p/left', start - 1, start)
            self.rollup(db, 'p/right', start + 10, before)
            self.rollup(db, 'p/revoked', start, start, node=2)
        scope = dict(mode='history', node=1, start=start, before=before)
        with s.connect(self.path) as db:
            preview = cleanup.preview(db, scope)
            self.assertEqual(preview['counts']['history_rollups'], 2)
            self.assertEqual((preview['first'], preview['last']), (start, before - 1))
            self.assertEqual(cleanup.preview(db, dict(scope, node=0))['counts']['history_rollups'], 3)
        with patch.object(cleanup, 'MAX_ROWS', 1), self.assertRaisesRegex(ValueError, '安全预算'):
            self.delete(preview)
        with s.connect(self.path, True) as db:
            db.execute('UPDATE history_rollups SET metrics=? WHERE target=?', ('{"cpu":5}', 'p/c'))
        with self.assertRaisesRegex(ValueError, '重新预览'):
            self.delete(preview)
        self.assertEqual(self.count('history_rollups'), 5)
        with s.connect(self.path) as db:
            preview = cleanup.preview(db, scope)
        self.assertEqual(self.delete(preview)['deleted'], preview['counts'])
        with s.connect(self.path) as db:
            self.assertCountEqual([r[0] for r in db.execute('SELECT target FROM history_rollups')],
                                  ['p/left', 'p/right', 'p/revoked'])

    def test_orphan_rollups_require_current_epoch_absence_and_complete_earlier_span(self):
        uuid = '91a6be27-b58c-4f64-95c4-1fc4f0767858'
        start, sampled = self.ts - 100, self.ts - 5
        with s.connect(self.path, True) as db:
            db.execute('UPDATE nodes SET sampled=?,snapshot=? WHERE id=1',
                       (sampled, json.dumps([dict(project='p', name='present', uuid=uuid)])))
            cleanup.capture(db, 1, sampled, True)
            self.rollup(db, '', start, sampled - 1)
            self.rollup(db, 'p/present', start, sampled - 1, uuid='old')
            self.rollup(db, 'p/renamed', start, sampled - 1, uuid=uuid.upper())
            self.rollup(db, 'p/old', start, sampled - 1, epoch='previous')
            self.rollup(db, 'p/late', start, sampled)
            self.rollup(db, 'p/left', start - 1, start)
            self.rollup(db, 'p/gone', start, sampled - 1)
        scope = dict(mode='orphans', node=1, start=start, before=self.ts)
        with s.connect(self.path) as db:
            preview = cleanup.preview(db, scope)
            self.assertEqual(preview['counts']['history_rollups'], 1)
            self.assertEqual((preview['first'], preview['last']), (start, sampled - 1))
            self.assertEqual(cleanup.preview(db, dict(scope, before=sampled - 1))['counts']['history_rollups'], 0)
        with s.connect(self.path, True) as db:
            cleanup.capture(db, 1, sampled, False)
        with self.assertRaisesRegex(ValueError, '重新预览'):
            self.delete(preview)
        with s.connect(self.path, True) as db:
            cleanup.capture(db, 1, sampled, True)
        self.delete(preview)
        with s.connect(self.path) as db:
            self.assertCountEqual([r[0] for r in db.execute('SELECT target FROM history_rollups')],
                                  ['', 'p/present', 'p/renamed', 'p/old', 'p/late', 'p/left'])

    def test_whole_hour_only(self):
        hour = self.ts - self.ts % 3600 - 3600
        with s.connect(self.path,True) as db:
            db.execute('INSERT INTO hourly VALUES(?,?,?,?,?)',(hour,1,1,1,1))
        self.assertEqual(self.preview(before=hour+3599)['counts']['hourly'],0)
        self.assertEqual(self.preview(before=hour+3600)['counts']['hourly'],1)

    def test_logs_preview_clears_only_master_history_leaves_receipt(self):
        with s.connect(self.path,True) as db:
            db.execute('INSERT INTO logs(ts,action) VALUES(?,?)',(self.ts-30,'test'))
        preview = self.preview('logs',0)
        self.assertEqual(preview['counts']['logs'],1)
        self.delete(preview)
        self.assertEqual(self.count('logs'),1)
        self.assertEqual(self.count('samples'),3)

    def test_jobs_and_restore_fuse_rows_remain(self):
        with s.connect(self.path,True) as db:
            db.execute('INSERT INTO inspection_jobs(id,node,target,uuid,status,created,expires) '
                       "VALUES('job',1,'p/removed','uuid','pending',?,?)",(self.ts-100,self.ts+100))
            db.execute('INSERT INTO remote_restore_jobs(id,node,source_job,source_uuid,artifact,target,pool,status,created,expires,claimed) '
                       "VALUES('restore',1,'source','uuid','{}','recovery/new','pool','uncertain',?,?,?)",
                       (self.ts-100,self.ts-50,self.ts-70))
        self.delete(self.preview())
        self.assertEqual(self.count('inspection_jobs'),1)
        self.assertEqual(self.count('remote_restore_jobs'),1)

    def test_scope_validation(self):
        for data in [dict(mode='oops',node=0,before=None),dict(mode='logs',node=1,before=None),
                     dict(mode='history',node=True,before=None),dict(mode='history',node=0,before=self.ts+30)]:
            with self.subTest(data=data), s.connect(self.path) as db, self.assertRaises(ValueError):
                cleanup.preview(db,data)


class InventorySignal(unittest.TestCase):
    def test_explicit_complete_inventory_only(self):
        info = dict(auth='trusted',environment=dict(server='incus',server_clustered=False))
        entries = [dict(type='container',project='p',name='present')]
        rows = [dict(project='p',name='present')]
        self.assertTrue(agent.complete_inventory(info,entries,rows))
        self.assertTrue(agent.complete_inventory(info,[],[]))
        self.assertFalse(agent.complete_inventory(info,entries,[]))
        self.assertFalse(agent.complete_inventory(info,entries+entries,rows))
        self.assertFalse(agent.complete_inventory({},[],[]))
        self.assertFalse(agent.complete_inventory(info,[dict(type='unknown')],[]))
        self.assertFalse(agent.complete_inventory(dict(info,auth='untrusted'),entries,rows))
        cluster = dict(info,environment=dict(server='incus',server_clustered=True,server_name='node-a'))
        self.assertFalse(agent.complete_inventory(cluster,entries,[]))
        entries[0]['location']='node-b'
        self.assertTrue(agent.complete_inventory(cluster,entries,[]))
