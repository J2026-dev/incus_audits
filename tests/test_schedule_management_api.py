"""Schedule browser authorization/CRUD over isolated loopback HTTP."""
import unittest

from audit import store as s
import test_management_api as fixture


class ScheduleHTTP(unittest.TestCase):
    setUpClass = classmethod(fixture.ManagementAPI.setUpClass.__func__)
    setUp = fixture.ManagementAPI.setUp
    request = fixture.ManagementAPI.request
    login = fixture.ManagementAPI.login
    database_state = fixture.ManagementAPI.database_state

    def payload(self):
        with s.connect(self.path, True) as db:
            s.report(db, self.agent, dict(sampled=s.now(), version='test', arch='test', instances=[dict(
                project='project', name='container', uuid=fixture.UUID, status='Stopped', ban=False)]))
            revision = db.execute('SELECT management_revision FROM nodes WHERE id=?', (self.node,)).fetchone()[0]
        return dict(action='create', node=self.node, target='project/container', uuid=fixture.UUID,
                    cadence='daily', weekday=None, hour=3, minute=5, window_minutes=10,
                    allow_stop=False, confirm='project/container', node_revision=revision)

    def global_plans(self):
        data, _ = self.request('backup/schedules', 200, {}, self.backup)
        return {row['id']: row for row in data['rows']}

    def batch_payload(self):
        targets = [dict(target='project/' + name, uuid=uuid, allow_stop=False)
                   for name, uuid in [('container', fixture.UUID), ('other', fixture.OTHER_UUID)]]
        with s.connect(self.path, True) as db:
            s.report(db, self.agent, dict(sampled=s.now(), version='test', arch='test', instances=[dict(
                project='project', name=t['target'].split('/')[1], uuid=t['uuid'], status='Stopped', ban=False)
                for t in targets]))
            revision = db.execute('SELECT management_revision FROM nodes WHERE id=?', (self.node,)).fetchone()[0]
        return dict(node=self.node, node_revision=revision, targets=targets, cadence='daily', weekday=None,
                    hour=1, minute=55, window_minutes=10, spacing_minutes=20, enabled=False, confirm='创建 2 个计划')

    def test_batch_checks_permission_demo_revision_and_confirmation_before_saving(self):
        route, payload = 'backup/schedules/batch', self.batch_payload()
        self.request(route, 401, payload)
        self.request(route, 403, payload, self.monitor)
        self.api.demo = True
        try:
            self.request(route, 400, payload, self.backup)
        finally:
            self.api.demo = False
        self.request(route, 409, payload | {'node_revision': 'old'}, self.backup)
        self.request(route, 409, payload | {'node': self.other_node}, self.backup)
        self.request(route, 400, payload | {'confirm': '创建 1 个计划'}, self.backup)
        self.assertEqual(self.global_plans(), {})
        with s.connect(self.path) as db:
            rows = db.execute("SELECT actor,action,outcome,target FROM operations ORDER BY id").fetchall()
        self.assertEqual([tuple(row) for row in rows], [('backup', 'backup/schedule', 'rejected', None)] * 4)

    def test_batch_rolls_back_last_target_and_records_only_committed_targets(self):
        route, payload = 'backup/schedules/batch', self.batch_payload()
        first, last = payload['targets']
        self.request(route, 400, payload | {'targets': [first, last | {'target': 'project/missing'}]}, self.backup)
        self.assertEqual(self.global_plans(), {})
        result, _ = self.request(route, 200, payload, self.backup)
        plans = result['plans']
        self.assertTrue(result['ok'])
        self.assertEqual([(row['target'], row['hour'], row['minute'], row['enabled']) for row in plans],
                         [('project/container', 1, 55, False), ('project/other', 2, 15, False)])
        self.request(route, 400, payload, self.backup)  # Retrying must not double the schedule.
        self.assertEqual(self.global_plans(), {row['id']: row for row in plans})
        with s.connect(self.path) as db:
            rows = db.execute('SELECT actor,action,node,target FROM operations WHERE outcome=? ORDER BY id',
                              ('applied',)).fetchall()
            self.assertEqual([tuple(row) for row in rows],
                             [('backup', 'backup/schedule', self.node, t['target']) for t in payload['targets']])
            self.assertEqual(db.execute('SELECT count(*) FROM backup_schedule_slots').fetchone()[0], 0)
            self.assertEqual(db.execute('SELECT count(*) FROM remote_backup_jobs').fetchone()[0], 3)  # Fixture only.

    def revoke_with_plans(self, count=1):
        payload = self.payload() | {'enabled': True}
        ids = []
        for _ in range(count):
            result, _ = self.request('backup/schedule', 200, payload, self.backup)
            self.assertTrue(result['plan']['enabled'])
            ids.append(result['plan']['id'])
        self.request('node', 200, dict(id=self.node, confirm='management-node',
                     node_revision=payload['node_revision']), self.full)
        plans = self.global_plans()
        self.assertCountEqual(plans, ids)
        for row in plans.values():
            self.assertEqual(row['node'], self.node)
            self.assertEqual(row['target'], payload['target'])
            self.assertIs(row['enabled'], False)
            self.assertRegex(row['orphan_revision'], r'\A[0-9a-f]{64}\Z')
        return [dict(action='delete', node=self.node, id=ident, confirm=payload['target'],
                     orphan_revision=plans[ident]['orphan_revision']) for ident in ids]

    def test_orphan_delete_requires_backup_permission_and_exact_confirmation(self):
        delete, = self.revoke_with_plans()
        self.request('backup/schedules', 401, {})
        self.request('backup/schedules', 403, {}, self.monitor)
        self.request('backup/schedule', 401, delete)
        self.request('backup/schedule', 403, delete, self.monitor)
        self.api.demo = True
        try:
            self.request('backup/schedule', 400, delete, self.backup)
        finally:
            self.api.demo = False
        missing = delete.copy()
        missing.pop('orphan_revision')
        self.request('backup/schedule', 409, missing, self.backup)
        for change in ({'confirm': 'project/other'}, {'enabled': False}, {'node_revision': 'old'}):
            with self.subTest(change=change):
                self.request('backup/schedule', 400, delete | change, self.backup)
        result, _ = self.request('backup/schedule', 200, delete, self.backup)
        self.assertEqual(result, {'ok': True, 'id': delete['id']})
        self.assertEqual(self.global_plans(), {})

    def test_orphan_revision_is_bound_to_plan_and_current_version(self):
        first, second = self.revoke_with_plans(2)
        self.assertNotEqual(first['orphan_revision'], second['orphan_revision'])
        self.request('backup/schedule', 409, first | {'id': second['id']}, self.backup)
        # A same-second edit must invalidate the revision even if updated is unchanged.
        with s.connect(self.path, True) as db:
            db.execute('UPDATE backup_schedules SET minute=6 WHERE id=?', (first['id'],))
        self.request('backup/schedule', 409, first, self.backup)
        plans = self.global_plans()
        self.assertCountEqual(plans, [first['id'], second['id']])
        self.assertNotEqual(plans[first['id']]['orphan_revision'], first['orphan_revision'])

    def test_orphan_revision_rejected_when_node_id_reappears(self):
        delete, = self.revoke_with_plans()
        with s.connect(self.path, True) as db:
            db.execute('INSERT INTO nodes(id,name,hash,created) VALUES(?,?,?,?)',
                       (self.node, 'replacement', s.digest('replacement'), s.now()))
            s.rotate_node_revision(db, self.node)
        self.request('backup/schedule', 409, delete, self.backup)
        row = self.global_plans()[delete['id']]
        self.assertNotIn('orphan_revision', row)
        self.assertIs(row['binding_changed'], True)
        with s.connect(self.path) as db:
            current = db.execute('SELECT management_revision FROM nodes WHERE id=?', (self.node,)).fetchone()[0]
        normal = {key: delete[key] for key in ('action', 'node', 'id', 'confirm')}
        self.request('backup/schedule', 200, normal | {'node_revision': current}, self.backup)
        self.assertEqual(self.global_plans(), {})
        with s.connect(self.path) as db:
            event = db.execute("SELECT node,node_name,target FROM operations WHERE action='backup/schedule' "
                               "AND outcome='applied' ORDER BY id DESC LIMIT 1").fetchone()
            self.assertEqual(tuple(event), (self.node, None, delete['confirm']))

    def test_enabled_plan_without_node_is_not_deletable_as_orphan(self):
        delete, = self.revoke_with_plans()
        with s.connect(self.path, True) as db:
            db.execute('UPDATE backup_schedules SET enabled=1,disabled_reason=NULL WHERE id=?', (delete['id'],))
        self.assertNotIn('orphan_revision', self.global_plans()[delete['id']])
        self.request('backup/schedule', 409, delete, self.backup)
        self.assertIn(delete['id'], self.global_plans())

    def test_orphan_revision_withheld_and_rechecked_for_active_jobs(self):
        delete, = self.revoke_with_plans()
        now = s.now()
        job = '44444444-4444-4444-8444-444444444444'
        with s.connect(self.path, True) as db:
            db.execute('INSERT INTO remote_backup_jobs(id,node,target,uuid,allow_stop,status,created,expires) '
                       'VALUES(?,?,?,?,?,?,?,?)', (job, self.node, delete['confirm'], fixture.UUID,
                                                   0, 'pending', now, now + 600))
            db.execute('INSERT INTO backup_schedule_slots(plan,slot,cycle,observed,outcome,job) '
                       'VALUES(?,?,?,?,?,?)', (delete['id'], now, 'daily:test', now, 'queued', job))
        for status in ('pending', 'claimed'):
            with self.subTest(status=status):
                if status == 'claimed':
                    with s.connect(self.path, True) as db:
                        db.execute("UPDATE remote_backup_jobs SET status='claimed',claimed=? WHERE id=?", (now, job))
                self.assertNotIn('orphan_revision', self.global_plans()[delete['id']])
                self.request('backup/schedule', 409, delete, self.backup)
                self.assertIn(delete['id'], self.global_plans())

    def test_live_plan_delete_requires_node_revision(self):
        payload = self.payload()
        result, _ = self.request('backup/schedule', 200, payload, self.backup)
        ident = result['plan']['id']
        self.assertNotIn('orphan_revision', self.global_plans()[ident])
        delete = dict(action='delete', node=self.node, id=ident, confirm=payload['target'])
        self.request('backup/schedule', 409, delete, self.backup)
        self.request('backup/schedule', 409, delete | {'node_revision': 'old'}, self.backup)
        self.request('backup/schedule', 409, delete | {'orphan_revision': 'a' * 64}, self.backup)
        delete['node_revision'] = payload['node_revision']
        self.request('backup/schedule', 400, delete | {'orphan_revision': 'a' * 64}, self.backup)
        self.request('backup/schedule', 200, delete, self.backup)

    def test_crud_requires_live_permission_and_revision_and_defaults_off(self):
        payload = self.payload()
        self.request('backup/schedule', 401, payload)
        self.request('backup/schedule', 403, payload, self.monitor)
        self.request('backup/schedule', 409, payload | {'node_revision': 'old'}, self.backup)
        self.request('backup/schedule', 400, payload | {'owner': 'incus'}, self.backup)
        self.api.demo = True
        self.request('backup/schedule', 400, payload, self.backup)
        self.api.demo = False
        result, _ = self.request('backup/schedule', 200, payload, self.backup)
        plan = result['plan']
        self.assertFalse(plan['enabled'])
        self.assertEqual(plan['owner'], 'backup')
        update = payload | dict(action='update', id=plan['id'], enabled=True)
        result, _ = self.request('backup/schedule', 200, update, self.backup)
        self.assertTrue(result['plan']['enabled'])
        self.assertTrue(result['plan']['next_utc'].endswith('Z'))
        self.request('backup/schedule', 400, update | {'allow_stop': 1}, self.backup)
        self.request('backup/schedule', 400, dict(action='delete', node=self.node, id=plan['id'],
            confirm='wrong', node_revision=payload['node_revision']), self.backup)
        self.request('backup/schedule', 200, dict(action='delete', node=self.node, id=plan['id'],
            confirm='project/container', node_revision=payload['node_revision']), self.backup)
        data, _ = self.request('backup/schedules', 200, {'node': self.node}, self.backup)
        self.assertEqual(data['rows'], [])

    def test_permission_revocation_synchronously_disables_and_never_regrants_plan(self):
        payload = self.payload() | {'enabled': True}
        self.request('backup/schedule', 200, payload, self.backup)
        self.request('administrators', 200, dict(action='update', username='backup', superuser=False, permissions=[]), self.full)
        self.request('backup/schedules', 401, {}, self.backup)
        rows, _ = self.request('backup/schedules', 200, {}, self.full)
        self.assertFalse(rows['rows'][0]['enabled'])
        self.request('administrators', 200, dict(action='update', username='backup', superuser=False, permissions=['backup']), self.full)
        cookie = self.login('backup')
        rows, _ = self.request('backup/schedules', 200, {}, cookie)
        self.assertFalse(rows['rows'][0]['enabled'])


if __name__ == '__main__':
    unittest.main()
