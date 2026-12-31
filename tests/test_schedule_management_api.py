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
