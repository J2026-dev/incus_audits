"""Real loopback HTTP restores with isolated SQLite and no guest side effects."""
import json
import unittest
from uuid import uuid4

from audit import store as s
import test_management_api as fixture

UUID = fixture.UUID


class RestoreHTTP(unittest.TestCase):
    setUpClass = classmethod(fixture.ManagementAPI.setUpClass.__func__)
    setUp = fixture.ManagementAPI.setUp
    request = fixture.ManagementAPI.request
    login = fixture.ManagementAPI.login
    database_state = fixture.ManagementAPI.database_state

    def prepare(self):
        with s.connect(self.path, True) as db:
            s.report(db, self.agent, dict(sampled=s.now(), instances=[dict(project='project', name='container',
                uuid=UUID, status='Stopped', ban=False)], version='test', arch='test'))
            artifact = dict(object_name='ia-backup-' + 'a' * 64 + '.tar.gz', size_bytes=100, sha256='b' * 64)
            db.execute('UPDATE remote_backup_jobs SET artifact=? WHERE node=? AND status=?',
                       (json.dumps(artifact), self.node, 'succeeded'))
            revision = db.execute('SELECT management_revision FROM nodes WHERE id=?', (self.node,)).fetchone()[0]
        self.request('restore/claim', 200, dict(ready=True, project='recovery', pool='pool'),
                     headers={'Authorization': 'Bearer ' + self.agent, 'X-Audit': None, 'Origin': None})
        return dict(id=self.node, source_job='33333333-3333-4333-8333-000000000001', new_name='copy',
                    confirm='recovery/copy', node_revision=revision)

    def test_read_routes_are_backup_only_and_same_origin(self):
        for route, data in (('restore/options', {'id': self.node}),
                            ('restore/history', dict(node=None, before=None, limit=25)),
                            ('backup/schedules', {'node': None})):
            self.request(route, 401, data)
            self.request(route, 403, data, self.monitor)
            self.request(route, 401, data, self.backup, headers={'Origin': 'https://example.invalid'})
            self.request(route, 200, data, self.backup)

    def test_enqueue_revision_demo_and_one_shot_callback(self):
        data = self.prepare()
        self.request('restore/request', 403, data, self.monitor)
        self.request('restore/request', 409, data | {'node_revision': 'old'}, self.backup)
        self.api.demo = True
        self.request('restore/request', 400, data, self.backup)
        self.api.demo = False
        job, _ = self.request('restore/request', 200, data, self.backup)
        claim = dict(ready=True, project='recovery', pool='pool')
        for cookie in (self.full, self.backup, self.monitor):
            self.request('restore/claim', 401, claim, cookie)
        headers = {'Authorization': 'Bearer ' + self.agent, 'X-Audit': None, 'Origin': None}
        claimed, _ = self.request('restore/claim', 200, claim, headers=headers)
        self.assertEqual(claimed['job']['id'], job['id'])
        empty, _ = self.request('restore/claim', 200, claim, headers=headers)
        self.assertIsNone(empty['job'])
        result = dict(id=job['id'], status='succeeded', error=None, uuid=str(uuid4()))
        self.request('restore/result', 401, result, self.full)
        self.request('restore/result', 401, result, headers={'Authorization': 'Bearer ' + self.other_agent})
        self.request('restore/result', 400, result | {'uuid': UUID}, headers=headers)
        self.request('restore/result', 200, result, headers=headers)
        self.request('restore/result', 200, result, headers=headers)
        history, _ = self.request('restore/history', 200, dict(node=self.node, before=None, limit=25), self.backup)
        row, = history['rows']
        self.assertEqual((row['status'], row['uuid']), ('succeeded', result['uuid']))
        ops, _ = self.request('operations', 200, {}, self.full, method='GET')
        entry = next(r for r in ops['operations'] if r['action'] == 'restore/request' and r['outcome'] == 'queued')
        self.assertEqual((entry['actor'], entry['status']), ('backup', 'succeeded'))


if __name__ == '__main__':
    unittest.main()
