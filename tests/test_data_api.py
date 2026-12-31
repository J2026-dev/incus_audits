"""Loopback-only HTTP authorization and transaction tests for the data workspace."""
import http.client
import json
from pathlib import Path
from tempfile import TemporaryDirectory
from threading import Thread
import unittest

from audit import administrators, auth, store as s
from controller import Controller


class DataAPI(unittest.TestCase):
    password = 'synthetic-data-admin-password'

    @classmethod
    def setUpClass(cls):
        cls.encoded = auth.encode(cls.password)

    def setUp(self):
        folder = TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.path = Path(folder.name) / 'test.sqlite3'
        self.server = Controller(self.path, '', 0, {'ADMIN_PASSWORD_HASH': self.encoded})
        self.addCleanup(self.server.server_close)
        self.origin = f'http://127.0.0.1:{self.server.server_port}'
        with s.connect(self.path, True) as db:
            for account, permission in (('data-manager', ['data']), ('settings-only', ['settings'])):
                administrators.change(db, ('create', account, False, permission, self.encoded))
            s.enroll(db, s.issue(db, 'synthetic-node'))
            self.ts = s.now() - 60
            self.revision = db.execute('SELECT management_revision FROM nodes WHERE id=1').fetchone()[0]
            db.execute('INSERT INTO samples(ts,node,target,metrics) VALUES(?,?,?,?)', (self.ts, 1, 'p/c', '{}'))
            db.execute('INSERT INTO logs(ts,action) VALUES(?,?)', (self.ts, 'synthetic'))
        thread = Thread(target=self.server.serve_forever, kwargs={'poll_interval': 0.01}, daemon=True)
        thread.start()
        self.addCleanup(thread.join, 5)
        self.addCleanup(self.server.shutdown)

    def request(self, route, data, status, cookie=None, **overrides):
        c = http.client.HTTPConnection('127.0.0.1', self.server.server_port, timeout=12)
        headers = {'Content-Type': 'application/json', 'X-Audit': '1',
                   'Origin': self.origin, 'Sec-Fetch-Site': 'same-origin'}
        if cookie:
            headers['Cookie'] = cookie
        try:
            c.request('POST', '/api/v1/' + route, json.dumps(data), headers | overrides)
            response = c.getresponse()
            value = json.load(response)
            self.assertEqual(response.status, status, (route, value))
            self.assertEqual(response.getheader('Cache-Control'), 'no-store')
            return value, response.getheader('Set-Cookie')
        finally:
            c.close()

    def login(self, username):
        _, cookie = self.request('login', dict(username=username, password=self.password), 200)
        return cookie.split(';', 1)[0]

    def preview(self, cookie, mode='history'):
        result, _ = self.request('data/preview', dict(mode=mode, node=0 if mode == 'logs' else 1,
                                                     start=self.ts, before=self.ts + 1), 200, cookie)
        return {k: result[k] for k in ('mode', 'node', 'start', 'before', 'counts', 'token')} | {'confirm': '清除历史'}

    def test_data_scope_permissions_and_full_only_logs(self):
        data = self.login('data-manager')
        full = self.login('incus')
        self.request('data/inventory', {}, 401)
        inventory, _ = self.request('data/inventory', {}, 200, data)
        self.assertGreater(inventory['physical_bytes'], 0)
        self.assertEqual(inventory['nodes'][0]['name'], 'synthetic-node')
        self.request('data/preview', dict(mode='logs', node=0, before=None), 403, data)
        logs = self.preview(full, 'logs')
        self.request('data/clean', logs, 403, data)
        self.assertEqual(self.request('data/clean', logs, 200, full)[0]['deleted']['logs'], 1)
        payload = self.preview(data)
        self.request('data/clean', payload, 401, data, Origin='https://cross-origin.invalid')
        self.assertEqual(self.request('data/clean', payload, 200, data)[0]['deleted']['samples'], 1)
        self.request('data/clean', payload, 400, data)
        with s.connect(self.path) as db:
            self.assertEqual([r[0] for r in db.execute("SELECT actor FROM operations WHERE action='data/clean' AND outcome='applied' ORDER BY id")],
                             ['incus', 'data-manager'])

    def test_policy_requires_current_revision_and_protects_audit_retention(self):
        data = self.login('data-manager')
        settings = self.login('settings-only')
        full = self.login('incus')
        base = dict(raw_hours=72, trend_days=21, event_days=45, cleanup_minute=360, confirm='保存清理策略')
        global_request = dict(base, action='global', logs_days=90, operations_days=180)
        self.request('data/retention', {}, 403, settings)
        self.request('data/policy', global_request, 403, data)
        self.request('settings', dict(logs_days=1, operations_days=1), 400, settings)
        self.request('settings', dict(cleanup_minute=0), 400, settings)
        self.request('data/policy', global_request, 200, full)
        node_request = dict(base, action='node', node=1, node_revision=self.revision)
        self.request('data/policy', node_request, 200, data)
        self.request('data/policy', node_request, 409, data)
        value, _ = self.request('data/retention', {}, 200, data)
        self.assertEqual(value['global']['operations_days'], 180)
        self.assertEqual(value['nodes'][0]['cleanup_minute'], 360)

    def test_demo_blocks_deletion_after_preview(self):
        full = self.login('incus')
        self.server.demo = True
        self.request('data/clean', self.preview(full), 400, full)
        with s.connect(self.path) as db:
            self.assertEqual(db.execute('SELECT count(*) FROM samples').fetchone()[0], 1)

    def test_downsample_authorization_confirmation_demo_and_node_revision(self):
        full = self.login('incus')
        data = self.login('data-manager')
        limited = self.login('settings-only')
        route = 'data/downsample'
        save, preview = route + '/save', route + '/preview'
        rule = dict(node=0, action='set', after_hours=4, bucket_minutes=15)
        write = dict(rule, confirm='保存降采样策略')
        self.request(route, {}, 401)
        for path, body in ((route, {}), (preview, rule), (save, write)):
            self.request(path, body, 403, limited)
        self.assertEqual(self.request(route, {}, 200, data)[0]['global']['after_hours'], 0)
        plan = self.request(preview, rule, 200, data)[0]
        self.assertEqual(plan['affected_nodes'], 1)
        self.request(save, write, 400, full)
        write['token'] = plan['token']
        self.request(save, dict(write, after_hours=3), 400, full)
        self.request(save, write, 403, data)
        self.request(save, write, 401, full, Origin='https://cross-origin.invalid')
        self.request(save, rule, 400, full)
        self.assertEqual(self.request(save, write, 200, full)[0]['global']['after_hours'], 4)
        self.request(save, dict(write, node=1), 409, data)
        override = dict(write, node=1, node_revision=self.revision, after_hours=0)
        override['token'] = self.request(preview, dict(rule, node=1, after_hours=0), 200, data)[0]['token']
        self.server.demo = True
        self.request(save, override, 400, data)
        self.request(preview, dict(node=1, action='inherit'), 200, data)
        self.server.demo = False
        self.assertEqual(self.request(save, override, 200, data)[0]['nodes'][0]['after_hours'], 0)
        self.request(save, override, 409, data)
        with s.connect(self.path) as db:
            events = s.records(db, "SELECT actor,node FROM operations WHERE action='data/downsample/save' "
                                   "AND outcome='applied' ORDER BY id")
            self.assertEqual(events, [dict(actor='incus', node=None), dict(actor='data-manager', node=1)])
