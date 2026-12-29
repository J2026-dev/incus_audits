import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import agent
from audit import integrations, store
from audit.services import Services
from deploy import wizard


class Host(unittest.TestCase):
    def test_host_counters(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            net = root / '1/net'
            net.mkdir(parents=True)
            (net / 'route').write_text('header\neth0 00000000 00000000 0003 0 0 10 00000000\n')
            (net / 'dev').write_text('eth0: 100 0 0 0 0 0 0 0 200\n')
            (root / 'meminfo').write_text('MemTotal: 1024 kB\nMemAvailable: 256 kB\nSwapFree: 0 kB\nSwapTotal: 0 kB\n')
            (root / 'stat').write_text('cpu 10 0 0 90 0 0 0 0 0 0\ncpu0 10\n')
            (root / 'loadavg').write_text('1.20 0.30 0.50 1/13 8')
            (root / 'uptime').write_text('312.00 23.10')
            sampler = agent.HostSampler(root)
            with (patch.object(agent.HostSampler, 'filesystem', side_effect=PermissionError),
                  patch('agent.time.monotonic', side_effect=[2, 4, 6])):
                first = sampler.collect()
                self.assertNotIn('cpu', first)
                self.assertNotIn('rx_rate', first)
                (root / 'stat').write_text('cpu 40 0 0 160 0 0 0 0 20 0\ncpu0 40\n')
                (net / 'dev').write_text('eth0: 300 0 0 0 0 0 0 0 600\n')
                result = sampler.collect()
                self.assertEqual((result['cpu'], result['cores'], result['memory']), (30, 1, 768*1024))
                self.assertEqual((result['rx_rate'], result['tx_rate']), (100, 200))
                self.assertEqual((result['load1'], result['uptime']), (1.2, 312))
                (net / 'dev').write_text('eth0: 1 0 0 0 0 0 0 0 2\n')
                self.assertNotIn('rx_rate', sampler.collect())
                self.assertNotIn('disk', result)

    def test_invalid_metrics_and_private_fields(self):
        with self.assertRaises(ValueError):
            store.clean_host({'cpu': 101})
        self.assertEqual(store.clean_host({'secret': 'drop', 'cpu': 0, 'mode': 'docker', 'tcp': None}),
                         {'cpu': 0, 'mode': 'docker'})


class Management(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.root = Path(folder.name)
        self.db = self.root / 'test.db'
        store.init(self.db)
        self.file = self.root / 'integrations' / 'settings.json'
        self.file.parent.mkdir()
        self.config = dict(INTEGRATIONS_FILE=str(self.file))

    def test_rebind_preserves_identity_and_expires_old_token(self):
        with store.connect(self.db, True) as db:
            old = store.enroll(db, store.issue(db, 'host'))
            store.update_node(db, dict(id=1, interval=45))
            code = store.rebind(db, dict(id=1, confirm='host'))
            payload = dict(instances=[], host=dict(cpu=25), sampled=store.now(), version='test', arch='test')
            self.assertEqual(store.report(db, old, payload), 45)
            data = store.dashboard(db)
            self.assertEqual(data['nodes'][0]['host']['cpu'], 25)
            self.assertNotIn(code, json.dumps(data))
            new = store.enroll(db, code)
            with self.assertRaises(store.Denied):
                store.enroll(db, code)
            with self.assertRaises(store.Denied):
                store.report(db, old, payload)
            self.assertEqual(store.dashboard(db)['nodes'][0]['host'], {})
            self.assertEqual(store.report(db, new, payload), 45)
            pending = store.rebind(db, dict(id=1, confirm='host'))
            store.update_node(db, dict(id=1, name='renamed'))
            with self.assertRaises(store.Denied):
                store.enroll(db, pending)
            store.issue(db, 'other')
            with self.assertRaises(ValueError):
                store.update_node(db, dict(id=1, name='other'))
            self.assertEqual(store.dashboard(db)['nodes'][0]['name'], 'renamed')

    def test_service_settings_round_trip(self):
        svc = Services(self.db, self.config)
        fields = dict(AI_BASE_URL='https://example.invalid/v1/', AI_MODEL='test', AI_API_KEY='test-private')
        svc.configure(dict(service='ai', action='save', fields=fields))
        self.assertTrue(svc.enabled['ai'])
        self.assertNotIn('test-private', json.dumps(integrations.public(svc.env)))
        fields.update(AI_MODEL='changed', AI_API_KEY='')
        svc.configure(dict(service='ai', action='save', fields=fields))
        self.assertEqual(Services(self.db, self.config).env['AI_API_KEY'], 'test-private')
        fields['AI_BASE_URL'] = 'https://other.invalid/v1'
        for action in ('test', 'save'):
            with self.assertRaises(ValueError):
                svc.configure(dict(service='ai', action=action, fields=fields))
        with self.assertRaises(ValueError):
            svc.configure(dict(service='ai', action='save', fields=dict(fields, ADMIN_PASSWORD='secret')))
        with store.connect(self.db) as db:
            self.assertNotIn('test-private', json.dumps(store.dashboard(db)))
        svc.configure(dict(service='ai', action='disable', confirm='ai'))
        self.assertFalse(Services(self.db, self.config).enabled['ai'])

    def test_integration_tests_never_save(self):
        svc = Services(self.db, self.config)
        samples = dict(ai=dict(AI_BASE_URL='https://example.invalid/v1', AI_API_KEY='fake', AI_MODEL='test'),
                       tg=dict(TG_USER_ID='12', TG_TOKEN='123:abc'),
                       dav=dict(DAV_URL='https://dav.invalid/path', DAV_USER='tester', DAV_PASSWORD='fake'))
        with patch('audit.services.request', return_value={'ok': True, 'choices': [{'message': {'content': 'ok'}}]}) as req:
            for group, fields in samples.items():
                reply = svc.configure(dict(service=group, action='test', fields=fields))
                self.assertIn('message', reply)
                self.assertNotIn('fake', str(reply))
                self.assertFalse(svc.enabled[group])
            self.assertEqual(req.call_args.kwargs['method'], 'PROPFIND')
        self.assertFalse(self.file.exists())

    def test_wizard_migration_without_changing_admin(self):
        path = self.root / 'config.json'
        fields = dict(DAV_USER='tester', DAV_PASSWORD='fake', DAV_URL='https://dav.invalid')
        path.write_text(json.dumps(dict(fields, ADMIN_PASSWORD_HASH='unchanged')))
        with patch.object(wizard, 'save', side_effect=lambda f, body, owner: f.write_text(body)):
            wizard.update_password(self.root, migrate=True)
            wizard.update_password(self.root, migrate=True)
        self.assertEqual(json.loads(path.read_text()), {'ADMIN_PASSWORD_HASH': 'unchanged'})
        self.assertEqual(Services(self.db, self.config).env, fields)
