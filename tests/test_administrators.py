from concurrent.futures import ThreadPoolExecutor
from html.parser import HTMLParser
import http.client
import io
import json
from pathlib import Path
import tempfile
from threading import Barrier, Thread
import unittest
from unittest.mock import patch

from audit import administrators as a, auth, store as s
from controller import Controller, WEB_PERMISSIONS, init_admins, main, reset_admin_password

LEGACY = 'legacy-test-password'
OTHER = 'other-test-password'
NEW = 'replacement-test-password'
HEADERS = {'Content-Type': 'application/json', 'X-Audit': '1'}


class LoginForm(unittest.TestCase):
    def test_username_starts_empty_without_changing_autocomplete_or_validation(self):
        class Inputs(HTMLParser):
            def __init__(self):
                super().__init__()
                self.usernames = []

            def handle_starttag(self, tag, attrs):
                attributes = dict(attrs)
                if tag == 'input' and attributes.get('name') == 'username':
                    self.usernames.append(attributes)

        parser = Inputs()
        parser.feed((Path(__file__).resolve().parents[1] / 'frontend/index.html').read_text(encoding='utf8'))
        self.assertEqual(len(parser.usernames), 1)
        username, = parser.usernames
        self.assertNotIn('value', username)
        self.assertEqual(username['placeholder'], '请输入用户名')
        self.assertEqual(username['autocomplete'], 'username')
        self.assertIn('required', username)


class Administrators(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.old_config = {'ADMIN_PASSWORD_HASH': auth.encode(LEGACY)}

    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.path = Path(folder.name) / 'audit.sqlite'

    def start_api(self):
        self.api = Controller(self.path, '', 0, self.old_config)
        api = self.api
        self.addCleanup(api.server_close)
        serving = Thread(target=api.serve_forever, daemon=True)
        serving.start()
        self.addCleanup(serving.join, 5)
        self.addCleanup(api.shutdown)

    def request(self, route, expected, data=None, cookie=None):
        conn = http.client.HTTPConnection('127.0.0.1', self.api.server_port, timeout=12)
        headers = HEADERS | ({'Cookie': cookie} if cookie else {})
        try:
            conn.request('GET' if data is None else 'POST', '/api/v1/' + route,
                         json.dumps(data) if data is not None else None, headers)
            reply = conn.getresponse()
            body = json.load(reply)
            self.assertEqual(reply.status, expected, (route, body))
            return body, (reply.getheader('Set-Cookie') or '').split(';', 1)[0]
        finally:
            conn.close()

    def login(self, username, password=LEGACY):
        return self.request('login', 200, dict(username=username, password=password))[1]

    def test_legacy_and_bootstrap_once(self):
        s.init(self.path)  # Pre-existing data store without any administrator row.
        self.start_api()
        self.request('login', 401, dict(password=LEGACY))
        missing, _ = self.request('login', 401, dict(username='other', password=LEGACY))
        wrong, _ = self.request('login', 401, dict(username='incus', password='incorrect'))
        self.assertEqual(missing, wrong)
        full = self.login('Incus')
        body, _ = self.request('dashboard', 200, cookie=full)
        self.assertEqual(body['administrator'], dict(username='incus', superuser=True, permissions=list(a.PERMISSIONS)))
        listed, _ = self.request('administrators', 200, cookie=full)
        self.assertEqual(listed['administrators'], [dict(username='incus', superuser=True, permissions=[])])
        self.assertNotIn('pbkdf2', json.dumps(listed))
        reset_admin_password(self.path, 'incus', NEW)
        self.request('dashboard', 401, cookie=full)
        with Controller(self.path, '', 0, self.old_config):
            pass  # A restart may not reinstall the old password.
        self.request('login', 401, dict(username='incus', password=LEGACY))
        self.login('incus', NEW)
        with self.assertRaisesRegex(ValueError, '不存在'):
            reset_admin_password(self.path, 'unknown', NEW)

    def test_password_reset_cli_bypasses_bootstrap_config(self):
        # Compose exec runs as root with all capabilities dropped; the API config
        # mount is readable only by the service UID. Recovery must not read it.
        inp = io.TextIOWrapper(io.BytesIO((NEW + '\n').encode('utf8')))
        out = io.StringIO()
        with (patch('controller.sys.argv', ['controller.py', '--reset-admin-password', 'incus']),
              patch('controller.os.geteuid', return_value=0, create=True), patch('controller.os.umask'),
              patch.dict('controller.os.environ', {'PGDATABASE': 'test', 'CONFIG_FILE': 'not-readable.json'}),
              patch('controller.sys.stdin', inp), patch('controller.sys.stdout', out),
              patch('controller.Path.read_text', side_effect=PermissionError),
              patch('controller.reset_admin_password') as reset):
            main()
        reset.assert_called_once_with(None, 'incus', NEW)
        self.assertNotIn(NEW, out.getvalue())

    def test_custom_bootstrap(self):
        init_admins(self.path, self.old_config | {'ADMIN_USERNAME': ' Operator_1 '}, '')
        init_admins(self.path, {}, '')  # No bootstrap credential needed on an initialized controller.
        with s.connect(self.path) as db:
            self.assertIsNone(a.account(db, 'incus'))
            self.assertTrue(a.account(db, 'operator_1')['superuser'])

    def test_grants_and_revoked_sessions(self):
        self.start_api()
        full = self.login('incus')
        create = dict(action='create', username='Reader', superuser=False, permissions=['alerts'], password=OTHER)
        self.request('administrators', 200, create, full)
        self.request('administrators', 400, create | {'username': 'READER'}, full)
        with s.connect(self.path, True) as db:
            s.issue(db, 'pending-node')
            db.execute('INSERT INTO reports(ts,host,target,level,body) VALUES(?,?,?,?,?)',
                       (s.now(), 'n', 'p/c', 'process', 'private report marker'))
        full_state, _ = self.request('dashboard', 200, cookie=full)
        self.assertTrue(full_state['reports'])
        self.assertTrue(full_state['pending'])
        limited = self.login('reader', OTHER)
        state, _ = self.request('dashboard', 200, cookie=limited)
        self.assertEqual(state['administrator'], dict(username='reader', superuser=False, permissions=['alerts']))
        self.assertEqual(state['reports'], [])
        self.assertEqual(state['pending'], [])
        for key in ('integrations', 'administrators'):
            self.request(key, 403, cookie=limited)
        for key, permission in WEB_PERMISSIONS.items():
            if permission and permission != 'alerts':
                with self.subTest(route=key):
                    self.request(key, 403, {'service': 'ai', 'x': 'x' * 8200} if key == 'integrations' else {}, limited)
        with s.connect(self.path, True) as db:
            s.log(db, 'test entry')
            db.execute('INSERT INTO events(node,host,target,kind,severity,detail,first,last) VALUES(?,?,?,?,?,?,?,?)',
                       (1, 'n', 'p/c', 'cpu', 'warn', 'example', s.now(), s.now()))
        self.request('ack', 200, {'id': 1}, limited)
        update = dict(action='update', username='reader', superuser=False, permissions=['nodes'])
        self.request('administrators', 200, update, full)
        self.request('dashboard', 401, cookie=limited)
        limited2 = self.login('reader', OTHER)
        self.request('pair', 200, {'name': 'newnode'}, limited2)
        self.request('ack', 403, {'id': 1}, limited2)
        self.request('administrators', 200, dict(action='delete', username='reader'), full)
        self.request('dashboard', 401, cookie=limited2)
        self.request('administrators', 200, create, full)
        self.request('dashboard', 401, cookie=limited2)

    def test_last_superuser_cannot_be_deleted_or_downgraded(self):
        self.start_api()
        full = self.login('incus')
        delete = dict(action='delete', username='incus')
        demote = dict(action='update', username='incus', superuser=False, permissions=list(a.PERMISSIONS))
        for change in (delete, demote):
            res, _ = self.request('administrators', 400, change, full)
            self.assertIn('必须保留', res['error'])
        self.request('administrators', 200, dict(action='create', username='spare', superuser=True,
                                                 permissions=[], password=OTHER), full)
        spare = self.login('spare', OTHER)
        self.request('administrators', 200, demote, spare)
        self.request('dashboard', 401, cookie=full)
        self.request('administrators', 403, cookie=self.login('incus'))

    def test_two_writers_cannot_remove_both_superusers(self):
        init_admins(self.path, self.old_config, '')
        with s.connect(self.path, True) as db:
            a.bootstrap(db, self.old_config, '')
            a.change(db, ('create', 'other', True, [], self.old_config['ADMIN_PASSWORD_HASH']))
        barrier = Barrier(2)

        def attempt(name):
            barrier.wait(timeout=10)
            try:
                with s.connect(self.path, True) as db:
                    a.change(db, ('delete', name, None, None, None))
            except ValueError:
                return False
            return True

        with ThreadPoolExecutor(max_workers=2) as pool:
            self.assertCountEqual(pool.map(attempt, ('incus', 'other')), (True, False))
        with s.connect(self.path) as db:
            self.assertEqual(len(a.listing(db)['administrators']), 1)
