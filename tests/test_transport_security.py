"""Offline transport, authentication and credential-boundary regressions."""
from email.message import Message
import http.client
import ipaddress
import json
import os
from pathlib import Path
import socket
import stat
import tempfile
import threading
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from audit import auth, inspection, integrations, store
from audit.presets import public_presets
from controller import Controller, DEFAULT_PROXY_CIDRS, Handler

PASSWORD = 'only-for-transport-tests'
ADMIN = {'Content-Type': 'application/json', 'X-Audit': '1'}


class Transport(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.password_hash = auth.encode(PASSWORD)

    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.api = Controller(Path(temp.name) / 'test.sqlite3', PASSWORD, 0,
                              {'ADMIN_PASSWORD_HASH': self.password_hash})
        self.addCleanup(self.api.server_close)
        thread = threading.Thread(target=self.api.serve_forever, daemon=True)
        thread.start()
        self.addCleanup(thread.join, 5)
        self.addCleanup(self.api.shutdown)
        self.host = f'127.0.0.1:{self.api.server_port}'

    def request(self, route, expected, data=None, headers=None):
        with_connection = http.client.HTTPConnection('127.0.0.1', self.api.server_port, timeout=5)
        try:
            with_connection.request('GET' if data is None else 'POST', '/api/v1/' + route,
                                    None if data is None else json.dumps(data), headers or {})
            res = with_connection.getresponse()
            payload = json.load(res)
            self.assertEqual(res.status, expected, payload)
            self.assertEqual(res.getheader('Cache-Control'), 'no-store')
            self.assertEqual(res.getheader('Connection'), 'close')
            self.assertIsNone(res.getheader('Access-Control-Allow-Origin'))
            return payload, res.getheader('Set-Cookie')
        finally:
            with_connection.close()

    def login(self, extra=None):
        _, cookie = self.request('login', 200, {'username': 'incus', 'password': PASSWORD}, ADMIN | (extra or {}))
        return cookie

    def raw(self, route, headers, body, expected):
        # An actual local HTTP socket exercises BaseHTTPRequestHandler's header
        # parser as well as the dispatcher (http.client.request normalizes headers).
        with socket.create_connection(('127.0.0.1', self.api.server_port), timeout=5) as sock:
            msg = f'POST /api/v1/{route} HTTP/1.1\r\nHost: {self.host}\r\n'.encode()
            msg += b''.join(f'{k}: {v}\r\n'.encode() for k, v in headers) + b'\r\n' + body
            sock.sendall(msg)
            sock.shutdown(socket.SHUT_WR)
            response = http.client.HTTPResponse(sock)
            response.begin()
            payload = json.load(response)
            self.assertEqual(response.status, expected, payload)
            self.assertIsNone(response.getheader('Set-Cookie'))
            response.close()

    def test_loopback_http_login_dashboard_presets_and_logout(self):
        # Compose uses this exact loopback healthcheck, with Host including port.
        import urllib.request
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        with opener.open(f'http://{self.host}/healthz', timeout=3) as response:
            self.assertEqual(json.load(response), {'ok': True})
        cookie = self.login({'Origin': f'http://{self.host}', 'Sec-Fetch-Site': 'same-origin'})
        for flag in ('HttpOnly', 'SameSite=Strict', 'Path=/', 'Max-Age=43200'):
            self.assertIn(flag, cookie)
        self.assertNotIn('; Secure', cookie)
        headers = ADMIN | {'Cookie': cookie.split(';')[0]}
        self.request('dashboard', 401)
        dashboard, _ = self.request('dashboard', 200, headers=headers)
        self.assertEqual(dashboard['audit_presets'], public_presets())
        _, cleared = self.request('logout', 200, {}, headers)
        self.assertIn('Max-Age=0', cleared)
        self.request('dashboard', 401, headers=headers)

    def test_remote_backup_admin_and_agent_routes_do_not_share_auth(self):
        from uuid import uuid4
        from audit import store as s
        cookie = self.login()
        admin = ADMIN | {'Cookie': cookie.split(';')[0]}
        with s.connect(self.api.path, True) as db:
            token = s.enroll(db, s.issue(db, 'backup-node'))
            uuid = str(uuid4())
            s.report(db, token, dict(sampled=s.now(), version='test', arch='test', instances=[
                dict(project='p', name='ct', status='Stopped', uuid=uuid, ban=False)]))
        bearer = {'Content-Type': 'application/json', 'Authorization': 'Bearer ' + token}
        data = dict(id=1, target='p/ct', confirm='p/ct', uuid=uuid, allow_stop=False)
        self.request('backup/request', 401, data, bearer)
        self.request('backup/claim', 401, {'ready': True}, admin)
        self.request('backup/claim', 200, {'ready': True}, bearer)
        self.request('backup/request', 401, data, admin | {'Origin': 'https://example.invalid'})
        data['node_revision'] = self.request('dashboard', 200, headers=admin)[0]['nodes'][0]['revision']
        pending, _ = self.request('backup/request', 200, data, admin)
        response, _ = self.request('backup/claim', 200, {'ready': True}, bearer)
        self.assertEqual(response['job']['id'], pending['id'])
        result = dict(id=pending['id'], status='failed', error='preflight')
        self.request('backup/result', 401, result, admin)
        self.request('backup/result', 200, result, bearer)
        self.api.demo = True
        self.request('backup/request', 400, data, admin)
        self.request('backup/claim', 401, {'ready': True}, bearer)
        self.request('backup/result', 401, result, bearer)

    def test_operations_authorization_privacy_and_node_revision(self):
        from concurrent.futures import ThreadPoolExecutor
        from threading import Barrier
        admin = ADMIN | {'Cookie': self.login().split(';')[0]}
        self.request('operations', 401)
        secret = 'not-for-operation-history'
        self.request('administrators', 200, dict(action='create', username='reader', superuser=False,
                                                 permissions=[], password=secret), admin)
        _, cookie = self.request('login', 200, dict(username='reader', password=secret), ADMIN)
        self.request('operations', 403, headers=ADMIN | {'Cookie': cookie.split(';')[0]})
        code, _ = self.request('pair', 200, dict(name='testnode'), admin)
        bearer = {'Content-Type': 'application/json', 'Authorization': 'Bearer ' + code['code']}
        token, _ = self.request('enroll', 200, {}, bearer)
        board, _ = self.request('dashboard', 200, headers=admin)
        ident, revision = board['nodes'][0]['id'], board['nodes'][0]['revision']
        self.request('node', 409, dict(id=ident, interval=5), admin)
        writers = Barrier(2)

        def update(cadence):
            writers.wait(timeout=5)
            conn = http.client.HTTPConnection('127.0.0.1', self.api.server_port, timeout=10)
            try:
                conn.request('POST', '/api/v1/node', json.dumps(dict(id=ident, interval=cadence, node_revision=revision)), admin)
                response = conn.getresponse()
                response.read()
                return response.status
            finally:
                conn.close()

        with ThreadPoolExecutor(max_workers=2) as pool:
            self.assertCountEqual(list(pool.map(update, (6, 7))), [200, 409])
        board, _ = self.request('dashboard', 200, headers=admin)
        current = board['nodes'][0]['revision']
        self.assertNotEqual(current, revision)
        self.request('node', 409, dict(id=ident, confirm='testnode', node_revision=revision), admin)
        rebind, _ = self.request('rebind', 200, dict(id=ident, confirm='testnode', node_revision=current), admin)
        board, _ = self.request('dashboard', 200, headers=admin)
        issued = board['nodes'][0]['revision']
        self.assertNotEqual(issued, current)
        self.request('enroll', 200, {}, bearer | {'Authorization': 'Bearer ' + rebind['code']})
        self.request('report', 401, dict(instances=[], sampled=store.now()),
                     bearer | {'Authorization': 'Bearer ' + token['token']})
        self.request('node', 409, dict(id=ident, interval=11, node_revision=issued), admin)
        board, _ = self.request('dashboard', 200, headers=admin)
        self.assertNotIn(board['nodes'][0]['revision'], (issued, current, revision))
        log, _ = self.request('operations', 200, headers=admin)
        entries = log['operations']
        self.assertEqual(sum(x['outcome'] == 'applied' and x['action'] == 'node/interval' for x in entries), 1)
        self.assertTrue(any(x['outcome'] == 'rejected' and x['action'] == 'node/revoke' for x in entries))
        self.assertTrue(any(x['actor'] == 'incus' and x['node'] == ident and x['node_name'] == 'testnode' for x in entries))
        for credential in (secret, code['code'], rebind['code'], token['token'], revision):
            self.assertNotIn(credential, json.dumps(log))

    def test_https_proxy_session_cookie_and_matching_origin(self):
        # Simulate the private TLS-terminating proxy over local HTTP; no external
        # connection, real certificates or trust-store changes are made.
        proxy = {'Host': 'audit.example.invalid', 'X-Forwarded-Proto': 'https',
                 'X-Forwarded-For': '203.0.113.12', 'Origin': 'https://audit.example.invalid:443',
                 'Sec-Fetch-Site': 'same-origin'}
        cookie = self.login(proxy)
        self.assertIn('; Secure', cookie)
        headers = ADMIN | proxy | {'Cookie': cookie.split(';')[0]}
        self.request('dashboard', 200, headers=headers)
        _, cleared = self.request('logout', 200, {}, headers)
        self.assertIn('; Secure', cleared)
        self.assertIn('Max-Age=0', cleared)
        nonstandard = proxy | {'Host': 'audit.example.invalid:8443', 'Origin': 'https://audit.example.invalid:8443'}
        self.assertIn('; Secure', self.login(nonstandard))
        self.request('login', 401, {'username': 'incus', 'password': PASSWORD}, ADMIN | nonstandard | {'Origin': 'https://audit.example.invalid'})

    def test_public_host_http_and_cross_origin_are_denied(self):
        for headers in (
                {'Host': 'rebound.example.invalid'},
                {'Host': self.host, 'X-Forwarded-Proto': 'http', 'X-Forwarded-For': '203.0.113.7'},
                {'X-Forwarded-Proto': 'https, http'},
                {'Origin': 'null'}, {'Origin': 'https://' + self.host},
                {'Origin': 'http://other.invalid'}, {'Origin': f'http://127.0.0.1:{self.api.server_port + 1}'},
                {'Origin': f'http://{self.host}/'}, {'Sec-Fetch-Site': 'cross-site'},
                {'Sec-Fetch-Site': 'same-site'}):
            with self.subTest(headers=headers):
                _, cookie = self.request('login', 401, {'username': 'incus', 'password': PASSWORD}, ADMIN | headers)
                self.assertIsNone(cookie)
        self.assertEqual(self.api.sessions, {})
        cookie = self.login({'X-Forwarded-Proto': 'http', 'X-Forwarded-For': '127.0.0.1'})
        self.request('logout', 401, {}, ADMIN | {'Cookie': cookie.split(';')[0], 'Origin': 'http://other.invalid'})
        self.request('dashboard', 200, headers={'Cookie': cookie.split(';')[0]})

    def test_auth_runs_before_large_unauthenticated_body_read(self):
        # The body is deliberately absent; the server can reject based on
        # credentials rather than reading/decoding a megabyte of anonymous data.
        self.raw('report', [('Content-Type', 'application/json'), ('Content-Length', '1048576')], b'', 401)
        self.raw('integrations', [('Content-Type', 'application/json'), ('Content-Length', '32768'),
                                  ('X-Audit', '1')], b'', 401)

    def test_report_and_result_size_ceilings_match_proxy(self):
        limits = {'report': 8 * 1024 * 1024, 'inspection/result': inspection.MAX_RESULT_BYTES,
                  'control/result': inspection.MAX_RESULT_BYTES + 4096}
        caddy = (Path(__file__).resolve().parents[1] / 'deploy' / 'Caddyfile').read_text(encoding='utf8')
        self.assertRegex(caddy, r'(?m)^\s*max_size 8388608\s*$')
        for route, limit in limits.items():
            self.assertLessEqual(limit, 8388608)
            for size, status in ((limit, 401), (limit + 1, 400)):
                with self.subTest(route=route, size=size):
                    self.raw(route, [('Content-Type', 'application/json'), ('Content-Length', str(size))], b'', status)

    def test_ambiguous_framing_and_authentication_headers_fail_closed(self):
        body = json.dumps({'username': 'incus', 'password': PASSWORD}).encode()
        base = [('Content-Type', 'application/json'), ('X-Audit', '1')]
        length = ('Content-Length', str(len(body)))
        for extra in ([length, length], [length, ('Content-Length', '0')],
                      [length, ('Transfer-Encoding', 'chunked')], [('Transfer-Encoding', 'chunked')],
                      [('Content-Length', '+' + str(len(body)))], [('Content-Length', '1, 2')],
                      [('Content-Length', '9' * 50)], [length, ('Content-Type', 'application/json')]):
            with self.subTest(extra=extra):
                self.raw('login', base + extra, body, 400)
        for extra in ([('X-Audit', '1')], [('Host', self.host)],
                      [('X-Forwarded-Proto', 'https'), ('X-Forwarded-Proto', 'http')],
                      [('Origin', 'http://' + self.host), ('Origin', 'http://other.invalid')]):
            with self.subTest(extra=extra):
                self.raw('login', base + [length] + extra, body, 401)
        self.raw('login', base + [('Content-Length', str(len(body) + 5))], body, 400)
        self.assertEqual(self.api.sessions, {})

    def test_agent_credentials_and_legacy_report_format(self):
        admin = ADMIN | {'Cookie': self.login().split(';')[0]}
        code = self.request('pair', 200, {'name': 'legacy'}, admin)[0]['code']
        self.request('enroll', 401, {}, admin)
        self.raw('enroll', [('Content-Type', 'application/json'), ('Content-Length', '2'),
                            ('Authorization', 'Bearer ' + code), ('Authorization', 'Bearer wrong')], b'{}', 401)
        bearer = {'Content-Type': 'application/json', 'Authorization': 'Bearer ' + code}
        token = self.request('enroll', 200, {}, bearer)[0]['token']
        self.request('enroll', 401, {}, bearer)
        bearer['Authorization'] = 'Bearer ' + token
        legacy = dict(instances=[], sampled=store.now(), version='0.3.0', arch='amd64')
        self.assertEqual(self.request('report', 200, legacy, bearer)[0], {'interval': 15})
        self.request('report', 401, legacy, admin)
        self.request('dashboard', 401, headers=bearer)
        self.request('pair', 401, {'name': 'another'}, bearer | {'X-Audit': '1'})
        for route, body, headers in (
                ('report', b'{"instances":[],"instances":[]}', bearer),
                ('pair', b'{"name":"a","name":"b"}', admin),
                ('integrations', b'{"service":"ai","fields":{"AI_MODEL":"a","AI_MODEL":"b"}}', admin)):
            self.raw(route, list(headers.items()) + [('Content-Length', str(len(body)))], body, 400)

    def test_login_verification_does_not_hold_session_lock(self):
        def verify(*args):
            self.assertTrue(self.api.lock.acquire(blocking=False))
            self.api.lock.release()
            with self.assertRaises(store.Denied):
                self.api.login('incus', PASSWORD)  # Additional concurrent work is rejected.
            return True
        with patch('controller.auth.verify', side_effect=verify):
            self.login()
        with patch('controller.auth.verify', return_value=False) as verify:
            for _ in range(20):
                with self.assertRaises(store.Denied):
                    self.api.login('incus', 'incorrect')
            with self.assertRaises(store.Denied):
                self.api.login('incus', PASSWORD)
            self.assertEqual(verify.call_count, 20)


class ProxyBoundary(unittest.TestCase):
    def scheme(self, peer, headers, trust=DEFAULT_PROXY_CIDRS, token=None):
        # Test synthetic peer addresses without binding publicly or issuing any
        # external requests. X-Forwarded-For is never accepted as the socket peer.
        handler = object.__new__(Handler)
        handler.client_address = (peer, 1234)
        handler.server = SimpleNamespace(trusted_proxies=tuple(ipaddress.ip_network(x) for x in trust.split(',') if x), proxy_token=token)
        handler.headers = Message()
        for key, value in headers.items():
            handler.headers[key] = value
        return handler.transport()

    def test_compose_proxy_secret_required_in_addition_to_cidr(self):
        token = 'a' * 64
        headers = {'Host':'audit.example.invalid', 'X-Forwarded-Proto':'https'}
        for supplied in ('', 'b'*64, 'bad'):
            with self.subTest(supplied=supplied), self.assertRaises(store.Denied):
                self.scheme('172.20.0.4', headers | {'X-IA-Proxy-Token': supplied}, token=token)
        self.assertEqual(self.scheme('172.20.0.4', headers | {'X-IA-Proxy-Token':token}, token=token), 'https')
        with self.assertRaises(store.Denied):
            self.scheme('203.0.113.8', headers | {'X-IA-Proxy-Token':token}, token=token)
        self.assertEqual(self.scheme('127.0.0.1', {'Host':'127.0.0.1:9786'}, token=token), 'http')

    def test_proxy_peer_trust_uses_socket_address(self):
        headers = {'Host': 'audit.example.invalid', 'X-Forwarded-Proto': 'https', 'X-Forwarded-For': '127.0.0.1'}
        for peer, trust in [('203.0.113.7', DEFAULT_PROXY_CIDRS), ('172.20.0.5', '172.20.0.4/32'),
                            ('127.0.0.1', '')]:
            with self.subTest(peer=peer), self.assertRaises(store.Denied):
                self.scheme(peer, headers, trust)
        self.assertEqual(self.scheme('172.20.0.4', headers, '172.20.0.4/32'), 'https')
        self.assertEqual(self.scheme('fd00::2', headers), 'https')
        self.assertEqual(self.scheme('127.0.0.1', {'Host': 'localhost:9786'}, ''), 'http')
        with self.assertRaises(store.Denied):
            self.scheme('172.20.0.4', {'Host': 'localhost', 'X-Forwarded-For': '127.0.0.1'})
        # Document the residual: private CIDRs alone do not authenticate Caddy.
        self.assertEqual(self.scheme('172.20.0.5', headers), 'https')


class IntegrationBoundary(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.path = Path(folder.name) / 'settings.json'

    def test_https_authority_validation_without_dns(self):
        with patch('socket.getaddrinfo') as dns:
            for good in ('https://provider.invalid/v1', 'https://localhost:8443/v1/',
                         'https://127.0.0.1:8081/v1', 'https://[::1]:8443/dav',
                         'https://private-service/dav/%E4%B8%AD', 'https://10.42.0.2/dav'):
                self.assertEqual(integrations.https(good), good.rstrip('/'))
            for bad in ('http://127.0.0.1/v1', 'https://user:pass@provider.invalid/v1',
                        'https://provider.invalid/?secret=x', 'https://provider.invalid/#secret',
                        'https://provider.invalid:/v1', 'https://provider.invalid:65536/v1',
                        'https://[::1]other.invalid/v1', 'https://provider%2einvalid/v1',
                        'https://provider.invalid//other.invalid/v1', 'https://127.1/v1',
                        'https://0177.0.0.1/v1', 'https://0x7f000001/v1', 'https://2130706433/v1',
                        'https://provider.invalid\n/v1', 'https://provider.invalid\\a'):
                with self.subTest(bad=bad), self.assertRaises(ValueError):
                    integrations.https(bad)
            dns.assert_not_called()

    def test_invalid_legacy_urls_and_non_string_fields_never_echo(self):
        values = {'AI_BASE_URL': 'https://user:legacy-password@provider.invalid/v1',
                  'AI_API_KEY': 'ai-key', 'AI_MODEL': {'nested': 'not-a-public-field'},
                  'DAV_URL': 'https://dav.invalid/?key=legacy-query-secret', 'DAV_PASSWORD': 'dav-key',
                  'TG_TOKEN': 'telegram-key'}
        public = integrations.public(values)
        self.assertEqual(public['ai']['AI_BASE_URL'], '')
        self.assertEqual(public['ai']['AI_MODEL'], '')
        self.assertEqual(public['dav']['DAV_URL'], '')
        for secret in ('ai-key', 'dav-key', 'telegram-key', 'legacy-password', 'legacy-query-secret',
                       'not-a-public-field'):
            self.assertNotIn(secret, json.dumps(public))

    def test_file_fallback_atomic_private_save_and_corrupt_file_rejection(self):
        values = {'AI_API_KEY': 'fake-key', 'AI_BASE_URL': 'https://provider.invalid', 'unknown': 'do-not-store'}
        self.assertEqual(integrations.load(self.path, values), {k: values[k] for k in values if k != 'unknown'})
        integrations.save(self.path, values)
        self.assertEqual(integrations.load(self.path, {}), {'AI_API_KEY': 'fake-key', 'AI_BASE_URL': values['AI_BASE_URL']})
        if os.name == 'posix':
            self.assertEqual(stat.S_IMODE(self.path.stat().st_mode), 0o600)
        self.assertEqual(list(self.path.parent.iterdir()), [self.path])
        for corrupt in (b'[]', b'{"AI_API_KEY":"a","AI_API_KEY":"b"}', b' ' * (integrations.MAX_SETTINGS_BYTES + 1)):
            self.path.write_bytes(corrupt)
            with self.assertRaises(ValueError):
                integrations.load(self.path, values)

    def test_symlink_including_dangling_is_rejected(self):
        target = self.path.parent / 'target.json'
        try:
            self.path.symlink_to(target)
        except (OSError, NotImplementedError):
            self.skipTest('symlink creation is unavailable on this host')
        for exists in (False, True):
            if exists:
                target.write_text('{"AI_API_KEY":"target-key"}', encoding='utf8')
            with self.subTest(exists=exists):
                with self.assertRaises(ValueError):
                    integrations.load(self.path, {'AI_API_KEY': 'legacy-key'})
                with self.assertRaises(ValueError):
                    integrations.save(self.path, {'AI_API_KEY': 'new-key'})
                self.assertEqual(target.exists(), exists)
        self.assertEqual(target.read_text(encoding='utf8'), '{"AI_API_KEY":"target-key"}')

    def test_stored_secrets_only_reuse_at_same_valid_destination(self):
        ai = dict(AI_BASE_URL='https://provider.invalid/v1', AI_MODEL='model', AI_API_KEY='fake-ai-key')
        dav = dict(DAV_URL='https://dav.invalid/path', DAV_USER='user', DAV_PASSWORD='fake-dav-key')
        for group, current, field, changed in (
                ('ai', ai, 'AI_BASE_URL', 'https://provider.invalid/v2'),
                ('dav', dav, 'DAV_URL', 'https://dav.invalid/other'),
                ('dav', dav, 'DAV_USER', 'other')):
            secret = integrations.FIELDS[group][-1]
            draft = current | {secret: ''}
            self.assertEqual(integrations.proposed(current, group, draft)[secret], current[secret])
            with self.assertRaises(ValueError):
                integrations.proposed(current, group, draft | {field: changed})
            with self.assertRaises(ValueError):
                integrations.proposed(current | {secret: 'bad\nsecret'}, group, draft)


if __name__ == '__main__':
    unittest.main()
