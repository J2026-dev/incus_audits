"""Optional real Caddy/Compose ingress checks, all bound to loopback.

Set IA_TEST_CADDY and IA_TEST_COMPOSE to verified local executables.
No Docker daemon, Cloudflare account or external network is used.
"""
import http.client
from contextlib import redirect_stdout
from io import BytesIO, StringIO
import json
import os
from pathlib import Path
import socket
import ssl
import subprocess
import tempfile
import threading
import time
import unittest
from unittest.mock import patch
import urllib.error
import urllib.parse
import urllib.response

from audit import auth
from controller import Controller
from deploy import network
from tools import build_frontend
from test_network import OPENSSL


ROOT = Path(__file__).resolve().parents[1]
CADDY = os.getenv('IA_TEST_CADDY')
COMPOSE = os.getenv('IA_TEST_COMPOSE')


@unittest.skipUnless(COMPOSE, 'set IA_TEST_COMPOSE for actual Compose merge checks')
class ComposeIngress(unittest.TestCase):
    def test_published_ports_and_certificate_mounts(self):
        env = dict(os.environ, AUDIT_DOMAIN='audit.example.com', PG_ROOT_PASSWORD='test-only',
                   PG_APP_PASSWORD='test-only', IA_PROXY_TOKEN='a' * 64,
                   IA_TLS_BUNDLE='bundle-' + 'b' * 32, IA_ORIGIN_PORT='18443')
        for extra, ports in (('compose.https.yaml', {80, 443}), ('compose.cloudflare.yaml', {18443})):
            with self.subTest(mode=extra):
                result = subprocess.run([COMPOSE, '-f', str(ROOT / 'compose.yaml'), '-f', str(ROOT / extra),
                                         'config', '--format', 'json'], env=env, capture_output=True,
                                        timeout=25, check=True)
                services = json.loads(result.stdout)['services']
                self.assertEqual({int(p['published']) for p in services['frontend']['ports']}, ports)
                self.assertNotIn('ports', services['api'])
                self.assertNotIn('ports', services['postgres'])
                mounts = services['frontend']['volumes']
                caddy, = (v for v in mounts if v['target'] == '/etc/caddy/Caddyfile')
                self.assertTrue(caddy['read_only'])
                if 'cloudflare' in extra:
                    self.assertTrue(caddy['source'].endswith('Caddyfile.cloudflare'))
                    tls, = (v for v in mounts if v['target'] == '/run/origin-tls')
                    self.assertTrue(tls['read_only'])
                    self.assertFalse(tls.get('bind', {}).get('create_host_path', False))
                    self.assertFalse(any(v['target'] == '/run/origin-tls' for v in services['api']['volumes']))


@unittest.skipUnless(CADDY and OPENSSL, 'set IA_TEST_CADDY and install OpenSSL for actual loopback TLS checks')
class CaddyIngress(unittest.TestCase):
    def test_origin_tls_and_proxy_auth_with_default_and_explicit_public_port(self):
        with tempfile.TemporaryDirectory() as tmp:
            folder = Path(tmp)
            public = folder / 'public'
            build_frontend.publish(build_frontend.build(), public)
            cert, key = folder / 'origin.crt', folder / 'origin.key'
            subprocess.run([OPENSSL, 'req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-days', '2',
                            '-subj', '/CN=local-test', '-addext', 'subjectAltName=DNS:audit.example.com',
                            '-keyout', str(key), '-out', str(cert)], capture_output=True, check=True, timeout=25)
            env = dict(os.environ, AUDIT_DOMAIN='audit.example.com', IA_PROXY_TOKEN='a' * 64,
                       IA_TLS_BUNDLE='bundle-' + 'b' * 32)
            adapted = subprocess.run([CADDY, 'adapt', '--config', str(ROOT / 'deploy/Caddyfile.cloudflare'),
                                      '--adapter', 'caddyfile'], env=env, capture_output=True, check=True, timeout=15)
            config = json.loads(adapted.stdout)
            self.assertTrue(config['apps']['http']['servers'])
            with Controller(folder / 'test.sqlite3', '', 0,
                            {'ADMIN_PASSWORD_HASH': auth.encode('test-only-admin-password'),
                             'IA_PROXY_TOKEN': 'a' * 64, 'TRUSTED_PROXY_CIDRS': '127.0.0.0/8'}) as app:
                thread = threading.Thread(target=app.serve_forever, daemon=True)
                thread.start()
                # Caddy enables QUIC as well as TCP. Windows may allow an
                # ephemeral TCP port but reserve the same UDP port for WSL/
                # Hyper-V. Select a port usable by both; do not mask startup
                # failures or disable the deployed protocol configuration.
                for _ in range(32):
                    with socket.socket() as reserve, socket.socket(type=socket.SOCK_DGRAM) as udp:
                        reserve.bind(('127.0.0.1', 0))
                        origin_port = reserve.getsockname()[1]
                        try:
                            udp.bind(('127.0.0.1', origin_port))
                        except OSError:
                            continue
                        break
                else:
                    self.fail('No loopback port available for both TCP and UDP')
                config['admin'] = {'disabled': True}
                config['storage'] = {'module': 'file_system', 'root': str(folder / 'caddy-data')}
                tls_cert, = config['apps']['tls']['certificates']['load_files']
                tls_cert.update(certificate=str(cert), key=str(key))
                for server in config['apps']['http']['servers'].values():
                    server['listen'] = [f'127.0.0.1:{origin_port}']
                def replace(value):
                    if isinstance(value, dict):
                        for k, v in value.items():
                            value[k] = replace(v)
                    elif isinstance(value, list):
                        return [replace(v) for v in value]
                    elif isinstance(value, str):
                        if value == 'api:9786':
                            return f'127.0.0.1:{app.server_port}'
                        if value == '/srv/.local/public':
                            return str(public)
                    return value
                replace(config)
                file = folder / 'caddy.json'
                file.write_text(json.dumps(config), encoding='utf8')
                log = folder / 'caddy.log'
                try:
                    with log.open('wb') as output:
                        process = subprocess.Popen([CADDY, 'run', '--config', str(file)], env=env,
                                                   stdout=output, stderr=output, stdin=subprocess.DEVNULL)
                        try:
                            deadline = time.monotonic() + 12
                            while True:
                                if process.poll() is not None:
                                    self.fail('Caddy exited before starting: ' + log.read_text(encoding='utf8'))
                                try:
                                    with socket.create_connection(('127.0.0.1', origin_port), timeout=0.3):
                                        break
                                except OSError:
                                    if time.monotonic() >= deadline:
                                        self.fail('Caddy startup deadline exceeded')
                                    time.sleep(0.05)
                            for host in ('audit.example.com', 'audit.example.com:8443'):
                                with self.subTest(host=host):
                                    self.assertEqual(self.request(origin_port, cert, host, '/')[0], 200)
                                    self.assertEqual(self.request(origin_port, cert, host, '/api/v1/dashboard')[0], 401)
                                    code, body = self.request(origin_port, cert, host, '/api/v1/login', b'[]')
                                    self.assertEqual(code, 400)
                                    self.assertEqual(json.loads(body)['error'], network.PARAMETER_ERROR)
                                    code, body = self.request(origin_port, cert, host, '/api/v1/login',
                                                             b'{"username":"incus","password":"test-only-admin-password"}')
                                    self.assertEqual(code, 200)
                            # Exercise the real network probe against this local
                            # TLS origin. Only public DNS routing is replaced.
                            bundle = 'bundle-' + 'b' * 32
                            imported = folder / 'tls' / bundle
                            imported.mkdir(parents=True)
                            (imported / 'origin.crt').write_bytes(cert.read_bytes())
                            (imported / 'origin.key').write_bytes(key.read_bytes())
                            (folder / 'compose.env').write_text(
                                'AUDIT_DOMAIN=audit.example.com\nIA_WEB_MODE=cloudflare\n'
                                f'IA_ORIGIN_PORT={origin_port}\nIA_PUBLIC_PORT=443\nIA_TLS_BUNDLE={bundle}\n')
                            test = self
                            class LoopbackOpener:
                                def open(self, request, timeout=None):
                                    url = request if isinstance(request, str) else request.full_url
                                    data = None if isinstance(request, str) else request.data
                                    parsed = urllib.parse.urlsplit(url)
                                    code, body = test.request(origin_port, cert, parsed.netloc, parsed.path, data)
                                    if code >= 400:
                                        raise urllib.error.HTTPError(url, code, '', {}, BytesIO(body))
                                    return urllib.response.addinfourl(BytesIO(body), {}, url, code)
                            with patch.object(network.urllib.request, 'build_opener', return_value=LoopbackOpener()):
                                with redirect_stdout(StringIO()) as output:
                                    network.probe(folder)
                                self.assertIn('本机高位端口', output.getvalue())
                                self.assertIn('API 代理链', output.getvalue())
                                app.proxy_token = 'b' * 64
                                with redirect_stdout(StringIO()), self.assertRaisesRegex(ValueError, '公网入口尚未通过'):
                                    network.probe(folder)
                        finally:
                            process.terminate()
                            process.wait(timeout=10)
                finally:
                    app.shutdown()
                    thread.join(timeout=5)

    @staticmethod
    def request(port, certificate, host, path, data=None):
        context = ssl.create_default_context(cafile=str(certificate))
        with socket.create_connection(('127.0.0.1', port), timeout=5) as raw:
            with context.wrap_socket(raw, server_hostname='audit.example.com') as stream:
                headers = (f'{"POST" if data is not None else "GET"} {path} HTTP/1.1\r\n'
                           f'Host: {host}\r\nOrigin: https://{host}\r\nX-Audit: 1\r\n'
                           'Sec-Fetch-Site: same-origin\r\nConnection: close\r\n')
                if data is not None:
                    headers += f'Content-Type: application/json\r\nContent-Length: {len(data)}\r\n'
                stream.sendall((headers + '\r\n').encode('ascii') + (data or b''))
                response = http.client.HTTPResponse(stream)
                response.begin()
                return response.status, response.read(262144)
