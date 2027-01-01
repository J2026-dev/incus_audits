"""Ingress regressions: actual TLS files, local port conflicts and CDN URL choices."""
from contextlib import ExitStack, redirect_stdout
import errno
from io import BytesIO, StringIO
import os
from pathlib import Path
import shutil
import socket
import ssl
import subprocess
import tempfile
import time
import unittest
from unittest.mock import MagicMock, patch
import urllib.error

from deploy import network, wizard


OPENSSL = shutil.which('openssl')
if not OPENSSL and os.name == 'nt':
    candidate = Path(os.environ.get('ProgramFiles', 'C:/Program Files')) / 'Git/mingw64/bin/openssl.exe'
    if candidate.is_file():
        OPENSSL = str(candidate)


class Ingress(unittest.TestCase):
    def test_direct_summary_has_no_cloudflare_guidance(self):
        for selected in ({}, dict(IA_WEB_MODE='direct')):
            with self.subTest(selected=selected), redirect_stdout(StringIO()) as output:
                network.summary(dict(AUDIT_DOMAIN='audit.example.com') | selected)
            self.assertEqual(output.getvalue().splitlines(), [
                '网站及 Agent 配对地址：https://audit.example.com',
                '放行 TCP 80/443；Caddy 自动签发及续期 HTTPS 证书。',
            ])

    def test_cloudflare_summary_separates_hostname_ssl_and_origin_port_rules(self):
        for origin, external in (('18443', None), ('18443', '443'), ('8443', '8443'), ('2053', '2053')):
            values = dict(AUDIT_DOMAIN='audit.example.com', IA_WEB_MODE='cloudflare', IA_ORIGIN_PORT=origin)
            if external:
                values['IA_PUBLIC_PORT'] = external
            with self.subTest(origin=origin, external=external), redirect_stdout(StringIO()) as output:
                network.summary(values)
            lines = output.getvalue().splitlines()
            expected = 'https://audit.example.com' + (':' + external if external not in (None, '443') else '')
            self.assertEqual(lines[0], '网站及 Agent 配对地址：' + expected)
            ssl_rule, = (line for line in lines if line.startswith('配置规则 (Configuration Rule)'))
            self.assertIn('(http.host eq "audit.example.com")', ssl_rule)
            self.assertIn('Full (strict) / Strict', ssl_rule)
            self.assertIn('API ssl="strict"', ssl_rule)
            port_rule, = (line for line in lines if '源站规则 (Origin Rule)' in line)
            self.assertIn('(http.host eq "audit.example.com")', port_rule)
            self.assertIn(f'Destination port（目标端口）设为 {origin}（IA_ORIGIN_PORT）', port_rule)
            self.assertIn('保留原 Host 和 SNI', port_rule)
            self.assertIn('规则 → 概述 → 创建规则 → 配置规则', output.getvalue())
            self.assertIn('不是「源服务器规则」', output.getvalue())
            self.assertIn('填写以下条件及 SSL 设置后点击部署', output.getvalue())
            self.assertIn('若其他子域名依赖 Flexible，可保留全局 Flexible，不改其他子域名', output.getvalue())
            self.assertIn('无需把原有严格模式降级', output.getvalue())
            self.assertIn(f'防火墙/安全组放行 Cloudflare 到源站 TCP {origin}', output.getvalue())
            self.assertIn('DNS 指向实际主控并开启橙云代理', output.getvalue())
            self.assertIn('Always Use HTTPS', output.getvalue())
            self.assertIn('不等同于加密回源', output.getvalue())
            if external in (None, '443'):
                self.assertTrue(port_rule.startswith('源站规则'))
                self.assertNotIn('使用带端口的公开地址', output.getvalue())
            else:
                self.assertTrue(port_rule.startswith('如配置源站规则'))
                self.assertIn(f'未改写端口时 Cloudflare 将回源到同一端口 {origin}', output.getvalue())

    def test_legacy_and_cloudflare_ports_and_public_urls(self):
        legacy = dict(AUDIT_DOMAIN='audit.example.com')
        self.assertEqual(network.published_ports(legacy), {80, 443})
        self.assertEqual(network.public_url(legacy), 'https://audit.example.com')
        with tempfile.TemporaryDirectory() as tmp:
            folder = Path(tmp)
            self.assertEqual(network.compose_file(folder), 'compose.https.yaml')
            (folder / 'compose.env').write_text('IA_WEB_MODE=cloudflare\n')
            self.assertEqual(network.compose_file(folder), 'compose.cloudflare.yaml')
            self.assertEqual(network.compose_args(folder)[-2:], ['-f', 'compose.cloudflare.yaml'])
        cf = legacy | dict(IA_WEB_MODE='cloudflare', IA_ORIGIN_PORT='18443', IA_PUBLIC_PORT='443')
        self.assertEqual(network.published_ports(cf), {18443})
        self.assertEqual(network.public_url(cf), 'https://audit.example.com')
        cf.update(IA_ORIGIN_PORT='8443', IA_PUBLIC_PORT='8443')
        self.assertEqual(network.public_url(cf), 'https://audit.example.com:8443')
        for changes in (dict(IA_PUBLIC_PORT='18443'), dict(IA_PUBLIC_PORT='2087'), dict(IA_ORIGIN_PORT='443'),
                        dict(IA_WEB_MODE='unknown'), dict(IA_ORIGIN_PORT='8443\nUNSAFE=value')):
            with self.subTest(changes=changes), self.assertRaises(ValueError):
                network.public_url(cf | changes)

    def test_origin_port_bounds_and_injection(self):
        for value in ('80', '443', '0', '-1', '65536', '8443:443', '1.5', '8443\n', '1e4', '８４４３', ''):
            with self.subTest(value=value), self.assertRaises(ValueError):
                network.port(value)
        self.assertEqual(network.port('01024'), '1024')
        self.assertEqual(network.port('65535'), '65535')

    def test_conflicting_port_fails_and_existing_listener_is_preserved(self):
        with socket.socket() as busy:
            busy.bind(('127.0.0.1', 0))
            busy.listen()
            selected = str(busy.getsockname()[1])
            values = dict(IA_WEB_MODE='cloudflare', IA_ORIGIN_PORT=selected)
            with self.assertRaisesRegex(ValueError, '无法绑定'):
                network.check_ports(values)
            with patch.object(network, 'running_frontend_ports', return_value={int(selected)}):
                network.check_ports(values, dict(values))
            with patch.object(network, 'running_frontend_ports', return_value=set()):
                with self.assertRaisesRegex(ValueError, '无法绑定'):
                    network.check_ports(values, dict(values))
            self.assertEqual(busy.getsockname()[1], int(selected))

    def test_ipv6_unavailable_during_create_option_or_bind_is_skipped(self):
        values = dict(IA_WEB_MODE='cloudflare', IA_ORIGIN_PORT='18443')
        for phase, code in (('create', errno.EAFNOSUPPORT), ('create', errno.EPROTONOSUPPORT),
                            ('option', errno.ENOPROTOOPT), ('bind', errno.EADDRNOTAVAIL),
                            ('bind', errno.EAFNOSUPPORT)):
            with self.subTest(phase=phase, errno=code):
                ipv4, ipv6 = MagicMock(), MagicMock()
                unavailable = OSError(code, 'IPv6 unavailable')

                def set_option(level, option, value):
                    if (level, option) == (socket.IPPROTO_IPV6, socket.IPV6_V6ONLY):
                        raise unavailable

                if phase == 'option':
                    ipv6.setsockopt.side_effect = set_option
                if phase == 'bind':
                    ipv6.bind.side_effect = unavailable
                with (patch.object(socket, 'has_ipv6', True),
                      patch.object(socket, 'socket', side_effect=[ipv4, unavailable if phase == 'create' else ipv6])):
                    network.check_ports(values)

                ipv4.bind.assert_called_once_with(('0.0.0.0', 18443))
                ipv4.close.assert_called_once_with()
                if phase != 'create':
                    ipv6.close.assert_called_once_with()
                if phase == 'option':
                    ipv6.bind.assert_not_called()

    def test_listener_errors_other_than_unavailable_ipv6_are_not_skipped(self):
        values = dict(IA_WEB_MODE='cloudflare', IA_ORIGIN_PORT='18443')
        for family, code in ((socket.AF_INET, errno.EADDRINUSE), (socket.AF_INET6, errno.EADDRINUSE),
                             (socket.AF_INET, errno.EADDRNOTAVAIL), (socket.AF_INET6, errno.EACCES)):
            with self.subTest(family=family, errno=code):
                ipv4, ipv6 = MagicMock(), MagicMock()
                busy = ipv4 if family == socket.AF_INET else ipv6
                busy.bind.side_effect = OSError(code, 'cannot bind')
                with (patch.object(socket, 'has_ipv6', True),
                      patch.object(socket, 'socket', side_effect=[ipv4, ipv6]),
                      self.assertRaisesRegex(ValueError, 'TCP 18443')):
                    network.check_ports(values)

                ipv4.close.assert_called_once_with()
                if family == socket.AF_INET6:
                    ipv6.bind.assert_called_once_with(('::', 18443))
                    ipv6.close.assert_called_once_with()

    def test_certificate_bundle_cannot_escape_mount(self):
        for name in ('../../secrets', 'bundle-abc', '/tmp/cert', 'bundle-' + 'x' * 32):
            with self.assertRaises(ValueError):
                network.certificate_bundle(dict(IA_TLS_BUNDLE=name))

    def test_unfinished_public_route_is_not_success(self):
        with tempfile.TemporaryDirectory() as tmp:
            folder = Path(tmp)
            (folder / 'compose.env').write_text('AUDIT_DOMAIN=audit.example.com\n')
            with patch.object(network.urllib.request, 'build_opener') as factory:
                factory.return_value.open.side_effect = urllib.error.URLError('offline')
                with self.assertRaisesRegex(ValueError, '公网入口尚未通过'):
                    network.probe(folder)
        self.assertIsNone(network.NoRedirect().redirect_request(None, None, 302, 'Found', {}, 'https://other.invalid'))

    def test_public_probe_rejects_broken_proxy_despite_anonymous_401(self):
        with tempfile.TemporaryDirectory() as tmp:
            folder = Path(tmp)
            (folder / 'compose.env').write_text('AUDIT_DOMAIN=audit.example.com\n')
            for status in (400, 401):
                html = MagicMock()
                html.__enter__.return_value.status = 200
                html.__enter__.return_value.read.return_value = b'<title>Incus Audits</title>'
                denied = urllib.error.HTTPError('https://audit.example.com', 401, '', {}, StringIO(''))
                validation = urllib.error.HTTPError('https://audit.example.com', status, '', {},
                                                    StringIO('{"error":"请求参数不正确"}'))
                with patch.object(network.urllib.request, 'build_opener') as factory, redirect_stdout(StringIO()):
                    factory.return_value.open.side_effect = [html, denied, validation]
                    if status == 401:
                        with self.assertRaisesRegex(ValueError, '公网入口尚未通过'):
                            network.probe(folder)
                    else:
                        network.probe(folder)
                        request = factory.return_value.open.call_args.args[0]
                        self.assertEqual(request.data, b'[]')


class PublicProbe(unittest.TestCase):
    def setUp(self):
        self.stack = ExitStack()
        self.addCleanup(self.stack.close)
        self.values = dict(AUDIT_DOMAIN='audit.example.com', IA_WEB_MODE='cloudflare',
                           IA_ORIGIN_PORT='18443', IA_PUBLIC_PORT='443', IA_TLS_BUNDLE='bundle-' + 'a' * 32)
        self.output = self.stack.enter_context(redirect_stdout(StringIO()))
        self.stack.enter_context(patch.object(network, 'read_env', return_value=self.values))
        self.stack.enter_context(patch.object(network, 'certificate_files'))
        self.stack.enter_context(patch.object(network.socket, 'create_connection'))
        context = self.stack.enter_context(patch.object(network.ssl, 'create_default_context')).return_value
        context.verify_flags = 0
        tls = context.wrap_socket.return_value.__enter__.return_value
        tls.makefile.return_value.__enter__.return_value.readline.return_value = b'HTTP/1.1 200 OK\r\n'
        self.opener = self.stack.enter_context(patch.object(network.urllib.request, 'build_opener')).return_value

    def test_homepage_protocol_signature_is_exact_bounded_and_private(self):
        signature = b'Client sent an HTTP request to an HTTPS server'
        cases = (
            (400, b'<pre>' + signature + b'</pre>', True),
            (400, b'x' * (4096 - len(signature)) + signature, True),
            (400, b'x' * (4097 - len(signature)) + signature, False),
            (400, b'Bad request', False),
            (400, signature[:-1], False),
            (400, signature.lower(), False),
            (502, signature, False),
        )
        for selected, origin, external in (('direct', '18443', '443'), ('cloudflare', '18443', '443'),
                                            ('cloudflare', '8443', '8443')):
            self.values.update(IA_WEB_MODE=selected, IA_ORIGIN_PORT=origin, IA_PUBLIC_PORT=external)
            for status, body, matched in cases:
                with self.subTest(mode=selected, origin=origin, status=status, body=body[:60]):
                    payload = BytesIO(body + b'\nprivate-response-marker\x1b[31m')
                    error = urllib.error.HTTPError('https://private-url.invalid/?secret', status, 'private-reason',
                                                   {'Set-Cookie': 'private-header'}, payload)
                    self.opener.open.reset_mock()
                    self.opener.open.side_effect = error
                    with patch.object(payload, 'read', wraps=payload.read) as read:
                        with self.assertRaises(ValueError) as raised:
                            network.probe(Path('unused-test-config'))
                        if status == 400:
                            read.assert_called_once_with(4096)
                        else:
                            read.assert_not_called()
                    self.assertTrue(payload.closed)
                    message = str(raised.exception)
                    self.assertTrue(message.startswith('公网入口尚未通过'))
                    self.assertEqual('HTTP/HTTPS 协议不匹配签名' in message, matched)
                    if matched:
                        self.assertIn('响应不能确定具体出错环节', message)
                    if matched and selected == 'cloudflare':
                        self.assertIn('本域名是否仍以 Flexible 回源', message)
                        self.assertIn('Configuration Rule', message)
                        self.assertIn('(http.host eq "audit.example.com")', message)
                        self.assertIn('Full (strict) / Strict', message)
                        self.assertIn('API ssl="strict"', message)
                        self.assertIn('保留全局 Flexible，不改其他子域名', message)
                        self.assertIn(f'(Origin Rule) 目标端口应为 {origin}', message)
                        self.assertIn('保留原 Host 和 SNI', message)
                        self.assertIn('Always Use HTTPS 不能代替加密回源', message)
                    else:
                        self.assertNotIn('Flexible', message)
                        self.assertNotIn('Configuration Rule', message)
                        self.assertNotIn('Origin Rule', message)
                    for private in ('private-response-marker', 'private-url', 'private-reason', 'private-header', '\x1b'):
                        self.assertNotIn(private, message + self.output.getvalue())
                    self.opener.open.assert_called_once_with(network.public_url(self.values) + '/', timeout=12)

    def test_cloudflare_client_block_requires_exact_bounded_homepage_signature(self):
        for body, ray, match in ((b'error code: 1010\n', True, True), (b'error code: 1010', True, True),
                                 (b'error code: 1010\r\n', True, True), (b'error code: 1010', False, False),
                                 (b'error code: 10100', True, False), (b'error code: 1009', True, False),
                                 (b'error code: 1010\nprivate-body' + b'x' * 4096, True, False)):
            with self.subTest(body=body[:24], ray=ray):
                payload = BytesIO(body)
                headers = {'CF-Ray': 'private-ray'} if ray else {}
                self.opener.open.reset_mock()
                self.opener.open.side_effect = urllib.error.HTTPError('https://private.invalid', 403, '', headers, payload)
                with patch.object(payload, 'read', wraps=payload.read) as read:
                    with self.assertRaisesRegex(ValueError, '^公网入口尚未通过') as raised:
                        network.probe(Path('unused-test-config'))
                    if ray:
                        read.assert_called_once_with(64)
                    else:
                        read.assert_not_called()
                self.assertTrue(payload.closed)
                self.opener.open.assert_called_once()
                msg = str(raised.exception)
                self.assertEqual('Cloudflare 1010' in msg, match)
                self.assertNotIn('private', msg + self.output.getvalue())
                self.assertNotIn('Flexible', msg)

    def test_unreadable_homepage_error_uses_generic_private_diagnostic(self):
        payload = BytesIO()
        self.opener.open.side_effect = urllib.error.HTTPError('https://audit.example.com/', 400, '', {}, payload)
        with patch.object(payload, 'read', side_effect=OSError('private-read-error')):
            with self.assertRaisesRegex(ValueError, '^公网入口尚未通过') as raised:
                network.probe(Path('unused-test-config'))
        self.assertNotIn('协议不匹配签名', str(raised.exception))
        self.assertNotIn('private-read-error', str(raised.exception))
        self.assertTrue(payload.closed)

    def test_api_401_and_login_validation_400_are_preserved_without_signature_diagnosis(self):
        signature = b'Client sent an HTTP request to an HTTPS server'
        for origin, external in (('18443', '443'), ('8443', '8443')):
            self.values.update(IA_ORIGIN_PORT=origin, IA_PUBLIC_PORT=external)
            url = network.public_url(self.values)
            for broken in (None, 'dashboard', 'login'):
                with self.subTest(external=external, broken=broken):
                    html = MagicMock()
                    html.__enter__.return_value.status = 200
                    html.__enter__.return_value.read.return_value = b'<title>Incus Audits</title>'
                    dashboard = urllib.error.HTTPError(url, 400 if broken == 'dashboard' else 401, '', {}, BytesIO(signature))
                    login_body = signature if broken == 'login' else '{"error":"请求参数不正确"}'.encode('utf8')
                    login = urllib.error.HTTPError(url, 400, '', {}, BytesIO(login_body))
                    self.opener.open.reset_mock()
                    self.opener.open.side_effect = [html, dashboard, login]
                    if broken:
                        with self.assertRaisesRegex(ValueError, '^公网入口尚未通过') as raised:
                            network.probe(Path('unused-test-config'))
                        self.assertNotIn('协议不匹配签名', str(raised.exception))
                        self.assertNotIn('Flexible', str(raised.exception))
                    else:
                        network.probe(Path('unused-test-config'))
                    self.assertEqual(self.opener.addheaders, [('User-Agent', 'Incus-Audits-Probe/1.0')])
                    calls = self.opener.open.call_args_list
                    self.assertEqual(calls[0].args[0], url + '/')
                    self.assertEqual(calls[1].args[0].full_url, url + '/api/v1/dashboard')
                    if broken != 'dashboard':
                        request = calls[2].args[0]
                        self.assertEqual(request.full_url, url + '/api/v1/login')
                        self.assertEqual(request.data, b'[]')
                        self.assertEqual(request.get_header('Origin'), url)
                    self.assertTrue(dashboard.closed)
                    if broken != 'dashboard':
                        self.assertTrue(login.closed)
                    login.close()


@unittest.skipUnless(OPENSSL, 'requires OpenSSL to create ephemeral test certificates')
class OriginTLS(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.temp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(cls.temp.cleanup)
        cls.root = Path(cls.temp.name)
        for prefix, names in (('valid', 'DNS:audit.example.com,DNS:*.nested.example.com'), ('other', 'DNS:other.example.com')):
            args = [OPENSSL, 'req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-days', '2',
                    '-subj', '/CN=local-test', '-addext', 'subjectAltName=' + names,
                    '-keyout', str(cls.root / (prefix + '.key')), '-out', str(cls.root / (prefix + '.crt'))]
            subprocess.run(args, check=True, capture_output=True, timeout=25)

    def test_certificates_pair_hostname_expiration_and_private_data(self):
        cert, key = self.root / 'valid.crt', self.root / 'valid.key'
        self.assertEqual(network.certificate_files(str(cert), str(key), 'audit.example.com'),
                         (cert.read_text(), key.read_text()))
        network.certificate_files(str(cert), str(key), 'one.nested.example.com')
        for host in ('nested.example.com', 'one.two.nested.example.com', 'other.example.com'):
            with self.assertRaisesRegex(ValueError, 'SAN'):
                network.certificate_files(str(cert), str(key), host)
        with self.assertRaisesRegex(ValueError, '不匹配'):
            network.certificate_files(str(cert), str(self.root / 'other.key'), 'audit.example.com')
        with patch.object(network.time, 'time', return_value=time.time() + 4 * 86400):
            with self.assertRaisesRegex(ValueError, '过期'):
                network.certificate_files(str(cert), str(key), 'audit.example.com')
        with self.assertRaisesRegex(ValueError, '无法读取'):
            network.certificate_files(str(self.root / 'absent.crt'), str(key), 'audit.example.com')
        with self.assertRaisesRegex(ValueError, '绝对路径'):
            network.certificate_files('relative.crt', str(key), 'audit.example.com')

    def test_import_reconfigure_keeps_bundle_and_public_port(self):
        with tempfile.TemporaryDirectory() as tmp, redirect_stdout(StringIO()) as output:
            folder = Path(tmp)
            cert, key = self.root / 'valid.crt', self.root / 'valid.key'
            secret = 'test-only-admin-password'
            def save(path, body, owner=0):
                path.write_text(body, encoding='utf8')
            with (patch.object(wizard, 'save', side_effect=save), patch.object(network, 'check_ports'),
                  patch.object(wizard, 'prompt_password', return_value=secret),
                  patch('builtins.input', side_effect=['audit.example.com', '2', '', '2', '', '2', str(cert), str(key), '', '', '', ''])):
                wizard.configure(folder)
            before = network.read_env(folder)
            self.assertEqual(before['IA_PUBLIC_PORT'], '8443')
            self.assertEqual(before['IA_ORIGIN_PORT'], '8443')
            bundle = folder / 'tls' / network.certificate_bundle(before)
            self.assertEqual((bundle / 'origin.key').read_text(), key.read_text())
            self.assertNotIn(key.read_text(), (folder / 'compose.env').read_text())
            self.assertNotIn(key.read_text(), output.getvalue())
            self.assertIn('「配置规则」决定 HTTPS 加密回源', output.getvalue())
            self.assertIn('「源服务器规则」决定回源目标端口', output.getvalue())
            self.assertIn('规则 → 概述 → 创建规则 → 配置规则', output.getvalue())
            with (patch.object(wizard, 'save', side_effect=save), patch.object(network, 'check_ports'),
                  patch('builtins.input', side_effect=[''] * 9)):
                wizard.configure(folder)
            self.assertEqual(network.read_env(folder), before)
            self.assertEqual(list((folder / 'tls').iterdir()), [bundle])
            if os.name != 'nt':
                self.assertEqual(bundle.stat().st_mode & 0o777, 0o700)

    def test_bad_certificate_does_not_replace_existing_config(self):
        with tempfile.TemporaryDirectory() as tmp:
            folder = Path(tmp)
            (folder / 'compose.env').write_text('AUDIT_DOMAIN=audit.example.com\n')
            before = (folder / 'compose.env').read_bytes()
            with (patch('builtins.input', side_effect=['', '2', '8443', '1',
                                                     '2', str(self.root / 'other.crt'), str(self.root / 'other.key')]),
                  redirect_stdout(StringIO()), self.assertRaises(StopIteration)):
                wizard.configure(folder)
            self.assertEqual((folder / 'compose.env').read_bytes(), before)
            self.assertFalse((folder / 'tls').exists())

    def test_paste_normalizes_crlf_and_certificate_chain_and_cleans_staging(self):
        cert, key = ((self.root / ('valid.' + ext)).read_text() for ext in ('crt', 'key'))
        # A PEM bundle may include an intermediate/root certificate after the leaf.
        chain = cert + (self.root / 'other.crt').read_text()
        validate = network.certificate_files
        observed = []
        def inspect(cert_path, key_path, host):
            paths = [Path(cert_path), Path(key_path)]
            observed.extend(paths)
            if os.name != 'nt':
                self.assertEqual(paths[0].parent.stat().st_mode & 0o777, 0o700)
                self.assertEqual([path.stat().st_mode & 0o777 for path in paths], [0o600, 0o600])
            return validate(cert_path, key_path, host)
        with patch.object(network, 'certificate_files', side_effect=inspect):
            self.assertEqual(network.certificate_text(chain.replace('\n', '\r\n'), key, 'audit.example.com'),
                             (chain, key))
        self.assertTrue(observed)
        self.assertFalse(observed[0].parent.exists())
        observed.clear()
        with patch.object(network, 'certificate_files', side_effect=inspect):
            with self.assertRaisesRegex(ValueError, '不匹配') as raised:
                network.certificate_text(cert, (self.root / 'other.key').read_text(), 'audit.example.com')
        self.assertNotIn(key, str(raised.exception))
        self.assertFalse(observed[0].parent.exists())

    def test_invalid_paste_rejected_without_staging_private_material(self):
        for body in ('', ' \r\n ', 'x' * (network.PEM_LIMIT + 1), '\x00PEM', '\x1b[31m', '中文', '\x7f'):
            for cert, key in ((body, 'key'), ('cert', body)):
                with (self.subTest(body=repr(body[:20])), patch.object(network.tempfile, 'TemporaryDirectory') as staging,
                      self.assertRaises(ValueError)):
                    network.certificate_text(cert, key, 'audit.example.com')
                staging.assert_not_called()

    def test_staging_write_failure_or_interruption_cleans_private_directory(self):
        directory_factory, original_open = network.tempfile.TemporaryDirectory, network.os.open
        cert, key = ((self.root / ('valid.' + ext)).read_text() for ext in ('crt', 'key'))
        for action in ('write-failure', 'interrupt'):
            with self.subTest(action=action):
                staged = []
                def staging(*args, **kwargs):
                    result = directory_factory(*args, **kwargs)
                    staged.append(Path(result.name))
                    return result
                def write(path, *args, **kwargs):
                    if action == 'write-failure' and str(path).endswith('origin.key'):
                        raise PermissionError('private-error-marker')
                    return original_open(path, *args, **kwargs)
                original_validate = network.certificate_files
                def validate(*args):
                    if action == 'interrupt':
                        raise KeyboardInterrupt
                    return original_validate(*args)
                with (patch.object(network.tempfile, 'TemporaryDirectory', side_effect=staging),
                      patch.object(network.os, 'open', side_effect=write),
                      patch.object(network, 'certificate_files', side_effect=validate),
                      self.assertRaises(ValueError if action == 'write-failure' else KeyboardInterrupt) as raised):
                    network.certificate_text(cert, key, 'audit.example.com')
                self.assertNotIn('private-error-marker', str(raised.exception))
                self.assertTrue(staged)
                self.assertFalse(staged[0].exists())

    def test_encrypted_paste_never_prompts_for_password(self):
        with tempfile.TemporaryDirectory() as tmp:
            encrypted = Path(tmp) / 'encrypted.key'
            subprocess.run([OPENSSL, 'pkey', '-in', str(self.root / 'valid.key'), '-aes256',
                            '-passout', 'stdin', '-out', str(encrypted)],
                           input=b'ephemeral-test-password\n', check=True, capture_output=True, timeout=15)
            with self.assertRaisesRegex(ValueError, '未加密'):
                network.certificate_text((self.root / 'valid.crt').read_text(), encrypted.read_text(), 'audit.example.com')

    @unittest.skipUnless(hasattr(os, 'geteuid') and os.geteuid() == 0, 'requires POSIX root file ownership')
    def test_paste_final_install_uses_real_private_permissions(self):
        cert, key = ((self.root / ('valid.' + ext)).read_text() for ext in ('crt', 'key'))
        with tempfile.TemporaryDirectory() as tmp, redirect_stdout(StringIO()):
            folder = Path(tmp)
            with (patch.object(network, 'check_ports'),
                  patch.object(wizard, 'prompt_password', return_value='test-only-admin-password'),
                  patch.object(wizard, 'paste_certificates', return_value=(cert, key)),
                  patch('builtins.input', side_effect=['audit.example.com', '2', '', '', '', '', '', '', ''])):
                wizard.configure(folder)
            bundle = folder / 'tls' / network.certificate_bundle(network.read_env(folder))
            for directory in (folder / 'tls', bundle):
                self.assertEqual(directory.stat().st_mode & 0o777, 0o700)
                self.assertEqual(directory.stat().st_uid, 0)
            for name in ('origin.crt', 'origin.key'):
                meta = (bundle / name).stat()
                self.assertEqual(meta.st_mode & 0o777, 0o600)
                self.assertEqual(meta.st_uid, 0)

    def test_paste_installs_and_reuses_private_bundle_without_secrets_in_config(self):
        cert, key = ((self.root / ('valid.' + ext)).read_text() for ext in ('crt', 'key'))
        with tempfile.TemporaryDirectory() as tmp, redirect_stdout(StringIO()) as output:
            folder = Path(tmp)
            def save(path, body, owner=0):
                path.write_text(body, encoding='utf8')
            with (patch.object(wizard, 'save', side_effect=save), patch.object(network, 'check_ports'),
                  patch.object(wizard, 'prompt_password', return_value='test-only-admin-password'),
                  patch.object(wizard, 'paste_certificates', return_value=(cert, key)) as pasted,
                  patch('builtins.input', side_effect=['audit.example.com', '2', '', '', '', '', '', '', ''])):
                wizard.configure(folder)
            pasted.assert_called_once()
            before = network.read_env(folder)
            bundle = folder / 'tls' / network.certificate_bundle(before)
            self.assertEqual((bundle / 'origin.crt').read_text(), cert)
            self.assertEqual((bundle / 'origin.key').read_text(), key)
            with (patch.object(wizard, 'save', side_effect=save), patch.object(network, 'check_ports'),
                  patch.object(wizard, 'paste_certificates', return_value=(cert, key)),
                  patch('builtins.input', side_effect=['', '', '', '', '1', '', '', ''])):
                wizard.configure(folder)
            self.assertEqual(network.read_env(folder), before)
            self.assertEqual(list((folder / 'tls').iterdir()), [bundle])
            for path in (folder / 'compose.env', folder / 'config.json'):
                self.assertNotIn(key, path.read_text())
                self.assertNotIn(cert, path.read_text())
            self.assertNotIn(key, output.getvalue())
            self.assertNotIn(cert, output.getvalue())

    def test_failed_or_cancelled_paste_preserves_existing_configuration(self):
        cert = (self.root / 'valid.crt').read_text()
        for action in ('bad', 'cancel'):
            with self.subTest(action=action), tempfile.TemporaryDirectory() as tmp:
                folder = Path(tmp)
                bundle = folder / 'tls' / ('bundle-' + 'a' * 32)
                bundle.mkdir(parents=True)
                (bundle / 'origin.crt').write_text(cert)
                (bundle / 'origin.key').write_text((self.root / 'valid.key').read_text())
                (folder / 'compose.env').write_text('AUDIT_DOMAIN=audit.example.com\nIA_TLS_BUNDLE=' + bundle.name + '\n')
                before = {path: path.read_bytes() for path in folder.rglob('*') if path.is_file()}
                failure = SystemExit if action == 'cancel' else StopIteration
                with (patch('builtins.input', side_effect=['', '2', '', '', '1']), redirect_stdout(StringIO()),
                      patch.object(wizard, 'paste_certificates',
                                   **({'side_effect': SystemExit('cancelled')} if action == 'cancel' else
                                      {'return_value': (cert, (self.root / 'other.key').read_text())})),
                      self.assertRaises(failure)):
                    wizard.configure(folder)
                self.assertEqual({path: path.read_bytes() for path in folder.rglob('*') if path.is_file()}, before)
