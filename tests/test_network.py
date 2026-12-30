"""Ingress regressions: actual TLS files, local port conflicts and CDN URL choices."""
from contextlib import redirect_stdout
from io import StringIO
import os
from pathlib import Path
import shutil
import socket
import ssl
import subprocess
import tempfile
import time
import unittest
from unittest.mock import patch
import urllib.error

from deploy import network, wizard


OPENSSL = shutil.which('openssl')
if not OPENSSL and os.name == 'nt':
    candidate = Path(os.environ.get('ProgramFiles', 'C:/Program Files')) / 'Git/mingw64/bin/openssl.exe'
    if candidate.is_file():
        OPENSSL = str(candidate)


class Ingress(unittest.TestCase):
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
        from unittest.mock import MagicMock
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
