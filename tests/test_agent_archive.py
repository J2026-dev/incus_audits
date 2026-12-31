"""Synthetic archive checks. Linux integration tests contact only 127.0.0.1.

python3 -B -m unittest discover -s tests -p test_agent_archive.py -v
"""
import base64
from dataclasses import replace
import hashlib
from http.server import BaseHTTPRequestHandler, HTTPServer
import os
from pathlib import Path
import shutil
import ssl
import subprocess
import sys
import tempfile
import threading
import time
from types import SimpleNamespace
import unittest
from unittest.mock import patch
from xml.etree import ElementTree as ET

import agent_archive as archive
from agent_backup import BackupConfig, CHUNK, WebDAVConfig


NAME = 'ia-backup-' + 'a' * 64 + '.tar.gz'
OTHER = NAME.replace('a' * 64, 'b' * 64)
DATA = bytes(range(256)) * (CHUNK // 128) + b'synthetic-tail'
ARTIFACT = dict(object_name=NAME, size_bytes=len(DATA), sha256=hashlib.sha256(DATA).hexdigest())
COLLECTION = '<resourcetype><collection/></resourcetype>'
QUOTA = '<quota-used-bytes>123</quota-used-bytes><quota-available-bytes>0</quota-available-bytes>'
DAV = SimpleNamespace(path='/host/archives', host='example.invalid', port=443)
BASE = DAV.path + '/'
OPENSSL = shutil.which('openssl')


def group(properties, status='HTTP/1.1 200 OK'):
    return f'<propstat><prop>{properties}</prop><status>{status}</status></propstat>'


def entry(href, properties='<resourcetype/>', extra=''):
    return f'<response><href>{href}</href>{group(properties)}{extra}</response>'


def listing(*entries):
    return ('<multistatus xmlns="DAV:">' + ''.join(entries) + '</multistatus>').encode()


class CatalogParsing(unittest.TestCase):
    def test_only_exact_children_and_same_origin(self):
        paths = ['other-file.txt', BASE + 'private.xml', NAME, BASE + NAME + '/',
                 BASE + 'sub/' + NAME, BASE + '../' + NAME, BASE + './' + NAME,
                 BASE + '/' + NAME, BASE + '%2e%2e/' + NAME, BASE + NAME + '?',
                 BASE + NAME + '#fragment', BASE + NAME + ' ', BASE + NAME + '\n',
                 BASE + NAME.upper(), BASE + NAME.replace('a' * 64, 'A' * 64),
                 BASE + NAME.replace('ia-', '%69a-'), BASE + NAME.replace('.tar', 'Xtar'),
                 '/archives/' + NAME, '/prefix' + BASE + NAME, '//' + DAV.host + BASE + NAME,
                 'http://' + DAV.host + BASE + NAME, 'https://user@' + DAV.host + BASE + NAME,
                 'https://' + DAV.host + ':444' + BASE + NAME, 'https://other.invalid' + BASE + NAME,
                 'https://[broken' + BASE + NAME, 'https://' + DAV.host + BASE + NAME + '?token=private']
        body = listing(entry(BASE, COLLECTION), *(entry(path, '<resourcetype/>' + QUOTA) for path in paths),
                       entry('https://EXAMPLE.invalid:443' + BASE + OTHER), entry(BASE + OTHER))
        self.assertEqual(archive._parse(DAV, body), dict(
            objects=[dict(object_name=OTHER, size_bytes=None, modified=None)],
            quota_used=None, quota_available=None, truncated=False))

    def test_only_direct_successful_dav_properties(self):
        href = f'<href>{BASE}{NAME}</href>'
        wrong = [entry(BASE + NAME, COLLECTION), entry(BASE + NAME, '<resourcetype><redirectref/></resourcetype>'),
                 entry(BASE + NAME, '<resourcetype xmlns="other:"/>'), entry(BASE + NAME, QUOTA),
                 entry(BASE + NAME, '<wrapper><getcontentlength>2</getcontentlength></wrapper>'),
                 entry(BASE + NAME, extra='<href>/ambiguous</href>'),
                 entry(BASE + NAME, extra='<status>HTTP/1.1 302 Found</status>'),
                 entry(BASE + NAME, extra='<location><href>/other</href></location>'),
                 '<response>' + href + '<prop><getcontentlength>2</getcontentlength></prop></response>',
                 '<response>' + href + '<propstat><prop><resourcetype/></prop></propstat></response>',
                 '<response>' + href + '<propstat><prop><resourcetype/></prop><status>HTTP/1.1 200 OK</status>'
                 '<status>HTTP/1.1 403 Forbidden</status></propstat></response>',
                 '<wrapper>' + entry(BASE + NAME) + '</wrapper>',
                 entry(BASE + NAME).replace('<response>', '<response xmlns="other:">')]
        for status in ('HTTP/1.1 404 Not Found', 'HTTP/1.1 302 Found', '200', 'HTTP/1.1 2000 OK',
                       'HTTP/1.1 403 200 OK'):
            wrong.append('<response>' + href + group('<resourcetype/>', status) + '</response>')
        for invalid in wrong:
            with self.subTest(invalid=invalid):
                body = listing(entry(BASE, COLLECTION), invalid)
                self.assertEqual(archive._parse(DAV, body)['objects'], [])

    def test_unknown_quota_is_not_zero_and_child_values_do_not_leak(self):
        for value in ('-1', 'infinite', '1.5', '9223372036854775808', '', '9' * 5000):
            with self.subTest(value=value[:24]):
                body = listing(entry(BASE, COLLECTION + f'<quota-used-bytes>{value}</quota-used-bytes>',
                                     group(QUOTA, 'HTTP/1.1 404 Not Found')),
                               entry('/other/', COLLECTION + QUOTA),
                               entry(BASE + NAME, QUOTA + '<getcontentlength>-1</getcontentlength>'
                                     '<getlastmodified>not a date</getlastmodified>'))
                self.assertEqual(archive._parse(DAV, body), dict(
                    objects=[dict(object_name=NAME, size_bytes=None, modified=None)],
                    quota_used=None, quota_available=None, truncated=False))

    def test_unrelated_multistatus_is_not_an_empty_directory(self):
        with self.assertRaises(ValueError):
            archive._parse(DAV, listing(entry('/elsewhere/', COLLECTION)))
        row = entry(BASE + NAME, '<getlastmodified>Wed, 31 Dec 1969 23:00:00 GMT</getlastmodified>')
        self.assertIsNone(archive._parse(DAV, listing(row))['objects'][0]['modified'])

    def test_no_dtd_including_utf16(self):
        xml = '<!DOCTYPE multistatus [<!ENTITY x "123">]>' + listing(entry(BASE, COLLECTION)).decode()
        for encoding in ('utf-8', 'utf-16'):
            with self.assertRaises(ValueError):
                archive._parse(DAV, xml.encode(encoding))

    def test_tree_limits_apply_even_to_ignored_elements(self):
        for extra in ('<x/>' * 65536, '<x xmlns="urn:' + 'x' * 1024 + '"/>'):
            with self.assertRaises(ValueError):
                archive._parse(DAV, listing(entry(BASE, COLLECTION), extra))

    def test_exact_cap_and_duplicate_not_truncated(self):
        rows = [entry(BASE + f'ia-backup-{i:064x}.tar.gz') for i in range(256)]
        result = archive._parse(DAV, listing(*rows, rows[-1], entry(BASE + 'other')))
        self.assertEqual(len(result['objects']), 256)
        self.assertFalse(result['truncated'])


class _Peer(BaseHTTPRequestHandler):
    protocol_version = 'HTTP/1.1'

    def log_message(self, *args):
        pass

    def handle_request(self):
        body = self.rfile.read(int(self.headers.get('Content-Length', '0')))
        self.server.requests.append((self.command, self.path, self.headers, body))
        status, headers, data = self.server.reply
        self.send_response(status)
        if headers is None:
            headers = [('Content-Length', str(len(data)))]
        for name, value in headers:
            self.send_header(name, value)
        self.send_header('Connection', 'close')
        self.end_headers()
        try:
            self.wfile.write(data)
        except (BrokenPipeError, ConnectionResetError, ssl.SSLEOFError):
            pass  # Client can reject headers before accepting a body.

    do_GET = do_PROPFIND = do_PUT = do_POST = do_DELETE = do_HEAD = handle_request


@unittest.skipUnless(sys.platform == 'linux' and OPENSSL, 'Linux worker and local OpenSSL required')
class Loopback(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        temp = tempfile.TemporaryDirectory(prefix='archive-test-')
        cls.addClassCleanup(temp.cleanup)
        cls.root = Path(temp.name)
        cls.cert = cls.root / 'peer.pem'
        key = cls.root / 'peer.key'
        subprocess.run([OPENSSL, 'req', '-x509', '-nodes', '-newkey', 'rsa:2048', '-days', '2',
                        '-subj', '/CN=synthetic', '-addext', 'subjectAltName=IP:127.0.0.1',
                        '-keyout', str(key), '-out', str(cls.cert)], check=True, capture_output=True, timeout=20)
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(cls.cert, key)
        cls.server = HTTPServer(('127.0.0.1', 0), _Peer)
        cls.addClassCleanup(cls.server.server_close)
        cls.server.socket = context.wrap_socket(cls.server.socket, server_side=True)
        # The caller is multithreaded while the actual exec worker runs.
        thread = threading.Thread(target=cls.server.serve_forever, args=(0.02,), daemon=True)
        thread.start()
        cls.addClassCleanup(thread.join, 2)
        cls.addClassCleanup(cls.server.shutdown)
        cls.origin = f'https://127.0.0.1:{cls.server.server_port}'
        cls.config = BackupConfig(str(cls.root / 'no-staging'),
                                  WebDAVConfig(cls.origin + BASE, 'synthetic', 'not-a-secret'),
                                  enabled=True, max_bytes=len(DATA), query_seconds=5, upload_seconds=5)

    def setUp(self):
        self.server.requests = []
        self.server.reply = (200, None, DATA)
        self.enterContext(patch.dict(os.environ, {'SSL_CERT_FILE': str(self.cert),
                                                 'SSL_CERT_DIR': str(self.root)}))

    def assert_failure(self, config):
        with self.assertRaisesRegex(archive.ArchiveError, '^archive_catalog_failed$') as caught:
            archive.catalog(config)
        self.assertIsNone(caught.exception.__context__)

    def test_propfind_quota_and_metadata(self):
        payload = listing(entry(self.origin + BASE + NAME, '<resourcetype/><getcontentlength>321</getcontentlength>',
                                group('<getlastmodified>Sun, 06 Nov 1994 08:49:37 GMT</getlastmodified>') +
                                group('<getcontentlength>999</getcontentlength>', 'HTTP/1.1 404 Not Found')),
                          entry(BASE + 'do-not-return.txt'), entry(self.origin + DAV.path, COLLECTION + QUOTA))
        self.server.reply = (207, None, payload)
        result = archive.catalog(self.config)
        self.assertEqual(result, dict(objects=[dict(object_name=NAME, size_bytes=321, modified=784111777)],
                                      quota_used=123, quota_available=0, truncated=False))
        [(method, path, headers, body)] = self.server.requests
        self.assertEqual((method, path, headers['Depth']), ('PROPFIND', BASE, '1'))
        self.assertEqual(headers['Authorization'], 'Basic ' + base64.b64encode(b'synthetic:not-a-secret').decode())
        self.assertEqual({prop.tag for prop in ET.fromstring(body).find('{DAV:}prop')},
                         {'{DAV:}' + name for name in ('getcontentlength', 'getlastmodified', 'resourcetype',
                                                       'quota-used-bytes', 'quota-available-bytes')})

    def test_chunked_large_result_drains_pipe_and_keeps_late_quota(self):
        body = listing(*(entry(BASE + f'ia-backup-{i:064x}.tar.gz') for i in range(257)),
                       entry(BASE, COLLECTION + QUOTA))
        chunk = b'%x\r\n' % len(body) + body + b'\r\n0\r\n\r\n'
        self.server.reply = (207, [('Transfer-Encoding', 'chunked')], chunk)
        result = archive.catalog(self.config)
        self.assertEqual(len(result['objects']), 256)
        self.assertTrue(result['truncated'])
        self.assertEqual((result['quota_used'], result['quota_available']), (123, 0))

    def test_bad_catalog_never_returns_partial_data_or_server_details(self):
        body = listing(entry(BASE, COLLECTION))
        for status, headers, data in [(200, None, body), (403, None, b'private'), (207, None, b'<private>'),
                                      (207, None, listing()), (207, None, body.replace(b'DAV:', b'other:')),
                                      (207, [('Content-Length', str(len(body) + 1))], body),
                                      (207, [('Content-Length', str(archive._MAX_XML + 1))], b''),
                                      (207, [('Content-Encoding', 'gzip')], body)]:
            with self.subTest(status=status, headers=headers, data=data[:30]):
                self.server.reply = (status, headers, data)
                self.assert_failure(self.config)

    def test_verified_stream_mismatch_and_missing(self):
        for status, data, expected in [(200, DATA, 'verified'), (200, DATA[:-1] + b'!', 'mismatch'),
                                        (200, b'shorter', 'mismatch'), (200, DATA + b'!', 'mismatch'),
                                        (404, b'', 'missing'), (403, b'', 'failed'), (206, DATA, 'failed')]:
            with self.subTest(status=status, expected=expected):
                self.server.reply = (status, None, data)
                self.assertEqual(archive.verify(self.config, ARTIFACT), expected)
                method, path, headers, body = self.server.requests[-1]
                self.assertEqual((method, path, headers['Accept-Encoding'], body), ('GET', BASE + NAME, 'identity', b''))
                self.assertNotIn('Range', headers)
        self.assertFalse(Path(self.config.staging_dir).exists())

    def test_ambiguous_or_incomplete_get_is_not_proof(self):
        length = ('Content-Length', str(len(DATA)))
        for headers, data in [([], DATA), ([length], DATA[:-1]), ([length, length], DATA),
                              ([length, ('Content-Range', 'bytes 0-1/2')], DATA),
                              ([length, ('Transfer-Encoding', 'chunked')], DATA),
                              ([length, ('Content-Encoding', 'gzip')], DATA)]:
            with self.subTest(headers=headers):
                self.server.reply = (200, headers, data)
                self.assertEqual(archive.verify(self.config, ARTIFACT), 'failed')

    def test_redirects_are_not_followed(self):
        for status in (301, 302, 303, 307, 308):
            self.server.reply = (status, [('Location', self.origin + '/unrelated')], b'')
            self.assert_failure(self.config)
            self.assertEqual(archive.verify(self.config, ARTIFACT), 'failed')
        self.assertEqual([(method, path) for method, path, _, _ in self.server.requests],
                         [('PROPFIND', BASE), ('GET', BASE + NAME)] * 5)

    def test_invalid_inputs_never_reach_transport(self):
        with patch.object(archive.subprocess, 'run') as launch:
            for artifact in (None, [], {}, dict(ARTIFACT, url=self.origin), dict(ARTIFACT, size_bytes=True),
                             dict(ARTIFACT, size_bytes=0), dict(ARTIFACT, size_bytes=len(DATA) + 1),
                             dict(ARTIFACT, sha256='A' * 64), dict(ARTIFACT, sha256='x'),
                             dict(ARTIFACT, object_name='../' + NAME), dict(ARTIFACT, object_name=NAME + '\n')):
                self.assertEqual(archive.verify(self.config, artifact), 'failed')
            for config in (None, replace(self.config, enabled=False), replace(self.config, max_bytes=True),
                           replace(self.config, query_seconds=0)):
                self.assert_failure(config)
                self.assertEqual(archive.verify(config, ARTIFACT), 'failed')
            launch.assert_not_called()
        self.assertFalse(self.server.requests)

    def test_strict_url_and_tls_before_credentials(self):
        for url in (self.origin.replace('https:', 'http:'), self.origin + '/a/../b', self.origin + '/a?token=x'):
            config = replace(self.config, webdav=replace(self.config.webdav, url=url))
            self.assert_failure(config)
            self.assertEqual(archive.verify(config, ARTIFACT), 'failed')
        with patch.dict(os.environ, {'SSL_CERT_FILE': str(self.root / 'no-ca')}):
            self.assert_failure(self.config)
            self.assertEqual(archive.verify(self.config, ARTIFACT), 'failed')
        self.assertFalse(self.server.requests)

    def test_deadline_includes_dns_and_reaps_process(self):
        # Inject a stalled resolver into the new interpreter, never the caller.
        script = '''
import os, runpy, socket, sys, time
def stalled(*args, **kwargs):
    with open(sys.argv[2], 'w') as marker:
        marker.write(str(os.getpid()))
    time.sleep(20)
    raise OSError()
socket.getaddrinfo = stalled
runpy.run_path(sys.argv[1], run_name='__main__')
'''
        run = subprocess.run
        marker = self.root / 'resolver-pid'

        def inject(argv, **kwargs):
            self.assertNotIn('not-a-secret', repr(argv))
            return run([*argv[:-1], '-c', script, argv[-1], str(marker)], **kwargs)

        with patch.object(archive.subprocess, 'run', side_effect=inject):
            for operation in ('catalog', 'verify'):
                start = time.monotonic()
                if operation == 'catalog':
                    self.assert_failure(replace(self.config, query_seconds=1))
                else:
                    self.assertEqual(archive.verify(replace(self.config, upload_seconds=1), ARTIFACT), 'failed')
                self.assertLess(time.monotonic() - start, 4)
                pid = int(marker.read_text())
                marker.unlink()
                with self.assertRaises(ChildProcessError):
                    os.waitpid(pid, os.WNOHANG)
        self.assertFalse(self.server.requests)
