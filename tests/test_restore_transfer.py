"""TLS/HTTP substitutes and Linux-only real process/private-file tests.
No live network service, Incus daemon or business credentials.
"""
from dataclasses import asdict, replace
from email.message import Message
import hashlib
import os
from pathlib import Path
import sys
import tempfile
import time
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

import agent_restore as r
import remote_restore_worker as w
from test_agent_restore import CONFIG, POLICY, RAW


class Transfer(unittest.TestCase):
    def setUp(self):
        t = tempfile.TemporaryDirectory()
        self.addCleanup(t.cleanup)
        self.path = Path(t.name) / 'download'
        self.data = b'\x1f\x8bsynthetic-archive-bytes'
        self.job = replace(r.parse_job(RAW, POLICY), size_bytes=len(self.data),
                           sha256=hashlib.sha256(self.data).hexdigest())
        self.headers = Message()
        self.headers['Content-Length'] = str(len(self.data))
        self.response = Mock(status=200, headers=self.headers)
        self.response.read.side_effect = [self.data]
        self.conn = Mock()
        self.conn.getresponse.return_value = self.response
        for obj, name, kwargs in ((r, 'WebDAV', {'return_value': SimpleNamespace(host='dav.invalid', port=443,
                path='/business', context='verified-context', _auth='Basic synthetic')}),
                (r.http.client, 'HTTPSConnection', {'return_value': self.conn}),
                (r.os, 'O_NOFOLLOW', {'new': getattr(os, 'O_NOFOLLOW', 0), 'create': True}),
                (r.os, 'fsync', {})):
            p = patch.object(obj, name, **kwargs)
            p.start()
            self.addCleanup(p.stop)

    def download(self):
        r._download_child(CONFIG, POLICY, self.job, self.path)

    def test_verified_connect_before_credentials_and_exact_object_get(self):
        self.download()
        self.assertEqual(self.conn.method_calls[0][0], 'connect')
        self.conn.request.assert_called_once_with('GET', '/business/' + self.job.object_name,
             headers={'Authorization': 'Basic synthetic', 'Accept-Encoding': 'identity'})
        self.assertEqual(self.path.read_bytes(), self.data)
        self.conn.close.assert_called_once()

    def test_tls_failure_sends_no_credentials(self):
        self.conn.connect.side_effect = OSError('synthetic-peer-error')
        with self.assertRaises(SystemExit) as caught:
            self.download()
        self.assertEqual(caught.exception.code, 1)
        self.conn.request.assert_not_called()
        self.assertFalse(self.path.exists())

    def test_redirect_partial_auth_error_no_retry(self):
        for code in (301, 302, 307, 308, 206, 401, 404, 500):
            self.response.status = code
            self.conn.request.reset_mock()
            with self.subTest(code=code), self.assertRaises(SystemExit):
                self.download()
            self.conn.request.assert_called_once()
            self.assertFalse(self.path.exists())

    def test_duplicate_length_chunked_encoding_wrong_size_refused(self):
        for items in ([('Content-Length', str(len(self.data))), ('Content-Length', str(len(self.data)))],
                      [('Content-Length', str(len(self.data))), ('Transfer-Encoding', 'chunked')],
                      [('Content-Length', str(len(self.data))), ('Content-Encoding', 'gzip')],
                      [('Content-Length', str(len(self.data) + 1))], []):
            headers = Message()
            for k, v in items:
                headers[k] = v
            self.response.headers = headers
            with self.subTest(items=items), self.assertRaises(SystemExit):
                self.download()
            self.assertFalse(self.path.exists())

    def test_truncated_or_wrong_hash_refused(self):
        self.response.read.side_effect = [self.data[:3], b'']
        with self.assertRaises(SystemExit):
            self.download()
        self.path.unlink()
        self.response.read.side_effect = [b'x' * len(self.data)]
        with self.assertRaises(SystemExit):
            self.download()


def _blocked_child(*args):
    time.sleep(30)  # Simulated blocked DNS/TLS unaffected by socket idle timeout.


@unittest.skipUnless(sys.platform == 'linux', 'real fork/deadline requires Linux')
class LinuxDeadline(unittest.TestCase):
    def test_hard_deadline_covers_blocked_dns_and_reaps_child(self):
        before = {p.pid for p in r.multiprocessing.active_children()}
        start = time.monotonic()
        with patch.object(r, '_download_child', _blocked_child), self.assertRaises(r.RestoreError):
            r.download(CONFIG, replace(POLICY, download_seconds=1), r.parse_job(RAW, POLICY), Path('/unused'))
        self.assertLess(time.monotonic() - start, 5)
        self.assertEqual({p.pid for p in r.multiprocessing.active_children()}, before)


@unittest.skipUnless(sys.platform == 'linux' and hasattr(os, 'geteuid') and os.geteuid() == 0,
                     'real private-file tests require isolated Linux root')
class LinuxPrivateFiles(unittest.TestCase):
    def setUp(self):
        t = tempfile.TemporaryDirectory(prefix='ia-restore-private-')
        self.addCleanup(t.cleanup)
        self.root = Path(t.name)
        self.root.chmod(0o700)
        self.auth, self.state = self.root / 'remote-restore.json', self.root / 'remote-restore-pending.json'
        for name, val in (('AUTH', self.auth), ('STATE', self.state)):
            p = patch.object(w, name, val)
            p.start()
            self.addCleanup(p.stop)

    def test_atomic_policy_and_fuse_private_and_revoke_keeps_fuse(self):
        w._atomic_json(self.auth, asdict(POLICY))
        self.assertEqual(self.auth.stat().st_mode & 0o777, 0o600)
        self.assertEqual(w._read_policy(POLICY.pairing_fingerprint), POLICY)
        w._atomic_json(self.state, {'phase': 'claim', 'pairing_fingerprint': POLICY.pairing_fingerprint})
        self.assertTrue(w._has_fuse())
        w.revoke()
        self.assertFalse(self.auth.exists())
        self.assertTrue(w._has_fuse())
        w._clear_fuse()
        self.assertFalse(w._has_fuse())

    def test_unsafe_policy_modes_and_links_refused(self):
        w._atomic_json(self.auth, asdict(POLICY))
        self.auth.chmod(0o644)
        with self.assertRaises(Exception):
            w._read_policy(POLICY.pairing_fingerprint)
        self.auth.chmod(0o600)
        os.link(self.auth, self.root / 'hardlink')
        with self.assertRaises(Exception):
            w._read_policy(POLICY.pairing_fingerprint)
        self.auth.unlink()
        self.auth.symlink_to(self.root / 'hardlink')
        with self.assertRaises(Exception):
            w._read_policy(POLICY.pairing_fingerprint)


if __name__ == '__main__':
    unittest.main()
