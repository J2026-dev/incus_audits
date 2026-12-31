"""Offline fixture invariants; never invoke Incus or a live DAV service."""
import unittest
from types import SimpleNamespace
from unittest.mock import patch

from agent_archive import _parse
from tools import archive_backup_e2e as tool


class ReadbackFixture(unittest.TestCase):
    def test_reuses_schedule_and_native_safety_gate(self):
        with patch.object(tool.scheduled, 'main', return_value=2) as main:
            self.assertEqual(tool.main([]), 2)
        main.assert_called_once_with([], archive_hook=tool.archive_check)

    def test_multistatus_has_one_matching_child_and_quota(self):
        name = 'ia-backup-' + 'f'*64 + '.tar.gz'
        parsed = _parse(SimpleNamespace(path='/test'), tool._multistatus(name, 104))
        self.assertEqual(parsed, dict(quota_used=104, quota_available=tool.native.GIB, truncated=False,
                                      objects=[dict(object_name=name, size_bytes=104, modified=None)]))
        for invalid in (name + '/', 'unknown', name.upper()):
            with self.assertRaises(tool.native.Failure):
                tool._multistatus(invalid, 104)

    def test_missing_read_is_not_a_success(self):
        artifact = dict(object_name='ia-backup-' + 'a'*64 + '.tar.gz', size_bytes=5)
        peer = tool.Readback(None, artifact, 'fixture')
        with self.assertRaises(tool.native.Failure):
            peer.consume('PROPFIND', lambda: None)
        self.assertIsNone(peer.allowed)
        self.assertFalse(hasattr(peer.handler(), 'do_DELETE'))
        self.assertFalse(hasattr(peer.handler(), 'do_PUT'))
