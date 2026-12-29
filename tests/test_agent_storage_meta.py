import io
import json
import os
from pathlib import Path
import stat
import tempfile
import time
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

import agent_storage as storage
import agent_storage_meta as helper


SOCKET = '/var/lib/incus/unix.socket'
NOW = 2000
INFO = {'auth': 'trusted', 'environment': {'server': 'incus', 'server_clustered': False}, 'config': {}}
CLUSTER = {'auth': 'trusted', 'environment': {'server': 'incus', 'server_clustered': True, 'server_name': 'a'}, 'config': {}}
UUID = '11111111-2222-4333-8444-555555555555'
OTHER_UUID = '99999999-2222-4333-8444-555555555555'


def instance(name='private-instance', project='private-project', uuid=UUID, location='a', kind='container'):
    return {'name': name, 'project': project, 'location': location, 'type': kind,
            'config': {'volatile.uuid': uuid, 'user.secret': '/private/raw/log/path'}}


def metadata(rows=None, info=INFO, member=None, at=NOW, complete=True):
    rows = [instance()] if rows is None else rows
    signature, local = storage.log_inventory(rows, member, info)
    count = len(local)
    return dict(version=1, measured_at=at, container_count=count, inventory_signature=signature,
                logs_status='ok' if complete else 'partial', logs_bytes=4096 if count else 0,
                logs_measured=count, logs_fs_total=100000 if count else None,
                logs_fs_used=9000 if count else None)


class Inventory(unittest.TestCase):
    def test_exact_local_identity_stable_order_and_ignores_nonlocal(self):
        rows = [instance(), instance('second', uuid=OTHER_UUID)]
        first, local = storage.log_inventory(rows, 'a', CLUSTER)
        self.assertEqual(len(local), 2)
        self.assertEqual(first, storage.log_inventory(list(reversed(rows)) + [
            instance('remote', location='b'), instance('vm', kind='virtual-machine')], 'a', CLUSTER)[0])
        for change in ({'name': 'new'}, {'project': 'new'}, {'config': {'volatile.uuid': '12345678-1234-1234-1234-123456789abc'}}):
            with self.subTest(change=change):
                self.assertNotEqual(first, storage.log_inventory([dict(rows[0], **change), rows[1]], 'a', CLUSTER)[0])
        self.assertNotEqual(first, storage.log_inventory(rows[:1], 'a', CLUSTER)[0])

    def test_ambiguous_or_untrusted_inventory_fails_closed(self):
        for rows in (None, [None], [instance(kind='unknown')], [instance(uuid='unsafe')],
                     [instance(uuid='00000000-0000-0000-0000-000000000000')],
                     [instance(project='../escape')], [instance(), instance()],
                     [instance(), instance('different-name')], [dict(instance(), config={})],
                     [dict(instance(), project=None)], [dict(instance(), location=None)],
                     [dict(instance(), config={}, expanded_config={'volatile.uuid': UUID})]):
            with self.subTest(rows=rows):
                self.assertIsNone(storage.log_inventory(rows, 'a', CLUSTER))
        for info in ({}, dict(INFO, auth='untrusted'), dict(INFO, config={'storage.logs_volume': 'pool/logs'}),
                     dict(INFO, environment={'server': 'incus'})):
            self.assertIsNone(storage.log_inventory([instance()], None, info))
        self.assertIsNone(storage.log_inventory([], 'wrong-member', CLUSTER))
        with patch.object(storage, 'MAX_CONTAINERS', 1):
            self.assertIsNone(storage.log_inventory([instance(), instance('second', uuid=OTHER_UUID)], None, INFO))


class HostHelper(unittest.TestCase):
    def test_snapshot_uses_only_inventory_and_secure_measurement(self):
        rows = [instance(), instance('with_underscore', uuid=OTHER_UUID), instance('vm', kind='virtual-machine'),
                instance('remote', location='b')]
        with patch.object(helper, 'get', side_effect=[CLUSTER, rows]) as get, \
                patch.object(storage, 'measure_logs', return_value=(4096, 1, False, 100000, 9000)) as measure, \
                patch.object(storage.time, 'time', return_value=NOW), \
                patch.object(storage.time, 'monotonic', return_value=10):
            result = helper.snapshot(SOCKET, 14)
        self.assertEqual([call.args for call in get.call_args_list], [('/1.0', SOCKET, 14),
                         (helper.INVENTORY_PATH, SOCKET, 14)])
        measure.assert_called_once_with(['private-project_private-instance', None], 13)
        self.assertEqual(set(result), storage.LOG_META_FIELDS)
        self.assertEqual((result['container_count'], result['logs_status'], result['logs_measured']), (2, 'partial', 1))
        self.assertEqual(result['inventory_signature'], storage.log_inventory(rows, 'a', CLUSTER)[0])
        text = json.dumps(result)
        for secret in ('private-project', 'private-instance', UUID, 'remote', 'raw/log/path'):
            self.assertNotIn(secret, text)

    def test_empty_and_unavailable_are_distinct(self):
        with patch.object(helper, 'get', side_effect=[INFO, []]), patch.object(storage, 'measure_logs') as measure:
            result = helper.snapshot(SOCKET, time.monotonic() + 4)
        measure.assert_not_called()
        self.assertEqual((result['logs_status'], result['logs_bytes']), ('ok', 0))
        with patch.object(helper, 'get', side_effect=[INFO, [instance()]]), \
                patch.object(storage, 'measure_logs', return_value=(None, 0, False, None, None)):
            result = helper.snapshot(SOCKET, time.monotonic() + 4)
        self.assertEqual((result['logs_status'], result['logs_bytes']), ('unavailable', None))

    def test_refuse_unknown_socket_and_inventory_before_measure(self):
        with patch.object(helper, 'get') as get, patch.object(storage, 'measure_logs') as measure:
            with self.assertRaises(ValueError):
                helper.snapshot('/tmp/custom.socket', time.monotonic() + 4)
            get.assert_not_called()
            get.side_effect = [INFO, [instance(uuid='invalid')]]
            with self.assertRaises(ValueError):
                helper.snapshot(SOCKET, time.monotonic() + 4)
            measure.assert_not_called()

    def test_get_is_local_get_only_with_bounded_read_and_timeout(self):
        with patch.object(helper.socket, 'AF_UNIX', 1, create=True), patch.object(helper.socket, 'socket') as sock, \
                patch.object(helper.http.client, 'HTTPConnection') as http, \
                patch.object(helper.time, 'monotonic', return_value=10):
            conn = http.return_value
            response = conn.getresponse.return_value
            response.status = 200
            response.read.side_effect = io.BytesIO(b'{"metadata":[]}').read
            self.assertEqual(helper.get(helper.INVENTORY_PATH, SOCKET, 10.25), [])
            http.assert_called_once_with('localhost', timeout=.25)
            sock.return_value.connect.assert_called_once_with(SOCKET)
            conn.request.assert_called_once_with('GET', helper.INVENTORY_PATH)
            response.read.assert_called_once_with(1024 * 1024 + 1)
            conn.close.assert_called_once()
            response.read.side_effect = None
            response.read.return_value = b'x' * (1024 * 1024 + 1)
            with self.assertRaises(ValueError):
                helper.get('/1.0', SOCKET, 11)
            with self.assertRaises(helper.RunDeadline):
                helper.get('/1.0', SOCKET, 10)
            with self.assertRaises(helper.RunDeadline):
                helper.timed_out(None, None)

    def test_entrypoint_environment_root_guard_and_deadline(self):
        with patch.object(helper.os, 'geteuid', return_value=0, create=True) as uid, \
                patch.object(helper.os, 'umask'), patch.object(helper.sys, 'argv', ['agent_storage_meta.py']), \
                patch.object(helper.signal, 'SIGALRM', 14, create=True), \
                patch.object(helper.signal, 'ITIMER_REAL', 0, create=True), \
                patch.object(helper.signal, 'signal'), patch.object(helper.signal, 'setitimer', create=True) as timer, \
                patch.object(helper, 'snapshot', return_value={}) as snap, \
                patch.object(helper, 'write_snapshot') as write, patch.object(helper.time, 'monotonic', return_value=10), \
                patch.dict(os.environ, {'IA_INCUS_SOCKET': '/run/incus/unix.socket'}):
            self.assertEqual(helper.main(), 0)
            snap.assert_called_once_with('/run/incus/unix.socket', 15)
            write.assert_called_once_with({}, storage.HOST_LOG_META_DIR)
            self.assertEqual([call.args for call in timer.call_args_list], [(0, 5), (0, 0)])
            snap.reset_mock()
            write.reset_mock()
            del os.environ['IA_INCUS_SOCKET']
            snap.side_effect = helper.RunDeadline
            self.assertEqual(helper.main(), 1)
            snap.assert_called_once_with(SOCKET, 15)
            write.assert_not_called()
            uid.return_value = 1000
            snap.reset_mock()
            self.assertEqual(helper.main(), 1)
            snap.assert_not_called()


class SnapshotValidation(unittest.TestCase):
    def test_strict_schema_time_count_and_log_consistency(self):
        raw = metadata()
        signature = raw['inventory_signature']
        expected = {key: raw[key] for key in storage.LOG_FIELDS} | {'logs_measured_at': NOW}
        self.assertEqual(storage.validate_log_metadata(raw, signature, 1, NOW + 600), expected)
        self.assertIsNone(storage.validate_log_metadata(raw, signature, 1, NOW + 601))
        self.assertIsNone(storage.validate_log_metadata(raw, signature, 1, NOW - 1))
        self.assertIsNone(storage.validate_log_metadata(raw, 'a' * 64, 1, NOW))
        self.assertIsNone(storage.validate_log_metadata(raw, signature, 2, NOW))
        for change in ({'version': True}, {'version': 2}, {'measured_at': True}, {'measured_at': float(NOW)},
                       {'container_count': True}, {'logs_measured': True}, {'logs_measured': 2},
                       {'logs_bytes': False}, {'logs_bytes': -1}, {'logs_bytes': 2**63},
                       {'logs_status': 'unavailable'}, {'logs_fs_total': None}, {'logs_fs_used': 100001},
                       {'inventory_signature': '/path'}, {'extra': 'private'}):
            with self.subTest(change=change):
                self.assertIsNone(storage.validate_log_metadata(dict(raw, **change), signature, 1, NOW))
        missing = dict(raw)
        del missing['logs_fs_used']
        self.assertIsNone(storage.validate_log_metadata(missing, signature, 1, NOW))
        self.assertNotIn('inventory_signature', expected)

    def test_reader_rejects_file_modes_size_owner_link_and_bad_json(self):
        obj = metadata()
        text = json.dumps(obj).encode()
        fields = dict(st_mode=stat.S_IFREG | 0o600, st_uid=0, st_nlink=1, st_size=len(text))
        signature = obj['inventory_signature']
        with patch.object(storage, 'open_meta_dir', return_value=10), \
                patch.object(os, 'O_NOFOLLOW', 0x200000, create=True), patch.object(os, 'O_NONBLOCK', 0x400000, create=True), \
                patch.object(os, 'open', return_value=11) as opening, patch.object(os, 'fstat') as fstat, \
                patch.object(os, 'read', return_value=text) as read, patch.object(os, 'close') as close, \
                patch.object(time, 'time', return_value=NOW):
            fstat.return_value = SimpleNamespace(**fields)
            self.assertEqual(storage.read_log_metadata('/fixed', signature, 1)['logs_bytes'], 4096)
            opening.assert_called_once_with('logs.json', os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=10)
            read.assert_called_once_with(11, storage.LOG_META_MAX_BYTES + 1)
            self.assertEqual([call.args for call in close.call_args_list], [(11,), (10,)])
            for change in ({'st_mode': stat.S_IFREG | 0o644}, {'st_mode': stat.S_IFLNK | 0o600},
                           {'st_mode': stat.S_IFIFO | 0o600}, {'st_uid': 1000}, {'st_nlink': 2},
                           {'st_size': 0}, {'st_size': storage.LOG_META_MAX_BYTES + 1}):
                with self.subTest(change=change):
                    fstat.return_value = SimpleNamespace(**(fields | change))
                    read.reset_mock()
                    self.assertIsNone(storage.read_log_metadata('/fixed', signature, 1))
                    read.assert_not_called()
            for bad in (b'not json', b'{"version":1,' + text[1:], b'[' * 1100 + b']' * 1100, text + b' '):
                fstat.return_value = SimpleNamespace(**(fields | {'st_size': len(bad)} if bad != text + b' ' else fields))
                read.return_value = bad
                self.assertIsNone(storage.read_log_metadata('/fixed', signature, 1))
            opening.side_effect = OSError
            self.assertIsNone(storage.read_log_metadata('/fixed', signature, 1))

    def test_directory_chain_and_private_mode(self):
        with patch.object(storage, 'trusted_dir', side_effect=[1, 2, 3, 4]) as trusted, \
                patch.object(os, 'close') as close, patch.object(os, 'fstat', return_value=SimpleNamespace(st_mode=0o40700)):
            self.assertEqual(storage.open_meta_dir('/etc/incus-audits/storage-meta'), 4)
            self.assertEqual([call.args for call in trusted.call_args_list], [('/',), ('etc', 1), ('incus-audits', 2), ('storage-meta', 3)])
            self.assertEqual([call.args for call in close.call_args_list], [(1,), (2,), (3,)])
        with patch.object(storage, 'trusted_dir', side_effect=[1, 2]), patch.object(os, 'close'), \
                patch.object(os, 'fstat', return_value=SimpleNamespace(st_mode=0o40755)):
            with self.assertRaises(PermissionError):
                storage.open_meta_dir('/storage-meta')

    @unittest.skipUnless(os.name == 'posix' and os.getuid() == 0, 'requires Linux root ownership')
    def test_real_atomic_writer_reader_replacement_and_symlinks(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            path = root / storage.LOG_META_FILE
            # /tmp itself is not a trusted parent. Pin the real root-owned test
            # directory directly; the separate chain test verifies parent walking.
            with patch.object(storage, 'open_meta_dir', side_effect=storage.trusted_dir), patch.object(time, 'time', return_value=NOW):
                old, new = metadata(), dict(metadata(), logs_bytes=8192)
                helper.write_snapshot(old, directory)
                self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o600)
                with path.open('rb') as previous:
                    helper.write_snapshot(new, directory)
                    self.assertEqual(json.load(previous), old)
                self.assertEqual(json.loads(path.read_text()), new)
                self.assertEqual(storage.read_log_metadata(directory, new['inventory_signature'], 1)['logs_bytes'], 8192)
                with patch.object(os, 'replace', side_effect=OSError):
                    with self.assertRaises(OSError):
                        helper.write_snapshot(old, directory)
                self.assertEqual(list(root.iterdir()), [path])
                self.assertEqual(json.loads(path.read_text()), new)
                path.rename(root / 'previous')
                path.symlink_to(root / 'previous')
                self.assertIsNone(storage.read_log_metadata(directory, new['inventory_signature'], 1))
                helper.write_snapshot(old, directory)
                self.assertFalse(path.is_symlink())
                self.assertEqual(json.loads((root / 'previous').read_text()), new)
                os.link(path, root / 'hardlink')
                self.assertIsNone(storage.read_log_metadata(directory, old['inventory_signature'], 1))


class DockerSampler(unittest.TestCase):
    def test_revalidate_on_every_report_and_never_cache_or_leak_logs(self):
        rows = [instance()]
        current = [metadata(rows, at=NOW - 595, complete=False)]
        clock = [NOW]
        get = Mock(return_value=[])
        sampler = storage.StorageSampler(get, docker_logs=True)
        def read(directory, signature, count):
            self.assertEqual(directory, storage.DOCKER_LOG_META_DIR)
            return storage.validate_log_metadata(current[0], signature, count, clock[0])
        with patch.object(storage, 'read_log_metadata', side_effect=read) as reader, \
                patch.object(storage, 'measure_logs') as direct, patch.object(storage.time, 'monotonic', return_value=10):
            first = sampler.collect(rows, None, INFO, NOW)
            self.assertEqual((first['logs_status'], first['logs_bytes'], first['logs_measured_at']), ('partial', 4096, NOW - 595))
            self.assertIn('logs_incomplete', first['limitations'])
            self.assertNotIn('logs_unavailable', first['limitations'])
            clock[0] += 6
            expired = sampler.collect(rows, None, INFO, clock[0])
            self.assertEqual(expired['logs_status'], 'unavailable')
            self.assertNotIn('logs_measured_at', expired)
            self.assertIsNone(expired['logs_bytes'])
            self.assertIsNone(expired['logs_fs_total'])
            self.assertEqual(get.call_count, 1)
            current[0] = metadata(rows, at=clock[0])
            second = sampler.collect(rows, None, INFO, clock[0])
            self.assertEqual(second['logs_measured_at'], clock[0])
            self.assertEqual(second['measured_at'], NOW)
            # A delete/recreate with the same name and count invalidates identity immediately.
            replacement = [instance(uuid=OTHER_UUID)]
            mismatch = sampler.collect(replacement, None, INFO, clock[0])
            self.assertEqual(mismatch['logs_status'], 'unavailable')
            self.assertEqual(get.call_count, 2)
            current[0] = metadata(replacement, at=clock[0])
            self.assertEqual(sampler.collect(replacement, None, INFO, clock[0])['logs_status'], 'ok')
            current[0] = None
            self.assertEqual(sampler.collect(replacement, None, INFO, clock[0])['logs_status'], 'unavailable')
            for result in (first, expired, second, mismatch, sampler.cached):
                self.assertNotIn('inventory_signature', result)
                self.assertNotIn('private-instance', str(result))
                self.assertNotIn(UUID, str(result))
            self.assertEqual(reader.call_count, 6)
            direct.assert_not_called()

    def test_count_changes_and_invalid_identity_fail_closed(self):
        rows = [instance()]
        current = metadata(rows)
        sampler = storage.StorageSampler(lambda *_: [], docker_logs=True)
        with patch.object(storage, 'read_log_metadata', side_effect=lambda _, sig, count:
                storage.validate_log_metadata(current, sig, count, NOW)) as reader:
            self.assertEqual(sampler.collect(rows, None, INFO, NOW)['logs_status'], 'ok')
            self.assertEqual(sampler.collect([], None, INFO, NOW)['container_count'], 0)
            self.assertEqual(sampler.collect([], None, INFO, NOW)['logs_status'], 'unavailable')
            reader.reset_mock()
            self.assertEqual(sampler.collect([instance(uuid=None)], None, INFO, NOW)['logs_status'], 'unavailable')
            reader.assert_not_called()
        with patch.object(storage, 'read_log_metadata', return_value=None):
            self.assertEqual(storage.StorageSampler(lambda *_: [], docker_logs=True).collect([], None, INFO, NOW)['logs_status'], 'unavailable')


if __name__ == '__main__':
    unittest.main()
