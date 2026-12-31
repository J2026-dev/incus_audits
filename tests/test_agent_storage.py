import copy
import io
import os
import stat
from types import SimpleNamespace
from pathlib import Path
import tempfile
import unittest
from unittest.mock import Mock, patch

import agent
import agent_storage as storage
from audit import store


INFO = {'auth': 'trusted', 'environment': {'server': 'incus'}, 'config': {}}


def instance(name, usage=None, *, location='a', project='default', kind='container'):
    return dict(name=name, project=project, location=location, type=kind,
                expanded_devices={'system': {'type': 'disk', 'path': '/', 'pool': 'p'},
                                  'data': {'type': 'disk', 'path': '/tenant-private', 'pool': 'p', 'source': 'data'}},
                state={'disk': {'system': {'usage': usage}, 'data': {'usage': 9000}}})


def api(path, timeout):
    if path == '/1.0/storage-pools?recursion=1':
        return [{'name': 'p', 'driver': 'dir', 'config': {'source': '/hidden/path'}, 'locations': ['a']},
                {'name': 'shared', 'driver': 'ceph', 'locations': ['a', 'b']},
                {'name': 'other', 'driver': 'zfs', 'locations': ['b']},
                {'name': 'future', 'driver': 'unknown-driver'}]
    if '/p/resources' in path:
        return {'space': {'used': 40, 'total': 100}, 'inodes': {'used': 10000}}
    if '/shared/resources' in path:
        return {'space': {'total': 100}}
    raise TimeoutError


class StorageSampling(unittest.TestCase):
    def test_separate_scopes_and_cluster_local_inventory(self):
        get = Mock(side_effect=api)
        sampler = storage.StorageSampler(get)
        rows = [instance('alpha', 12), instance('alpha', 6, project='tenant'), instance('stopped'),
                instance('beta', 123, location='b'), instance('vm', 456, kind='virtual-machine')]
        with patch('agent_storage.measure_logs') as logs:
            raw = sampler.collect(rows, 'a', INFO, 1234)
            logs.assert_not_called()
        result = storage.with_host_capacity(raw, {'disk': 85, 'disk_total': 200})
        self.assertEqual(store.clean_host({'storage': result})['storage'], result)
        self.assertEqual((result['container_count'], result['containers_measured'], result['containers_bytes']), (3, 2, 18))
        self.assertEqual((result['containers_status'], result['logs_status'], result['pools_status'], result['status']),
                         ('partial', 'unavailable', 'partial', 'partial'))
        self.assertIsNone(result['logs_bytes'])
        self.assertIsNone(result['logs_fs_total'])
        self.assertEqual((result['host_total'], result['host_used']), (200, 85))
        self.assertEqual([(p['name'], p['scope'], p['total'], p['used']) for p in result['pools']],
                         [('p', 'local', 100, 40), ('shared', 'shared', 100, 0),
                          ('other', 'local', None, None), ('future', 'unknown', None, None)])
        self.assertEqual([call.args[0] for call in get.call_args_list], [
            '/1.0/storage-pools?recursion=1', '/1.0/storage-pools/p/resources?target=a',
            '/1.0/storage-pools/shared/resources?target=a', '/1.0/storage-pools/future/resources?target=a'])
        self.assertTrue(all(0 < call.args[1] <= storage.CALL_TIMEOUT for call in get.call_args_list))
        self.assertNotIn('/hidden/path', str(result))
        self.assertNotIn('/tenant-private', str(result))
        self.assertNotIn('alpha', str(result))
        self.assertNotIn('total_bytes', result)

    def test_unknown_and_zero_are_distinct_and_cache_failures(self):
        get = Mock(side_effect=OSError)
        sampler = storage.StorageSampler(get)
        with patch('agent_storage.time.monotonic', return_value=10) as clock:
            first = sampler.collect([instance('one')], None, INFO, 100)
            self.assertEqual(first['containers_status'], 'unavailable')
            self.assertIsNone(first['containers_bytes'])
            self.assertEqual(first['pools_status'], 'unavailable')
            clock.return_value = 309
            cached = sampler.collect([], None, INFO, 200)
            self.assertIs(first, cached)
            self.assertEqual(cached['measured_at'], 100)
            self.assertEqual(get.call_count, 1)
            # Host anchor can still refresh while slow observations are cached.
            self.assertEqual(storage.with_host_capacity(cached, {'disk': 10, 'disk_total': 30})['host_used'], 10)
            self.assertEqual(storage.with_host_capacity(cached, {'disk': 11, 'disk_total': 30})['host_used'], 11)
            clock.return_value = 310
            get.side_effect = None
            get.return_value = []
            fresh = sampler.collect([], None, INFO, 300)
            self.assertEqual((fresh['containers_bytes'], fresh['logs_bytes'], fresh['pools_status']), (0, 0, 'ok'))
            self.assertEqual(get.call_count, 2)
        with patch('agent_storage.time.monotonic', return_value=311):
            sampler.collect([], 'new-member', INFO, 301)
        self.assertEqual(get.call_count, 3)

    def test_deadline_and_inventory_caps(self):
        clock = [0.0]
        def get(path, timeout):
            clock[0] += timeout
            if path.endswith('recursion=1'):
                return [dict(name=f'p{i}', driver='dir') for i in range(100)]
            return {'space': {'total': 10, 'used': 5}}
        mocked = Mock(side_effect=get)
        with patch('agent_storage.time.monotonic', side_effect=lambda: clock[0]):
            raw = storage.StorageSampler(mocked).collect([], None, INFO, 10)
        self.assertEqual(mocked.call_count, 3)
        self.assertEqual(len(raw['pools']), storage.MAX_POOLS)
        self.assertEqual(raw['pools_status'], 'partial')
        self.assertEqual(sum(p['status'] == 'ok' for p in raw['pools']), 2)
        store.clean_storage(storage.with_host_capacity(raw, {}))

    def test_deduplicate_and_reject_unmanaged_or_ambiguous_roots(self):
        one, duplicate = instance('one', 90), instance('one', 100)
        bad = instance('bad', 700)
        bad['expanded_devices']['system']['source'] = '/host/path'
        ambiguous = instance('ambiguous', 900)
        ambiguous['expanded_devices']['second'] = {'type': 'disk', 'path': '/', 'pool': 'q'}
        raw = storage.StorageSampler(lambda *_: []).collect(
            [one, duplicate, bad, ambiguous, instance('real', 0)], None, INFO, 12)
        self.assertEqual((raw['containers_bytes'], raw['container_count'], raw['containers_measured']), (0, 4, 1))
        self.assertEqual(raw['containers_status'], 'partial')
        self.assertIn('container_inventory_incomplete', raw['limitations'])

    def test_log_measurement_is_native_trusted_standard_and_scoped(self):
        with patch('agent_storage.measure_logs', return_value=(4096, 1, False, 100000, 50000)) as logs:
            rows = [instance('valid', 1, project='tenant'), instance('other_one', 2)]
            raw = storage.StorageSampler(lambda *_: [], native_logs=True).collect(rows, None, INFO, 12)
            self.assertEqual(logs.call_args.args[0], ['tenant_valid', None])
            self.assertEqual((raw['logs_bytes'], raw['logs_status'], raw['logs_fs_used']), (4096, 'partial', 50000))
            store.clean_storage(storage.with_host_capacity(raw, {}))
            logs.reset_mock()
            configured = dict(INFO, config={'storage.logs_volume': 'elsewhere/logs'})
            raw = storage.StorageSampler(lambda *_: [], native_logs=True).collect(rows, None, configured, 12)
            logs.assert_not_called()
            self.assertIsNone(raw['logs_bytes'])
            self.assertIsNone(raw['logs_fs_used'])
        self.assertIsNone(storage.log_dir_name('project', '../escape'))
        self.assertIsNone(storage.log_dir_name('bad_project', 'valid'))

    def test_pool_breakdown_scopes_and_roundtrip(self):
        from urllib.parse import parse_qs, urlsplit
        info = dict(INFO, config={'storage.logs_volume': 'p/private-logs'}, api_extensions=[
            'storage_volumes_all_projects', 'storage_volume_state', 'storage_api_volume_snapshots',
            'snapshot_disk_usage', 'storage_volume_snapshot_state'])
        def volume(kind, name, project='default', location='a'):
            return dict(type=kind, name=name, project=project, location=location, config={'source': '/private'})
        def query(url, timeout):
            path = urlsplit(url).path
            params = parse_qs(urlsplit(url).query)
            if path == '/1.0/storage-pools':
                return [{'name': 'p', 'driver': 'zfs'}, {'name': 'shared', 'driver': 'ceph'}]
            self.assertEqual(params.get('target'), ['a'])
            if path.endswith('/resources'):
                return {'space': {'total': 100, 'used': 60}}
            if path.endswith('/p/volumes'):
                self.assertEqual(params.get('all-projects'), ['true'])
                return [volume('container', 'private-instance', project='tenant'),
                        volume('custom', 'private-logs'), volume('custom', 'private-data', project='tenant'),
                        volume('custom', 'offnode', location='b')]
            if path.endswith('/shared/volumes'):
                return [volume('custom', 'shared-data', location='')]
            if path.endswith('/private-logs/state'):
                return {'usage': {'used': 8}}
            if path.endswith('/shared-data/state'):
                return {'usage': {'total': 8192}}  # quota/omitted used is not usage
            if path.endswith('/private-data/state'):
                self.assertEqual(params.get('project'), ['tenant'])
                return {'usage': {'used': 22}}
            if path.endswith('/private-data/snapshots'):
                return [path + '/data-snap']
            if path.endswith('/data-snap/state'):
                return {'usage': {'used': 11, 'total': 999999}}
            if path.endswith('/instance-snap'):
                return {'size': 7}
            if path.endswith('/no-usage'):
                return {'size': -1}
            if path.endswith('/snapshots'):
                return []
            self.fail(f'unexpected GET: {url}')

        row = instance('private-instance', 44, project='tenant')
        row['snapshots'] = [{'name': 'instance-snap', 'size': -1}, {'name': 'no-usage', 'size': -1}]
        raw = storage.StorageSampler(query).collect([row, instance('offnode', 800, location='b')], 'a', info, 123)
        clean = store.clean_storage(storage.with_host_capacity(raw, {}))
        p, shared = clean['pools']
        self.assertEqual(p['breakdown'], {
            'roots': dict(bytes=44, measured=1, count=1, status='ok'),
            'logs': dict(bytes=8, measured=1, count=1, status='ok'),
            'custom': dict(bytes=22, measured=1, count=1, status='ok'),
            'snapshots': dict(bytes=18, measured=2, count=3, status='partial'),
        })
        self.assertEqual(shared['breakdown']['custom'], dict(bytes=None, measured=0, count=1, status='unavailable'))
        self.assertEqual(shared['breakdown']['logs'], dict(bytes=None, measured=0, count=None, status='unavailable'))
        self.assertNotIn('private-', repr(raw))
        unsafe = copy.deepcopy(clean)
        unsafe['pools'][0]['breakdown']['snapshots']['path'] = '/redacted'
        self.assertEqual(store.clean_storage(unsafe), clean)
        unsafe['pools'][0]['breakdown']['snapshots']['count'] = 1
        with self.assertRaises(ValueError):
            store.clean_storage(unsafe)

    def test_pool_breakdown_call_cap_and_ambiguous_volume_identity(self):
        info = dict(INFO, api_extensions=['storage_volumes_all_projects', 'storage_volume_state',
                                          'storage_api_volume_snapshots'])
        entries = [dict(type='custom', project='default', name=f'volume-{i}') for i in range(100)]
        def query(path, timeout):
            if path == '/1.0/storage-pools?recursion=1':
                return [dict(name='p', driver='zfs')]
            if path.endswith('/resources'):
                return {'space': {'total': 1024}}
            if '/volumes?' in path:
                return [entries[0], entries[0], *entries[1:]]
            self.assertNotIn('volume-0/', path)  # duplicates never counted or probed
            return {'usage': {'used': 1}} if '/state?' in path else []
        get = Mock(side_effect=query)
        raw = storage.StorageSampler(get).collect([], None, info, 123)
        self.assertEqual(get.call_count, 2 + storage.MAX_BREAKDOWN_CALLS)
        groups = raw['pools'][0]['breakdown']
        self.assertEqual(groups['custom']['status'], 'partial')
        self.assertIsNone(groups['custom']['count'])
        self.assertEqual(groups['snapshots']['status'], 'unavailable')

    def test_metadata_only_no_recursion_links_or_other_devices(self):
        def fake_stat(mode=stat.S_IFREG | 0o600, dev=1, links=1, uid=0, blocks=8):
            return SimpleNamespace(st_mode=mode, st_dev=dev, st_nlink=links, st_uid=uid, st_blocks=blocks)
        entries = [Mock(), Mock(), Mock(), Mock(), Mock(), Mock()]
        for entry, st in zip(entries, [fake_stat(), fake_stat(stat.S_IFLNK | 0o777),
                                       fake_stat(stat.S_IFDIR | 0o700), fake_stat(dev=2),
                                       fake_stat(links=2), fake_stat(uid=42)]):
            entry.stat.return_value = st
        scan = Mock()
        scan.__enter__ = Mock(return_value=iter(entries))
        scan.__exit__ = Mock(return_value=False)
        with patch('agent_storage.open_log_root', return_value=1), \
                patch('agent_storage.trusted_dir', return_value=2) as open_dir, \
                patch('agent_storage.os.fstat', return_value=fake_stat(stat.S_IFDIR | 0o700)), \
                patch('agent_storage.os.fstatvfs', create=True, return_value=SimpleNamespace(f_blocks=100, f_bfree=50, f_frsize=4096)), \
                patch('agent_storage.os.scandir', return_value=scan) as scandir, \
                patch('agent_storage.os.close') as close, patch('agent_storage.time.monotonic', return_value=1):
            self.assertEqual(storage.measure_logs(['valid'], 2), (4096, 1, False, 409600, 204800))
        open_dir.assert_called_once_with('valid', 1)
        scandir.assert_called_once_with(2)
        self.assertEqual(close.call_count, 2)
        for entry in entries:
            entry.stat.assert_called_once_with(follow_symlinks=False)

    @unittest.skipUnless(os.name == 'posix' and os.getuid() == 0, 'requires Linux root ownership')
    def test_pinned_directory_does_not_follow_symlink_or_writable_directory(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / 'real').mkdir()
            (root / 'writable').mkdir(mode=0o777)
            (root / 'writable').chmod(0o777)
            (root / 'linked').symlink_to(root / 'real', target_is_directory=True)
            fd = storage.trusted_dir(root)
            try:
                with self.assertRaises(OSError):
                    storage.trusted_dir('linked', fd)
                with self.assertRaises(OSError):
                    storage.trusted_dir('writable', fd)
                os.close(storage.trusted_dir('real', fd))
            finally:
                os.close(fd)


class StorageValidation(unittest.TestCase):
    def setUp(self):
        raw = storage.StorageSampler(api).collect([instance('one', 12), instance('stopped')], 'a', INFO, 123)
        self.value = storage.with_host_capacity(raw, {'disk': 10, 'disk_total': 99})

    def test_preserves_legacy_and_sanitizes_unknown_fields(self):
        self.assertEqual(store.clean_host({'cpu': 5}), {'cpu': 5})
        value = copy.deepcopy(self.value)
        value['secret'] = '/var/lib/incus/containers/private'
        value['pools'][0]['config'] = {'source': '/dev/path'}
        value['pools'][0]['used_by'] = ['/1.0/instances/tenant']
        self.assertEqual(store.clean_host({'storage': value})['storage'], self.value)

    def test_optional_version_and_log_measurement_time_are_allowlisted(self):
        info = dict(INFO, environment=dict(INFO['environment'], server_version='6.0.4+build-1'))
        get = Mock(return_value=[])
        raw = storage.StorageSampler(get).collect([], None, info, 120)
        self.assertEqual(raw['incus_version'], '6.0.4+build-1')
        get.assert_called_once()
        value = storage.with_host_capacity(raw, {})
        value['logs_measured_at'] = 119
        private = dict(value, inventory_signature='a' * 64, raw_path='/secret')
        self.assertEqual(store.clean_storage(private), value)
        for key, invalid in [('logs_measured_at', True), ('logs_measured_at', -1), ('logs_measured_at', '119'),
                             ('incus_version', '6.0 /root'), ('incus_version', '6.0\n'),
                             ('incus_version', '1' * 65), ('incus_version', None)]:
            with self.subTest(key=key, invalid=invalid):
                with self.assertRaises(ValueError):
                    store.clean_storage(dict(value, **{key: invalid}))
                if key == 'incus_version':
                    bad = dict(INFO, environment=dict(INFO['environment'], server_version=invalid))
                    self.assertNotIn('incus_version', storage.StorageSampler(get).collect([], None, bad, 120))

    def test_authenticated_report_persists_and_legacy_report_replaces_storage(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / 'test.db'
            store.init(path)
            with store.connect(path, True) as db:
                token = store.enroll(db, store.issue(db, 'test-node'))
                now = store.now()
                payload = dict(instances=[], sampled=now, version='test', arch='test', host={'storage': self.value})
                store.report(db, token, payload)
                self.assertEqual(store.dashboard(db)['nodes'][0]['host']['storage'], self.value)
                # A modern controller continues accepting agents without the optional object.
                payload.update(sampled=now + 1, host={'cpu': 0})
                store.report(db, token, payload)
                self.assertEqual(store.dashboard(db)['nodes'][0]['host'], {'cpu': 0})

    def test_invalid_storage_values_and_consistency(self):
        for key, value in [('status', 'ok'), ('measured_at', True), ('containers_bytes', False),
                           ('containers_bytes', -1), ('containers_bytes', 2**63), ('containers_bytes', None),
                           ('containers_measured', 3), ('containers_status', 'ok'), ('logs_bytes', 0),
                           ('logs_fs_total', 999), ('pools_status', 'ok'), ('host_total', 0),
                           ('host_used', 100), ('limitations', ['raw /path']), ('host_scope', '/etc')]:
            with self.subTest(key=key, value=value):
                obj = copy.deepcopy(self.value)
                obj[key] = value
                with self.assertRaises(ValueError):
                    store.clean_storage(obj)
        for change in ({'name': '/dev/foo'}, {'driver': '/var/secret'}, {'scope': 'private/path'},
                       {'used': 101}, {'total': None}, {'status': 'unavailable'}):
            with self.subTest(change=change):
                obj = copy.deepcopy(self.value)
                obj['pools'][0].update(change)
                with self.assertRaises(ValueError):
                    store.clean_storage(obj)
        obj = copy.deepcopy(self.value)
        obj['pools'].append(obj['pools'][0])
        with self.assertRaises(ValueError):
            store.clean_storage(obj)
        with self.assertRaises(ValueError):
            store.clean_storage({'pools': [None] * 65})


class HostFilesystemSampling(unittest.TestCase):
    def test_inode_counts_are_independent_of_byte_capacity(self):
        host = agent.HostSampler()
        cases = [({}, None, None), ({'f_files': 20}, None, None),
                 ({'f_files': 0, 'f_ffree': 0}, None, None),
                 ({'f_files': 20, 'f_ffree': -1}, None, None),
                 ({'f_files': 20, 'f_ffree': 21}, None, None),
                 ({'f_files': 2**64 - 1, 'f_ffree': 10}, None, None),
                 ({'f_files': 20, 'f_ffree': False}, None, None),
                 ({'f_files': 20, 'f_ffree': 20}, 0, 20),
                 ({'f_files': 20, 'f_ffree': 0}, 20, 20)]
        for inodes, used, total in cases:
            with self.subTest(inodes=inodes):
                fs = SimpleNamespace(f_blocks=100, f_bfree=30, f_frsize=4096, **inodes)
                with patch('agent.os.statvfs', create=True, return_value=fs):
                    out = {}
                    host.filesystem(out)
                self.assertEqual(out, {'disk_inodes_used': used, 'disk_inodes_total': total,
                                       'disk': 70 * 4096, 'disk_total': 100 * 4096})

    def test_inode_counts_are_null_if_filesystem_read_is_unavailable(self):
        with tempfile.TemporaryDirectory() as proc:
            proc_root = Path(proc)
            host = agent.HostSampler(proc_root)
            (proc_root / 'uptime').write_text('123.45 0')
            for statvfs in (None, Mock(side_effect=OSError)):
                with self.subTest(statvfs=statvfs), patch('agent.os.statvfs', statvfs, create=True):
                    out = host.collect()
                self.assertIsNone(out['disk_inodes_used'])
                self.assertIsNone(out['disk_inodes_total'])
                self.assertNotIn('disk', out)
                self.assertEqual(out['uptime'], 123)


class AgentIntegration(unittest.TestCase):
    def test_report_wires_storage_without_new_instance_requests(self):
        sampler = agent.Sampler('/fake/socket', connections=False, storage=storage.StorageSampler(lambda *_: []))
        fs = SimpleNamespace(f_blocks=100, f_bfree=90, f_frsize=4096, f_files=1000, f_ffree=100, f_favail=80)
        with tempfile.TemporaryDirectory() as proc, \
                patch('agent.incus_get', side_effect=[dict(INFO), []]) as get, \
                patch('agent.os.statvfs', create=True, return_value=fs) as statvfs, \
                patch('agent.post', return_value={'interval': 15}) as post, patch('builtins.print'):
            host = agent.HostSampler(Path(proc), '/run/host-fs')
            agent.run(sampler, host, {'url': 'https://controller.invalid', 'token': 'test'}, once=True)
        payload = post.call_args.args[3]
        self.assertEqual(get.call_count, 2)
        statvfs.assert_called_once_with('/run/host-fs')
        self.assertEqual(payload['instances'], [])
        self.assertEqual(payload['host']['disk_inodes_total'], 1000)
        self.assertEqual(payload['host']['disk_inodes_used'], 900)
        self.assertEqual(payload['host']['storage']['host_used'], 10 * 4096)
        self.assertEqual(payload['host']['storage']['host_total'], 100 * 4096)
        self.assertEqual(payload['host']['storage']['status'], 'ok')
        self.assertEqual(payload['host']['storage']['measured_at'], payload['sampled'])
        self.assertEqual(store.clean_host(payload['host'])['storage'], payload['host']['storage'])

    def test_main_only_enables_bridge_in_docker_mode_with_standard_socket(self):
        for mode, sock, native, docker in [('native', '/var/lib/incus/unix.socket', True, False),
                                           ('docker', '/var/lib/incus/unix.socket', False, True),
                                           ('docker', '/tmp/custom.socket', False, False),
                                           ('other', '/run/incus/unix.socket', False, False)]:
            with self.subTest(mode=mode, sock=sock), patch.dict(os.environ, {'IA_AGENT_MODE': mode}), \
                    patch('sys.argv', ['agent.py', '--probe', '--socket', sock]), \
                    patch('agent.StorageSampler') as constructor, patch('agent.Sampler') as sampler, \
                    patch('agent.host_metrics', return_value={}), patch('builtins.print'):
                sampler.return_value.collect.return_value = []
                agent.main()
                self.assertEqual(constructor.call_args.kwargs, {'native_logs': native, 'docker_logs': docker})

    def test_bounded_get_and_response_size(self):
        with patch('agent.incus_request', return_value=({'metadata': {}}, None)) as request:
            self.assertEqual(agent.storage_get('/1.0/storage-pools?recursion=1', '/fake/socket', .25), {})
            request.assert_called_once_with('GET', '/1.0/storage-pools?recursion=1', '/fake/socket',
                                            timeout=.25, max_bytes=1024 * 1024)
        with patch('agent.socket.AF_UNIX', 1, create=True), patch('agent.socket.socket'), \
                patch('agent.http.client.HTTPConnection') as connection:
            conn = connection.return_value
            response = conn.getresponse.return_value
            response.status = 200
            response.read.side_effect = io.BytesIO(b'0123456789').read
            with self.assertRaises(ValueError):
                agent.incus_request('GET', '/1.0/storage-pools', '/fake/socket', timeout=1, max_bytes=8)
            response.read.assert_called_once_with(9)
            conn.close.assert_called_once()


if __name__ == '__main__':
    unittest.main()
