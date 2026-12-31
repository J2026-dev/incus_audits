"""Synthetic archives only. Block YAML follows official v7.8.0 struct tags and
WithV2Defaults layout, reviewed 2026-12-31. NOT a real container export/drill.
"""
import copy
from dataclasses import replace
import gzip
import hashlib
import io
import json
import os
from pathlib import Path
import tarfile
import tempfile
import unittest
from unittest.mock import Mock, patch

import agent_restore as r
from agent_backup import BackupConfig, WebDAVConfig

ID = '11111111-1111-4111-8111-111111111111'
SOURCE = '22222222-2222-4222-8222-222222222222'
NEW = '33333333-3333-4333-8333-333333333333'
POLICY = r.RestorePolicy('a' * 64, 'restore-quarantine', 'restore-pool', 1024**2, 1024**2, 1)
CONFIG = BackupConfig('/private/stage', WebDAVConfig('https://dav.invalid/business', 'synthetic', 'not-a-password'),
                      enabled=True, max_bytes=1024**2, reserve_bytes=1)
RAW = dict(id=ID, source_job=NEW, target=POLICY.project + '/restored-copy', source_uuid=SOURCE,
           artifact=dict(object_name='ia-backup-' + 'c' * 64 + '.tar.gz', size_bytes=123, sha256='d' * 64))


# Native canonical block YAML, not JSON-as-YAML. A source-structure-derived
# fixture (no official backup fixture found in the pinned repository tree).
YAML_CONFIG = '''container:
  architecture: x86_64
  config:
    boot.autostart: "true"
    image.release: "12"
    volatile.uuid: 22222222-2222-4222-8222-222222222222
    volatile.last_state.idmap: '[{"Isuid":true,"Isgid":false,"Hostid":1000000,"Nsid":0,"Maprange":65536},{"Isuid":false,"Isgid":true,"Hostid":1000000,"Nsid":0,"Maprange":65536}]'
  devices: {}
  ephemeral: false
  profiles:
  - default
  stateful: false
  description: ""
  created_at: 2026-01-01T00:00:00Z
  expanded_config:
    boot.autostart: "true"
    volatile.uuid: 22222222-2222-4222-8222-222222222222
  expanded_devices:
    eth0:
      network: incusbr0
      type: nic
    root:
      path: /
      pool: default
      type: disk
  name: source-ct
  status: Stopped
  status_code: 102
  last_used_at: 0001-01-01T00:00:00Z
  location: none
  type: container
  project: default
snapshots:
- architecture: x86_64
  config:
    boot.autostart: "true"
    volatile.uuid: 22222222-2222-4222-8222-222222222222
  created_at: 2026-01-01T00:00:00Z
  description: snapshot
  devices: {}
  ephemeral: false
  expanded_config:
    volatile.uuid: 22222222-2222-4222-8222-222222222222
  expanded_devices:
    eth0:
      network: incusbr0
      type: nic
    root:
      path: /
      pool: default
      type: disk
  last_used_at: 0001-01-01T00:00:00Z
  name: snap0
  profiles:
  - default
  stateful: false
  size: 4096
pool:
  config: {}
  description: ""
  name: default
  driver: dir
  used_by: []
  status: Created
  locations: []
profiles:
- config: {}
  description: ""
  devices:
    eth0:
      network: incusbr0
      type: nic
    root:
      path: /
      pool: default
      type: disk
  name: default
  used_by: []
volume:
  config: {}
  description: ""
  name: source-ct
  type: container
  content_type: filesystem
  project: default
volume_snapshots:
- name: snap0
  config: {}
  type: container
  content_type: filesystem
  project: default
'''


def metadata():
    return r.parse_metadata(YAML_CONFIG.encode())


def fixture_members(yaml=True):
    config = metadata()
    header = ('name: source-ct\nbackend: dir\npool: default\nsnapshots:\n- snap0\n'
              'optimized: false\noptimized_header: false\ntype: container\nconfig:\n' +
              ''.join('  ' + line + '\n' for line in YAML_CONFIG.splitlines())).encode() if yaml else json.dumps(
                  dict(name='source-ct', backend='dir', pool='default', snapshots=['snap0'],
                       optimized=False, optimized_header=False, type='container', config=config)).encode()
    return [('backup/index.yaml', header), ('backup/snapshots', None),
            ('backup/snapshots/snap0', None), ('backup/snapshots/snap0/rootfs', None),
            ('backup/snapshots/snap0/rootfs/etc', None),
            ('backup/snapshots/snap0/rootfs/etc/hostname', b'source-ct\n'),
            ('backup/container', None),
            ('backup/container/backup.yaml', YAML_CONFIG.encode() if yaml else json.dumps(config).encode()),
            ('backup/container/metadata.yaml', b'templates: {}\n'), ('backup/container/templates', None),
            ('backup/container/templates/hosts.tpl', b'not evaluated'), ('backup/container/rootfs', None),
            ('backup/container/rootfs/etc', None), ('backup/container/rootfs/etc/hostname', b'source-ct\n')]


def write_archive(path, members):
    with tarfile.open(path, 'w:gz', format=tarfile.PAX_FORMAT) as out:
        for name, value in members:
            item = name if isinstance(name, tarfile.TarInfo) else tarfile.TarInfo(name)
            if not isinstance(name, tarfile.TarInfo):
                item.mode = 0o700 if value is None else 0o600
                item.type = tarfile.DIRTYPE if value is None else tarfile.REGTYPE
            item.size = len(value) if value is not None else 0
            out.addfile(item, io.BytesIO(value) if value else None)
    path.chmod(0o600)
    raw = path.read_bytes()
    return replace(r.parse_job(RAW, POLICY), size_bytes=len(raw), sha256=hashlib.sha256(raw).hexdigest())


class Protocol(unittest.TestCase):
    def test_valid_job_and_local_policy(self):
        job = r.parse_job(RAW, POLICY)
        self.assertEqual(job.project, POLICY.project)
        self.assertEqual(job.object_name, RAW['artifact']['object_name'])

    def test_invalid_job_fields_and_unauthorized_targets(self):
        for change in ({'url': 'https://other.invalid'}, {'target': 'default/new'}, {'target': POLICY.project + '/../escape'},
                       {'source_uuid': 'invalid'}, {'id': True}, {'source_job': 'x'}, {'target': POLICY.project + '/--copy'}):
            with self.subTest(change=change), self.assertRaises(r.RestoreError):
                r.parse_job(dict(RAW, **change), POLICY)
        for a in ({'size_bytes': True}, {'size_bytes': POLICY.max_download_bytes + 1}, {'size_bytes': 0},
                  {'object_name': '../backup.tar.gz'}, {'sha256': 'x' * 64}, {'url': 'https://dav.invalid'}):
            with self.subTest(a=a), self.assertRaises(r.RestoreError):
                r.parse_job(dict(RAW, artifact=dict(RAW['artifact'], **a)), POLICY)

    def test_policy_disallows_default_unknown_budgets_and_types(self):
        for change in ({'project': 'default'}, {'pool': 'a/b'}, {'pairing_fingerprint': 'old'},
                       {'max_download_bytes': True}, {'max_unpacked_bytes': 1}, {'download_seconds': 0}):
            with self.subTest(change=change), self.assertRaises(r.RestoreError):
                r.validate_policy(replace(POLICY, **change))

    def test_audited_series(self):
        for value in ('7.8', '7.8.0', '7.8.1', '7.8.18'):
            self.assertTrue(r._audited_version(value))
        for value in ('7.7.0', '7.9.0', '8.0.0', '7.8.0-dev', '7.8.0+custom', None):
            self.assertFalse(r._audited_version(value))


class Metadata(unittest.TestCase):
    def test_canonical_block_yaml_snapshot_maps_and_strings(self):
        obj = metadata()
        self.assertEqual(obj['container']['config']['boot.autostart'], 'true')
        self.assertEqual(obj['container']['config']['image.release'], '12')
        self.assertEqual(obj['container']['profiles'], ['default'])
        self.assertEqual(obj['snapshots'][0]['name'], 'snap0')
        self.assertIs(obj['snapshots'][0]['stateful'], False)
        self.assertEqual(obj['volume_snapshots'][0]['name'], 'snap0')

    def test_indentful_sequences(self):
        self.assertEqual(r.parse_metadata(b'snapshots:\n  - name: snap0\n    profiles:\n      - default\nother: {}\n'),
                         {'snapshots': [{'name': 'snap0', 'profiles': ['default']}], 'other': {}})

    def test_unsupported_yaml_rejected_not_guessed(self):
        for data in (b'key: &anchor {}\n', b'key: *anchor\n', b'key: !!str test\n', b'key: |\n  raw\n',
                     b'key: [a,b]\n', b'key: yes\n', b'key: value # comment\n', b'key: null\nkey: duplicate\n',
                     b'{"x":1,"x":2}', b'---\nx: 1\n', b'\tkey: raw\n', b'a: 1\n b: 2\n'):
            with self.subTest(data=data), self.assertRaises(r.RestoreError):
                r.parse_metadata(data)

    def test_every_snapshot_network_profiles_config_replaced(self):
        safe = r.sanitize_config(metadata(), r.parse_job(RAW, POLICY), POLICY, ['snap0'])
        for obj in [safe['container'], *safe['snapshots']]:
            self.assertEqual(obj['profiles'], [])
            self.assertNotIn('eth0', obj['devices'])
            self.assertNotIn('image.release', obj['config'])
            self.assertEqual(obj['config']['security.protection.start'], 'true')
            self.assertEqual(obj['config']['boot.autostart'], 'false')
            self.assertEqual(obj['devices']['root']['pool'], POLICY.pool)
            self.assertEqual(obj['devices']['root']['size'], str(POLICY.max_unpacked_bytes))

    def test_unsafe_instance_and_snapshot_config_refused(self):
        for label in ('container', 'snapshots'):
            for key, value in (('raw.lxc', 'lxc.test=bad'), ('security.privileged', 'true'),
                               ('security.nesting', 'true'), ('volatile.uuid', NEW)):
                with self.subTest(label=label, key=key), self.assertRaises(r.RestoreError):
                    obj = metadata()
                    inst = obj[label] if label == 'container' else obj[label][0]
                    inst['config'][key] = value
                    r.sanitize_config(obj, r.parse_job(RAW, POLICY), POLICY, ['snap0'])

    def test_external_devices_stateful_dependent_volume_rejected(self):
        for dev in ({'type': 'disk', 'source': '/host', 'path': '/data'}, {'type': 'proxy'},
                    {'type': 'unix-char'}, {'type': 'disk', 'path': '/data', 'pool': 'other'}):
            obj = metadata()
            obj['snapshots'][0]['expanded_devices']['extra'] = dev
            with self.subTest(dev=dev), self.assertRaises(r.RestoreError):
                r.sanitize_config(obj, r.parse_job(RAW, POLICY), POLICY, ['snap0'])
        for change in ('dependent_volumes', 'stateful'):
            obj = metadata()
            if change == 'stateful':
                obj['container']['stateful'] = True
            else:
                obj[change] = [{'config': {}}]
            with self.assertRaises(r.RestoreError):
                r.sanitize_config(obj, r.parse_job(RAW, POLICY), POLICY, ['snap0'])

    def test_host_root_idmap_refused(self):
        obj = metadata()
        rows = json.loads(obj['container']['config']['volatile.last_state.idmap'])
        rows[0]['Hostid'] = 0
        obj['container']['config']['volatile.last_state.idmap'] = json.dumps(rows)
        with self.assertRaises(r.RestoreError):
            r.sanitize_config(obj, r.parse_job(RAW, POLICY), POLICY, ['snap0'])


class Archive(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory(prefix='ia-test-restore-')
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        p = patch.object(r.os, 'geteuid', return_value=self.root.stat().st_uid, create=True)
        p.start()
        self.addCleanup(p.stop)
        if os.name == 'nt':
            nofollow = patch.object(r.os, 'O_NOFOLLOW', 0, create=True)
            nofollow.start()
            self.addCleanup(nofollow.stop)
            nonblock = patch.object(r.os, 'O_NONBLOCK', 0, create=True)
            nonblock.start()
            self.addCleanup(nonblock.stop)
            self.mode = patch.object(r.stat, 'S_IMODE', return_value=0o600)
            self.mode.start()
            self.addCleanup(self.mode.stop)

    def prepare(self, members, **policy):
        source, dest = self.root / 'source.gz', self.root / 'dest.tar'
        source.unlink(missing_ok=True)
        dest.unlink(missing_ok=True)
        job = write_archive(source, members)
        return r.prepare_archive(source, dest, job, replace(POLICY, **policy), 32), dest

    def test_block_yaml_native_structure_and_no_templates(self):
        names, dest = self.prepare(fixture_members(yaml=True))
        self.assertEqual(names, ('snap0',))
        with tarfile.open(dest) as result:
            self.assertNotIn('backup/container/templates/hosts.tpl', result.getnames())
            self.assertNotIn('backup/container/metadata.yaml', result.getnames())
            for name in ('backup/index.yaml', 'backup/container/backup.yaml'):
                obj = json.load(result.extractfile(name))
                safe = obj['config'] if name.endswith('index.yaml') else obj
                for inst in [safe['container'], *safe['snapshots']]:
                    self.assertEqual(inst['profiles'], [])
                    self.assertEqual(set(inst['devices']), {'root'})
                    self.assertEqual(inst['config']['boot.autostart'], 'false')
            self.assertEqual(result.extractfile('backup/container/rootfs/etc/hostname').read(), b'source-ct\n')
            self.assertEqual(result.extractfile('backup/snapshots/snap0/rootfs/etc/hostname').read(), b'source-ct\n')

    def test_json_metadata(self):
        self.prepare(fixture_members(yaml=False))

    def test_empty_credentials_markers_are_omitted(self):
        markers = ('backup/container/credentials', 'backup/snapshots/snap0/credentials')
        names, dest = self.prepare([*fixture_members(), (markers[0], None), (markers[1], None)])
        self.assertEqual(names, ('snap0',))
        with tarfile.open(dest) as result:
            for marker in markers:
                self.assertNotIn(marker, result.getnames())

    def test_credentials_only_accepts_empty_declared_directory_markers(self):
        for path in ('backup/container/credentials', 'backup/snapshots/snap0/credentials'):
            directory = tarfile.TarInfo(path)
            directory.type = tarfile.DIRTYPE
            for extra in ([(path, b'')], [(directory, b'\0')], [(path + '-other', None)],
                          [(path, None), (path + '/file', b'x')], [(path, None), (path + '/sub', None)]):
                with self.subTest(extra=extra), self.assertRaises(r.RestoreError):
                    self.prepare([*fixture_members(), *extra])
            for typ in (tarfile.SYMTYPE, tarfile.LNKTYPE):
                for name in (path, path + '/link'):
                    link = tarfile.TarInfo(name)
                    link.type, link.linkname = typ, 'backup/container/rootfs/etc/hostname'
                    with self.subTest(name=name, typ=typ), self.assertRaises(r.RestoreError):
                        self.prepare([*fixture_members(), (link, b'')])
        with self.assertRaises(r.RestoreError):
            self.prepare([*fixture_members(), ('backup/snapshots/undeclared/credentials', None)])

    def test_guest_symlink_and_same_filesystem_hardlink_preserved(self):
        link = tarfile.TarInfo('backup/container/rootfs/etc/mtab')
        link.type, link.linkname = tarfile.SYMTYPE, '/proc/mounts'
        hard = tarfile.TarInfo('backup/container/rootfs/etc/hostname-copy')
        hard.type, hard.linkname = tarfile.LNKTYPE, 'backup/container/rootfs/etc/hostname'
        _, dest = self.prepare([*fixture_members(), (link, b''), (hard, b'')])
        with tarfile.open(dest) as result:
            self.assertEqual(result.getmember(link.name).linkname, '/proc/mounts')
            self.assertEqual(result.extractfile(hard.name).read(), b'source-ct\n')

    def test_link_parent_alias_and_cross_snapshot_hardlink_rejected(self):
        for name, typ, target, extra in (
                ('backup/container/rootfs/etc/alias', tarfile.SYMTYPE, '/tmp', ('backup/container/rootfs/etc/alias/file', b'x')),
                ('backup/container/rootfs/etc/hard', tarfile.LNKTYPE, 'backup/snapshots/snap0/rootfs/etc/hostname', None),
                ('backup/container/rootfs/etc/before', tarfile.LNKTYPE, 'backup/container/rootfs/not-yet', None)):
            info = tarfile.TarInfo(name)
            info.type, info.linkname = typ, target
            values = [*fixture_members(), (info, b'')]
            if extra:
                values.append(extra)
            with self.subTest(name=name), self.assertRaises(r.RestoreError):
                self.prepare(values)

    def test_special_files_explicitly_unsupported(self):
        for typ in (tarfile.CHRTYPE, tarfile.BLKTYPE, tarfile.FIFOTYPE, tarfile.GNUTYPE_SPARSE):
            info = tarfile.TarInfo('backup/container/rootfs/special')
            info.type = typ
            with self.subTest(typ=typ), self.assertRaises((r.RestoreError, tarfile.TarError)):
                self.prepare([*fixture_members(), (info, b'')])

    def test_paths_duplicates_metadata_links_undeclared_snapshots_refused(self):
        for bad in ('/backup/container/rootfs/absolute', 'backup/container/rootfs/../escape',
                    'backup/container/rootfs//double', 'backup/undeclared/rootfs/data',
                    'backup/snapshots/not-declared/rootfs/data', 'backup/container/other-runtime-file'):
            with self.subTest(bad=bad), self.assertRaises(r.RestoreError):
                self.prepare([*fixture_members(), (bad, b'x')])
        with self.assertRaises(r.RestoreError):
            self.prepare([*fixture_members(), fixture_members()[-1]])
        link = tarfile.TarInfo('backup/container/backup.yaml')
        link.type, link.linkname = tarfile.SYMTYPE, '/host/config'
        members = fixture_members()
        members[7] = link, b''
        with self.assertRaises(r.RestoreError):
            self.prepare(members)

    def test_missing_metadata_root_and_index_order_refused(self):
        for bad in ([x for x in fixture_members() if x[0] != 'backup/container/backup.yaml'],
                    [x for x in fixture_members() if x[0] != 'backup/snapshots/snap0/rootfs'],
                    list(reversed(fixture_members()))):
            with self.subTest(), self.assertRaises(r.RestoreError):
                self.prepare(bad)

    def test_mismatched_metadata_and_budget_refused(self):
        members = fixture_members()
        members[7] = members[7][0], members[7][1].replace(b'source-ct', b'different-ct')
        with self.assertRaises(r.RestoreError):
            self.prepare(members)
        with self.assertRaises(r.RestoreError):
            self.prepare(fixture_members(), max_unpacked_bytes=10240)

    def test_checksum_and_expired_deadline_refused(self):
        source, dest = self.root / 'source.gz', self.root / 'dest.tar'
        job = write_archive(source, fixture_members())
        with self.assertRaises(r.RestoreError):
            r.prepare_archive(source, dest, replace(job, sha256='0' * 64), POLICY, 32)
        with patch.object(r.time, 'monotonic', side_effect=[0, POLICY.inspect_seconds + 1]):
            with self.assertRaises(r.RestoreError):
                r.prepare_archive(source, dest, job, POLICY, 32)

    def test_internal_pax_size_bounded_before_allocation(self):
        header = tarfile.TarInfo('internal-pax')
        header.type, header.size = tarfile.XHDTYPE, 65537
        source = self.root / 'source.gz'
        source.write_bytes(gzip.compress(header.tobuf(format=tarfile.USTAR_FORMAT)))
        source.chmod(0o600)
        job = replace(r.parse_job(RAW, POLICY), size_bytes=source.stat().st_size,
                      sha256=hashlib.sha256(source.read_bytes()).hexdigest())
        with self.assertRaises(r.RestoreError):
            r.prepare_archive(source, self.root / 'dest.tar', job, POLICY, 32)


def environment():
    cfg = dict(r.PROJECT_CONFIG, **{'restricted.storage-pools.access': POLICY.pool,
                                  'limits.disk': str(POLICY.max_unpacked_bytes)})
    cfg.update({'restricted.devices.' + k: 'block' for k in r.BLOCKED_DEVICES})
    return {'/1.0': dict(auth='trusted', api_extensions=['container_backup', 'container_backup_override_pool',
                'backup_override_name', 'backup_override_config', 'backup_import_copy'],
                environment=dict(server='incus', server_clustered=False, server_version='7.8')),
            '/1.0/projects/' + POLICY.project: dict(name=POLICY.project, config=cfg),
            '/1.0/profiles?project=' + POLICY.project + '&recursion=1': [dict(name='default', config={}, devices={})],
            '/1.0/networks?project=' + POLICY.project: [],
            '/1.0/storage-pools/' + POLICY.pool: dict(name=POLICY.pool, status='Created', driver='zfs'),
            '/1.0/instances?project=' + POLICY.project: [],
            '/1.0/storage-pools/' + POLICY.pool + '/volumes?project=' + POLICY.project: [],
            '/1.0/storage-pools/' + POLICY.pool + '/resources': dict(space=dict(total=10**12, used=1))}


class CLI(unittest.TestCase):
    def setUp(self):
        self.cli = object.__new__(r.RestoreCLI)
        self.cli.config = CONFIG
        self.responses = environment()
        self.cli._output = Mock(return_value=b'7.8\n')
        self.cli.query = Mock(side_effect=lambda path: self.responses[path])

    def test_valid_project_pool_profile(self):
        self.cli.verify_environment(POLICY)

    def test_idle_daemon_requires_complete_success_envelope_even_if_empty(self):
        from remote_restore_worker import _idle_daemon
        good = dict(type='sync', status='Success', status_code=200, operation='',
                    error_code=0, error='', metadata={})
        self.cli.verify_daemon = Mock()
        self.cli._output.return_value = json.dumps(good).encode()
        _idle_daemon(self.cli)
        self.cli._output.assert_called_once_with(['query', '--raw', 'local:/1.0/operations?all-projects=true'])
        for invalid in (b'', b'{', b'{}', b'[]', b'null'):
            self.cli._output.return_value = invalid
            with self.subTest(raw=invalid), self.assertRaises(r.RestoreError):
                _idle_daemon(self.cli)
        for key, value in (('type', 'async'), ('status', 'Failure'), ('status_code', 401),
                           ('operation', 'other'), ('error_code', False), ('error', 'failed'),
                           ('metadata', None), ('metadata', []), ('metadata', {'success': ['ended']})):
            self.cli._output.return_value = json.dumps(good | {key: value}).encode()
            with self.subTest(key=key, value=value), self.assertRaises(r.RestoreError):
                _idle_daemon(self.cli)

    def test_each_missing_or_relaxed_restriction_refused(self):
        cfg = self.responses['/1.0/projects/' + POLICY.project]['config']
        for key in list(cfg):
            old = cfg.pop(key)
            with self.subTest(key=key), self.assertRaises(r.RestoreError):
                self.cli.verify_environment(POLICY)
            cfg[key] = old
        cfg['restricted.containers.lowlevel'] = 'allow'
        with self.assertRaises(r.RestoreError):
            self.cli.verify_environment(POLICY)

    def test_occupied_project_network_profile_refused(self):
        for path, bad in (
                ('/1.0/instances?project=' + POLICY.project, ['/1.0/instances/exists']),
                ('/1.0/networks?project=' + POLICY.project, ['/1.0/networks/bridged']),
                ('/1.0/profiles?project=' + POLICY.project + '&recursion=1',
                 [dict(name='default', config={}, devices={'eth0': {'type': 'nic'}})])):
            old, self.responses[path] = self.responses[path], bad
            with self.subTest(path=path), self.assertRaises(r.RestoreError):
                self.cli.verify_environment(POLICY)
            self.responses[path] = old

    def test_explicit_inc78_recheck_isolated_from_original_single_slot_policy(self):
        cfg = self.responses['/1.0/projects/' + POLICY.project]['config']
        compat = replace(POLICY, incus_recheck=True)
        with self.assertRaises(r.RestoreError):
            self.cli.verify_environment(compat)
        cfg.update({'user.incus-audits.restore': 'quarantine-78-recheck', 'limits.instances': '2',
                    'limits.containers': '2', 'limits.disk': str(2 * POLICY.max_unpacked_bytes)})
        with self.assertRaises(r.RestoreError):
            self.cli.verify_environment(POLICY)
        self.cli.verify_environment(compat)
        for key, invalid in (('limits.instances', '3'), ('limits.containers', '1'), ('limits.disk', '1TiB'),
                             ('restricted.devices.nic', 'allow'), ('user.incus-audits.restore', 'quarantine-v1')):
            prev, cfg[key] = cfg[key], invalid
            with self.subTest(key=key), self.assertRaises(r.RestoreError):
                self.cli.verify_environment(compat)
            cfg[key] = prev
        guests = self.responses['/1.0/instances?project=' + POLICY.project]
        guests.append('existing')
        with self.assertRaises(r.RestoreError):
            self.cli.verify_environment(compat)
        guests.clear()
        self.responses['/1.0/storage-pools/' + POLICY.pool + '/resources']['space']['total'] = compat.project_bytes
        with self.assertRaises(r.RestoreError):
            self.cli.verify_environment(compat)

        self.cli.verify_environment(compat, require_empty=False)
        self.responses['/1.0/storage-pools/' + POLICY.pool + '/resources']['space']['total'] = 1
        with self.assertRaises(r.RestoreError):
            self.cli.verify_environment(compat, require_empty=False)

    def test_inc78_recheck_requires_one_new_instance_and_single_root_budget(self):
        compat = replace(POLICY, incus_recheck=True)
        job = r.parse_job(RAW, compat)
        self.cli.verify_environment = Mock()
        guests = self.responses['/1.0/instances?project=' + POLICY.project + '&recursion=1'] = [self.confirmed_object()]
        self.responses['/1.0/instances/restored-copy/snapshots?project=' + POLICY.project + '&recursion=1'] = []
        self.assertEqual(self.cli.confirm(job, compat, ()), NEW)
        guests.append(self.confirmed_object())
        with self.assertRaises(r.RestoreError):
            self.cli.confirm(job, compat, ())
        guests.pop()
        next(iter(guests[0]['expanded_devices'].values()))['size'] = str(compat.project_bytes)
        with self.assertRaises(r.RestoreError):
            self.cli.confirm(job, compat, ())

    def test_import_copy_project_pool_no_start_force(self):
        self.cli._command = Mock()
        self.cli.import_copy(Path('/private/quarantine.tar'), r.parse_job(RAW, POLICY), POLICY)
        args, seconds = self.cli._command.call_args.args
        self.assertEqual(args[:4], ['import', 'local:', str(Path('/private/quarantine.tar')), 'restored-copy'])
        self.assertIn('--copy', args)
        self.assertNotIn('--force', args)
        self.assertIn('boot.autostart=false', args)
        self.assertIn('security.protection.start=true', args)
        self.assertEqual(seconds, POLICY.import_seconds)

    def confirmed_object(self, snapshot=False):
        obj = r.sanitize_config(metadata(), r.parse_job(RAW, POLICY), POLICY, ['snap0'])
        inst = obj['snapshots'][0] if snapshot else obj['container']
        inst = copy.deepcopy(inst)
        ident = '44444444-4444-4444-8444-444444444444' if snapshot else NEW
        inst['config']['volatile.uuid'] = ident
        inst['expanded_config']['volatile.uuid'] = ident
        if not snapshot:
            inst.update(name='restored-copy', status='Stopped', status_code=102)
        return inst

    def test_confirmation_checks_inert_parent_and_fresh_independent_snapshot_uuid(self):
        job = r.parse_job(RAW, POLICY)
        self.responses['/1.0/instances?project=' + POLICY.project + '&recursion=1'] = [self.confirmed_object()]
        self.responses['/1.0/instances/restored-copy/snapshots?project=' + POLICY.project + '&recursion=1'] = [
            self.confirmed_object(snapshot=True)]
        self.assertEqual(self.cli.confirm(job, POLICY, ('snap0',)), NEW)

    def test_confirmation_rejects_original_uuid_network_autostart_or_raw(self):
        job = r.parse_job(RAW, POLICY)
        for change in ('uuid', 'network', 'autostart', 'raw'):
            obj = self.confirmed_object()
            if change == 'uuid':
                obj['config']['volatile.uuid'] = SOURCE
            elif change == 'network':
                obj['expanded_devices']['eth0'] = {'type': 'nic'}
            elif change == 'autostart':
                obj['expanded_config']['boot.autostart'] = 'true'
            else:
                obj['config']['raw.lxc'] = 'unexpected'
            with self.subTest(change=change), self.assertRaises(r.RestoreError):
                r._confirm_instance(obj, job, POLICY, snapshot=False)


class Engine(unittest.TestCase):
    def setUp(self):
        for name in ('_stage', 'RestoreCLI', 'download', 'prepare_archive', '_space', 'validate_config'):
            p = patch.object(r, name)
            setattr(self, name, p.start())
            self.addCleanup(p.stop)
        self._stage.return_value.__enter__.return_value = Path('/private/stage/one')
        self.cli = self.RestoreCLI.return_value
        self.cli.confirm.return_value = NEW
        self.prepare_archive.return_value = ('snap0',)
        self.revalidate = Mock()
        self.job = r.parse_job(RAW, POLICY)

    def run_engine(self):
        return r.run_restore(CONFIG, POLICY, self.job, incus_socket='/private/socket',
                             revalidate=self.revalidate, maintenance_authorized=True)

    def test_success_revalidates_before_import_and_never_start(self):
        self.assertEqual(self.run_engine(), r.RestoreResult('succeeded', None, NEW))
        self.assertEqual(self.revalidate.call_count, 2)
        self.assertEqual(self.cli.verify_environment.call_count, 2)
        self.cli.import_copy.assert_called_once()
        self.cli.start.assert_not_called()
        self.cli.stop.assert_not_called()

    def test_download_inspection_revoke_occupied_project_prevent_import(self):
        for gate in (self.download, self.prepare_archive, self.revalidate, self.cli.verify_environment):
            gate.side_effect = ValueError('not-a-password')
            result = self.run_engine()
            self.assertEqual(result.status, 'failed')
            self.assertNotIn('not-a-password', repr(result))
            self.cli.import_copy.assert_not_called()
            gate.side_effect = None

    def test_import_timeout_confirmation_cleanup_failure_uncertain(self):
        for gate in (self.cli.import_copy, self.cli.confirm, self._stage.return_value.__exit__):
            gate.side_effect = TimeoutError('not-a-password')
            self.assertEqual(self.run_engine(), r.RestoreResult('uncertain', 'needs_review'))
            self.cli.import_copy.assert_called_once()
            self.cli.reset_mock()
            gate.side_effect = None

    def test_maintenance_attestation_required(self):
        result = r.run_restore(CONFIG, POLICY, self.job, incus_socket='/private/socket', revalidate=self.revalidate)
        self.assertEqual(result.status, 'failed')
        self.download.assert_not_called()
        self.cli.import_copy.assert_not_called()


if __name__ == '__main__':
    unittest.main()
