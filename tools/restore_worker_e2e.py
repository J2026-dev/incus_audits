#!/usr/bin/env python3
"""Opt-in scheduled backup -> archive verification -> real quarantine Worker drill.

    sudo IA_INCUS_SOCKET=/run/iaudit-e2e/unix.socket python3 -B tools/restore_worker_e2e.py --confirm RUN-REAL-INCUS-E2E

Only on a disposable, exclusive Linux Incus 7.8.x daemon. Explicit non-default
root-owned socket; no other writers, instances, projects or pools. Pre-create:
* default project, empty iaudit-e2e-source dir pool, one trusted small preloaded
  container image as in remote_backup_e2e.py (portable, no special files).
* iaudit-e2e-quarantine per docs/RESTORE.md with limits.disk=2147483648,
  empty local default profile, no networks/instances/volumes and access only
  to iaudit-e2e-restore, a separate empty quota-capable dir/btrfs/zfs pool.

Allow >=5 GiB free on staging and each pool, plus daemon upload/snapshot
headroom. Never point at production. No project/pool creation, edits or removal.
Only a verified stopped quarantine copy is deleted. On interruption/uncertainty
inspect the disposable daemon (operations, instances and volumes) manually;
fixture credentials, DB and fuse are temporary. The native runner retains its
separate ordinary default-project scratch import/marker check and cleanup.
"""
import os
from pathlib import Path
import re
import secrets
import stat
import sys
from types import SimpleNamespace
from unittest.mock import patch

if __package__:
    from . import archive_backup_e2e as archive
else:
    import archive_backup_e2e as archive

native = archive.native
require = native.require
PROJECT = 'iaudit-e2e-quarantine'
POOL = 'iaudit-e2e-restore'
SOURCE_POOL = 'iaudit-e2e-source'
DISK = 2 * native.GIB


def _socket():
    raw = os.environ.get(native.SOCKET_ENV)
    require(raw and Path(raw).is_absolute() and raw not in native.DEFAULT_SOCKETS,
            'explicit_test_socket_required')
    path = Path(raw)
    info = path.lstat()
    require(path.resolve(strict=True) == path and stat.S_ISSOCK(info.st_mode) and info.st_uid == 0 and
            not any(Path(p).exists() and path.samefile(p) for p in native.DEFAULT_SOCKETS),
            'dedicated_test_socket_required')
    return raw, info.st_dev, info.st_ino


class RestoreFixture(native.Fixture):
    """Check isolation before even the native negative cases create a guest."""
    def __init__(self, root, incus):
        self.socket = _socket()  # No native socket auto-discovery for this drill.
        super().__init__(root, incus)

    def check_socket(self):
        require(self.env['INCUS_SOCKET'] == self.socket[0] and _socket() == self.socket,
                'restore_socket_changed')

    def incus(self, *args, **kwargs):
        self.check_socket()  # Includes native cleanup after the hook returns.
        result = super().incus(*args, **kwargs)
        # Remember the native fixture's exact random marker at write time.
        # The source guest may have cleaned /tmp on its subsequent restart.
        if args[:2] == ('exec', 'local:' + self.name) and args[-1] == native.MARKER:
            require(re.fullmatch(r'[0-9a-f]{40}', args[-2]), 'invalid_native_marker')
            self.marker = args[-2].encode('ascii')
        return result

    def storage_and_image(self):
        from agent_restore import RestoreCLI
        from remote_restore_worker import _idle_daemon

        self.check_socket()
        # Read-only CLI before pairing exists. Actual authorize/claim repeat
        # verification with the real config and fingerprint-bound policy.
        cli = RestoreCLI(SimpleNamespace(incus_binary=self.binary, query_seconds=15), self.root,
                         incus_socket=self.socket[0])
        _idle_daemon(cli)
        cli.verify_environment(SimpleNamespace(project=PROJECT, pool=POOL, max_unpacked_bytes=DISK,
                                               reserve_bytes=native.HEADROOM - DISK))
        require(sorted(self.query('/1.0/projects')) == sorted(['/1.0/projects/default', '/1.0/projects/' + PROJECT])
                and self.query('/1.0/instances?all-projects=true') == [] and
                all(self.query(f'/1.0/storage-pools/{pool}/volumes?all-projects=true') == []
                    for pool in (SOURCE_POOL, POOL)),
                'empty_disposable_daemon_required')
        # The native runner only supports one pool. Keep exactly one source
        # dir pool and allow only the additional, verified quarantine pool.
        pools = self.query('/1.0/storage-pools?recursion=1')
        require(sorted(p['name'] for p in pools) == sorted([SOURCE_POOL, POOL]) and
                all(p['status'] == 'Created' and (p['name'] == POOL or p['driver'] == 'dir') for p in pools),
                'dedicated_test_pools_required')
        space = self.query(f'/1.0/storage-pools/{SOURCE_POOL}/resources')['space']
        require(0 <= space['used'] <= space['total'] - native.HEADROOM, 'insufficient_pool_space')
        images = self.query('/1.0/images?recursion=1')
        require(len(images) == 1, 'one_test_image_required')
        image = images[0]
        require(image['type'] == 'container' and type(image['size']) is int and 0 < image['size'] <= 400 * 1024**2
                and image['architecture'] in self.query('/1.0')['environment']['architectures'] and
                image['properties']['os'].lower() in ('alpine', 'debian', 'ubuntu') and
                re.fullmatch(r'[0-9a-f]{64}', image['fingerprint']), 'invalid_test_image')
        self.cli = cli
        return SOURCE_POOL, image['fingerprint']


class Download(archive.Readback):
    """A separate GET window and byte counter, never credit archive verification."""
    def consume_get(self, worker_once):
        with self.lock:
            require(not self.calls and not self.sent and self.allowed is None, 'restore_unexpected_read')
            self.allowed = 'GET'
        try:
            worker_once()
        finally:
            with self.lock:
                self.allowed = None
        with self.lock:
            require(self.calls == ['GET'] and self.sent == self.size, 'restore_download_mismatch')


def _exercise(admin, request, done, name, reads, worker_once, policy):
    from agent_restore import parse_job, UUID

    node = request['id']
    history = dict(node=node, before=None, limit=2)
    require(admin.request('restore/history', history)['rows'] == [] and
            admin.request('restore/options', {'id': node})['ready'] is False, 'restore_fixture_not_fresh')
    worker_once()  # Real idle claim; no download is permitted here.
    state = admin.request('restore/options', {'id': node})
    require(state['ready'] is True and state['busy'] is False and state['project'] == PROJECT and
            state['pool'] == POOL, 'restore_not_ready')
    target = PROJECT + '/' + name
    payload = dict(id=node, node_revision=request['node_revision'], source_job=done['id'],
                   new_name=name, confirm=target)
    admin.request('restore/request', payload, expect=401, authenticated=False)
    admin.request('restore/request', dict(payload, node_revision='stale'), expect=409)
    admin.request('restore/request', dict(payload, confirm=name), expect=400)
    pending = admin.request('restore/request', payload)
    job = parse_job(dict(id=pending['id'], source_job=done['id'], artifact=done['artifact'],
                         source_uuid=request['uuid'], target=target), policy)
    expected = dict(node=node, source_job=job.source_job, source_uuid=job.source_uuid, target=target)
    require(pending['status'] == 'pending' and pending['claimed'] is None and pending['uuid'] is None and
            all(pending[k] == v for k, v in expected.items()) and
            admin.request('restore/options', {'id': node})['busy'] is True, 'restore_not_pending')
    reads.consume_get(worker_once)
    result = admin.request('restore/history', history)
    require(len(result['rows']) == 1 and result['next_before'] is None, 'restore_history_not_unique')
    row = result['rows'][0]
    require(all(row[k] == v for k, v in expected.items()) and
            all(row[k] == pending[k] for k in ('seq', 'id', 'created')) and
            row['status'] == 'succeeded' and row['error'] is None and row['reviewed'] is None and
            type(row['claimed']) is int and type(row['finished']) is int and
            row['created'] <= row['claimed'] <= row['finished'] and
            isinstance(row['uuid'], str) and UUID.fullmatch(row['uuid']) and row['uuid'] != job.source_uuid and
            admin.request('restore/options', {'id': node})['busy'] is False, 'restore_receipt_mismatch')
    return job, row['uuid']


def _marker(fixture, name):
    path = fixture.root / 'quarantine-marker'
    fixture.incus('file', 'pull', f'local:{name}{native.MARKER}', str(path), '--project', PROJECT, timeout=30)
    require(path.is_file() and not path.is_symlink() and path.stat().st_size == 40, 'restore_marker_missing')
    value = path.read_bytes()
    require(re.fullmatch(b'[0-9a-f]{40}', value), 'restore_marker_invalid')
    return value


def _confirm(fixture, policy, job, uuid, snapshots):
    from agent_restore import _confirm_instance, _budget

    fixture.check_socket()
    cli = fixture.cli
    cli.verify_environment(policy, require_empty=False)
    rows = cli.query(f'/1.0/instances?project={PROJECT}&recursion=1')
    require(len(rows) == 1, 'restore_copy_not_unique')
    _confirm_instance(rows[0], job, policy, snapshot=False, expected_uuid=uuid)
    snaps = cli.query(f'/1.0/instances/{job.name}/snapshots?project={PROJECT}&recursion=1')
    require(len(snaps) == len(snapshots) == 1 and snaps[0]['name'] in snapshots, 'restore_snapshot_mismatch')
    snapshot_uuid = _confirm_instance(snaps[0], job, policy, snapshot=True)
    for row in (rows[0], snaps[0]):
        for key in ('config', 'expanded_config'):
            require(not {native.OWNER_KEY, 'limits.cpu', 'limits.memory'}.intersection(row[key]),
                    'restore_source_config_survived')
        for key in ('devices', 'expanded_devices'):
            require(_budget(next(iter(row[key].values()))['size']) == DISK, 'restore_disk_budget_mismatch')
    return snapshot_uuid


def _verify_and_clean(fixture, policy, job, uuid, snapshots, marker, pid):
    require(job.project == policy.project == PROJECT and policy.pool == POOL and
            re.fullmatch(r'iaudit-restored-[0-9a-f]{24}', job.name), 'restore_unsafe_target')
    snapshot_uuid = _confirm(fixture, policy, job, uuid, snapshots)
    require(_marker(fixture, job.name) == marker, 'restore_marker_mismatch')
    require(fixture.isolated(fixture.name, SOURCE_POOL)['status'] == 'Running' and fixture.pid() == pid and
            native.snapshot_names(fixture, fixture.name) == snapshots, 'restore_source_changed')
    # Never stop, force, delete by prefix, or attempt partial/uncertain cleanup.
    # Re-read identity and restrictions after file pull, just before deletion.
    require(_confirm(fixture, policy, job, uuid, snapshots) == snapshot_uuid, 'restore_snapshot_changed')
    fixture.incus('delete', 'local:' + job.name, '--project', PROJECT)
    fixture.cli.verify_environment(policy)  # Includes absence of instances and volumes.


def restore_check(fixture, path, server, cfg, admin, request, done):
    import remote_restore_worker as worker
    from agent_restore import RestorePolicy

    root = fixture.root
    fixture.check_socket()
    require(path == root / 'received.tar.gz' and cfg.staging_dir == str(root / 'stage') and
            cfg.incus_binary == fixture.binary and cfg.max_bytes == native.GIB and
            os.getenv('SSL_CERT_FILE') == str(root / 'cert.pem') and
            os.getenv('SSL_CERT_DIR') == str(root / 'empty-ca-dir') and
            request['target'] == 'default/' + fixture.name and request['uuid'] == fixture.armed[fixture.name],
            'restore_fixture_required')
    # Also enforces loopback endpoints, private backup paths/config, a matching
    # successful receipt, and a separate list + streaming SHA-256 verification.
    archive.archive_check(path, server, cfg, admin, request, done)
    pair, fingerprint = worker.read_pairing()
    require(pair['url'] == admin.url and pair['allow_control'] is False and pair['allow_auto_ban'] is False,
            'restore_pairing_mismatch')
    policy = RestorePolicy(fingerprint, PROJECT, POOL, native.GIB, DISK, 2 * native.GIB)
    snapshots = native.snapshot_names(fixture, fixture.name)
    require(len(snapshots) == 1 and re.fullmatch(r'ia-backup-[0-9a-f]{32}', next(iter(snapshots))),
            'restore_source_snapshot_mismatch')
    pid = fixture.pid()
    marker = fixture.marker
    name = 'iaudit-restored-' + secrets.token_hex(12)
    reads = Download(path, done['artifact'], cfg.webdav.password)
    auth, fuse = root / 'remote-restore.json', root / 'remote-restore-pending.json'
    with patch.multiple(worker, CONF=root, PAIR=root / 'agent.json', CONFIG=root / 'container-backup.json',
                        AUTH=auth, STATE=fuse), patch.object(server, 'RequestHandlerClass', reads.handler()):
        require(not os.path.lexists(auth) and not worker._has_fuse(), 'restore_fixture_not_clean')

        def worker_once():
            fixture.check_socket()
            require(worker.main([]) == 0 and not worker._has_fuse(), 'restore_worker_or_fuse_failed')

        try:
            answers = (PROJECT, POOL, str(policy.max_download_bytes), str(DISK), str(policy.reserve_bytes),
                       worker.CONSENT, '')
            with patch.object(sys, 'stdin', archive._Terminal('\n'.join(answers))), \
                    patch.object(sys, 'stdout', archive._Terminal()):
                require(worker.main(['--authorize']) == 0, 'restore_consent_failed')
            require(worker._ready_config(fingerprint) == (cfg, policy), 'restore_policy_mismatch')
            # A slow archive read may have aged out the previous real report.
            native.report(fixture, admin.url, pair['token'], fixture.name, request['uuid'])
            node, source = admin.observed(fixture.name, request['uuid'])
            require(node['id'] == request['id'] and node['revision'] == request['node_revision'] and
                    source['status'] == 'Running' and source['remote_backup'] == done, 'restore_source_mismatch')
            job, uuid = _exercise(admin, request, done, name, reads, worker_once, policy)
            _verify_and_clean(fixture, policy, job, uuid, snapshots, marker, pid)
        except (Exception, KeyboardInterrupt):
            print('WARNING: inspect disposable quarantine project, operations and volumes before reuse; '
                  'no automatic retry or partial cleanup', file=sys.stderr, flush=True)
            raise
        finally:
            require(worker.main(['--revoke']) == 0 and not os.path.lexists(auth), 'restore_revoke_failed')
    print('restore Worker verified: one HTTPS download, new stopped protected copy, snapshot, marker and cleanup',
          flush=True)


def main(argv=None):
    # archive_hook has no fixture argument. Bind this invocation's real fixture
    # without changing native consent, source ownership or finally-cleanup.
    fixture = None

    def create(root, incus):
        nonlocal fixture
        fixture = RestoreFixture(root, incus)
        return fixture

    def hook(*args):
        restore_check(fixture, *args)

    with patch.object(native, 'Fixture', create):
        return archive.scheduled.main(argv, archive_hook=hook)


if __name__ == '__main__':
    raise SystemExit(main())
