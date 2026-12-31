"""Host-only, one-shot quarantine restore. No scheduler, credentials or URLs in jobs.

Security contract (V1, deliberately narrower than `incus import`):
* Only the audited Incus 7.8.x client/server series, standalone local socket.
* An existing, empty, dedicated restricted non-default project and fixed pool.
* Full portable single-root-disk containers, including bounded snapshots; no VM,
  optimized/stateful/dependent-volume archive or external devices. Never extract
  an archive into the host filesystem. Unsupported metadata fails closed.
* The downloaded gzip is size/SHA256 verified. A second private tar is produced:
  only root filesystems and rebuilt JSON-as-YAML configuration survive. Network
  devices, profiles, templates, runtime metadata and original configuration are
  NOT restored. Every snapshot receives the same quarantine restrictions.
* Import --copy, boot.autostart=false, security.protection.start=true. Never
  start, stop, delete, retry an import, or clean up Incus partial results.
* Before calling run_restore the caller must hold the shared maintenance lock,
  exclude ALL external Incus writers and create a durable non-replay marker.
  The daemon may keep working after a timed-out client: that is uncertain.

Source review pinned to official lxc/incus v7.8.0:
cmd/incusd/instances_post.go:createFromBackup (early check precedes overrides),
cmd/incusd/api_internal.go:internalImportFromBackup (overrides don't cover snaps),
internal/server/backup/backup_config_utils.go:UpdateInstanceConfig,
internal/server/project/permissions.go:AllowSnapshotImport / CheckLimits,
client/incus_instances.go:CreateInstanceFromBackup.
No claim that a source review or synthetic test replaces a real restore drill.
Quarantine is not a sandbox against a malicious host administrator/Incus daemon.
Capacity checks are observations, not filesystem reservations. Use quota-backed
dedicated staging/pool filesystems; Incus also stages the upload in its own dir.
"""
from contextlib import suppress
from dataclasses import dataclass
import copy
import gzip
import hashlib
import http.client
import io
import json
import multiprocessing
import os
from pathlib import Path
import re
import stat
import tarfile
import tempfile
import time

from agent_backup import (BackupConfig, IncusCLI, WebDAV, CHUNK, GIB, _local_socket,
                          _stage, _space, validate_config)

OBJECT = re.compile(r'ia-backup-[0-9a-f]{64}\.tar\.gz', re.ASCII)
HEX = re.compile(r'[0-9a-f]{64}', re.ASCII)
NAME = re.compile(r'[a-zA-Z][a-zA-Z0-9-]{0,62}', re.ASCII)
UUID = re.compile(r'[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}', re.ASCII)
METADATA_LIMIT = 1024 * 1024
MEMBER_LIMIT = 200000
PATH_BYTES_LIMIT = 16 * 1024 * 1024
SAFE_CONFIG = {'boot.autostart': 'false', 'security.protection.start': 'true',
               'security.privileged': 'false', 'security.nesting': 'false',
               'user.incus-audits.restore': 'quarantine-v1'}
# Explicit values (not permissive daemon defaults), checked on every invocation.
PROJECT_CONFIG = {
    'restricted': 'true', 'features.profiles': 'true', 'features.networks': 'true',
    'features.storage.volumes': 'true',
    'restricted.containers.lowlevel': 'block',
    'restricted.containers.nesting': 'block',
    'restricted.containers.interception': 'block',
    'restricted.containers.privilege': 'unprivileged',
    'restricted.devices.disk': 'block', 'restricted.devices.nic': 'block',
    'restricted.storage-pools.access': None,  # Exact locally authorized pool.
    'restricted.snapshots': 'allow',
    'limits.instances': '1', 'limits.containers': '1', 'limits.virtual-machines': '0',
    'user.incus-audits.restore': 'quarantine-v1',
}
BLOCKED_DEVICES = ('unix-char', 'unix-block', 'unix-hotplug', 'infiniband', 'gpu',
                   'usb', 'pci', 'proxy')


class RestoreError(Exception):
    """Fixed local codes only. Never propagate archive/CLI/HTTP payloads."""


@dataclass(frozen=True)
class RestorePolicy:
    pairing_fingerprint: str
    project: str
    pool: str
    max_download_bytes: int
    max_unpacked_bytes: int
    reserve_bytes: int
    download_seconds: int = 3600
    inspect_seconds: int = 3600
    import_seconds: int = 3600
    incus_recheck: bool = False  # Fresh host consent and an explicitly marked project only.

    @property
    def project_bytes(self):
        return self.max_unpacked_bytes * (2 if self.incus_recheck else 1)


@dataclass(frozen=True)
class RestoreJob:
    id: str
    source_job: str
    object_name: str
    size_bytes: int
    sha256: str
    project: str
    name: str
    source_uuid: str


@dataclass(frozen=True)
class RestoreResult:
    status: str = 'failed'
    error: str | None = 'preflight'
    uuid: str | None = None


def validate_policy(policy):
    if (type(policy) is not RestorePolicy or type(policy.incus_recheck) is not bool or
            type(policy.pairing_fingerprint) is not str or not HEX.fullmatch(policy.pairing_fingerprint) or
            any(type(v) is not str or not NAME.fullmatch(v) for v in (policy.project, policy.pool)) or
            policy.project == 'default'):
        raise RestoreError('invalid_restore_authorization')
    for field, low, high in (
        ('max_download_bytes', 1, 1024 * GIB), ('max_unpacked_bytes', 10240, 1024 * GIB),
        ('reserve_bytes', 1, 1024 * GIB), ('download_seconds', 1, 86400),
        ('inspect_seconds', 1, 86400), ('import_seconds', 1, 86400),
    ):
        value = getattr(policy, field)
        if type(value) is not int or not low <= value <= high:
            raise RestoreError('invalid_restore_budget')


def parse_job(raw, policy):
    validate_policy(policy)
    if (type(raw) is not dict or raw.keys() != {'id', 'source_job', 'artifact', 'target', 'source_uuid'} or
            any(type(raw[k]) is not str or not UUID.fullmatch(raw[k])
                for k in ('id', 'source_job', 'source_uuid'))):
        raise RestoreError('invalid_restore_job')
    a, target = raw['artifact'], raw['target']
    if (type(a) is not dict or a.keys() != {'object_name', 'size_bytes', 'sha256'} or
            type(a['object_name']) is not str or not OBJECT.fullmatch(a['object_name']) or
            type(a['size_bytes']) is not int or not 1 <= a['size_bytes'] <= policy.max_download_bytes or
            type(a['sha256']) is not str or not HEX.fullmatch(a['sha256']) or
            type(target) is not str):
        raise RestoreError('invalid_restore_job')
    project, sep, name = target.partition('/')
    if not sep or project != policy.project or not NAME.fullmatch(name):
        raise RestoreError('unauthorized_restore_target')
    return RestoreJob(raw['id'], raw['source_job'], a['object_name'], a['size_bytes'],
                      a['sha256'], project, name, raw['source_uuid'])


def _audited_version(value):
    # Future series require a fresh source review, not speculative acceptance.
    # v7.8.0's official internal/version/flex.go prints "7.8", not "7.8.0".
    return type(value) is str and re.fullmatch(r'7\.8(?:\.(?:0|[1-9][0-9]{0,3}))?', value) is not None


def _budget(value):
    # Prefer explicit byte values in project limits; accept documented binary units.
    if type(value) is not str:
        raise RestoreError('project_budget_required')
    m = re.fullmatch(r'([1-9][0-9]{0,15})(B|KiB|MiB|GiB|TiB)?', value)
    if not m:
        raise RestoreError('project_budget_required')
    return int(m[1]) * {'B': 1, 'KiB': 1024, 'MiB': 1024**2, 'GiB': GIB,
                      'TiB': 1024 * GIB, None: 1}[m[2]]


class RestoreCLI(IncusCLI):
    def operations(self):
        # Incus 7.8's normal `query` prints *nothing* for an empty object.
        # Only a successful raw API envelope can distinguish {} from no reply.
        raw = self._output(['query', '--raw', 'local:/1.0/operations?all-projects=true'])
        try:
            reply = json.loads(raw)
        except (ValueError, RecursionError):
            raise RestoreError('invalid_operations_response') from None
        if (type(reply) is not dict or reply.get('type') != 'sync' or reply.get('status') != 'Success' or
                type(reply.get('status_code')) is not int or reply['status_code'] != 200 or
                type(reply.get('error_code')) is not int or reply['error_code'] != 0 or
                reply.get('operation') != '' or reply.get('error') != '' or type(reply.get('metadata')) is not dict):
            raise RestoreError('invalid_operations_response')
        return reply['metadata']

    def verify_daemon(self):
        if not _audited_version(self._output(['--version']).decode('ascii').strip()):
            raise RestoreError('unsupported_restore_client')
        info = self.query('/1.0')
        env = info.get('environment') if type(info) is dict else None
        required = {'container_backup', 'container_backup_override_pool', 'backup_override_name',
                    'backup_override_config', 'backup_import_copy'}
        if (type(env) is not dict or info.get('auth') != 'trusted' or env.get('server') != 'incus' or
                env.get('server_clustered') is not False or not _audited_version(env.get('server_version')) or
                type(info.get('api_extensions')) is not list or
                not all(type(x) is str for x in info['api_extensions']) or
                not required.issubset(info['api_extensions'])):
            raise RestoreError('unsupported_restore_daemon')

    def verify_environment(self, policy, *, require_empty=True):
        self.verify_daemon()
        project = self.query('/1.0/projects/' + policy.project)
        cfg = project.get('config') if type(project) is dict else None
        if type(cfg) is not dict or project.get('name') != policy.project:
            raise RestoreError('restricted_project_required')
        expected = dict(PROJECT_CONFIG, **{'restricted.storage-pools.access': policy.pool})
        expected.update({'restricted.devices.' + k: 'block' for k in BLOCKED_DEVICES})
        if policy.incus_recheck:
            # Incus 7.8 createFromBackup rechecks AllowInstanceCreation after
            # registration. The same instance (and its disk limit) counts twice.
            # Never infer consent from a larger project, or modify its limits.
            expected.update({'limits.instances': '2', 'limits.containers': '2',
                             'user.incus-audits.restore': 'quarantine-78-recheck'})
        if any(cfg.get(k) != v for k, v in expected.items()):
            raise RestoreError('restricted_project_required')
        if _budget(cfg.get('limits.disk')) != policy.project_bytes:
            raise RestoreError('project_budget_required')
        # Don't allow a non-allowlisted restriction to silently relax isolation.
        for k, v in cfg.items():
            if not isinstance(k, str) or not isinstance(v, str):
                raise RestoreError('restricted_project_required')
            if k.startswith('restricted.') and k not in expected and v not in ('', 'block'):
                raise RestoreError('restricted_project_required')
        profiles = self.query('/1.0/profiles?project=' + policy.project + '&recursion=1')
        if (type(profiles) is not list or len(profiles) != 1 or type(profiles[0]) is not dict or
                profiles[0].get('name') != 'default' or profiles[0].get('config') != {} or
                profiles[0].get('devices') != {}):
            raise RestoreError('empty_local_profile_required')
        if self.query('/1.0/networks?project=' + policy.project) != []:
            raise RestoreError('network_free_project_required')
        pool = self.query('/1.0/storage-pools/' + policy.pool)
        if (type(pool) is not dict or pool.get('name') != policy.pool or
                pool.get('status') != 'Created' or pool.get('driver') not in ('dir', 'zfs', 'btrfs')):
            raise RestoreError('unsupported_restore_pool')
        # Empty means no old instance or dangling custom-volume record to reuse.
        if require_empty:
            if self.query('/1.0/instances?project=' + policy.project) != []:
                raise RestoreError('empty_quarantine_project_required')
            if self.query('/1.0/storage-pools/' + policy.pool + '/volumes?project=' + policy.project) != []:
                raise RestoreError('empty_quarantine_storage_required')
        resources = self.query('/1.0/storage-pools/' + policy.pool + '/resources')
        space = resources.get('space') if type(resources) is dict else None
        # The verified copy already consumes part of the preflight allowance.
        minimum = policy.reserve_bytes + (policy.project_bytes if require_empty else 0)
        if (type(space) is not dict or type(space.get('total')) is not int or
                type(space.get('used')) is not int or not 0 <= space['used'] <= space['total'] or
                space['total'] - space['used'] < minimum):
            raise RestoreError('restore_pool_capacity')

    def import_copy(self, path, job, policy):
        self._command(['import', 'local:', str(path), job.name, '--copy', '--quiet',
                       '--project', policy.project, '--storage', policy.pool,
                       '--config', 'boot.autostart=false',
                       '--config', 'security.protection.start=true'], policy.import_seconds)

    def confirm(self, job, policy, snapshots):
        self.verify_environment(policy, require_empty=False)
        rows = self.query('/1.0/instances?project=' + policy.project + '&recursion=1')
        if type(rows) is not list or len(rows) != 1:
            raise RestoreError('restore_unconfirmed')
        ident = _confirm_instance(rows[0], job, policy, snapshot=False)
        rows = self.query('/1.0/instances/' + job.name + '/snapshots?project=' + policy.project + '&recursion=1')
        if type(rows) is not list or len(rows) != len(snapshots):
            raise RestoreError('restore_unconfirmed')
        names = set()
        for row in rows:
            if type(row) is not dict or row.get('name') not in snapshots or row['name'] in names:
                raise RestoreError('restore_unconfirmed')
            names.add(row['name'])
            # Restricted import strips volatile UUIDs before CreateInternal,
            # which can regenerate each snapshot's UUID independently. Require
            # fresh UUIDs, not a speculative equality to the parent's UUID.
            _confirm_instance(row, job, policy, snapshot=True)
        return ident


def _confirm_instance(obj, job, policy, *, snapshot, expected_uuid=None):
    if type(obj) is not dict:
        raise RestoreError('restore_unconfirmed')
    if not snapshot and (obj.get('project') != policy.project or obj.get('name') != job.name or
                         obj.get('type') != 'container' or obj.get('status') != 'Stopped' or
                         obj.get('status_code') != 102):
        raise RestoreError('restore_unconfirmed')
    if (obj.get('ephemeral') is not False or obj.get('stateful') is not False or
            obj.get('profiles') not in ([], ['default'])):
        raise RestoreError('restore_unconfirmed')
    cfg = obj.get('config')
    if type(cfg) is not dict or any(cfg.get(k) != v for k, v in SAFE_CONFIG.items()):
        raise RestoreError('restore_unconfirmed')
    expanded = obj.get('expanded_config')
    if (type(expanded) is not dict or any(expanded.get(k) != v for k, v in SAFE_CONFIG.items()) or
            any(type(k) is not str or k.startswith('raw.') or k == 'linux.kernel_modules'
                for settings in (cfg, expanded) for k in settings)):
        raise RestoreError('restore_unconfirmed')
    ident = cfg.get('volatile.uuid')
    if type(ident) is not str or not UUID.fullmatch(ident) or ident == job.source_uuid:
        raise RestoreError('restore_unconfirmed')
    if expected_uuid is not None and ident != expected_uuid:
        raise RestoreError('restore_unconfirmed')
    for key in ('devices', 'expanded_devices'):
        devices = obj.get(key)
        if type(devices) is not dict or len(devices) != 1:
            raise RestoreError('restore_unconfirmed')
        dev = next(iter(devices.values()))
        if (type(dev) is not dict or dev.get('type') != 'disk' or dev.get('path') != '/' or
                dev.get('pool') != policy.pool or dev.get('source') not in (None, '') or
                _budget(dev.get('size')) != policy.max_unpacked_bytes):
            raise RestoreError('restore_unconfirmed')
    return ident


def probe_restore(config, policy, incus_socket):
    validate_policy(policy)
    validate_config(config)
    if config.enabled is not True or policy.max_download_bytes > config.max_bytes:
        raise RestoreError('restore_not_enabled')
    pinned = _local_socket(incus_socket)
    with tempfile.TemporaryDirectory(prefix='ia-restore-probe-') as tmp:
        cli = RestoreCLI(config, Path(tmp), incus_socket=pinned)
        cli.verify_environment(policy)
    return pinned


def _download_child(config, policy, job, path):
    """Disposable process; parent deadline includes DNS, connect, TLS and headers."""
    conn = response = None
    try:
        dav = WebDAV(config.webdav)  # Existing strict HTTPS URL and credential validation.
        conn = http.client.HTTPSConnection(dav.host, dav.port,
                                          timeout=min(config.network_idle_seconds, policy.download_seconds),
                                          context=dav.context)
        conn.connect()  # Verify certificate/hostname BEFORE sending Authorization.
        conn.request('GET', dav.path + '/' + job.object_name,
                     headers={'Authorization': dav._auth, 'Accept-Encoding': 'identity'})
        response = conn.getresponse()
        # No redirect, range response, content transformation or chunked ambiguity.
        lengths = response.headers.get_all('Content-Length') or []
        if (response.status != 200 or lengths != [str(job.size_bytes)] or
                response.headers.get('Transfer-Encoding') is not None or
                response.headers.get('Content-Encoding', 'identity') != 'identity'):
            raise RestoreError('download_rejected')
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
        digest, size = hashlib.sha256(), 0
        with os.fdopen(fd, 'wb', buffering=0) as stream:
            while size < job.size_bytes:
                _space(path.parent, policy.reserve_bytes + CHUNK)
                data = response.read(min(CHUNK, job.size_bytes - size))
                if not data or stream.write(data) != len(data):
                    raise RestoreError('download_incomplete')
                size += len(data)
                digest.update(data)
            if size != job.size_bytes or digest.hexdigest() != job.sha256:
                raise RestoreError('download_integrity')
            stream.flush()
            os.fsync(stream.fileno())
    except BaseException:
        # No traceback or raw exception even when this function runs as a child.
        raise SystemExit(1) from None
    finally:
        for item in (response, conn):
            if item is not None:
                with suppress(Exception):
                    item.close()


def download(config, policy, job, path):
    # Process isolation, not only a socket timeout: getaddrinfo can otherwise
    # outlive an absolute deadline. No credentials on a command line or disk.
    child = multiprocessing.get_context('fork').Process(
        target=_download_child, args=(config, policy, job, path), daemon=True)
    try:
        child.start()
        child.join(policy.download_seconds)
        if child.is_alive():
            raise RestoreError('download_deadline')
        if child.exitcode != 0:
            raise RestoreError('download_failed')
    finally:
        if child.pid is not None:
            if child.is_alive():
                child.terminate()
                child.join(1)
            if child.is_alive():
                child.kill()
                child.join(2)
            if child.is_alive():
                raise RestoreError('download_unreaped')
            child.close()


def _unique(pairs):
    out = {}
    for k, v in pairs:
        if k in out:
            raise RestoreError('duplicate_metadata_key')
        out[k] = v
    return out


def _scalar(raw):
    if raw in ('{}', '[]'):
        return {} if raw == '{}' else []
    if raw in ('true', 'false', 'null', '~'):
        return {'true': True, 'false': False, 'null': None, '~': None}[raw]
    if raw.startswith('"'):
        value = json.loads(raw)
        if type(value) is not str:
            raise RestoreError('unsupported_metadata')
        return value
    if raw.startswith("'"):
        if len(raw) < 2 or not raw.endswith("'") or "'" in raw[1:-1].replace("''", ''):
            raise RestoreError('unsupported_metadata')
        return raw[1:-1].replace("''", "'")
    if re.fullmatch(r'-?(?:0|[1-9][0-9]{0,18})', raw):
        return int(raw)
    # Deliberate canonical YAML subset. No tags, anchors, aliases, multiline,
    # comments, merge keys, general flow YAML or implicit YAML 1.1 bools.
    if (not re.fullmatch(r'[A-Za-z0-9_./:+@=-][A-Za-z0-9_./:+@=, ()-]*', raw) or
            raw.lower() in ('yes', 'no', 'on', 'off', '.nan', '.inf') or
            ': ' in raw or raw[-1:] == ':'):
        raise RestoreError('unsupported_metadata')
    return raw


def parse_metadata(data):
    """Bounded JSON or canonical block YAML subset, never a general YAML loader.

    Unsupported quoting/multiline is a safe refusal (not silently misparsed).
    Metadata gets rebuilt, so YAML typing ambiguity cannot reach Incus.
    """
    if not 1 <= len(data) <= METADATA_LIMIT:
        raise RestoreError('metadata_limit')
    try:
        text = data.decode('utf-8')
        if text.lstrip().startswith('{'):
            def no_constant(_):
                raise RestoreError('unsupported_metadata')
            return json.loads(text, object_pairs_hook=_unique, parse_constant=no_constant)
        lines = []
        for raw in text.splitlines():
            if not raw.strip():
                continue
            if any(ord(c) < 32 or ord(c) == 127 for c in raw) or len(raw) > 65536:
                raise RestoreError('unsupported_metadata')
            indent = len(raw) - len(raw.lstrip(' '))
            lines.append((indent, raw[indent:]))
        if not lines or len(lines) > 20000 or lines[0][0] != 0:
            raise RestoreError('unsupported_metadata')

        def node(pos, indent, depth=0):
            if depth > 32:
                raise RestoreError('metadata_depth')
            seq = lines[pos][1].startswith('- ')
            out = [] if seq else {}
            while pos < len(lines) and lines[pos][0] == indent:
                raw = lines[pos][1]
                if raw.startswith('- ') != seq:
                    break
                if seq:
                    body = raw[2:]
                    if re.match(r'[A-Za-z0-9_.-]+:($| )', body):
                        # Normalize a dash-prefixed mapping as a virtual first
                        # line; subsequent mapping lines use indent+2.
                        lines[pos] = (indent + 2, body)
                        value, pos = node(pos, indent + 2, depth + 1)
                        out.append(value)
                        continue
                    out.append(_scalar(body))
                    pos += 1
                    continue
                match = re.fullmatch(r'([A-Za-z0-9_.-]+):(.*)', raw)
                if not match or match[1] in out:
                    raise RestoreError('unsupported_metadata')
                key, body = match[1], match[2]
                pos += 1
                if body:
                    if not body.startswith(' ') or body != ' ' + body.lstrip(' '):
                        raise RestoreError('unsupported_metadata')
                    out[key] = _scalar(body[1:])
                elif pos < len(lines) and (lines[pos][0] > indent or
                        lines[pos][0] == indent and lines[pos][1].startswith('- ')):
                    out[key], pos = node(pos, lines[pos][0], depth + 1)
                else:
                    out[key] = None
            return out, pos

        value, end = node(0, 0)
        if end != len(lines):
            raise RestoreError('unsupported_metadata')
        return value
    except (ValueError, UnicodeError, RecursionError, IndexError):
        raise RestoreError('unsupported_metadata') from None


def _strings(value):
    if type(value) is not dict or any(type(k) is not str or type(v) is not str for k, v in value.items()):
        raise RestoreError('invalid_metadata_config')
    return value


def _sanitize_instance(obj, job, policy, *, snapshot=False):
    if (type(obj) is not dict or obj.get('ephemeral') is not False or
            obj.get('stateful') is not False or not snapshot and obj.get('type') != 'container'):
        raise RestoreError('unsupported_restore_instance')
    result_cfg = dict(SAFE_CONFIG)
    for label in ('config', 'expanded_config'):
        cfg = _strings(obj.get(label, {}))
        if cfg.get('volatile.uuid', job.source_uuid) != job.source_uuid:
            raise RestoreError('backup_identity_mismatch')
        if any(k.startswith('raw.') or k == 'linux.kernel_modules' for k in cfg):
            raise RestoreError('lowlevel_backup_not_supported')
        for k in ('security.privileged', 'security.nesting', 'migration.stateful'):
            if cfg.get(k, 'false') not in ('false', ''):
                raise RestoreError('unsafe_backup_config')
        idmap = cfg.get('volatile.last_state.idmap')
        if idmap is not None:
            if len(idmap) > 16384:
                raise RestoreError('unsupported_idmap')
            rows = json.loads(idmap, object_pairs_hook=_unique)
            if type(rows) is not list or len(rows) > 32:
                raise RestoreError('unsupported_idmap')
            for row in rows:
                if (type(row) is not dict or row.keys() != {'Isuid', 'Isgid', 'Hostid', 'Nsid', 'Maprange'} or
                        type(row['Isuid']) is not bool or type(row['Isgid']) is not bool or
                        row['Isuid'] == row['Isgid'] or
                        any(type(row[k]) is not int for k in ('Hostid', 'Nsid', 'Maprange')) or
                        not 65536 <= row['Hostid'] < 2**32 or not 0 <= row['Nsid'] < 2**32 or
                        not 1 <= row['Maprange'] <= 2**32 or
                        row['Hostid'] + row['Maprange'] > 2**32 or row['Nsid'] + row['Maprange'] > 2**32):
                    raise RestoreError('unsupported_idmap')
            if 'volatile.last_state.idmap' in result_cfg and result_cfg['volatile.last_state.idmap'] != idmap:
                raise RestoreError('inconsistent_idmap')
            result_cfg['volatile.last_state.idmap'] = idmap
    if not snapshot and obj.get('config', {}).get('volatile.uuid') != job.source_uuid:
        raise RestoreError('backup_identity_mismatch')
    devices = obj.get('expanded_devices')
    if type(devices) is not dict:
        raise RestoreError('missing_expanded_devices')
    roots = []
    for label in ('devices', 'expanded_devices'):
        for name, dev in (obj.get(label) or {}).items():
            dev = _strings(dev)
            if type(name) is not str or not NAME.fullmatch(name):
                raise RestoreError('invalid_backup_device')
            if dev.get('type') == 'nic':
                continue  # Explicitly dropped, NOT reattached in the quarantine.
            if (dev.get('type') != 'disk' or dev.get('path') != '/' or
                    not dev.get('pool') or dev.get('source') or dev.get('dependent') not in (None, '', 'false')):
                raise RestoreError('external_backup_device')
            if label == 'expanded_devices':
                roots.append(name)
    if len(roots) != 1:
        raise RestoreError('single_root_disk_required')
    root = {roots[0]: {'type': 'disk', 'path': '/', 'pool': policy.pool,
                      'size': str(policy.max_unpacked_bytes)}}
    # Fixed inert config, not a blacklist of the rest of Incus's growing API.
    result_cfg['volatile.uuid'] = job.source_uuid  # --copy must replace it.
    result = dict(name=obj.get('name'), architecture=obj.get('architecture'),
                  config=result_cfg, expanded_config=dict(result_cfg),
                  devices=root, expanded_devices=copy.deepcopy(root), profiles=[],
                  ephemeral=False, stateful=False, description='Incus Audits quarantine restore')
    if type(result['architecture']) is not str or not re.fullmatch(r'[a-zA-Z0-9_-]{1,32}', result['architecture']):
        raise RestoreError('invalid_backup_architecture')
    if not snapshot:
        result.update(type='container', project=policy.project)
    return result


def sanitize_config(config, job, policy, names):
    if type(config) is not dict or any(config.get(k) for k in
            ('dependent_volumes', 'bucket', 'bucket_keys')):
        raise RestoreError('unsupported_backup_config')
    container = _sanitize_instance(config.get('container'), job, policy)
    snapshots = config.get('snapshots', [])
    if type(snapshots) is not list or len(snapshots) != len(names):
        raise RestoreError('inconsistent_backup_snapshots')
    sanitized, found = [], set()
    for obj in snapshots:
        if type(obj) is not dict or obj.get('name') not in names or obj['name'] in found:
            raise RestoreError('inconsistent_backup_snapshots')
        found.add(obj['name'])
        sanitized.append(_sanitize_instance(obj, job, policy, snapshot=True))
    if found != set(names):
        raise RestoreError('inconsistent_backup_snapshots')
    return {'container': container, 'snapshots': sanitized,
            'pool': {'name': policy.pool},
            'volume': {'name': container['name'], 'type': 'container', 'content_type': 'filesystem',
                       'config': {}, 'project': policy.project}}


class _BoundedReader:
    def __init__(self, stream, limit, deadline):
        self.stream, self.limit, self.deadline, self.used = stream, limit, deadline, 0

    def read(self, n=-1):
        if time.monotonic() >= self.deadline:
            raise RestoreError('inspection_deadline')
        if n < 0:
            n = CHUNK
        data = self.stream.read(min(n, self.limit - self.used + 1))
        self.used += len(data)
        if self.used > self.limit:
            raise RestoreError('unpacked_budget')
        return data


class _SafeTarInfo(tarfile.TarInfo):
    def _proc_member(self, archive):
        # Bound parser-internal allocations BEFORE Python processes PAX/GNU
        # extension records; these headers are normally hidden from iteration.
        if self.type == tarfile.XGLTYPE or self.type == tarfile.GNUTYPE_SPARSE:
            raise RestoreError('unsupported_tar_extension')
        if self.type in (tarfile.XHDTYPE, tarfile.GNUTYPE_LONGNAME, tarfile.GNUTYPE_LONGLINK) and self.size > 65536:
            raise RestoreError('tar_extension_limit')
        extension = self.type in (tarfile.XHDTYPE, tarfile.GNUTYPE_LONGNAME, tarfile.GNUTYPE_LONGLINK)
        archive._restore_extensions = getattr(archive, '_restore_extensions', 0) + 1 if extension else 0
        if archive._restore_extensions > 16:
            raise RestoreError('tar_extension_limit')
        return super()._proc_member(archive)


def _path(name):
    if (type(name) is not str or not 1 <= len(name) <= 4096 or '\\' in name or
            any(ord(c) < 32 or ord(c) == 127 for c in name)):
        raise RestoreError('invalid_archive_path')
    value = name.rstrip('/')
    if any(part in ('', '.', '..') for part in value.split('/')) or not value.startswith('backup/'):
        raise RestoreError('invalid_archive_path')
    return value


def _metadata_bytes(value):
    data = json.dumps(value, ensure_ascii=True, separators=(',', ':')).encode('ascii')
    if len(data) > METADATA_LIMIT:
        raise RestoreError('metadata_limit')
    return data


def _add_metadata(out, name, value):
    data = _metadata_bytes(value)
    info = tarfile.TarInfo(name)
    info.size, info.mode = len(data), 0o400
    out.addfile(info, io.BytesIO(data))


def prepare_archive(source, destination, job, policy, max_snapshots):
    """Verify original again, inspect all members, rewrite inert metadata only.

    No extract()/extractall(), shell tar, mount, template evaluation or guest code.
    Native export metadata.yaml/templates are intentionally omitted. Special and
    sparse files and unusual metadata are unsupported, not repaired speculatively.
    """
    deadline = time.monotonic() + policy.inspect_seconds
    seen, non_dirs, parents = {}, set(), set()
    path_bytes = parent_bytes = 0
    names, safe, metadata_seen, roots = None, None, False, set()
    # Output is uncompressed: its exact size is independently bounded, including
    # tar headers/padding. Need both local budget and Incus project disk budget.
    fd = os.open(source, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, 'rb') as raw:
        info = os.fstat(raw.fileno())
        if (not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or stat.S_IMODE(info.st_mode) != 0o600 or
                info.st_size != job.size_bytes or info.st_uid != os.geteuid()):
            raise RestoreError('unsafe_download_file')
        digest = hashlib.sha256()
        while True:
            if time.monotonic() >= deadline:
                raise RestoreError('inspection_deadline')
            chunk = raw.read(CHUNK)
            if not chunk:
                break
            digest.update(chunk)
        if digest.hexdigest() != job.sha256:
            raise RestoreError('download_integrity')
        raw.seek(0)
        if raw.read(2) != b'\x1f\x8b':
            raise RestoreError('gzip_backup_required')
        raw.seek(0)
        fd = os.open(destination, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
        with os.fdopen(fd, 'wb', buffering=0) as output:
            class Writer:
                size = 0

                def write(self, data):
                    if time.monotonic() >= deadline:
                        raise RestoreError('inspection_deadline')
                    self.size += len(data)
                    if self.size > policy.max_unpacked_bytes:
                        raise RestoreError('unpacked_budget')
                    _space(destination.parent, policy.reserve_bytes + len(data))
                    if output.write(data) != len(data):
                        raise RestoreError('staging_write_failed')
                    return len(data)

            with gzip.GzipFile(fileobj=raw, mode='rb') as gz:
                reader = _BoundedReader(gz, policy.max_unpacked_bytes, deadline)
                with tarfile.open(fileobj=reader, mode='r|', tarinfo=_SafeTarInfo) as incoming, \
                        tarfile.open(fileobj=Writer(), mode='w|', format=tarfile.PAX_FORMAT) as outgoing:
                    for member in incoming:
                        # tarfile otherwise retains every TarInfo/PAX dictionary,
                        # even in stream mode on supported Python 3.10-3.12.
                        # We never use its archive-wide link resolver.
                        incoming.members.clear()
                        name = _path(member.name)
                        path_bytes += len(name.encode('utf-8', 'surrogatepass'))
                        if len(seen) >= MEMBER_LIMIT or name in seen:
                            raise RestoreError('duplicate_or_excess_members')
                        if path_bytes > PATH_BYTES_LIMIT or len(name.split('/')) > 128:
                            raise RestoreError('archive_path_budget')
                        if member.sparse is not None or any(k.startswith('GNU.sparse') for k in member.pax_headers):
                            raise RestoreError('sparse_backup_not_supported')
                        if member.size < 0 or member.size > policy.max_unpacked_bytes:
                            raise RestoreError('unpacked_budget')
                        if not (member.isreg() or member.isdir() or member.issym() or member.islnk()):
                            raise RestoreError('special_backup_file_not_supported')
                        ancestors = {'/'.join(name.split('/')[:i]) for i in range(1, len(name.split('/')))}
                        new_parents = ancestors - parents
                        parent_bytes += sum(len(p.encode('utf-8', 'surrogatepass')) for p in new_parents)
                        if parent_bytes > PATH_BYTES_LIMIT or len(parents) + len(new_parents) > MEMBER_LIMIT:
                            raise RestoreError('archive_path_budget')
                        if ancestors & non_dirs or not member.isdir() and name in parents:
                            raise RestoreError('archive_link_parent')
                        parents.update(ancestors)
                        if not member.isdir():
                            non_dirs.add(name)
                        seen[name] = member.type
                        if name == 'backup/index.yaml':
                            if safe is not None or not member.isreg() or member.size > METADATA_LIMIT:
                                raise RestoreError('invalid_backup_index')
                            index = parse_metadata(incoming.extractfile(member).read())
                            if (type(index) is not dict or index.get('type') != 'container' or
                                    index.get('optimized') is not False or index.get('optimized_header', False) is not False or
                                    type(index.get('name')) is not str or not NAME.fullmatch(index['name']) or
                                    type(index.get('backend')) is not str or
                                    not re.fullmatch(r'[a-z0-9-]{1,32}', index['backend'])):
                                raise RestoreError('portable_container_backup_required')
                            names = index.get('snapshots', [])
                            if (type(names) is not list or len(names) > max_snapshots or
                                    any(type(n) is not str or not NAME.fullmatch(n) for n in names) or
                                    len(set(names)) != len(names)):
                                raise RestoreError('invalid_backup_snapshots')
                            safe = sanitize_config(index.get('config'), job, policy, names)
                            if safe['container']['name'] != index['name']:
                                raise RestoreError('inconsistent_backup_identity')
                            safe_index = dict(name=index['name'], pool=policy.pool, backend=index.get('backend'),
                                              type='container', optimized=False, optimized_header=False,
                                              snapshots=names, config=safe)
                            _add_metadata(outgoing, name, safe_index)
                            continue
                        if safe is None:
                            raise RestoreError('backup_index_must_be_first')
                        prefix = 'backup/container'
                        if name.startswith('backup/snapshots/'):
                            parts = name.split('/')
                            if len(parts) < 3 or parts[2] not in names:
                                raise RestoreError('undeclared_backup_snapshot')
                            prefix = '/'.join(parts[:3])
                        relative = name[len(prefix):].lstrip('/') if name == prefix or name.startswith(prefix + '/') else None
                        if relative == 'backup.yaml':
                            if not member.isreg() or member.size > METADATA_LIMIT:
                                raise RestoreError('invalid_backup_metadata')
                            parsed = parse_metadata(incoming.extractfile(member).read())
                            sanitized = sanitize_config(parsed, job, policy, names)
                            if sanitized != safe:
                                raise RestoreError('inconsistent_backup_metadata')
                            _add_metadata(outgoing, name, safe)
                            if prefix == 'backup/container':
                                metadata_seen = True
                            continue
                        in_root = relative == 'rootfs' or relative is not None and relative.startswith('rootfs/')
                        if not in_root:
                            if relative == '' or name == 'backup/snapshots':
                                if not member.isdir():
                                    raise RestoreError('invalid_backup_metadata')
                                outgoing.addfile(member)
                                continue
                            if relative == 'credentials' and member.isdir() and member.size == 0:
                                continue  # Incus 7.8 empty marker only; descendants remain unsupported.
                            if relative == 'metadata.yaml' or relative is not None and (
                                    relative == 'templates' or relative.startswith('templates/')):
                                if not (member.isreg() or member.isdir()):
                                    raise RestoreError('invalid_backup_metadata')
                                continue  # No templates/other host-side metadata survive.
                            raise RestoreError('unsupported_backup_layout')
                        root = prefix + '/rootfs'
                        if name == root:
                            if not member.isdir():
                                raise RestoreError('rootfs_directory_required')
                            roots.add(prefix)
                        if member.islnk():
                            link = _path(member.linkname)
                            if not link.startswith(root + '/') or seen.get(link) not in (tarfile.REGTYPE, tarfile.AREGTYPE):
                                raise RestoreError('unsupported_backup_hardlink')
                        if member.issym() and (not member.linkname or '\\' in member.linkname or
                                any(ord(c) < 32 or ord(c) == 127 for c in member.linkname)):
                            raise RestoreError('invalid_backup_symlink')
                        clean = copy.copy(member)
                        clean.pax_headers = {k: v for k, v in member.pax_headers.items()
                                             if k in ('path', 'linkpath', 'mtime', 'atime', 'ctime') or
                                             k.startswith('SCHILY.xattr.')}
                        outgoing.addfile(clean, incoming.extractfile(member) if member.isreg() else None)
                    if incoming.fileobj.buf.strip(b'\0'):
                        raise RestoreError('trailing_backup_data')
                # Consume trailer, gzip CRC and any concatenated stream. Only
                # bounded zero tar padding is permitted after the first archive.
                while True:
                    trailing = reader.read(CHUNK)
                    if not trailing:
                        break
                    if trailing.strip(b'\0'):
                        raise RestoreError('trailing_backup_data')
            if safe is None or roots != {'backup/container', *('backup/snapshots/' + n for n in names)}:
                raise RestoreError('incomplete_backup_filesystems')
            if not metadata_seen:
                raise RestoreError('missing_backup_metadata')
            output.flush()
            os.fsync(output.fileno())
    return tuple(names)


def run_restore(config: BackupConfig, policy: RestorePolicy, job: RestoreJob, *, incus_socket,
                revalidate, maintenance_authorized=False):
    """Return only fixed outcome codes. Import side effects are never replayed.

    revalidate must re-read pairing/consent/config under the shared lock and
    raise if changed. Called after download/inspection just before import.
    Once an import was invoked, ANY failure (including staging cleanup and final
    observation) is uncertain. Manual review, never delete a possible result.
    """
    imported = False
    try:
        validate_config(config)
        validate_policy(policy)
        if (type(maintenance_authorized) is not bool or maintenance_authorized is not True or
                config.enabled is not True or config.agent_control_disabled is not False or
                config.exclusive_maintenance is not False or not callable(revalidate) or
                type(job) is not RestoreJob or job.project != policy.project or
                job.size_bytes > min(config.max_bytes, policy.max_download_bytes)):
            raise RestoreError('restore_prerequisites')
        # Reuse the exact protocol validator even for direct Python callers.
        parse_job(dict(id=job.id, source_job=job.source_job, target=job.project + '/' + job.name,
                       source_uuid=job.source_uuid, artifact=dict(object_name=job.object_name,
                       size_bytes=job.size_bytes, sha256=job.sha256)), policy)
        with _stage(config.staging_dir) as directory:
            cli = RestoreCLI(config, directory, incus_socket=incus_socket)
            cli.verify_environment(policy)
            _space(directory, job.size_bytes + policy.max_unpacked_bytes + policy.reserve_bytes)
            revalidate()
            download(config, policy, job, directory / 'original.gz')
            names = prepare_archive(directory / 'original.gz', directory / 'quarantine.tar',
                                    job, policy, config.max_snapshots)
            revalidate()
            cli.verify_environment(policy)  # No swallowing 404 or fallback overwrite.
            imported = True  # BEFORE submitting, including ambiguous client failures.
            cli.import_copy(directory / 'quarantine.tar', job, policy)
            ident = cli.confirm(job, policy, names)
        return RestoreResult('succeeded', None, ident)
    except (Exception, KeyboardInterrupt):
        return RestoreResult('uncertain', 'needs_review') if imported else RestoreResult('failed', 'restore_failed')
