"""Explicit, single-shot native Linux container backup worker (no scheduler/CLI).

Only invoke in an administrator-controlled maintenance window: Incus CLI name
operations have no atomic UUID/status compare-and-swap. Serialize other Incus
writers (including agent control, scheduled snapshots and other administrators)
externally. The staging lock only excludes helpers using the same private root.
The native caller must verify Agent control and auto-ban are disabled, including
any in-flight commands, and maintain that exclusion throughout the lifecycle.
Config flags attest to these deployment prerequisites; not a process inspection.
Never replay this worker automatically, including after process/host failure.

V1 requires standalone Incus with direct_backup and a matching capable client;
legacy server-side full archive staging cannot be bounded by our staging budget.
Full portable export includes instance snapshots, not external storage/host data.
We reject additional disk devices. Snapshot pool capacity/retention and daemon
working space remain the host administrator's responsibility; the byte limit and
reserve apply to the local staged archive, not Incus storage pools. Use a dedicated
quota-backed staging filesystem for isolation from unrelated writers/crash residue.

All configuration (including endpoint/credentials/limits/paths) is host-local
trusted configuration, never supplied by a controller job. Job input is only
project, name and expected volatile.uuid. No code here consumes agent settings.
"""
from contextlib import contextmanager, suppress
from dataclasses import dataclass, field, replace
import base64
import hashlib
import http.client
import io
import json
import os
from pathlib import Path
import re
import secrets
import selectors
import shutil
import socket
import ssl
import stat
import subprocess
import tempfile
import threading
import time
from urllib.parse import urlsplit
import uuid


CHUNK = 128 * 1024
MAX_QUERY = 2 * 1024 * 1024
GIB = 1024 ** 3
NAME = re.compile(r'[A-Za-z0-9][A-Za-z0-9_.-]{0,254}', re.ASCII)
SEGMENT = re.compile(r'[A-Za-z0-9._~-]+', re.ASCII)
VERSION = re.compile(r'(\d{1,3})\.(\d{1,3})(?:\.(\d{1,3}))?(?:[-+][A-Za-z0-9.+~_-]+)?', re.ASCII)


@dataclass(frozen=True)
class BackupTarget:
    project: str
    name: str
    uuid: str


@dataclass(frozen=True)
class WebDAVConfig:
    url: str = field(repr=False)  # existing HTTPS collection, e.g. https://host/backups/
    username: str = field(repr=False)
    password: str = field(repr=False)


@dataclass(frozen=True)
class BackupConfig:
    staging_dir: str
    webdav: WebDAVConfig = field(repr=False)
    enabled: bool = False
    # Per-invocation only. load_config refuses persisted true values.
    agent_control_disabled: bool = False
    exclusive_maintenance: bool = False
    incus_binary: str = '/usr/bin/incus'
    max_snapshots: int = 32  # existing snapshots; refuse, never prune
    max_bytes: int = 10 * GIB
    reserve_bytes: int = GIB
    query_seconds: int = 15
    stop_seconds: int = 60
    snapshot_seconds: int = 300
    export_seconds: int = 3600
    start_seconds: int = 90
    upload_seconds: int = 3600
    network_idle_seconds: int = 30


@dataclass
class BackupResult:
    """JSON-friendly via dataclasses.asdict; only fixed codes/safe generated names.

    Statuses: not_attempted, confirmed, uncertain (may have side effects), failed
    (local validation failed after a completed operation); recovery additionally
    not_needed, manual_required. observed_status is a point-in-time observation,
    not a promise about the current state after returning. upload confirmed means
    the server acknowledged creation, not verified remote checksum/importability.
    manual_reconcile is true for uncertain operations, recovery or cleanup.
    """
    ok: bool = False
    error: str = ''
    recovery_error: str = ''
    cleanup_error: str = ''
    initial_status: str = ''
    observed_status: str = ''
    stop: str = 'not_attempted'
    snapshot: str = 'not_attempted'
    snapshot_name: str = ''
    export: str = 'not_attempted'
    object_name: str = ''
    size_bytes: int = 0
    sha256: str = ''
    upload: str = 'not_attempted'
    http_status: int = 0
    recovery: str = 'not_needed'
    manual_reconcile: bool = False
    timeline: dict | None = None


class _BackupTimeline:
    """Best-effort, fixed metadata only; never participates in lifecycle decisions."""

    PHASES = ('preflight', 'stop', 'snapshot', 'export', 'recovery', 'upload', 'cleanup')
    MAX_MS = 52 * 60 * 60 * 1000

    def __init__(self, observer=None):
        self.valid = True
        self.origin = time.monotonic_ns()
        if type(self.origin) is not int:
            raise ValueError()
        self.previous = self.origin
        self.active = None
        self.last = -1
        self.observer = observer
        self.seq = 0
        self.rows = [dict(phase=phase, status='not_attempted', started_ms=None, finished_ms=None)
                     for phase in self.PHASES]

    def _offset(self):
        now = time.monotonic_ns()
        if (type(now) is not int or now < self.previous or
                not 0 <= now - self.origin <= self.MAX_MS * 1_000_000):
            raise ValueError()
        self.previous = now
        return (now - self.origin) // 1_000_000

    def mark(self, phase, status):
        index = self.PHASES.index(phase)
        row = self.rows[index]
        if status == 'skipped' and row['status'] != 'not_attempted':
            return
        now = self._offset()
        starting = row['status'] == 'not_attempted'
        if starting:
            if index <= self.last:
                raise ValueError()
            self._close(now)
            row.update(status=status, started_ms=now, finished_ms=now)
            self.last = index
        else:
            if self.active != index:
                raise ValueError()
            row.update(status=status, finished_ms=now)
        self.active = index if status == 'uncertain' else None
        self._emit(phase, 'running' if starting and status == 'uncertain' else status, now)

    def _emit(self, phase, status, elapsed):
        # Observers receive fixed metadata only. Their own failures (including
        # process-control exceptions) must not invalidate the final timeline.
        try:
            if self.observer is not None and self.seq < 64:
                self.seq += 1
                self.observer(dict(version=1, seq=self.seq, phase=phase,
                                   status=status, elapsed_ms=elapsed))
        except BaseException:
            self.observer = None

    def _close(self, now):
        if self.active is not None:
            row = self.rows[self.active]
            row['finished_ms'] = now
            self.active = None
            self._emit(row['phase'], 'uncertain', now)

    def fail_preflight(self):
        if self.active == 0:
            self.mark('preflight', 'failed')

    def finish(self):
        duration = self._offset()
        self._close(duration)
        return dict(version=1, duration_ms=duration, stages=[dict(row) for row in self.rows])


def _timeline_call(timeline, method, *args):
    # Even clock/recorder failures during recovery or context exit must not
    # interrupt a safety finally, change permissions, or replay any operation.
    try:
        if timeline is not None and timeline.valid:
            return getattr(timeline, method)(*args)
    except BaseException:
        try:
            timeline.valid = False
        except BaseException:
            pass
    return None


class BackupError(Exception):
    """Internal fixed code; never put child output, URLs or exceptions in results."""


def _name(value):
    return isinstance(value, str) and NAME.fullmatch(value) is not None


def _validate_target(target):
    try:
        if (not isinstance(target, BackupTarget) or not _name(target.project) or
                not _name(target.name) or not isinstance(target.uuid, str) or
                len(target.uuid) != 36 or str(uuid.UUID(target.uuid)) != target.uuid or
                uuid.UUID(target.uuid).int == 0):
            raise ValueError()
    except (ValueError, AttributeError, TypeError):
        raise BackupError('invalid_target') from None


def _validate_config(config, *, execute=False):
    if not isinstance(config, BackupConfig) or type(config.enabled) is not bool:
        raise BackupError('invalid_backup_config')
    if execute:
        if config.enabled is not True:
            raise BackupError('backup_disabled')
        if config.agent_control_disabled is not True or config.exclusive_maintenance is not True:
            raise BackupError('maintenance_exclusion_required')
    elif config.agent_control_disabled is not False or config.exclusive_maintenance is not False:
        raise BackupError('persisted_maintenance_flags')
    for key, low, high in (
        ('max_snapshots', 1, 1024), ('max_bytes', 1, 1024 * GIB), ('reserve_bytes', 1, 1024 * GIB),
        ('query_seconds', 1, 60), ('stop_seconds', 1, 300),
        ('snapshot_seconds', 1, 3600), ('export_seconds', 1, 86400),
        ('start_seconds', 1, 600), ('upload_seconds', 1, 86400),
        ('network_idle_seconds', 1, 120),
    ):
        value = getattr(config, key)
        if type(value) is not int or not low <= value <= high:
            raise BackupError('invalid_limits')
    for value in (config.staging_dir, config.incus_binary):
        if not isinstance(value, str) or not Path(value).is_absolute() or '\x00' in value:
            raise BackupError('invalid_local_paths')


def validate_config(config: BackupConfig) -> None:
    """Validate persistent config (no maintenance permission and no I/O to Incus/DAV).

    May validate before atomic writing; load_config additionally checks file mode,
    owner, and JSON schema. Operational permissions are checked again at execution.
    Do not log or serialize this config into job results; it contains secrets.
    """
    _validate_config(config)
    WebDAV(config.webdav)


def load_config(path) -> BackupConfig:
    """Read a separate host-private JSON file; not the Agent/controller config.

    Require a regular owner-only 0600 file in trusted, non-symlink ancestry.
    This intentionally does not infer permission from any existing Agent flag.
    Both maintenance flags must be absent or false in JSON; the CLI verifies
    live exclusion and sets them in memory via dataclasses.replace per invocation.
    Raises only a fixed BackupError code; no parser or filesystem diagnostics.
    """
    try:
        if not hasattr(os, 'geteuid') or not hasattr(os, 'O_NOFOLLOW'):
            raise BackupError('native_linux_required')
        p = Path(path)
        if not p.is_absolute() or p.resolve(strict=True) != p:
            raise BackupError('unsafe_backup_config')
        fd = os.open(p, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        with os.fdopen(fd, 'rb') as stream:
            info = os.fstat(stream.fileno())
            if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid() or
                    stat.S_IMODE(info.st_mode) != 0o600 or info.st_nlink != 1):
                raise BackupError('unsafe_backup_config')
            raw = stream.read(32769)
            if len(raw) > 32768:
                raise BackupError('invalid_backup_config')
        def unique(pairs):
            obj = {}
            for key, value in pairs:
                if key in obj:
                    raise ValueError()
                obj[key] = value
            return obj
        data = json.loads(raw, object_pairs_hook=unique)
        if not isinstance(data, dict) or not isinstance(data.get('webdav'), dict):
            raise ValueError()
        data['webdav'] = WebDAVConfig(**data['webdav'])
        config = BackupConfig(**data)
        validate_config(config)
        return config
    except BackupError:
        raise
    except (OSError, ValueError, TypeError, RecursionError):
        raise BackupError('invalid_backup_config') from None


def _remaining(deadline, code):
    left = deadline - time.monotonic()
    if left <= 0:
        raise BackupError(code)
    return left


@contextmanager
def _stage(root):
    """Require an existing non-symlink mode-0700 directory in trusted ancestry."""
    if not hasattr(os, 'geteuid') or not hasattr(os, 'O_NOFOLLOW'):
        raise BackupError('native_linux_required')
    import fcntl
    path = Path(root)
    fd = None
    try:
        if path.resolve(strict=True) != path:
            raise BackupError('unsafe_staging')
        fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        info = os.fstat(fd)
        if info.st_uid != os.geteuid() or stat.S_IMODE(info.st_mode) != 0o700:
            raise BackupError('unsafe_staging')
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            raise BackupError('backup_busy') from None
        with tempfile.TemporaryDirectory(prefix='ia-backup-', dir=path) as directory:
            yield Path(directory)
    finally:
        if fd is not None:
            os.close(fd)


def _space(path, minimum):
    try:
        if shutil.disk_usage(path).free < minimum:
            raise BackupError('staging_space')
    except OSError:
        raise BackupError('staging_space') from None


def _pipe(argv, env, cwd, seconds, consume):
    """Linux pipe reader; no unbounded stdout/stderr buffers or subprocess shell.

    On error kill/reap the client, NOT the Incus daemon operation. A failed CLI
    operation must therefore be treated as uncertain by the lifecycle worker.
    """
    deadline = time.monotonic() + seconds
    proc = None
    try:
        proc = subprocess.Popen(argv, shell=False, stdin=subprocess.DEVNULL,
                                stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                                env=env, cwd=cwd, bufsize=0)
        with selectors.DefaultSelector() as selector:
            selector.register(proc.stdout, selectors.EVENT_READ)
            while True:
                if not selector.select(_remaining(deadline, 'incus_timeout')):
                    raise BackupError('incus_timeout')
                data = os.read(proc.stdout.fileno(), CHUNK)
                if not data:
                    break
                consume(data)
        if proc.wait(timeout=_remaining(deadline, 'incus_timeout')) != 0:
            raise BackupError('incus_failed')
    except subprocess.TimeoutExpired:
        raise BackupError('incus_timeout') from None
    except OSError:
        raise BackupError('incus_io') from None
    finally:
        if proc is not None:
            if proc.poll() is None:
                try:
                    with suppress(ProcessLookupError):
                        proc.kill()
                    proc.wait(timeout=5)
                except (OSError, subprocess.TimeoutExpired):
                    raise BackupError('incus_client_unreaped') from None
                finally:
                    proc.stdout.close()
            else:
                proc.stdout.close()


def _local_socket(path):
    try:
        if not isinstance(path, str) or not Path(path).is_absolute() or '\x00' in path:
            raise BackupError('incus_socket_unavailable')
        resolved = Path(path).resolve(strict=True)
        if not resolved.is_socket():
            raise BackupError('incus_socket_unavailable')
        return str(resolved)
    except (OSError, RuntimeError, ValueError):
        raise BackupError('incus_socket_unavailable') from None


class IncusCLI:
    def __init__(self, config, directory, *, incus_socket=None):
        self.config = config
        self.directory = directory
        # No inherited remote, aliases, proxies, credential env, or config.
        conf = directory / 'incus-config'
        conf.mkdir(mode=0o700)
        self.env = dict(PATH='/usr/sbin:/usr/bin:/sbin:/bin', HOME=str(directory),
                        INCUS_CONF=str(conf), LC_ALL='C')
        if incus_socket is not None:
            self.env['INCUS_SOCKET'] = _local_socket(incus_socket)

    def _command(self, args, seconds, consume=lambda _: None):
        _pipe([self.config.incus_binary, '--force-local', *args],
              self.env, self.directory, seconds, consume)

    def _output(self, args):
        buf = io.BytesIO()

        def consume(chunk):
            if buf.tell() + len(chunk) > MAX_QUERY:
                raise BackupError('incus_response_limit')
            buf.write(chunk)

        self._command(args, self.config.query_seconds, consume)
        return buf.getvalue()

    def query(self, path):
        try:
            return json.loads(self._output(['query', 'local:' + path]))
        except (ValueError, RecursionError):
            raise BackupError('invalid_incus_response') from None

    def preflight(self):
        # Conservative V1 client floors for the direct_backup implementation.
        # Refuse older clients even with servers advertising the extension.
        try:
            version = VERSION.fullmatch(self._output(['--version']).decode('ascii').strip())
            if not version:
                raise ValueError()
            major, minor, patch = (int(x or 0) for x in version.groups())
            if not (major >= 7 or major == 6 and (minor >= 22 or minor == 0 and patch >= 6)):
                raise ValueError()
        except ValueError:
            raise BackupError('unsupported_incus_client') from None
        info = self.query('/1.0')
        if not isinstance(info, dict) or not isinstance(info.get('environment'), dict):
            raise BackupError('invalid_incus_response')
        env = info['environment']
        if (info.get('auth') != 'trusted' or env.get('server') != 'incus' or
                env.get('server_clustered') is not False):
            raise BackupError('standalone_local_required')
        if not isinstance(info.get('api_extensions'), list) or 'direct_backup' not in info['api_extensions']:
            raise BackupError('direct_backup_required')

    def current(self, target):
        return self.query('/1.0/instances/' + target.name + '?project=' + target.project)

    def snapshots(self, target):
        rows = self.query('/1.0/instances/' + target.name + '/snapshots?project=' + target.project)
        if not isinstance(rows, list) or any(not isinstance(row, str) for row in rows):
            raise BackupError('invalid_snapshot_list')
        return rows

    def _instance(self, target, args, seconds, consume=lambda _: None):
        self._command([*args, '--project', target.project], seconds, consume)

    def stop(self, target):
        self._instance(target, ['stop', 'local:' + target.name,
                                '--timeout', str(self.config.stop_seconds)], self.config.stop_seconds + 30)

    def snapshot(self, target, name):
        self._instance(target, ['snapshot', 'create', 'local:' + target.name, name, '--no-expiry'],
                       self.config.snapshot_seconds)

    def export(self, target, consume):
        # Full non-optimized native tarball, INCLUDING snapshots. '-' stdout;
        # no --instance-only, --root-only, or --optimized-storage.
        self._instance(target, ['export', 'local:' + target.name, '-', '--compression', 'gzip', '--quiet'],
                       self.config.export_seconds, consume)

    def start(self, target):
        self._instance(target, ['start', 'local:' + target.name], self.config.start_seconds)


def probe_local_incus(config: BackupConfig, incus_socket: str) -> str:
    """Check the selected daemon before volunteering to claim work. Never fall back."""
    pinned = _local_socket(incus_socket)
    with tempfile.TemporaryDirectory(prefix='iaudit-incus-check-') as root:
        cli = IncusCLI(replace(config, query_seconds=min(config.query_seconds, 5)),
                       Path(root), incus_socket=pinned)
        cli.preflight()
        return cli.env['INCUS_SOCKET']


class WebDAV:
    """Single HTTPS conditional PUT, no redirects, retries, proxy or body logging."""
    def __init__(self, config):
        try:
            if not isinstance(config, WebDAVConfig):
                raise ValueError()
            url = config.url
            if (not isinstance(url, str) or len(url) > 2048 or not url.isascii() or
                    any(ord(c) <= 32 or ord(c) >= 127 for c in url) or any(c in url for c in '\\?#')):
                raise ValueError()
            p = urlsplit(url)
            if (p.scheme != 'https' or not p.hostname or p.username is not None or
                    p.password is not None or p.query or p.fragment or not p.netloc.isascii() or
                    not re.fullmatch(r'[A-Za-z0-9.:-]+', p.hostname) or p.port == 0):
                raise ValueError()
            path = p.path.rstrip('/')
            if any(not SEGMENT.fullmatch(s) or s in ('.', '..') for s in path.split('/')[1:]):
                raise ValueError()
            user, password = config.username, config.password
            if (not isinstance(user, str) or not isinstance(password, str) or not user or not password or
                    ':' in user or len(user) > 512 or len(password) > 4096 or
                    any(ord(c) < 32 or ord(c) == 127 for c in user + password)):
                raise ValueError()
            self.host, self.port, self.path = p.hostname, p.port or 443, path
            self._auth = 'Basic ' + base64.b64encode((user + ':' + password).encode('utf-8')).decode('ascii')
            self.context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            self.context.minimum_version = ssl.TLSVersion.TLSv1_2
            self.context.load_default_certs(ssl.Purpose.SERVER_AUTH)
        except (ValueError, TypeError, OSError, UnicodeError):
            raise BackupError('invalid_webdav_config') from None

    def put(self, config, result, archive):
        deadline = time.monotonic() + config.upload_seconds
        conn = None
        timer = None
        response = None

        def timeout():
            return min(config.network_idle_seconds, _remaining(deadline, 'upload_timeout'))

        def abort(sock):
            with suppress(OSError):
                sock.shutdown(socket.SHUT_RDWR)

        try:
            conn = http.client.HTTPSConnection(self.host, self.port, timeout=timeout(), context=self.context)
            conn.connect()  # Certificate/hostname verification before credentials or body.
            # Also bound slow-trickle response headers (socket idle timeout alone
            # would not); DNS resolution is subject to the host resolver limits.
            timer = threading.Timer(_remaining(deadline, 'upload_timeout'), abort, (conn.sock,))
            timer.daemon = True
            timer.start()
            conn.sock.settimeout(timeout())
            conn.putrequest('PUT', self.path + '/' + result.object_name, skip_accept_encoding=True)
            conn.putheader('Authorization', self._auth)
            conn.putheader('Content-Type', 'application/gzip')
            conn.putheader('Content-Length', str(result.size_bytes))
            conn.putheader('If-None-Match', '*')
            result.upload = 'uncertain'  # headers/body may have reached the peer
            conn.endheaders()
            remaining = result.size_bytes
            while remaining:
                conn.sock.settimeout(timeout())
                data = archive.read(min(CHUNK, remaining))
                if not data:
                    raise BackupError('staging_read_failed')
                conn.send(data)
                remaining -= len(data)
            conn.sock.settimeout(timeout())
            response = conn.getresponse()
            result.http_status = response.status
            _remaining(deadline, 'upload_timeout')
            # Conditional creation must be acknowledged as CREATED. Do not
            # follow 3xx, retry a PUT, or delete a possibly partial remote file.
            if response.status != 201:
                raise BackupError('webdav_conflict' if response.status == 412 else 'webdav_rejected')
            result.upload = 'confirmed'
        except BackupError:
            raise
        except (OSError, http.client.HTTPException, ValueError):
            raise BackupError('webdav_io') from None
        finally:
            if timer is not None:
                timer.cancel()
            if response is not None:
                with suppress(OSError, http.client.HTTPException):
                    response.close()
            if conn is not None:
                with suppress(OSError, http.client.HTTPException):
                    conn.close()


def _observe(incus, target, result):
    result.observed_status = ''  # Don't report a stale state on failed revalidation.
    item = incus.current(target)
    if not isinstance(item, dict) or not isinstance(item.get('config'), dict):
        raise BackupError('invalid_incus_response')
    if any(not isinstance(k, str) for k in item['config']):
        raise BackupError('invalid_incus_response')
    if (item.get('project') != target.project or item.get('name') != target.name or
            item['config'].get('volatile.uuid') != target.uuid):
        raise BackupError('identity_mismatch')
    status = item.get('status')
    if status not in ('Running', 'Stopped') or item.get('status_code') != {'Running': 103, 'Stopped': 102}[status]:
        raise BackupError('unsupported_status')
    result.observed_status = status
    return item


def _eligible(item):
    if (item.get('type') != 'container' or item.get('ephemeral') is not False or
            item.get('stateful') is not False):
        raise BackupError('unsupported_instance')
    cfg, expanded = item['config'], item.get('expanded_config')
    if not isinstance(expanded, dict) or any(not isinstance(k, str) for k in expanded):
        raise BackupError('invalid_incus_response')
    for settings in (cfg, expanded):
        if (settings.get('volatile.uuid') != cfg['volatile.uuid'] or
                settings.get('security.protection.start') not in (None, '', 'false') or
                'user.incus-audits.ban' in settings or 'user.incus-audits.auto-snapshot' in settings or
                settings.get('raw.lxc')):
            raise BackupError('protected_or_unsupported_instance')
    devices = item.get('expanded_devices')
    if not isinstance(devices, dict) or any(not isinstance(d, dict) for d in devices.values()):
        raise BackupError('invalid_incus_response')
    disks = [d for d in devices.values() if d.get('type') == 'disk']
    if len(disks) != 1 or disks[0].get('path') != '/' or not _name(disks[0].get('pool')) or disks[0].get('source'):
        raise BackupError('external_or_unsupported_storage')
    stamp = item.get('last_used_at')
    if not isinstance(stamp, str) or not 0 < len(stamp) <= 64:
        raise BackupError('missing_lifecycle_identity')
    # Changes in ordinary configuration or inherited profiles/devices also
    # invalidate this maintenance window. Incus may legitimately update volatile
    # keys during shutdown, so those are excluded (UUID already checked above).
    def stable(settings):
        return {key: value for key, value in settings.items() if not key.startswith('volatile.')}
    return (stamp, stable(cfg), stable(expanded), devices, item.get('devices'),
            item.get('profiles'), item.get('architecture'), item.get('description'))


def _check(incus, target, result, status, stamp):
    item = _observe(incus, target, result)
    if _eligible(item) != stamp or item['status'] != status:
        raise BackupError('lifecycle_changed')


def _work(config, target, result, directory, dav, *, allow_stop=True, incus_socket=None,
          timeline=None):
    incus = IncusCLI(config, directory, incus_socket=incus_socket)
    incus.preflight()
    _space(directory, config.max_bytes + config.reserve_bytes)
    initial = _observe(incus, target, result)
    stamp = _eligible(initial)
    result.initial_status = initial['status']
    if result.initial_status == 'Running' and not allow_stop:
        raise BackupError('running_stop_not_authorized')
    if len(incus.snapshots(target)) >= config.max_snapshots:
        raise BackupError('snapshot_limit')
    _timeline_call(timeline, 'mark', 'preflight', 'confirmed')
    if result.initial_status == 'Stopped':
        _timeline_call(timeline, 'mark', 'stop', 'skipped')
    # Independent unguessable identifiers; no tenant names in the DAV object.
    snapshot = 'ia-backup-' + secrets.token_hex(16)
    object_name = 'ia-backup-' + secrets.token_hex(32) + '.tar.gz'
    archive_path = directory / 'archive'
    fd = os.open(archive_path, os.O_RDWR | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, 'w+b', buffering=0) as archive:
        stopped_by_us = False
        pending = False
        valid_archive = False
        recovery_blocked = False

        def check(status):
            nonlocal recovery_blocked
            try:
                _check(incus, target, result, status, stamp)
            except (BackupError, OSError):
                recovery_blocked = True
                raise

        try:
            if result.initial_status == 'Running':
                check('Running')
                _timeline_call(timeline, 'mark', 'stop', 'uncertain')
                result.stop = 'uncertain'
                result.recovery = 'manual_required'
                result.observed_status = ''
                pending = True
                incus.stop(target)
                pending = False
                check('Stopped')
                result.stop = 'confirmed'
                stopped_by_us = True
                _timeline_call(timeline, 'mark', 'stop', 'confirmed')
            _space(directory, config.max_bytes + config.reserve_bytes)
            snapshots = incus.snapshots(target)
            if len(snapshots) >= config.max_snapshots:
                raise BackupError('snapshot_limit')
            snapshot_path = '/1.0/instances/' + target.name + '/snapshots/' + snapshot
            if any(row.split('?', 1)[0] == snapshot_path for row in snapshots):
                raise BackupError('snapshot_collision')
            check('Stopped')
            result.snapshot_name = snapshot
            _timeline_call(timeline, 'mark', 'snapshot', 'uncertain')
            result.snapshot = 'uncertain'
            pending = True
            incus.snapshot(target, snapshot)
            pending = False
            check('Stopped')
            if not any(row.split('?', 1)[0] == snapshot_path for row in incus.snapshots(target)):
                recovery_blocked = True
                raise BackupError('snapshot_unconfirmed')
            result.snapshot = 'confirmed'
            _timeline_call(timeline, 'mark', 'snapshot', 'confirmed')
            _space(directory, config.max_bytes + config.reserve_bytes)
            check('Stopped')
            digest = hashlib.sha256()
            size = 0
            prefix = b''

            def consume(data):
                nonlocal size, prefix
                if size + len(data) > config.max_bytes:
                    raise BackupError('export_size_limit')
                _space(directory, config.reserve_bytes + len(data))
                if len(prefix) < 2:
                    prefix = (prefix + data)[:2]
                try:
                    if archive.write(data) != len(data):
                        raise OSError()
                except OSError:
                    raise BackupError('staging_write_failed') from None
                size += len(data)
                digest.update(data)

            _timeline_call(timeline, 'mark', 'export', 'uncertain')
            result.export = 'uncertain'
            pending = True
            incus.export(target, consume)
            pending = False
            # Command success alone isn't sufficient: verify stopped identity
            # again before considering any data safe to disclose off-host.
            check('Stopped')
            if size <= 2 or prefix != b'\x1f\x8b':
                result.export = 'failed'
                _timeline_call(timeline, 'mark', 'export', 'failed')
                raise BackupError('invalid_export')
            result.export = 'confirmed'
            _timeline_call(timeline, 'mark', 'export', 'confirmed')
            result.size_bytes = size
            result.sha256 = digest.hexdigest()
            valid_archive = True
        except BackupError as exc:
            result.error = str(exc)
        except OSError:
            result.error = 'staging_io'
        finally:
            if stopped_by_us and not pending and not recovery_blocked:
                try:
                    check('Stopped')
                    result.observed_status = ''
                    _timeline_call(timeline, 'mark', 'recovery', 'uncertain')
                    incus.start(target)
                    if _observe(incus, target, result)['status'] != 'Running':
                        raise BackupError('restart_unconfirmed')
                    result.recovery = 'confirmed'
                    _timeline_call(timeline, 'mark', 'recovery', 'confirmed')
                except BackupError as exc:
                    result.recovery_error = str(exc)
                    result.error = result.error or 'recovery_failed'
                except OSError:
                    result.recovery_error = 'restart_io'
                    result.error = result.error or 'recovery_failed'
            elif result.recovery == 'manual_required':
                result.recovery_error = ('lifecycle_revalidation_failed' if recovery_blocked else
                                         'stop_or_operation_unconfirmed')
            if result.initial_status == 'Stopped':
                _timeline_call(timeline, 'mark', 'recovery', 'skipped')
            # Best-effort read after a failed operation, NEVER grants permission
            # to start an instance on its own. No subsequent mutations.
            if result.recovery == 'manual_required' or pending:
                with suppress(BackupError, OSError):
                    _observe(incus, target, result)
        if valid_archive and not recovery_blocked:
            # A valid export can still be useful if restart failed. Do not
            # claim overall success in that case. No network before recovery.
            result.object_name = object_name
            archive.seek(0)
            try:
                _timeline_call(timeline, 'mark', 'upload', 'uncertain')
                dav.put(config, result, archive)
                if result.upload == 'confirmed':
                    _timeline_call(timeline, 'mark', 'upload', 'confirmed')
            except BackupError as exc:
                result.error = result.error or str(exc)
    result.ok = (result.export == result.upload == 'confirmed' and
                 result.recovery in ('not_needed', 'confirmed') and not result.error)


def run_backup(config: BackupConfig, target: BackupTarget, *, allow_stop: bool = True,
               incus_socket: str | None = None, observer=None) -> BackupResult:
    """Run exactly one explicit backup. Never raise raw operational exceptions.

    Caller sets the two in-memory maintenance flags only after establishing
    exclusion. Caller must have exclusive maintenance access and treat uncertain results
    as manual reconciliation, not retry instructions. A SIGKILL/host crash cannot
    return a result or guarantee restart; inspect the host before doing anything.
    Optional observer(progress) is synchronous and must return promptly (e.g.
    a nonblocking queue offer). It grants no permissions and must never do I/O
    on this thread. Observer faults disable only further live observations.
    """
    result = BackupResult()
    timeline = None
    try:
        timeline = _BackupTimeline(observer=observer)
    except BaseException:
        pass
    _timeline_call(timeline, 'mark', 'preflight', 'uncertain')
    entered = False
    finished = False
    try:
        _validate_config(config, execute=True)
        _validate_target(target)
        if type(allow_stop) is not bool:
            raise BackupError('invalid_stop_permission')
        dav = WebDAV(config.webdav)
        with _stage(config.staging_dir) as directory:
            entered = True
            try:
                _work(config, target, result, directory, dav, allow_stop=allow_stop,
                      incus_socket=incus_socket, timeline=timeline)
            except BackupError as exc:
                result.error = result.error or str(exc)
                _timeline_call(timeline, 'fail_preflight')
            except (OSError, ValueError, TypeError, RuntimeError):
                result.error = result.error or 'local_backup_failed'
                _timeline_call(timeline, 'fail_preflight')
            except KeyboardInterrupt:
                result.error = result.error or 'backup_interrupted'
            finally:
                finished = True
                if result.initial_status == 'Stopped':
                    _timeline_call(timeline, 'mark', 'stop', 'skipped')
                    _timeline_call(timeline, 'mark', 'recovery', 'skipped')
                _timeline_call(timeline, 'mark', 'cleanup', 'uncertain')
        _timeline_call(timeline, 'mark', 'cleanup', 'confirmed')
    except BackupError as exc:
        if entered and finished:
            result.cleanup_error = 'staging_cleanup_failed'
        else:
            result.error = result.error or str(exc)
        _timeline_call(timeline, 'fail_preflight')
    except (OSError, ValueError, TypeError, RuntimeError):
        if entered and finished:
            result.cleanup_error = 'staging_cleanup_failed'
        else:
            result.error = result.error or 'local_backup_failed'
        _timeline_call(timeline, 'fail_preflight')
    except KeyboardInterrupt:
        result.error = result.error or 'backup_interrupted'
        if entered and finished:
            # Context exit may itself have been interrupted. A confirmed exit
            # is recorded only on the normal path after the with statement.
            result.cleanup_error = 'staging_cleanup_failed'
    if not entered:
        _timeline_call(timeline, 'mark', 'cleanup', 'skipped')
    result.manual_reconcile = (result.recovery == 'manual_required' or bool(result.cleanup_error) or
                               'uncertain' in (result.stop, result.snapshot, result.export, result.upload))
    if result.error or result.cleanup_error or result.manual_reconcile:
        result.ok = False
    result.timeline = _timeline_call(timeline, 'finish')
    return result
