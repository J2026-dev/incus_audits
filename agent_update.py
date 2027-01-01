"""Opt-in, host-only Agent updater. Never an Agent or controller command.

Trust is explicitly delegated to the fixed official HTTPS Git repository, not
to a controller-supplied URL or script. A Git object ID is not a release
signature. Only an already-running, non-mutating Agent may be upgraded. The
maintenance lock spans preparation, installation, local checks and rollback.
"""
import argparse
import ast
from contextlib import contextmanager
import hashlib
import importlib.util
import json
import os
from pathlib import Path, PurePosixPath
import re
import shutil
import signal
import stat
import subprocess
import sys
import tarfile
import tempfile
import time

AUTO_UPDATE_API = 2
BASE = Path('/opt/incus-audits')
CONF = Path('/etc/incus-audits')
SOURCE = Path('/opt/incus-audits-src')
STATE_DIR = Path('/var/lib/incus-audits-agent-update')
WRAPPER = Path('/usr/local/bin/iaudit')
UNITS = Path('/etc/systemd/system')
REPOSITORY = 'https://github.com/J2026-dev/incus_audits.git'
TIMER = 'incus-audits-agent-update.timer'
AGENT_UNIT = 'incus-audits-agent.service'
UNIT_NAMES = (AGENT_UNIT, 'incus-audits-storage-meta.service', 'incus-audits-storage-meta.timer',
              'incus-audits-remote-backup.service', 'incus-audits-remote-backup.timer',
              'incus-audits-remote-restore.service', 'incus-audits-remote-restore.timer',
              'incus-audits-remote-archive.service', 'incus-audits-remote-archive.timer',
              'incus-audits-agent-update.service', TIMER)
CONFIG_NAMES = ('mode', 'source', 'sampler/agent.json', 'agent-socket.env', 'agent-dns.yaml',
                'remote-backup.json', 'container-backup.json', 'storage-meta-disabled',
                'remote-restore.json', 'remote-restore-pending.json', 'remote-archive.json',
                'agent-auto-update.json')
SHA = re.compile(r'[0-9a-f]{40}')
IMAGE = re.compile(r'sha256:[0-9a-f]{64}')
STATUSES = frozenset(('enabled', 'disabled', 'current', 'updated', 'in_progress', 'needs_review',
                      'deferred_busy', 'deferred_control', 'deferred_stopped', 'deferred_version',
                      'deferred_preflight', 'unknown_installed_revision', 'source_unavailable',
                      'update_failed', 'rollback_failed'))
BLOCKED = frozenset(('in_progress', 'needs_review', 'update_failed', 'rollback_failed'))
PHASES = frozenset(('prepared', 'installing', 'restoring_files', 'restoring_service'))
HEX_DIGEST = re.compile(r'[0-9a-f]{64}')
CONSENT = 'ENABLE AGENT AUTO UPDATE'
MAX_TREE = 64 * 1024 * 1024
MAX_SOURCE = 32 * 1024 * 1024


class UpdateError(Exception):
    """Fixed local code only; do not include subprocess output or credentials."""


class Busy(UpdateError):
    pass


def _safe(path, *, directory=False, private=False):
    path = Path(path)
    info = path.lstat()
    if (path.resolve(strict=True) != path or info.st_uid != 0 or
            (not stat.S_ISDIR(info.st_mode) if directory else not stat.S_ISREG(info.st_mode)) or
            stat.S_IMODE(info.st_mode) & 0o022 or
            (not directory and info.st_nlink != 1) or
            (private and stat.S_IMODE(info.st_mode) != (0o700 if directory else 0o600))):
        raise UpdateError('unsafe_local_path')
    # A protected leaf beneath a writable parent is not protected.
    for parent in path.parents:
        info = parent.lstat()
        if not stat.S_ISDIR(info.st_mode) or info.st_uid != 0 or stat.S_IMODE(info.st_mode) & 0o022:
            raise UpdateError('unsafe_local_parent')
    return path


def _private_directory(path):
    if not path.exists():
        _safe(path.parent, directory=True)
        path.mkdir(mode=0o700)
    return _safe(path, directory=True, private=True)


def _read(path, limit=32768, *, private=True):
    _safe(path, private=private)
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, 'rb') as stream:
        info = os.fstat(stream.fileno())
        if not os.path.samestat(info, path.lstat()):
            raise UpdateError('local_file_changed')
        raw = stream.read(limit + 1)
    if len(raw) > limit:
        raise UpdateError('local_file_too_large')
    return raw


def write_private(path, value):
    _safe(path.parent, directory=True, private=True)
    if path.exists() or path.is_symlink():
        _safe(path, private=True)
    fd, name = tempfile.mkstemp(prefix='.agent-update-', dir=path.parent)
    try:
        with os.fdopen(fd, 'wb') as stream:
            os.fchmod(stream.fileno(), 0o600)
            stream.write(value)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(name, path)
        _sync(path.parent, directory=True)
    finally:
        Path(name).unlink(missing_ok=True)


def _sync(path, *, directory=False):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | (os.O_DIRECTORY if directory else 0))
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def _unique_object(items):
    result = dict(items)
    if len(result) != len(items):
        raise ValueError('duplicate_json_key')
    return result


def _json(path):
    return json.loads(_read(path, 4096), object_pairs_hook=_unique_object)


def read_config():
    path = CONF / 'agent-auto-update.json'
    if not path.exists() and not path.is_symlink():
        return None
    value = _json(path)
    if (type(value) is not dict or value.keys() != {'version', 'enabled', 'series'} or
            type(value['version']) is not int or value['version'] != 1 or
            type(value['enabled']) is not bool or type(value['series']) is not str or
            not re.fullmatch(r'\d{1,3}\.\d{1,3}', value['series'])):
        raise UpdateError('invalid_update_config')
    return value


def read_state():
    path = CONF / 'agent-auto-update-state.json'
    if not path.exists() and not path.is_symlink():
        return None
    value = _json(path)
    common = {'version', 'status', 'checked_at', 'from_revision', 'to_revision'}
    if (type(value) is not dict or type(value.get('version')) is not int or value['version'] not in (1, 2) or
            value.keys() != (common if value['version'] == 1 else common | {'phase', 'config_digest'}) or
            type(value['status']) is not str or value['status'] not in STATUSES or
            type(value['checked_at']) is not int or not 0 <= value['checked_at'] <= 2**63 - 1 or
            any(value[key] is not None and (type(value[key]) is not str or not SHA.fullmatch(value[key]))
                for key in ('from_revision', 'to_revision'))):
        raise UpdateError('invalid_update_state')
    if value['version'] == 2 and (
            value['status'] != 'in_progress' or not all(value[k] for k in ('from_revision', 'to_revision')) or
            type(value['phase']) is not str or value['phase'] not in PHASES or
            type(value['config_digest']) is not str or not HEX_DIGEST.fullmatch(value['config_digest'])):
        raise UpdateError('invalid_update_state')
    return value


def record(status, old=None, new=None, *, phase=None, config_digest=None):
    if status not in STATUSES:
        raise UpdateError('invalid_update_state')
    value = dict(version=1, status=status, checked_at=int(time.time()), from_revision=old, to_revision=new)
    if phase is not None:
        value.update(version=2, phase=phase, config_digest=config_digest)
    write_private(CONF / 'agent-auto-update-state.json', json.dumps(value, separators=(',', ':')).encode())
    return value


def set_phase(state, phase):
    return record('in_progress', state['from_revision'], state['to_revision'],
                  phase=phase, config_digest=state['config_digest'])


def version_from_source(source):
    try:
        tree = ast.parse(source)
        versions = [node.value.value for node in tree.body if isinstance(node, ast.Assign) and
                    any(isinstance(target, ast.Name) and target.id == 'VERSION' for target in node.targets) and
                    isinstance(node.value, ast.Constant) and type(node.value.value) is str]
        if len(versions) != 1 or not re.fullmatch(r'\d{1,3}\.\d{1,3}\.\d{1,3}', versions[0]):
            raise ValueError()
        return tuple(map(int, versions[0].split('.')))
    except (ValueError, TypeError, SyntaxError, RecursionError):
        raise UpdateError('invalid_candidate_version') from None


def secure_tree(path, *, max_bytes=MAX_TREE, max_files=8192):
    _safe(path, directory=True)
    count = total = 0
    for folder, dirs, files in os.walk(path, followlinks=False):
        for name in dirs:
            _safe(Path(folder) / name, directory=True)
        for name in files:
            file = _safe(Path(folder) / name)
            count += 1
            total += file.stat().st_size
            if count > max_files or total > max_bytes:
                raise UpdateError('local_tree_too_large')


def _environment():
    # Do not inherit Git hooks/config overrides, proxies, custom CAs or tokens.
    result = dict(PATH='/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin', HOME='/root',
                  LANG='C.UTF-8', GIT_CONFIG_NOSYSTEM='1', GIT_CONFIG_GLOBAL='/dev/null',
                  GIT_TERMINAL_PROMPT='0', PYTHONDONTWRITEBYTECODE='1', IA_CONF=str(CONF))
    socket_file = CONF / 'agent-socket.env'
    if socket_file.exists() or socket_file.is_symlink():
        setting = _read(socket_file, 2048, private=False).decode().strip()
        prefix = 'IA_INCUS_SOCKET='
        if (not setting.startswith(prefix) or not setting[len(prefix):].startswith('/') or
                any(not char.isprintable() for char in setting) or '\n' in setting or '\r' in setting):
            raise UpdateError('invalid_socket_setting')
        result['IA_INCUS_SOCKET'] = setting[len(prefix):]
    return result


def _exec(args, *, cwd=None, timeout=60, pass_fds=(), output=False, output_file=None):
    with tempfile.TemporaryFile() as captured:
        proc = subprocess.Popen(args, cwd=cwd, env=_environment(), stdin=subprocess.DEVNULL,
                                stdout=output_file if output_file is not None else captured,
                                stderr=subprocess.DEVNULL, start_new_session=True, pass_fds=pass_fds)
        try:
            proc.wait(timeout=timeout)
        except BaseException:
            # A killed installer shell must not leave its build children writing
            # the installation while the parent starts rollback.
            try:
                os.killpg(proc.pid, signal.SIGTERM)
                proc.wait(timeout=5)
            except (OSError, subprocess.TimeoutExpired):
                pass
            # The shell can exit on TERM while a descendant still has the
            # inherited maintenance lock and is modifying the installation.
            try:
                os.killpg(proc.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            proc.wait(timeout=5)
            raise
        if proc.returncode:
            raise UpdateError('command_failed')
        if output:
            captured.seek(0)
            value = captured.read(1024 * 1024 + 1)
            if len(value) > 1024 * 1024:
                raise UpdateError('command_output_too_large')
            return value.decode('utf-8')
    return ''


def _git(*args, **kwargs):
    return _exec(['git', '-c', 'core.hooksPath=/dev/null', '-c', 'core.fsmonitor=false',
                  '-c', 'submodule.recurse=false', '-c', 'http.followRedirects=false',
                  '-c', 'http.sslVerify=true', '-c', 'credential.helper=',
                  '-c', 'protocol.allow=never', '-c', 'protocol.https.allow=always',
                  '-C', str(SOURCE), *args], **kwargs)


def source_candidate(old):
    if _read(CONF / 'source', 128).decode().strip() != str(SOURCE):
        raise UpdateError('untrusted_source')
    secure_tree(SOURCE, max_bytes=256 * 1024 * 1024)
    _safe(SOURCE / '.git', directory=True)
    # Reject repository-local rewrite/include/command injection configuration.
    # Do this before status/fetch: status can otherwise run a repository-local
    # clean filter. Do not follow includes while inspecting the allowlist.
    config = _git('config', '--local', '--no-includes', '--list', output=True)
    allowed = {'core.repositoryformatversion', 'core.filemode', 'core.bare', 'core.logallrefupdates',
               'core.ignorecase', 'core.precomposeunicode', 'remote.origin.url', 'remote.origin.fetch',
               'branch.main.remote', 'branch.main.merge'}
    for line in config.splitlines():
        key = line.partition('=')[0].lower()
        if key not in allowed:
            raise UpdateError('untrusted_git_config')
    if (_git('remote', 'get-url', '--all', 'origin', output=True).strip() != REPOSITORY or
            _git('branch', '--show-current', output=True).strip() != 'main' or
            _git('status', '--porcelain', output=True).strip()):
        raise UpdateError('untrusted_source')
    _git('fetch', '--no-tags', '--no-recurse-submodules', 'origin', 'refs/heads/main', timeout=90)
    candidate = _git('rev-parse', '--verify', 'FETCH_HEAD^{commit}', output=True).strip()
    if not SHA.fullmatch(candidate):
        raise UpdateError('invalid_revision')
    _git('merge-base', '--is-ancestor', old, candidate)
    _git('merge-base', '--is-ancestor', 'HEAD', candidate)
    return candidate


def safe_extract(archive, destination):
    """No extractall: forbid links, duplicate paths, traversal and special files."""
    destination = Path(destination)
    seen, total = set(), 0
    with tarfile.open(archive, 'r:') as stream:
        for member in stream:
            path = PurePosixPath(member.name)
            if (not member.name or path.is_absolute() or '..' in path.parts or '\\' in member.name or
                    str(path) in seen or not (member.isdir() or member.isfile()) or
                    len(seen) >= 8192 or member.size < 0):
                raise UpdateError('unsafe_source_archive')
            seen.add(str(path))
            target = destination.joinpath(*path.parts)
            total += member.size
            if total > MAX_SOURCE:
                raise UpdateError('source_archive_too_large')
            target.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
            if member.isdir():
                target.mkdir(exist_ok=True, mode=0o700)
            else:
                with stream.extractfile(member) as source, target.open('xb') as output:
                    shutil.copyfileobj(source, output, length=65536)
                target.chmod(0o755 if member.name.endswith('.sh') or member.name == 'deploy/iaudit' else 0o644)


def export_candidate(candidate, stage):
    tree = _git('ls-tree', '-r', '-l', '-z', candidate, output=True)
    total = count = 0
    for row in tree.split('\0'):
        if not row:
            continue
        info = row.split('\t', 1)[0].split()
        if len(info) != 4 or info[0] not in ('100644', '100755') or info[1] != 'blob':
            raise UpdateError('unsafe_source_archive')
        total += int(info[3])
        count += 1
    if total > MAX_SOURCE or count > 8192:
        raise UpdateError('source_archive_too_large')
    archive = stage / 'source.tar'
    with archive.open('xb') as output:
        _git('archive', '--format=tar', candidate, output_file=output)
    if archive.stat().st_size > MAX_SOURCE + 8 * 1024 * 1024:
        raise UpdateError('source_archive_too_large')
    extracted = stage / 'source'
    extracted.mkdir(mode=0o700)
    safe_extract(archive, extracted)
    return extracted


def _mode():
    mode = _read(CONF / 'mode', 32).decode().strip()
    if mode not in ('native', 'docker'):
        raise UpdateError('agent_only')
    return mode


def installed_revision():
    try:
        revision = _read(CONF / 'installed-revision', 64).decode().strip()
    except FileNotFoundError:
        revision = ''
    if not SHA.fullmatch(revision):
        raise UpdateError('unknown_installed_revision')
    return revision


@contextmanager
def maintenance_lock(inherited=None):
    import fcntl
    _safe(CONF, directory=True, private=True)
    lock = CONF / 'backup-maintenance.lock'
    if lock.exists() or lock.is_symlink():
        _safe(lock, private=True)
    owned = inherited is None
    if not owned and inherited != 9:
        raise UpdateError('invalid_inherited_lock')
    if owned:
        fd = os.open(lock, os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW | os.O_NONBLOCK, 0o600)
        if fd != 9:
            os.dup2(fd, 9)
            os.close(fd)
    try:
        info = os.fstat(9)
        if (not os.path.samestat(info, lock.lstat()) or not stat.S_ISREG(info.st_mode) or
                info.st_uid != 0 or stat.S_IMODE(info.st_mode) != 0o600 or info.st_nlink != 1):
            raise UpdateError('invalid_inherited_lock')
        try:
            fcntl.flock(9, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            raise Busy('maintenance_busy') from None
        yield 9
    finally:
        # An inherited open file description belongs to the caller; do not unlock.
        if owned:
            os.close(9)


def configuration_digest():
    digest = hashlib.sha256()
    for name in CONFIG_NAMES:
        path = CONF / name
        digest.update(name.encode() + b'\0')
        if path.exists() or path.is_symlink():
            value = _read(path, 1024 * 1024, private=False)
            digest.update(str(stat.S_IMODE(path.stat().st_mode)).encode() + b'\0' + value)
        else:
            digest.update(b'missing')
    return digest.hexdigest()


def service_state(mode):
    if mode == 'native':
        _exec(['systemctl', 'is-active', '--quiet', AGENT_UNIT])
        enabled = _exec(['systemctl', 'show', '-p', 'UnitFileState', '--value', AGENT_UNIT], output=True).strip()
        if enabled not in ('enabled', 'disabled'):
            raise UpdateError('unknown_service_state')
        return enabled
    if _exec(['docker', 'inspect', '--format', '{{.State.Running}}', 'incusaudits-agent'], output=True).strip() != 'true':
        raise UpdateError('agent_not_running')
    image = _exec(['docker', 'inspect', '--format', '{{.Image}}', 'incusaudits-agent'], output=True).strip()
    if not IMAGE.fullmatch(image):
        raise UpdateError('unknown_image')
    return image


def _copy_file(source, destination):
    _safe(source)
    _safe(destination.parent, directory=True)
    if destination.exists() or destination.is_symlink():
        _safe(destination)
    fd, name = tempfile.mkstemp(prefix='.ia-update-', dir=destination.parent)
    os.close(fd)
    try:
        shutil.copyfile(source, name)
        os.chmod(name, stat.S_IMODE(source.stat().st_mode))
        _sync(name)
        os.replace(name, destination)
        _sync(destination.parent, directory=True)
    finally:
        Path(name).unlink(missing_ok=True)


def snapshot():
    secure_tree(BASE)
    _safe(WRAPPER)
    _private_directory(STATE_DIR)
    rollback = STATE_DIR / 'rollback'
    if rollback.exists() or rollback.is_symlink():
        secure_tree(rollback, max_bytes=2 * MAX_TREE)
        shutil.rmtree(rollback)
    rollback.mkdir(mode=0o700)
    shutil.copytree(BASE, rollback / 'runtime')
    shutil.copy2(WRAPPER, rollback / 'iaudit')
    units = rollback / 'units'
    units.mkdir(mode=0o700)
    for name in UNIT_NAMES:
        path = UNITS / name
        if path.exists() or path.is_symlink():
            _safe(path)
            shutil.copy2(path, units / name)
    # The journal must never refer to a snapshot that is only in page cache.
    for folder, _, files in os.walk(rollback, topdown=False):
        for name in files:
            _sync(Path(folder) / name)
        _sync(folder, directory=True)
    _sync(STATE_DIR, directory=True)
    _sync(STATE_DIR.parent, directory=True)
    return rollback


def ensure_atomic_rollback(rollback):
    # Rollback uses directory renames, not an interruptible copy over live code.
    # Refuse layouts spanning mounts before the installer can change anything.
    devices = {path.stat().st_dev for path in (BASE, BASE.parent, rollback, rollback / 'runtime')}
    if len(devices) != 1:
        raise UpdateError('atomic_rollback_unavailable')


def _directory_present(path):
    if path.exists() or path.is_symlink():
        _safe(path, directory=True)
        return True
    return False


def restore_files(rollback):
    # A durable restoring_files phase plus these three directory layouts
    # distinguish both sides of each atomic rename, even when BASE is absent.
    _safe(rollback, directory=True, private=True)
    staged, failed = rollback / 'runtime', rollback / 'failed-runtime'
    layout = tuple(map(_directory_present, (BASE, staged, failed)))
    _safe(rollback / 'iaudit')
    secure_tree(rollback / 'units')
    if layout[1]:
        secure_tree(staged)
    if layout == (True, True, False):
        os.replace(BASE, failed)
        layout = (False, True, True)
    if layout == (False, True, True):
        _sync(BASE.parent, directory=True)
        _sync(rollback, directory=True)
        os.replace(staged, BASE)
        layout = (True, False, True)
    if layout != (True, False, True):
        raise UpdateError('unknown_rollback_layout')
    _sync(BASE.parent, directory=True)
    _sync(rollback, directory=True)
    _copy_file(rollback / 'iaudit', WRAPPER)
    for name in UNIT_NAMES:
        old, target = rollback / 'units' / name, UNITS / name
        if old.exists():
            _copy_file(old, target)
        elif target.exists() or target.is_symlink():
            _safe(target)
            target.unlink()
            _sync(UNITS, directory=True)


def restore_service(rollback, mode, running, inspection):
    _exec(['systemctl', 'daemon-reload'])
    if mode == 'native':
        _exec(['systemctl', 'restart', AGENT_UNIT])
        _exec(['systemctl', 'is-active', '--quiet', AGENT_UNIT])
    else:
        # Immutable ID from the previously running container, never a mutable tag.
        override = rollback / 'image.json'
        override.write_text(json.dumps({'services': {'agent': {'image': running}}}), encoding='utf-8')
        dc = ['docker', 'compose', '-f', str(BASE / 'compose.agent.yaml')]
        if (CONF / 'agent-dns.yaml').exists():
            dc += ['-f', str(CONF / 'agent-dns.yaml')]
        if inspection:
            dc += ['-f', str(BASE / 'compose.agent.inspection.yaml')]
        _exec([*dc, '-f', str(override), 'up', '-d', '--no-build', '--pull', 'never',
               '--force-recreate', '--wait', '--wait-timeout', '60'], cwd=BASE, timeout=90)
        if service_state(mode) != running:
            raise UpdateError('rollback_image_unconfirmed')


def _supported(candidate, series):
    current = version_from_source(_read(BASE / 'agent.py', 1024 * 1024, private=False).decode())
    version = version_from_source((candidate / 'agent.py').read_text(encoding='utf-8'))
    if '.'.join(map(str, current[:2])) != series or version[:2] != current[:2] or version < current:
        return False
    tree = ast.parse((candidate / 'agent_update.py').read_text(encoding='utf-8'))
    marker = [node.value.value for node in tree.body if isinstance(node, ast.Assign) and
              any(isinstance(target, ast.Name) and target.id == 'AUTO_UPDATE_API' for target in node.targets) and
              isinstance(node.value, ast.Constant)]
    return (len(marker) == 1 and type(marker[0]) is int and marker[0] == AUTO_UPDATE_API and
            'begin-install --maintenance-lock-fd 9' in
            (candidate / 'deploy' / 'install.sh').read_text(encoding='utf-8'))


def _run_installed(config):
    # The stable entry point deliberately imports no replaceable code until
    # the lock and journal confirm there is no interrupted transaction.
    secure_tree(BASE)
    spec = importlib.util.spec_from_file_location('_installed_agent_update', BASE / 'agent_update.py')
    worker = importlib.util.module_from_spec(spec)
    sys.path.insert(0, str(BASE))
    try:
        spec.loader.exec_module(worker)
        if worker.AUTO_UPDATE_API != AUTO_UPDATE_API:
            raise UpdateError('unsupported_installed_updater')
        return worker._run_locked(config)
    finally:
        sys.path.pop(0)


def begin_install():
    # Invoked by the installer after all read-only checks and before its
    # first mutation. Under inherited FD 9, this is a durable handshake.
    state = read_state()
    if not state or state.get('phase') != 'prepared':
        raise UpdateError('update_not_prepared')
    set_phase(state, 'installing')
    write_private(CONF / 'installed-revision', b'unknown\n')


def _interrupted(state):
    old, new = state['from_revision'], state['to_revision']
    phase = state.get('phase')
    if phase == 'restoring_files':
        # These file actions can be resumed. Do not replay an installer,
        # daemon reload, restart or Docker recreation in a later process.
        restore_files(STATE_DIR / 'rollback')
        write_private(CONF / 'installed-revision', (old + '\n').encode())
        if configuration_digest() != state['config_digest']:
            record('rollback_failed', old, new)
            return 1
    elif phase == 'installing' or phase is None:
        # Legacy or interrupted installation: on-disk revision is uncertain.
        write_private(CONF / 'installed-revision', b'unknown\n')
    record('needs_review', old, new)
    return 0


def run_once(worker=None):
    try:
        with maintenance_lock():
            state = read_state()
            if state and state['status'] in BLOCKED:
                if state['status'] == 'in_progress':
                    _interrupted(state)
                return 1
            config = read_config()
            if not config or not config['enabled']:
                return 0
            return (worker or _run_locked)(config)
    except Busy:
        # Do not write through the lock owner or invoke installer/systemctl.
        return 0


def _agent_dependencies():
    import agent
    from agent_backup_cli import control_disabled
    return agent, control_disabled


def _run_locked(config):
    mode = _mode()
    # A timed-out restore client may leave an Incus daemon operation running.
    # Only a local operator can reconcile the durable fuse, never an updater.
    fuse = CONF / 'remote-restore-pending.json'
    if fuse.exists() or fuse.is_symlink():
        record('deferred_busy')
        return 0
    agent, control_disabled = _agent_dependencies()
    pair = agent.read_private_sampler_json(CONF / 'sampler' / 'agent.json', agent.PAIR_CONFIG_LIMIT)
    agent.pairing_fingerprint(pair)
    if not control_disabled(CONF / 'sampler' / 'agent.json'):
        record('deferred_control')
        return 0
    try:
        running = service_state(mode)
        if mode == 'native' and running != 'enabled':
            # The unattended installer must not re-enable a service which its
            # administrator intentionally left disabled, even while it runs.
            raise UpdateError('agent_not_enabled')
    except (UpdateError, OSError, subprocess.SubprocessError):
        record('deferred_stopped')
        return 0
    try:
        old = installed_revision()
    except UpdateError as exc:
        if str(exc) != 'unknown_installed_revision':
            raise
        record('unknown_installed_revision')
        return 0
    try:
        new = source_candidate(old)
    except (UpdateError, OSError, ValueError, UnicodeError, subprocess.SubprocessError):
        record('source_unavailable', old)
        return 0
    if new == old:
        record('current', old, new)
        return 0
    _private_directory(STATE_DIR)
    with tempfile.TemporaryDirectory(prefix='candidate-', dir=STATE_DIR) as work:
        candidate = export_candidate(new, Path(work))
        try:
            compatible = _supported(candidate, config['series'])
        except (OSError, UpdateError, ValueError, SyntaxError, RecursionError):
            compatible = False
        if not compatible:
            record('deferred_version', old, new)
            return 0
        before = configuration_digest()
        backup = snapshot()
        ensure_atomic_rollback(backup)
        record('in_progress', old, new, phase='prepared', config_digest=before)
        try:
            _exec(['bash', str(candidate / 'deploy' / 'install.sh'), '--upgrade', mode,
                   '--maintenance-lock-fd', '9', '--unattended-update'],
                  cwd=candidate, timeout=900, pass_fds=(9,))
        except (Exception, KeyboardInterrupt):
            state = read_state()
            if state and state.get('phase') == 'prepared':
                record('deferred_preflight', old, new)
                return 0
        else:
            state = read_state()
            if state and state.get('phase') == 'installing':
                try:
                    if configuration_digest() != before:
                        raise UpdateError('configuration_changed')
                    if mode == 'native' and service_state(mode) != running:
                        raise UpdateError('service_enablement_changed')
                    service_state(mode)
                    _exec([str(WRAPPER), 'probe'], timeout=90)
                    write_private(CONF / 'installed-revision', (new + '\n').encode())
                except (Exception, KeyboardInterrupt):
                    pass
                else:
                    record('updated', old, new)
                    return 0
        if not state or state.get('phase') != 'installing':
            # A success without the handshake is a protocol violation.
            write_private(CONF / 'installed-revision', b'unknown\n')
            record('needs_review', old, new)
            return 1
        state = set_phase(state, 'restoring_files')
        # If interrupted here (or if a file move/copy fails), keep the phase
        # and the snapshot for the stable entry point to resume.
        restore_files(backup)
        write_private(CONF / 'installed-revision', (old + '\n').encode())
        set_phase(state, 'restoring_service')
        try:
            if configuration_digest() != before:
                raise UpdateError('configuration_changed')
            restore_service(backup, mode, running, pair.get('allow_inspection') is True)
            record('update_failed', old, new)
        except (Exception, KeyboardInterrupt):
            record('rollback_failed', old, new)
        return 1


def enable(*, authorized_install=False):
    _mode()
    installed_revision()
    state = read_state()
    if state and state['status'] == 'in_progress':
        raise UpdateError('recovery_required')
    if _read(CONF / 'source', 128).decode().strip() != str(SOURCE):
        raise UpdateError('official_source_required')
    if not authorized_install:
        if not (sys.stdin.isatty() and sys.stdout.isatty()):
            raise UpdateError('interactive_terminal_required')
        print('自动更新将信任官方 GitHub main 并以 root 执行同系列新版安装器；没有独立发布签名。')
        print('启用处置权限、服务已停止或备份维护忙时跳过。失败后须人工核对并重新授权。')
        print('重新启用表示已核对上次未确认升级、配置和运行状态；不会自动撤销任何处置授权。')
        if input(f'输入 {CONSENT} 确认：') != CONSENT:
            raise UpdateError('authorization_not_confirmed')
    series = '.'.join(map(str, version_from_source(_read(BASE / 'agent.py', 1024 * 1024, private=False).decode())[:2]))
    value = dict(version=1, enabled=True, series=series)
    write_private(CONF / 'agent-auto-update.json', json.dumps(value, separators=(',', ':')).encode())
    try:
        record('enabled')
        _exec(['systemctl', 'enable', '--now', TIMER])
    except (Exception, KeyboardInterrupt):
        value['enabled'] = False
        write_private(CONF / 'agent-auto-update.json', json.dumps(value, separators=(',', ':')).encode())
        raise


def disable():
    config = read_config()
    if config:
        config['enabled'] = False
        write_private(CONF / 'agent-auto-update.json', json.dumps(config, separators=(',', ':')).encode())
    state = read_state()
    if not state or state['status'] not in BLOCKED:
        record('disabled')
    _exec(['systemctl', 'disable', '--now', TIMER])  # Never stop an in-flight worker.


def status():
    try:
        state, state_error = read_state(), False
    except (OSError, ValueError, UpdateError):
        state, state_error = None, True
    try:
        config = read_config()
    except (OSError, ValueError, UpdateError):
        config, authorization = None, 'unknown'
    else:
        authorization = 'authorized' if config and config['enabled'] else 'not_authorized'
    revision = None
    if not state_error and (not state or state.get('phase') not in ('installing', 'restoring_files')):
        try:
            revision = installed_revision()
        except (OSError, ValueError, UpdateError):
            pass
    if state and state['status'] in ('current', 'updated') and revision != state['to_revision']:
        # A later manual install invalidated that result.
        state = None
    if state and 'config_digest' in state:
        state.pop('config_digest')  # Never print a fingerprint of private config.
    return dict(enabled=bool(config and config['enabled']), authorization=authorization,
                authorized_series=config['series'] if authorization == 'authorized' else None,
                installed_revision=revision, state=state, state_error=state_error)


def check_manual_install():
    state = read_state()
    if state and state.get('phase') == 'restoring_files':
        raise UpdateError('file_recovery_required')


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('command', choices=('status', 'enable', 'disable', 'run', 'recover',
                                            'begin-install', 'check-manual-install'))
    parser.add_argument('--maintenance-lock-fd', type=int)
    parser.add_argument('--authorized-install', action='store_true')
    args = parser.parse_args(argv)
    internal = args.command in ('begin-install', 'check-manual-install')
    if (args.maintenance_lock_fd is not None and
            (args.maintenance_lock_fd != 9 or args.command not in ('enable', 'disable', 'begin-install',
                                                                  'check-manual-install')) or
            internal and args.maintenance_lock_fd != 9 or
            args.authorized_install and (args.command != 'enable' or args.maintenance_lock_fd != 9)):
        parser.error('invalid internal authorization arguments')
    if sys.platform != 'linux' or not hasattr(os, 'geteuid') or os.geteuid() != 0:
        print('agent_update_requires_linux_root', file=sys.stderr)
        return 1
    os.umask(0o077)
    previous = signal.signal(signal.SIGTERM, lambda *_: (_ for _ in ()).throw(KeyboardInterrupt()))
    try:
        _safe(CONF, directory=True, private=True)
        if args.command == 'status':
            print(json.dumps(status(), ensure_ascii=True))
        elif args.command == 'run':
            return run_once(_run_installed)
        else:
            with maintenance_lock(args.maintenance_lock_fd):
                if args.command != 'check-manual-install':
                    _mode()
                if args.command == 'enable':
                    enable(authorized_install=args.authorized_install)
                elif args.command == 'disable':
                    disable()
                elif args.command == 'recover':
                    state = read_state()
                    if state and state['status'] == 'in_progress':
                        return _interrupted(state)
                elif args.command == 'begin-install':
                    begin_install()
                else:
                    check_manual_install()
    except (Exception, KeyboardInterrupt):
        print('agent_update_not_confirmed', file=sys.stderr)
        return 1
    finally:
        signal.signal(signal.SIGTERM, previous)
    return 0


if __name__ == '__main__':
    sys.exit(main())
