"""Root-host one-shot consumer for the dedicated remote backup protocol.

The timer runs this script with no flags. It is not part of the sampler or its
Docker image. Use the same flock as iaudit for the entire claim/backup/result
cycle, and for changes to local remote-backup consent. A wrapper that already
holds the lock (iaudit uses fd 9) must pass --maintenance-lock-fd 9 to its
management invocation, or let this script acquire it instead. Never use both
independent acquisitions. External Incus writers still need coordination.
"""
import argparse
from contextlib import contextmanager
from dataclasses import replace
import http.client
import inspect
import json
import os
from pathlib import Path
import queue
import re
import stat
import sys
import tempfile
import threading
from urllib.parse import urlsplit

import agent
from agent_backup import BackupTarget, load_config, probe_local_incus, run_backup
from agent_backup_cli import CONF, CONFIG, PAIR, control_disabled, private_config_slot
from backup_status import validate_backup_progress, validate_backup_timeline

AUTH = CONF / 'remote-backup.json'
LOCK = CONF / 'backup-maintenance.lock'
AUTH_LIMIT = 1024
CLAIM = '/api/v1/backup/claim'
RESULT = '/api/v1/backup/result'
TIMELINE = '/api/v1/backup/timeline'
PROGRESS = '/api/v1/backup/progress'
PROGRESS_TIMEOUT = 2
CONSENT = 'AUTHORIZE REMOTE BACKUP'
JOB_FIELDS = {'id', 'target', 'uuid', 'allow_stop'}
OBJECT_NAME = re.compile(r'ia-backup-[0-9a-f]{64}\.tar\.gz')
SHA256 = re.compile(r'[0-9a-f]{64}')


class LockBusy(Exception):
    pass


@contextmanager
def maintenance_lock(inherited=None):
    import fcntl  # Linux service; keep the pure protocol code importable for tests.

    private_config_slot(LOCK)
    fd = inherited if inherited is not None else os.open(
        LOCK, os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW | os.O_NONBLOCK, 0o600)
    try:
        info = os.fstat(fd)
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or
                stat.S_IMODE(info.st_mode) != 0o600 or info.st_nlink != 1 or
                not os.path.samestat(info, LOCK.lstat())):
            raise ValueError('Unsafe maintenance lock')
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            raise LockBusy from None
        yield
    finally:
        # Never explicitly unlock the inherited open file description; the
        # wrapper may still be using it after this command returns.
        if inherited is None:
            os.close(fd)


def read_pairing():
    pair = agent.read_private_sampler_json(PAIR, agent.PAIR_CONFIG_LIMIT)
    fingerprint = agent.pairing_fingerprint(pair)
    if not re.fullmatch(r'[A-Za-z0-9_-]{1,512}', pair['token']):
        raise ValueError('Invalid paired token')
    return pair, fingerprint


def _authorized(fingerprint):
    # The sampler reader applies the same root/0700 directory, root/0600
    # regular-file, no symlink or hardlink, size and strict JSON requirements.
    consent = agent.read_private_sampler_json(AUTH, AUTH_LIMIT)
    return type(consent) is dict and consent == {'pairing_fingerprint': fingerprint}


def _ready_config(fingerprint):
    fuse = CONF / 'remote-restore-pending.json'
    if fuse.exists() or fuse.is_symlink():
        raise ValueError('Unresolved restore requires local review')
    if not _authorized(fingerprint) or not control_disabled(PAIR):
        raise ValueError('Local backup not authorized')
    config = load_config(CONFIG)  # Includes strict validation of configured WebDAV.
    if config.enabled is not True:
        raise ValueError('Local backup not enabled')
    return config


def _sync_directory(path):
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def authorize(*, installer=False):
    private_config_slot(AUTH)
    _, fingerprint = read_pairing()
    if not installer:
        if not (sys.stdin.isatty() and sys.stdout.isatty()):
            raise ValueError('Interactive authorization requires a terminal')
        print('Authorize the paired controller to request container backups to the locally configured WebDAV.')
        print('Requests that allow stopping may interrupt service. Pause other Incus writers and review uncertain runs locally.')
        if input(f'Type {CONSENT} to confirm: ') != CONSENT:
            raise ValueError('Authorization not confirmed')
    if read_pairing()[1] != fingerprint:
        raise ValueError('Pairing changed')
    fd, temp = tempfile.mkstemp(prefix='.remote-backup-', dir=AUTH.parent)
    try:
        with os.fdopen(fd, 'w', encoding='utf-8') as stream:
            os.fchmod(stream.fileno(), 0o600)
            json.dump({'pairing_fingerprint': fingerprint}, stream)
            stream.write('\n')
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temp, AUTH)
        _sync_directory(AUTH.parent)
    finally:
        Path(temp).unlink(missing_ok=True)


def revoke():
    private_config_slot(AUTH)
    AUTH.unlink(missing_ok=True)
    _sync_directory(AUTH.parent)


def _parse_job(job):
    if type(job) is not dict or job.keys() != JOB_FIELDS or not agent.valid_uuid(job['id']):
        raise ValueError('Invalid job')
    target, uuid, allow_stop = job['target'], job['uuid'], job['allow_stop']
    if type(target) is not str or len(target) > 257 or type(allow_stop) is not bool:
        raise ValueError('Invalid job selector')
    project, separator, name = target.partition('/')
    if (not separator or len(project) > 128 or len(name) > 128 or not agent.valid_name(project) or
            not agent.valid_name(name) or not agent.valid_uuid(uuid)):
        raise ValueError('Invalid job selector')
    return BackupTarget(project, name, uuid), allow_stop


def _needs_review(ident):
    return dict(id=ident, status='uncertain', error='needs_review')


def _outcome(ident, result):
    if result.manual_reconcile is not False or result.cleanup_error or result.recovery_error:
        return _needs_review(ident)
    if result.ok is True:
        if (result.error or result.snapshot != 'confirmed' or result.export != 'confirmed' or
                result.upload != 'confirmed' or result.recovery not in ('not_needed', 'confirmed') or
                result.stop not in ('not_attempted', 'confirmed') or
                type(result.object_name) is not str or not OBJECT_NAME.fullmatch(result.object_name) or
                type(result.size_bytes) is not int or not 1 <= result.size_bytes <= 2**40 or
                type(result.sha256) is not str or not SHA256.fullmatch(result.sha256)):
            return _needs_review(ident)
        return dict(id=ident, status='succeeded', error=None,
                    artifact=dict(object_name=result.object_name, size_bytes=result.size_bytes, sha256=result.sha256))
    # Even a deterministic failure (e.g. invalid export) can leave a stop,
    # snapshot or partial remote object. Never collapse a partial run to failed.
    if (result.ok is False and result.recovery == 'not_needed' and
            all(phase == 'not_attempted' for phase in (result.stop, result.snapshot, result.export, result.upload))):
        return dict(id=ident, status='failed', error='backup_failed')
    return _needs_review(ident)


def _post(pair, path, data):
    return agent.post(pair['url'], path, pair['token'], data)


def _post_progress(pair, data):
    """One short, bounded-response request; no redirects, retries or diagnostics.

    Separate from agent.post so the sampler's legacy call/timeout is unchanged.
    This runs only in the disposable daemon, never in lifecycle/safety code.
    """
    url = pair['url']
    if (type(url) is not str or not url or not url.isprintable() or
            any(c.isspace() for c in url) or any(c in url for c in ('?', '#', '\\'))):
        raise ValueError('Invalid progress origin')
    dest = urlsplit(url)
    if (not dest.hostname or dest.username is not None or dest.password is not None or
            dest.path not in ('', '/') or
            not re.fullmatch(r'(?:\[[0-9a-fA-F:.]+\]|[^:\[\]@%]+)(?::[0-9]+)?', dest.netloc)):
        raise ValueError('Invalid progress origin')
    port = dest.port
    if port == 0 or (dest.scheme != 'https' and not
                    (dest.scheme == 'http' and dest.hostname in ('127.0.0.1', 'localhost', '::1'))):
        raise ValueError('Invalid progress origin')
    cls = http.client.HTTPSConnection if dest.scheme == 'https' else http.client.HTTPConnection
    conn = cls(dest.hostname, port, timeout=PROGRESS_TIMEOUT)
    try:
        conn.request('POST', PROGRESS, json.dumps(data, separators=(',', ':')).encode('ascii'),
                     {'Authorization': 'Bearer ' + pair['token'], 'Content-Type': 'application/json'})
        response = conn.getresponse()
        if response.status != 200:
            raise ValueError('Progress unconfirmed')
        body = response.read(1025)
        if len(body) > 1024:
            raise ValueError('Progress unconfirmed')
        return json.loads(body)
    finally:
        conn.close()


class _ProgressSender:
    """One in-flight request and at most one waiting event; never join or replay."""

    def __init__(self, pair, ident):
        self.pair, self.ident = dict(pair), ident
        self.pending = queue.Queue(maxsize=1)
        self.stopped = threading.Event()
        # Start before entering run_backup, so observer/safety callbacks only
        # offer to the single slot and never wait for thread startup.
        self.thread = threading.Thread(target=self._send, name='backup-progress', daemon=True)
        try:
            self.thread.start()
        except BaseException:
            self.close()
            raise

    def offer(self, raw):
        try:
            if self.stopped.is_set():
                return
            value = validate_backup_progress(raw)
            try:
                self.pending.put_nowait(value)
            except queue.Full:
                try:
                    self.pending.get_nowait()
                except queue.Empty:
                    pass
                self.pending.put_nowait(value)
        except BaseException:
            self.close()

    def close(self):
        # A request already in flight may finish later. The controller rejects
        # observations after result/expiry; queued observations are discarded.
        try:
            self.stopped.set()
            try:
                self.pending.get_nowait()
            except queue.Empty:
                pass
        except BaseException:
            pass

    def _send(self):
        try:
            while not self.stopped.is_set():
                try:
                    value = self.pending.get(timeout=0.1)
                except queue.Empty:
                    continue
                if self.stopped.is_set():
                    return
                acknowledgment = _post_progress(self.pair, dict(id=self.ident, progress=value))
                if (type(acknowledgment) is not dict or acknowledgment.keys() != {'ok'} or
                        acknowledgment['ok'] is not True):
                    return
        except BaseException:
            pass  # First unsupported/error response permanently disables this run.
        finally:
            self.close()


def _run_observed_backup(config, target, *, allow_stop, incus_socket, observer):
    # Explicit capability detection also keeps older/opaque engine adapters
    # compatible. Never retry a call after TypeError: it may have had effects.
    kwargs = dict(allow_stop=allow_stop, incus_socket=incus_socket)
    try:
        parameter = inspect.signature(run_backup).parameters.get('observer')
        if parameter is not None and parameter.kind in (
                inspect.Parameter.POSITIONAL_OR_KEYWORD, inspect.Parameter.KEYWORD_ONLY):
            kwargs['observer'] = observer
    except BaseException:
        pass
    return run_backup(config, target, **kwargs)


def _worker_once():
    # Called with the maintenance lock. Do not make a network request when
    # opted out, busy or misconfigured; stale readiness expires server-side.
    try:
        pair, fingerprint = read_pairing()
        config = _ready_config(fingerprint)
    except Exception:
        return 0

    try:
        # Loaded by systemd from the installer's verified sampler setting.
        socket_path = probe_local_incus(config, os.getenv('IA_INCUS_SOCKET', agent.SOCKET))
    except Exception:
        try:
            _post(pair, CLAIM, {'ready': False})
        except Exception:
            pass  # A previous readiness report expires naturally.
        return 0

    try:
        response = _post(pair, CLAIM, {'ready': True})
    except Exception:
        # A claim may have committed before its response was lost. No retry.
        print('remote_backup_claim_unconfirmed', file=sys.stderr)
        return 1
    if type(response) is not dict or response.keys() != {'job'}:
        print('remote_backup_invalid_claim', file=sys.stderr)
        return 1
    job = response['job']
    if job is None:
        return 0
    ident = job.get('id') if type(job) is dict else None
    if not agent.valid_uuid(ident):
        print('remote_backup_invalid_claim', file=sys.stderr)
        return 1

    # The lock serializes supported local changes; re-read anyway and refuse
    # to use a stale pairing, credential, authorization or backup config.
    try:
        if read_pairing()[1] != fingerprint:
            raise ValueError('Pairing changed')
    except Exception:
        print('remote_backup_claim_pairing_changed', file=sys.stderr)
        return 1  # Never use stale credentials to acknowledge the claim.
    timeline = None
    try:
        target, allow_stop = _parse_job(job)
        if _ready_config(fingerprint) != config:
            raise ValueError('Backup config changed')
        exec_config = replace(config, agent_control_disabled=True, exclusive_maintenance=True)
    except Exception:
        payload = dict(id=ident, status='failed', error='preflight')
    else:
        sender = None
        try:
            sender = _ProgressSender(pair, ident)
        except BaseException:
            pass
        try:
            try:
                outcome = _run_observed_backup(exec_config, target, allow_stop=allow_stop,
                                               incus_socket=socket_path,
                                               observer=sender.offer if sender is not None else None)
            finally:
                if sender is not None:
                    try:
                        sender.close()
                    except BaseException:
                        pass
            payload = _outcome(ident, outcome)
            # Observational metadata must never alter the backup's outcome or
            # make an older controller reject its legacy final result.
            try:
                timeline = validate_backup_timeline(getattr(outcome, 'timeline', None), outcome=payload['status'])
            except (Exception, KeyboardInterrupt):
                pass
        except (Exception, KeyboardInterrupt):
            payload = _needs_review(ident)
    try:
        acknowledgment = _post(pair, RESULT, payload)
        if (type(acknowledgment) is not dict or acknowledgment.keys() != {'ok'} or
                acknowledgment['ok'] is not True):
            raise ValueError('Result not confirmed')
    except Exception:
        # No re-execution or result retry. The server owns unresolved claims.
        print('remote_backup_result_unconfirmed', file=sys.stderr)
        return 1
    if timeline is not None:
        try:
            acknowledgment = _post(pair, TIMELINE, dict(id=ident, timeline=timeline))
            if (type(acknowledgment) is not dict or acknowledgment.keys() != {'ok'} or
                    acknowledgment['ok'] is not True):
                raise ValueError('Timeline not confirmed')
        except (Exception, KeyboardInterrupt):
            # A rolling-upgrade old controller may not implement this route.
            # No result retry, no backup re-execution, and no changed exit code.
            print('remote_backup_timeline_unconfirmed', file=sys.stderr)
    return 0


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    operations = parser.add_mutually_exclusive_group()
    operations.add_argument('--authorize', action='store_true')
    operations.add_argument('--authorize-install', action='store_true', help='installer only, after explicit consent')
    operations.add_argument('--revoke', action='store_true')
    parser.add_argument('--maintenance-lock-fd', type=int, help='already-held iaudit lock descriptor (management only)')
    args = parser.parse_args(argv)
    management = args.authorize or args.authorize_install or args.revoke
    if args.maintenance_lock_fd is not None and (not management or args.maintenance_lock_fd < 3):
        parser.error('--maintenance-lock-fd requires a management operation and a descriptor >= 3')
    if sys.platform != 'linux' or not hasattr(os, 'geteuid') or os.geteuid() != 0:
        print('remote_backup_requires_linux_root', file=sys.stderr)
        return 1
    os.umask(0o077)
    try:
        with maintenance_lock(args.maintenance_lock_fd):
            if args.revoke:
                revoke()
            elif management:
                authorize(installer=args.authorize_install)
            else:
                return _worker_once()
    except LockBusy:
        if not management:
            return 0
        print('remote_backup_maintenance_busy', file=sys.stderr)
        return 1
    except (Exception, KeyboardInterrupt):
        print('remote_backup_local_operation_failed', file=sys.stderr)
        return 1
    return 0


if __name__ == '__main__':
    sys.exit(main())
