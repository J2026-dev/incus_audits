"""Independent root-host webpage restore consumer (never part of sampler image).

Run with no flags from the timer. Provision a dedicated restricted quarantine
project/pool FIRST, then run --authorize in a real root terminal. This command
does not create or relax Incus restrictions. --revoke removes consent only.
Installation/maintenance command integration is intentionally a separate task.

Authorization JSON: root/0600 /etc/incus-audits/remote-restore.json containing
exactly dataclasses.asdict(RestorePolicy), bound to pairing_fingerprint, project,
pool and local budgets. The existing container-backup.json supplies WebDAV and
staging configuration; no controller-provided URL, credentials, pool or path.

Safety fuse: remote-restore-pending.json is durable BEFORE claim. A lost claim,
lost result, interrupted run, or uncertain import keeps it and stops polling.
No automatic retry/reset; inspect Incus operations/partial storage locally, then
use root --review with explicit RECONCILE RESTORE consent and controller receipt.
Revoke/authorize NEVER clear the fuse; successful review also revokes consent.
Shared flock serializes consent, backup, Agent update and supported CLI changes.
Other Incus writers MUST be paused externally during restore maintenance.

Controller must enforce source_job provenance: only a successful backup of this
node's CURRENT pairing. A content hash is integrity, not independent provenance.
"""
import argparse
from dataclasses import asdict
import json
import os
from pathlib import Path
import re
import sys
import tempfile

import agent
from agent_backup import load_config, _local_socket
from agent_backup_cli import CONF, CONFIG, PAIR, control_disabled, private_config_slot
from agent_restore import (RestorePolicy, RestoreResult, RestoreError, parse_job,
                           probe_restore, run_restore, validate_policy, RestoreCLI, UUID, GIB)
from remote_backup_worker import maintenance_lock, read_pairing, _post, LockBusy, _sync_directory

AUTH = CONF / 'remote-restore.json'
STATE = CONF / 'remote-restore-pending.json'
AUTH_LIMIT = 4096
CONSENT = 'AUTHORIZE QUARANTINE RESTORE'
CLAIM = '/api/v1/restore/claim'
RESULT = '/api/v1/restore/result'
RECONCILE = '/api/v1/restore/reconcile'
REVIEW_CONSENT = 'RECONCILE RESTORE'


def _read_policy(fingerprint):
    data = agent.read_private_sampler_json(AUTH, AUTH_LIMIT)
    expected = RestorePolicy.__dataclass_fields__.keys()
    # A complete old-format grant can only select the original strict layout.
    if type(data) is not dict or data.keys() not in (expected, expected - {'incus_recheck'}):
        raise RestoreError('invalid_restore_authorization')
    policy = RestorePolicy(**data)
    validate_policy(policy)
    if policy.pairing_fingerprint != fingerprint:
        raise RestoreError('restore_pairing_changed')
    return policy


def _ready_config(fingerprint):
    policy = _read_policy(fingerprint)
    if not control_disabled(PAIR):
        raise RestoreError('agent_control_must_be_disabled')
    config = load_config(CONFIG)
    if config.enabled is not True or policy.max_download_bytes > config.max_bytes:
        raise RestoreError('local_backup_not_enabled')
    return config, policy


def _atomic_json(path, value):
    private_config_slot(path)
    fd, temp = tempfile.mkstemp(prefix='.remote-restore-', dir=path.parent)
    try:
        with os.fdopen(fd, 'w', encoding='utf-8') as stream:
            os.fchmod(stream.fileno(), 0o600)
            json.dump(value, stream, separators=(',', ':'))
            stream.write('\n')
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temp, path)
        _sync_directory(path.parent)
    finally:
        Path(temp).unlink(missing_ok=True)


def _has_fuse():
    # Even an unsafe or malformed marker blocks all polling. Never try to
    # interpret, follow, or automatically repair somebody else's marker.
    try:
        STATE.lstat()
        return True
    except FileNotFoundError:
        return False


def _clear_fuse():
    private_config_slot(STATE)
    STATE.unlink()
    _sync_directory(STATE.parent)


def _bytes_prompt(label, default):
    raw = input(f'{label} in bytes [default {default}]: ')
    if raw == '':
        return default
    if not re.fullmatch(r'[1-9][0-9]{0,15}', raw):
        raise RestoreError('invalid_restore_budget')
    return int(raw)


def authorize():
    private_config_slot(AUTH)
    if _has_fuse():
        raise RestoreError('restore_requires_local_review')
    if not (sys.stdin.isatty() and sys.stdout.isatty()):
        raise RestoreError('interactive_restore_authorization_required')
    _, fingerprint = read_pairing()
    config = load_config(CONFIG)
    if config.enabled is not True or not control_disabled(PAIR):
        raise RestoreError('restore_prerequisites')
    print('Authorize ONLY offline quarantine copies in an existing dedicated restricted project.')
    print('No default project, networks, original profiles/config, external disks, start, overwrite or delete.')
    print('All external Incus writers must be paused during restore maintenance; the shared lock is not a daemon lock.')
    print('Project/pool restrictions are verified, never created or relaxed by this command.')
    print('Only audited Incus 7.8.x and portable single-root containers are accepted; unsupported backups are refused.')
    print('Use dedicated quota-backed staging/pool filesystems; Incus also stages archive bytes in its own backup directory.')
    project = input('Dedicated quarantine project (not default): ')
    pool = input('Authorized storage pool: ')
    download_budget = _bytes_prompt('Maximum downloaded archive', config.max_bytes)
    unpack_budget = _bytes_prompt('Maximum decompressed archive / single root disk limit',
                                  min(2 * download_budget, 1024 * GIB))
    reserve = _bytes_prompt('Minimum free space reserve', config.reserve_bytes)
    print('Default: strict single slot, project disk limit equal to the root limit.')
    print('Incus 7.8 may account the restored instance twice. ONLY for a new exclusive quarantine-78-recheck')
    print('project, the optional layout requires exactly two project slots and twice the disk limit.')
    print('The project could hold two instances. Other writers must remain excluded; this worker accepts only one.')
    mode = input('Enter for strict, or type INCUS 7.8 RECHECK to authorize the separate accounting layout: ')
    if mode not in ('', 'INCUS 7.8 RECHECK'):
        raise RestoreError('invalid_restore_authorization')
    policy = RestorePolicy(fingerprint, project, pool, download_budget, unpack_budget, reserve,
                           incus_recheck=mode == 'INCUS 7.8 RECHECK')
    print(f'Project disk limit: {policy.project_bytes} bytes; single root limit: {unpack_budget} bytes.')
    validate_policy(policy)
    probe_restore(config, policy, os.getenv('IA_INCUS_SOCKET', agent.SOCKET))
    if input(f'Type {CONSENT} to confirm: ') != CONSENT:
        raise RestoreError('restore_authorization_not_confirmed')
    if read_pairing()[1] != fingerprint or load_config(CONFIG) != config or not control_disabled(PAIR):
        raise RestoreError('restore_configuration_changed')
    if _has_fuse():
        raise RestoreError('restore_requires_local_review')
    _atomic_json(AUTH, asdict(policy))
    print('Quarantine restore authorized. Install/enable the independent host timer via the maintenance integration.')


def revoke():
    private_config_slot(AUTH)
    AUTH.unlink(missing_ok=True)
    _sync_directory(AUTH.parent)
    # Deliberately retain any fuse and all partial Incus results.


def _idle_daemon(cli):
    cli.verify_daemon()
    operations = cli.operations()
    # Check ALL projects. Refuse even a recently completed operation, and any
    # unrecognised/malformed response. No cancel, start, stop or delete here.
    if (type(operations) is not dict or any(type(key) is not str or
            key not in ('pending', 'running', 'cancelling', 'cancelled', 'success', 'failure') or
            type(value) is not list or value for key, value in operations.items())):
        raise RestoreError('restore_daemon_operations_present')


def review():
    """Interactive reconciliation, not evidence that any import succeeded.

    Deliberately requires an existing fuse. A missing fuse plus a controller-only
    unresolved record is not silently trusted; that scenario needs a separate
    explicit operator investigation rather than broadening this host primitive.
    Successful review revokes restore consent; a new --authorize is required.
    """
    if (sys.platform != 'linux' or not hasattr(os, 'geteuid') or os.geteuid() != 0 or
            not sys.stdin.isatty() or not sys.stdout.isatty()):
        raise RestoreError('interactive_restore_review_requires_root')
    if not _has_fuse():
        raise RestoreError('restore_review_requires_fuse')
    private_config_slot(STATE)
    pair, fingerprint = read_pairing()
    config = load_config(CONFIG)
    pinned = _local_socket(os.getenv('IA_INCUS_SOCKET', agent.SOCKET))
    with tempfile.TemporaryDirectory(prefix='ia-restore-review-') as root:
        cli = RestoreCLI(config, Path(root), incus_socket=pinned)
        _idle_daemon(cli)
        print('Review restore: manually verify ALL background Incus operations have ended,')
        print('and inspect the destination instance, snapshots, storage and any partial import results.')
        print('This command will NOT start/delete/cancel anything, mark an import successful,')
        print('or release the reserved target name. External Incus writers must remain paused.')
        print('After controller acknowledgment it revokes restore consent and clears ONLY the local fuse.')
        if input(f'Type {REVIEW_CONSENT} to confirm that you completed this review: ') != REVIEW_CONSENT:
            raise RestoreError('restore_review_not_confirmed')
        if read_pairing()[1] != fingerprint or load_config(CONFIG) != config:
            raise RestoreError('restore_review_configuration_changed')
        _idle_daemon(cli)
        acknowledgment = _post(pair, RECONCILE, {'confirm': REVIEW_CONSENT})
        if (type(acknowledgment) is not dict or acknowledgment.keys() != {'ok'} or
                acknowledgment['ok'] is not True):
            raise RestoreError('restore_reconciliation_unconfirmed')
        # If anything changed during the request, keep the fuse. The controller
        # may have reconciled, but retrying this *read-only review* is safe.
        if read_pairing()[1] != fingerprint or load_config(CONFIG) != config:
            raise RestoreError('restore_review_configuration_changed')
        _idle_daemon(cli)
        revoke()
    _clear_fuse()
    print('Restore reviewed; authorization revoked. Re-authorize explicitly before further restores.')


def _outcome(ident, result):
    if type(result) is RestoreResult:
        if result.status == 'succeeded' and result.error is None and type(result.uuid) is str and UUID.fullmatch(result.uuid):
            return dict(id=ident, status='succeeded', error=None, uuid=result.uuid)
        if result.status == 'failed' and result.error in ('preflight', 'restore_failed') and result.uuid is None:
            return dict(id=ident, status='failed', error=result.error, uuid=None)
    return dict(id=ident, status='uncertain', error='needs_review', uuid=None)


def _worker_once():
    # Caller holds maintenance_lock throughout. Opted-out means no network I/O.
    try:
        pair, fingerprint = read_pairing()
        config, policy = _ready_config(fingerprint)
    except Exception:
        return 0
    if _has_fuse():
        print('remote_restore_local_review_required', file=sys.stderr)
        try:
            _post(pair, CLAIM, dict(ready=False, project=None, pool=None))
        except Exception:
            pass
        return 0
    try:
        socket_path = probe_restore(config, policy, os.getenv('IA_INCUS_SOCKET', agent.SOCKET))
    except Exception:
        try:
            _post(pair, CLAIM, dict(ready=False, project=None, pool=None))
        except Exception:
            pass
        return 0
    # Create/fsync BEFORE a claim that could commit despite losing its reply.
    # Do not poll if writing this marker fails. It contains no payload/secret.
    try:
        _atomic_json(STATE, {'pairing_fingerprint': fingerprint, 'phase': 'claim'})
    except Exception:
        print('remote_restore_fuse_failed', file=sys.stderr)
        return 1
    try:
        response = _post(pair, CLAIM, dict(ready=True, project=policy.project, pool=policy.pool))
    except Exception:
        print('remote_restore_claim_unconfirmed', file=sys.stderr)
        return 1
    if type(response) is not dict or response.keys() != {'job'}:
        print('remote_restore_invalid_claim', file=sys.stderr)
        return 1
    if response['job'] is None:
        _clear_fuse()
        return 0
    raw = response['job']
    ident = raw.get('id') if type(raw) is dict else None
    if type(ident) is not str or not UUID.fullmatch(ident):
        print('remote_restore_invalid_claim', file=sys.stderr)
        return 1

    def revalidate():
        if read_pairing()[1] != fingerprint or _ready_config(fingerprint) != (config, policy):
            raise RestoreError('restore_configuration_changed')

    try:
        if read_pairing()[1] != fingerprint:
            raise RestoreError('restore_pairing_changed')
    except Exception:
        print('remote_restore_claim_pairing_changed', file=sys.stderr)
        return 1  # Never send a receipt with stale pairing credentials.
    try:
        job = parse_job(raw, policy)
        revalidate()
    except Exception:
        payload = dict(id=ident, status='failed', error='preflight', uuid=None)
    else:
        try:
            outcome = run_restore(config, policy, job, incus_socket=socket_path,
                                  revalidate=revalidate, maintenance_authorized=True)
            payload = _outcome(ident, outcome)
            if payload['uuid'] == job.source_uuid:
                payload = dict(id=ident, status='uncertain', error='needs_review', uuid=None)
        except (Exception, KeyboardInterrupt):
            payload = dict(id=ident, status='uncertain', error='needs_review', uuid=None)
    try:
        # A local writer not using our lock might have rebound during download.
        if read_pairing()[1] != fingerprint:
            raise RestoreError('restore_pairing_changed')
        acknowledgment = _post(pair, RESULT, payload)
        if (type(acknowledgment) is not dict or acknowledgment.keys() != {'ok'} or
                acknowledgment['ok'] is not True):
            raise RestoreError('restore_receipt_unconfirmed')
    except Exception:
        print('remote_restore_result_unconfirmed', file=sys.stderr)
        return 1  # Keep fuse. Never retry execution or the receipt automatically.
    if payload['status'] != 'uncertain':
        _clear_fuse()
    return 0


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    op = parser.add_mutually_exclusive_group()
    op.add_argument('--authorize', action='store_true')
    op.add_argument('--revoke', action='store_true')
    op.add_argument('--review', action='store_true')
    parser.add_argument('--maintenance-lock-fd', type=int, help='already-held management lock descriptor only')
    args = parser.parse_args(argv)
    management = args.authorize or args.revoke or args.review
    if args.maintenance_lock_fd is not None and (not management or args.maintenance_lock_fd < 3):
        parser.error('--maintenance-lock-fd requires a management operation and descriptor >= 3')
    if sys.platform != 'linux' or not hasattr(os, 'geteuid') or os.geteuid() != 0:
        print('remote_restore_requires_linux_root', file=sys.stderr)
        return 1
    os.umask(0o077)
    try:
        with maintenance_lock(args.maintenance_lock_fd):
            if args.authorize:
                authorize()
            elif args.revoke:
                revoke()
            elif args.review:
                review()
            else:
                return _worker_once()
    except LockBusy:
        if not management:
            return 0
        print('remote_restore_maintenance_busy', file=sys.stderr)
        return 1
    except (Exception, KeyboardInterrupt):
        print('remote_restore_local_operation_failed', file=sys.stderr)
        return 1
    return 0


if __name__ == '__main__':
    sys.exit(main())
