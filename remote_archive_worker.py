"""One-shot Linux root worker for a separate read-only archive timer.

Run without flags under systemd. --authorize and --revoke use the same host
maintenance lock as backup/restore; a wrapper holding it passes its fd (9).
Neither the sampler nor remote-backup write consent grants archive access.
"""
import argparse
from dataclasses import asdict
import hashlib
import json
import os
from pathlib import Path
import secrets
import sys
import tempfile

import agent
import agent_archive
from agent_backup import load_config
from agent_backup_cli import CONF, CONFIG, private_config_slot
from remote_backup_worker import (LockBusy, OBJECT_NAME, SHA256, _post, _sync_directory,
                                  maintenance_lock, read_pairing)

AUTH = CONF / 'remote-archive.json'
PENDING = CONF / 'remote-restore-pending.json'
AUTH_LIMIT = 1024
CONSENT = 'AUTHORIZE REMOTE ARCHIVE'
CLAIM = '/api/v1/backup/archive/claim'
RESULT = '/api/v1/backup/archive/result'


def _config():
    # Any directory entry (including a dangling symlink) or inspection error
    # blocks reads. Only the restore review procedure may clear this marker.
    try:
        PENDING.lstat()
    except FileNotFoundError:
        pass
    else:
        raise ValueError('Pending restore')
    private_config_slot(CONFIG)
    config = load_config(CONFIG)  # Validates the persistent schema, budgets and WebDAV.
    if config.enabled is not True:
        raise ValueError('Backup disabled')
    return config


def _config_digest(config):
    # Bind the entire validated configuration, including credentials and limits.
    # This local verifier is never a wire identifier; each grant has fresh scope.
    data = json.dumps(asdict(config), sort_keys=True, separators=(',', ':')).encode('ascii')
    return hashlib.sha256(b'incus-audits/remote-archive/v1\0' + data).hexdigest()


def _read_consent(fingerprint):
    grant = agent.read_private_sampler_json(AUTH, AUTH_LIMIT)
    if (type(grant) is not dict or grant.keys() != {'pairing_fingerprint', 'config_digest', 'scope'} or
            grant['pairing_fingerprint'] != fingerprint or
            type(grant['config_digest']) is not str or not SHA256.fullmatch(grant['config_digest']) or
            type(grant['scope']) is not str or not SHA256.fullmatch(grant['scope'])):
        raise ValueError('Invalid archive consent')
    return grant


def _save_consent(grant):
    private_config_slot(AUTH)
    fd, temp = tempfile.mkstemp(prefix='.remote-archive-', dir=AUTH.parent)
    try:
        with os.fdopen(fd, 'w', encoding='utf-8') as stream:
            os.fchmod(stream.fileno(), 0o600)
            json.dump(grant, stream, separators=(',', ':'))
            stream.write('\n')
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temp, AUTH)
        _sync_directory(AUTH.parent)
    finally:
        Path(temp).unlink(missing_ok=True)


def authorize():
    if not (sys.stdin.isatty() and sys.stdout.isatty()):
        raise ValueError('Terminal required')
    private_config_slot(AUTH)
    _, fingerprint = read_pairing()
    config = _config()
    print('Allow the paired controller to list backup object metadata and quota on the configured WebDAV.')
    print('It can request read-only downloads for checksum verification. No WebDAV writes or Incus access.')
    print(f'Per verification: up to {config.max_bytes} bytes and {config.upload_seconds} seconds.')
    if input(f'Type {CONSENT} to confirm: ') != CONSENT:
        raise ValueError('Not confirmed')
    if read_pairing()[1] != fingerprint or _config() != config:
        raise ValueError('Local settings changed')
    _save_consent(dict(pairing_fingerprint=fingerprint, config_digest=_config_digest(config),
                       scope=secrets.token_hex(32)))


def revoke():
    private_config_slot(AUTH)
    AUTH.unlink(missing_ok=True)
    _sync_directory(AUTH.parent)


def _parse_job(job, limit):
    # The caller has already validated the identity and matched the scope.
    fields = {'id', 'scope', 'action'}
    if job.keys() == fields and job['action'] == 'list':
        return None
    if job.keys() != fields | {'artifact'} or job['action'] != 'verify':
        raise ValueError('Invalid archive action')
    artifact = job['artifact']
    if (type(artifact) is not dict or artifact.keys() != {'object_name', 'size_bytes', 'sha256'} or
            type(artifact['object_name']) is not str or not OBJECT_NAME.fullmatch(artifact['object_name']) or
            type(artifact['size_bytes']) is not int or not 1 <= artifact['size_bytes'] <= limit or
            type(artifact['sha256']) is not str or not SHA256.fullmatch(artifact['sha256'])):
        raise ValueError('Invalid archive artifact')
    return artifact


def _optional_number(value):
    return value is None or (type(value) is int and 0 <= value < 2**63)


def _check_catalog(data):
    # DAV metadata is untrusted too. Do not forward arbitrary fields or text.
    if (type(data) is not dict or data.keys() != {'objects', 'quota_used', 'quota_available', 'truncated'} or
            type(data['objects']) is not list or len(data['objects']) > 256 or
            not _optional_number(data['quota_used']) or not _optional_number(data['quota_available']) or
            type(data['truncated']) is not bool):
        raise ValueError('Invalid catalog')
    seen = set()
    for row in data['objects']:
        if (type(row) is not dict or row.keys() != {'object_name', 'size_bytes', 'modified'} or
                type(row['object_name']) is not str or not OBJECT_NAME.fullmatch(row['object_name']) or
                row['object_name'] in seen or not _optional_number(row['size_bytes']) or
                not _optional_number(row['modified'])):
            raise ValueError('Invalid catalog entry')
        seen.add(row['object_name'])


def _execute(job, config):
    artifact = _parse_job(job, config.max_bytes)
    if artifact is None:
        catalog = agent_archive.catalog(config)
        _check_catalog(catalog)
        return dict(result='listed', catalog=catalog)
    status = agent_archive.verify(config, artifact)
    if type(status) is not str or status not in ('verified', 'missing', 'mismatch', 'failed'):
        raise ValueError('Invalid verification result')
    return dict(result=status)


def _worker_once():
    # Called under the shared lock. No network at all without a current grant
    # for this pairing. In particular, never fall back to remote-backup.json.
    try:
        pair, fingerprint = read_pairing()
        grant = _read_consent(fingerprint)
    except Exception:
        return 0
    scope = grant['scope']
    try:
        config = _config()
        if _config_digest(config) != grant['config_digest']:
            raise ValueError('Configuration changed')
    except Exception:
        try:
            _post(pair, CLAIM, {'ready': False})
        except Exception:
            pass  # Advisory only; never accept a job from a negative report.
        return 0

    try:
        response = _post(pair, CLAIM, dict(ready=True, scope=scope))
    except Exception:
        print('remote_archive_claim_unconfirmed', file=sys.stderr)
        return 1
    if type(response) is not dict or response.keys() != {'job'}:
        print('remote_archive_invalid_claim', file=sys.stderr)
        return 1
    job = response['job']
    if job is None:
        return 0
    if type(job) is not dict or not agent.valid_uuid(job.get('id')) or job.get('scope') != scope:
        print('remote_archive_invalid_claim', file=sys.stderr)
        return 1  # Never acknowledge an unbound job or echo a foreign scope.

    def revalidate():
        if _read_consent(fingerprint) != grant or _config() != config:
            raise ValueError('Archive settings changed')

    try:
        if read_pairing()[1] != fingerprint:
            raise ValueError('Pairing changed')
        try:
            revalidate()
            outcome = _execute(job, config)
            # A download can take hours. Withhold even metadata if a local
            # edit outside the lock invalidated the grant during the read.
            revalidate()
        except (Exception, KeyboardInterrupt):
            outcome = dict(result='failed')
        if read_pairing()[1] != fingerprint:
            raise ValueError('Pairing changed')
        ack = _post(pair, RESULT, dict(id=job['id'], scope=scope, **outcome))
        if type(ack) is not dict or ack.keys() != {'ok'} or ack['ok'] is not True:
            raise ValueError('Invalid acknowledgment')
    except (Exception, KeyboardInterrupt):
        # No receipt retry or re-execution; unresolved claims belong to the server.
        print('remote_archive_result_unconfirmed', file=sys.stderr)
        return 1
    return 0


class _Parser(argparse.ArgumentParser):
    def error(self, message):
        # argparse normally echoes arbitrary invalid arguments to stderr.
        self.exit(2, 'remote_archive_invalid_arguments\n')


def main(argv=None):
    parser = _Parser(description=__doc__, allow_abbrev=False)
    op = parser.add_mutually_exclusive_group()
    op.add_argument('--authorize', action='store_true')
    op.add_argument('--revoke', action='store_true')
    parser.add_argument('--maintenance-lock-fd', type=int, help='already-held management lock descriptor only')
    args = parser.parse_args(argv)
    management = args.authorize or args.revoke
    if args.maintenance_lock_fd is not None and (not management or args.maintenance_lock_fd < 3):
        parser.error('Invalid management descriptor')
    if sys.platform != 'linux' or not hasattr(os, 'geteuid') or os.geteuid() != 0:
        print('remote_archive_requires_linux_root', file=sys.stderr)
        return 1
    os.umask(0o077)
    try:
        with maintenance_lock(args.maintenance_lock_fd):
            if args.authorize:
                authorize()
            elif args.revoke:
                revoke()
            else:
                return _worker_once()
    except LockBusy:
        if not management:
            return 0
        print('remote_archive_maintenance_busy', file=sys.stderr)
        return 1
    except (Exception, KeyboardInterrupt):
        print('remote_archive_local_operation_failed', file=sys.stderr)
        return 1
    return 0


if __name__ == '__main__':
    sys.exit(main())
