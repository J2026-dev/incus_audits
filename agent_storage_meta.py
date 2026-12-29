"""Native root one-shot for the Docker sampler's aggregate log metadata.

Reads the standard local Incus Unix socket (two bounded GETs) and uses the
native sampler's metadata-only measurement. No log contents, per-instance
records, or raw inventory identities are written or printed.
"""
import http.client
import json
import os
import secrets
import signal
import socket
import sys
import time

import agent_storage as storage

RUN_SECONDS = 5
MAX_RESPONSE_BYTES = 1024 * 1024
DEFAULT_SOCKET = '/var/lib/incus/unix.socket'
INVENTORY_PATH = '/1.0/instances?all-projects=true&recursion=1'


class RunDeadline(BaseException):
    """Escape even the measurement's recoverable per-file OSError handling."""


def timed_out(_signum, _frame):
    raise RunDeadline


def get(path, sock, deadline):
    remaining = deadline - time.monotonic()
    if remaining <= 0:
        raise RunDeadline
    timeout = min(remaining, storage.CALL_TIMEOUT)
    conn = http.client.HTTPConnection('localhost', timeout=timeout)
    try:
        conn.sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        conn.sock.settimeout(timeout)
        conn.sock.connect(sock)
        conn.request('GET', path)
        response = conn.getresponse()
        if response.status != 200:
            raise ValueError('Incus request failed')
        raw = response.read(MAX_RESPONSE_BYTES + 1)
        if len(raw) > MAX_RESPONSE_BYTES:
            raise ValueError('Incus response too large')
        return json.loads(raw, object_pairs_hook=storage.unique_json_object)['metadata']
    finally:
        conn.close()


def snapshot(sock, deadline):
    if sock not in storage.STANDARD_SOCKETS:
        raise ValueError('nonstandard Incus socket')
    info = get('/1.0', sock, deadline)
    member = storage.log_member(info)
    entries = get(INVENTORY_PATH, sock, deadline)
    identity = storage.log_inventory(entries, member, info)
    if identity is None:
        raise ValueError('ambiguous container inventory')
    signature, local = identity
    count = len(local)
    measured_at = int(time.time())
    if count:
        used, measured, complete, fs_total, fs_used = storage.measure_logs(
            storage.log_names(local), min(deadline, time.monotonic() + storage.BUDGET_SECONDS))
        status = storage.coverage(measured, count, complete)
    else:
        used, measured, status, fs_total, fs_used = 0, 0, 'ok', None, None
    result = dict(version=storage.LOG_META_VERSION, measured_at=measured_at,
                  inventory_signature=signature, container_count=count,
                  logs_bytes=used, logs_measured=measured, logs_status=status,
                  logs_fs_total=fs_total, logs_fs_used=fs_used)
    if storage.validate_log_metadata(result, signature, count, int(time.time())) is None:
        raise ValueError('invalid measured metadata')
    return result


def write_snapshot(result, directory):
    """Publish through a pinned pre-existing root-only directory, never truncate the live file."""
    data = json.dumps(result, separators=(',', ':'), sort_keys=True).encode('ascii') + b'\n'
    if (len(data) > storage.LOG_META_MAX_BYTES or storage.validate_log_metadata(
            result, result['inventory_signature'], result['container_count'], int(time.time())) is None):
        raise ValueError('invalid metadata snapshot')
    parent = storage.open_meta_dir(directory)
    temporary = '.logs-' + secrets.token_hex(16) + '.tmp'
    created = False
    try:
        fd = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW,
                     0o600, dir_fd=parent)
        created = True
        with os.fdopen(fd, 'wb') as output:
            os.fchmod(output.fileno(), 0o600)
            output.write(data)
            output.flush()
            os.fsync(output.fileno())
        os.replace(temporary, storage.LOG_META_FILE, src_dir_fd=parent, dst_dir_fd=parent)
        created = False
        os.fsync(parent)
    finally:
        try:
            if created:
                try:
                    os.unlink(temporary, dir_fd=parent)
                except FileNotFoundError:
                    pass
        finally:
            os.close(parent)


def main():
    if len(sys.argv) != 1 or not hasattr(os, 'geteuid') or os.geteuid() != 0:
        return 1
    os.umask(0o077)
    # Socket timeouts are per operation, not a total deadline (e.g. a slow
    # trickle of HTTP bytes). One-shot SIGALRM bounds the entire invocation.
    signal.signal(signal.SIGALRM, timed_out)
    signal.setitimer(signal.ITIMER_REAL, RUN_SECONDS)
    try:
        deadline = time.monotonic() + RUN_SECONDS
        result = snapshot(os.getenv('IA_INCUS_SOCKET', DEFAULT_SOCKET), deadline)
        if time.monotonic() >= deadline:
            raise RunDeadline
        write_snapshot(result, storage.HOST_LOG_META_DIR)
        return 0
    except (RunDeadline, OSError, ValueError, TypeError, KeyError, AttributeError,
            NotImplementedError, RecursionError, http.client.HTTPException):
        # Keep any previously published snapshot untouched on failure; its
        # original timestamp and current identity still control acceptance.
        return 1
    finally:
        signal.setitimer(signal.ITIMER_REAL, 0)


if __name__ == '__main__':
    sys.exit(main())
