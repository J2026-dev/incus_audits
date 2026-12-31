#!/usr/bin/env python3
"""Opt-in native acceptance test; no setup, downloads, or deployment.

On an authorized, standalone Linux Incus host, from the repository root:
    sudo python3 -B tools/remote_backup_e2e.py --confirm RUN-REAL-INCUS-E2E

Requires direct_backup, one dir pool, a small preloaded Alpine/Debian/Ubuntu
container image, OpenSSL, and at least 5 GiB free for both temp files and the
pool. Run in a maintenance window with no other writers touching the test
instances. Only two randomly named instances in the default project are used.
Set IA_INCUS_SOCKET to select a specific local Unix socket (no fallback if set);
otherwise the runner probes /run/incus/unix.socket then /var/lib/incus/unix.socket.
If interrupted by SIGKILL or if cleanup fails, inspect the host for scratch
instances with the user.iaudit-e2e ownership key before removing anything.

A trusted Python wrapper can call main(argv, report_hook=hook). The synchronous
hook receives (fixture_root: Path, controller_url: str, pair_path: Path,
name: str, expected_uuid: str). It must POST one fresh report for only that
container to the loopback Controller and return after the report is accepted.
It is called once while stopped and once while running. pair_path is a private
JSON file containing the test token; do not print it or use it externally.
Read os.environ['IA_INCUS_SOCKET'] inside the hook for the resolved socket to
mount, rather than using agent.SOCKET (which is captured at import time).

An optional running_job_hook(root, admin, request) context manager can enqueue
the positive running case instead of the manual POST. It yields the pending
job around the same one-shot Worker invocation; all fixture checks still apply.
A trusted archive_hook may temporarily install a read-only handler on the same
TLS server after the received artifact is checked and before the scratch import.
"""
import argparse
import base64
from contextlib import contextmanager, ExitStack, nullcontext
from dataclasses import asdict
import hashlib
import http.client
from http.cookies import SimpleCookie
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import re
import secrets
import shutil
import signal
import ssl
import subprocess
import sys
import tempfile
import threading
import time
from unittest.mock import patch

PROJECT = 'default'
OWNER_KEY = 'user.iaudit-e2e'
MARKER = '/tmp/iaudit-e2e-marker'
INSTANCE_API = '/1.0/instances'
SOCKET_ENV = 'IA_INCUS_SOCKET'
DEFAULT_SOCKETS = ('/run/incus/unix.socket', '/var/lib/incus/unix.socket')
GIB = 1024 ** 3
HEADROOM = 5 * GIB
CONFIRM = 'RUN-REAL-INCUS-E2E'
OBJECT = re.compile(r'/test/(ia-backup-[0-9a-f]{64}\.tar\.gz)')


class Failure(Exception):
    """Only fixed, non-sensitive diagnostic codes may be used here."""


def require(condition, code):
    if not condition:
        raise Failure(code)


def private_json(path, value):
    with path.open('x', encoding='utf-8') as stream:
        json.dump(value, stream)


def secret_command(argv, *, cwd, env, timeout, code):
    try:
        child = subprocess.run(argv, cwd=cwd, env=env, stdin=subprocess.DEVNULL,
                               stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                               timeout=timeout, check=True)
    except (OSError, subprocess.SubprocessError):
        raise Failure(code) from None
    return child.stdout


def resolve_fixture_socket(config):
    """Return the probe-validated, canonical socket for all fixture operations."""
    from agent_backup import BackupError, probe_local_incus

    explicit = os.getenv(SOCKET_ENV)
    candidates = (explicit,) if explicit is not None else DEFAULT_SOCKETS
    failure = 'incus_socket_unavailable'
    for candidate in candidates:
        try:
            return probe_local_incus(config, candidate)
        except BackupError as exc:
            # Preserve the first daemon/client error, not a later missing socket.
            if failure == 'incus_socket_unavailable':
                failure = str(exc)
    raise Failure(failure)


class Fixture:
    def __init__(self, root, incus):
        self.root, self.binary = root, incus
        self.name = 'iaudit-backup-qa-' + secrets.token_hex(12)
        self.copy = self.name + '-restore'
        self.owner = secrets.token_hex(20)
        self.armed = {}
        conf = root / 'incus-cli'
        conf.mkdir()
        self.env = dict(PATH='/usr/sbin:/usr/bin:/sbin:/bin', HOME=str(root),
                        INCUS_CONF=str(conf), LC_ALL='C')

    def incus(self, *args, timeout=120):
        return secret_command([self.binary, '--force-local', *args],
                              cwd=self.root, env=self.env, timeout=timeout,
                              code='incus_' + args[0] + '_failed')

    def instance_command(self, *args, timeout=120):
        return self.incus(*args, '--project', PROJECT, timeout=timeout)

    def query(self, path):
        return json.loads(self.incus('query', 'local:' + path, timeout=20))

    def instance(self, name, suffix=''):
        return self.query(f'{INSTANCE_API}/{name}{suffix}?project={PROJECT}')

    def absent(self, name):
        rows = self.query(f'{INSTANCE_API}?project={PROJECT}')
        return f'{INSTANCE_API}/{name}' not in {row.split('?', 1)[0] for row in rows}

    def arm(self, name):
        require(name in (self.name, self.copy) and self.absent(name), 'scratch_name_collision')
        self.armed[name] = None  # Also cover partially completed init/import.

    def owned(self, name):
        row = self.instance(name)
        cfg = row['config']
        known_uuid = self.armed[name]
        require(row['name'] == name and row['project'] == PROJECT and
                cfg.get(OWNER_KEY) == self.owner and
                (known_uuid is None or cfg.get('volatile.uuid') == known_uuid),
                'scratch_ownership_unconfirmed')
        return row

    def isolated(self, name, pool):
        row = self.owned(name)
        cfg = row['expanded_config']
        disks = list(row['expanded_devices'].values())
        require(row['type'] == 'container' and row['profiles'] in ([], None) and
                cfg.get('security.privileged') == 'false' and
                cfg.get('boot.autostart') == 'false' and not cfg.get('raw.lxc') and
                len(disks) == 1 and disks[0].get('type') == 'disk' and
                disks[0].get('path') == '/' and disks[0].get('pool') == pool and
                not disks[0].get('source'), 'scratch_not_isolated')
        return row

    def pid(self):
        pid = self.instance(self.name, '/state')['pid']
        require(type(pid) is int and pid > 1, 'invalid_running_pid')
        return pid

    def cleanup(self, name):
        if name not in self.armed or self.absent(name):
            return
        row = self.owned(name)
        if row['status'] == 'Running':
            self.instance_command('stop', 'local:' + name, '--timeout', '30', timeout=45)
        require(self.owned(name)['status'] == 'Stopped', 'scratch_not_stopped')
        self.instance_command('delete', 'local:' + name)
        require(self.absent(name), 'scratch_delete_unconfirmed')

    def storage_and_image(self):
        pools = self.query('/1.0/storage-pools?recursion=1')
        require(len(pools) == 1 and pools[0]['driver'] == 'dir', 'one_dir_pool_required')
        pool = pools[0]['name']
        require(re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9_.-]{0,127}', pool), 'unsupported_pool_name')
        space = self.query(f'/1.0/storage-pools/{pool}/resources')['space']
        require(space['total'] - space['used'] >= HEADROOM, 'insufficient_pool_space')
        info = self.query('/1.0')['environment']
        images = self.query('/1.0/images?recursion=1')
        candidates = [row for row in images if row.get('type') == 'container' and
                      type(row.get('size')) is int and 0 < row['size'] <= 400 * 1024**2 and
                      row.get('architecture') in info['architectures'] and
                      str(row.get('properties', {}).get('os', '')).lower() in ('alpine', 'debian', 'ubuntu') and
                      re.fullmatch(r'[0-9a-f]{64}', row.get('fingerprint', ''))]
        require(candidates, 'no_suitable_preloaded_image')
        return pool, min(candidates, key=lambda row: (row['size'], row['fingerprint']))['fingerprint']


@contextmanager
def serving(server):
    with server:
        thread = threading.Thread(target=server.serve_forever, kwargs={'poll_interval': 0.1}, daemon=True)
        thread.start()
        try:
            yield server
        finally:
            server.shutdown()
            thread.join()


def dav_authorization(password):
    return 'Basic ' + base64.b64encode(('acceptance:' + password).encode()).decode()


def dav_receiver(fixture, openssl, archive, password):
    root = fixture.root
    cert, key, ca_dir = root / 'cert.pem', root / 'key.pem', root / 'empty-ca-dir'
    ca_dir.mkdir()
    cert_command = [
        openssl, 'req', '-config', '/dev/null', '-x509', '-newkey', 'rsa:2048', '-nodes',
        '-days', '1', '-subj', '/CN=127.0.0.1', '-addext', 'subjectAltName=IP:127.0.0.1',
        '-keyout', str(key), '-out', str(cert),
    ]
    secret_command(cert_command, cwd=root, env=fixture.env, timeout=30, code='loopback_certificate_failed')
    tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    tls.minimum_version = ssl.TLSVersion.TLSv1_2
    tls.load_cert_chain(cert, key)
    expected_auth = dav_authorization(password)
    capture = {}

    class Receiver(BaseHTTPRequestHandler):
        def log_message(self, *_):
            pass

        def do_PUT(self):
            status = 400
            try:
                match = OBJECT.fullmatch(self.path)
                length = int(self.headers.get('Content-Length', '0'))
                require(match and 2 < length <= GIB and not self.headers.get_all('Transfer-Encoding') and
                        self.headers.get_all('Content-Length') == [str(length)] and
                        self.headers.get_all('If-None-Match') == ['*'] and
                        self.headers.get_all('Content-Type') == ['application/gzip'] and
                        secrets.compare_digest(self.headers.get('Authorization', ''), expected_auth),
                        'invalid_test_put')
                digest = hashlib.sha256()
                remaining = length
                with archive.open('xb') as stream:
                    while remaining:
                        chunk = self.rfile.read(min(128 * 1024, remaining))
                        require(chunk, 'short_test_put')
                        stream.write(chunk)
                        digest.update(chunk)
                        remaining -= len(chunk)
                capture.update(object_name=match[1], size_bytes=length, sha256=digest.hexdigest())
                status = 201
            except FileExistsError:
                status = 412
            except (Failure, OSError, ValueError, TypeError):
                pass
            self.send_response(status)
            self.send_header('Content-Length', '0')
            self.end_headers()

    class TLSServer(ThreadingHTTPServer):
        def process_request_thread(self, request, address):
            # Handshake in the request thread, with a bounded socket timeout.
            request.settimeout(15)
            try:
                with tls.wrap_socket(request, server_side=True) as wrapped:
                    super().process_request_thread(wrapped, address)
            except OSError:
                self.shutdown_request(request)

    return TLSServer(('127.0.0.1', 0), Receiver), capture, cert, ca_dir


class Admin:
    def __init__(self, port):
        self.port = port
        self.url = f'http://127.0.0.1:{port}'
        self.cookie = ''

    def request(self, route, data=None, *, expect=200, authenticated=True):
        conn = http.client.HTTPConnection('127.0.0.1', self.port, timeout=20)
        try:
            headers = {'X-Audit': '1', 'Origin': self.url, 'Content-Type': 'application/json'}
            if authenticated and self.cookie:
                headers['Cookie'] = self.cookie
            conn.request('GET' if data is None else 'POST', '/api/v1/' + route,
                         None if data is None else json.dumps(data).encode(), headers)
            response = conn.getresponse()
            require(response.status == expect, f'controller_http_{response.status}_expected_{expect}')
            if route == 'login':
                cookie = SimpleCookie(response.getheader('Set-Cookie', ''))
                require('ia' in cookie and cookie['ia'].value, 'missing_admin_session')
                self.cookie = 'ia=' + cookie['ia'].value
            body = response.read(2 * 1024**2 + 1)
            require(len(body) <= 2 * 1024**2, 'controller_response_too_large')
            return json.loads(body)
        finally:
            conn.close()

    def observed(self, name, uuid):
        nodes = self.request('dashboard')['nodes']
        require(len(nodes) == 1 and len(nodes[0]['instances']) == 1, 'expected_single_fixture_report')
        node = nodes[0]
        row = node['instances'][0]
        require((row['project'], row['name'], row.get('uuid')) == (PROJECT, name, uuid),
                'fixture_report_identity_mismatch')
        return node, row


def report(fixture, controller_url, token, name, expected_uuid):
    """Default reporter: send only the test guest's current Incus identity/state."""
    import agent

    item = fixture.owned(name)
    require(agent.instance_uuid(item) == expected_uuid, 'fixture_report_identity_mismatch')
    agent.post(controller_url, '/api/v1/report', token,
               dict(version='native-e2e', arch='native', sampled=int(time.time()),
                    instances=[dict(project=PROJECT, name=name, uuid=expected_uuid,
                                    status=item['status'], ban=False, ban_capable=False)]))


def run(fixture, openssl, *, report_hook=None, running_job_hook=None, archive_hook=None):
    import agent
    import remote_backup_worker as worker
    from agent_backup import BackupConfig, WebDAVConfig
    from controller import Controller

    root = fixture.root
    archive = root / 'received.tar.gz'
    staging = root / 'stage'
    staging.mkdir()
    dav_password = secrets.token_urlsafe(24)
    admin_password = secrets.token_urlsafe(24)
    with ExitStack() as stack:
        server, capture, cert, ca_dir = dav_receiver(fixture, openssl, archive, dav_password)
        stack.enter_context(serving(server))
        cfg = BackupConfig(
            staging_dir=str(staging), incus_binary=fixture.binary, enabled=True,
            webdav=WebDAVConfig(f'https://127.0.0.1:{server.server_port}/test/', 'acceptance', dav_password),
            max_bytes=GIB, reserve_bytes=2 * GIB, stop_seconds=30, snapshot_seconds=120,
            export_seconds=180, start_seconds=60, upload_seconds=180, max_snapshots=2)
        pinned_socket = resolve_fixture_socket(cfg)
        fixture.env['INCUS_SOCKET'] = pinned_socket  # All CLI operations, including cleanup.
        stack.enter_context(patch.dict(os.environ, {SOCKET_ENV: pinned_socket}))  # Also visible to hooks.
        pool, image = fixture.storage_and_image()
        require(fixture.absent(fixture.name) and fixture.absent(fixture.copy), 'scratch_name_collision')

        controller = stack.enter_context(serving(Controller(
            root / 'controller.sqlite3', admin_password, 0, bind='127.0.0.1',
            env={'TRUSTED_PROXY_CIDRS': ''})))  # No production integration settings or background services.
        admin = Admin(controller.server_port)
        admin.request('login', {'username': 'incus', 'password': admin_password})
        code = admin.request('pair', {'name': 'native-backup-acceptance'})['code']
        token = agent.post(admin.url, '/api/v1/enroll', code, {})['token']
        pair_path = root / 'agent.json'
        private_json(pair_path, dict(url=admin.url, token=token, allow_control=False, allow_auto_ban=False))
        cfg_path = root / 'container-backup.json'
        private_json(cfg_path, asdict(cfg))
        stack.enter_context(patch.multiple(worker, PAIR=pair_path, CONFIG=cfg_path,
                                           AUTH=root / 'remote-backup.json',
                                           LOCK=root / 'backup-maintenance.lock'))
        if archive_hook is not None:
            # The backup Worker's restore fuse is resolved relative to CONF at runtime.
            stack.enter_context(patch.object(worker, 'CONF', root))
        with worker.maintenance_lock():
            worker.authorize(installer=True)  # Only writes the ephemeral local consent file.

        def worker_once(*, socket_path=pinned_socket):
            # Trust only the fixture certificate for this invocation. No trust-store edits.
            with patch.dict(os.environ, {SOCKET_ENV: socket_path,
                                         'SSL_CERT_FILE': str(cert), 'SSL_CERT_DIR': str(ca_dir)}):
                require(worker.main([]) == 0, 'worker_exit_failed')

        print('preflight passed; creating isolated scratch guest', flush=True)
        fixture.arm(fixture.name)
        fixture.instance_command('init', 'local:' + image, 'local:' + fixture.name,
                                 '--no-profiles', '--storage', pool, '-c', f'{OWNER_KEY}={fixture.owner}',
                                 '-c', 'security.privileged=false', '-c', 'boot.autostart=false',
                                 '-c', 'limits.cpu=1', '-c', 'limits.memory=384MiB')
        row = fixture.isolated(fixture.name, pool)
        uuid = agent.instance_uuid(row)
        require(uuid and row['status'] == 'Stopped', 'invalid_initial_scratch_state')
        fixture.armed[fixture.name] = uuid

        def publish(status):
            if report_hook is None:
                report(fixture, admin.url, token, fixture.name, uuid)
            else:
                try:
                    report_hook(root, admin.url, pair_path, fixture.name, uuid)
                except Exception:
                    raise Failure('external_report_hook_failed') from None
            node, row = admin.observed(fixture.name, uuid)
            require(row['status'] == status, 'unexpected_reported_status')
            return node

        node = publish('Stopped')
        worker_once()  # An authenticated idle claim advertises readiness.
        ready, _ = admin.observed(fixture.name, uuid)
        require(ready['remote_backup_ready'] is True, 'worker_did_not_advertise_readiness')
        target = f'{PROJECT}/{fixture.name}'
        request = dict(id=node['id'], target=target, confirm=target, uuid=uuid, allow_stop=False,
                       node_revision=node['revision'])
        admin.request('backup/request', request, expect=401, authenticated=False)
        pending = admin.request('backup/request', request)
        require(pending['status'] == 'pending', 'stopped_job_not_pending')

        # A missing socket must withdraw advertised readiness without consuming the job.
        worker_once(socket_path=str(root / 'missing-incus.socket'))
        not_ready, row = admin.observed(fixture.name, uuid)
        require(not_ready['remote_backup_ready'] is False and row['remote_backup'] == pending,
                'missing_socket_preclaim_gate_failed')
        print('missing Incus socket withdrew readiness without claiming', flush=True)

        # Start locally but leave the Controller with the previous Stopped sample.
        # A genuine claim then reaches the engine's live stopped-only check.
        fixture.instance_command('start', 'local:' + fixture.name, timeout=60)
        require(fixture.owned(fixture.name)['status'] == 'Running', 'scratch_start_unconfirmed')
        pid = fixture.pid()
        before = fixture.instance(fixture.name, '/snapshots')
        require(not before, 'unexpected_initial_snapshot')
        worker_once()
        node, row = admin.observed(fixture.name, uuid)
        failed = row['remote_backup']
        require(row['status'] == 'Stopped' and failed['id'] == pending['id'] and
                failed['status'] == 'failed' and failed['error'] == 'backup_failed' and
                failed['artifact'] is None and not node['remote_backup_busy'] and
                fixture.owned(fixture.name)['status'] == 'Running' and fixture.pid() == pid and
                fixture.instance(fixture.name, '/snapshots') == before and not archive.exists() and not capture,
                'stale_stopped_gate_failed')
        print('stale stopped-only job refused without guest or artifact changes', flush=True)

        marker = secrets.token_hex(20)
        fixture.incus('exec', 'local:' + fixture.name, '--project', PROJECT, '--', 'sh', '-c',
                      'printf %s "$1" > "$2"', 'sh', marker, MARKER, timeout=30)
        # Controller deduplicates samples in the same wall-clock second.
        delay = node['sampled'] + 1 - time.time()
        require(delay < 2, 'report_clock_ahead')
        if delay >= 0:
            time.sleep(delay + 0.05)
        publish('Running')
        worker_once()
        admin.request('backup/request', request, expect=400)
        running = dict(request, allow_stop=True)
        job = (nullcontext(admin.request('backup/request', running)) if running_job_hook is None
               else running_job_hook(root, admin, running))
        with job as pending:
            require(pending['status'] == 'pending', 'running_job_not_pending')
            worker_once()
        node, row = admin.observed(fixture.name, uuid)
        done = row['remote_backup']
        require(done['id'] == pending['id'] and done['status'] == 'succeeded' and
                done['error'] is None and not node['remote_backup_busy'], 'running_job_did_not_succeed')
        require(capture and done['artifact'] == capture and archive.stat().st_size == capture['size_bytes'],
                'received_artifact_mismatch')
        require(fixture.owned(fixture.name)['status'] == 'Running' and fixture.pid() != pid,
                'scratch_restart_unconfirmed')
        snapshots = snapshot_names(fixture, fixture.name)
        require(len(snapshots) == 1 and re.fullmatch(r'ia-backup-[0-9a-f]{32}', next(iter(snapshots))),
                'expected_one_backup_snapshot')
        print('running job stopped, backed up, restarted and verified via HTTPS PUT', flush=True)

        if archive_hook is not None:
            # A long export may have aged out the previous report. Re-observe
            # the owned guest rather than overriding node or Worker freshness.
            fresh = publish('Running')
            require(fresh['id'] == running['id'] and fresh['revision'] == running['node_revision'],
                    'archive_node_changed')
            with patch.dict(os.environ, {'SSL_CERT_FILE': str(cert), 'SSL_CERT_DIR': str(ca_dir)}):
                archive_hook(archive, server, cfg, admin, running, done)

        fixture.arm(fixture.copy)
        fixture.instance_command('import', str(archive), fixture.copy, '--storage', pool, '--copy', timeout=180)
        restored = fixture.isolated(fixture.copy, pool)
        restored_uuid = agent.instance_uuid(restored)
        require(restored_uuid and restored_uuid != uuid and restored['status'] == 'Stopped',
                'restore_identity_or_status_mismatch')
        fixture.armed[fixture.copy] = restored_uuid
        require(snapshot_names(fixture, fixture.copy) == snapshots, 'restored_snapshots_mismatch')
        marker_file = root / 'restored-marker'
        fixture.instance_command('file', 'pull', f'local:{fixture.copy}{MARKER}', str(marker_file), timeout=30)
        require(marker_file.read_bytes() == marker.encode(), 'restored_marker_mismatch')
        print('stopped copy verified: new UUID, snapshot and marker', flush=True)


def snapshot_names(fixture, name):
    prefix = f'{INSTANCE_API}/{name}/snapshots/'
    paths = [row.split('?', 1)[0] for row in fixture.instance(name, '/snapshots')]
    require(all(path.startswith(prefix) for path in paths), 'unexpected_snapshot_path')
    return {path[len(prefix):] for path in paths}


def main(argv=None, *, report_hook=None, running_job_hook=None, archive_hook=None):
    parser = argparse.ArgumentParser(description=__doc__.split('\n\n', 1)[0], allow_abbrev=False)
    parser.add_argument('--confirm', metavar=CONFIRM, help='explicitly authorize real local Incus mutations')
    args = parser.parse_args(argv)
    if args.confirm != CONFIRM:
        parser.error(f'requires --confirm {CONFIRM}')
    if sys.platform != 'linux' or os.geteuid() != 0:
        parser.error('requires Linux root on the authorized Incus host')

    # Do not load repository modules (or create Python bytecode) before opt-in.
    old_bytecode, sys.dont_write_bytecode = sys.dont_write_bytecode, True
    repo = str(Path(__file__).resolve().parents[1])
    sys.path.insert(0, repo)
    old_umask = os.umask(0o077)

    def interrupted(_signum, _frame):
        raise KeyboardInterrupt

    old_term = signal.signal(signal.SIGTERM, interrupted)
    failed = False
    try:
        search = '/usr/sbin:/usr/bin:/sbin:/bin:/usr/local/bin'
        incus, openssl = (shutil.which(exe, path=search) for exe in ('incus', 'openssl'))
        require(incus and openssl, 'incus_and_openssl_required')
        with tempfile.TemporaryDirectory(prefix='iaudit-e2e-') as temp:
            root = Path(temp).resolve(strict=True)
            require(shutil.disk_usage(root).free >= HEADROOM, 'insufficient_temp_space')
            fixture = Fixture(root, incus)
            try:
                run(fixture, openssl, report_hook=report_hook, running_job_hook=running_job_hook,
                    archive_hook=archive_hook)
            finally:
                for role, name in (('restored', fixture.copy), ('source', fixture.name)):
                    try:
                        fixture.cleanup(name)
                    except (Exception, KeyboardInterrupt):
                        failed = True
                        print(f'WARNING: {role} scratch cleanup not confirmed; inspect the local Incus host',
                              file=sys.stderr, flush=True)
    except (Exception, KeyboardInterrupt) as exc:
        failed = True
        # Never emit raw OS/HTTP/Incus errors or arbitrary callback messages.
        code = str(exc) if type(exc) is Failure else type(exc).__name__
        print(f'FAIL: {code}', file=sys.stderr, flush=True)
    finally:
        signal.signal(signal.SIGTERM, old_term)
        os.umask(old_umask)
        sys.path.remove(repo)
        sys.dont_write_bytecode = old_bytecode
    if not failed:
        reporter = 'native report' if report_hook is None else 'external report hook'
        print(f'PASS: remote backup acceptance ({reporter}); scratch instances cleaned', flush=True)
    return int(failed)


if __name__ == '__main__':
    sys.exit(main())
