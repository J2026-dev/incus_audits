#!/usr/bin/env python3
"""Opt-in archive readback after a real scheduled backup on disposable Linux Incus.

    sudo python3 -B tools/archive_backup_e2e.py --confirm RUN-REAL-INCUS-E2E

Same prerequisites and mutations as scheduled_backup_e2e.py. The independent
archive grant, controller, WebDAV credentials and TLS trust are fixture-only.
Only a matching list and one verified readback allow the native import to run.
"""
from http.server import BaseHTTPRequestHandler
import io
import os
import secrets
import stat
import sys
import threading
from unittest.mock import patch

if __package__:
    from . import scheduled_backup_e2e as scheduled
else:
    import scheduled_backup_e2e as scheduled

native = scheduled.native
require = native.require


def _multistatus(name, size):
    # No user-supplied paths or XML; the name is the exact validated PUT key.
    require(native.OBJECT.fullmatch('/test/' + name) and type(size) is int and 2 < size <= native.GIB,
            'archive_invalid_put_metadata')
    return f'''<?xml version="1.0" encoding="utf-8"?>
<D:multistatus xmlns:D="DAV:">
  <D:response><D:href>/test/</D:href><D:propstat><D:prop>
    <D:resourcetype><D:collection/></D:resourcetype>
    <D:quota-used-bytes>{size}</D:quota-used-bytes>
    <D:quota-available-bytes>{native.GIB}</D:quota-available-bytes>
  </D:prop><D:status>HTTP/1.1 200 OK</D:status></D:propstat></D:response>
  <D:response><D:href>/test/{name}</D:href><D:propstat><D:prop>
    <D:resourcetype/><D:getcontentlength>{size}</D:getcontentlength>
  </D:prop><D:status>HTTP/1.1 200 OK</D:status></D:propstat></D:response>
</D:multistatus>'''.encode('ascii')


class Readback:
    """One authorized method per Worker invocation; no reads during idle claims."""
    def __init__(self, archive, artifact, password):
        self.archive = archive
        self.size = artifact['size_bytes']
        self.xml = _multistatus(artifact['object_name'], self.size)
        self.path = '/test/' + artifact['object_name']
        self.auth = native.dav_authorization(password)
        self.lock = threading.Lock()
        self.allowed = None
        self.calls = []
        self.sent = 0

    def handler(self):
        reads = self

        class Reader(BaseHTTPRequestHandler):
            def log_message(self, *_):
                pass

            def do_PROPFIND(self):
                with reads.lock:
                    reads.calls.append(self.command)
                    allowed, reads.allowed = reads.allowed, None
                    try:
                        require(self.command == allowed, 'unexpected_archive_read')
                        reads.respond(self)
                    except (native.Failure, TypeError, ValueError):
                        self.send_error(400)
                    except OSError:
                        self.close_connection = True

            do_GET = do_PROPFIND

        return Reader  # No PUT, DELETE, redirects or general-purpose file server.

    def respond(self, request):
        headers = request.headers
        auth = headers.get_all('Authorization', [])
        require(len(auth) == 1 and secrets.compare_digest(auth[0], self.auth) and
                'Transfer-Encoding' not in headers and 'Range' not in headers and
                headers.get_all('Accept-Encoding') == ['identity'], 'archive_invalid_headers')
        if request.command == 'PROPFIND':
            from agent_archive import _PROPFIND

            require(request.path == '/test/' and headers.get_all('Depth') == ['1'] and
                    headers.get_all('Content-Length') == [str(len(_PROPFIND))] and
                    headers.get_content_type() == 'application/xml' and
                    request.rfile.read(len(_PROPFIND)) == _PROPFIND, 'archive_invalid_propfind')
            request.send_response(207)
            request.send_header('Content-Type', 'application/xml; charset=utf-8')
            request.send_header('Content-Length', str(len(self.xml)))
            request.end_headers()
            request.wfile.write(self.xml)
            return
        require(request.command == 'GET' and request.path == self.path and
                'Content-Length' not in headers and 'Depth' not in headers, 'archive_invalid_get')
        # The request never selects a filesystem path. Serve only the original PUT.
        with os.fdopen(os.open(self.archive, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), 'rb') as stream:
            info = os.fstat(stream.fileno())
            require(stat.S_ISREG(info.st_mode) and info.st_nlink == 1 and info.st_size == self.size and
                    info.st_uid == 0 and stat.S_IMODE(info.st_mode) == 0o600, 'archive_unsafe_file')
            request.send_response(200)
            request.send_header('Content-Type', 'application/gzip')
            request.send_header('Content-Length', str(self.size))
            request.end_headers()
            while self.sent < self.size:
                chunk = stream.read(min(128 * 1024, self.size - self.sent))
                if not chunk:
                    return
                request.wfile.write(chunk)
                self.sent += len(chunk)

    def consume(self, method, worker_once):
        with self.lock:
            self.allowed = method
        try:
            worker_once()
        finally:
            with self.lock:
                self.allowed = None
        with self.lock:
            expected = ['PROPFIND'] if method == 'PROPFIND' else ['PROPFIND', 'GET']
            require(self.calls == expected and self.sent == (0 if method == 'PROPFIND' else self.size),
                    'archive_read_count_or_length_mismatch')


def _snapshot(admin, request):
    nodes = admin.request('backup/archives', {'node': request['id']})['nodes']
    require(len(nodes) == 1 and nodes[0]['node'] == request['id'] and
            nodes[0]['node_revision'] == request['node_revision'] and nodes[0]['busy'] is False and
            nodes[0]['restore_busy'] is False, 'archive_node_state_mismatch')
    return nodes[0]


def _match(row, request, done):
    catalog = row['catalog']
    artifact = done['artifact']
    require(catalog and catalog['truncated'] is False and len(catalog['objects']) == 1 and
            catalog['quota_used'] == artifact['size_bytes'] and catalog['quota_available'] == native.GIB,
            'archive_catalog_mismatch')
    item = catalog['objects'][0]
    expected = dict(node=request['id'], target=request['target'], uuid=request['uuid'],
                    id=done['id'], status='succeeded', artifact=artifact)
    require(done['status'] == 'succeeded' and item['object_name'] == artifact['object_name'] and
            item['size_bytes'] == artifact['size_bytes'] and item['receipt'] == expected,
            'archive_receipt_mismatch')
    return item


def _exercise(admin, request, done, reads, worker_once):
    from audit.remote_archive import CONFIRM

    worker_once()  # Authenticated idle claim advertises this grant's scope.
    row = _snapshot(admin, request)
    require(row['latest'] is None and row['catalog'] is None, 'archive_not_empty')
    for action, method, result in (('list', 'PROPFIND', 'listed'), ('verify', 'GET', 'verified')):
        require(row['ready'] is True, 'archive_worker_not_ready')
        payload = dict(node=row['node'], node_revision=row['node_revision'], action=action, confirm=CONFIRM[action])
        if action == 'verify':
            payload['source_job'] = done['id']
        pending = admin.request('backup/archive/request', payload)
        require(pending['id'] and pending['status'] == 'pending', 'archive_not_pending')
        reads.consume(method, worker_once)
        row = _snapshot(admin, request)
        latest = row['latest']
        require(latest and latest['id'] == pending['id'] and latest['action'] == action and
                latest['source_job'] == payload.get('source_job') and latest['status'] == 'succeeded' and
                latest['result'] == result and type(latest['finished']) is int, 'archive_result_mismatch')
        item = _match(row, request, done)
        verification = None if action == 'list' else dict(observed=latest['finished'], result='verified')
        require(item['verification'] == verification, 'archive_verification_mismatch')
        if action == 'list':
            print('archive PROPFIND matched the scheduled receipt; no GET yet', flush=True)


class _Terminal(io.StringIO):
    def isatty(self):
        return True


def archive_check(archive, server, cfg, admin, request, done):
    import remote_archive_worker as worker
    import remote_backup_worker as backup

    root = archive.parent
    # read_pairing and maintenance_lock imported by the archive worker resolve
    # PAIR and LOCK in remote_backup_worker, already scoped by the native runner.
    require(root.name.startswith('iaudit-e2e-') and root.resolve(strict=True) == root and
            backup.CONF == root and backup.PAIR == root / 'agent.json' and
            backup.LOCK == root / 'backup-maintenance.lock' and backup.CONFIG == root / 'container-backup.json',
            'archive_fixture_paths_required')
    require(server.server_address == ('127.0.0.1', server.server_port) and
            cfg.webdav.url == f'https://127.0.0.1:{server.server_port}/test/' and
            cfg.webdav.username == 'acceptance' and admin.url == f'http://127.0.0.1:{admin.port}' and
            backup.read_pairing()[0]['url'] == admin.url and backup.load_config(backup.CONFIG) == cfg,
            'archive_fixture_endpoints_required')
    reads = Readback(archive, done['artifact'], cfg.webdav.password)
    with patch.multiple(worker, CONF=root, CONFIG=backup.CONFIG, AUTH=root / 'remote-archive.json',
                        PENDING=root / 'remote-restore-pending.json'):
        def worker_once():
            require(worker.main([]) == 0, 'archive_worker_failed')

        # Exercise real consent creation (including lock, pairing, config digest
        # and private file checks). Only terminal input/output are simulated.
        with patch.object(sys, 'stdin', _Terminal(worker.CONSENT + '\n')), patch.object(sys, 'stdout', _Terminal()):
            require(worker.main(['--authorize']) == 0, 'archive_consent_failed')
        try:
            with patch.object(server, 'RequestHandlerClass', reads.handler()):
                _exercise(admin, request, done, reads, worker_once)
        finally:
            require(worker.main(['--revoke']) == 0, 'archive_revoke_failed')
    print('archive verified: one authenticated HTTPS GET, streaming SHA-256 matched', flush=True)


def main(argv=None):
    return scheduled.main(argv, archive_hook=archive_check)


if __name__ == '__main__':
    raise SystemExit(main())
