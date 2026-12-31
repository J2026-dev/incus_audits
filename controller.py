"""JSON API controller. Terminate public TLS in a reverse proxy."""
import argparse
from collections import deque
from http.cookies import SimpleCookie, CookieError
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import ipaddress
import json
import logging
import os
from pathlib import Path
import re
import secrets
import sys
import tempfile
import threading
import time
from urllib.parse import urlsplit

from audit import ai_response, remote_backup, remote_restore, remote_archive, backup_schedules, backup_batch, risk_audit
from audit import data_cleanup, data_inventory, data_retention, downsample
from audit import store as s
from audit.services import (Services, configure_telegram_digest, configure_telegram_notifications,
                            report_telegram_capacity, take_telegram_preferences)
from audit.geoip import GeoDB
from audit.presets import public_presets
from audit import VERSION, administrators, operations, auth, control, inspection, integrations, storage, abuse, host_history, pool_history, maintenance, instance_meta, health


# The shipped Compose deployment exposes only Caddy; its private web network is
# the default trust boundary. It is NOT proxy authentication: any host or
# container able to reach the backend from one of these ranges can forge XFP.
# Narrow this to the actual, stable Caddy bridge address(es) in CONFIG_FILE,
# e.g. {"TRUSTED_PROXY_CIDRS": "172.20.0.4/32"}. Comma-separated IPs/CIDRs;
# an empty string disables forwarding trust. Never publish API port 9786.
DEFAULT_PROXY_CIDRS = '127.0.0.0/8,::1/128,10.0.0.0/8,172.16.0.0/12,192.168.0.0/16,fc00::/7'
AGENT_ROUTES = frozenset(('/api/v1/enroll', '/api/v1/report', '/api/v1/control/result', '/api/v1/inspection/result',
                          '/api/v1/backup/claim', '/api/v1/backup/result', '/api/v1/backup/timeline',
                          '/api/v1/backup/archive/claim', '/api/v1/backup/archive/result',
                          '/api/v1/backup/progress', '/api/v1/restore/claim', '/api/v1/restore/result', '/api/v1/restore/reconcile'))

# Every browser POST other than login/logout has an explicit policy. None
# means read-only monitoring. The Agent bearer protocol is separate.
WEB_PERMISSIONS = {
    'administrators': 'superuser', 'integrations': 'superuser', 'telegram/schedule': 'superuser',
    'telegram/notifications': 'superuser',
    'pair': 'nodes', 'rebind': 'nodes', 'pair/cancel': 'nodes', 'node': 'nodes',
    'maintenance': 'nodes', 'instance-meta': 'nodes', 'node/order': 'nodes',
    'ack': 'alerts', 'settings': 'settings', 'control': 'control', 'abuse/policy': 'control',
    'inspection': 'audit', 'inspection/status': 'audit', 'audit/evidence': 'audit', 'audit/status': 'audit',
    'audit/history': 'audit', 'audit/report': 'audit', 'audit': 'audit',
    'backup': 'backup', 'backup/request': 'backup', 'backup/history': 'backup',
    'backup/archives': 'backup', 'backup/archive/request': 'backup', 'backup/archive/preview': 'backup',
    'restore/request': 'backup', 'restore/options': 'backup', 'restore/history': 'backup',
    'backup/schedules': 'backup', 'backup/schedule': 'backup', 'backup/schedules/batch': 'backup',
    'system/health': 'superuser', 'storage': 'data', 'purge': 'data',
    'data/inventory': 'data', 'data/preview': 'data', 'data/clean': 'data',
    'data/retention': 'data', 'data/policy': 'data',
    'data/downsample': 'data', 'data/downsample/preview': 'data', 'data/downsample/save': 'data',
    'abuse/coverage': None, 'host-history': None, 'pool-history': None, 'network': None,
}


# The browser submits the revision it displayed at confirmation time. Compare
# it under the same database write lock as the actual node mutation.
NODE_WRITES = {
    'node': 'id', 'rebind': 'id', 'abuse/policy': 'id', 'control': 'id',
    'backup/request': 'id', 'restore/request': 'id', 'backup/schedule': 'node',
    'backup/schedules/batch': 'node', 'backup/archive/request': 'node',
    'inspection': 'id', 'maintenance': 'node', 'instance-meta': 'node',
}
NODE_CONFIGURATION = frozenset(('node', 'abuse/policy', 'maintenance', 'instance-meta'))
JOB_ROUTES = frozenset(('control', 'inspection', 'backup/request', 'restore/request', 'backup/archive/request'))


class StaleNode(Exception):
    pass


def operation_action(route, data):
    if route == 'backup/schedules/batch':
        return 'backup/schedule'
    if route == 'telegram/notifications':
        return 'integrations'
    if route == 'node':
        return 'node/rename' if 'name' in data else 'node/interval' if 'interval' in data else 'node/revoke'
    if route == 'control' and data.get('action') in ('ban', 'unban'):
        return 'control/' + data['action']
    if route == 'administrators' and data.get('action') in ('create', 'update', 'delete'):
        return 'administrators/' + data['action']
    return route


def init_admins(path, config, password):
    s.init(path)
    with s.connect(path, True) as db:
        administrators.bootstrap(db, config, password)


def reset_admin_password(path, username, replacement):
    # The root exec in Compose has no DAC override. It uses the existing DB
    # credentials and does not need to read config.json (owned by the API user).
    encoded = administrators.password_hash(replacement)
    with s.connect(path, True) as db:
        administrators.reset(db, username, encoded)
        name = administrators.username(username)
        s.log(db, '主机 root 重置管理员密码 · ' + name)
        operations.record(db, s.now(), 'root', 'root/passwd', target=name)


def authority(value, scheme):
    """Parse only an HTTP authority, not a URL, userinfo or path."""
    if not value or not re.fullmatch(r'(?:[a-zA-Z0-9.-]+|\[[a-fA-F0-9:.]+\])(?::[0-9]+)?', value):
        raise s.Denied
    try:
        parsed = urlsplit('//' + value)
        if parsed.port == 0 or not parsed.hostname:
            raise ValueError
        return parsed.hostname, parsed.port or (443 if scheme == 'https' else 80)
    except ValueError:
        raise s.Denied from None


def unique_fields(pairs):
    value = dict(pairs)
    s.require(len(value) == len(pairs))
    return value


class Controller(ThreadingHTTPServer):
    def __init__(self, path, password, port, env=None, demo=False, bind='127.0.0.1'):
        self.started = time.monotonic()
        env = env or {}
        self.trusted_proxies = tuple(ipaddress.ip_network(cidr.strip()) for cidr in
                                     (env or {}).get('TRUSTED_PROXY_CIDRS', DEFAULT_PROXY_CIDRS).split(',')
                                     if cidr.strip())
        self.proxy_token = (env or {}).get('IA_PROXY_TOKEN')
        if self.proxy_token is not None and (not isinstance(self.proxy_token, str) or not re.fullmatch(r'[0-9a-f]{64}', self.proxy_token)):
            raise ValueError('Invalid internal proxy credential')
        self.path = path
        self.demo = demo
        self.lock = threading.Lock()
        self.login_lock = threading.Lock()
        self.failures = deque(maxlen=20)
        self.sessions = {}
        init_admins(path, env, password)
        self.geo = GeoDB((env or {}).get('GEOIP_DIR'))
        self.services = Services(path, {} if demo else env, geo=self.geo)
        super().__init__((bind, port), Handler)

    def login(self, username, password):
        # Serialize costly password verification without holding the session lock
        # or accumulating a queue of unauthenticated PBKDF2 work.
        if not self.login_lock.acquire(blocking=False):
            raise s.Denied
        try:
            ts = s.now()
            if len(self.failures) == 20 and self.failures[0] > ts - 60:
                raise s.Denied
            try:
                name = administrators.username(username)
            except ValueError:
                name = None
            with s.connect(self.path) as db:
                row = administrators.account(db, name) if name else None
            try:
                valid = auth.verify(row['password_hash'] if row else administrators.DUMMY_HASH, password)
            except UnicodeError:
                valid = False
            if not row or not valid:
                self.failures.append(ts)
                raise s.Denied
            self.failures.clear()
            with self.lock:
                ts = s.now()
                self.sessions = {k: entry for k, entry in self.sessions.items() if entry[0] > ts}
                own = [k for k, entry in self.sessions.items() if entry[1] == row['id']]
                if len(own) >= 16:
                    del self.sessions[own[0]]
                if len(self.sessions) >= 512:
                    del self.sessions[next(iter(self.sessions))]
                sid = secrets.token_urlsafe(32)
                self.sessions[sid] = (ts + 43200, row['id'], row['revision'])
                return sid
        finally:
            self.login_lock.release()


class Handler(BaseHTTPRequestHandler):
    def single_header(self, name, default=None):
        values = self.headers.get_all(name, [])
        if len(values) > 1:
            raise s.Denied
        return values[0] if values else default

    def transport(self):
        peer = ipaddress.ip_address(self.client_address[0])
        if getattr(peer, 'ipv4_mapped', None):
            peer = peer.ipv4_mapped
        proto = self.single_header('X-Forwarded-Proto')
        if proto is not None:
            if proto not in ('http', 'https') or not any(peer in net for net in self.server.trusted_proxies):
                raise s.Denied
        host = self.single_header('Host', '')
        if proto == 'https':
            if self.server.proxy_token is not None:
                supplied = self.single_header('X-IA-Proxy-Token', '')
                if not re.fullmatch(r'[0-9a-f]{64}', supplied) or not secrets.compare_digest(supplied, self.server.proxy_token):
                    raise s.Denied
            authority(host, 'https')
            return 'https'
        # A loopback peer alone is insufficient (local proxies and DNS rebinding).
        # The dev proxy does not forward Origin/forwarding headers and uses a
        # loopback Host. Do not derive the peer from X-Forwarded-For.
        if peer.is_loopback and authority(host, 'http')[0] in ('localhost', '127.0.0.1', '::1'):
            try:
                # Forwarded addresses can only veto this HTTP exemption; they
                # can never turn a non-loopback socket into a loopback one.
                if all(ipaddress.ip_address(value.strip()).is_loopback
                       for header in self.headers.get_all('X-Forwarded-For', []) for value in header.split(',')):
                    return 'http'
            except ValueError:
                pass
        raise s.Denied

    def same_origin(self):
        site = self.single_header('Sec-Fetch-Site')
        if site not in (None, 'same-origin') and not (self.command == 'GET' and site == 'none'):
            raise s.Denied
        origin = self.single_header('Origin')
        if origin is not None:
            # No CORS support: an explicit browser origin must match the Host
            # retained by the TLS proxy, including the effective port.
            prefix = self.scheme + '://'
            if (not origin.startswith(prefix) or
                    authority(origin[len(prefix):], self.scheme) != authority(self.single_header('Host'), self.scheme)):
                raise s.Denied

    def body_size(self, limit):
        lengths = self.headers.get_all('Content-Length', [])
        s.require(not self.headers.get_all('Transfer-Encoding') and len(lengths) <= 1)
        if not lengths:
            return 0
        length = lengths[0]
        # No signed, comma-joined, duplicated or arbitrarily long lengths.
        s.require(re.fullmatch(r'[0-9]{1,10}', length) is not None)
        size = int(length)
        s.require(size <= limit)
        return size

    def setup(self):
        super().setup()
        self.connection.settimeout(30)

    def log_message(self, *args):
        pass

    def send(self, data, status=200, cookie=None):
        body = json.dumps(data, ensure_ascii=False).encode()
        self.send_response(status)
        self.send_header('Content-Type', 'application/json; charset=utf-8')
        self.send_header('Content-Length', str(len(body)))
        self.send_header('Cache-Control', 'no-store')
        self.send_header('Connection', 'close')
        self.send_header('X-Content-Type-Options', 'nosniff')
        self.send_header('Referrer-Policy', 'no-referrer')
        self.send_header('Content-Security-Policy', "default-src 'none'; frame-ancestors 'none'")
        if cookie is not None:
            secure = '; Secure' if self.scheme == 'https' else ''
            self.send_header('Set-Cookie', f'ia={cookie}; HttpOnly; SameSite=Strict; Path=/; Max-Age={43200 if cookie else 0}{secure}')
        self.end_headers()
        self.wfile.write(body)

    def session_id(self):
        c = SimpleCookie(self.single_header('Cookie', ''))
        sid = c['ia'].value if 'ia' in c else ''
        with self.server.lock:
            entry = self.server.sessions.get(sid)
        if not entry or entry[0] <= s.now():
            raise s.Denied
        return sid, entry

    def session(self, db, needed=None):
        _, (_, ident, revision) = self.session_id()
        row = administrators.current(db, ident, revision)
        if not row:
            raise s.Denied
        administrators.authorize(row, needed)
        return row

    def audit_owner(self):
        _, (_, ident, revision) = self.session_id()
        return ident, revision

    def begin_operation(self, actor, route, data):
        self.operation = {'actor': actor['username'], 'action': operation_action(route, data)}

    def operation_node(self, db, raw_id):
        if type(raw_id) is int and 1 <= raw_id <= 2**53:
            row = db.execute('SELECT id,name,management_revision FROM nodes WHERE id=?', (raw_id,)).fetchone()
            if row:
                self.operation.update(node=row['id'], node_name=row['name'])
                return row
        return None

    def write_operation(self, db, **extra):
        operations.record(db, s.now(), **(self.operation | extra))

    def finish_external_operation(self, outcome):
        if self.operation is not None:
            try:
                with s.connect(self.server.path, True) as db:
                    self.write_operation(db, outcome=outcome)
            except Exception as exc:
                # Do not report a second failure for an external side effect
                # that may already have taken place. Never log request data.
                logging.warning('Operation record unavailable: %s', type(exc).__name__)
            finally:
                self.operation = None

    def dispatch(self):
        app = self.server
        path = self.path
        if self.command == 'GET':
            self.scheme = self.transport()
            s.require(self.body_size(0) == 0)
            if path == '/healthz':
                with s.connect(app.path) as db:
                    db.execute('SELECT 1').fetchone()
                return self.send({'ok': True})
            if path == '/api/v1/integrations':
                self.same_origin()
                with s.connect(app.path) as db:
                    self.session(db, 'superuser')
                return self.send(integrations.public(app.services.env))
            if path == '/api/v1/administrators':
                self.same_origin()
                with s.connect(app.path) as db:
                    self.session(db, 'superuser')
                    result = administrators.listing(db)
                return self.send(result)
            if path == '/api/v1/operations':
                self.same_origin()
                with s.connect(app.path) as db:
                    self.session(db, 'superuser')
                    result = operations.listing(db, s.now())
                return self.send(result)
            if path == '/api/v1/dashboard':
                self.same_origin()
                with s.connect(app.path) as db:
                    account = administrators.public(self.session(db), effective=True)
                    state = s.dashboard(db)
                telegram = take_telegram_preferences(state['settings'])
                if account['superuser']:
                    state['telegram_notifications'] = telegram
                if 'audit' not in account['permissions']:
                    state['reports'] = []
                if 'nodes' not in account['permissions']:
                    state['pending'] = []
                return self.send(dict(state, services=app.services.enabled, version=VERSION, demo=app.demo,
                                      audit_presets=public_presets(), audit_background=True,
                                      audit_history='audit' in account['permissions'], administrator=account))
            return self.send({}, 404)
        limits = {'/api/v1/report': 8 * 1024 * 1024, '/api/v1/integrations': 32768, '/api/v1/node/order': 65536,
                  '/api/v1/inspection/result': inspection.MAX_RESULT_BYTES,
                  '/api/v1/backup/archive/result': remote_archive.MAX_RESULT_BYTES,
                  '/api/v1/backup/schedules/batch': 16384,
                  '/api/v1/control/result': inspection.MAX_RESULT_BYTES + 4096}
        size = self.body_size(limits.get(path, 8192))
        s.require(size > 0 and len(self.headers.get_all('Content-Type', [])) == 1 and
                  self.headers.get_content_type() == 'application/json')
        # Consume small, well-framed bodies before denial so clients get a
        # reliable JSON 401 rather than a TCP reset on close with unread bytes.
        # Never decode them before credential checks; for large bodies perform
        # cheap header/session checks before reading at all.
        raw = self.rfile.read(size) if size <= 8192 else None
        self.scheme = self.transport()
        if path in AGENT_ROUTES:
            bearer = self.single_header('Authorization', '')
            if not re.fullmatch(r'Bearer [!-~]{1,512}', bearer) or ',' in bearer:
                raise s.Denied
        else:
            if self.single_header('X-Audit') != '1':
                raise s.Denied
            self.same_origin()
            if path != '/api/v1/login':
                if raw is None:
                    with s.connect(app.path) as db:
                        self.session(db, WEB_PERMISSIONS.get(path.removeprefix('/api/v1/')))
                else:
                    self.session_id()
        if raw is None:
            raw = self.rfile.read(size)
        s.require(len(raw) == size)
        data = json.loads(raw, object_pairs_hook=unique_fields)
        s.require(isinstance(data, dict))
        result = {}
        if path in AGENT_ROUTES:
            with s.connect(app.path, True) as db:
                if path == '/api/v1/enroll':
                    result['token'] = s.enroll(db, bearer[7:])
                elif path == '/api/v1/report':
                    report = report_telegram_capacity if not app.demo and app.services.enabled['tg'] else s.report
                    result = report(db, bearer[7:], data, response=True, deliver_inspection=not app.demo, deliver_abuse=not app.demo)
                elif path == '/api/v1/control/result':
                    result = control.result(db, bearer[7:], data, allow_auto=not app.demo)
                    operations.preserve_result(db, s.now(), 'control', data['id'])
                elif app.demo:
                    raise s.Denied
                elif path == '/api/v1/backup/archive/claim':
                    result = remote_archive.claim(db, bearer[7:], data)
                elif path == '/api/v1/backup/archive/result':
                    result = remote_archive.result(db, bearer[7:], data)
                    operations.preserve_result(db, s.now(), 'backup/archive/request', data['id'])
                elif path == '/api/v1/backup/claim':
                    result = remote_backup.claim(db, bearer[7:], data)
                elif path == '/api/v1/backup/result':
                    result = remote_backup.result(db, bearer[7:], data)
                    operations.preserve_result(db, s.now(), 'backup/request', data['id'])
                elif path == '/api/v1/backup/timeline':
                    result = remote_backup.record_timeline(db, bearer[7:], data)
                elif path == '/api/v1/backup/progress':
                    result = remote_backup.record_progress(db, bearer[7:], data)
                elif path == '/api/v1/restore/claim':
                    result = remote_restore.claim(db, bearer[7:], data)
                elif path == '/api/v1/restore/result':
                    result = remote_restore.result(db, bearer[7:], data)
                    operations.preserve_result(db, s.now(), 'restore/request', data['id'])
                elif path == '/api/v1/restore/reconcile':
                    result = remote_restore.reconcile(db, bearer[7:], data)
                else:
                    result = inspection.result(db, bearer[7:], data)
                    operations.preserve_result(db, s.now(), 'inspection', data['id'])
            return self.send(result)
        if path == '/api/v1/login':
            return self.send({}, cookie=app.login(data.get('username'), data.get('password')))
        if path == '/api/v1/logout':
            sid, _ = self.session_id()
            with app.lock:
                app.sessions.pop(sid, None)
            return self.send({}, cookie='')
        route = path.removeprefix('/api/v1/')
        if path != '/api/v1/' + route or route not in WEB_PERMISSIONS:
            return self.send({}, 404)
        permission = WEB_PERMISSIONS[route]
        # Check the live account after reading the request. For local writes,
        # re-check in the write transaction to serialize against role changes.
        with s.connect(app.path) as db:
            actor = self.session(db, permission)
            if route in ('integrations', 'audit', 'backup', 'administrators'):
                self.begin_operation(actor, route, data)
                if route == 'audit':
                    self.operation_node(db, data.get('id'))
        if path == '/api/v1/administrators':
            prepared = administrators.prepare_change(data)
            with s.connect(app.path, True) as db:
                actor = self.session(db, permission)
                action, name = administrators.change(db, prepared)
                s.log(db, f"{action} · {name} · 操作账号 {actor['username']}")
                result = administrators.listing(db)
                self.write_operation(db, target=name)
            self.operation = None
            return self.send(result)
        if path == '/api/v1/integrations':
            s.require(not app.demo, '演示模式不保存凭据，也不会连接外部服务')
            verifying = data.get('service') == 'dav' and data.get('action') == 'verify'
            if verifying:
                self.operation['target'] = 'WebDAV 写入与回读'
            result = app.services.configure(data)
            failed = verifying and (not result['verified'] or result['cleanup'] != 'removed')
            self.finish_external_operation('failed' if failed else 'applied')
            return self.send(result)
        if route in ('audit/status', 'audit/history', 'audit/report'):
            # Session + audit permission were checked above. Bind receipts to the
            # account and its revision, independent of any relay request header.
            jobs = app.services.audit_jobs
            read = {'audit/status': jobs.status, 'audit/history': jobs.history, 'audit/report': jobs.report}[route]
            return self.send(read(self.audit_owner(), data))
        if path in ('/api/v1/inspection/status', '/api/v1/audit/evidence'):
            with s.connect(app.path) as db:
                result = (inspection.status(db, data) if path == '/api/v1/inspection/status'
                          else inspection.report_evidence(db, data))
            return self.send(result)
        if path == '/api/v1/storage':
            with s.connect(app.path) as db:
                result = storage.preview(db, data)
            return self.send(result)
        if route in ('data/downsample', 'data/downsample/preview'):
            with s.connect(app.path) as db:
                self.session(db, permission)
                result = downsample.listing(db, data) if route == 'data/downsample' else downsample.preview(db, data)
            return self.send(result)
        if route in ('data/inventory', 'data/preview', 'data/retention'):
            with s.connect(app.path) as db:
                self.session(db, 'superuser' if route == 'data/preview' and data.get('mode') == 'logs' else permission)
                result = (data_inventory.inventory(db, data) if route == 'data/inventory' else
                          data_retention.listing(db, data) if route == 'data/retention' else
                          data_cleanup.preview(db, data))
            return self.send(result)
        if route == 'backup/archive/preview':
            from audit import archive_retention
            s.require(data.keys() == {'node', 'node_revision', 'keep_days', 'keep_last'})
            node = s.number(data['node'], 1, 2**53 - 1)
            with s.connect(app.path) as db:
                self.session(db, permission)
                current = db.execute('SELECT management_revision FROM nodes WHERE id=?', (node,)).fetchone()
                if not current or not current[0] or current[0] != data['node_revision']:
                    raise StaleNode
                result = archive_retention.from_controller(db, node, data['keep_days'], data['keep_last'])
            return self.send(result)
        if path in ('/api/v1/backup/history', '/api/v1/backup/archives'):
            with s.connect(app.path) as db:
                self.session(db, permission)
                result = (remote_archive if route == 'backup/archives' else remote_backup).listing(db, data)
            return self.send(result)
        if path in ('/api/v1/restore/history', '/api/v1/restore/options', '/api/v1/backup/schedules'):
            with s.connect(app.path) as db:
                self.session(db, permission)
                if path == '/api/v1/restore/history':
                    result = remote_restore.listing(db, data)
                elif path == '/api/v1/restore/options':
                    result = remote_restore.options(db, data)
                else:
                    result = backup_schedules.listing(db, data)
            return self.send(result)
        if path == '/api/v1/system/health':
            s.require(not data)
            with s.connect(app.path) as db:
                self.session(db, permission)
                result = health.snapshot(db, services=app.services, geo=app.geo,
                                         uptime_seconds=max(0, int(time.monotonic() - app.started)))
            return self.send(result)
        if path == '/api/v1/abuse/coverage':
            with s.connect(app.path) as db:
                result = abuse.coverage_diagnostics(db, data)
            return self.send(result)
        if path == '/api/v1/host-history':
            with s.connect(app.path) as db:
                result = host_history.history(db, data)
            return self.send(result)
        if path == '/api/v1/pool-history':
            with s.connect(app.path) as db:
                result = pool_history.history(db, data)
            return self.send(result)
        if path == '/api/v1/network':
            with s.connect(app.path) as db:
                history = s.network(db, data)
            addresses = {ip for groups in (history['peers'] or {}, history['current'])
                         for group in groups.values() for ip in group}
            addresses.update(history.get('instance_ips', []))
            return self.send(dict(history, **app.geo.lookup(addresses)))
        if path == '/api/v1/audit':
            s.require(not app.demo, '演示模式不执行 AI 审计')
            background = data.pop('background', False)
            s.require(type(background) is bool, '后台执行选项无效')
            if background:
                owner = self.audit_owner()
                receipt = app.services.analyze(data, background=(owner, self.operation.copy()))
                self.operation = None  # Worker owns the outcome even if the browser disconnects.
                return self.send(receipt, 202)
            result = app.services.analyze(data)
            self.operation['target'] = s.text(data['target'], 257)
            self.finish_external_operation('failed' if result['ai_status'] == 'failed' else 'applied')
        elif path == '/api/v1/backup':
            result['name'] = app.services.backup()
            self.finish_external_operation('applied')
        else:
            with s.connect(app.path, True) as db:
                self.begin_operation(self.session(db, permission), route, data)
                if route == 'data/clean' and data.get('mode') == 'logs':
                    self.session(db, 'superuser')
                if route in ('data/policy', 'data/downsample/save'):
                    s.require(not app.demo, '演示模式不保存数据策略')
                    global_policy = data.get('action') == 'global' if route == 'data/policy' else data.get('node') == 0
                    if global_policy:
                        self.session(db, 'superuser')
                    else:
                        node = self.operation_node(db, data.get('node'))
                        revision = data.pop('node_revision', None)
                        if not node or not node['management_revision'] or revision != node['management_revision']:
                            raise StaleNode
                if route == 'backup/schedule' and 'orphan_revision' in data:
                    # No node revision exists after revocation. This branch may
                    # only remove a disabled plan, never authorize a node write.
                    if not backup_schedules.matches_orphan_delete(db, data):
                        raise StaleNode
                    self.operation['node'] = data['node']
                    data.pop('orphan_revision')
                elif route in NODE_WRITES:
                    node = self.operation_node(db, data.get(NODE_WRITES[route]))
                    revision = data.pop('node_revision', None)
                    if not node or not node['management_revision'] or revision != node['management_revision']:
                        raise StaleNode
                    if route == 'inspection' and 'event' in data:
                        risk_audit.validate(db, data | {'node_revision': revision})
                        data.pop('event')
                elif route == 'purge':
                    self.operation_node(db, data.get('node'))
                elif route == 'data/clean':
                    self.operation_node(db, data.get('node'))
                if path == '/api/v1/pair':
                    result['code'] = s.issue(db, data['name'])
                elif path == '/api/v1/rebind':
                    result['code'] = s.rebind(db, data)
                elif path == '/api/v1/pair/cancel':
                    name = s.text(data['name'], 48)
                    s.require(db.execute('DELETE FROM pairing WHERE name=? AND expires=?',
                                         (name, s.number(data['expires']))).rowcount, '配对码已变更或已使用')
                    s.log(db, '取消配对码 · ' + name)
                elif path == '/api/v1/node':
                    s.update_node(db, data)
                elif route == 'node/order':
                    s.require(set(data) == {'order', 'revision'})
                    current = s.node_order_snapshot(db)
                    if data['revision'] != s.node_order_revision(current):
                        raise StaleNode
                    s.set_node_order(db, current, data['order'])
                elif path == '/api/v1/ack':
                    s.acknowledge(db, data['id'])
                elif path == '/api/v1/settings':
                    s.configure(db, data)
                elif route == 'telegram/schedule':
                    s.require(not app.demo, '演示模式不发送定时通知')
                    result = configure_telegram_digest(db, data)
                elif route == 'telegram/notifications':
                    s.require(not app.demo, '演示模式不发送 Telegram 通知')
                    result = configure_telegram_notifications(db, data)
                elif path == '/api/v1/inspection':
                    s.require(not app.demo, '演示模式不执行进程取证')
                    result = inspection.enqueue(db, data)
                elif path == '/api/v1/control':
                    result = control.enqueue(db, data)
                elif path == '/api/v1/backup/archive/request':
                    s.require(not app.demo, '演示模式不执行归档查询')
                    result = remote_archive.enqueue(db, data, actor=self.operation['actor'])
                elif path == '/api/v1/backup/request':
                    s.require(not app.demo, '演示模式不执行业务备份')
                    result = remote_backup.enqueue(db, data)
                elif path == '/api/v1/restore/request':
                    s.require(not app.demo, '演示模式不执行容器恢复')
                    result = remote_restore.enqueue(db, data)
                elif path == '/api/v1/backup/schedules/batch':
                    s.require(not app.demo, '演示模式不保存备份计划')
                    result = backup_batch.configure(db, data | {'node_revision': revision}, actor=self.operation['actor'])
                elif path == '/api/v1/backup/schedule':
                    s.require(not app.demo, '演示模式不保存备份计划')
                    if data.get('action') == 'delete' and 'node_name' in self.operation:
                        # A reused numeric ID is not the original host's name.
                        bound = db.execute('SELECT 1 FROM backup_schedules b JOIN nodes n '
                                           'ON n.id=b.node AND n.hash=b.node_hash WHERE b.id=? AND n.id=?',
                                           (control.identity(data.get('id')), node['id'])).fetchone()
                        if not bound:
                            self.operation.pop('node_name')
                    result = backup_schedules.configure(db, data, actor=self.operation['actor'])
                elif path == '/api/v1/maintenance':
                    s.require(not app.demo, '演示模式不修改维护暂停')
                    result = maintenance.configure(db, data)
                elif path == '/api/v1/instance-meta':
                    s.require(not app.demo, '演示模式不修改标签或备注')
                    result = instance_meta.configure(db, data)
                elif path == '/api/v1/abuse/policy':
                    s.require(not app.demo, '演示模式不启用自动封禁')
                    result = abuse.configure(db, data)
                elif path == '/api/v1/purge':
                    result = storage.purge(db, data)
                elif route == 'data/clean':
                    s.require(not app.demo, '演示模式不清理历史')
                    result = data_cleanup.clean(db, data)
                elif route in ('data/policy', 'data/downsample/save'):
                    result = (data_retention if route == 'data/policy' else downsample).configure(db, data)
                    if not global_policy:
                        s.rotate_node_revision(db, node['id'])
                else:
                    return self.send({}, 404)
                if route in NODE_CONFIGURATION:
                    s.rotate_node_revision(db, node['id'])
                job = result.get('id') if route in JOB_ROUTES else None
                target = (data.get('target') if route in JOB_ROUTES | {'instance-meta', 'maintenance', 'backup/schedule'}
                          else data.get('name') if route in ('node', 'pair', 'pair/cancel') else None)
                if route == 'backup/schedule' and data['action'] == 'delete':
                    target = data['confirm']  # Matched the stored plan in configure().
                elif route == 'restore/request':
                    target = result['target']
                elif route == 'backup/archive/request':
                    target = db.execute('SELECT target FROM remote_archive_jobs WHERE id=?', (job,)).fetchone()[0]
                elif route == 'telegram/notifications':
                    target = 'Telegram 通知'
                # A batch records one applied operation per target inside the same transaction.
                if route != 'backup/schedules/batch':
                    self.write_operation(db, job=job, target=target, outcome='queued' if job else 'applied')
            self.operation = None
        self.send(result)

    def handle_api(self):
        self.close_connection = True
        self.operation = None
        try:
            self.dispatch()
        except StaleNode:
            self.finish_external_operation('rejected')
            self.send({'error': '节点配置或绑定已变更，请刷新页面后重新确认操作'}, 409)
        except administrators.Forbidden:
            self.send({'error': '当前管理员没有执行此操作的权限'}, 403)
        except s.Denied:
            self.send({'error': '认证失败或登录过期，请稍后重试'}, 401)
        except ai_response.Failure as exc:
            self.finish_external_operation('failed')
            self.send({'error': str(exc), 'ai_error': exc.details, 'ai_trace': exc.trace},
                      504 if exc.details['code'] == 'timeout' else 502)
        except (KeyError, TypeError, ValueError, CookieError, IndexError, RecursionError) as exc:
            self.finish_external_operation('rejected')
            msg = str(exc) if type(exc) is ValueError and str(exc)[:1] and not str(exc).isascii() else '请求参数或服务响应无效'
            self.send({'error': msg}, 400)
        except (ConnectionResetError, BrokenPipeError):
            pass
        except Exception as exc:
            self.finish_external_operation('failed')
            logging.warning('Request failed: %s', type(exc).__name__)
            self.send({'error': '请求失败，请检查外部服务、配置或存储状态'}, 502)

    do_GET = do_POST = handle_api


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--bind', default='127.0.0.1')
    parser.add_argument('--port', type=int, default=9786)
    parser.add_argument('--demo', action='store_true')
    parser.add_argument('--reset-admin-password', metavar='USERNAME')
    args = parser.parse_args()
    os.umask(0o077)
    if args.reset_admin_password is not None and (args.demo or getattr(os, 'geteuid', lambda: -1)() != 0):
        parser.error('Password reset requires root on the controller host')
    if args.demo:
        temp = tempfile.TemporaryDirectory()
        database = Path(temp.name) / 'preview.sqlite3'
        args.bind = '127.0.0.1'
        password = 'demo'
    else:
        database = None
        if not os.getenv('PGDATABASE'):
            parser.error('PostgreSQL configuration is required')
        if args.reset_admin_password is not None:
            try:
                replacement = sys.stdin.buffer.readline(4098).decode('utf8').removesuffix('\n')
                reset_admin_password(database, args.reset_admin_password, replacement)
            except ValueError as exc:
                parser.exit(1, f'密码重置失败：{exc}\n')
            print('管理员密码已重置，该账号的旧会话已失效。')
            return
        config = dict(os.environ)
        if config.get('CONFIG_FILE'):
            config.update(json.loads(Path(config['CONFIG_FILE']).read_text(encoding='utf8')))
        password = config.get('ADMIN_PASSWORD', '')
        if len(password) < 16:
            password = ''
    with Controller(database, password, args.port, {} if args.demo else config, args.demo, args.bind) as app:
        if args.demo:
            from audit.demo import seed
            seed(database)
        app.geo.start()
        app.services.start()
        print('Incus Audits API · http://' + args.bind + ':' + str(app.server_port), flush=True)
        app.serve_forever()


if __name__ == '__main__':
    main()
