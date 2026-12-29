"""JSON API controller. Terminate public TLS in a reverse proxy."""
import argparse
from collections import deque
from http.cookies import SimpleCookie, CookieError
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import logging
import os
from pathlib import Path
import secrets
import tempfile
import threading

from audit import store as s
from audit.services import Services
from audit.geoip import GeoDB
from audit import VERSION, auth, control, inspection, integrations, storage, abuse


class Controller(ThreadingHTTPServer):
    def __init__(self, path, password, port, env=None, demo=False, bind='127.0.0.1'):
        self.password = (env or {}).get('ADMIN_PASSWORD_HASH') or auth.encode(password)
        if not auth.valid(self.password):
            raise ValueError('Invalid administrator password hash')
        self.path = path
        self.demo = demo
        self.lock = threading.Lock()
        self.failures = deque(maxlen=20)
        self.sessions = {}
        s.init(path)
        self.geo = GeoDB((env or {}).get('GEOIP_DIR'))
        self.services = Services(path, {} if demo else env, geo=self.geo)
        super().__init__((bind, port), Handler)

    def login(self, password):
        ts = s.now()
        with self.lock:
            if len(self.failures) == 20 and self.failures[0] > ts - 60:
                raise s.Denied
            if not auth.verify(self.password, password):
                self.failures.append(ts)
                raise s.Denied
            self.failures.clear()
            self.sessions = {k: t for k, t in self.sessions.items() if t > ts}
            if len(self.sessions) >= 32:
                del self.sessions[next(iter(self.sessions))]
            sid = secrets.token_urlsafe(32)
            self.sessions[sid] = ts + 43200
            return sid


class Handler(BaseHTTPRequestHandler):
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
        self.send_header('X-Content-Type-Options', 'nosniff')
        self.send_header('Referrer-Policy', 'no-referrer')
        self.send_header('Content-Security-Policy', "default-src 'none'; frame-ancestors 'none'")
        if cookie is not None:
            secure = '; Secure' if self.headers.get('X-Forwarded-Proto') == 'https' else ''
            self.send_header('Set-Cookie', f'ia={cookie}; HttpOnly; SameSite=Strict; Path=/; Max-Age={43200 if cookie else 0}{secure}')
        self.end_headers()
        self.wfile.write(body)

    def session(self):
        c = SimpleCookie(self.headers.get('Cookie', ''))
        sid = c['ia'].value if 'ia' in c else ''
        with self.server.lock:
            if self.server.sessions.get(sid, 0) <= s.now():
                raise s.Denied
        return sid

    def dispatch(self):
        app = self.server
        path = self.path
        if self.command == 'GET':
            if path == '/healthz':
                with s.connect(app.path) as db:
                    db.execute('SELECT 1').fetchone()
                return self.send({'ok': True})
            if path == '/api/v1/integrations':
                self.session()
                return self.send(integrations.public(app.services.env))
            if path == '/api/v1/dashboard':
                self.session()
                with s.connect(app.path) as db:
                    state = s.dashboard(db)
                return self.send(dict(state, services=app.services.enabled, version=VERSION, demo=app.demo))
            return self.send({}, 404)
        size = int(self.headers.get('Content-Length', 0))
        limits = {'/api/v1/report': 8 * 1024 * 1024, '/api/v1/integrations': 32768,
                  '/api/v1/inspection/result': inspection.MAX_RESULT_BYTES,
                  '/api/v1/control/result': inspection.MAX_RESULT_BYTES + 4096}
        limit = limits.get(path, 8192)
        s.require(0 < size <= limit and self.headers.get_content_type() == 'application/json')
        if path in ('/api/v1/inspection', '/api/v1/inspection/status', '/api/v1/inspection/result',
                    '/api/v1/audit/evidence', '/api/v1/abuse/policy', '/api/v1/control/result'):
            def unique_fields(pairs):
                value = dict(pairs)
                s.require(len(value) == len(pairs))
                return value
            data = json.loads(self.rfile.read(size), object_pairs_hook=unique_fields)
        else:
            data = json.loads(self.rfile.read(size))
        s.require(isinstance(data, dict))
        result = {}
        if path in ('/api/v1/enroll', '/api/v1/report', '/api/v1/control/result', '/api/v1/inspection/result'):
            auth = self.headers.get('Authorization', '')
            if not auth.startswith('Bearer '):
                raise s.Denied
            with s.connect(app.path, True) as db:
                if path == '/api/v1/enroll':
                    result['token'] = s.enroll(db, auth[7:])
                elif path == '/api/v1/report':
                    result = s.report(db, auth[7:], data, response=True, deliver_inspection=not app.demo, deliver_abuse=not app.demo)
                elif path == '/api/v1/control/result':
                    result = control.result(db, auth[7:], data, allow_auto=not app.demo)
                else:
                    if app.demo:
                        raise s.Denied
                    result = inspection.result(db, auth[7:], data)
            return self.send(result)
        if self.headers.get('X-Audit') != '1' or self.headers.get('Sec-Fetch-Site', 'same-origin') == 'cross-site':
            raise s.Denied
        if path == '/api/v1/login':
            return self.send({}, cookie=app.login(data['password']))
        sid = self.session()
        if path == '/api/v1/logout':
            with app.lock:
                app.sessions.pop(sid, None)
            return self.send({}, cookie='')
        if path == '/api/v1/integrations':
            s.require(not app.demo, '演示模式不保存凭据，也不会连接外部服务')
            return self.send(app.services.configure(data))
        if path in ('/api/v1/inspection/status', '/api/v1/audit/evidence'):
            with s.connect(app.path) as db:
                result = (inspection.status(db, data) if path == '/api/v1/inspection/status'
                          else inspection.report_evidence(db, data))
            return self.send(result)
        if path == '/api/v1/storage':
            with s.connect(app.path) as db:
                result = storage.preview(db, data)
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
            app.services.analyze(data)
        elif path == '/api/v1/backup':
            result['name'] = app.services.backup()
        else:
            with s.connect(app.path, True) as db:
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
                elif path == '/api/v1/ack':
                    s.acknowledge(db, data['id'])
                elif path == '/api/v1/settings':
                    s.configure(db, data)
                elif path == '/api/v1/inspection':
                    s.require(not app.demo, '演示模式不执行进程取证')
                    result = inspection.enqueue(db, data)
                elif path == '/api/v1/control':
                    result = control.enqueue(db, data)
                elif path == '/api/v1/abuse/policy':
                    s.require(not app.demo, '演示模式不启用自动封禁')
                    result = abuse.configure(db, data)
                elif path == '/api/v1/purge':
                    result = storage.purge(db, data)
                else:
                    return self.send({}, 404)
        self.send(result)

    def handle_api(self):
        try:
            self.dispatch()
        except s.Denied:
            self.send({'error': '认证失败或登录过期，请稍后重试'}, 401)
        except (KeyError, TypeError, ValueError, CookieError, IndexError) as exc:
            msg = str(exc) if type(exc) is ValueError and str(exc)[:1] and not str(exc).isascii() else '请求参数或服务响应无效'
            self.send({'error': msg}, 400)
        except (ConnectionResetError, BrokenPipeError):
            pass
        except Exception as exc:
            logging.warning('Request failed: %s', type(exc).__name__)
            self.send({'error': '请求失败，请检查外部服务、配置或存储状态'}, 502)

    do_GET = do_POST = handle_api


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--bind', default='127.0.0.1')
    parser.add_argument('--port', type=int, default=9786)
    parser.add_argument('--demo', action='store_true')
    args = parser.parse_args()
    os.umask(0o077)
    if args.demo:
        temp = tempfile.TemporaryDirectory()
        database = Path(temp.name) / 'preview.sqlite3'
        args.bind = '127.0.0.1'
        password = 'demo'
    else:
        database = None
        if not os.getenv('PGDATABASE'):
            parser.error('PostgreSQL configuration is required')
        config = dict(os.environ)
        if config.get('CONFIG_FILE'):
            config.update(json.loads(Path(config['CONFIG_FILE']).read_text(encoding='utf8')))
        password = config.get('ADMIN_PASSWORD', '')
        if not auth.valid(config.get('ADMIN_PASSWORD_HASH')) and len(password) < 16:
            parser.error('Set ADMIN_PASSWORD (16+ characters) before starting')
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
