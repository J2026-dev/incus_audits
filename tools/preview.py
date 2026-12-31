"""Local-only static dev server + same-origin API proxy. Never used in production."""
import argparse
import http.client
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
import subprocess
import sys
from threading import Lock
from urllib.parse import urlsplit

try:
    from tools import build_frontend
except ModuleNotFoundError:  # python tools/preview.py
    import build_frontend

ROOT = Path(__file__).resolve().parents[1]
FILES = {'/': ('index.html', 'text/html'), '/app.js': ('app.js', 'text/javascript'),
         '/index.html': ('index.html', 'text/html'),
         '/version.js': ('version.js', 'text/javascript'),
         '/api.js': ('api.js', 'text/javascript'),
         '/data.js': ('data.js', 'text/javascript'),
         '/backups.js': ('backups.js', 'text/javascript'),
         '/management.js': ('management.js', 'text/javascript'),
         '/preferences.js': ('preferences.js', 'text/javascript'),
         '/style.css': ('style.css', 'text/css')}
BUILD_LOCK = Lock()


def frontend(server):
    # Snapshot the full graph per request in dev. Retain immutable predecessors
    # so a tab opened before a local edit can still complete its module graph.
    with BUILD_LOCK:
        bundle = build_frontend.build(ROOT / 'frontend')
        if not hasattr(server, 'frontend_assets'):
            server.frontend_assets = {}
        server.frontend_assets.update(bundle.assets)
        return bundle, server.frontend_assets


class Handler(BaseHTTPRequestHandler):
    def route(self):
        path = urlsplit(self.path).path
        cache = 'no-store'
        if self.command in ('GET', 'HEAD') and (path in FILES or path.startswith('/assets/')):
            if path in FILES:
                name, mime = FILES[path]
                try:
                    body = frontend(self.server)[0].index if name == 'index.html' else (ROOT / 'frontend' / name).read_bytes()
                except (OSError, ValueError):
                    return self.send_error(503, 'Frontend build unavailable')
            else:
                name = path.removeprefix('/assets/')
                if not build_frontend.ASSET.fullmatch(name):
                    return self.send_error(404)
                # Serve an already-published immutable graph even if the local
                # developer is halfway through an edit that cannot yet build.
                with BUILD_LOCK:
                    body = getattr(self.server, 'frontend_assets', {}).get(name)
                if body is None:
                    try:
                        body = frontend(self.server)[1].get(name)
                    except (OSError, ValueError):
                        return self.send_error(503, 'Frontend build unavailable')
                if body is None:
                    return self.send_error(404)
                mime = 'text/javascript' if name.endswith('.js') else 'text/css'
                cache = build_frontend.IMMUTABLE
            self.send_response(200)
            self.send_header('Content-Type', mime + '; charset=utf-8')
        elif self.path.startswith('/api/v1/'):
            conn = http.client.HTTPConnection('127.0.0.1', self.server.api_port, timeout=150)
            try:
                size = int(self.headers.get('Content-Length', 0))
                if not 0 <= size <= 8388608:
                    return self.send_error(413)
                headers = {k: self.headers[k] for k in ('Content-Type', 'Cookie', 'X-Audit', 'Sec-Fetch-Site', 'Authorization') if k in self.headers}
                conn.request(self.command, self.path, self.rfile.read(size), headers)
                res = conn.getresponse()
                body = res.read()
                self.send_response(res.status)
                self.send_header('Content-Type', res.getheader('Content-Type'))
                if res.getheader('Set-Cookie'):
                    self.send_header('Set-Cookie', res.getheader('Set-Cookie'))
            except OSError:
                return self.send_error(502)
            finally:
                conn.close()
        else:
            return self.send_error(404)
        self.send_header('Cache-Control', cache)
        self.send_header('CDN-Cache-Control', cache)
        self.send_header('Cloudflare-CDN-Cache-Control', cache)
        self.send_header('Content-Length', str(len(body)))
        self.send_header('Content-Security-Policy', "default-src 'self'; style-src 'self' 'unsafe-inline'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'")
        self.end_headers()
        if self.command != 'HEAD':
            self.wfile.write(body)

    do_GET = do_POST = do_HEAD = route

    def send_error(self, *args, **kwargs):
        # BaseHTTPRequestHandler errors must not be negatively cached either.
        self._error_response = True
        try:
            return super().send_error(*args, **kwargs)
        finally:
            self._error_response = False

    def end_headers(self):
        if getattr(self, '_error_response', False):
            self.send_header('Cache-Control', 'no-store')
            self.send_header('CDN-Cache-Control', 'no-store')
            self.send_header('Cloudflare-CDN-Cache-Control', 'no-store')
        super().end_headers()

    def log_message(self, *args):
        pass


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('--port', type=int, default=8080)
    parser.add_argument('--api-port', type=int)
    parser.add_argument('--demo', action='store_true')
    args = parser.parse_args()
    with ThreadingHTTPServer(('127.0.0.1', args.port), Handler) as server:
        server.api_port = args.api_port or (19787 if args.demo else 9786)
        proc = None
        try:
            if args.demo:
                proc = subprocess.Popen([sys.executable, str(ROOT / 'controller.py'), '--demo', '--port', str(server.api_port)], stdout=subprocess.PIPE)
                if not proc.stdout.readline():
                    raise SystemExit('Demo API unavailable')
            print(f'Frontend · http://127.0.0.1:{args.port}', flush=True)
            server.serve_forever()
        finally:
            if proc:
                proc.terminate()
                proc.wait()
