"""Local-only static dev server + same-origin API proxy. Never used in production."""
import argparse
import http.client
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]
FILES = {'/': ('index.html', 'text/html'), '/app.js': ('app.js', 'text/javascript'),
         '/api.js': ('api.js', 'text/javascript'),
         '/management.js': ('management.js', 'text/javascript'),
         '/preferences.js': ('preferences.js', 'text/javascript'),
         '/style.css': ('style.css', 'text/css')}


class Handler(BaseHTTPRequestHandler):
    def route(self):
        if self.path in FILES and self.command == 'GET':
            name, mime = FILES[self.path]
            body = (ROOT / 'frontend' / name).read_bytes()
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
        self.send_header('Cache-Control', 'no-store')
        self.send_header('Content-Length', str(len(body)))
        self.send_header('Content-Security-Policy', "default-src 'self'; style-src 'self' 'unsafe-inline'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'")
        self.end_headers()
        self.wfile.write(body)

    do_GET = do_POST = route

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
