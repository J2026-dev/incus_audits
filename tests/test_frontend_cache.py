"""Frontend graph/publishing/cache regressions. Temporary sources and loopback only."""
from contextlib import ExitStack
import hashlib
import http.client
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import re
import socket
import subprocess
import sys
import tempfile
from threading import Thread
import time
import unittest
from unittest.mock import patch

from tools import build_frontend as builder, preview


def fixture(root):
    source = root / 'source'
    source.mkdir()
    files = {
        'index.html': '<!doctype html><html><head>' + builder.BUILD_META +
                      '<link rel="stylesheet" href="/style.css">'
                      '<script type="module" src="/app.js"></script>'
                      '<script type="module" src="/version.js"></script></head><body></body></html>',
        'app.js': 'import {value} from "./api.js"; console.log(value);',
        'api.js': 'export {value} from "./preferences.js";',
        'preferences.js': 'export const value = 1;',
        'style.css': 'body { color: black; }',
        'version.js': 'console.log("version probe fixture");',
    }
    for name, text in files.items():
        (source / name).write_text(text, encoding='utf-8')
    return source


class FrontendGraph(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.source = fixture(self.root)
        self.output = self.root / 'public'

    def test_full_source_graph_is_content_addressed_including_es_imports(self):
        bundle = builder.build(builder.ROOT / 'frontend')
        self.assertEqual(bundle, builder.build(builder.ROOT / 'frontend'))
        self.assertIn(bundle.version.encode(), bundle.index)
        self.assertNotIn(b'content="development"', bundle.index)
        self.assertNotIn(b'src="/app.js"', bundle.index)
        self.assertNotIn(b'href="/style.css"', bundle.index)
        self.assertGreaterEqual(len(bundle.assets), 6)
        for name, data in bundle.assets.items():
            self.assertTrue(builder.ASSET.fullmatch(name))
            self.assertEqual(name.split('.')[-2], hashlib.sha256(data).hexdigest())
            if name.endswith('.js'):
                for module in re.findall(r'from\s+["\']\./([^"\']+)["\']', data.decode('utf-8')):
                    self.assertIn(module, bundle.assets)
                    self.assertTrue(builder.ASSET.fullmatch(module))

    def test_every_transformed_edge_resolves_and_leaf_changes_propagate(self):
        first = builder.build(self.source)
        for name, body in first.assets.items():
            for dep in re.findall(r'\./([^"\']+)\.(?:js|css)["\']', body.decode()):
                self.assertTrue(any(key.startswith(dep + '.') for key in first.assets))
        (self.source / 'preferences.js').write_text('export const value=2;', encoding='utf8')
        second = builder.build(self.source)
        self.assertNotEqual(first.version, second.version)
        for stem in ('app', 'api', 'preferences'):
            a = next(name for name in first.assets if name.startswith(stem + '.'))
            b = next(name for name in second.assets if name.startswith(stem + '.'))
            self.assertNotEqual(a, b)
        for stem in ('style', 'version'):
            self.assertEqual(next(k for k in first.assets if k.startswith(stem + '.')),
                             next(k for k in second.assets if k.startswith(stem + '.')))

    def test_import_syntax_and_non_code_are_handled(self):
        text = '''// import './never.js';
const s = "import('./never.js')";
const r = /import\\('ignored.js'\\)/;
/* export {foo} from './never.js'; */
import './side.js';
import {
  v as other
} from "./multi.js";
export * from './export.js';
export { v } from './again.js';
const lazy = () => import('./lazy.js');
const url = import.meta.url;
'''
        self.assertEqual([edge[2] for edge in builder.dependencies(text)],
                         ['side.js', 'multi.js', 'export.js', 'again.js', 'lazy.js'])

    def test_unsupported_edges_fail_closed(self):
        cases = ["import './missing.js';", "import 'https://external.invalid/x.js';",
                 "import '../app.js';", "import '/api.js';", "import './api.js?v=1';",
                 "import('./' + name);", "import(`./${name}.js`);",
                 "import('./api.js', {with:{type:'json'}});",
                 "const x = `${import('./api.js')}`;", "import './a\\x70i.js';",
                 "if (yes) /import('./api.js')/;",
                 "{} /import('./api.js')/;",
                 "if (yes) /prefix(import('./api.js'))/;",
                 "const value = 1 > /prefix(import('./api.js'))/;"]
        for value in cases:
            with self.subTest(value=value):
                (self.source / 'app.js').write_text(value, encoding='utf8')
                with self.assertRaises((ValueError, OSError)):
                    builder.build(self.source)

    def test_entry_only_change_and_idempotent_publish_leave_sources_untouched(self):
        old = builder.build(self.source)
        original = {p.name:p.read_bytes() for p in self.source.iterdir()}
        builder.publish(old, self.output)
        builder.publish(old, self.output)
        self.assertEqual(original, {p.name:p.read_bytes() for p in self.source.iterdir()})
        path = self.source / 'index.html'
        path.write_text(path.read_text(encoding='utf8').replace('<body>', '<body><h1>Changed</h1>'), encoding='utf8')
        new = builder.build(self.source)
        self.assertNotEqual(new.version, old.version)
        self.assertEqual(new.assets, old.assets)

    def test_in_place_default_ignores_old_installed_frontend_source(self):
        self.source.rename(self.root / 'frontend')
        source = self.root / 'frontend'
        old = fixture(self.root)
        (old / 'preferences.js').write_text('export const value="old";', encoding='utf8')
        old.rename(self.root / 'frontend-source')
        tools = self.root / 'tools'
        tools.mkdir()
        script = tools / 'build_frontend.py'
        script.write_bytes((builder.ROOT / 'tools/build_frontend.py').read_bytes())
        subprocess.run([sys.executable, '-B', str(script)], check=True, capture_output=True, timeout=15)
        expected = builder.build(source)
        self.assertEqual((source / '.local/public/index.html').read_bytes(), expected.index)
        self.assertNotEqual(expected.version, builder.build(self.root / 'frontend-source').version)

    def test_unversionable_entry_assets_are_rejected(self):
        original = (self.source / 'index.html').read_text(encoding='utf8')
        for reference in ('https://external.invalid/app.js', './app.js', '/app.js?v=1'):
            with self.subTest(reference=reference):
                (self.source / 'index.html').write_text(original.replace('/app.js', reference), encoding='utf8')
                with self.assertRaises(ValueError):
                    builder.build(self.source)

    def test_cycles_css_dependencies_and_missing_meta_are_rejected(self):
        (self.source / 'preferences.js').write_text("export * from './app.js';", encoding='utf8')
        with self.assertRaisesRegex(ValueError, 'Cyclic'):
            builder.build(self.source)
        (self.source / 'preferences.js').write_text('export const value=1;', encoding='utf8')
        (self.source / 'style.css').write_text('body { background:url(/mutable.png); }', encoding='utf8')
        with self.assertRaisesRegex(ValueError, 'CSS dependencies'):
            builder.build(self.source)
        (self.source / 'style.css').write_text('body {}', encoding='utf8')
        (self.source / 'index.html').write_text('<html></html>', encoding='utf8')
        with self.assertRaisesRegex(ValueError, 'meta'):
            builder.build(self.source)

    def test_atomic_release_pointer_and_old_assets_are_retained(self):
        old = builder.build(self.source)
        builder.publish(old, self.output)
        (self.source / 'preferences.js').write_text('export const value=3;', encoding='utf8')
        new = builder.build(self.source)
        real = builder._atomic
        seen = []
        def inspect(path, data):
            self.assertEqual((self.output / 'index.html').read_bytes(), old.index)
            if path.name == 'index.html':
                for name, body in new.assets.items():
                    self.assertEqual((self.output / 'assets' / name).read_bytes(), body)
            seen.append(path.name)
            real(path, data)
        with patch.object(builder, '_atomic', side_effect=inspect):
            builder.publish(new, self.output)
        self.assertEqual(seen[-1], 'index.html')
        self.assertEqual((self.output / 'index.html').read_bytes(), new.index)
        for name, data in old.assets.items():
            self.assertEqual((self.output / 'assets' / name).read_bytes(), data)
        self.assertFalse((self.output / '.publish-lock').exists())

    def test_failure_before_pointer_does_not_publish_partial_release(self):
        old = builder.build(self.source)
        builder.publish(old, self.output)
        (self.source / 'app.js').write_text('console.log("new");', encoding='utf8')
        new = builder.build(self.source)
        real = builder._atomic
        def fail(path, data):
            if path.name == 'index.html':
                raise OSError('synthetic interrupted publication')
            real(path, data)
        with patch.object(builder, '_atomic', side_effect=fail):
            with self.assertRaises(OSError):
                builder.publish(new, self.output)
        self.assertEqual((self.output / 'index.html').read_bytes(), old.index)
        self.assertFalse((self.output / '.publish-lock').exists())
        builder.publish(new, self.output)  # Safe retry and complete publication.

    def test_changed_immutable_asset_and_concurrent_publish_are_rejected(self):
        bundle = builder.build(self.source)
        builder.publish(bundle, self.output)
        lock = self.output / '.publish-lock'
        lock.mkdir()
        with self.assertRaises(FileExistsError):
            builder.publish(bundle, self.output)
        self.assertTrue(lock.exists(), 'Do not remove another publisher lock')
        lock.rmdir()
        filename = next(iter(bundle.assets))
        (self.output / 'assets' / filename).write_bytes(b'modified')
        with self.assertRaisesRegex(ValueError, 'modified'):
            builder.publish(bundle, self.output)
        self.assertEqual((self.output / 'index.html').read_bytes(), bundle.index)


class PreviewCache(unittest.TestCase):
    def test_previously_served_graph_survives_an_incomplete_source_edit(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            source = fixture(root)
            source.rename(root / 'frontend')
            with patch.object(preview, 'ROOT', root), ThreadingHTTPServer(('127.0.0.1', 0), preview.Handler) as server:
                thread = Thread(target=server.serve_forever, kwargs={'poll_interval':0.01}, daemon=True)
                thread.start()
                try:
                    def get(path):
                        conn = http.client.HTTPConnection('127.0.0.1', server.server_port, timeout=5)
                        try:
                            conn.request('GET', path)
                            res = conn.getresponse()
                            return res.status, res.read()
                        finally:
                            conn.close()
                    code, html = get('/')
                    self.assertEqual(code, 200)
                    ref = re.search(rb'src="(/assets/[^"]+)"', html)[1].decode()
                    code, before = get(ref)
                    self.assertEqual(code, 200)
                    (root / 'frontend' / 'app.js').write_text("import('./' + name);", encoding='utf8')
                    self.assertEqual(get('/')[0], 503)
                    self.assertEqual(get(ref), (200, before))
                finally:
                    server.shutdown()
                    thread.join(5)

    def test_built_entry_graph_query_head_and_errors(self):
        with ThreadingHTTPServer(('127.0.0.1', 0), preview.Handler) as server:
            thread = Thread(target=server.serve_forever, kwargs={'poll_interval':0.01}, daemon=True)
            thread.start()
            try:
                def request(path, method='GET'):
                    conn = http.client.HTTPConnection('127.0.0.1', server.server_port, timeout=5)
                    try:
                        conn.request(method, path)
                        res = conn.getresponse()
                        return res.status, dict(res.getheaders()), res.read()
                    finally:
                        conn.close()
                code, headers, body = request('/index.html?probe=1')
                self.assertEqual(code, 200)
                self.assertEqual(headers['Cache-Control'], 'no-store')
                refs = re.findall(rb'(?:src|href)="(/assets/[^"]+)"', body)
                self.assertEqual(len(refs), 3)
                for ref in refs:
                    code, headers, data = request(ref.decode())
                    self.assertEqual(code, 200)
                    self.assertEqual(headers['Cache-Control'], builder.IMMUTABLE)
                    self.assertEqual(hashlib.sha256(data).hexdigest(), ref.decode().split('.')[-2])
                code, headers, data = request('/index.html', 'HEAD')
                self.assertEqual((code, data), (200, b''))
                self.assertEqual(headers['Cache-Control'], 'no-store')
                for path in ('/assets/app.js', '/assets/app.' + 'f' * 64 + '.js', '/controller.py'):
                    code, headers, data = request(path)
                    self.assertEqual(code, 404)
                    self.assertEqual(headers['Cache-Control'], 'no-store')
            finally:
                server.shutdown()
                thread.join(5)


class FakeAPI(BaseHTTPRequestHandler):
    def do_GET(self):
        if self.path.endswith('/unavailable'):
            self.connection.shutdown(socket.SHUT_RDWR)
            self.connection.close()
            return
        self.send_response(500 if self.path.endswith('/error') else 200)
        self.send_header('Cache-Control', 'public, max-age=86400')
        self.send_header('Content-Type', 'application/json')
        self.end_headers()
        self.wfile.write(b'{"synthetic":true}')

    def log_message(self, *args):
        pass


@unittest.skipUnless(os.getenv('IA_TEST_CADDY'), 'set IA_TEST_CADDY for actual cache header checks')
class CaddyCache(unittest.TestCase):
    def test_both_ingresses_cache_only_existing_fingerprint_assets(self):
        with tempfile.TemporaryDirectory() as temp, ExitStack() as stack:
            root = Path(temp)
            source = fixture(root)
            bundle = builder.build(source)
            output = root / 'public'
            builder.publish(bundle, output)
            api = stack.enter_context(ThreadingHTTPServer(('127.0.0.1', 0), FakeAPI))
            thread = Thread(target=api.serve_forever, kwargs={'poll_interval':0.01}, daemon=True)
            thread.start()
            stack.callback(thread.join, 5)
            stack.callback(api.shutdown)
            for filename in ('Caddyfile', 'Caddyfile.cloudflare'):
                with self.subTest(config=filename), socket.socket() as reserve:
                    reserve.bind(('127.0.0.1', 0))
                    port = reserve.getsockname()[1]
                    reserve.close()
                    config = (builder.ROOT / 'deploy' / filename).read_text(encoding='utf8')
                    # Keep deployed routes/header handlers intact; exercise them
                    # locally over HTTP. Real TLS is tested in network_runtime.
                    config = re.sub(r'^\s*tls /run/origin-tls/.*$', '', config, flags=re.M)
                    config = config.replace('https://{$AUDIT_DOMAIN}', '{$AUDIT_DOMAIN}')
                    config = config.replace('{$AUDIT_DOMAIN}', f'http://127.0.0.1:{port}')
                    config = config.replace('/srv/.local/public', '"' + output.as_posix() + '"')
                    config = config.replace('api:9786', f'127.0.0.1:{api.server_port}')
                    config = config.replace('    servers {', '    admin off\n    servers {', 1)
                    path = root / filename
                    path.write_text(config, encoding='utf8')
                    logfile = root / (filename + '.log')
                    with logfile.open('wb') as logs:
                        process = subprocess.Popen([os.environ['IA_TEST_CADDY'], 'run', '--config', str(path),
                                                    '--adapter', 'caddyfile'], stdout=logs, stderr=logs,
                                                   stdin=subprocess.DEVNULL)
                        try:
                            deadline = time.monotonic() + 10
                            while True:
                                if process.poll() is not None:
                                    self.fail(logfile.read_text(encoding='utf8'))
                                try:
                                    with socket.create_connection(('127.0.0.1', port), timeout=0.2):
                                        break
                                except OSError:
                                    if time.monotonic() > deadline:
                                        self.fail(logfile.read_text(encoding='utf8'))
                                    time.sleep(0.05)
                            routes = [('/', 200, 'no-store'), ('/index.html?poll=1', 200, 'no-store'),
                                      ('/api/v1/example', 200, 'no-store'),
                                      ('/api/v1/error', 500, 'no-store'),
                                      ('/api/v1/unavailable', 502, 'no-store'),
                                      ('/app.js', 404, 'no-store'), ('/assets/app.js', 404, 'no-store'),
                                      ('/.publish-lock', 404, 'no-store'),
                                      ('/assets/app.' + 'f' * 64 + '.js', 404, 'no-store')]
                            routes += [('/assets/' + n, 200, builder.IMMUTABLE) for n in bundle.assets]
                            for route, expected, cache in routes:
                                conn = http.client.HTTPConnection('127.0.0.1', port, timeout=5)
                                try:
                                    conn.request('GET', route)
                                    response = conn.getresponse()
                                    response.read()
                                    self.assertEqual(response.status, expected, route)
                                    for header in ('Cache-Control', 'CDN-Cache-Control', 'Cloudflare-CDN-Cache-Control'):
                                        self.assertEqual(response.getheader(header), cache, (route, header))
                                finally:
                                    conn.close()
                        finally:
                            process.terminate()
                            process.wait(10)
