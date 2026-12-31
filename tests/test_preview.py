"""Preview and installed deployments must include every frontend import."""
import http.client
from http.server import ThreadingHTTPServer
import re
import shutil
import tempfile
from pathlib import Path
from threading import Thread
import unittest

from tools import preview


class PreviewModules(unittest.TestCase):
    def test_installer_copies_complete_frontend_dependency_set(self):
        frontend = preview.ROOT / 'frontend'
        installer = (preview.ROOT / 'deploy/install.sh').read_text(encoding='utf-8')
        declarations = re.findall(r'install -m 644 frontend/\{([^}]+)\} "\$base/frontend-source/"', installer)
        self.assertEqual(len(declarations), 1, 'Review frontend copy contract when changing installer syntax')
        copied = set(declarations[0].split(','))
        self.assertTrue({'index.html', 'style.css', 'app.js'} <= copied)
        self.assertIn('version.js', copied)
        # A fresh installation has no stale modules left by an earlier upgrade.
        with tempfile.TemporaryDirectory() as scratch:
            for filename in copied:
                shutil.copyfile(frontend / filename, Path(scratch) / filename)
            bundle = preview.build_frontend.build(Path(scratch))
            self.assertEqual(bundle.version, preview.build_frontend.build(frontend).version)
            self.assertTrue(any(asset.startswith('backups.') for asset in bundle.assets))
        self.assertIn('install -m 644 tools/build_frontend.py "$base/tools/"', installer)
        self.assertIn('--source "$base/frontend-source" --output "$base/frontend/.local/public"', installer)
        self.assertIn('--source "$src/frontend" --output "$base/frontend/.local/public"', installer)
        self.assertLess(installer.index('python3 -B tools/build_frontend.py --source'),
                        installer.index('install -m 644 deploy/{Caddyfile,'))
        for name in copied:
            self.assertTrue((frontend / name).is_file(), name)
        for source in frontend.glob('*.js'):
            for module in re.findall(r'from\s+["\']\./([^"\']+)["\']', source.read_text(encoding='utf-8')):
                with self.subTest(source=source.name, module=module):
                    self.assertIn(source.name, copied)
                    self.assertIn(module, copied, 'Static import would fail after installation or upgrade')

    def test_frontend_imports_are_explicitly_served(self):
        frontend = preview.ROOT / 'frontend'
        for source in frontend.glob('*.js'):
            for module in re.findall(r'from\s+["\']\./([^"\']+)["\']', source.read_text(encoding='utf-8')):
                with self.subTest(source=source.name, module=module):
                    self.assertEqual(preview.FILES['/' + module], (module, 'text/javascript'))
                    self.assertTrue((frontend / module).is_file())

    def test_new_modules_over_loopback_and_unknown_path_is_not_served(self):
        server = ThreadingHTTPServer(('127.0.0.1', 0), preview.Handler)
        self.addCleanup(server.server_close)
        thread = Thread(target=server.serve_forever, kwargs={'poll_interval': 0.01}, daemon=True)
        thread.start()
        self.addCleanup(thread.join, 5)
        self.addCleanup(server.shutdown)
        for route, status in (('/backups.js', 200), ('/management.js', 200), ('/preferences.js', 200),
                              ('/controller.py', 404), ('/../controller.py', 404)):
            with self.subTest(route=route):
                conn = http.client.HTTPConnection('127.0.0.1', server.server_port, timeout=5)
                try:
                    conn.request('GET', route)
                    response = conn.getresponse()
                    body = response.read()
                    self.assertEqual(response.status, status)
                    if status == 200:
                        self.assertEqual(response.getheader('Content-Type'), 'text/javascript; charset=utf-8')
                        self.assertEqual(response.getheader('Cache-Control'), 'no-store')
                        self.assertEqual(body, (preview.ROOT / 'frontend' / route[1:]).read_bytes())
                finally:
                    conn.close()
