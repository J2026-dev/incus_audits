"""Real POSIX file/lock/process guards, only in a private temporary directory.

No Git network, package manager, service manager, Docker or Incus is invoked.
"""
import json
import os
from pathlib import Path
import signal
import stat
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

import agent_update as update


@unittest.skipUnless(sys.platform == 'linux' and getattr(os, 'geteuid', lambda: -1)() == 0,
                     'requires Linux root for real ownership, flock and process-group checks')
class RuntimeGuards(unittest.TestCase):
    def setUp(self):
        # /tmp is intentionally unsafe for the production parent-path checks.
        self.folder = self.enterContext(tempfile.TemporaryDirectory(prefix='ia-update-test-', dir='/root'))
        self.root = Path(self.folder)
        self.conf = self.root / 'conf'
        self.conf.mkdir(mode=0o700)
        self.enterContext(patch.object(update, 'CONF', self.conf))

    def test_atomic_private_state_and_duplicate_json_rejection(self):
        update.record('enabled')
        path = self.conf / 'agent-auto-update-state.json'
        self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o600)
        self.assertEqual(update.read_state()['status'], 'enabled')
        update.record('disabled')
        self.assertEqual(update.read_state()['status'], 'disabled')
        self.assertEqual([file.name for file in self.conf.iterdir()], [path.name])
        update.write_private(path, b'{"version":1,"version":1}')
        with self.assertRaises(ValueError):
            update.read_state()

    def test_real_parent_modes_links_and_hardlinks_are_rejected(self):
        file = self.conf / 'source'
        update.write_private(file, b'synthetic')
        self.assertEqual(update._read(file), b'synthetic')
        alias = self.conf / 'alias'
        alias.symlink_to(file)
        with self.assertRaises(update.UpdateError):
            update._read(alias)
        alias.unlink()
        os.link(file, alias)
        with self.assertRaises(update.UpdateError):
            update._read(file)
        alias.unlink()
        self.conf.chmod(0o777)
        with self.assertRaises(update.UpdateError):
            update._read(file)
        self.conf.chmod(0o700)

    def test_maintenance_lock_contends_and_inherited_description_stays_locked(self):
        check = '''import fcntl,sys
with open(sys.argv[1], 'a') as stream:
    try: fcntl.flock(stream.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError: sys.exit(7)
'''
        with update.maintenance_lock() as fd:
            self.assertEqual(fd, 9)
            with update.maintenance_lock(inherited=9):
                pass
            result = subprocess.run([sys.executable, '-B', '-c', check,
                                     str(self.conf / 'backup-maintenance.lock')],
                                    stdin=subprocess.DEVNULL, capture_output=True, timeout=5)
            self.assertEqual(result.returncode, 7, result.stderr)
        result = subprocess.run([sys.executable, '-B', '-c', check,
                                 str(self.conf / 'backup-maintenance.lock')],
                                stdin=subprocess.DEVNULL, capture_output=True, timeout=5)
        self.assertEqual(result.returncode, 0, result.stderr)

    def test_child_environment_is_not_ambient_and_stderr_is_not_returned(self):
        with patch.dict(os.environ, {'UPDATER_PRIVATE_TEST_MARKER': 'not-a-real-secret'}):
            raw = update._exec([sys.executable, '-B', '-c',
                                'import os,json,sys;print(json.dumps(dict(os.environ)));'
                                'print("synthetic-stderr",file=sys.stderr)'], output=True)
        env = json.loads(raw)
        self.assertNotIn('UPDATER_PRIVATE_TEST_MARKER', env)
        self.assertEqual(env['GIT_CONFIG_GLOBAL'], '/dev/null')
        self.assertEqual(env['IA_CONF'], str(self.conf))
        with self.assertRaisesRegex(update.UpdateError, '^command_failed$'):
            update._exec([sys.executable, '-B', '-c',
                          'import sys;print("synthetic-private-output");sys.exit(3)'], output=True)

    def test_timeout_terminates_installer_process_group(self):
        original = os.killpg
        with patch.object(update.os, 'killpg', wraps=original) as kill:
            with self.assertRaises(subprocess.TimeoutExpired):
                update._exec([sys.executable, '-B', '-c', 'import time;time.sleep(20)'], timeout=0.1)
        self.assertTrue(any(call.args[1] == signal.SIGTERM for call in kill.call_args_list))


if __name__ == '__main__':
    unittest.main()
