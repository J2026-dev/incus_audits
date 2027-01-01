"""Offline deployment checks; Linux flows use only temporary paths and stubs.

Run with python3 -B -m unittest discover -s tests -p test_agent_update_install.py.
No package manager, Docker daemon, live systemd or network is used.
"""
import ast
import configparser
import json
import os
from pathlib import Path
import shutil
import socket
import subprocess
import sys
import tempfile
import unittest


ROOT = Path(__file__).resolve().parents[1]
INSTALLER = (ROOT / 'deploy/install.sh').read_text(encoding='utf-8')
WRAPPER = (ROOT / 'deploy/iaudit').read_text(encoding='utf-8')


class DeploymentContract(unittest.TestCase):
    def test_restore_worker_is_host_only_and_does_not_persist_output(self):
        service = configparser.ConfigParser(interpolation=None)
        service.optionxform = str
        service.read(ROOT / 'deploy/incus-audits-remote-restore.service')
        values = service['Service']
        self.assertEqual(values['User'], 'root')
        self.assertEqual(values['Group'], 'root')
        self.assertEqual(values['UMask'], '0077')
        self.assertEqual(values['StandardOutput'], 'null')
        self.assertEqual(values['StandardError'], 'null')
        self.assertEqual(values['KillMode'], 'control-group')
        self.assertEqual(values['TimeoutStartSec'], 'infinity')
        self.assertEqual(values['ExecStart'], '/usr/bin/python3 -B /opt/incus-audits/remote_restore_worker.py')
        self.assertEqual(service['Unit']['ConditionPathExists'], '/etc/incus-audits/remote-restore.json')
        timer = configparser.ConfigParser(interpolation=None)
        timer.read(ROOT / 'deploy/incus-audits-remote-restore.timer')
        self.assertEqual(timer['Timer']['OnUnitInactiveSec'], '30s')
        self.assertEqual(timer['Timer']['Unit'], 'incus-audits-remote-restore.service')
        self.assertNotIn('Persistent', timer['Timer'])

    def test_host_worker_units(self):
        def unit(suffix):
            config = configparser.ConfigParser(interpolation=None)
            config.optionxform = str
            config.read(ROOT / f'deploy/incus-audits-agent-update.{suffix}')
            return config

        service = unit('service')['Service']
        self.assertEqual(service['Type'], 'oneshot')
        self.assertEqual(service['User'], 'root')
        self.assertEqual(service['Group'], 'root')
        self.assertEqual(service['TimeoutStartSec'], '20min')
        self.assertEqual(service['StandardOutput'], 'null')
        self.assertEqual(service['StandardError'], 'null')
        self.assertEqual(service['ExecStart'], '/usr/bin/python3 -IB /usr/local/lib/incus-audits/agent-update.py run')
        self.assertNotIn('WorkingDirectory', service)
        timer = unit('timer')['Timer']
        self.assertEqual(dict(timer), dict(OnBootSec='15min', OnUnitActiveSec='6h',
                                         RandomizedDelaySec='30min', Persistent='false',
                                         Unit='incus-audits-agent-update.service'))
        self.assertNotIn('docker.sock', (ROOT / 'compose.agent.yaml').read_text(encoding='utf-8'))

    def test_worker_copy_and_consent_contract(self):
        self.assertIn('remote_backup_worker.py agent_restore.py remote_restore_worker.py agent_update.py "$base/"', INSTALLER)
        self.assertIn('storage-meta,remote-backup,remote-restore,agent-update', INSTALLER)
        self.assertIn("$confirm == 'ENABLE AGENT AUTO UPDATE'", INSTALLER)
        self.assertIn('\"$update_helper\" enable --authorized-install --maintenance-lock-fd 9', INSTALLER)
        self.assertNotIn('agent-auto-update.json', INSTALLER)
        self.assertNotIn('enable --now incus-audits-agent-update', INSTALLER)
        dispatch = WRAPPER[:WRAPPER.index('cd /opt/incus-audits')]
        self.assertIn('agent-update-recover', dispatch)
        self.assertIn('exec python3 -IB', dispatch)
        self.assertNotIn('--authorized-install', dispatch)
        self.assertLess(INSTALLER.index('        check_unattended_environment\n'),
                        INSTALLER.index('begin-install --maintenance-lock-fd 9'))
        self.assertLess(INSTALLER.index('begin-install --maintenance-lock-fd 9'),
                        INSTALLER.index('install -d -m 700 "$conf"'))

    def test_agent_version_and_standalone_dependency_set(self):
        # This host bundle must stay importable without the controller package.
        files = ['agent.py', 'agent_inspection.py', 'agent_storage.py', 'agent_storage_meta.py',
                 'agent_backup.py', 'agent_backup_cli.py', 'remote_backup_worker.py', 'backup_status.py',
                 'agent_restore.py', 'remote_restore_worker.py', 'agent_archive.py', 'remote_archive_worker.py']
        for name in files:
            tree = ast.parse((ROOT / name).read_text(encoding='utf-8'))
            for node in ast.walk(tree):
                if isinstance(node, ast.ImportFrom):
                    self.assertFalse((node.module or '').startswith('audit'), name)
                elif isinstance(node, ast.Import):
                    self.assertFalse(any(n.name.startswith('audit') for n in node.names), name)
        tree = ast.parse((ROOT / 'agent.py').read_text(encoding='utf-8'))
        versions = [node.value.value for node in tree.body if isinstance(node, ast.Assign)
                    and any(isinstance(t, ast.Name) and t.id == 'VERSION' for t in node.targets)]
        self.assertEqual(len(versions), 1)
        self.assertRegex(versions[0], r'^\d+\.\d+\.\d+$')


LINUX_ROOT = (sys.platform == 'linux' and getattr(os, 'geteuid', lambda: -1)() == 0
              and shutil.which('bash') and shutil.which('flock'))


@unittest.skipUnless(LINUX_ROOT, 'requires local Linux root with Bash and flock; no live host changes')
class IsolatedInstall(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix='ia-update-install-')
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.source = self.root / 'source'
        self.base = self.root / 'installed'
        self.conf = self.root / 'conf'
        self.units = self.root / 'units'
        self.bin = self.root / 'bin'
        self.log = self.root / 'events'
        for directory in (self.source / 'deploy', self.base / 'deploy', self.conf / 'sampler', self.units, self.bin):
            directory.mkdir(parents=True, exist_ok=True)
        self.conf.chmod(0o700)
        (self.conf / 'sampler').chmod(0o700)
        self.base.chmod(0o755)
        self.private('mode', 'native\n')
        self.private('sampler/agent.json', json.dumps(dict(url='https://controller.invalid', token='test-token',
                                                        allow_control=False, allow_inspection=True)))
        self.private('backup-maintenance.lock', '')
        self.private('installed-revision', 'a' * 40 + '\n')
        self.private('agent-auto-update.json', '{"enabled": false}\n')
        self.private('agent-dns.yaml', '# existing DNS override\n')
        self.sock = socket.socket(socket.AF_UNIX)
        self.sock.bind(str(self.root / 'incus.sock'))
        self.addCleanup(self.sock.close)
        self.private('agent-socket.env', f'IA_INCUS_SOCKET={self.root}/incus.sock\n')
        self.shortcut = self.bin / 'iaudit'
        self.helper = self.root / 'stable' / 'agent-update.py'
        self.helper.parent.mkdir()
        self.env = dict(os.environ, PATH=str(self.bin) + os.pathsep + os.environ['PATH'],
                        IA_TEST_LOG=str(self.log), IA_TEST_CONF=str(self.conf),
                        IA_REAL_PYTHON=sys.executable, IA_TEST_HELPER=str(self.helper))
        # Copy only the installer's explicit local inputs. agent_update is a CLI
        # substitute so this suite does not depend on or execute the updater.
        for name in ('install.sh', '.dockerignore', 'backup_status.py', 'agent.py', 'agent_inspection.py',
                     'agent_storage.py', 'agent_storage_meta.py', 'agent_backup.py', 'agent_backup_cli.py',
                     'remote_backup_worker.py', 'agent_restore.py', 'remote_restore_worker.py', 'agent_archive.py', 'remote_archive_worker.py'):
            shutil.copyfile(ROOT / name, self.source / name)
        for path in ROOT.glob('compose*.yaml'):
            shutil.copyfile(path, self.source / path.name)
        for path in (ROOT / 'deploy').iterdir():
            if path.is_file():
                shutil.copyfile(path, self.source / 'deploy' / path.name)
        for name in ('agent.py', 'agent_inspection.py', 'agent_storage.py', 'agent_storage_meta.py',
                     'agent_backup.py', 'agent_backup_cli.py', 'remote_backup_worker.py',
                     'backup_status.py', 'compose.agent.yaml'):
            shutil.copyfile(self.source / name, self.base / name)
        shutil.copyfile(ROOT / 'deploy/agent.Dockerfile', self.base / 'deploy/agent.Dockerfile')
        (self.source / 'deploy/install.sh').write_text(self.rewrite(INSTALLER), encoding='utf-8')
        wrapper = self.rewrite(WRAPPER)
        for path in (self.source / 'deploy/iaudit', self.base / 'deploy/iaudit', self.shortcut):
            path.write_text(wrapper, encoding='utf-8')
            path.chmod(0o755)
        (self.source / 'agent_update.py').write_text('''import fcntl, json, os, sys
from pathlib import Path
conf = Path(os.environ['IA_TEST_CONF'])
if '--maintenance-lock-fd' in sys.argv:
    assert os.path.samestat(os.fstat(9), (conf / 'backup-maintenance.lock').stat())
    fcntl.flock(9, fcntl.LOCK_EX | fcntl.LOCK_NB)
    # A separate open must contend: management retained the locked description.
    with (conf / 'backup-maintenance.lock').open('a') as other:
        try:
            fcntl.flock(other, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            pass
        else:
            raise AssertionError('wrapper lock not held')
elif sys.argv[1] != 'status':
    lock = (conf / 'backup-maintenance.lock').open('a')
    try:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError:
        raise SystemExit(1)
with open(os.environ['IA_TEST_LOG'], 'a') as log:
    log.write('updater ' + ' '.join(sys.argv[1:]) + '\\n')
print(json.dumps({'state': 'disabled', 'revision': None, 'checked_at': None}))
''', encoding='utf-8')
        shutil.copyfile(self.source / 'agent_update.py', self.base / 'agent_update.py')
        shutil.copyfile(self.source / 'agent_update.py', self.helper)
        (self.source / 'deploy/prerequisites.sh').write_text('''python_ready() { [[ ${IA_MISSING:-} != python ]]; }
ca_ready() { [[ ${IA_MISSING:-} != ca ]]; }
flock_ready() { command -v flock >/dev/null; }
compose_ready() { [[ ${IA_MISSING:-} != compose ]]; }
prepare_environment() { [[ ${IA_TEST_MANUAL:-} != yes ]] || return 0; echo FORBIDDEN-PREPARE >> "$IA_TEST_LOG"; exit 90; }
detect_incus_socket() { if [[ ${IA_TEST_MANUAL:-} == yes ]]; then export IA_INCUS_SOCKET=$(sed -n 's/^IA_INCUS_SOCKET=//p' "$IA_TEST_CONF/agent-socket.env"); return 0; fi; echo FORBIDDEN-DETECT >> "$IA_TEST_LOG"; exit 91; }
''', encoding='utf-8')
        self.stub('systemctl', '''printf 'systemctl %s\\n' "$*" >> "$IA_TEST_LOG"
case $1 in is-enabled|is-active) [[ ${IA_DISABLED:-} != yes ]];; *) exit 0;; esac
''')
        self.stub('docker', '''printf 'docker %s\\n' "$*" >> "$IA_TEST_LOG"
case $1 in
info) [[ ${IA_MISSING:-} != docker ]];;
inspect) echo "${IA_CONTAINER_STATE:-true unless-stopped}";;
*) exit 0;;
esac
''')
        self.stub('python3', '''if [[ $* == '-B agent.py --probe' ]]; then
    echo '{"inventory":[],"count":0,"running":0,"readable":0}'
else
    exec "$IA_REAL_PYTHON" "$@"
fi
''')
        for command in ('apt-get', 'curl', 'wget'):
            self.stub(command, 'echo FORBIDDEN >> "$IA_TEST_LOG"; exit 92\n')
        self.stub('git', '''printf 'git %s\\n' "$*" >> "$IA_TEST_LOG"
shift 2
case $1 in
remote) echo "${IA_GIT_ORIGIN:-https://github.com/J2026-dev/incus_audits.git}";;
branch) echo main;;
status) [[ ${IA_GIT_FAIL:-} != yes ]] || exit 1; printf '%s' "${IA_GIT_DIRTY:-}";;
rev-parse) echo "${IA_GIT_REV:-bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb}";;
*) exit 93;;
esac
''')
        (self.units / 'incus-audits-agent.service').touch()
        self.snapshot = {name: (self.conf / name).read_bytes() for name in (
            'sampler/agent.json', 'agent-auto-update.json', 'agent-socket.env', 'agent-dns.yaml', 'installed-revision')}

    def rewrite(self, text):
        for old, new in (('/opt/incus-audits-src', str(self.source)), ('/opt/incus-audits', str(self.base)),
                         ('/etc/incus-audits', str(self.conf)), ('/etc/systemd/system', str(self.units)),
                         ('/run/systemd/system', str(self.units)), ('/usr/local/bin/iaudit', str(self.shortcut)),
                         ('/usr/local/lib/incus-audits/agent-update.py', str(self.helper))):
            text = text.replace(old, new)
        return text

    def private(self, name, text):
        path = self.conf / name
        path.write_text(text, encoding='utf-8')
        path.chmod(0o600)
        return path

    def stub(self, name, text):
        path = self.bin / name
        path.write_text('#!/usr/bin/env bash\nset -euo pipefail\n' + text, encoding='utf-8')
        path.chmod(0o755)

    def events(self):
        return self.log.read_text(encoding='utf-8') if self.log.exists() else ''

    def install(self, mode='native', *, lock='backup-maintenance.lock', inherit=True, args=None, extra_env=None):
        self.private('mode', mode + '\n')
        argv = ['bash', str(self.source / 'deploy/install.sh'), *(args if args is not None else
                 ['--upgrade', mode, '--maintenance-lock-fd', '9', '--unattended-update'])]
        env = dict(self.env, **(extra_env or {}))
        if inherit:
            argv = ['bash', '-c', 'exec 9>>"$1"; flock -n 9 || exit 94; shift; exec "$@"',
                    'test-install', str(self.conf / lock), *argv]
        return subprocess.run(argv, env=env, capture_output=True, text=True, timeout=20)

    def wrapper(self, *args, stdin=''):
        return subprocess.run(['bash', str(self.shortcut), *args], env=self.env,
                              input=stdin, capture_output=True, text=True, timeout=20)

    def assert_preserved(self):
        for name, before in self.snapshot.items():
            self.assertEqual((self.conf / name).read_bytes(), before, name)
        self.assertNotIn('FORBIDDEN', self.events())

    def test_native_upgrade_preserves_settings_and_timer_choices(self):
        result = self.install()
        self.assertEqual(result.returncode, 0, result.stderr + result.stdout)
        self.assert_preserved()
        self.assertIn('systemctl restart incus-audits-agent.service', self.events())
        self.assertNotIn('systemctl enable', self.events())
        self.assertIn('updater begin-install --maintenance-lock-fd 9', self.events())
        self.assertTrue((self.base / 'agent_update.py').is_file())
        self.assertTrue((self.units / 'incus-audits-agent-update.timer').is_file())

    def test_restore_fuse_created_while_acquiring_lock_blocks_sensitive_commands(self):
        real_flock = shutil.which('flock')
        self.env['IA_REAL_FLOCK'] = real_flock
        self.stub('flock', '''"$IA_REAL_FLOCK" "$@"
printf '{}\\n' > "$IA_TEST_CONF/remote-restore-pending.json"
chmod 600 "$IA_TEST_CONF/remote-restore-pending.json"
''')
        for command in ('control-enable', 'auto-ban-enable', 'rebind', 'uninstall-agent', 'container-backup'):
            with self.subTest(command=command):
                (self.conf / 'remote-restore-pending.json').unlink(missing_ok=True)
                self.log.unlink(missing_ok=True)
                result = self.wrapper(command, stdin='ENABLE\nREMOVE\n')
                self.assertNotEqual(result.returncode, 0)
                self.assertIn('remote-restore-review', result.stderr)
                self.assertEqual(self.events(), '')
                self.assert_preserved()

    def test_docker_upgrade_does_not_arm_metadata_or_backup_timers(self):
        result = self.install('docker')
        self.assertEqual(result.returncode, 0, result.stderr + result.stdout)
        self.assert_preserved()
        self.assertNotIn('systemctl enable', self.events())
        self.assertNotIn('systemctl start', self.events())
        self.assertIn('docker compose -f compose.agent.yaml build agent', self.events())
        self.assertIn('up -d --force-recreate', self.events())

    def test_old_install_stays_opted_out(self):
        (self.conf / 'agent-auto-update.json').unlink()
        result = self.install()
        self.assertEqual(result.returncode, 0, result.stderr + result.stdout)
        self.assertFalse((self.conf / 'agent-auto-update.json').exists())
        self.assertNotIn('systemctl enable', self.events())
        self.assertIn('updater begin-install --maintenance-lock-fd 9', self.events())

    def test_missing_environment_and_disabled_service_fail_before_copy(self):
        for env in ({'IA_MISSING': 'python'}, {'IA_MISSING': 'ca'}, {'IA_DISABLED': 'yes'}):
            with self.subTest(env=env):
                result = self.install(extra_env=env)
                self.assertNotEqual(result.returncode, 0)
                self.assertIn('无人值守升级检查失败', result.stderr)
                self.assertNotIn('updater begin-install', self.events())
                self.assertNotIn('--force-recreate', self.events())
                self.assertFalse((self.base / 'deploy/install.sh').exists())
                self.assert_preserved()

    def test_missing_pairing_never_reenrolls(self):
        (self.conf / 'sampler/agent.json').unlink()
        result = self.install()
        self.assertNotEqual(result.returncode, 0)
        self.assertFalse((self.conf / 'sampler/agent.json').exists())
        self.assertFalse((self.base / 'deploy/install.sh').exists())
        self.assertNotIn('FORBIDDEN', self.events())

    def test_docker_preflight_never_starts_missing_or_stopped_environment(self):
        for env in ({'IA_MISSING': 'docker'}, {'IA_MISSING': 'compose'},
                    {'IA_CONTAINER_STATE': 'false unless-stopped'}, {'IA_CONTAINER_STATE': 'true no'}):
            with self.subTest(env=env):
                result = self.install('docker', extra_env=env)
                self.assertNotEqual(result.returncode, 0)
                self.assertIn('无人值守升级检查失败', result.stderr)
                self.assertNotIn('updater begin-install', self.events())
                self.assertNotIn('--force-recreate', self.events())
                self.assertFalse((self.base / 'deploy/install.sh').exists())
                self.assertNotIn('systemctl enable', self.events())
                self.assertNotIn('systemctl start', self.events())
                self.assertNotIn('FORBIDDEN', self.events())

    def test_first_install_requires_exact_tty_consent_and_upgrade_never_asks(self):
        # Exercise the actual final prompt block on a local pseudo-terminal.
        # Everything preceding it is already represented by the complete
        # upgrade flows; no pairing or host operations are needed here.
        prompt = INSTALLER[INSTALLER.rindex('if [[ $role == agent && $upgrade == no && -t 0 && -t 1 ]]; then'):]
        for upgrade, answer, expected in (('no', '\n', False), ('no', 'enable agent auto update\n', False),
                                           ('no', 'ENABLE AGENT AUTO UPDATE\n', True),
                                           ('yes', 'ENABLE AGENT AUTO UPDATE\n', False)):
            with self.subTest(upgrade=upgrade, answer=answer):
                self.log.unlink(missing_ok=True)
                master, slave = os.openpty()
                try:
                    launcher = ('set -euo pipefail; exec 9>>"$IA_TEST_CONF/backup-maintenance.lock"; '
                                'flock -n 9; cd "$1"; role=agent; upgrade=$2; update_helper=$IA_TEST_HELPER;\n' + prompt)
                    proc = subprocess.Popen(['bash', '-c', launcher, 'test-consent', str(self.base), upgrade],
                                            env=self.env, stdin=slave, stdout=slave, stderr=subprocess.PIPE)
                    os.write(master, answer.encode())
                    try:
                        _, stderr = proc.communicate(timeout=10)
                    except subprocess.TimeoutExpired:
                        proc.kill()
                        proc.communicate()
                        self.fail('installation consent prompt did not finish')
                    self.assertEqual(proc.returncode, 0, stderr.decode())
                    self.assertEqual('updater enable --authorized-install --maintenance-lock-fd 9' in self.events(), expected)
                finally:
                    os.close(master)
                    os.close(slave)

    def test_missing_wrong_or_unsafe_inherited_lock_rejected(self):
        cases = ('missing-fd', 'other.lock', 'hardlink', 'mode', 'symlink')
        lock = self.conf / 'backup-maintenance.lock'
        for case in cases:
            with self.subTest(case=case):
                if case == 'hardlink':
                    os.link(lock, self.conf / 'other.lock')
                elif case == 'mode':
                    lock.chmod(0o644)
                elif case == 'symlink':
                    lock.unlink()
                    lock.symlink_to(self.private('other.lock', ''))
                result = self.install(inherit=case != 'missing-fd',
                                      lock='other.lock' if case == 'other.lock' else 'backup-maintenance.lock')
                self.assertNotEqual(result.returncode, 0)
                self.assertFalse((self.base / 'deploy/install.sh').exists())
                if (self.conf / 'other.lock').exists() and case != 'symlink':
                    (self.conf / 'other.lock').unlink()
                lock.chmod(0o600)

    def test_malformed_internal_and_controller_arguments_rejected(self):
        for args in (['--upgrade', 'controller', '--maintenance-lock-fd', '9', '--unattended-update'],
                     ['--upgrade', 'native', '--maintenance-lock-fd', '8', '--unattended-update'],
                     ['--upgrade', 'native', '--unattended-update'],
                     ['--upgrade', 'native', '--maintenance-lock-fd', '9'],
                     ['agent', '--unattended-update'], ['controller', 'extra']):
            with self.subTest(args=args):
                result = self.install(args=args)
                self.assertNotEqual(result.returncode, 0)
                self.assertFalse((self.base / 'deploy/install.sh').exists())

    def test_wrapper_management_uses_stable_helper_without_bypassing_consent(self):
        for operation in ('status', 'enable', 'disable', 'recover'):
            result = self.wrapper('agent-update-' + operation)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(json.loads(result.stdout)['state'], 'disabled')
            self.assertIn('updater ' + operation + '\n', self.events())
        self.assertNotIn('--authorized-install', self.events())
        result = self.wrapper('menu', stdin='27\n')
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn('27 自动更新状态', result.stdout)

    def test_status_and_recovery_wrapper_work_without_runtime(self):
        self.base.rename(self.root / 'failed-runtime')
        for operation in ('status', 'recover'):
            result = self.wrapper('agent-update-' + operation)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertIn('updater ' + operation + '\n', self.events())

    def test_wrapper_rejects_extra_and_internal_arguments(self):
        for args in (('agent-update-enable', '--authorized-install'), ('agent-update-disable', 'extra'),
                     ('up', '--maintenance-lock-fd=9'), ('up', '--maintenance-lock-fd', '8'),
                     ('agent-update-status', '--maintenance-lock-fd', '9')):
            with self.subTest(args=args):
                self.assertNotEqual(self.wrapper(*args).returncode, 0)
        self.assertEqual(self.events(), '')

    def test_backup_lock_excludes_update_and_uninstall(self):
        import fcntl
        with (self.conf / 'backup-maintenance.lock').open('a') as backup:
            fcntl.flock(backup, fcntl.LOCK_EX | fcntl.LOCK_NB)
            for command in ('agent-update-enable', 'uninstall-agent'):
                self.assertNotEqual(self.wrapper(command, stdin='REMOVE\n').returncode, 0)
            self.assertNotEqual(self.install(inherit=False).returncode, 0)
        self.assertEqual(self.events(), '')
        self.assertTrue((self.conf / 'sampler/agent.json').exists())

    def test_uninstall_disables_update_without_stopping_backup_worker(self):
        for suffix in ('service', 'timer'):
            (self.units / f'incus-audits-agent-update.{suffix}').touch()
            (self.units / f'incus-audits-remote-backup.{suffix}').touch()
        result = self.wrapper('uninstall-agent', stdin='REMOVE\n')
        self.assertEqual(result.returncode, 0, result.stderr + result.stdout)
        self.assertIn('updater disable --maintenance-lock-fd 9', self.events())
        self.assertIn('disable --now incus-audits-agent-update.timer', self.events())
        self.assertNotIn('stop incus-audits-remote-backup.service', self.events())
        self.assertTrue((self.conf / 'backup-maintenance.lock').exists())

    def test_only_verified_manual_git_revision_replaces_marker(self):
        (self.source / '.git').mkdir()
        args = ['--upgrade', 'native']
        env = {'IA_TEST_MANUAL': 'yes'}
        result = self.install(inherit=False, args=args, extra_env=env)
        self.assertEqual(result.returncode, 0, result.stderr + result.stdout)
        self.assertEqual((self.conf / 'installed-revision').read_text(), 'b' * 40 + '\n')
        self.assertEqual((self.conf / 'installed-revision').stat().st_mode & 0o777, 0o600)
        for override in ({'IA_GIT_REV': 'invalid'}, {'IA_GIT_ORIGIN': 'https://untrusted.invalid/repo'},
                         {'IA_GIT_DIRTY': ' M agent.py'}, {'IA_GIT_FAIL': 'yes'}):
            with self.subTest(env=override):
                self.private('installed-revision', 'b' * 40 + '\n')
                result = self.install(inherit=False, args=args, extra_env=env | override)
                self.assertEqual(result.returncode, 0, result.stderr + result.stdout)
                self.assertEqual((self.conf / 'installed-revision').read_text(), 'unknown\n')
        (self.source / '.git').rmdir()
        self.private('installed-revision', 'b' * 40 + '\n')
        result = self.install(inherit=False, args=args, extra_env=env)
        self.assertEqual(result.returncode, 0, result.stderr + result.stdout)
        self.assertEqual((self.conf / 'installed-revision').read_text(), 'unknown\n')


if __name__ == '__main__':
    unittest.main()
