"""Offline archive deployment checks. No root, live units, workers or network."""
import configparser
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest


DEPLOY = Path(__file__).resolve().parents[1] / 'deploy'
INSTALL = (DEPLOY / 'install.sh').read_text(encoding='utf-8')
WRAPPER = (DEPLOY / 'iaudit').read_text(encoding='utf-8')
UNIT = 'incus-audits-remote-archive'
AUTHORIZE = 'python3 -B remote_archive_worker.py --authorize --maintenance-lock-fd 9'
REVOKE = 'python3 -B remote_archive_worker.py --revoke --maintenance-lock-fd 9'
ENABLE = f'systemctl enable --now {UNIT}.timer'
DISABLE = f'systemctl disable --now {UNIT}.timer'
BASH = shutil.which('bash')
if os.name == 'nt' and shutil.which('git'):
    git_bash = Path(shutil.which('git')).parents[1] / 'bin/bash.exe'
    if git_bash.is_file():
        BASH = str(git_bash)


class ArchiveDeployment(unittest.TestCase):
    def test_host_only_bounded_oneshot(self):
        service = configparser.ConfigParser(interpolation=None)
        service.read(DEPLOY / f'{UNIT}.service', encoding='utf-8')
        self.assertEqual(service['Unit']['ConditionPathExists'], '/etc/incus-audits/remote-archive.json')
        values = service['Service']
        self.assertEqual(values['ExecStart'], '/usr/bin/python3 -B /opt/incus-audits/remote_archive_worker.py')
        for key, value in dict(Type='oneshot', User='root', Group='root', UMask='0077',
                               KillMode='control-group', TimeoutStartSec='25h', StandardOutput='null',
                               StandardError='null', RestrictAddressFamilies='AF_INET AF_INET6',
                               ReadWritePaths='/etc/incus-audits/backup-maintenance.lock').items():
            self.assertEqual(values[key], value)
        self.assertNotIn('EnvironmentFile', values)
        self.assertNotIn('Restart', values)
        timer = configparser.ConfigParser(interpolation=None)
        timer.read(DEPLOY / f'{UNIT}.timer', encoding='utf-8')
        self.assertEqual(timer['Timer']['OnActiveSec'], '30s')
        self.assertEqual(timer['Timer']['OnUnitInactiveSec'], '30s')
        self.assertEqual(timer['Timer']['Unit'], UNIT + '.service')
        self.assertNotIn('Persistent', timer['Timer'])
        self.assertEqual(timer['Install']['WantedBy'], 'timers.target')

    def test_install_and_upgrade_copy_without_arming(self):
        self.assertIn('install -m 644 agent_archive.py remote_archive_worker.py "$base/"', INSTALL)
        self.assertIn('remote-archive}.{service,timer} "$base/deploy/"', INSTALL)
        host = INSTALL.split('cd "$base"\nif [[ $mode != controller ]]; then', 1)[1].split('if [[ $mode == native ]]', 1)[0]
        self.assertIn('install -m 644 deploy/incus-audits-remote-archive.{service,timer} /etc/systemd/system/', host)
        self.assertNotIn('remote-archive.json', INSTALL)
        self.assertNotIn('remote_archive_worker.py --', INSTALL)
        self.assertNotRegex(INSTALL, r'systemctl .*remote-archive')

    def test_runtime_tables_excluded_and_reset_before_api_restart(self):
        dump = WRAPPER.split(' postgres pg_dump ', 1)[1].split('> "$path"', 1)[0].split()
        restore = WRAPPER.split('pg_restore -U postgres', 1)[1].split('"${dc[@]}" start api', 1)[0]
        drop = restore.split('DROP TABLE IF EXISTS ', 1)[1].split(';', 1)[0].split(', ')
        for name in ('remote_archive_workers', 'remote_archive_jobs', 'remote_archive_catalog'):
            self.assertIn('--exclude-table-data=public.' + name, dump)
            self.assertIn('public.' + name, drop)


# The wrapper runs entirely inside a disposable directory. Keep its lock-fd,
# consent-file and shell error-handling logic, substituting all privileged calls.
STUBS = r'''
log() { printf '%s\n' "$*" >> events; }
stat() {
    case ${!#} in
        conf) echo 0:700;;
        conf/remote-archive.json) echo "${GRANT_MODE:-0:600:1}";;
        *) echo 0:600:1;;
    esac
}
flock() {
    [[ $* == '-n 9' && /proc/$$/fd/9 -ef conf/backup-maintenance.lock ]] || exit 90
    log lock
    [[ ${BUSY:-} != yes ]]
}
python3() {
    case $2 in
        -m) echo synthetic.yaml; return 0;;
        -c) return 1;;
    esac
    [[ /proc/$$/fd/9 -ef conf/backup-maintenance.lock ]] || exit 91
    log python3 "$@"
    [[ ${FAIL:-} != "$3" ]] || return 1
    if [[ $2 == remote_archive_worker.py && $3 == --authorize ]]; then : > conf/remote-archive.json; fi
}
systemctl() { log systemctl "$@"; [[ ${FAIL:-} != "$1" ]]; }
docker() { log docker "$@"; }
rm() { log rm "$@"; }
'''


@unittest.skipUnless(BASH, 'requires Bash')
class ArchiveCommands(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.conf = self.root / 'conf'
        self.conf.mkdir()
        self.grant = self.conf / 'remote-archive.json'
        (self.root / 'units').mkdir()
        for suffix in ('service', 'timer'):
            (self.root / 'units' / f'{UNIT}.{suffix}').touch()
        script = WRAPPER.replace('[[ $EUID == 0 ]]', 'true').replace('/opt/incus-audits', '.')
        script = script.replace('/etc/incus-audits', 'conf').replace('/etc/systemd/system', 'units')
        script = script.replace('/usr/local/bin/iaudit', 'iaudit')
        (self.root / 'iaudit').write_text(STUBS + script, encoding='utf-8', newline='\n')

    def call(self, *args, mode='native', ok=True, stdin='', **env):
        (self.conf / 'mode').write_text(mode, encoding='utf-8')
        events = self.root / 'events'
        events.write_bytes(b'')
        proc = subprocess.run([BASH, '--noprofile', '--norc', 'iaudit', *args], cwd=self.root,
                              env=dict(os.environ, BASH_ENV='', **env), input=stdin.encode(),
                              capture_output=True, timeout=10)
        self.assertEqual(proc.returncode == 0, ok, (args, proc.stdout, proc.stderr))
        return events.read_text(encoding='utf-8').splitlines()

    def test_explicit_independent_grant_and_revoke(self):
        for mode in ('native', 'docker'):
            self.assertEqual(self.call('remote-archive-enable', mode=mode), ['lock', AUTHORIZE, ENABLE])
            self.assertEqual(self.call('remote-archive-disable', mode=mode), ['lock', REVOKE, DISABLE])
        self.assertEqual(self.call('menu', stdin='33\n'), ['lock', AUTHORIZE, ENABLE])
        self.assertEqual(self.call('menu', stdin='34\n'), ['lock', REVOKE, DISABLE])

    def test_reject_invalid_role_arguments_busy_or_pending(self):
        for cmd in ('remote-archive-enable', 'remote-archive-disable'):
            self.assertEqual(self.call(cmd, mode='controller', ok=False), [])
            self.assertEqual(self.call(cmd, 'extra', ok=False), [])
            self.assertEqual(self.call(cmd, '--maintenance-lock-fd', '9', ok=False), [])
            self.assertEqual(self.call(cmd, BUSY='yes', ok=False), ['lock'])
        (self.conf / 'remote-restore-pending.json').touch()
        self.grant.touch()
        self.assertEqual(self.call('remote-archive-enable', ok=False), [])
        self.assertEqual(self.call('remote-archive-disable'), ['lock', REVOKE, DISABLE])

    def test_fail_closed(self):
        self.assertEqual(self.call('remote-archive-enable', FAIL='--authorize', ok=False), ['lock', AUTHORIZE])
        self.assertEqual(self.call('remote-archive-enable', FAIL='enable', ok=False),
                         ['lock', AUTHORIZE, ENABLE, REVOKE, DISABLE])
        self.assertEqual(self.call('remote-archive-disable', FAIL='--revoke', ok=False), ['lock', REVOKE, DISABLE])

    def test_pause_and_resume_only_with_own_private_consent(self):
        for name in ('remote-backup.json', 'remote-restore.json'):
            (self.conf / name).touch()
        self.assertNotIn(ENABLE, self.call('start'))
        self.grant.touch()
        for unsafe in ('0:644:1', '1:600:1', '0:600:2'):
            self.assertNotIn(ENABLE, self.call('start', GRANT_MODE=unsafe))
        events = self.call('restart')
        self.assertEqual(events[:3], ['lock', DISABLE, f'systemctl stop {UNIT}.service'])
        self.assertEqual(events[-1], ENABLE)
        self.assertNotIn(AUTHORIZE, events)
        self.assertNotIn(ENABLE, self.call('stop'))
        self.assertTrue(self.grant.is_file())

    def test_config_change_disable_rebind_and_uninstall(self):
        self.grant.touch()
        for cmd, action in (('container-backup-config', 'configure'), ('container-backup-disable', 'disable')):
            prefix = ['lock', 'python3 -B agent_backup_cli.py ' + action]
            self.assertEqual(self.call(cmd, FAIL=action, ok=False), prefix)
            self.assertEqual(self.call(cmd), prefix + [REVOKE, DISABLE])
        self.assertNotIn(REVOKE, self.call('container-backup-status'))
        self.assertNotIn(REVOKE, self.call('rebind', FAIL='--config', ok=False))
        self.assertEqual(self.call('rebind')[2:4], [REVOKE, DISABLE])
        events = self.call('uninstall-agent', stdin='REMOVE\n')
        self.assertLess(events.index(REVOKE), events.index(DISABLE))
        self.assertLess(events.index(DISABLE), events.index(f'rm -f -- units/{UNIT}.service units/{UNIT}.timer'))
        self.assertNotIn(f'systemctl stop {UNIT}.service', events)
