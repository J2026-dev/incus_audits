"""Offline tests: no Incus daemon, subprocess execution, or network access."""
from contextlib import contextmanager
from dataclasses import asdict, replace
import hashlib
import json
import os
from pathlib import Path
import ssl
import subprocess
import tempfile
import unittest
from unittest.mock import Mock, patch

import agent_backup as backup


UUID = 'd4b2be52-8000-4ef4-a836-96d1cbf275b5'
TARGET = backup.BackupTarget('tenant-a', 'container-1', UUID)
PAYLOAD = b'\x1f\x8b' + b'x' * (backup.CHUNK * 2 + 7)


class Fixture:
    """Script the CLI at its argv/stream boundary and HTTP at connection boundary."""
    def __init__(self, owner, status='Running'):
        self.owner = owner
        self.root = Path(owner.enterContext(tempfile.TemporaryDirectory()))
        self.config = backup.BackupConfig(str(self.root), backup.WebDAVConfig(
            'https://backup.example:8443/private/archive/', 'backup-user', 'DAV_SECRET'),
            enabled=True, agent_control_disabled=True, exclusive_maintenance=True,
            incus_binary=str(self.root / 'incus'), max_bytes=len(PAYLOAD) * 2, reserve_bytes=1)
        self.status = status
        self.stamp = '2026-05-01T12:34:56Z'
        self.uuid = UUID
        self.cfg = {}
        self.expanded = {}
        self.extra = {}
        self.snapshots = ['/1.0/instances/container-1/snapshots/user-owned']
        self.version = b'6.0.6\n'
        self.server = dict(auth='trusted', environment=dict(server='incus', server_clustered=False),
                           api_extensions=['direct_backup'])
        self.commands = []
        self.events = []
        self.query_count = 0
        self.before_query = lambda: None
        self.after_stop = lambda: None
        self.after_snapshot = lambda: None
        self.after_export = lambda: None
        self.after_start = lambda: None
        self.payload = PAYLOAD
        self.http = Mock()
        self.http.getresponse.return_value.status = 201
        self.http.connect.side_effect = lambda: self.events.append(('connect', self.status))
        self.http.send.side_effect = self.send
        self.sent = bytearray()
        self.connection = owner.enterContext(patch.object(backup.http.client, 'HTTPSConnection', return_value=self.http))
        owner.enterContext(patch.object(backup, '_pipe', side_effect=self.pipe))
        owner.enterContext(patch.object(backup, '_stage', side_effect=self.stage))
        owner.enterContext(patch.object(backup.os, 'O_NOFOLLOW', 0, create=True))
        owner.enterContext(patch.object(backup, '_space'))

    @contextmanager
    def stage(self, _):
        with tempfile.TemporaryDirectory(dir=self.root) as value:
            yield Path(value)

    def item(self):
        return dict(project=TARGET.project, name=TARGET.name, type='container', ephemeral=False,
                    stateful=False, status=self.status, status_code={'Running': 103, 'Stopped': 102}[self.status],
                    config=dict({'volatile.uuid': self.uuid}, **self.cfg),
                    expanded_config=dict({'volatile.uuid': self.uuid}, **self.cfg, **self.expanded),
                    expanded_devices={'root': {'type': 'disk', 'path': '/', 'pool': 'default'}},
                    last_used_at=self.stamp) | self.extra

    def pipe(self, argv, env, cwd, seconds, consume):
        self.commands.append(argv[:])
        self.owner.assertIsInstance(argv, list)
        self.owner.assertEqual(argv[:2], [self.config.incus_binary, '--force-local'])
        self.owner.assertNotIn('DAV_SECRET', repr((argv, env)))
        self.owner.assertEqual(set(env), {'PATH', 'HOME', 'INCUS_CONF', 'LC_ALL'})
        self.owner.assertEqual(Path(env['INCUS_CONF']).parent, cwd)
        self.owner.assertGreater(seconds, 0)
        action = argv[2]
        if action == '--version':
            consume(self.version)
            return
        if action == 'query':
            if argv[3] == 'local:/1.0':
                item = self.server
            elif '/snapshots?' in argv[3]:
                item = self.snapshots
            else:
                self.owner.assertEqual(argv[3], 'local:/1.0/instances/container-1?project=tenant-a')
                self.query_count += 1
                self.before_query()
                item = self.item()
            consume(json.dumps(item).encode())
            return
        self.events.append((action, self.status))
        self.owner.assertEqual(argv[-2:], ['--project', TARGET.project])
        self.owner.assertNotIn('--force', argv)
        if action == 'stop':
            self.status = 'Stopped'
            self.after_stop()
        elif action == 'snapshot':
            self.owner.assertEqual(argv[3:5], ['create', 'local:' + TARGET.name])
            self.owner.assertIn('--no-expiry', argv)
            self.snapshots.append('/1.0/instances/container-1/snapshots/' + argv[5])
            self.after_snapshot()
        elif action == 'export':
            self.owner.assertEqual(argv[3:5], ['local:' + TARGET.name, '-'])
            for forbidden in ('--instance-only', '--optimized-storage', '--root-only'):
                self.owner.assertNotIn(forbidden, argv)
            for i in range(0, len(self.payload), backup.CHUNK):
                consume(self.payload[i:i + backup.CHUNK])
            self.after_export()
        elif action == 'start':
            self.status = 'Running'
            self.after_start()
        else:
            self.owner.fail('unexpected mutation ' + action)

    def send(self, chunk):
        self.owner.assertLessEqual(len(chunk), backup.CHUNK)
        self.sent.extend(chunk)

    def go(self, target=TARGET, **kwargs):
        result = backup.run_backup(self.config, target, **kwargs)
        self.owner.assertEqual(list(self.root.iterdir()), [])
        text = repr(asdict(result)) + repr(self.config)
        for secret in ('DAV_SECRET', 'backup-user', 'backup.example', 'private/archive'):
            self.owner.assertNotIn(secret, text)
        return result

    def actions(self):
        return [a for a, _ in self.events]


class LifecycleTests(unittest.TestCase):
    def test_running_full_workflow_recovers_before_transfer(self):
        f = Fixture(self)
        result = f.go()
        self.assertTrue(result.ok, result)
        self.assertEqual(f.events, [('stop', 'Running'), ('snapshot', 'Stopped'), ('export', 'Stopped'),
                                    ('start', 'Stopped'), ('connect', 'Running')])
        self.assertEqual((result.stop, result.snapshot, result.export, result.recovery, result.upload),
                         ('confirmed',) * 5)
        self.assertEqual((result.initial_status, result.observed_status), ('Running', 'Running'))
        self.assertEqual(result.size_bytes, len(PAYLOAD))
        self.assertEqual(result.sha256, hashlib.sha256(PAYLOAD).hexdigest())
        self.assertRegex(result.snapshot_name, r'^ia-backup-[0-9a-f]{32}$')
        self.assertRegex(result.object_name, r'^ia-backup-[0-9a-f]{64}\.tar\.gz$')
        self.assertEqual(len(f.snapshots), 2)
        self.assertEqual(f.sent, PAYLOAD)
        f.http.putrequest.assert_called_once_with('PUT', '/private/archive/' + result.object_name,
                                                 skip_accept_encoding=True)
        f.http.putheader.assert_any_call('Content-Length', str(len(PAYLOAD)))
        f.http.putheader.assert_any_call('If-None-Match', '*')
        self.assertEqual(f.connection.call_args.args, ('backup.example', 8443))
        ctx = f.connection.call_args.kwargs['context']
        self.assertTrue(ctx.check_hostname)
        self.assertEqual(ctx.verify_mode, ssl.CERT_REQUIRED)
        self.assertGreaterEqual(ctx.minimum_version, ssl.TLSVersion.TLSv1_2)
        f.http.getresponse.return_value.read.assert_not_called()

    def test_stopped_only_permission_rechecks_live_status_before_mutation(self):
        f = Fixture(self)
        result = f.go(allow_stop=False)
        self.assertFalse(result.ok)
        self.assertEqual(result.error, 'running_stop_not_authorized')
        self.assertEqual(result.observed_status, 'Running')
        self.assertEqual(f.actions(), [])
        f.connection.assert_not_called()

    def test_already_stopped_never_starts(self):
        f = Fixture(self, 'Stopped')
        result = f.go(allow_stop=False)
        self.assertTrue(result.ok, result)
        self.assertEqual(f.actions(), ['snapshot', 'export', 'connect'])
        self.assertEqual(result.recovery, 'not_needed')
        self.assertEqual(result.observed_status, 'Stopped')

    def test_opt_in_and_maintenance_gate(self):
        f = Fixture(self)
        config = f.config
        for change, error in (({'enabled': False}, 'backup_disabled'),
                              ({'agent_control_disabled': False}, 'maintenance_exclusion_required'),
                              ({'exclusive_maintenance': False}, 'maintenance_exclusion_required'),
                              ({'agent_control_disabled': 1}, 'maintenance_exclusion_required')):
            with self.subTest(change=change):
                f.config = replace(config, **change)
                self.assertEqual(f.go().error, error)
        self.assertEqual(f.commands, [])

    def test_persistent_config_validation_is_separate_from_execution(self):
        f = Fixture(self)
        persistent = replace(f.config, enabled=False, agent_control_disabled=False, exclusive_maintenance=False)
        backup.validate_config(persistent)
        backup.validate_config(replace(persistent, enabled=True))
        for flag in ('agent_control_disabled', 'exclusive_maintenance'):
            with self.assertRaisesRegex(backup.BackupError, 'persisted_maintenance_flags'):
                backup.validate_config(replace(persistent, **{flag: True}))
        f.config = replace(persistent, enabled=True)
        self.assertEqual(f.go().error, 'maintenance_exclusion_required')
        self.assertEqual(f.commands, [])
        self.assertEqual(backup.BackupConfig.__dataclass_fields__['incus_binary'].default, '/usr/bin/incus')

    def test_invalid_target_and_limits_before_incus(self):
        f = Fixture(self)
        for target in (replace(TARGET, name='remote:bad'), replace(TARGET, project='--all'),
                       replace(TARGET, name='a/snap'), replace(TARGET, uuid='bad'),
                       replace(TARGET, uuid=UUID.upper())):
            self.assertEqual(f.go(target).error, 'invalid_target')
        f.config = replace(f.config, max_bytes=-1)
        self.assertEqual(f.go().error, 'invalid_limits')
        self.assertEqual(f.commands, [])

    def test_refuses_cluster_and_legacy_backup(self):
        f = Fixture(self)
        f.version = b'6.0.5'
        self.assertEqual(f.go().error, 'unsupported_incus_client')
        f.version = b'6.22'
        f.server['environment']['server_clustered'] = True
        self.assertEqual(f.go().error, 'standalone_local_required')
        f.server['environment']['server_clustered'] = False
        f.server['api_extensions'] = []
        self.assertEqual(f.go().error, 'direct_backup_required')
        self.assertEqual(f.actions(), [])

    def test_unsafe_instance_types_identity_and_protections(self):
        f = Fixture(self)
        for extra, error in (({'ephemeral': True}, 'unsupported_instance'),
                             ({'stateful': True}, 'unsupported_instance'),
                             ({'type': 'virtual-machine'}, 'unsupported_instance'),
                             ({'project': 'other'}, 'identity_mismatch'),
                             ({'expanded_devices': {'root': {'type': 'disk', 'path': '/', 'pool': 'p'},
                                                    'data': {'type': 'disk', 'path': '/data'}}},
                              'external_or_unsupported_storage')):
            f.extra = extra
            self.assertEqual(f.go().error, error)
        f.extra = {}
        for key in ('security.protection.start', 'user.incus-audits.ban', 'user.incus-audits.auto-snapshot', 'raw.lxc'):
            f.expanded = {key: 'true'}
            self.assertEqual(f.go().error, 'protected_or_unsupported_instance')
        self.assertEqual(f.actions(), [])

    def test_snapshot_limit_and_staging_space_precede_stop(self):
        f = Fixture(self)
        f.config = replace(f.config, max_snapshots=1)
        self.assertEqual(f.go().error, 'snapshot_limit')
        f.config = replace(f.config, max_snapshots=32)
        with patch.object(backup, '_space', side_effect=backup.BackupError('staging_space')):
            self.assertEqual(f.go().error, 'staging_space')
        self.assertEqual(f.actions(), [])

    def test_identity_changed_before_stop(self):
        f = Fixture(self)
        def change():
            if f.query_count == 2:
                f.uuid = 'replacement'
        f.before_query = change
        result = f.go()
        self.assertEqual(result.error, 'identity_mismatch')
        self.assertEqual(f.actions(), [])

    def test_stop_timeout_may_have_stopped_but_no_restart(self):
        f = Fixture(self)
        f.after_stop = Mock(side_effect=backup.BackupError('incus_timeout'))
        result = f.go()
        self.assertFalse(result.ok)
        self.assertEqual((result.stop, result.recovery, result.observed_status),
                         ('uncertain', 'manual_required', 'Stopped'))
        self.assertEqual(f.actions(), ['stop'])

    def test_snapshot_timeout_never_starts_or_exports(self):
        f = Fixture(self)
        f.after_snapshot = Mock(side_effect=backup.BackupError('incus_timeout'))
        result = f.go()
        self.assertEqual((result.stop, result.snapshot, result.export, result.recovery),
                         ('confirmed', 'uncertain', 'not_attempted', 'manual_required'))
        self.assertEqual(f.actions(), ['stop', 'snapshot'])
        self.assertEqual(len(f.snapshots), 2)

    def test_new_protection_after_export_blocks_start_and_upload(self):
        f = Fixture(self)
        f.after_export = lambda: f.expanded.update({'user.incus-audits.ban': 'pending'})
        result = f.go()
        self.assertEqual(result.error, 'protected_or_unsupported_instance')
        self.assertEqual(result.recovery, 'manual_required')
        self.assertEqual(f.actions(), ['stop', 'snapshot', 'export'])

    def test_final_revalidation_before_start_rejects_new_protection(self):
        f = Fixture(self)
        def change():
            if f.query_count == 8:
                f.cfg['security.protection.start'] = 'true'
        f.before_query = change
        result = f.go()
        self.assertFalse(result.ok)
        self.assertEqual(result.export, 'confirmed')
        self.assertEqual(result.recovery_error, 'protected_or_unsupported_instance')
        self.assertEqual(f.actions(), ['stop', 'snapshot', 'export'])

    def test_external_config_change_before_restart_is_not_ignored(self):
        f = Fixture(self)
        f.after_export = lambda: f.cfg.update({'limits.cpu': '2'})
        result = f.go()
        self.assertEqual(result.error, 'lifecycle_changed')
        self.assertTrue(result.manual_reconcile)
        self.assertEqual(f.actions(), ['stop', 'snapshot', 'export'])

    def test_snapshot_must_be_visible_before_export(self):
        f = Fixture(self, 'Stopped')
        f.after_snapshot = lambda: f.snapshots.pop()
        result = f.go()
        self.assertEqual(result.error, 'snapshot_unconfirmed')
        self.assertTrue(result.manual_reconcile)
        self.assertEqual(f.actions(), ['snapshot'])

    def test_transient_identity_mismatch_is_latched(self):
        f = Fixture(self)
        def change():
            if f.query_count == 5:
                f.uuid = 'replacement'
            elif f.query_count > 5:
                f.uuid = UUID
        f.before_query = change
        result = f.go()
        self.assertEqual(result.error, 'identity_mismatch')
        self.assertEqual(result.recovery, 'manual_required')
        self.assertNotIn('start', f.actions())
        self.assertNotIn('connect', f.actions())

    def test_export_limit_uncertain_and_no_transfer(self):
        f = Fixture(self)
        f.config = replace(f.config, max_bytes=backup.CHUNK)
        result = f.go()
        self.assertEqual(result.error, 'export_size_limit')
        self.assertEqual(result.export, 'uncertain')
        self.assertEqual(result.recovery, 'manual_required')
        self.assertEqual(f.actions(), ['stop', 'snapshot', 'export'])

    def test_completed_but_invalid_export_restores(self):
        f = Fixture(self)
        f.payload = b'not a gzip archive'
        result = f.go()
        self.assertEqual(result.error, 'invalid_export')
        self.assertEqual(result.recovery, 'confirmed')
        self.assertEqual(f.actions(), ['stop', 'snapshot', 'export', 'start'])

    def test_failed_restart_still_reports_completed_backup(self):
        f = Fixture(self)
        f.after_start = Mock(side_effect=backup.BackupError('incus_timeout'))
        result = f.go()
        self.assertFalse(result.ok)
        self.assertEqual((result.export, result.upload, result.recovery, result.observed_status),
                         ('confirmed', 'confirmed', 'manual_required', 'Running'))
        self.assertEqual(result.recovery_error, 'incus_timeout')
        self.assertEqual(f.actions().count('start'), 1)

    def test_http_redirect_conflict_and_disconnect_not_retried(self):
        for status in (307, 412, 500, 204):
            with self.subTest(status=status):
                # New fixture per subtest to avoid overlapping patch scopes.
                with self.subTest(mode='http'):
                    f = Fixture(self, 'Stopped')
                    f.http.getresponse.return_value.status = status
                    result = f.go()
                    self.assertFalse(result.ok)
                    self.assertEqual((result.upload, result.http_status), ('uncertain', status))
                    f.connection.assert_called_once()
                    self.assertEqual(f.actions(), ['snapshot', 'export', 'connect'])

    def test_tls_failure_before_sending_credentials(self):
        f = Fixture(self)
        f.http.connect.side_effect = ssl.SSLCertVerificationError('secret diagnostic')
        result = f.go()
        self.assertEqual(result.error, 'webdav_io')
        self.assertEqual(result.upload, 'not_attempted')
        self.assertEqual(result.recovery, 'confirmed')
        f.http.putheader.assert_not_called()
        f.http.send.assert_not_called()
        self.assertNotIn('secret diagnostic', repr(result))

    def test_disconnect_during_body_is_uncertain(self):
        f = Fixture(self)
        f.http.send.side_effect = OSError('secret diagnostic')
        result = f.go()
        self.assertEqual((result.error, result.upload, result.recovery),
                         ('webdav_io', 'uncertain', 'confirmed'))
        f.connection.assert_called_once()

    def test_rejects_unsafe_dav_urls_before_incus(self):
        f = Fixture(self)
        config = f.config
        for url in ('http://backup.example/x', 'https://user:pass@backup.example/x',
                    'https://backup.example/../x', 'https://backup.example/%2e%2e',
                    'https://backup.example/x?k=secret', 'https://backup.example/x#secret',
                    'https://backup.example/a//b'):
            f.config = replace(config, webdav=replace(config.webdav, url=url))
            self.assertEqual(f.go().error, 'invalid_webdav_config')
        self.assertEqual(f.commands, [])


class TransportTests(unittest.TestCase):
    def test_subprocess_argv_no_shell_and_bounded_chunks(self):
        proc = Mock()
        proc.__enter__ = Mock(return_value=proc)
        proc.__exit__ = Mock(return_value=False)
        proc.wait.return_value = 0
        proc.poll.return_value = 0
        selector = Mock()
        selector.__enter__ = Mock(return_value=selector)
        selector.__exit__ = Mock(return_value=False)
        selector.select.return_value = [object()]
        chunks = []
        with patch.object(backup.subprocess, 'Popen', return_value=proc) as spawn, \
             patch.object(backup.selectors, 'DefaultSelector', return_value=selector), \
             patch.object(backup.os, 'read', side_effect=[b'a', b'b', b'']) as read:
            backup._pipe(['/usr/bin/incus', 'query'], {}, '/tmp', 10, chunks.append)
        self.assertEqual(chunks, [b'a', b'b'])
        self.assertTrue(all(c.args[1] == backup.CHUNK for c in read.call_args_list))
        self.assertEqual(spawn.call_args.args[0], ['/usr/bin/incus', 'query'])
        self.assertIs(spawn.call_args.kwargs['shell'], False)
        self.assertEqual(spawn.call_args.kwargs['stderr'], subprocess.DEVNULL)

    def test_consumer_limit_kills_client_without_waiting_for_full_stream(self):
        proc = unittest.mock.MagicMock()
        proc.poll.return_value = None
        selector = unittest.mock.MagicMock()
        selector.__enter__.return_value = selector
        selector.select.return_value = [object()]
        with patch.object(backup.subprocess, 'Popen', return_value=proc), \
             patch.object(backup.selectors, 'DefaultSelector', return_value=selector), \
             patch.object(backup.os, 'read', return_value=b'x') as read:
            with self.assertRaisesRegex(backup.BackupError, 'export_size_limit'):
                backup._pipe(['incus'], {}, '/tmp', 1, Mock(side_effect=backup.BackupError('export_size_limit')))
        read.assert_called_once()
        proc.kill.assert_called_once()
        proc.wait.assert_called_once_with(timeout=5)
        proc.stdout.close.assert_called_once()

    def test_timed_out_client_is_killed(self):
        proc = unittest.mock.MagicMock()
        proc.__enter__.return_value = proc
        proc.poll.return_value = None
        selector = unittest.mock.MagicMock()
        selector.__enter__.return_value = selector
        selector.select.return_value = []
        with patch.object(backup.subprocess, 'Popen', return_value=proc), \
             patch.object(backup.selectors, 'DefaultSelector', return_value=selector):
            with self.assertRaisesRegex(backup.BackupError, '^incus_timeout$'):
                backup._pipe(['incus'], {}, '/tmp', 1, lambda _: None)
        proc.kill.assert_called_once()
        proc.wait.assert_called_once_with(timeout=5)


@unittest.skipUnless(os.name == 'posix', 'native staging/config requires POSIX')
class LocalFileTests(unittest.TestCase):
    def test_private_stage_lock_and_cleanup(self):
        with tempfile.TemporaryDirectory() as path:
            path = str(Path(path).resolve())
            with backup._stage(path) as stage:
                self.assertEqual(stage.stat().st_mode & 0o777, 0o700)
                with self.assertRaisesRegex(backup.BackupError, 'backup_busy'):
                    with backup._stage(path):
                        pass
            self.assertFalse(stage.exists())
            os.chmod(path, 0o755)
            with self.assertRaisesRegex(backup.BackupError, 'unsafe_staging'):
                with backup._stage(path):
                    pass

    def test_independent_config_file_permission_and_schema(self):
        with tempfile.TemporaryDirectory() as path:
            root = Path(path).resolve()
            file = root / 'backup.json'
            file.write_text(json.dumps(dict(staging_dir=str(root), enabled=True,
                                           webdav=dict(url='https://backup.example/dav', username='backup', password='secret'))))
            file.chmod(0o600)
            config = backup.load_config(file)
            self.assertTrue(config.enabled)
            self.assertFalse(config.agent_control_disabled)
            self.assertFalse(config.exclusive_maintenance)
            self.assertNotIn('secret', repr(config))
            data = json.loads(file.read_text())
            data['agent_control_disabled'] = True
            file.write_text(json.dumps(data))
            with self.assertRaisesRegex(backup.BackupError, 'persisted_maintenance_flags'):
                backup.load_config(file)
            file.chmod(0o644)
            with self.assertRaisesRegex(backup.BackupError, 'unsafe_backup_config'):
                backup.load_config(file)


if __name__ == '__main__':
    unittest.main()
