import io
import json
import os
import stat
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest import mock
from contextlib import redirect_stdout, redirect_stderr

import agent_backup_cli as cli
from agent_backup import BackupConfig, BackupError, BackupResult, WebDAVConfig


def confirmed_result(**changes):
    fields = dict(ok=True, snapshot='confirmed', export='confirmed', upload='confirmed',
                  size_bytes=123, sha256='a' * 64)
    return BackupResult(**dict(fields, **changes))


class BackupCLI(unittest.TestCase):
    def setUp(self):
        self.config = BackupConfig(staging_dir='/var/backups/test', webdav=WebDAVConfig(
            'https://example.invalid/container', 'user', 'private-test-credential'), enabled=True)
        self.target = ('default', 'qa', '11111111-1111-4111-8111-111111111111')

    def test_unresolved_restore_fuse_blocks_manual_backup_before_config_or_input(self):
        with tempfile.TemporaryDirectory() as root, mock.patch.object(cli, 'CONF', Path(root)), \
                mock.patch.object(cli, 'load_config') as read, mock.patch('builtins.input') as ask:
            (Path(root) / 'remote-restore-pending.json').write_text('{}', encoding='utf-8')
            with self.assertRaisesRegex(BackupError, 'restore_requires_local_review'):
                cli.run(*self.target)
            read.assert_not_called()
            ask.assert_not_called()

    def execute(self, args, control, reply):
        with mock.patch.object(cli, 'load_config', return_value=self.config), \
             mock.patch.object(cli, 'control_disabled', side_effect=control), \
             mock.patch.object(cli, 'run_backup', return_value=confirmed_result()) as worker, \
             mock.patch.object(cli, '_save_receipt') as receipt, \
             mock.patch('builtins.input', return_value=reply), \
             redirect_stdout(io.StringIO()) as out, redirect_stderr(io.StringIO()) as err:
            code = cli.run(*args)
            self.assertNotIn('private-test-credential', out.getvalue()+err.getvalue())
            self.assertEqual(receipt.call_count, 2 if worker.called else 0)
            return code, worker

    def test_disabled_control_and_full_confirmation_required(self):
        code, worker = self.execute(self.target, [False], 'BACKUP default/qa')
        self.assertEqual(code, 1); worker.assert_not_called()
        code, worker = self.execute(self.target, [True], 'BACKUP other/qa')
        self.assertEqual(code, 1); worker.assert_not_called()

    def test_worker_only_gets_in_memory_permissions_after_confirmation(self):
        code, worker = self.execute(self.target, [True, True], 'BACKUP default/qa')
        self.assertEqual(code, 0)
        cfg, target = worker.call_args.args
        self.assertTrue(cfg.agent_control_disabled and cfg.exclusive_maintenance)
        self.assertFalse(self.config.agent_control_disabled or self.config.exclusive_maintenance)
        self.assertEqual((target.project,target.name,target.uuid), self.target)

    def test_permission_change_during_confirmation_stops_run(self):
        with self.assertRaisesRegex(BackupError, 'maintenance_exclusion_required'):
            self.execute(self.target, [True, False], 'BACKUP default/qa')

    def test_partial_unsafe_target_rejected(self):
        for args in (('default', None, None), ('default', 'qa;bad', self.target[-1]), ('default','qa','unknown')):
            with self.subTest(args=args), self.assertRaises(BackupError):
                self.execute(args, [True], 'BACKUP default/qa')

    def test_integer_prompt_does_not_accept_out_of_range_or_exponent(self):
        self.assertEqual(cli.int_prompt('limit', 10, 1, 32, lambda _: ''), 10)
        self.assertEqual(cli.int_prompt('limit', 10, 1, 32, lambda _: '12'), 12)
        for data in ('0','33','1e1','-1','１'):
            with self.assertRaises(BackupError): cli.int_prompt('limit',10,1,32,lambda _:data)

    def test_status_hides_credentials(self):
        with mock.patch.object(cli, 'CONFIG') as path, mock.patch.object(cli.os, 'geteuid', create=True, return_value=0), \
             mock.patch.object(cli, 'load_config', return_value=self.config), \
             mock.patch.object(cli, '_read_receipt', return_value={'outcome': 'missing'}), \
             mock.patch.object(cli, 'control_disabled', return_value=True), redirect_stdout(io.StringIO()) as output:
            path.exists.return_value = True
            self.assertEqual(cli.main(['status']),0)
            text=output.getvalue(); self.assertNotIn('private-test-credential',text)
            self.assertNotIn('example.invalid',text)
            self.assertTrue(json.loads(text)['local_control_disabled'])
            self.assertEqual(json.loads(text)['last_run'], {'outcome': 'missing'})


class ReceiptSchema(unittest.TestCase):
    def test_outcomes_from_worker_phases(self):
        cases = (
            (confirmed_result(), 'confirmed'),
            (BackupResult(error='preflight_failed'), 'failed'),
            (BackupResult(snapshot='confirmed', export='failed'), 'partial'),
            (confirmed_result(ok=False, upload='not_attempted', error='dav_failed'), 'partial'),
            (confirmed_result(ok=False, upload='uncertain'), 'uncertain'),
            (confirmed_result(ok=False, recovery='manual_required'), 'uncertain'),
            (confirmed_result(ok=False, cleanup_error='cleanup_failed'), 'uncertain'),
            (confirmed_result(ok=False, recovery_error='recovery_failed'), 'uncertain'),
            (BackupResult(stop='uncertain'), 'uncertain'),
        )
        pending = cli._pending_receipt()
        cli._validate_receipt(pending)
        for result, outcome in cases:
            with self.subTest(outcome=outcome, result=result):
                data = cli._finished_receipt(pending, result)
                cli._validate_receipt(data)
                self.assertEqual(data['outcome'], outcome)
                self.assertEqual(data['started_at'], pending['started_at'])
                self.assertIsNotNone(data['finished_at'])
                self.assertEqual(data['manual_reconcile'], outcome == 'uncertain')
                self.assertEqual(data['size_bytes'], 123 if result.export == 'confirmed' else None)
                self.assertEqual(data['sha256'], 'a' * 64 if result.export == 'confirmed' else None)

    def test_only_private_regular_root_owned_single_link_is_accepted(self):
        valid = dict(st_mode=stat.S_IFREG | 0o600, st_uid=0, st_nlink=1)
        self.assertTrue(cli._private_receipt_file(SimpleNamespace(**valid)))
        for changes in (dict(st_mode=stat.S_IFREG | 0o644), dict(st_uid=123), dict(st_nlink=2),
                        dict(st_mode=stat.S_IFLNK | 0o600), dict(st_mode=stat.S_IFIFO | 0o600),
                        dict(st_mode=stat.S_IFDIR | 0o600)):
            with self.subTest(changes=changes):
                self.assertFalse(cli._private_receipt_file(SimpleNamespace(**dict(valid, **changes))))

    def test_receipt_schema_rejects_inconsistent_or_unbounded_data(self):
        pending = cli._pending_receipt()
        good = cli._finished_receipt(pending, confirmed_result())
        for changes in (dict(version=True), dict(outcome='missing'), dict(outcome='uncertain'),
                        dict(started_at='private-url'), dict(finished_at=None), dict(sha256='x'*64),
                        dict(sha256=None), dict(size_bytes=True), dict(size_bytes=0),
                        dict(size_bytes=1024 * cli.GIB + 1), dict(error='secret'),
                        dict(phases=dict(good['phases'], upload='uncertain')),
                        dict(phases=dict(good['phases'], upload='not_attempted')),
                        dict(phases=dict(good['phases'], other='secret'))):
            with self.subTest(changes=changes), self.assertRaises(ValueError):
                cli._validate_receipt(dict(good, **changes))
        with self.assertRaises(ValueError):
            cli._validate_receipt(dict(pending, outcome='confirmed'))


class ReceiptIO(unittest.TestCase):
    """Actual temp-file I/O; emulate only POSIX metadata/flags on Windows/non-root."""
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory())).resolve()
        self.path = self.root / 'last-run.json'
        self.tmp = self.root / '.last-run.json.tmp'
        if os.name != 'posix' or os.geteuid() != 0:
            self.enterContext(mock.patch.object(cli, 'private_dir', side_effect=lambda path: path))
            self.enterContext(mock.patch.object(cli, '_private_receipt_file', side_effect=lambda info:
                                                stat.S_ISREG(info.st_mode) and info.st_nlink == 1))
        if os.name != 'posix':
            self.enterContext(mock.patch.object(cli.os, 'O_NOFOLLOW', 0, create=True))
            self.enterContext(mock.patch.object(cli.os, 'O_NONBLOCK', 0, create=True))
            self.enterContext(mock.patch.object(cli.os, 'fchmod', create=True))
            self.enterContext(mock.patch.object(cli, '_sync_receipt_directory'))
        self.enterContext(mock.patch.object(cli, 'RECEIPT', self.path))
        self.enterContext(mock.patch.object(cli, 'CONFIG', self.root / 'config.json'))
        self.config = BackupConfig(staging_dir='/var/backups/test', webdav=WebDAVConfig(
            'https://example.invalid/container', 'user', 'private-test-credential'), enabled=True)
        self.target = ('default', 'qa', '11111111-1111-4111-8111-111111111111')

    def write_raw(self, raw):
        self.path.write_bytes(raw)
        self.path.chmod(0o600)

    def status(self, expected=0):
        with mock.patch.object(cli.os, 'geteuid', create=True, return_value=0), \
             redirect_stdout(io.StringIO()) as out, redirect_stderr(io.StringIO()) as err, \
             mock.patch.object(cli, 'run_backup') as worker:
            self.assertEqual(cli.main(['status']), expected)
            worker.assert_not_called()
        self.assertFalse(err.getvalue())
        return json.loads(out.getvalue())

    def invoke(self, worker, expected=0, control=(True, True), reply='BACKUP default/qa'):
        with mock.patch.object(cli, 'load_config', return_value=self.config), \
             mock.patch.object(cli, 'control_disabled', side_effect=control), \
             mock.patch.object(cli, 'run_backup', side_effect=worker) as run, \
             mock.patch('builtins.input', return_value=reply), \
             redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()) as err:
            self.assertEqual(cli.run(*self.target), expected)
            return run.call_count, err.getvalue()

    def test_missing_unavailable_and_status_after_config_removal(self):
        self.assertEqual(self.status(), dict(configured=False, last_run=dict(outcome='missing')))
        for raw in (b'{', b'{}', b'['*2000, b' '*cli.RECEIPT_LIMIT+b'{}',
                    b'{"version":1,"version":1}', b'{"url":"https://example.invalid/secret"}'):
            with self.subTest(raw=raw[:30]):
                self.write_raw(raw)
                self.assertEqual(self.status(1)['last_run'], dict(outcome='unavailable'))
                self.assertEqual(self.path.read_bytes(), raw)  # read-only, never repair
        pending = cli._pending_receipt()
        cli._save_receipt(self.path, pending)
        self.assertEqual(self.status(), dict(configured=False, last_run=pending))
        cli.CONFIG.touch()
        with mock.patch.object(cli, 'load_config', side_effect=BackupError('secret config error')):
            self.assertEqual(self.status(1), dict(configured=None, last_run=pending))
        cli.CONFIG.unlink()
        self.assertEqual(self.status()['last_run'], pending)

    def test_receipt_replaces_prior_success_before_worker_and_sanitizes_final_result(self):
        old = cli._finished_receipt(cli._pending_receipt(), confirmed_result())
        cli._save_receipt(self.path, old)
        pending_seen = []
        def worker(config, target):
            pending = cli._read_receipt(self.path)
            self.assertEqual(pending['outcome'], 'uncertain')
            self.assertIsNone(pending['finished_at'])
            self.assertIsNone(pending['phases'])
            self.assertIsNone(pending['sha256'])
            self.assertTrue(pending['manual_reconcile'])
            pending_seen.append(pending)
            return confirmed_result(ok=False, upload='uncertain', error='raw-error-private-string',
                                    object_name='sensitive-object', snapshot_name='sensitive-snapshot',
                                    initial_status='business-file-contents')
        calls, _ = self.invoke(worker, expected=1)
        self.assertEqual(calls, 1)
        data = cli._read_receipt(self.path)
        self.assertEqual(data['outcome'], 'uncertain')
        self.assertEqual(data['started_at'], pending_seen[0]['started_at'])
        self.assertIsNotNone(data['finished_at'])
        self.assertEqual(data['sha256'], 'a' * 64)
        self.assertEqual(data['size_bytes'], 123)
        self.assertEqual(data['phases']['upload'], 'uncertain')
        self.assertEqual(self.status()['last_run'], data)
        text = self.path.read_text() + json.dumps(self.status())
        for secret in ('private-test-credential', 'example.invalid', 'raw-error-private-string',
                       'sensitive-object', 'sensitive-snapshot', 'business-file-contents', *self.target):
            self.assertNotIn(secret, text)
        self.assertEqual(set(self.root.iterdir()), {self.path})

    def test_completed_results_replace_each_other_without_history(self):
        for result, outcome, code in ((confirmed_result(), 'confirmed', 0),
                                      (BackupResult(snapshot='confirmed', export='failed'), 'partial', 1),
                                      (BackupResult(error='preflight_failed'), 'failed', 1)):
            with self.subTest(outcome=outcome):
                calls, warning = self.invoke(lambda *_: result, expected=code)
                self.assertEqual(calls, 1)
                self.assertNotIn('警告', warning)
                data = self.status()['last_run']
                self.assertEqual(data['outcome'], outcome)
                self.assertIsNotNone(data['finished_at'])
                self.assertEqual(data['sha256'], 'a' * 64 if outcome == 'confirmed' else None)
                self.assertEqual(set(self.root.iterdir()), {self.path})

    def test_invalid_worker_metadata_cannot_be_persisted(self):
        result = confirmed_result(sha256='https://example.invalid/private-test-credential')
        calls, warning = self.invoke(lambda *_: result)
        self.assertEqual(calls, 1)
        self.assertIn('警告', warning)
        self.assertNotIn('private-test-credential', warning)
        data = self.status()['last_run']
        self.assertEqual(data['outcome'], 'uncertain')
        self.assertIsNone(data['finished_at'])
        self.assertIsNone(data['sha256'])

    def test_pre_run_directory_sync_failure_does_not_start_worker(self):
        worker = mock.Mock(return_value=confirmed_result())
        with mock.patch.object(cli, '_sync_receipt_directory', side_effect=OSError('raw-private-error')):
            calls, warning = self.invoke(worker, expected=1)
        self.assertEqual(calls, 0)
        worker.assert_not_called()
        self.assertNotIn('raw-private-error', warning)
        self.assertEqual(self.status()['last_run']['outcome'], 'uncertain')

    def test_refusal_or_cancellation_does_not_replace_previous_receipt(self):
        cli._save_receipt(self.path, cli._finished_receipt(cli._pending_receipt(), confirmed_result()))
        before = self.path.read_bytes()
        worker = mock.Mock(return_value=confirmed_result())
        self.assertEqual(self.invoke(worker, expected=1, control=(False,))[0], 0)
        self.assertEqual(self.invoke(worker, expected=1, control=(True,), reply='CANCEL')[0], 0)
        self.assertEqual(self.path.read_bytes(), before)
        worker.assert_not_called()

    def test_pre_run_write_failure_prevents_worker_and_preserves_previous_receipt(self):
        cli._save_receipt(self.path, cli._finished_receipt(cli._pending_receipt(), confirmed_result()))
        before = self.path.read_bytes()
        worker = mock.Mock(return_value=confirmed_result())
        with mock.patch.object(cli.os, 'replace', side_effect=OSError('raw-private-error')):
            calls, warning = self.invoke(worker, expected=1)
        self.assertEqual(calls, 0)
        worker.assert_not_called()
        self.assertTrue(warning)
        self.assertNotIn('raw-private-error', warning)
        self.assertEqual(self.path.read_bytes(), before)
        self.assertFalse(self.tmp.exists())

    def test_final_write_failure_preserves_uncertainty_and_worker_exit_code(self):
        real_replace = os.replace
        def worker(*_):
            self.assertEqual(cli._read_receipt(self.path)['outcome'], 'uncertain')
            return confirmed_result()
        count = 0
        def replace_once(src, dst):
            nonlocal count
            count += 1
            if count == 2:
                raise OSError('raw-private-error')
            real_replace(src, dst)
        with mock.patch.object(cli.os, 'replace', side_effect=replace_once):
            calls, warning = self.invoke(worker)
        self.assertEqual((calls, count), (1, 2))
        self.assertIn('警告', warning)
        self.assertNotIn('raw-private-error', warning)
        self.assertEqual(self.status()['last_run']['outcome'], 'uncertain')
        self.assertIsNone(self.status()['last_run']['finished_at'])
        self.assertFalse(self.tmp.exists())

    def test_interruption_never_leaves_old_success(self):
        cli._save_receipt(self.path, cli._finished_receipt(cli._pending_receipt(), confirmed_result()))
        with self.assertRaises(KeyboardInterrupt):
            self.invoke(KeyboardInterrupt())
        self.assertEqual(self.status()['last_run']['outcome'], 'uncertain')
        self.assertIsNone(self.status()['last_run']['finished_at'])

    def test_abandoned_temp_reused_but_not_displayed(self):
        self.tmp.write_bytes(b'not a receipt')
        self.tmp.chmod(0o600)
        self.assertEqual(self.status()['last_run'], dict(outcome='missing'))
        cli._save_receipt(self.path, cli._pending_receipt())
        self.assertFalse(self.tmp.exists())
        self.assertEqual(self.status()['last_run']['outcome'], 'uncertain')

    def test_failed_fsync_does_not_replace_receipt(self):
        cli._save_receipt(self.path, cli._pending_receipt())
        before = self.path.read_bytes()
        with mock.patch.object(cli.os, 'fsync', side_effect=OSError('raw-private-error')):
            with self.assertRaises(OSError):
                cli._save_receipt(self.path, cli._finished_receipt(cli._pending_receipt(), confirmed_result()))
        self.assertEqual(self.path.read_bytes(), before)
        self.assertFalse(self.tmp.exists())


@unittest.skipUnless(os.name == 'posix' and os.geteuid() == 0, 'root POSIX receipt filesystem checks')
class ReceiptNativePermissions(unittest.TestCase):
    def test_mode_symlink_hardlink_fifo_and_unsafe_directory(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory).resolve()
            path = root / 'last-run.json'
            data = cli._pending_receipt()
            cli._save_receipt(path, data)
            self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o600)
            self.assertEqual(cli._read_receipt(path), data)
            path.chmod(0o644)
            self.assertEqual(cli._read_receipt(path), dict(outcome='unavailable'))
            with self.assertRaises(BackupError):
                cli._save_receipt(path, data)
            path.chmod(0o600)
            other = root / 'other'
            os.link(path, other)
            self.assertEqual(cli._read_receipt(path), dict(outcome='unavailable'))
            with self.assertRaises(BackupError):
                cli._save_receipt(path, data)
            path.unlink()
            path.symlink_to(other)
            self.assertEqual(cli._read_receipt(path), dict(outcome='unavailable'))
            with self.assertRaises(BackupError):
                cli._save_receipt(path, data)
            path.unlink()
            os.mkfifo(path, 0o600)
            self.assertEqual(cli._read_receipt(path), dict(outcome='unavailable'))
            with self.assertRaises(BackupError):
                cli._save_receipt(path, data)
            path.unlink()
            root.chmod(0o755)
            self.assertEqual(cli._read_receipt(path), dict(outcome='unavailable'))
            with self.assertRaises(BackupError):
                cli._save_receipt(path, data)
            root.chmod(0o700)
            self.assertEqual(cli._read_receipt(path), dict(outcome='missing'))
            tmp = root / '.last-run.json.tmp'
            tmp.symlink_to(other)
            with self.assertRaises(BackupError):
                cli._save_receipt(path, data)
            self.assertTrue(tmp.is_symlink())
            self.assertEqual(json.loads(other.read_bytes()), data)


if __name__ == '__main__':
    unittest.main()
