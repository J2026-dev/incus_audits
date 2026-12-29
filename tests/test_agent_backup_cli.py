import io
import json
import tempfile
import unittest
from pathlib import Path
from unittest import mock
from contextlib import redirect_stdout, redirect_stderr

import agent_backup_cli as cli
from agent_backup import BackupConfig, BackupError, BackupResult, WebDAVConfig


class BackupCLI(unittest.TestCase):
    def setUp(self):
        self.config = BackupConfig(staging_dir='/var/backups/test', webdav=WebDAVConfig(
            'https://example.invalid/container', 'user', 'private-test-credential'), enabled=True)
        self.target = ('default', 'qa', '11111111-1111-4111-8111-111111111111')

    def execute(self, args, control, reply):
        with mock.patch.object(cli, 'load_config', return_value=self.config), \
             mock.patch.object(cli, 'control_disabled', side_effect=control), \
             mock.patch.object(cli, 'run_backup', return_value=BackupResult(ok=True)) as worker, \
             mock.patch('builtins.input', return_value=reply), \
             redirect_stdout(io.StringIO()) as out, redirect_stderr(io.StringIO()) as err:
            code = cli.run(*args)
            self.assertNotIn('private-test-credential', out.getvalue()+err.getvalue())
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
             mock.patch.object(cli, 'control_disabled', return_value=True), redirect_stdout(io.StringIO()) as output:
            path.exists.return_value = True
            self.assertEqual(cli.main(['status']),0)
            text=output.getvalue(); self.assertNotIn('private-test-credential',text)
            self.assertNotIn('example.invalid',text)
            self.assertTrue(json.loads(text)['local_control_disabled'])


if __name__ == '__main__':
    unittest.main()
