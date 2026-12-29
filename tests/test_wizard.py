from contextlib import nullcontext, redirect_stderr, redirect_stdout
from io import StringIO
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from deploy import wizard
from audit import auth


class Wizard(unittest.TestCase):
    def test_domain_validation(self):
        self.assertEqual(wizard.domain('Audit.Example.com.'),'audit.example.com')
        for name in ('https://bad.example','a.local:443','example.com/path','localhost',
                     'example.org\nfoo','127.0.0.1','a.-site.org'):
            with self.assertRaises(ValueError):
                wizard.domain(name)
        with self.assertRaises(ValueError):
            wizard.https('http://example.org')

    def test_proxy_credential_migration_is_idempotent_and_private(self):
        with tempfile.TemporaryDirectory() as temp:
            folder = Path(temp)
            path = folder / 'compose.env'
            path.write_text('PG_APP_PASSWORD=test-only\n')
            with patch.object(wizard, 'save', side_effect=lambda file, body, owner: file.write_text(body)) as save:
                wizard.ensure_proxy_token(folder)
                first = path.read_text()
                wizard.ensure_proxy_token(folder)
                self.assertEqual(path.read_text(), first)
                self.assertEqual(save.call_count, 1)
                self.assertEqual(save.call_args.args[2], 0)
            values = dict(line.split('=',1) for line in first.splitlines())
            self.assertRegex(values['IA_PROXY_TOKEN'], r'^[a-f0-9]{64}$')
            self.assertEqual(values['PG_APP_PASSWORD'], 'test-only')
            with self.assertRaises(SystemExit):
                wizard.proxy_token({'IA_PROXY_TOKEN':'bad'})

    def test_migration(self):
        with tempfile.TemporaryDirectory() as temp:
            folder = Path(temp)
            path = folder / 'config.json'
            path.write_text(json.dumps({'ADMIN_PASSWORD': 'test-password-123456', 'AI_MODEL': 'example'}))
            with patch.object(wizard, 'save', side_effect=lambda file, body, owner: file.write_text(body)):
                wizard.update_password(folder, migrate=True)
                first = path.read_text()
                wizard.update_password(folder, migrate=True)
            self.assertEqual(path.read_text(), first)
            cfg = json.loads(first)
            self.assertEqual(cfg['AI_MODEL'], 'example')
            self.assertNotIn('ADMIN_PASSWORD', cfg)
            self.assertTrue(auth.verify(cfg['ADMIN_PASSWORD_HASH'], 'test-password-123456'))

    def test_blank_password_on_install_and_reset(self):
        def save(path, content, owner=0):
            path.write_text(content, encoding='utf8')

        with tempfile.TemporaryDirectory() as temp, patch.object(wizard, 'save', side_effect=save):
            folder = Path(temp)
            for action in (wizard.configure, wizard.update_password):
                tty, logs = StringIO(), StringIO()
                with (patch('builtins.input', side_effect=['audit.example.com', '', '', '']),
                      patch.object(wizard, 'getpass', side_effect=['', '']) as prompt,
                      patch('builtins.open', return_value=nullcontext(tty)) as opened,
                      redirect_stdout(logs), redirect_stderr(logs)):
                    action(folder)
                opened.assert_called_once_with('/dev/tty', 'w', encoding='utf8')
                self.assertEqual(prompt.call_count, 2)
                self.assertIs(prompt.call_args.kwargs['stream'], tty)
                password = tty.getvalue().strip().split('：')[-1]
                self.assertRegex(password, r'^[A-Za-z0-9_-]{16}$')
                self.assertEqual(tty.getvalue().count(password), 1)
                self.assertNotIn(password, logs.getvalue())
                for path in folder.iterdir():
                    self.assertNotIn(password, path.read_text(encoding='utf8'))
                cfg = json.loads((folder / 'config.json').read_text())
                self.assertTrue(auth.verify(cfg['ADMIN_PASSWORD_HASH'], password))

    def test_blank_reset_without_terminal_does_not_overwrite_config(self):
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / 'config.json'
            path.write_text('{}')
            with (patch.object(wizard, 'getpass', return_value=''),
                  patch('builtins.open', side_effect=OSError),
                  patch.object(wizard, 'save') as save,
                  self.assertRaisesRegex(SystemExit, '交互终端')):
                wizard.update_password(path.parent)
            save.assert_not_called()

    def test_install_and_reconfigure(self):
        with tempfile.TemporaryDirectory() as temp:
            directory=Path(temp)
            sample='not-secret-just-testing'
            def save(path,content,owner=0):
                path.write_text(content,encoding='utf8')
            with patch.object(wizard,'save',side_effect=save),patch('builtins.print'):
                with patch('builtins.input',side_effect=['audit.example.com','y','https://dav.example.com/dav','tester','','']),patch.object(wizard,'getpass',side_effect=[sample,sample,sample]):
                    wizard.configure(directory)
                env=(directory/'compose.env').read_text()
                self.assertNotIn(sample,env)
                self.assertEqual(json.loads((directory/'config.json').read_text())['DAV_PASSWORD'],sample)
                with patch('builtins.input',side_effect=['','d','','']),patch.object(wizard,'getpass',return_value=''):
                    wizard.configure(directory)
                self.assertEqual(env,(directory/'compose.env').read_text())
                cfg = json.loads((directory/'config.json').read_text())
                self.assertNotIn('DAV_PASSWORD', cfg)
                self.assertNotIn('ADMIN_PASSWORD', cfg)
                self.assertTrue(auth.verify(cfg['ADMIN_PASSWORD_HASH'], sample))
                new = sample + '2'
                with patch.object(wizard, 'getpass', side_effect=[new, new]):
                    wizard.update_password(directory)
                cfg = json.loads((directory/'config.json').read_text())
                self.assertTrue(auth.verify(cfg['ADMIN_PASSWORD_HASH'], new))
                self.assertFalse(auth.verify(cfg['ADMIN_PASSWORD_HASH'], sample))
                self.assertNotIn(new, str(cfg))
