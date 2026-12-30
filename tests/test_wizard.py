from contextlib import nullcontext, redirect_stderr, redirect_stdout
from io import StringIO
import json
import shlex
import subprocess
import warnings
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from deploy import wizard
from audit import administrators, auth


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
            path.write_text(json.dumps({'ADMIN_PASSWORD': 'test-password-123456', 'AI_MODEL': 'example',
                                        'ADMIN_USERNAME': 'not-a-legacy-account'}))
            with patch.object(wizard, 'save', side_effect=lambda file, body, owner: file.write_text(body)):
                wizard.update_password(folder, migrate=True)
                first = path.read_text()
                wizard.update_password(folder, migrate=True)
            self.assertEqual(path.read_text(), first)
            cfg = json.loads(first)
            self.assertEqual(cfg['AI_MODEL'], 'example')
            self.assertEqual(cfg['ADMIN_USERNAME'], administrators.DEFAULT_USERNAME)
            self.assertNotIn('ADMIN_PASSWORD', cfg)
            self.assertTrue(auth.verify(cfg['ADMIN_PASSWORD_HASH'], 'test-password-123456'))

    def test_blank_password_on_install_and_reset(self):
        def save(path, content, owner=0):
            path.write_text(content, encoding='utf8')

        for reset in (False, True):
            with (self.subTest(reset=reset), tempfile.TemporaryDirectory() as temp,
                  patch.object(wizard, 'save', side_effect=save) as saved,
                  patch.object(wizard.subprocess, 'run') as run,
                  patch.object(wizard.network, 'check_ports')):
                folder = Path(temp)
                tty, logs = StringIO(), StringIO()
                with (patch('builtins.input', side_effect=['audit.example.com', '', '', '', '', '']),
                      patch.object(wizard, 'getpass', side_effect=['', '']) as prompt,
                      patch('builtins.open', return_value=nullcontext(tty)) as opened,
                      redirect_stdout(logs), redirect_stderr(logs)):
                    (wizard.reset_password if reset else wizard.configure)(folder)
                opened.assert_called_once_with('/dev/tty', 'w', encoding='utf8')
                self.assertEqual(prompt.call_count, 2)
                self.assertIs(prompt.call_args.kwargs['stream'], tty)
                password = tty.getvalue().strip().split('：')[-1]
                self.assertRegex(password, r'^[A-Za-z0-9_-]{16}$')
                self.assertEqual(tty.getvalue().count(password), 1)
                self.assertNotIn(password, logs.getvalue())
                for path in folder.iterdir():
                    self.assertNotIn(password, path.read_text(encoding='utf8'))
                if reset:
                    self.assertEqual(run.call_args.kwargs['input'], (password + '\n').encode('utf8'))
                    saved.assert_not_called()
                else:
                    run.assert_not_called()
                    cfg = json.loads((folder / 'config.json').read_text())
                    self.assertEqual(cfg['ADMIN_USERNAME'], administrators.DEFAULT_USERNAME)
                    self.assertTrue(auth.verify(cfg['ADMIN_PASSWORD_HASH'], password))

    def test_reset_sends_only_one_utf8_line_to_existing_container_as_root(self):
        with tempfile.TemporaryDirectory() as temp:
            folder = Path(temp)
            path = folder / 'config.json'
            before = b'{"ADMIN_USERNAME":"old-name","ADMIN_PASSWORD_HASH":"unchanged"}'
            path.write_bytes(before)
            password = '  literal-$value-\\-密码-🔑  '
            for supplied, expected in (((), administrators.DEFAULT_USERNAME), ((' Custom-Admin ',), 'custom-admin')):
                with (self.subTest(username=expected),
                      patch.object(wizard, 'getpass', side_effect=[password, password]),
                      patch.object(wizard.subprocess, 'run') as run):
                    wizard.reset_password(folder, *supplied)
                run.assert_called_once_with(
                    ['docker', 'compose', '--env-file', str(folder / 'compose.env'), '-f', 'compose.yaml', '-f', 'compose.https.yaml',
                     'exec', '--user', '0', '-T', 'api', 'python', '/app/controller.py',
                     '--reset-admin-password', expected],
                    input=(password + '\n').encode('utf8'), check=True)
                self.assertEqual(path.read_bytes(), before)

    def test_invalid_reset_username_is_rejected_before_asking_password(self):
        with (patch.object(wizard, 'getpass') as prompt, patch.object(wizard.subprocess, 'run') as run,
              self.assertRaisesRegex(SystemExit, '用户名')):
            wizard.reset_password(Path('unused'), 'bad/name')
        prompt.assert_not_called()
        run.assert_not_called()

    def test_password_prompt_limits_and_rejects_line_delimiters(self):
        valid = '密' * 1024
        with (patch.object(wizard, 'getpass', side_effect=[valid + 'x', 'x' * 16 + '\r',
                                                          'x' * 16 + '\n', 'x' * 16 + '\0', valid, valid]),
              redirect_stdout(StringIO())):
            self.assertEqual(wizard.prompt_password(), valid)

    def test_reset_without_secure_terminal_never_execs(self):
        def echo_fallback(*args, **kwargs):
            warnings.warn('password would echo', wizard.GetPassWarning)

        with tempfile.TemporaryDirectory() as temp, patch.object(wizard.subprocess, 'run') as run:
            folder = Path(temp)
            for prompt in (lambda _: '', echo_fallback):
                with (patch.object(wizard, 'getpass', side_effect=prompt),
                      patch('builtins.open', side_effect=OSError),
                      self.assertRaisesRegex(SystemExit, '交互终端')):
                    wizard.reset_password(folder)
            run.assert_not_called()

    def test_reset_container_failure_is_not_reported_as_success(self):
        with (patch.object(wizard, 'prompt_password', return_value='nothing-sensitive-in-errors'),
              patch.object(wizard.subprocess, 'run', side_effect=subprocess.CalledProcessError(1, 'docker')),
              self.assertRaisesRegex(SystemExit, '重置失败')):
            wizard.reset_password(Path('unused'))

    def test_local_backup_excludes_administrator_schema_and_data(self):
        script = (Path(wizard.__file__).parent / 'iaudit').read_text(encoding='utf8').replace('\\\n', '')
        dump, = (shlex.split(line) for line in script.splitlines() if ' postgres pg_dump ' in line)
        self.assertIn('--exclude-table=public.administrators', dump)
        self.assertNotIn('--exclude-table-data=public.administrators', dump)

    def test_install_and_reconfigure(self):
        with tempfile.TemporaryDirectory() as temp:
            directory=Path(temp)
            sample='not-secret-just-testing'
            def save(path,content,owner=0):
                path.write_text(content,encoding='utf8')
            with patch.object(wizard,'save',side_effect=save),patch('builtins.print'),patch.object(wizard.network,'check_ports'):
                with patch('builtins.input',side_effect=['audit.example.com','','bad/name',' Custom-Admin ','y','https://dav.example.com/dav','tester','','']),patch.object(wizard,'getpass',side_effect=[sample,sample,sample]):
                    wizard.configure(directory)
                env=(directory/'compose.env').read_text()
                self.assertNotIn(sample,env)
                self.assertEqual(json.loads((directory/'config.json').read_text())['DAV_PASSWORD'],sample)
                path = directory / 'config.json'
                initial = json.loads(path.read_text())
                self.assertEqual(initial['ADMIN_USERNAME'], 'custom-admin')
                with (patch('builtins.input', side_effect=['', '', 'd', '', '']),
                      patch.object(wizard, 'getpass') as prompt):
                    wizard.configure(directory)
                prompt.assert_not_called()
                self.assertEqual(env, (directory/'compose.env').read_text())
                cfg = json.loads(path.read_text())
                self.assertNotIn('DAV_PASSWORD', cfg)
                self.assertNotIn('ADMIN_PASSWORD', cfg)
                self.assertEqual(cfg['ADMIN_USERNAME'], 'custom-admin')
                self.assertEqual(cfg['ADMIN_PASSWORD_HASH'], initial['ADMIN_PASSWORD_HASH'])
                self.assertTrue(auth.verify(cfg['ADMIN_PASSWORD_HASH'], sample))
                # A legacy hash-only configuration must not prompt for a username.
                del cfg['ADMIN_USERNAME']
                path.write_text(json.dumps(cfg))
                with (patch('builtins.input', side_effect=['', '', '', '', '']),
                      patch.object(wizard, 'getpass') as prompt):
                    wizard.configure(directory)
                prompt.assert_not_called()
                legacy = json.loads(path.read_text())
                self.assertEqual(legacy['ADMIN_USERNAME'], administrators.DEFAULT_USERNAME)
                self.assertEqual(legacy['ADMIN_PASSWORD_HASH'], cfg['ADMIN_PASSWORD_HASH'])
