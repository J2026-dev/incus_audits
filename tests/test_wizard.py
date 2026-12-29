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
