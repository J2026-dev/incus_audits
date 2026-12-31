from contextlib import closing
import json
from pathlib import Path
import sqlite3
import tempfile
import unittest
from unittest.mock import patch

from audit import integrations, store
from audit.services import AI_SAFETY_PROMPT, Services, request


class AISettings(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.root = Path(folder.name)
        self.db = self.root / 'test.sqlite3'
        store.init(self.db)
        self.file = self.root / 'integrations.json'
        self.env = {'INTEGRATIONS_FILE': str(self.file)}
        self.credentials = {'AI_BASE_URL': 'https://provider.invalid/v1/', 'AI_MODEL': 'model-a',
                            'AI_API_KEY': 'secret-provider-a'}
        self.service = Services(self.db, self.env)

    def config(self, action, **fields):
        return self.service.configure({'service': 'ai', 'action': action, 'fields': fields})

    def test_legacy_full_config_enabled_and_empty_config_disabled(self):
        legacy = Services(self.db, self.env | self.credentials)
        self.assertTrue(legacy.enabled['ai'])
        self.assertTrue(integrations.public(legacy.env)['ai']['AI_ENABLED'])
        self.assertFalse(self.service.enabled['ai'])
        self.assertFalse(integrations.public(self.service.env)['ai']['AI_ENABLED'])

    def test_disable_without_credentials_and_preserve_existing_on_toggle(self):
        self.assertEqual(self.config('save', AI_ENABLED=False), {'enabled': False})
        self.assertFalse(Services(self.db, self.env).enabled['ai'])
        with self.assertRaises(ValueError):
            self.config('save', AI_ENABLED=True)
        self.config('save', **self.credentials, AI_ENABLED=True, AI_SYSTEM_PROMPT='附加说明\n第二行')
        self.assertEqual(self.config('save', AI_ENABLED=False), {'enabled': False})
        self.service = Services(self.db, self.env)
        self.assertEqual(self.service.env['AI_API_KEY'], self.credentials['AI_API_KEY'])
        self.assertEqual(self.service.env['AI_SYSTEM_PROMPT'], '附加说明\n第二行')
        self.assertFalse(self.service.enabled['ai'])
        with patch('audit.services.request') as outbound:
            with self.assertRaises(ValueError):
                self.service.analyze({'id': 1, 'target': 'p/ct', 'level': 'snapshot'})
            outbound.assert_not_called()
        public = integrations.public(self.service.env)['ai']
        self.assertTrue(public['has_secret'])
        self.assertFalse(public['AI_ENABLED'])
        self.assertNotIn('AI_API_KEY', public)
        self.assertNotIn(self.credentials['AI_API_KEY'], json.dumps(public))
        self.assertEqual(self.config('save', AI_ENABLED=True), {'enabled': True})
        self.service.configure({'service': 'ai', 'action': 'disable', 'confirm': 'ai'})
        self.assertFalse(self.service.enabled['ai'])
        self.assertEqual(self.service.env['AI_API_KEY'], self.credentials['AI_API_KEY'])

    def test_credentials_are_bound_to_base_including_path(self):
        self.config('save', **self.credentials)
        old = self.file.read_bytes()
        for base in ('https://other.invalid/v1', 'https://provider.invalid/v2',
                     'https://provider.invalid:8443/v1'):
            fields = dict(AI_BASE_URL=base, AI_MODEL='model-b', AI_API_KEY='')
            with patch('audit.services.request') as outbound:
                for action in ('save', 'models', 'test'):
                    with self.subTest(base=base, action=action), self.assertRaises(ValueError):
                        self.config(action, **fields)
                outbound.assert_not_called()
            self.assertEqual(self.file.read_bytes(), old)
        # A disabled draft may move to a new address, but the old key must be discarded.
        self.config('save', AI_ENABLED=False, AI_BASE_URL='https://other.invalid/v1', AI_MODEL='', AI_API_KEY='')
        self.service = Services(self.db, self.env)
        self.assertFalse(integrations.public(self.service.env)['ai']['has_secret'])
        self.assertNotIn(self.credentials['AI_API_KEY'], self.file.read_text())
        with self.assertRaises(ValueError):
            self.config('save', AI_ENABLED=True, AI_MODEL='model-b')
        self.assertTrue(self.config('save', AI_ENABLED=True, AI_MODEL='model-b', AI_API_KEY='new-key')['enabled'])

    def test_models_get_without_model_and_test_only_use_draft(self):
        self.config('save', **self.credentials, AI_ENABLED=False, AI_SYSTEM_PROMPT='never send this during test')
        old = self.file.read_bytes()
        fields = {'AI_BASE_URL': self.credentials['AI_BASE_URL'], 'AI_API_KEY': '', 'AI_ENABLED': False}
        with patch('audit.services.request', return_value={'data': [
            {'id': 'model-b', 'private': 'ignored'}, {'id': 'model-a'}, {'id': 'model-a'},
            {'id': self.credentials['AI_API_KEY']}, {'id': 'bad\nname'}, {}, 17]}) as outbound:
            self.assertEqual(self.config('models', **fields), {'models': ['model-a', 'model-b']})
            outbound.assert_called_once_with('https://provider.invalid/v1/models', None,
                {'Authorization': 'Bearer secret-provider-a', 'Accept': 'application/json'}, method='GET')
        with patch('audit.services.request', return_value={'choices': [{'message': {'content': 'OK'}}]}) as outbound:
            checked = self.config('test', **fields, AI_MODEL='model-b', AI_SYSTEM_PROMPT='draft custom prompt')
            self.assertIn('message', checked)
            outbound.assert_called_once_with('https://provider.invalid/v1/chat/completions',
                {'model': 'model-b', 'messages': [{'role': 'user', 'content': 'Reply only OK.'}]},
                {'Authorization': 'Bearer secret-provider-a', 'X-Client-Request-Id': checked['ai_trace']['request_id']},
                ai_timeout=90, ai_trace=outbound.call_args.kwargs['ai_trace'])
            self.assertRegex(checked['ai_trace']['request_id'], '^[0-9a-f]{32}$')
        with patch('audit.services.request', return_value={'data': [{'id': 'new-model'}]}) as outbound:
            self.config('models', AI_BASE_URL='https://new.invalid/api', AI_API_KEY='new-key')
            self.assertEqual(outbound.call_args.args[2]['Authorization'], 'Bearer new-key')
        self.assertFalse(self.service.enabled['ai'])
        self.assertEqual(self.file.read_bytes(), old)

    def test_timeout_fallback_and_strict_draft_validation(self):
        self.assertEqual(integrations.ai_timeout({}), 90)
        self.assertEqual(integrations.public(self.credentials)['ai']['AI_TIMEOUT_SECONDS'], 90)
        with patch('audit.services.request') as outbound:
            for invalid in (None, True, False, 14, 301, 30.0, 30.5, '60', '', [], {}):
                with self.subTest(value=invalid):
                    values = dict(self.credentials, AI_TIMEOUT_SECONDS=invalid)
                    self.assertEqual(integrations.ai_timeout(values), 90)
                    self.assertEqual(integrations.public(values)['ai']['AI_TIMEOUT_SECONDS'], 90)
                    self.assertNotIn('AI_TIMEOUT_SECONDS', integrations.proposed({}, 'ai', values, 'models'))
                    for action in ('save', 'test'):
                        with self.subTest(action=action), self.assertRaises(ValueError):
                            self.config(action, **values, AI_ENABLED=False)
            outbound.assert_not_called()
        self.assertFalse(self.file.exists())

    def test_timeout_persistence_legacy_omission_and_unsaved_test(self):
        self.config('save', **self.credentials, AI_TIMEOUT_SECONDS=15)
        self.config('save', AI_ENABLED=False)
        self.service = Services(self.db, self.env)
        self.assertEqual(integrations.ai_timeout(self.service.env), 15)
        self.assertEqual(integrations.public(self.service.env)['ai']['AI_TIMEOUT_SECONDS'], 15)
        old = self.file.read_bytes()
        fields = dict(AI_BASE_URL=self.credentials['AI_BASE_URL'], AI_MODEL='model-b')
        with patch('audit.services.request', return_value={'choices': [{'message': {'content': 'OK'}}]}) as outbound:
            self.config('test', **fields, AI_TIMEOUT_SECONDS=100)
            self.assertEqual(outbound.call_args.kwargs['ai_timeout'], 100)
            self.config('test', **fields)
            self.assertEqual(outbound.call_args.kwargs['ai_timeout'], 15)
        self.assertEqual(self.file.read_bytes(), old)
        self.config('save', AI_ENABLED=True, AI_TIMEOUT_SECONDS=300)
        saved = json.loads(self.file.read_text(encoding='utf8'))['AI_TIMEOUT_SECONDS']
        self.assertIs(type(saved), int)
        self.assertEqual(saved, 300)

    def test_opt_in_stream_is_strict_and_survives_an_old_settings_form(self):
        self.assertIs(integrations.public(self.credentials)['ai']['AI_STREAM'], False)
        for invalid in (None, 0, 1, 'true', [], {}):
            for action in ('save', 'test'):
                with self.subTest(action=action, invalid=invalid), patch('audit.services.request') as outbound:
                    with self.assertRaises(ValueError):
                        self.config(action, **self.credentials, AI_STREAM=invalid)
                    outbound.assert_not_called()
        self.config('save', **self.credentials, AI_STREAM=True, AI_TIMEOUT_SECONDS=180)
        self.config('save', AI_ENABLED=True)
        current = Services(self.db, self.env).env
        self.assertIs(integrations.public(current)['ai']['AI_STREAM'], True)
        self.assertEqual(current['AI_TIMEOUT_SECONDS'], 180)
        fields = self.credentials | {'AI_STREAM': True}
        self.assertNotIn('AI_STREAM', integrations.proposed(current, 'ai', fields, 'models'))
        with patch('audit.services.request', return_value={'choices': [{'message': {'content': 'OK'}}]}) as post:
            self.config('test', **self.credentials)
            self.assertIs(post.call_args.args[1]['stream'], True)
            self.assertEqual(post.call_args.args[2]['Accept'], 'text/event-stream')
            self.config('test', **self.credentials, AI_STREAM=False)
            self.assertNotIn('stream', post.call_args.args[1])
            self.assertIs(self.service.env['AI_STREAM'], True)

    def test_validation_and_provider_errors_are_sanitized(self):
        for base in ('http://provider.invalid/v1', 'https://user:pass@provider.invalid/v1',
                     'https://provider.invalid/v1?key=x', 'https://provider.invalid/v1#fragment',
                     'https://provider.invalid/v1?', 'https://provider.invalid:0/v1',
                     'https://provider.invalid\\path'):
            with self.subTest(base=base), patch('audit.services.request') as outbound:
                with self.assertRaises(ValueError):
                    self.config('models', AI_BASE_URL=base, AI_API_KEY='fake-key')
                outbound.assert_not_called()
        for fields in ({'AI_ENABLED': 'false'}, {'AI_SYSTEM_PROMPT': 'x' * 2001}, {'AI_SYSTEM_PROMPT': 'x\x00'}):
            with self.subTest(fields=fields), self.assertRaises(ValueError):
                self.config('save', **(self.credentials | fields))
        for action in ('models', 'test'):
            with patch('audit.services.request', side_effect=OSError('secret-provider-a')):
                with self.assertRaises(ValueError) as ctx:
                    self.config(action, **self.credentials)
                self.assertNotIn('secret-provider-a', str(ctx.exception))
        self.assertFalse(self.file.exists())

    def test_custom_prompt_adds_to_safety_prompt(self):
        custom = '请按表格列出风险\n保留局限说明'
        self.config('save', **self.credentials, AI_SYSTEM_PROMPT=custom, AI_TIMEOUT_SECONDS=67)
        with patch('audit.services.evidence', return_value=('private-name', {'current': {'cpu': 9}})), \
                patch('audit.services.request', return_value={'choices': [{'message': {'content': 'OK'}}]}) as outbound:
            self.service.analyze({'id': 1, 'target': 'p/private-container', 'level': 'snapshot'})
            self.assertEqual(outbound.call_args.kwargs['ai_timeout'], 67)
            body = outbound.call_args.args[1]
            self.assertTrue(body['messages'][0]['content'].startswith(AI_SAFETY_PROMPT))
            self.assertIn(custom, body['messages'][0]['content'])
            self.assertNotIn('private', str(body))

    def test_transport_get_no_body_and_no_redirect(self):
        base = 'https://provider.invalid/v1/models'
        headers = {'Authorization': 'Bearer fake-key'}
        with patch('audit.services.http.client.HTTPSConnection') as connect:
            conn = connect.return_value
            reply = conn.getresponse.return_value
            reply.status = 200
            reply.read.return_value = b'{"data": []}'
            self.assertEqual(request(base, None, headers, method='GET'), {'data': []})
            conn.request.assert_called_once_with('GET', '/v1/models', headers=headers)
            connect.assert_called_once_with('provider.invalid', None, timeout=45)
            conn.close.assert_called_once()
        with patch('audit.services.http.client.HTTPSConnection') as connect:
            reply = connect.return_value.getresponse.return_value
            reply.status = 302
            with self.assertRaises(OSError):
                request(base, None, headers, method='GET')
            connect.assert_called_once()
            connect.return_value.request.assert_called_once()
            connect.return_value.close.assert_called_once()
            reply.read.assert_not_called()

    def test_sqlite_backup_excludes_control_commands(self):
        # Allow this test to run against both the existing and newly integrated schema.
        with store.connect(self.db, True) as db:
            db.execute('''CREATE TABLE IF NOT EXISTS commands(id TEXT PRIMARY KEY, node INTEGER,
                        target TEXT, uuid TEXT, action TEXT, status TEXT, created INTEGER, expires INTEGER)''')
            db.execute("INSERT INTO commands(id,node,target,uuid,action,status,created,expires) VALUES(?,?,?,?,?,?,?,?)",
                       ('task', 1, 'p/ct', 'uuid', 'ban', 'pending', 1, 2))
        svc = Services(self.db, self.env | {'DAV_URL': 'https://dav.invalid/folder',
                                          'DAV_USER': 'user', 'DAV_PASSWORD': 'fake'})
        snapshot = self.root / 'snapshot.sqlite3'
        def receive(url, stream, headers, size):
            snapshot.write_bytes(stream.read())
            self.assertEqual(snapshot.stat().st_size, size)
        with patch('audit.services.request', side_effect=receive):
            svc.backup()
        with closing(sqlite3.connect(snapshot)) as db:
            self.assertEqual(db.execute('SELECT count(*) FROM commands').fetchone()[0], 0)
            self.assertEqual(db.execute('PRAGMA quick_check').fetchone()[0], 'ok')
        with store.connect(self.db) as db:
            self.assertEqual(db.execute('SELECT count(*) FROM commands').fetchone()[0], 1)


if __name__ == '__main__':
    unittest.main()
