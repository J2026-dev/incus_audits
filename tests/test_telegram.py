import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch, Mock

from audit import notify, store as s
from audit.services import Services, telegram_command


class TelegramTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.path = Path(self.tmp.name) / 'test.db'
        s.init(self.path)
        self.env = dict(TG_USER_ID='7', TG_TOKEN='private-bot-token', AI_API_KEY='private-ai-key',
                        DAV_PASSWORD='private-dav-password')
        self.svc = Services(self.path, self.env)
        self.ts = s.now()

    def message(self, text, **changes):
        return dict(chat={'type': 'private', 'id': 7}, date=self.ts, text=text, **{'from': {'id': 7}}) | changes

    def command(self, text, tone='cat', **changes):
        with s.connect(self.path, True) as db:
            return telegram_command(db, self.message(text, **changes), 7, tone)

    def enqueue(self, body, kind='tcp', ts=None):
        with s.connect(self.path, True) as db:
            db.execute('INSERT INTO outbox(ts,body,kind) VALUES(?,?,?)', (self.ts if ts is None else ts, body, kind))

    def pending(self):
        with s.connect(self.path) as db:
            return db.execute('SELECT count(*) FROM outbox').fetchone()[0]

    def event(self, ident=1, detail='TCP 3,000.0 · 阈值 1000'):
        with s.connect(self.path, True) as db:
            db.execute('INSERT INTO events(id,node,host,target,kind,severity,detail,first,last) VALUES(?,?,?,?,?,?,?,?,?)',
                       (ident, 1, 'node_<&>', f'p/ct_{ident}', 'tcp', '高风险', detail, self.ts, self.ts))

    def test_commands_authorization_and_ack(self):
        self.event()
        self.assertIsNone(self.command('/status', chat={'type': 'group', 'id': 7}))
        self.assertIsNone(self.command('/ack 1', **{'from': {'id': 8}}))
        self.assertIsNone(self.command('/status', chat=None))
        self.assertIsNone(self.command(None))
        self.assertIsNone(self.command('hello'))
        self.assertIn('主人', self.command('/start'))
        self.assertIn('猫娘', self.command('/help'))
        self.assertNotIn('主人', self.command('/help', 'plain'))
        self.assertIn('待确认已阅：1', self.command('/status'))
        self.assertIn('node_<&>', self.command('/alerts'))
        self.assertIn('阈值 1000', self.command('/alerts'))
        self.assertIn('/ack 1', self.command('/alerts'))
        self.assertIn('用法', self.command('/ack 1 extra'))
        self.assertIn('不存在', self.command('/ack 999'))
        self.assertIn('风险仍在监测', self.command('/ack #1'))
        self.assertIn('此前已确认已阅', self.command('/ack 1'))
        self.assertIn('待确认已阅：0', self.command('/status'))
        with s.connect(self.path) as db:
            self.assertIsNone(db.execute('SELECT ended FROM events WHERE id=1').fetchone()[0])
            self.assertEqual(db.execute('SELECT count(*) FROM logs').fetchone()[0], 1)

    def test_pagination_mute_and_plain_tone(self):
        for i in range(1, 8):
            self.event(i)
        with s.connect(self.path, True) as db:
            for i in range(1, 17):
                db.execute('INSERT INTO nodes(id,name,seen,interval) VALUES(?,?,?,?)', (i, f'node{i}', self.ts, 15))
        first = self.command('/alerts')
        self.assertIn('1/2 页', first)
        self.assertIn('/alerts 2', first)
        self.assertIn('#1', self.command('/alerts 2'))
        self.assertIn('不存在', self.command('/alerts 3'))
        self.assertIn('/nodes 2', self.command('/nodes'))
        self.assertIn('#16 在线', self.command('/nodes 2'))
        for text in ('/mute', '/mute 0', '/mute 1441', '/mute 5 extra', '/unmute extra', '/nodes 0'):
            self.assertIn('用法', self.command(text))
        self.assertIn('静音 20 分钟', self.command('/mute 20'))
        self.assertIn('静音至', self.command('/status'))
        self.assertIn('恢复', self.command('/unmute'))
        self.assertIn('正常推送', self.command('/status'))
        svc = Services(self.path, self.env | {'TG_TONE': 'plain'})
        with patch.object(svc, 'telegram', side_effect=[[dict(update_id=1, message=self.message('/help'))], True]) as bot:
            svc.poll()
            self.assertNotIn('主人', bot.call_args.kwargs['text'])

    def test_web_tone_change_preserves_offset_and_queue(self):
        from audit import integrations
        file = Path(self.tmp.name) / 'integration-settings.json'
        env = dict(INTEGRATIONS_FILE=str(file), TG_USER_ID='7', TG_TOKEN='123:mock_token')
        svc = Services(self.path, env)
        self.enqueue('高风险 #8 · node p/ct\nTCP 3000')
        with s.connect(self.path, True) as db:
            s.put(db, 'offset', 9)
        svc.configure({'service':'tg', 'action':'save', 'fields':{'TG_USER_ID':'7','TG_TOKEN':'','TG_TONE':'plain'}})
        self.assertEqual(svc.tg_tone, 'plain')
        with s.connect(self.path) as db:
            self.assertEqual(s.settings(db)['offset'], 9)
        self.assertEqual(self.pending(), 1)
        self.assertEqual(integrations.public(svc.env)['tg']['TG_TONE'], 'plain')
        self.assertEqual(Services(self.path, env).tg_tone, 'plain')
        with self.assertRaises(ValueError):
            svc.configure({'service':'tg', 'action':'save', 'fields':{'TG_USER_ID':'7','TG_TOKEN':'','TG_TONE':'other'}})

    def test_cat_voice_does_not_replace_operational_information(self):
        row = {'ts': self.ts, 'kind':'tcp', 'body':'高风险 #8 · node p/ct\nTCP 3000 · 阈值 1000'}
        default = notify.alert(row)
        plain = notify.alert(row, 'plain')
        for text in (default, plain):
            self.assertIn('【风险：高风险】#8', text)
            self.assertIn('TCP 3000 · 阈值 1000', text)
        self.assertIn('主人', default)
        self.assertNotIn('主人', plain)

    def test_operational_labels_plain_text_and_privacy(self):
        risk = '高风险 #8 · node_<&> p/ct*\nTCP 3000 · 阈值 1000\nhttps://example.invalid/private-bot-token'
        self.enqueue(risk)
        self.enqueue(risk)
        self.enqueue('已恢复 #8 · node_<&> p/ct*\nTCP 99 · 阈值 1000')
        for title in ('自动封禁成功', '自动封禁未成功', '自动封禁结果未确认'):
            self.enqueue(title + ' · n\np/c', 'abuse:1')
        with patch.object(self.svc, 'telegram', side_effect=[[], True]) as bot:
            self.svc.poll()
        sent = bot.call_args.kwargs
        msg = sent['text']
        self.assertEqual(self.pending(), 0)
        self.assertEqual(msg.count('【风险：高风险】#8'), 1)
        for value in ('【恢复：', '【已确认：封禁成功】', '【失败：自动封禁】', '【未确认：自动封禁】',
                      'node_<&> p/ct*', '阈值 1000', '阈值/监测提示', '/ack 8', 'UTC', '[已隐藏]'):
            self.assertIn(value, msg)
        self.assertNotIn('private-bot-token', msg)
        self.assertNotIn('封禁前指标', msg)
        self.assertNotIn('parse_mode', sent)
        self.assertTrue(sent['link_preview_options']['is_disabled'])

    def test_bounded_batch_leaves_overflow_for_next_poll(self):
        for i in range(3):
            self.enqueue(f'高风险 #{i+1} · node p/c\n' + '😀' * 1600 + '\n限值 99')
        with patch.object(self.svc, 'telegram', side_effect=[[], True] * 3) as bot:
            for remaining in (2, 1, 0):
                self.svc.poll()
                self.assertLessEqual(notify.units(bot.call_args.kwargs['text']), 4096)
                self.assertEqual(self.pending(), remaining)
        text = notify.payload('a\u202e\x00' + '😀' * 4096, self.env)['text']
        self.assertNotIn('\u202e', text)
        self.assertNotIn('\x00', text)
        self.assertIn('内容过长', text)
        self.assertLessEqual(notify.units(text), 4096)

    def test_mute_and_expiry_do_not_replay_alerts(self):
        self.enqueue('old', ts=self.ts - 901)
        self.enqueue('recent')
        with patch.object(self.svc, 'telegram', side_effect=[[dict(update_id=3, message=self.message('/mute 5'))], True, []]) as bot:
            self.svc.poll()
            self.svc.poll()
        self.assertEqual(self.pending(), 0)
        self.assertEqual([c.args[0] for c in bot.call_args_list], ['getUpdates', 'sendMessage', 'getUpdates'])

    def test_delayed_terminal_outcomes_and_expiry_are_visible(self):
        self.enqueue('old normal', ts=self.ts-901)
        self.enqueue('自动封禁成功 · n\np/c', 'abuse:1', ts=self.ts-1800)
        self.enqueue('old terminal', 'abuse:1', ts=self.ts-86401)
        with patch('audit.services.s.now', return_value=self.ts), patch.object(self.svc,'telegram',side_effect=[[],True]) as bot:
            self.svc.poll()
        sent=bot.call_args.kwargs['text']
        self.assertIn('延迟送达', sent)
        self.assertIn('封禁成功', sent)
        self.assertNotIn('old normal', sent)
        self.assertNotIn('old terminal', sent)
        self.assertEqual(self.pending(),0)
        with s.connect(self.path) as db:
            self.assertEqual(s.settings(db)['tg_expired_count'],2)
            self.assertEqual(s.dashboard(db)['tg_queue']['pending'],0)
        self.assertIn('累计过期未送达：2', self.command('/status'))

    def test_retry_after_and_safe_logs(self):
        self.enqueue('高风险 #3 · n p/c\nTCP 2000')
        error = notify.TelegramError(429, {'parameters': {'retry_after': 52}, 'description': 'private-bot-token'})
        with patch('audit.services.time.monotonic', return_value=100) as clock, \
                patch.object(self.svc, 'telegram', side_effect=[[], error, [], True]) as bot:
            with self.assertLogs(level='WARNING') as logs:
                self.svc.poll()
            self.assertEqual(self.pending(), 1)
            self.assertNotIn('private-bot-token', str(logs.output))
            clock.return_value = 151
            self.svc.poll()
            self.assertEqual(bot.call_count, 2)
            clock.return_value = 153
            self.svc.poll()
            self.assertEqual(self.pending(), 0)
            self.assertEqual(bot.call_count, 4)

    def test_failed_reply_retries_without_repeating_committed_command(self):
        update = dict(update_id=10, message=self.message('/mute 20'))
        with patch('audit.services.time.monotonic', return_value=100) as clock, \
                patch.object(self.svc, 'telegram', side_effect=[[update], OSError('private-bot-token'), True, [update]]) as bot:
            with self.assertLogs(level='WARNING'):
                self.svc.poll()
            clock.return_value = 111
            self.svc.poll()  # Retry reply without applying command again.
            self.svc.poll()  # Ignore update even if Telegram returns it again.
            self.assertEqual(bot.call_count, 4)
        with s.connect(self.path) as db:
            self.assertEqual(s.settings(db)['offset'], 11)
            self.assertEqual(db.execute('SELECT count(*) FROM logs').fetchone()[0], 1)

    def test_poll_failure_does_not_block_outgoing_and_configuration_change(self):
        self.enqueue('高风险 #3 · n p/c\nTCP 2000')
        with patch.object(self.svc, 'telegram', side_effect=[OSError('token'), True]) as bot:
            with self.assertLogs(level='WARNING'):
                self.svc.poll()
        self.assertEqual(self.pending(), 0)
        self.assertEqual(bot.call_args.args[0], 'sendMessage')
        self.svc.tg_reply = (self.ts, 'old private reply')
        self.svc.env = self.svc.env | {'TG_USER_ID': '9'}
        with patch.object(self.svc, 'telegram', return_value=[]) as bot:
            self.svc.poll()
        self.assertEqual(bot.call_count, 1)
        self.assertEqual(bot.call_args.args[0], 'getUpdates')
        self.assertIsNone(self.svc.tg_reply)

    def test_confirmed_send_is_not_repeated_when_cleanup_initially_fails(self):
        self.enqueue('高风险 #3 · n p/c\nTCP 2000')
        clear = self.svc.tg_clear_delivered
        failed = False

        def cleanup():
            nonlocal failed
            if self.svc.tg_delivered and not failed:
                failed = True
                raise OSError('DB temporarily unavailable')
            clear()

        with patch.object(self.svc, 'tg_clear_delivered', side_effect=cleanup), \
                patch.object(self.svc, 'telegram', side_effect=[[], True, []]) as bot:
            with self.assertRaises(OSError):
                self.svc.poll()
            self.assertEqual(self.pending(), 1)
            self.svc.poll()
        self.assertEqual(self.pending(), 0)
        self.assertEqual([c.args[0] for c in bot.call_args_list], ['getUpdates', 'sendMessage', 'getUpdates'])

    def test_recycled_outbox_id_does_not_delete_replacement(self):
        self.enqueue('高风险 #3 · n p/c\nTCP 2000')

        def send(method, token, **data):
            if method == 'getUpdates':
                return []
            with s.connect(self.path, True) as db:
                db.execute('DELETE FROM outbox')
                db.execute('INSERT INTO outbox(id,ts,body,kind) VALUES(?,?,?,?)',
                           (1, self.ts, '已恢复 #3 · n p/c\nTCP 50', 'tcp'))
            return True

        with patch.object(self.svc, 'telegram', side_effect=send):
            self.svc.poll()
        self.assertEqual(self.pending(), 1)
        with s.connect(self.path) as db:
            self.assertIn('已恢复', db.execute('SELECT body FROM outbox').fetchone()[0])

    def test_abuse_details_retained_without_revealing_known_secrets(self):
        self.enqueue('自动封禁未成功 · node\np/ct\n峰值 2000 · 2 次超限（5 分钟）\n'
                     '封禁前指标：TCP 2000\n保留快照：snapshot-123\n结果代码：timeout\n'
                     'private-ai-key private-dav-password', 'abuse:1')
        with patch.object(self.svc, 'telegram', side_effect=[[], True]) as bot:
            self.svc.poll()
        text = bot.call_args.kwargs['text']
        for value in ('失败', '峰值 2000', '2 次超限', '5 分钟', 'TCP 2000', 'snapshot-123', 'timeout'):
            self.assertIn(value, text)
        self.assertNotIn('private-ai-key', text)
        self.assertNotIn('private-dav-password', text)

    def test_malformed_stale_and_unauthorized_updates(self):
        updates = [None, {'update_id': 'broken'}, dict(update_id=1, message=None),
                   dict(update_id=2, message=self.message('/mute 20', date=self.ts-301)),
                   dict(update_id=3, message=self.message('/mute 20', chat={'type': 'private', 'id': 8})),
                   dict(update_id=4, message=self.message('/mute 20', date='bad'))]
        with patch.object(self.svc, 'telegram', return_value=updates) as bot:
            self.svc.poll()
        self.assertEqual(bot.call_count, 1)
        with s.connect(self.path) as db:
            self.assertEqual(s.settings(db)['offset'], 5)
            self.assertEqual(s.settings(db).get('mute', 0), 0)

    def test_transport_reads_429_without_leaking_provider_description(self):
        conn = Mock()
        response = conn.getresponse.return_value
        response.status = 429
        response.read.return_value = json.dumps({'ok': False, 'parameters': {'retry_after': 38},
                                                 'description': self.env['TG_TOKEN']}).encode()
        with patch('audit.services.http.client.HTTPSConnection', return_value=conn):
            with self.assertRaises(notify.TelegramError) as err:
                self.svc.telegram('sendMessage', self.env['TG_TOKEN'], chat_id=7, text='test')
        self.assertEqual(err.exception.status, 429)
        self.assertEqual(err.exception.retry_after, 38)
        self.assertNotIn(self.env['TG_TOKEN'], str(err.exception))
        conn.close.assert_called_once()


if __name__ == '__main__':
    unittest.main()
