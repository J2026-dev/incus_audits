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

    def health_storage(self, **changes):
        """A valid, synthetic saved aggregate; no agent or network involved."""
        storage = dict(measured_at=self.ts-250, host_measured_at=self.ts-5,
                       host_scope='filesystem_anchor', host_status='ok', host_total=100, host_used=25,
                       pools_status='partial', pools=[
                           dict(name='shared', driver='ceph', scope='shared', status='ok', total=200, used=50),
                           dict(name='unknown', driver='dir', scope='unknown', status='unavailable', total=None, used=None)],
                       containers_scope='local_root_volumes', container_count=3,
                       containers_status='partial', containers_measured=2, containers_bytes=0,
                       logs_scope='local_instance_log_files', logs_status='unavailable', logs_measured=0, logs_bytes=None,
                       status='partial', limitations=['container_inventory_incomplete', 'pool_usage_incomplete',
                                                      'logs_unavailable'])
        return s.clean_storage(storage | changes)

    def health_node(self, ident, name, *, seen=None, sampled=None, storage=None, snapshot_at=None):
        with s.connect(self.path, True) as db:
            db.execute('INSERT INTO nodes(id,name,seen,sampled,interval) VALUES(?,?,?,?,?)',
                       (ident, name, seen, sampled, 15))
            if storage is not None:
                db.execute('INSERT INTO host_snapshot(node,sampled,metrics) VALUES(?,?,?)',
                           (ident, sampled if snapshot_at is None else snapshot_at, json.dumps({'storage': storage})))

    def test_health_empty_help_arguments_and_private_authorization(self):
        self.assertIn('/health [页码]', self.command('/help'))
        for arg in ('0', '-1', '1000001', 'x', '1 extra'):
            self.assertIn('用法', self.command('/health ' + arg))
        self.assertIn('不存在', self.command('/health 2'))
        self.assertIsNone(self.command('/health', chat={'type': 'group', 'id': 7}))
        self.assertIsNone(self.command('/health', chat={'type': 'private', 'id': 8}))
        self.assertIsNone(self.command('/health', **{'from': {'id': 8}}))
        text = self.command('/health@bot', 'plain')
        for value in ('暂无节点', '节点在线：0/0', '离线：0', 'TG 待发送：0', '1/1 页', 'UTC'):
            self.assertIn(value, text)
        self.assertNotIn('主人', text)
        self.assertIn('主人', self.command('/health'))

    def test_health_mixed_availability_coverage_and_read_only(self):
        self.health_node(1, 'online_<&>', seen=self.ts, sampled=self.ts-1, storage=self.health_storage())
        self.health_node(2, 'offline', seen=self.ts-100, sampled=self.ts-100, storage=self.health_storage(
            measured_at=self.ts-150, host_measured_at=self.ts-100, host_status='unavailable',
            host_used=None, host_total=None, logs_status='partial', logs_measured=1, logs_bytes=40,
            logs_measured_at=self.ts-110, limitations=['pool_usage_incomplete', 'logs_incomplete']))
        self.health_node(3, 'legacy', seen=self.ts, sampled=self.ts)
        with s.connect(self.path, True) as db:
            db.execute('INSERT INTO host_snapshot(node,sampled,metrics) VALUES(?,?,?)',
                       (3, self.ts, json.dumps({'disk': 0, 'disk_total': 500})))
        self.health_node(4, 'mismatched', seen=self.ts, sampled=self.ts, storage=self.health_storage(),
                         snapshot_at=self.ts-1)
        self.health_node(5, 'never')
        self.enqueue('not a health message', ts=self.ts-10)
        self.enqueue('another queued message')
        # A read-only SQLite connection proves the command doesn't mutate any
        # settings, queues, logs, commands, jobs, or saved observations.
        with s.connect(self.path) as db, patch('audit.services.s.now', return_value=self.ts):
            db.execute('PRAGMA query_only=ON')
            first = telegram_command(db, self.message('/health'), 7, 'plain')
            second = telegram_command(db, self.message('/health 2'), 7, 'plain')
        for value in ('节点在线：3/5 · 离线：2', '存储已上报：2/5 · 未上报：3', '部分可用：2',
                      'Incus 近期采集：1/2', '系统文件系统容量可用：1/5', '存储池容量可用：2/4',
                      'TG 待发送：2', notify.timestamp(self.ts-10), notify.timestamp(self.ts-250),
                      notify.timestamp(self.ts-5), 'online_<&>', '已用 25 B / 总量 100 B · 剩余 75 B',
                      '容器根盘已测（不含附加盘）：0 B · 部分可用 · 覆盖 2/3',
                      '实例日志已测分配：未取得 · 不可用 · 覆盖 0/3', '容器清单不完整',
                      '存储池 shared', '共享后端', '存储池 unknown', '归属未知', '历史/延迟',
                      '系统文件系统：不可用', '日志元数据采集：' + notify.timestamp(self.ts-110) + '（历史/延迟）',
                      '/health 2 下一页'):
            self.assertIn(value, first)
        self.assertIn('2/2 页', second)
        self.assertEqual(second.count('存储：未上报'), 3)
        self.assertIn('#5 离线 · never', second)
        text = first + second
        # The shared pool is displayed twice as observations, never as 400 B.
        self.assertEqual(text.count('已用 50 B / 总量 200 B'), 2)
        self.assertNotIn('400 B', text)
        self.assertNotIn('500 B', text)
        self.assertNotIn('not a health message', text)
        self.assertEqual(self.pending(), 2)

    def test_health_zero_empty_inventory_and_clock_freshness(self):
        self.health_node(1, 'empty', seen=self.ts, sampled=self.ts, storage=self.health_storage(
            measured_at=self.ts-901, host_measured_at=self.ts, host_used=0, pools=[], pools_status='ok',
            container_count=0, containers_status='ok', containers_measured=0, containers_bytes=0,
            logs_status='ok', logs_measured=0, logs_bytes=0, status='ok', limitations=[]))
        self.health_node(2, 'no-data', seen=self.ts, sampled=self.ts, storage=self.health_storage(
            measured_at=self.ts+600, host_measured_at=2**53, host_status='unavailable', host_used=None,
            host_total=None, pools=[], pools_status='unavailable', containers_status='unavailable',
            containers_measured=0, containers_bytes=None, status='unavailable'))
        with patch('audit.services.s.now', return_value=self.ts):
            text = self.command('/health')
        for value in ('全量可用：1 · 部分可用：0 · 不可用：1', 'Incus 近期采集：0/2',
                      '已用 0 B / 总量 100 B · 剩余 100 B', '0 B · 可用 · 覆盖 0/0',
                      '未发现存储池', '存储池清单或容量未取得', '时间异常', '历史/延迟'):
            self.assertIn(value, text)

    def test_health_pool_pagination_size_and_mocked_transport(self):
        pools = [dict(name=f'pool{i:02d}-' + 'x'*120, driver='d'*128, scope='shared', status='ok',
                      total=2**63-1, used=0) for i in range(64)]
        self.health_node(1, 'private-bot-token_<&>\u202e\x00\n' + '😀'*1000, seen=self.ts, sampled=self.ts,
                         storage=self.health_storage(pools=pools, pools_status='ok'))
        update = dict(update_id=1, message=self.message('/health'))
        with patch('audit.services.s.now', return_value=self.ts), \
                patch.object(self.svc, 'telegram', side_effect=[[update], True]) as bot:
            self.svc.poll()
        self.assertEqual([call.args[0] for call in bot.call_args_list], ['getUpdates', 'sendMessage'])
        payload = bot.call_args.kwargs
        first = payload['text']
        self.assertLessEqual(notify.units(first), notify.LIMIT)
        self.assertNotIn('private-bot-token', first)
        self.assertIn('[已隐藏]_<&>', first)
        self.assertNotIn('\u202e', first)
        self.assertNotIn('\x00', first)
        self.assertNotIn('parse_mode', payload)
        self.assertTrue(payload['link_preview_options']['is_disabled'])
        self.assertIn('1/13 页', first)
        self.assertIn('/health 2 下一页', first)
        texts = [first]
        for page in range(2, 14):
            text = self.command(f'/health {page}')
            self.assertLessEqual(notify.units(text), notify.LIMIT)
            self.assertNotIn('内容过长', text)
            if page < 13:
                self.assertIn(f'/health {page+1} 下一页', text)
            texts.append(text)
        self.assertEqual(sum(t.count('· 存储池 pool') for t in texts), 64)
        self.assertIn('pool63-', texts[-1])
        self.assertNotIn('下一页', texts[-1])
        self.assertIn('不存在', self.command('/health 14'))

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
