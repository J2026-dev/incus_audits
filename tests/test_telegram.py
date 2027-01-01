from io import BytesIO
import json
from datetime import datetime, timezone
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch, Mock

from audit import administrators, health, notify, store as s
from audit.services import (Services, configure_telegram_digest, configure_telegram_notifications,
                            queue_telegram_digests, report_telegram_capacity, telegram_command,
                            telegram_preferences, telegram_quiet)
from controller import Controller, Handler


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

    def test_telegram_writes_use_unified_deduplicated_operation_history(self):
        self.event()
        self.assertIsNone(self.command('/ack 1', chat={'type': 'group', 'id': 7}))
        self.command('/ack 1')
        self.command('/ack 1')
        self.command('/mute 15')
        self.command('/unmute')
        self.command('/unmute')
        with s.connect(self.path) as db:
            rows = db.execute('SELECT actor,action,node,target FROM operations ORDER BY id').fetchall()
            self.assertEqual([tuple(row) for row in rows], [
                ('telegram', 'tg/ack', 1, 'p/ct_1'), ('telegram', 'tg/mute', None, None),
                ('telegram', 'tg/unmute', None, None)])

    def test_digest_access_arguments_help_and_empty_read_only(self):
        db = Mock()
        for msg in (self.message('/digest', chat={'type': 'group', 'id': 7}),
                    self.message('/digest', chat={'type': 'private', 'id': 8}),
                    self.message('/digest', **{'from': {'id': 8}}),
                    self.message('/digest', **{'from': None})):
            self.assertIsNone(telegram_command(db, msg, 7))
        for text in ('/digest 0', '/digest 2', '/digest 8', '/digest -1', '/digest +1',
                     '/digest 07', '/digest 1.0', '/digest 1 7', '/digest ' + '9'*5000):
            self.assertIn('用法：/digest [1|7]', telegram_command(db, self.message(text), 7))
        db.execute.assert_not_called()
        for tone in ('cat', 'plain'):
            self.assertIn('/digest [1|7]', self.command('/help', tone))

        with patch('audit.services.s.now', return_value=self.ts), s.connect(self.path) as read_db:
            read_db.execute('PRAGMA query_only = ON')
            text = telegram_command(read_db, self.message('/digest'), 7)
            self.assertEqual(text, telegram_command(read_db, self.message('/digest@bot 1'), 7))
            self.assertTrue(text.startswith('主人，'))
            plain = telegram_command(read_db, self.message('/digest 1'), 7, 'plain')
            self.assertEqual(plain, text.removeprefix('主人，'))
        self.assertIn('开始 0 · 结束 0', text)
        self.assertIn('活动 0 · 待确认已阅 0', text)
        self.assertIn('登记 0 · 在线 0 · 离线 0 · 心跳缺失/异常 0', text)
        self.assertIn('安全抑制 0（未执行） · 确认成功 0 · 失败回执 0 · 结果未确认 0', text)
        self.assertIn('待发送 0 · 累计过期未送达 未记录', text)
        self.assertIn('不是通知送达量', text)
        self.assertIn('非违规结论', text)
        self.assertLessEqual(notify.units(text), notify.LIMIT)
        with s.connect(self.path, True) as write_db:
            s.put(write_db, 'event_days', 2)
            s.put(write_db, 'tg_expired_count', 0)
        week = self.command('/digest 7')
        self.assertIn('历史配置仅保留 2 天，窗口覆盖可能不完整', week)
        self.assertIn('累计过期未送达 0', week)

    def test_scheduled_digest_utc_slots_and_delivery_privacy(self):
        monday = int(datetime(2026, 1, 5, tzinfo=timezone.utc).timestamp())
        slot = monday + 8 * 3600
        self.event(detail='private detail 203.0.113.42')
        with s.connect(self.path, True) as db:
            configure_telegram_digest(db, dict(tg_digest_daily=480, tg_digest_weekly=480))
            for ts in (slot - 1, slot, slot + 10):
                queue_telegram_digests(db, s.settings(db), ts, 'cat')
            rows = s.records(db, 'SELECT kind,ts,body FROM outbox ORDER BY id')
            self.assertEqual([r['kind'] for r in rows], ['tg_digest_daily', 'tg_digest_weekly'])
            self.assertTrue(all(r['ts'] == slot and '主人，' in r['body'] and '203.0.113.42' not in r['body'] for r in rows))
            text, selected = notify.batch(rows, self.env, now=slot)
            self.assertEqual(len(selected), 2)
            self.assertIn('【值班日报】', text)
            self.assertIn('【值班周报】', text)
            # Mute and a missed grace window do not result in catch-up sends.
            tuesday = slot + 86400
            s.put(db, 'mute', tuesday + 600)
            queue_telegram_digests(db, s.settings(db), tuesday + 1, 'plain')
            s.put(db, 'mute', tuesday + 2)
            queue_telegram_digests(db, s.settings(db), tuesday + 3, 'plain')
            queue_telegram_digests(db, s.settings(db), tuesday + 86400 + 900, 'plain')
            self.assertEqual(db.execute('SELECT count(*) FROM outbox').fetchone()[0], 2)
            configure_telegram_digest(db, dict(tg_digest_daily=-1, tg_digest_weekly=480))
            self.assertEqual([r[0] for r in db.execute('SELECT kind FROM outbox')], ['tg_digest_weekly'])
            s.expire_outbox(db, tuesday)
            queue_telegram_digests(db, s.settings(db), tuesday + 2 * 86400, 'plain')
            queue_telegram_digests(db, s.settings(db), slot + 7 * 86400, 'plain')
            self.assertEqual(db.execute('SELECT kind FROM outbox').fetchone()[0], 'tg_digest_weekly')

    def test_midnight_digest_grace_uses_monday_slot_and_persists_deduplication(self):
        monday = int(datetime(2026, 1, 5, tzinfo=timezone.utc).timestamp())
        slot = monday + 23 * 3600 + 59 * 60
        with s.connect(self.path, True) as db:
            configure_telegram_digest(db, dict(tg_digest_daily=1439, tg_digest_weekly=1439))
        for delay in (30, 60, 90, 899, 900, 901):
            with self.subTest(delay=delay):
                with s.connect(self.path, True) as db:
                    db.execute('DELETE FROM outbox')
                    db.execute("DELETE FROM kv WHERE key IN ('tg_digest_daily_day','tg_digest_weekly_day')")
                    queue_telegram_digests(db, s.settings(db), slot + delay, 'plain')
                with s.connect(self.path, True) as db:
                    cfg = s.settings(db)
                    queue_telegram_digests(db, cfg, slot + delay + 1, 'plain')
                    rows = [tuple(r) for r in db.execute('SELECT kind,ts FROM outbox ORDER BY id')]
                    expected = [('tg_digest_daily', slot), ('tg_digest_weekly', slot)] if delay < 900 else []
                    self.assertEqual(rows, expected)
                    for key in ('tg_digest_daily_day', 'tg_digest_weekly_day'):
                        self.assertEqual(cfg.get(key), monday // 86400 if delay < 900 else None)

    def test_queued_digests_are_not_delivered_at_the_grace_deadline(self):
        self.ts = int(datetime(2026, 1, 5, 23, 59, tzinfo=timezone.utc).timestamp())
        with s.connect(self.path, True) as db:
            configure_telegram_digest(db, dict(tg_digest_daily=1439, tg_digest_weekly=1439))
            queue_telegram_digests(db, s.settings(db), self.ts + 899, 'plain')
        self.enqueue('ordinary exact boundary')
        self.ts += 900
        with patch.object(s, 'now', return_value=self.ts), patch.object(self.svc, 'telegram', side_effect=[[], True]) as bot:
            self.svc.poll()
        sent = bot.call_args.kwargs['text']
        self.assertIn('ordinary exact boundary', sent)
        self.assertNotIn('【值班日报】', sent)
        self.assertNotIn('【值班周报】', sent)
        self.assertEqual(self.pending(), 0)
        self.assertIn('累计过期未送达：2', self.command('/status'))

    def test_manually_released_mute_does_not_replay_midnight_digest_slot(self):
        slot = int(datetime(2026, 1, 5, 23, 59, tzinfo=timezone.utc).timestamp())
        self.ts = slot - 30
        with s.connect(self.path, True) as db:
            configure_telegram_digest(db, dict(tg_digest_daily=1439, tg_digest_weekly=1439))
        with patch.object(s, 'now', side_effect=lambda: self.ts):
            self.command('/mute 5')
            self.ts = slot + 90
            self.command('/unmute')
            self.svc.tick()
        self.assertEqual(self.pending(), 0)
        with s.connect(self.path) as db:
            cfg = s.settings(db)
            self.assertEqual(cfg['tg_digest_daily_day'], slot // 86400)
            self.assertEqual(cfg['tg_digest_weekly_day'], slot // 86400)
            self.assertNotIn('tg_expired_count', cfg)

    def test_tick_schedules_only_with_configured_telegram(self):
        monday = int(datetime(2026, 1, 5, tzinfo=timezone.utc).timestamp())
        with s.connect(self.path, True) as db:
            configure_telegram_digest(db, dict(tg_digest_daily=0, tg_digest_weekly=-1))
        with patch('audit.services.s.now', return_value=monday):
            Services(self.path, {}).tick()
            self.assertEqual(self.pending(), 0)
            self.svc.tick()
            Services(self.path, self.env).tick()
        self.assertEqual(self.pending(), 1)

    def test_digest_event_windows_and_current_heartbeat(self):
        self.ts = 1736380800  # 2025-01-09 00:00:00 UTC
        day, week = self.ts - 86400, self.ts - 7*86400
        dates = [(week-1, None, week), (week, week, None), (day-1, day, None),
                 (day, self.ts-1, None), (self.ts-1, None, None), (self.ts, None, None),
                 (week-1, self.ts, None), (week-1, week-1, None), (day-2*86400, day-86400, None)]
        with s.connect(self.path, True) as db:
            for ident, (first, ended, ack) in enumerate(dates, 1):
                db.execute('INSERT INTO events(node,host,target,kind,severity,detail,first,last,hits,ended,ack,end_reason) '
                           'VALUES(?,?,?,?,?,?,?,?,?,?,?,?)',
                           (ident, 'private-node', 'private-instance', 'tcp', '高风险', '203.0.113.42',
                            first, first, 500, ended, ack, 'disabled' if ended == day else None))
            for ident, seen in enumerate((self.ts-60, self.ts-61, None, self.ts+1), 1):
                db.execute('INSERT INTO nodes(id,name,seen,interval) VALUES(?,?,?,?)',
                           (ident, f'private-node-{ident}', seen, 15))
        with patch('audit.services.s.now', return_value=self.ts):
            recent = self.command('/digest')
            extended = self.command('/digest 7')
        self.assertIn('[2025-01-08 00:00:00 UTC，2025-01-09 00:00:00 UTC)', recent)
        self.assertIn('[2025-01-02 00:00:00 UTC，2025-01-09 00:00:00 UTC)', extended)
        self.assertIn('开始 2 · 结束 2（结束不等于恢复）', recent)
        self.assertIn('开始 5 · 结束 4', extended)
        for text in (recent, extended):
            self.assertIn('活动 3 · 待确认已阅 2', text)
            self.assertIn('登记 4 · 在线 1 · 离线 1 · 心跳缺失/异常 2', text)
            for private in ('private-node', 'private-instance', '203.0.113.42', 'disabled'):
                self.assertNotIn(private, text)

    def test_digest_action_outcomes_privacy_and_mocked_transport(self):
        day = self.ts - 86400
        context = json.dumps({'note': 'private-admin-note', 'process': 'private-process'})
        target, uuid = 'private-instance', 'private-instance-uuid'
        with s.connect(self.path, True) as db:
            def case(ident, status, created=day-5, finished=day+1, error=None):
                db.execute('INSERT INTO abuse_cases(id,node,target,uuid,status,created,finished,error,policy,context,ai_status) '
                           'VALUES(?,1,?,?,?,?,?,?,?,?,?)',
                           (ident, target, uuid, status, created, finished, error, '{}', context, 'disabled'))

            def command(ident, status, *, action='auto_ban', dispatched=True, finished=day+1, error=None):
                db.execute('INSERT INTO commands(id,node,target,uuid,action,status,created,expires,delivered,finished,error) '
                           'VALUES(?,1,?,?,?,?,?,?,?,?,?)',
                           (ident, target, uuid, action, status, day-5, day+1, day-4 if dispatched else None,
                            finished, error))

            case('suppressed-at-start', 'suppressed', created=day, finished=day)
            case('suppressed-at-end', 'suppressed', created=self.ts, finished=self.ts)
            case('guarded', 'cancelled', error='shared_anomaly')
            command('guarded', 'cancelled', dispatched=False, error='shared_anomaly')
            case('confirmed', 'succeeded', finished=day)
            command('confirmed', 'succeeded', finished=day)
            case('confirmed-case-only', 'succeeded', created=day-7, finished=day-1)
            command('confirmed-command-only', 'succeeded')
            command('outside-window', 'succeeded', finished=self.ts)
            case('failed', 'failed', error='private-failure-reason')
            command('failed', 'failed', error='private-failure-reason')
            case('dispatched', 'expired')
            command('dispatched', 'expired')
            case('no-dispatch-data', 'expired')
            case('missing-receipt', 'cancelled', error='result_missing')
            case('not-dispatched', 'expired')
            command('not-dispatched', 'expired', dispatched=False)
            case('maintenance-cancelled', 'cancelled', error='maintenance_hold')
            command('maintenance-cancelled', 'cancelled', dispatched=False, error='maintenance_hold')
            case('restored-maintenance-cancelled', 'cancelled', error='maintenance_hold')
            case('restored-coverage-cancelled', 'cancelled', error='observation_coverage')
            case('still-pending', 'pending', finished=None)
            command('still-pending', 'pending', finished=None, dispatched=False)
            command('manual-success', 'succeeded', action='unban')
            command('manual-failed', 'failed', action='ban', finished=day-1)
            command('manual-no-receipt', 'cancelled', action='ban', error='private-maintenance-reason')
            command('manual-unsent', 'expired', action='ban', dispatched=False)
            s.put(db, 'mute', self.ts+120)
            s.put(db, 'tg_expired_count', 4)
            db.execute('INSERT INTO logs(ts,action) VALUES(?,?)', (self.ts, 'private-log-note'))
        self.enqueue('private-queue-body ' + '😀'*5000)

        unauthorized = dict(update_id=1, message=self.message('/digest', **{'from': {'id': 8}}))
        authorized = dict(update_id=2, message=self.message('/digest'))
        with patch('audit.services.s.now', return_value=self.ts), \
                patch.object(self.svc, 'telegram', side_effect=[[authorized, unauthorized], True]) as bot:
            self.svc.poll()
            with s.connect(self.path) as read_db:
                read_db.execute('PRAGMA query_only = ON')
                week = telegram_command(read_db, self.message('/digest 7'), 7)
        self.assertEqual([call.args[0] for call in bot.call_args_list], ['getUpdates', 'sendMessage'])
        payload = bot.call_args.kwargs
        self.assertEqual(payload['chat_id'], 7)
        self.assertNotIn('parse_mode', payload)
        text = payload['text']
        self.assertLessEqual(notify.units(text), notify.LIMIT)
        self.assertIn('自动封禁：安全抑制 2（未执行） · 确认成功 2 · 失败回执 1 · 结果未确认 3 · 未下发已取消/过期 4', text)
        self.assertIn('手动封禁/解封：确认成功 1 · 失败回执 0 · 结果未确认 1 · 未下发已取消/过期 1', text)
        self.assertIn('待发送 1 · 累计过期未送达 4', text)
        self.assertIn('自动封禁：安全抑制 2（未执行） · 确认成功 3', week)
        self.assertIn('手动封禁/解封：确认成功 1 · 失败回执 1', week)
        for reply in (text, week):
            self.assertNotIn('private-', reply)
            self.assertNotIn('shared_anomaly', reply)
            self.assertNotIn('result_missing', reply)
            self.assertNotIn('maintenance_hold', reply)
            self.assertNotIn('observation_coverage', reply)
        self.assertEqual(self.pending(), 1)
        with s.connect(self.path) as db:
            self.assertEqual(s.settings(db)['offset'], 3)
            self.assertEqual(s.settings(db)['mute'], self.ts+120)
            self.assertEqual(db.execute('SELECT count(*) FROM logs').fetchone()[0], 1)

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

    def test_unmute_drops_only_transactions_before_release_at_same_second(self):
        with patch.object(s, 'now', return_value=self.ts):
            self.command('/mute 1')
            self.enqueue('before transaction')
            self.enqueue('future-stamped during mute', ts=self.ts + 60)
            update = dict(update_id=5, message=self.message('/unmute'))

            def telegram(method, token, **payload):
                if method == 'getUpdates':
                    return [update]
                if '已恢复通知' in payload['text']:
                    self.enqueue('after transaction')
                    self.enqueue('after transaction, older timestamp', ts=self.ts - 1)
                return True

            with patch.object(self.svc, 'telegram', side_effect=telegram) as bot:
                self.svc.poll()
                self.svc.poll()
            sent = bot.call_args.kwargs['text']
            self.assertIn('after transaction', sent)
            self.assertIn('after transaction, older timestamp', sent)
            self.assertNotIn('before transaction', sent)
            self.assertNotIn('future-stamped during mute', sent)
            self.assertEqual(self.pending(), 0)
            status = self.command('/status')
        self.assertIn('累计静音清理：2', status)
        self.assertIn('累计过期未送达：未记录', status)

    def test_mute_cleanup_during_flood_backoff_precedes_expiry(self):
        clock = 1000
        flood = notify.TelegramError(429, {'parameters': {'retry_after': 1200}})
        with patch.object(s, 'now', side_effect=lambda: self.ts), \
                patch('audit.services.time.monotonic', side_effect=lambda: clock), \
                patch.object(self.svc, 'telegram', side_effect=flood) as bot:
            self.command('/mute 1')
            self.enqueue('muted ordinary')
            self.enqueue('muted critical', 'abuse:1')
            self.svc.poll()
            self.ts += 60  # A new arrival exactly at natural release is not muted.
            self.enqueue('naturally released but eventually stale')
            self.ts += 1139
            clock += 1199
            self.enqueue('fresh after natural release')
            self.svc.poll()
            self.svc.tick()
            self.svc.tick()  # Already reconciled rows cannot increment twice.
            self.assertEqual([call.args[0] for call in bot.call_args_list], ['getUpdates'])
            self.assertEqual(self.pending(), 1)
            status = self.command('/status')
        self.assertIn('累计静音清理：2', status)
        self.assertIn('累计过期未送达：1', status)

    def test_counter_missing_zero_and_positive_in_read_only_views(self):
        for value in (None, 0, 3):
            with self.subTest(value=value):
                if value is not None:
                    with s.connect(self.path, True) as db:
                        s.put(db, 'tg_expired_count', value)
                        s.put(db, 'tg_suppressed_count', value)
                word = '未记录' if value is None else str(value)
                for label in ('累计过期未送达', '累计静音清理'):
                    self.assertIn(f'{label}：{word}', self.command('/status'))
                    self.assertIn(f'{label} {word}', self.command('/digest'))
                with s.connect(self.path) as db:
                    view = health.snapshot(db, services=self.svc, geo=None)
                    check = next(check for check in view['checks'] if check['id'] == 'notifications')
                    self.assertIn(f'累计过期未送达：{word}。', check['details'])
                    self.assertIn(f'累计静音清理：{word}。', check['details'])
                    self.assertEqual(s.settings(db).get('tg_expired_count'), value)
                    self.assertEqual(s.settings(db).get('tg_suppressed_count'), value)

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


    @staticmethod
    def prefs(**changes):
        return dict(pool_threshold=0, backup_results=False, timezone='UTC', quiet_start=-1, quiet_end=-1) | changes

    def configure_notices(self, **changes):
        with s.connect(self.path, True) as db:
            return configure_telegram_notifications(db, self.prefs(**changes))

    def test_pool_threshold_only_from_new_current_per_pool_measurements(self):
        self.enterContext(patch.object(s, 'now', side_effect=lambda: self.ts))
        self.configure_notices(pool_threshold=90)
        with s.connect(self.path, True) as db:
            token = s.enroll(db, s.issue(db, 'capacity-node'))
        pool = self.health_storage()['pools'][0] | {'total': 10000, 'used': 9000}
        unavailable = self.health_storage()['pools'][1]

        def report(pools, status='partial', *, measured=None, sampled=None):
            self.ts += 2
            storage = self.health_storage(measured_at=self.ts if measured is None else measured,
                                          pools_status=status, pools=pools)
            with s.connect(self.path, True) as db:
                return report_telegram_capacity(db, token, dict(instances=[], version='test', arch='test',
                                                sampled=self.ts if sampled is None else sampled,
                                                host={'storage': storage}), response=True)

        report([pool | {'used': 8999}, unavailable])  # do not round up to 90%
        report([pool], 'ok', measured=self.ts - 700)  # stale cache even with a fresh heartbeat
        report([pool], 'ok', measured=self.ts + 12, sampled=self.ts + 12)  # future clock skew
        self.assertEqual(self.pending(), 0)
        self.ts += 15
        report([pool, unavailable])  # one valid pool in a partial inventory
        first = self.ts
        report([pool, unavailable], sampled=first)  # same report watermark
        report([pool, unavailable], measured=first)  # new heartbeat, same capacity cache
        report([pool | {'used': 9850}, unavailable])  # still high
        report([unavailable], 'unavailable')  # neither absence nor missing measurements re-arm
        report([pool, unavailable])
        self.assertEqual(self.pending(), 1)
        report([pool | {'used': 0}, unavailable])  # current valid low re-arms
        report([pool, unavailable])
        report([pool, pool | {'name': 'other-pool'}], 'ok')  # independent pool
        self.assertEqual(self.pending(), 3)
        with s.connect(self.path) as db:
            rows = s.records(db, 'SELECT * FROM outbox ORDER BY id')
        for row in rows:
            self.assertEqual(row['kind'], notify.POOL_CAPACITY)
        text, sent = notify.batch(rows, self.env, 'plain')
        self.assertEqual(sent, rows)
        for label in ('capacity-node', 'other-pool', '共享后端', '90.0%', notify.timestamp(first)):
            self.assertIn(label, text)
        self.assertNotIn('unknown', text)
        self.assertNotIn('主人', text)
        self.configure_notices(pool_threshold=91)
        self.assertEqual(self.pending(), 0)
        report([pool | {'used': 9100}, unavailable])
        self.assertEqual(self.pending(), 1)
        self.configure_notices()
        report([pool | {'used': 9900}, unavailable])
        self.assertEqual(self.pending(), 0)

    def test_quiet_hours_local_boundaries_and_dst(self):
        def utc(stamp):
            return int(datetime.fromisoformat(stamp).replace(tzinfo=timezone.utc).timestamp())

        def check(start, end, examples):
            self.configure_notices(quiet_start=start, quiet_end=end, timezone='America/New_York')
            with s.connect(self.path) as db:
                cfg = s.settings(db)
            for stamp, expected in examples:
                with self.subTest(stamp=stamp):
                    self.assertIs(telegram_quiet(cfg, utc(stamp)), expected)

        check(22 * 60, 6 * 60, [('2026-01-12T02:59:59', False), ('2026-01-12T03:00', True),
                               ('2026-01-12T10:59:59', True), ('2026-01-12T11:00', False),
                               ('2026-07-12T02:00', True), ('2026-07-12T10:00', False)])
        check(60, 120, [('2026-11-01T05:30', True), ('2026-11-01T06:30', True), ('2026-11-01T07:00', False)])
        check(120, 180, [('2026-03-08T06:59:59', False), ('2026-03-08T07:00', False)])

    def test_quiet_hours_delivery_splits_critical_from_silent_and_preserves_manual_mute(self):
        self.ts = int(datetime(2026, 7, 12, 2, tzinfo=timezone.utc).timestamp())  # 22:00 America/New_York
        self.configure_notices(timezone='America/New_York', quiet_start=22 * 60, quiet_end=6 * 60)
        self.enqueue('ordinary')
        self.enqueue('success', notify.BACKUP_RESULT + 'succeeded')
        self.enqueue('needs attention', notify.BACKUP_RESULT + 'uncertain')
        self.enqueue('自动封禁成功 · node', 'abuse:result')
        self.enqueue('digest', 'tg_digest_daily')
        with patch.object(s, 'now', side_effect=lambda: self.ts), patch.object(self.svc, 'telegram', return_value=[]) as bot:
            self.assertIn('夜间静默', self.command('/status'))
            for _ in range(3):
                self.svc.poll()
            self.assertEqual(self.pending(), 0)
            sends = [call.kwargs for call in bot.call_args_list if call.args[0] == 'sendMessage']
            first, critical, last = sends
            self.assertTrue(first['disable_notification'])
            self.assertIn('备份成功', first['text'])
            self.assertNotIn('needs attention', first['text'])
            self.assertNotIn('disable_notification', critical)
            self.assertIn('备份结果未确认', critical['text'])
            self.assertIn('封禁成功', critical['text'])
            self.assertTrue(last['disable_notification'])
            self.assertIn('值班日报', last['text'])
            self.command('/mute 1')
            self.enqueue('manual override', notify.BACKUP_RESULT + 'failed')
            bot.reset_mock()
            self.svc.poll()
            self.assertEqual(self.pending(), 0)
            self.assertEqual([call.args[0] for call in bot.call_args_list], ['getUpdates'])
            self.command('/unmute')
            msg = self.message('/status')
            bot.side_effect = [[dict(update_id=1, message=msg)], {}]
            self.svc.poll()
            self.assertNotIn('disable_notification', bot.call_args.kwargs)  # requested reply
            bot.side_effect = None
            self.ts += 8 * 3600  # exact half-open end: 06:00 local
            self.enqueue('audible again')
            self.svc.poll()
            self.assertIn('audible again', bot.call_args.kwargs['text'])
            self.assertNotIn('disable_notification', bot.call_args.kwargs)

    def test_notification_preferences_http_authorization_validation_and_report_wiring(self):
        # Drive the real HTTP parser/dispatcher over in-memory byte streams.
        # The fixture opens no sockets and does not start the Services workers.
        class MemoryHandler(Handler):
            def setup(self):
                self.rfile, self.wfile = self.request

            def finish(self):
                pass

        env = self.env | {'TG_TOKEN': '123:mock_token'}
        with patch('controller.ThreadingHTTPServer.__init__', return_value=None):
            app = Controller(self.path, 'telegram-test-password', 0, env)

        def request(route, status, data=None, **headers):
            method = 'POST' if data is not None else 'GET'
            body = json.dumps(data).encode() if data is not None else b''
            headers = {'Host': 'localhost', 'Origin': 'http://localhost', 'X-Audit': '1',
                       'Content-Type': 'application/json', 'Content-Length': str(len(body))} | headers
            crlf = chr(13) + chr(10)
            raw = crlf.join([f'{method} /api/v1/{route} HTTP/1.1',
                             *(f'{k}: {v}' for k, v in headers.items()), '', ''])
            output = BytesIO()
            MemoryHandler((BytesIO(raw.encode() + body), output), ('127.0.0.1', 0), app)
            head, payload = output.getvalue().split((crlf * 2).encode(), 1)
            message = json.loads(payload)
            self.assertEqual(int(head.split(b' ')[1]), status, message)
            return message

        with s.connect(self.path, True) as db:
            root = db.execute("SELECT * FROM administrators WHERE username='incus'").fetchone()
            administrators.change(db, ('create', 'monitor', False, ['settings'], root['password_hash']))
            monitor = db.execute("SELECT * FROM administrators WHERE username='monitor'").fetchone()
            for row in (root, monitor):
                app.sessions[row['username']] = (self.ts + 3600, row['id'], row['revision'])
            token = s.enroll(db, s.issue(db, 'api-node'))
        full, scoped = dict(Cookie='ia=incus'), dict(Cookie='ia=monitor')
        route = 'telegram/notifications'
        prefs = self.prefs(pool_threshold=50, backup_results=True, quiet_start=0, quiet_end=1, timezone='Asia/Shanghai')
        request(route, 401, prefs)
        request(route, 403, prefs, **scoped)
        request(route, 401, prefs, **(full | {'Origin': 'http://other.invalid'}))
        self.assertEqual(request('dashboard', 200, **full)['telegram_notifications'], self.prefs())
        for bad in ({'timezone': '../localtime'}, {'timezone': 'Unknown/Zone'}, {'quiet_end': -1}, {'quiet_end': 0},
                    {'pool_threshold': True}, {'pool_threshold': 101}, {'backup_results': 1}, {'TG_TOKEN': 'forbidden'}):
            with self.subTest(bad=bad):
                request(route, 400, prefs | bad, **full)
        self.assertEqual(request(route, 200, prefs, **full), prefs)
        snapshot = request('dashboard', 200, **full)
        self.assertEqual(snapshot['telegram_notifications'], prefs)
        self.assertNotIn('123:mock_token', json.dumps(snapshot))
        monitor_view = request('dashboard', 200, **scoped)
        self.assertNotIn('telegram_notifications', monitor_view)
        self.assertNotIn('Asia/Shanghai', json.dumps(monitor_view))
        with s.connect(self.path) as db:
            op = db.execute('SELECT action,target,outcome FROM operations ORDER BY id DESC LIMIT 1').fetchone()
            self.assertEqual(tuple(op), ('integrations', 'Telegram 通知', 'applied'))
            self.assertEqual(telegram_preferences(s.settings(db)), prefs)
        sampled = s.now()
        pools = self.health_storage()['pools']
        pools[0]['used'] = 100
        report = dict(instances=[], version='test', arch='test', sampled=sampled,
                      host={'storage': self.health_storage(measured_at=sampled, pools=pools)})
        for _ in range(2):
            request('report', 200, report, Authorization='Bearer ' + token)
        self.assertEqual(self.pending(), 1)
        with patch.object(app.services, 'telegram', return_value=[]) as bot:
            app.services.poll()
        self.assertEqual(bot.call_args.args[0], 'sendMessage')
        self.assertIn('api-node', bot.call_args.kwargs['text'])
        self.assertEqual(self.pending(), 0)
        app.demo = True
        request(route, 400, self.prefs(), **full)


if __name__ == '__main__':
    unittest.main()
