"""Offline archive alert transitions and routing, using disposable SQLite only."""
from pathlib import Path
import sqlite3
import tempfile
import unittest
from unittest.mock import patch

from audit import archive_alerts as alerts, notify, services, store, remote_archive


TS = 1704067200  # Midnight UTC.
NODE = '华东 · node-01'
TARGET = 'default/web-01'


class ArchiveAlerts(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory(prefix='archive-alerts-')
        self.addCleanup(temp.cleanup)
        self.path = Path(temp.name) / 'offline.db'
        self.db = sqlite3.connect(self.path)
        self.addCleanup(self.db.close)
        self.db.row_factory = sqlite3.Row
        self.db.executescript(store.SCHEMA + remote_archive.SCHEMA)

    def configure(self, enabled=True):
        services.configure_telegram_notifications(self.db, dict(
            pool_threshold=0, backup_results=enabled, quiet_start=22 * 60, quiet_end=6 * 60, timezone='UTC'))

    def rows(self):
        return [dict(row) for row in self.db.execute('SELECT * FROM outbox ORDER BY id')]

    def capacity(self, used, available, previous=0, node=NODE):
        return alerts.capacity(self.db, node_name=node, used=used, available=available, previous=previous, ts=TS)

    def verification(self, result, node=NODE, target=TARGET):
        alerts.verification(self.db, node_name=node, target=target, result=result, ts=TS)

    def test_default_off_opt_out_purges_only_subscription_and_rearms(self):
        self.assertFalse(services.telegram_preferences(store.settings(self.db))['backup_results'])
        previous = self.capacity(99, 1)
        self.verification('failed')
        self.assertEqual(previous, 0)
        self.assertEqual(self.rows(), [])
        self.configure()
        previous = self.capacity(99, 1, previous)
        self.verification('missing')
        self.assertEqual(previous, 2)
        self.assertEqual(len(self.rows()), 2)
        self.db.execute('INSERT INTO outbox(ts,body,kind) VALUES(?,?,?)', (TS, 'unrelated', notify.POOL_CAPACITY))
        self.configure(False)
        previous = self.capacity(99, 1, previous)
        self.verification('mismatch')
        self.assertEqual(previous, 0)
        self.assertEqual([row['kind'] for row in self.rows()], [notify.POOL_CAPACITY])
        self.configure()
        self.assertEqual(self.capacity(99, 1, previous), 2)
        self.assertEqual(len(self.rows()), 2)

    def test_hysteresis_silent_downgrade_and_single_recovery(self):
        self.configure()
        previous = 0
        for used, expected, count in [(8499, 0, 0), (8500, 1, 1), (8499, 1, 1), (8000, 1, 1),
                                      (9499, 1, 1), (9500, 2, 2), (9900, 2, 2), (9000, 2, 2),
                                      (8999, 1, 2), (9400, 1, 2), (9500, 2, 3), (8400, 1, 3),
                                      (7999, 0, 4), (0, 0, 4), (9500, 2, 5), (0, 0, 6)]:
            with self.subTest(used=used, previous=previous):
                previous = self.capacity(used, 10000 - used, previous)
                self.assertEqual(previous, expected)
                self.assertEqual(len(self.rows()), count)
        rows = self.rows()
        self.assertEqual([r['kind'] for r in rows], [alerts.PREFIX + 'capacity:' + kind for kind in
                         ('warning', 'critical', 'critical', 'recovered', 'critical', 'recovered')])
        self.assertIn('85.0%', rows[0]['body'])
        self.assertIn('95.0%', rows[1]['body'])
        self.assertIn('已恢复', rows[3]['body'])
        self.assertIn('79.9%', rows[3]['body'])
        for row in rows:
            self.assertIn(NODE, row['body'])
            self.assertEqual(row['ts'], TS)

    def test_unknown_or_invalid_quota_never_recovers_or_escalates(self):
        self.configure()
        for invalid in (None, -1, 0.0, '0', False, True, 2**63, {'error': 'private'}):
            for previous in (0, 1, 2):
                self.assertEqual(self.capacity(99, invalid, previous), previous)
                self.assertEqual(self.capacity(invalid, 1, previous), previous)
        self.assertEqual(self.rows(), [])
        self.assertEqual(self.capacity(None, 0), 2)
        self.assertEqual(self.capacity(0, 0, 2), 2)
        self.assertEqual(self.capacity(0, 0), 2)
        self.assertEqual(self.capacity(123, 0, 1), 2)
        self.assertEqual(len(self.rows()), 3)
        for row in self.rows():
            self.assertIn('可用：0 字节', row['body'])
            self.assertNotIn('已用：', row['body'])
            self.assertNotIn('%', row['body'])

    def test_large_quota_does_not_round_up_and_destinations_are_independent(self):
        self.configure()
        scale = 10**16
        self.assertEqual(self.capacity(85 * scale - 1, 15 * scale + 1), 0)
        self.assertEqual(self.capacity(95 * scale - 1, 5 * scale + 1), 1)
        self.assertIn('94.9%', self.rows()[0]['body'])
        # The caller, not a node-name lookup, selects the previous state.
        self.assertEqual(self.capacity(89, 11, previous=1), 1)
        self.assertEqual(self.capacity(89, 11, previous=0), 1)
        self.assertEqual(len(self.rows()), 2)

    def test_verification_categories_are_not_backup_receipts(self):
        self.configure()
        for result in ('verified', 'succeeded', 'unknown', None, {}, ['missing'], 'failed: raw detail'):
            self.verification(result)
        self.assertEqual(self.rows(), [])
        for result, detail in [('missing', '未找到归档'), ('mismatch', '校验不一致'), ('failed', '无法确认')]:
            self.verification(result)
            row = self.rows()[-1]
            self.assertEqual(row['kind'], notify.BACKUP_RESULT + 'archive:verification:' + result)
            self.assertNotIn(row['kind'].removeprefix(notify.BACKUP_RESULT), notify.BACKUP_OUTCOMES)
            self.assertFalse(notify.critical(row['kind']))
            for label in (detail, NODE, TARGET, 'WebDAV 归档回读'):
                self.assertIn(label, row['body'])
        text, sent = notify.batch(self.rows(), {}, 'plain', now=TS)
        self.assertEqual(len(sent), 3)
        self.assertIn(notify.timestamp(TS), text)
        self.assertNotIn('【容器备份】', text)
        self.assertNotIn('备份失败', text)

    def test_sensitive_or_malformed_fields_do_not_reach_outbox(self):
        self.configure()
        digest = 'Ab01' * 16
        for value in ('ia-backup-' + digest + '.tar.gz', digest, 'default/' + digest,
                      'https://user:private@host.invalid/dav', 'token=private', 'Bearer private',
                      'node\n伪造', 'node\u202e伪造', {'password': 'private'}):
            self.verification('missing', value, value)
            self.capacity(90, 10, node=value)
        for row in self.rows():
            self.assertIn('标签已隐藏', row['body'])
            for part in ('ia-backup-', 'Ab01', 'private', 'host.invalid', '伪造', 'password'):
                self.assertNotIn(part, str(row))

    def test_caller_can_roll_back_and_retry_both_transitions(self):
        self.configure()
        self.db.commit()
        self.assertEqual(self.capacity(90, 10), 1)
        self.verification('failed')
        self.db.rollback()
        self.assertEqual(self.rows(), [])
        self.assertEqual(self.capacity(90, 10), 1)
        self.verification('failed')
        self.assertEqual(len(self.rows()), 2)

    def test_delivery_respects_quiet_hours_and_manual_mute_without_network(self):
        self.configure()
        self.capacity(95, 5)
        self.verification('failed')
        self.db.execute('INSERT INTO outbox(ts,body,kind) VALUES(?,?,?)',
                        (TS, 'real backup receipt', notify.BACKUP_RESULT + 'failed'))
        self.db.commit()
        svc = services.Services(self.path, {'TG_USER_ID': '7', 'TG_TOKEN': 'synthetic-only'})
        with patch.object(store, 'now', return_value=TS), patch.object(svc, 'telegram', return_value=[]) as bot:
            svc.poll()
            svc.poll()
            silent, audible = [c.kwargs for c in bot.call_args_list if c.args[0] == 'sendMessage']
            self.assertTrue(silent['disable_notification'])
            self.assertIn('容量临界', silent['text'])
            self.assertIn('归档回读', silent['text'])
            self.assertNotIn('real backup receipt', silent['text'])
            self.assertNotIn('disable_notification', audible)
            self.assertIn('real backup receipt', audible['text'])
            self.assertEqual(self.rows(), [])
            bot.reset_mock()
            store.put(self.db, 'mute', TS + 60)
            self.verification('missing')
            self.db.commit()
            svc.poll()
            self.assertFalse(any(c.args[0] == 'sendMessage' for c in bot.call_args_list))
            self.assertEqual(self.rows(), [])
