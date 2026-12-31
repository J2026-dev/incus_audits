"""Synthetic local contracts for bounded, read-only system health snapshots."""
import copy
import json
import sqlite3
import threading
import unittest
from types import SimpleNamespace
from unittest.mock import patch

from audit import health, store as s
from audit.database import Record
from audit.geoip import GeoDB


NOW = 1800000000
SECRET = 'private-password-path-object-name'
IDS = ['controller', 'database', 'notifications', 'geodb', 'integrations', 'backup']


def metadata():
    return dict(city=dict(checked=NOW, edition='2027-01'),
                asn=dict(checked=NOW, edition='2026-11'),
                cdn=dict(providers={key: dict(checked=NOW, prefixes=2)
                                    for key in ('cloudflare', 'fastly', 'cloudfront')}),
                ip2region={key: dict(ready=True, checked=NOW, updated=NOW)
                           for key in ('ipv4', 'ipv6')})


class LocalGeo:
    def __init__(self, data=None):
        self.data = metadata() if data is None else data
        self.calls = []

    def lookup(self, addresses):
        if type(addresses) is not set or addresses:
            raise AssertionError('Must use an empty set')
        self.calls.append(addresses)
        return dict(databases=self.data, locations={SECRET: SECRET}, extra=SECRET)

    def __getattr__(self, name):
        raise AssertionError('Unexpected GeoDB access')


class LocalServices:
    def __init__(self, **enabled):
        self.enabled = dict(tg=True, ai=True, dav=True) | enabled
        self.config_lock = threading.Lock()
        self.tg_lock = threading.Lock()
        self.ai_lock = threading.Lock()
        self.backup_lock = threading.Lock()

    def __getattr__(self, name):
        raise AssertionError('Unexpected service access')


class Cursor:
    def __init__(self, rows):
        self.rows = rows

    def fetchone(self):
        return self.rows[0] if self.rows else None

    def __iter__(self):
        return iter(self.rows)


class PostgresFixture:
    """A local fake: never opens a connection, and rejects unexpected SQL."""
    def __init__(self, fail=None, capacity=4096):
        self.calls = []
        self.fail = fail
        self.capacity = capacity

    def execute(self, sql):
        self.calls.append(sql)
        if self.fail and self.fail in sql:
            raise RuntimeError(SECRET)
        if sql == 'SELECT 1':
            return Cursor([(1,)])
        if sql == 'SELECT pg_database_size(current_database())':
            return Cursor([(self.capacity,)])
        if sql == 'SELECT count(*) FROM nodes':
            return Cursor([(0,)])
        if sql == 'SELECT count(*) AS pending,min(ts) AS oldest FROM outbox':
            return Cursor([Record(pending=0, oldest=None)])
        if sql.startswith('SELECT id,name,seen,sampled,interval FROM nodes ORDER BY id LIMIT 200'):
            return Cursor([])
        if sql.startswith('SELECT key,value FROM kv WHERE key IN '):
            return Cursor([])
        raise AssertionError('Unexpected SQL')


class SystemHealth(unittest.TestCase):
    def setUp(self):
        self.db = sqlite3.connect(':memory:')
        self.db.row_factory = sqlite3.Row
        self.addCleanup(self.db.close)
        # Only the fields this projection is allowed to read are needed.
        self.db.executescript('''
            CREATE TABLE nodes(id INTEGER PRIMARY KEY,name TEXT,seen INTEGER,sampled INTEGER,interval INTEGER);
            CREATE TABLE kv(key TEXT PRIMARY KEY,value INTEGER);
            CREATE TABLE outbox(id INTEGER PRIMARY KEY,ts INTEGER,body TEXT,kind TEXT);
        ''')
        self.services = LocalServices()
        self.geo = LocalGeo()
        self.clock = patch.object(s, 'now', return_value=NOW)
        self.clock.start()
        self.addCleanup(self.clock.stop)

    def snap(self, **kwargs):
        return health.snapshot(kwargs.pop('db', self.db), services=kwargs.pop('services', self.services),
                               geo=kwargs.pop('geo', self.geo), **kwargs)

    def checks(self, **kwargs):
        return {entry['id']: entry for entry in self.snap(**kwargs)['checks']}

    def config(self, **values):
        self.db.executemany('INSERT OR REPLACE INTO kv(key,value) VALUES(?,?)', values.items())

    def node(self, ident=1, seen=NOW, sampled=NOW, interval=15, name='合成节点'):
        self.db.execute('INSERT INTO nodes VALUES(?,?,?,?,?)', (ident, name, seen, sampled, interval))

    def text(self, check):
        return check['summary'] + '\n' + '\n'.join(check['details'])

    def test_wire_shape_and_fixed_check_ids(self):
        self.node()
        result = self.snap(uptime_seconds=12.9)
        self.assertEqual(set(result), {'generated_at', 'checks', 'nodes', 'nodes_total', 'nodes_truncated'})
        self.assertEqual(result['generated_at'], NOW)
        self.assertEqual([entry['id'] for entry in result['checks']], IDS)
        for entry in result['checks']:
            self.assertEqual(set(entry), {'id', 'label', 'status', 'summary', 'details'})
            self.assertIn(entry['status'], ('ok', 'warn', 'unknown', 'disabled'))
            self.assertTrue(all(type(text) is str for text in entry['details']))
        self.assertEqual(set(result['nodes'][0]), {'id', 'name', 'online', 'seen', 'sampled', 'interval',
                                                 'heartbeat_age', 'clock_skew', 'status'})
        self.assertEqual(result['nodes'][0]['name'], '合成节点')
        self.assertIn('运行时间：12 秒', self.text(result['checks'][0]))
        self.assertEqual((result['nodes_total'], result['nodes_truncated']), (1, False))
        self.assertEqual(self.geo.calls, [set()])
        json.dumps(result, allow_nan=False)

    def test_node_online_matches_store_at_different_intervals(self):
        for ident, (age, interval) in enumerate(((60, 15), (61, 15), (105, 30), (106, 30), (0, 300)), 1):
            self.node(ident, NOW-age, NOW-age, interval)
        for row in self.snap()['nodes']:
            self.assertEqual(row['online'], s.online(row, NOW))
            self.assertEqual(row['heartbeat_age'], NOW-row['seen'])
            self.assertEqual(row['status'], 'ok' if row['online'] else 'warn')

    def test_future_seen_keeps_online_rule_but_warns(self):
        self.node(seen=NOW+5, sampled=NOW+4)
        row = self.snap()['nodes'][0]
        self.assertTrue(row['online'])
        self.assertEqual((row['heartbeat_age'], row['clock_skew'], row['status']), (-5, -1, 'warn'))

    def test_future_sampling_warns_even_with_small_skew(self):
        self.node(sampled=NOW+1)
        self.assertEqual(self.snap()['nodes'][0]['status'], 'warn')

    def test_clock_skew_is_signed_and_threshold_is_strict(self):
        for ident, skew in enumerate((-91, -90, 90, 91), 1):
            self.node(ident, NOW-100, NOW-100+skew, 300)
        rows = self.snap()['nodes']
        self.assertEqual([row['clock_skew'] for row in rows], [-91, -90, 90, 91])
        self.assertEqual([row['status'] for row in rows], ['warn', 'ok', 'ok', 'warn'])

    def test_zero_and_missing_timestamps_are_not_healthy(self):
        for ident, (seen, sampled) in enumerate(((0, 0), (None, None), (NOW, 0), (NOW, None)), 1):
            self.node(ident, seen, sampled)
        rows = self.snap()['nodes']
        self.assertEqual([row['seen'] for row in rows[:2]], [None, None])
        self.assertEqual([row['heartbeat_age'] for row in rows[:2]], [None, None])
        self.assertTrue(all(row['sampled'] is None and row['clock_skew'] is None for row in rows))
        self.assertTrue(all(row['status'] != 'ok' for row in rows))
        self.assertEqual([row['status'] for row in rows[2:]], ['unknown', 'unknown'])

    def test_nodes_are_bounded_ordered_and_counted(self):
        for ident in reversed(range(1, 204)):
            self.node(ident)
        result = self.snap()
        self.assertEqual([row['id'] for row in result['nodes']], list(range(1, 201)))
        self.assertEqual(result['nodes_total'], 203)
        self.assertTrue(result['nodes_truncated'])
        self.assertEqual(result['checks'][0]['status'], 'unknown')
        self.assertNotIn('容量正常', self.text(result['checks'][0]))

    def test_exact_node_limit_is_not_truncated(self):
        for ident in range(1, 201):
            self.node(ident)
        self.assertFalse(self.snap()['nodes_truncated'])

    def test_queue_counts_all_old_messages_without_pruning(self):
        self.db.execute('INSERT INTO outbox VALUES(1,?,?,?)', (NOW-100000, SECRET, 'cpu'))
        self.db.execute('INSERT INTO outbox VALUES(2,?,?,?)', (NOW-50, SECRET, 'abuse:result'))
        self.config(mute=NOW+120)
        check = self.checks()['notifications']
        self.assertEqual(check['status'], 'warn')
        self.assertIn('待发送数量：2', self.text(check))
        self.assertIn('100000 秒', self.text(check))
        self.assertIn('剩余 120 秒', self.text(check))
        self.assertIn('过期未送达：未记录', self.text(check))
        self.assertEqual(self.db.execute('SELECT count(*) FROM outbox').fetchone()[0], 2)

    def test_missing_expired_count_differs_from_true_zero(self):
        before = self.text(self.checks()['notifications'])
        self.config(tg_expired_count=0, mute=0)
        after = self.text(self.checks()['notifications'])
        self.assertIn('过期未送达：未记录', before)
        self.assertIn('过期未送达：0', after)
        self.assertIn('待发送数量：0', after)
        self.assertNotIn('最早入队', after)
        self.assertNotIn('已送达', after)

    def test_unconfigured_telegram_is_disabled_but_queue_warns(self):
        self.services.enabled['tg'] = False
        check = self.checks()['notifications']
        self.assertEqual(check['status'], 'disabled')
        self.assertIn('未验证送达', self.text(check))
        self.db.execute('INSERT INTO outbox VALUES(1,?,?,?)', (NOW, SECRET, 'cpu'))
        self.assertEqual(self.checks()['notifications']['status'], 'warn')

    def test_future_or_missing_queue_time_is_explicit(self):
        for ts, text in ((NOW+2, '时间在未来'), (0, '时间缺失'), (None, '时间缺失')):
            with self.subTest(ts=ts):
                self.db.execute('DELETE FROM outbox')
                self.db.execute('INSERT INTO outbox VALUES(1,?,?,?)', (ts, SECRET, 'cpu'))
                check = self.checks()['notifications']
                self.assertEqual(check['status'], 'warn')
                self.assertIn(text, self.text(check))

    def test_backup_success_is_not_restore_verification(self):
        self.config(backup_ts=NOW-1, attempt=NOW-2, backup_hours=24,
                    restore_verified_at=NOW, business_backup_password=123)
        check = self.checks()['backup']
        self.assertEqual(check['status'], 'unknown')
        self.assertIn('恢复验证时间未知', self.text(check))
        self.assertIn('上传完成不等于可恢复', self.text(check))
        self.assertIn('24 小时', self.text(check))
        self.assertNotIn('可恢复。', check['summary'])

    def test_backup_overdue_missing_future_and_unconfirmed_attempt(self):
        cases = [dict(backup_hours=1), dict(backup_hours=1, backup_ts=NOW-3601),
                 dict(backup_ts=NOW+1), dict(attempt=NOW+1),
                 dict(backup_ts=NOW-20, attempt=NOW-10)]
        for cfg in cases:
            with self.subTest(cfg=cfg):
                self.db.execute('DELETE FROM kv')
                self.config(**cfg)
                check = self.checks()['backup']
                self.assertEqual(check['status'], 'warn')
                self.assertIn('恢复验证时间未知', self.text(check))

    def test_backup_zero_time_means_unrecorded_and_schedule_can_be_disabled(self):
        self.config(backup_ts=0, attempt=0, backup_hours=0)
        check = self.checks()['backup']
        self.assertEqual(check['status'], 'unknown')
        self.assertIn('自动归档未启用', self.text(check))
        self.assertIn('最近上传完成时间未记录', self.text(check))
        self.services.enabled['dav'] = False
        self.assertEqual(self.checks()['backup']['status'], 'disabled')
        self.config(backup_hours=24)
        self.assertEqual(self.checks()['backup']['status'], 'warn')

    def test_locks_only_describe_this_process(self):
        for key in ('config_lock', 'tg_lock', 'ai_lock', 'backup_lock'):
            getattr(self.services, key).acquire()
            self.addCleanup(getattr(self.services, key).release)
        checks = self.checks()
        for ident in ('controller', 'notifications', 'integrations', 'backup'):
            text = self.text(checks[ident])
            self.assertIn('本进程锁忙', text)
            self.assertIn('未验证后台任务存活', text)
            self.assertNotIn('连接成功', text)
        self.assertEqual(checks['backup']['status'], 'unknown')

    def test_enabled_values_must_be_booleans(self):
        self.services.enabled = dict(tg=SECRET, ai=1, dav=0, extra=SECRET)
        checks = self.checks()
        for ident in ('notifications', 'integrations', 'backup'):
            self.assertEqual(checks[ident]['status'], 'unknown')
        self.assertNotIn(SECRET, json.dumps(checks))

    def test_geodb_fresh_complete_and_partial(self):
        self.assertEqual(self.checks()['geodb']['status'], 'ok')
        del self.geo.data['asn']
        self.assertEqual(self.checks()['geodb']['status'], 'unknown')
        self.geo.data = {}
        self.assertEqual(self.checks()['geodb']['status'], 'unknown')

    def test_geodb_missing_future_and_48_hour_boundary(self):
        for stamp, expected in ((NOW-172800, 'ok'), (NOW-172801, 'warn'),
                                (NOW+1, 'warn'), (None, 'warn'), (0, 'warn'), (True, 'warn')):
            with self.subTest(stamp=stamp):
                self.geo.data = metadata()
                self.geo.data['city']['checked'] = stamp
                self.assertEqual(self.checks()['geodb']['status'], expected)

    def test_cdn_and_region_have_individual_freshness(self):
        for section, field, value in (('cdn', 'checked', NOW+1), ('cdn', 'prefixes', 0),
                                      ('ip2region', 'ready', False), ('ip2region', 'checked', 0),
                                      ('ip2region', 'updated', NOW+1)):
            with self.subTest(section=section, field=field):
                self.geo.data = metadata()
                entry = (self.geo.data['cdn']['providers']['cloudfront'] if section == 'cdn'
                         else self.geo.data['ip2region']['ipv6'])
                entry[field] = value
                self.assertNotEqual(self.checks()['geodb']['status'], 'ok')

    def test_daily_not_modified_region_is_not_stale(self):
        # A valid conditional HTTP 304 refreshes checked, not updated.
        for family in ('ipv4', 'ipv6'):
            self.geo.data['ip2region'][family]['updated'] = NOW - 30 * 86400
        check = self.checks()['geodb']
        self.assertEqual(check['status'], 'ok')
        self.assertIn('每日检查不会更新文件时间', self.text(check))

    def test_edition_unpublished_or_unrecognized_is_not_an_error(self):
        for edition in ('2026-11', '2027-02', None, SECRET, '2026-99'):
            self.geo.data['city']['edition'] = edition
            self.assertEqual(self.checks()['geodb']['status'], 'ok')
            self.assertNotIn(SECRET, json.dumps(self.snap()))

    def test_malicious_extra_metadata_and_non_numeric_values_never_leak(self):
        def poison(value):
            if isinstance(value, dict):
                for entry in list(value.values()):
                    poison(entry)
                value['error'] = value['path'] = value['env'] = SECRET
        poison(self.geo.data)
        self.geo.data['cdn']['providers'][SECRET] = dict(checked=NOW, prefixes=SECRET)
        self.geo.data['city']['edition'] = SECRET
        self.geo.data['asn']['checked'] = SECRET
        self.geo.data['cdn']['providers']['fastly']['prefixes'] = SECRET
        self.geo.data['ip2region']['ipv4']['updated'] = SECRET
        self.config(tg_expired_count=SECRET, mute=SECRET, backup_ts=SECRET, attempt=SECRET,
                    backup_hours=SECRET, extra=SECRET)
        before = copy.deepcopy(self.geo.data)
        result = self.snap(uptime_seconds=SECRET)
        self.assertNotIn(SECRET, json.dumps(result, ensure_ascii=False))
        self.assertEqual(self.geo.data, before)
        self.assertNotEqual(result['checks'][3]['status'], 'ok')

    def test_real_empty_geodb_lookup_never_uses_readers(self):
        class UnusedReader:
            def get(self, address):
                raise AssertionError('No IP lookup allowed')
        geo = GeoDB.__new__(GeoDB)
        geo.lock = threading.Lock()
        geo.readers = dict(city=UnusedReader(), asn=UnusedReader())
        geo.info = {key: dict(month='2026-12', checked=NOW) for key in ('city', 'asn')}
        geo.cdn = {key: (NOW, SimpleNamespace(count=lambda: 2))
                   for key in ('cloudflare', 'fastly', 'cloudfront')}
        geo.region = SimpleNamespace(status=lambda: metadata()['ip2region'])
        self.assertEqual(self.checks(geo=geo)['geodb']['status'], 'ok')

    def test_snapshot_issues_only_allowed_read_sql_and_no_external_actions(self):
        self.node()
        self.db.execute('INSERT INTO outbox VALUES(1,?,?,?)', (NOW-100000, SECRET, 'cpu'))
        self.config(backup_ts=NOW, tg_expired_count=0, arbitrary_secret=SECRET)
        self.db.commit()
        before = '\n'.join(self.db.iterdump())
        statements = []
        self.db.execute('PRAGMA query_only=ON')
        allowed = {sqlite3.SQLITE_SELECT, sqlite3.SQLITE_READ, sqlite3.SQLITE_FUNCTION}
        def authorize(action, arg1, arg2, database, source):
            if action == sqlite3.SQLITE_PRAGMA:
                return sqlite3.SQLITE_OK if arg1 in ('page_count', 'page_size', 'freelist_count') and arg2 is None else sqlite3.SQLITE_DENY
            return sqlite3.SQLITE_OK if action in allowed else sqlite3.SQLITE_DENY
        self.db.set_authorizer(authorize)
        self.db.set_trace_callback(statements.append)
        with (patch('socket.socket', side_effect=AssertionError('No network')),
              patch('threading.Thread.start', side_effect=AssertionError('No threads')),
              patch('builtins.open', side_effect=AssertionError('No files')),
              patch.object(s, 'settings', side_effect=AssertionError('No broad settings projection')),
              patch.object(s, 'expire_outbox', side_effect=AssertionError('No expiry')),
              patch.object(s, 'maintain', side_effect=AssertionError('No maintenance'))):
            checks = self.checks()
        self.db.set_authorizer(None)
        self.db.set_trace_callback(None)
        self.assertEqual(checks['database']['status'], 'ok')
        self.assertEqual('\n'.join(self.db.iterdump()), before)
        self.assertTrue(statements)
        for sql in statements:
            self.assertTrue(sql.startswith(('SELECT ', 'PRAGMA ')), sql)
            self.assertNotIn('SELECT *', sql)
            self.assertNotIn('body', sql)
            self.assertNotIn('snapshot', sql)
            self.assertNotIn('host_snapshot', sql)
        self.assertIn('WHERE key IN', '\n'.join(statements))

    def test_sqlite_capacity_is_page_capacity_not_disk_space(self):
        pages = self.db.execute('PRAGMA page_count').fetchone()[0]
        size = self.db.execute('PRAGMA page_size').fetchone()[0]
        check = self.checks()['database']
        self.assertEqual(check['status'], 'ok')
        self.assertIn(f'已分配容量：{pages * size} 字节', self.text(check))
        self.assertIn('不代表磁盘剩余空间', self.text(check))
        self.assertNotIn('version', self.text(check))

    def test_postgres_capacity_query_does_not_project_database_identity(self):
        db = PostgresFixture()
        check = self.checks(db=db)['database']
        self.assertEqual(check['status'], 'ok')
        self.assertIn('数据库容量：4096 字节', self.text(check))
        self.assertIn('SELECT pg_database_size(current_database())', db.calls)
        self.assertNotIn('current_database', json.dumps(self.snap(db=db)))
        for capacity in (None, -1, True, SECRET):
            check = self.checks(db=PostgresFixture(capacity=capacity))['database']
            self.assertEqual(check['status'], 'unknown')
            self.assertIn('容量未知', self.text(check))

    def test_query_errors_are_redacted_and_missing_queue_is_not_zero(self):
        for fail in ('SELECT 1', 'pg_database_size', 'FROM outbox', 'FROM kv', 'count(*) FROM nodes'):
            with self.subTest(fail=fail):
                result = self.snap(db=PostgresFixture(fail=fail))
                checks = {entry['id']: entry for entry in result['checks']}
                self.assertEqual(checks['database']['status'], 'warn')
                self.assertNotIn(SECRET, json.dumps(result))
                self.assertIs(type(result['nodes_total']), int)
                if fail == 'FROM outbox':
                    self.assertIn('待发送数量未知', self.text(checks['notifications']))
                    self.assertNotIn('待发送数量：0', self.text(checks['notifications']))
                if fail == 'FROM kv':
                    self.assertEqual(checks['backup']['status'], 'unknown')

    def test_dependency_errors_use_fixed_copy(self):
        class BrokenServices:
            def __getattr__(self, key):
                raise RuntimeError(SECRET)
        class BrokenGeo:
            def lookup(self, addresses):
                raise RuntimeError(SECRET)
        result = self.snap(services=BrokenServices(), geo=BrokenGeo())
        self.assertNotIn(SECRET, json.dumps(result))
        self.assertEqual(result['checks'][3]['status'], 'unknown')

    def test_uptime_is_normalized_and_missing_is_not_zero(self):
        for value in (None, True, -1, float('inf'), float('nan'), 10**1000, SECRET):
            self.assertIn('运行时间未知', self.text(self.checks(uptime_seconds=value)['controller']))
        self.assertIn('运行时间：0 秒', self.text(self.checks(uptime_seconds=0)['controller']))


if __name__ == '__main__':
    unittest.main()
