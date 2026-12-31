"""SQLite integration tests for automatic retention and inventory capture."""
import json
import sqlite3
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch
from uuid import uuid4

from audit import abuse, control, data_cleanup, data_retention as retention, host_history, operations, pool_history, store as s
from audit.database import connect, initialize


class DataRetentionTest(unittest.TestCase):
    def setUp(self):
        tmp = TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.path = Path(tmp.name) / 'retention.sqlite'
        self.ts = 2_000_000_000
        clock = patch.object(s, 'now', side_effect=lambda: self.ts)
        clock.start()
        self.addCleanup(clock.stop)
        s.init(self.path)
        with connect(self.path, True) as db:
            self.token = s.enroll(db, s.issue(db, 'one'))
            s.enroll(db, s.issue(db, 'two'))
            s.enroll(db, s.issue(db, 'three'))
        self.defaults = dict(raw_hours=24, trend_days=7, event_days=30, logs_days=90, operations_days=90)

    def configure(self, db, action='global', node=1, **values):
        data = dict(action=action, confirm=retention.CONFIRM)
        if action == 'global':
            data.update(self.defaults, **values)
        else:
            data['node'] = node
            if action == 'node':
                data.update({key: self.defaults[key] for key in retention.NODE_FIELDS}, **values)
        return retention.configure(db, data)

    def case(self, db, *, node=1, finished=None, status='succeeded', ai_status='disabled'):
        ident = str(uuid4())
        db.execute('INSERT INTO abuse_cases(id,node,target,uuid,created,finished,status,policy,context,ai_status) '
                   'VALUES(?,?,?,?,?,?,?,?,?,?)',
                   (ident, node, 'p/c', str(uuid4()), self.ts - 10 * 86400, finished, status,
                    json.dumps(abuse.default_policy()), '{"reasons":[],"metrics":{}}', ai_status))
        return ident

    def test_defaults_read_only_shape_and_idempotent_init(self):
        s.init(self.path)
        with connect(self.path) as db:
            db.execute('PRAGMA query_only=ON')
            self.assertEqual(retention.listing(db, {}),
                             {'global': dict(self.defaults, cleanup_minute=-1), 'nodes': [], 'cadence_seconds': 30})
            self.assertEqual(db.execute('SELECT count(*) FROM data_inventory_state').fetchone()[0], 0)
            for invalid in (None, [], False, {'node': 1}, {'extra': True}):
                with self.subTest(invalid=invalid), self.assertRaises(ValueError):
                    retention.listing(db, invalid)

    def test_override_upsert_global_change_and_inherit(self):
        with connect(self.path, True) as db:
            self.configure(db, 'node', raw_hours=48, trend_days=90, event_days=60)
            result = self.configure(db, 'node', node=2, raw_hours=1, event_days=1)
            self.assertEqual(result['nodes'], [dict(node=1, raw_hours=48, trend_days=90, event_days=60, cleanup_minute=-1),
                                               dict(node=2, raw_hours=1, trend_days=7, event_days=1, cleanup_minute=-1)])
            self.configure(db, raw_hours=72, trend_days=20, event_days=45, logs_days=180, operations_days=365)
            self.assertEqual(retention.effective(db, 1), dict(raw_hours=48, trend_days=90, event_days=60))
            self.assertEqual(retention.effective(db, 3), dict(raw_hours=72, trend_days=20, event_days=45))
            self.assertEqual(retention.effective(db, None), retention.effective(db, 3))
            self.configure(db, 'node', node=2, raw_hours=2)
            self.assertEqual(db.execute('SELECT count(*) FROM node_retention').fetchone()[0], 2)
            self.configure(db, 'inherit')
            self.configure(db, 'inherit')
            self.assertEqual(retention.effective(db, 1), retention.effective(db, 3))
            self.assertEqual(db.execute('SELECT count(*) FROM operations').fetchone()[0], 0)
            self.assertIn('继承全局', db.execute('SELECT action FROM logs ORDER BY id DESC LIMIT 1').fetchone()[0])

    def test_configuration_validation_precedes_all_writes(self):
        global_data = dict(action='global', confirm=retention.CONFIRM, **self.defaults)
        node_data = dict(action='node', node=1, confirm=retention.CONFIRM,
                         **{key: self.defaults[key] for key in retention.NODE_FIELDS})
        invalid = [None, [], {}, {'action': []}, global_data | {'action': 'other'},
                   global_data | {'confirm': '保存'}, global_data | {'extra': 1},
                   global_data | {'node': 1}, node_data | {'logs_days': 1}, node_data | {'operations_days': 1},
                   dict(action='inherit', node=1, confirm=retention.CONFIRM, raw_hours=24)]
        invalid.extend({k: v for k, v in global_data.items() if k != key} for key in global_data)
        invalid.extend({k: v for k, v in node_data.items() if k != key} for key in node_data)
        for base in (global_data, node_data):
            for key in retention.GLOBAL_FIELDS if base is global_data else retention.NODE_FIELDS:
                lo, hi = s.RULES[key][1:]
                invalid.extend(base | {key: value} for value in (lo - 1, hi + 1, True, None, '24', 24.0))
        invalid.extend(node_data | {'node': value} for value in (0, -1, True, '1', 99))
        with connect(self.path, True) as db:
            changes = db.total_changes
            for data in invalid:
                with self.subTest(data=data), self.assertRaises(ValueError):
                    retention.configure(db, data)
                self.assertEqual(db.total_changes, changes)
            self.assertEqual(retention.listing(db, {})['global'], dict(self.defaults, cleanup_minute=-1))

    def test_configuration_accepts_inclusive_limits(self):
        with connect(self.path, True) as db:
            for index in (1, 2):
                values = {key: s.RULES[key][index] for key in retention.GLOBAL_FIELDS}
                self.assertEqual(self.configure(db, **values)['global'], dict(values, cleanup_minute=-1))
                nodes = self.configure(db, 'node', **{k: values[k] for k in retention.NODE_FIELDS})['nodes']
                self.assertEqual(nodes, [dict(node=1, cleanup_minute=-1, **{k: values[k] for k in retention.NODE_FIELDS})])

    def test_daily_utc_cleanup_is_independent_and_once_across_rounds(self):
        day = self.ts // 86400 * 86400
        self.ts = day + 59 * 60
        with connect(self.path, True) as db:
            self.configure(db, raw_hours=1, logs_days=1, operations_days=1, cleanup_minute=120)
            self.configure(db, 'node', raw_hours=1, cleanup_minute=60)
            self.configure(db, 'node', node=2, raw_hours=1)

            def seed(node):
                db.execute('INSERT INTO samples(ts,node,target,metrics) VALUES(?,?,?,?)', (day-86400, node, 'p/ct', '{}'))
                db.execute("INSERT INTO history_rollups VALUES(?,'epoch','',?,?,300,'{}')",
                           (node, day-86400, day-86300))

            for node in (1, 2, 3, 99):
                seed(node)
            db.execute('INSERT INTO logs(ts,action) VALUES(?,?)', (day-2*86400, 'synthetic'))
            operations.record(db, day-2*86400, 'root', 'data/policy')

            def remaining():
                raw = [r[0] for r in db.execute('SELECT node FROM samples ORDER BY node')]
                self.assertEqual([r[0] for r in db.execute('SELECT node FROM history_rollups ORDER BY node')], raw)
                return raw

            s.maintain(db)
            self.assertEqual(remaining(), [1, 3, 99])
            self.ts = day + 60*60
            s.maintain(db)
            self.assertEqual(remaining(), [3, 99])
            seed(1)
            self.ts = day + 120*60
            s.maintain(db)
            self.assertEqual(remaining(), [1])
            self.assertEqual(db.execute('SELECT count(*) FROM operations').fetchone()[0], 0)
            self.assertFalse(db.execute('SELECT 1 FROM logs WHERE action=?', ('synthetic',)).fetchone())
            seed(3)
        s.init(self.path)
        with connect(self.path, True) as db:
            # Both scopes already ran today; a restart and clock rollback cannot replay them.
            self.ts = day + 121*60
            s.maintain(db)
            self.ts = day - 1
            s.maintain(db)
            self.assertEqual(remaining(), [1, 3])
            self.ts = day + 86400 + 120*60
            s.maintain(db)
            self.assertEqual(remaining(), [])

    def test_failed_daily_round_rolls_back_without_consuming_slot(self):
        with connect(self.path, True) as db:
            self.configure(db, cleanup_minute=0, raw_hours=1, logs_days=1)
            db.execute('INSERT INTO samples(ts,node,target,metrics) VALUES(?,?,?,?)', (self.ts-86400, 1, 'p/ct', '{}'))
            db.execute('INSERT INTO logs(ts,action) VALUES(?,?)', (self.ts-2*86400, 'fail-once'))
            db.execute("CREATE TRIGGER simulate_failure BEFORE DELETE ON logs WHEN OLD.action='fail-once' "
                       "BEGIN SELECT RAISE(ABORT, 'simulated failure'); END")
        with self.assertRaises(sqlite3.IntegrityError), connect(self.path, True) as db:
            s.maintain(db)
        with connect(self.path, True) as db:
            self.assertEqual(db.execute('SELECT count(*) FROM samples').fetchone()[0], 1)
            self.assertEqual(db.execute('SELECT count(*) FROM data_retention_runs').fetchone()[0], 0)
            db.execute('DROP TRIGGER simulate_failure')
            s.maintain(db)
            self.assertEqual(db.execute('SELECT count(*) FROM samples').fetchone()[0], 0)
            self.assertEqual(db.execute('SELECT utc_day FROM data_retention_runs WHERE scope_node=0').fetchone()[0],
                             self.ts // 86400)

    def test_schedule_validation_and_legacy_updates_preserve_daily_choice(self):
        with connect(self.path, True) as db:
            self.configure(db, cleanup_minute=0)
            self.configure(db, 'node', cleanup_minute=1439)
            for value in (True, None, '120', -2, 1440):
                with self.subTest(value=value), self.assertRaises(ValueError):
                    self.configure(db, cleanup_minute=value)
            self.configure(db, raw_hours=33)
            result = self.configure(db, 'node', raw_hours=12)
            self.assertEqual(result['global']['cleanup_minute'], 0)
            self.assertEqual(result['nodes'][0]['cleanup_minute'], 1439)
            with self.assertRaises(ValueError):
                s.configure(db, {'cleanup_minute': -1})

    def test_legacy_settings_cannot_write_master_audit_retention(self):
        with connect(self.path, True) as db:
            changes = db.total_changes
            for data in ({'logs_days': 1}, {'operations_days': 1},
                         {'cpu': 123, 'logs_days': 1}, {'raw_hours': 1, 'operations_days': 1}):
                with self.subTest(data=data), self.assertRaises(ValueError):
                    s.configure(db, data)
                self.assertEqual(db.total_changes, changes)
            s.configure(db, {'raw_hours': 48, 'event_days': 60, 'cpu': 123})
            self.assertEqual(s.settings(db)['raw_hours'], 48)
            self.assertEqual(s.settings(db)['logs_days'], 90)
            self.assertEqual(s.settings(db)['operations_days'], 90)

    def test_saving_only_changes_policy_until_next_maintenance(self):
        with connect(self.path, True) as db:
            db.execute("INSERT INTO samples(ts,node,target,metrics) VALUES(?,1,'p/c','{}')", (self.ts - 7200,))
            self.configure(db, 'node', raw_hours=1)
            self.assertEqual(db.execute('SELECT count(*) FROM samples').fetchone()[0], 1)
            s.maintain(db)
            self.assertEqual(db.execute('SELECT count(*) FROM samples').fetchone()[0], 0)

    def test_node_cutoffs_all_historical_tables_and_orphan_fallback(self):
        tables = (('samples', 'ts', 'raw_hours', 3600), ('host_samples', 'ts', 'raw_hours', 3600),
                  ('history_rollups', 'first_ts', 'raw_hours', 3600),
                  ('pool_samples', 'ts', 'raw_hours', 3600), ('pool_series', 'last_seen', 'raw_hours', 3600),
                  ('hourly', 'hour', 'trend_days', 86400), ('events', 'ended', 'event_days', 86400),
                  ('reports', 'ts', 'event_days', 86400), ('abuse_cases', 'finished', 'event_days', 86400))
        policies = {1: dict(raw_hours=48, trend_days=90, event_days=60),
                    2: dict(raw_hours=1, trend_days=7, event_days=1)}
        global_values = dict(raw_hours=24, trend_days=14, event_days=30)
        with connect(self.path, True) as db:
            self.configure(db, **global_values)
            for node, policy in policies.items():
                self.configure(db, 'node', node=node, **policy)
            # A stale override must not affect revoked/unowned history.
            db.execute('INSERT INTO node_retention(node,raw_hours,trend_days,event_days) VALUES(99,336,365,365)')
            for node in (1, 2, 3, 99, 0):
                policy = policies.get(node, global_values)
                for table, field, key, unit in tables:
                    for delta in (-1, 0, 1):
                        value = self.ts - policy[key] * unit + delta
                        if table == 'samples':
                            db.execute("INSERT INTO samples(ts,node,target,metrics) VALUES(?,?,'p/c','{}')", (value, node))
                        elif table == 'host_samples':
                            db.execute("INSERT INTO host_samples VALUES(?,'epoch',?,'{}')", (node, value))
                        elif table == 'history_rollups':
                            # An expired first sample must not survive behind a retained last sample.
                            db.execute("INSERT INTO history_rollups VALUES(?,'epoch',?,?,?,300,'{}')",
                                       (node, '' if node == 1 else 'p/c', value, value + 60))
                        elif table == 'pool_samples':
                            db.execute("INSERT INTO pool_samples(node,epoch,pool,series,ts,status) "
                                       "VALUES(?,'epoch','pool','series',?,'ok')", (node, value))
                        elif table == 'pool_series':
                            db.execute("INSERT INTO pool_series VALUES(?,'epoch',?,'series','dir','local',?,?)",
                                       (node, str(value), value, value))
                        elif table == 'hourly':
                            db.execute('INSERT INTO hourly VALUES(?,?,0,0,0)', (value, node))
                        elif table == 'abuse_cases':
                            self.case(db, node=node, finished=value)
                        else:
                            db.execute(f'INSERT INTO {table}(node,{field}) VALUES(?,?)', (node, value))
            for table, field in (('samples', 'ts'), ('events', 'ended'), ('reports', 'ts')):
                key, unit = ('raw_hours', 3600) if table == 'samples' else ('event_days', 86400)
                cutoff = self.ts - global_values[key] * unit
                for value in (cutoff - 1, cutoff):
                    db.execute(f'INSERT INTO {table}({field}) VALUES(?)', (value,))
            db.execute("INSERT INTO events(node,kind,ended) VALUES(2,'tcp',NULL)")
            s.maintain(db)
            for node in (1, 2, 3, 99, 0):
                policy = policies.get(node, global_values)
                for table, field, key, unit in tables:
                    cutoff = self.ts - policy[key] * unit
                    with self.subTest(node=node, table=table):
                        values = [r[0] for r in db.execute(f'SELECT {field} FROM {table} WHERE node=? '
                                                           f'AND {field} IS NOT NULL ORDER BY {field}', (node,))]
                        self.assertEqual(values, [cutoff, cutoff + 1])
            self.assertEqual(db.execute('SELECT count(*) FROM node_retention WHERE node=99').fetchone()[0], 0)
            self.assertEqual(db.execute('SELECT count(*) FROM events WHERE ended IS NULL').fetchone()[0], 1)
            for table in ('samples', 'events', 'reports'):
                self.assertEqual(db.execute(f'SELECT count(*) FROM {table} WHERE node IS NULL').fetchone()[0], 1)

    def test_logs_and_operations_have_independent_retention_and_no_read_filter(self):
        with connect(self.path, True) as db:
            self.configure(db, logs_days=1, operations_days=365)
            for age in (100 * 86400, 365 * 86400, 365 * 86400 - 1):
                operations.record(db, self.ts - age, 'root', 'data/policy')
            for value in (self.ts - 86400 - 1, self.ts - 86400, self.ts):
                db.execute('INSERT INTO logs(ts,action) VALUES(?,?)', (value, 'test'))
            self.assertEqual(len(operations.listing(db, self.ts)['operations']), 3)
            s.maintain(db)
            self.assertEqual([r['ts'] for r in operations.listing(db, self.ts)['operations']],
                             [self.ts - 100 * 86400, self.ts - 365 * 86400 + 1])
            self.assertEqual([r[0] for r in db.execute("SELECT ts FROM logs WHERE action='test' ORDER BY ts")],
                             [self.ts - 86400, self.ts])
            self.configure(db, logs_days=365, operations_days=1)
            operations.record(db, self.ts, 'root', 'data/clean')
            s.maintain(db)
            self.assertEqual([r['action'] for r in operations.listing(db, self.ts)['operations']], ['data/clean'])

    def test_late_ack_correlation_survives_until_grace_deadline(self):
        with connect(self.path, True) as db:
            self.configure(db, 'node', event_days=1)
            cases = [self.case(db, finished=self.ts - 2 * 86400, status='expired') for _ in range(2)]
            for ident in cases:
                db.execute("INSERT INTO commands(id,node,target,uuid,action,status,created,expires,delivered,finished) "
                           "VALUES(?,1,?,?, 'auto_ban','expired',?,?,?,?)",
                           (ident, 'p/c', str(uuid4()), self.ts - 100, self.ts - 10, self.ts - 50, self.ts - 10))
            s.maintain(db)
            self.assertEqual(db.execute('SELECT count(*) FROM abuse_cases').fetchone()[0], 2)
            self.assertEqual(control.result(db, self.token, dict(id=cases[0], ok=False, error='agent_error')), {'ok': True})
            self.assertEqual(db.execute('SELECT status FROM abuse_cases WHERE id=?', (cases[0],)).fetchone()[0], 'failed')
            self.ts += control.ACK_GRACE - 10
            s.maintain(db)
            self.assertEqual([r[0] for r in db.execute('SELECT id FROM abuse_cases')], [cases[0]])

    def test_operations_order_limit_and_maintenance_boundary(self):
        with connect(self.path, True) as db:
            operations.record(db, self.ts - operations.RETENTION, 'root', 'data/policy')
            operations.record(db, self.ts - operations.RETENTION + 1, 'root', 'data/policy')
            self.assertEqual(len(operations.listing(db, self.ts)['operations']), 2)
            operations.maintain(db, self.ts)
            self.assertEqual([r['ts'] for r in operations.listing(db, self.ts)['operations']],
                             [self.ts - operations.RETENTION + 1])
            for n in range(operations.LIMIT + 5):
                operations.record(db, self.ts, 'root', 'data/policy', target=str(n))
            items = operations.listing(db, self.ts)['operations']
            self.assertEqual([int(item['target']) for item in items],
                             list(range(operations.LIMIT + 4, 4, -1)))

    def test_active_tasks_ai_work_and_restore_fuses_remain(self):
        with connect(self.path, True) as db:
            self.configure(db, event_days=1, logs_days=1, operations_days=1)
            old = self.ts - 400 * 86400
            ai = self.case(db, finished=old, ai_status='running')
            task_case = self.case(db, finished=None, status='pending')
            db.execute("INSERT INTO commands(id,node,target,uuid,action,status,created,expires) "
                       "VALUES(?,1,'p/c',?,'auto_ban','pending',?,?)",
                       (task_case, str(uuid4()), old, self.ts + 100))
            db.execute("INSERT INTO inspection_jobs(id,node,target,uuid,status,created,expires) "
                       "VALUES(?,2,'p/c',?,'pending',?,?)", (str(uuid4()), str(uuid4()), old, self.ts + 100))
            for status in ('claimed', 'uncertain'):
                db.execute('INSERT INTO remote_restore_jobs(id,node,source_job,source_uuid,artifact,target,pool,'
                           'status,created,expires,claimed,finished) VALUES(?,?,?,?,?,?,?,?,?,?,?,?)',
                           (str(uuid4()), 3, str(uuid4()), str(uuid4()), '{}', 'p/' + status, 'pool',
                            status, old, old, self.ts, old if status == 'uncertain' else None))
            s.maintain(db)
            self.assertEqual({r[0] for r in db.execute('SELECT id FROM abuse_cases')}, {ai, task_case})
            self.assertEqual(db.execute('SELECT status FROM commands').fetchone()[0], 'pending')
            self.assertEqual(db.execute('SELECT status FROM inspection_jobs').fetchone()[0], 'pending')
            self.assertEqual({r[0] for r in db.execute('SELECT status FROM remote_restore_jobs')}, {'claimed', 'uncertain'})

    def test_override_follows_rebind_but_is_removed_on_revoke_before_id_reuse(self):
        with connect(self.path, True) as db:
            self.configure(db, 'node', node=3, raw_hours=48)
            code = s.rebind(db, dict(id=3, confirm='three'))
            s.enroll(db, code)
            self.assertEqual(retention.effective(db, 3)['raw_hours'], 48)
            s.update_node(db, dict(id=3, confirm='three'))
            self.assertEqual(retention.listing(db, {})['nodes'], [])
            s.enroll(db, s.issue(db, 'replacement'))
            self.assertEqual(db.execute("SELECT id FROM nodes WHERE name='replacement'").fetchone()[0], 3)
            self.assertEqual(retention.effective(db, 3)['raw_hours'], 24)

    def test_operations_two_argument_maintenance_with_only_published_schemas(self):
        path = self.path.with_name('standalone.sqlite')
        from audit import backup_schedules, remote_backup, remote_restore, remote_archive

        initialize(path, s.SCHEMA + operations.SCHEMA + remote_backup.SCHEMA
                   + remote_restore.SCHEMA + remote_archive.SCHEMA + backup_schedules.SCHEMA)
        with connect(path, True) as db:
            s.put(db, 'operations_days', 365)
            ident = str(uuid4())
            finished = self.ts - control.RETENTION - 1
            db.execute("INSERT INTO commands(id,node,target,uuid,action,status,created,expires,finished) "
                       "VALUES(?,1,'p/c',?,'ban','succeeded',?,?,?)",
                       (ident, str(uuid4()), finished - 300, finished, finished))
            operations.record(db, self.ts - 100 * 86400, 'root', 'control/ban', node=1,
                              target='p/c', job=ident, outcome='queued')
            operations.maintain(db, self.ts)
            control.maintain(db, self.ts)
            self.assertEqual(db.execute('SELECT count(*) FROM commands').fetchone()[0], 0)
            item, = operations.listing(db, self.ts)['operations']
            self.assertEqual((item['status'], item['finished']), ('succeeded', finished))
            s.put(db, 'operations_days', 1)
            operations.maintain(db, self.ts)
            self.assertEqual(operations.listing(db, self.ts)['operations'], [])

    def test_network_uses_node_raw_retention(self):
        with connect(self.path, True) as db:
            self.configure(db, 'node', raw_hours=48)
            epoch = str(uuid4())
            db.execute('UPDATE nodes SET host_epoch=? WHERE id=1', (epoch,))
            db.execute("INSERT INTO samples(ts,node,target,metrics,host_epoch) VALUES(?,1,'p/c',?,?)",
                       (self.ts - 36 * 3600, json.dumps({'tcp': 12}), epoch))
            result = s.network(db, dict(id=1, target='p/c', hours=168))
            self.assertEqual(result['retention'], 48)
            self.assertEqual(len(result['rows']), 1)

    def test_host_and_pool_history_use_effective_node_retention(self):
        with connect(self.path, True) as db:
            self.configure(db, 'node', raw_hours=48)
            sampled = self.ts - 36 * 3600
            for node in (1, 2):
                db.execute("UPDATE nodes SET host_epoch='epoch' WHERE id=?", (node,))
                db.execute("INSERT INTO host_samples VALUES(?,'epoch',?,?)",
                           (node, sampled, json.dumps({'cpu': 12})))
                db.execute("INSERT INTO pool_series VALUES(?,'epoch','pool','series','dir','local',?,?)",
                           (node, sampled, sampled))
                db.execute("INSERT INTO pool_samples VALUES(?,'epoch','pool','series',?,'ok',12,100)",
                           (node, sampled))
            for query, data in ((host_history.history, dict(hours=168)),
                                (pool_history.history, dict(hours=168, pool='pool'))):
                with self.subTest(query=query.__module__):
                    result = query(db, data | {'node': 1})
                    self.assertEqual((result['retention'], result['samples']), (48, 1))
                    result = query(db, data | {'node': 2})
                    self.assertEqual((result['retention'], result['samples']), (24, 0))
                    self.configure(db, 'node', raw_hours=1)
                    result = query(db, data | {'node': 1})
                    self.assertEqual((result['retention'], result['samples']), (1, 0))
                    self.configure(db, 'node', raw_hours=48)
            self.assertEqual(s.settings(db)['raw_hours'], 24)

    def report(self, db, **extra):
        return s.report(db, self.token, dict(instances=[], sampled=self.ts, version='test', arch='test', **extra))

    def test_inventory_capture_only_after_fresh_snapshot_update(self):
        capture = data_cleanup.capture
        with connect(self.path, True) as db:
            def check_snapshot(db, node, sampled, complete):
                row = db.execute('SELECT sampled,snapshot FROM nodes WHERE id=?', (node,)).fetchone()
                self.assertEqual((row['sampled'], json.loads(row['snapshot'])), (sampled, []))
                capture(db, node, sampled, complete)

            with patch.object(data_cleanup, 'capture', side_effect=check_snapshot) as record:
                self.report(db, inventory_complete=True)
                record.assert_called_once_with(db, 1, self.ts, True)
                record.reset_mock()
                self.report(db, inventory_complete=False)
                record.assert_not_called()
                self.ts += 15
                self.report(db)
                record.assert_called_once_with(db, 1, self.ts, False)
            row = db.execute('SELECT sampled,complete FROM data_inventory_state WHERE node=1').fetchone()
            self.assertEqual(tuple(row), (self.ts, 0))
            self.ts += 1000
            with patch.object(data_cleanup, 'capture') as record:
                s.report(db, self.token, dict(instances=[], sampled=self.ts - 1000, version='test', arch='test',
                                             inventory_complete=True))
                record.assert_not_called()

    def test_inventory_signal_rejects_non_bool_before_writes(self):
        with connect(self.path, True) as db:
            self.report(db, inventory_complete=True)
            changes = db.total_changes
            for invalid in (None, 0, 1, 'true', [], {}):
                with self.subTest(invalid=invalid), self.assertRaises(ValueError):
                    # Duplicate/stale reports must validate the signal too.
                    self.report(db, inventory_complete=invalid)
                self.assertEqual(db.total_changes, changes)

    def test_old_inventory_evidence_does_not_survive_rebind_or_node_id_reuse(self):
        with connect(self.path, True) as db:
            preview = lambda node: data_cleanup.preview(db, dict(mode='orphans', node=node, before=None))
            self.report(db, inventory_complete=True)
            self.assertEqual(preview(1)['skipped'], [])
            code = s.rebind(db, dict(id=1, confirm='one'))
            self.token = s.enroll(db, code)
            self.assertEqual([r['node'] for r in preview(1)['skipped']], [1])
            self.ts += 15
            self.report(db)
            self.assertEqual([r['node'] for r in preview(1)['skipped']], [1])
            self.ts += 15
            self.report(db, inventory_complete=True)
            self.assertEqual(preview(1)['skipped'], [])
            # Revoke the highest ID to exercise SQLite's immediate ID reuse.
            db.execute('UPDATE nodes SET hash=? WHERE id=3', (s.digest('third-token'),))
            s.report(db, 'third-token', dict(instances=[], sampled=self.ts, version='test', arch='test',
                                           inventory_complete=True))
            s.update_node(db, dict(id=3, confirm='three'))
            self.assertIsNone(db.execute('SELECT 1 FROM data_inventory_state WHERE node=3').fetchone())
            s.enroll(db, s.issue(db, 'replacement'))
            self.assertEqual([r['node'] for r in preview(3)['skipped']], [3])


if __name__ == '__main__':
    unittest.main()
