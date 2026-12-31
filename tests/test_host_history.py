"""Read-only node history: accepted samples, gaps, generations and retention."""
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import Mock, patch

from audit import host_history, storage, store as s


class HostHistory(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.path = Path(temp.name) / 'history.db'
        self.ts = 1800000000
        for module in ('audit.store', 'audit.storage'):
            clock = patch(module + '.now', side_effect=lambda: self.ts)
            clock.start()
            self.addCleanup(clock.stop)
        s.init(self.path)
        with s.connect(self.path, True) as db:
            self.token = s.enroll(db, s.issue(db, 'node'))
            self.other = s.enroll(db, s.issue(db, 'other'))

    def push(self, host=None, instances=None, *, sampled=None, token=None):
        with s.connect(self.path, True) as db:
            s.report(db, token or self.token, dict(instances=instances or [], host=host or {},
                sampled=self.ts if sampled is None else sampled, version='test', arch='test'))

    def query(self, hours=1, node=1):
        with s.connect(self.path) as db:
            return host_history.history(db, dict(node=node, hours=hours))

    def rows(self, data=None):
        return [row for row in (data or self.query())['rows'] if row['samples']]

    def replace_metrics(self, metrics):
        # Model missing or invalid stored fields on an otherwise accepted report.
        with s.connect(self.path, True) as db:
            result = db.execute('UPDATE host_samples SET metrics=? WHERE node=1 AND ts=?',
                                (json.dumps(metrics), self.ts))
            self.assertEqual(result.rowcount, 1)

    def assert_empty(self, data):
        self.assertEqual(data['samples'], 0)
        self.assertIsNone(data['first_sample'])
        self.assertIsNone(data['last_sample'])
        self.assertEqual(data['summary'], {key: dict(count=0, mean=None, min=None, max=None,
                                                   first=None, last=None)
                                           for key in host_history.METRICS})

    def test_empty_summary_contract(self):
        data = self.query()
        self.assert_empty(data)
        self.assertEqual(set(data), {'node', 'hours', 'start', 'end', 'step', 'retention',
                                    'rows', 'samples', 'interval', 'expected',
                                    'summary', 'first_sample', 'last_sample',
                                    'rollup_samples', 'rollup_step', 'partial_rollup'})
        self.assertEqual((data['rollup_samples'], data['rollup_step']), (0, 0))
        self.assertIs(data['partial_rollup'], False)
        self.assertFalse(self.rows(data))
        json.dumps(data, allow_nan=False)

    def rollup(self, db, first, last, step, count, stats, *, epoch='current', node=1, target=''):
        db.execute("""INSERT INTO history_rollups(node,host_epoch,target,first_ts,last_ts,step,metrics)
                      VALUES(?,?,?,?,?,?,?)""",
                   (node, epoch, target, first, last, step, json.dumps(dict(count=count, stats=stats))))

    def test_mixed_fragments_weighted_by_valid_samples_and_rebucketed(self):
        t = self.ts  # UTC hour boundary
        with s.connect(self.path, True) as db:
            db.execute("UPDATE nodes SET host_epoch='current' WHERE id=1")
        for offset, cpu in ((10, 50), (800, 0), (905, 25)):
            self.ts = t + offset
            self.push(dict(cpu=cpu))
        self.ts = t + 3600
        with s.connect(self.path, True) as db:
            # Two disjoint fragments in one 5-minute bucket, plus a coarser
            # fragment and raw samples on both sides of the fragments.
            self.rollup(db, t+30, t+60, 300, 3, dict(cpu=[2, 100, 0, 100, t+30, t+45, 100],
                         rx_rate=[1, 0.0001, 0.0001, 0.0001, t+45, t+45, 0.0001]))
            self.rollup(db, t+110, t+120, 300, 2, dict(cpu=[1, 10, 10, 10, t+120, t+120, 10]))
            self.rollup(db, t+320, t+730, 900, 3, dict(cpu=[3, 70, 10, 30, t+320, t+730, 30],
                         rx_rate=[2, 0.0006, 0.0002, 0.0004, t+320, t+510, 0.0004]))
        data = self.query()
        self.assertEqual((data['samples'], data['rollup_samples'], data['rollup_step']), (11, 8, 900))
        self.assertIs(data['partial_rollup'], False)
        self.assertEqual((data['first_sample'], data['last_sample']), (t+10, t+905))
        self.assertEqual(data['summary']['cpu'], dict(count=9, mean=28.333, min=0, max=100,
                                                     first=t+10, last=t+905))
        self.assertEqual(data['summary']['rx_rate'], dict(count=3, mean=0, min=0.0001, max=0.0004,
                                                         first=t+45, last=t+510))
        self.assertEqual(data['step'], 900)
        self.assertEqual([r['ts'] for r in data['rows']], list(range(t, t+3601, 900)))
        self.assertEqual([(r['samples'], r['coverage']['cpu'], r['cpu']) for r in data['rows']],
                         [(10, 8, 28.75), (1, 1, 25)] + [(0, 0, None)] * 3)
        self.assertEqual(data['rows'][0]['coverage']['running'], 2)
        self.assertEqual(data['rows'][0]['running'], 0)
        self.assertIsNone(data['rows'][0]['tx_rate'])
        self.assertNotIn('current', json.dumps(data, allow_nan=False))

    def test_partial_rollup_boundary_and_retention(self):
        start = self.ts + 120
        self.ts = start + 3599
        with s.connect(self.path, True) as db:
            db.execute("UPDATE nodes SET host_epoch='current' WHERE id=1")
            s.configure(db, {'raw_hours': 1})
            self.rollup(db, start-100, start-80, 3600, 2, {})  # entirely outside
            self.rollup(db, self.ts-10, self.ts+1, 300, 2, {})  # includes a future sample
        self.assertIs(self.query()['partial_rollup'], False)
        with s.connect(self.path, True) as db:
            self.rollup(db, start-50, start, 3600, 2, dict(cpu=[2, 200, 100, 100, start-50, start, 100]))
        data = self.query()
        self.assert_empty(data)
        self.assertIs(data['partial_rollup'], True)  # last_ts == start is an overlap
        self.assertEqual((data['rollup_samples'], data['rollup_step'], data['step']), (0, 0, 60))
        with s.connect(self.path, True) as db:
            self.rollup(db, start+5, start+30, 300, 2, dict(cpu=[1, 0, 0, 0, start+5, start+5, 0]))
        for hours, step in ((1, 300), (6, 300), (336, 7200)):
            with self.subTest(hours=hours):
                data = self.query(hours)
                self.assertEqual((data['start'], data['end']), (start, self.ts+1))
                self.assertIs(data['partial_rollup'], True)
                self.assertEqual((data['samples'], data['rollup_samples']), (2, 2))
                self.assertEqual((data['rollup_step'], data['step']), (300, step))
                self.assertEqual(data['summary']['cpu']['max'], 0)
                self.assertEqual((data['first_sample'], data['last_sample']), (start+5, start+30))

    def test_rollup_only_inclusive_edges_and_exact_identity(self):
        start = self.ts - 3599
        with s.connect(self.path, True) as db:
            db.execute("UPDATE nodes SET host_epoch='current' WHERE id=1")
            for scope in (dict(epoch='previous'), dict(epoch=''), dict(node=2), dict(target='p/vm')):
                self.rollup(db, start-1, start, 3600, 2, {}, **scope)
                self.rollup(db, start+30, start+40, 3600, 2, {}, **scope)
            self.rollup(db, start, start+15, 900, 2, {})
            self.rollup(db, self.ts, self.ts, 3600, 1, dict(cpu=[1, 8, 8, 8, self.ts, self.ts, 8]))
        data = self.query()
        self.assertIs(data['partial_rollup'], False)
        self.assertEqual((data['samples'], data['rollup_samples']), (3, 3))
        self.assertEqual((data['rollup_step'], data['step']), (3600, 3600))
        self.assertEqual((data['first_sample'], data['last_sample']), (start, self.ts))
        self.assertEqual([r['cpu'] for r in data['rows']], [None, 8])
        with s.connect(self.path, True) as db:
            self.token = s.enroll(db, s.rebind(db, dict(id=1, confirm='node')))
        with s.connect(self.path) as db:
            streamed = Mock(wraps=db)
            streamed.stream = Mock()
            self.assert_empty(host_history.history(streamed, dict(node=1, hours=1)))
            streamed.stream.assert_not_called()
        self.push(dict(cpu=4))
        fresh = self.query()
        self.assertEqual((fresh['samples'], fresh['rollup_samples'], fresh['rollup_step']), (1, 0, 0))
        self.assertIs(fresh['partial_rollup'], False)
        self.assertEqual(fresh['summary']['cpu']['mean'], 4)

    def test_summary_raw_spikes_weighting_and_precision(self):
        first = self.ts
        for offset, cpu, rx, tx in ((0, 0, 0.0001, 0.0006),
                                   (15, 100, 0.0002, 0.0007),
                                   (30, 0, 0.0003, 0.0008)):
            self.ts = first + offset
            self.push(dict(cpu=cpu, rx_rate=rx, tx_rate=tx))
        self.ts = first + 120
        self.push(dict(cpu=20))
        data = self.query()
        self.assertEqual([row['cpu'] for row in self.rows(data)], [33.333, 20])
        self.assertEqual(data['summary']['cpu'], dict(count=4, mean=30, min=0, max=100,
                                                     first=first, last=self.ts))
        # Only means are rounded; raw extrema can lie outside the rounded mean.
        self.assertEqual(data['summary']['rx_rate'], dict(count=3, mean=0, min=0.0001,
                         max=0.0003, first=first, last=first + 30))
        self.assertEqual(data['summary']['tx_rate'], dict(count=3, mean=0.001, min=0.0006,
                         max=0.0008, first=first, last=first + 30))
        self.assertEqual((data['first_sample'], data['last_sample']), (first, self.ts))

    def test_summary_field_gaps_and_report_times(self):
        first = self.ts
        self.push()
        self.replace_metrics({})
        for index, key in enumerate(host_history.METRICS):
            self.ts = first + (index + 1) * 15
            self.push()
            self.replace_metrics({key: 0 if index % 2 == 0 else index + 0.12345})
        self.ts += 15
        self.push()
        self.replace_metrics({})
        data = self.query()
        self.assertEqual(data['samples'], len(host_history.METRICS) + 2)
        self.assertEqual((data['first_sample'], data['last_sample']), (first, self.ts))
        for index, key in enumerate(host_history.METRICS):
            with self.subTest(metric=key):
                value = 0 if index % 2 == 0 else index + 0.12345
                measured = first + (index + 1) * 15
                self.assertEqual(data['summary'][key], dict(count=1, mean=round(value, 3),
                                 min=value, max=value, first=measured, last=measured))
                self.assertEqual(sum(row['coverage'][key] for row in data['rows']), 1)

    def test_invalid_stored_values_do_not_become_zero(self):
        first = self.ts
        invalid = (None, True, False, -1, '4', [], {}, float('nan'),
                   float('inf'), -float('inf'))
        for index, value in enumerate(invalid):
            self.ts = first + index
            self.push()
            self.replace_metrics(dict.fromkeys(host_history.METRICS, value))
        data = self.query()
        self.assertEqual(data['samples'], len(invalid))
        self.assertEqual((data['first_sample'], data['last_sample']), (first, self.ts))
        empty = self.query(node=2)['summary']
        self.assertEqual(data['summary'], empty)
        for row in self.rows(data):
            self.assertEqual(row['coverage'], dict.fromkeys(host_history.METRICS, 0))
            self.assertTrue(all(row[key] is None for key in host_history.METRICS))
        json.dumps(data, allow_nan=False)
        self.ts += 1
        self.push()
        self.replace_metrics(dict.fromkeys(host_history.METRICS, 0))
        data = self.query()
        for key in host_history.METRICS:
            self.assertEqual(data['summary'][key], dict(count=1, mean=0, min=0, max=0,
                                                       first=self.ts, last=self.ts))

    def test_history_uses_one_sample_stream(self):
        self.push(dict(cpu=99))
        self.ts += 3600
        self.push(dict(cpu=7))
        with s.connect(self.path, True) as db:
            db.execute('INSERT INTO node_retention(node,raw_hours,trend_days,event_days) VALUES(?,?,?,?)',
                       (1, 1, 7, 30))
        with s.connect(self.path) as db:
            streamed = Mock(wraps=db)
            # Iterator only: streaming must not depend on cursor.fetchall().
            streamed.stream = Mock(side_effect=lambda sql, args: iter(db.execute(sql, args)))
            data = host_history.history(streamed, dict(node=1, hours=6))
            streamed.stream.assert_called_once()
            self.assertIn('FROM host_samples', streamed.stream.call_args.args[0])
            self.assertIn('FROM history_rollups', streamed.stream.call_args.args[0])
            self.assertEqual(streamed.execute.call_count, 2)  # node and effective retention
            self.assertTrue(all('host_samples' not in call.args[0]
                                for call in streamed.execute.call_args_list))
        self.assertEqual(data['retention'], 1)
        self.assertEqual(data['samples'], 1)
        self.assertEqual(data['summary']['cpu'], dict(count=1, mean=7, min=7, max=7,
                                                     first=self.ts, last=self.ts))

    def test_invalid_reports_cannot_affect_summary(self):
        self.push(dict(cpu=25))
        before = self.query()
        for key in ('cpu', 'rx_rate', 'tx_rate'):
            for value in (True, False, -1, '4', [], {}, float('nan'),
                          float('inf'), -float('inf')):
                with self.subTest(metric=key, value=value), self.assertRaises(ValueError):
                    self.push({key: value}, sampled=self.ts + 1)
        self.assertEqual(self.query(), before)

    def test_exact_selected_and_retained_window_boundaries(self):
        first = self.ts
        self.push(dict(cpu=99))  # Excluded even though it shares the first bucket.
        self.ts += 1
        self.push(dict(cpu=10))  # Inclusive lower bound for a one-hour query.
        self.ts = first + 3599
        self.push(dict(cpu=20))
        self.ts += 1
        self.push(dict(cpu=0))  # The current second is included.
        self.push(dict(cpu=77), sampled=self.ts + 1)  # Exclusive upper bound.
        expected = dict(count=3, mean=10, min=0, max=20, first=first + 1, last=self.ts)
        self.assertEqual(self.query()['summary']['cpu'], expected)
        wider = self.query(hours=6)
        self.assertEqual(wider['summary']['cpu'], dict(count=4, mean=32.25, min=0, max=99,
                                                      first=first, last=self.ts))
        with s.connect(self.path, True) as db:
            s.configure(db, {'raw_hours': 1})
        # Retention applies before bucket alignment for every supported step.
        for hours in host_history.STEPS:
            with self.subTest(hours=hours):
                data = self.query(hours=hours)
                self.assertEqual((data['start'], data['end']), (first + 1, self.ts + 1))
                self.assertEqual((data['first_sample'], data['last_sample']), (first + 1, self.ts))
                self.assertEqual(data['summary']['cpu'], expected)
                self.assertEqual(data['samples'], 3)
                self.assertEqual(sum(row['samples'] for row in data['rows']), 3)
                self.assertEqual(sum(row['coverage']['cpu'] for row in data['rows']), 3)

    def test_aggregate_and_missing_not_zero(self):
        self.push(dict(cpu=0, memory=2, memory_total=8, disk=3, disk_total=10, rx_rate=20),
                  [dict(project='p', name='one', status='Running'),
                   dict(project='p', name='two', status='Stopped')])
        self.ts += 15
        self.push(dict(cpu=80, memory=9, memory_total=8, disk=0, disk_total=0, tx_rate=100))
        self.push(dict(cpu=99), token=self.other)
        self.ts += 105
        self.push(dict(cpu=20, tx_rate=0))
        data = self.query()
        first, last = self.rows(data)
        self.assertEqual((data['samples'], data['interval'], data['expected']), (3, 15, 240))
        self.assertEqual(first['samples'], 2)
        self.assertEqual((first['cpu'], first['memory_pct'], first['disk_pct']), (40, 25, 30))
        self.assertEqual((first['rx_rate'], first['tx_rate'], first['running'], first['instances']),
                         (20, 100, 0.5, 1))
        self.assertEqual(first['coverage'], dict(cpu=2, memory_pct=1, disk_pct=1, rx_rate=1,
                                                tx_rate=1, running=2, instances=2))
        self.assertEqual(last['tx_rate'], 0)
        self.assertEqual(last['coverage']['tx_rate'], 1)
        self.assertIsNone(last['memory_pct'])
        gap = next(r for r in data['rows'] if r['ts'] == first['ts'] + 60)
        self.assertEqual(gap['samples'], 0)
        self.assertIsNone(gap['running'])
        self.assertEqual(gap['coverage']['cpu'], 0)
        self.assertEqual(self.rows(self.query(node=2))[0]['cpu'], 99)
        for key, count, mean, low, high, first_ts, last_ts in (
                ('cpu', 3, 33.333, 0, 80, self.ts - 120, self.ts),
                ('memory_pct', 1, 25, 25, 25, self.ts - 120, self.ts - 120),
                ('disk_pct', 1, 30, 30, 30, self.ts - 120, self.ts - 120),
                ('rx_rate', 1, 20, 20, 20, self.ts - 120, self.ts - 120),
                ('tx_rate', 2, 50, 0, 100, self.ts - 105, self.ts),
                ('running', 3, 0.333, 0, 1, self.ts - 120, self.ts),
                ('instances', 3, 0.667, 0, 2, self.ts - 120, self.ts)):
            with self.subTest(metric=key):
                self.assertEqual(data['summary'][key], dict(count=count, mean=mean,
                                 min=low, max=high, first=first_ts, last=last_ts))
        self.assertEqual(self.query(node=2)['summary']['cpu'], dict(count=1, mean=99,
                         min=99, max=99, first=self.ts - 105, last=self.ts - 105))

    def test_only_accepted_report_once_future_hidden(self):
        self.push(dict(cpu=0, ignored='private-data'))
        self.push(dict(cpu=99))
        self.push(dict(cpu=99), sampled=self.ts - 1)
        self.push(dict(cpu=99), sampled=self.ts + 31)
        self.push(dict(cpu=7), sampled=self.ts + 2)
        data = self.query()
        self.assertEqual(data['samples'], 1)
        self.assertEqual(data['summary']['cpu'], dict(count=1, mean=0, min=0, max=0,
                                                     first=self.ts, last=self.ts))
        self.assertEqual((data['first_sample'], data['last_sample']), (self.ts, self.ts))
        self.ts += 2
        data = self.query()
        self.assertEqual(data['samples'], 2)
        self.assertEqual(data['summary']['cpu'], dict(count=2, mean=3.5, min=0, max=7,
                                                     first=self.ts - 2, last=self.ts))
        self.assertEqual((data['first_sample'], data['last_sample']), (self.ts - 2, self.ts))
        with s.connect(self.path) as db:
            payload = db.execute('SELECT metrics FROM host_samples ORDER BY ts').fetchall()
            self.assertEqual(len(payload), 2)
            self.assertNotIn('private-data', str([r[0] for r in payload]))
            self.assertEqual(set(json.loads(payload[0][0])), {'cpu', 'running', 'instances'})

    def test_rebind_separate_even_in_same_second_and_purge(self):
        self.push(dict(cpu=20))
        with s.connect(self.path, True) as db:
            self.token = s.enroll(db, s.rebind(db, dict(id=1, confirm='node')))
        self.assert_empty(self.query())
        self.push(dict(cpu=50))
        self.assertEqual(self.rows()[0]['cpu'], 50)
        self.assertEqual(self.query()['summary']['cpu'], dict(count=1, mean=50, min=50, max=50,
                                                             first=self.ts, last=self.ts))
        with s.connect(self.path, True) as db:
            self.assertEqual(db.execute('SELECT count(*) FROM host_samples').fetchone()[0], 2)
            scope = dict(node=1, start=self.ts, end=self.ts+1)
            counts = storage.preview(db, scope)['counts']
            self.assertEqual(counts['host_samples'], 2)
        with self.assertRaises(ValueError), s.connect(self.path, True) as db:
            storage.purge(db, dict(scope, counts=dict(counts, host_samples=1), confirm='清除历史'))
        self.assertEqual(self.query()['samples'], 1)
        with s.connect(self.path, True) as db:
            storage.purge(db, dict(scope, counts=counts, confirm='清除历史'))
            self.assertEqual(storage.preview(db, scope)['counts']['host_samples'], 0)
            self.assertEqual(s.dashboard(db)['nodes'][-1]['host']['cpu'], 50)
        self.assert_empty(self.query())

    def test_retention_and_windows_validation(self):
        self.push(dict(cpu=10))
        self.ts += 3600
        self.push(dict(cpu=20))
        with s.connect(self.path, True) as db:
            s.configure(db, {'raw_hours': 1})
        self.ts += 2
        data = self.query(hours=336)
        self.assertEqual((data['retention'], data['hours'], data['end']-data['start']), (1, 336, 3600))
        self.assertEqual(self.rows(data)[0]['cpu'], 20)
        self.assertEqual(data['summary']['cpu'], dict(count=1, mean=20, min=20, max=20,
                                                     first=self.ts - 2, last=self.ts - 2))
        self.assertEqual((data['first_sample'], data['last_sample']), (self.ts - 2, self.ts - 2))
        with s.connect(self.path, True) as db:
            s.maintain(db)
            self.assertEqual(db.execute('SELECT count(*) FROM host_samples').fetchone()[0], 1)
            for req in ({'node': 1, 'hours': 2}, {'node': True, 'hours': 1},
                        {'node': 999, 'hours': 1}, {'node': 1, 'hours': 6, 'extra': 1},
                        {'node': 1, 'hours': 1, 'host_epoch': 'private'}):
                with self.assertRaises(ValueError):
                    host_history.history(db, req)

    def test_pre_history_database_upgrade(self):
        with s.connect(self.path, True) as db:
            db.execute('ALTER TABLE nodes DROP COLUMN host_epoch')
            db.execute('DROP TABLE host_samples')
        s.init(self.path)
        self.assert_empty(self.query())
        self.push(dict(cpu=90))
        self.assertEqual(self.rows()[0]['cpu'], 90)

    def test_revoked_sqlite_id_reuse_not_mix(self):
        self.push(dict(cpu=11), token=self.other)
        with s.connect(self.path, True) as db:
            s.update_node(db, dict(id=2, confirm='other'))
            self.other = s.enroll(db, s.issue(db, 'replacement'))
        self.push(dict(cpu=22), token=self.other)
        self.assertEqual(self.rows(self.query(node=2))[0]['cpu'], 22)
        self.assertEqual(self.query(node=2)['summary']['cpu'], dict(count=1, mean=22,
                         min=22, max=22, first=self.ts, last=self.ts))
        self.assert_empty(self.query())
