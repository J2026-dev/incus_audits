"""Read-only node history: accepted samples, gaps, generations and retention."""
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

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

    def test_only_accepted_report_once_future_hidden(self):
        self.push(dict(cpu=0, ignored='private-data'))
        self.push(dict(cpu=99))
        self.push(dict(cpu=99), sampled=self.ts - 1)
        self.push(dict(cpu=99), sampled=self.ts + 31)
        self.push(dict(cpu=7), sampled=self.ts + 2)
        self.assertEqual(self.query()['samples'], 1)
        self.ts += 2
        self.assertEqual(self.query()['samples'], 2)
        with s.connect(self.path) as db:
            payload = db.execute('SELECT metrics FROM host_samples ORDER BY ts').fetchall()
            self.assertEqual(len(payload), 2)
            self.assertNotIn('private-data', str([r[0] for r in payload]))
            self.assertEqual(set(json.loads(payload[0][0])), {'cpu', 'running', 'instances'})

    def test_rebind_separate_even_in_same_second_and_purge(self):
        self.push(dict(cpu=20))
        with s.connect(self.path, True) as db:
            self.token = s.enroll(db, s.rebind(db, dict(id=1, confirm='node')))
        self.assertEqual(self.query()['samples'], 0)
        self.push(dict(cpu=50))
        self.assertEqual(self.rows()[0]['cpu'], 50)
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
        self.assertEqual(self.query()['samples'], 0)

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
        with s.connect(self.path, True) as db:
            s.maintain(db)
            self.assertEqual(db.execute('SELECT count(*) FROM host_samples').fetchone()[0], 1)
            for req in ({'node': 1, 'hours': 2}, {'node': True, 'hours': 1},
                        {'node': 999, 'hours': 1}, {'node': 1, 'hours': 6, 'extra': 1}):
                with self.assertRaises(ValueError):
                    host_history.history(db, req)

    def test_pre_history_database_upgrade(self):
        with s.connect(self.path, True) as db:
            db.execute('ALTER TABLE nodes DROP COLUMN host_epoch')
            db.execute('DROP TABLE host_samples')
        s.init(self.path)
        self.assertEqual(self.query()['samples'], 0)
        self.push(dict(cpu=90))
        self.assertEqual(self.rows()[0]['cpu'], 90)

    def test_revoked_sqlite_id_reuse_not_mix(self):
        self.push(dict(cpu=11), token=self.other)
        with s.connect(self.path, True) as db:
            s.update_node(db, dict(id=2, confirm='other'))
            self.other = s.enroll(db, s.issue(db, 'replacement'))
        self.push(dict(cpu=22), token=self.other)
        self.assertEqual(self.rows(self.query(node=2))[0]['cpu'], 22)
