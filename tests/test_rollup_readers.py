"""Reader regressions, including overlapping fragments from older policies."""
import json
import sqlite3
import unittest
from unittest.mock import patch
from uuid import uuid4

from audit import data_retention, downsample, host_history, rollups, services, store as s


class RollupReaders(unittest.TestCase):
    def setUp(self):
        self.db = sqlite3.connect(':memory:')
        self.addCleanup(self.db.close)
        self.db.row_factory = sqlite3.Row
        self.db.executescript(s.SCHEMA + host_history.SCHEMA + data_retention.SCHEMA + downsample.SCHEMA)
        self.now = 1_800_000_000  # UTC hour boundary
        clock = patch.object(s, 'now', side_effect=lambda: self.now)
        clock.start()
        self.addCleanup(clock.stop)
        self.epoch, self.uuid, self.old = str(uuid4()), str(uuid4()), str(uuid4())
        snapshot = [dict(project='p', name='ct', status='Running', uuid=self.uuid, cpu=7)]
        self.db.execute('INSERT INTO nodes(id,name,seen,host_epoch,snapshot) VALUES(1,?,?,?,?)',
                        ('node', self.now, self.epoch, json.dumps(snapshot)))

    def raw(self, ts, **metrics):
        self.db.execute("INSERT INTO samples VALUES(?,1,'p/ct',?,?)",
                        (ts, json.dumps({'uuid': self.uuid, **metrics}), self.epoch))

    def pack(self, step, points, uuid=None):
        rows = [(ts, dict(m, uuid=uuid or self.uuid)) for ts, m in points]
        self.db.execute("INSERT INTO history_rollups VALUES(1,?,'p/ct',?,?,?,?)",
                        (self.epoch, rows[0][0], rows[-1][0], step, rollups.summarize(rows, True)))

    def network(self, hours=24):
        return s.network(self.db, dict(id=1, target='p/ct', hours=hours))

    def evidence(self, level='day'):
        return services.evidence(self.db, 1, 'p/ct', level)[1]

    def test_unbound_host_never_reads_legacy_samples(self):
        for epoch in (None, ''):
            with self.subTest(epoch=epoch):
                self.db.execute('UPDATE nodes SET host_epoch=?', (epoch,))
                self.db.execute("INSERT INTO samples VALUES(?,1,'p/ct',?,?)",
                                (self.now, json.dumps(dict(uuid=self.uuid, cpu=999)), epoch))
                self.assertEqual(self.network()['rows'], [])
                payload = self.evidence()
                self.assertEqual(payload['current'], {'cpu': 7})
                self.assertNotIn('series', payload)
        self.db.execute("UPDATE nodes SET snapshot='[]',host_epoch=NULL")
        with self.assertRaisesRegex(ValueError, '实例不存在'):
            self.network()

    def test_archived_target_requires_current_host_evidence(self):
        self.raw(self.now, tcp=99)
        self.db.execute("INSERT INTO events(node,target,host_epoch) VALUES(1,'p/ct',?)", (self.epoch,))
        self.db.execute("UPDATE nodes SET snapshot='[]',host_epoch=?", (str(uuid4()),))
        with self.assertRaisesRegex(ValueError, '实例不存在'):
            self.network()
        self.db.execute('UPDATE events SET host_epoch=(SELECT host_epoch FROM nodes WHERE id=1)')
        self.assertEqual(self.network()['rows'], [])

    def test_archived_target_can_have_an_empty_shorter_window(self):
        self.db.execute("UPDATE nodes SET snapshot='[]'")
        t = self.now - 10800
        self.raw(t, tcp=99)
        self.assertEqual(self.network(1)['rows'], [])
        self.db.execute('DELETE FROM samples')
        self.pack(900, [(t, dict(cpu=1)), (t+30, dict(cpu=2))])
        self.assertEqual(self.network(1)['rows'], [])

    def test_effective_retention_and_exact_sample_seconds(self):
        self.db.execute('INSERT INTO node_retention VALUES(1,2,7,30,120)')
        start = self.now + 1 - 7200
        self.pack(900, [(start-3601, dict(cpu=99)), (start-3591, dict(cpu=88))])
        for ts, cpu in [(start-1, 80), (start, 1), (self.now, 3), (self.now+1, 90)]:
            self.raw(ts, cpu=cpu)
            self.db.execute('INSERT INTO host_samples VALUES(1,?,?,?)', (self.epoch, ts, json.dumps(dict(cpu=cpu))))
        host = host_history.history(self.db, dict(node=1, hours=24))
        self.assertEqual((host['start'], host['end'], host['samples']), (start, self.now+1, 2))
        self.assertEqual([b['cpu'] for b in self.network()['rows']], [3, 1])
        payload = self.evidence()
        self.assertEqual(payload['window_seconds'], 7200)
        self.assertNotIn('rollup_samples', payload)
        self.assertEqual([b['mean_max_count']['cpu'] for b in payload['series']], [[1, 1, 1], [3, 3, 1]])
        self.assertEqual(self.evidence('hour')['window_seconds'], 3600)
        self.assertEqual(self.evidence('snapshot'), dict(current={'cpu': 7}, window_seconds=0))

    def test_one_second_overlap_is_partial_not_a_whole_hour(self):
        t = self.now - 86400
        self.pack(3600, [(t, dict(cpu=100)), (t+3599, dict(cpu=10))])
        self.raw(self.now, cpu=4)
        view, payload = self.network(), self.evidence()
        self.assertTrue(view['partial_rollup'] and payload['partial_rollup'])
        self.assertEqual((view['step'], view['rollup_samples']), (900, 0))
        self.assertEqual(payload['series'][0]['mean_max_count']['cpu'], [4, 4, 1])

    def test_archived_identity_uses_last_observation_not_fragment_start(self):
        self.db.execute("UPDATE nodes SET snapshot='[]'")
        t = self.now - 10800
        self.pack(3600, [(t, dict(cpu=1)), (t+2500, dict(cpu=2))])
        self.pack(300, [(t+300, dict(cpu=90)), (t+400, dict(cpu=99))], self.old)
        self.assertEqual(self.network()['rows'], [dict(ts=t, samples=2, deltas=0, cpu=2)])
        self.raw(t+2600, uuid=self.old, cpu=70)
        view = self.network()
        self.assertEqual((view['step'], view['rollup_step']), (900, 300))
        self.assertEqual([b['cpu'] for b in view['rows']], [70, 99])

    def test_other_uuid_cannot_coarsen_current_chart(self):
        t = self.now - 10800
        self.pack(3600, [(t, dict(cpu=50)), (t+100, dict(cpu=60))], self.old)
        for i in range(3):
            self.raw(t+3600+900*i, cpu=i)
        view = self.network()
        self.assertEqual((view['step'], view['rollup_step']), (900, 0))
        self.assertEqual([b['cpu'] for b in view['rows']], [2, 1, 0])

    def test_nested_peer_intervals_and_chart_merge(self):
        t = self.now - 10800
        ip, other = '192.0.2.1', '192.0.2.2'
        self.pack(3600, [(t, dict(src={ip: 1, other: 1})), (t+3100, dict(src={ip: 3}))])
        self.pack(300, [(t+300, dict(src={ip: 5})), (t+350, dict(src={ip: 2, other: 1}))])
        self.raw(t+3600, rx_bytes=3, tx_bytes=4, tcp=0, rx_rate=1, tx_rate=8)
        self.raw(t+4600, rx_bytes=2, tx_bytes=1, tcp=9, rx_rate=4, tx_rate=1)
        self.raw(t+5600, rx_bytes=50, tcp=2)
        view = self.network()
        self.assertEqual(view['step'], 3600)
        self.assertEqual(view['rows'], [dict(ts=t+3600, samples=3, deltas=2, traffic=10, speed=9,
                                             tcp_min=0, tcp=9), dict(ts=t, samples=4, deltas=0)])
        self.assertEqual(view['peers']['src'][ip], 5)
        self.assertEqual(view['peer_stats']['src'][other], dict(observations=2, first=t, last=t+350))
        self.assertEqual(view['peer_stats']['src'][ip], dict(observations=4, first=t, last=t+3100))

    def test_short_window_skips_old_rollup_prefix(self):
        self.db.executemany("INSERT INTO history_rollups VALUES(1,?,'p/ct',?,?,300,'{}')",
                            ((self.epoch, t, t+1) for t in range(self.now-300*6000, self.now-86400, 300)))
        self.raw(self.now, tcp=4)
        # A range seek needs far fewer instructions than walking the out-of-window prefix.
        self.db.set_progress_handler(lambda: 1, 10000)
        try:
            self.assertEqual(self.network(1)['rows'][0]['tcp'], 4)
            self.assertIn('series', self.evidence('hour'))
        finally:
            self.db.set_progress_handler(None, 0)
