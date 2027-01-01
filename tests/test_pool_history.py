"""Tests use synthetic Incus storage observations and a disposable database."""
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from audit import pool_history, storage as retention, store as s


def pool(name='pool-a', used=80, total=100, driver='zfs', scope='local', status='ok'):
    return dict(name=name, used=used, total=total, driver=driver, scope=scope, status=status)


def storage(ts, pools, status='ok'):
    return dict(measured_at=ts, host_measured_at=ts, host_scope='filesystem_anchor',
                containers_scope='local_root_volumes', logs_scope='local_instance_log_files',
                host_status='ok',host_used=20,host_total=100,pools=pools,pools_status=status,
                container_count=0, containers_measured=0, containers_bytes=0, containers_status='ok',
                logs_measured=0, logs_bytes=0, logs_status='ok',
                limitations=[] if status=='ok' else ['pool_usage_incomplete'],
                status='ok' if status=='ok' else 'partial')


class PoolHistory(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.path = Path(temp.name)/'test.db'
        self.ts = 1800000000
        for module in (s, retention):
            clock = patch.object(module, 'now', side_effect=lambda: self.ts)
            clock.start()
            self.addCleanup(clock.stop)
        s.init(self.path)
        with s.connect(self.path, True) as db:
            self.token = s.enroll(db, s.issue(db, 'n1'))
            self.other = s.enroll(db, s.issue(db, 'n2'))

    def push(self, *pools, status='ok', measured=None, token=None, absent=False):
        ts = self.ts if measured is None else measured
        host = {} if absent else dict(storage=storage(ts,list(pools),status))
        with s.connect(self.path, True) as db:
            s.report(db, token or self.token, dict(sampled=self.ts, instances=[], host=host,
                                                    version='test', arch='test'))

    def query(self, *, name='pool-a', node=1, hours=1):
        with s.connect(self.path) as db:
            return pool_history.history(db, dict(node=node, pool=name, hours=hours))

    def test_dedupe_bucket_and_isolation(self):
        self.push(pool(used=0), pool('shared', driver='ceph', scope='shared', used=99))
        first = self.ts
        self.ts += 15
        self.push(pool(used=0), measured=first)
        self.push(pool(used=93), token=self.other)
        data = self.query()
        self.assertEqual((data['samples'], data['observed_buckets'], data['latest']['used']), (1,1,0))
        self.assertEqual((data['pressure'], self.query(node=2)['pressure']), ('normal','critical'))
        self.assertEqual(self.query(name='shared')['latest']['used'], 99)
        self.assertTrue(any(r['status']=='missing' and r['used'] is None for r in data['rows']))
        self.ts += 15
        self.push(pool(used=86), pool('shared', driver='ceph', scope='shared', used=99))
        data = self.query()
        self.assertEqual((data['samples'], data['observed_buckets'], data['pressure']), (2,1,'warning'))
        self.assertEqual(data['rows'][-1]['used'], 86)

    def test_thresholds_stale_offline_and_current_absence(self):
        for used, expected in ((79,'normal'), (80,'warning'),(89,'warning'),(90,'critical')):
            self.push(pool(used=used))
            self.assertEqual(self.query()['pressure'], expected)
            self.ts += 1
        self.push(absent=True)
        self.assertEqual(self.query()['pressure'], 'unknown')
        self.assertEqual(self.query()['latest']['used'],90)
        self.ts += 1
        self.push(pool(status='unavailable',used=None,total=None), status='unavailable')
        self.assertEqual(self.query()['latest']['status'],'unavailable')
        self.assertEqual(self.query()['pressure'],'unknown')
        self.ts += 1
        self.push(pool(used=100))
        self.ts += 61
        self.assertEqual(self.query()['pressure'],'unknown')
        self.assertEqual(self.query()['latest']['used'],100)

    def trend(self, values, *, total=1000, interval=5 * 3600, **fields):
        for index, used in enumerate(values):
            self.ts += interval if index else 0
            self.push(pool(used=used, total=total, **fields))

    def extend_retention(self):
        with s.connect(self.path, True) as db:
            s.configure(db, {'raw_hours':168})

    def test_forecast_with_default_24_hour_retention(self):
        self.trend(range(700, 821, 20), interval=3 * 3600)
        self.assertEqual(self.query()['forecast']['span_seconds'], 18 * 3600)

    def test_positive_prediction_near_threshold_is_not_already_reached(self):
        total = 1_000_000
        for used in (899_999, 900_000, 900_001):
            points = [dict(status='ok', total=total, used=used-i*1500, ts=self.ts-i*3600)
                      for i in range(19)]
            days = pool_history.forecast(points, points[0])['days_to_90']
            if used < 900_000:
                self.assertGreater(days, 0)
                self.assertLess(days, .01)
            else:
                self.assertEqual(days, 0)

    def test_forecast_uses_current_pool_trend_independent_of_display_window(self):
        self.extend_retention()
        self.trend(range(680, 801, 20))
        current = self.query()['forecast']
        self.assertEqual(current, dict(bytes_per_day=96, samples=7, span_seconds=30 * 3600,
                                       days_to_90=1.042, days_to_full=2.083))
        self.assertEqual(current, self.query(hours=24)['forecast'])
        self.assertIsNone(self.query(node=2)['forecast'])
        self.ts += 61
        self.assertIsNone(self.query()['forecast'])

    def test_forecast_starts_over_at_resizes_unavailable_samples_and_series_changes(self):
        self.extend_retention()
        for reset in ('resize', 'unavailable', 'replace', 'gap'):
            with self.subTest(reset=reset):
                self.ts += 7 * 3600
                self.trend(range(600, 721, 20))
                self.assertIsNotNone(self.query()['forecast'])
                self.ts += 7 * 3600 if reset == 'gap' else 1
                if reset == 'unavailable':
                    self.push(pool(status='unavailable', used=None, total=None), status='unavailable')
                    self.ts += 1
                if reset == 'replace':
                    self.push()
                    self.ts += 1
                self.push(pool(used=750,total=1200 if reset=='resize' else 1000))
                self.assertIsNone(self.query()['forecast'])

    def test_flat_declining_burst_no_forecast_and_estimated_horizon(self):
        self.extend_retention()
        for values in ([700] * 7, range(720, 599, -20), [600, 600, 600, 600, 600, 600, 990]):
            with self.subTest(values=list(values)):
                self.ts += 7 * 3600
                self.trend(values)
                self.assertIsNone(self.query()['forecast'])
        self.ts += 7 * 3600
        self.trend(range(100, 113, 2))
        forecast = self.query()['forecast']
        self.assertEqual((forecast['days_to_90'], forecast['days_to_full']), (None, None))
        self.ts += 7 * 3600
        self.trend(range(830, 951, 20))
        self.assertEqual(self.query()['forecast']['days_to_90'], 0)

    def test_incomplete_inventory_no_removal_then_known_removal_and_driver_change(self):
        self.push(pool())
        start = self.ts
        self.ts += 1
        self.push(status='unavailable')
        self.assertEqual(self.query()['series_started_at'],start)
        self.assertEqual(self.query()['pressure'],'unknown')
        self.ts += 1
        self.push()  # complete empty inventory
        self.assertIsNone(self.query()['series_started_at'])
        self.ts += 1
        self.push(pool(used=10))
        self.assertEqual(self.query()['samples'],1)
        self.assertEqual(self.query()['series_started_at'],self.ts)
        self.ts += 1
        self.push(pool(used=20,driver='ceph',scope='shared'))
        result = self.query()
        self.assertEqual((result['samples'], result['latest']['driver'], result['latest']['used']),(1,'ceph',20))
        with s.connect(self.path) as db:
            self.assertEqual(db.execute('SELECT count(*) FROM pool_samples').fetchone()[0],3)

    def test_invalid_measurement_and_purge_cached_ghost(self):
        self.push(pool(), measured=self.ts-601)
        self.assertEqual(self.query()['samples'],0)
        self.ts += 1
        self.push(pool(), measured=self.ts+1)
        self.assertEqual(self.query()['samples'],0)
        self.ts += 1
        self.push(pool())
        measured = self.ts
        args = dict(node=1,start=measured,end=measured+1)
        with s.connect(self.path,True) as db:
            preview = retention.preview(db, args)
            self.assertEqual(preview['counts']['pool_samples'],1)
            retention.purge(db,dict(args,counts=preview['counts'],confirm='清除历史'))
        self.ts += 20
        self.push(pool(), measured=measured)
        self.assertEqual(self.query()['samples'],0)
        self.assertEqual(self.query()['pressure'],'unknown')
        self.ts += 1
        self.push(pool())
        self.assertEqual(self.query()['samples'],1)

    def test_retention_scope_rebind_and_unauthorized_shape(self):
        self.push(pool(used=97))
        with s.connect(self.path,True) as db:
            self.token = s.enroll(db,s.rebind(db,dict(id=1,confirm='n1')))
        self.assertEqual(self.query()['samples'],0)
        self.push(pool(used=12))  # Same second is valid in the new pairing epoch.
        self.assertEqual(self.query()['latest']['used'],12)
        self.ts += 3601
        self.push(pool(used=17))
        with s.connect(self.path,True) as db:
            s.configure(db, {'raw_hours':1})
            s.maintain(db)
            self.assertEqual(db.execute('SELECT count(*) FROM pool_samples').fetchone()[0],1)
            for fields in (dict(node=1,pool='../p',hours=1),dict(node=1,pool='p',hours=2),dict(node=9,pool='p',hours=1)):
                with self.assertRaises(ValueError):
                    pool_history.history(db,fields)
        data = self.query(hours=336)
        self.assertEqual((data['samples'],data['retention'],data['end']-data['start']),(1,1,3600))
