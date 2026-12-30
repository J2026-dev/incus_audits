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
