"""Compatibility of the original /storage and /purge count-based dialog."""
from pathlib import Path
import tempfile
import unittest

from audit import storage, store as s


class LegacyStorage(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.path = Path(folder.name) / 'storage.sqlite'
        s.init(self.path)
        self.scope = dict(node=1, start=100, end=200)
        with s.connect(self.path, True) as db:
            db.execute("INSERT INTO nodes(id,name) VALUES(1,'first')")
            db.execute("INSERT INTO samples(node,ts,target,metrics) VALUES(1,125,'p/c','{}')")
            db.execute("INSERT INTO host_samples VALUES(1,'epoch',135,'{}')")
            db.executemany("INSERT INTO history_rollups VALUES(?,'epoch',?,?,?,300,'{}')", [
                (1, 'p/c', 100, 120), (1, '', 170, 199), (1, '', 150, 150),
                (1, 'p/left', 99, 110), (1, '', 190, 200), (2, 'p/other', 110, 190)])

    def test_visible_categories_and_actual_bounds_match_deletion(self):
        with s.connect(self.path, True) as db:
            preview = storage.preview(db, self.scope)
            self.assertEqual((preview['first'], preview['last']), (100, 199))
            counts = dict(samples=2, host_samples=3, pool_samples=0, hourly=0, events=0, reports=0, abuse_cases=0)
            self.assertEqual(preview['counts'], counts)
            self.assertEqual(storage.preview(db, dict(self.scope, node=0))['counts'], dict(counts, samples=3))
            result = storage.purge(db, dict(self.scope, counts=counts, confirm='清除历史'))
            self.assertEqual(result['deleted'], counts)
            self.assertEqual(sum(storage.preview(db, self.scope)['counts'].values()), 0)
            self.assertEqual([tuple(r) for r in db.execute('SELECT node,first_ts FROM history_rollups '
                                                          'ORDER BY node,first_ts')], [(1, 99), (1, 190), (2, 110)])

    def test_legacy_sqlite_upgrade_preserves_original_counts(self):
        with s.connect(self.path, True) as db:
            db.execute('DROP TABLE history_rollups')
            db.execute('DROP TABLE downsample_policy')
            db.execute('DROP TABLE downsample_runs')
        s.init(self.path)
        with s.connect(self.path, True) as db:
            counts = storage.preview(db, self.scope)['counts']
            self.assertEqual(counts, dict(samples=1, host_samples=1, pool_samples=0,
                                          hourly=0, events=0, reports=0, abuse_cases=0))
            storage.purge(db, dict(self.scope, counts=counts, confirm='清除历史'))
            self.assertEqual(sum(storage.preview(db, self.scope)['counts'].values()), 0)

    def test_changed_rollup_category_rolls_back_raw_and_rollup_deletion(self):
        with s.connect(self.path, True) as db:
            counts = storage.preview(db, self.scope)['counts']
            db.execute("UPDATE history_rollups SET target='p/new' WHERE node=1 AND first_ts=150")
        with self.assertRaisesRegex(ValueError, '重新预览'), s.connect(self.path, True) as db:
            storage.purge(db, dict(self.scope, counts=counts, confirm='清除历史'))
        with s.connect(self.path) as db:
            self.assertEqual(storage.preview(db, self.scope)['counts'], dict(counts, samples=3, host_samples=2))
