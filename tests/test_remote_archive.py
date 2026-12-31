"""Archive boundaries with a real paired node and an isolated controller database."""
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
from uuid import uuid4

from audit import administrators, remote_archive as archive, remote_backup as backup, store


class ArchiveBoundaries(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        path = Path(folder.name) / 'db'
        self.ts = 1900000000
        clock = patch.object(store, 'now', side_effect=lambda: self.ts)
        clock.start()
        self.addCleanup(clock.stop)
        store.init(path)
        ctx = store.connect(path, True)
        self.db = ctx.__enter__()
        self.addCleanup(ctx.__exit__, None, None, None)
        administrators._insert(self.db, 'owner', administrators.DUMMY_HASH, False, ['backup'])
        self.token = store.enroll(self.db, store.issue(self.db, 'fixture'))
        store.report(self.db, self.token, dict(sampled=self.ts, instances=[], version='test', arch='test'))
        self.grant = dict(ready=True, scope='e' * 64)
        archive.claim(self.db, self.token, self.grant)
        self.form = dict(node=1, action='list', confirm='读取归档目录')
        self.name = 'ia-backup-' + '0' * 64 + '.tar.gz'

    def enqueue(self):
        return archive.enqueue(self.db, self.form, actor='owner')['id']

    def publish(self):
        ident = self.enqueue()
        job = archive.claim(self.db, self.token, self.grant)['job']
        self.assertEqual(job['id'], ident)
        catalog = dict(quota_used=2**53-1, quota_available=2**53, truncated=False,
                       objects=[dict(object_name=self.name, size_bytes=2**63-1, modified=None)])
        archive.result(self.db, self.token, dict(id=ident, scope=job['scope'], result='listed', catalog=catalog))

    def node(self):
        return archive.listing(self.db, {'node': 1})['nodes'][0]

    def test_catalog_precision_unknown_and_expiry_boundaries(self):
        self.publish()
        row = self.node()['catalog']
        self.assertEqual(row['quota_used'], 2**53-1)
        self.assertIsNone(row['quota_available'])
        self.assertIsNone(row['objects'][0]['size_bytes'])
        self.ts += archive.HISTORY_SECONDS
        archive.maintain(self.db, self.ts)
        self.assertEqual(self.node()['catalog'], row)
        self.ts += 1
        self.assertIsNone(self.node()['catalog'])
        archive.maintain(self.db, self.ts)
        for table in ('remote_archive_workers', 'remote_archive_jobs', 'remote_archive_catalog'):
            self.assertEqual(self.db.execute('SELECT COUNT(*) FROM ' + table).fetchone()[0], 0)

    def test_single_flight_and_expiry_even_before_maintenance(self):
        self.enqueue()
        self.ts += backup.START_SECONDS - 1
        self.assertTrue(backup.busy(self.db, 1, self.ts))
        self.assertFalse(backup.instance_busy(self.db, 1, self.ts))
        self.ts += 1
        self.assertFalse(backup.busy(self.db, 1, self.ts))
        self.assertEqual(self.node()['latest']['status'], 'expired')
        self.assertIsNone(archive.claim(self.db, self.token, self.grant)['job'])

    def test_cooldown_is_half_open(self):
        self.publish()
        self.ts += 29
        with self.assertRaisesRegex(ValueError, '30'):
            self.enqueue()
        self.ts += 1
        self.enqueue()

    def test_invalid_artifacts_do_not_remove_valid_match_or_break_listing(self):
        self.publish()
        valid = dict(object_name=self.name, size_bytes=123, sha256='0'*64)
        for artifact in ('{', 'false', '{}', json.dumps(valid)):
            job = str(uuid4())
            self.db.execute('INSERT INTO remote_backup_jobs(id,node,target,uuid,allow_stop,status,created,expires,'
                            'finished,artifact) VALUES(?,?,?,?,?,?,?,?,?,?)',
                            (job, 1, 'p/a', str(uuid4()), 0, 'succeeded', self.ts, self.ts+30, self.ts, artifact))
        self.assertEqual(self.node()['catalog']['objects'][0]['receipt']['id'], job)
        backup.clear_node(self.db, 1)
        self.assertIsNone(self.node()['catalog'])
        self.assertFalse(self.node()['ready'])
