"""Verify that optional Agent receipts never become history or notification data."""
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from audit import store as s
from audit.services import telegram_command


def public_receipt(ts):
    return dict(version=1, started_at=ts-60, finished_at=ts-10, published_at=ts,
                outcome='confirmed', size_bytes=4096, sha256='a'*64, manual_reconcile=False,
                phases=dict(stop='confirmed', recovery='confirmed', snapshot='confirmed',
                            export='confirmed', upload='confirmed'))


class BackupProjection(unittest.TestCase):
    def setUp(self):
        root = tempfile.TemporaryDirectory()
        self.addCleanup(root.cleanup)
        self.path = Path(root.name) / 'test.db'
        self.ts = 1800000000
        clock = patch.object(s, 'now', side_effect=lambda: self.ts)
        clock.start()
        self.addCleanup(clock.stop)
        s.init(self.path)
        with s.connect(self.path, True) as db:
            self.token = s.enroll(db, s.issue(db, 'node'))

    def push(self, host, sampled=None):
        with s.connect(self.path, True) as db:
            return s.report(db, self.token, dict(sampled=self.ts if sampled is None else sampled,
                                                arch='test', version='test', host=host, instances=[]), response=True)

    def status(self):
        with s.connect(self.path) as db:
            return s.dashboard(db)['nodes'][0]['host'].get('backup_status')

    def test_opt_in_and_newest_accepted_only(self):
        self.push({})
        self.assertIsNone(self.status())
        self.ts += 1
        receipt = public_receipt(self.ts)
        self.assertEqual(self.push(dict(backup_status=receipt)), {'interval': 15})
        self.assertEqual(self.status(), receipt)
        self.push({}, self.ts-1)
        self.assertEqual(self.status(), receipt)  # duplicate/out-of-order cannot withdraw
        self.ts += 1
        self.push({})
        self.assertIsNone(self.status())

    def test_invalid_optional_data_is_not_saved_or_echoed(self):
        self.push(dict(backup_status=public_receipt(self.ts)))
        for bad in (None, dict(public_receipt(self.ts), object_name='private.tar'),
                    dict(public_receipt(self.ts), published_at=self.ts+300),
                    dict(public_receipt(self.ts), sha256='https://example.invalid/secret'),
                    dict(public_receipt(self.ts), phases=dict(upload='confirmed'))):
            self.ts += 1
            self.assertEqual(self.push(dict(backup_status=bad, cpu=10)), {'interval': 15})
            self.assertIsNone(self.status())
        with s.connect(self.path) as db:
            self.assertEqual(db.execute('SELECT count(*) FROM host_samples').fetchone()[0], 6)

    def test_dashboard_only_and_rebind(self):
        self.push(dict(backup_status=public_receipt(self.ts)))
        with s.connect(self.path) as db:
            snapshot = json.loads(db.execute('SELECT metrics FROM host_snapshot WHERE node=1').fetchone()[0])
            self.assertNotIn('backup_status', snapshot)
            chat = dict(chat=dict(type='private', id=7), **{'from':dict(id=7)})
            self.assertNotIn('a'*64, telegram_command(db, dict(chat, text='/health'), 7))
        with s.connect(self.path, True) as db:
            self.token = s.enroll(db, s.rebind(db,dict(id=1,confirm='node')))
            self.assertEqual(db.execute('SELECT count(*) FROM backup_latest').fetchone()[0], 0)
        self.assertIsNone(self.status())
