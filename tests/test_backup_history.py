"""Offline SQLite coverage for the read-only remote backup history contract."""
from contextlib import closing
import json
from pathlib import Path
import sqlite3
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch
from uuid import uuid4

from audit import remote_backup as backup, remote_restore, remote_archive, backup_schedules, store as s
from audit.database import connect, initialize


class BackupHistory(unittest.TestCase):
    UUID = 'a1111111-b111-4111-8111-c11111111111'
    OTHER_UUID = '22222222-2222-4222-8222-222222222222'
    RESPONSE_FIELDS = {'generated_at', 'retention_days', 'rows', 'next_before'}
    ROW_FIELDS = {'seq', 'id', 'node', 'node_name', 'target', 'uuid', 'allow_stop',
                  'status', 'created', 'claimed', 'finished', 'error', 'artifact'}

    def setUp(self):
        folder = TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.path = Path(folder.name) / 'history.sqlite3'
        self.ts = 2_000_000_000
        clock = patch.object(s, 'now', side_effect=lambda: self.ts)
        clock.start()
        self.addCleanup(clock.stop)
        initialize(self.path, s.SCHEMA + backup.SCHEMA + remote_restore.SCHEMA + remote_archive.SCHEMA + backup_schedules.SCHEMA)
        with connect(self.path, True) as db:
            # Offline nodes and empty snapshots must still have queryable history.
            db.executemany('INSERT INTO nodes(id,name,hash) VALUES(?,?,?)',
                           [(1, 'Node one', 'private-node-hash'), (2, 'Node two', 'private-other-hash')])
            db.executemany('INSERT INTO remote_backup_workers(node,seen) VALUES(?,?)',
                           [(1, self.ts - 1000), (2, self.ts)])
        self.request = dict(node=None, target=None, uuid=None, status='', hours=24, before=None, limit=100)
        self.artifact = dict(object_name='ia-backup-' + 'a' * 64 + '.tar.gz',
                             size_bytes=123, sha256='b' * 64)

    def job(self, db=None, **changes):
        if db is None:
            with connect(self.path, True) as db:
                return self.job(db, **changes)
        values = dict(id=str(uuid4()), node=1, target='p/ct', uuid=self.UUID, allow_stop=0,
                      status='pending', created=self.ts, expires=self.ts + backup.START_SECONDS,
                      claimed=None, finished=None, error=None, artifact=None)
        values.update(changes)
        db.execute(f'INSERT INTO remote_backup_jobs({",".join(values)}) '
                   f'VALUES({",".join("?" for _ in values)})', tuple(values.values()))
        return db.execute('SELECT seq FROM remote_backup_jobs WHERE id=?', (values['id'],)).fetchone()[0]

    def listing(self, **changes):
        with connect(self.path) as db:
            db.execute('PRAGMA query_only=ON')
            return backup.listing(db, self.request | changes)

    def sequences(self, **changes):
        return [row['seq'] for row in self.listing(**changes)['rows']]

    def test_empty_history_and_response_contract(self):
        result = self.listing()
        self.assertEqual(set(result), self.RESPONSE_FIELDS)
        self.assertEqual(result, dict(generated_at=self.ts, retention_days=30, rows=[], next_before=None))
        self.assertEqual(self.listing(node=1, before=1), result)

    def test_fixed_row_projection_includes_claimed_and_boolean_allow_stop(self):
        self.job()
        seq = self.job(status='succeeded', allow_stop=1, claimed=self.ts - 10,
                       finished=self.ts - 1, artifact=json.dumps(self.artifact))
        with patch.object(backup, '_summary', wraps=backup._summary) as summary:
            result = self.listing(limit=1)
        summary.assert_called_once()
        row, = result['rows']
        self.assertEqual(set(row), self.ROW_FIELDS)
        self.assertEqual(row, dict(seq=seq, id=row['id'], node=1, node_name='Node one', target='p/ct',
                                   uuid=self.UUID, allow_stop=True, status='succeeded', created=self.ts,
                                   claimed=self.ts - 10, finished=self.ts - 1, error=None, artifact=self.artifact))
        self.assertIs(row['allow_stop'], True)
        self.assertIs(self.listing()['rows'][1]['allow_stop'], False)
        self.assertEqual(result['next_before'], seq)
        self.assertNotIn('private-node-hash', json.dumps(result))

    def test_sensitive_errors_and_malformed_artifacts_are_not_projected(self):
        secret = 'https://private.invalid/path /srv/private worker-token=private-token'
        artifacts = [secret, json.dumps(secret), json.dumps({'url': secret}),
                     json.dumps(self.artifact | {'path': secret}),
                     json.dumps(self.artifact | {'object_name': secret}),
                     json.dumps(self.artifact | {'sha256': secret}),
                     json.dumps(self.artifact | {'size_bytes': True}),
                     json.dumps(self.artifact | {'size_bytes': 2**40 + 1})]
        for artifact in artifacts:
            self.job(status='failed', error=secret, artifact=artifact)
        result = self.listing()
        self.assertEqual(len(result['rows']), len(artifacts))
        for row in result['rows']:
            self.assertEqual(set(row), self.ROW_FIELDS)
            self.assertIsNone(row['error'])
            self.assertIsNone(row['artifact'])
        self.assertNotIn('private', json.dumps(result))

    def test_created_window_boundaries_and_future_exclusion(self):
        for hours in (24, 168, 720):
            with self.subTest(hours=hours):
                with connect(self.path, True) as db:
                    db.execute('DELETE FROM remote_backup_jobs')
                    cutoff = self.ts - hours * 3600
                    self.job(db, created=cutoff - 1, finished=self.ts)
                    first = self.job(db, created=cutoff, finished=cutoff - 1)
                    second = self.job(db, created=cutoff + 1)
                    now = self.job(db, created=self.ts)
                    self.job(db, created=self.ts + 1, finished=self.ts - 1)
                self.assertEqual(self.sequences(hours=hours), [now, second, first])

    def test_status_filters_use_effective_expiry_at_exact_deadline(self):
        pending = self.job(expires=self.ts + 1)
        expired_at = self.job(expires=self.ts)
        expired_before = self.job(expires=self.ts - 1)
        claimed = self.job(status='claimed', claimed=self.ts - backup.RESULT_SECONDS + 1)
        uncertain_at = self.job(status='claimed', claimed=self.ts - backup.RESULT_SECONDS)
        uncertain_before = self.job(status='claimed', claimed=self.ts - backup.RESULT_SECONDS - 1)
        terminal = {}
        for status, error in (('succeeded', None), ('failed', 'backup_failed'),
                              ('uncertain', 'needs_review'), ('expired', 'not_claimed')):
            terminal[status] = self.job(status=status, finished=self.ts - 2, error=error,
                                        expires=self.ts - 20, claimed=self.ts - backup.RESULT_SECONDS - 20)
        expected = dict(pending=[pending], claimed=[claimed], succeeded=[terminal['succeeded']],
                        failed=[terminal['failed']],
                        uncertain=[terminal['uncertain'], uncertain_before, uncertain_at],
                        expired=[terminal['expired'], expired_before, expired_at])
        for status, seqs in expected.items():
            with self.subTest(status=status):
                rows = self.listing(status=status)['rows']
                self.assertEqual([row['seq'] for row in rows], seqs)
                self.assertTrue(all(row['status'] == status for row in rows))
        rows = {row['seq']: row for row in self.listing()['rows']}
        for seq, finished in ((expired_at, self.ts), (expired_before, self.ts - 1)):
            self.assertEqual((rows[seq]['finished'], rows[seq]['error']), (finished, 'not_claimed'))
        for seq, finished in ((uncertain_at, self.ts), (uncertain_before, self.ts - 1)):
            self.assertEqual((rows[seq]['finished'], rows[seq]['error']), (finished, 'needs_review'))
        self.assertIsNone(rows[pending]['finished'])
        self.assertIsNone(rows[claimed]['finished'])

    def test_status_filter_happens_before_page_limit(self):
        wanted = [self.job(expires=self.ts) for _ in range(3)]
        for _ in range(4):
            self.job(expires=self.ts + 1)
        first = self.listing(status='expired', limit=2)
        self.assertEqual([row['seq'] for row in first['rows']], wanted[:0:-1])
        self.assertEqual(first['next_before'], wanted[1])
        last = self.listing(status='expired', limit=2, before=first['next_before'])
        self.assertEqual([row['seq'] for row in last['rows']], wanted[:1])
        self.assertIsNone(last['next_before'])

    def test_seek_pagination_is_descending_without_duplicates_after_insert(self):
        # Deliberately unordered timestamps ensure that only seq determines pagination.
        original = [self.job(created=self.ts - age) for age in (1, 6, 0, 9, 4, 8, 2)]
        first = self.listing(limit=2)
        seen = [row['seq'] for row in first['rows']]
        inserted = self.job()
        before = first['next_before']
        while before is not None:
            page = self.listing(limit=2, before=before)
            self.assertLessEqual(len(page['rows']), 2)
            self.assertTrue(all(row['seq'] < before for row in page['rows']))
            seen.extend(row['seq'] for row in page['rows'])
            before = page['next_before']
        self.assertEqual(seen, original[::-1])
        self.assertEqual(len(seen), len(set(seen)))
        self.assertNotIn(inserted, seen)
        self.assertEqual(self.sequences(limit=1), [inserted])
        self.assertEqual(self.sequences(before=original[0]), [])

    def test_exact_page_size_has_no_spurious_cursor(self):
        one = self.job()
        two = self.job()
        page = self.listing(limit=2)
        self.assertEqual([row['seq'] for row in page['rows']], [two, one])
        self.assertIsNone(page['next_before'])

    def test_vacuum_preserves_sequence_seek_with_gaps(self):
        original = [self.job(seq=seq) for seq in (10, 20, 40, 80, 160)]
        first = self.listing(limit=2)
        with closing(sqlite3.connect(self.path)) as db:
            db.execute('DELETE FROM remote_backup_jobs WHERE seq=?', (original[0],))
            db.commit()
            db.execute('VACUUM')
        last = self.listing(limit=2, before=first['next_before'])
        self.assertEqual([row['seq'] for row in first['rows'] + last['rows']], original[:0:-1])
        self.assertIsNone(last['next_before'])

    def test_node_target_and_uuid_filters_are_scoped_to_current_nodes(self):
        exact = self.job()
        new_uuid = self.job(uuid=self.OTHER_UUID)
        new_target = self.job(target='p/renamed')
        other_node = self.job(node=2)
        self.job(node=3)  # A job without a current node must never be listed.
        self.assertEqual(self.sequences(), [other_node, new_target, new_uuid, exact])
        self.assertEqual(self.sequences(node=1), [new_target, new_uuid, exact])
        self.assertEqual(self.sequences(node=2), [other_node])
        self.assertEqual(self.sequences(node=1, target='p/ct', uuid=self.UUID.upper()), [exact])
        self.assertEqual(self.sequences(node=1, target='p/ct', uuid=self.OTHER_UUID), [new_uuid])
        self.assertEqual(self.sequences(node=1, target='p/renamed', uuid=self.UUID), [new_target])
        self.assertEqual(self.sequences(node=2, target='p/renamed', uuid=self.UUID), [])
        with connect(self.path, True) as db:
            db.execute('UPDATE nodes SET name=? WHERE id=1', ('Renamed node',))
            db.execute('DELETE FROM nodes WHERE id=2')
        self.assertEqual(self.sequences(), [new_target, new_uuid, exact])
        self.assertTrue(all(row['node_name'] == 'Renamed node' for row in self.listing()['rows']))
        with self.assertRaises(ValueError):
            self.listing(node=2)

    def test_clear_node_still_removes_history_and_worker_for_only_that_node(self):
        self.job(node=1)
        other = self.job(node=2)
        with connect(self.path, True) as db:
            backup.clear_node(db, 1)
            self.assertEqual([row[0] for row in db.execute('SELECT node FROM remote_backup_workers')], [2])
            self.assertFalse(db.execute('SELECT 1 FROM remote_backup_jobs WHERE node=1').fetchone())
        self.assertEqual(self.sequences(node=1), [])
        self.assertEqual(self.sequences(), [other])

    def test_limit_is_enforced_with_one_lookahead(self):
        with connect(self.path, True) as db:
            seqs = [self.job(db) for _ in range(105)]
        page = self.listing(limit=100)
        self.assertEqual([row['seq'] for row in page['rows']], seqs[-1:4:-1])
        self.assertEqual(page['next_before'], seqs[5])
        last = self.listing(limit=100, before=page['next_before'])
        self.assertEqual([row['seq'] for row in last['rows']], seqs[4::-1])
        self.assertIsNone(last['next_before'])
        single = self.listing(limit=1)
        self.assertEqual([row['seq'] for row in single['rows']], seqs[-1:])
        self.assertEqual(single['next_before'], seqs[-1])

    def test_request_has_exactly_seven_keys(self):
        with connect(self.path) as db:
            for key in self.request:
                data = {k: v for k, v in self.request.items() if k != key}
                with self.subTest(missing=key), self.assertRaises(ValueError):
                    backup.listing(db, data)
            for data in (None, [], list(self.request), self.request | {'extra': None}):
                with self.subTest(data=data), self.assertRaises(ValueError):
                    backup.listing(db, data)

    def test_request_rejects_invalid_types_ranges_states_and_identity_pairs(self):
        invalid = []
        for key in ('node', 'before'):
            invalid.extend({key: value} for value in (True, False, 0, -1, 1.0, '1', [], {}, 2**53 + 1))
        invalid.extend({'node': value} for value in (3, 999))
        invalid.extend({'limit': value} for value in (None, True, False, 0, -1, 101, 1.0, '10', [], {}))
        invalid.extend({'hours': value} for value in (None, True, 0, 1, 48, 719, 721, 24.0, '24', [], {}))
        invalid.extend({'status': value} for value in (None, True, 0, 'all', 'cancelled', 'Pending', [], {}))
        invalid.extend((dict(target='p/ct'), dict(uuid=self.UUID), dict(target='p/ct', uuid=self.UUID),
                        dict(node=1, target='p/ct'), dict(node=1, uuid=self.UUID)))
        for target in ('', 'ct', '/ct', 'p/', 'p/ct/extra', '../ct', 'p/a..b', 'p/ct ',
                       'p/ct\n', 'p/a?b', 'p/' + 'a' * 129, 1, [], {}):
            invalid.append(dict(node=1, target=target, uuid=self.UUID))
        for uuid in ('', 'bad', self.UUID.replace('-', ''), '{' + self.UUID + '}',
                     '00000000-0000-0000-0000-000000000000', 1, [], {}):
            invalid.append(dict(node=1, target='p/ct', uuid=uuid))
        for changes in invalid:
            with self.subTest(changes=changes), self.assertRaises(ValueError):
                self.listing(**changes)

    def test_reads_have_no_write_expiry_maintenance_or_schema_side_effects(self):
        self.job(created=self.ts - 31 * 86400, status='failed', finished=self.ts - 31 * 86400)
        self.job(expires=self.ts)
        self.job(status='claimed', claimed=self.ts - backup.RESULT_SECONDS)
        with connect(self.path) as db:
            before = tuple(db.iterdump())
            changes = db.total_changes
            db.execute('PRAGMA query_only=ON')
            statements = []
            db.set_trace_callback(statements.append)
            with patch.object(backup, '_expire', side_effect=AssertionError('must not expire')), \
                    patch.object(backup, 'maintain', side_effect=AssertionError('must not maintain')):
                for status in ('', 'pending', 'claimed', 'succeeded', 'failed', 'uncertain', 'expired'):
                    backup.listing(db, self.request | {'status': status, 'node': 1, 'hours': 720})
            db.set_trace_callback(None)
            self.assertTrue(statements)
            self.assertTrue(all(sql.lstrip().upper().startswith('SELECT ') for sql in statements))
            self.assertEqual(db.total_changes, changes)
            self.assertEqual(tuple(db.iterdump()), before)
            self.assertEqual([row[0] for row in db.execute('SELECT status FROM remote_backup_jobs ORDER BY seq')],
                             ['failed', 'pending', 'claimed'])


if __name__ == '__main__':
    unittest.main()
