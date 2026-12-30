"""Synthetic controller-only tests. No Agent, HTTP, or external database."""
import json
import sqlite3
import unittest
from unittest.mock import patch

from audit import instance_meta as meta, store as s

UUID = '17de9c49-5d5d-4b35-a3c7-10c449ddb827'
OTHER_UUID = 'fe9daa23-85d1-48ca-9833-c6b025a642ea'
TARGET = 'default/example'
NOW = 1_800_000_000


def instance(name='example', uuid=UUID, **fields):
    row = dict(project='default', name=name, status='Stopped', **fields)
    if uuid is not None:
        row['uuid'] = uuid
    return row


class InstanceMetaTests(unittest.TestCase):
    def setUp(self):
        self.db = sqlite3.connect(':memory:')
        self.addCleanup(self.db.close)
        self.db.row_factory = sqlite3.Row
        self.db.executescript(s.SCHEMA + meta.SCHEMA)
        self.add_node(1, 'epoch-one')
        self.clock = self.enterContext(patch.object(s, 'now', return_value=NOW))
        self.payload = dict(node=1, target=TARGET, uuid=UUID, tags=['内部标签', 'needs review'],
                            note='Private fixture note <not markup>')

    def add_node(self, node, epoch, rows=None):
        self.db.execute('INSERT INTO nodes(id,host_epoch,snapshot,seen) VALUES(?,?,?,?)',
                        (node, epoch, json.dumps([instance()] if rows is None else rows), NOW))

    def snapshot(self, *rows, node=1, accepted=False):
        self.db.execute('UPDATE nodes SET snapshot=? WHERE id=?', (json.dumps(rows), node))
        if accepted:
            meta.reconcile(self.db, node, rows)

    def configure(self, **changes):
        return meta.configure(self.db, dict(self.payload, **changes))['meta']

    def projected(self):
        nodes = [dict(id=row['id'], instances=json.loads(row['snapshot']), online=row['seen'] == NOW)
                 for row in self.db.execute('SELECT id,snapshot,seen FROM nodes ORDER BY id')]
        meta.enrich(self.db, nodes)
        return {node['id']: [r['meta'] for r in node['instances']] for node in nodes}

    def count(self):
        return self.db.execute('SELECT count(*) FROM instance_meta').fetchone()[0]

    def assert_rejected(self, data):
        with self.assertRaises(ValueError) as err:
            meta.configure(self.db, data)
        self.assertNotIn(self.payload['note'], str(err.exception))

    def test_upsert_projection_and_clear_do_not_modify_snapshot_or_log_content(self):
        self.snapshot(instance(), instance('untagged', OTHER_UUID))
        self.add_node(2, 'epoch-two')  # Duplicate target and UUID on a different node are isolated.
        before = self.db.execute('SELECT snapshot FROM nodes WHERE id=1').fetchone()[0]
        original = self.configure()
        self.assertEqual(original, dict(tags=self.payload['tags'], note=self.payload['note'], updated=NOW))
        self.assertEqual(self.projected(), {1: [original, None], 2: [None]})

        self.clock.return_value += 1
        tags_only = self.configure(tags=['new label'], note='')
        self.assertEqual(tags_only, dict(tags=['new label'], note='', updated=NOW + 1))
        note_only = self.configure(tags=[])
        self.assertEqual(self.projected()[1], [note_only, None])
        self.assertEqual(note_only['tags'], [])
        self.assertEqual(self.count(), 1)

        self.assertIsNone(self.configure(tags=[], note=''))
        self.assertIsNone(self.configure(tags=[], note=''))  # Idempotent clear.
        self.assertEqual(self.projected(), {1: [None, None], 2: [None]})
        self.assertEqual(self.count(), 0)
        self.assertEqual(self.db.execute('SELECT snapshot FROM nodes WHERE id=1').fetchone()[0], before)
        logs = [row[0] for row in self.db.execute('SELECT action FROM logs ORDER BY id')]
        self.assertEqual(len(logs), 4)
        for private in [self.payload['note'], *self.payload['tags'], 'new label']:
            self.assertNotIn(private, '\n'.join(logs))
        for table in ('outbox', 'commands', 'samples', 'events', 'reports'):
            self.assertEqual(self.db.execute(f'SELECT count(*) FROM {table}').fetchone()[0], 0)

    def test_strict_shape_types_and_printable_bounds(self):
        saved = self.configure(tags=['字' * meta.MAX_TAG_LENGTH] * meta.MAX_TAGS,
                               note='字' * meta.MAX_NOTE_LENGTH)
        invalid = [None, [], {k: v for k, v in self.payload.items() if k != 'note'}]
        for changes in (
            dict(extra=False), dict(config={'limits.cpu': '4'}),
            dict(node=True), dict(node='1'), dict(node=1.0), dict(node=0), dict(node=2**60),
            dict(target='default//example'), dict(target='default/'), dict(target='default/ example'),
            dict(target='p/' + 'x' * 129), dict(target=['default', 'example']),
            dict(uuid=None), dict(uuid=UUID.replace('-', '')), dict(uuid='00000000-0000-0000-0000-000000000000'),
            dict(tags='label'), dict(tags={'label': True}), dict(tags=[1]), dict(tags=['']), dict(tags=[' a ']),
            dict(tags=['a'] * (meta.MAX_TAGS + 1)), dict(tags=['x' * (meta.MAX_TAG_LENGTH + 1)]),
            dict(tags=['a\tb']), dict(note=None), dict(note=['text']), dict(note='x' * (meta.MAX_NOTE_LENGTH + 1)),
            dict(note='a\nb'), dict(note='a\x00b'), dict(note='a\u202eb'), dict(note='\ud800'),
        ):
            invalid.append(dict(self.payload, **changes))
        for n, data in enumerate(invalid):
            with self.subTest(case=n):
                self.assert_rejected(data)
        self.assertEqual(self.projected(), {1: [saved]})
        self.assertEqual(self.count(), 1)

    def test_orphan_history_and_ambiguous_or_legacy_inventory_not_authoritative(self):
        self.db.execute('INSERT INTO samples(ts,node,target,metrics) VALUES(?,?,?,?)',
                        (NOW, 1, TARGET, json.dumps({'uuid': UUID})))
        self.db.execute('INSERT INTO events(node,target,kind) VALUES(?,?,?)', (1, TARGET, 'cpu'))
        for rows in ([], [instance(uuid=None)], [instance(uuid=OTHER_UUID)],
                     [instance('renamed')], [instance(), instance('duplicate')],
                     [instance(), instance(uuid=OTHER_UUID)]):
            with self.subTest(rows=rows):
                self.snapshot(*rows)
                self.assert_rejected(self.payload)
                self.assert_rejected(dict(self.payload, tags=[], note=''))
                self.assertEqual(self.projected(), {1: [None] * len(rows)})
        self.snapshot(instance())
        self.db.execute('UPDATE nodes SET host_epoch=NULL WHERE id=1')
        self.assert_rejected(self.payload)
        self.assert_rejected(dict(self.payload, node=99))
        self.assertEqual(self.count(), 0)

    def test_projection_hides_ambiguous_or_mismatched_identity_before_cleanup(self):
        self.configure()
        for rows in ([instance('renamed')], [instance(uuid=OTHER_UUID)], [instance(uuid=None)],
                     [instance(), instance('duplicate', UUID.upper())], [instance(), instance(uuid=None)]):
            with self.subTest(rows=rows):
                self.snapshot(*rows)
                self.assertEqual(self.projected(), {1: [None] * len(rows)})
                self.assertEqual(self.count(), 1)

    def test_accepted_inventory_prunes_replaced_removed_renamed_and_ambiguous_keys(self):
        unchanged = instance('unchanged', OTHER_UUID)
        self.snapshot(instance(), unchanged, accepted=True)
        keep = self.configure(target='default/unchanged', uuid=OTHER_UUID, note='unrelated')
        for replacement in ([], [instance(uuid='dd2bd8ab-f7f9-40af-94cb-7790bd544226')],
                            [instance('renamed')], [instance(uuid=None)],
                            [instance(), instance('duplicate')]):
            with self.subTest(replacement=replacement):
                self.configure()
                self.snapshot(*replacement, unchanged, accepted=True)
                self.assertEqual(self.projected(), {1: [None] * len(replacement) + [keep]})
                self.assertEqual(self.count(), 1)
                # The old key returning in a later full inventory must not revive the row.
                self.snapshot(instance(), unchanged, accepted=True)
                self.assertEqual(self.projected(), {1: [None, keep]})

    def test_same_identity_survives_restart_and_time_offline(self):
        saved = self.configure()
        self.snapshot(dict(instance(), status='Running', incarnation='run-one'), accepted=True)
        self.snapshot(dict(instance(), status='Running', incarnation='run-two'), accepted=True)
        self.clock.return_value += 365 * 86400
        self.db.execute('UPDATE nodes SET seen=? WHERE id=1', (NOW - 86400,))
        meta.maintain(self.db)
        self.assertEqual(self.projected(), {1: [saved]})
        edited = self.configure(note='edited while offline')
        self.assertEqual(self.projected(), {1: [edited]})

    def test_old_epoch_and_revoked_id_cannot_inherit_even_before_maintenance(self):
        self.configure()
        self.db.execute("UPDATE nodes SET host_epoch=NULL,snapshot='[]' WHERE id=1")
        self.assert_rejected(self.payload)
        self.db.execute('UPDATE nodes SET host_epoch=? WHERE id=1', ('epoch-rebound',))
        self.snapshot(instance())
        self.assertEqual(self.projected(), {1: [None]})
        self.assertEqual(self.count(), 1)
        rebound = self.configure(tags=['rebound'], note='')
        meta.maintain(self.db)
        self.assertEqual(self.count(), 1)
        self.assertEqual(self.projected(), {1: [rebound]})

        self.db.execute('DELETE FROM nodes WHERE id=1')
        self.assertEqual(self.projected(), {})
        self.add_node(1, 'epoch-id-reused')
        self.assertEqual(self.projected(), {1: [None]})
        meta.maintain(self.db)
        self.assertEqual(self.count(), 0)
        self.configure()
        self.db.execute('DELETE FROM nodes WHERE id=1')
        meta.maintain(self.db)
        self.assertEqual(self.count(), 0)


if __name__ == '__main__':
    unittest.main()
