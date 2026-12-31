"""Batch schedule tests using only synthetic snapshots and temporary SQLite."""
import json
from pathlib import Path
import sqlite3
import tempfile
import unittest
from unittest.mock import patch
from uuid import uuid4

from audit import administrators, backup_batch, backup_schedules, store as s


class BackupBatch(unittest.TestCase):
    def setUp(self):
        self.enterContext(patch.object(s, 'now', return_value=1767571200))  # Monday 00:00 UTC
        path = Path(self.enterContext(tempfile.TemporaryDirectory())) / 'audit.db'
        s.init(path)
        self.db = self.enterContext(s.connect(path, True))
        administrators._insert(self.db, 'owner', administrators.DUMMY_HASH, False, ['backup'])
        administrators._insert(self.db, 'viewer', administrators.DUMMY_HASH, False, ['nodes'])
        s.enroll(self.db, s.issue(self.db, 'host'))
        self.instances = [dict(project='p', name=f'ct{i}', status='Stopped', ban=False, uuid=str(uuid4()))
                          for i in range(20)]
        self.targets = [dict(target='p/' + r['name'], uuid=r['uuid'], allow_stop=False) for r in self.instances]
        self.report()
        self.data = dict(node=1, node_revision=self.revision(), targets=self.targets[:2], cadence='daily',
                         weekday=None, hour=1, minute=55, window_minutes=10, spacing_minutes=10,
                         enabled=True, confirm='创建 2 个计划')

    def revision(self):
        return self.db.execute('SELECT management_revision FROM nodes WHERE id=1').fetchone()[0]

    def report(self):
        self.db.execute('UPDATE nodes SET snapshot=?,seen=?,sampled=? WHERE id=1',
                        (json.dumps([s.clean(r) for r in self.instances]), s.now(), s.now()))

    def create(self, *, actor='owner', **changes):
        return backup_batch.configure(self.db, self.data | changes, actor=actor)

    def counts(self):
        return tuple(self.db.execute('SELECT COUNT(*) FROM ' + table).fetchone()[0]
                     for table in ('backup_schedules', 'operations', 'logs', 'backup_schedule_slots', 'remote_backup_jobs'))

    def test_order_public_models_audit_no_dispatch_or_commit(self):
        before = self.counts()
        self.db.execute('SAVEPOINT caller')
        result = self.create(targets=self.targets[1::-1])
        self.assertEqual(set(result), {'ok', 'plans'})
        self.assertIs(result['ok'], True)
        plans = result['plans']
        self.assertEqual([(p['target'], p['next_utc']) for p in plans],
                         [('p/ct1', '2026-01-05T01:55:00Z'), ('p/ct0', '2026-01-05T02:05:00Z')])
        self.assertCountEqual(plans, backup_schedules.listing(self.db, {})['rows'])
        rows = self.db.execute('SELECT actor,action,node,node_name,target,outcome,job FROM operations ORDER BY id')
        self.assertEqual([tuple(row) for row in rows],
                         [('owner', 'backup/schedule', 1, 'host', p['target'], 'applied', None) for p in plans])
        self.assertEqual(self.counts(), (2, 2, before[2] + 2, 0, 0))
        self.db.execute('ROLLBACK TO SAVEPOINT caller')
        self.assertEqual(self.counts(), before)

    def test_strict_payload_and_confirmation(self):
        first, second = self.data['targets']
        for extra in ({'node': 2}, {'owner': 'viewer'}, {'action': 'update'}, {'enabled': True}, {'allow_stop': 1}):
            with self.subTest(extra=extra), self.assertRaises(ValueError):
                self.create(targets=[first, second | extra])
        for key in self.data:
            with self.subTest(missing=key), self.assertRaises(ValueError):
                backup_batch.configure(self.db, {k: v for k, v in self.data.items() if k != key}, actor='owner')
        for changes in (dict(owner='viewer'), dict(action='delete'), dict(node=True), dict(enabled=1),
                        dict(targets=[], confirm='创建 0 个计划'), dict(targets=self.targets + [first], confirm='创建 21 个计划'),
                        dict(confirm='创建 1 个计划'), dict(confirm='创建 2 个计划 '), dict(confirm='创建 02 个计划')):
            with self.subTest(changes=changes), self.assertRaises(ValueError):
                self.create(**changes)
        self.assertEqual(len(self.create(targets=self.targets, confirm='创建 20 个计划')['plans']), 20)

    def test_permission_checked_before_disclosing_existing_plans(self):
        self.create()
        before = self.counts()
        self.db.execute("UPDATE administrators SET permissions='[]' WHERE username='owner'")
        for actor in ('viewer', 'missing', 'owner'):
            with self.subTest(actor=actor), self.assertRaises(administrators.Forbidden):
                self.create(actor=actor)
        self.assertEqual(self.counts(), before)

    def test_duplicates_and_existing_disabled_plan(self):
        first, second = self.data['targets']
        for change in (dict(target=first['target']), dict(uuid=first['uuid'].upper())):
            with self.subTest(change=change), self.assertRaisesRegex(ValueError, '重复'):
                self.create(targets=[first, second | change])
        self.create(targets=[second], confirm='创建 1 个计划', spacing_minutes=1440, enabled=False)
        before = self.counts()
        with self.assertRaisesRegex(ValueError, '已有'):
            self.create(hour=7, cadence='weekly', weekday=6)
        self.assertEqual(self.counts(), before)

    def test_rebinding_rejects_stale_revision_but_not_retired_plans(self):
        self.create()
        code = s.rebind(self.db, dict(id=1, confirm='host'))
        with self.assertRaisesRegex(ValueError, '重新绑定'):
            self.create(node_revision=self.revision(), targets=self.targets[2:4])
        s.enroll(self.db, code)
        self.report()
        with self.assertRaisesRegex(ValueError, '变更'):
            self.create()
        self.assertEqual(len(self.create(node_revision=self.revision())['plans']), 2)
        self.assertEqual(self.counts()[0], 4)

    def test_global_limit_includes_other_nodes_and_disabled_plans(self):
        s.enroll(self.db, s.issue(self.db, 'other'))
        self.db.execute('UPDATE nodes SET snapshot=(SELECT snapshot FROM nodes WHERE id=1),seen=?,sampled=? WHERE id=2',
                        (s.now(), s.now()))
        revision = self.db.execute('SELECT management_revision FROM nodes WHERE id=2').fetchone()[0]
        self.create(node=2, node_revision=revision, enabled=False)
        before = self.counts()
        with patch.object(backup_schedules, 'MAX_PLANS', 3):
            with self.assertRaisesRegex(ValueError, '最多'):
                self.create()
            self.assertEqual(self.counts(), before)
            self.create(targets=self.targets[:1], confirm='创建 1 个计划')

    def test_time_validation_and_midnight_boundaries(self):
        for spacing in (True, 0, -1, 10.0, '10', 1441):
            with self.subTest(spacing=spacing), self.assertRaises(ValueError):
                self.create(targets=self.targets[:1], confirm='创建 1 个计划', window_minutes=1, spacing_minutes=spacing)
        for changes in (dict(hour=True), dict(minute=60), dict(window_minutes=0), dict(spacing_minutes=9),
                        dict(weekday=0), dict(cadence='weekly', weekday=7), dict(cadence='monthly')):
            with self.subTest(changes=changes), self.assertRaises(ValueError):
                self.create(**changes)
        with self.assertRaisesRegex(ValueError, 'UTC'):
            self.create(cadence='weekly', weekday=6, hour=23, minute=50)
        with self.assertRaisesRegex(ValueError, '重叠'):
            self.create(hour=0, minute=5, spacing_minutes=1431)
        daily = self.create(hour=0, minute=5, spacing_minutes=1430)['plans']
        self.assertEqual([(p['hour'], p['minute']) for p in daily], [(0, 5), (23, 55)])
        weekly = self.create(targets=self.targets[2:4], cadence='weekly', weekday=6,
                             hour=0, minute=0, spacing_minutes=1439)['plans']
        self.assertEqual(weekly[-1]['next_utc'], '2026-01-11T23:59:00Z')

    def test_stale_snapshot_and_ineligible_instance(self):
        before = self.counts()
        self.db.execute('UPDATE nodes SET sampled=sampled-600')
        with self.assertRaisesRegex(ValueError, '近期上报'):
            self.create()
        self.instances[1]['ban'] = True
        self.report()
        with self.assertRaisesRegex(ValueError, '不可备份'):
            self.create(targets=[t | dict(allow_stop=True) for t in self.data['targets']])
        self.assertEqual(self.counts(), before)

    def test_identity_and_individual_stop_consent_roll_back_even_when_caught(self):
        self.instances[1]['status'] = 'Running'
        self.report()
        first, second = self.data['targets']
        before = self.counts()
        for change in (dict(uuid=str(uuid4()), allow_stop=True), dict(allow_stop=False)):
            with self.subTest(change=change), self.assertRaisesRegex(ValueError, '不可备份'):
                self.create(enabled=False, targets=[first | dict(allow_stop=True), second | change])
            self.assertEqual(self.counts(), before)
        plans = self.create(targets=[first, second | dict(allow_stop=True)])['plans']
        self.assertEqual([p['allow_stop'] for p in plans], [False, True])

    def test_audit_failure_rolls_back_only_batch(self):
        s.log(self.db, '外层事务')
        before = self.counts()
        self.db.execute("CREATE TEMP TRIGGER reject_log BEFORE INSERT ON operations WHEN NEW.target='p/ct1' "
                        "BEGIN SELECT RAISE(ABORT, 'audit failed'); END")
        with self.assertRaises(sqlite3.IntegrityError):
            self.create()
        self.assertEqual(self.counts(), before)
        self.assertEqual(self.db.execute('SELECT action FROM logs ORDER BY id DESC LIMIT 1').fetchone()[0], '外层事务')
