"""Synthetic SQLite schedule tests. Never contact hosts, WebDAV or real tenants."""
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from pathlib import Path
import json
import tempfile
import unittest
from unittest.mock import patch
from uuid import uuid4

from audit import administrators as admins, backup_schedules as plans, database, notify, operations
from audit import remote_backup as backup, store as s


def utc(year=2026, month=1, day=5, hour=0, minute=0, second=0):
    return int(datetime(year, month, day, hour, minute, second, tzinfo=timezone.utc).timestamp())


class BackupSchedules(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.path = Path(folder.name) / 'audit.db'
        self.ts = utc()  # Monday; schedule by UTC, not the machine's timezone.
        clock = patch('audit.store.now', side_effect=lambda: self.ts)
        clock.start()
        self.addCleanup(clock.stop)
        s.init(self.path)
        # Integration is deliberately external to this change's two-file scope.
        database.initialize(self.path, plans.SCHEMA)
        with s.connect(self.path, True) as db:
            self.token = s.enroll(db, s.issue(db, 'node'))
            admins._insert(db, 'owner', admins.DUMMY_HASH, False, ['backup'])
            admins._insert(db, 'root', admins.DUMMY_HASH, True, [])
            admins._insert(db, 'viewer', admins.DUMMY_HASH, False, ['nodes'])
            self.owner_id = admins.account(db, 'owner')['id']
        self.instance = dict(project='p', name='ct', status='Stopped', uuid=str(uuid4()), ban=False)
        self.data = dict(action='create', node=1, target='p/ct', uuid=self.instance['uuid'], confirm='p/ct',
                         cadence='daily', weekday=None, hour=1, minute=0, window_minutes=30, allow_stop=False)
        self.report()

    def write(self, call, *args, **kwargs):
        with s.connect(self.path, True) as db:
            return call(db, *args, **kwargs)

    def sql(self, query, args=()):
        with s.connect(self.path, True) as db:
            return [dict(r) for r in db.execute(query, args).fetchall()]

    def report(self, *instances):
        # Synthetic current snapshots, not report replay: several cases replace
        # observations in the same second or deliberately move the clock back.
        rows = [s.clean(r) for r in (instances or (self.instance,))]
        self.sql('UPDATE nodes SET snapshot=?,seen=?,sampled=?,version=?,arch=? WHERE id=1',
                 (json.dumps(rows), self.ts, self.ts, 'test', 'test'))

    def ready(self):
        return self.write(backup.claim, self.token, {'ready': True})['job']

    def advance(self, ts, *, fresh=True, worker=True):
        self.ts = ts
        if fresh:
            self.report()
        if worker:
            self.sql('INSERT INTO remote_backup_workers(node,seen) VALUES(?,?) '
                     'ON CONFLICT(node) DO UPDATE SET seen=excluded.seen', (1, self.ts))

    def create(self, **changes):
        return self.write(plans.configure, self.data | changes, actor='owner')['plan']

    def edit(self, plan, *, actor='owner', **changes):
        payload = self.data | dict(action='update', id=plan['id']) | changes
        return self.write(plans.configure, payload, actor=actor)['plan']

    def delete(self, plan, **changes):
        return self.write(plans.configure, dict(action='delete', node=1, id=plan['id'], confirm='p/ct') | changes,
                          actor='owner')

    def tick(self):
        return self.write(plans.tick, self.ts)

    def listing(self, data=None):
        with s.connect(self.path) as db:
            return plans.listing(db, {} if data is None else data)

    def latest(self):
        return self.listing()['rows'][0]['latest']

    def queued(self):
        plan = self.create(enabled=True)
        self.advance(plan['next_at'])
        self.assertEqual(self.tick()['queued'], 1)
        return plan

    def revoke(self):
        return self.write(admins.change, ('update', 'owner', False, [], None))

    def test_default_disabled_and_explicit_enable_schedules_only_future(self):
        plan = self.create()
        self.assertFalse(plan['enabled'])
        self.assertIsNone(plan['next_at'])
        self.assertIsNone(plan['next_utc'])
        self.assertEqual(plan['disabled_reason'], 'disabled')
        self.assertEqual(self.tick()['queued'], 0)
        self.advance(utc(hour=1, minute=10), worker=False)
        enabled = self.edit(plan, enabled=True)
        self.assertEqual(enabled['next_at'], utc(day=6, hour=1))
        self.assertEqual(enabled['next_utc'], '2026-01-06T01:00:00Z')
        self.assertEqual(self.tick()['queued'], 0)
        self.assertEqual(self.sql('SELECT * FROM remote_backup_jobs'), [])

    def test_scheduled_job_provenance_survives_plan_deletion(self):
        plan = self.queued()
        job = self.latest()['job']['id']
        with s.connect(self.path) as db:
            before = operations.listing(db, self.ts)['operations']
        row, = [r for r in before if r['action'] == 'backup/scheduled']
        self.assertEqual((row['actor'], row['node'], row['target'], row['job']),
                         ('owner', 1, 'p/ct', job))
        self.assertEqual(row['schedule'], dict(plan=plan['id'], uuid=self.instance['uuid'], slot=self.ts))
        self.delete(plan)
        with s.connect(self.path) as db:
            after = operations.listing(db, self.ts)['operations']
        retained, = [r for r in after if r['action'] == 'backup/scheduled']
        self.assertEqual(retained['schedule'], row['schedule'])
        self.assertEqual(retained['job'], job)
        self.assertEqual(retained['status'], 'failed')
        self.assertEqual(self.sql('SELECT * FROM backup_schedules'), [])
        self.assertEqual(self.sql('SELECT * FROM backup_schedule_slots'), [])

    def test_daily_weekly_and_calendar_edges_are_strictly_future_utc(self):
        cases = [
            ('daily', None, 0, 0, utc(), utc(day=6)),
            ('weekly', 0, 1, 0, utc(), utc(hour=1)),
            ('weekly', 0, 0, 0, utc(), utc(day=12)),
            ('weekly', 6, 23, 59, utc(), utc(day=11, hour=23, minute=59)),
            ('daily', None, 0, 0, utc(2028, 2, 28, 23, 59, 59), utc(2028, 2, 29)),
            ('daily', None, 0, 0, utc(2028, 2, 29), utc(2028, 3, 1)),
            ('weekly', 0, 0, 0, utc(2026, 12, 31, 23, 59), utc(2027, 1, 4)),
        ]
        for cadence, weekday, hour, minute, after, expected in cases:
            with self.subTest(cadence=cadence, weekday=weekday, after=after):
                self.assertEqual(plans._next(cadence, weekday, hour, minute, after), expected)
        self.assertGreater(plans._next('weekly', 0, 0, 0, plans.MAX_TS), plans.MAX_TS)

    def test_config_uses_actual_administrators_and_cannot_spoof_owner(self):
        for name in ('viewer', 'missing'):
            with self.subTest(name=name), self.assertRaises(admins.Forbidden):
                self.write(plans.configure, self.data, actor=name)
        with self.assertRaises(TypeError):
            self.write(plans.configure, self.data)
        for fields in ({'owner': self.owner_id}, {'actor': 'root'}, {'actor_id': self.owner_id}):
            with self.subTest(fields=fields), self.assertRaises(ValueError):
                self.create(**fields)
        plan = self.write(plans.configure, self.data, actor='root')['plan']
        self.assertEqual(plan['owner'], 'root')
        row, = self.sql('SELECT * FROM backup_schedules')
        self.assertEqual(row['owner'], self.sql("SELECT id FROM administrators WHERE username='root'")[0]['id'])
        self.assertNotIn(row['node_hash'], json.dumps(self.listing()))
        self.assertNotIn(row['owner'], json.dumps(self.listing()))

    def test_strict_config_boundaries(self):
        invalid = [dict(enabled=1), dict(allow_stop=1), dict(hour=True), dict(hour=24), dict(hour=-1),
                   dict(minute=60), dict(minute=0.0), dict(window_minutes=0), dict(window_minutes=61),
                   dict(window_minutes=True), dict(weekday=0), dict(cadence='weekly', weekday=None),
                   dict(cadence='weekly', weekday=7), dict(cadence='weekly', weekday=True), dict(cadence='hourly'),
                   dict(confirm='ct'), dict(target='../ct', confirm='../ct'), dict(uuid=str(uuid4())),
                   dict(node=True), dict(node=999), dict(action=[]), dict(webdav='https://example.invalid'),
                   dict(stop=True), dict(id=str(uuid4()))]
        for change in invalid:
            with self.subTest(change=change), self.assertRaises(ValueError):
                self.create(**change)
        for data in (None, [], {}, {'action': 'create'}):
            with self.subTest(data=data), self.assertRaises(ValueError):
                self.write(plans.configure, data, actor='owner')
        self.assertEqual(self.listing()['rows'], [])
        self.assertEqual(self.create(window_minutes=1)['window_minutes'], 1)
        self.assertEqual(self.create(window_minutes=60)['window_minutes'], 60)

    def test_config_running_requires_explicit_stop_and_rejects_ban_capability(self):
        self.report(self.instance | {'status': 'Running'})
        with self.assertRaisesRegex(ValueError, '停机'):
            self.create(enabled=True)
        self.assertTrue(self.create(enabled=True, allow_stop=True)['allow_stop'])
        for changes in ({'ban': True}, {'ban_capable': True}):
            self.report(self.instance | changes)
            with self.subTest(changes=changes), self.assertRaises(ValueError):
                self.create(allow_stop=True)

    def test_config_rejects_stale_node_pairing_or_ambiguous_identity(self):
        self.ts += 1000
        with self.assertRaises(ValueError):
            self.create()
        self.report()
        self.write(s.pairing_code, 'node')
        with self.assertRaises(ValueError):
            self.create()
        self.sql('DELETE FROM pairing')
        for instances in ([self.instance, self.instance | {'name': 'ct2'}],
                          [self.instance, self.instance | {'uuid': str(uuid4())}]):
            self.sql('UPDATE nodes SET snapshot=? WHERE id=1', (json.dumps(instances),))
            with self.subTest(instances=instances), self.assertRaises(ValueError):
                self.create()

    def test_limit_100_and_delete_releases_capacity(self):
        first = self.create()
        for _ in range(plans.MAX_PLANS - 1):
            self.create()
        with self.assertRaisesRegex(ValueError, '100'):
            self.create()
        self.edit(first, enabled=True)
        self.assertEqual(len(self.listing()['rows']), 100)
        self.delete(first)
        self.create()
        self.assertEqual(len(self.listing()['rows']), 100)

    def test_write_scope_and_exact_delete_confirmation(self):
        plan = self.create()
        for fields in ({'node': 2}, {'node': True}, {'confirm': 'ct'}, {'allow_stop': False}):
            with self.subTest(fields=fields), self.assertRaises(ValueError):
                self.delete(plan, **fields)
        with self.assertRaises(ValueError):
            self.edit(plan, node=2)
        with self.assertRaises(ValueError):
            self.edit(plan, id=str(uuid4()))
        with self.assertRaises(ValueError):
            self.write(plans.configure, {'action': 'update', 'node': 1, 'id': plan['id'], 'enabled': True}, actor='owner')
        self.assertEqual(len(self.listing()['rows']), 1)
        self.assertEqual(self.delete(plan), {'ok': True, 'id': plan['id']})

    def test_dispatch_reuses_enqueue_claim_and_final_result(self):
        plan = self.create(enabled=True)
        self.advance(plan['next_at'])
        with patch.object(backup, 'enqueue', wraps=backup.enqueue) as enqueue:
            self.assertEqual(self.tick()['queued'], 1)
            enqueue.assert_called_once()
        slot = self.latest()
        self.assertEqual((slot['slot'], slot['observed'], slot['outcome'], slot['reason']),
                         (self.ts, self.ts, 'queued', None))
        self.assertEqual(slot['job']['status'], 'pending')
        self.assertEqual(self.tick()['queued'], 0)
        claimed = self.ready()
        self.assertEqual(claimed['id'], slot['job']['id'])
        self.assertFalse(claimed['allow_stop'])
        self.assertIsNone(self.ready())
        artifact = dict(object_name='ia-backup-' + 'a' * 64 + '.tar.gz', size_bytes=100, sha256='b' * 64)
        self.write(backup.result, self.token, dict(id=claimed['id'], status='succeeded', error=None, artifact=artifact))
        self.assertEqual(self.latest()['job']['status'], 'succeeded')
        self.assertEqual(self.latest()['job']['artifact'], artifact)
        self.assertEqual(self.listing()['rows'][0]['next_at'], utc(day=6, hour=1))

    def test_concurrent_ticks_and_duplicate_slot_never_enqueue_twice(self):
        plan = self.create(enabled=True)
        self.advance(plan['next_at'])
        with ThreadPoolExecutor(max_workers=4) as pool:
            outcomes = list(pool.map(lambda _: self.tick(), range(4)))
        self.assertEqual(sum(r['queued'] for r in outcomes), 1)
        self.assertEqual(len(self.sql('SELECT * FROM remote_backup_jobs')), 1)
        # Even a stale/replayed next_at pointer cannot bypass the unique slot.
        self.sql('UPDATE backup_schedules SET next_at=?', (self.ts,))
        self.assertEqual(self.tick()['queued'], 0)
        self.assertEqual(len(self.sql('SELECT * FROM backup_schedule_slots')), 1)

    def test_window_half_open_and_pending_claim_deadline(self):
        plan = self.create(enabled=True, window_minutes=1)
        self.advance(plan['next_at'] - 1)
        self.assertEqual(self.tick()['queued'], 0)
        self.advance(plan['next_at'] + 59)
        self.assertEqual(self.tick()['queued'], 1)
        job, = self.sql('SELECT * FROM remote_backup_jobs')
        self.assertEqual(job['expires'], plan['next_at'] + 60)
        self.advance(plan['next_at'] + 60)
        self.assertEqual(self.write(plans.reconcile, self.ts)['cancelled'], 1)
        self.assertIsNone(self.ready())
        self.assertEqual(self.latest()['reason'], 'window_closed')

    def test_long_window_uses_slot_end_not_manual_ttl_or_time_of_enqueue(self):
        plan = self.create(enabled=True, window_minutes=60)
        slot = plan['next_at']
        self.advance(slot + 120)
        self.assertEqual(self.tick()['queued'], 1)
        job, = self.sql('SELECT id,created,expires FROM remote_backup_jobs')
        self.assertEqual((job['created'], job['expires']), (slot + 120, slot + 3600))
        self.advance(slot + 3599)
        self.write(backup.maintain, self.ts)
        self.assertEqual(self.tick()['queued'], 0)
        self.assertEqual(self.ready()['id'], job['id'])
        self.advance(slot + 3600)
        self.write(backup.maintain, self.ts)
        self.assertIsNone(self.ready())
        self.assertEqual(self.latest()['job']['status'], 'claimed')

    def test_long_window_cannot_claim_at_end_even_without_maintenance_tick(self):
        plan = self.queued()
        self.advance(plan['next_at'] + plan['window_minutes'] * 60)
        self.assertIsNone(self.ready())
        self.assertEqual(self.latest()['reason'], 'window_closed')
        self.assertEqual(self.tick()['queued'], 0)

    def test_manual_request_keeps_five_minute_limit_even_with_a_long_plan(self):
        self.create(enabled=True, window_minutes=60)
        self.assertIsNone(self.ready())
        self.write(backup.enqueue, dict(id=1, target='p/ct', uuid=self.instance['uuid'],
                                         confirm='p/ct', allow_stop=False))
        job, = self.sql('SELECT created,expires FROM remote_backup_jobs')
        self.assertEqual(job['expires'] - job['created'], 300)
        self.advance(self.ts + 300)
        self.assertIsNone(self.ready())
        self.assertEqual(self.sql('SELECT status FROM remote_backup_jobs')[0]['status'], 'expired')

    def test_claim_resamples_wall_clock_after_preflight(self):
        plan = self.create(enabled=True, window_minutes=1)
        slot = plan['next_at']
        self.advance(slot)
        self.assertEqual(self.tick()['queued'], 1)
        self.advance(slot + 58)
        snapshot = backup._snapshot

        def at_last_second(*args):
            self.ts += 1
            return snapshot(*args)

        with patch.object(backup, '_snapshot', side_effect=at_last_second):
            self.assertIsNotNone(self.ready())
        self.assertEqual(self.sql('SELECT claimed FROM remote_backup_jobs'), [{'claimed': slot + 59}])

    def test_claim_cannot_cross_scheduled_window_while_preflighting(self):
        self.write(s.put, notify.BACKUP_ENABLED, 1)
        plan = self.create(enabled=True, window_minutes=1)
        slot = plan['next_at']
        self.advance(slot + 59)
        self.assertEqual(self.tick()['queued'], 1)
        snapshot = backup._snapshot

        def at_deadline(*args):
            self.ts = slot + 60
            return snapshot(*args)

        with patch.object(backup, '_snapshot', side_effect=at_deadline):
            self.assertIsNone(self.ready())
        self.assertEqual(self.latest()['reason'], 'window_closed')
        self.assertEqual(self.sql('SELECT status,claimed,finished,error FROM remote_backup_jobs'),
                         [dict(status='expired', claimed=None, finished=slot + 60, error='not_claimed')])
        self.write(backup.maintain, self.ts)
        self.assertEqual(self.sql('SELECT kind FROM outbox'), [{'kind': 'tg_backup:expired'}])

    def test_claim_rejects_in_window_rollback_during_preflight(self):
        self.queued()
        slot = self.ts
        self.advance(slot + 5)
        snapshot = backup._snapshot

        def rollback(*args):
            self.ts -= 1  # Still within the original window, but behind the preflight clock.
            return snapshot(*args)

        with patch.object(backup, '_snapshot', side_effect=rollback):
            self.assertIsNone(self.ready())
        self.assertEqual(self.latest()['reason'], 'clock_rollback')
        self.advance(slot + 6)
        self.assertIsNone(self.ready())
        self.assertEqual(self.latest()['reason'], 'clock_rollback')

    def test_window_expiry_matches_in_both_maintenance_orders_and_notifies_once(self):
        plan = self.create(enabled=True, window_minutes=1)
        self.write(s.put, notify.BACKUP_ENABLED, 1)
        for i, maintenance_first in enumerate((True, False), 1):
            with self.subTest(maintenance_first=maintenance_first):
                slot = plan['next_at'] + (i - 1) * 86400
                self.advance(slot)
                self.assertEqual(self.tick()['queued'], 1)
                job_id = self.latest()['job']['id']
                self.advance(slot + 76)
                projected = self.latest()
                self.assertEqual((projected['outcome'], projected['reason']), ('cancelled', 'window_closed'))
                self.assertEqual(self.sql('SELECT status FROM remote_backup_jobs WHERE id=?', (job_id,)),
                                 [{'status': 'pending'}])  # Read-only projection.
                first, second = (backup.maintain, plans.tick) if maintenance_first else (plans.tick, backup.maintain)
                self.write(first, self.ts)
                self.write(second, self.ts)
                self.assertIsNone(self.ready())
                self.write(first, self.ts)
                self.assertEqual(self.latest(), projected)
                self.assertEqual(self.sql('SELECT status,finished,error FROM remote_backup_jobs WHERE id=?', (job_id,)),
                                 [dict(status='expired', finished=slot + 60, error='not_claimed')])
                self.assertEqual(self.sql('SELECT outcome,reason FROM backup_schedule_slots WHERE job=?', (job_id,)),
                                 [dict(outcome='cancelled', reason='window_closed')])
                notices = self.sql('SELECT ts,kind FROM outbox ORDER BY id')
                self.assertEqual(len(notices), i)
                self.assertEqual(notices[-1], dict(ts=slot + 60, kind='tg_backup:expired'))

    def test_expiry_passes_preserve_a_prior_slot_cancellation_reason(self):
        plan = self.queued()
        self.write(s.put, notify.BACKUP_ENABLED, 1)
        self.revoke()
        self.advance(plan['next_at'] + plan['window_minutes'] * 60)
        self.write(backup.maintain, self.ts)
        self.tick()
        self.assertEqual(self.latest()['reason'], 'owner_revoked')
        self.assertEqual(self.latest()['job']['status'], 'failed')
        self.assertEqual(self.sql('SELECT * FROM outbox'), [])

    def test_clock_crossing_window_during_enqueue_rolls_back_job_and_log(self):
        plan = self.create(enabled=True, window_minutes=1)
        self.advance(plan['next_at'])
        original = backup.enqueue
        before = self.sql('SELECT * FROM logs')

        def late(db, data):
            self.ts += 60
            return original(db, data)

        with patch.object(backup, 'enqueue', side_effect=late):
            self.assertEqual(self.tick()['skipped'], 1)
        self.assertEqual(self.sql('SELECT * FROM remote_backup_jobs'), [])
        self.assertEqual(self.sql('SELECT * FROM logs'), before)
        self.assertEqual(self.latest()['reason'], 'preflight_rejected')

    def test_missed_window_downtime_skips_without_catchup(self):
        plan = self.create(enabled=True, window_minutes=1)
        self.advance(plan['next_at'] + 60)
        self.assertEqual(self.tick()['skipped'], 1)
        self.assertEqual(self.latest()['reason'], 'window_missed')
        self.assertEqual(self.tick()['skipped'], 0)
        # Conservative after a multi-day outage: do not make up even one old
        # attempt; advance directly to the next nominal slot after this tick.
        self.advance(utc(day=10, hour=1, minute=1))
        self.assertEqual(self.tick()['skipped'], 1)
        self.assertEqual(self.listing()['rows'][0]['next_at'], utc(day=11, hour=1))
        self.assertEqual(self.sql('SELECT * FROM remote_backup_jobs'), [])

    def test_offline_and_unready_are_consumed_once_not_retried(self):
        for reason in ('node_offline', 'worker_unready'):
            with self.subTest(reason=reason):
                plan = self.create(enabled=True)
                self.advance(plan['next_at'], fresh=reason != 'node_offline', worker=False)
                self.assertEqual(self.tick()['skipped'], 1)
                self.assertEqual(self.latest()['reason'], reason)
                self.advance(self.ts + 1)
                self.assertEqual(self.tick()['queued'], 0)
                self.delete(plan)

    def test_stale_future_or_explicitly_unready_worker_cannot_dispatch(self):
        for seen_delta in (-backup.READY_SECONDS, 1, None):
            with self.subTest(seen_delta=seen_delta):
                plan = self.create(enabled=True)
                self.advance(plan['next_at'])
                if seen_delta is None:
                    self.write(backup.claim, self.token, {'ready': False})
                else:
                    self.sql('UPDATE remote_backup_workers SET seen=?', (self.ts + seen_delta,))
                self.assertEqual(self.tick()['skipped'], 1)
                self.assertEqual(self.latest()['reason'], 'worker_unready')
                self.delete(plan)

    def test_running_or_banned_at_execution_skips_without_stop_authority(self):
        for changes in ({'status': 'Running'}, {'ban': True}, {'ban_capable': True}):
            with self.subTest(changes=changes):
                plan = self.create(enabled=True)
                self.advance(plan['next_at'])
                self.report(self.instance | changes)
                self.assertEqual(self.tick()['skipped'], 1)
                self.assertEqual(self.latest()['reason'], 'instance_ineligible')
                self.delete(plan)
                self.report()
        plan = self.create(enabled=True, allow_stop=True)
        self.advance(plan['next_at'])
        self.report(self.instance | {'status': 'Running'})
        self.assertEqual(self.tick()['queued'], 1)
        self.assertTrue(self.ready()['allow_stop'])

    def test_existing_backup_and_control_conflicts_skip_and_do_not_retry(self):
        for kind in ('backup', 'control'):
            with self.subTest(kind=kind):
                plan = self.create(enabled=True)
                self.advance(plan['next_at'])
                if kind == 'backup':
                    self.write(backup.enqueue, dict(id=1, target='p/ct', uuid=self.instance['uuid'],
                                                   confirm='p/ct', allow_stop=False))
                else:
                    self.sql('INSERT INTO commands(id,node,target,uuid,action,status,created,expires) '
                             'VALUES(?,?,?,?,?,?,?,?)', (str(uuid4()), 1, 'p/ct', self.instance['uuid'],
                                                       'ban', 'pending', self.ts, self.ts + 300))
                self.assertEqual(self.tick()['skipped'], 1)
                self.assertEqual(self.latest()['reason'], 'node_busy')
                self.sql('DELETE FROM commands')
                self.sql('DELETE FROM remote_backup_jobs')
                self.assertEqual(self.tick()['queued'], 0)
                self.delete(plan)

    def test_two_plans_same_node_share_existing_busy_gate(self):
        first = self.create(enabled=True)
        self.create(enabled=True)
        self.advance(first['next_at'])
        outcome = self.tick()
        self.assertEqual((outcome['queued'], outcome['skipped']), (1, 1))
        self.assertEqual(len(self.sql('SELECT * FROM remote_backup_jobs')), 1)

    def test_edit_hour_cannot_repeat_the_same_daily_cycle_even_after_skip(self):
        plan = self.create(enabled=True)
        self.advance(plan['next_at'], worker=False)
        self.assertEqual(self.tick()['skipped'], 1)
        changed = self.edit(plan, enabled=True, hour=2)
        self.assertEqual(changed['next_at'], utc(day=6, hour=2))
        self.advance(utc(hour=2))
        self.assertEqual(self.tick()['queued'], 0)
        self.assertEqual(len(self.sql('SELECT * FROM backup_schedule_slots')), 1)
        self.assertEqual(self.sql('SELECT * FROM remote_backup_jobs'), [])
        self.assertEqual(self.listing()['rows'][0]['next_at'], utc(day=6, hour=2))

    def test_edit_weekday_cannot_repeat_same_iso_week_after_attempt(self):
        plan = self.create(enabled=True, cadence='weekly', weekday=0)
        self.advance(plan['next_at'])
        self.assertEqual(self.tick()['queued'], 1)
        claimed = self.ready()
        self.write(backup.result, self.token, dict(id=claimed['id'], status='failed', error='preflight'))
        changed = self.edit(plan, enabled=True, cadence='weekly', weekday=2)
        self.assertEqual(changed['next_at'], utc(day=14, hour=1))
        self.advance(utc(day=7, hour=1))
        self.assertEqual(self.tick()['queued'], 0)
        self.assertEqual(len(self.sql('SELECT * FROM remote_backup_jobs')), 1)
        self.assertEqual(self.listing()['rows'][0]['next_at'], utc(day=14, hour=1))

    def test_window_may_cross_midnight_without_becoming_next_days_cycle(self):
        plan = self.create(enabled=True, hour=23, minute=59, window_minutes=60)
        self.advance(utc(day=6, hour=0, minute=15))
        self.assertEqual(self.tick()['queued'], 1)
        self.assertEqual(self.latest()['slot'], plan['next_at'])
        row, = self.sql('SELECT * FROM backup_schedule_slots')
        self.assertEqual(row['cycle'], 'daily:2026-01-05')
        self.assertEqual(self.listing()['rows'][0]['next_at'], utc(day=6, hour=23, minute=59))

    def test_owner_revoke_cancels_pending_and_regrant_does_not_reenable(self):
        self.queued()
        self.revoke()
        self.assertFalse(self.listing()['rows'][0]['enabled'])  # read path fails closed too
        with s.connect(self.path, True) as db:
            # administrators.change has already synchronously revoked it.
            self.assertEqual(plans.reconcile(db, self.ts), {'disabled': 0, 'cancelled': 0})
            self.assertIsNone(backup.claim(db, self.token, {'ready': True})['job'])
        self.assertEqual(self.latest()['reason'], 'owner_revoked')
        self.write(admins.change, ('update', 'owner', False, ['backup'], None))
        self.assertEqual(self.tick()['queued'], 0)
        self.assertFalse(self.listing()['rows'][0]['enabled'])

    def test_delete_and_recreate_username_cannot_inherit_old_plans(self):
        self.queued()
        self.write(admins.change, ('delete', 'owner', None, None, None))
        self.write(admins.change, ('create', 'owner', False, ['backup'], admins.DUMMY_HASH))
        self.assertNotEqual(self.owner_id, self.sql("SELECT id FROM administrators WHERE username='owner'")[0]['id'])
        self.assertEqual(self.tick()['disabled'], 0)  # deletion hook already disabled it
        self.assertEqual(self.latest()['reason'], 'owner_revoked')
        self.assertIsNone(self.ready())

    def test_sync_clear_owner_survives_regrant_without_tick_in_between(self):
        self.queued()
        with s.connect(self.path, True) as db:
            admins.change(db, ('update', 'owner', False, [], None))
            plans.clear_owner(db, self.owner_id)
            admins.change(db, ('update', 'owner', False, ['backup'], None))
        self.assertFalse(self.listing()['rows'][0]['enabled'])
        self.assertIsNone(self.ready())

    def test_reconcile_fallback_revokes_out_of_band_permissions_change(self):
        self.queued()
        self.sql('UPDATE administrators SET permissions=? WHERE id=?', ('[]', self.owner_id))
        with s.connect(self.path, True) as db:
            self.assertEqual(plans.reconcile(db, self.ts), {'disabled': 1, 'cancelled': 1})
            self.assertIsNone(backup.claim(db, self.token, {'ready': True})['job'])
        self.assertEqual(self.latest()['reason'], 'owner_revoked')

    def test_disable_existing_plan_remains_possible_offline_without_rebinding(self):
        plan = self.queued()
        old_hash = self.sql('SELECT node_hash FROM backup_schedules')[0]['node_hash']
        self.advance(self.ts + 1000, fresh=False, worker=False)
        self.sql('UPDATE nodes SET hash=? WHERE id=1', ('different-generation',))
        disabled = self.edit(plan, enabled=False)
        self.assertFalse(disabled['enabled'])
        self.assertEqual(self.sql('SELECT node_hash FROM backup_schedules')[0]['node_hash'], old_hash)
        self.assertEqual(self.latest()['job']['status'], 'failed')
        self.sql('DELETE FROM nodes WHERE id=1')
        self.assertFalse(self.edit(plan, enabled=False)['enabled'])
        with self.assertRaises(ValueError):
            self.edit(plan, enabled=True)

    def test_replacement_host_cannot_inherit_a_retired_schedule_even_with_same_uuid(self):
        plan = self.create(enabled=True)
        self.write(plans.clear_node, 1)
        self.sql('UPDATE nodes SET hash=? WHERE id=1', ('replacement-generation',))
        current, = self.listing()['rows']
        self.assertTrue(current['binding_changed'])
        self.assertNotIn('orphan_revision', current)
        for enabled in (False, True):
            with self.subTest(enabled=enabled), self.assertRaises(ValueError):
                self.edit(plan, enabled=enabled)
        self.delete(plan)
        self.assertNotIn('binding_changed', self.create())

    def test_password_revision_and_management_revision_do_not_disable(self):
        plan = self.create(enabled=True)
        self.sql('UPDATE administrators SET revision=? WHERE id=?', ('new-password-revision', self.owner_id))
        self.sql('UPDATE nodes SET management_revision=? WHERE id=1', ('ordinary-ui-change',))
        self.advance(plan['next_at'])
        self.assertEqual(self.tick()['queued'], 1)
        self.assertTrue(self.listing()['rows'][0]['enabled'])

    def test_rebind_hash_pending_or_replaced_instance_disables_and_cancels(self):
        changes = [('hash', 'UPDATE nodes SET hash=? WHERE id=1', ('new-token-hash',), 'node_rebound'),
                   ('pending', 'INSERT INTO pairing(hash,name,expires) VALUES(?,?,?)',
                    ('test-pairing-hash', 'node', utc(day=30)), 'rebind_pending'),
                   ('identity', 'UPDATE nodes SET snapshot=? WHERE id=1',
                    (json.dumps([self.instance | {'uuid': str(uuid4())}]),), 'identity_changed')]
        for name, sql, args, expected in changes:
            with self.subTest(name=name):
                old_hash = self.sql('SELECT hash FROM nodes WHERE id=1')[0]['hash']
                plan = self.queued()
                self.sql(sql, args)
                self.assertEqual(self.tick()['disabled'], 1)
                self.assertEqual(self.latest()['reason'], expected)
                self.sql('UPDATE nodes SET hash=? WHERE id=1', (old_hash,))
                self.sql('DELETE FROM pairing')
                self.report()
                self.assertFalse(self.listing()['rows'][0]['enabled'])
                self.assertEqual(self.tick()['queued'], 0)
                self.delete(plan)

    def test_node_disappearance_and_malformed_snapshot_fail_closed(self):
        for raw in ('[]', '{}', '[null]', '[{"uuid": "bad"}]', '{not-json'):
            with self.subTest(raw=raw):
                plan = self.create(enabled=True)
                self.sql('UPDATE nodes SET snapshot=? WHERE id=1', (raw,))
                self.assertEqual(self.tick()['disabled'], 1)
                self.assertEqual(self.listing()['rows'][0]['disabled_reason'], 'identity_changed')
                self.delete(plan)
                self.report()
        self.create(enabled=True)
        self.sql('DELETE FROM nodes WHERE id=1')
        self.assertEqual(self.tick()['disabled'], 1)
        self.assertEqual(self.listing()['rows'][0]['disabled_reason'], 'node_removed')

    def test_edit_disable_delete_cancel_only_unclaimed_jobs(self):
        for action in ('edit', 'disable', 'delete', 'clear_node'):
            with self.subTest(action=action):
                plan = self.queued()
                job = self.latest()['job']['id']
                if action == 'delete':
                    self.delete(plan)
                elif action == 'clear_node':
                    self.write(plans.clear_node, 1)
                else:
                    changed = self.edit(plan, enabled=action != 'disable', minute=1)
                    self.assertTrue(changed['next_at'] is None or changed['next_at'] > self.ts)
                self.assertEqual(self.sql('SELECT status FROM remote_backup_jobs WHERE id=?', (job,))[0]['status'], 'failed')
                self.assertIsNone(self.ready())
                if action != 'delete':
                    self.delete(plan)

    def test_claimed_job_is_never_cancelled_or_deleted_by_plan_actions(self):
        for action in ('owner', 'node', 'delete'):
            with self.subTest(action=action):
                plan = self.queued()
                claimed = self.ready()
                if action == 'owner':
                    self.write(plans.clear_owner, self.owner_id)
                elif action == 'node':
                    self.write(plans.clear_node, 1)
                else:
                    self.delete(plan)
                row = self.sql('SELECT * FROM remote_backup_jobs WHERE id=?', (claimed['id'],))[0]
                self.assertEqual(row['status'], 'claimed')
                self.assertIsNone(row['finished'])
                if action != 'delete':
                    self.delete(plan)
                # Test teardown only, not production retention behavior.
                self.sql('DELETE FROM remote_backup_jobs')

    def test_orphan_revision_requires_stored_disable_and_no_outstanding_work(self):
        self.queued()
        self.sql('DELETE FROM nodes WHERE id=1')
        def no_revision():
            plan, = self.listing()['rows']
            self.assertFalse(plan['enabled'])
            self.assertNotIn('orphan_revision', plan)

        no_revision()  # Projected disabled is not a durable revocation.
        self.sql('UPDATE backup_schedules SET enabled=0')
        no_revision()  # Still pending.
        self.sql("UPDATE remote_backup_jobs SET status='claimed',claimed=?", (self.ts,))
        no_revision()
        self.sql("UPDATE remote_backup_jobs SET status='failed',finished=?", (self.ts,))
        plan, = self.listing()['rows']
        request = dict(action='delete', node=1, confirm='p/ct', id=plan['id'],
                       orphan_revision=plan['orphan_revision'])
        self.assertTrue(self.write(plans.matches_orphan_delete, request))
        self.sql('UPDATE backup_schedules SET minute=minute+1')  # Same-second change.
        self.assertFalse(self.write(plans.matches_orphan_delete, request))
        self.assertNotIn('node_hash', self.listing()['rows'][0])

    def test_invalid_edit_does_not_cancel_existing_job(self):
        plan = self.queued()
        with self.assertRaises(ValueError):
            self.edit(plan, enabled=True, confirm='wrong')
        self.assertEqual(self.latest()['job']['status'], 'pending')

    def test_listing_is_read_only_filtered_and_reports_missing_job_history(self):
        plan = self.queued()
        # Simulate a legacy/out-of-band permissions edit without the synchronous
        # lifecycle hook; listing must fail closed WITHOUT maintaining data.
        self.sql('UPDATE administrators SET permissions=? WHERE id=?', ('[]', self.owner_id))
        before = self.sql('SELECT * FROM backup_schedules')
        result = self.listing({'node': 1})
        self.assertEqual(result['timezone'], 'UTC')
        self.assertEqual(result['max_plans'], 100)
        self.assertEqual(result['rows'][0]['id'], plan['id'])
        self.assertEqual(self.sql('SELECT * FROM backup_schedules'), before)
        self.assertEqual(self.listing({'node': 999})['rows'], [])
        self.sql('DELETE FROM remote_backup_jobs')
        self.assertEqual(self.latest()['job']['status'], 'unavailable')
        for invalid in ([], None, {'node': True}, {'node': -1}, {'limit': 100}):
            with self.subTest(invalid=invalid), self.assertRaises(ValueError):
                with s.connect(self.path) as db:
                    plans.listing(db, invalid)

    def test_clock_backward_no_replay_and_pending_future_job_cannot_claim(self):
        plan = self.queued()
        scheduled = self.ts
        self.advance(scheduled - 1)
        self.assertEqual(self.tick()['queued'], 0)
        self.assertIsNone(self.ready())
        self.assertEqual(self.latest()['reason'], 'clock_rollback')
        self.advance(scheduled)
        self.assertEqual(self.tick()['queued'], 0)
        self.assertEqual(len(self.sql('SELECT * FROM remote_backup_jobs')), 1)
        # Editing while the wall clock is behind must not erase the high-water.
        self.advance(scheduled - 3600)
        changed = self.edit(plan, enabled=True)
        self.assertEqual(changed['next_at'], scheduled + 86400)
        self.assertEqual(self.tick()['queued'], 0)

    def test_tick_wall_clock_recheck_prevents_stale_snapshot_dispatch(self):
        plan = self.create(enabled=True, window_minutes=1)
        due = plan['next_at']
        self.advance(due)
        # Services captured ts, but wall clock has since reached the window end.
        self.ts = due + 60
        self.assertEqual(self.write(plans.tick, due)['skipped'], 1)
        self.assertEqual(self.latest()['reason'], 'window_missed')

    def test_partial_enqueue_failure_is_rolled_back_and_never_leaks_raw_error(self):
        plan = self.create(enabled=True)
        self.advance(plan['next_at'])
        original = backup.enqueue

        def invalid(db, data):
            original(db, data)
            raise ValueError('private-token-and-webdav-password')

        with patch.object(backup, 'enqueue', side_effect=invalid):
            self.assertEqual(self.tick()['skipped'], 1)
        self.assertEqual(self.sql('SELECT * FROM remote_backup_jobs'), [])
        self.assertEqual(self.latest()['reason'], 'preflight_rejected')
        self.assertNotIn('private-token', json.dumps(self.listing()))
        self.assertEqual(self.tick()['queued'], 0)

    def test_transaction_abort_rolls_back_slot_job_and_high_water_together(self):
        plan = self.create(enabled=True)
        self.advance(plan['next_at'])
        with self.assertRaises(RuntimeError):
            with s.connect(self.path, True) as db:
                self.assertEqual(plans.tick(db, self.ts)['queued'], 1)
                raise RuntimeError('simulate transaction abort before commit')
        self.assertEqual(self.sql('SELECT * FROM remote_backup_jobs'), [])
        self.assertEqual(self.sql('SELECT * FROM backup_schedule_slots'), [])
        self.assertEqual(self.tick()['queued'], 1)

    def test_slot_retention_preserves_outstanding_work_and_does_not_replay(self):
        self.queued()
        claimed = self.ready()
        original_slot = self.ts
        self.advance(self.ts + plans.SLOT_RETENTION_SECONDS + 10)
        self.tick()
        self.assertEqual(len(self.sql('SELECT * FROM backup_schedule_slots WHERE slot=?', (original_slot,))), 1)
        self.sql("UPDATE remote_backup_jobs SET status='succeeded',finished=? WHERE id=?", (self.ts, claimed['id']))
        self.tick()
        self.assertEqual(self.sql('SELECT * FROM backup_schedule_slots WHERE slot=?', (original_slot,)), [])
        self.advance(original_slot)
        self.assertEqual(self.tick()['queued'], 0)
        self.assertEqual(len(self.sql('SELECT * FROM remote_backup_jobs')), 1)

    def test_export_exclusion_contract_and_safe_time_arguments(self):
        self.assertEqual(set(plans.EXCLUDE_TABLE_DATA), {'backup_schedules', 'backup_schedule_slots'})
        for ts in (True, -1, 1.0, plans.MAX_TS + 1, '123'):
            with self.subTest(ts=ts), self.assertRaises(ValueError):
                self.write(plans.tick, ts)
        plan = self.create(enabled=True)
        self.advance(plan['next_at'])
        self.assertEqual(self.tick()['queued'], 1)


if __name__ == '__main__':
    unittest.main()
