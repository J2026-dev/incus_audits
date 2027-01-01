"""Synthetic histories only. The main invariants run against both database adapters."""
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch
from uuid import uuid4

from audit import data_cleanup, downsample as ds, host_history, services, store as s


RULE = dict(node=0, action='set', after_hours=2, bucket_minutes=15)


def save(db, request):
    token = ds.preview(db, request)['token']
    return ds.configure(db, dict(request, token=token, confirm=ds.CONFIRM))


def observations(path, now):
    """One UTC hour with two unequal buckets, partial metrics and a recent raw point."""
    first = now - 3 * 3600
    instance = dict(project='p', name='ct', uuid=str(uuid4()), status='Running')
    with s.connect(path, True) as db:
        token = s.enroll(db, s.issue(db, 'synthetic-source'))
        for i, stamp in enumerate([first + 15 * i for i in range(24)] +
                                   [first + 900 + 15 * i for i in range(12)] + [now]):
            scan = dict(window_seconds=120, port=8080, destinations=11, syn_sent=9, established=2, syn_only=9)
            metrics = dict(cpu=99 if i == 5 else 0, memory=512, memory_total=1024, disk=4096, disk_total=8192,
                           tcp=120 if i == 9 else i, new_tcp=i, processes=15, udp=2, rx_rate=100 if i == 1 else 0,
                           tx_rate=50 if i == 2 else 0, rx_bytes=None if i == 3 else i, tx_bytes=200 if i == 3 else 4,
                           src={'192.0.2.3': i+1}, src_count=1, dst={}, dst_count=0, subnet_scan=scan)
            with patch.object(s, 'now', return_value=stamp):
                s.report(db, token, dict(sampled=stamp, version='test', arch='test', inventory_complete=True,
                                         host=dict(cpu=None if i == 7 else i, memory=128, memory_total=256, disk=20,
                                                   disk_total=80, rx_rate=i, tx_rate=i * 3),
                                         instances=[dict(instance, **metrics)]))
    return instance


def views(db):
    return (s.network(db, dict(id=1, target='p/ct', hours=24)), host_history.history(db, dict(node=1, hours=24)),
            services.evidence(db, 1, 'p/ct', 'day')[1], s.records(db, 'SELECT * FROM hourly ORDER BY hour'))


def verify_round_trip(case, path, now):
    instance = observations(path, now)
    with s.connect(path, True) as db:
        before = views(db)
        case.assertEqual(ds.listing(db, {})['global']['after_hours'], 0)
        case.assertEqual(ds.preview(db, RULE)['eligible_rows'], 72)
        case.assertIsNone(ds.process_page(db, 1, now))
        save(db, RULE)
        case.assertEqual(ds.process_page(db, 1, now), 'idle')
        case.assertEqual(db.execute('SELECT count(*) FROM samples').fetchone()[0], 1)
        case.assertEqual(db.execute('SELECT count(*) FROM host_samples').fetchone()[0], 1)
        case.assertEqual(db.execute('SELECT count(*) FROM history_rollups').fetchone()[0], 4)
        packed = json.loads(db.execute("SELECT metrics FROM history_rollups WHERE target='p/ct' ORDER BY first_ts").fetchone()[0])
        case.assertEqual(packed['pair'], [23, sum(range(24))-3, 23 * 4])
        case.assertEqual(packed['speed'], 100)
        case.assertEqual(packed['stats']['cpu'][0:4], [24, 99, 0, 99])
        case.assertEqual(packed['stats']['cpu'][-1], 0)
        case.assertEqual(packed['uuid'], instance['uuid'])
        case.assertEqual(ds.preview(db, RULE)['eligible_rows'], 0)
        case.assertIsNone(ds.process_page(db, 1, now))
        run, = ds.listing(db, {})['runs']
        case.assertEqual((run['raw_rows'], run['rollup_rows']), (72, 4))
        case.assertGreater(run['saved_bytes'], 0)
        case.assertNotIn('signature', run)
    s.init(path)  # Durable summaries and cursor, including after an upgrade/restart.
    with s.connect(path, True) as db:
        after = views(db)
        for original, current in zip(before[:2], after[:2]):
            case.assertEqual(current['rollup_samples'], 36)
            case.assertEqual(current['rollup_step'], 900)
            case.assertFalse(current['partial_rollup'])
            case.assertEqual(original | {'rollup_samples': 36, 'rollup_step': 900}, current)
        case.assertEqual(before[2] | {'rollup_samples': 36}, after[2])
        case.assertNotIn('192.0.2.', json.dumps(after[2]))
        case.assertNotIn(instance['uuid'], json.dumps(after[2]))
        case.assertEqual(before[3], after[3])
        case.assertEqual(sum(b['traffic'] for b in after[0]['rows']), sum(h['rx'] + h['tx'] for h in before[3]))
        # Disable or change precision: previously reduced rows stay readable and are never reprocessed.
        for age in (0, 1):
            save(db, dict(RULE, after_hours=age, bucket_minutes=60))
            ds.process_page(db, 1, now)
            case.assertEqual(views(db), after)
        scope = dict(node=1, mode='history', start=now-10800, before=now-10800+300)
        case.assertEqual(data_cleanup.preview(db, scope)['counts']['history_rollups'], 0)
        scope['before'] += 120
        case.assertEqual(data_cleanup.preview(db, scope)['counts']['history_rollups'], 2)


class Downsample(unittest.TestCase):
    def setUp(self):
        folder = TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.path = Path(folder.name) / 'history.sqlite3'
        self.now = 1800000000
        clock = patch.object(s, 'now', side_effect=lambda: self.now)
        clock.start()
        self.addCleanup(clock.stop)
        storage_clock = patch('audit.storage.now', side_effect=lambda: self.now)
        storage_clock.start()
        self.addCleanup(storage_clock.stop)
        s.init(self.path)

    def test_history_and_evidence_conservation(self):
        verify_round_trip(self, self.path, self.now)

    def test_previews_overrides_limits_and_revocation(self):
        observations(self.path, self.now)
        with s.connect(self.path, True) as db:
            s.enroll(db, s.issue(db, 'other'))
            for invalid in (dict(after_hours=0.5), dict(after_hours=336), dict(after_hours=-1),
                            dict(bucket_minutes=True), dict(bucket_minutes=30), dict(extra=0), dict(node=12),
                            dict(action='inherit'), dict(node=False)):
                with self.assertRaises(ValueError):
                    ds.preview(db, RULE | invalid)
            with self.assertRaises(ValueError):
                ds.configure(db, RULE)
            with patch.object(ds, 'PREVIEW_LIMIT', 4):
                preview = ds.preview(db, RULE)
                self.assertEqual((preview['eligible_rows'], preview['truncated']), (4, True))
            self.assertEqual(ds.preview(db, dict(RULE, after_hours=24))['inactive_nodes'], 2)
            save(db, RULE)
            save(db, dict(RULE, node=1, after_hours=0))
            result = ds.preview(db, RULE)
            self.assertEqual((result['eligible_rows'], result['affected_nodes']), (0, 1))
            self.assertIsNone(ds.process_page(db, 1, self.now))
            self.assertEqual(ds.preview(db, dict(node=1, action='inherit'))['eligible_rows'], 72)
            save(db, dict(node=1, action='inherit'))
            self.assertEqual(ds.process_page(db, 1, self.now), 'idle')
            save(db, dict(RULE, node=1))
            s.update_node(db, dict(id=1, confirm='synthetic-source'))
            self.assertEqual(db.execute('SELECT count(*) FROM downsample_runs').fetchone()[0], 0)
            self.assertEqual(ds.listing(db, {})['nodes'], [])
            self.assertEqual(db.execute('SELECT count(*) FROM history_rollups').fetchone()[0], 4)

    def test_policy_preview_binds_inheritance_scope_and_expiry_not_heartbeat(self):
        observations(self.path, self.now)
        with s.connect(self.path, True) as db:
            approval = dict(RULE, confirm=ds.CONFIRM, token=ds.preview(db, RULE)['token'])
            s.enroll(db, s.issue(db, 'joined-after-preview'))
            with self.assertRaisesRegex(ValueError, '重新预览'):
                ds.configure(db, approval)
            inherit = dict(node=1, action='inherit')
            token = ds.preview(db, inherit)['token']
            save(db, RULE)
            with self.assertRaisesRegex(ValueError, '重新预览'):
                ds.configure(db, dict(inherit, confirm=ds.CONFIRM, token=token))
            approval['token'] = ds.preview(db, RULE)['token']
            db.execute('UPDATE nodes SET seen=seen+1 WHERE id=1')
            ds.configure(db, approval)
            self.now += 301
            with self.assertRaisesRegex(ValueError, '过期'):
                ds.configure(db, approval)

    def test_failure_is_atomic_and_retries_without_replay(self):
        observations(self.path, self.now)
        with s.connect(self.path, True) as db:
            save(db, RULE)
            db.execute("CREATE TRIGGER stop_page BEFORE DELETE ON samples BEGIN SELECT RAISE(ABORT,'stop'); END")
        with self.assertLogs(level='WARNING'):
            ds.maintain(self.path, self.now)
        with s.connect(self.path, True) as db:
            self.assertEqual(ds.listing(db, {})['runs'][0]['status'], 'error')
            self.assertEqual(ds.preview(db, RULE)['eligible_rows'], 72)
            self.assertEqual(db.execute('SELECT count(*) FROM history_rollups').fetchone()[0], 0)
            db.execute('DROP TRIGGER stop_page')
        service = services.Services(self.path, {})
        service.tick()
        service.tick()
        with s.connect(self.path) as db:
            row, = ds.listing(db, {})['runs']
            self.assertEqual((row['status'], row['raw_rows'], row['rollup_rows']), ('idle', 72, 4))

    def test_retention_shortening_projects_inapplicable_and_preserves_totals(self):
        observations(self.path, self.now)
        with s.connect(self.path, True) as db:
            # Split old observations across two UTC hours so the first pass is incomplete.
            db.execute("UPDATE samples SET ts=ts-3600 WHERE ts<?", (self.now-10800+450,))
            save(db, RULE)
            self.assertEqual(ds.process_page(db, 1, self.now), 'running')
            running, = ds.listing(db, {})['runs']
            self.assertIsNotNone(running['through_ts'])
            s.configure(db, {'raw_hours': 2})
        self.now += 86400
        ds.maintain(self.path, self.now)
        with s.connect(self.path, True) as db:
            late, = ds.listing(db, {})['runs']
            self.assertEqual(late, dict(running, status='not_applicable', through_ts=None))
            s.configure(db, {'raw_hours': 48})
            pending, = ds.listing(db, {})['runs']
            self.assertEqual(pending, dict(running, status='pending', through_ts=None))
            for _ in range(4):
                if ds.process_page(db, 1, self.now) != 'running':
                    break
            resumed, = ds.listing(db, {})['runs']
            self.assertEqual(resumed['status'], 'idle')
            self.assertGreater(resumed['raw_rows'], running['raw_rows'])

    def test_page_cursor_restart_and_uuid_epoch_isolation(self):
        instance = observations(self.path, self.now)
        with s.connect(self.path, True) as db:
            epoch = db.execute('SELECT host_epoch FROM nodes').fetchone()[0]
            for name in ('p/second', 'p/third'):
                db.execute('INSERT INTO samples SELECT ts,node,?,metrics,host_epoch FROM samples WHERE target=?', (name, 'p/ct'))
            db.execute("INSERT INTO samples SELECT ts,node,target,metrics,'previous' FROM samples WHERE target='p/ct'")
            db.execute("UPDATE samples SET metrics=replace(metrics,?,?) WHERE host_epoch=? AND target='p/ct' AND ts<?",
                       (instance['uuid'], str(uuid4()), epoch, self.now-10800+150))
            before = views(db)
            self.assertEqual(sum(b['samples'] for b in before[0]['rows']), 27)
            save(db, RULE)
        with patch.object(ds, 'PAGE_SIZE', 40), patch.object(ds, 'MAX_PAGES', 1):
            for expected in ('running', 'running', 'idle'):
                ds.maintain(self.path, self.now)
                with s.connect(self.path, True) as db:
                    self.assertIsNone(ds.process_page(db, 1, self.now - 100))
                s.init(self.path)
                with s.connect(self.path) as db:
                    self.assertEqual(ds.listing(db, {})['runs'][0]['status'], expected)
                    self.assertEqual(views(db)[0]['rows'], before[0]['rows'])
                    self.assertEqual(views(db)[2]['identity_excluded_samples'], 10)
        with s.connect(self.path) as db:
            self.assertEqual(db.execute("SELECT count(*) FROM samples WHERE host_epoch='previous'").fetchone()[0], 37)
            self.assertEqual(db.execute("SELECT count(*) FROM history_rollups WHERE target='' ").fetchone()[0], 2)
            self.assertEqual(ds.listing(db, {})['runs'][0]['raw_rows'], 144)

    def test_closed_buckets_only_and_sparse_legacy_samples_stay_raw(self):
        observations(self.path, self.now)
        with s.connect(self.path, True) as db:
            cutoff = self.now - 7200
            db.execute("INSERT INTO samples SELECT ?+ts-?,node,target,metrics,host_epoch FROM samples WHERE ts<?",
                       (cutoff, self.now-10800, self.now-9900))
            db.execute("INSERT INTO samples SELECT ts,node,'p/legacy','{}',host_epoch FROM samples WHERE ts<?", (cutoff,))
            save(db, RULE)
            ds.process_page(db, 1, self.now + 899)
            self.assertEqual(db.execute("SELECT count(*) FROM samples WHERE target='p/legacy'").fetchone()[0], 36)
            self.assertEqual(db.execute("SELECT count(*) FROM samples WHERE target='p/ct' AND ts>=?", (cutoff,)).fetchone()[0], 25)
            ds.process_page(db, 1, self.now + 900)
            self.assertEqual(db.execute("SELECT count(*) FROM samples WHERE target='p/ct'").fetchone()[0], 1)
            self.assertEqual(db.execute('SELECT count(*) FROM history_rollups WHERE first_ts=?', (cutoff,)).fetchone()[0], 1)

    def test_peer_cap_and_partial_window_do_not_invent_observations(self):
        observations(self.path, self.now)
        with s.connect(self.path, True) as db:
            for i in range(24):
                db.execute("UPDATE samples SET metrics=replace(metrics,'192.0.2.3',?) WHERE ts=?",
                           (f'192.0.2.{i+1}', self.now-10800+15*i))
            save(db, RULE)
            ds.process_page(db, 1, self.now)
            view = views(db)[0]
            self.assertTrue(view['limited_by_side']['src'])
            self.assertNotIn('192.0.2.1', view['peers']['src'])
            self.assertIn('192.0.2.24', view['peers']['src'])
            self.now += 21*3600 + 100
            view = s.network(db, dict(id=1, target='p/ct', hours=24))
            self.assertTrue(view['partial_rollup'])
            self.assertEqual(view['rollup_samples'], 12)
            self.assertEqual(sum(r['samples'] for r in view['rows']), 13)

    def test_widening_never_wraps_an_existing_different_identity(self):
        now = self.now
        original = observations(self.path, now)['uuid']
        other = str(uuid4())
        start = now - 10800
        with s.connect(self.path, True) as db:
            db.execute('DELETE FROM samples')
            epoch = db.execute('SELECT host_epoch FROM nodes').fetchone()[0]
            db.execute("UPDATE nodes SET snapshot='[]'")
            for stamp, uuid in [(0, original), *[(300+i*10, other) for i in range(24)],
                                (600, original), (900, original)]:
                m = dict(uuid=uuid, cpu=10 if uuid == original else 90, src={'192.0.2.6': 1}, tcp=3)
                db.execute("INSERT INTO samples VALUES(?,1,'p/ct',?,?)", (start+stamp, json.dumps(m), epoch))
            for step in (5, 60):
                save(db, dict(RULE, bucket_minutes=step))
                ds.process_page(db, 1, now)
                history = s.network(db, dict(id=1, target='p/ct', hours=24))
                self.assertEqual(sum(r['samples'] for r in history['rows']), 3)
                self.assertEqual(max(r['cpu'] for r in history['rows']), 10)
                self.assertEqual(history['peer_stats']['src']['192.0.2.6']['last'], start+900)
            spans = list(db.execute("SELECT first_ts,last_ts FROM history_rollups WHERE target='p/ct' ORDER BY first_ts"))
            self.assertTrue(all(a['last_ts'] < b['first_ts'] for a, b in zip(spans, spans[1:])))
            self.assertFalse(any(row['first_ts'] < start+300 and row['last_ts'] > start+530 for row in spans))

    def test_read_phase_cannot_resurrect_cleaned_history_or_overwrite_new_epoch(self):
        observations(self.path, self.now)
        with s.connect(self.path, True) as db:
            save(db, RULE)
        with s.connect(self.path) as db:
            source = ds._current(db, 1)
            page = ds._prepare(db, source, self.now)
        with s.connect(self.path, True) as db:
            db.execute('DELETE FROM samples WHERE ts=?', (self.now-10800,))
        with self.assertRaisesRegex(ValueError, '行数不匹配'):
            with s.connect(self.path, True) as db:
                ds._commit(db, page, self.now)
        with s.connect(self.path, True) as db:
            self.assertEqual(db.execute('SELECT count(*) FROM history_rollups').fetchone()[0], 0)
            self.assertEqual(db.execute('SELECT count(*) FROM host_samples').fetchone()[0], 37)
            s.enroll(db, s.rebind(db, dict(id=1, confirm='synthetic-source')))
            db.execute("UPDATE nodes SET host_epoch='replacement' WHERE id=1")
            ds._record_failure(db, source, self.now)
            self.assertIsNone(ds._commit(db, page, self.now))
            self.assertEqual(ds.listing(db, {})['runs'], [])

    def test_multiple_pages_per_round_and_concurrent_worker_conflict(self):
        observations(self.path, self.now)
        with s.connect(self.path, True) as db:
            save(db, RULE)
            for name in ('p/k', 'p/t'):
                db.execute("INSERT INTO samples SELECT ts,node,?,metrics,host_epoch FROM samples WHERE target='p/ct'", (name,))
        with patch.object(ds, 'PAGE_SIZE', 40):
            with s.connect(self.path) as db:
                source = ds._current(db, 1)
                old = ds._prepare(db, source, self.now)
            ds.maintain(self.path, self.now)
            with s.connect(self.path, True) as db:
                self.assertIsNone(ds._commit(db, old, self.now))
                ds._record_failure(db, source, self.now)
                result, = ds.listing(db, {})['runs']
                self.assertEqual((result['status'], result['raw_rows'], result['rollup_rows']), ('idle', 144, 8))
