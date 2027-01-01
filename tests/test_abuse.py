"""Automatic abuse is disabled by default; all actions are synthetic queue tests."""
import copy
import http.client
import threading
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
from uuid import uuid4

import agent
from audit import abuse, control, operations, storage, store as s
from test_agent_abuse import mapped_peer_fixture


class AutomaticAbuse(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.path = Path(self.tmp.name) / 'test.sqlite'
        self.clock = 1800000000
        self.fake_clock = patch('audit.store.now', side_effect=lambda: self.clock)
        self.fake_clock.start()
        self.addCleanup(self.fake_clock.stop)
        self.storage_clock = patch('audit.storage.now', side_effect=lambda: self.clock)
        self.storage_clock.start()
        self.addCleanup(self.storage_clock.stop)
        s.init(self.path)
        with s.connect(self.path, True) as db:
            self.token = s.enroll(db, s.issue(db, 'Test node'))
            self.other = s.enroll(db, s.issue(db, 'Other node'))
        self.row = dict(project='p',name='ct',uuid=str(uuid4()),status='Running',ban=False,
                        ban_capable=True,auto_ban_capable=True)

    def policy(self, rule=None, node=1, **overrides):
        p = abuse.default_policy()
        p['enabled'] = True
        if rule:
            for key, value in p['rules'].items():
                value['enabled'] = key == rule
        p.update(overrides)
        return p

    def save(self, p, node=1, confirm=None):
        with s.connect(self.path, True) as db:
            return abuse.configure(db, dict(id=node,policy=p,confirm=confirm if confirm is not None else
                       ('Test node' if node == 1 else 'Other node')))

    def push(self, advance=15, token=None, sampled=None, row=None, demo=False, **updates):
        self.clock += advance
        r = dict(self.row if row is None else row, **updates)
        with s.connect(self.path, True) as db:
            return s.report(db, token or self.token, dict(instances=[r],sampled=self.clock if sampled is None else sampled,
                            version='test',arch='amd64'), response=True, deliver_abuse=not demo)

    def cases(self):
        with s.connect(self.path) as db:
            return [dict(r) for r in db.execute('SELECT * FROM abuse_cases ORDER BY created,id')]

    def obs(self):
        with s.connect(self.path) as db:
            return db.execute('SELECT count(*) FROM abuse_observations').fetchone()[0]

    def ack(self, task, **kw):
        with s.connect(self.path, True) as db:
            return control.result(db,self.token,dict(id=task['id'], **kw))

    def push_rows(self, rows, *, advance=15, token=None):
        self.clock += advance
        with s.connect(self.path, True) as db:
            return s.report(db, token or self.token, dict(instances=rows, sampled=self.clock,
                            version='test', arch='amd64'), response=True)

    def budget(self, node=1):
        with s.connect(self.path) as db:
            return abuse.safety_budget(db, node, self.clock)

    def short_tcp_policy(self, **overrides):
        p = self.policy('tcp', **overrides)
        p['rules']['tcp']['observations'] = 1
        return p

    def test_budget_shared_report_suppresses_all_and_is_order_independent(self):
        self.save(self.short_tcp_policy(auto_ai=True))
        a = dict(self.row, tcp=900)
        b = dict(a, name='other', uuid=str(uuid4()))
        self.assertNotIn('command', self.push_rows([a, b]))
        self.assertNotIn('command', self.push_rows([b, a]))
        self.assertNotIn('command', self.push_rows([a, b]))
        cases = self.cases()
        self.assertEqual(len(cases), 2)  # no per-heartbeat audit storm
        self.assertEqual({c['uuid'] for c in cases}, {a['uuid'], b['uuid']})
        for c in cases:
            self.assertEqual((c['status'], c['error'], c['finished'], c['dispatch_allowed'], c['ai_status']),
                             ('suppressed', 'shared_anomaly', c['created'], 0, 'disabled'))
            self.assertIsNone(c['snapshot'])
            self.assertIsNone(c['evidence'])
            context = json.loads(c['context'])
            self.assertEqual(context['safety']['qualified_instances'], 2)
            self.assertEqual(context['reasons'][0]['rule'], 'tcp')
        with s.connect(self.path) as db:
            self.assertEqual(db.execute('SELECT count(*) FROM commands').fetchone()[0], 0)
            self.assertEqual(db.execute("SELECT count(*) FROM outbox WHERE kind LIKE 'abuse:%'").fetchone()[0], 0)
            summary = next(n['abuse_cases'] for n in s.dashboard(db)['nodes'] if n['id'] == 1)
            self.assertEqual(len(summary), 2)
            self.assertTrue(all(c['safety']['causes'] == ['shared_anomaly'] for c in summary))
        self.assertEqual(self.budget()['daily'], 0)
        # A now quiet peer no longer qualifies. Suppression itself must not
        # consume budget or suppress an otherwise eligible isolated decision.
        cmd = self.push_rows([dict(b, tcp=0), a])['command']
        self.assertEqual(cmd['uuid'], a['uuid'])
        self.assertEqual(self.budget()['daily'], 1)

    def test_auto_admission_and_result_visible_in_unified_operations(self):
        self.save(self.short_tcp_policy())
        self.assertNotIn('command', self.push(tcp=900))
        task = self.push(tcp=900)['command']
        with s.connect(self.path) as db:
            row = operations.listing(db, self.clock)['operations'][0]
            self.assertEqual((row['actor'], row['action'], row['job'], row['status']),
                             ('system', 'control/auto_ban', task['id'], 'sent'))
        self.ack(task, ok=False, error='snapshot_budget_exhausted')
        with s.connect(self.path, True) as db:
            s.update_node(db, dict(id=1, confirm='Test node'))
            row = operations.listing(db, self.clock)['operations'][0]
            self.assertEqual((row['status'], row['finished']), ('failed', self.clock))

    def test_budget_multiple_rules_on_one_instance_are_not_a_shared_burst(self):
        p = self.short_tcp_policy()
        p['rules']['src'].update(enabled=True, observations=1)
        self.save(p)
        a = dict(self.row, tcp=900, src_count=101)
        b = dict(a, name='other', uuid=str(uuid4()), tcp=0, src_count=0)
        self.assertNotIn('command', self.push_rows([b, a]))
        cmd = self.push_rows([a, b])['command']
        self.assertEqual(cmd['uuid'], a['uuid'])
        self.assertEqual({r['rule'] for r in json.loads(self.cases()[0]['context'])['reasons']}, {'tcp', 'src'})
        self.assertEqual(self.budget()['daily'], 1)

    def test_budget_sent_expired_and_late_result_count_as_one_attempt(self):
        self.save(self.short_tcp_policy())
        a = dict(self.row, tcp=900)
        b = dict(a, name='other', uuid=str(uuid4()), tcp=0)
        self.push_rows([a, b])
        cmd = self.push_rows([a, b])['command']
        a, b = dict(a, tcp=0), dict(b, tcp=900)
        self.assertEqual(self.push_rows([a, b])['command']['id'], cmd['id'])
        self.assertEqual(self.push_rows([a, b])['command']['id'], cmd['id'])
        self.assertEqual(self.budget()['outstanding'], 1)
        self.assertEqual(self.budget()['daily'], 1)
        suppressed = [c for c in self.cases() if c['status'] == 'suppressed']
        self.assertEqual([c['error'] for c in suppressed], ['auto_action_unresolved'])
        self.assertNotIn('command', self.push_rows([a, b], advance=cmd['expires']-self.clock))
        self.assertEqual(self.budget()['outstanding'], 1)  # still in ACK grace
        self.ack(cmd, ok=False, error='snapshot_failed')
        finished = self.clock
        self.assertEqual(self.budget()['outstanding'], 0)
        self.assertEqual(self.budget()['daily'], 1)
        self.assertNotIn('command', self.push_rows([a, b]))
        self.assertNotIn('command', self.push_rows([a, b], advance=finished+abuse.NODE_ACTION_WINDOW-1-self.clock))
        later = self.push_rows([a, b], advance=1)['command']
        self.assertNotEqual(later['id'], cmd['id'])
        self.assertEqual(later['uuid'], b['uuid'])
        self.assertEqual(self.budget()['daily'], 2)

    def test_delayed_reconciliation_uses_verified_expiry_not_current_time(self):
        self.save(self.short_tcp_policy())
        self.push(tcp=900)
        task = self.push(tcp=900)['command']
        # No controller tick or heartbeat until well past both budget windows.
        self.clock = task['expires'] + abuse.NODE_DAILY_WINDOW + 1
        with s.connect(self.path, True) as db:
            control.expire(db, self.clock)
            abuse.reconcile(db, self.clock)
        case = self.cases()[0]
        self.assertEqual((case['status'], case['finished']), ('expired', task['expires']))
        budget = self.budget()
        self.assertEqual((budget['outstanding'], budget['recent'], budget['daily']), (0, 0, 0))
        with s.connect(self.path) as db:
            self.assertEqual(db.execute("SELECT count(*) FROM outbox WHERE kind='abuse:1'").fetchone()[0], 1)

    def test_budget_daily_cap_is_per_node_and_ages_out(self):
        self.save(self.short_tcp_policy())
        first = None
        for _ in range(abuse.NODE_DAILY_LIMIT):
            self.row['uuid'] = str(uuid4())
            self.assertNotIn('command', self.push(tcp=900))
            cmd = self.push(tcp=900)['command']
            self.ack(cmd, ok=False, error='snapshot_failed')
            if first is None:
                first = self.clock
            self.clock += abuse.NODE_ACTION_WINDOW
        self.row['uuid'] = str(uuid4())
        self.assertNotIn('command', self.push(tcp=900))
        self.assertNotIn('command', self.push(tcp=900))
        self.assertEqual(self.cases()[-1]['error'], 'node_daily_budget')
        self.assertEqual(self.budget()['daily'], abuse.NODE_DAILY_LIMIT)
        # Saving policy again does not zero budget; another node is independent.
        self.save(self.short_tcp_policy())
        self.assertNotIn('command', self.push(tcp=900))
        self.assertNotIn('command', self.push(tcp=900))
        self.save(self.short_tcp_policy(), node=2)
        self.assertNotIn('command', self.push(token=self.other, tcp=900))
        self.assertIn('command', self.push(token=self.other, tcp=900))
        self.assertEqual(self.budget(2)['daily'], 1)
        self.assertEqual(self.budget()['daily'], abuse.NODE_DAILY_LIMIT)
        self.assertNotIn('command', self.push(tcp=900, advance=first+abuse.NODE_DAILY_WINDOW-1-self.clock))
        self.assertIn('command', self.push(tcp=900, advance=1))

    def test_fleet_budget_blocks_multi_node_admissions_and_survives_revoke(self):
        agents = []
        with s.connect(self.path, True) as db:
            for name in ('fleet-one', 'fleet-two', 'fleet-three', 'fleet-four'):
                token = s.enroll(db, s.issue(db, name))
                ident = db.execute('SELECT id FROM nodes WHERE name=?', (name,)).fetchone()[0]
                abuse.configure(db, dict(id=ident, confirm=name, policy=self.short_tcp_policy()))
                agents.append((token, ident, name))
        for attempt, (token, ident, name) in enumerate(agents, 1):
            row = dict(self.row, uuid=str(uuid4()), tcp=900)
            self.assertNotIn('command', self.push_rows([row], token=token))
            result = self.push_rows([row], token=token)
            if attempt <= 3:
                self.assertIn('command', result)
                with s.connect(self.path, True) as db:
                    s.update_node(db, dict(id=ident, confirm=name))
            else:
                self.assertNotIn('command', result)
                self.assertEqual(self.cases()[-1]['error'], 'fleet_action_budget')
        with s.connect(self.path, True) as db:
            self.assertEqual(db.execute('SELECT count(*) FROM abuse_admissions').fetchone()[0], 3)
            self.assertEqual(abuse.fleet_budget(db, self.clock)['fleet_budget_windows'], [300])
            self.assertEqual(abuse.fleet_budget(db, self.clock + 300)['fleet_budget_windows'], [])
            abuse.prune_fleet_budget(db, self.clock + 7 * 86400)
            self.assertEqual(db.execute('SELECT count(*) FROM abuse_admissions').fetchone()[0], 0)

    def test_fleet_budget_upgrades_old_admissions_without_counting_manual_commands(self):
        with s.connect(self.path, True) as db:
            db.execute('DROP TABLE abuse_admissions')
            db.execute("DELETE FROM kv WHERE key='abuse_fleet_budget_migrated'")
            for i, action in enumerate(('auto_ban', 'ban', 'unban')):
                db.execute('INSERT INTO commands(id,node,target,uuid,action,status,created,expires) VALUES(?,?,?,?,?,?,?,?)',
                           (str(i), 1, 'p/ct', self.row['uuid'], action, 'cancelled', self.clock, self.clock + 600))
        s.init(self.path)
        s.init(self.path)
        with s.connect(self.path) as db:
            self.assertEqual([r[0] for r in db.execute('SELECT id FROM abuse_admissions')], ['0'])

    def test_fleet_reconciliation_rechecks_first_delivery_at_weekly_cap(self):
        self.save(self.short_tcp_policy())
        row = dict(self.row, tcp=900)
        self.push_rows([row])
        task = self.legacy_task(row, rules=('tcp',))
        with s.connect(self.path, True) as db:
            # The pending ID exists in both sources. 40 earlier reservations
            # are outside the daily limit but still within seven days.
            db.execute('DROP TABLE abuse_admissions')
            for i in range(40):
                at = self.clock - 2 * 86400 - i
                db.execute('INSERT INTO commands(id,node,target,uuid,action,status,created,expires) '
                           'VALUES(?,?,?,?,?,?,?,?)', (str(i), 2, 'p/old', str(uuid4()), 'auto_ban', 'failed', at, at+600))
        s.init(self.path)
        with s.connect(self.path) as db:
            self.assertEqual(db.execute('SELECT count(*) FROM abuse_admissions').fetchone()[0], 41)
            self.assertEqual(abuse.fleet_budget(db, self.clock, exclude_id=task['id'])['fleet_budget_windows'], [604800])
            pending = db.execute('SELECT * FROM commands WHERE id=?', (task['id'],)).fetchone()
            self.assertIsNone(abuse.dispatch_info(db, pending))
        self.assertNotIn('command', self.push_rows([row]))
        case, = self.cases()
        self.assertEqual((case['status'], case['error']), ('cancelled', 'fleet_action_budget'))
        self.assertEqual(json.loads(case['context'])['safety']['phase'], 'first_delivery')

    def test_fleet_reconciliation_finds_rollback_writes_without_refunds_or_duplicates(self):
        with s.connect(self.path, True) as db:
            s.put(db, 'abuse_fleet_budget_migrated', 1)  # old one-shot migration had already run
            db.execute('INSERT INTO abuse_admissions VALUES(?,?)', ('ledger-only', self.clock-60))
            db.execute('INSERT INTO abuse_admissions VALUES(?,?)', ('duplicate', self.clock-300))
            for ident, age, status in [('duplicate', 20, 'failed'), ('case-only', 10, 'cancelled'),
                                       ('suppressed', 0, 'suppressed'), ('expired-at-cutoff', 604800, 'failed')]:
                db.execute('INSERT INTO abuse_cases(id,node,target,uuid,created,status,policy,context,ai_status) '
                           'VALUES(?,?,?,?,?,?,?,?,?)', (ident, 1, 'p/old', str(uuid4()), self.clock-age, status,
                                                       '{}', '{}', 'disabled'))
            for ident, age, action in [('duplicate', 40, 'auto_ban'), ('command-only', 50, 'auto_ban'), ('manual', 1, 'ban')]:
                db.execute('INSERT INTO commands(id,node,target,uuid,action,status,created,expires) '
                           'VALUES(?,?,?,?,?,?,?,?)', (ident, 2, 'p/old', str(uuid4()), action, 'failed', self.clock-age, self.clock))
        s.init(self.path)
        with s.connect(self.path, True) as db:
            db.execute("DELETE FROM abuse_cases WHERE id='duplicate'")
        s.init(self.path)
        with s.connect(self.path) as db:
            self.assertEqual(dict(db.execute('SELECT id,created FROM abuse_admissions').fetchall()),
                             {'ledger-only': self.clock-60, 'duplicate': self.clock-20, 'case-only': self.clock-10,
                              'command-only': self.clock-50})
            self.assertEqual(abuse.fleet_budget(db, self.clock)['fleet_budget_windows'], [300])

    def test_fleet_budget_counts_open_start_and_excludes_own_reservation(self):
        with s.connect(self.path, True) as db:
            for i in range(40):
                age = 0 if i < 3 else 400 if i < 12 else 90000
                db.execute('INSERT INTO abuse_admissions VALUES(?,?)', (str(i), self.clock - age))
            self.assertEqual(abuse.fleet_budget(db, self.clock)['fleet_budget_windows'], [300, 86400, 604800])
            self.assertEqual(abuse.fleet_budget(db, self.clock, exclude_id='0')['fleet_budget_windows'], [])
            self.assertEqual(abuse.fleet_budget(db, self.clock + 300)['fleet_budget_windows'], [86400, 604800])

    def test_budget_survives_history_purge_or_missing_command(self):
        p = self.short_tcp_policy()
        self.save(p)
        self.push(tcp=900)
        task = self.push(tcp=900)['command']
        self.ack(task, ok=False, error='snapshot_failed')
        # A backup can omit commands; the surviving case still counts.
        with s.connect(self.path, True) as db:
            db.execute('DELETE FROM commands WHERE id=?', (task['id'],))
        self.row['uuid'] = str(uuid4())
        self.assertNotIn('command', self.push(tcp=900))
        self.assertNotIn('command', self.push(tcp=900))
        self.assertEqual(self.budget()['daily'], 1)
        self.clock += abuse.NODE_ACTION_WINDOW
        self.push(tcp=900)
        task = self.push(tcp=900)['command']
        self.ack(task, ok=False, error='snapshot_failed')
        scope = dict(node=1, start=self.clock-60, end=self.clock+1)
        with s.connect(self.path, True) as db:
            preview = storage.preview(db, scope)
            storage.purge(db, dict(scope, counts=preview['counts'], confirm='清除历史'))
        self.assertEqual(self.budget()['daily'], 2)  # second command, first case
        self.row['uuid'] = str(uuid4())
        self.assertNotIn('command', self.push(tcp=900))
        self.assertNotIn('command', self.push(tcp=900))
        self.assertEqual(self.cases()[-1]['error'], 'node_action_spacing')

    def test_budget_unresolved_legacy_case_blocks_even_if_old(self):
        p = self.short_tcp_policy()
        self.save(p)
        old = self.clock - 2*abuse.NODE_DAILY_WINDOW
        with s.connect(self.path, True) as db:
            db.execute('INSERT INTO abuse_cases(id,node,target,uuid,created,status,policy,context,ai_status) '
                       'VALUES(?,?,?,?,?,?,?,?,?)', (str(uuid4()), 1, 'p/old', str(uuid4()), old, 'sent',
                       abuse.dump(p), abuse.dump({'reasons': []}), 'disabled'))
        self.assertEqual(self.budget()['outstanding'], 1)
        # Reconciliation cannot assume the orphaned sent case never ran.
        self.assertNotIn('command', self.push(tcp=900))
        self.assertNotIn('command', self.push(tcp=900))
        self.assertEqual(self.budget()['recent'], 1)
        self.assertEqual(self.cases()[-1]['error'], 'node_action_spacing')

    def legacy_task(self, row, *, delivered=None, expires=None, rules=()):
        """Seed an already-admitted automatic reservation, without executing anything."""
        ident = str(uuid4())
        expires = self.clock + abuse.AUTO_TTL if expires is None else expires
        target = control.target_of(row)
        with s.connect(self.path, True) as db:
            policy, _ = abuse.get_policy(db, 1)
            context = abuse.dump({'reasons': [{'rule': key} for key in rules], 'metrics': {}})
            db.execute('INSERT INTO commands(id,node,target,uuid,action,status,created,expires,delivered) '
                       'VALUES(?,?,?,?,?,?,?,?,?)', (ident, 1, target, row['uuid'], 'auto_ban', 'pending',
                       self.clock, expires, delivered))
            db.execute('INSERT INTO abuse_cases(id,node,target,uuid,created,status,policy,context,ai_status) '
                       'VALUES(?,?,?,?,?,?,?,?,?)', (ident, 1, target, row['uuid'], self.clock,
                       'sent' if delivered is not None else 'pending', abuse.dump(policy), context, 'disabled'))
        return dict(id=ident, expires=expires)

    def test_coverage_gap_does_not_allow_picking_one_of_several_suspects(self):
        self.save(self.short_tcp_policy())
        a = dict(self.row, tcp=900)
        b = dict(a, name='other', uuid=str(uuid4()))
        self.push_rows([dict(a, tcp=0), b])
        self.assertNotIn('command', self.push_rows([a, dict(b, tcp=None)]))
        self.assertNotIn('command', self.push_rows([b, a]))
        case, = self.cases()
        self.assertEqual((case['target'], case['status'], case['error']), ('p/ct', 'suppressed', 'shared_anomaly'))
        context = json.loads(case['context'])
        self.assertEqual((context['safety']['qualified_instances'], context['safety']['coverage_potential']), (1, 1))
        self.assertEqual(context['reasons'][0]['coverage']['samples'], 3)

    def test_coverage_first_delivery_needs_current_rule_on_same_instance(self):
        self.save(self.short_tcp_policy(auto_ai=True))
        a = dict(self.row, tcp=900)
        self.push_rows([a])
        task = self.legacy_task(a, rules=('tcp',))
        with s.connect(self.path, True) as db:
            # A first delivery cannot happen through just a valid node heartbeat.
            self.assertIsNone(control.dispatch(db, 1, [s.clean(a)], auto_fresh=True))
        self.assertNotIn('command', self.push_rows([dict(a, tcp=0)]))
        case, = self.cases()
        self.assertEqual((case['status'], case['error'], case['ai_status']),
                         ('cancelled', 'observation_coverage', 'disabled'))
        with s.connect(self.path) as db:
            self.assertIsNone(db.execute('SELECT delivered FROM commands WHERE id=?', (task['id'],)).fetchone()[0])
            self.assertFalse(db.execute("SELECT 1 FROM outbox WHERE kind='abuse:1'").fetchone())
        with self.assertRaises(ValueError):
            self.ack(task, ok=False, error='state_changed')

    def test_coverage_first_delivery_refreshes_matching_legacy_reasons(self):
        self.save(self.short_tcp_policy())
        a = dict(self.row, tcp=900)
        self.push_rows([a])
        task = self.legacy_task(a, rules=('tcp',))
        self.assertEqual(self.push_rows([a])['command']['id'], task['id'])
        case, = self.cases()
        self.assertEqual(case['status'], 'sent')
        reason, = json.loads(case['context'])['reasons']
        self.assertEqual((reason['last'], reason['coverage']['samples']), (self.clock, 2))
        self.assertEqual(self.obs(), 0)

    def test_coverage_migration_cannot_promote_old_rows_into_first_delivery(self):
        self.save(self.short_tcp_policy())
        self.push(tcp=900)
        with s.connect(self.path, True) as db:
            db.execute('ALTER TABLE abuse_observations DROP COLUMN cadence')
            db.execute('ALTER TABLE abuse_observations DROP COLUMN prior_sampled')
        s.init(self.path)
        self.assertNotIn('command', self.push(tcp=900))
        self.assertIn('command', self.push(tcp=900))
        coverage = json.loads(self.cases()[0]['context'])['reasons'][0]['coverage']
        self.assertEqual((coverage['first'], coverage['samples']), (self.clock - 15, 2))

    def test_coverage_cadence_revert_without_report_still_starts_new_segment(self):
        self.save(self.short_tcp_policy())
        self.push(tcp=900)
        with s.connect(self.path, True) as db:
            s.update_node(db, dict(id=1, interval=30))
            s.update_node(db, dict(id=1, interval=15))
        self.assertNotIn('command', self.push(tcp=900))
        self.assertIn('command', self.push(tcp=900))
        reason, = json.loads(self.cases()[0]['context'])['reasons']
        self.assertEqual((reason['hits'], reason['coverage']['max_gap_seconds']), (2, 20))

    def test_coverage_cadence_change_rejects_delta_crossing_config_boundary(self):
        self.save(self.policy('traffic'))
        self.push(sample_span=15, rx_bytes=0, tx_bytes=0)
        self.clock += 20  # No accepted report here: only the admin's interval change.
        with s.connect(self.path, True) as db:
            s.update_node(db, dict(id=1, interval=60))
        self.assertNotIn('command', self.push(advance=40, sample_span=60, rx_bytes=60_000_000_000, tx_bytes=0))
        self.assertNotIn('command', self.push(advance=60, sample_span=60, rx_bytes=1, tx_bytes=0))
        self.assertIn('command', self.push(advance=60, sample_span=60, rx_bytes=51_000_000_000, tx_bytes=0))
        reason, = json.loads(self.cases()[0]['context'])['reasons']
        self.assertEqual((reason['hits'], reason['rx_bytes']), (2, 51_000_000_001))

    def test_coverage_cannot_create_difference_by_discarding_balancing_traffic(self):
        self.save(self.policy('traffic'))
        # This older contiguous delta is too wide for coverage. Counts can be
        # valid for aggregate accounting, so it still vetoes an unsafe decision.
        self.assertNotIn('command', self.push(advance=30, sample_span=30, rx_bytes=0, tx_bytes=100_000_000_000))
        for _ in range(2):
            self.assertNotIn('command', self.push(sample_span=15, rx_bytes=30_000_000_000, tx_bytes=0))
        self.assertEqual(self.cases(), [])  # Difference 40 GB with all measured data, 60 GB without.
        self.assertIn('command', self.push(sample_span=15, rx_bytes=100_000_000_000, tx_bytes=0))

    def test_budget_shared_report_blocks_legacy_first_delivery(self):
        self.save(self.short_tcp_policy())
        a = dict(self.row, tcp=900)
        b = dict(a, name='other', uuid=str(uuid4()))
        self.push_rows([a, b])
        task = self.legacy_task(a)
        with s.connect(self.path) as db:
            pending = db.execute('SELECT * FROM commands WHERE id=?', (task['id'],)).fetchone()
            self.assertIsNotNone(abuse.dispatch_info(db, pending))  # own reservation is not a second action
        self.assertNotIn('command', self.push_rows([b, a]))
        with s.connect(self.path) as db:
            cmd = db.execute('SELECT * FROM commands WHERE id=?', (task['id'],)).fetchone()
            self.assertEqual((cmd['status'], cmd['error'], cmd['delivered']), ('cancelled', 'shared_anomaly', None))
            self.assertEqual(db.execute('SELECT count(*) FROM commands').fetchone()[0], 1)
        case = next(c for c in self.cases() if c['id'] == task['id'])
        self.assertEqual((case['status'], case['error'], case['dispatch_allowed']), ('cancelled', 'shared_anomaly', 0))
        self.assertEqual(json.loads(case['context'])['safety']['phase'], 'first_delivery')
        self.assertEqual(self.budget()['daily'], 1)  # cancellation does not refund admission
        self.assertNotIn('command', self.push_rows([dict(a, tcp=0), b]))

    def test_budget_shared_report_preserves_delivered_id_and_result(self):
        self.save(self.short_tcp_policy())
        a = dict(self.row, tcp=900)
        b = dict(a, name='other', uuid=str(uuid4()))
        self.push_rows([a, b])
        delivered = self.clock
        task = self.legacy_task(a, delivered=delivered)
        queued = self.legacy_task(b)
        # No first delivery for B; A can still retry the same already-issued ID.
        self.assertEqual(self.push_rows([b, a])['command']['id'], task['id'])
        with s.connect(self.path) as db:
            old = db.execute('SELECT * FROM commands WHERE id=?', (task['id'],)).fetchone()
            blocked = db.execute('SELECT * FROM commands WHERE id=?', (queued['id'],)).fetchone()
            self.assertEqual((old['status'], old['delivered']), ('pending', delivered))
            self.assertEqual((blocked['status'], blocked['error'], blocked['delivered']),
                             ('cancelled', 'shared_anomaly', None))
        self.assertEqual(self.ack(task, ok=True, snapshot=abuse.expected_snapshot(task['id'])), {'ok': True})
        self.assertEqual(next(c for c in self.cases() if c['id'] == task['id'])['status'], 'succeeded')

    def test_budget_legacy_first_delivery_blocked_during_expired_ack_grace(self):
        self.save(self.short_tcp_policy())
        a = dict(self.row, tcp=0)
        b = dict(a, name='other', uuid=str(uuid4()))
        self.push_rows([a, b])
        old = self.legacy_task(a, delivered=self.clock, expires=self.clock+15)
        queued = self.legacy_task(b)
        self.assertNotIn('command', self.push_rows([a, b]))  # no current rule hit
        deadline = old['expires'] + control.ACK_GRACE
        with s.connect(self.path) as db:
            expired = db.execute('SELECT * FROM commands WHERE id=?', (old['id'],)).fetchone()
            blocked = db.execute('SELECT * FROM commands WHERE id=?', (queued['id'],)).fetchone()
            self.assertEqual(expired['status'], 'expired')
            self.assertIsNotNone(expired['delivered'])
            self.assertEqual((blocked['status'], blocked['error'], blocked['delivered']),
                             ('cancelled', 'auto_action_unresolved', None))
            self.assertEqual(abuse.safety_budget(db, 1, deadline-1)['outstanding'], 1)
            boundary = abuse.safety_budget(db, 1, deadline)
            self.assertEqual((boundary['outstanding'], boundary['recent'], boundary['daily']), (0, 2, 2))
        self.clock = deadline-1
        self.assertEqual(self.ack(old, ok=False, error='snapshot_failed'), {'ok': True})
        self.assertEqual(self.budget()['outstanding'], 0)
        self.assertEqual(self.budget()['daily'], 2)

    def test_budget_legacy_first_delivery_rechecks_other_reservations(self):
        self.save(self.short_tcp_policy())
        a = dict(self.row, tcp=900)
        b = dict(a, name='other', uuid=str(uuid4()), tcp=0)
        self.push_rows([a, b])
        cmd = self.push_rows([a, b])['command']
        self.ack(cmd, ok=False, error='snapshot_failed')
        queued = self.legacy_task(b)
        with s.connect(self.path) as db:
            pending = db.execute('SELECT * FROM commands WHERE id=?', (queued['id'],)).fetchone()
            self.assertIsNone(abuse.dispatch_info(db, pending))  # first-delivery backstop
        # An older reservation is not entitled to first delivery just because
        # it has a case ID; a completed failure on this node still spends budget.
        self.assertNotIn('command', self.push_rows([dict(a, tcp=0), b]))
        case = next(c for c in self.cases() if c['id'] == queued['id'])
        self.assertEqual((case['status'], case['error']), ('cancelled', 'node_action_spacing'))
        self.assertEqual(self.budget()['daily'], 2)

    def test_budget_suppression_history_can_be_purged_without_counting_as_action(self):
        self.save(self.short_tcp_policy())
        a = dict(self.row, tcp=900)
        b = dict(a, name='other', uuid=str(uuid4()))
        self.push_rows([a, b])
        self.assertNotIn('command', self.push_rows([a, b]))
        self.assertEqual(len(self.cases()), 2)
        self.assertEqual(self.budget()['daily'], 0)
        scope = dict(node=1, start=self.clock-30, end=self.clock+1)
        with s.connect(self.path, True) as db:
            preview = storage.preview(db, scope)
            self.assertEqual(preview['counts']['abuse_cases'], 2)
            storage.purge(db, dict(scope, counts=preview['counts'], confirm='清除历史'))
        self.assertEqual(self.cases(), [])
        self.assertEqual(self.budget()['daily'], 0)
        self.push_rows([a, b])
        self.assertNotIn('command', self.push_rows([a, b]))
        self.clock += abuse.NODE_DAILY_WINDOW + 1
        with s.connect(self.path, True) as db:
            abuse.maintain(db, self.clock, 1)
        self.assertEqual(self.cases(), [])
        self.assertEqual(self.budget()['daily'], 0)

    def test_budget_failure_rolls_back_instead_of_admitting_work(self):
        self.save(self.short_tcp_policy())
        self.assertNotIn('command', self.push(tcp=900))
        with patch('audit.abuse.safety_budget', side_effect=RuntimeError('synthetic budget failure')):
            with self.assertRaises(RuntimeError):
                self.push(tcp=900)
        self.assertEqual(self.cases(), [])
        self.assertEqual(self.obs(), 1)
        with s.connect(self.path) as db:
            self.assertEqual(db.execute('SELECT count(*) FROM commands').fetchone()[0], 0)

    def test_defaults_and_validation(self):
        self.assertFalse(abuse.default_policy()['enabled'])
        for _ in range(20):
            self.assertNotIn('command', self.push(tcp=9999))
        self.assertEqual(self.obs(),0)
        self.assertEqual(self.cases(),[])
        p=self.policy('tcp')
        with self.assertRaises(ValueError): self.save(p,confirm='wrong')
        for field,value in [('window_minutes',0),('window_minutes',1441),('threshold',False),('observations',-1)]:
            invalid=copy.deepcopy(p); invalid['rules']['tcp'][field]=value
            with self.assertRaises(ValueError): self.save(invalid)
        self.assertEqual(self.save(p),{'policy':p})
        with s.connect(self.path) as db:
            nodes={n['id']:n for n in s.dashboard(db)['nodes']}
            self.assertEqual(nodes[1]['abuse_policy'],p)
            self.assertFalse(nodes[2]['abuse_policy']['enabled'])

    def test_new_connection_strict_observations_and_duplicate_samples(self):
        self.save(self.policy('new_tcp'))
        for _ in range(15):
            self.assertNotIn('command', self.push(new_tcp=500,sample_span=15))
        self.assertEqual(self.obs(),15)
        self.assertNotIn('command',self.push(advance=0,new_tcp=500,sample_span=15))
        self.assertEqual(self.obs(),15)
        result=self.push(new_tcp=500,sample_span=15)
        cmd=result['command']
        self.assertEqual(cmd['action'],'auto_ban')
        self.assertEqual(cmd['uuid'],self.row['uuid'])
        self.assertFalse(cmd['inspect'])
        reason=json.loads(self.cases()[0]['context'])['reasons'][0]
        self.assertEqual((reason['rule'],reason['hits'],reason['observations'],reason['value']),('new_tcp',16,15,500))
        self.assertEqual(self.obs(),0)
        self.assertEqual(self.push(new_tcp=600,sample_span=15)['command']['id'],cmd['id'])
        self.assertEqual(len(self.cases()),1)

    def test_tcp_and_sources_strict_threshold_per_window(self):
        for key,field,limit in [('tcp','tcp',800),('src','src_count',100),('dst','dst_count',100)]:
            with self.subTest(rule=key):
                p=self.policy(key)
                p['rules'][key]['observations']=2
                p['rules'][key]['window_minutes']=1
                self.save(p)
                self.row['uuid']=str(uuid4())
                for _ in range(3): self.assertNotIn('command',self.push(**{field:limit}))
                for _ in range(2): self.assertNotIn('command',self.push(**{field:limit+1}))
                # Previous two hot readings have aged out of the one-minute window.
                self.assertNotIn('command',self.push(advance=61,**{field:limit+1}))
                self.assertNotIn('command',self.push(**{field:limit+1}))
                cmd=self.push(**{field:limit+1})['command']
                self.assertEqual(json.loads(self.cases()[-1]['context'])['reasons'][0]['hits'],3)
                self.ack(cmd,ok=False,error='snapshot_failed')
                # Each independent rule still has to respect node spacing.
                self.clock += abuse.NODE_ACTION_WINDOW

    def test_default_ip_observations_thirty_is_not_enough(self):
        self.save(self.policy('src'))
        for _ in range(30): self.assertNotIn('command',self.push(src_count=101))
        self.assertEqual(self.push(src_count=101)['command']['action'],'auto_ban')

    def test_normalized_address_counts_do_not_trigger_ip_rules(self):
        p = self.policy('src')
        p['rules']['dst']['enabled'] = True
        for key in ('src', 'dst'):
            p['rules'][key].update(threshold=1, observations=1)
        self.save(p)
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            mapped_peer_fixture(root)
            for details in (False, True, False):
                profile = agent.tcp_profile(33, root, details)
                self.assertEqual(self.push(**profile), {'interval': 15})
        self.assertEqual(self.cases(), [])
        self.assertEqual(self.obs(), 3)

    def report_delayed_measurement(self, sampler, end, span, lag, rx):
        # The real collect/run path supplies sampled; only Incus and the
        # synthetic measured values are replaced. Process/HTTP lag changes
        # controller receive time without changing the true collection epoch.
        self.clock = end
        delivered = []

        def measure(entries, member, now):
            self.assertEqual(now, end)
            self.clock += lag
            return [dict(self.row, rx_bytes=rx, tx_bytes=0, sample_span=span)]

        def post(url, path, token, payload):
            self.assertEqual(path, '/api/v1/report')
            with s.connect(self.path, True) as db:
                result = s.report(db, token, payload, response=True)
            delivered.append(result)
            return result

        host = agent.HostSampler()
        with patch('agent.time.time', side_effect=lambda: self.clock), \
                patch('agent.time.monotonic', side_effect=lambda: self.clock), \
                patch('agent.incus_get', side_effect=[{'environment': {}}, []]), \
                patch.object(sampler, 'measure', side_effect=measure), patch.object(host, 'collect', return_value={}), \
                patch('agent.post', side_effect=post), patch('agent.cached_control_result', return_value=None), \
                patch('builtins.print'):
            agent.run(sampler, host, dict(url='https://controller.invalid', token=self.token), once=True)
        self.assertEqual(len(delivered), 1)
        return delivered[0]

    def test_variable_collection_latency_does_not_include_straddling_delta(self):
        p = self.policy('traffic')
        p['rules']['traffic'].update(window_minutes=1, threshold_gb=1)
        self.save(p)
        start = self.clock
        sampler = agent.Sampler('/fake/socket')
        self.assertEqual(self.report_delayed_measurement(sampler, start+50, 30, 10, 600_000_000), {'interval': 15})
        self.assertEqual(self.report_delayed_measurement(sampler, start+75, 25, 0, 0), {'interval': 15})
        self.assertEqual(self.report_delayed_measurement(sampler, start+90, 15, 0, 600_000_000), {'interval': 15})
        self.assertEqual(self.cases(), [])
        with s.connect(self.path) as db:
            self.assertEqual([tuple(r) for r in db.execute('SELECT sampled,span,rx FROM abuse_observations ORDER BY sampled')],
                             [(start+50, 30, 600_000_000), (start+75, 25, 0), (start+90, 15, 600_000_000)])

    def test_variable_collection_latency_keeps_nonoverlapping_deltas(self):
        p = self.policy('traffic')
        p['rules']['traffic'].update(window_minutes=1, threshold_gb=1)
        self.save(p)
        start = self.clock
        sampler = agent.Sampler('/fake/socket')
        self.assertEqual(self.report_delayed_measurement(sampler, start+15, 15, 4, 600_000_000), {'interval': 15})
        cmd = self.report_delayed_measurement(sampler, start+30, 15, 0, 600_000_000)['command']
        self.assertEqual(cmd['action'], 'auto_ban')
        reason = json.loads(self.cases()[0]['context'])['reasons'][0]
        self.assertEqual((reason['rx_bytes'], reason['first'], reason['last']), (1_200_000_000, start+15, start+30))

    def test_stale_report_never_retries_autoban_or_cancels_pending_identity(self):
        p = self.policy('tcp')
        p['rules']['tcp']['observations'] = 1
        self.save(p)
        self.push(tcp=900)
        cmd = self.push(tcp=900)['command']
        sampled = self.clock
        stale = dict(self.row, uuid=str(uuid4()), status='Stopped', auto_ban_capable=False)
        for stamp in (sampled, sampled-1, sampled+600):
            self.assertEqual(self.push(sampled=stamp, row=stale), {'interval': 15})
            self.assertEqual(self.cases()[0]['status'], 'sent')
            self.assertEqual(self.cases()[0]['dispatch_allowed'], 1)
        self.assertEqual(self.push(tcp=900)['command']['id'], cmd['id'])
        self.assertEqual(len(self.cases()), 1)

    def test_traffic_difference_and_window_boundary(self):
        self.save(self.policy('traffic'))
        self.assertNotIn('command',self.push(rx_bytes=60_000_000_000,tx_bytes=10_000_000_000,sample_span=15))
        cmd=self.push(rx_bytes=1,tx_bytes=0,sample_span=15)['command']
        reason=json.loads(self.cases()[0]['context'])['reasons'][0]
        self.assertEqual((reason['rx_bytes'],reason['tx_bytes']), (60_000_000_001,10_000_000_000))
        self.ack(cmd,ok=False,error='snapshot_failed')
        p=self.policy('traffic'); p['rules']['traffic']['window_minutes']=1
        self.save(p); self.row['uuid']=str(uuid4())
        self.assertNotIn('command',self.push(rx_bytes=30_000_000_000,tx_bytes=0,sample_span=15))
        self.assertNotIn('command',self.push(advance=61,rx_bytes=25_000_000_000,tx_bytes=0,sample_span=61))
        # This 61-second delta straddles the cutoff and is excluded in full.
        self.assertNotIn('command',self.push(rx_bytes=26_000_000_000,tx_bytes=0,sample_span=15))
        self.assertEqual(len(self.cases()),1)

    def test_missing_span_identity_replacement_and_node_isolation(self):
        p=self.policy('new_tcp'); p['rules']['new_tcp']['observations']=2; self.save(p)
        for _ in range(5): self.assertNotIn('command',self.push(new_tcp=900))
        for _ in range(2): self.assertNotIn('command',self.push(new_tcp=900,sample_span=15))
        old=self.row['uuid']; self.row['uuid']=str(uuid4())
        self.assertNotIn('command',self.push(new_tcp=900,sample_span=15))
        with s.connect(self.path) as db:
            self.assertEqual(db.execute('SELECT count(*) FROM abuse_observations WHERE uuid=?',(old,)).fetchone()[0],0)
        for _ in range(5): self.assertNotIn('command',self.push(token=self.other,new_tcp=900,sample_span=15))
        self.assertEqual(self.cases(),[])
        # No opt-in on Agent means no observations or operations, even where
        # the main controller policy is enabled.
        for _ in range(5): self.assertNotIn('command',self.push(auto_ban_capable=False,new_tcp=900,sample_span=15))
        self.assertEqual(self.obs(),0)
        self.assertNotIn('command',self.push(sampled=self.clock-600,new_tcp=900,sample_span=15))
        self.assertNotIn('command',self.push(demo=True,new_tcp=900,sample_span=15))

    def test_result_snapshot_required_authenticated_idempotent_notification(self):
        p=self.policy('tcp',auto_ai=True); p['rules']['tcp']['observations']=1; self.save(p)
        self.push(tcp=801); cmd=self.push(tcp=900)['command']
        self.assertTrue(cmd['inspect'])
        with self.assertRaises(ValueError): self.ack(cmd,ok=True)
        with self.assertRaises(ValueError): self.ack(cmd,ok=True,snapshot='bad')
        with self.assertRaises(s.Denied), s.connect(self.path,True) as db:
            control.result(db,self.other,dict(id=cmd['id'],ok=True,snapshot=abuse.expected_snapshot(cmd['id'])))
        payload=dict(ok=True,snapshot=abuse.expected_snapshot(cmd['id']),inspection_error='inspection_disabled')
        self.assertEqual(self.ack(cmd,**payload),{'ok':True})
        self.assertEqual(self.ack(cmd,**payload),{'ok':True})
        case=self.cases()[0]
        self.assertEqual((case['status'],case['snapshot'],case['ai_status'],case['inspection_error']),
                         ('succeeded',payload['snapshot'],'pending','inspection_disabled'))
        with s.connect(self.path) as db:
            msg=db.execute("SELECT body FROM outbox WHERE kind='abuse:1'").fetchall()
            self.assertEqual(len(msg),1)
            self.assertIn('TCP 已建立连接峰值 900',msg[0][0])
            self.assertIn(payload['snapshot'],msg[0][0])
            summary=s.dashboard(db)['nodes'][-1]['abuse_cases'][0]
            self.assertNotIn('evidence',summary)
            self.assertEqual(summary['status'],'succeeded')

    def test_disable_prevents_retry_accepts_inflight_result_and_no_new_ai(self):
        p=self.policy('tcp',auto_ai=True,telegram_details=False); p['rules']['tcp']['observations']=1; self.save(p)
        self.push(tcp=900); cmd=self.push(tcp=900)['command']
        p['enabled']=False; self.save(p)
        self.assertNotIn('command',self.push(tcp=900))
        self.ack(cmd,ok=True,snapshot=abuse.expected_snapshot(cmd['id']))
        self.assertEqual(self.cases()[0]['ai_status'],'unavailable')
        with s.connect(self.path) as db:
            text=db.execute("SELECT body FROM outbox WHERE kind='abuse:1'").fetchone()[0]
            self.assertNotIn('峰值',text); self.assertNotIn('保留快照',text)
        self.assertEqual(self.obs(),0)

    def test_policy_change_reset_history_purge_and_rebind(self):
        p=self.policy('tcp'); p['rules']['tcp']['observations']=2; self.save(p)
        self.push(tcp=900); self.push(tcp=900)
        self.save(p)
        self.assertNotIn('command',self.push(tcp=900))
        self.assertEqual(self.obs(),1)
        scope=dict(node=1,start=self.clock-300,end=self.clock+1)
        with s.connect(self.path,True) as db:
            preview=storage.preview(db,scope)
            storage.purge(db,dict(scope,counts=preview['counts'],confirm='清除历史'))
        self.assertEqual(self.obs(),0)
        with s.connect(self.path,True) as db:
            s.rebind(db,dict(id=1,confirm='Test node'))
            self.assertFalse(abuse.get_policy(db,1)[0]['enabled'])

    def test_repeated_synthetic_reports_without_real_delivery_do_not_ban(self):
        p=self.policy('tcp'); p['rules']['tcp']['observations']=1; self.save(p)
        for _ in range(3): self.assertNotIn('command',self.push(demo=True,tcp=900))
        self.assertEqual(self.cases(),[])
        self.assertEqual(self.obs(),0)


class AbuseAPI(unittest.TestCase):
    def test_admin_auth_and_demo_safety(self):
        from controller import Controller
        for demo in (False, True):
            with self.subTest(demo=demo), tempfile.TemporaryDirectory() as directory, \
                    Controller(Path(directory)/'test.db','test',0,{},demo=demo) as api:
                with s.connect(api.path,True) as db:
                    token=s.enroll(db,s.issue(db,'node'))
                thread=threading.Thread(target=api.serve_forever,daemon=True); thread.start()
                cookie=None
                def post(route,payload,status,*,admin=False,agent=False,csrf=True):
                    nonlocal cookie
                    headers={'Content-Type':'application/json'}
                    if admin and cookie: headers['Cookie']=cookie
                    if admin and csrf: headers['X-Audit']='1'
                    if agent: headers['Authorization']='Bearer '+token
                    conn=http.client.HTTPConnection('127.0.0.1',api.server_port,timeout=5)
                    try:
                        conn.request('POST','/api/v1/'+route,json.dumps(payload),headers)
                        res=conn.getresponse(); body=json.load(res)
                        self.assertEqual(res.status,status,body)
                        if res.getheader('Set-Cookie'): cookie=res.getheader('Set-Cookie').split(';')[0]
                        return body
                    finally: conn.close()
                try:
                    p=abuse.default_policy() | {'enabled':True}
                    with s.connect(api.path) as db:
                        revision = db.execute('SELECT management_revision FROM nodes WHERE id=1').fetchone()[0]
                    request=dict(id=1,policy=p,confirm='node',node_revision=revision)
                    post('abuse/policy',request,401,admin=True)
                    post('login',{'username': 'incus', 'password':'test'},200,admin=True)
                    post('abuse/policy',request,401,agent=True)
                    post('abuse/policy',request,401,admin=True,csrf=False)
                    post('abuse/policy',request,400 if demo else 200,admin=True)
                    with s.connect(api.path) as db:
                        revision = db.execute('SELECT management_revision FROM nodes WHERE id=1').fetchone()[0]
                    post('control',dict(id=1,node_revision=revision,target='p/ct',uuid=str(uuid4()),action='auto_ban',confirm='p/ct'),400,admin=True)
                finally:
                    api.shutdown(); thread.join(timeout=5)


if __name__ == '__main__':
    unittest.main()
