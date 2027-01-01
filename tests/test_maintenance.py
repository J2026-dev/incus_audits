"""Synthetic maintenance hold tests: local SQLite only, no agent or network."""
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
from uuid import uuid4

from audit import abuse, control, maintenance, store as s


class Maintenance(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.path = Path(tmp.name) / 'maintenance.sqlite'
        self.ts = 1800000000
        clock = patch('audit.store.now', side_effect=lambda: self.ts)
        clock.start()
        self.addCleanup(clock.stop)
        s.init(self.path)
        with s.connect(self.path, True) as db:
            self.token = s.enroll(db, s.issue(db, 'node'))
            self.other_token = s.enroll(db, s.issue(db, 'other'))
        self.a = dict(project='p', name='a', uuid=str(uuid4()), status='Running', ban=False,
                      ban_capable=True, auto_ban_capable=True, tcp=900)
        self.b = dict(self.a, name='b', uuid=str(uuid4()), tcp=0)
        self.reason = 'private maintenance memo'

    def report(self, *rows, advance=15, token=None, deliver_abuse=True, lag=0):
        self.ts += advance
        with s.connect(self.path, True) as db:
            return s.report(db, token or self.token, dict(instances=list(rows), version='test',
                            arch='test', sampled=self.ts - lag), response=True, deliver_abuse=deliver_abuse)

    def hold(self, row=None, *, minutes=20, node=1, **override):
        data = dict(node=node, minutes=minutes, reason=self.reason,
                    target=control.target_of(row) if row else None, uuid=row['uuid'] if row else None)
        with s.connect(self.path, True) as db:
            return maintenance.configure(db, dict(data, **override))

    def policy(self, *, auto_ai=False):
        policy = abuse.default_policy()
        for name, rule in policy['rules'].items():
            rule['enabled'] = name == 'tcp'
        policy.update(enabled=True, auto_ai=auto_ai)
        policy['rules']['tcp']['observations'] = 1
        with s.connect(self.path, True) as db:
            abuse.configure(db, dict(id=1, confirm='node', policy=policy))
        return policy

    def state(self):
        with s.connect(self.path) as db:
            nodes = s.dashboard(db)['nodes']
        return next(n for n in nodes if n['id'] == 1)

    def records(self, query, *args):
        with s.connect(self.path) as db:
            return [dict(r) for r in db.execute(query, args)]

    def obs(self):
        return [r['uuid'] for r in self.records('SELECT uuid FROM abuse_observations ORDER BY sampled,uuid')]

    def reserve(self, row, policy):
        # Simulate a legacy/restored reservation (or one racing a late unban
        # ACK after the unban command expired). Never run a real command.
        ident = str(uuid4())
        with s.connect(self.path, True) as db:
            db.execute('INSERT INTO commands(id,node,target,uuid,action,status,created,expires,delivered) '
                       'VALUES(?,?,?,?,?,?,?,?,?)', (ident, 1, control.target_of(row), row['uuid'], 'auto_ban',
                                                     'pending', self.ts, self.ts+600, None))
            db.execute('INSERT INTO abuse_cases(id,node,target,uuid,created,status,policy,context,ai_status) '
                       'VALUES(?,?,?,?,?,?,?,?,?)', (ident, 1, control.target_of(row), row['uuid'], self.ts,
                                                    'pending', json.dumps(policy),
                                                    '{"reasons":[],"metrics":{}}',
                                                    'pending' if policy['auto_ai'] else 'disabled'))
        return ident

    def ack(self, ident, ok=True, **extra):
        with s.connect(self.path, True) as db:
            return control.result(db, self.token, dict(id=ident, ok=ok, **extra))

    def enqueue(self, row, action):
        target = control.target_of(row)
        with s.connect(self.path, True) as db:
            return control.enqueue(db, dict(id=1, target=target, uuid=row['uuid'], confirm=target, action=action))['id']

    def test_validation_and_node_hold_before_first_report(self):
        with self.assertRaises(ValueError):
            self.hold(self.a)
        for invalid in (dict(node=True), dict(node=99), dict(minutes=True), dict(minutes=-1), dict(minutes=1441),
                        dict(target='p/a'), dict(uuid=self.a['uuid']), dict(reason=7), dict(reason='   '),
                        dict(reason='bad\ntext'), dict(reason='x'*257), dict(extra=1)):
            with self.subTest(invalid=invalid), self.assertRaises(ValueError):
                self.hold(**invalid)
        self.assertIsNone(self.state()['maintenance'])
        self.hold(minutes=1440)
        hold = dict(until=self.ts + 86400, reason=self.reason, source='admin',
                    admin_until=self.ts + 86400, unban_until=None)
        self.policy()
        self.assertNotIn('command', self.report(self.a))
        self.assertNotIn('command', self.report(self.a))
        self.assertEqual(self.obs(), [])
        self.assertEqual(self.state()['maintenance'], hold)
        self.assertIsNone(self.state()['instances'][0]['maintenance'])
        self.hold(minutes=0, reason='')
        self.assertIsNone(self.state()['maintenance'])
        self.assertNotIn('command', self.report(self.a))
        self.assertEqual(self.report(self.a)['command']['uuid'], self.a['uuid'])

    def test_instance_scope_validation_reset_and_fresh_evidence_after_clear(self):
        self.policy()
        self.report(self.a, self.b)
        other = dict(self.a, name='dup')
        self.report(self.a, other, self.b)
        with self.assertRaises(ValueError):
            self.hold(self.a)  # UUID is not unique even though target is.
        self.report(self.a, self.b)
        with self.assertRaises(ValueError):
            self.hold(self.a, uuid=str(uuid4()))
        self.assertIn(self.a['uuid'], self.obs())
        self.hold(self.a)
        self.assertEqual(set(self.obs()), {self.b['uuid']})
        state = self.state()
        self.assertIsNone(state['maintenance'])
        self.assertEqual(state['instances'][0]['maintenance']['reason'], self.reason)
        self.assertIsNone(state['instances'][1]['maintenance'])
        for _ in range(3):
            self.assertNotIn('command', self.report(self.a, self.b))
        self.assertEqual(set(self.obs()), {self.b['uuid']})
        self.hold(self.a, minutes=0)
        self.assertNotIn('command', self.report(self.a, self.b))
        self.assertEqual(self.report(self.a, self.b)['command']['uuid'], self.a['uuid'])

    def test_hot_held_peer_does_not_bypass_shared_anomaly_guard(self):
        self.policy()
        self.report(dict(self.a, tcp=0), self.b)
        self.hold(self.a)
        b = dict(self.b, tcp=900)
        self.assertNotIn('command', self.report(self.a, b))
        self.assertNotIn('command', self.report(self.a, b))
        cases = self.records('SELECT * FROM abuse_cases')
        self.assertEqual([(r['uuid'], r['error']) for r in cases], [(b['uuid'], 'shared_anomaly')])
        self.assertNotIn(self.a['uuid'], self.obs())
        # An unrelated hot peer is still eligible if the held instance is quiet.
        self.assertEqual(self.report(dict(self.a, tcp=0), b)['command']['uuid'], b['uuid'])

    def test_pending_cancellation_on_set_and_each_report(self):
        policy = self.policy(auto_ai=True)
        self.report(self.a, self.b)
        pending = self.reserve(self.a, policy)
        self.hold(self.a)
        self.assertEqual(self.records('SELECT status,error,delivered FROM commands WHERE id=?', pending),
                         [dict(status='cancelled', error='maintenance_hold', delivered=None)])
        self.assertEqual(self.records('SELECT status,dispatch_allowed,ai_status FROM abuse_cases WHERE id=?', pending),
                         [dict(status='cancelled', dispatch_allowed=0, ai_status='unavailable')])
        with self.assertRaises(ValueError):
            self.ack(pending)
        late = self.reserve(self.a, policy)
        with s.connect(self.path, True) as db:
            db.execute('INSERT INTO abuse_observations(node,uuid,target,sampled,tcp) VALUES(?,?,?,?,?)',
                       (1, self.a['uuid'], 'p/a', self.ts, 900))
        self.assertNotIn('command', self.report(self.a, self.b, deliver_abuse=False))
        self.assertNotIn(self.a['uuid'], self.obs())
        self.assertEqual(self.records('SELECT status,error FROM commands WHERE id=?', late),
                         [dict(status='cancelled', error='maintenance_hold')])
        self.hold(self.a, minutes=0)
        self.assertNotIn('command', self.report(self.a, self.b))
        with s.connect(self.path) as db:
            self.assertEqual(abuse.safety_budget(db, 1, self.ts)['daily'], 2)
        self.assertEqual(self.records("SELECT * FROM outbox WHERE kind='abuse:1'"), [])

    def test_sent_task_not_retried_or_falsely_cancelled_and_late_ack_matches(self):
        self.policy()
        self.report(self.a)
        result = self.report(self.a)['command']
        delivered = self.ts
        self.hold()
        self.assertNotIn('command', self.report(self.a))
        self.assertEqual(self.records('SELECT status,delivered FROM commands WHERE id=?', result['id']),
                         [dict(status='pending', delivered=delivered)])
        self.assertEqual(self.records('SELECT status,dispatch_allowed FROM abuse_cases WHERE id=?', result['id']),
                         [dict(status='sent', dispatch_allowed=0)])
        self.hold(minutes=0)
        self.assertNotIn('command', self.report(self.a))  # clear is not a retry authorization
        self.assertNotIn('command', self.report(self.a, advance=result['expires'] - self.ts))
        self.assertEqual(self.ack(result['id'], snapshot=abuse.expected_snapshot(result['id'])), {'ok': True})
        self.assertEqual(self.records('SELECT status FROM commands WHERE id=?', result['id']), [dict(status='succeeded')])
        with s.connect(self.path) as db:
            for table, column in (('abuse_cases', 'context'), ('outbox', 'body'), ('logs', 'action')):
                self.assertFalse(any(self.reason in r[0] for r in db.execute(f'SELECT {column} FROM {table}')))

    def test_unban_hold_separate_failed_and_duplicate_acks_and_manual_actions(self):
        policy = self.policy()
        banned = dict(self.a, ban=True, status='Stopped')
        self.report(banned, self.b)
        self.hold(self.a, minutes=60)
        failed = self.enqueue(banned, 'unban')
        self.assertEqual(self.report(banned)['command']['id'], failed)
        self.ack(failed, ok=False, error='unban_failed')
        self.assertEqual([r['source'] for r in self.records('SELECT source FROM maintenance_holds')], ['admin'])
        unban = self.enqueue(banned, 'unban')
        self.assertEqual(self.report(banned)['command']['id'], unban)
        # Let the unban expire while remaining in ACK grace so an older
        # unban ACK can race a newer automatic reservation on this identity.
        expires = self.records('SELECT expires FROM commands WHERE id=?', unban)[0]['expires']
        self.hold(self.a, minutes=0)
        self.assertNotIn('command', self.report(banned, advance=expires - self.ts))
        queued = self.reserve(self.a, policy)
        self.ack(unban)
        first = self.state()['instances'][0]['maintenance']
        self.assertEqual((first['source'], first['until']), ('unban', self.ts + maintenance.UNBAN_HOLD_SECONDS))
        self.assertIsNone(first['admin_until'])
        self.assertEqual(first['unban_until'], first['until'])
        self.assertEqual(self.records('SELECT status FROM commands WHERE id=?', queued), [dict(status='cancelled')])
        self.hold(self.a, minutes=60)
        later_admin = self.state()['instances'][0]['maintenance']
        self.assertEqual(later_admin['source'], 'admin')
        self.assertEqual(later_admin['admin_until'], later_admin['until'])
        self.assertEqual(later_admin['unban_until'], first['until'])
        self.hold(self.a, minutes=0)
        self.assertEqual(self.state()['instances'][0]['maintenance'], first)
        self.hold(self.a, minutes=1)
        self.assertEqual(self.state()['instances'][0]['maintenance'], dict(first, admin_until=self.ts + 60))
        self.hold(self.a, minutes=0)
        self.assertEqual(self.state()['instances'][0]['maintenance'], first)
        self.hold(self.a, minutes=1)
        self.assertNotIn('command', self.report(self.a, advance=60))
        # An expired admin hold stops projecting immediately, before cleanup.
        self.assertEqual(self.state()['instances'][0]['maintenance'], first)
        self.assertEqual(self.ack(unban), {'ok': True})
        self.assertEqual(self.state()['instances'][0]['maintenance'], first)
        self.assertEqual(self.obs(), [])
        manual_ban = self.enqueue(self.a, 'ban')
        response = self.report(self.a)['command']
        self.assertEqual(response['id'], manual_ban)
        self.assertNotIn(self.reason, json.dumps(response))
        self.ack(manual_ban)
        self.ts = first['until']
        with s.connect(self.path, True) as db:
            maintenance.maintain(db, self.ts)
        self.assertIsNone(self.state()['instances'][0]['maintenance'])
        self.assertEqual(self.ack(unban), {'ok': True})
        self.assertEqual(self.records('SELECT * FROM maintenance_holds'), [])

    def test_late_unban_ack_binds_to_delivered_identity_not_replacement(self):
        banned = dict(self.a, ban=True, status='Stopped')
        self.report(banned)
        unban = self.enqueue(banned, 'unban')
        self.assertEqual(self.report(banned)['command']['id'], unban)
        expires = self.records('SELECT expires FROM commands WHERE id=?', unban)[0]['expires']
        replacement = dict(self.a, uuid=str(uuid4()))
        self.assertNotIn('command', self.report(replacement, advance=expires - self.ts))
        self.assertEqual(self.ack(unban), {'ok': True})
        self.assertIsNone(self.state()['instances'][0]['maintenance'])
        self.assertEqual(self.records('SELECT uuid,target,source FROM maintenance_holds'),
                         [dict(uuid=banned['uuid'], target=control.target_of(banned), source='unban')])

    def test_manual_clear_does_not_admit_inflight_maintenance_sample(self):
        self.policy()
        self.report(self.a)
        self.hold()  # Node-wide rather than instance scope.
        self.report(self.a)
        self.ts += 10
        self.hold(minutes=0)
        self.assertNotIn('command', self.report(self.a, advance=5, lag=10))
        self.assertEqual(self.obs(), [])
        self.assertNotIn('command', self.report(self.a, advance=5))
        self.assertEqual(self.report(self.a)['command']['uuid'], self.a['uuid'])

    def test_expiry_fences_only_automatic_traffic_even_after_cleanup(self):
        p = abuse.default_policy()
        p['enabled'] = True
        for key, rule in p['rules'].items():
            rule['enabled'] = key == 'traffic'
        p['rules']['traffic']['threshold_gb'] = 1
        with s.connect(self.path, True) as db:
            abuse.configure(db, dict(id=1, confirm='node', policy=p))
        zero = dict(self.a, sample_span=15, rx_bytes=0, tx_bytes=0)
        high = dict(zero, rx_bytes=1_100_000_000)
        self.report(zero)
        self.ts += 5
        self.hold(self.a, minutes=1)
        self.report(zero, advance=10)
        for _ in range(3):
            self.report(zero)
        # The hold ends at +65 between samples at +60 and +75.
        self.ts += 5
        with s.connect(self.path, True) as db:
            maintenance.maintain(db, self.ts)
        self.assertEqual(self.records('SELECT * FROM maintenance_holds'), [])
        self.assertNotIn('command', self.report(high, advance=10))
        self.assertEqual(self.records('SELECT span,rx,tx FROM abuse_observations'),
                         [dict(span=None, rx=None, tx=None)])
        self.assertEqual(sum(r['rx'] or 0 for r in self.records('SELECT rx FROM hourly')), high['rx_bytes'])
        self.assertNotIn('command', self.report(zero))
        self.assertEqual(self.report(high)['command']['uuid'], self.a['uuid'])

    def test_recovering_abnormal_peer_vetoes_without_admitting_old_hits(self):
        self.policy()
        busy = dict(self.b, tcp=900)
        self.report(self.a, self.b)
        self.ts += 1
        self.hold(self.a, minutes=1)
        self.report(self.a, self.b, advance=14)
        self.report(self.a, self.b)
        self.report(self.a, self.b)
        self.report(self.a, busy)
        # No periodic cleanup: the natural cutoff must still take effect.
        self.assertNotIn('command', self.report(self.a, busy))
        cases = self.records('SELECT uuid,status,error,context FROM abuse_cases')
        self.assertEqual([(r['uuid'], r['status'], r['error']) for r in cases],
                         [(busy['uuid'], 'suppressed', 'shared_anomaly')])
        self.assertEqual(json.loads(cases[0]['context'])['safety']['held_potential'], 1)
        self.assertEqual(self.records('SELECT * FROM abuse_admissions'), [])
        self.assertEqual(self.report(dict(self.a, tcp=0), busy)['command']['uuid'], busy['uuid'])

    def test_epoch_and_identity_isolation_and_cleanup(self):
        self.report(self.a)
        self.hold(self.a)
        replacement = dict(self.a, uuid=str(uuid4()))
        self.policy()
        self.assertNotIn('command', self.report(replacement))
        self.assertIsNone(self.state()['instances'][0]['maintenance'])
        self.assertEqual(self.report(replacement)['command']['uuid'], replacement['uuid'])
        self.hold(replacement)
        self.hold(replacement, minutes=0)
        self.assertEqual(len(self.records('SELECT * FROM maintenance_boundaries')), 1)
        self.hold()
        self.report(self.a, token=self.other_token)
        with s.connect(self.path, True) as db:
            old_epoch = db.execute('SELECT host_epoch FROM nodes WHERE id=1').fetchone()[0]
            self.assertEqual(maintenance.active_scopes(db, 2, self.ts), set())
            pairing = s.rebind(db, dict(id=1, confirm='node'))
            self.assertIn(maintenance.NODE_SCOPE, maintenance.active_scopes(db, 1, self.ts))
            old_token = self.token
            self.token = s.enroll(db, pairing)
        self.assertEqual(self.records('SELECT * FROM maintenance_boundaries'), [])
        with self.assertRaises(s.Denied):
            self.report(self.a, token=old_token)
        self.report(self.a)
        self.assertIsNone(self.state()['maintenance'])
        self.assertIsNone(self.state()['instances'][0]['maintenance'])
        with s.connect(self.path, True) as db:
            self.assertNotEqual(db.execute('SELECT host_epoch FROM nodes WHERE id=1').fetchone()[0], old_epoch)
            maintenance.maintain(db, self.ts)
        self.assertEqual(self.records('SELECT * FROM maintenance_holds'), [])


if __name__ == '__main__':
    unittest.main()
