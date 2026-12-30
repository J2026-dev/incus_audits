"""Offline tests for the abuse policy's nominal cadence diagnostics."""
import json
import tempfile
import unittest
from pathlib import Path

from audit import abuse, store


class CadenceCapacity(unittest.TestCase):
    def test_exact_window_counts_and_status_boundaries(self):
        policy = abuse.default_policy()
        policy['rules']['traffic']['window_minutes'] = 1
        for key, observations in (('new_tcp', 3), ('tcp', 3), ('src', 4), ('dst', 2)):
            policy['rules'][key].update(window_minutes=2, observations=observations)

        # An exact four-interval window holds four full deltas or four gauge
        # points: the gauge point on the left boundary is not included.
        self.assertEqual(abuse.cadence_capacity(policy, 30), {
            'interval_seconds': 30,
            'rules': {
                'traffic': {'required': 2, 'nominal_max': 2, 'status': 'tight'},
                'new_tcp': {'required': 4, 'nominal_max': 4, 'status': 'tight'},
                'tcp': {'required': 4, 'nominal_max': 4, 'status': 'tight'},
                'src': {'required': 5, 'nominal_max': 4, 'status': 'insufficient'},
                'dst': {'required': 3, 'nominal_max': 4, 'status': 'room'},
            },
        })

    def test_partial_window_counts_gauges_but_not_deltas_even_for_disabled_rules(self):
        policy = abuse.default_policy()
        policy['enabled'] = True
        for key, rule in policy['rules'].items():
            rule.update(enabled=(key == 'tcp'), window_minutes=1)
            if key != 'traffic':
                rule['observations'] = 2

        # At 25s cadence, the third gauge point is inside the 60s window,
        # but the third delta would start before it.
        self.assertEqual(abuse.cadence_capacity(policy, 25), {
            'interval_seconds': 25,
            'rules': {
                'traffic': {'required': 2, 'nominal_max': 2, 'status': 'tight'},
                'new_tcp': {'required': 3, 'nominal_max': 2, 'status': 'insufficient'},
                'tcp': {'required': 3, 'nominal_max': 3, 'status': 'tight'},
                'src': {'required': 3, 'nominal_max': 3, 'status': 'tight'},
                'dst': {'required': 3, 'nominal_max': 3, 'status': 'tight'},
            },
        })

    def test_valid_cadence_and_observation_limits(self):
        policy = abuse.default_policy()
        for key, rule in policy['rules'].items():
            rule['window_minutes'] = 1
            if key != 'traffic':
                rule['observations'] = 10000 if key in ('new_tcp', 'src') else 1
        policy = abuse.validate_policy(policy)

        for interval, delta_max, gauge_max in ((5, 12, 12), (300, 0, 1)):
            with self.subTest(interval=interval):
                enough = 'room' if interval == 5 else 'insufficient'
                self.assertEqual(abuse.cadence_capacity(policy, interval), {
                    'interval_seconds': interval,
                    'rules': {
                        'traffic': {'required': 2, 'nominal_max': delta_max, 'status': enough},
                        'new_tcp': {'required': 10001, 'nominal_max': delta_max, 'status': 'insufficient'},
                        'tcp': {'required': 2, 'nominal_max': gauge_max, 'status': enough},
                        'src': {'required': 10001, 'nominal_max': gauge_max, 'status': 'insufficient'},
                        'dst': {'required': 2, 'nominal_max': gauge_max, 'status': enough},
                    },
                })

    def test_unavailable_or_invalid_cadence_has_no_projection(self):
        policy = abuse.default_policy()
        for interval in (None, 4, 301, 15.0, '15', True):
            with self.subTest(interval=interval):
                self.assertIsNone(abuse.cadence_capacity(policy, interval))


class DashboardCapacity(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.path = Path(directory.name) / 'capacity.sqlite'
        store.init(self.path)
        with store.connect(self.path, True) as db:
            store.enroll(db, store.issue(db, 'Capacity test node'))
            self.node_id = db.execute('SELECT id FROM nodes').fetchone()['id']

    def dashboard_node(self):
        with store.connect(self.path) as db:
            return next(node for node in store.dashboard(db)['nodes'] if node['id'] == self.node_id)

    def set_interval(self, interval):
        with store.connect(self.path, True) as db:
            store.update_node(db, {'id': self.node_id, 'interval': interval})

    def save(self, policy, confirm):
        with store.connect(self.path, True) as db:
            return abuse.configure(db, {'id': self.node_id, 'policy': policy, 'confirm': confirm})

    def stored_policy(self):
        with store.connect(self.path) as db:
            return db.execute('SELECT config FROM abuse_policies WHERE node=?', (self.node_id,)).fetchone()

    def assert_projection(self, policy, interval, tcp):
        node = self.dashboard_node()
        self.assertEqual(node['interval'], interval)
        self.assertEqual(node['abuse_policy'], policy)
        capacity = node['abuse_policy_capacity']
        self.assertEqual(capacity, abuse.cadence_capacity(policy, interval))
        self.assertEqual(capacity['rules']['tcp'], tcp)

    def test_dashboard_recalculates_without_reports_and_low_capacity_save_stays_advisory(self):
        default = abuse.default_policy()
        self.assert_projection(default, 15, {'required': 16, 'nominal_max': 120, 'status': 'room'})
        self.assertIsNone(self.stored_policy())

        self.set_interval(300)
        self.assert_projection(default, 300, {'required': 16, 'nominal_max': 6, 'status': 'insufficient'})
        policy = abuse.default_policy()
        policy['enabled'] = True
        for key, rule in policy['rules'].items():
            rule['enabled'] = key == 'tcp'
        policy['rules']['tcp'].update(window_minutes=1, observations=1)

        with self.assertRaises(ValueError):
            self.save(policy, 'Capacity test')
        self.assertIsNone(self.stored_policy())
        self.assertEqual(self.save(policy, 'Capacity test node'), {'policy': policy})
        saved_config = self.stored_policy()['config']
        self.assertEqual(json.loads(saved_config), policy)
        self.assert_projection(policy, 300, {'required': 2, 'nominal_max': 1, 'status': 'insufficient'})

        self.set_interval(30)
        self.assert_projection(policy, 30, {'required': 2, 'nominal_max': 2, 'status': 'tight'})
        self.assertEqual(self.stored_policy()['config'], saved_config)


if __name__ == '__main__':
    unittest.main()
