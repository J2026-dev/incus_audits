"""Automatic-ban coverage through synthetic reports and a disposable SQLite DB."""
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from audit import abuse, store


class AbuseCoverage(unittest.TestCase):
    GB = 10**9
    NODE = 'Coverage test node'
    TARGET = 'test/ct'

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.db_path = Path(tmp.name) / 'coverage.sqlite'
        self.clock = 1800000000
        clock = patch.object(store, 'now', side_effect=lambda: self.clock)
        clock.start()
        self.addCleanup(clock.stop)
        self.instance = dict(project='test', name='ct', status='Running',
                             uuid='11111111-1111-4111-8111-111111111111',
                             ban=False, ban_capable=True, auto_ban_capable=True)
        store.init(self.db_path)
        with store.connect(self.db_path, True) as db:
            self.token = store.enroll(db, store.issue(db, self.NODE))
        self.node = self.dashboard()['nodes'][0]['id']

    def dashboard(self):
        with store.connect(self.db_path) as db:
            return store.dashboard(db)

    def enable(self, *rules, observations=1, traffic_window=None):
        policy = abuse.default_policy()
        policy.update(enabled=True, telegram=False)
        for name, rule in policy['rules'].items():
            rule['enabled'] = name in rules
            # Short sequences exercise the same strict hit-count comparison.
            if rule['enabled'] and 'observations' in rule:
                rule['observations'] = observations
        if traffic_window is not None:
            policy['rules']['traffic']['window_minutes'] = traffic_window
        with store.connect(self.db_path, True) as db:
            abuse.configure(db, dict(id=self.node, policy=policy, confirm=self.NODE))

    def report(self, *, advance=15, present=True, **metrics):
        self.clock += advance
        instances = [dict(self.instance, **metrics)] if present else []
        payload = dict(instances=instances, sampled=self.clock, version='test', arch='amd64')
        with store.connect(self.db_path, True) as db:
            reply = store.report(db, self.token, payload, response=True)
        self.assertEqual(reply['interval'], 15)
        return reply

    def assert_no_ban(self, reply):
        self.assertNotIn('command', reply)
        self.assertEqual(self.dashboard()['nodes'][0]['abuse_cases'], [])

    def assert_ban(self, reply, *rules):
        self.assertIn('command', reply)
        cmd = reply['command']
        self.assertEqual((cmd['action'], cmd['project'], cmd['name'], cmd['uuid']),
                         ('auto_ban', 'test', 'ct', self.instance['uuid']))
        case, = self.dashboard()['nodes'][0]['abuse_cases']
        self.assertEqual((case['id'], case['target']), (cmd['id'], self.TARGET))
        self.assertCountEqual([reason['rule'] for reason in case['reasons']], rules)
        return {reason['rule']: reason for reason in case['reasons']}

    def report_traffic(self, rx_gb, *, tx_gb=0, span=15, advance=15):
        return self.report(advance=advance, sample_span=span,
                           rx_bytes=rx_gb * self.GB, tx_bytes=tx_gb * self.GB)

    def test_reconnect_starts_fresh_and_can_qualify_again(self):
        self.enable('tcp', observations=2)
        for _ in range(2):
            self.assert_no_ban(self.report(tcp=900))

        # Both sides of the outage are still within the business window.
        self.assert_no_ban(self.report(advance=60, tcp=900))
        first_after_gap = self.clock
        self.assert_no_ban(self.report(tcp=900))
        reason = self.assert_ban(self.report(tcp=900), 'tcp')['tcp']
        self.assertEqual((reason['hits'], reason['first'], reason['last']),
                         (3, first_after_gap, self.clock))

    def test_missing_values_cut_only_their_own_rules(self):
        self.enable('traffic', 'tcp', 'new_tcp', 'src', 'dst')
        hot = dict(tcp=900, new_tcp=600, src_count=150, dst_count=150,
                   sample_span=15, tx_bytes=0)
        self.assert_no_ban(self.report(**hot, rx_bytes=30 * self.GB))
        first = self.clock
        # TCP and source IPs are measured but quiet. Both traffic directions
        # are measured zeros. New TCP and destination IP counts are absent.
        self.assert_no_ban(self.report(tcp=0, src_count=1, sample_span=15,
                                       rx_bytes=0, tx_bytes=0))
        reasons = self.assert_ban(self.report(**hot, rx_bytes=25 * self.GB),
                                  'traffic', 'tcp', 'src')
        for rule in ('tcp', 'src'):
            self.assertEqual((reasons[rule]['hits'], reasons[rule]['first']), (2, first))
        self.assertEqual((reasons['traffic']['rx_bytes'], reasons['traffic']['first']),
                         (55 * self.GB, first))

    def assert_tcp_report_breaks_coverage(self, **interrupt):
        self.enable('tcp')
        self.assert_no_ban(self.report(tcp=900))
        # The two hot timestamps are only 15s apart: the intervening accepted
        # report must break coverage even without exceeding the time-gap cap.
        self.assert_no_ban(self.report(advance=7, **interrupt))
        self.assert_no_ban(self.report(advance=8, tcp=900))
        first_after_break = self.clock
        reason = self.assert_ban(self.report(tcp=900), 'tcp')['tcp']
        self.assertEqual((reason['hits'], reason['first']), (2, first_after_break))

    def test_report_without_any_metrics_breaks_coverage(self):
        self.assert_tcp_report_breaks_coverage()

    def test_instance_absence_breaks_coverage(self):
        self.assert_tcp_report_breaks_coverage(present=False)

    def test_loss_of_auto_ban_permission_breaks_coverage(self):
        self.assert_tcp_report_breaks_coverage(auto_ban_capable=False, tcp=900)

    def test_new_tcp_rejects_long_span_but_counts_short_spans_across_zero(self):
        self.enable('new_tcp')
        # First report: no preceding report or overlapping delta to reject it.
        self.assert_no_ban(self.report(advance=60, sample_span=60, new_tcp=900))
        self.assert_no_ban(self.report(sample_span=15, new_tcp=500))
        first_short = self.clock
        self.assert_no_ban(self.report(sample_span=15, new_tcp=0))
        reason = self.assert_ban(self.report(sample_span=15, new_tcp=500), 'new_tcp')['new_tcp']
        self.assertEqual((reason['hits'], reason['first'], reason['value']), (2, first_short, 500))

    def test_long_traffic_span_is_aggregated_but_never_used_for_auto_ban(self):
        self.enable('traffic')
        # A valid ordinary delta above the abuse threshold, wholly in-window.
        reply = self.report_traffic(60, tx_gb=5, span=60, advance=60)
        with store.connect(self.db_path) as db:
            history = store.network(db, dict(id=self.node, target=self.TARGET, hours=1))
        bucket, = history['rows']
        self.assertEqual((bucket['deltas'], bucket['traffic']), (1, 65 * self.GB))
        hour, = self.dashboard()['trend']
        self.assertEqual((hour['rx'], hour['tx']), (60 * self.GB, 5 * self.GB))
        self.assert_no_ban(reply)

        self.assert_no_ban(self.report_traffic(30))
        first_short = self.clock
        reason = self.assert_ban(self.report_traffic(25), 'traffic')['traffic']
        self.assertEqual((reason['rx_bytes'], reason['tx_bytes'], reason['first']),
                         (55 * self.GB, 0, first_short))

    def test_traffic_intervals_must_touch_even_when_reports_are_on_time(self):
        self.enable('traffic')
        self.assert_no_ban(self.report_traffic(30))
        # The next report arrives after 15s, but its delta covers only 10s.
        self.assert_no_ban(self.report_traffic(25, span=10))
        first_after_hole = self.clock
        reason = self.assert_ban(self.report_traffic(30), 'traffic')['traffic']
        self.assertEqual((reason['rx_bytes'], reason['first']), (55 * self.GB, first_after_hole))

    def test_traffic_interval_straddling_window_does_not_count(self):
        self.enable('traffic', traffic_window=1)
        self.assert_no_ban(self.report_traffic(30))
        for _ in range(3):
            self.assert_no_ban(self.report_traffic(0))
        # At t+70, the first interval [t, t+15] straddles cutoff t+10.
        # It would put the contiguous suffix over threshold if included.
        self.assert_no_ban(self.report_traffic(25, span=10, advance=10))
        reason = self.assert_ban(self.report_traffic(30), 'traffic')['traffic']
        self.assertEqual(reason['rx_bytes'], 55 * self.GB)


if __name__ == '__main__':
    unittest.main()
