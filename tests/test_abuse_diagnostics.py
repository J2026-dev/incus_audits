"""Observed abuse coverage through local reports, SQLite, and the admin API."""
import http.client
import json
import tempfile
import threading
import unittest
from pathlib import Path
from unittest.mock import patch

from audit import abuse, maintenance, store


class AbuseDiagnostics(unittest.TestCase):
    NODE = 'Diagnostics node'
    TARGET = 'test/ct'
    UUID = '11111111-1111-4111-8111-111111111111'
    OTHER_UUID = '22222222-2222-4222-8222-222222222222'
    RESPONSE_FIELDS = {'status', 'sampled', 'interval_seconds', 'max_gap_seconds', 'rules'}

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.path = Path(tmp.name) / 'diagnostics.sqlite'
        self.clock = 1_800_000_000
        clock = patch.object(store, 'now', side_effect=lambda: self.clock)
        clock.start()
        self.addCleanup(clock.stop)
        self.instance = dict(project='test', name='ct', status='Running', uuid=self.UUID,
                             ban=False, ban_capable=True, auto_ban_capable=True)
        store.init(self.path)
        with store.connect(self.path, True) as db:
            self.token = store.enroll(db, store.issue(db, self.NODE))
            self.node = db.execute('SELECT id FROM nodes WHERE name=?', (self.NODE,)).fetchone()[0]
        self.request = dict(id=self.node, target=self.TARGET, uuid=self.UUID)

    def enable(self, *keys, observations=1, **windows):
        policy = abuse.default_policy()
        policy.update(enabled=True, telegram=False)
        for key, rule in policy['rules'].items():
            rule['enabled'] = key in keys
            if key in windows:
                rule['window_minutes'] = windows[key]
            if 'observations' in rule:
                rule['observations'] = observations
        with store.connect(self.path, True) as db:
            abuse.configure(db, dict(id=self.node, policy=policy, confirm=self.NODE))

    def report(self, *, advance=15, receipt_delay=0, others=(), **fields):
        sampled = self.clock + advance
        self.clock = sampled + receipt_delay
        payload = dict(instances=[dict(self.instance, **fields), *others], sampled=sampled,
                       version='test', arch='amd64')
        with store.connect(self.path, True) as db:
            return store.report(db, self.token, payload, response=True)

    def coverage(self, **overrides):
        with store.connect(self.path) as db:
            # SQLite's ordinary reader context does not itself prohibit writes.
            db.execute('PRAGMA query_only=ON')
            return abuse.coverage_diagnostics(db, dict(self.request, **overrides))

    def db_state(self):
        with store.connect(self.path) as db:
            return tuple(db.iterdump())

    def assert_unavailable(self, status):
        result = self.coverage()
        self.assertEqual(set(result), self.RESPONSE_FIELDS)
        self.assertEqual(result['status'], status)
        self.assertEqual(result['rules'], {})

    def assert_segment(self, key, samples, first, last, *, interruption=None, limited=False,
                       window=30, required=2, result=None):
        result = self.coverage() if result is None else result
        self.assertEqual(result['status'], 'available')
        self.assertEqual(result['rules'][key], dict(window_minutes=window, required=required,
                         samples=samples, first=first, last=last, limited=limited,
                         interruption=interruption))

    def test_zero_is_coverage_not_a_threshold_hit_and_reads_do_not_change_state(self):
        self.enable('tcp', 'traffic')
        self.report(tcp=0, sample_span=15, rx_bytes=0, tx_bytes=0)
        first = self.clock
        # Only the latest TCP measurement is hot, so there are two covered
        # samples but not the two threshold hits needed to queue a command.
        self.assertNotIn('command', self.report(tcp=913, sample_span=15,
                                               rx_bytes=123456789, tx_bytes=987654321))
        before = self.db_state()
        result = self.coverage()
        self.assertEqual(result, dict(status='available', sampled=self.clock, interval_seconds=15,
            max_gap_seconds=20, rules={
                'tcp': dict(window_minutes=30, required=2, samples=2, first=first, last=self.clock,
                            limited=False, interruption=None),
                'traffic': dict(window_minutes=60, required=2, samples=2, first=first, last=self.clock,
                                limited=False, interruption=None),
            }))
        self.assertEqual(self.coverage(), result)
        self.assertEqual(self.db_state(), before)

    def test_current_row_with_missing_value_is_not_missing_current_observation(self):
        self.enable('tcp', 'src', observations=3)
        self.report(tcp=0, src_count=0)
        first = self.clock
        self.report(src_count=0)
        result = self.coverage()
        self.assert_segment('tcp', 0, None, None, interruption='measurement_missing', required=4, result=result)
        self.assert_segment('src', 2, first, self.clock, required=4, result=result)

        # The node and policy have accepted the latest timestamp, but only the
        # other instance has a row there. Older observations are not current.
        self.report(others=[dict(self.instance, name='other', uuid=self.OTHER_UUID, tcp=0)])
        result = self.coverage()
        self.assertEqual(result['sampled'], self.clock)
        for key in ('tcp', 'src'):
            with self.subTest(key=key):
                self.assert_segment(key, 0, None, None, interruption='no_current_observation',
                                    required=4, result=result)

    def test_fresh_snapshot_metrics_do_not_replace_a_trimmed_policy_row(self):
        self.enable('tcp')
        self.report(tcp=0)
        self.report(tcp=0)
        with store.connect(self.path, True) as db:
            db.execute('DELETE FROM abuse_observations WHERE node=? AND uuid=? AND target=? AND sampled=?',
                       (self.node, self.UUID, self.TARGET, self.clock))
        self.assert_segment('tcp', 0, None, None, interruption='no_current_observation')

    def test_clock_age_and_reconnect_restart_coverage(self):
        self.enable('tcp')
        self.report(tcp=0)
        first = self.clock
        latest = first + 15
        self.report(tcp=0, receipt_delay=10)
        self.clock += 10
        self.assert_segment('tcp', 2, first, latest)
        self.clock += 1
        # Only 11s have passed since receipt, but the sample is now 21s old.
        self.assert_unavailable('stale_report')

        self.report(tcp=0)
        reconnected = self.clock
        self.assert_segment('tcp', 1, reconnected, reconnected, interruption='gap_too_long')
        self.report(tcp=0)
        self.assert_segment('tcp', 2, reconnected, self.clock, interruption='gap_too_long')

    def test_missing_intervening_observation_breaks_an_otherwise_short_gap(self):
        self.enable('tcp')
        self.report(tcp=0)
        self.report(advance=7)
        self.report(advance=8, tcp=0)
        self.assert_segment('tcp', 1, self.clock, self.clock, interruption='prior_sample_missing')

    def test_legacy_cadence_cannot_extend_the_segment(self):
        self.enable('tcp')
        self.report(tcp=0)
        with store.connect(self.path, True) as db:
            db.execute('UPDATE abuse_observations SET cadence=NULL WHERE node=?', (self.node,))
        self.report(tcp=0)
        self.assert_segment('tcp', 1, self.clock, self.clock, interruption='cadence_mismatch')

    def test_delta_span_and_discontinuity_are_distinct_from_a_missing_measurement(self):
        self.enable('new_tcp', 'tcp')
        self.report(advance=30, sample_span=30, new_tcp=0, tcp=0)
        invalid_span = self.clock
        result = self.coverage()
        self.assert_segment('new_tcp', 0, None, None, interruption='delta_span_unusable', result=result)
        self.assert_segment('tcp', 1, invalid_span, invalid_span, result=result)

        self.report(sample_span=15, new_tcp=0, tcp=0)
        self.report(sample_span=10, new_tcp=0, tcp=0)
        result = self.coverage()
        self.assert_segment('new_tcp', 1, self.clock, self.clock, interruption='delta_discontinuous', result=result)
        self.assert_segment('tcp', 3, invalid_span, self.clock, result=result)

    def test_cap_and_sentinel_are_identity_scoped_and_rule_window_specific(self):
        self.assertEqual(abuse.DIAGNOSTICS_MAX_ROWS, 4096)
        self.enable('tcp', 'src', 'dst', tcp=1, src=2, dst=2)
        for attrs in ({'dst_count': 0}, {}, {'dst_count': 0}):
            self.report(advance=20, tcp=0, src_count=0, **attrs)
        oldest = self.clock - 40

        # Newer distractors differ by exactly one component of the requested
        # identity. None may consume the three-row budget or act as sentinel.
        with store.connect(self.path, True) as db:
            store.enroll(db, store.issue(db, 'Another diagnostics node'))
            other_node = db.execute('SELECT id FROM nodes WHERE name=?',
                                    ('Another diagnostics node',)).fetchone()[0]
            for identity in ((self.node, self.UUID, 'test/other'),
                             (self.node, self.OTHER_UUID, self.TARGET),
                             (other_node, self.UUID, self.TARGET)):
                db.execute('INSERT INTO abuse_observations(node,uuid,target,sampled,tcp,src,cadence) '
                           'VALUES(?,?,?,?,?,?,?)', (*identity, self.clock, 0, 0, 15))

        with patch.object(abuse, 'DIAGNOSTICS_MAX_ROWS', 3):
            self.assert_segment('src', 3, oldest, self.clock, window=2)
            self.report(advance=20, tcp=0, src_count=0, dst_count=0)
            result = self.coverage()
            # The fourth row is a sentinel: inside src's window, at the
            # exclusive cutoff for tcp, and past a measurement break for dst.
            self.assert_segment('src', 3, oldest + 20, self.clock, limited=True, window=2, result=result)
            self.assert_segment('tcp', 3, oldest + 20, self.clock, window=1, result=result)
            self.assert_segment('dst', 2, oldest + 40, self.clock, interruption='measurement_missing',
                                window=2, result=result)

    def test_disabled_and_new_policy_do_not_explain_unrecorded_samples(self):
        self.report(tcp=0)
        self.assert_unavailable('policy_disabled')
        self.enable('tcp')
        self.assert_unavailable('policy_sample_unavailable')
        self.report(advance=0, tcp=0)  # Duplicate cannot provide new policy evidence.
        self.assert_unavailable('policy_sample_unavailable')
        self.report(tcp=0)
        self.assert_segment('tcp', 1, self.clock, self.clock)

    def test_policy_generation_boundary_is_exclusive(self):
        self.enable('tcp')
        self.report(advance=0, tcp=0)  # Accepted at the policy generation timestamp.
        self.assert_unavailable('policy_sample_unavailable')
        self.report(tcp=0)
        self.assert_segment('tcp', 1, self.clock, self.clock)

    def test_active_maintenance_has_no_rules_and_diagnostics_do_not_enforce_it(self):
        self.enable('tcp')
        self.report(tcp=0)
        with store.connect(self.path, True) as db:
            maintenance.configure(db, dict(node=self.node, target=self.TARGET, uuid=self.UUID,
                                           minutes=1, reason='private maintenance note'))
        before = self.db_state()
        self.assert_unavailable('maintenance')
        self.assertEqual(self.db_state(), before)

    def test_ineligible_instance_is_distinct_from_missing_measurements(self):
        self.enable('tcp')
        for fields in ({'auto_ban_capable': False}, {'status': 'Stopped'}, {'ban': True}):
            with self.subTest(fields=fields):
                self.report(tcp=0, **fields)
                self.assert_unavailable('instance_ineligible')

    def test_legacy_snapshot_without_cadence_or_report_watermark(self):
        self.enable('tcp')
        self.report(tcp=0)
        with store.connect(self.path, True) as db:
            db.execute('UPDATE nodes SET interval=NULL WHERE id=?', (self.node,))
        self.assert_unavailable('cadence_unavailable')
        with store.connect(self.path, True) as db:
            db.execute('UPDATE nodes SET interval=15,sampled=NULL,seen=NULL WHERE id=?', (self.node,))
        self.assert_unavailable('no_report')

    def test_wrong_target_or_replaced_uuid_raises_instead_of_returning_coverage(self):
        self.enable('tcp')
        self.report(tcp=0)
        with self.assertRaises(ValueError):
            self.coverage(target='test/other')
        self.report(tcp=0, uuid=self.OTHER_UUID)
        with self.assertRaises(ValueError):
            self.coverage()
        self.assert_segment('tcp', 1, self.clock, self.clock, result=self.coverage(uuid=self.OTHER_UUID))

    def test_api_requires_admin_cookie_csrf_and_matching_origin(self):
        from controller import Controller

        self.enable('tcp')
        self.report(tcp=0)
        route = '/api/v1/abuse/coverage'
        with Controller(self.path, 'local-test-password', 0, {}) as api:
            thread = threading.Thread(target=api.serve_forever, daemon=True)
            thread.start()

            def post(path, payload, expected, **headers):
                conn = http.client.HTTPConnection('127.0.0.1', api.server_port, timeout=5)
                try:
                    conn.request('POST', path, json.dumps(payload), {'Content-Type': 'application/json', **headers})
                    response = conn.getresponse()
                    body = json.load(response)
                    self.assertEqual(response.status, expected, body)
                    return body, response.getheader('Set-Cookie')
                finally:
                    conn.close()

            try:
                csrf = {'X-Audit': '1'}
                post(route, self.request, 401, **csrf)
                post(route, self.request, 401, Authorization='Bearer ' + self.token, **csrf)
                _, cookie = post('/api/v1/login', {'username': 'incus', 'password': 'local-test-password'}, 200, **csrf)
                self.assertIsNotNone(cookie)
                admin = {'Cookie': cookie.split(';')[0]}
                post(route, self.request, 401, **admin)
                post(route, self.request, 401, Origin='http://other.invalid', **admin, **csrf)
                before = self.db_state()
                body, _ = post(route, self.request, 200, **admin, **csrf)
                self.assertEqual(body, self.coverage())
                post(route, dict(self.request, uuid=self.OTHER_UUID), 400, **admin, **csrf)
                post(route, dict(self.request, extra=True), 400, **admin, **csrf)
                self.assertEqual(self.db_state(), before)
            finally:
                api.shutdown()
                thread.join(timeout=5)


if __name__ == '__main__':
    unittest.main()
