"""Fixed-clock benign replay; no traffic, Incus API, model or command execution."""
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import Mock, patch
from uuid import UUID

import agent
from audit import abuse, process_analysis, services, store
from test_process_analysis import process, snapshot
from test_subnet_scan import evidence as scan_counts, socket_rows


START = 1800000000
INTERVAL = 15
TARGET = 'p/service'


def identity(n):
    return dict(project='p', name='service', uuid=str(UUID(int=n, version=4)),
                status='Running', ban=False, ban_capable=True, auto_ban_capable=True)


def web_peers(count, state=1, prefix='192.0.2'):
    return [(f'{prefix}.{i}', 443, state, 40000 + i) for i in range(1, count + 1)]


class FalsePositiveReplay(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.clock = START
        self.enterContext(patch.object(store, 'now', side_effect=lambda: self.clock))
        self.enterContext(patch('socket.socket', side_effect=AssertionError('offline replay')))
        self.enterContext(patch('socket.getaddrinfo', side_effect=AssertionError('offline replay')))
        self.execute = self.enterContext(patch.object(agent, 'control_result',
                                                      side_effect=AssertionError('no command executor')))
        self.addCleanup(self.execute.assert_not_called)
        self.new_database('replay')

    def new_database(self, name):
        self.clock = START
        self.path = self.root / f'{name}.sqlite'
        store.init(self.path)
        with store.connect(self.path, True) as db:
            # Keep TCP events local and opt in to source-IP alerts where tested.
            store.configure(db, {'alert_tcp': 1, 'alert_src_count': 1})

    def enroll(self, name, *, enabled=False):
        with store.connect(self.path, True) as db:
            token = store.enroll(db, store.issue(db, name))
            node = db.execute('SELECT id,interval FROM nodes WHERE name=?', (name,)).fetchone()
            self.assertEqual(node['interval'], INTERVAL)
            if enabled:
                abuse.configure(db, dict(id=node['id'], confirm=name,
                                         policy=abuse.default_policy() | {'enabled': True}))
        return token, node['id']

    def report(self, token, row):
        with store.connect(self.path, True) as db:
            # Exercise the real controller dispatch gate. A returned dict is
            # only a would-send decision; it never reaches an Agent executor.
            return store.report(db, token, dict(instances=[row], sampled=self.clock,
                                version='fixture', arch='fixture'), response=True)

    def tick(self, seconds=INTERVAL):
        self.clock += seconds

    def events(self):
        with store.connect(self.path) as db:
            return {(r['node'], r['kind']): r['hits'] for r in db.execute(
                'SELECT node,kind,hits FROM events WHERE ended IS NULL')}

    def outcomes(self):
        with store.connect(self.path) as db:
            return tuple(db.execute(f'SELECT count(*) FROM {table}').fetchone()[0]
                         for table in ('abuse_cases', 'abuse_admissions', 'commands', 'outbox'))

    def assert_would_send(self, response, node, row, expected_reasons):
        command = response['command']
        self.assertEqual((command['action'], command['uuid'], command['project'], command['name']),
                         ('auto_ban', row['uuid'], row['project'], row['name']))
        with store.connect(self.path) as db:
            case = db.execute('SELECT * FROM abuse_cases WHERE id=?', (command['id'],)).fetchone()
            task = db.execute('SELECT * FROM commands WHERE id=?', (command['id'],)).fetchone()
            self.assertEqual((case['node'], case['uuid'], case['status']), (node, row['uuid'], 'sent'))
            self.assertEqual((task['node'], task['delivered'], task['finished']), (node, self.clock, None))
            self.assertIsNone(case['snapshot'])
            self.assertEqual({r['rule']: (r['hits'], r['value']) for r in json.loads(case['context'])['reasons']},
                             expected_reasons)

    def sampler(self):
        # Only measure the supplied inventory and fake proc tree; never collect inventory.
        proc = self.root / 'proc'
        links = {proc / '1/ns/net': 'net:[100]', proc / '33/ns/net': 'net:[133]'}
        fake_os = self.enterContext(patch.object(agent, 'os', wraps=agent.os))
        fake_os.readlink.side_effect = links.__getitem__
        sampler = agent.Sampler(proc_root=proc)
        sampler.allow_control = sampler.control_available = sampler.allow_auto_ban = True
        item = dict(type='container', project='p', name='service', status='Running', ephemeral=False,
                    config={'volatile.uuid': identity(1)['uuid']}, expanded_config={}, expanded_devices={},
                    last_used_at='fixture-start', state=dict(status='Running', pid=33, network={}))

        def measure(rows, *, details=False):
            socket_rows(proc, 33, rows)
            sampler.record_peers = details
            row, = sampler.measure([item], None, self.clock)
            self.assertTrue(row['auto_ban_capable'])
            return row

        return measure

    def review_payload(self, node, geo):
        with store.connect(self.path) as db:
            return services.evidence(db, node, TARGET, 'snapshot', geo)[1]

    def test_cdn_multi_ip_separates_established_fanout_and_failed_web_connections(self):
        token, node = self.enroll('asset-cache', enabled=True)
        measure = self.sampler()
        geo = Mock()
        geo.lookup.return_value = {'locations': {
            '192.0.2.1': {'cdn': 'fixture-cdn', 'cdn_source': 'official_prefix'},
            '192.0.2.2': {'cdn': 'fixture-asn', 'cdn_source': 'asn'}}}
        steady = web_peers(40)
        for details in (False, True):
            self.tick()
            row = measure(steady, details=details)
            self.assertEqual((row['tcp'], row['src_count'], row['dst_count']), (40, 0, 40))
            self.assertEqual(row['subnet_scan'], scan_counts(443, 40, 0, 40, 0))
            self.assertEqual(self.report(token, row), {'interval': INTERVAL})
            review = self.review_payload(node, geo)
            self.assertEqual(review['current']['dst_count'], 40)
            self.assertNotIn('192.0.2.', json.dumps(review))
            self.assertNotIn('fixture-cdn', json.dumps(review))
            if details:
                self.assertEqual(review['dst_cdn_context'], dict(listed_destinations=16,
                    observed_destinations=40, official_prefix_matches=1, asn_reference_matches=1, unclassified=14))
                self.assertNotIn('dst_cdn_context', self.review_payload(node, None))
            else:
                self.assertNotIn('dst', row)
                self.assertNotIn('dst_cdn_context', review)
                geo.lookup.assert_not_called()
            self.assertEqual(self.events(), {})

        # Owner label: a benign upstream outage. No packets or socket attempts
        # are made; the failure rows are just passive table observations.
        for failures, samples in ((15, 1), (16, 31)):
            observed = steady + web_peers(failures, state=2, prefix='198.51.100')
            for hit in range(1, samples + 1):
                self.tick()
                row = measure(observed, details=True)
                self.assertEqual(row['subnet_scan'], scan_counts(443, failures, failures, 0, failures))
                self.assertEqual(self.report(token, row), {'interval': INTERVAL})
                self.assertEqual(self.events(), {(node, 'subnet_scan'): hit} if failures == 16 else {})
        self.tick(120)
        self.assertEqual(self.report(token, measure(steady)), {'interval': INTERVAL})
        self.assertEqual(self.events(), {})
        self.assertEqual(self.outcomes(), (0, 0, 0, 0))

    def test_cdn_at_destination_policy_boundary_is_not_exempt(self):
        token, node = self.enroll('busy-asset-cache', enabled=True)
        measure = self.sampler()
        geo = Mock()
        geo.lookup.side_effect = lambda peers: {'locations': {
            peer: {'cdn': 'fixture-cdn', 'cdn_source': 'official_prefix'} for peer in peers}}
        connections = web_peers(101)
        for sample in range(1, 32):
            self.tick()
            row = measure(connections, details=True)
            reply = self.report(token, row)
            if sample < 31:
                self.assertEqual(reply, {'interval': INTERVAL})
        self.assertEqual(self.review_payload(node, geo)['dst_cdn_context'], dict(listed_destinations=16,
            observed_destinations=101, official_prefix_matches=16, asn_reference_matches=0, unclassified=0))
        self.assertEqual(self.events(), {})  # Neither subnet scan nor ordinary opt-in destination alert.
        self.assert_would_send(reply, node, row, {'dst': (31, 101)})
        self.assertEqual(self.outcomes(), (1, 1, 1, 0))

    def test_legitimate_high_concurrency_alerts_with_or_without_enforcement(self):
        off, off_node = self.enroll('review-only-reverse-proxy')
        on, on_node = self.enroll('enabled-reverse-proxy', enabled=True)
        load = dict(tcp=1001, src_count=101, dst_count=25, new_tcp=0)
        for sample in range(1, 17):
            self.tick()
            self.assertEqual(self.report(off, identity(1) | load), {'interval': INTERVAL})
            row = identity(2) | load
            reply = self.report(on, row)
            if sample < 16:
                self.assertEqual(reply, {'interval': INTERVAL})
        self.assertEqual(self.events(), {(node, kind): 16 for node in (off_node, on_node)
                                         for kind in ('tcp', 'src_count')})
        self.assert_would_send(reply, on_node, row, {'tcp': (16, 1001)})
        self.assertEqual(self.outcomes(), (1, 1, 1, 0))

    def test_inbound_victim_is_an_informational_clue_but_source_rule_can_act(self):
        # Synthetic process observation: "public" is fixture metadata, not a
        # classification of a documentation IP or proof of an initiator.
        inbound = process(tcp_in=480, peers=101, public_peers=101, remote_ports=480,
                          tcp_out_peers=0, tcp_out_remote_ports=0, tcp_syn_peers=0, tcp_syn_remote_ports=0,
                          tcp_activity=dict.fromkeys(process_analysis.ACTIVITY_FIELDS, 0) | {'in_public_peers': 101})
        clues = process_analysis.derived_evidence(snapshot([inbound]))['signals']
        self.assertEqual([(clue['code'], clue['severity']) for clue in clues], [('inbound_public_load', 'info')])

        off, off_node = self.enroll('review-only-inbound-service')
        on, on_node = self.enroll('enabled-inbound-service', enabled=True)
        measure = self.sampler()
        connections = [('0.0.0.0', 0, 10, 443)] + [
            (f'203.0.113.{i % 101 + 1}', 40000 + i, 1, 443) for i in range(480)]
        for sample in range(1, 32):
            self.tick()
            row = measure(connections)
            self.assertEqual((row['tcp'], row['src_count'], row['dst_count']), (480, 101, 0))
            self.assertEqual(row['subnet_scan'], scan_counts())
            self.assertEqual(self.report(off, row), {'interval': INTERVAL})
            row = row | {'uuid': identity(2)['uuid']}
            reply = self.report(on, row)
            if sample < 31:
                self.assertEqual(reply, {'interval': INTERVAL})
        self.assertEqual(self.events(), {(off_node, 'src_count'): 31, (on_node, 'src_count'): 31})
        self.assert_would_send(reply, on_node, row, {'src': (31, 101)})
        self.assertEqual(self.outcomes(), (1, 1, 1, 0))

    def test_cross_node_common_issue_is_capped_not_identified(self):
        # Common cause (owner label): all four services see the same legitimate
        # failover surge. One instance per node means no same-report shared anomaly.
        # Reverse only the tie order at the last timestamp, not the measurements.
        for label, enabled, order in (('off', False, (0, 1, 2, 3)),
                                       ('forward', True, (0, 1, 2, 3)),
                                       ('reverse', True, (3, 2, 1, 0))):
            with self.subTest(replay=label):
                self.new_database(label)
                agents = [self.enroll(f'failover-{i}', enabled=enabled) for i in range(4)]
                rows = [identity(i + 1) | dict(tcp=1001, src_count=25, dst_count=25) for i in range(4)]
                for sample in range(1, 17):
                    self.tick()
                    for i in order if sample == 16 else range(4):
                        token, node = agents[i]
                        reply = self.report(token, rows[i])
                        if enabled and sample == 16 and i in order[:3]:
                            self.assert_would_send(reply, node, rows[i], {'tcp': (16, 1001)})
                        else:
                            self.assertEqual(reply, {'interval': INTERVAL})
                self.assertEqual(self.events(), {(node, 'tcp'): 16 for _, node in agents})
                self.assertEqual(self.outcomes(), (4, 3, 3, 0) if enabled else (0, 0, 0, 0))
                if enabled:
                    with store.connect(self.path) as db:
                        case, = db.execute("SELECT * FROM abuse_cases WHERE status='suppressed'").fetchall()
                        self.assertEqual((case['node'], case['uuid'], case['error'], case['dispatch_allowed']),
                            (agents[order[-1]][1], rows[order[-1]]['uuid'], 'fleet_action_budget', 0))
                        safety = json.loads(case['context'])['safety']
                        self.assertEqual(safety['causes'], ['fleet_action_budget'])
                        self.assertEqual(safety['qualified_instances'], 1)


if __name__ == '__main__':
    unittest.main()
