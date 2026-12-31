"""Passive subnet-scan advisory: synthetic proc snapshots and disposable SQLite only."""
import ipaddress
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch
from uuid import uuid4

import agent
from audit import abuse, store as s


def evidence(port=None, destinations=0, syn_sent=0, established=0, syn_only=0):
    return dict(window_seconds=120, port=port, destinations=destinations,
                syn_sent=syn_sent, established=established, syn_only=syn_only)


def proc_ip(address):
    packed = ipaddress.ip_address(address).packed
    return ''.join(f'{int.from_bytes(packed[i:i+4], sys.byteorder):08X}' for i in range(0, len(packed), 4))


def socket_rows(root, pid, rows, suffix=''):
    net = root / str(pid) / 'net'
    net.mkdir(parents=True, exist_ok=True)
    local = proc_ip('::1' if suffix else '127.0.0.1')
    (net / ('tcp' + suffix)).write_text('header\n' + ''.join(
        f'{i}: {local}:{local_port:04X} {proc_ip(ip)}:{port:04X} {state:02X} 0:0 0:0 0 1000 0 {i+1}\n'
        for i, (ip, port, state, local_port) in enumerate(rows)))


def endpoints(start, stop, port=22, state=2, prefix='192.0.2'):
    return [(f'{prefix}.{i}', port, state, 40000+i) for i in range(start, stop)]


def instance(pid=33, name='ct'):
    return dict(type='container', project='p', name=name, status='Running', ephemeral=False,
                config={'volatile.uuid': str(uuid4())}, expanded_config={}, expanded_devices={},
                state=dict(status='Running', pid=pid, started_at='start', network={}))


class Sampling(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        # Model Linux procfs namespace links without creating symlinks on Windows.
        self.namespaces = {self.root / str(pid) / 'ns' / 'net': f'net:[{ns}]'
                           for pid, ns in ((1, 100), (33, 133), (44, 144))}

        def readlink(path):
            if path not in self.namespaces:
                raise FileNotFoundError(path)
            return self.namespaces[path]

        mock_os = self.enterContext(patch.object(agent, 'os', wraps=agent.os))
        mock_os.readlink.side_effect = readlink
        self.sampler = agent.Sampler(proc_root=self.root)
        self.item = instance()

    def sample(self, rows, at, *, suffix=''):
        socket_rows(self.root, 33, rows, suffix)
        return self.sampler.measure([self.item], None, at)[0]

    def test_distinct_destinations_window_expiry_and_privacy(self):
        first = self.sample(endpoints(1, 9)*2, 0)
        self.assertEqual(first['subnet_scan'], evidence(22, 8, 8, 0, 8))
        second = self.sample(endpoints(9, 17), 60)
        self.assertEqual(second['subnet_scan'], evidence(22, 16, 16, 0, 16))
        self.assertNotIn('dst', second)
        self.assertNotIn('192.0.2', json.dumps(second))
        self.assertEqual(self.sample([], 119)['subnet_scan']['destinations'], 16)
        self.assertEqual(self.sample([], 120)['subnet_scan']['destinations'], 8)
        self.assertEqual(self.sample([], 180)['subnet_scan'], evidence())
        self.sampler.record_peers = True
        with_details = self.sample(endpoints(1, 17, state=1), 181)
        self.assertIn('192.0.2.1', with_details['dst'])
        self.assertNotIn('192.0.2', json.dumps(with_details['subnet_scan']))

    def test_grouping_and_direction_exclude_scattered_cdn_and_inbound(self):
        scattered = [(f'198.51.{i}.1', 443, 1, 40000+i) for i in range(1, 41)]
        row = self.sample(scattered, 1)
        self.assertEqual(row['dst_count'], 40)
        self.assertEqual(row['subnet_scan'], evidence(443, 1, 0, 1, 0))
        # 40 peers on one subnet but different destination ports are not one group.
        row = self.sample([(f'192.0.2.{i}', 1000+i, 2, 40000+i) for i in range(1, 41)], 121)
        self.assertEqual(row['subnet_scan']['destinations'], 1)
        inbound = [('0.0.0.0', 0, 10, 22)] + [(f'192.0.2.{i}', 443, 1, 22) for i in range(1, 33)]
        inbound += [(f'192.0.2.{i}', 443, 3, 22) for i in range(1, 33)]
        inbound += [(f'192.0.2.{i}', 443, 12, 22) for i in range(1, 33)]
        row = self.sample(inbound, 241)
        self.assertEqual(row['src_count'], 32)
        self.assertEqual(row['subnet_scan'], evidence())

    def test_web_is_not_whitelisted_and_established_context_is_actual(self):
        for port in (80, 443, 8080, 8443):
            with self.subTest(port=port):
                self.sampler = agent.Sampler(proc_root=self.root)
                web = self.sample(endpoints(1, 33, port=port, state=1), 1)
                self.assertEqual(web['subnet_scan'], evidence(port, 32, 0, 32, 0))
                self.assertEqual(s.subnet_scan_score(web['subnet_scan']), 0)
                # Same new destination addresses, SYN_SENT observed before any success.
                web = self.sample(endpoints(33, 49, port=port), 61)
                self.assertEqual(web['subnet_scan'], evidence(port, 48, 16, 32, 16))
                self.assertEqual(s.subnet_scan_score(web['subnet_scan']), 16)
                web = self.sample(endpoints(33, 49, port=port, state=1), 62)
                self.assertEqual(web['subnet_scan'], evidence(port, 48, 16, 48, 0))
                self.assertEqual(s.subnet_scan_score(web['subnet_scan']), 0)
                web = self.sample([], 121)  # first established group expired, later one still observed
                self.assertEqual(web['subnet_scan'], evidence(port, 16, 16, 16, 0))

    def test_mapped_ipv4_and_native_ipv6_handling(self):
        socket_rows(self.root, 33, endpoints(1, 9))
        mapped = [(f'::ffff:192.0.2.{i}', 22, 2, 40000+i) for i in range(1, 17)]
        mapped += [(f'2001:db8::{i:x}', 22, 2, 41000+i) for i in range(1, 33)]
        socket_rows(self.root, 33, mapped, '6')
        row = self.sampler.measure([self.item], None, 1)[0]
        self.assertEqual(row['subnet_scan'], evidence(22, 16, 16, 0, 16))
        self.assertEqual(row['syn'], 56)  # ordinary socket count unchanged

    def test_missing_proc_window_budget_and_identity_reset(self):
        self.assertEqual(self.sample(endpoints(1, 5), 1)['subnet_scan']['destinations'], 4)
        (self.root / '33' / 'net' / 'tcp').unlink()
        self.assertNotIn('subnet_scan', self.sampler.measure([self.item], None, 2)[0])
        self.assertEqual(self.sample([], 3)['subnet_scan']['destinations'], 4)
        self.item['config']['volatile.uuid'] = str(uuid4())
        self.assertEqual(self.sample([], 4)['subnet_scan'], evidence())
        with patch('agent.SCAN_INSTANCE_LIMIT', 4):
            self.assertEqual(self.sample(endpoints(1, 5), 5)['subnet_scan']['destinations'], 4)
            overflow = self.sample(endpoints(5, 7), 6)
            self.assertNotIn('subnet_scan', overflow)
            self.assertEqual(overflow['syn'], 2)
            self.assertEqual(self.sample([], 7)['subnet_scan']['destinations'], 4)
            overflow = self.sample(endpoints(1, 6), 8)
            self.assertNotIn('subnet_scan', overflow)
            self.assertEqual(overflow['syn'], 5)
        self.assertEqual(self.sample([], 125)['subnet_scan'], evidence())
        self.item['state']['status'] = 'Stopped'
        self.assertNotIn('subnet_scan', self.sampler.measure([self.item], None, 126)[0])
        self.assertEqual(self.sampler.scan_previous, {})

    def test_scan_requires_known_distinct_network_namespaces(self):
        host_path = self.root / '1' / 'ns' / 'net'
        container_path = self.root / '33' / 'ns' / 'net'
        for host_ns, container_ns in ((None, 'net:[133]'), ('net:[100]', None),
                                      ('net:[100]', 'net:[100]')):
            with self.subTest(host_ns=host_ns, container_ns=container_ns):
                for path, ns in ((host_path, host_ns), (container_path, container_ns)):
                    if ns is None:
                        self.namespaces.pop(path, None)
                    else:
                        self.namespaces[path] = ns
                self.assertNotIn('subnet_scan', self.sample(endpoints(1, 3), 1))
                self.assertEqual(self.sampler.scan_previous, {})

    def test_node_budget_and_known_shared_pid(self):
        other = instance(44, 'other')
        socket_rows(self.root, 33, endpoints(1, 3))
        socket_rows(self.root, 44, endpoints(1, 3))
        with patch('agent.SCAN_AGENT_LIMIT', 2):
            first, second = self.sampler.measure([self.item, other], None, 1)
            self.assertEqual(first['subnet_scan']['destinations'], 2)
            self.assertNotIn('subnet_scan', second)
            self.assertEqual(second['syn'], 2)
        other['state']['pid'] = 33
        self.assertTrue(all('subnet_scan' not in r for r in self.sampler.measure([self.item, other], None, 2)))
        self.assertEqual(self.sampler.scan_previous, {})


class RiskAndHistory(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.path = Path(temp.name) / 'test.db'
        self.ts = 1800000000
        clock = patch('audit.store.now', side_effect=lambda: self.ts)
        clock.start()
        self.addCleanup(clock.stop)
        s.init(self.path)
        with s.connect(self.path, True) as db:
            self.token = s.enroll(db, s.issue(db, 'node'))
        self.row = dict(project='p', name='ct', status='Running', uuid=str(uuid4()),
                        ban=False, ban_capable=True, auto_ban_capable=True,
                        ips=['192.0.2.7', '2001:db8::1'])

    def push(self, scan=None, **extra):
        self.ts += 1
        row = dict(self.row, **extra)
        if scan is not None:
            row['subnet_scan'] = scan
        with s.connect(self.path, True) as db:
            return s.report(db, self.token, dict(instances=[row], sampled=self.ts,
                            version='test', arch='test'), response=True)

    def test_risk_independent_from_abuse_and_missing_does_not_recover(self):
        with s.connect(self.path, True) as db:
            self.assertEqual((s.settings(db)['subnet_scan'], s.settings(db)['alert_subnet_scan']), (16, 1))
            p = abuse.default_policy() | {'enabled': True}
            abuse.configure(db, dict(id=1, policy=p, confirm='node'))
        low = evidence(22, 15, 15, 0, 15)
        hit = evidence(22, 16, 12, 4, 12)
        self.assertEqual(self.push(low), {'interval': 15})
        with s.connect(self.path) as db:
            self.assertEqual(s.dashboard(db)['events'], [])
        self.assertEqual(self.push(hit), {'interval': 15})
        self.assertEqual(self.push(), {'interval': 15})  # legacy or unavailable
        with s.connect(self.path) as db:
            d = s.dashboard(db)
            self.assertEqual(d['active'], 1)
            event = d['events'][0]
            self.assertEqual((event['kind'], event['hits']), ('subnet_scan', 1))
            for text in ('120', '22', '16', 'SYN_SENT', 'ESTABLISHED'):
                self.assertIn(text, event['detail'])
            self.assertNotIn('192.0.2', event['detail'])
            self.assertEqual(db.execute('SELECT count(*) FROM outbox').fetchone()[0], 0)
            self.assertEqual(db.execute('SELECT count(*) FROM abuse_cases').fetchone()[0], 0)
            self.assertEqual(db.execute('SELECT count(*) FROM commands').fetchone()[0], 0)
        # Concentrated established web traffic is context, not a scan risk.
        self.push(evidence(8443, 64, 0, 64, 0))
        with s.connect(self.path) as db:
            self.assertEqual(s.dashboard(db)['active'], 0)
            h = s.network(db, dict(id=1, target='p/ct', hours=1))
            self.assertEqual(h['instance_ips'], self.row['ips'])
            self.assertEqual(h['rows'][0]['subnet_scan'], hit)
            self.assertEqual(h['rows'][0]['subnet_scan_samples'], 3)
        self.push(evidence(8080, 16, 16, 0, 16))
        with s.connect(self.path, True) as db:
            self.assertEqual(s.dashboard(db)['active'], 1)
            s.configure(db, {'alert_subnet_scan': 0})
            self.assertEqual(s.dashboard(db)['active'], 0)
            self.assertEqual(s.dashboard(db)['events'][0]['end_reason'], 'disabled')
            s.configure(db, {'alert_subnet_scan': 2, 'subnet_scan': 20})
        self.push(evidence(22, 20, 0, 20, 0))
        with s.connect(self.path) as db:
            self.assertEqual(s.dashboard(db)['active'], 1)
            self.assertEqual(db.execute("SELECT count(*) FROM outbox WHERE kind='subnet_scan'").fetchone()[0], 1)

    def test_regular_automatic_destination_rule_unchanged(self):
        with s.connect(self.path, True) as db:
            p = abuse.default_policy() | {'enabled': True}
            for key, rule in p['rules'].items():
                rule['enabled'] = key == 'dst'
            p['rules']['dst'].update(threshold=2, observations=1)
            abuse.configure(db, dict(id=1, policy=p, confirm='node'))
        benign_web = evidence(443, 20, 0, 20, 0)
        self.assertEqual(self.push(benign_web, dst_count=20), {'interval': 15})
        result = self.push(benign_web, dst_count=20)
        self.assertEqual(result['command']['action'], 'auto_ban')
        with s.connect(self.path) as db:
            reasons = json.loads(db.execute('SELECT context FROM abuse_cases').fetchone()[0])['reasons']
            self.assertEqual([r['rule'] for r in reasons], ['dst'])
            self.assertEqual(s.dashboard(db)['events'], [])

    def test_validation_and_instance_ips_for_missing_snapshot(self):
        good = evidence(22, 16, 12, 4, 12)
        self.assertEqual(s.clean(dict(self.row, subnet_scan=good))['subnet_scan'], good)
        self.assertNotIn('subnet_scan', s.clean(self.row))
        self.assertNotIn('subnet_scan', s.clean(dict(self.row, subnet_scan=None)))
        for bad in (good | {'prefix': '192.0.2.0/24'}, good | {'window_seconds': 121},
                    good | {'port': None}, good | {'port': True}, good | {'destinations': 257},
                    good | {'syn_only': 13}, good | {'syn_sent': 11}, evidence() | {'port': 22}):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                s.clean(dict(self.row, subnet_scan=bad))
        self.push(good)
        self.ts += 60
        with s.connect(self.path, True) as db:
            s.maintain(db)
            self.assertEqual(s.network(db, dict(id=1, target='p/ct', hours=1))['instance_ips'], self.row['ips'])
            s.report(db, self.token, dict(instances=[], sampled=self.ts, version='test', arch='test'))
            self.assertEqual(s.network(db, dict(id=1, target='p/ct', hours=1))['instance_ips'], [])


if __name__ == '__main__':
    unittest.main()
