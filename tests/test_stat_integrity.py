"""Telemetry integrity regressions: synthetic /proc, in-memory data and local SQLite."""
import ipaddress
import io
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import Mock, patch
from uuid import uuid4

import agent
from audit import abuse, store as s


def proc_ip(address):
    packed = ipaddress.ip_address(address).packed
    return ''.join(f'{int.from_bytes(packed[i:i+4], sys.byteorder):08X}' for i in range(0, len(packed), 4))


class AgentIntegrity(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.sampler = agent.Sampler(proc_root=self.root)
        self.net = self.root / '33' / 'net'
        self.net.mkdir(parents=True)
        self.nic = {'hwaddr': '00:00:00:00:00:01', 'counters': {'bytes_received': 100, 'bytes_sent': 100}}
        self.item = dict(type='container', name='ct', project='p', status='Running',
                         config={'volatile.uuid': str(uuid4())}, expanded_config={}, expanded_devices={},
                         state=dict(status='Running', pid=33, started_at='start',
                                    cpu={'usage': 1000000000}, network={'eth0': self.nic}))
        self.tcp(('', '127.0.0.1', 40000, '192.0.2.1', 22, 1, 10))

    def tcp(self, *entries):
        for suffix in ('', '6'):
            (self.net / ('tcp' + suffix)).write_text('header\n' + ''.join(
                f'{i}: {proc_ip(local)}:{lp:04X} {proc_ip(remote)}:{rp:04X} {state:02X} 0:0 0:0 0 1000 0 {inode}\n'
                for i, (family, local, lp, remote, rp, state, inode) in enumerate(entries) if family == suffix))

    def sample(self, at):
        return self.sampler.measure([self.item], None, at)[0]

    def birth(self, value):
        # Linux /proc stat field 22, with a tricky comm containing ')' and spaces.
        (self.net.parent / 'stat').write_text('33 (name ) here) S ' + '0 ' * 18 + str(value))

    def test_pid_reuse_and_network_recreation_do_not_bridge_counters(self):
        self.birth(100)
        first = self.sample(1)
        self.nic['counters']['bytes_received'] += 10
        row = self.sample(3)
        self.assertEqual((row['rx_bytes'], row['tx_bytes'], row['new_tcp']), (10, 0, 0))
        self.assertEqual(first['incarnation'], row['incarnation'])
        self.birth(200)  # Same UUID, PID and Incus metadata, different kernel process.
        self.item['state']['cpu']['usage'] += 5000000000
        self.nic['counters']['bytes_received'] += 9999
        row = self.sample(5)
        self.assertNotEqual(row['incarnation'], first['incarnation'])
        for metric in ('cpu', 'rx_bytes', 'tx_bytes', 'new_tcp'):
            self.assertNotIn(metric, row)
        self.nic['hwaddr'] = '00:00:00:00:00:02'
        self.nic['counters']['bytes_received'] += 500
        row = self.sample(7)
        self.assertNotIn('rx_bytes', row)
        self.assertNotIn('tx_rate', row)
        self.assertEqual(self.sample(9)['rx_bytes'], 0)

    def test_counter_wrap_reset_missing_and_long_gap_are_not_zero(self):
        self.nic['counters']['bytes_received'] = 2**64 - 2
        first = self.sample(1)
        self.assertEqual(s.clean(first)['rx'], 2**64 - 2)
        self.nic['counters']['bytes_received'] = 12  # wrap/reset is ambiguous, never infer bytes
        row = self.sample(3)
        self.assertNotIn('rx_bytes', row)
        self.assertNotIn('tx_bytes', row)
        self.nic['counters']['bytes_received'] = None
        self.assertNotIn('rx', self.sample(5))
        self.nic['counters']['bytes_received'] = 30
        self.assertNotIn('rx_bytes', self.sample(7))
        self.assertEqual(self.sample(9)['rx_bytes'], 0)
        self.nic['counters']['bytes_received'] += 500
        row = self.sample(610)
        for metric in ('cpu', 'rx_bytes', 'tx_bytes', 'rx_rate', 'new_tcp', 'sample_span'):
            self.assertNotIn(metric, row)
        self.assertEqual(self.sample(611)['rx_rate'], 0)

    def test_namespace_change_and_known_sharing(self):
        ns = {'1': 'net:[1]', '33': 'net:[2]'}
        self.sampler.connections = False  # namespace checks still apply to byte counters
        with patch('agent.os.readlink', side_effect=lambda p: ns[Path(p).parent.parent.name]):
            self.sample(1)
            self.nic['counters']['bytes_received'] += 5
            self.assertEqual(self.sample(3)['rx_bytes'], 5)
            ns['33'] = 'net:[3]'
            self.nic['counters']['bytes_received'] += 5
            self.assertNotIn('rx_bytes', self.sample(5))
            self.assertEqual(self.sample(7)['rx_bytes'], 0)
            ns['33'] = 'net:[1]'
            self.sampler.connections = True
            shared = self.sample(9)
            self.assertNotIn('rx', shared)
            self.assertNotIn('tcp', shared)

    def test_tcp_direction_matches_local_address_and_family(self):
        self.tcp(('', '127.0.0.1', 80, '0.0.0.0', 0, 10, 1),
                 ('', '127.0.0.1', 80, '192.0.2.1', 35000, 1, 2),
                 ('', '10.0.0.1', 80, '192.0.2.2', 22, 1, 3),
                 ('6', '::1', 80, '2001:db8::1', 22, 1, 4),
                 ('6', '::', 443, '::', 0, 10, 5),
                 ('6', '::ffff:10.0.0.1', 443, '::ffff:192.0.2.3', 35000, 1, 6))
        scan = []
        profile = agent.tcp_profile(33, self.root, record_peers=True, scan_targets=scan)
        self.assertEqual(profile['tcp'], 4)
        self.assertEqual(profile['src'], {'192.0.2.1': 1, '192.0.2.3': 1})
        self.assertEqual(profile['dst'], {'192.0.2.2': 1, '2001:db8::1': 1})
        self.assertEqual(scan[0][0], {(int(ipaddress.ip_address('192.0.2.2')), 22): agent.SCAN_ESTABLISHED})

    def test_host_cpu_reset_and_failed_read_break_baseline(self):
        sampler = agent.HostSampler(self.root)
        stat = self.root / 'stat'
        def collect(ticks):
            stat.write_text('cpu ' + ' '.join(map(str, ticks)) + '\ncpu0 0\n')
            # statvfs is Linux-only; this regression runs on Windows too.
            with patch.object(sampler, 'filesystem'):
                return sampler.collect()
        self.assertNotIn('cpu', collect([100, 20, 50, 100, 10, 0, 0, 0]))
        self.assertEqual(collect([110, 20, 50, 110, 10, 0, 0, 0])['cpu'], 50)
        # A decrease masked by growth in the aggregate must invalidate CPU.
        self.assertNotIn('cpu', collect([105, 20, 80, 120, 10, 0, 0, 0]))
        self.assertEqual(collect([115, 20, 80, 130, 10, 0, 0, 0])['cpu'], 50)
        stat.unlink()
        with patch.object(sampler, 'filesystem'):
            self.assertNotIn('cpu', sampler.collect())
        self.assertNotIn('cpu', collect([125, 20, 80, 140, 10, 0, 0, 0]))

    def test_socket_read_empty_and_malformed_udp_are_missing(self):
        udp = self.net / 'udp'
        udp.write_text('')
        self.assertIsNone(agent.socket_count(33, 'udp', self.root))
        udp.write_text('header\nbroken\n')
        self.assertIsNone(agent.socket_count(33, 'udp', self.root))
        udp.write_text('header\n')
        self.assertEqual(agent.socket_count(33, 'udp', self.root), 0)


class TransportIntegrity(unittest.TestCase):
    def test_reject_ambiguous_origins_before_transport(self):
        invalid = ('https://controller.invalid?', 'https://controller.invalid/#',
                   'https://@controller.invalid', 'https://:secret@controller.invalid',
                   'https://user@controller.invalid', 'https://controller.invalid//',
                   'https://controller.invalid/path', 'https://controller.invalid:',
                   'https://controller.invalid:0', 'https://controller.invalid:65536',
                   'https://[::1]unexpected', ' https://controller.invalid',
                   'https://controller.invalid\n', 'https://con\ttroller.invalid',
                   'https://controller.invalid\x7f', 'https://controller.invalid\\',
                   'http://controller.invalid')
        with patch('agent.http.client.HTTPConnection') as http, patch('agent.http.client.HTTPSConnection') as https:
            for origin in invalid:
                with self.subTest(origin=origin), self.assertRaises(ValueError):
                    agent.post(origin, '/api/v1/report', 'secret', {})
            http.assert_not_called()
            https.assert_not_called()

    def test_accept_https_and_loopback_http_with_bounded_reads(self):
        for origin, secure, host, port in (('https://controller.invalid:8443/', True, 'controller.invalid', 8443),
                                           ('http://localhost', False, 'localhost', None),
                                           ('http://127.0.0.1:8000', False, '127.0.0.1', 8000),
                                           ('http://[::1]:8000/', False, '::1', 8000)):
            with self.subTest(origin=origin), patch('agent.http.client.HTTPSConnection' if secure else
                                                   'agent.http.client.HTTPConnection') as connection:
                response = Mock(status=200)
                response.read.side_effect = io.BytesIO(b'{"ok": true}').read
                conn = connection.return_value
                conn.getresponse.return_value = response
                self.assertEqual(agent.post(origin, '/api/v1/report', 'token', {}), {'ok': True})
                connection.assert_called_once_with(host, port, timeout=20)
                response.read.assert_called_once_with(8 * 1024 * 1024 + 1)
                conn.close.assert_called_once()

    def test_size_limit_including_unknown_length_and_exact_boundary(self):
        with patch('agent.MAX_RESPONSE_BYTES', 16), patch('agent.http.client.HTTPSConnection') as connection:
            conn = connection.return_value
            for body, allowed in ((b'{}' + b' ' * 14, True), (b'{}' + b' ' * 15, False)):
                response = Mock(status=200)
                response.read.side_effect = io.BytesIO(body).read
                conn.getresponse.return_value = response
                if allowed:
                    self.assertEqual(agent.post('https://controller.invalid', '/', 'token', {}), {})
                else:
                    with self.assertRaisesRegex(ValueError, 'size limit'):
                        agent.post('https://controller.invalid', '/', 'token', {})
                response.read.assert_called_once_with(17)
            self.assertEqual(conn.close.call_count, 2)


class StoreIntegrity(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.path = Path(temp.name) / 'metrics.sqlite'
        self.clock = 3600000
        clock = patch('audit.store.now', side_effect=lambda: self.clock)
        clock.start()
        self.addCleanup(clock.stop)
        s.init(self.path)
        with s.connect(self.path, True) as db:
            self.token = s.enroll(db, s.issue(db, 'test'))
        self.row = dict(project='p', name='ct', status='Running', uuid=str(uuid4()),
                        incarnation='a'*64, ban=False, ban_capable=True, auto_ban_capable=True)

    def push(self, *, advance=15, sampled=None, rows=None, **metrics):
        self.clock += advance
        with s.connect(self.path, True) as db:
            return s.report(db, self.token, dict(instances=rows if rows is not None else [dict(self.row, **metrics)],
                            sampled=self.clock if sampled is None else sampled, version='test', arch='test'), response=True)

    def policy(self, name, **options):
        p = abuse.default_policy()
        p['enabled'] = True
        for k, r in p['rules'].items():
            r['enabled'] = k == name
        p['rules'][name].update(options)
        with s.connect(self.path, True) as db:
            abuse.configure(db, dict(id=1, policy=p, confirm='test'))

    def history(self, db):
        return s.network(db, dict(id=1, target='p/ct', hours=1))

    def test_history_uses_collection_time_and_rejects_overlap(self):
        self.clock -= 5
        stamp = self.clock - 5
        self.push(advance=10, sampled=stamp, rx_bytes=10, tx_bytes=20, sample_span=10, tcp=3)
        self.push(advance=5, sampled=stamp+5, rx_bytes=500, tx_bytes=500,
                  sample_span=10, rx_rate=100, tx_rate=100, cpu=999, tcp=4)
        with s.connect(self.path) as db:
            self.assertEqual([r[0] for r in db.execute('SELECT ts FROM samples ORDER BY ts')], [stamp, stamp+5])
            self.assertEqual(tuple(db.execute('SELECT hour,peak,rx,tx FROM hourly').fetchone()),
                             (stamp - stamp % 3600, 4, 10, 20))
            b = self.history(db)['rows'][0]
            self.assertEqual((b['traffic'], b['tcp'], b['deltas']), (30, 4, 1))
            self.assertNotIn('speed', b)
            self.assertNotIn('cpu', b)

    def test_dashboard_does_not_show_next_bucket_before_utc_hour(self):
        bound = self.clock
        self.clock -= 10
        self.push(advance=0, rx_bytes=10, tx_bytes=20, tcp=2)
        self.push(advance=7, sampled=bound+2, rx_bytes=200, tx_bytes=100, tcp=9)
        with s.connect(self.path) as db:
            before = s.dashboard(db)['trend']
            self.assertEqual(before, [dict(hour=bound-3600, peak=2, rx=10, tx=20)])
            self.assertEqual(db.execute('SELECT count(*) FROM hourly').fetchone()[0], 2)
        self.clock = bound
        with s.connect(self.path) as db:
            at_boundary = s.dashboard(db)['trend']
            self.assertEqual(at_boundary, before + [dict(hour=bound, peak=9, rx=200, tx=100)])

    def test_revoke_closes_incident_without_calling_it_recovered(self):
        self.push(tcp=3000)
        with s.connect(self.path, True) as db:
            active = next(e for e in s.dashboard(db)['events'] if e['kind'] == 'tcp')
            self.assertIsNone(active['ended'])
            self.clock += 5
            s.update_node(db, dict(id=1, confirm='test'))
            dash = s.dashboard(db)
            event = next(e for e in dash['events'] if e['id'] == active['id'])
            self.assertEqual((event['ended'], event['end_reason'], event['last']),
                             (self.clock, 'node_revoked', active['last']))
            self.assertEqual((dash['active'], dash['unacked']), (0, 0))

    def test_late_or_duplicate_sample_cannot_increment_history_or_abuse_hits(self):
        self.policy('new_tcp', observations=2)
        metrics = dict(rx_bytes=10, tx_bytes=20, sample_span=15, new_tcp=600)
        self.assertNotIn('command', self.push(**metrics))
        stamp = self.clock
        self.assertNotIn('command', self.push(advance=1, sampled=stamp, **metrics))
        self.assertNotIn('command', self.push(advance=1, sampled=stamp - 1, **metrics))
        with s.connect(self.path) as db:
            self.assertEqual(db.execute('SELECT count(*) FROM samples').fetchone()[0], 1)
            self.assertEqual(db.execute('SELECT count(*) FROM abuse_observations').fetchone()[0], 1)
            self.assertEqual(tuple(db.execute('SELECT rx,tx FROM hourly').fetchone()), (10, 20))
        self.assertNotIn('command', self.push(advance=13, **metrics))
        self.assertIn('command', self.push(**metrics))
        with s.connect(self.path) as db:
            self.assertEqual(tuple(db.execute('SELECT rx,tx FROM hourly').fetchone()), (30, 60))

    def test_instance_replacement_closes_incident_and_hides_other_uuid_history(self):
        self.push(tcp=2000, src={'192.0.2.1': 1200})
        self.row.update(uuid=str(uuid4()), incarnation='b'*64)
        self.push(tcp=2100, src={'192.0.2.2': 100})
        with s.connect(self.path) as db:
            events = db.execute('SELECT hits,ended,end_reason FROM events ORDER BY id').fetchall()
            self.assertEqual((events[0]['hits'], events[0]['end_reason'], events[1]['hits'], events[1]['ended']),
                             (1, 'identity_changed', 1, None))
            h = self.history(db)
            self.assertEqual(h['peers']['src'], {'192.0.2.2': 100})
            self.assertEqual(sum(b['samples'] for b in h['rows']), 1)
        self.push(rows=[])
        with s.connect(self.path) as db:
            self.assertEqual(self.history(db)['peers']['src'], {'192.0.2.2': 100})

    def test_quota_missing_dimension_does_not_report_recovery(self):
        info = dict(rx_limit='1Mbit', tx_limit='1Mbit')
        self.push(info=info, rx_rate=125000, tx_rate=0)
        self.push(info=info, rx_rate=None, tx_rate=1)
        with s.connect(self.path) as db:
            self.assertIsNone(db.execute("SELECT ended FROM events WHERE kind='quota_pct'").fetchone()[0])
        self.push(info=info, rx_rate=0, tx_rate=0)
        with s.connect(self.path) as db:
            self.assertIsNotNone(db.execute("SELECT ended FROM events WHERE kind='quota_pct'").fetchone()[0])

    def test_node_peak_requires_all_running_instances_and_removed_history_exists(self):
        self.push(rows=[dict(self.row, tcp=9), dict(self.row, name='other', tcp=None)])
        with s.connect(self.path) as db:
            self.assertIsNone(db.execute('SELECT peak FROM hourly').fetchone()[0])
        self.push(rows=[])
        with s.connect(self.path) as db:
            self.assertEqual(db.execute('SELECT peak FROM hourly').fetchone()[0], 0)
            self.assertEqual(self.history(db)['rows'][0]['tcp'], 9)

    def test_restart_resets_hits_and_prevents_redelivery_to_new_run(self):
        self.policy('tcp', observations=1)
        self.assertNotIn('command', self.push(tcp=900))
        self.row['incarnation'] = 'b'*64
        self.assertNotIn('command', self.push(tcp=900))
        cmd = self.push(tcp=900)['command']
        self.row['incarnation'] = 'c'*64
        self.assertNotIn('command', self.push(tcp=900))
        with s.connect(self.path) as db:
            self.assertEqual(db.execute('SELECT dispatch_allowed FROM abuse_cases WHERE id=?', (cmd['id'],)).fetchone()[0], 0)
        # A delivered action still has an acknowledgement path.
        with s.connect(self.path, True) as db:
            self.assertEqual(s.control.result(db, self.token, dict(id=cmd['id'], ok=False, error='state_changed')), {'ok': True})

    def test_traffic_difference_does_not_sum_across_unknown_gap(self):
        self.policy('traffic', threshold_gb=1)
        self.assertNotIn('command', self.push(rx_bytes=600000000, tx_bytes=0, sample_span=15))
        self.assertNotIn('command', self.push(rx_bytes=None, tx_bytes=None))
        self.assertNotIn('command', self.push(rx_bytes=600000000, tx_bytes=0, sample_span=15))
        cmd = self.push(rx_bytes=600000000, tx_bytes=0, sample_span=15)['command']
        with s.connect(self.path) as db:
            reason = json.loads(db.execute('SELECT context FROM abuse_cases WHERE id=?', (cmd['id'],)).fetchone()[0])['reasons'][0]
            self.assertEqual((reason['hits'], reason['rx_bytes']), (2, 1200000000))

    def test_counter_bounds_are_integer_and_hourly_overflow_rolls_back(self):
        for metric in ('rx', 'memory', 'disk_total', 'processes'):
            with self.subTest(metric=metric), self.assertRaises(ValueError):
                s.clean(dict(self.row, **{metric: 1.5}))
        with s.connect(self.path, True) as db:
            db.execute('INSERT INTO hourly VALUES(?,?,?,?,?)', (self.clock, 1, 0, 2**63-1, 0))
        with self.assertRaises(ValueError):
            self.push(rx_bytes=1, tx_bytes=1)
        with s.connect(self.path) as db:
            self.assertEqual(db.execute('SELECT rx FROM hourly').fetchone()[0], 2**63-1)
            self.assertEqual(db.execute('SELECT count(*) FROM samples').fetchone()[0], 0)


if __name__ == '__main__':
    unittest.main()
