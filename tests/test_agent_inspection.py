"""Synthetic procfs/Incus tests; no real host, namespace entry or network access."""
from copy import deepcopy
import ipaddress
import json
from pathlib import Path
import sys
import tempfile
import time
import unittest
from unittest.mock import patch
from urllib.parse import parse_qs, urlsplit

import agent
import agent_inspection as ins
from audit import inspection, process_analysis

UUID = 'c2e73047-550c-4a71-aabe-fc62bfeb23b2'
TASK = 'inspect-1'
ROOT = Path('/fake-proc')


def address(ip, port):
    raw = ipaddress.ip_address(ip).packed
    return b''.join(f'{int.from_bytes(raw[i:i+4], sys.byteorder):08X}'.encode()
                    for i in range(0, len(raw), 4)) + f':{port:04X}'.encode()


def socket_line(local, remote, state, inode):
    return b'0: ' + address(*local) + b' ' + address(*remote) + b' ' + state + b' 0 0 0 0 0 ' + str(inode).encode() + b'\n'


def process(pid, local, ppid, comm, exe, pidns=42, netns=43, cgroup='/lxc.payload.ct/system.slice'):
    return dict(pid=pid, local=local, ppid=ppid, comm=comm, exe=exe, pidns=pidns, netns=netns,
                cgroup=cgroup, fds=[], args=b'', start=123)


class Fixture:
    def __init__(self):
        self.data = {
            1: process(1, 1, 0, b'host', '/host-secret/init', pidns=1, netns=2, cgroup='/init.scope'),
            200: process(200, 1, 1, b'systemd', '/secret/init/systemd', cgroup='/lxc.payload.ct/init.scope'),
            201: process(201, 7, 200, b'systemd', '/secret/folder/xray'),
            202: process(202, 8, 200, b'192.0.2.4', '/memfd:secret-password (deleted)'),
            301: process(301, 5, 1, b'host-secret', '/other-secret/host', pidns=44, netns=45,
                         cgroup='/lxc.payload.ct-other/system.slice'),
        }
        self.data[201]['fds'] = ['socket:[11]', 'socket:[12]', 'socket:[12]', 'socket:[13]', 'socket:[14]',
                                 'socket:[15]', '/secret/fd']
        self.data[201]['args'] = b'xray\0--secret=PASSWORD\0'
        self.tables = {'tcp': [
            socket_line(('0.0.0.0', 443), ('0.0.0.0', 0), b'0A', 11),
            socket_line(('10.0.0.5', 443), ('8.8.8.8', 54321), b'01', 12),
            socket_line(('10.0.0.5', 50000), ('1.1.1.1', 443), b'01', 13),
            socket_line(('10.0.0.5', 50001), ('1.1.1.1', 80), b'02', 14),
        ], 'tcp6': [], 'udp': [socket_line(('127.0.0.1', 53), ('0.0.0.0', 0), b'07', 15)],
            'udp6': []}
        self.sensitive_reads = []
        self.net_reads = []

    def proc(self, root, pid):
        assert root == ROOT
        return FakeProc(self, self.data[pid])

    def collect(self, count=3):
        with patch.object(ins, 'Proc', self.proc), patch.object(ins, 'pids', return_value=iter(self.data)):
            return ins.collect(200, count, ROOT)


class FakeProc:
    def __init__(self, fixture, data):
        self.fixture, self.data = fixture, data

    def __enter__(self):
        return self

    def __exit__(self, *_):
        pass

    def read(self, path, maximum, budget):
        budget.check()
        d = self.data
        if path == 'stat':
            values = [b'S', str(d['ppid']).encode()] + [b'0'] * 17 + [str(d['start']).encode()]
            value = str(d['pid']).encode() + b' (' + d['comm'] + b') ' + b' '.join(values)
        elif path == 'status':
            value = f"Name:\ttest\nNSpid:\t{d['pid']}\t{d['local']}\n".encode()
        elif path == 'cgroup':
            value = f"0::{d['cgroup']}\n".encode()
        elif path == 'cmdline':
            self.fixture.sensitive_reads.append((d['pid'], path))
            value = d['args']
        else:
            raise AssertionError(path)
        budget.charge(len(value))
        if len(value) > maximum:
            raise ValueError()
        return value

    def link(self, path):
        d = self.data
        if path == 'ns/pid':
            return f"pid:[{d['pidns']}]"
        if path == 'ns/net':
            return f"net:[{d['netns']}]"
        if path == 'exe':
            self.fixture.sensitive_reads.append((d['pid'], path))
            if d['exe'] is None:
                raise PermissionError()
            return d['exe']
        raise AssertionError(path)

    def fds(self, budget):
        d = self.data
        self.fixture.sensitive_reads.append((d['pid'], 'fd'))
        if d.get('fd_denied'):
            raise PermissionError()
        for i, target in enumerate(d['fds']):
            if i >= ins.MAX_PROCESS_FDS or budget.fds >= ins.MAX_FDS:
                budget.limit('fd_limit')
            budget.fds += 1
            yield target

    def net_lines(self, protocol, budget):
        self.fixture.net_reads.append((self.data['pid'], protocol))
        if self.data.get('net_denied'):
            raise PermissionError()
        yield from self.fixture.tables[protocol]


class ProcInspection(unittest.TestCase):
    def test_scope_private_data_and_socket_attribution(self):
        f = Fixture()
        evidence = f.collect()
        self.assertEqual(evidence['network_coverage'], 'complete')
        self.assertEqual(evidence['limitations'], [])
        self.assertEqual((evidence['process_count'], evidence['scanned'], evidence['unattributed']), (3, 3, 0))
        self.assertEqual([r['pid'] for r in evidence['processes']], [1, 7, 8])
        row = evidence['processes'][1]
        self.assertEqual(row, dict(pid=7, ppid=1, comm='systemd', exe='xray', flags=['name_mismatch', 'proxy_tool'],
                                   tcp_in=1, tcp_out=1, tcp_syn=1, udp=1, peers=2, public_peers=2,
                                   remote_ports=3, remote_ports_sample=[80, 443, 54321],
                                   tcp_syn_peers=1, tcp_syn_remote_ports=1,
                                   tcp_out_peers=1, tcp_out_remote_ports=1,
                                   listen=[dict(proto='tcp', port=443, scope='wildcard'),
                                           dict(proto='udp', port=53, scope='loopback')]))
        self.assertEqual(evidence['processes'][0]['ppid'], 0)
        self.assertEqual(evidence['processes'][2]['flags'], ['exe_deleted', 'memfd_exe'])
        self.assertEqual(evidence['processes'][2]['comm'], '[redacted]')
        self.assertIsNone(evidence['processes'][2]['exe'])
        self.assertTrue(all(pid in (200, 201, 202) for pid, _ in f.sensitive_reads))
        self.assertTrue(all(pid == 200 for pid, _ in f.net_reads))
        text = json.dumps(evidence)
        for secret in ('PASSWORD', 'secret', '/host', '192.0.2.4', '1.1.1.1', '8.8.8.8', '10.0.0.5', 'socket:['):
            self.assertNotIn(secret, text)

    def test_directional_fanout_ignores_inbound_udp_and_unrelated_states(self):
        f = Fixture()
        f.data[201].update(comm=b'python3', exe='/fixture/python3', fds=[])
        f.tables = {proto: [] for proto in f.tables}

        def add(proto, local, remote, state):
            inode = 100 + sum(map(len, f.tables.values()))
            f.tables[proto].append(socket_line(local, remote, state, inode))
            f.data[201]['fds'].append(f'socket:[{inode}]')

        # All addresses/states are fabricated procfs rows; no sockets are opened.
        add('tcp', ('0.0.0.0', 8000), ('0.0.0.0', 0), b'0A')
        add('tcp6', ('::', 8001), ('::', 0), b'0A')
        for n in range(20):
            add('tcp', ('10.0.0.2', 40000+n), ('10.0.0.3', 9000), b'02')
        f.data[201]['fds'].append(f.data[201]['fds'][-1])  # Same inode, not a new socket.
        for n in range(25):
            add('tcp', ('10.0.0.2', 41000+n), ('10.0.0.3', 9000), b'01')
        for n in range(15):
            add('tcp', ('10.0.0.2', 8000), (f'10.0.1.{n+1}', 50000+n), b'01')
            add('udp', ('10.0.0.2', 53000+n), (f'10.0.2.{n+1}', 51000+n), b'01')
        add('tcp6', ('fd00::2', 8001), ('fd00::3', 50015), b'01')
        add('tcp6', ('fd00::2', 42000), ('fd00::4', 9000), b'01')
        add('tcp', ('10.0.0.2', 8000), ('10.0.9.1', 55555), b'03')  # SYN_RECV
        add('tcp', ('10.0.0.2', 8000), ('10.0.9.2', 55556), b'06')  # TIME_WAIT
        evidence = f.collect()
        self.assertEqual(evidence['network_coverage'], 'complete')
        self.assertEqual(json.loads(inspection.encode_evidence(evidence)), evidence)
        row = evidence['processes'][1]
        self.assertEqual((row['tcp_syn'], row['tcp_in'], row['tcp_out'], row['udp']), (20, 16, 26, 15))
        self.assertGreaterEqual(row['peers'], 25)
        self.assertGreaterEqual(row['remote_ports'], 20)
        self.assertEqual((row['tcp_syn_peers'], row['tcp_syn_remote_ports']), (1, 1))
        self.assertEqual((row['tcp_out_peers'], row['tcp_out_remote_ports']), (2, 1))
        self.assertEqual(row['public_peers'], 0)
        self.assertFalse(any(s['code'].startswith('scan_') for s in process_analysis.derived_evidence(evidence)['signals']))
        encoded = json.dumps(evidence)
        for address in ('10.0.0.3', '10.0.1.1', 'fd00::4'):
            self.assertNotIn(address, encoded)

        # Add genuinely different synthetic destinations/ports to each subset.
        for n in range(14):
            add('tcp6', ('fd00::2', 43000+n), (f'fd00::{10+n}', 9100+n), b'02')
        add('tcp', ('10.0.0.2', 44000), ('10.0.0.3', 9001), b'01')
        evidence = f.collect()
        row = evidence['processes'][1]
        self.assertEqual((row['tcp_syn_peers'], row['tcp_syn_remote_ports']), (15, 15))
        self.assertEqual((row['tcp_out_peers'], row['tcp_out_remote_ports']), (2, 2))
        self.assertEqual(json.loads(inspection.encode_evidence(evidence)), evidence)
        signals = [s for s in process_analysis.derived_evidence(evidence)['signals'] if s['pid'] == row['pid']]
        self.assertEqual([(s['code'], s['severity']) for s in signals], [('scan_syn_fanout', 'high')])

    def test_safe_worker_comm_and_exact_udev_alias(self):
        f = Fixture()
        f.data[201].update(comm=b'systemd-udevd', exe='/usr/bin/udevadm')
        f.data[202].update(comm=b'kworker/u8:2', exe='/usr/bin/python3')
        evidence = f.collect()
        self.assertEqual(json.loads(inspection.encode_evidence(evidence)), evidence)
        udev, worker = evidence['processes'][1:]
        self.assertEqual((udev['comm'], udev['exe'], udev['flags']), ('systemd-udevd', 'udevadm', []))
        self.assertEqual((worker['comm'], worker['exe'], worker['flags']), ('kworker/u8:2', 'python3', ['name_mismatch']))
        self.assertEqual(ins.safe_comm(b'kworker/0:1H'), 'kworker/0:1H')
        self.assertIsNone(ins.safe_name('kworker/u8:2'))  # No executable/path exception.
        for raw in (b'/etc/passwd', b'kworker/../../x', b'kworker/secret', b'kworker/u8:2/x',
                    b'kworker/u8:2.txt', b'kworker/u12345:12345', b'kworker/u8:2\n', b'kworker/10.0.0.1'):
            with self.subTest(raw=raw):
                self.assertEqual(ins.safe_comm(raw), '[redacted]')
        self.assertTrue(ins.name_mismatch('systemd-udevd', 'python3'))
        self.assertTrue(ins.name_mismatch('systemd', 'udevadm'))
        self.assertTrue(ins.name_mismatch('systemd-udev', 'udevadm'))

    def test_same_net_namespace_other_container_denies_network(self):
        f = Fixture()
        f.data[301]['netns'] = 43
        evidence = f.collect()
        self.assertEqual(evidence['network_coverage'], 'partial')
        self.assertIn('namespace_partial', evidence['limitations'])
        self.assertEqual(f.net_reads, [])
        self.assertFalse(any(pid == 301 for pid, _ in f.sensitive_reads))
        for row in evidence['processes']:
            self.assertTrue(all(row[key] is None for key in ins.NET_FIELDS))

    def test_same_pid_namespace_wrong_cgroup_is_not_read(self):
        f = Fixture()
        f.data[301]['pidns'] = 42
        e = f.collect()
        self.assertEqual([p['pid'] for p in e['processes']], [1, 7, 8])
        self.assertIn('namespace_partial', e['limitations'])
        self.assertFalse(any(pid == 301 for pid, _ in f.sensitive_reads))

    def test_container_host_pid_and_shared_host_net(self):
        f = Fixture()
        f.data[200]['pidns'] = 1
        with self.assertRaisesRegex(ins.InspectionError, '^identity_changed$'):
            f.collect()
        f = Fixture()
        f.data[200]['netns'] = 2
        e = f.collect()
        self.assertEqual(e['network_coverage'], 'partial')
        self.assertFalse(f.net_reads)

    def test_permission_failures_are_not_zero_counts(self):
        f = Fixture()
        f.data[201].update(exe=None, fd_denied=True)
        e = f.collect()
        row = e['processes'][1]
        self.assertTrue(all(row[key] is None for key in ins.NET_FIELDS))
        self.assertIn('exe_unreadable', row['flags'])
        self.assertIn('fd_unreadable', e['limitations'])
        self.assertEqual(e['network_coverage'], 'partial')
        self.assertGreater(e['unattributed'], 0)
        f = Fixture()
        f.data[200]['net_denied'] = True
        e = f.collect()
        self.assertIn('net_unreadable', e['limitations'])
        self.assertTrue(all(e['processes'][1][key] is None for key in ins.NET_FIELDS))

    def test_limits_and_unattributed_counts(self):
        f = Fixture()
        with patch.object(ins, 'MAX_PROCESSES', 2), patch.object(ins, 'MAX_PROCESS_FDS', 2):
            e = f.collect(9)
        self.assertEqual((e['process_count'], e['scanned'], len(e['processes'])), (9, 2, 2))
        self.assertEqual(e['network_coverage'], 'partial')
        self.assertTrue(e['truncated'])
        self.assertTrue({'process_limit', 'fd_limit', 'namespace_partial'} <= set(e['limitations']))
        self.assertIsNone(e['processes'][1]['udp'])
        f = Fixture()
        with patch.object(ins, 'MAX_SOCKETS', 1):
            e = f.collect()
        self.assertIn('socket_limit', e['limitations'])
        self.assertTrue(e['truncated'])
        self.assertIsNone(e['processes'][1]['tcp_syn'])
        f = Fixture()
        e = f.collect(5)
        self.assertEqual((e['process_count'], e['scanned']), (5, 3))
        self.assertIn('namespace_partial', e['limitations'])

    def test_nested_namespace_under_same_cgroup_is_not_read(self):
        f = Fixture()
        f.data[301].update(cgroup='/lxc.payload.ct/nested', pidns=44, netns=45)
        e = f.collect(4)
        self.assertEqual(e['network_coverage'], 'partial')
        self.assertIn('namespace_partial', e['limitations'])
        self.assertFalse(any(pid == 301 for pid, _ in f.sensitive_reads))

    def test_sample_time_and_serialized_result_bounds(self):
        f = Fixture()
        clock = [0]
        original = FakeProc.fds
        def slow(proc, budget):
            if proc.data['pid'] == 201:
                clock[0] = ins.MAX_SECONDS + 1
                budget.check()
            yield from original(proc, budget)
        with patch.object(ins.time, 'monotonic', side_effect=lambda: clock[0]), patch.object(FakeProc, 'fds', slow):
            evidence = f.collect()
        self.assertIn('time_limit', evidence['limitations'])
        self.assertTrue(evidence['truncated'])
        self.assertEqual(evidence['network_coverage'], 'partial')
        self.assertFalse(f.net_reads)
        with patch.object(ins, 'MAX_RESULT_BYTES', 400):
            evidence = Fixture().collect()
        self.assertTrue(evidence['truncated'])
        self.assertLess(len(evidence['processes']), evidence['scanned'])
        self.assertIn('process_limit', evidence['limitations'])

    def test_pid_identity_change_never_returns_stale_row(self):
        f = Fixture()
        original = FakeProc.read
        reads = 0
        def changing(proc, path, maximum, budget):
            nonlocal reads
            if proc.data['pid'] == 201 and path == 'stat':
                reads += 1
                if reads == 2:
                    proc.data['start'] += 1
            return original(proc, path, maximum, budget)
        with patch.object(FakeProc, 'read', changing):
            e = f.collect()
        self.assertNotIn(7, [p['pid'] for p in e['processes']])
        self.assertIn('identity_changed', e['limitations'])
        self.assertEqual(e['network_coverage'], 'partial')

    @unittest.skipUnless(sys.platform.startswith('linux'), 'Linux directory-relative procfs operations')
    def test_proc_directory_descriptor_does_not_follow_replaced_pid_path(self):
        # A synthetic directory rather than a real host process, exercising the
        # Linux fd-relative implementation (the mock tests run on Windows too).
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            first = root / '123'
            first.mkdir()
            (first / 'stat').write_bytes(b'original')
            (first / 'fd').mkdir()
            (first / 'fd' / '4').symlink_to('socket:[55]')
            with ins.Proc(root, 123) as proc:
                first.rename(root / 'old')
                first.mkdir()
                (first / 'stat').write_bytes(b'replacement')
                self.assertEqual(proc.read('stat', 32, ins.Budget()), b'original')
                self.assertEqual(list(proc.fds(ins.Budget())), ['socket:[55]'])
                (root / 'old' / 'stat').unlink()
                with self.assertRaises(FileNotFoundError):
                    proc.read('stat', 32, ins.Budget())

    def test_disguise_flags_are_observations_and_args_are_precise(self):
        for comm, exe in [('systemd', 'xray'), ('kworker', 'python3.12'), ('unusual', 'socat')]:
            self.assertTrue(ins.name_mismatch(comm, exe))
        for comm, exe in [('long-binary-nam', 'long-binary-name'), ('python', 'python3.12'),
                          ('worker.py', 'python3.12'), ('busybox-task', 'busybox')]:
            self.assertFalse(ins.name_mismatch(comm, exe))
        self.assertEqual(ins.ssh_flags([b'-i', b'-D', b'host', b'-L80:host:80']), set())
        self.assertEqual(ins.ssh_flags([b'-D8080', b'-L', b'8080:remote:80', b'host']), {'proxy_args', 'tunnel_args'})
        self.assertEqual(ins.ssh_flags([b'host', b'-D8080']), set())
        self.assertEqual(ins.ssh_flags([b'-o', b'DynamicForward=127.0.0.1:99', b'host']), {'proxy_args'})
        self.assertIsNone(ins.safe_name('..'))
        self.assertIsNone(ins.safe_name('hidden-1.2.3.4'))
        self.assertIsNone(ins.safe_name('::1'))


class Protocol(unittest.TestCase):
    def setUp(self):
        self.task = dict(id=TASK, project='tenant', name='ct', uuid=UUID, expires=int(time.time())+300)
        self.rows = [dict(project='tenant', name='ct', uuid=UUID, status='Running', inspect_capable=True)]
        self.info = dict(auth='trusted', environment=dict(server='incus', server_clustered=True, server_name='node-a'))
        self.item = dict(type='container', name='ct', project='tenant', location='node-a', status='Running',
                         config={'volatile.uuid': UUID}, expanded_config={}, last_used_at='start-1')
        self.state = dict(pid=200, status='Running', processes=3)
        self.calls = []

    def get(self, path, sock):
        self.calls.append(path)
        self.assertEqual(sock, '/fake/socket')
        if path == '/1.0':
            return self.info
        url = urlsplit(path)
        self.assertEqual(parse_qs(url.query), {'project': ['tenant'], 'target': ['node-a']})
        if url.path == '/1.0/instances/ct':
            return self.item
        self.assertEqual(url.path, '/1.0/instances/ct/state')
        return self.state

    def result(self, allowed=True):
        return agent.inspection_result('/fake/socket', self.task, allowed, self.rows, ROOT)

    def test_opt_in_and_validation_fail_closed(self):
        for enabled in (False, 1, 'true', None):
            with patch('agent.incus_get') as get, patch('agent.collect_inspection') as collect:
                self.assertEqual(self.result(enabled), {'id': TASK, 'ok': False, 'error': 'inspection_disabled'})
                get.assert_not_called(); collect.assert_not_called()
        for key, value in [('name', '../other'), ('project', 'tenant&target=else'), ('expires', True), ('uuid', 'bad')]:
            with self.subTest(key=key), patch.dict(self.task, {key: value}), patch('agent.incus_get') as get:
                self.assertEqual(self.result()['error'], 'invalid_inspection')
                get.assert_not_called()
        with patch.dict(self.task, {'expires': int(time.time())-1}), patch('agent.incus_get') as get:
            self.assertEqual(self.result()['error'], 'expired')
            get.assert_not_called()
        self.rows.append(deepcopy(self.rows[0]))
        with patch('agent.incus_get') as get:
            self.assertEqual(self.result()['error'], 'not_reported')
            get.assert_not_called()

    def test_fresh_identity_and_state_before_and_after_readonly_collection(self):
        evidence = Fixture().collect()
        with patch('agent.incus_get', side_effect=self.get), patch('agent.collect_inspection', return_value=evidence) as collect:
            self.assertEqual(self.result(), {'id': TASK, 'ok': True, 'evidence': evidence})
            collect.assert_called_once_with(200, 3, ROOT)
            self.assertEqual(len(self.calls), 5)
        def change(*unused):
            self.state['pid'] = 201
            return evidence
        with patch('agent.incus_get', side_effect=self.get), patch('agent.collect_inspection', side_effect=change):
            self.assertEqual(self.result(), {'id': TASK, 'ok': False, 'error': 'identity_changed'})
        self.item['location'] = 'node-b'
        with patch('agent.incus_get', side_effect=self.get), patch('agent.collect_inspection') as collect:
            self.assertEqual(self.result()['error'], 'not_local')
            collect.assert_not_called()

    def test_capability_reporting_independent_of_control(self):
        sampler = agent.Sampler('/fake/socket', False, ROOT)
        item = dict(self.item, state=self.state)
        def get(path, _):
            return self.info if path == '/1.0' else [item]
        with patch('agent.incus_get', side_effect=get):
            self.assertIs(sampler.collect()[0]['inspect_capable'], False)
            sampler.allow_inspection = True
            self.assertIs(sampler.collect()[0]['inspect_capable'], True)
            self.assertIs(sampler.collect()[0]['ban_capable'], False)
            item['config'] = {}
            self.assertIs(sampler.collect()[0]['inspect_capable'], False)
            item['config'] = {'volatile.uuid': UUID}
            item['state'] = {'status': 'Stopped'}
            self.assertIs(sampler.collect()[0]['inspect_capable'], False)

    def test_config_change_only_inspection_and_pair_default(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder, 'agent.json')
            config = dict(url='https://controller.invalid', token='secret', allow_control=True)
            path.write_text(json.dumps(config))
            for flag, enabled in (('--enable-inspection', True), ('--disable-inspection', False)):
                with patch('sys.argv', ['agent.py', '--config', str(path), flag]), patch('agent.post') as post:
                    agent.main()
                    post.assert_not_called()
                self.assertEqual(json.loads(path.read_text()), dict(config, allow_inspection=enabled))
            new = Path(folder, 'pair.json')
            with patch('sys.argv', ['agent.py', '--config', str(new), '--pair', config['url']]), \
                    patch('agent.getpass.getpass', return_value='code'), patch('agent.post', return_value={'token': 'new'}):
                agent.main()
            self.assertIs(json.loads(new.read_text())['allow_inspection'], False)

    def test_one_task_delivery_failure_does_not_block_other_task(self):
        sampler, host = agent.Sampler('/fake/socket'), agent.HostSampler()
        config = dict(url='https://controller.invalid', token='secret', allow_inspection=True, allow_control=True)
        claim = dict(inspection=self.task, command={'id': 'control'}, interval=15)
        acknowledgement = {'id': TASK, 'ok': True, 'evidence': Fixture().collect()}
        with patch.object(sampler, 'collect', return_value=self.rows), patch.object(host, 'collect', return_value={}), \
                patch('agent.inspection_result', return_value=acknowledgement), \
                patch('agent.control_result', return_value={'id': 'control', 'ok': True}) as control, \
                patch('agent.post', side_effect=[claim, TimeoutError(), {'ok': True}]) as post:
            with self.assertRaises(TimeoutError):
                agent.run(sampler, host, config, once=True)
            control.assert_called_once()
            self.assertEqual([c.args[1] for c in post.call_args_list], ['/api/v1/report', '/api/v1/inspection/result', '/api/v1/control/result'])
            self.assertEqual(post.call_args_list[1].args, (config['url'], '/api/v1/inspection/result', 'secret', acknowledgement))

    def test_deployment_default_vs_opt_in_and_restore(self):
        base = Path(__file__).resolve().parents[1]
        compose = (base / 'compose.agent.yaml').read_text(encoding='utf-8')
        extra = (base / 'compose.agent.inspection.yaml').read_text(encoding='utf-8')
        iaudit = (base / 'deploy/iaudit').read_text(encoding='utf-8')
        self.assertNotIn('SYS_PTRACE', compose)
        self.assertIn('cap_drop: [ALL]', compose)
        self.assertIn('pid: host', compose)
        self.assertIn('no-new-privileges:true', compose)
        self.assertNotIn('privileged:', extra + compose)
        self.assertIn('cap_add: [SYS_PTRACE]', extra)
        self.assertIn('get("allow_inspection") is not True', iaudit)
        self.assertIn('DROP TABLE IF EXISTS public.commands, public.inspection_jobs', iaudit)
        self.assertIn('--exclude-table-data=public.inspection_jobs', iaudit)
        self.assertIn('!agent_inspection.py', (base / '.dockerignore').read_text())
        self.assertIn('agent.py agent_inspection.py', (base / 'deploy/agent.Dockerfile').read_text())
        self.assertIn('agent.py agent_inspection.py', (base / 'deploy/install.sh').read_text(encoding='utf-8'))


if __name__ == '__main__':
    unittest.main()
