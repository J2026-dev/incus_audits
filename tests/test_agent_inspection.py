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


def socket_line(local, remote, state, inode, retransmit=0):
    return (b'0: ' + address(*local) + b' ' + address(*remote) + b' ' + state +
            b' 0 0 ' + f'{retransmit:x}'.encode() + b' 0 0 ' + str(inode).encode() + b'\n')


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
            if 'resource_stat' in d:
                user, system, rss = d['resource_stat']
                values[11:13] = [str(user).encode(), str(system).encode()]
                values.extend((b'0', str(rss).encode()))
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
                                   tcp_syn_ipv4_24_port_clues=[], process_resources=None,
                                   tcp_activity=dict.fromkeys(ins.ACTIVITY_FIELDS, 0) |
                                   dict(in_public_peers=1, out_public_peers=1, syn_public_peers=1),
                                   listen=[dict(proto='tcp', port=443, scope='wildcard'),
                                           dict(proto='udp', port=53, scope='loopback')]))
        self.assertEqual(evidence['processes'][0]['ppid'], 0)
        self.assertEqual(evidence['processes'][2]['flags'], ['exe_deleted', 'memfd_exe'])
        self.assertEqual(evidence['processes'][2]['comm'], '[redacted]')
        self.assertIsNone(evidence['processes'][2]['exe'])
        self.assertTrue(all(pid in (200, 201, 202) for pid, _ in f.sensitive_reads))
        self.assertNotIn((201, 'cmdline'), f.sensitive_reads)  # Proxy basename alone suffices.
        self.assertTrue(all(pid == 200 for pid, _ in f.net_reads))
        text = json.dumps(evidence)
        for secret in ('PASSWORD', 'secret', '/host', '192.0.2.4', '1.1.1.1', '8.8.8.8', '10.0.0.5', 'socket:['):
            self.assertNotIn(secret, text)

    def test_public_tcp_activity_is_directional_and_inode_bounded(self):
        f = Fixture()
        f.data[201].update(comm=b'python3', exe='/fixture/python3', fds=[])
        f.tables = {proto: [] for proto in f.tables}

        def add(local, remote, state, proto='tcp', retransmit=0, owned=True):
            inode = 100 + sum(map(len, f.tables.values()))
            f.tables[proto].append(socket_line(local, remote, state, inode, retransmit))
            if owned:
                f.data[201]['fds'].append(f'socket:[{inode}]')

        add(('::', 8080), ('::', 0), b'0A', 'tcp6')
        # IPv4-mapped client on a dual-stack listener, source port 25: NOT SMTP egress.
        add(('::ffff:10.0.0.2', 8080), ('::ffff:8.8.8.8', 25), b'01', 'tcp6')
        add(('127.0.0.1', 8080), ('127.0.0.1', 50000), b'01')
        add(('127.0.0.1', 50001), ('127.0.0.1', 8080), b'01')
        add(('10.0.0.2', 50002), ('1.1.1.1', 25), b'01')
        add(('10.0.0.2', 50003), ('1.1.1.1', 25), b'01')
        add(('10.0.0.2', 50004), ('1.1.1.1', 587), b'01')
        add(('10.0.0.2', 50005), ('10.0.0.3', 25), b'01')
        add(('10.0.0.2', 50006), ('9.9.9.9', 25), b'02', retransmit=3)
        f.data[201]['fds'].append(f.data[201]['fds'][-1])
        add(('10.0.0.2', 50007), ('9.9.9.9', 25), b'02')
        add(('10.0.0.2', 50008), ('8.8.4.4', 25), b'02', retransmit=1)
        add(('10.0.0.2', 50009), ('8.8.4.4', 465), b'02', retransmit=2)
        add(('10.0.0.2', 50010), ('8.8.8.8', 25), b'01', 'udp')
        add(('10.0.0.2', 50011), ('8.8.8.8', 25), b'03', retransmit=4)
        add(('10.0.0.2', 50012), ('8.8.8.8', 25), b'02', retransmit=4, owned=False)
        evidence = f.collect()
        self.assertEqual(evidence['unattributed'], 1)
        row = evidence['processes'][1]
        self.assertEqual(row[ins.TCP_ACTIVITY], dict(in_public_peers=1, out_public_peers=1,
            syn_public_peers=2, in_loopback_sockets=1, out_loopback_sockets=1, syn_retransmit_sockets=3,
            smtp25_out_public_sockets=2, smtp25_out_public_peers=1,
            smtp25_syn_public_sockets=3, smtp25_syn_public_peers=2))
        self.assertEqual(json.loads(inspection.encode_evidence(evidence)), evidence)
        for ip in ('1.1.1.1', '9.9.9.9', '10.0.0.3', '127.0.0.1', '8.8.4.4'):
            self.assertNotIn(ip, json.dumps(evidence))
        f.data[201]['fd_denied'] = True
        self.assertIsNone(f.collect()['processes'][1][ins.TCP_ACTIVITY])

    def test_ssh_chain_option_is_fixed_flag_only(self):
        f = Fixture()
        f.data[201].update(comm=b'ssh', exe='/secret/bin/ssh',
                           args=b'ssh\0-fND1080\0-J\0private-user@192.0.2.5\0destination\0-Lremote-command\0')
        evidence = f.collect()
        row = evidence['processes'][1]
        self.assertEqual(row['flags'], ['proxy_args', 'ssh_transport_proxy_args'])
        self.assertEqual(json.loads(inspection.encode_evidence(evidence)), evidence)
        model = process_analysis.model_evidence(process_analysis.derived_evidence(evidence))
        for secret in ('private-user', '192.0.2.5', 'destination', '/secret/bin', 'remote-command', '1080'):
            self.assertNotIn(secret, json.dumps(evidence))
            self.assertNotIn(secret, json.dumps(model))
        self.assertEqual(ins.ACTIVITY_FIELDS, inspection.ACTIVITY_FIELDS)
        self.assertEqual(ins.MAX_SOCKETS, inspection.MAX_ACTIVITY_COUNT)

    def test_miner_label_and_resources_from_pinned_stat(self):
        f = Fixture()
        f.data[201].update(comm=b'kthreadd', exe='/private/xmrig', resource_stat=(18000, 2000, 512))
        f.data[202].update(comm=b'worker', exe='/private/xmrig-backup')
        with patch.object(ins.time, 'CLOCK_BOOTTIME', 7, create=True), patch.object(
                ins.time, 'clock_gettime', return_value=101.23, create=True), patch.object(
                ins.os, 'sysconf', side_effect=lambda name: {'SC_CLK_TCK': 100, 'SC_PAGE_SIZE': 4096}[name], create=True):
            evidence = f.collect()
        row = evidence['processes'][1]
        self.assertEqual(set(row['flags']), {'miner_tool', 'name_mismatch', 'kernel_name_user_exe'})
        self.assertEqual(row[ins.RESOURCE_FIELD], dict(age_s=100, cpu_avg_millicores=2000, rss_kib=2048))
        self.assertNotIn('miner_tool', evidence['processes'][2]['flags'])
        self.assertIsNone(evidence['processes'][2][ins.RESOURCE_FIELD])
        self.assertNotIn((201, 'cmdline'), f.sensitive_reads)
        self.assertNotIn('/private', json.dumps(evidence))
        self.assertEqual(json.loads(inspection.encode_evidence(evidence)), evidence)
        self.assertIsNone(ins.resource_metrics(100, (1, 1), 1, 100, 4096))
        self.assertIsNone(ins.resource_metrics(0, None, 1, 100, 4096))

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

    def test_same24_syn_clues_require_same_port_and_same_ipv4_prefix(self):
        f = Fixture()
        f.data[201].update(comm=b'python3', exe='/fixture/python3', fds=[])
        f.tables = {proto: [] for proto in f.tables}

        def add(remote, port, *, proto='tcp', state=b'02', local_port=None, owner=201):
            inode = 100 + sum(map(len, f.tables.values()))
            local_ip = 'fd00::2' if proto.endswith('6') else '10.0.0.2'
            local = (local_ip, local_port if local_port is not None else 40000 + inode)
            f.tables[proto].append(socket_line(local, (remote, port), state, inode))
            f.data[owner]['fds'].append(f'socket:[{inode}]')

        # 16 distinct IPv4 hosts + 6 additional SYN sockets. IPv4-mapped
        # IPv6 joins the same IPv4 group, without double-counting its address.
        for n in range(1, 16):
            add(f'10.40.1.{n}', 2222)
        add('::ffff:10.40.1.16', 2222, proto='tcp6')
        add('::ffff:10.40.1.1', 2222, proto='tcp6')
        for _ in range(5):
            add('10.40.1.1', 2222)
        f.data[201]['fds'].append(f.data[201]['fds'][-1])  # Duplicate descriptor, NOT a new socket.
        # Another /24 on the same port has an equally broad observed host set
        # but fewer SYN sockets; it must never be merged with the first group.
        for n in range(1, 17):
            add(f'10.40.2.{n}', 2222)
        for _ in range(4):
            add('10.40.2.1', 2222)
        add('10.40.2.1', 2222)  # 21 vs 22 sockets; the IPv4-mapped group wins.
        # 20 hosts on one port spread across two /24s: no qualifying group.
        # 20 hosts in one /24 spread across two ports: likewise no group.
        for n in range(1, 11):
            add(f'10.41.1.{n}', 3333)
            add(f'10.41.2.{n}', 3333)
            add(f'10.42.1.{n}', 4444)
            add(f'10.42.1.{n+10}', 4445)
        for n in range(1, 17):
            add(f'10.43.1.{n}', 5555)
        for _ in range(3):
            add('10.43.1.1', 5555)  # 16 addresses but only 19 sockets.
        for _ in range(20):
            add('10.44.1.1', 6666)  # One-address retry storm.
        for n in range(1, 21):
            for port in (80, 443, 8080, 8443):
                add(f'10.45.1.{n}', port)
            add(f'fd00:1::{n}', 7777, proto='tcp6')  # Native IPv6 excluded.
            add(f'10.46.1.{n}', 8888, proto='udp', state=b'01')
            add(f'10.47.1.{n}', 8889, state=b'03')  # SYN_RECV excluded.
            add(f'10.48.1.{n}', 8890, state=b'01')  # Established excluded.
        # Both sides of the connection and different owners are separate.
        add('0.0.0.0', 0, state=b'0A', local_port=9000)
        for n in range(1, 21):
            add(f'10.50.1.{n}', 8891, state=b'01', local_port=9000)  # Inbound established.
            add(f'10.51.1.{n}', 8892, owner=201 if n <= 10 else 202)  # Split ownership.
        # Positive control on a distinct port.
        for n in range(1, 21):
            add(f'10.49.1.{n}', 9999)
        evidence = f.collect()
        self.assertEqual(evidence['network_coverage'], 'complete')
        self.assertEqual(json.loads(inspection.encode_evidence(evidence)), evidence)
        row = evidence['processes'][1]
        expected = [dict(port=9999, destinations=20, syn_sockets=20),
                    dict(port=2222, destinations=16, syn_sockets=22)]
        self.assertEqual(row[ins.SYN_24_FIELD], expected)
        self.assertEqual(evidence['processes'][0][ins.SYN_24_FIELD], [])
        self.assertEqual(evidence['processes'][2][ins.SYN_24_FIELD], [])
        ev = process_analysis.derived_evidence(evidence)
        signals = [s for s in ev['signals'] if s['code'] == 'scan_syn_same24_port']
        self.assertEqual([(s['pid'], s['severity']) for s in signals], [(row['pid'], 'medium')])
        self.assertEqual(len(signals[0]['observed']), 2)
        for text in (json.dumps(evidence), json.dumps(process_analysis.model_evidence(ev)), json.dumps(signals)):
            for private in ('10.40.1', '10.40.2', '10.49.1', 'fd00:1', 'socket:['):
                self.assertNotIn(private, text)
        self.assertEqual((ins.SYN_24_FIELD, ins.MAX_SYN_24_CLUES, ins.SYN_24_MIN_DESTINATIONS,
                          ins.SYN_24_MIN_SOCKETS, ins.SYN_24_WEB_PORTS),
                         (inspection.SYN_24_FIELD, inspection.MAX_SYN_24_CLUES, inspection.SYN_24_MIN_DESTINATIONS,
                          inspection.SYN_24_MIN_SOCKETS, inspection.SYN_24_WEB_PORTS))

    def test_same24_syn_clues_are_bounded_and_ranked(self):
        # Synthetic groups only. Ranking prioritizes distinct addresses, then
        # SYN sockets, then ascending port; distinct /24s never merge.
        groups = {(0x0a0101, port): (set(range(1, 21)), 20) for port in range(9000, 9010)}
        groups[(0x0a0102, 9009)] = (set(range(1, 22)), 21)
        groups[(0x0a0101, 9008)] = (set(range(1, 21)), 22)
        groups[(0x0a0101, 443)] = (set(range(1, 30)), 29)  # Excluded even in the final selector.
        clues = ins.top_syn_24_clues(groups)
        self.assertEqual(len(clues), ins.MAX_SYN_24_CLUES)
        self.assertEqual([clue['port'] for clue in clues], [9009, 9008, *range(9000, 9006)])
        self.assertEqual(clues[0], dict(port=9009, destinations=21, syn_sockets=21))
        self.assertEqual(clues[1], dict(port=9008, destinations=20, syn_sockets=22))
        self.assertTrue(all(set(clue) == {'port', 'destinations', 'syn_sockets'} for clue in clues))

    def test_safe_worker_comm_and_exact_udev_alias(self):
        f = Fixture()
        f.data[201].update(comm=b'systemd-udevd', exe='/usr/bin/udevadm')
        f.data[202].update(comm=b'kworker/u8:2', exe='/usr/bin/python3')
        evidence = f.collect()
        self.assertEqual(json.loads(inspection.encode_evidence(evidence)), evidence)
        udev, worker = evidence['processes'][1:]
        self.assertEqual((udev['comm'], udev['exe'], udev['flags']), ('systemd-udevd', 'udevadm', []))
        self.assertEqual((worker['comm'], worker['exe'], worker['flags']), ('kworker/u8:2', 'python3', ['kernel_name_user_exe', 'name_mismatch']))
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
            self.assertIsNone(row[ins.SYN_24_FIELD])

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
        self.assertIsNone(row[ins.SYN_24_FIELD])
        self.assertIn('exe_unreadable', row['flags'])
        self.assertIn('fd_unreadable', e['limitations'])
        self.assertEqual(e['network_coverage'], 'partial')
        self.assertGreater(e['unattributed'], 0)
        f = Fixture()
        f.data[200]['net_denied'] = True
        e = f.collect()
        self.assertIn('net_unreadable', e['limitations'])
        self.assertTrue(all(e['processes'][1][key] is None for key in ins.NET_FIELDS))
        self.assertIsNone(e['processes'][1][ins.SYN_24_FIELD])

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
        self.assertEqual(ins.ssh_flags([b'-fND1080', b'-J', b'jump', b'host']), {'proxy_args', 'ssh_transport_proxy_args'})
        self.assertEqual(ins.ssh_flags([b'-oProxyCommand=secret', b'host']), {'ssh_transport_proxy_args'})
        self.assertEqual(ins.ssh_flags([b'-Jnone', b'-oProxyCommand=none', b'host']), set())
        self.assertEqual(ins.ssh_flags([b'-i-D1080', b'host']), set())
        self.assertEqual(ins.ssh_flags([b'host', b'-Jjump']), set())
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

    def test_reported_run_must_match_even_before_new_heartbeat(self):
        self.state['started_at'] = 'fixture-start'
        self.rows[0]['incarnation'] = agent.run_incarnation(UUID, 200, 'fixture-start', 123, 'net:[42]')
        evidence = Fixture().collect()
        with patch('agent.incus_get', side_effect=self.get), patch('agent.os.readlink', return_value='net:[42]'), \
                patch('agent.process_start', return_value=456), patch('agent.collect_inspection') as collect:
            self.assertEqual(self.result()['error'], 'identity_changed')
            collect.assert_not_called()  # Incus fields and PID match, but PID was reused.
        with patch('agent.incus_get', side_effect=self.get), patch('agent.os.readlink', return_value='net:[42]'), \
                patch('agent.process_start', side_effect=[123, 456]), \
                patch('agent.collect_inspection', return_value=evidence) as collect:
            self.assertEqual(self.result()['error'], 'identity_changed')
            collect.assert_called_once()
        with patch('agent.incus_get', side_effect=self.get), patch('agent.os.readlink', return_value='net:[42]'), \
                patch('agent.process_start', return_value=123), patch('agent.collect_inspection', return_value=evidence):
            self.assertEqual(self.result(), {'id': TASK, 'ok': True, 'evidence': evidence})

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
