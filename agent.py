"""Incus sampler with independently opted-in control and read-only inspection."""
import argparse
from collections import Counter, OrderedDict
import ipaddress
import hashlib
import sys
import getpass
import http.client
import json
import logging
import math
import os
from pathlib import Path
import platform
import re
import socket
import stat
import time
import tempfile
from urllib.parse import urlencode, urlsplit

from agent_inspection import InspectionError, collect as collect_inspection
from agent_storage import StorageSampler, STANDARD_SOCKETS, with_host_capacity
from backup_status import validate_backup_status

VERSION = '1.0.0'
TCP_ID_LIMIT = 10000
TCP_BASELINE_LIMIT = 100000
SCAN_WINDOW_SECONDS = 120
SCAN_INSTANCE_LIMIT = 4096  # distinct (IPv4 address, destination port) per instance
SCAN_AGENT_LIMIT = 32768    # retained entries across the node, including empty states
SCAN_SYN, SCAN_ESTABLISHED = 1, 2
SCAN_WEB_PORTS = (80, 443, 8080, 8443)
RESULT_CACHE_LIMIT = 4
MAX_SAMPLE_SPAN = 600
MAX_RESPONSE_BYTES = 8 * 1024 * 1024
RETRY_SECONDS = 30
SOCKET = os.getenv('IA_INCUS_SOCKET', '/var/lib/incus/unix.socket')


class IncusHTTPError(OSError):
    def __init__(self, status):
        self.status = status
        super().__init__(f'Incus HTTP {status}')


def incus_request(method, path, sock, data=None, etag=None, timeout=15, max_bytes=None):
    conn = http.client.HTTPConnection('localhost', timeout=timeout)
    try:
        conn.sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        conn.sock.settimeout(timeout)
        conn.sock.connect(sock)
        headers = {}
        if etag is not None:
            headers['If-Match'] = etag
        if data is not None:
            headers['Content-Type'] = 'application/json'
        conn.request(method, path, json.dumps(data).encode() if data is not None else None, headers)
        response = conn.getresponse()
        if response.status not in ((200,) if method == 'GET' else (200, 202)):
            raise IncusHTTPError(response.status)
        if max_bytes is None:
            body = json.load(response)
        else:
            raw = response.read(max_bytes + 1)
            if len(raw) > max_bytes:
                raise ValueError('Incus storage response too large')
            body = json.loads(raw)
        return body, response.getheader('ETag')
    finally:
        conn.close()


def incus_get(path, sock):
    return incus_request('GET', path, sock)[0]['metadata']


def storage_get(path, sock, timeout):
    return incus_request('GET', path, sock, timeout=timeout, max_bytes=1024 * 1024)[0]['metadata']


def detect_socket(paths):
    for path in dict.fromkeys(paths):
        # Persist only unambiguous absolute paths for systemd and Compose.
        if not re.fullmatch(r'/[A-Za-z0-9_./+@-]+', path):
            raise SystemExit('请使用不含空格和特殊字符的绝对 socket 路径。')
        if not Path(path).is_socket():
            print(f'{path}：不存在或不是 Unix socket', file=sys.stderr)
            continue
        try:
            info = incus_get('/1.0', path)
            if info.get('auth') == 'trusted' and info.get('environment', {}).get('server') == 'incus':
                return path
            print(f'{path}：不是已授权的 Incus 管理接口', file=sys.stderr)
        except (OSError, ValueError, TypeError, AttributeError, KeyError, http.client.HTTPException) as exc:
            print(f'{path}：Incus 接口不可用（{type(exc).__name__}）', file=sys.stderr)
    raise SystemExit('未找到可用的本机 Incus 管理接口。请在宿主机执行 systemctl status incus.socket incus.service 和 incus list local:，'
                     '自定义路径请先 export INCUS_SOCKET=/实际路径/unix.socket 再重试。仅安装客户端或连接远程 Incus 不足以采集宿主机指标。')


def socket_count(pid, proto, root=Path('/proc')):
    """Count TCP ESTABLISHED or UDP sockets, without retaining endpoints."""
    if type(pid) is not int or pid <= 0:
        return None
    folder = root / str(pid) / 'net'
    total = 0
    for suffix in ('', '6'):
        try:
            with (folder / (proto + suffix)).open('rb') as f:
                if next(f, None) is None:
                    return None
                for i, row in enumerate(f):
                    if i >= 50000:
                        return None  # Do not turn a truncated sample into a low reading.
                    state = row.split(None, 4)[3]
                    if proto == 'udp' or state == b'01':
                        total += 1
        except FileNotFoundError:
            if not suffix or not folder.exists():
                return None
        except (OSError, IndexError):
            return None
    return total


def proc_address(raw):
    if len(raw) not in (8, 32):
        raise ValueError('Invalid proc address')
    # /proc encodes each 32-bit word in host byte order.
    packed = b''.join(int(raw[i:i+8], 16).to_bytes(4, sys.byteorder) for i in range(0, len(raw), 8))
    address = ipaddress.ip_address(packed)
    return getattr(address, 'ipv4_mapped', None) or address


def tcp_profile(pid, root=Path('/proc'), record_peers=False, identities=None, scan_targets=None):
    """Read namespace-local TCP tables once; optional scan targets stay local."""
    if type(pid) is not int or pid <= 0:
        return {}
    folder = root / str(pid) / 'net'
    listeners, established = set(), []
    listener_endpoints = set()
    observed = set() if identities is not None else None
    scan = {} if scan_targets is not None else None
    families = set()
    counts = dict(tcp=0, syn=0, time_wait=0, tcp_total=0)

    def scan_add(address, port, state):
        nonlocal scan
        if scan is None or not isinstance(address, ipaddress.IPv4Address):
            return
        if not 1 <= port <= 65535:
            return
        endpoint = (int(address), port)
        if endpoint not in scan and len(scan) >= SCAN_INSTANCE_LIMIT:
            scan = None  # incomplete coverage is missing, never a truncated zero
        else:
            scan[endpoint] = scan.get(endpoint, 0) | state
    for suffix in ('', '6'):
        try:
            with (folder / ('tcp' + suffix)).open('rb') as f:
                if next(f, None) is None:
                    return {}
                families.add(suffix)
                for i, line in enumerate(f):
                    if i >= 50000:
                        return {}
                    fields = line.split()
                    local, remote, state = fields[1:4]
                    local_ip, local_port = local.split(b':')
                    port = int(local_port, 16)
                    address = proc_address(local_ip)
                    if state == b'0A':
                        if not 1 <= port <= 65535:
                            return {}
                        listeners.add(port)
                        listener_endpoints.add((suffix, None if address.is_unspecified else address, port))
                        continue
                    counts['tcp_total'] += 1
                    if state == b'01':
                        # Normalize before counting distinct peers or truncating the
                        # optional details; mapped IPv6 and IPv4 are the same IP.
                        peer = proc_address(remote.split(b':')[0])
                        remote_port = int(remote.split(b':')[1], 16) if scan is not None else None
                        established.append((suffix, address, port, peer, remote_port))
                        if observed is not None:
                            # Socket inode distinguishes reused endpoint tuples. Invalid
                            # identities invalidate only the abuse metric, not TCP count.
                            inode = fields[9] if len(fields) > 9 else b''
                            identity = (suffix, local, remote, inode)
                            if (not inode.isdigit() or int(inode) <= 0 or identity in observed or
                                    len(observed) >= TCP_ID_LIMIT):
                                observed = None
                            else:
                                observed.add(identity)
                    elif state in (b'02', b'03', b'0C'):
                        counts['syn'] += 1
                        # SYN_SENT is outbound; SYN_RECV/NEW_SYN_RECV are not.
                        if state == b'02' and scan is not None:
                            remote_ip, remote_port = remote.split(b':')
                            scan_add(proc_address(remote_ip), int(remote_port, 16), SCAN_SYN)
                    elif state == b'06':
                        counts['time_wait'] += 1
        except FileNotFoundError:
            if not suffix or not folder.exists():
                return {}
        except (OSError, ValueError, IndexError, OverflowError):
            return {}
    counts['tcp'] = len(established)
    counts['listen'] = sorted(listeners)[:128]
    counts['listen_count'] = len(listeners)
    peers = {'src': Counter(), 'dst': Counter()}
    for suffix, local, port, peer, remote_port in established:
        # A listener on another address or address family does not make this
        # socket inbound. Wildcard listeners match their own proc table.
        incoming = ((suffix, local, port) in listener_endpoints or
                    (suffix, None, port) in listener_endpoints)
        peers['src' if incoming else 'dst'][peer] += 1
        if not incoming and scan is not None:
            scan_add(peer, remote_port, SCAN_ESTABLISHED)
    for key, addresses in peers.items():
        counts[key + '_count'] = len(addresses)
        if record_peers:
            counts[key] = {str(address): n for address, n in addresses.most_common(16)}
    if identities is not None and observed is not None:
        identities.append((observed, families))
    if scan_targets is not None and scan is not None:
        scan_targets.append((scan, families))
    return counts


def scan_rank(group):
    # Web is not whitelisted: many distinct targets only observed in SYN_SENT
    # in one /24 still count. Established web/CDN fan-out alone does not.
    score = group['syn_only'] if group['port'] in SCAN_WEB_PORTS else group['destinations']
    return score, group['syn_only'], group['destinations'], -(group['port'] or 0)


def scan_window(previous, current, now, limit):
    """Bounded observation union, with separate expiry for each observed state."""
    cutoff = now - SCAN_WINDOW_SECONDS
    recent = {}
    for endpoint, (syn, established) in previous.items():
        syn = syn if syn is not None and cutoff < syn <= now else None
        established = established if established is not None and cutoff < established <= now else None
        if syn is not None or established is not None:
            recent[endpoint] = (syn, established)
    if len(recent) > limit:
        return None
    for endpoint, states in current.items():
        if endpoint not in recent and len(recent) >= limit:
            return None
        syn, established = recent.get(endpoint, (None, None))
        recent[endpoint] = (now if states & SCAN_SYN else syn,
                            now if states & SCAN_ESTABLISHED else established)
    groups = {}
    for (address, port), (syn, established) in recent.items():
        # The subnet is a local grouping key only and is never serialized.
        group = groups.setdefault((address >> 8, port), dict(window_seconds=SCAN_WINDOW_SECONDS,
                                    port=port, destinations=0, syn_sent=0, established=0, syn_only=0))
        group['destinations'] += 1
        group['syn_sent'] += syn is not None
        group['established'] += established is not None
        group['syn_only'] += syn is not None and established is None
    empty = dict(window_seconds=SCAN_WINDOW_SECONDS, port=None, destinations=0,
                 syn_sent=0, established=0, syn_only=0)
    return recent, max(groups.values(), key=scan_rank, default=empty)


def available(value):
    return value if type(value) is int and value >= 0 else None


def size_bytes(value):
    match = re.fullmatch(r'(\d+)\s*([kKMGTPE]?)(i?)B?', str(value))
    if not match:
        return None
    power = ' KMGTPE'.index(match[2].upper() or ' ')
    return int(match[1]) * (1024 if match[3] else 1000) ** power or None


def inventory(item):
    # Expanded config can contain tenant secrets. Never forward it wholesale.
    cfg = item.get('expanded_config') or {}
    devices = item.get('expanded_devices') or {}
    root = next((k for k, v in devices.items() if v.get('type') == 'disk'
                 and v.get('path') == '/'), 'root')
    disk = devices.get(root, {})
    nics = []
    for key, nic in devices.items():
        if nic.get('type') == 'nic':
            nics.append(' · '.join(filter(None, [key, nic.get('network') or nic.get('parent'),
                        nic.get('limits.max'), '入 ' + nic['limits.ingress'] if nic.get('limits.ingress') else '',
                        '出 ' + nic['limits.egress'] if nic.get('limits.egress') else ''])))
    nic = next((v for v in devices.values() if v.get('type') == 'nic'), {}) if len(nics) == 1 else {}
    info = dict(rx_limit=nic.get('limits.ingress') or nic.get('limits.max'),
                tx_limit=nic.get('limits.egress') or nic.get('limits.max'),
                image=cfg.get('image.description'), pool=disk.get('pool'), quota=disk.get('size'),
                cpu_limit=cfg.get('limits.cpu'), cpu_allowance=cfg.get('limits.cpu.allowance'), memory_limit=cfg.get('limits.memory'), network='; '.join(nics))
    return root, {k: v.strip()[:256].strip() for k, v in info.items() if v and v.strip() and v.isprintable()}


def process_start(pid, root):
    """Linux process birth tick (comm may contain spaces and parentheses)."""
    if type(pid) is not int or pid <= 1:
        return None
    try:
        return int((root / str(pid) / 'stat').read_text().rsplit(')', 1)[1].split()[19])
    except (OSError, ValueError, IndexError):
        return None


def run_incarnation(uuid, pid, started, birth, net):
    if (uuid is not None and type(pid) is int and pid > 1 and
            (birth is not None or isinstance(started, str) and bool(started))):
        return hashlib.sha256(json.dumps((uuid, pid, started, birth, net)).encode()).hexdigest()
    return None


def interface_identity(interface):
    # Name alone can survive replacement of a NIC; Incus exposes the MAC and
    # link properties. Do not compare addresses (DHCP changes are not resets).
    return tuple(interface.get(k) for k in ('hwaddr', 'host_name', 'type'))


def delta(current, previous):
    if current is not None and previous is not None and current >= previous:
        return current - previous


class HostSampler:
    """Host counters, independent of instance totals and the agent's network namespace."""
    def __init__(self, root=Path('/proc'), disk='/'):
        self.root, self.disk = root, disk
        self.cpu = self.net = None

    def collect(self):
        out = {}
        for fn in (self.processor, self.memory, self.filesystem, self.network, self.system_load, self.uptime):
            try:
                fn(out)
            except (OSError, ValueError, IndexError, KeyError, StopIteration):
                # A failed read is an unknown interval, not a zero baseline.
                if fn == self.processor:
                    self.cpu = None
                elif fn == self.network:
                    self.net = None
                continue  # Unavailable host metrics must not interrupt container reporting.
        out['tcp'] = socket_count(1, 'tcp', self.root)
        return out

    def processor(self, out):
        lines = (self.root / 'stat').read_text().splitlines()
        ticks = [int(x) for x in lines[0].split()[1:9]]  # guest time already included in user/nice
        if len(ticks) != 8 or any(tick < 0 for tick in ticks):
            raise ValueError('Incomplete host CPU counters')
        cores = out['cores'] = sum(bool(re.match(r'^cpu\d+ ', row)) for row in lines)
        if self.cpu and self.cpu[0] == cores:
            changes = [delta(tick, old) for tick, old in zip(ticks, self.cpu[1])]
            # A decrease in one category can be hidden by growth in others.
            # CPU hotplug and even Linux iowait adjustments can invalidate
            # the interval; do not turn those into a utilization percentage.
            if None not in changes and sum(changes) > 0:
                elapsed, rest = sum(changes), changes[3] + changes[4]
                out['cpu'] = round(100 * (elapsed - rest) / elapsed, 2)
        self.cpu = cores, ticks

    def memory(self, out):
        mem = {key.rstrip(':'): int(value) * 1024 for key, value, *_ in
               (line.split() for line in (self.root / 'meminfo').read_text().splitlines())}
        out.update(memory_total=mem['MemTotal'], memory=max(0, mem['MemTotal'] - mem['MemAvailable']))
        out.update(swap_total=mem['SwapTotal'], swap=max(0, mem['SwapTotal'] - mem['SwapFree']))

    def filesystem(self, out):
        out.update(disk_inodes_used=None, disk_inodes_total=None)
        statvfs = getattr(os, 'statvfs', None)
        if statvfs is None:
            return
        fs = statvfs(self.disk)
        out.update(disk_total=fs.f_blocks * fs.f_frsize, disk=(fs.f_blocks - fs.f_bfree) * fs.f_frsize)
        total, free = getattr(fs, 'f_files', None), getattr(fs, 'f_ffree', None)
        # Zero totals can mean no inode accounting. Use all free inodes, not
        # f_favail (free to unprivileged users), to compute filesystem usage.
        if type(total) is int and type(free) is int and 0 < total < 2**63 and 0 <= free <= total:
            out.update(disk_inodes_used=total - free, disk_inodes_total=total)

    def system_load(self, out):
        a, b, c = (self.root / 'loadavg').read_text().split()[:3]
        out.update(load1=float(a), load5=float(b), load15=float(c))

    def uptime(self, out):
        out['uptime'] = int(float((self.root / 'uptime').read_text().split()[0]))

    def network(self, out):
        net = self.root / '1/net'
        routes = [row.split() for row in (net / 'route').read_text().splitlines()[1:]]
        defaults = [(int(r[6]), r[0]) for r in routes if r[1] == r[7] == '00000000' and int(r[3], 16) & 1]
        if not defaults:
            routes = [row.split() for row in (net / 'ipv6_route').read_text().splitlines()]
            defaults = [(int(r[5], 16), r[-1]) for r in routes if r[1] == '00' and r[-1] != 'lo']
        interface = min(defaults)[1]
        counters = next(row.rsplit(':', 1)[1].split() for row in (net / 'dev').read_text().splitlines()
                        if row.rsplit(':', 1)[0].strip() == interface)
        now, rx, tx = time.monotonic(), int(counters[0]), int(counters[8])
        if self.net and self.net[0] == interface:
            elapsed = now - self.net[1]
            if 0 < elapsed <= MAX_SAMPLE_SPAN and rx >= self.net[2] and tx >= self.net[3]:
                out.update(rx_rate=round((rx-self.net[2])/elapsed, 2), tx_rate=round((tx-self.net[3])/elapsed, 2))
        self.net = interface, now, rx, tx


# No controller-supplied paths, config keys, timeouts, or Incus operation URLs.
PROTECTION = 'security.protection.start'
MARKER = 'user.incus-audits.ban'
SNAPSHOT_MARKER = 'user.incus-audits.auto-snapshot'
SNAPSHOT_NO_EXPIRY = '0001-01-01T00:00:00Z'
AUTO_SNAPSHOT_MAX_PER_INSTANCE = 3
CONTROL_EXTENSION = 'instance_protection_start'
STOP_SECONDS = 20
WAIT_SECONDS = 35
UUID_RE = re.compile(r'[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}')
NAME_RE = re.compile(r'[A-Za-z0-9][A-Za-z0-9_.-]{0,254}')


class ControlError(Exception):
    """Only fixed, non-sensitive codes are sent to the controller."""


def valid_uuid(value):
    return isinstance(value, str) and bool(UUID_RE.fullmatch(value)) and value != '00000000-0000-0000-0000-000000000000'


def valid_name(value):
    return isinstance(value, str) and bool(NAME_RE.fullmatch(value)) and '..' not in value


def valid_id(value):
    return (type(value) is int and 0 < value < 2**63 or
            isinstance(value, str) and bool(re.fullmatch(r'[A-Za-z0-9_-]{1,128}', value)))


def local_config(item):
    cfg = item.get('config')
    return cfg if isinstance(cfg, dict) else {}


def expanded_config(item):
    cfg = item.get('expanded_config')
    return cfg if isinstance(cfg, dict) else {}


def instance_uuid(item):
    # Never trust an inherited UUID or invent one from the name.
    value = local_config(item).get('volatile.uuid')
    return value if valid_uuid(value) else None


def unprotected(value):
    # Fail closed for unknown boolean spellings. None represents an absent key.
    return value is None or isinstance(value, str) and value.lower() in ('', 'false', '0', 'no', 'off')


def managed_marker(item):
    raw = local_config(item).get(MARKER)
    if not isinstance(raw, str) or len(raw) > 1024:
        return None
    try:
        m = json.loads(raw)
    except ValueError:
        return None
    if (not isinstance(m, dict) or set(m) != {'v', 'uuid', 'task', 'previous', 'phase', 'started', 'resume'} or
            type(m['v']) is not int or m['v'] != 1 or not instance_uuid(item) or m['uuid'] != instance_uuid(item) or
            not valid_id(m['task']) or not unprotected(m['previous']) or
            m['phase'] not in ('pending', 'banned') or type(m['resume']) is not bool or
            not (m['started'] is None or isinstance(m['started'], str) and 0 < len(m['started']) <= 64) or
            (m['resume'] and (m['phase'] != 'banned' or m['started'] is None))):
        return None
    return m


def protection_owned(item):
    return (local_config(item).get(PROTECTION) == 'true' and
            expanded_config(item).get(PROTECTION) == 'true' and
            expanded_config(item).get(MARKER) == local_config(item).get(MARKER))


def marker_absent(item):
    return MARKER not in local_config(item) and MARKER not in expanded_config(item)


def externally_unprotected(item):
    return unprotected(local_config(item).get(PROTECTION)) and unprotected(expanded_config(item).get(PROTECTION))


def control_member(info):
    env = info.get('environment') or {}
    extensions = info.get('api_extensions')
    if (info.get('auth') != 'trusted' or env.get('server') != 'incus' or
            not isinstance(extensions, list) or CONTROL_EXTENSION not in extensions):
        raise ControlError('unsupported')
    clustered = env.get('server_clustered')
    if clustered is True and valid_name(env.get('server_name')):
        return env['server_name']
    if clustered is False:
        return None
    raise ControlError('unknown_member')


def eligible(item, member):
    return (item.get('type') == 'container' and item.get('ephemeral') is False and
            (member is None or item.get('location') == member) and instance_uuid(item) is not None and
            valid_name(item.get('name')) and valid_name(item.get('project')) and
            isinstance(item.get('expanded_config'), dict) and item.get('status') in ('Running', 'Stopped'))


def auto_network_eligible(item):
    # Standard Incus containers normally have their own network namespace.
    # An arbitrary raw LXC override can share/change that namespace: never
    # automatically punish a container based on those ambiguous metrics.
    return not (local_config(item).get('raw.lxc') or expanded_config(item).get('raw.lxc'))


def ban_fields(item, member, enabled):
    marker = managed_marker(item)
    started = item.get('last_used_at')
    new_ban_safe = (item.get('status') != 'Running' or
                    isinstance(started, str) and 0 < len(started) <= 64)
    capable = (enabled and eligible(item, member) and
               (protection_owned(item) if marker else new_ban_safe and marker_absent(item) and externally_unprotected(item)))
    return dict(uuid=instance_uuid(item), ban=marker is not None, ban_capable=bool(capable))


def marker_json(marker):
    return json.dumps(marker, separators=(',', ':'), sort_keys=True)


class InstanceControl:
    """Only executes ban/unban on a freshly verified local instance.

    A pending marker is written atomically with start protection before shutdown.
    Retry can finish the ban, but a stop that was not confirmed by this process
    never confers permission to restart. Unban atomically releases only our keys
    before a best-effort, at-most-once restart; no replay starts an unmarked
    instance, including after a crash or an ambiguous result delivery.
    """
    def __init__(self, sock, command):
        self.sock, self.command = sock, command
        self.member = control_member(incus_get('/1.0', sock))
        self.query = {'project': command['project']}
        if self.member is not None:
            self.query['target'] = self.member
        self.base = '/1.0/instances/' + command['name']

    def path(self, suffix=''):
        return self.base + suffix + '?' + urlencode(self.query)

    def check_expiry(self):
        if time.time() >= self.command['expires']:
            raise ControlError('expired')

    def read(self):
        body, etag = incus_request('GET', self.path(), self.sock)
        item = body['metadata']
        if (item.get('name') != self.command['name'] or item.get('project') != self.command['project'] or
                instance_uuid(item) != self.command['uuid']):
            raise ControlError('identity_mismatch')
        if self.member is not None and item.get('location') != self.member:
            raise ControlError('not_local')
        if not eligible(item, self.member) or (self.command['action'] == 'auto_ban' and not auto_network_eligible(item)):
            raise ControlError('ineligible')
        # An absent or wildcard If-Match would turn this into an unguarded write.
        if not isinstance(etag, str) or not re.fullmatch(r'[A-Za-z0-9_-]{1,128}|"[A-Za-z0-9_-]{1,128}"', etag):
            raise ControlError('missing_etag')
        return item, etag

    def write(self, method, suffix, data, etag):
        self.check_expiry()
        body, _ = incus_request(method, self.path(suffix), self.sock, data, etag)
        self.wait_operation(body, suffix)

    def wait_operation(self, body, suffix):
        if body.get('type') == 'sync' and body.get('status_code') == 200:
            if suffix:  # Runtime changes use an asynchronous operation.
                raise ControlError('invalid_operation')
            return
        if body.get('type') != 'async':
            raise ControlError('invalid_operation')
        # Use only the operation ID from a local Incus response, never follow a URL.
        operation = body.get('operation')
        prefix = '/1.0/operations/'
        if not isinstance(operation, str) or not operation.startswith(prefix) or not valid_uuid(operation[len(prefix):]):
            raise ControlError('invalid_operation')
        wait = prefix + operation[len(prefix):] + '/wait?' + urlencode({'project': self.command['project'], 'timeout': WAIT_SECONDS})
        result, _ = incus_request('GET', wait, self.sock, timeout=WAIT_SECONDS + 5)
        status = result['metadata']['status_code']
        if status != 200:
            raise ControlError('operation_failed' if isinstance(status, int) and status >= 400 else 'operation_timeout')

    def patch(self, values, etag):
        self.write('PATCH', '', {'config': values}, etag)

    def state(self, action, etag):
        # Incus state PUT does not currently enforce the instance If-Match; the
        # caller re-reads the instance immediately beforehand. Privileged host
        # operators must not concurrently rename/migrate/delete the target.
        self.write('PUT', '/state', dict(action=action, timeout=STOP_SECONDS, force=False, stateful=False), etag)

    def require_owned(self, item, expected):
        if managed_marker(item) != expected or not protection_owned(item):
            raise ControlError('ownership_conflict')

    def ban(self):
        item, etag = self.read()
        if (self.command['action'] == 'auto_ban' and
                (SNAPSHOT_MARKER in expanded_config(item) or SNAPSHOT_MARKER in local_config(item))):
            raise ControlError('snapshot_conflict')
        marker = managed_marker(item)
        if marker is None:
            if not marker_absent(item):
                raise ControlError('ownership_conflict')
            if not externally_unprotected(item):
                raise ControlError('external_protection')
            running = item['status'] == 'Running'
            started = item.get('last_used_at') if running else None
            if running and (not isinstance(started, str) or not 0 < len(started) <= 64):
                raise ControlError('unknown_start_time')
            marker = dict(v=1, uuid=self.command['uuid'], task=self.command['id'],
                          previous=local_config(item).get(PROTECTION), phase='pending' if running else 'banned',
                          started=started, resume=False)
            self.patch({PROTECTION: 'true', MARKER: marker_json(marker)}, etag)
            item, etag = self.read()
        self.require_owned(item, marker)
        if marker['phase'] == 'banned':
            if item['status'] != 'Stopped':
                raise ControlError('state_conflict')
            return
        confirmed = False
        if item['status'] == 'Running':
            if item.get('last_used_at') != marker['started']:
                raise ControlError('state_conflict')
            # Recheck the config/identity above before the only state mutation.
            self.state('stop', etag)
            item, etag = self.read()
            self.require_owned(item, marker)
            if item['status'] != 'Stopped':
                raise ControlError('stop_not_confirmed')
            confirmed = item.get('last_used_at') == marker['started'] and item.get('stateful') is False
        # An already stopped pending marker may be the result of a crashed or
        # timed-out stop (or an administrator's stop). Do not guess who stopped it.
        marker = dict(marker, phase='banned', resume=confirmed)
        self.patch({MARKER: marker_json(marker)}, etag)
        item, _ = self.read()
        self.require_owned(item, marker)
        if item['status'] != 'Stopped':
            raise ControlError('stop_not_confirmed')

    def snapshot_owner(self, item):
        expected = marker_json(dict(task=self.command['id'], uuid=self.command['uuid']))
        cfg, expanded = local_config(item), expanded_config(item)
        if SNAPSHOT_MARKER not in cfg and SNAPSHOT_MARKER not in expanded:
            return False
        if cfg.get(SNAPSHOT_MARKER) != expected or expanded.get(SNAPSHOT_MARKER) != expected:
            raise ControlError('snapshot_conflict')
        return True

    def get_snapshot(self, name):
        try:
            return incus_get(self.path('/snapshots/' + name), self.sock)
        except IncusHTTPError as exc:
            if exc.status != 404:
                raise
            return None

    def owned_snapshot(self, snapshot, name):
        # Incus copies local config into snapshots; no parent description or
        # unrelated metadata is modified. Only our exact marker proves ownership.
        if (not isinstance(snapshot, dict) or snapshot.get('name') != name or
                snapshot.get('stateful') is not False or
                snapshot.get('expires_at') != SNAPSHOT_NO_EXPIRY or
                not self.snapshot_owner(snapshot)):
            raise ControlError('snapshot_conflict')

    def cleanup_snapshot_marker(self):
        item, etag = self.read()
        if not self.snapshot_owner(item):
            return
        self.patch({SNAPSHOT_MARKER: ''}, etag)
        item, _ = self.read()
        if self.snapshot_owner(item):
            raise ControlError('snapshot_cleanup_failed')

    def check_auto_snapshot_budget(self):
        # Read the lightweight URL list only, never recursive snapshots/config.
        # Treat reserved-prefix names conservatively; never delete old evidence.
        try:
            rows = storage_get(self.path('/snapshots'), self.sock, 3)
        except (OSError, ValueError, KeyError, TypeError, http.client.HTTPException) as exc:
            raise ControlError('snapshot_inventory_unavailable') from exc
        prefix = self.base + '/snapshots/'
        if (not isinstance(rows, list) or
                any(not isinstance(row, str) or not row.startswith(prefix) or
                    not urlsplit(row).path.removeprefix(prefix) or '/' in urlsplit(row).path.removeprefix(prefix)
                    for row in rows)):
            raise ControlError('snapshot_inventory_unavailable')
        if sum(urlsplit(row).path.removeprefix(prefix).startswith('iaudit-auto-') for row in rows) >= AUTO_SNAPSHOT_MAX_PER_INSTANCE:
            raise ControlError('snapshot_budget_exhausted')

    def auto_snapshot(self, result):
        self.check_expiry()
        item, etag = self.read()
        marker = managed_marker(item)
        if marker is not None:
            self.require_owned(item, marker)
            if marker['task'] != self.command['id']:
                raise ControlError('ownership_conflict')
        elif not marker_absent(item) or not externally_unprotected(item):
            raise ControlError('ownership_conflict')
        if not ban_fields(item, self.member, True)['ban_capable']:
            raise ControlError('ineligible')
        name = 'iaudit-auto-' + self.command['id']
        prepared = self.snapshot_owner(item)
        snapshot = self.get_snapshot(name)
        if snapshot is not None:
            self.owned_snapshot(snapshot, name)
            result['snapshot'] = name
            if prepared:
                self.cleanup_snapshot_marker()
            return
        # Never take an after-the-fact snapshot of a previously banned instance.
        # A leftover preparation marker without a snapshot may also mean an
        # earlier POST is still running. Do not start or clean up a second attempt.
        if marker is not None or prepared:
            raise ControlError('snapshot_missing')
        self.check_auto_snapshot_budget()
        self.check_expiry()
        safe_cleanup = True
        try:
            item, etag = self.read()
            if self.snapshot_owner(item) or not marker_absent(item) or not externally_unprotected(item):
                raise ControlError('snapshot_conflict')
            self.patch({SNAPSHOT_MARKER: marker_json(dict(task=self.command['id'], uuid=self.command['uuid']))}, etag)
            item, etag = self.read()
            if not self.snapshot_owner(item) or not marker_absent(item) or not externally_unprotected(item):
                raise ControlError('snapshot_conflict')
            # Incus snapshot POST, like state PUT, may not enforce If-Match.
            # Identity and ownership are read immediately before the mutation.
            self.check_expiry()
            safe_cleanup = False  # An ambiguous operation may still copy the marker.
            try:
                body, _ = incus_request('POST', self.path('/snapshots'), self.sock,
                                        dict(name=name, stateful=False, expires_at=SNAPSHOT_NO_EXPIRY), etag)
            except IncusHTTPError as exc:
                # A definitive request rejection means no operation was started.
                safe_cleanup = 400 <= exc.status < 500 and exc.status != 408
                raise
            try:
                self.wait_operation(body, '/snapshots')
            except ControlError as exc:
                safe_cleanup = str(exc) == 'operation_failed'
                raise
            safe_cleanup = True
            snapshot = self.get_snapshot(name)
            if snapshot is None:
                raise ControlError('snapshot_missing')
            self.owned_snapshot(snapshot, name)
            result['snapshot'] = name
        finally:
            # Never remove a marker on ambiguous operation completion, expiry,
            # or lost identity. An unexpired replay can verify an owned snapshot.
            if safe_cleanup:
                self.cleanup_snapshot_marker()

    def unban(self):
        item, etag = self.read()
        marker = managed_marker(item)
        if marker is None:
            if not marker_absent(item):
                raise ControlError('ownership_conflict')
            if not externally_unprotected(item):
                raise ControlError('external_protection')
            return  # Already released. Never resume an unmarked instance.
        self.require_owned(item, marker)
        resume = (marker['resume'] and item['status'] == 'Stopped' and item.get('stateful') is False and
                  item.get('last_used_at') == marker['started'])
        # The empty config value removes that local key. Restoring a previously
        # explicit false retains it rather than removing a tenant's override.
        self.patch({PROTECTION: marker['previous'] or '', MARKER: ''}, etag)
        item, etag = self.read()
        previous = marker['previous'] or None
        if MARKER in local_config(item) or local_config(item).get(PROTECTION) != previous:
            raise ControlError('release_not_confirmed')
        if marker['resume'] and item['status'] != 'Running':
            if (not resume or item.get('stateful') is not False or
                    item.get('last_used_at') != marker['started'] or
                    not marker_absent(item) or not externally_unprotected(item)):
                raise ControlError('resume_skipped')
            # Claim restart by removing the marker first, so a replay can never
            # start a container after the original attempt or a subsequent stop.
            try:
                self.state('start', etag)
                item, _ = self.read()
                if not marker_absent(item) or item['status'] != 'Running':
                    raise ControlError('resume_not_confirmed')
            except (ControlError, OSError, ValueError, KeyError, TypeError, AttributeError, http.client.HTTPException):
                raise ControlError('resume_not_confirmed') from None


def control_result(sock, command, allow_control, rows, allow_auto_ban=False,
                   allow_inspection=False, proc_root=Path('/proc')):
    """Return an acknowledgement for a valid task ID, even when control is denied."""
    if not isinstance(command, dict) or not valid_id(command.get('id')):
        return None
    result = {'id': command['id'], 'ok': False}
    try:
        if allow_control is not True:
            raise ControlError('control_disabled')
        auto = command.get('action') == 'auto_ban'
        if auto and allow_auto_ban is not True:
            raise ControlError('auto_ban_disabled')
        if (command.get('action') not in ('ban', 'unban', 'auto_ban') or not valid_name(command.get('project')) or
                not valid_name(command.get('name')) or not valid_uuid(command.get('uuid')) or
                type(command.get('expires')) is not int):
            raise ControlError('invalid_command')
        if auto and (not valid_uuid(command['id']) or type(command.get('inspect')) is not bool):
            raise ControlError('invalid_command')
        if time.time() >= command['expires']:
            raise ControlError('expired')
        matches = [row for row in rows if isinstance(row, dict) and row.get('uuid') == command['uuid']]
        if len(matches) != 1 or (matches[0].get('project'), matches[0].get('name')) != (command['project'], command['name']):
            raise ControlError('not_reported')
        if auto and matches[0].get('auto_ban_capable') is not True:
            raise ControlError('ineligible')
        control = InstanceControl(sock, command)
        if auto:
            control.auto_snapshot(result)
            if command['inspect']:
                try:
                    evidence = inspection_result(sock, command, allow_inspection, rows, proc_root)
                    if evidence and evidence.get('ok') is True:
                        result['evidence'] = evidence['evidence']
                    else:
                        result['inspection_error'] = evidence.get('error', 'inspection_failed') if evidence else 'inspection_failed'
                except Exception:
                    result['inspection_error'] = 'inspection_failed'
            control.check_expiry()
            control.ban()
        elif command['action'] == 'ban':
            control.ban()
        else:
            control.unban()
        result['ok'] = True
    except ControlError as exc:
        result['error'] = str(exc)
    except IncusHTTPError as exc:
        result['error'] = {404: 'not_found', 409: 'conflict', 412: 'config_changed'}.get(exc.status, 'incus_rejected')
    except (OSError, ValueError, KeyError, TypeError, AttributeError, http.client.HTTPException):
        result['error'] = 'incus_unavailable'
    return result

def inspection_member(info):
    env = info.get('environment') or {}
    if info.get('auth') != 'trusted' or env.get('server') != 'incus':
        raise InspectionError('not_local')
    if env.get('server_clustered') is False:
        return None
    if env.get('server_clustered') is True and valid_name(env.get('server_name')):
        return env['server_name']
    raise InspectionError('not_local')


def inspection_result(sock, task, allow_inspection, rows, proc_root):
    """Only inspect a reported, currently running local container by immutable UUID."""
    if not isinstance(task, dict) or not valid_id(task.get('id')):
        return None
    result = {'id': task['id'], 'ok': False}

    def expiry():
        if time.time() >= task['expires']:
            raise InspectionError('expired')

    try:
        if allow_inspection is not True:
            raise InspectionError('inspection_disabled')
        if (not valid_name(task.get('project')) or not valid_name(task.get('name')) or
                not valid_uuid(task.get('uuid')) or type(task.get('expires')) is not int):
            raise InspectionError('invalid_inspection')
        expiry()
        matches = [row for row in rows if isinstance(row, dict) and row.get('uuid') == task['uuid']]
        if (len(matches) != 1 or (matches[0].get('project'), matches[0].get('name')) !=
                (task['project'], task['name']) or matches[0].get('status') != 'Running' or
                matches[0].get('inspect_capable') is not True):
            raise InspectionError('not_reported')
        reported_run = matches[0].get('incarnation')
        member = inspection_member(incus_get('/1.0', sock))
        query = {'project': task['project']}
        if member is not None:
            query['target'] = member
        base = '/1.0/instances/' + task['name']

        def current():
            expiry()
            item = incus_get(base + '?' + urlencode(query), sock)
            if (item.get('name') != task['name'] or item.get('project') != task['project'] or
                    instance_uuid(item) != task['uuid']):
                raise InspectionError('identity_mismatch')
            if member is not None and item.get('location') != member:
                raise InspectionError('not_local')
            if item.get('type') != 'container' or item.get('status') != 'Running':
                raise InspectionError('not_running')
            state = incus_get(base + '/state?' + urlencode(query), sock)
            pid = state.get('pid')
            if state.get('status') != 'Running' or type(pid) is not int or pid <= 1:
                raise InspectionError('not_running')
            if reported_run is not None:
                # The controller's newest heartbeat can still describe the
                # old run if Incus restarted after sampling but before capture.
                try:
                    net = os.readlink(proc_root / str(pid) / 'ns' / 'net')
                except OSError:
                    net = None
                started = state.get('started_at') or item.get('last_used_at')
                current_run = run_incarnation(task['uuid'], pid, started, process_start(pid, proc_root), net)
                if current_run != reported_run:
                    raise InspectionError('identity_changed')
            return pid, item.get('last_used_at'), state.get('started_at'), state.get('processes')

        before = current()
        expiry()
        evidence = collect_inspection(before[0], before[3], proc_root)
        if before[:3] != current()[:3]:
            raise InspectionError('identity_changed')
        expiry()
        result.update(ok=True, evidence=evidence)
    except InspectionError as exc:
        result['error'] = str(exc)
    except IncusHTTPError as exc:
        result['error'] = 'not_found' if exc.status == 404 else 'incus_unavailable'
    except (OSError, ValueError, KeyError, TypeError, AttributeError, http.client.HTTPException):
        result['error'] = 'incus_unavailable'
    return result


def complete_inventory(info, entries, rows):
    try:
        env = info['environment']
        if (info.get('auth') != 'trusted' or env.get('server') != 'incus' or
                type(env.get('server_clustered')) is not bool or not isinstance(entries, list) or
                not isinstance(rows, list)):
            return False
        member = env.get('server_name') if env['server_clustered'] else None
        if env['server_clustered'] and not valid_name(member):
            return False
        local = []
        for item in entries:
            if not isinstance(item, dict) or item.get('type') not in ('container', 'virtual-machine'):
                return False
            if member is not None and not valid_name(item.get('location')):
                return False
            if item['type'] == 'container' and (member is None or item['location'] == member):
                project = item.get('project') or 'default'
                if not valid_name(project) or not valid_name(item.get('name')):
                    return False
                local.append((project, item['name']))
        actual = [(item['project'], item['name']) for item in rows]
        return len(local) == len(set(local)) == len(actual) and set(actual) == set(local)
    except (KeyError, TypeError, AttributeError):
        return False


class Sampler:
    def __init__(self, sock=SOCKET, connections=True, proc_root=Path('/proc'), storage=None):
        self.proc_root = proc_root
        self.sock, self.connections = sock, connections
        self.previous = {}
        self.record_peers = False
        self.allow_control = self.control_available = False
        self.allow_inspection = self.inspection_available = False
        self.allow_auto_ban = False
        self.tcp_previous = {}
        self.scan_previous = {}
        self.sampled = None
        self.storage = storage
        self.storage_snapshot = None
        self.inventory_complete = False

    def collect(self):
        self.inventory_complete = False
        info = incus_get('/1.0', self.sock)
        env = info['environment']
        member = env['server_name'] if env.get('server_clustered') else None
        self.control_available = False
        try:
            self.control_available = control_member(info) == member
        except (ControlError, AttributeError, TypeError):
            pass
        self.inspection_available = False
        try:
            self.inspection_available = inspection_member(info) == member
        except (InspectionError, AttributeError, TypeError):
            pass
        entries = incus_get('/1.0/instances?all-projects=true&recursion=2', self.sock)
        # The report's wall-clock endpoint and elapsed-time baseline describe
        # the same collection epoch, not the later processing/HTTP send time.
        at = time.monotonic()
        self.sampled = int(time.time())
        rows = self.measure(entries, member, at)
        # Only a successful trusted all-projects enumeration can justify
        # absence-based history cleanup. A substitute/legacy collector, an
        # ambiguous cluster member or malformed inventory must never assert it.
        # Cluster-local rows cannot distinguish removal from a member migration.
        self.inventory_complete = (env.get('server_clustered') is False and
                                   complete_inventory(info, entries, rows))
        if self.storage is not None:
            self.storage_snapshot = self.storage.collect(entries, member, info, self.sampled)
        return rows

    def measure(self, entries, member, now):
        rows, baseline, tcp_baseline, scan_baseline = [], {}, {}, {}
        tcp_budget = TCP_BASELINE_LIMIT
        scan_budget = SCAN_AGENT_LIMIT
        local_entries = [item for item in entries if item.get('type') == 'container' and
                         (not member or item.get('location') == member)]
        pid_counts, net_counts, net_ids = Counter(), Counter(), {}
        host_net = None
        if local_entries:
            try: host_net = os.readlink(self.proc_root / '1' / 'ns' / 'net')
            except OSError: pass
            for item in local_entries:
                pid = (item.get('state') or {}).get('pid')
                if type(pid) is not int or pid <= 1: continue
                pid_counts[pid] += 1
                try:
                    net_ids[pid] = os.readlink(self.proc_root / str(pid) / 'ns' / 'net')
                    net_counts[net_ids[pid]] += 1
                except OSError: pass
        for item in local_entries:
            if item['type'] != 'container' or (member and item.get('location') != member):
                continue
            state = item.get('state') or {}
            name, project = item['name'], item.get('project') or 'default'
            status = state.get('status') or item.get('status') or 'Unknown'
            row = dict(name=name, project=project, status=status, ips=[])
            row.update(ban_fields(item, member, self.allow_control and self.control_available))
            pid = state.get('pid')
            net = net_ids.get(pid)
            isolated = (status != 'Running' or (type(pid) is int and pid > 1 and pid_counts[pid] == 1 and
                        (net is None or (net != host_net and net_counts[net] == 1))))
            auto_isolated = (status == 'Stopped' or status == 'Running' and isolated and
                             net is not None and host_net is not None and net != host_net)
            row['auto_ban_capable'] = bool(self.allow_auto_ban is True and row['ban_capable'] and
                                            auto_isolated and auto_network_eligible(item))
            row['inspect_capable'] = bool(self.allow_inspection is True and self.inspection_available and
                                          status == 'Running' and instance_uuid(item) is not None and
                                          valid_name(name) and valid_name(project))
            root, row['info'] = inventory(item)
            rows.append(row)
            if status != 'Running' or not state:
                continue
            pid = state.get('pid')
            memory = state.get('memory') or {}
            disks = state.get('disk') or {}
            disk = disks.get(root) or {}
            row.update(processes=available(state.get('processes')), memory=available(memory.get('usage')), memory_total=size_bytes(row['info'].get('memory_limit')) or available(memory.get('total')) or None,
                       disk=available(disk.get('usage')), disk_total=size_bytes(row['info'].get('quota')) or available(disk.get('total')) or None)
            identities = []
            started = state.get('started_at') or item.get('last_used_at')
            uuid = instance_uuid(item)
            birth = process_start(pid, self.proc_root)
            key = (project, name, pid, started, uuid, birth)
            # A stable, opaque incarnation lets both sides discard evidence
            # from the previous run even if no one observed Stopped.
            incarnation = run_incarnation(uuid, pid, started, birth, net)
            incarnation_known = incarnation is not None
            if incarnation_known:
                row['incarnation'] = incarnation
            # Same namespace/PID safeguards as the ordinary isolation estimate;
            # do not attribute known shared or raw-LXC network traffic to a tenant.
            scan_targets = [] if (incarnation_known and auto_isolated and scan_budget > 0 and
                                  auto_network_eligible(item)) else None
            if self.connections and isolated:
                row.update(tcp_profile(pid, self.proc_root, self.record_peers, identities, scan_targets))
                row['udp'] = socket_count(pid, 'udp', self.proc_root)
                if scan_targets is not None:
                    scan_key = key + (net,)
                    prior_scan = self.scan_previous.get(scan_key)
                    if prior_scan is not None and now <= prior_scan[0]:
                        prior_scan = None
                    # A failed/over-cap proc read is missing. Keep only the
                    # unexpired prior observations; do not report them as fresh.
                    current, scan_families = scan_targets[0] if scan_targets else ({}, prior_scan[1] if prior_scan else None)
                    prior = prior_scan[2] if prior_scan and prior_scan[1] == scan_families else {}
                    limit = min(SCAN_INSTANCE_LIMIT, scan_budget)
                    window = scan_window(prior, current, now, limit)
                    complete = bool(scan_targets) and window is not None
                    if window is None:
                        # Do not replace a complete recent history with a
                        # partial union when the retention cap is reached.
                        window = scan_window(prior, {}, now, limit)
                    if window is not None:
                        saved, evidence = window
                        if complete or saved:
                            scan_budget -= max(1, len(saved))
                            scan_baseline[scan_key] = (now, scan_families, saved)
                        if complete:
                            row['subnet_scan'] = evidence
            interfaces = {k: v for k, v in (state.get('network') or {}).items()
                          if k != 'lo' and v.get('type') != 'loopback'}
            row['ips'] = [a['address'] for v in interfaces.values() for a in v.get('addresses') or []
                          if a.get('scope') not in ('local', 'link')][:32]
            cpu = available((state.get('cpu') or {}).get('usage'))
            at, last_cpu, last_net = self.previous.get(key, (now, None, {}))
            elapsed = now - at
            used = delta(cpu, last_cpu)
            span_valid = type(pid) is int and pid > 1 and 0 < elapsed <= MAX_SAMPLE_SPAN
            if used is not None and span_valid:
                row['cpu'] = round(used / elapsed / 1e7, 2)
            if incarnation_known and identities:
                current, families = identities[0]
                cost = max(1, len(current))
                if cost <= tcp_budget:
                    tcp_budget -= cost
                    tcp_key = key + (net,)
                    previous = self.tcp_previous.get(tcp_key)
                    if span_valid and previous is not None and previous[0] == at and previous[2] == families:
                        row['new_tcp'] = len(current - previous[1])
                    tcp_baseline[tcp_key] = (now, current, families)
            net_baseline = {direction: {(k, net, interface_identity(v)): available((v.get('counters') or {}).get(counter))
                                        for k, v in interfaces.items()} if isolated else {}
                            for direction, counter in [('rx', 'bytes_received'), ('tx', 'bytes_sent')]}
            # A decrease in either directional counter can indicate a reset
            # of the entire NIC. An increasing sibling may have caught up past
            # its old baseline, so withhold both deltas for that interval.
            counter_reset = False
            for direction, values in net_baseline.items():
                old = last_net.get(direction, {})
                if any(values[k] is not None and old[k] is not None and values[k] < old[k]
                       for k in values.keys() & old.keys()):
                    counter_reset = True
                    break
            for direction, values in net_baseline.items():
                if not values or None in values.values():
                    continue
                total = sum(values.values())
                if total <= 2**64 - 1:
                    row[direction] = total
                old = last_net.get(direction, {})
                changes = [delta(n, old.get(k)) for k, n in values.items()]
                if span_valid and not counter_reset and values.keys() == old.keys() and None not in changes:
                    change = sum(changes)
                    if change <= 10**15:  # Controller's bounded per-sample delta.
                        rate = change / elapsed
                        if rate <= 2**63 - 1:
                            row[direction + '_bytes'] = change
                            row[direction + '_rate'] = round(rate, 2)
            if span_valid and any(metric in row for metric in ('cpu', 'rx_bytes', 'tx_bytes', 'new_tcp')):
                row['sample_span'] = math.ceil(elapsed)
            if elapsed >= 0:
                baseline[key] = (now, cpu, net_baseline)
        self.previous = baseline
        self.tcp_previous = tcp_baseline
        self.scan_previous = scan_baseline
        return rows


def post(url, path, token, data):
    # urlsplit strips some control characters and does not distinguish an
    # empty query/fragment from an absent delimiter. Reject before parsing.
    if (not isinstance(url, str) or not url or not url.isprintable() or
            any(c.isspace() for c in url) or any(c in url for c in ('?', '#', '\\'))):
        raise ValueError('Use an origin URL without path or credentials')
    dest = urlsplit(url)
    if (not dest.hostname or dest.username is not None or dest.password is not None or
            dest.path not in ('', '/') or not re.fullmatch(r'(?:\[[0-9a-fA-F:.]+\]|[^:\[\]@%]+)(?::[0-9]+)?', dest.netloc)):
        raise ValueError('Use an origin URL without path or credentials')
    port = dest.port  # Raises ValueError for invalid or out-of-range ports.
    if port == 0:
        raise ValueError('Invalid controller port')
    local = dest.hostname in ('127.0.0.1', 'localhost', '::1')
    if dest.scheme != 'https' and not (local and dest.scheme == 'http'):
        raise ValueError('HTTPS is required outside loopback')
    cls = http.client.HTTPSConnection if dest.scheme == 'https' else http.client.HTTPConnection
    conn = cls(dest.hostname, port, timeout=20)
    try:
        conn.request('POST', path, json.dumps(data).encode(),
                     {'Authorization': 'Bearer ' + token, 'Content-Type': 'application/json'})
        res = conn.getresponse()
        if res.status != 200:
            raise OSError(f'Controller HTTP {res.status}')
        body = res.read(MAX_RESPONSE_BYTES + 1)
        if len(body) > MAX_RESPONSE_BYTES:
            raise ValueError('Controller response exceeds size limit')
        return json.loads(body)
    finally:
        conn.close()


BACKUP_PUBLICATION_NAME = 'container-backup-publication.json'
BACKUP_PUBLICATION_LIMIT = 4096
PAIR_CONFIG_LIMIT = 32768


def unique_json_object(pairs):
    data = {}
    for key, value in pairs:
        if key in data:
            raise ValueError('Duplicate JSON field')
        data[key] = value
    return data


def _is_private_sampler_file(info):
    return (stat.S_ISREG(info.st_mode) and info.st_uid == 0 and
            stat.S_IMODE(info.st_mode) == 0o600 and info.st_nlink == 1)


def _is_private_sampler_directory(path):
    info = path.lstat()
    return (stat.S_ISDIR(info.st_mode) and info.st_uid == 0 and
            stat.S_IMODE(info.st_mode) == 0o700 and path.resolve(strict=True) == path)


def read_private_sampler_json(path, limit):
    """Read a bounded, root-only regular file from the existing sampler directory."""
    if not _is_private_sampler_directory(path.parent):
        raise ValueError('Unsafe sampler directory')
    if not _is_private_sampler_file(path.lstat()):
        raise ValueError('Unsafe sampler file')
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, 'rb') as stream:
        if not _is_private_sampler_file(os.fstat(stream.fileno())):
            raise ValueError('Unsafe sampler file')
        raw = stream.read(limit + 1)
    if len(raw) > limit:
        raise ValueError('Sampler file exceeds size limit')
    return json.loads(raw.decode('utf-8'), object_pairs_hook=unique_json_object)


def pairing_fingerprint(config):
    if (type(config) is not dict or
            not all(type(config.get(k)) is str and config[k].strip() for k in ('url', 'token'))):
        raise ValueError('Invalid paired agent config')
    pairing = json.dumps([config['url'], config['token']], ensure_ascii=True, separators=(',', ':'))
    return hashlib.sha256(b'incus-audits/backup-publication/v1\0' + pairing.encode('ascii')).hexdigest()


def read_backup_publication(config_path, running_config):
    """Fail closed for this optional field, without affecting the heartbeat."""
    if config_path is None:
        return None
    try:
        envelope = read_private_sampler_json(config_path.with_name(BACKUP_PUBLICATION_NAME),
                                             BACKUP_PUBLICATION_LIMIT)
        if type(envelope) is not dict or envelope.keys() != {'pairing_fingerprint', 'status'}:
            return None
        expected = pairing_fingerprint(running_config)
        if envelope['pairing_fingerprint'] != expected:
            return None
        # Re-check the local pairing as well as the running one: after an on-disk
        # rebind, an old process may still be able to send to the old controller.
        if pairing_fingerprint(read_private_sampler_json(config_path, PAIR_CONFIG_LIMIT)) != expected:
            return None
        return validate_backup_status(envelope['status'], now=int(time.time()))
    except (OSError, ValueError, RuntimeError, AttributeError):
        return None


def set_local_authorization(path, key, enabled):
    """Host-only maintenance of an existing paired config, via atomic rename."""
    config = json.loads(path.read_text(encoding='utf-8'))
    if not isinstance(config, dict) or not all(isinstance(config.get(k), str) and config[k] for k in ('url', 'token')):
        raise ValueError('Expected an existing paired agent configuration')
    if key not in ('allow_control', 'allow_inspection', 'allow_auto_ban'):
        raise ValueError('Unknown authorization')
    if key == 'allow_auto_ban' and enabled is True and config.get('allow_control') is not True:
        raise ValueError('Automatic bans require local control authorization')
    config[key] = enabled is True
    if key == 'allow_control' and enabled is not True and 'allow_auto_ban' in config:
        config['allow_auto_ban'] = False
    tmp = tempfile.NamedTemporaryFile('w', encoding='utf-8', dir=path.parent, delete=False)
    try:
        with tmp:
            json.dump(config, tmp)
            tmp.flush()
            os.fsync(tmp.fileno())
        os.replace(tmp.name, path)
    finally:
        Path(tmp.name).unlink(missing_ok=True)


def set_control_config(path, enabled):
    set_local_authorization(path, 'allow_control', enabled)


def set_inspection_config(path, enabled):
    set_local_authorization(path, 'allow_inspection', enabled)


def set_auto_ban_config(path, enabled):
    set_local_authorization(path, 'allow_auto_ban', enabled)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--config', type=Path, default=Path('/etc/incus-audits/agent.json'))
    parser.add_argument('--pair', metavar='URL')
    parser.add_argument('--rebind', action='store_true')
    control_flags = parser.add_mutually_exclusive_group()
    control_flags.add_argument('--enable-control', action='store_true')
    control_flags.add_argument('--disable-control', action='store_true')
    control_flags.add_argument('--enable-inspection', action='store_true')
    control_flags.add_argument('--disable-inspection', action='store_true')
    control_flags.add_argument('--enable-auto-ban', action='store_true')
    control_flags.add_argument('--disable-auto-ban', action='store_true')
    parser.add_argument('--record-peers', action='store_true')
    parser.add_argument('--socket', default=SOCKET)
    parser.add_argument('--detect-socket', nargs='+')
    parser.add_argument('--no-connections', action='store_true')
    parser.add_argument('--proc-root', type=Path, default=Path('/proc'))
    parser.add_argument('--probe', action='store_true')
    parser.add_argument('--once', action='store_true')
    args = parser.parse_args()
    if (args.enable_control or args.disable_control or args.enable_inspection or args.disable_inspection or
            args.enable_auto_ban or args.disable_auto_ban):
        if args.pair or args.rebind or args.detect_socket or args.probe or args.once:
            parser.error('Authorization changes cannot be combined with other modes')
        if args.enable_auto_ban or args.disable_auto_ban:
            set_auto_ban_config(args.config, args.enable_auto_ban)
        elif args.enable_inspection or args.disable_inspection:
            set_inspection_config(args.config, args.enable_inspection)
        else:
            set_control_config(args.config, args.enable_control)
        return
    if args.detect_socket:
        print(detect_socket(args.detect_socket))
        return
    if args.rebind:
        config = json.loads(args.config.read_text())
        code = getpass.getpass('新的配对码: ').strip()
        tmp = tempfile.NamedTemporaryFile('w', dir=args.config.parent, delete=False)
        try:
            with tmp:
                result = post(config['url'], '/api/v1/enroll', code, {})
                config['token'] = result['token']
                json.dump(config, tmp)
            os.replace(tmp.name, args.config)
        finally:
            Path(tmp.name).unlink(missing_ok=True)
        return
    if args.pair:
        os.umask(0o077)
        if args.config.exists():
            parser.error('Already paired; move the previous configuration before re-pairing')
        code = getpass.getpass('配对码: ').strip()
        result = post(args.pair, '/api/v1/enroll', code, {})
        with args.config.open('x') as f:
            json.dump(dict(url=args.pair, token=result['token'], record_peers=args.record_peers, allow_control=False, allow_inspection=False, allow_auto_ban=False), f)
        return
    mode = os.getenv('IA_AGENT_MODE', 'native')
    storage = StorageSampler(lambda path, timeout: storage_get(path, args.socket, timeout),
                             native_logs=mode == 'native' and args.socket in STANDARD_SOCKETS,
                             docker_logs=mode == 'docker' and args.socket in STANDARD_SOCKETS)
    sampler = Sampler(args.socket, not args.no_connections, args.proc_root, storage)
    host = HostSampler(args.proc_root, os.getenv('IA_DISK_ANCHOR', '/'))
    if args.probe:
        import hashlib
        rows = sampler.collect()
        keys = sorted((r['project'], r['name'], r['status']) for r in rows)
        running = [r for r in rows if r['status'] == 'Running']
        readable = sum(r.get('tcp') is not None and r.get('udp') is not None for r in running)
        print(json.dumps({'host': host_metrics(sampler, host), 'count': len(keys), 'running': len(running), 'readable': readable,
                          'inventory': hashlib.sha256(json.dumps(keys).encode()).hexdigest()}))
        return
    config = json.loads(args.config.read_text())
    sampler.record_peers = config.get('record_peers') is True
    run(sampler, host, config, args.once, config_path=args.config.absolute())


def cached_control_result(cache, sampler, command, rows):
    if not isinstance(command, dict) or command.get('action') != 'auto_ban':
        return control_result(sampler.sock, command, sampler.allow_control, rows)
    ident = command.get('id')
    if not valid_uuid(ident):
        return control_result(sampler.sock, command, sampler.allow_control, rows, sampler.allow_auto_ban,
                              sampler.allow_inspection, sampler.proc_root)
    canonical = {key: command.get(key) for key in ('id', 'project', 'name', 'uuid', 'action', 'expires', 'inspect')}
    if ident in cache:
        prior, acknowledgement = cache[ident]
        if prior != canonical or any(type(prior[k]) is not type(v) for k, v in canonical.items()):
            return {'id': ident, 'ok': False, 'error': 'invalid_command'}
        return acknowledgement
    acknowledgement = control_result(sampler.sock, command, sampler.allow_control, rows,
                                     sampler.allow_auto_ban, sampler.allow_inspection, sampler.proc_root)
    if acknowledgement is not None and all(type(v) in (str, int, bool) and
            (not isinstance(v, str) or len(v) <= 255) for v in canonical.values()):
        cache[ident] = (canonical, acknowledgement)
        if len(cache) > RESULT_CACHE_LIMIT:
            cache.popitem(last=False)
    return acknowledgement


def host_metrics(sampler, host):
    metrics = host.collect()
    storage = getattr(sampler, 'storage_snapshot', None)
    if storage is not None:
        metrics['storage'] = with_host_capacity(storage, metrics)
    return metrics


def run(sampler, host, config, once=False, *, config_path=None):
    sampler.allow_control = config.get('allow_control') is True
    sampler.allow_inspection = config.get('allow_inspection') is True
    sampler.allow_auto_ban = config.get('allow_auto_ban') is True and sampler.allow_control
    cache = OrderedDict()
    while True:
        try:
            # collect() still returns just rows. A substituted collector that
            # does not expose its epoch gets a fresh fallback, never last run's.
            fallback_sampled = int(time.time())
            if hasattr(sampler, 'sampled'):
                sampler.sampled = None
            if hasattr(sampler, 'storage_snapshot'):
                sampler.storage_snapshot = None
            if hasattr(sampler, 'inventory_complete'):
                sampler.inventory_complete = False
            rows = sampler.collect()
            sampled = getattr(sampler, 'sampled', None)
            if type(sampled) is not int:
                sampled = fallback_sampled
            metrics = dict(host_metrics(sampler, host), mode=os.getenv('IA_AGENT_MODE', 'native'),
                           record_peers=sampler.record_peers)
            publication = read_backup_publication(config_path, config)
            if publication is not None:
                metrics['backup_status'] = publication
            payload = dict(instances=rows, sampled=sampled, version=VERSION, arch=platform.machine(), host=metrics)
            if getattr(sampler, 'inventory_complete', False) is True:
                payload['inventory_complete'] = True
            result = post(config['url'], '/api/v1/report', config['token'], payload)
            # Only the authenticated, successfully returned report can supply a
            # command. Disabled agents acknowledge denial without touching Incus.
            if not isinstance(result, dict):
                raise ValueError('Invalid report response')
            # Inspect before any potentially mutating control action. A failure
            # posting one response must not prevent the other task from running.
            task_error = None
            for path, handler in (
                ('/api/v1/inspection/result', lambda: inspection_result(
                    sampler.sock, result.get('inspection'), sampler.allow_inspection, rows, sampler.proc_root)),
                ('/api/v1/control/result', lambda: cached_control_result(
                    cache, sampler, result.get('command'), rows)),
            ):
                try:
                    acknowledgement = handler()
                    if acknowledgement is not None:
                        post(config['url'], path, config['token'], acknowledgement)
                        if path == '/api/v1/control/result':
                            cache.pop(acknowledgement['id'], None)  # release potentially large process evidence
                except (OSError, ValueError, KeyError, TypeError, http.client.HTTPException) as exc:
                    task_error = exc
            if task_error is not None:
                raise task_error
            if once:
                print(f'Reported {len(rows)} containers')
                return
            wait = max(5, min(300, result['interval']))
        except (OSError, ValueError, KeyError, TypeError, http.client.HTTPException) as e:
            if once:
                raise
            wait = RETRY_SECONDS
            # A lost or failed sample breaks the consecutive-observation baseline.
            sampler.previous.clear()
            sampler.tcp_previous.clear()
            getattr(sampler, 'scan_previous', {}).clear()
            logging.warning('Sample/report failed (%s); retrying in %ds', type(e).__name__, wait)
        time.sleep(wait)


if __name__ == '__main__':
    main()
