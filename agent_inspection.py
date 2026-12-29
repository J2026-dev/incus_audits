"""Bounded, read-only Linux process/socket inspection. No setns or guest exec.

PID directory descriptors pin procfs identities (including across PID reuse).
Only the Incus init's non-host PID namespace AND cgroup subtree may contribute
processes. Network tables are used only in an isolated, verified namespace;
only socket inode joins contribute to process statistics. TCP direction and
unconnected UDP listeners are estimates, not proof of a connection's origin.
"""
import ipaddress
import json
import os
from pathlib import Path
import re
import sys
import time

MAX_PROCESSES = 1024
MAX_HOST_PIDS = 32768
MAX_FDS = 16384
MAX_PROCESS_FDS = 2048
MAX_SOCKETS = 32768
MAX_NET_BYTES = 8 * 1024 * 1024
MAX_BYTES = 24 * 1024 * 1024
MAX_SECONDS = 12
MAX_RESULT_BYTES = 900 * 1024  # Reserve room for the result envelope and JSON spacing.
MAX_LISTEN = 16
MAX_PORTS = 16
# Passive IPv4 SYN_SENT fanout evidence; keep these V1 wire limits in sync with
# audit/inspection.py. Only counts for the strongest single /24 per port leave procfs.
SYN_24_FIELD = 'tcp_syn_ipv4_24_port_clues'
MAX_SYN_24_CLUES = 8
SYN_24_MIN_DESTINATIONS = 16
SYN_24_MIN_SOCKETS = 20
SYN_24_WEB_PORTS = frozenset({80, 443, 8080, 8443})

PROXY = {'xray', 'v2ray', 'sing-box', 'clash', 'mihomo', 'ss-server', 'ss-local',
         'tinyproxy', 'squid', '3proxy', 'danted', 'privoxy', 'trojan', 'gost', 'hysteria', 'brook',
         'hysteria2', 'sslocal', 'ssserver', 'redsocks', 'tor', 'tuic-server'}
TUNNEL = {'frpc', 'frps', 'cloudflared', 'chisel', 'ngrok', 'tailscaled', 'wireguard-go', 'rathole', 'socat', 'openvpn', 'wg', 'sshd'}
SCANNER = {'nmap', 'masscan', 'zmap', 'rustscan'}
MINER = {'xmrig', 'xmrig-proxy', 'minerd', 'cpuminer', 'cpuminer-multi', 'xmr-stak', 'cgminer', 'bfgminer'}
# All fields are counters, never addresses, tuples or identifiers.
# Keep the nested V1 schema in sync with audit/inspection.py.
TCP_ACTIVITY = 'tcp_activity'
RESOURCE_FIELD = 'process_resources'
ACTIVITY_FIELDS = ('in_public_peers', 'out_public_peers', 'syn_public_peers',
                   'in_loopback_sockets', 'out_loopback_sockets', 'syn_retransmit_sockets',
                   'smtp25_out_public_sockets', 'smtp25_out_public_peers',
                   'smtp25_syn_public_sockets', 'smtp25_syn_public_peers')
# Directional fanout counts are additive V1 evidence; never infer them from mixed peers/ports.
NET_FIELDS = ('tcp_in', 'tcp_out', 'tcp_syn', 'udp', 'peers', 'public_peers', 'remote_ports',
              'tcp_syn_peers', 'tcp_syn_remote_ports', 'tcp_out_peers', 'tcp_out_remote_ports')


class InspectionError(Exception):
    """Fixed error code only; never return exceptions from procfs or Incus."""


class Limit(Exception):
    pass


class Budget:
    def __init__(self):
        self.start = time.monotonic()
        self.limitations = set()
        self.bytes = self.fds = self.sockets = 0
        self.truncated = False

    def limit(self, code):
        self.limitations.add(code)
        self.truncated = True
        raise Limit(code)

    def check(self):
        if time.monotonic() - self.start >= MAX_SECONDS:
            self.limit('time_limit')

    def charge(self, count):
        self.bytes += count
        if self.bytes > MAX_BYTES:
            self.limit('proc_unreadable')


class Proc:
    """All per-process paths are relative to a pinned proc directory, never argv."""
    def __init__(self, root, pid):
        self.fd = os.open(root / str(pid), os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)

    def __enter__(self):
        return self

    def __exit__(self, *_):
        os.close(self.fd)

    def read(self, path, maximum, budget):
        budget.check()
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW, dir_fd=self.fd)
        with os.fdopen(fd, 'rb') as stream:
            data = stream.read(maximum + 1)
        budget.charge(len(data))
        if len(data) > maximum:
            raise ValueError('oversized proc field')
        return data

    def link(self, path):
        return os.readlink(path, dir_fd=self.fd)

    def fds(self, budget):
        budget.check()
        fd = os.open('fd', os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=self.fd)
        try:
            with os.scandir(fd) as entries:
                for i, entry in enumerate(entries):
                    budget.check()
                    if i >= MAX_PROCESS_FDS or budget.fds >= MAX_FDS:
                        budget.limit('fd_limit')
                    budget.fds += 1
                    yield os.readlink(entry.name, dir_fd=fd)
        finally:
            os.close(fd)

    def net_lines(self, protocol, budget):
        fd = os.open('net/' + protocol, os.O_RDONLY | os.O_NOFOLLOW, dir_fd=self.fd)
        with os.fdopen(fd, 'rb') as stream:
            header = stream.readline(1025)
            if not header or len(header) > 1024:
                raise ValueError('invalid net table')
            budget.charge(len(header))
            while True:
                budget.check()
                line = stream.readline(1025)
                if not line:
                    break
                if len(line) > 1024:
                    raise ValueError('invalid net row')
                budget.charge(len(line))
                yield line


def pids(root):
    with os.scandir(root) as entries:
        for entry in entries:
            if re.fullmatch(r'[1-9][0-9]{0,9}', entry.name):
                yield int(entry.name)


def namespace(proc, kind):
    raw = proc.link('ns/' + kind)
    if not re.fullmatch(kind + r':\[[0-9]+\]', raw):
        raise ValueError('invalid namespace')
    return raw


def stat(proc, budget):
    data = proc.read('stat', 4096, budget)
    left, right = data.index(b'('), data.rindex(b')')
    fields = data[right+2:].split()
    # The same pinned stat read supplies optional coarse resource evidence.
    # Missing/malformed resource-only fields must not invalidate identity.
    try:
        user, system, rss = int(fields[11]), int(fields[12]), int(fields[21])
        resources = (user + system, rss) if min(user, system, rss) >= 0 else None
    except (ValueError, IndexError):
        resources = None
    return int(fields[19]), int(fields[1]), data[left+1:right], fields[0], resources


def resource_metrics(start, resources, boot_seconds, ticks_per_second, page_size):
    # Lifetime mean, not instantaneous or cgroup-normalized CPU. No additional
    # procfs reads or sampling delay; children are not included.
    if resources is None or ticks_per_second <= 0 or page_size <= 0:
        return None
    age = int(boot_seconds * ticks_per_second) - start
    if age <= 0 or start < 0:
        return None
    cpu_ticks, rss_pages = resources
    values = dict(age_s=age // ticks_per_second, cpu_avg_millicores=cpu_ticks * 1000 // age,
                  rss_kib=rss_pages * page_size // 1024)
    return values if all(0 <= v <= 2**53 for v in values.values()) else None


def process_resources(sample):
    try:
        return resource_metrics(sample[0], sample[4], time.clock_gettime(time.CLOCK_BOOTTIME),
                                os.sysconf('SC_CLK_TCK'), os.sysconf('SC_PAGE_SIZE'))
    except (AttributeError, OSError, ValueError, OverflowError):
        return None


def cgroups(proc, budget):
    groups = {}
    for line in proc.read('cgroup', 16384, budget).splitlines():
        _, controllers, path = line.split(b':', 2)
        if not path.startswith(b'/') or b'\0' in path:
            raise ValueError('invalid cgroup')
        # Docker's private cgroup namespace may expose the leading /../ prefix.
        # Never resolve or open these paths; compare exact component boundaries.
        if path != b'/':
            if controllers in groups:
                raise ValueError('duplicate hierarchy')
            groups[controllers] = path.rstrip(b'/')
    return groups


def member(groups, anchor):
    # The systemd init can live in init.scope beneath the container root. The
    # PID namespace check is independently mandatory, even for a sibling scope.
    for key, path in anchor.items():
        boundary = path.removesuffix(b'/init.scope') or path
        candidate = groups.get(key, b'')
        if candidate != boundary and not candidate.startswith(boundary + b'/'):
            return False
    return bool(anchor)


def safe_name(raw):
    if isinstance(raw, bytes):
        raw = raw.decode('ascii', 'replace')
    # comm is tenant-controlled; never send a path, control string or IP literal.
    if raw in ('.', '..') or not re.fullmatch(r'[A-Za-z0-9_+.@-]{1,64}', raw) or re.search(r'\d{1,3}(?:\.\d{1,3}){3}', raw):
        return None
    return raw


def safe_comm(raw):
    # Linux comm is at most 15 bytes. Only this numeric kernel-worker grammar
    # may retain a slash; arbitrary paths and executable labels stay redacted.
    if len(raw) <= 15 and re.fullmatch(rb'kworker/u?[0-9]{1,5}:[0-9]{1,5}H?', raw):
        return raw.decode('ascii')
    return safe_name(raw) or '[redacted]'


def name_mismatch(comm, exe):
    if not exe or comm == '[redacted]' or comm == exe[:15] or comm == exe:
        return False
    # systemd-udevd may run from the shared udevadm executable (exact alias).
    if (comm, exe) == ('systemd-udevd', 'udevadm'):
        return False
    # Versioned binaries and interpreter/script names are commonly legitimate.
    def base(value):
        return re.sub(r'(?:[-.]?v?\d+(?:\.\d+)*)$', '', value)
    if base(comm) == base(exe):
        return False
    if exe in {'busybox', 'toybox', 'bash', 'dash', 'sh', 'zsh'} or re.fullmatch(
            r'(?:python|perl|ruby|php|node|java)(?:[0-9.]+)?', exe):
        # Interpreters may legitimately expose a script name, but claiming a
        # kernel/system process or a known native tool is still worth noting.
        return bool(re.fullmatch(r'(?:kworker.*|kthreadd|migration.*|rcu_.*|systemd.*|init|kswapd.*)', comm)
                    or comm in PROXY | TUNNEL | SCANNER | MINER)
    return True


def local_pid(proc, host_pid, budget):
    for line in proc.read('status', 16384, budget).splitlines():
        if line.startswith(b'NSpid:'):
            ids = list(map(int, line.split()[1:]))
            if len(ids) >= 2 and ids[0] == host_pid and all(0 < n < 2**31 for n in ids):
                return ids[-1]
            break
    raise ValueError('missing namespace PID')


def ssh_flags(args):
    # Stop at the destination (remaining arguments may be a remote command).
    # Parse exact OpenSSH short options, including clusters like -fND1080.
    # Only fixed observations leave this function, never the supplied values.
    result = set()
    args = iter(args)
    no_value = b'46AaCfGgKkMNnqsTtVvXxYy'
    takes_value = b'BbcDEeFIiJLlmOopQRSWw'
    for arg in args:
        if not arg.startswith(b'-') or arg in (b'-', b'--'):
            break
        options = arg[1:]
        while options and options[0] in no_value:
            options = options[1:]
        if not options:
            continue
        opt, value = options[:1], options[1:]
        if opt not in takes_value:
            break  # unknown/ambiguous option: do not infer from what follows
        value = value or next(args, b'')
        if opt in (b'D', b'L', b'R', b'W', b'w'):
            if value and not value.startswith(b'-'):
                result.add('proxy_args' if opt == b'D' else 'tunnel_args')
        elif opt == b'J':
            if value and not value.startswith(b'-') and value.lower() != b'none':
                result.add('ssh_transport_proxy_args')
        elif opt == b'o':
            name, _, param = value.partition(b'=')
            if not param:
                parts = value.split(None, 1)
                name, param = (parts + [b''])[:2]
            if param and param.lower() not in (b'no', b'none'):
                if name.lower() == b'dynamicforward':
                    result.add('proxy_args')
                elif name.lower() in (b'localforward', b'remoteforward', b'tunnel'):
                    result.add('tunnel_args')
                elif name.lower() in (b'proxyjump', b'proxycommand'):
                    result.add('ssh_transport_proxy_args')
    return result


def metadata(proc, raw_comm, budget):
    comm = safe_comm(raw_comm)
    exe, flags = None, set()
    try:
        target = proc.link('exe')
        if target.endswith(' (deleted)'):
            flags.add('exe_deleted')
            target = target[:-10]
        if target.startswith(('/memfd:', 'memfd:')):
            flags.add('memfd_exe')
        else:
            exe = safe_name(target.rsplit('/', 1)[-1])
    except OSError:
        flags.add('exe_unreadable')
        budget.limitations.add('exe_unreadable')
    for names, code in ((PROXY, 'proxy_tool'), (TUNNEL, 'tunnel_tool'), (SCANNER, 'scanner_tool'),
                        (MINER, 'miner_tool')):
        if exe in names:
            flags.add(code)
    # comm is mutable, and legitimate processes can rename themselves. Flag
    # observable nontrivial differences, not a conclusion of malicious disguise.
    # A kernel-thread-like name backed by a userspace executable is worth
    # distinguishing even when executable and comm have the same basename.
    if (exe or 'memfd_exe' in flags) and re.fullmatch(
            rb'(?:kworker(?:/[A-Za-z0-9_:+.-]+)?|kthreadd|ksoftirqd(?:/[0-9]+)?|'
            rb'kswapd[0-9]*|migration/[0-9]+|rcu_(?:sched|preempt|bh))', raw_comm):
        flags.add('kernel_name_user_exe')
    if name_mismatch(comm, exe) or (exe and re.fullmatch(rb'kworker/[A-Za-z0-9_:+.-]+', raw_comm)):
        flags.add('name_mismatch')
    # Read argv only for the two tools whose exact options we actually inspect.
    if exe in {'ssh', 'nmap'}:
        try:
            args = proc.read('cmdline', 4096, budget).split(b'\0')[1:]
            if exe == 'ssh':
                flags.update(ssh_flags(args))
            if exe == 'nmap' and any(a in (b'-sS', b'-sT', b'-sU', b'-sn', b'-Pn') for a in args):
                flags.add('scanner_args')
        except (OSError, ValueError):
            budget.limitations.add('cmdline_unreadable')
        except Limit:
            budget.limitations.add('cmdline_unreadable')
    return comm, exe, sorted(flags)


def socket_ids(proc, budget):
    inodes = set()
    try:
        for target in proc.fds(budget):
            match = re.fullmatch(r'socket:\[([0-9]+)\]', target)
            if match:
                inodes.add(int(match[1]))
    except OSError:
        budget.limitations.add('fd_unreadable')
        return None
    except Limit:
        return None
    return inodes


def endpoint(raw):
    addr, port = raw.split(b':')
    if len(addr) not in (8, 32) or len(port) != 4:
        raise ValueError('invalid endpoint')
    packed = b''.join(int(addr[i:i+8], 16).to_bytes(4, sys.byteorder) for i in range(0, len(addr), 8))
    ip = ipaddress.ip_address(packed)
    return getattr(ip, 'ipv4_mapped', None) or ip, int(port, 16)


def scope(ip):
    if ip.is_unspecified:
        return 'wildcard'
    if ip.is_loopback:
        return 'loopback'
    if ip.is_link_local:
        return 'link'
    if ip.is_multicast or ip.is_reserved:
        return 'other'
    if ip.is_global:
        return 'public'
    # RFC1918, ULA, and shared IPv4 space; documentation ranges are other.
    if any(ip.version == net.version and ip in net for net in PRIVATE):
        return 'private'
    return 'other'


PRIVATE = tuple(map(ipaddress.ip_network, ('10.0.0.0/8', '172.16.0.0/12', '192.168.0.0/16',
                                           '100.64.0.0/10', 'fc00::/7')))


def tables(anchor, budget):
    sockets = {}
    net_bytes = 0
    for proto in ('tcp', 'udp'):
        for suffix in ('', '6'):
            try:
                for line in anchor.net_lines(proto + suffix, budget):
                    net_bytes += len(line)
                    budget.sockets += 1
                    if net_bytes > MAX_NET_BYTES or budget.sockets > MAX_SOCKETS:
                        budget.limit('socket_limit')
                    fields = line.split()
                    local, remote, state, inode = endpoint(fields[1]), endpoint(fields[2]), fields[3], int(fields[9])
                    listening = proto == 'tcp' and state == b'0A' or proto == 'udp' and remote[1] == 0 and local[1] != 0
                    # TCP procfs retrnsmt is a retransmission/RTO counter,
                    # not a count of failed connections or login attempts.
                    retransmit = int(fields[6], 16) if proto == 'tcp' and state == b'02' else 0
                    if retransmit < 0:
                        raise ValueError('invalid retransmission counter')
                    if inode > 0:
                        sockets.setdefault(inode, (proto, local, remote, state, listening, retransmit > 0))
            except (OSError, ValueError, IndexError):
                budget.limitations.add('net_unreadable')
                return None
            except Limit:
                return None
    return sockets


def top_syn_24_clues(groups):
    # groups is local-only, containing (IPv4 /24, destination port) keys and
    # distinct last octets plus socket counts. Select ONE anonymous group per
    # port, never sum across different /24s and never serialize their keys.
    best = {}
    for (_, port), (hosts, syn_sockets) in groups.items():
        rank = (len(hosts), syn_sockets)
        if (port not in SYN_24_WEB_PORTS and rank[0] >= SYN_24_MIN_DESTINATIONS and rank[1] >= SYN_24_MIN_SOCKETS):
            if rank > best.get(port, (0, 0)):
                best[port] = rank
    ranked = sorted(best.items(), key=lambda item: (-item[1][0], -item[1][1], item[0]))
    return [dict(port=port, destinations=rank[0], syn_sockets=rank[1])
            for port, rank in ranked[:MAX_SYN_24_CLUES]]


def network(row, ids, sockets, listeners, budget):
    row.update({key: None for key in NET_FIELDS}, listen=[], remote_ports_sample=[])
    row[SYN_24_FIELD] = None
    row[TCP_ACTIVITY] = None
    if ids is None or sockets is None:
        return
    row.update({key: 0 for key in NET_FIELDS})
    peers, ports, binds = set(), set(), set()
    syn_peers, syn_ports, out_peers, out_ports = set(), set(), set(), set()
    syn_24_groups = {}  # At most the already-bounded number of owned socket inodes.
    activity = dict.fromkeys(ACTIVITY_FIELDS, 0)
    public = {direction: set() for direction in ('in', 'out', 'syn')}
    smtp = {direction: set() for direction in ('out', 'syn')}
    for inode in ids & sockets.keys():
        proto, local, remote, state, listening, retransmitting = sockets[inode]
        direction = None
        if listening and local[1]:
            binds.add((proto, local[1], scope(local[0])))
        if proto == 'udp':
            row['udp'] += 1
        elif state == b'02':  # SYN_SENT only, not SYN_RECV.
            direction = 'tcp_syn'
            row[direction] += 1
            activity['syn_retransmit_sockets'] += int(retransmitting)
        elif state == b'01':
            wildcard = ipaddress.ip_address('0.0.0.0' if local[0].version == 4 else '::')
            # IPv4-mapped accepted connections are normalized to IPv4 while
            # a dual-stack listener may still appear as ::. Favor the inbound
            # estimate when ambiguous rather than attributing outgoing abuse.
            dual_stack = local[0].version == 4 and (ipaddress.ip_address('::'), local[1]) in listeners
            direction = 'tcp_in' if local in listeners or (wildcard, local[1]) in listeners or dual_stack else 'tcp_out'
            row[direction] += 1
        if remote[1] and not remote[0].is_unspecified and (proto == 'udp' or state in (b'01', b'02')):
            peers.add(remote[0])
            ports.add(remote[1])
            if direction is not None:
                kind = direction.removeprefix('tcp_')
                peer_scope = scope(remote[0])
                if peer_scope == 'public':
                    public[kind].add(remote[0])
                    # Only port 25 and directional PUBLIC destinations. Mail
                    # submission (465/587), inbound source ports and UDP excluded.
                    if kind in smtp and remote[1] == 25:
                        smtp[kind].add(remote[0])
                        activity[f'smtp25_{kind}_public_sockets'] += 1
                elif peer_scope == 'loopback' and kind in ('in', 'out'):
                    activity[f'{kind}_loopback_sockets'] += 1
            # Count only the same TCP socket subset as the corresponding counter.
            # Inbound clients' ephemeral ports and UDP peers are not destinations.
            if direction == 'tcp_syn':
                syn_peers.add(remote[0])
                syn_ports.add(remote[1])
                # endpoint() already normalizes IPv4-mapped IPv6; native IPv6,
                # established TCP, UDP and common web ports are not candidates.
                if remote[0].version == 4 and remote[1] not in SYN_24_WEB_PORTS:
                    address = int(remote[0])
                    group = syn_24_groups.setdefault((address >> 8, remote[1]), [set(), 0])
                    group[0].add(address & 255)
                    group[1] += 1
            elif direction == 'tcp_out':
                out_peers.add(remote[0])
                out_ports.add(remote[1])
    row.update(peers=len(peers), public_peers=sum(scope(ip) == 'public' for ip in peers),
               remote_ports=len(ports), remote_ports_sample=sorted(ports)[:MAX_PORTS],
               tcp_syn_peers=len(syn_peers), tcp_syn_remote_ports=len(syn_ports),
               tcp_out_peers=len(out_peers), tcp_out_remote_ports=len(out_ports),
               listen=[dict(proto=p, port=n, scope=s) for p, n, s in sorted(binds)[:MAX_LISTEN]])
    row[SYN_24_FIELD] = top_syn_24_clues(syn_24_groups)
    for kind, addresses in public.items():
        activity[f'{kind}_public_peers'] = len(addresses)
    for kind, addresses in smtp.items():
        activity[f'smtp25_{kind}_public_peers'] = len(addresses)
    row[TCP_ACTIVITY] = activity
    if len(binds) > MAX_LISTEN:
        budget.truncated = True
        budget.limitations.add('socket_limit')


def identity(proc, budget):
    start, _, _, state, _ = stat(proc, budget)
    if state in (b'Z', b'X'):
        raise ValueError('dead process')
    return start, namespace(proc, 'pid'), namespace(proc, 'net'), cgroups(proc, budget)


def collect(pid, process_count, root=Path('/proc')):
    if type(pid) is not int or not 1 < pid < 2**31:
        raise InspectionError('identity_changed')
    budget = Budget()
    sampled = int(time.time())
    rows, owners = [], {}
    scanned = observed = 0
    exclusive = True
    try:
        with Proc(root, 1) as host, Proc(root, pid) as anchor:
            host_pid, host_net = namespace(host, 'pid'), namespace(host, 'net')
            anchor_id = identity(anchor, budget)
            _, pid_ns, net_ns, groups = anchor_id
            if pid_ns == host_pid or not groups or local_pid(anchor, pid, budget) != 1:
                raise InspectionError('identity_changed')
            if net_ns == host_net:
                exclusive = False
                budget.limitations.add('namespace_partial')
            try:
                for i, candidate in enumerate(pids(root)):
                    budget.check()
                    if i >= MAX_HOST_PIDS:
                        budget.limit('process_limit')
                    cp = None
                    try:
                        with Proc(root, candidate) as proc:
                            cp = namespace(proc, 'pid')
                            cn = namespace(proc, 'net')
                            cg = cgroups(proc, budget)
                            if cp != pid_ns:
                                if cn == net_ns:
                                    exclusive = False
                                    budget.limitations.add('namespace_partial')
                                elif member(cg, groups):
                                    budget.limitations.add('namespace_partial')
                                continue
                            if not member(cg, groups):
                                exclusive = False
                                budget.limitations.add('namespace_partial')
                                continue
                            observed += 1
                            if scanned >= MAX_PROCESSES:
                                # Still check namespace isolation for remaining entries,
                                # but never read their comm, exe, argv or socket FDs.
                                budget.truncated = True
                                budget.limitations.add('process_limit')
                                continue
                            scanned += 1
                            start, ppid, raw_comm, state, _ = stat(proc, budget)
                            nspid = local_pid(proc, candidate, budget)
                            comm, exe, flags = metadata(proc, raw_comm, budget)
                            ids = socket_ids(proc, budget) if cn == net_ns and exclusive else None
                            if cn != net_ns:
                                budget.limitations.add('namespace_partial')
                            # Re-check pinned identity before using any local data.
                            end_stat = stat(proc, budget)
                            if (end_stat[0] != start or end_stat[2] != raw_comm or namespace(proc, 'pid') != cp or
                                    namespace(proc, 'net') != cn or cgroups(proc, budget) != cg or
                                    local_pid(proc, candidate, budget) != nspid):
                                budget.limitations.add('identity_changed')
                                continue
                            rows.append((candidate, dict(pid=nspid, ppid=ppid, comm=comm, exe=exe, flags=flags,
                                                         **{RESOURCE_FIELD: process_resources(end_stat)})))
                            owners[candidate] = ids
                    except (FileNotFoundError, ProcessLookupError):
                        # A process exited during enumeration; never follow a recycled PID.
                        if cp == pid_ns:
                            budget.limitations.add('identity_changed')
                        continue
                    except (OSError, ValueError, IndexError):
                        exclusive = False
                        budget.limitations.add('proc_unreadable')
            except Limit:
                exclusive = False
            sockets = tables(anchor, budget) if exclusive else None
            listeners = None
            if sockets is not None:
                # Even the direction estimate uses only listeners owned by
                # confirmed processes; do not infer from unattributed sockets.
                owned = set().union(*(ids for ids in owners.values() if ids is not None))
                listeners = {local for inode, (proto, local, _, _, listening, _) in sockets.items()
                             if proto == 'tcp' and listening and inode in owned}
            # Identity lost is a hard failure, not evidence from an uncertain target.
            # Use a fresh small check even when the sampling deadline was reached.
            if identity(anchor, Budget()) != anchor_id:
                raise InspectionError('identity_changed')
    except (OSError, ValueError, IndexError, Limit):
        raise InspectionError('proc_unreadable') from None
    attributed = set()
    host_to_local = {host_id: row['pid'] for host_id, row in rows}
    # Duplicate namespace PIDs indicate races; never merge different identities.
    if len(set(host_to_local.values())) != len(host_to_local):
        raise InspectionError('identity_changed')
    result_rows, result_size = [], 0
    for host_id, row in sorted(rows, key=lambda pair: pair[1]['pid']):
        row['ppid'] = host_to_local.get(row['ppid'], 0)
        ids = owners[host_id]
        network(row, ids, sockets, listeners, budget)
        result_size += len(json.dumps(row)) + 2
        if result_size > MAX_RESULT_BYTES:
            budget.truncated = True
            budget.limitations.add('process_limit')
            break
        result_rows.append(row)
        if ids is not None:
            attributed.update(ids)
    # Incus' process total may include threads or nested namespaces. Expose
    # reported/observed total, examined candidates, and emitted rows separately.
    count = max(process_count, observed) if type(process_count) is int else observed
    unattributed = len(sockets.keys() - attributed) if sockets is not None else 0
    if count > scanned or len(result_rows) < scanned or unattributed:
        budget.limitations.add('namespace_partial')
    partial = (sockets is None or unattributed > 0 or any(ids is None for ids in owners.values()) or
               bool(budget.limitations & {'namespace_partial', 'identity_changed', 'proc_unreadable', 'fd_limit',
                                          'fd_unreadable', 'time_limit', 'socket_limit', 'process_limit'}))
    return dict(version=1, sampled=sampled, duration_ms=int((time.monotonic()-budget.start)*1000),
                process_count=count,
                scanned=scanned, truncated=budget.truncated, limitations=sorted(budget.limitations),
                processes=result_rows, unattributed=unattributed,
                network_coverage='partial' if partial else 'complete')
