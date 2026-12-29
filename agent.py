"""Read-only Incus sampler. This file is the entire agent distribution."""
import argparse
from collections import Counter
import ipaddress
import sys
import getpass
import http.client
import json
import logging
import os
from pathlib import Path
import platform
import re
import socket
import time
import tempfile
from urllib.parse import urlsplit

VERSION = '0.4.0'
RETRY_SECONDS = 30
SOCKET = os.getenv('IA_INCUS_SOCKET', '/var/lib/incus/unix.socket')


def incus_get(path, sock):
    conn = http.client.HTTPConnection('localhost', timeout=15)
    try:
        conn.sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        conn.sock.settimeout(15)
        conn.sock.connect(sock)
        conn.request('GET', path)
        response = conn.getresponse()
        if response.status != 200:
            raise OSError(f'Incus HTTP {response.status}')
        return json.load(response)['metadata']
    finally:
        conn.close()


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
                next(f, None)
                for i, row in enumerate(f):
                    if i >= 50000:
                        return None  # Do not turn a truncated sample into a low reading.
                    if proto == 'udp' or row.split(None, 4)[3] == b'01':
                        total += 1
        except FileNotFoundError:
            if not suffix or not folder.exists():
                return None
        except (OSError, IndexError):
            return None
    return total


def tcp_profile(pid, root=Path('/proc'), record_peers=False):
    """Read namespace-local TCP tables once. Listener matching is directional estimation."""
    if type(pid) is not int or pid <= 0:
        return {}
    folder = root / str(pid) / 'net'
    listeners, established = set(), []
    counts = dict(tcp=0, syn=0, time_wait=0, tcp_total=0)
    for suffix in ('', '6'):
        try:
            with (folder / ('tcp' + suffix)).open('rb') as f:
                next(f, None)
                for i, line in enumerate(f):
                    if i >= 50000:
                        return {}
                    local, remote, state = line.split(None, 4)[1:4]
                    port = int(local.split(b':')[1], 16)
                    if state == b'0A':
                        listeners.add(port)
                        continue
                    counts['tcp_total'] += 1
                    if state == b'01':
                        established.append((port, remote.split(b':')[0]))
                    elif state in (b'02', b'03', b'0C'):
                        counts['syn'] += 1
                    elif state == b'06':
                        counts['time_wait'] += 1
        except FileNotFoundError:
            if not suffix or not folder.exists():
                return {}
        except (OSError, ValueError, IndexError):
            return {}
    counts['tcp'] = len(established)
    counts['listen'] = sorted(listeners)[:128]
    counts['listen_count'] = len(listeners)
    peers = {'src': Counter(), 'dst': Counter()}
    for port, addr in established:
        peers['src' if port in listeners else 'dst'][addr] += 1
    for key, addresses in peers.items():
        counts[key + '_count'] = len(addresses)
        if record_peers:
            counts[key] = {}
            for raw, n in addresses.most_common(16):
                # /proc encodes each 32-bit word in host byte order.
                packed = b''.join(int(raw[i:i+8], 16).to_bytes(4, sys.byteorder) for i in range(0, len(raw), 8))
                address = ipaddress.ip_address(packed)
                ip = str(getattr(address, 'ipv4_mapped', None) or address)
                counts[key][ip] = counts[key].get(ip, 0) + n
    return counts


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
                continue  # Unavailable host metrics must not interrupt container reporting.
        out['tcp'] = socket_count(1, 'tcp', self.root)
        return out

    def processor(self, out):
        lines = (self.root / 'stat').read_text().splitlines()
        ticks = [int(x) for x in lines[0].split()[1:9]]  # guest time already included in user/nice
        total, idle = sum(ticks), ticks[3] + ticks[4]
        out['cores'] = sum(bool(re.match(r'^cpu\d+ ', row)) for row in lines)
        if self.cpu:
            elapsed, rest = total - self.cpu[0], idle - self.cpu[1]
            if elapsed > 0 and 0 <= rest <= elapsed:
                out['cpu'] = round(100 * (elapsed - rest) / elapsed, 2)
        self.cpu = total, idle

    def memory(self, out):
        mem = {key.rstrip(':'): int(value) * 1024 for key, value, *_ in
               (line.split() for line in (self.root / 'meminfo').read_text().splitlines())}
        out.update(memory_total=mem['MemTotal'], memory=max(0, mem['MemTotal'] - mem['MemAvailable']))
        out.update(swap_total=mem['SwapTotal'], swap=max(0, mem['SwapTotal'] - mem['SwapFree']))

    def filesystem(self, out):
        fs = os.statvfs(self.disk)
        out.update(disk_total=fs.f_blocks * fs.f_frsize, disk=(fs.f_blocks - fs.f_bfree) * fs.f_frsize)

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
            if elapsed > 0 and rx >= self.net[2] and tx >= self.net[3]:
                out.update(rx_rate=round((rx-self.net[2])/elapsed, 2), tx_rate=round((tx-self.net[3])/elapsed, 2))
        self.net = interface, now, rx, tx


class Sampler:
    def __init__(self, sock=SOCKET, connections=True, proc_root=Path('/proc')):
        self.proc_root = proc_root
        self.sock, self.connections = sock, connections
        self.previous = {}
        self.record_peers = False

    def collect(self):
        env = incus_get('/1.0', self.sock)['environment']
        member = env['server_name'] if env.get('server_clustered') else None
        entries = incus_get('/1.0/instances?all-projects=true&recursion=2', self.sock)
        return self.measure(entries, member, time.monotonic())

    def measure(self, entries, member, now):
        rows, baseline = [], {}
        for item in entries:
            if item['type'] != 'container' or (member and item.get('location') != member):
                continue
            state = item.get('state') or {}
            name, project = item['name'], item.get('project') or 'default'
            status = state.get('status') or item.get('status') or 'Unknown'
            row = dict(name=name, project=project, status=status, ips=[])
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
            if self.connections:
                row.update(tcp_profile(pid, self.proc_root, self.record_peers))
                row['udp'] = socket_count(pid, 'udp', self.proc_root)
            interfaces = {k: v for k, v in (state.get('network') or {}).items()
                          if k != 'lo' and v.get('type') != 'loopback'}
            row['ips'] = [a['address'] for v in interfaces.values() for a in v.get('addresses') or []
                          if a.get('scope') not in ('local', 'link')][:32]
            cpu = available((state.get('cpu') or {}).get('usage'))
            key = (project, name, pid, state.get('started_at'))
            at, last_cpu, last_net = self.previous.get(key, (now, None, {}))
            elapsed = now - at
            used = delta(cpu, last_cpu)
            if used is not None and elapsed > 0:
                row['cpu'] = round(used / elapsed / 1e7, 2)
            net = {}
            for direction, counter in [('rx', 'bytes_received'), ('tx', 'bytes_sent')]:
                values = {k: available((v.get('counters') or {}).get(counter)) for k, v in interfaces.items()}
                net[direction] = values
                if not values or None in values.values():
                    continue
                row[direction] = sum(values.values())
                old = last_net.get(direction, {})
                changes = [delta(n, old.get(k)) for k, n in values.items()]
                if elapsed > 0 and values.keys() == old.keys() and None not in changes:
                    row[direction + '_bytes'] = sum(changes)
                    row[direction + '_rate'] = round(sum(changes) / elapsed, 2)
            baseline[key] = (now, cpu, net)
        self.previous = baseline
        return rows


def post(url, path, token, data):
    dest = urlsplit(url)
    local = dest.hostname in ('127.0.0.1', 'localhost', '::1')
    if not dest.hostname or dest.username or dest.query or dest.fragment or dest.path.strip('/'):
        raise ValueError('Use an origin URL without path or credentials')
    if dest.scheme != 'https' and not (local and dest.scheme == 'http'):
        raise ValueError('HTTPS is required outside loopback')
    cls = http.client.HTTPSConnection if dest.scheme == 'https' else http.client.HTTPConnection
    conn = cls(dest.hostname, dest.port, timeout=20)
    try:
        conn.request('POST', path, json.dumps(data).encode(),
                     {'Authorization': 'Bearer ' + token, 'Content-Type': 'application/json'})
        res = conn.getresponse()
        if res.status != 200:
            raise OSError(f'Controller HTTP {res.status}')
        return json.load(res)
    finally:
        conn.close()


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--config', type=Path, default=Path('/etc/incus-audits/agent.json'))
    parser.add_argument('--pair', metavar='URL')
    parser.add_argument('--rebind', action='store_true')
    parser.add_argument('--record-peers', action='store_true')
    parser.add_argument('--socket', default=SOCKET)
    parser.add_argument('--detect-socket', nargs='+')
    parser.add_argument('--no-connections', action='store_true')
    parser.add_argument('--proc-root', type=Path, default=Path('/proc'))
    parser.add_argument('--probe', action='store_true')
    parser.add_argument('--once', action='store_true')
    args = parser.parse_args()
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
            json.dump(dict(url=args.pair, token=result['token'], record_peers=args.record_peers), f)
        return
    sampler = Sampler(args.socket, not args.no_connections, args.proc_root)
    host = HostSampler(args.proc_root, os.getenv('IA_DISK_ANCHOR', '/'))
    if args.probe:
        import hashlib
        rows = sampler.collect()
        keys = sorted((r['project'], r['name'], r['status']) for r in rows)
        running = [r for r in rows if r['status'] == 'Running']
        readable = sum(r.get('tcp') is not None and r.get('udp') is not None for r in running)
        print(json.dumps({'host': host.collect(), 'count': len(keys), 'running': len(running), 'readable': readable,
                          'inventory': hashlib.sha256(json.dumps(keys).encode()).hexdigest()}))
        return
    config = json.loads(args.config.read_text())
    sampler.record_peers = config.get('record_peers') is True
    run(sampler, host, config, args.once)


def run(sampler, host, config, once=False):
    while True:
        try:
            rows = sampler.collect()
            result = post(config['url'], '/api/v1/report', config['token'], dict(
                instances=rows, sampled=int(time.time()), version=VERSION, arch=platform.machine(),
                host=dict(host.collect(), mode=os.getenv('IA_AGENT_MODE', 'native'), record_peers=sampler.record_peers)))
            if once:
                print(f'Reported {len(rows)} containers')
                return
            wait = max(5, min(300, result['interval']))
        except (OSError, ValueError, KeyError, TypeError, http.client.HTTPException) as e:
            if once:
                raise
            wait = RETRY_SECONDS
            logging.warning('Sample/report failed (%s); retrying in %ds', type(e).__name__, wait)
        time.sleep(wait)


if __name__ == '__main__':
    main()
