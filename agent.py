"""Read-only Incus sampler. This file is the entire agent distribution."""
import argparse
import getpass
import http.client
import json
import logging
import os
from pathlib import Path
import platform
import random
import re
import socket
import time
from urllib.parse import urlsplit

VERSION = '0.1.0'
SOCKET = '/var/lib/incus/unix.socket'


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


class Sampler:
    def __init__(self, sock=SOCKET, connections=True, proc_root=Path('/proc')):
        self.proc_root = proc_root
        self.sock, self.connections = sock, connections
        self.previous = {}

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
            row.update(memory=available(memory.get('usage')), memory_total=size_bytes(row['info'].get('memory_limit')) or available(memory.get('total')) or None,
                       disk=available(disk.get('usage')), disk_total=size_bytes(row['info'].get('quota')) or available(disk.get('total')) or None)
            if self.connections:
                row.update(tcp=socket_count(pid, 'tcp', self.proc_root), udp=socket_count(pid, 'udp', self.proc_root))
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
    parser.add_argument('--socket', default=SOCKET)
    parser.add_argument('--no-connections', action='store_true')
    parser.add_argument('--proc-root', type=Path, default=Path('/proc'))
    parser.add_argument('--probe', action='store_true')
    parser.add_argument('--once', action='store_true')
    args = parser.parse_args()
    if args.pair:
        os.umask(0o077)
        if args.config.exists():
            parser.error('Already paired; move the previous configuration before re-pairing')
        code = getpass.getpass('配对码: ').strip()
        result = post(args.pair, '/api/v1/enroll', code, {})
        with args.config.open('x') as f:
            json.dump(dict(url=args.pair, token=result['token']), f)
        return
    sampler = Sampler(args.socket, not args.no_connections, args.proc_root)
    if args.probe:
        import hashlib
        rows = sampler.collect()
        keys = sorted((r['project'], r['name'], r['status']) for r in rows)
        running = [r for r in rows if r['status'] == 'Running']
        readable = sum(r.get('tcp') is not None and r.get('udp') is not None for r in running)
        print(json.dumps({'count': len(keys), 'running': len(running), 'readable': readable,
                          'inventory': hashlib.sha256(json.dumps(keys).encode()).hexdigest()}))
        return
    config = json.loads(args.config.read_text())
    backoff = 5
    while True:
        try:
            rows = sampler.collect()
            result = post(config['url'], '/api/v1/report', config['token'], dict(
                instances=rows, sampled=int(time.time()), version=VERSION, arch=platform.machine()))
            if args.once:
                print(f'Reported {len(rows)} containers')
                return
            wait = max(5, min(300, result['interval']))
            backoff = 5
        except (OSError, ValueError, KeyError, TypeError, http.client.HTTPException) as e:
            if args.once:
                raise
            logging.warning('Sample/report failed (%s); retrying', type(e).__name__)
            wait = backoff + random.random()
            backoff = min(300, backoff * 2)
        time.sleep(wait)


if __name__ == '__main__':
    main()
