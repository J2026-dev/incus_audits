"""Incus sampler with independently opted-in control and read-only inspection."""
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
from urllib.parse import urlencode, urlsplit

from agent_inspection import InspectionError, collect as collect_inspection

VERSION = '0.6.0'
RETRY_SECONDS = 30
SOCKET = os.getenv('IA_INCUS_SOCKET', '/var/lib/incus/unix.socket')


class IncusHTTPError(OSError):
    def __init__(self, status):
        self.status = status
        super().__init__(f'Incus HTTP {status}')


def incus_request(method, path, sock, data=None, etag=None, timeout=15):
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
        return json.load(response), response.getheader('ETag')
    finally:
        conn.close()


def incus_get(path, sock):
    return incus_request('GET', path, sock)[0]['metadata']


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


# No controller-supplied paths, config keys, timeouts, or Incus operation URLs.
PROTECTION = 'security.protection.start'
MARKER = 'user.incus-audits.ban'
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
        if not eligible(item, self.member):
            raise ControlError('ineligible')
        # An absent or wildcard If-Match would turn this into an unguarded write.
        if not isinstance(etag, str) or not re.fullmatch(r'[A-Za-z0-9_-]{1,128}|"[A-Za-z0-9_-]{1,128}"', etag):
            raise ControlError('missing_etag')
        return item, etag

    def write(self, method, suffix, data, etag):
        self.check_expiry()
        body, _ = incus_request(method, self.path(suffix), self.sock, data, etag)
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


def control_result(sock, command, allow_control, rows):
    """Return an acknowledgement for a valid task ID, even when control is denied."""
    if not isinstance(command, dict) or not valid_id(command.get('id')):
        return None
    result = {'id': command['id'], 'ok': False}
    try:
        if allow_control is not True:
            raise ControlError('control_disabled')
        if (command.get('action') not in ('ban', 'unban') or not valid_name(command.get('project')) or
                not valid_name(command.get('name')) or not valid_uuid(command.get('uuid')) or
                type(command.get('expires')) is not int):
            raise ControlError('invalid_command')
        if time.time() >= command['expires']:
            raise ControlError('expired')
        matches = [row for row in rows if isinstance(row, dict) and row.get('uuid') == command['uuid']]
        if len(matches) != 1 or (matches[0].get('project'), matches[0].get('name')) != (command['project'], command['name']):
            raise ControlError('not_reported')
        control = InstanceControl(sock, command)
        if command['action'] == 'ban':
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


class Sampler:
    def __init__(self, sock=SOCKET, connections=True, proc_root=Path('/proc')):
        self.proc_root = proc_root
        self.sock, self.connections = sock, connections
        self.previous = {}
        self.record_peers = False
        self.allow_control = self.control_available = False
        self.allow_inspection = self.inspection_available = False

    def collect(self):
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
            row.update(ban_fields(item, member, self.allow_control and self.control_available))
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


def set_local_authorization(path, key, enabled):
    """Host-only maintenance of an existing paired config, via atomic rename."""
    config = json.loads(path.read_text(encoding='utf-8'))
    if not isinstance(config, dict) or not all(isinstance(config.get(k), str) and config[k] for k in ('url', 'token')):
        raise ValueError('Expected an existing paired agent configuration')
    if key not in ('allow_control', 'allow_inspection'):
        raise ValueError('Unknown authorization')
    config[key] = enabled is True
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
    parser.add_argument('--record-peers', action='store_true')
    parser.add_argument('--socket', default=SOCKET)
    parser.add_argument('--detect-socket', nargs='+')
    parser.add_argument('--no-connections', action='store_true')
    parser.add_argument('--proc-root', type=Path, default=Path('/proc'))
    parser.add_argument('--probe', action='store_true')
    parser.add_argument('--once', action='store_true')
    args = parser.parse_args()
    if args.enable_control or args.disable_control or args.enable_inspection or args.disable_inspection:
        if args.pair or args.rebind or args.detect_socket or args.probe or args.once:
            parser.error('Authorization changes cannot be combined with other modes')
        if args.enable_inspection or args.disable_inspection:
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
            json.dump(dict(url=args.pair, token=result['token'], record_peers=args.record_peers, allow_control=False, allow_inspection=False), f)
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
    sampler.allow_control = config.get('allow_control') is True
    sampler.allow_inspection = config.get('allow_inspection') is True
    while True:
        try:
            rows = sampler.collect()
            result = post(config['url'], '/api/v1/report', config['token'], dict(
                instances=rows, sampled=int(time.time()), version=VERSION, arch=platform.machine(),
                host=dict(host.collect(), mode=os.getenv('IA_AGENT_MODE', 'native'), record_peers=sampler.record_peers)))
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
                ('/api/v1/control/result', lambda: control_result(
                    sampler.sock, result.get('command'), sampler.allow_control, rows)),
            ):
                try:
                    acknowledgement = handler()
                    if acknowledgement is not None:
                        post(config['url'], path, config['token'], acknowledgement)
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
            logging.warning('Sample/report failed (%s); retrying in %ds', type(e).__name__, wait)
        time.sleep(wait)


if __name__ == '__main__':
    main()
