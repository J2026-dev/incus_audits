"""Short-lived, identity-bound process evidence jobs. Mutations require a write transaction."""
import json
import re
from uuid import uuid4

from . import control, operations, store as s

MAX_RESULT_BYTES = 1024 * 1024
MAX_PROCESSES = 1024
MAX_PORTS = 128
MAX_NAME = 64
# Additive process V1 field; these limits mirror the standalone Agent.
SYN_24_FIELD = 'tcp_syn_ipv4_24_port_clues'
MAX_SYN_24_CLUES = 8
SYN_24_MIN_DESTINATIONS = 16
SYN_24_MIN_SOCKETS = 20
SYN_24_WEB_PORTS = frozenset({80, 443, 8080, 8443})
SYN_24_CLUE_FIELDS = {'port', 'destinations', 'syn_sockets'}
TCP_ACTIVITY = 'tcp_activity'
RESOURCE_FIELD = 'process_resources'
ACTIVITY_FIELDS = ('in_public_peers', 'out_public_peers', 'syn_public_peers',
                   'in_loopback_sockets', 'out_loopback_sockets', 'syn_retransmit_sockets',
                   'smtp25_out_public_sockets', 'smtp25_out_public_peers',
                   'smtp25_syn_public_sockets', 'smtp25_syn_public_peers')
RESOURCE_FIELDS = ('age_s', 'cpu_avg_millicores', 'rss_kib')
MAX_ACTIVITY_COUNT = 32768
TTL = 300
MAX_DELIVERIES = 3
RETENTION = 1800
CLOCK_SKEW = 60

FLAGS = frozenset({
    'proxy_tool', 'tunnel_tool', 'scanner_tool', 'proxy_args', 'tunnel_args', 'scanner_args',
    'exe_deleted', 'name_mismatch', 'memfd_exe', 'exe_unreadable', 'miner_tool', 'kernel_name_user_exe',
    'ssh_transport_proxy_args',
})
LIMITATIONS = frozenset({
    'proc_unreadable', 'process_limit', 'fd_limit', 'time_limit', 'socket_limit',
    'net_unreadable', 'identity_changed', 'namespace_partial', 'fd_unreadable',
    'exe_unreadable', 'cmdline_unreadable',
})
ERROR_CODES = LIMITATIONS | frozenset({
    'agent_error', 'unsupported', 'not_capable', 'not_eligible', 'not_found', 'uuid_mismatch',
    'identity_mismatch', 'expired', 'state_changed', 'not_local', 'busy', 'failed',
    'incus_error', 'incus_unavailable', 'execution_failed', 'operation_timeout', 'not_reported',
    'not_running', 'inspection_failed', 'inspection_disabled', 'invalid_inspection', 'invalid_task',
    'result_too_large', 'collection_failed', 'retry_limit',
})
PROCESS_GAPS = frozenset({'proc_unreadable', 'process_limit', 'fd_limit', 'time_limit', 'socket_limit',
                          'identity_changed', 'namespace_partial'})
NETWORK_GAPS = PROCESS_GAPS | {'net_unreadable', 'fd_unreadable'}
SCOPES = frozenset({'loopback', 'wildcard', 'private', 'public', 'link', 'other'})
COUNTS = ('tcp_in', 'tcp_out', 'tcp_syn', 'udp', 'peers', 'public_peers', 'remote_ports')
# Optional V1 extensions. Older agents/saved rows omit these counts; omission
# means unknown even if the legacy network coverage was complete. A measured
# directional count is bounded by both its TCP subset and the mixed aggregate.
DIRECTIONAL_COUNTS = {
    'tcp_syn_peers': ('tcp_syn', 'peers'),
    'tcp_syn_remote_ports': ('tcp_syn', 'remote_ports'),
    'tcp_out_peers': ('tcp_out', 'peers'),
    'tcp_out_remote_ports': ('tcp_out', 'remote_ports'),
}
PROCESS_FIELDS = {'pid', 'ppid', 'comm', 'exe', 'flags', 'remote_ports_sample', 'listen', *COUNTS}
EVIDENCE_FIELDS = {'version', 'sampled', 'duration_ms', 'process_count', 'scanned', 'truncated',
                   'limitations', 'processes', 'unattributed', 'network_coverage'}
# Accept only sanitized labels, never paths, commands or addresses. A narrow
# numeric Linux worker name is permitted for comm only, never for exe.
NAME = re.compile(r'[A-Za-z0-9_+.@-]{1,64}', re.ASCII)
KWORKER_COMM = re.compile(r'kworker/u?[0-9]{1,5}:[0-9]{1,5}H?', re.ASCII)
IPV4_CANDIDATE = re.compile(r'[0-9]{1,3}(?:\.[0-9]{1,3}){3}')


def clean(raw, row):
    if 'inspect_capable' in raw:
        s.require(type(raw['inspect_capable']) is bool)
    row['inspect_capable'] = bool(row.get('uuid') and raw.get('inspect_capable') is True)


def fields(value, expected):
    s.require(isinstance(value, dict) and value.keys() == expected)


def items(value, maximum):
    s.require(isinstance(value, list) and len(value) <= maximum)
    return value


def choice(value, allowed):
    s.require(isinstance(value, str) and value in allowed)
    return value


def codes(value, allowed):
    for code in items(value, len(allowed)):
        choice(code, allowed)
    s.require(len(set(value)) == len(value))


def name(value, *, kernel_comm=False):
    s.require(isinstance(value, str) and len(value) <= MAX_NAME)
    safe_worker = kernel_comm and len(value) <= 15 and KWORKER_COMM.fullmatch(value)
    s.require(value == '[redacted]' or safe_worker or (NAME.fullmatch(value) and value not in ('.', '..')
                                                       and not IPV4_CANDIDATE.search(value)), '进程名称未脱敏')


def validate_syn_24_clues(process, complete):
    # Omitted means a legacy agent/snapshot; null means unreadable. A measured
    # list (possibly empty) contains at most one qualifying anonymous /24 per
    # port. No prefix, host octet, IP, endpoint, or arbitrary extra key is valid.
    if SYN_24_FIELD not in process:
        return
    clues = process[SYN_24_FIELD]
    if clues is None:
        s.require(not complete, '完整网络覆盖不能包含未知网络计数')
        return
    clues = items(clues, MAX_SYN_24_CLUES)
    syn, peers, ports = (process.get(key) for key in ('tcp_syn', 'tcp_syn_peers', 'tcp_syn_remote_ports'))
    s.require(None not in (syn, peers, ports))
    seen_ports = set()
    total_syn = 0
    for clue in clues:
        fields(clue, SYN_24_CLUE_FIELDS)
        port = s.number(clue['port'], 1, 65535)
        s.require(port not in SYN_24_WEB_PORTS and port not in seen_ports)
        seen_ports.add(port)
        destinations = s.number(clue['destinations'], SYN_24_MIN_DESTINATIONS, 256)
        syn_sockets = s.number(clue['syn_sockets'], SYN_24_MIN_SOCKETS, syn)
        s.require(destinations <= syn_sockets and destinations <= peers)
        total_syn += syn_sockets
    # Ports differ, so their SYN socket subsets cannot overlap. Host sets may
    # overlap across ports and must not be summed as unique destinations.
    s.require(total_syn <= syn and len(seen_ports) <= ports)


def validate_tcp_activity(process, complete):
    if TCP_ACTIVITY not in process:
        return  # Legacy V1: unknown, even when coverage was complete.
    activity = process[TCP_ACTIVITY]
    if activity is None:
        s.require(not complete)
        return
    fields(activity, set(ACTIVITY_FIELDS))
    for value in activity.values():
        s.number(value, 0, MAX_ACTIVITY_COUNT)

    def bounded(value, *keys):
        s.require(all(process.get(key) is not None and value <= process[key] for key in keys))

    for kind in ('in', 'out', 'syn'):
        peers = activity[f'{kind}_public_peers']
        bounded(peers, f'tcp_{kind}', 'public_peers', 'peers')
        if kind in ('out', 'syn'):
            bounded(peers, f'tcp_{kind}_peers')
            smtp_peers = activity[f'smtp25_{kind}_public_peers']
            smtp_sockets = activity[f'smtp25_{kind}_public_sockets']
            # SMTP sockets and other public peers require distinct sockets.
            minimum = smtp_sockets + peers - smtp_peers
            if kind == 'out':
                minimum += activity['out_loopback_sockets']
            bounded(minimum, f'tcp_{kind}')
            s.require(smtp_peers <= min(peers, smtp_sockets) and bool(smtp_peers) == bool(smtp_sockets))
            if smtp_sockets:
                ports = process.get(f'tcp_{kind}_remote_ports')
                s.require(ports is not None and ports >= 1)
        if kind in ('in', 'out'):
            # Public peers require at least one socket per peer and cannot be
            # the same sockets as loopback connections.
            bounded(peers + activity[f'{kind}_loopback_sockets'], f'tcp_{kind}')
    bounded(activity['syn_retransmit_sockets'], 'tcp_syn')


def validate_process_resources(process):
    resources = process.get(RESOURCE_FIELD)
    if resources is None:
        return  # Resource availability is independent of network coverage.
    fields(resources, set(RESOURCE_FIELDS))
    for value in resources.values():
        s.number(value)


def encode_evidence(evidence):
    """Validate recursively before persisting. Nothing is silently copied from unknown fields."""
    fields(evidence, EVIDENCE_FIELDS)
    s.number(evidence['version'], 1, 1)
    for key in ('sampled', 'duration_ms', 'process_count', 'unattributed'):
        s.number(evidence[key])
    s.number(evidence['scanned'], 0, MAX_PROCESSES)
    s.require(type(evidence['truncated']) is bool)
    choice(evidence['network_coverage'], ('complete', 'partial'))
    codes(evidence['limitations'], LIMITATIONS)
    limitations = set(evidence['limitations'])
    complete = evidence['network_coverage'] == 'complete'
    if complete:
        s.require(not (limitations & NETWORK_GAPS) and evidence['unattributed'] == 0, '网络覆盖状态与采集限制不一致')
    if evidence['truncated']:
        s.require(limitations and not complete, '截断取证结果必须注明采集限制')
    seen = set()
    for process in items(evidence['processes'], MAX_PROCESSES):
        s.require(isinstance(process, dict) and
                  PROCESS_FIELDS <= process.keys() <= (PROCESS_FIELDS | DIRECTIONAL_COUNTS.keys() | {SYN_24_FIELD, TCP_ACTIVITY, RESOURCE_FIELD}))
        pid = s.number(process['pid'], 1, 2**31 - 1)
        s.require(pid not in seen)
        seen.add(pid)
        s.number(process['ppid'], 0, 2**31 - 1)
        name(process['comm'], kernel_comm=True)
        if process['exe'] is not None:
            name(process['exe'])
        codes(process['flags'], FLAGS)
        for key in COUNTS:
            if process[key] is not None:
                s.number(process[key])
            else:
                s.require(not complete, '完整网络覆盖不能包含未知网络计数')
        for key, bounds in DIRECTIONAL_COUNTS.items():
            if key not in process:
                continue  # Preserve legacy V1 evidence without inventing zeroes.
            value = process[key]
            if value is None:
                s.require(not complete, '完整网络覆盖不能包含未知网络计数')
            else:
                s.number(value)
                s.require(all(process[bound] is not None and value <= process[bound] for bound in bounds))
        validate_syn_24_clues(process, complete)
        validate_tcp_activity(process, complete)
        validate_process_resources(process)
        if process['public_peers'] is not None and process['peers'] is not None:
            s.require(process['public_peers'] <= process['peers'])
        ports = items(process['remote_ports_sample'], MAX_PORTS)
        for port in ports:
            s.number(port, 1, 65535)
        s.require(len(set(ports)) == len(ports))
        s.require(not ports or (process['remote_ports'] is not None and len(ports) <= process['remote_ports']))
        for entry in items(process['listen'], MAX_PORTS):
            fields(entry, {'proto', 'port', 'scope'})
            choice(entry['proto'], ('tcp', 'udp'))
            s.number(entry['port'], 1, 65535)
            choice(entry['scope'], SCOPES)
    s.require(len(seen) <= evidence['scanned'] <= evidence['process_count'])
    if len(seen) < evidence['process_count']:
        s.require(not complete and limitations & PROCESS_GAPS, '未完整采集进程，必须注明采集限制')
    encoded = json.dumps(evidence, ensure_ascii=True, sort_keys=True, separators=(',', ':'))
    s.require(len(encoded) <= MAX_RESULT_BYTES, '取证结果超过大小限制')
    return encoded


def check_instance(rows, target, uuid, incarnation=None):
    matches = [r for r in rows if r.get('uuid') == uuid]
    if len(matches) != 1 or control.target_of(matches[0]) != target:
        return None, 'identity_changed'
    instance = matches[0]
    if instance.get('inspect_capable') is not True:
        return None, 'not_capable'
    if instance['status'] != 'Running':
        return None, 'not_running'
    if incarnation is not None and instance.get('incarnation') != incarnation:
        return None, 'identity_changed'
    return instance, None


def require_instance(node, target, uuid, ts, incarnation=None):
    s.require(node and s.online(node, ts), '节点不存在或已离线')
    instance, error = check_instance(json.loads(node['snapshot']), target, uuid, incarnation)
    s.require(not error, '实例已变更、未运行或不支持进程取证，请刷新页面')
    return instance


def summary(row, ts):
    status, error, expires = row['status'], row['error'], row['expires']
    if status == 'pending':
        if ts >= expires:
            status, error = 'expired', 'expired'
        elif row['delivered'] is not None:
            status = 'sent'
    elif status == 'cancelled':
        status = 'failed'
    elif status == 'succeeded':
        expires = row['finished'] + RETENTION
    return dict(id=row['id'], status=status, error=error, expires=expires)


def maintain(db, ts):
    db.execute("UPDATE inspection_jobs SET status='expired',error='expired',finished=expires "
               "WHERE status='pending' AND expires<=?", (ts,))
    cutoff = ts - RETENTION
    operations.preserve_inspection_cleanup(db, ts, cutoff)
    db.execute('DELETE FROM inspection_jobs WHERE finished<=?', (cutoff,))


def clear_node(db, node):
    db.execute('DELETE FROM inspection_jobs WHERE node=?', (node,))


def enqueue(db, data):
    fields(data, {'id', 'target', 'uuid'})
    node_id, target = s.number(data['id'], 1), s.text(data['target'], 257)
    uuid = control.identity(data['uuid'])
    s.require(uuid, '实例标识无效，请刷新页面')
    ts = s.now()
    node = db.execute('SELECT * FROM nodes WHERE id=?', (node_id,)).fetchone()
    instance = require_instance(node, target, uuid, ts)
    incarnation = instance.get('incarnation')
    maintain(db, ts)
    task = db.execute("SELECT * FROM inspection_jobs WHERE node=? AND status='pending'", (node_id,)).fetchone()
    if task:
        s.require(task['target'] == target and task['uuid'] == uuid and
                  (task['incarnation'] is None or task['incarnation'] == incarnation), '节点已有待执行取证任务')
        bind_undelivered(db, task, instance)
        return summary(task, ts)  # Duplicate admin request: do not schedule another collection.
    ident = str(uuid4())
    expires = ts + max(TTL, node['interval'] * (MAX_DELIVERIES - 1) + 30)
    db.execute("INSERT INTO inspection_jobs(id,node,target,uuid,incarnation,status,created,expires) "
               "VALUES(?,?,?,?,?,'pending',?,?)", (ident, node_id, target, uuid, incarnation, ts, expires))
    s.log(db, f"进程取证请求 · {node['name']} · {target}")
    return dict(id=ident, status='pending', error=None, expires=expires)


def bind_undelivered(db, task, instance):
    # An upgraded Agent may first report its run ID while a job is waiting.
    # Never retroactively label a previously dispatched legacy capture.
    incarnation = instance.get('incarnation')
    if task['incarnation'] is None and task['delivered'] is None and incarnation is not None:
        db.execute('UPDATE inspection_jobs SET incarnation=? WHERE id=?', (incarnation, task['id']))


def dispatch(db, node, rows, *, deliver=True):
    """Revalidate on every heartbeat, including ones carrying a higher-priority command."""
    ts = s.now()
    maintain(db, ts)
    task = selected = None
    for row in db.execute("SELECT id,target,uuid,incarnation,status,expires,attempts,delivered FROM inspection_jobs "
                          "WHERE node=? AND status IN ('pending','succeeded')", (node,)).fetchall():
        instance, error = check_instance(rows, row['target'], row['uuid'], row['incarnation'])
        if error:
            # Never re-enable evidence after the observed identity/capability/state was lost.
            # Keep the original finish time for retention of already completed jobs.
            db.execute("UPDATE inspection_jobs SET status='cancelled',error=?,finished=coalesce(finished,?),evidence=NULL "
                       "WHERE id=?", (error, ts, row['id']))
        elif row['status'] == 'pending':
            bind_undelivered(db, row, instance)
            task, selected = row, instance
    if not deliver or not task or task['attempts'] >= MAX_DELIVERIES:
        return None
    db.execute('UPDATE inspection_jobs SET delivered=coalesce(delivered,?),attempts=attempts+1 WHERE id=?',
               (ts, task['id']))
    return dict(id=task['id'], project=selected['project'], name=selected['name'],
                uuid=task['uuid'], expires=task['expires'])


def result(db, token, data):
    node = db.execute('SELECT * FROM nodes WHERE hash=?', (s.digest(token),)).fetchone()
    if not node:
        raise s.Denied
    s.require(isinstance(data, dict) and type(data.get('ok')) is bool)
    fields(data, {'id', 'ok', 'evidence' if data['ok'] else 'error'})
    ident = control.identity(data['id'])
    s.require(ident)
    task = db.execute('SELECT * FROM inspection_jobs WHERE id=? AND node=?', (ident, node['id'])).fetchone()
    if not task:
        raise s.Denied
    ts = s.now()
    s.require(task['delivered'] is not None, '取证任务尚未下发')
    # A bound result (including an exact retry) cannot acknowledge a different
    # or now-unknown run. Older delivered jobs keep the UUID-only retry contract.
    if task['incarnation'] is not None:
        require_instance(node, task['target'], task['uuid'], ts, task['incarnation'])
    # Only fixed, non-sensitive errors are accepted.
    status, error, encoded = ('succeeded', None, encode_evidence(data['evidence'])) if data['ok'] else (
        'failed', choice(data['error'], ERROR_CODES), None)
    if task['status'] in ('succeeded', 'failed') and task['finished'] is not None:
        s.require(ts < task['finished'] + RETENTION and
                  (task['status'], task['error'], task['evidence']) == (status, error, encoded), '取证结果已记录或失效')
        return {'ok': True}
    s.require(task['status'] == 'pending' and ts < task['expires'], '取证任务已过期或失效')
    if task['incarnation'] is None:
        require_instance(node, task['target'], task['uuid'], ts)
    if data['ok']:
        sampled, duration = data['evidence']['sampled'], data['evidence']['duration_ms']
        # The report/result use separate clocks. Bound both the capture start and
        # completion to this job, permitting modest clock skew and second rounding.
        latest = min(ts, task['expires']) + CLOCK_SKEW
        s.require(task['delivered'] - CLOCK_SKEW <= sampled <= latest and
                  sampled * 1000 + duration <= (latest + 1) * 1000, '取证采样时间不在任务有效期内')
    db.execute('UPDATE inspection_jobs SET status=?,error=?,evidence=?,finished=? WHERE id=?',
               (status, error, encoded, ts, ident))
    s.log(db, f"进程取证{'成功' if data['ok'] else '失败'} · {node['name']} · {task['target']}")
    return {'ok': True}


def lookup(db, ident, ts, *, evidence=False):
    ident = control.identity(ident)
    s.require(ident)
    columns = 'id,node,target,uuid,incarnation,status,error,expires,delivered,finished' + (',evidence' if evidence else '')
    row = db.execute(f'SELECT {columns} FROM inspection_jobs WHERE id=?', (ident,)).fetchone()
    s.require(row and ts < (row['finished'] if row['finished'] is not None else row['expires']) + RETENTION,
              '取证任务不存在或已过期')
    return row


def status(db, data):
    fields(data, {'id'})
    ts = s.now()
    return summary(lookup(db, data['id'], ts), ts)


def require_for_analysis(db, node_id, target, job_id):
    """Revalidate completed evidence against the current node snapshot without consuming it."""
    node_id, target = s.number(node_id, 1), s.text(target, 257)
    ts = s.now()
    task = lookup(db, job_id, ts, evidence=True)
    s.require(task['node'] == node_id and task['target'] == target and task['status'] == 'succeeded'
              and task['evidence'] is not None, '取证任务未完成、已失效或与实例不匹配')
    node = db.execute('SELECT * FROM nodes WHERE id=?', (node_id,)).fetchone()
    require_instance(node, target, task['uuid'], ts, task['incarnation'])
    return task['evidence']


def for_analysis(db, node_id, target, job_id):
    """Load completed evidence; caller supplies an authenticated admin context."""
    return json.loads(require_for_analysis(db, node_id, target, job_id))


def report_evidence(db, data):
    fields(data, {'id'})
    row = db.execute('SELECT evidence FROM reports WHERE id=?', (s.number(data['id'], 1),)).fetchone()
    s.require(row, '审计报告不存在')
    return {'evidence': json.loads(row['evidence']) if row['evidence'] is not None else None}
