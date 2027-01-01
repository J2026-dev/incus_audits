"""Metric storage, enrollment, rollups and incident lifecycle."""
from .database import connect, initialize
from . import administrators, control, inspection, abuse, host_history, pool_history, maintenance, instance_meta, backup_projection, remote_backup, remote_restore, remote_archive, backup_schedules, operations
import hashlib
import ipaddress
import json
import math
import re
import secrets
import time

SCHEMA = '''
CREATE TABLE IF NOT EXISTS pairing(hash TEXT PRIMARY KEY, name TEXT UNIQUE, expires INTEGER);
CREATE TABLE IF NOT EXISTS nodes(id INTEGER PRIMARY KEY, name TEXT UNIQUE, hash TEXT UNIQUE,
 created INTEGER, seen INTEGER, sampled INTEGER, interval INTEGER DEFAULT 15, version TEXT, arch TEXT,
 snapshot TEXT DEFAULT '[]', host_epoch TEXT, pool_sampled INTEGER, coverage_since INTEGER, management_revision TEXT, display_order INTEGER);
CREATE TABLE IF NOT EXISTS host_snapshot(node INTEGER PRIMARY KEY, sampled INTEGER, metrics TEXT);
CREATE TABLE IF NOT EXISTS samples(ts INTEGER, node INTEGER, target TEXT, metrics TEXT, host_epoch TEXT);
CREATE INDEX IF NOT EXISTS samples_time ON samples(ts);
CREATE INDEX IF NOT EXISTS samples_target ON samples(node,target,ts);
CREATE TABLE IF NOT EXISTS hourly(hour INTEGER,node INTEGER,peak INTEGER,rx INTEGER,tx INTEGER,
 PRIMARY KEY(hour,node));
CREATE TABLE IF NOT EXISTS events(id INTEGER PRIMARY KEY,node INTEGER,host TEXT,target TEXT,
 kind TEXT, severity TEXT, detail TEXT, first INTEGER, last INTEGER, hits INTEGER DEFAULT 1, ack INTEGER, ended INTEGER, end_reason TEXT, uuid TEXT, node_revision TEXT, host_epoch TEXT);
CREATE UNIQUE INDEX IF NOT EXISTS active ON events(node,target,kind) WHERE ended IS NULL;
CREATE TABLE IF NOT EXISTS reports(id INTEGER PRIMARY KEY,ts INTEGER,host TEXT,target TEXT,level TEXT,body TEXT,node INTEGER,evidence TEXT,host_epoch TEXT,audit_ref TEXT);
CREATE TABLE IF NOT EXISTS logs(id INTEGER PRIMARY KEY,ts INTEGER,action TEXT);
CREATE TABLE IF NOT EXISTS kv(key TEXT PRIMARY KEY,value INTEGER);
CREATE TABLE IF NOT EXISTS outbox(id INTEGER PRIMARY KEY,ts INTEGER,body TEXT,kind TEXT);
CREATE TABLE IF NOT EXISTS commands(seq INTEGER PRIMARY KEY,id TEXT UNIQUE NOT NULL,node INTEGER NOT NULL,
 target TEXT NOT NULL,uuid TEXT NOT NULL,action TEXT NOT NULL,status TEXT NOT NULL,error TEXT,
 created INTEGER NOT NULL,expires INTEGER NOT NULL,delivered INTEGER,finished INTEGER);
CREATE INDEX IF NOT EXISTS commands_identity ON commands(node,target,uuid,seq);
CREATE INDEX IF NOT EXISTS commands_automatic ON commands(created DESC,id) WHERE action='auto_ban';
CREATE INDEX IF NOT EXISTS commands_expiry ON commands(expires) WHERE status='pending';
CREATE UNIQUE INDEX IF NOT EXISTS commands_pending_target ON commands(node,target) WHERE status='pending';
CREATE UNIQUE INDEX IF NOT EXISTS commands_pending_uuid ON commands(node,uuid) WHERE status='pending';
CREATE TABLE IF NOT EXISTS inspection_jobs(id TEXT PRIMARY KEY NOT NULL,node INTEGER NOT NULL,
 target TEXT NOT NULL,uuid TEXT NOT NULL,status TEXT NOT NULL,error TEXT,evidence TEXT,
 created INTEGER NOT NULL,expires INTEGER NOT NULL,delivered INTEGER,finished INTEGER,
 attempts INTEGER NOT NULL DEFAULT 0,incarnation TEXT);
CREATE UNIQUE INDEX IF NOT EXISTS inspection_pending_node ON inspection_jobs(node) WHERE status='pending';
CREATE INDEX IF NOT EXISTS inspection_node_status ON inspection_jobs(node,status);
CREATE INDEX IF NOT EXISTS inspection_expiry ON inspection_jobs(expires) WHERE status='pending';
CREATE INDEX IF NOT EXISTS inspection_finished ON inspection_jobs(finished);
'''
# default, minimum, maximum
RULES = {'quota_pct': (90, 1, 100), 'cpu': (180, 1, 100000), 'disk': (85, 1, 100), 'tcp': (1000, 1, 10000000),
         'src_count': (100, 1, 10000000), 'dst_count': (100, 1, 10000000), 'subnet_scan': (16, 1, 256),
         'memory_pct': (90, 1, 100), 'processes': (512, 1, 1000000), 'mbps': (500, 1, 1000000), 'raw_hours': (24, 1, 336), 'trend_days': (7, 7, 365),
         'event_days': (30, 1, 365), 'logs_days': (90, 1, 3650), 'operations_days': (90, 1, 3650), 'cleanup_minute': (-1, -1, 1439),
         'backup_hours': (0, 0, 720), 'tg_digest_daily': (-1, -1, 1439), 'tg_digest_weekly': (-1, -1, 1439)}
# 0: metrics only, 1: risk center, 2: risk center + Telegram.
ALERT_KINDS = ('quota_pct', 'cpu', 'memory_pct', 'processes', 'tcp', 'disk', 'mbps', 'offline',
               'src_count', 'dst_count', 'rate_limit', 'subnet_scan')
OPT_IN = ('memory_pct', 'src_count', 'dst_count', 'rate_limit')
RULES.update({'alert_' + kind: (0 if kind in OPT_IN else 1 if kind == 'subnet_scan' else 2, 0, 2)
              for kind in ALERT_KINDS})
METRICS = ('cpu', 'memory', 'memory_total', 'disk', 'disk_total', 'tcp', 'udp',
           'processes', 'tcp_total', 'syn', 'time_wait', 'new_tcp', 'src_count', 'dst_count', 'listen_count',
           'rx', 'tx', 'rx_bytes', 'tx_bytes', 'rx_rate', 'tx_rate')


class Denied(Exception):
    pass


def require(condition, message='请求参数不正确'):
    if not condition:
        raise ValueError(message)


def number(v, lo=0, hi=2**53):
    require(type(v) is int and lo <= v <= hi)
    return v


def text(s, limit=80):
    require(isinstance(s, str) and 0 < len(s) <= limit and s.isprintable() and s.strip() == s)
    return s


def digest(token):
    return hashlib.sha256(token.encode()).hexdigest()


def now():
    return int(time.time())


def init(path):
    from . import ai_jobs, data_cleanup, data_retention, downsample, notify

    initialize(path, SCHEMA + abuse.SCHEMA + host_history.SCHEMA + pool_history.SCHEMA
               + maintenance.SCHEMA + instance_meta.SCHEMA + backup_projection.SCHEMA + remote_backup.SCHEMA
               + remote_restore.SCHEMA + remote_archive.SCHEMA + backup_schedules.SCHEMA + administrators.SCHEMA + operations.SCHEMA
               + ai_jobs.SCHEMA + data_retention.SCHEMA + data_cleanup.SCHEMA + downsample.SCHEMA + notify.TG_CAPACITY_SCHEMA)
    with connect(path, True) as db:
        # Upgrade existing installations and restored pre-policy snapshots in place.
        for table, column, dtype in [('nodes', 'host_epoch', 'TEXT'), ('nodes', 'pool_sampled', 'BIGINT'), ('events', 'end_reason', 'TEXT'), ('outbox', 'kind', 'TEXT'),
                                     ('reports', 'node', 'BIGINT'), ('reports', 'evidence', 'TEXT'),
                                     ('inspection_jobs', 'incarnation', 'TEXT'),
                                     ('events', 'uuid', 'TEXT'),
                                     ('events', 'node_revision', 'TEXT'),
                                     ('samples', 'host_epoch', 'TEXT'), ('events', 'host_epoch', 'TEXT'),
                                     ('reports', 'host_epoch', 'TEXT'), ('reports', 'audit_ref', 'TEXT'),
                                     ('nodes', 'coverage_since', 'BIGINT'), ('nodes', 'management_revision', 'TEXT'),
                                     ('nodes', 'display_order', 'BIGINT'),
                                     ('remote_backup_jobs', 'timeline', 'TEXT'),
                                     ('remote_backup_jobs', 'progress', 'TEXT'),
                                     ('remote_backup_jobs', 'progress_at', 'BIGINT'),
                                     ('remote_restore_jobs', 'reviewed', 'BIGINT'),
                                     ('operations', 'scheduled_plan', 'TEXT'),
                                     ('operations', 'instance_uuid', 'TEXT'),
                                     ('operations', 'scheduled_at', 'BIGINT'),
                                     ('node_retention', 'cleanup_minute',
                                      'BIGINT NOT NULL DEFAULT -1 CHECK(cleanup_minute BETWEEN -1 AND 1439)'),
                                     ('abuse_observations', 'cadence', 'BIGINT'),
                                     ('abuse_observations', 'prior_sampled', 'BIGINT')]:
            columns = db.execute(f'SELECT * FROM {table} LIMIT 0').description
            if column not in {c[0] for c in columns}:
                db.execute(f'ALTER TABLE {table} ADD COLUMN {column} {dtype}')
        for row in db.execute('SELECT id FROM nodes WHERE management_revision IS NULL').fetchall():
            rotate_node_revision(db, row['id'])
        for row in db.execute('SELECT id,body FROM outbox WHERE kind IS NULL').fetchall():
            match = re.match(r'^[^#]+ #([0-9]{1,18}) · ', row['body'])
            if match:
                db.execute('UPDATE outbox SET kind=(SELECT kind FROM events WHERE id=?) WHERE id=?',
                           (int(match[1]), row['id']))
        db.execute('DELETE FROM outbox WHERE kind IS NULL')
        apply_policies(db, settings(db))
        abuse.migrate_fleet_budget(db, now())


def log(db, message):
    db.execute('INSERT INTO logs(ts,action) VALUES(?,?)', (now(), message))


def put(db, key, value):
    db.execute('INSERT INTO kv VALUES(?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value', (key, value))


def settings(db):
    return {k: v[0] for k, v in RULES.items()} | {r['key']: r['value'] for r in db.execute('SELECT * FROM kv')}


def apply_policies(db, changes):
    for kind in ALERT_KINDS:
        mode = changes.get('alert_' + kind)
        if mode is None or mode == 2:
            continue
        db.execute('DELETE FROM outbox WHERE kind=?', (kind,))
        if mode == 0:
            # Disabling a check is not evidence of recovery.
            db.execute("UPDATE events SET ended=?,end_reason='disabled' WHERE kind=? AND ended IS NULL", (now(), kind))


def configure(db, data):
    # Master audit retention requires the data-policy route's superuser check.
    require(data and set(data) <= RULES.keys() - {'logs_days', 'operations_days', 'cleanup_minute', 'tg_digest_daily', 'tg_digest_weekly'})
    for k, v in data.items():
        put(db, k, number(v, *RULES[k][1:]))
    apply_policies(db, data)
    log(db, '更新策略：' + ', '.join(data))


def issue(db, name):
    text(name, 48)
    require(not db.execute('SELECT 1 FROM nodes WHERE name=?', (name,)).fetchone(), '节点名称已存在')
    return pairing_code(db, name)


def rebind(db, data):
    ident = number(data['id'])
    node = db.execute('SELECT name FROM nodes WHERE id=?', (ident,)).fetchone()
    require(node and node[0] == data.get('confirm'), '请输入完整节点名称确认重新绑定')
    remote_backup.require_no_claim(db, ident)
    operations.preserve_node(db, now(), ident)
    remote_backup.clear_node(db, ident)
    db.execute("UPDATE events SET ended=?,end_reason='identity_changed' WHERE node=? AND ended IS NULL", (now(), ident))
    abuse.clear_node(db, ident)
    control.clear_node(db, ident)
    inspection.clear_node(db, ident)
    rotate_node_revision(db, ident)
    return pairing_code(db, node[0])


def rotate_node_revision(db, ident):
    db.execute('UPDATE nodes SET management_revision=? WHERE id=?', (secrets.token_hex(16), ident))


def pairing_code(db, name):
    code = secrets.token_urlsafe(24)
    db.execute('INSERT INTO pairing VALUES(?,?,?) ON CONFLICT(name) DO UPDATE SET hash=excluded.hash,expires=excluded.expires', (digest(code), name, now() + 600))
    log(db, '创建配对码 · ' + name)
    return code


def enroll(db, code):
    row = db.execute('SELECT name FROM pairing WHERE hash=? AND expires>?', (digest(code), now())).fetchone()
    if not row:
        raise Denied
    db.execute('DELETE FROM pairing WHERE name=?', (row[0],))
    token = secrets.token_urlsafe(32)
    # Only the confirmed rebind action can issue a code for an existing name.
    existing = db.execute('SELECT id FROM nodes WHERE name=?', (row[0],)).fetchone()
    if existing:
        remote_backup.require_no_claim(db, existing[0])
        operations.preserve_node(db, now(), existing[0])
        remote_backup.clear_node(db, existing[0])
        db.execute("UPDATE events SET ended=?,end_reason='identity_changed' WHERE node=? AND ended IS NULL", (now(), existing[0]))
        abuse.clear_node(db, existing[0])
        control.clear_node(db, existing[0])
        inspection.clear_node(db, existing[0])
        db.execute("UPDATE nodes SET hash=?,created=?,seen=NULL,sampled=NULL,snapshot='[]',arch=NULL,version=NULL,host_epoch=NULL,pool_sampled=NULL,coverage_since=NULL WHERE id=?",
                   (digest(token), now(), existing[0]))
        db.execute('DELETE FROM downsample_runs WHERE node=?', (existing[0],))
        db.execute('DELETE FROM data_inventory_state WHERE node=?', (existing[0],))
        db.execute('DELETE FROM host_snapshot WHERE node=?', (existing[0],))
        pool_history.clear_node(db, existing[0])
        maintenance.clear_node(db, existing[0])
        backup_projection.clear(db, existing[0])
        instance_meta.maintain(db)
        # A new history epoch avoids joining a replacement host to previous data.
        rotate_node_revision(db, existing[0])
        log(db, '重新绑定，旧令牌已失效 · ' + row[0])
    else:
        # Before a custom sort, keep the historical newest-first order. Once
        # ranked, each newly enrolled node is appended to the shared list.
        rank = db.execute('SELECT MAX(display_order)+1 FROM nodes').fetchone()[0]
        db.execute('INSERT INTO nodes(name,hash,created,management_revision,display_order) VALUES(?,?,?,?,?)',
                   (row[0], digest(token), now(), secrets.token_hex(16), rank))
    log(db, '节点配对 · ' + row[0])
    return token


def online(node, ts):
    return bool(node['seen'] and ts - node['seen'] <= max(60, node['interval'] * 3 + 15))


def update_node(db, data):
    ident = number(data['id'])
    row = db.execute('SELECT name,interval,sampled,coverage_since FROM nodes WHERE id=?', (ident,)).fetchone()
    require(row, '节点不存在')
    if 'name' in data:
        name = text(data['name'], 48)
        require(not db.execute('SELECT 1 FROM nodes WHERE name=? AND id<>?', (name, ident)).fetchone(), '节点名称已存在')
        require(not db.execute('SELECT 1 FROM pairing WHERE name=? AND expires>?', (name, now())).fetchone(), '名称存在待用配对码，请先取消')
        db.execute('DELETE FROM pairing WHERE name IN (?,?)', (row[0], name))
        db.execute('UPDATE nodes SET name=? WHERE id=?', (name, ident))
        log(db, f'重命名节点 · {row[0]} → {name}')
    elif 'interval' in data:
        interval = number(data['interval'], 5, 300)
        if interval != row['interval']:
            # A monotone cutoff also covers a change-and-revert before the
            # next heartbeat, without rewriting the node's observations.
            boundary = max(now(), row['sampled'] or 0, row['coverage_since'] or 0)
            db.execute('UPDATE nodes SET interval=?,coverage_since=? WHERE id=?', (interval, boundary, ident))
        log(db, f'更新周期 · {row[0]} · {interval}s')
    else:
        require(data.get('confirm') == row[0], '请输入完整节点名称确认撤销')
        remote_backup.require_no_claim(db, ident)
        operations.preserve_node(db, now(), ident)
        remote_backup.clear_node(db, ident)
        db.execute('DELETE FROM host_snapshot WHERE node=?', (ident,))
        pool_history.clear_node(db, ident)
        db.execute('DELETE FROM pairing WHERE name=?', (row[0],))
        abuse.clear_node(db, ident, remove=True)
        control.clear_node(db, ident)
        inspection.clear_node(db, ident)
        db.execute('DELETE FROM nodes WHERE id=?', (ident,))
        db.execute('DELETE FROM node_retention WHERE node=?', (ident,))
        db.execute('DELETE FROM data_retention_runs WHERE scope_node=?', (ident,))
        db.execute('DELETE FROM downsample_policy WHERE scope_node=?', (ident,))
        db.execute('DELETE FROM downsample_runs WHERE node=?', (ident,))
        db.execute('DELETE FROM data_inventory_state WHERE node=?', (ident,))
        maintenance.clear_node(db, ident)
        backup_projection.clear(db, ident)
        instance_meta.maintain(db)
        db.execute("UPDATE events SET ended=?,end_reason='node_revoked' WHERE node=? AND ended IS NULL", (now(), ident))
        log(db, '撤销节点 · ' + row[0])


def clean_subnet_scan(value):
    # The wire carries only actual counts for one group, never the subnet,
    # individual IPs, socket identities, or an Agent-computed risk score.
    fields = ('window_seconds', 'port', 'destinations', 'syn_sent', 'established', 'syn_only')
    require(isinstance(value, dict) and set(value) == set(fields), '子网扫描统计字段无效')
    number(value['window_seconds'], 120, 120)
    destinations, syn, established, syn_only = (number(value[k], 0, 256) for k in fields[2:])
    require(syn_only <= syn <= destinations and destinations == established + syn_only,
            '子网扫描统计数量无效')
    if destinations:
        number(value['port'], 1, 65535)
    else:
        require(value['port'] is None, '空子网扫描统计不应含端口')
    return {k: value[k] for k in fields}


def subnet_scan_score(value):
    if value is None:
        return None
    # Successful web fan-out alone is not a targeted-scan advisory. Web
    # ports still qualify from many distinct SYN-only observed destinations.
    return value['syn_only'] if value['port'] in (80, 443, 8080, 8443) else value['destinations']


def subnet_scan_rank(value):
    return subnet_scan_score(value), value['syn_only'], value['destinations'], -(value['port'] or 0)


def clean(raw):
    require(isinstance(raw, dict))
    row = {key: text(raw[key], 128) for key in ('project', 'name', 'status')}
    require('/' not in row['project'] + row['name'])
    control.clean(raw, row)
    inspection.clean(raw, row)
    abuse.clean(raw, row)
    info = raw.get('info', {})
    require(isinstance(info, dict))
    keys = ('image', 'pool', 'quota', 'cpu_limit', 'cpu_allowance', 'rx_limit', 'tx_limit', 'memory_limit', 'network')
    row['info'] = {k: text(info[k], 256) for k in keys if k in info}
    ips = raw.get('ips', [])
    require(isinstance(ips, list) and len(ips) <= 32)
    row['ips'] = [str(ipaddress.ip_address(text(ip))) for ip in ips]
    for k in METRICS:
        v = raw.get(k)
        types = (int, float) if k in ('cpu', 'rx_rate', 'tx_rate') else (int,)
        upper = 2**64 - 1 if k in ('rx', 'tx') else 2**63 - 1
        require(v is None or (type(v) in types and 0 <= v <= upper and math.isfinite(v)))
        if k in ('tcp', 'udp', 'rx_bytes', 'tx_bytes', 'processes', 'tcp_total', 'syn', 'time_wait', 'new_tcp', 'src_count', 'dst_count', 'listen_count') and v is not None:
            number(v, 0, 10**15)
        row[k] = v
    if raw.get('incarnation') is not None:
        incarnation = raw['incarnation']
        require(isinstance(incarnation, str) and re.fullmatch(r'[0-9a-f]{64}', incarnation))
        if row.get('uuid'):
            row['incarnation'] = incarnation
    if raw.get('subnet_scan') is not None:
        row['subnet_scan'] = clean_subnet_scan(raw['subnet_scan'])
    if 'listen' in raw:
        ports = raw['listen']
        require(isinstance(ports, list) and len(ports) <= 128)
        row['listen'] = sorted(set(number(p, 1, 65535) for p in ports))
    for key in ('src', 'dst'):
        if key in raw:
            peers = raw[key]
            require(isinstance(peers, dict) and len(peers) <= 16)
            row[key] = {str(ipaddress.ip_address(text(ip, 45))): number(n, 1, 100000) for ip, n in peers.items()}
    for metric, (source, factor) in quota_sources(row).items():
        if row[source] is not None:
            row[metric] = round(row[source] * factor, 2)
    return row


def quota_sources(row):
    # Only infer quota occupancy for unambiguous single-core allowances.
    info = row['info']
    sources = {}
    allowance = re.fullmatch(r'(\d{1,3})%', info.get('cpu_allowance', ''))
    if info.get('cpu_limit') == '1' and allowance and int(allowance[1]):
        sources['cpu_pct'] = ('cpu', 100 / int(allowance[1]))
    for d in ('rx', 'tx'):
        speed = re.fullmatch(r'(\d{1,9})([kMGT]?)bit', info.get(d + '_limit', ''))
        if speed and int(speed[1]):
            capacity = int(speed[1]) * 1000 ** ' kMGT'.index(speed[2] or ' ')
            sources[d + '_pct'] = (d + '_rate', 800 / capacity)
    return sources


def checks(row):
    disk, memory = row['disk_total'], row['memory_total']
    rx, tx = row['rx_rate'], row['tx_rate']
    ratios = {k: row[k] for k in ('cpu_pct','rx_pct','tx_pct') if k in row}
    top = max(ratios, key=ratios.get) if ratios else None
    title = {'cpu_pct':'CPU', 'rx_pct':'下行', 'tx_pct':'上行'}.get(top, '')
    return {'quota_pct': (ratios.get(top), title + ' 套餐占用率', '%'),
            'cpu': (row['cpu'], 'CPU 使用率', '%'),
            'memory_pct': (100 * row['memory'] / memory if memory and row['memory'] is not None else None, '内存使用率', '%'),
            'processes': (row['processes'], '进程数', ' 个'),
            'src_count': (row['src_count'], '来源 IP 数', ' 个'),
            'dst_count': (row['dst_count'], '去向 IP 数', ' 个'),
            'subnet_scan': (subnet_scan_score(row.get('subnet_scan')), '疑似同网段定向扫描', ' 个'),
            'tcp': (row['tcp'], 'TCP 连接数', ' 个'),
            'disk': (100 * row['disk'] / disk if disk and row['disk'] is not None else None, '磁盘使用率', '%'),
            'mbps': ((rx + tx) / 125000 if None not in (rx, tx) else None, '总带宽', ' Mbps')}


def transition(db, node, target, kind, detail, severity, ts, cfg, *, instance_uuid=None, host_epoch=None):
    mode = cfg['alert_' + kind]
    if mode == 0:
        return
    key = (node['id'], target, kind)
    current = db.execute('SELECT id,uuid FROM events WHERE node=? AND target=? AND kind=? AND ended IS NULL', key).fetchone()
    if current and target and instance_uuid is not None and current['uuid'] != instance_uuid:
        # Never carry a same-name incident (or legacy unknown identity) over to
        # a replacement container. Missing historical UUIDs are not backfilled.
        db.execute("UPDATE events SET ended=?,end_reason='identity_changed' WHERE id=?", (ts, current['id']))
        current = None
    if current and severity:
        db.execute('UPDATE events SET hits=hits+1,last=?,detail=?,severity=?,node_revision=? WHERE id=?',
                   (ts, detail, severity, node['management_revision'] if 'management_revision' in node.keys() else None, current[0]))
        return
    if current:
        db.execute('UPDATE events SET ended=? WHERE id=?', (ts, current[0]))
        ident = current[0]
    elif severity:
        ident = db.execute('''INSERT INTO events(node,target,kind,host,detail,severity,first,last,uuid,node_revision,host_epoch)
                              VALUES(?,?,?,?,?,?,?,?,?,?,?) RETURNING id''',
                           (*key, node['name'], detail, severity, ts, ts, instance_uuid,
                            node['management_revision'] if 'management_revision' in node.keys() else None, host_epoch)).fetchone()[0]
    else:
        return
    if mode != 2:
        return
    msg = f"{severity or '已恢复'} #{ident} · {node['name']} {target}\n{detail}"
    db.execute('INSERT INTO outbox(ts,body,kind) VALUES(?,?,?)', (ts, msg, kind))


def clean_storage(raw):
    """Allowlist aggregate storage observations; never retain paths/configs.

    These are independent scopes, not additive physical capacity figures.
    Keep the wire limits in sync with agent_storage.py (agent and controller
    are shipped separately).
    """
    require(isinstance(raw, dict))
    statuses = ('ok', 'partial', 'unavailable')

    def status(value, allowed=statuses):
        require(value in allowed)
        return value

    def bytes_or_none(value):
        return None if value is None else number(value, hi=2**63-1)

    def pair(total, used, state):
        total, used = bytes_or_none(total), bytes_or_none(used)
        require((state == 'ok' and total is not None and total > 0 and
                 used is not None and used <= total) or
                (state == 'unavailable' and total is None and used is None))
        return total, used

    def label(value):
        require(isinstance(value, str) and re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9_.-]{0,127}', value))
        return value

    out = {'measured_at': number(raw.get('measured_at'), 1),
           'host_measured_at': number(raw.get('host_measured_at'), 1)}
    if 'logs_measured_at' in raw:
        out['logs_measured_at'] = number(raw['logs_measured_at'], 1)
    if 'incus_version' in raw:
        version = raw['incus_version']
        require(isinstance(version, str) and re.fullmatch(r'[0-9][A-Za-z0-9._+-]{0,63}', version))
        out['incus_version'] = version
    for key, expected in (('host_scope', 'filesystem_anchor'),
                          ('containers_scope', 'local_root_volumes'),
                          ('logs_scope', 'local_instance_log_files')):
        require(raw.get(key) == expected)
        out[key] = expected
    out['host_status'] = status(raw.get('host_status'), ('ok', 'unavailable'))
    out['host_total'], out['host_used'] = pair(raw.get('host_total'), raw.get('host_used'), out['host_status'])

    pools = raw.get('pools')
    require(isinstance(pools, list) and len(pools) <= 64)
    out['pools_status'] = status(raw.get('pools_status'))
    out['pools'], names = [], set()
    available = 0
    for pool in pools:
        require(isinstance(pool, dict))
        name, driver = label(pool.get('name')), label(pool.get('driver'))
        require(name not in names)
        names.add(name)
        scope = pool.get('scope')
        require(scope in ('local', 'shared', 'unknown'))
        state = status(pool.get('status'), ('ok', 'unavailable'))
        total, used = pair(pool.get('total'), pool.get('used'), state)
        available += state == 'ok'
        entry = dict(name=name, driver=driver, scope=scope, status=state, total=total, used=used)
        if 'breakdown' in pool:
            groups = pool['breakdown']
            require(isinstance(groups, dict) and set(groups) == {'roots', 'custom', 'snapshots', 'logs'})
            entry['breakdown'] = {}
            for category, group in groups.items():
                require(isinstance(group, dict))
                maximum = 1 if category == 'logs' else 5000
                count = group.get('count')
                count = None if count is None else number(count, hi=maximum)
                measured = number(group.get('measured'), hi=maximum if count is None else count)
                value = bytes_or_none(group.get('bytes'))
                state = status(group.get('status'))
                require((state == 'ok' and count == measured and value is not None and (count > 0 or value == 0)) or
                        (state == 'partial' and measured > 0 and measured != count and value is not None) or
                        (state == 'unavailable' and measured == 0 and count != 0 and value is None))
                entry['breakdown'][category] = dict(bytes=value, measured=measured, count=count, status=state)
        out['pools'].append(entry)
    require((out['pools_status'] == 'ok' and available == len(pools)) or
            (out['pools_status'] == 'partial' and available > 0) or
            (out['pools_status'] == 'unavailable' and available == 0))

    count = out['container_count'] = number(raw.get('container_count'), hi=5000)
    for prefix in ('containers', 'logs'):
        measured_key, bytes_key, status_key = (prefix + suffix for suffix in ('_measured', '_bytes', '_status'))
        measured = out[measured_key] = number(raw.get(measured_key), hi=count)
        value = out[bytes_key] = bytes_or_none(raw.get(bytes_key))
        state = out[status_key] = status(raw.get(status_key))
        require((state == 'ok' and measured == count and value is not None and (count > 0 or value == 0)) or
                (state == 'partial' and measured > 0 and value is not None) or
                (state == 'unavailable' and measured == 0 and value is None))

    # Optional separate log-filesystem reference, not the host anchor.
    if 'logs_fs_total' in raw or 'logs_fs_used' in raw:
        total, used = raw.get('logs_fs_total'), raw.get('logs_fs_used')
        state = 'unavailable' if total is None and used is None else 'ok'
        require(state != 'ok' or out['logs_measured'] > 0)
        out['logs_fs_total'], out['logs_fs_used'] = pair(total, used, state)

    limits = raw.get('limitations')
    allowed_limits = ('container_inventory_incomplete', 'root_usage_incomplete', 'pool_inventory_unavailable',
                      'pool_usage_incomplete', 'logs_incomplete', 'logs_unavailable', 'host_capacity_unavailable')
    require(isinstance(limits, list) and len(limits) <= len(allowed_limits))
    require(all(isinstance(value, str) and value in allowed_limits for value in limits))
    require(len(limits) == len(set(limits)))
    out['limitations'] = sorted(limits)
    sections = [out[key] for key in ('host_status', 'pools_status', 'containers_status', 'logs_status')]
    expected = ('ok' if all(value == 'ok' for value in sections) else
                'unavailable' if all(value == 'unavailable' for value in sections) else 'partial')
    require(raw.get('status') == expected)
    out['status'] = expected
    return out


def clean_host(raw):
    require(isinstance(raw, dict))
    result = {}
    for key in ('cores', 'cpu', 'load1', 'load5', 'load15', 'uptime', 'memory', 'memory_total',
                'swap', 'swap_total', 'disk', 'disk_total', 'rx_rate', 'tx_rate', 'tcp'):
        value = raw.get(key)
        if value is not None:
            types = (int, float) if key in ('cpu', 'load1', 'load5', 'load15', 'rx_rate', 'tx_rate') else (int,)
            require(type(value) in types and 0 <= value <= (100 if key == 'cpu' else 2**63-1))
            result[key] = value
    if 'disk_inodes_used' in raw or 'disk_inodes_total' in raw:
        used, total = raw.get('disk_inodes_used'), raw.get('disk_inodes_total')
        valid = type(used) is int and type(total) is int and 0 <= used <= total <= 2**63-1 and total > 0
        result.update(disk_inodes_used=used if valid else None, disk_inodes_total=total if valid else None)
    if 'storage' in raw:
        result['storage'] = clean_storage(raw['storage'])
    if raw.get('mode') in ('native', 'docker'):
        result['mode'] = raw['mode']
    if type(raw.get('record_peers')) is bool:
        result['record_peers'] = raw['record_peers']
    return result


def identity_changed(previous, current):
    """Compare known identities; an upgraded agent can newly supply a UUID/run ID."""
    return previous.get('uuid') != current.get('uuid') or (
        previous['status'] == current['status'] == 'Running' and
        previous.get('incarnation') != current.get('incarnation'))


def report(db, token, data, *, response=False, deliver_inspection=True, deliver_abuse=True):
    node = db.execute('SELECT * FROM nodes WHERE hash=?', (digest(token),)).fetchone()
    if not node:
        raise Denied
    ts = now()
    require(isinstance(data['instances'], list) and len(data['instances']) <= 5000)
    require(type(data.get('inventory_complete', False)) is bool)
    rows = [clean(r) for r in data['instances']]
    ident = node['id']
    sampled = number(data['sampled'])
    version, arch = text(data['version'], 32), text(data['arch'], 32)
    raw_host = data.get('host', {})
    host = clean_host(raw_host)
    targets = {r['project'] + '/' + r['name'] for r in rows}
    require(len(targets) == len(rows))
    # The serialized write transaction makes the node's last accepted sample
    # a report-wide watermark, including for legacy agents without abuse fields.
    # Agent and controller wall clocks must be synchronized (e.g. NTP); the
    # same bounded skew allowed for abuse also applies to ordinary reports.
    # An authenticated but stale/duplicate report is a no-op: do not refresh
    # liveness, change evidence, or deliver/reconcile any queued command/job.
    if not abuse.fresh(node, sampled, ts):
        return {'interval': node['interval']} if response else node['interval']
    prior_rows = {control.target_of(r): r for r in json.loads(node['snapshot'] or '[]')}
    for r in rows:
        target = control.target_of(r)
        prior = prior_rows.get(target)
        if prior and identity_changed(prior, r):
            # End the old incident without falsely notifying recovery of the
            # replacement. Its first measured breach opens a new incident.
            db.execute('UPDATE events SET ended=?,end_reason=? WHERE node=? AND target=? AND ended IS NULL',
                       (ts, 'identity_changed', ident, target))
            abuse.invalidate_identity(db, ident, target, prior.get('uuid'), ts)
        span = r.get('sample_span')
        if span is not None and node['sampled'] is not None and sampled - span < node['sampled'] - 1:
            # Explicitly overlapping intervals cannot be added to history or
            # used for alerts. Preserve instantaneous gauges and counters.
            for metric in ('cpu', 'rx_bytes', 'tx_bytes', 'rx_rate', 'tx_rate', 'new_tcp'):
                r[metric] = None
            for metric in ('cpu_pct', 'rx_pct', 'tx_pct'):
                r.pop(metric, None)
    db.execute('UPDATE nodes SET snapshot=?,version=?,arch=?,seen=?,sampled=? WHERE id=?',
               (json.dumps(rows, separators=(',', ':')), version, arch, ts, sampled, ident))
    from . import data_cleanup
    data_cleanup.capture(db, ident, sampled, data.get('inventory_complete', False))
    db.execute('INSERT INTO host_snapshot(node,sampled,metrics) VALUES(?,?,?) '
               'ON CONFLICT(node) DO UPDATE SET sampled=excluded.sampled,metrics=excluded.metrics',
               (ident, sampled, json.dumps(host)))
    epoch = host_history.record(db, node, sampled, host, rows)
    pool_history.record(db, node, epoch, sampled, host.get('storage'))
    backup_projection.capture(db, ident, sampled, raw_host, ts)
    instance_meta.reconcile(db, ident, rows)
    cfg = settings(db)
    transition(db, node, '', 'offline', '节点重新上线', None, ts, cfg)
    for r in rows:
        target = r['project'] + '/' + r['name']
        if r['status'] != 'Running':
            continue
        metrics = {k: r[k] for k in (*METRICS, 'src', 'dst', 'subnet_scan') if r.get(k) is not None}
        if r.get('uuid'):
            metrics['uuid'] = r['uuid']
        db.execute('INSERT INTO samples(ts,node,target,metrics,host_epoch) VALUES(?,?,?,?,?)',
                   (sampled, ident, target, json.dumps(metrics), epoch))
        info = r['info']
        if cfg['alert_rate_limit'] and info.get('network') and ';' not in info['network']:
            missing = [title for key, title in [('rx_limit', '下行'), ('tx_limit', '上行')] if not info.get(key)]
            detail = '单网卡未报告' + '、'.join(missing) + '限速配置' if missing else '已报告双向限速配置'
            transition(db, node, target, 'rate_limit', detail, '中风险' if missing else None, ts, cfg,
                       instance_uuid=r.get('uuid'), host_epoch=epoch)
        for kind, (value, title, unit) in checks(r).items():
            if value is None:
                continue  # Missing data is not evidence of recovery.
            limit = cfg[kind]
            high = value >= (min(95, limit * 1.5) if kind == 'disk' else limit * 1.5)
            severity = ('高风险' if high else '中风险') if value >= limit else None
            if kind == 'quota_pct' and severity is None and any(metric not in r for metric in quota_sources(r)):
                continue  # A low known ratio cannot clear an unknown configured dimension.
            detail = f'{title} {value:,.1f}{unit} · 阈值 {limit}{unit}'
            if kind == 'subnet_scan':
                scan = r['subnet_scan']
                detail += (f" · {scan['window_seconds']} 秒 · 同 IPv4 /24 同目的端口 {scan['port'] or '—'}"
                           f" · 不同目的 IP {scan['destinations']} · SYN_SENT {scan['syn_sent']}"
                           f" · ESTABLISHED {scan['established']} · 仅观察到 SYN_SENT {scan['syn_only']}")
                if scan['port'] in (80, 443, 8080, 8443):
                    detail += ' · Web 端口按仅观察到 SYN_SENT 的目的 IP 计阈值'
            transition(db, node, target, kind, detail, severity, ts, cfg,
                       instance_uuid=r.get('uuid'), host_epoch=epoch)
    # A stopped/deleted instance is no longer consuming the monitored resources.
    inactive = {r['project'] + '/' + r['name'] for r in rows if r['status'] == 'Stopped'}
    active = db.execute("SELECT target,kind FROM events WHERE node=? AND target!='' AND ended IS NULL", (ident,)).fetchall()
    for e in active:
        if e['target'] not in targets or e['target'] in inactive:
            transition(db, node, e['target'], e['kind'], '实例停止或移出节点', None, ts, cfg)

    running = [r for r in rows if r['status'] == 'Running']
    tcp = [r['tcp'] for r in running if r['tcp'] is not None]
    # Use the same complete-pair eligibility as instance history. Do not
    # manufacture a total by combining unrelated one-sided measurements.
    traffic = [r for r in running if r['rx_bytes'] is not None and r['tx_bytes'] is not None]
    hour = sampled - sampled % 3600
    rx = sum(r['rx_bytes'] for r in traffic) if traffic else None
    tx = sum(r['tx_bytes'] for r in traffic) if traffic else None
    if traffic:
        accumulated = db.execute('SELECT rx,tx FROM hourly WHERE hour=? AND node=?', (hour, ident)).fetchone()
        for i, value in enumerate((rx, tx)):
            require(value + ((accumulated[i] or 0) if accumulated else 0) <= 2**63 - 1, '小时流量统计超出范围')
    db.execute('''INSERT INTO hourly VALUES(?,?,?,?,?) ON CONFLICT(hour,node) DO UPDATE SET
      peak=CASE WHEN hourly.peak > excluded.peak THEN hourly.peak ELSE coalesce(excluded.peak,hourly.peak) END,
      rx=coalesce(hourly.rx+excluded.rx,hourly.rx,excluded.rx), tx=coalesce(hourly.tx+excluded.tx,hourly.tx,excluded.tx)''',
               (hour, ident, sum(tcp) if len(tcp) == len(running) else None, rx, tx))
    backup_busy = remote_backup.instance_busy(db, ident, ts)
    auto_fresh, auto_first = (abuse.on_report(db, node, rows, sampled, ts, deliver=response and not backup_busy)
                              if deliver_abuse else (False, ()))
    command = control.dispatch(db, ident, rows, deliver=response and not backup_busy, auto_fresh=auto_fresh,
                               auto_first=auto_first, allow_auto=deliver_abuse)
    job = inspection.dispatch(db, ident, rows, deliver=response and deliver_inspection and command is None and not backup_busy)
    if response:
        result = {'interval': node['interval']}
        if command:
            result['command'] = command
        elif job:
            result['inspection'] = job
        return result
    return node['interval']


def acknowledge(db, ident, source='Web'):
    cur = db.execute('UPDATE events SET ack=? WHERE id=? AND ended IS NULL AND ack IS NULL', (now(), number(ident)))
    require(cur.rowcount, '事件已处理或不存在')
    log(db, f'{source} 确认事件 #{ident}')


def expire_outbox(db, ts):
    from .notify import DIGEST_GRACE

    def count(key, removed):
        if removed:
            old = db.execute('SELECT value FROM kv WHERE key=?', (key,)).fetchone()
            put(db, key, min(2**53 - 1, (old[0] if old else 0) + removed))

    # Reconcile deliberate suppression before delivery timeouts, including
    # during Bot backoff. Explicit release calls this while mute is still
    # active; natural expiry retains the exclusive wall-clock boundary.
    row = db.execute("SELECT value FROM kv WHERE key='mute'").fetchone()
    cutoff = row[0] if row else 0
    if cutoff > ts:
        count('tg_suppressed_count', db.execute('DELETE FROM outbox').rowcount)
        return 0
    if cutoff:
        count('tg_suppressed_count', db.execute('DELETE FROM outbox WHERE ts<?', (cutoff,)).rowcount)

    # Terminal auto-action results remain deliverable for a day. Scheduled
    # digests, unlike ordinary alerts, have a strict (exclusive) grace limit.
    removed = db.execute("""DELETE FROM outbox WHERE (kind NOT LIKE ? AND ts<?) OR (kind LIKE ? AND ts<?)
                         OR (kind IN ('tg_digest_daily','tg_digest_weekly') AND ts<=?)""",
                         ('abuse:%', ts - 900, 'abuse:%', ts - 86400, ts - DIGEST_GRACE)).rowcount
    count('tg_expired_count', removed)
    if removed:
        log(db, f'Telegram · {removed} 条通知超时未发送（可在风险/处置历史核查）')
    return removed


def maintain(db):
    from . import data_retention

    ts, cfg = now(), settings(db)
    operations.snapshot_jobs(db, ts)
    control.maintain(db, ts)
    inspection.maintain(db, ts)
    remote_backup.maintain(db, ts)
    remote_restore.maintain(db, ts)
    remote_archive.maintain(db, ts)
    abuse.reconcile(db, ts)
    abuse.prune_fleet_budget(db, ts)
    for node in db.execute('SELECT id,name,created,seen,interval FROM nodes'):
        if not online(node, ts) and ts - node['created'] > 60:
            transition(db, node, '', 'offline', '未收到节点心跳', '高风险', ts, cfg)
    db.execute('DELETE FROM pairing WHERE expires<=?', (ts,))
    expire_outbox(db, ts)
    data_retention.maintain(db, ts, cfg)
    maintenance.maintain(db, ts)
    instance_meta.maintain(db)


def records(db, sql, params=()):
    return [dict(r) for r in db.execute(sql, params)]


# Existing installations keep newest-first until an administrator saves a rank.
# Unranked nodes follow the saved ranks without needing an enrollment migration.
NODE_ORDER_SQL = 'ORDER BY CASE WHEN n.display_order IS NULL THEN 1 ELSE 0 END, n.display_order, n.id DESC'
MAX_NODE_ORDER = 2000


def node_order_revision(rows):
    # Bind the confirmation to the exact displayed order and node membership.
    # Include management revisions in case a node was rebound or its ID reused.
    return digest(json.dumps([(row['id'], row['revision']) for row in rows], separators=(',', ':')))


def node_order_snapshot(db):
    return db.execute('SELECT n.id,n.management_revision AS revision FROM nodes n ' + NODE_ORDER_SQL).fetchall()


def set_node_order(db, current, order):
    require(isinstance(order, list) and len(order) <= MAX_NODE_ORDER, '节点排序数量超出限制')
    require(all(type(ident) is int and 1 <= ident < 2**53 for ident in order))
    old = [row['id'] for row in current]
    require(len(order) == len(old) and set(order) == set(old), '排序必须包含当前全部节点且不能重复')
    if order == old:
        return
    for position, ident in enumerate(order, 1):
        db.execute('UPDATE nodes SET display_order=? WHERE id=?', (position, ident))


def dashboard(db):
    ts = now()
    nodes = records(db, 'SELECT n.id,n.name,n.seen,n.sampled,n.interval,n.version,n.arch,n.snapshot,h.metrics,n.management_revision AS revision '
                        'FROM nodes n LEFT JOIN host_snapshot h ON h.node=n.id AND n.sampled=h.sampled ' + NODE_ORDER_SQL)
    for node in nodes:
        node.update(online=online(node, ts), instances=json.loads(node.pop('snapshot')),
                    host=json.loads(node.pop('metrics') or '{}'))
        for instance in node['instances']:
            instance.setdefault('inspect_capable', False)
    control.enrich(db, nodes, ts)
    abuse.enrich(db, nodes)
    maintenance.enrich(db, nodes, ts)
    instance_meta.enrich(db, nodes)
    backup_projection.enrich(db, nodes)
    remote_backup.enrich(db, nodes, ts)
    counts = db.execute('SELECT count(*) AS active, count(*)-count(ack) AS unacked FROM events WHERE ended IS NULL').fetchone()
    outbox = db.execute('SELECT count(*) AS pending,min(ts) AS oldest FROM outbox').fetchone()
    hour = ts - ts % 3600
    return dict(nodes=nodes, node_order_revision=node_order_revision(nodes), ts=ts, settings=settings(db), tg_queue=dict(pending=outbox['pending'], oldest=outbox['oldest']),
                pending=records(db, 'SELECT name,expires FROM pairing WHERE expires>? ORDER BY expires DESC LIMIT 100', (ts,)),
                trend=records(db, '''SELECT hour,CAST(sum(peak) AS BIGINT) peak,CAST(sum(rx) AS BIGINT) rx,CAST(sum(tx) AS BIGINT) tx FROM hourly
                                      WHERE hour>=? AND hour<=? GROUP BY hour ORDER BY hour''', (hour - 167 * 3600, hour)),
                events=records(db, 'SELECT id,node,host,target,kind,severity,detail,first,last,hits,ack,ended,'
                                   'end_reason,uuid,node_revision,host_epoch FROM events ORDER BY '
                                   '(ended IS NULL AND ack IS NULL) DESC,ended IS NULL DESC,last DESC LIMIT 500'),
                active=counts['active'], unacked=counts['unacked'],
                reports=records(db, 'SELECT id,ts,host,target,level,body,node,(evidence IS NOT NULL) AS has_evidence '
                                   'FROM reports ORDER BY ts DESC,id DESC LIMIT 30'),
                logs=records(db, 'SELECT ts,action FROM logs ORDER BY id DESC LIMIT 30'))


def network(db, data):
    """Aggregate network history with separate live and historical event selectors."""
    hours = number(data['hours'])
    require(hours in (1, 24, 168, 336))
    target = text(data['target'], 257)
    snapshot = {}
    event_last = None
    if 'event' in data:
        # The event selector deliberately does not take a live `id` selector.
        # A stale dashboard (including reuse of a deleted event ID) must still
        # agree with the stored node, target, UUID and host generation.
        require(data.keys() == {'event', 'node', 'target', 'uuid', 'host_epoch', 'hours'},
                '风险事件网络历史身份字段不完整')
        event_id, ident = number(data['event'], 1), number(data['node'], 1)
        history_uuid, epoch = control.identity(data['uuid']), control.identity(data['host_epoch'])
        require(history_uuid and epoch, '风险事件缺少可用的实例 UUID 或宿主机代际')
        event = db.execute('SELECT node,target,uuid,host_epoch,last FROM events WHERE id=?', (event_id,)).fetchone()
        require(event and (event['node'], event['target'], event['uuid'], event['host_epoch']) ==
                (ident, target, history_uuid, epoch), '风险事件已不存在或历史身份不匹配，请刷新后重试')
        event_last = number(event['last'])
        identity_selected = True  # Never infer a UUID, even when all event samples are gone.
    else:
        require(not ({'node', 'uuid', 'host_epoch'} & data.keys()), '风险事件网络历史身份字段不完整')
        ident = number(data['id'])
        node = db.execute('SELECT snapshot,host_epoch FROM nodes WHERE id=?', (ident,)).fetchone()
        require(node, '节点已撤销')
        snapshot = next((r for r in json.loads(node[0]) if control.target_of(r) == target), {})
        epoch = node['host_epoch']
        history_uuid = snapshot.get('uuid')
        identity_selected = bool(snapshot)

    from . import rollups
    start, end, retention = rollups.instance_window(db, ident, hours * 3600, now())
    retained_from = end - retention * 3600
    if event_last is not None:
        # Include the last incident observation, but never read beyond today's retention.
        end = min(end, event_last + 1)
        start = max(retained_from, end - hours * 3600)
    base = {1: 60, 24: 900, 168: 3600, 336: 7200}[hours]
    rows = rollups.instance_rows(db, ident, epoch, target, start, end, newest=True) if start < end else ()
    buckets, peaks = {}, {'src': {}, 'dst': {}}
    stats = {'src': {}, 'dst': {}}
    limited = {'src': False, 'dst': False}
    recorded = partial = False
    packed_count = packed_step = 0
    # Only a name-only lookup for a removed target follows the latest
    # observation (last_ts), not the latest fragment start: older policy
    # changes can leave nested summaries.
    for row in rows:
        m = json.loads(row['metrics'])
        if not identity_selected:
            if row['last_ts'] >= end:
                continue
            history_uuid = m.get('uuid')
            identity_selected = True
        if m.get('uuid') != history_uuid:
            continue
        if row['ts'] < start or row['last_ts'] >= end:
            partial = True
            continue
        compact = bool(row['step'])
        if compact:
            packed_count += m['count']
            packed_step = max(packed_step, row['step'])
        t = row['ts'] // base * base
        b = buckets.setdefault(t, dict(ts=t, samples=0, deltas=0))
        rollups.add_network(b, m, compact)
        for key, group in peaks.items():
            if key not in m:
                continue
            recorded = True
            if m.get(key + '_limited') or m.get(key + '_count', 0) > len(m[key]):
                limited[key] = True
            for ip, entry in m[key].items():
                if len(group) >= 1024 and ip not in group:
                    limited[key] = True
                    continue
                count, observations, first, last = entry if compact else (entry, 1, row['ts'], row['ts'])
                group[ip] = max(group.get(ip, 0), count)
                sample = stats[key].get(ip)
                if sample is None:
                    stats[key][ip] = dict(observations=observations, first=first, last=last)
                else:
                    sample['observations'] += observations
                    sample['first'] = min(sample['first'], first)
                    sample['last'] = max(sample['last'], last)
    if not identity_selected:
        require(rollups.archived_target(db, ident, epoch, target, retained_from, start), '实例不存在')
    step = max(base, packed_step)  # Supported UTC steps divide the next larger step.
    result = dict(rows=rollups.network_chart(buckets, base, step), step=step, retention=retention,
                  rollup_samples=packed_count, rollup_step=packed_step, partial_rollup=partial,
                  instance_ips=snapshot.get('ips') or [],
                  current={k: snapshot[k] for k in peaks if k in snapshot},
                  counts={k: snapshot.get(k + '_count') for k in peaks},
                  peers=peaks if recorded else None, peer_stats=stats,
                  limited=any(limited.values()), limited_by_side=limited)
    if event_last is not None:
        result['event_end'] = end - 1  # Actual inclusive anchor; an active event may have advanced since the dashboard.
    return result
