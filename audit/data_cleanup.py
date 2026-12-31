"""Bounded, signed previews of controller history deletion, never host operations.

The caller owns a read transaction for preview and a serialized write transaction
for clean. Tokens are intentionally invalid after a controller restart. They are
not authorization: the controller rechecks live account permissions on every call.
"""
import base64
from contextlib import contextmanager
import hashlib
import hmac
import json
import secrets
import sqlite3
import time

from . import control, storage, store as s
from .database import Postgres

SCHEMA = '''
CREATE TABLE IF NOT EXISTS data_inventory_state(
 node INTEGER PRIMARY KEY, sampled BIGINT NOT NULL, complete INTEGER NOT NULL
);
'''
ORPHAN_TABLES = ('samples', 'history_rollups', 'events', 'reports')
MAX_ROWS = 100000
MAX_BYTES = 64 * 1024 * 1024
MAX_NODES = 200
MAX_INVENTORY_CHARS = 16 * 1024 * 1024
SECONDS = 8
TOKEN_TTL = 300
_KEY = secrets.token_bytes(32)
_MODULUS = 2**256


def capture(db, node, sampled, complete):
    s.require(type(complete) is bool, '完整盘点标记必须为布尔值')
    db.execute('INSERT INTO data_inventory_state(node,sampled,complete) VALUES(?,?,?) '
               'ON CONFLICT(node) DO UPDATE SET sampled=excluded.sampled,complete=excluded.complete',
               (node, sampled, int(complete)))


@contextmanager
def budget(db):
    """Bound both streaming work and database time; failure rolls back deletion."""
    deadline = time.monotonic() + SECONDS
    if isinstance(db, Postgres):
        db.execute("SET LOCAL statement_timeout = '8000ms'")
    else:
        db.set_progress_handler(lambda: int(time.monotonic() > deadline), 10000)
    try:
        yield deadline
    except sqlite3.OperationalError as exc:
        if str(exc) == 'interrupted':
            raise ValueError('清理统计超时，请缩小时间范围或选择单台节点') from None
        raise
    except Exception as exc:
        if isinstance(db, Postgres) and getattr(exc, 'sqlstate', None) == '57014':
            raise ValueError('清理统计超时，请缩小时间范围或选择单台节点') from None
        raise
    finally:
        if not isinstance(db, Postgres):
            db.set_progress_handler(None, 0)


def check_deadline(db, deadline):
    remaining = int((deadline - time.monotonic()) * 1000)
    s.require(remaining > 0, '清理统计超时，请缩小时间范围或选择单台节点')
    if isinstance(db, Postgres):
        db.execute("SELECT set_config('statement_timeout', ?, true)", (str(remaining),))


def _request(data):
    base = {'mode', 'node', 'before'}
    s.require(type(data) is dict and base <= data.keys() <= base | {'start'})
    s.require(isinstance(data['mode'], str) and data['mode'] in ('history', 'orphans', 'logs'))
    node = s.number(data['node'])
    start = s.number(data.get('start', 0))
    before = s.now() if data['before'] is None else s.number(data['before'], 1)
    s.require(start < before <= s.now() + 1, '请选择有效且截至当前时间的清理范围')
    s.require(data['mode'] != 'logs' or node == 0, '主控日志不能按被控节点清理')
    return dict(mode=data['mode'], node=node, start=start, before=before)


def _inventories(db, node, deadline):
    sql = ('SELECT n.id,n.seen,n.sampled,n.interval,length(n.snapshot) AS snapshot_chars,n.management_revision,n.host_epoch, '
           'i.sampled AS inventory_sampled,i.complete FROM nodes n '
           'LEFT JOIN data_inventory_state i ON i.node=n.id')
    rows = db.execute(sql + (' WHERE n.id=?' if node else '') + ' ORDER BY n.id LIMIT ?',
                      (node, MAX_NODES + 1) if node else (MAX_NODES + 1,)).fetchall()
    s.require(len(rows) <= MAX_NODES, '节点超过单次盘点预算，请选择单台节点')
    accepted, skipped = [], []
    ts = s.now()
    size = 0
    if node and not rows:
        skipped.append(dict(node=node, reason='节点已撤销，无法核实当前容器清单；可改用按时间清理'))
    for row in rows:
        reason = None
        if not s.online(row, ts):
            reason = '节点离线或尚未上报'
        elif (not row['sampled'] or row['sampled'] > ts + 15 or
              ts - row['sampled'] > max(60, row['interval'] * 2 + 15)):
            reason = '节点采样过期或时钟偏差'
        elif row['complete'] != 1 or row['inventory_sampled'] != row['sampled']:
            reason = '没有新版本 Agent 确认的完整容器清单'
        elif not isinstance(row['host_epoch'], str) or not row['host_epoch']:
            reason = '无法核实盘点所属的宿主代际'
        else:
            size += row['snapshot_chars'] or 0
            s.require(size <= MAX_INVENTORY_CHARS, '容器清单超过单次盘点预算，请选择单台节点')
            check_deadline(db, deadline)
            try:
                snapshot = json.loads(db.execute('SELECT snapshot FROM nodes WHERE id=?', (row['id'],)).fetchone()[0])
                s.require(isinstance(snapshot, list) and len(snapshot) <= 5000)
                targets = [control.target_of(item) for item in snapshot]
                s.require(all(isinstance(t, str) and len(t) <= 257 and t.count('/') == 1 for t in targets))
                s.require(len(targets) == len(set(targets)))
                s.require(isinstance(row['management_revision'], str) and row['management_revision'])
            except (ValueError, TypeError, KeyError):
                reason = '当前容器清单或节点代际不可确认'
        if reason:
            skipped.append(dict(node=row['id'], reason=reason))
        else:
            identities = sorted({value for item in snapshot if (value := control.identity(item.get('uuid')))})
            accepted.append((dict(row), sorted(targets), identities))
    return accepted, skipped


def _scopes(db, request, deadline):
    """Return SQL from constant table/column allowlists, never raw identifiers."""
    node, start, before, mode = (request[k] for k in ('node', 'start', 'before', 'mode'))
    scopes, anchors, skipped = [], [], []
    if mode == 'logs':
        return [(table, 'ts', 'ts>=? AND ts<?', [start, before]) for table in ('logs', 'operations')], [], []
    if mode == 'history':
        if node:
            row = db.execute('SELECT management_revision FROM nodes WHERE id=?', (node,)).fetchone()
            anchors.append([node, row[0] if row else None])
        for table, field, where, args in storage.scope(db, dict(node=0, start=start, end=before)):
            if node:
                where += ' AND node=?'; args.append(node)
            scopes.append((table, field, where, args))
        return scopes, anchors, skipped
    inventories, skipped = _inventories(db, node, deadline)
    for row, targets, identities in inventories:
        anchors.append([row['id'], row['management_revision'], row['host_epoch'], targets, identities])
        for table in ORPHAN_TABLES:
            field = storage.HISTORY[table]
            # Name reuse is deliberately conservative: don't delete an old UUID
            # under a currently present target name. Node aggregates aren't orphan data.
            # Rebind retains the node ID. Never let a new host classify the old
            # host's history, or guess a generation for pre-1.0 rows.
            window, bounds = storage.window(table, start, min(before, row['sampled']))
            where = f'node=? AND host_epoch=? AND {window} AND target<>?'
            args = [row['id'], row['host_epoch'], *bounds, '']
            if targets:
                where += ' AND target NOT IN (' + ','.join('?' for _ in targets) + ')'
                args.extend(targets)
            if identities and table in ('samples', 'history_rollups', 'events'):
                # Retain histories bound to a still-present UUID after a rename.
                identity = 'uuid' if table == 'events' else (
                    "CAST(metrics AS JSONB)->>'uuid'" if isinstance(db, Postgres) else
                    "CASE WHEN json_valid(metrics) THEN json_extract(metrics,'$.uuid') END")
                where += f" AND COALESCE(lower({identity}),'') NOT IN (" + ','.join('?' for _ in identities) + ')'
                args.extend(identities)
            scopes.append((table, field, where, args))
    return scopes, anchors, skipped


def _measure(db, request, deadline):
    check_deadline(db, deadline)
    scopes, anchors, skipped = _scopes(db, request, deadline)
    counts = ({t: 0 for t in storage.HISTORY} if request['mode'] == 'history' else
              {t: 0 for t in ('logs', 'operations')} if request['mode'] == 'logs' else
              {t: 0 for t in ORPHAN_TABLES})
    times, rows, total_bytes, checksum = [], 0, 0, 0
    for table, field, where, args in scopes:
        check_deadline(db, deadline)
        # Unordered multiset checksum avoids an unbounded ORDER BY sort or a
        # Python row buffer. Equal counts with changed contents don't pass confirmation.
        last_field = storage.last_field(table, field)
        sql = f'SELECT * FROM {table} WHERE {where}'
        if isinstance(db, Postgres):
            iterator = db.stream(sql, args)
        else:
            iterator = db.execute(sql, args)
        try:
            for row in iterator:
                payload = json.dumps([table, list(row) if not isinstance(row, dict) else list(row.values())],
                                     ensure_ascii=True, separators=(',', ':')).encode()
                rows += 1
                total_bytes += len(payload)
                s.require(rows <= MAX_ROWS and total_bytes <= MAX_BYTES and time.monotonic() < deadline,
                          '单次清理超过安全预算，请缩小时间范围或选择单台节点')
                checksum = (checksum + int.from_bytes(hashlib.sha256(payload).digest(), 'big')) % _MODULUS
                counts[table] += 1
                value = row[field]
                if value is not None:
                    if not times:
                        times = [value, row[last_field]]
                    else:
                        times[0] = min(times[0], value)
                        times[1] = max(times[1], row[last_field])
        finally:
            iterator.close()
    fingerprint = hashlib.sha256(json.dumps([request, counts, anchors, checksum], sort_keys=True,
                                             separators=(',', ':')).encode()).hexdigest()
    return dict(request, counts=counts, first=times[0] if times else None,
                last=times[1] if times else None, skipped=skipped), scopes, fingerprint


def preview_token(fingerprint):
    payload = json.dumps(dict(v=1, expires=s.now() + TOKEN_TTL, fingerprint=fingerprint),
                         separators=(',', ':')).encode()
    return base64.urlsafe_b64encode(payload).decode() + '.' + hmac.new(_KEY, payload, 'sha256').hexdigest()


def read_preview_token(token):
    try:
        s.require(isinstance(token, str) and len(token) <= 512)
        encoded, signature = token.split('.')
        payload = base64.b64decode(encoded, altchars=b'-_', validate=True)
        s.require(hmac.compare_digest(signature, hmac.new(_KEY, payload, 'sha256').hexdigest()))
        value = json.loads(payload)
        s.require(type(value) is dict and set(value) == {'v', 'expires', 'fingerprint'})
        s.require(value['v'] == 1 and type(value['expires']) is int and s.now() <= value['expires'] <= s.now() + TOKEN_TTL)
        return value['fingerprint']
    except (ValueError, TypeError, UnicodeError):
        raise ValueError('清理预览已过期或数据已变化，请重新预览后确认') from None


def preview(db, data):
    request = _request(data)
    with budget(db) as deadline:
        result, _, fingerprint = _measure(db, request, deadline)
    return dict(result, token=preview_token(fingerprint))


def clean(db, data):
    fields = {'mode', 'node', 'before', 'counts', 'token', 'confirm'}
    s.require(type(data) is dict and fields <= data.keys() <= fields | {'start'})
    s.require(data['confirm'] == '清除历史', '确认文字不匹配')
    request = _request({k: data[k] for k in ('mode', 'node', 'before', 'start') if k in data})
    s.require(data['before'] is not None, '必须先预览清理范围')
    s.require(type(data['counts']) is dict)
    expected = read_preview_token(data['token'])
    for count in data['counts'].values():
        s.number(count)
    with budget(db) as deadline:
        result, scopes, fingerprint = _measure(db, request, deadline)
        s.require(fingerprint == expected == read_preview_token(data['token']),
                  '清理预览已过期或数据已变化，请重新预览后确认')
        s.require(data['counts'] == result['counts'], '历史数据已变化，请重新预览')
        deleted = dict.fromkeys(result['counts'], 0)
        for table, _, where, args in scopes:
            check_deadline(db, deadline)
            deleted[table] += db.execute(f'DELETE FROM {table} WHERE {where}', args).rowcount
        s.require(deleted == result['counts'], '历史数据已变化，请重新预览')
        # History is independent of live observation windows and work queues.
        check_deadline(db, deadline)
        s.log(db, f"清除历史 · {request['mode']} · 节点 #{request['node']} · "
                  f"[{request['start']}, {request['before']}) · {sum(deleted.values())} 条")
    return dict(deleted=deleted)
