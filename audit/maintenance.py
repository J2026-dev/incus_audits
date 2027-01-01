"""Local, enrollment-bound pauses for automatic abuse actions only."""
import json
from collections import Counter
from uuid import uuid4

from . import control, store as s

UNBAN_HOLD_SECONDS = 30 * 60
NODE_SCOPE = ('', '')  # Non-null key for the node-wide scope in SQLite and PostgreSQL.
SCHEMA = '''
CREATE TABLE IF NOT EXISTS maintenance_holds(node INTEGER NOT NULL,epoch TEXT NOT NULL,
 target TEXT NOT NULL,uuid TEXT NOT NULL,source TEXT NOT NULL,reason TEXT NOT NULL,
 created INTEGER NOT NULL,until_ts INTEGER NOT NULL, PRIMARY KEY(node,epoch,target,uuid,source));
CREATE INDEX IF NOT EXISTS maintenance_holds_expiry ON maintenance_holds(until_ts);
CREATE TABLE IF NOT EXISTS maintenance_boundaries(node INTEGER NOT NULL,epoch TEXT NOT NULL,
 target TEXT NOT NULL,uuid TEXT NOT NULL,ended BIGINT NOT NULL, PRIMARY KEY(node,epoch,target,uuid));
CREATE INDEX IF NOT EXISTS maintenance_boundaries_expiry ON maintenance_boundaries(ended);
'''


def _valid_instances(rows):
    uuids = Counter(r['uuid'] for r in rows if r.get('uuid'))
    targets = Counter(control.target_of(r) for r in rows)
    return {(control.target_of(r), r['uuid']) for r in rows
            if r.get('uuid') and uuids[r['uuid']] == targets[control.target_of(r)] == 1}


def _active(db, ts, node=None):
    query = ('SELECT m.* FROM maintenance_holds m JOIN nodes n ON n.id=m.node AND n.host_epoch=m.epoch '
             'WHERE m.until_ts>?')
    if node is not None:
        query += ' AND m.node=?'
    return db.execute(query, (ts,) if node is None else (ts, node))


def active_scopes(db, node, ts):
    """Scope keys only; do not pass administrator text into decision/dispatch data."""
    return {(r['target'], r['uuid']) for r in _active(db, ts, node)}


def observation_boundaries(db, node, ts):
    """Use the same cutoff before and after periodic hold cleanup."""
    rows = db.execute('SELECT h.target,h.uuid,MAX(h.ended) AS ended FROM ('
                      'SELECT node,epoch,target,uuid,ended FROM maintenance_boundaries WHERE node=? '
                      'UNION ALL SELECT node,epoch,target,uuid,until_ts FROM maintenance_holds '
                      'WHERE node=? AND until_ts<=?) h JOIN nodes n ON n.id=h.node AND n.host_epoch=h.epoch '
                      'GROUP BY h.target,h.uuid', (node, node, ts))
    return {(r['target'], r['uuid']): r['ended'] for r in rows}


def observation_after(boundaries, target, uuid):
    return max(boundaries.get(NODE_SCOPE, 0), boundaries.get((target, uuid), 0))


_KEEP_LATEST = (' ON CONFLICT(node,epoch,target,uuid) DO UPDATE SET ended=excluded.ended '
                'WHERE maintenance_boundaries.ended<excluded.ended')


def is_held(scopes, target, uuid):
    return NODE_SCOPE in scopes or (target, uuid) in scopes


def enforce(db, node, ts):
    """Drop held evidence and reservations; never cancel or rewrite a delivered command."""
    scopes = active_scopes(db, node, ts)
    if not scopes:
        return scopes

    def match(table):
        # Table names here are fixed, never supplied by the caller. Match the
        # target as well as UUID so a different incarnation is not affected.
        return f'''{table}.node=? AND EXISTS (
            SELECT 1 FROM maintenance_holds m JOIN nodes n ON n.id=m.node AND n.host_epoch=m.epoch
            WHERE m.node={table}.node AND m.until_ts>? AND
                ((m.target='' AND m.uuid='') OR (m.target={table}.target AND m.uuid={table}.uuid)))'''

    args = (node, ts)
    db.execute('DELETE FROM abuse_observations WHERE ' + match('abuse_observations'), args)
    db.execute("UPDATE commands SET status='cancelled',error='maintenance_hold',finished=? WHERE action='auto_ban' "
               "AND status='pending' AND delivered IS NULL AND expires>? AND " + match('commands'), (ts, ts, *args))
    db.execute("UPDATE abuse_cases SET dispatch_allowed=0 WHERE status IN ('pending','sent') AND dispatch_allowed<>0 AND "
               + match('abuse_cases'), args)
    # Reconcile just the reservations we stopped, without touching unrelated
    # cases or calling the existing expiry/notification path from configure.
    db.execute("UPDATE abuse_cases SET status='cancelled',error='maintenance_hold',finished=?,"
               "ai_status=CASE WHEN ai_status='disabled' THEN 'disabled' ELSE 'unavailable' END "
               "WHERE status IN ('pending','sent') AND " + match('abuse_cases') + " AND EXISTS ("
               "SELECT 1 FROM commands c WHERE c.id=abuse_cases.id AND c.node=abuse_cases.node "
               "AND c.target=abuse_cases.target AND c.uuid=abuse_cases.uuid AND c.action='auto_ban' "
               "AND c.status='cancelled' AND c.error='maintenance_hold' AND c.delivered IS NULL)", (ts, *args))
    return scopes


def _save(db, node, epoch, key, source, reason, ts, until):
    db.execute('INSERT INTO maintenance_holds(node,epoch,target,uuid,source,reason,created,until_ts) '
               'VALUES(?,?,?,?,?,?,?,?) ON CONFLICT(node,epoch,target,uuid,source) DO UPDATE '
               'SET reason=excluded.reason,created=excluded.created,until_ts=excluded.until_ts',
               (node, epoch, *key, source, reason, ts, until))
    enforce(db, node, ts)


def _ensure_epoch(db, node, epoch):
    if not epoch:
        epoch = str(uuid4())
        db.execute('UPDATE nodes SET host_epoch=? WHERE id=?', (epoch, node))
    return epoch


def configure(db, data):
    """Authenticated admin POST handler; caller owns auth and the write transaction."""
    s.require(isinstance(data, dict) and set(data) == {'node', 'target', 'uuid', 'minutes', 'reason'})
    ident = s.number(data['node'], 1)
    minutes = s.number(data['minutes'], 0, 1440)
    reason = data['reason']
    s.require(isinstance(reason, str) and len(reason) <= 256 and (not reason or reason.isprintable()))
    s.require(not minutes or reason.strip(), '请填写维护原因')
    node = db.execute('SELECT id,host_epoch,snapshot FROM nodes WHERE id=?', (ident,)).fetchone()
    s.require(node, '节点不存在')
    ts = s.now()
    epoch = node['host_epoch']
    target, uuid = data['target'], data['uuid']
    if target is None and uuid is None:
        key = NODE_SCOPE
        if minutes:
            # Allow preparation before the first heartbeat, without making a
            # null epoch a wildcard. Host history will use this same epoch.
            epoch = _ensure_epoch(db, ident, epoch)
    else:
        target, uuid = s.text(target, 257), control.identity(uuid)
        key = (target, uuid)
        s.require(epoch and key in _valid_instances(json.loads(node['snapshot'] or '[]')),
                  '实例或节点标识已变更，请刷新页面')
    if minutes:
        _save(db, ident, epoch, key, 'admin', reason, ts, ts + minutes * 60)
    elif epoch:
        enforce(db, ident, ts)
        db.execute("INSERT INTO maintenance_boundaries(node,epoch,target,uuid,ended) "
                   "SELECT node,epoch,target,uuid,CASE WHEN until_ts<? THEN until_ts ELSE ? END "
                   "FROM maintenance_holds WHERE node=? AND epoch=? AND target=? AND uuid=? AND source='admin'"
                   + _KEEP_LATEST, (ts, ts, ident, epoch, *key))
        db.execute("DELETE FROM maintenance_holds WHERE node=? AND epoch=? AND target=? AND uuid=? AND source='admin'",
                   (ident, epoch, *key))
    # Keep free text in the admin-only hold record, not in shared logs/cases.
    s.log(db, f"{'设置' if minutes else '清除'}维护暂停 · #{ident}" + (f' · {target}' if target else ''))
    return {'ok': True}


def after_unban(db, task, epoch, ts):
    """Only the first accepted successful ACK calls this (not a retry)."""
    # Dispatch already validated this exact pair. A late ACK for a vanished
    # instance must not protect its replacement under the same name. Rebinding
    # removes old commands as well as changing the authenticating token.
    epoch = _ensure_epoch(db, task['node'], epoch)  # Includes legacy enrollments.
    _save(db, task['node'], epoch, (task['target'], task['uuid']), 'unban',
          '手动解封后的自动封禁保护', ts, ts + UNBAN_HOLD_SECONDS)


def clear_node(db, node):
    db.execute('DELETE FROM maintenance_holds WHERE node=?', (node,))
    db.execute('DELETE FROM maintenance_boundaries WHERE node=?', (node,))


def maintain(db, ts):
    from . import abuse
    # A cutoff is no longer relevant once it cannot intersect a retained
    # decision window (including maximum accepted heartbeat delay).
    cutoff = ts - abuse.MAX_WINDOW * 60 - 120
    db.execute('INSERT INTO maintenance_boundaries(node,epoch,target,uuid,ended) '
               'SELECT m.node,m.epoch,m.target,m.uuid,MAX(m.until_ts) FROM maintenance_holds m '
               'JOIN nodes n ON n.id=m.node AND n.host_epoch=m.epoch WHERE m.until_ts>? AND m.until_ts<=? '
               'GROUP BY m.node,m.epoch,m.target,m.uuid' + _KEEP_LATEST, (cutoff, ts))
    db.execute('DELETE FROM maintenance_boundaries WHERE ended<=? OR NOT EXISTS ('
               'SELECT 1 FROM nodes n WHERE n.id=maintenance_boundaries.node AND n.host_epoch=maintenance_boundaries.epoch)',
               (cutoff,))
    db.execute('DELETE FROM maintenance_holds WHERE until_ts<=? OR NOT EXISTS ('
               'SELECT 1 FROM nodes n WHERE n.id=maintenance_holds.node AND n.host_epoch=maintenance_holds.epoch)', (ts,))


def enrich(db, nodes, ts):
    """Admin dashboard only; keep the independently clearable admin expiry visible."""
    by_scope = {}
    for r in _active(db, ts):
        key = (r['node'], r['target'], r['uuid'])
        by_scope.setdefault(key, {})[r['source']] = dict(until=r['until_ts'], reason=r['reason'], source=r['source'])
    holds = {}
    for key, sources in by_scope.items():
        latest = max(sources.values(), key=lambda h: (h['until'], h['source'] == 'admin'))
        holds[key] = dict(latest, admin_until=sources.get('admin', {}).get('until'),
                          unban_until=sources.get('unban', {}).get('until'))
    for node in nodes:
        ident = node['id']
        node['maintenance'] = holds.get((ident, *NODE_SCOPE))
        valid = _valid_instances(node['instances'])
        for row in node['instances']:
            key = (control.target_of(row), row.get('uuid'))
            row['maintenance'] = holds.get((ident, *key)) if key in valid else None
