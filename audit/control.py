"""Manual, identity-bound Incus commands. All mutations use the store's write transaction."""
import json
from uuid import UUID, uuid4

from . import store as s

TTL = 300
ACK_GRACE = 300
RETENTION = 30 * 86400
# Only known, non-sensitive codes are persisted; never expose raw Incus output in the dashboard.
ERROR_CODES = frozenset({
    'agent_error', 'unsupported', 'not_capable', 'not_eligible', 'not_found',
    'uuid_mismatch', 'identity_changed', 'invalid_command', 'expired', 'state_changed',
    'incus_error', 'execution_failed', 'stop_failed', 'ban_failed', 'unban_failed',
    'protection_failed', 'marker_conflict', 'not_managed', 'conflict', 'busy', 'failed',
    'control_disabled', 'not_reported', 'unknown_member', 'identity_mismatch', 'not_local',
    'ineligible', 'missing_etag', 'invalid_operation', 'operation_failed', 'operation_timeout',
    'ownership_conflict', 'external_protection', 'unknown_start_time', 'state_conflict',
    'stop_not_confirmed', 'release_not_confirmed', 'resume_skipped', 'resume_not_confirmed',
    'config_changed', 'incus_rejected', 'incus_unavailable',
    'auto_ban_disabled', 'snapshot_failed', 'snapshot_conflict', 'snapshot_unconfirmed',
    'snapshot_unsupported', 'snapshot_missing', 'snapshot_cleanup_failed',
    'snapshot_inventory_unavailable', 'snapshot_budget_exhausted', 'policy_changed', 'node_rebound', 'cancelled', 'history_purged',
})


def identity(value):
    """Canonical UUID, or None if missing/malformed. Do not accept alternate UUID encodings."""
    if not isinstance(value, str) or len(value) != 36:
        return None
    try:
        parsed = UUID(value)
    except ValueError:
        return None
    return str(parsed) if parsed.int and str(parsed) == value.lower() else None


def clean(raw, row):
    """Old reports remain valid; capability requires an explicit state and usable identity."""
    uuid = identity(raw.get('uuid'))
    if uuid:
        row['uuid'] = uuid
    for key in ('ban', 'ban_capable'):
        if key in raw:
            s.require(type(raw[key]) is bool)
    if 'ban' in raw:
        row['ban'] = raw['ban']
    row['ban_capable'] = bool(uuid and 'ban' in raw and raw.get('ban_capable') is True)


def target_of(row):
    return row['project'] + '/' + row['name']


def summary(row, ts):
    status = row['status']
    if status == 'pending':
        if row['expires'] <= ts:
            status = 'expired'
        elif row['delivered'] is not None:
            status = 'sent'
    elif status == 'cancelled':
        # Cancellation is terminal and actionable in the UI; retain its distinct internal
        # state so a subsequently received result can never revive a cancelled command.
        status = 'failed'
    return dict(id=row['id'], action=row['action'], status=status,
                error=row['error'], expires=row['expires'])


def expire(db, ts):
    db.execute("UPDATE commands SET status='expired',finished=expires WHERE status='pending' AND expires<=?", (ts,))


def enqueue(db, data):
    """An explicit admin decision, never an incident/alert side effect. Return the task summary."""
    from . import remote_backup
    s.require(set(data) == {'id', 'target', 'uuid', 'action', 'confirm'})
    node_id = s.number(data['id'], 1)
    target = s.text(data['target'], 257)
    s.require(data['confirm'] == target, '请输入完整实例名称确认操作')
    uuid = identity(data['uuid'])
    s.require(uuid, '实例标识无效，请刷新页面')
    action = data['action']
    s.require(action in ('ban', 'unban'))
    ts = s.now()
    node = db.execute('SELECT * FROM nodes WHERE id=?', (node_id,)).fetchone()
    s.require(node and s.online(node, ts), '节点不存在或已离线')
    s.require(not remote_backup.instance_busy(db, node_id, ts), '节点已有待处理的业务备份或恢复')
    rows = json.loads(node['snapshot'])
    instance = next((r for r in rows if target_of(r) == target), None)
    s.require(instance and instance.get('uuid') == uuid, '实例已变更，请刷新页面')
    s.require(instance.get('ban_capable') is True and type(instance.get('ban')) is bool,
              '当前 Agent 或实例不支持封禁操作')
    s.require(sum(r.get('uuid') == uuid for r in rows) == 1, '实例标识不唯一')
    s.require(instance['ban'] != (action == 'ban'), '实例已处于目标状态')
    expire(db, ts)
    s.require(not db.execute("SELECT 1 FROM commands WHERE node=? AND (target=? OR uuid=?) AND status='pending'",
                             (node_id, target, uuid)).fetchone(), '实例已有待执行操作')
    ident = str(uuid4())
    # At the largest heartbeat interval, allow a little scheduling/network jitter.
    expires = ts + max(TTL, node['interval'] + 30)
    db.execute('INSERT INTO commands(id,node,target,uuid,action,status,created,expires) VALUES(?,?,?,?,?,?,?,?)',
               (ident, node_id, target, uuid, action, 'pending', ts, expires))
    s.log(db, f"手动{'封禁' if action == 'ban' else '解封'}请求 · {node['name']} · {target}")
    return dict(id=ident, action=action, status='pending', error=None, expires=expires)


def dispatch(db, node, rows, *, deliver=True, auto_fresh=False, auto_first=(), allow_auto=True):
    """Revalidate against this report before sending; keep the same ID until an acknowledgement."""
    from . import abuse, maintenance
    ts = s.now()
    expire(db, ts)
    held = maintenance.enforce(db, node, ts)
    by_target = {target_of(r): r for r in rows}
    counts = {}
    for r in rows:
        uuid = r.get('uuid')
        if uuid:
            counts[uuid] = counts.get(uuid, 0) + 1
    command = None
    for task in db.execute("SELECT * FROM commands WHERE node=? AND status='pending' "
                           "ORDER BY CASE WHEN action='auto_ban' THEN 1 ELSE 0 END,seq", (node,)).fetchall():
        automatic = task['action'] == 'auto_ban'
        extra = {}
        if automatic:
            # A policy or hold may prevent retries without closing the result
            # channel for an already delivered ID.
            if not allow_auto or not auto_fresh or maintenance.is_held(held, task['target'], task['uuid']):
                continue
            # First delivery requires proof from this transaction. A stale
            # or unrelated task cannot borrow the node's successful heartbeat.
            if task['delivered'] is None and task['id'] not in auto_first:
                continue
            extra = abuse.dispatch_info(db, task)
            if extra is None:
                if task['delivered'] is None:
                    db.execute("UPDATE commands SET status='cancelled',error='policy_changed',finished=? WHERE id=?", (ts, task['id']))
                continue
        instance = by_target.get(task['target'])
        error = None
        if not instance or instance.get('uuid') != task['uuid'] or counts.get(task['uuid']) != 1:
            error = 'identity_changed'
        elif instance.get('ban_capable') is not True or (automatic and instance.get('auto_ban_capable') is not True):
            error = 'not_capable'
        elif task['delivered'] is None and (instance['ban'] == (task['action'] in ('ban','auto_ban')) or
                                             (automatic and instance['status'] != 'Running')):
            error = 'state_changed'
        if error:
            if automatic and task['delivered'] is not None:
                # The Agent could already have taken a snapshot or stopped the
                # instance; do not retry, but allow its in-flight result.
                db.execute('UPDATE abuse_cases SET dispatch_allowed=0 WHERE id=?', (task['id'],))
            else:
                db.execute("UPDATE commands SET status='cancelled',error=?,finished=? WHERE id=?", (error, ts, task['id']))
        elif deliver and command is None:
            if automatic and task['delivered'] is None:
                abuse.reset_observations(db, task['node'], task['uuid'])
            # A delivered task might already have changed the state; repeat the same command
            # rather than infer success from the snapshot or issue a different command ID.
            db.execute('UPDATE commands SET delivered=coalesce(delivered,?) WHERE id=?', (ts, task['id']))
            command = dict(id=task['id'], project=instance['project'], name=instance['name'],
                           uuid=task['uuid'], action=task['action'], expires=task['expires'], **extra)
            if automatic:
                abuse.sent(db, task['id'])
    if allow_auto:
        abuse.reconcile(db, ts, node)
    return command


def result(db, token, data, *, allow_auto=True):
    """Agent acknowledgement. Only the current enrollment and a delivered task can match."""
    node = db.execute('SELECT id,name,host_epoch FROM nodes WHERE hash=?', (s.digest(token),)).fetchone()
    if not node:
        raise s.Denied
    s.require({'id', 'ok'} <= data.keys() and type(data['ok']) is bool)
    ident = identity(data['id'])
    s.require(ident)
    task = db.execute('SELECT * FROM commands WHERE id=? AND node=?', (ident, node['id'])).fetchone()
    if not task:
        raise s.Denied  # do not expose whether another node owns the ID
    s.require(task['delivered'] is not None, '操作尚未下发')
    from . import abuse, maintenance
    automatic = task['action'] == 'auto_ban'
    if automatic and not allow_auto:
        raise s.Denied
    if not automatic:
        s.require(set(data) <= {'id','ok','error'})
    else:
        s.require(set(data) <= {'id','ok','error','snapshot','evidence','inspection_error'})
    raw = data.get('error')
    if raw is not None:
        s.require(isinstance(raw, str) and len(raw) <= 128 and (not raw or raw.isprintable()))
    if data['ok']:
        s.require(not raw)
        status, error = 'succeeded', None
    else:
        status, error = 'failed', raw if raw in ERROR_CODES else 'agent_error'
    if task['status'] in ('succeeded', 'failed'):
        s.require((task['status'], task['error']) == (status, error), '操作结果已记录')
        return {'ok': True}  # duplicate is safe even if the original response was lost
    ts = s.now()
    s.require(task['status'] in ('pending', 'expired') and ts < task['expires'] + ACK_GRACE,
              '操作已取消或超过结果接收期限')
    details = abuse.validate_result(db, task, data, ts) if automatic else None
    db.execute('UPDATE commands SET status=?,error=?,finished=? WHERE id=?', (status, error, ts, ident))
    if automatic:
        abuse.finish(db, task, node['name'], status, error, ts, details)
    else:
        if task['action'] == 'unban' and data['ok']:
            maintenance.after_unban(db, task, node['host_epoch'], ts)
        s.log(db, f"手动操作{'成功' if data['ok'] else '失败'} · {node['name']} · {task['target']} · {task['action']}")
    return {'ok': True}


def clear_node(db, node):
    # Deleting all history also prevents a reused SQLite node ID from inheriting commands.
    db.execute('DELETE FROM commands WHERE node=?', (node,))


def maintain(db, ts):
    expire(db, ts)
    db.execute("DELETE FROM commands WHERE finished<?", (ts - RETENTION,))


def enrich(db, nodes, ts):
    latest = {(r['node'], r['target'], r['uuid']): r for r in db.execute('''
        SELECT id,node,target,uuid,action,status,error,expires,delivered FROM (
            SELECT id,node,target,uuid,action,status,error,expires,delivered,
                   ROW_NUMBER() OVER(PARTITION BY node,target,uuid ORDER BY seq DESC) AS command_rank
            FROM commands
        ) AS ranked WHERE command_rank=1''')}
    for node in nodes:
        for r in node['instances']:
            r.setdefault('ban_capable', False)
            task = latest.get((node['id'], target_of(r), r.get('uuid')))
            if task:
                r['control'] = summary(task, ts)
