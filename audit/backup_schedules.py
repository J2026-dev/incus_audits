"""UTC business-backup plans; dispatch only through the existing host Worker.

Integration contract
--------------------
* Add SCHEMA to store initialization. EXCLUDE_TABLE_DATA must be excluded from
  both database exports; restored legacy copies must be cleared/disabled.
* All mutations require the caller's existing database WRITE transaction (the
  SQLite BEGIN IMMEDIATE / PostgreSQL advisory transaction lock). No threads,
  commits, network calls, tenant commands or backup retention actions live here.
* configure's actor is a trusted authenticated administrator username, NOT a JSON
  field. The controller must also enforce its normal backup permission/CSRF rules.
* Call tick from Services. Call reconcile in the SAME write transaction BEFORE
  remote_backup.claim, so revocation/window expiry cannot race task delivery.
  Call clear_owner synchronously on administrator deletion/backup revocation and
  clear_node on node deletion/rebinding. Already claimed jobs cannot be recalled.
* A maintenance window limits START/claim, not backup duration. There is exactly
  one dispatch attempt per UTC slot, including offline/busy skips. Enable/edit
  schedules strictly after the current/high-water timestamp; never catch up.
"""
import json
from datetime import datetime, timedelta, timezone
from uuid import uuid4

from . import administrators, control, remote_backup, operations, store as s

MAX_PLANS = 100
SLOT_RETENTION_SECONDS = 30 * 86400
MAX_TS = 253401609599  # Leave eight days for a future slot within datetime's range.
EPOCH = datetime(1970, 1, 1, tzinfo=timezone.utc)
EXCLUDE_TABLE_DATA = ('backup_schedules', 'backup_schedule_slots')
SCHEMA = '''
CREATE TABLE IF NOT EXISTS backup_schedules(
 id TEXT PRIMARY KEY NOT NULL,node INTEGER NOT NULL,node_hash TEXT NOT NULL,
 target TEXT NOT NULL,uuid TEXT NOT NULL,owner TEXT NOT NULL,
 enabled INTEGER NOT NULL CHECK(enabled IN (0,1)),cadence TEXT NOT NULL,
 weekday INTEGER,hour INTEGER NOT NULL,minute INTEGER NOT NULL,
 window_minutes INTEGER NOT NULL,allow_stop INTEGER NOT NULL CHECK(allow_stop IN (0,1)),
 created BIGINT NOT NULL,updated BIGINT NOT NULL,next_at BIGINT NOT NULL,
 checked_at BIGINT NOT NULL,disabled_reason TEXT);
CREATE INDEX IF NOT EXISTS backup_schedules_node ON backup_schedules(node);
CREATE INDEX IF NOT EXISTS backup_schedules_owner ON backup_schedules(owner);
CREATE TABLE IF NOT EXISTS backup_schedule_slots(
 plan TEXT NOT NULL,slot BIGINT NOT NULL,cycle TEXT NOT NULL,observed BIGINT NOT NULL,
 outcome TEXT NOT NULL,reason TEXT,job TEXT UNIQUE,PRIMARY KEY(plan,slot));
CREATE UNIQUE INDEX IF NOT EXISTS backup_schedule_slots_cycle ON backup_schedule_slots(plan,cycle);
CREATE INDEX IF NOT EXISTS backup_schedule_slots_observed ON backup_schedule_slots(observed);
'''


def _time(value):
    return s.number(value, 0, MAX_TS)


def _next(cadence, weekday, hour, minute, after):
    """The next nominal UTC slot, strictly after a high-water timestamp."""
    current = EPOCH + timedelta(seconds=after)
    candidate = current.replace(hour=hour, minute=minute, second=0, microsecond=0)
    if cadence == 'weekly':
        candidate += timedelta(days=(weekday - candidate.weekday()) % 7)
    if candidate <= current:
        candidate += timedelta(days=7 if cadence == 'weekly' else 1)
    return int((candidate - EPOCH).total_seconds())


def _cycle(plan, slot):
    """Editing the nominal hour/weekday cannot buy a second try this period."""
    day = (EPOCH + timedelta(seconds=slot)).date()
    if plan['cadence'] == 'weekly':
        day -= timedelta(days=day.weekday())  # UTC ISO week, Monday anchor.
    return plan['cadence'] + ':' + day.isoformat()


def _next_available(db, ident, cadence, weekday, hour, minute, after):
    candidate = _next(cadence, weekday, hour, minute, after)
    while db.execute('SELECT 1 FROM backup_schedule_slots WHERE plan=? AND cycle=?',
                     (ident, _cycle({'cadence': cadence}, candidate))).fetchone():
        candidate = _next(cadence, weekday, hour, minute, candidate)
    return candidate


def _actor(db, name):
    row = administrators.account(db, administrators.username(name))
    if row is None:
        raise administrators.Forbidden
    administrators.authorize(row, 'backup')
    return row


def _instance(node, target, uuid):
    # Reject both duplicate UUIDs and duplicate names, not just the first match.
    try:
        rows = json.loads(node['snapshot'])
        if (type(rows) is not list or any(type(r) is not dict for r in rows) or
                sum(r.get('uuid') == uuid for r in rows) != 1 or
                sum(control.target_of(r) == target for r in rows) != 1):
            return None
        return next((r for r in rows if control.target_of(r) == target and r.get('uuid') == uuid), None)
    except (ValueError, TypeError, KeyError, RecursionError):
        return None


def _invalid(db, plan, ts):
    owner = db.execute('SELECT superuser,permissions FROM administrators WHERE id=?', (plan['owner'],)).fetchone()
    try:
        if owner is None:
            return 'owner_revoked'
        administrators.authorize(owner, 'backup')
    except (administrators.Forbidden, ValueError, TypeError):
        return 'owner_revoked'
    node = db.execute('SELECT * FROM nodes WHERE id=?', (plan['node'],)).fetchone()
    if node is None:
        return 'node_removed'
    if node['hash'] != plan['node_hash']:
        return 'node_rebound'
    if remote_backup._rebind_pending(db, node, ts):
        return 'rebind_pending'
    if _instance(node, plan['target'], plan['uuid']) is None:
        return 'identity_changed'
    return None


def _cancel_job(db, job, reason, ts):
    changed = db.execute("UPDATE remote_backup_jobs SET status='failed',finished=?,error='preflight' "
                         "WHERE id=? AND status='pending' AND claimed IS NULL", (ts, job)).rowcount
    if changed:
        db.execute("UPDATE backup_schedule_slots SET outcome='cancelled',reason=? WHERE job=?", (reason, job))
    return changed


def _cancel_pending(db, plan, reason, ts):
    rows = db.execute("SELECT j.id FROM remote_backup_jobs j JOIN backup_schedule_slots b ON b.job=j.id "
                      "WHERE b.plan=? AND j.status='pending' AND j.claimed IS NULL", (plan,)).fetchall()
    return sum(_cancel_job(db, row['id'], reason, ts) for row in rows)


def cancel_rollback(db, job, ts):
    """Only a schedule consumes its slot on rollback; manual jobs keep their TTL."""
    if db.execute('SELECT 1 FROM backup_schedule_slots WHERE job=?', (job,)).fetchone():
        _cancel_job(db, job, 'clock_rollback', ts)


def _disable(db, plan, reason, ts):
    db.execute('UPDATE backup_schedules SET enabled=0,disabled_reason=?,updated=? WHERE id=?',
               (reason, ts, plan['id']))
    return _cancel_pending(db, plan['id'], reason, ts)


def reconcile(db, ts):
    """Revoke stale authority/pending tasks, never dispatch; also run before claim."""
    ts = _time(ts)
    disabled = 0
    # Use the same terminal transition and outbox path as backup maintenance.
    cancelled = remote_backup._expire_pending(db, ts, scheduled_only=True)
    for plan in db.execute('SELECT * FROM backup_schedules ORDER BY id').fetchall():
        reason = _invalid(db, plan, ts) if plan['enabled'] else (plan['disabled_reason'] or 'disabled')
        if reason:
            if plan['enabled']:
                cancelled += _disable(db, plan, reason, ts)
                disabled += 1
            else:
                cancelled += _cancel_pending(db, plan['id'], reason, ts)
            continue
        # Expiry was handled above; a future-created task must also be revoked.
        jobs = db.execute("SELECT j.id FROM remote_backup_jobs j "
                          "JOIN backup_schedule_slots b ON b.job=j.id WHERE b.plan=? "
                          "AND j.status='pending' AND j.claimed IS NULL AND (j.created>? OR b.slot>?)",
                          (plan['id'], ts, ts)).fetchall()
        cancelled += sum(_cancel_job(db, job['id'], 'clock_rollback', ts) for job in jobs)
    return dict(disabled=disabled, cancelled=cancelled)


def _retired_fields(db, plan):
    """Never attribute an old plan to a new host with the same numeric ID."""
    node = db.execute('SELECT hash FROM nodes WHERE id=?', (plan['node'],)).fetchone()
    if node is not None:
        return {'binding_changed': True} if node['hash'] != plan['node_hash'] else {}
    if plan['enabled'] != 0:
        return {}
    if db.execute('SELECT 1 FROM backup_schedule_slots b JOIN remote_backup_jobs j ON j.id=b.job '
                  "WHERE b.plan=? AND j.status IN ('pending','claimed') LIMIT 1", (plan['id'],)).fetchone():
        return {}
    # Bind the full stored plan (including the original generation), not the
    # projected label or timestamp alone: two plans can share both in one second.
    revision = s.digest('orphan-schedule-v1:' + json.dumps(dict(plan), sort_keys=True, separators=(',', ':')))
    return {'orphan_revision': revision}


def matches_orphan_delete(db, data):
    """Recheck under the same write transaction as configure/delete."""
    s.require(set(data) == {'action', 'node', 'id', 'confirm', 'orphan_revision'} and data['action'] == 'delete')
    ident = control.identity(data['id'])
    node = s.number(data['node'], 1)
    if not ident or type(data['orphan_revision']) is not str:
        return False
    plan = db.execute('SELECT * FROM backup_schedules WHERE id=? AND node=?', (ident, node)).fetchone()
    return plan is not None and _retired_fields(db, plan).get('orphan_revision') == data['orphan_revision']


def _public(db, plan, ts):
    invalid = _invalid(db, plan, ts) if plan['enabled'] else plan['disabled_reason']
    enabled = bool(plan['enabled']) and not invalid
    owner = db.execute('SELECT username FROM administrators WHERE id=?', (plan['owner'],)).fetchone()
    latest = db.execute('SELECT * FROM backup_schedule_slots WHERE plan=? ORDER BY slot DESC LIMIT 1',
                        (plan['id'],)).fetchone()
    result = None
    if latest:
        result = {key: latest[key] for key in ('slot', 'observed', 'outcome', 'reason')}
        result['job'] = None
        if latest['job']:
            job = db.execute('SELECT * FROM remote_backup_jobs WHERE id=?', (latest['job'],)).fetchone()
            result['job'] = (remote_backup._summary(job, ts) if job else
                             dict(id=latest['job'], status='unavailable'))
            if result['outcome'] == 'queued' and result['reason'] is None and result['job']['status'] == 'expired':
                result.update(outcome='cancelled', reason='window_closed')
    next_at = plan['next_at'] if enabled else None
    row = dict(id=plan['id'], node=plan['node'], target=plan['target'], uuid=plan['uuid'],
                owner=owner['username'] if owner else None, enabled=enabled, disabled_reason=invalid,
                cadence=plan['cadence'], weekday=plan['weekday'], hour=plan['hour'], minute=plan['minute'],
                window_minutes=plan['window_minutes'], allow_stop=bool(plan['allow_stop']),
                created=plan['created'], updated=plan['updated'], next_at=next_at,
                next_utc=(EPOCH + timedelta(seconds=next_at)).isoformat().replace('+00:00', 'Z')
                if next_at is not None else None, latest=result)
    if not enabled:
        row.update(_retired_fields(db, plan))
    return row


def listing(db, data):
    """Read only. data is {} or {'node': None/positive-int}; at most 100 rows."""
    s.require(type(data) is dict and set(data) <= {'node'})
    node = data.get('node')
    if node is not None:
        s.number(node, 1)
    rows = db.execute('SELECT * FROM backup_schedules' + (' WHERE node=?' if node is not None else '') +
                      ' ORDER BY created,id', (node,) if node is not None else ()).fetchall()
    ts = _time(s.now())
    return dict(generated_at=ts, timezone='UTC', max_plans=MAX_PLANS,
                rows=[_public(db, row, ts) for row in rows])


def configure(db, data, *, actor):
    """Full replacement, not PATCH; authorized editor becomes the plan's owner.

    Create fields: action='create', node, target, uuid, cadence='daily'/'weekly',
    weekday=None (daily) or 0..6 (Monday..Sunday), hour=0..23, minute=0..59,
    window_minutes=1..60, allow_stop=bool, confirm=full target; enabled is optional
    and defaults to False. Update uses action='update' plus id and the same fields.
    Delete accepts exactly action='delete', node, id, confirm=full target.
    Update/delete node must match the existing plan (no cross-node moves).
    A running instance requires explicit allow_stop even when preparing a plan.
    Disabling an unchanged existing target needs no live host observation and
    never refreshes its bound pairing hash.
    No generic management_revision is used as a pairing/authority generation.
    """
    actor_id = _actor(db, actor)['id']
    s.require(type(data) is dict)
    action = data.get('action')
    s.require(type(action) is str and action in ('create', 'update', 'delete'))
    plan = None
    if action != 'create':
        ident = control.identity(data.get('id'))
        s.require(ident, '计划标识无效')
        plan = db.execute('SELECT * FROM backup_schedules WHERE id=?', (ident,)).fetchone()
        s.require(plan, '备份计划不存在')
        s.require(s.number(data.get('node'), 1) == plan['node'], '计划不属于此节点')
    ts = _time(s.now())
    if action == 'delete':
        s.require(set(data) == {'action', 'node', 'id', 'confirm'} and data['confirm'] == plan['target'],
                  '请输入完整实例名称确认删除计划')
        _cancel_pending(db, ident, 'plan_deleted', ts)
        db.execute('DELETE FROM backup_schedule_slots WHERE plan=?', (ident,))
        db.execute('DELETE FROM backup_schedules WHERE id=?', (ident,))
        s.log(db, f'删除业务备份计划 · {plan["target"]}')
        return dict(ok=True, id=ident)

    fields = {'action', 'node', 'target', 'uuid', 'cadence', 'weekday', 'hour', 'minute',
              'window_minutes', 'allow_stop', 'confirm'} | ({'id'} if action == 'update' else set())
    s.require(set(data) in (fields, fields | {'enabled'}))
    node_id = s.number(data['node'], 1)
    target = s.text(data['target'], 257)
    parts = target.split('/')
    s.require(len(parts) == 2 and all(remote_backup.NAME.fullmatch(p) and '..' not in p for p in parts))
    uuid = control.identity(data['uuid'])
    s.require(uuid and data['confirm'] == target, '请输入完整实例名称确认备份计划')
    enabled, allow_stop = data.get('enabled', False), data['allow_stop']
    s.require(type(enabled) is bool and type(allow_stop) is bool)
    cadence, weekday = data['cadence'], data['weekday']
    s.require(type(cadence) is str and cadence in ('daily', 'weekly'))
    if cadence == 'daily':
        s.require(weekday is None)
    else:
        s.number(weekday, 0, 6)
    hour, minute = s.number(data['hour'], 0, 23), s.number(data['minute'], 0, 59)
    window = s.number(data['window_minutes'], 1, 60)
    node = db.execute('SELECT * FROM nodes WHERE id=?', (node_id,)).fetchone()
    disable_existing = (plan is not None and not enabled and
                        (target, uuid) == (plan['target'], plan['uuid']))
    if plan is not None and node is not None and node['hash'] != plan['node_hash']:
        # A replacement host gets a new plan and explicit consent, never an
        # edit of the retired binding. Allow withdrawing still-active consent.
        s.require(plan['enabled'] and disable_existing, '原节点绑定已变更，请删除旧计划并重新创建')
    if disable_existing:
        # Turning OFF existing authority must remain possible during outages,
        # host replacement or node removal. It grants no new identity binding.
        node_hash = plan['node_hash']
    else:
        s.require(node and node['hash'] and remote_backup._current(node, ts) and
                  not remote_backup._rebind_pending(db, node, ts), '节点无近期上报或正在重新绑定')
        instance = _instance(node, target, uuid)
        s.require(instance and remote_backup._eligible(instance, allow_stop),
                  '实例不可备份；若正在运行，必须明确同意暂时停机')
        node_hash = node['hash']
    # Worker readiness is an execution requirement, not a configuration
    # requirement: preparing an opt-in plan never grants host authorization.
    if action == 'create':
        s.require(db.execute('SELECT COUNT(*) FROM backup_schedules').fetchone()[0] < MAX_PLANS,
                  '最多允许 100 个业务备份计划')
        ident, created, highwater = str(uuid4()), ts, ts
    else:
        created, highwater = plan['created'], max(ts, plan['checked_at'])
        _cancel_pending(db, ident, 'plan_updated', ts)
    next_at = _next_available(db, ident, cadence, weekday, hour, minute, highwater)
    db.execute('INSERT INTO backup_schedules(id,node,node_hash,target,uuid,owner,enabled,cadence,weekday,hour,minute,'
               'window_minutes,allow_stop,created,updated,next_at,checked_at,disabled_reason) '
               'VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?) ON CONFLICT(id) DO UPDATE SET '
               'node=excluded.node,node_hash=excluded.node_hash,target=excluded.target,uuid=excluded.uuid,'
               'owner=excluded.owner,enabled=excluded.enabled,cadence=excluded.cadence,weekday=excluded.weekday,'
               'hour=excluded.hour,minute=excluded.minute,window_minutes=excluded.window_minutes,'
               'allow_stop=excluded.allow_stop,updated=excluded.updated,next_at=excluded.next_at,'
               'checked_at=excluded.checked_at,disabled_reason=excluded.disabled_reason',
               (ident, node_id, node_hash, target, uuid, actor_id, int(enabled), cadence, weekday, hour, minute,
                window, int(allow_stop), created, ts, next_at, highwater, None if enabled else 'disabled'))
    s.log(db, f'{"新增" if action == "create" else "修改"}业务备份计划 · {target}')
    return dict(ok=True, plan=_public(db, db.execute('SELECT * FROM backup_schedules WHERE id=?', (ident,)).fetchone(), ts))


def _skip_reason(db, plan, ts):
    node = db.execute('SELECT * FROM nodes WHERE id=?', (plan['node'],)).fetchone()
    if not remote_backup._current(node, ts):
        return 'node_offline'
    if not remote_backup._eligible(_instance(node, plan['target'], plan['uuid']), bool(plan['allow_stop'])):
        return 'instance_ineligible'
    worker = db.execute('SELECT seen FROM remote_backup_workers WHERE node=?', (plan['node'],)).fetchone()
    if not worker or not ts - remote_backup.READY_SECONDS < worker['seen'] <= ts:
        return 'worker_unready'
    if remote_backup.busy(db, plan['node'], ts) or remote_backup._control_busy(db, plan['node'], ts):
        return 'node_busy'
    return None


def tick(db, ts):
    """Once per slot; caller holds a write transaction. No catch-up or retries."""
    ts = _time(ts)
    stats = reconcile(db, ts) | dict(queued=0, skipped=0)
    for plan in db.execute('SELECT * FROM backup_schedules WHERE enabled=1 ORDER BY next_at,id').fetchall():
        # Preserve a monotonic high-water mark across edits and clock rollback.
        # No side effects are replayed when wall time revisits an earlier slot.
        if ts < plan['checked_at']:
            continue
        db.execute('UPDATE backup_schedules SET checked_at=? WHERE id=?', (ts, plan['id']))
        slot = plan['next_at']
        if slot > ts:
            continue
        db.execute('UPDATE backup_schedules SET next_at=? WHERE id=?',
                   (_next_available(db, plan['id'], plan['cadence'], plan['weekday'], plan['hour'], plan['minute'], ts),
                    plan['id']))
        inserted = db.execute('INSERT INTO backup_schedule_slots(plan,slot,cycle,observed,outcome,reason) VALUES(?,?,?,?,?,?) '
                              'ON CONFLICT DO NOTHING',
                              (plan['id'], slot, _cycle(plan, slot), ts, 'skipped', 'not_enqueued')).rowcount
        if not inserted:
            stats['skipped'] += 1
            continue
        wall = _time(s.now())
        end = slot + plan['window_minutes'] * 60
        reason = ('window_missed' if ts >= end or wall >= end else
                  'clock_rollback' if wall < slot or wall < ts else _skip_reason(db, plan, wall))
        if reason is None:
            # enqueue owns all normal job validation and remains the ONLY
            # dispatcher. Roll back any partial enqueue on a validation failure.
            db.execute('SAVEPOINT backup_schedule_enqueue')
            try:
                job = remote_backup.enqueue(db, dict(id=plan['node'], target=plan['target'], uuid=plan['uuid'],
                                                    confirm=plan['target'], allow_stop=bool(plan['allow_stop'])))
                # Enqueue samples the wall clock again. Do not publish a job if
                # the window closed or the clock moved backwards in the meantime.
                s.require(wall <= job['created'] < end)
            except ValueError:
                db.execute('ROLLBACK TO SAVEPOINT backup_schedule_enqueue')
                reason = 'preflight_rejected'
            else:
                # Only manual requests have a five-minute TTL. Scheduled jobs use
                # the original slot's closing edge, even when enqueued late.
                db.execute('UPDATE remote_backup_jobs SET expires=? WHERE id=?', (end, job['id']))
                db.execute("UPDATE backup_schedule_slots SET outcome='queued',reason=NULL,job=? WHERE plan=? AND slot=?",
                           (job['id'], plan['id'], slot))
                owner = db.execute('SELECT username FROM administrators WHERE id=?', (plan['owner'],)).fetchone()
                node = db.execute('SELECT name FROM nodes WHERE id=?', (plan['node'],)).fetchone()
                operations.record(db, wall, owner['username'], 'backup/scheduled', node=plan['node'],
                                  node_name=node['name'], target=plan['target'], job=job['id'], outcome='queued',
                                  schedule=dict(plan=plan['id'], uuid=plan['uuid'], slot=slot))
                stats['queued'] += 1
            finally:
                db.execute('RELEASE SAVEPOINT backup_schedule_enqueue')
        if reason is not None:
            db.execute('UPDATE backup_schedule_slots SET reason=? WHERE plan=? AND slot=?', (reason, plan['id'], slot))
            stats['skipped'] += 1
    # A retained high-water mark, not old slot rows, prevents clock replay.
    # Keep links to outstanding claimed work even beyond the display retention.
    db.execute('DELETE FROM backup_schedule_slots WHERE observed<? AND (job IS NULL OR NOT EXISTS '
               "(SELECT 1 FROM remote_backup_jobs j WHERE j.id=backup_schedule_slots.job AND j.status IN ('pending','claimed')))",
               (ts - SLOT_RETENTION_SECONDS,))
    return stats


def clear_node(db, node):
    """Disable, do not rebind or erase artifacts. Hook node removal/re-enrollment."""
    s.number(node, 1)
    ts = _time(s.now())
    for plan in db.execute('SELECT * FROM backup_schedules WHERE node=?', (node,)).fetchall():
        _disable(db, plan, 'node_cleared', ts)


def clear_owner(db, owner):
    """Synchronous revocation hook; a later permission grant never re-enables plans."""
    s.text(owner, 64)
    ts = _time(s.now())
    for plan in db.execute('SELECT * FROM backup_schedules WHERE owner=?', (owner,)).fetchall():
        _disable(db, plan, 'owner_revoked', ts)
