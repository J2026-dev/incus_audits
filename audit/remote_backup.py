"""One-shot, identity-bound business backups for a locally authorized host worker."""
import json
import re
from uuid import uuid4

from . import control, notify, operations, store as s
from backup_status import (PROGRESS_MAX_BYTES, TIMELINE_PHASES, validate_backup_progress,
                           validate_backup_timeline)

READY_SECONDS = 100
START_SECONDS = 300
RESULT_SECONDS = 52 * 3600  # Covers configured export, upload and lifecycle deadlines.
HISTORY_SECONDS = 30 * 86400
NAME = re.compile(r'[A-Za-z0-9][A-Za-z0-9_.-]{0,127}')
ERRORS = {'failed': {'preflight', 'backup_failed'}, 'uncertain': {'needs_review'}, 'succeeded': {None}}
SCHEMA = '''
CREATE TABLE IF NOT EXISTS remote_backup_workers(node INTEGER PRIMARY KEY, seen INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS remote_backup_jobs(seq INTEGER PRIMARY KEY,id TEXT NOT NULL UNIQUE,node INTEGER NOT NULL,target TEXT NOT NULL,
 uuid TEXT NOT NULL,allow_stop INTEGER NOT NULL,status TEXT NOT NULL,created INTEGER NOT NULL,
 expires INTEGER NOT NULL,claimed INTEGER,finished INTEGER,error TEXT,artifact TEXT,timeline TEXT,
 progress TEXT,progress_at BIGINT);
CREATE INDEX IF NOT EXISTS remote_backup_jobs_node ON remote_backup_jobs(node,status);
CREATE INDEX IF NOT EXISTS remote_backup_jobs_target ON remote_backup_jobs(node,target,uuid,seq);
CREATE INDEX IF NOT EXISTS remote_backup_jobs_finished ON remote_backup_jobs(finished);
'''


def _snapshot(node, target, uuid):
    rows = json.loads(node['snapshot'])
    if sum(row.get('uuid') == uuid for row in rows) != 1:
        return None
    return next((r for r in rows if control.target_of(r) == target and r.get('uuid') == uuid), None)


def _eligible(instance, allow_stop):
    return (instance and instance.get('ban') is False and instance.get('ban_capable') is not True and
            (instance['status'] == 'Stopped' or (allow_stop and instance['status'] == 'Running')))


def _current(node, ts):
    return s.online(node, ts) and abs(ts - (node['sampled'] or 0)) <= max(60, 2 * node['interval'] + 15)


def _rebind_pending(db, node, ts):
    return bool(db.execute('SELECT 1 FROM pairing WHERE name=? AND expires>?', (node['name'], ts)).fetchone())


def _control_busy(db, ident, ts):
    # Cancellation/expiry cannot recall a command already delivered. Keep the
    # same grace period used to accept late acknowledgements.
    return bool(db.execute("SELECT 1 FROM commands WHERE node=? AND "
                           "((status='pending' AND expires>?) OR (delivered IS NOT NULL AND "
                           "status IN ('pending','expired','cancelled') AND expires>?)) LIMIT 1",
                           (ident, ts, ts - control.ACK_GRACE)).fetchone())


def _backup_busy(db, ident, ts):
    return bool(db.execute("SELECT 1 FROM remote_backup_jobs WHERE node=? AND "
                           "((status='pending' AND expires>?) OR (status='claimed' AND claimed>?)) LIMIT 1",
                           (ident, ts, ts - RESULT_SECONDS)).fetchone())


def instance_busy(db, ident, ts):
    # Only jobs touching Incus can suspend control, inspection or automatic
    # protection. A lost receipt for a long DAV GET must not do so.
    from . import remote_restore
    return _backup_busy(db, ident, ts) or remote_restore.busy(db, ident, ts)


def busy(db, ident, ts):
    from . import remote_archive
    return instance_busy(db, ident, ts) or remote_archive.busy(db, ident, ts)


def _notify_enabled(db):
    row = db.execute('SELECT value FROM kv WHERE key=?', (notify.BACKUP_ENABLED,)).fetchone()
    return row is not None and row[0] == 1


def _queue_result(db, name, target, status, error, ts):
    db.execute('INSERT INTO outbox(ts,body,kind) VALUES(?,?,?)',
               (ts, notify.backup_result(name, target, error), notify.BACKUP_RESULT + status))


def _notify_expirations(db, rows):
    if rows and _notify_enabled(db):
        for row in rows:
            node = db.execute('SELECT name FROM nodes WHERE id=?', (row['node'],)).fetchone()
            if node:
                _queue_result(db, node['name'], row['target'], row['status'], row['error'], row['finished'])


def _expire_pending(db, ts, ident=None, *, scheduled_only=False):
    # The persisted deadline is authoritative for both kinds of job: the slot
    # closing edge for scheduled jobs, five minutes after creation for manual ones.
    scope = '' if ident is None else ' AND node=?'
    if scheduled_only:
        scope += ' AND EXISTS (SELECT 1 FROM backup_schedule_slots b WHERE b.job=remote_backup_jobs.id)'
    args = (ts,) if ident is None else (ts, ident)
    rows = db.execute("UPDATE remote_backup_jobs SET status='expired',finished=expires,error='not_claimed' "
                      "WHERE status='pending' AND expires<=?" + scope +
                      ' RETURNING id,node,target,status,error,finished', args).fetchall()
    for row in rows:
        db.execute("UPDATE backup_schedule_slots SET outcome='cancelled',reason='window_closed' "
                   "WHERE job=? AND outcome='queued' AND reason IS NULL", (row['id'],))
    _notify_expirations(db, rows)
    return len(rows)


def _expire(db, ts, ident=None):
    _expire_pending(db, ts, ident)
    scope = '' if ident is None else ' AND node=?'
    args = (RESULT_SECONDS, ts - RESULT_SECONDS) if ident is None else (RESULT_SECONDS, ts - RESULT_SECONDS, ident)
    rows = db.execute("UPDATE remote_backup_jobs SET status='uncertain',finished=claimed+?,error='needs_review' "
                      "WHERE status='claimed' AND claimed<=?" + scope +
                      ' RETURNING node,target,status,error,finished', args).fetchall()
    _notify_expirations(db, rows)


def _active_claim(row, ts):
    claimed = row['claimed']
    return (row['status'] == 'claimed' and row['finished'] is None and
            type(claimed) is int and 0 <= claimed <= ts < claimed + RESULT_SECONDS)


def _stored_progress(raw):
    def unique(pairs):
        value = {}
        for key, item in pairs:
            if key in value:
                raise ValueError('Invalid backup progress')
            value[key] = item
        return value

    try:
        if type(raw) is str and len(raw) <= PROGRESS_MAX_BYTES and len(raw.encode('utf-8')) <= PROGRESS_MAX_BYTES:
            return validate_backup_progress(json.loads(raw, object_pairs_hook=unique))
    except (ValueError, TypeError, RecursionError):
        pass
    return None


def _summary(row, ts):
    status, finished, error = row['status'], row['finished'], row['error']
    if status == 'pending' and row['expires'] <= ts:
        status, finished, error = 'expired', row['expires'], 'not_claimed'
    elif status == 'claimed' and type(row['claimed']) is int and row['claimed'] + RESULT_SECONDS <= ts:
        status, finished, error = 'uncertain', row['claimed'] + RESULT_SECONDS, 'needs_review'
    if error not in ('preflight', 'backup_failed', 'needs_review', 'not_claimed'):
        error = None
    artifact = None
    if row['artifact']:
        try:
            artifact = json.loads(row['artifact'])
            _artifact(artifact)
        except (ValueError, TypeError):
            artifact = None
    summary = dict(id=row['id'], status=status, created=row['created'], finished=finished, error=error,
                   artifact=artifact)
    if _active_claim(row, ts) and {'progress', 'progress_at'} <= set(row.keys()):
        value, received = _stored_progress(row['progress']), row['progress_at']
        if value is not None and type(received) is int and row['claimed'] <= received <= ts:
            summary.update(progress=value, progress_at=received)
    raw = row['timeline']
    if type(raw) is str and len(raw) <= 4096 and status in ERRORS:
        try:
            summary['timeline'] = validate_backup_timeline(json.loads(raw), outcome=status)
        except (ValueError, TypeError, RecursionError):
            pass  # Corrupt/legacy metadata must not leak or invent a receipt.
    return summary


def listing(db, data):
    """Read current nodes' job history without expiring or maintaining jobs."""
    s.require(isinstance(data, dict) and
              set(data) == {'node', 'target', 'uuid', 'status', 'hours', 'before', 'limit'})
    ident = None if data['node'] is None else s.number(data['node'], 1)
    before = None if data['before'] is None else s.number(data['before'], 1)
    limit = s.number(data['limit'], 1, 100)
    hours = s.number(data['hours'], 1, 720)
    s.require(hours in (24, 168, 720))
    status = data['status']
    s.require(isinstance(status, str) and
              status in ('', 'pending', 'claimed', 'succeeded', 'failed', 'uncertain', 'expired'))
    target, uuid = data['target'], data['uuid']
    s.require((target is None) == (uuid is None))
    if target is not None:
        s.require(ident is not None)
        target = s.text(target, 257)
        parts = target.split('/')
        s.require(len(parts) == 2 and all(NAME.fullmatch(part) and '..' not in part for part in parts))
        uuid = control.identity(uuid)
        s.require(uuid)
    if ident is not None:
        s.require(db.execute('SELECT 1 FROM nodes WHERE id=?', (ident,)).fetchone(), '节点不存在')

    ts = s.now()
    conditions = ['j.created>=?', 'j.created<=?']
    args = [ts - hours * 3600, ts]
    if ident is not None:
        conditions.append('j.node=?')
        args.append(ident)
    if target is not None:
        conditions.extend(('j.target=?', 'j.uuid=?'))
        args.extend((target, uuid))
    if status:
        conditions.append("CASE WHEN j.status='pending' AND j.expires<=? THEN 'expired' "
                          "WHEN j.status='claimed' AND j.claimed<=? THEN 'uncertain' ELSE j.status END=?")
        args.extend((ts, ts - RESULT_SECONDS, status))
    if before is not None:
        conditions.append('j.seq<?')
        args.append(before)
    records = db.execute('SELECT j.seq,j.id,j.node,n.name AS node_name,j.target,j.uuid,j.allow_stop,'
                         'j.status,j.created,j.expires,j.claimed,j.finished,j.error,j.artifact,j.timeline,'
                         'j.progress,j.progress_at '
                         'FROM remote_backup_jobs j JOIN nodes n ON n.id=j.node WHERE ' +
                         ' AND '.join(conditions) + ' ORDER BY j.seq DESC LIMIT ?', (*args, limit + 1)).fetchall()
    rows = [dict(seq=row['seq'], node=row['node'], node_name=row['node_name'], target=row['target'],
                 uuid=row['uuid'], allow_stop=bool(row['allow_stop']), claimed=row['claimed'], **_summary(row, ts))
            for row in records[:limit]]
    return dict(generated_at=ts, retention_days=30, rows=rows,
                next_before=rows[-1]['seq'] if len(records) > limit else None)


def enqueue(db, data):
    s.require(set(data) == {'id', 'target', 'uuid', 'confirm', 'allow_stop'})
    ident = s.number(data['id'], 1)
    target = s.text(data['target'], 257)
    parts = target.split('/')
    s.require(len(parts) == 2 and all(NAME.fullmatch(part) and '..' not in part for part in parts))
    uuid = control.identity(data['uuid'])
    allow_stop = data['allow_stop']
    s.require(uuid and type(allow_stop) is bool)
    s.require(data['confirm'] == target, '请输入完整实例名称确认备份')
    node = db.execute('SELECT id,name,seen,sampled,interval,snapshot FROM nodes WHERE id=?', (ident,)).fetchone()
    ts = s.now()
    s.require(node and _current(node, ts) and not _rebind_pending(db, node, ts), '节点无近期上报或正在重新绑定')
    instance = _snapshot(node, target, uuid)
    s.require(instance, '实例已变更，请刷新页面')
    s.require(_eligible(instance, allow_stop), '实例不可备份；若正在运行，必须明确同意暂时停机')
    worker = db.execute('SELECT seen FROM remote_backup_workers WHERE node=?', (ident,)).fetchone()
    s.require(worker and worker['seen'] > ts - READY_SECONDS, '被控未报告远程备份可用，请检查本机授权及业务 WebDAV 配置')
    _expire(db, ts, ident)
    s.require(not busy(db, ident, ts) and not _control_busy(db, ident, ts), '节点已有备份、恢复、归档核验或容器控制任务')
    job = str(uuid4())
    db.execute('INSERT INTO remote_backup_jobs(id,node,target,uuid,allow_stop,status,created,expires) VALUES(?,?,?,?,?,?,?,?)',
               (job, ident, target, uuid, int(allow_stop), 'pending', ts, ts + START_SECONDS))
    s.log(db, f'请求业务备份 · {node["name"]} · {target}')
    return _summary(db.execute('SELECT * FROM remote_backup_jobs WHERE id=?', (job,)).fetchone(), ts)


def _authenticated_node(db, token):
    node = db.execute('SELECT id,name,seen,sampled,interval,snapshot FROM nodes WHERE hash=?', (s.digest(token),)).fetchone()
    if not node:
        raise s.Denied
    return node


def claim(db, token, data):
    s.require(set(data) == {'ready'} and type(data['ready']) is bool)
    node = _authenticated_node(db, token)
    ident, ts = node['id'], s.now()
    from . import backup_schedules
    backup_schedules.reconcile(db, ts)
    _expire(db, ts, ident)
    if not data['ready'] or _rebind_pending(db, node, ts):
        db.execute('DELETE FROM remote_backup_workers WHERE node=?', (ident,))
        return {'job': None}
    db.execute('INSERT INTO remote_backup_workers(node,seen) VALUES(?,?) '
               'ON CONFLICT(node) DO UPDATE SET seen=excluded.seen', (ident, ts))
    from . import remote_archive, remote_restore
    if (not _current(node, ts) or _control_busy(db, ident, ts) or remote_restore.busy(db, ident, ts)
            or remote_archive.busy(db, ident, ts)):
        return {'job': None}
    if db.execute("SELECT 1 FROM remote_backup_jobs WHERE node=? AND status='claimed' LIMIT 1", (ident,)).fetchone():
        return {'job': None}
    row = db.execute("SELECT * FROM remote_backup_jobs WHERE node=? AND status='pending' ORDER BY seq LIMIT 1",
                     (ident,)).fetchone()
    if not row:
        return {'job': None}
    eligible = _eligible(_snapshot(node, row['target'], row['uuid']), bool(row['allow_stop']))
    # Reconciliation and preflight ran under the write lock, but wall time
    # isn't locked. Make the final delivery decision against the fresh clock.
    wall = s.now()
    if wall < max(ts, row['created']):
        backup_schedules.cancel_rollback(db, row['id'], wall)
        return {'job': None}
    if wall >= row['expires']:
        _expire_pending(db, wall, ident)
        return {'job': None}
    if not _current(node, wall):
        return {'job': None}
    ts = wall
    if not eligible:
        db.execute("UPDATE remote_backup_jobs SET status='failed',finished=?,error='preflight' WHERE id=?", (ts, row['id']))
        if _notify_enabled(db):
            _queue_result(db, node['name'], row['target'], 'failed', 'preflight', ts)
        return {'job': None}
    # A claim is never served a second time, even when its HTTP response is lost.
    db.execute("UPDATE remote_backup_jobs SET status='claimed',claimed=? WHERE id=?", (ts, row['id']))
    return {'job': dict(id=row['id'], target=row['target'], uuid=row['uuid'], allow_stop=bool(row['allow_stop']))}


def _artifact(value):
    s.require(isinstance(value, dict) and set(value) == {'object_name', 'size_bytes', 'sha256'})
    for key, pattern in (('object_name', r'ia-backup-[0-9a-f]{64}\.tar\.gz'), ('sha256', r'[0-9a-f]{64}')):
        s.require(isinstance(value[key], str) and re.fullmatch(pattern, value[key]))
    s.number(value['size_bytes'], 1, 2**40)
    return json.dumps(value, sort_keys=True, separators=(',', ':'))


def result(db, token, data):
    s.require(set(data) in ({'id', 'status', 'error'}, {'id', 'status', 'error', 'artifact'}))
    job = control.identity(data['id'])
    status, error = data['status'], data['error']
    s.require(job and isinstance(status, str) and status in ERRORS and
              (error is None or isinstance(error, str)) and error in ERRORS[status])
    s.require(('artifact' in data) == (status == 'succeeded'))
    artifact = _artifact(data['artifact']) if 'artifact' in data else None
    node = _authenticated_node(db, token)
    row = db.execute('SELECT * FROM remote_backup_jobs WHERE node=? AND id=?', (node['id'], job)).fetchone()
    if not row:
        raise s.Denied
    s.require(row['claimed'] is not None)
    ts = s.now()
    if row['status'] == 'claimed' and row['claimed'] + RESULT_SECONDS > ts:
        ts = max(ts, row['claimed'])  # A backward clock must not produce a negative duration.
        db.execute('UPDATE remote_backup_jobs SET status=?,finished=?,error=?,artifact=? WHERE id=?',
                   (status, ts, error, artifact, job))
        # Queue only for the first accepted terminal receipt, in the job write
        # transaction. Replays, rejected results and optional telemetry do not notify.
        if _notify_enabled(db):
            _queue_result(db, node['name'], row['target'], status, error, ts)
    else:
        s.require((row['status'], row['error'], row['artifact']) == (status, error, artifact))
    return {'ok': True}


def record_progress(db, token, data):
    """Called under the existing write transaction; never maintain or dispatch jobs."""
    s.require(type(data) is dict and data.keys() == {'id', 'progress'})
    ident = control.identity(data['id'])
    s.require(ident)
    value = validate_backup_progress(data['progress'])
    encoded = json.dumps(value, sort_keys=True, separators=(',', ':'))
    s.require(len(encoded.encode('utf-8')) <= PROGRESS_MAX_BYTES)
    node = _authenticated_node(db, token)
    row = db.execute('SELECT * FROM remote_backup_jobs WHERE node=? AND id=?', (node['id'], ident)).fetchone()
    if not row:
        raise s.Denied
    ts = s.now()
    s.require(_active_claim(row, ts), '备份任务不在活动领取窗口内')
    if row['progress'] is not None:
        previous = _stored_progress(row['progress'])
        s.require(previous is not None, '已保存的备份进度无效')
        if value['seq'] < previous['seq']:
            return {'ok': True}
        if value['seq'] == previous['seq']:
            s.require(value == previous, '相同序号的备份进度不能替换')
            return {'ok': True}
        s.require(TIMELINE_PHASES.index(value['phase']) >= TIMELINE_PHASES.index(previous['phase']) and
                  value['elapsed_ms'] >= previous['elapsed_ms'], '备份进度不能倒退')
    db.execute('UPDATE remote_backup_jobs SET progress=?,progress_at=? WHERE node=? AND id=?',
               (encoded, ts, node['id'], ident))
    return {'ok': True}


def record_timeline(db, token, data):
    """Attach one bounded final observation after a separately confirmed result.

    This endpoint never creates/claims/retries a job or changes its outcome.
    Keeping it separate preserves the legacy claim/result protocol when either
    side is upgraded first. The first accepted timeline is immutable; exact
    repetitions are idempotent while its job remains retained.
    """
    s.require(set(data) == {'id', 'timeline'})
    ident = control.identity(data['id'])
    s.require(ident)
    node = _authenticated_node(db, token)
    row = db.execute('SELECT * FROM remote_backup_jobs WHERE node=? AND id=?', (node['id'], ident)).fetchone()
    if not row:
        raise s.Denied
    s.require(row['claimed'] is not None and row['finished'] is not None and row['status'] in ERRORS)
    value = validate_backup_timeline(data['timeline'], outcome=row['status'])
    encoded = json.dumps(value, sort_keys=True, separators=(',', ':'))
    s.require(len(encoded) <= 4096)
    if row['timeline'] is None:
        s.require(0 <= s.now() - row['finished'] <= 300, '阶段回执接收窗口已结束')
        db.execute('UPDATE remote_backup_jobs SET timeline=? WHERE node=? AND id=?', (encoded, node['id'], ident))
    else:
        s.require(row['timeline'] == encoded, '阶段回执已保存，不能替换')
    return {'ok': True}


def require_no_claim(db, ident):
    from . import remote_restore
    remote_restore.require_no_claim(db, ident)
    ts = s.now()
    _expire(db, ts, ident)
    s.require(not db.execute("SELECT 1 FROM remote_backup_jobs WHERE node=? AND status='claimed'", (ident,)).fetchone(),
              '被控已领取业务备份，请等待结果后再撤销或重新绑定节点')


def clear_node(db, ident):
    from . import remote_archive, remote_restore, backup_schedules
    remote_archive.clear_node(db, ident)
    remote_restore.clear_node(db, ident)
    backup_schedules.clear_node(db, ident)
    db.execute('DELETE FROM remote_backup_workers WHERE node=?', (ident,))
    db.execute('DELETE FROM remote_backup_jobs WHERE node=?', (ident,))


def maintain(db, ts):
    _expire(db, ts)
    db.execute('DELETE FROM remote_backup_workers WHERE seen<=?', (ts - READY_SECONDS,))
    cutoff = ts - HISTORY_SECONDS
    operations.preserve_backup_cleanup(db, ts, cutoff)
    db.execute('DELETE FROM remote_backup_jobs WHERE finished<?', (cutoff,))


def enrich(db, nodes, ts):
    occupied = {r['node'] for r in db.execute("SELECT DISTINCT node FROM remote_backup_jobs WHERE "
                                              "(status='pending' AND expires>?) OR (status='claimed' AND claimed>?)",
                                              (ts, ts - RESULT_SECONDS))}
    ready = {r['node'] for r in db.execute('SELECT node FROM remote_backup_workers WHERE seen>?', (ts - READY_SECONDS,))}
    latest = {}
    for row in db.execute('SELECT * FROM (SELECT j.*,row_number() OVER ('
                          'PARTITION BY node,target,uuid ORDER BY seq DESC) AS rank '
                          'FROM remote_backup_jobs j) ranked WHERE rank=1'):
        latest[(row['node'], row['target'], row['uuid'])] = _summary(row, ts)
    for node in nodes:
        node['remote_backup_ready'] = node['id'] in ready and _current(node, ts)
        node['remote_backup_busy'] = node['id'] in occupied
        for instance in node['instances']:
            job = latest.get((node['id'], control.target_of(instance), instance.get('uuid')))
            if job:
                instance['remote_backup'] = job
