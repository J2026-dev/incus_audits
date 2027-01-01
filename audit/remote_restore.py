"""One-shot restore to a new, stopped instance in a host-authorized project.

The controller never receives WebDAV credentials, archive bytes or host paths.
Only retained successful receipts belonging to the current node are selectable.
"""
import json
from uuid import uuid4

from . import control, remote_backup as backup, store as s

SCHEMA = '''
CREATE TABLE IF NOT EXISTS remote_restore_workers(
 node INTEGER PRIMARY KEY,seen BIGINT NOT NULL,project TEXT NOT NULL,pool TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS remote_restore_jobs(
 seq INTEGER PRIMARY KEY,id TEXT NOT NULL UNIQUE,node INTEGER NOT NULL,
 source_job TEXT NOT NULL,source_uuid TEXT NOT NULL,artifact TEXT NOT NULL,
 target TEXT NOT NULL,pool TEXT NOT NULL,status TEXT NOT NULL,
 created BIGINT NOT NULL,expires BIGINT NOT NULL,claimed BIGINT,finished BIGINT,error TEXT,uuid TEXT,reviewed BIGINT);
CREATE INDEX IF NOT EXISTS remote_restore_node ON remote_restore_jobs(node,status);
'''
ERRORS = {'failed': {'preflight', 'restore_failed'}, 'uncertain': {'needs_review'}, 'succeeded': {None}}


def _name(value):
    s.require(isinstance(value, str) and backup.NAME.fullmatch(value) and '..' not in value)
    return value


def busy(db, node, ts):
    # A timed-out client does not imply that the daemon has stopped importing.
    # Keep even overdue claims blocked before maintenance persists uncertainty.
    return bool(db.execute("SELECT 1 FROM remote_restore_jobs WHERE node=? AND "
                           "((status='pending' AND expires>?) OR status='claimed' OR "
                           "(status='uncertain' AND reviewed IS NULL)) LIMIT 1",
                           (node, ts)).fetchone())


def _expire(db, ts):
    db.execute("UPDATE remote_restore_jobs SET status='expired',finished=expires,error='not_claimed' "
               "WHERE status='pending' AND expires<=?", (ts,))
    db.execute("UPDATE remote_restore_jobs SET status='uncertain',finished=claimed+?,error='needs_review' "
               "WHERE status='claimed' AND claimed<=?", (backup.RESULT_SECONDS, ts - backup.RESULT_SECONDS))


def _summary(row, ts):
    value = {key: row[key] for key in ('seq', 'id', 'node', 'source_job', 'source_uuid', 'target',
                                      'status', 'created', 'claimed', 'finished', 'error', 'uuid', 'reviewed')}
    if value['status'] == 'pending' and row['expires'] <= ts:
        value.update(status='expired', finished=row['expires'], error='not_claimed')
    elif value['status'] == 'claimed' and row['claimed'] + backup.RESULT_SECONDS <= ts:
        value.update(status='uncertain', finished=row['claimed'] + backup.RESULT_SECONDS, error='needs_review')
    return value


def options(db, data):
    s.require(set(data) == {'id'})
    ident, ts = s.number(data['id'], 1), s.now()
    node = db.execute('SELECT * FROM nodes WHERE id=?', (ident,)).fetchone()
    s.require(node, '节点不存在')
    worker = db.execute('SELECT * FROM remote_restore_workers WHERE node=?', (ident,)).fetchone()
    ready = bool(worker and ts - backup.READY_SECONDS < worker['seen'] <= ts and
                 backup._current(node, ts) and not backup._rebind_pending(db, node, ts))
    return dict(ready=ready, project=worker['project'] if ready else None,
                pool=worker['pool'] if ready else None,
                busy=backup.busy(db, ident, ts) or backup._control_busy(db, ident, ts))


def enqueue(db, data):
    s.require(set(data) == {'id', 'source_job', 'new_name', 'confirm'})
    ident, ts = s.number(data['id'], 1), s.now()
    source = control.identity(data['source_job'])
    s.require(source)
    name = _name(data['new_name'])
    state = options(db, {'id': ident})
    s.require(state['ready'], '被控未报告恢复可用；请检查独立本机恢复授权')
    s.require(not state['busy'], '节点已有备份、恢复、归档核验或容器控制任务')
    target = state['project'] + '/' + name
    s.require(data['confirm'] == target, '请输入完整新实例名称确认恢复')
    node = db.execute('SELECT * FROM nodes WHERE id=?', (ident,)).fetchone()
    s.require(not any(control.target_of(row) == target for row in json.loads(node['snapshot'])),
              '目标实例已存在；恢复不能覆盖实例')
    row = db.execute("SELECT * FROM remote_backup_jobs WHERE id=? AND node=? AND status='succeeded' "
                     "AND finished IS NOT NULL AND finished>=? AND finished<=?",
                     (source, ident, ts - backup.HISTORY_SECONDS, ts)).fetchone()
    s.require(row and row['artifact'], '没有当前节点可用的成功备份回执')
    from . import remote_archive
    parsed = json.loads(row['artifact'])
    artifact = backup._artifact(parsed)
    remote_archive.check_restore_source(db, ident, source, parsed, ts)
    # An unresolved import may already have created a stopped instance. Do not
    # let a stale inventory or a second request reuse its name.
    s.require(not db.execute('SELECT 1 FROM remote_restore_jobs WHERE node=? AND target=?',
                             (ident, target)).fetchone(), '此目标已有恢复记录，请核对并使用新名称')
    job = str(uuid4())
    db.execute('INSERT INTO remote_restore_jobs(id,node,source_job,source_uuid,artifact,target,pool,status,created,expires) '
               'VALUES(?,?,?,?,?,?,?,?,?,?)',
               (job, ident, source, row['uuid'], artifact, target, state['pool'], 'pending', ts, ts + backup.START_SECONDS))
    s.log(db, f'请求恢复到新实例 · {node["name"]} · {target}')
    return _summary(db.execute('SELECT * FROM remote_restore_jobs WHERE id=?', (job,)).fetchone(), ts)


def claim(db, token, data):
    from . import remote_archive
    s.require(set(data) == {'ready', 'project', 'pool'} and type(data['ready']) is bool)
    if data['ready']:
        project, pool = _name(data['project']), _name(data['pool'])
        s.require(project != 'default', '恢复需要独立项目')
    else:
        s.require(data['project'] is None and data['pool'] is None)
    node, ts = backup._authenticated_node(db, token), s.now()
    ident = node['id']
    _expire(db, ts)
    if not data['ready'] or backup._rebind_pending(db, node, ts):
        db.execute('DELETE FROM remote_restore_workers WHERE node=?', (ident,))
        return {'job': None}
    db.execute('INSERT INTO remote_restore_workers(node,seen,project,pool) VALUES(?,?,?,?) '
               'ON CONFLICT(node) DO UPDATE SET seen=excluded.seen,project=excluded.project,pool=excluded.pool',
               (ident, ts, project, pool))
    if (not backup._current(node, ts) or backup._backup_busy(db, ident, ts) or
            remote_archive.busy(db, ident, ts) or backup._control_busy(db, ident, ts) or
            db.execute("SELECT 1 FROM remote_restore_jobs WHERE node=? AND "
                       "(status='claimed' OR (status='uncertain' AND reviewed IS NULL))", (ident,)).fetchone()):
        return {'job': None}
    row = db.execute("SELECT * FROM remote_restore_jobs WHERE node=? AND status='pending' ORDER BY seq LIMIT 1",
                     (ident,)).fetchone()
    if not row:
        return {'job': None}
    eligible = (row['target'].split('/')[0] == project and row['pool'] == pool and
                not any(control.target_of(item) == row['target'] for item in json.loads(node['snapshot'])))
    if eligible:
        artifact = json.loads(row['artifact'])
        backup._artifact(artifact)
    # Inventory and artifact validation may straddle the pending deadline.
    # A transient rollback doesn't consume this manual request; a later poll can retry.
    wall = s.now()
    if wall < max(ts, row['created']):
        return {'job': None}
    if wall >= row['expires']:
        _expire(db, wall)
        return {'job': None}
    if not backup._current(node, wall):
        return {'job': None}
    if not eligible:
        db.execute("UPDATE remote_restore_jobs SET status='failed',finished=?,error='preflight' WHERE id=?",
                   (wall, row['id']))
        return {'job': None}
    db.execute("UPDATE remote_restore_jobs SET status='claimed',claimed=? WHERE id=?", (wall, row['id']))
    return {'job': dict(id=row['id'], source_job=row['source_job'], source_uuid=row['source_uuid'],
                        artifact=artifact, target=row['target'])}


def result(db, token, data):
    s.require(set(data) == {'id', 'status', 'error', 'uuid'})
    job, status, error = control.identity(data['id']), data['status'], data['error']
    s.require(job and isinstance(status, str) and status in ERRORS and
              (error is None or isinstance(error, str)) and error in ERRORS[status])
    uuid = control.identity(data['uuid']) if status == 'succeeded' else None
    s.require(uuid if status == 'succeeded' else data['uuid'] is None)
    node = backup._authenticated_node(db, token)
    row = db.execute('SELECT * FROM remote_restore_jobs WHERE node=? AND id=?', (node['id'], job)).fetchone()
    if not row:
        raise s.Denied
    s.require(row['claimed'] is not None and uuid != row['source_uuid'])
    ts = s.now()
    if row['status'] == 'claimed' and row['claimed'] + backup.RESULT_SECONDS > ts:
        db.execute('UPDATE remote_restore_jobs SET status=?,finished=?,error=?,uuid=? WHERE id=?',
                   (status, max(ts, row['claimed']), error, uuid, job))
        if status == 'succeeded':
            # The isolated project is no longer known empty. Require a new poll
            # rather than offering another restore on the pre-import readiness.
            db.execute('DELETE FROM remote_restore_workers WHERE node=?', (node['id'],))
    else:
        s.require((row['status'], row['error'], row['uuid']) == (status, error, uuid))
    return {'ok': True}


def reconcile(db, token, data):
    """Agent-only acknowledgement after an interactive local root review.

    The host must hold its maintenance lock and verify that no Incus operation
    is still running before calling this endpoint. The token binds this review
    to the current pairing, not an administrator-supplied node selector. This is
    NOT a success receipt or permission to replay an import. Preserve the first
    review/finish timestamps on retries and retain all target-name reservations.
    The caller owns the normal database write transaction.
    """
    s.require(type(data) is dict and set(data) == {'confirm'} and
              data['confirm'] == 'RECONCILE RESTORE')
    node, ts = backup._authenticated_node(db, token), s.now()
    s.require(not backup._rebind_pending(db, node, ts), '节点正在重新绑定，不能确认恢复核查')
    db.execute("UPDATE remote_restore_jobs SET status='uncertain',error='needs_review',"
               "finished=COALESCE(finished,CASE WHEN claimed>? THEN claimed WHEN claimed<=? THEN claimed+? ELSE ? END),"
               "reviewed=COALESCE(reviewed,?) WHERE node=? AND status IN ('claimed','uncertain')",
               (ts, ts - backup.RESULT_SECONDS, backup.RESULT_SECONDS, ts, ts, node['id']))
    # A pending task must not become deliverable after releasing the fuse.
    db.execute("UPDATE remote_restore_jobs SET status='failed',error='preflight',"
               "finished=COALESCE(finished,?) WHERE node=? AND status='pending'", (ts, node['id']))
    return {'ok': True}


def listing(db, data):
    s.require(set(data) == {'node', 'before', 'limit'})
    node = None if data['node'] is None else s.number(data['node'], 1)
    before = None if data['before'] is None else s.number(data['before'], 1)
    limit, ts = s.number(data['limit'], 1, 100), s.now()
    conditions, args = ['j.created<=?'], [ts]
    if node is not None:
        conditions.append('j.node=?')
        args.append(node)
    if before is not None:
        conditions.append('j.seq<?')
        args.append(before)
    records = db.execute('SELECT j.*,n.name AS node_name FROM remote_restore_jobs j JOIN nodes n ON j.node=n.id WHERE ' +
                         ' AND '.join(conditions) + ' ORDER BY j.seq DESC LIMIT ?', (*args, limit + 1)).fetchall()
    rows = [dict(_summary(row, ts), node_name=row['node_name']) for row in records[:limit]]
    return dict(generated_at=ts, rows=rows, next_before=rows[-1]['seq'] if len(records) > limit else None)


def require_no_claim(db, node):
    _expire(db, s.now())
    s.require(not db.execute("SELECT 1 FROM remote_restore_jobs WHERE node=? AND "
                            "(status='claimed' OR (status='uncertain' AND reviewed IS NULL))", (node,)).fetchone(),
              '被控恢复尚未确认结束，请先在本机核查后再撤销或重新绑定')


def clear_node(db, node):
    db.execute('DELETE FROM remote_restore_jobs WHERE node=?', (node,))
    db.execute('DELETE FROM remote_restore_workers WHERE node=?', (node,))


def maintain(db, ts):
    _expire(db, ts)
    db.execute('DELETE FROM remote_restore_workers WHERE seen<=?', (ts - backup.READY_SECONDS,))
    # Never clear the interlock or an uncertain import's reserved name merely
    # because its display retention elapsed. Review does not establish whether
    # an instance/partial storage exists, so reviewed uncertainty is retained too.
    db.execute("DELETE FROM remote_restore_jobs WHERE finished<? AND status NOT IN ('claimed','uncertain')",
               (ts - backup.HISTORY_SECONDS,))
