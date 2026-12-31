"""Explicit, scoped, read-only observations of a host's business backup collection.

No DAV credentials, paths, headers or object bytes cross this boundary. A receipt
is not evidence of a current object; even a verified digest is not a restore test.
"""
import json
import re
from uuid import uuid4

from . import administrators, control, remote_backup as backup, remote_restore, store as s

SCHEMA = """
CREATE TABLE IF NOT EXISTS remote_archive_workers(
 node BIGINT PRIMARY KEY,scope TEXT NOT NULL,seen BIGINT NOT NULL);
CREATE TABLE IF NOT EXISTS remote_archive_jobs(
 seq INTEGER PRIMARY KEY,id TEXT UNIQUE NOT NULL,node BIGINT NOT NULL,scope TEXT NOT NULL,
 node_revision TEXT NOT NULL,owner TEXT NOT NULL,owner_revision TEXT NOT NULL,
 action TEXT NOT NULL,source_job TEXT,target TEXT,status TEXT NOT NULL,created BIGINT NOT NULL,
 expires BIGINT NOT NULL,claimed BIGINT,finished BIGINT,result TEXT,receipt_digest TEXT);
CREATE INDEX IF NOT EXISTS remote_archive_node_scope ON remote_archive_jobs(node,scope,seq);
CREATE INDEX IF NOT EXISTS remote_archive_finished ON remote_archive_jobs(finished);
CREATE UNIQUE INDEX IF NOT EXISTS remote_archive_active ON remote_archive_jobs(node) WHERE status IN ('pending','claimed');
CREATE TABLE IF NOT EXISTS remote_archive_catalog(
 node BIGINT PRIMARY KEY,scope TEXT NOT NULL,observed BIGINT NOT NULL,quota_used BIGINT,quota_available BIGINT,
 truncated INTEGER NOT NULL,object_count INTEGER NOT NULL,objects TEXT NOT NULL,alert_level INTEGER NOT NULL);
"""
HISTORY_SECONDS = 30 * 86400
MAX_OBJECTS = 256
MAX_RESULT_BYTES = 65536
SCOPE = re.compile(r'[0-9a-f]{64}')
OBJECT = re.compile(r'ia-backup-[0-9a-f]{64}\.tar\.gz')
CONFIRM = {'list': '读取归档目录', 'verify': '回读校验'}
VERIFY_RESULTS = ('verified', 'missing', 'mismatch', 'failed')
# Includes the worker's hard transport timeout plus delivery overhead.
DEADLINES = {'list': 180, 'verify': 25 * 3600}


def _scope(value):
    s.require(type(value) is str and SCOPE.fullmatch(value))
    return value


def _optional_int(value):
    return None if value is None else s.number(value, 0, 2**63 - 1)


def _public_number(value):
    # Never silently round a DAV integer in JavaScript.
    return value if value is not None and 0 <= value < 2**53 else None


def _validate_catalog(value):
    s.require(type(value) is dict and value.keys() == {'objects', 'quota_used', 'quota_available', 'truncated'})
    s.require(type(value['truncated']) is bool and type(value['objects']) is list and len(value['objects']) <= MAX_OBJECTS)
    _optional_int(value['quota_used'])
    _optional_int(value['quota_available'])
    names = set()
    for obj in value['objects']:
        s.require(type(obj) is dict and obj.keys() == {'object_name', 'size_bytes', 'modified'})
        name = obj['object_name']
        s.require(type(name) is str and OBJECT.fullmatch(name) and name not in names)
        names.add(name)
        _optional_int(obj['size_bytes'])
        _optional_int(obj['modified'])


def _receipts(db, ident, ts, names):
    """Match by exact name, never by target or by a guessed timestamp."""
    result = {}
    if not names:
        return result
    for row in db.execute("SELECT id,node,target,uuid,status,artifact FROM remote_backup_jobs WHERE node=? "
                          "AND status='succeeded' AND artifact IS NOT NULL AND finished BETWEEN ? AND ?",
                          (ident, ts - backup.HISTORY_SECONDS, ts)):
        try:
            artifact = json.loads(row['artifact'])
            backup._artifact(artifact)
        except (ValueError, TypeError, RecursionError):
            continue
        name = artifact['object_name']
        if name in names:
            # A repeated name is ambiguous, even if two receipts quote the same digest.
            result[name] = None if name in result else dict(row) | {'artifact': artifact}
    return result


def _source(db, ident, scope, source_job, ts):
    catalog = db.execute('SELECT objects FROM remote_archive_catalog WHERE node=? AND scope=? '
                         'AND observed BETWEEN ? AND ?', (ident, scope, ts - HISTORY_SECONDS, ts)).fetchone()
    s.require(catalog, '请先读取当前业务目录')
    objects = {obj['object_name']: obj for obj in json.loads(catalog['objects'])}
    receipts = _receipts(db, ident, ts, objects)
    match = next((r for r in receipts.values() if r and r['id'] == source_job), None)
    s.require(match, '没有与该节点目录唯一匹配的有效成功回执')
    return match


def check_restore_source(db, node, source, artifact, ts):
    """Honor current negative observations from every restore entry point.

    No archive grant is required for a restore. Absent, truncated or stale
    evidence isn't proof of damage. The host always verifies the full bytes.
    """
    row = db.execute('SELECT c.objects FROM remote_archive_catalog c JOIN remote_archive_workers w '
                     'ON w.node=c.node AND w.scope=c.scope WHERE c.node=? AND c.observed BETWEEN ? AND ?',
                     (node, ts - HISTORY_SECONDS, ts)).fetchone()
    if row:
        for obj in json.loads(row['objects']):
            if obj['object_name'] == artifact['object_name']:
                s.require(obj['size_bytes'] in (None, artifact['size_bytes']), '目录与回执长度冲突，请核实对象后重新读取目录')
                break
    last = db.execute('SELECT j.result FROM remote_archive_jobs j JOIN remote_archive_workers w '
                      'ON j.node=w.node AND j.scope=w.scope WHERE j.node=? AND j.source_job=? '
                      "AND j.action='verify' AND j.receipt_digest IS NOT NULL AND j.finished BETWEEN ? AND ? "
                      'ORDER BY j.seq DESC LIMIT 1', (node, source, ts - HISTORY_SECONDS, ts)).fetchone()
    s.require(not last or last['result'] == 'verified', '最近一次归档回读未通过，请先重新回读校验')


def busy(db, node, ts):
    return bool(db.execute("SELECT 1 FROM remote_archive_jobs WHERE node=? AND status IN ('pending','claimed') "
                           'AND expires>?', (node, ts)).fetchone())


def _expire(db, ts):
    db.execute("UPDATE remote_archive_jobs SET status='expired',finished=expires "
               "WHERE status IN ('pending','claimed') AND expires<=?", (ts,))


def _invalidate(db, node, ts):
    # A host has withdrawn or changed its local grant. Never carry over the
    # old directory, alert latch or work items to the replacement destination.
    db.execute("UPDATE remote_archive_jobs SET status='failed',finished=?,result='failed' "
               "WHERE node=? AND status IN ('pending','claimed')", (ts, node))
    db.execute('DELETE FROM remote_archive_catalog WHERE node=?', (node,))
    db.execute('DELETE FROM remote_archive_workers WHERE node=?', (node,))


def clear_node(db, node):
    for table in ('remote_archive_jobs', 'remote_archive_catalog', 'remote_archive_workers'):
        db.execute('DELETE FROM ' + table + ' WHERE node=?', (node,))


def maintain(db, ts):
    _expire(db, ts)
    cutoff = ts - HISTORY_SECONDS
    db.execute('DELETE FROM remote_archive_jobs WHERE finished<?', (cutoff,))
    db.execute('DELETE FROM remote_archive_catalog WHERE observed<?', (cutoff,))
    db.execute('DELETE FROM remote_archive_workers WHERE seen<?', (cutoff,))


def _owner(db, username):
    row = administrators.account(db, username)
    if row is None:
        raise administrators.Forbidden
    administrators.authorize(row, 'backup')
    return row


def enqueue(db, data, *, actor):
    action = data.get('action')
    s.require(type(action) is str and action in CONFIRM and data.get('confirm') == CONFIRM[action],
              '请确认本次只读归档操作')
    s.require(data.keys() == {'node', 'action', 'confirm'} | ({'source_job'} if action == 'verify' else set()))
    ident, ts = s.number(data['node'], 1), s.now()
    owner = _owner(db, actor)
    node = db.execute('SELECT id,name,management_revision,seen,sampled,interval FROM nodes WHERE id=?', (ident,)).fetchone()
    s.require(node and backup._current(node, ts) and not backup._rebind_pending(db, node, ts), '节点上报过期或正在重新绑定')
    worker = db.execute('SELECT scope,seen FROM remote_archive_workers WHERE node=?', (ident,)).fetchone()
    s.require(worker and ts - backup.READY_SECONDS < worker['seen'] <= ts, '归档核验未就绪，请先在被控独立授权')
    _expire(db, ts)
    s.require(not backup.busy(db, ident, ts) and not backup._control_busy(db, ident, ts), '节点已有在途任务')
    source, target = None, None
    if action == 'verify':
        source = control.identity(data['source_job'])
        s.require(source)
        target = _source(db, ident, worker['scope'], source, ts)['target']
    # Suppress accidental repeated transfers after a slow browser response.
    s.require(not db.execute('SELECT 1 FROM remote_archive_jobs WHERE node=? AND scope=? AND action=? '
                             "AND COALESCE(source_job,'')=? AND created>? LIMIT 1",
                             (ident, worker['scope'], action, source or '', ts - 30)).fetchone(),
              '相同请求间隔至少为 30 秒，请先刷新主控快照')
    job = str(uuid4())
    db.execute('INSERT INTO remote_archive_jobs(id,node,scope,node_revision,owner,owner_revision,action,source_job,'
               'target,status,created,expires) VALUES(?,?,?,?,?,?,?,?,?,?,?,?)',
               (job, ident, worker['scope'], node['management_revision'], owner['id'], owner['revision'], action,
                source, target, 'pending', ts, ts + backup.START_SECONDS))
    return {'id': job, 'status': 'pending'}


def claim(db, token, data):
    s.require(type(data.get('ready')) is bool and data.keys() == ({'ready', 'scope'} if data['ready'] else {'ready'}))
    scope = _scope(data['scope']) if data['ready'] else None
    node, ts = backup._authenticated_node(db, token), s.now()
    ident = node['id']
    _expire(db, ts)
    previous = db.execute('SELECT scope FROM remote_archive_workers WHERE node=?', (ident,)).fetchone()
    if not scope or backup._rebind_pending(db, node, ts):
        _invalidate(db, ident, ts)
        return {'job': None}
    if previous and previous['scope'] != scope:
        _invalidate(db, ident, ts)
    db.execute('INSERT INTO remote_archive_workers(node,scope,seen) VALUES(?,?,?) '
               'ON CONFLICT(node) DO UPDATE SET scope=excluded.scope,seen=excluded.seen', (ident, scope, ts))
    row = db.execute("SELECT * FROM remote_archive_jobs WHERE node=? AND scope=? AND status='pending'",
                     (ident, scope)).fetchone()
    if not row or not backup._current(node, ts) or backup._control_busy(db, ident, ts) or \
            backup._backup_busy(db, ident, ts) or remote_restore.busy(db, ident, ts):
        return {'job': None}
    job = dict(id=row['id'], scope=scope, action=row['action'])
    try:
        owner = administrators.current(db, row['owner'], row['owner_revision'])
        s.require(owner and db.execute('SELECT 1 FROM nodes WHERE id=? AND management_revision=?',
                                      (ident, row['node_revision'])).fetchone())
        administrators.authorize(owner, 'backup')
        if row['action'] == 'verify':
            job['artifact'] = _source(db, ident, scope, row['source_job'], ts)['artifact']
    except (ValueError, administrators.Forbidden):
        db.execute("UPDATE remote_archive_jobs SET status='failed',finished=?,result='failed' WHERE id=?", (ts, row['id']))
        return {'job': None}
    db.execute("UPDATE remote_archive_jobs SET status='claimed',claimed=?,expires=? WHERE id=?",
               (ts, ts + DEADLINES[row['action']], row['id']))
    return {'job': job}


def _save_catalog(db, node, scope, ts, catalog):
    from . import archive_alerts
    previous = db.execute('SELECT alert_level FROM remote_archive_catalog WHERE node=? AND scope=?',
                          (node['id'], scope)).fetchone()
    used, available = catalog['quota_used'], catalog['quota_available']
    level = archive_alerts.capacity(db, node_name=node['name'], used=used, available=available,
                                    previous=previous[0] if previous else 0, ts=ts)
    db.execute('INSERT INTO remote_archive_catalog(node,scope,observed,quota_used,quota_available,truncated,'
               'object_count,objects,alert_level) VALUES(?,?,?,?,?,?,?,?,?) ON CONFLICT(node) DO UPDATE SET '
               'scope=excluded.scope,observed=excluded.observed,quota_used=excluded.quota_used,'
               'quota_available=excluded.quota_available,truncated=excluded.truncated,object_count=excluded.object_count,'
               'objects=excluded.objects,alert_level=excluded.alert_level',
               (node['id'], scope, ts, used, available, int(catalog['truncated']), len(catalog['objects']),
                json.dumps(catalog['objects'], separators=(',', ':')), level))


def result(db, token, data):
    from . import archive_alerts
    job, scope, outcome = control.identity(data.get('id')), _scope(data.get('scope')), data.get('result')
    s.require(job and type(outcome) is str and data.keys() == {'id', 'scope', 'result'} |
              ({'catalog'} if outcome == 'listed' else set()))
    node, ts = backup._authenticated_node(db, token), s.now()
    row = db.execute('SELECT j.* FROM remote_archive_jobs j JOIN remote_archive_workers w '
                     'ON w.node=j.node AND w.scope=j.scope WHERE j.node=? AND j.id=? AND j.scope=?',
                     (node['id'], job, scope)).fetchone()
    if not row:
        raise s.Denied
    s.require(row['claimed'] is not None and outcome in (('listed', 'failed') if row['action'] == 'list' else VERIFY_RESULTS))
    if outcome == 'listed':
        _validate_catalog(data['catalog'])
    fingerprint = s.digest(json.dumps(data, sort_keys=True, separators=(',', ':')))
    if row['status'] in ('succeeded', 'failed'):
        s.require(row['receipt_digest'] == fingerprint, '不能替换已确认的归档回执')
        return {'ok': True}
    s.require(row['status'] == 'claimed' and row['claimed'] <= ts < row['expires'], '归档任务不在接收窗口内')
    status = 'succeeded' if outcome in ('listed', 'verified') else 'failed'
    if outcome == 'listed':
        _save_catalog(db, node, scope, ts, data['catalog'])
    elif row['action'] == 'verify' and outcome != 'verified':
        archive_alerts.verification(db, node_name=node['name'], target=row['target'], result=outcome, ts=ts)
    db.execute('UPDATE remote_archive_jobs SET status=?,result=?,finished=?,receipt_digest=? WHERE id=?',
               (status, outcome, ts, fingerprint, job))
    return {'ok': True}


def _latest(row, ts):
    if not row:
        return None
    job = {key: row[key] for key in ('id', 'action', 'status', 'result', 'created', 'finished', 'source_job')}
    if job['status'] in ('pending', 'claimed') and ts >= row['expires']:
        job.update(status='expired', finished=row['expires'])
    return job


def _catalog(db, row, ts, detail):
    if row['observed'] is None:
        return None
    value = dict(observed=row['observed'], quota_used=_public_number(row['quota_used']),
                 quota_available=_public_number(row['quota_available']), truncated=bool(row['truncated']))
    if not detail:
        return value | {'count': row['object_count']}
    entries = json.loads(row['objects'])
    receipts = _receipts(db, row['id'], ts, {r['object_name'] for r in entries})
    observations = {}
    for item in db.execute("SELECT source_job,result,finished FROM remote_archive_jobs WHERE node=? AND scope=? "
                           "AND action='verify' AND receipt_digest IS NOT NULL AND finished BETWEEN ? AND ? "
                           'ORDER BY seq DESC', (row['id'], row['scope'], ts - HISTORY_SECONDS, ts)):
        observations.setdefault(item['source_job'], dict(observed=item['finished'], result=item['result']))
    for obj in entries:
        receipt = receipts.get(obj['object_name'])
        obj.update(receipt=receipt, verification=observations.get(receipt['id']) if receipt else None,
                   size_bytes=_public_number(obj['size_bytes']), modified=_public_number(obj['modified']))
    return value | {'objects': entries}


def listing(db, data):
    """Read a coherent local snapshot; never dispatch a request from this path."""
    s.require(type(data) is dict and data.keys() == {'node'})
    ident, ts = data['node'], s.now()
    if ident is not None:
        s.number(ident, 1)
    # The overview deliberately does not select object names, digests or blobs.
    fields = ',c.objects' if ident is not None else ''
    where = 'WHERE n.id=? ' if ident is not None else ''
    args = (ident,) if ident is not None else ()
    nodes = db.execute('SELECT n.id,n.seen,n.sampled,n.interval,n.management_revision,w.scope,w.seen AS ready_at,'
                       'r.seen AS restore_at,c.observed,c.quota_used,c.quota_available,c.truncated,c.object_count,'
                       'EXISTS(SELECT 1 FROM pairing p WHERE p.name=n.name AND p.expires>?) AS rebinding,'
                       'EXISTS(SELECT 1 FROM remote_restore_jobs j WHERE j.node=n.id AND '
                       "((j.status='pending' AND j.expires>?) OR j.status='claimed' OR "
                       "(j.status='uncertain' AND j.reviewed IS NULL))) AS restoring,"
                       'EXISTS(SELECT 1 FROM commands k WHERE k.node=n.id AND '
                       "((k.status='pending' AND k.expires>?) OR (k.delivered IS NOT NULL AND "
                       "k.status IN ('pending','expired','cancelled') AND k.expires>?))) AS controlling" + fields +
                       ' FROM nodes n LEFT JOIN remote_archive_workers w ON w.node=n.id '
                       'LEFT JOIN remote_restore_workers r ON r.node=n.id '
                       'LEFT JOIN remote_archive_catalog c ON c.node=n.id AND c.scope=w.scope '
                       'AND c.observed BETWEEN ? AND ? ' + where + s.NODE_ORDER_SQL,
                       (ts, ts, ts, ts - control.ACK_GRACE, ts - HISTORY_SECONDS, ts, *args)).fetchall()
    s.require(ident is None or nodes, '节点不存在')
    latest = {row['node']: _latest(row, ts) for row in db.execute(
        'SELECT j.* FROM remote_archive_jobs j JOIN (SELECT j.node,MAX(j.seq) AS last_seq '
        'FROM remote_archive_jobs j JOIN remote_archive_workers w ON j.node=w.node AND j.scope=w.scope '
        'WHERE (j.finished IS NULL OR j.finished>=?) ' + ('AND j.node=? ' if ident is not None else '') +
        'GROUP BY j.node) t ON j.seq=t.last_seq', (ts - HISTORY_SECONDS, *args))}
    result = []
    for node in nodes:
        current = backup._current(node, ts) and not node['rebinding']
        task = latest.get(node['id'])
        def ready(stamp):
            return bool(current and stamp is not None and ts - backup.READY_SECONDS < stamp <= ts)
        result.append(dict(node=node['id'], node_revision=node['management_revision'], ready=ready(node['ready_at']),
                           restore_ready=ready(node['restore_at']), restore_busy=bool(node['restoring']),
                           busy=bool(node['controlling'] or (task and task['status'] in ('pending', 'claimed'))),
                           latest=task, catalog=_catalog(db, node, ts, ident is not None)))
    return dict(ts=ts, nodes=result)
