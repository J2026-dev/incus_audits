"""Minimal administrative operation history, independent of the work queues.

Call record() with the authenticated username (or 'root') and, optionally,
known display identifiers, never raw request values or exception messages.
The caller owns authorization and the transaction. Call maintain() in the
same write transaction just before the normal job-table maintenance.
"""
import re


LIMIT = 100
RETENTION = 90 * 86400
SCHEMA = '''
CREATE TABLE IF NOT EXISTS operations (
    id INTEGER PRIMARY KEY, ts INTEGER NOT NULL, actor TEXT NOT NULL,
    action TEXT NOT NULL, node INTEGER, node_name TEXT, target TEXT, job TEXT,
    outcome TEXT NOT NULL CHECK (outcome IN ('applied','queued','failed','rejected')),
    job_status TEXT, job_finished INTEGER,
    scheduled_plan TEXT,instance_uuid TEXT,scheduled_at BIGINT
);
CREATE INDEX IF NOT EXISTS operations_latest ON operations(ts DESC,id DESC);
CREATE INDEX IF NOT EXISTS operations_job ON operations(job) WHERE job IS NOT NULL;
'''

# Explicit operations only. Agent callbacks, reads, and sign-in attempts do
# not provide action names or an authenticated audit actor here.
_JOB_ACTIONS = {
    'commands': ('control', 'control/ban', 'control/unban', 'control/auto_ban'),
    'inspection_jobs': ('inspection',),
    'remote_backup_jobs': ('backup/request', 'backup/scheduled'),
    'remote_restore_jobs': ('restore/request',),
    'remote_archive_jobs': ('backup/archive/request',),
}
_ACTION_TABLE = {action: table for table, actions in _JOB_ACTIONS.items() for action in actions}
ACTIONS = frozenset({
    'administrators', 'administrators/create', 'administrators/update', 'administrators/delete',
    'integrations', 'pair', 'rebind', 'pair/cancel', 'node', 'node/rename', 'node/interval',
    'node/revoke', 'node/order', 'ack', 'settings', 'audit', 'backup', 'maintenance', 'instance-meta',
    'tg/ack', 'tg/mute', 'tg/unmute', 'telegram/schedule', 'abuse/policy', 'purge', 'root/passwd', 'backup/schedule', 'data/clean', 'data/policy', 'data/downsample/save',
}).union(_ACTION_TABLE)
_OUTCOMES = frozenset({'applied', 'queued', 'failed', 'rejected'})
_TERMINAL = ('succeeded', 'failed', 'cancelled', 'expired', 'uncertain')
_RESULT_STATES = {
    'commands': ('succeeded', 'failed'),
    # Identity/state changes can still invalidate a successful inspection.
    'inspection_jobs': ('failed',),
    'remote_backup_jobs': ('succeeded', 'failed', 'uncertain'),
    'remote_restore_jobs': ('succeeded', 'failed', 'uncertain'),
    'remote_archive_jobs': ('succeeded', 'failed'),
}
_ACTOR = re.compile(r'[A-Za-z0-9][A-Za-z0-9_.-]{0,31}')
_JOB_ID = re.compile(r'[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}')
_NIL_JOB = '00000000-0000-0000-0000-000000000000'


def _label(value, limit):
    if isinstance(value, str) and 0 < len(value) <= limit and value.isprintable() and value.strip() == value:
        return value
    return None


def _node_id(value):
    return value if type(value) is int and 0 < value <= 2**53 else None


def _job_id(value):
    if isinstance(value, str) and len(value) == 36:
        value = value.lower()
        if _JOB_ID.fullmatch(value) and value != _NIL_JOB:
            return value
    return None


def record(db, ts, actor, action, *, node=None, node_name=None, target=None, job=None, outcome='applied', schedule=None):
    """Append one operation. Actions use route names relative to /api/v1/."""
    if not isinstance(actor, str) or not _ACTOR.fullmatch(actor):
        raise ValueError('Invalid operation actor')
    if not isinstance(action, str):
        raise ValueError('Invalid operation action')
    action = action.removeprefix('/api/v1/')
    if action not in ACTIONS:
        raise ValueError('Invalid operation action')
    if not isinstance(outcome, str) or outcome not in _OUTCOMES:
        raise ValueError('Invalid operation outcome')
    if type(ts) is not int or not 0 <= ts < 2**63:
        raise ValueError('Invalid operation timestamp')
    job = _job_id(job) if outcome == 'queued' and action in _ACTION_TABLE else None
    plan = uuid = slot = None
    if schedule is not None:
        if (type(schedule) is not dict or schedule.keys() != {'plan', 'uuid', 'slot'} or
                action != 'backup/scheduled' or not job or not _job_id(schedule['plan']) or
                not _job_id(schedule['uuid']) or type(schedule['slot']) is not int or
                not 0 <= schedule['slot'] <= ts):
            raise ValueError('Invalid schedule provenance')
        plan, uuid, slot = schedule['plan'], schedule['uuid'], schedule['slot']
    db.execute('INSERT INTO operations(ts,actor,action,node,node_name,target,job,outcome,scheduled_plan,instance_uuid,scheduled_at) '
               'VALUES(?,?,?,?,?,?,?,?,?,?,?)',
               (ts, actor, action, _node_id(node), _label(node_name, 48), _label(target, 257), job, outcome, plan, uuid, slot))


def _placeholders(values):
    return ','.join('?' for _ in values)


def _job_match(table):
    # Only internally enumerated tables/actions are used in SQL. Job UUIDs are
    # scoped to a table and, if recorded, to the node, target and command kind.
    actions = _placeholders(_JOB_ACTIONS[table])
    match = (f"o.job IS NOT NULL AND j.id=o.job AND o.outcome='queued' AND o.action IN ({actions}) "
             'AND (o.node IS NULL OR j.node=o.node) AND (o.target IS NULL OR j.target=o.target)')
    if table == 'commands':
        match += (" AND ((o.action='control' AND j.action IN ('ban','unban'))"
                  " OR (j.action IN ('ban','unban','auto_ban') AND o.action='control/' || j.action))")
    return match


def _live_status(row, table, ts):
    status = row['status']
    if status == 'pending':
        if row['expires'] <= ts:
            # No result was recorded by expiry. A sent command might still
            # acknowledge within its grace window; a future read can change.
            return 'expired', row['expires']
        return ('sent' if row['delivered'] is not None else 'pending'), None
    if status == 'claimed' and table == 'remote_archive_jobs':
        return ('expired', row['expires']) if row['expires'] <= ts else ('claimed', None)
    if status == 'claimed' and table in ('remote_backup_jobs', 'remote_restore_jobs') and row['claimed'] is not None:
        from .remote_backup import RESULT_SECONDS
        deadline = row['claimed'] + RESULT_SECONDS
        return ('uncertain', deadline) if deadline <= ts else ('claimed', None)
    if status in _TERMINAL and row['finished'] is not None:
        return status, row['finished']
    return 'unknown', None


def listing(db, ts):
    """Return the newest retained operations; status/finished describe jobs only."""
    items = {}
    for row in db.execute('SELECT id,ts,actor,action,node,node_name,target,job,outcome,job_status,job_finished,'
                          'scheduled_plan,instance_uuid,scheduled_at '
                          'FROM operations ORDER BY ts DESC,id DESC LIMIT ?', (LIMIT,)):
        item = dict(row)
        cached_status, cached_finished = item.pop('job_status'), item.pop('job_finished')
        plan, uuid, slot = item.pop('scheduled_plan'), item.pop('instance_uuid'), item.pop('scheduled_at')
        if plan is not None and uuid is not None and slot is not None:
            item['schedule'] = dict(plan=plan, uuid=uuid, slot=slot)
        if item['outcome'] == 'queued':
            item.update(status=cached_status or 'unknown', finished=cached_finished)
        else:
            item.update(status=None, finished=None)
        items[item['id']] = item

    for table, actions in _JOB_ACTIONS.items():
        ids = [item['id'] for item in items.values() if item['job'] and item['action'] in actions]
        if not ids:
            continue
        placeholders = _placeholders(ids)
        delivery = ('j.claimed, NULL AS delivered' if table in ('remote_backup_jobs', 'remote_restore_jobs', 'remote_archive_jobs')
                    else 'NULL AS claimed, j.delivered')
        for row in db.execute(f'SELECT o.id,j.status,j.expires,j.finished,{delivery} FROM operations o '
                              f'JOIN {table} j ON {_job_match(table)} WHERE o.id IN ({placeholders})', (*actions, *ids)):
            status, finished = _live_status(row, table, ts)
            items[row['id']].update(status=status, finished=finished)
    return {'operations': list(items.values())}


def _preserve(db, ts, table, condition, params, *, expire_pending=False):
    status = "CASE WHEN j.finished IS NULL THEN 'expired' ELSE j.status END" if expire_pending else 'j.status'
    finished = 'COALESCE(j.finished,j.expires)' if expire_pending else 'j.finished'
    # The predicate only selects known finish times. Only changed entries are
    # written, including when several audit requests reference the same job.
    db.execute(f'''UPDATE operations AS o SET job_status={status},job_finished={finished}
                   FROM {table} j WHERE {_job_match(table)} AND ({condition})
                   AND (o.job_status IS NULL OR o.job_status<>{status}
                        OR o.job_finished IS NULL OR o.job_finished<>{finished})''',
               (*_JOB_ACTIONS[table], *params))


def preserve_node(db, ts, node):
    """Save observed terminal results before rebind/enroll/revoke clears a node.

    Pass the node ID and call in the same write transaction, immediately before
    deleting its jobs. Missing and in-flight jobs do not acquire a result.
    """
    if _node_id(node) is None:
        return
    condition = f'j.node=? AND j.finished IS NOT NULL AND j.status IN ({_placeholders(_TERMINAL)})'
    for table in _JOB_ACTIONS:
        _preserve(db, ts, table, condition, (node, *_TERMINAL))


def preserve_result(db, ts, action, job):
    """Save an immutable result after the authenticated agent handler accepts it.

    Pass the enqueue action (control, inspection, or backup/request) and the
    result's job UUID in the same transaction. Repeated calls don't rewrite
    known results. Successful inspections are deferred until job cleanup.
    """
    action = action.removeprefix('/api/v1/') if isinstance(action, str) else None
    table = _ACTION_TABLE.get(action)
    job = _job_id(job)
    if table is None or job is None:
        return
    states = _RESULT_STATES[table]
    condition = f'j.id=? AND j.finished IS NOT NULL AND j.status IN ({_placeholders(states)})'
    params = (job, *states)
    if action in ('control/ban', 'control/unban', 'control/auto_ban'):
        condition += ' AND j.action=?'
        params += (action.split('/')[1],)
    _preserve(db, ts, table, condition, params)


def preserve_inspection_cleanup(db, ts, cutoff):
    """Called by inspection cleanup, after expiring pending jobs and before deleting rows."""
    condition = f'j.finished<=? AND j.status IN ({_placeholders(_TERMINAL)})'
    _preserve(db, ts, 'inspection_jobs', condition, (cutoff, *_TERMINAL))


def preserve_backup_cleanup(db, ts, cutoff):
    """Save terminal backup outcomes after advancing the job deadlines."""
    condition = f'j.finished<? AND j.status IN ({_placeholders(_TERMINAL)})'
    _preserve(db, ts, 'remote_backup_jobs', condition, (cutoff, *_TERMINAL))


def snapshot_jobs(db, ts):
    """Copy only statuses that normal cleanup is about to discard.

    Run immediately before that cleanup, in the same write transaction.
    Inspection and backup snapshot at deletion in their own maintenance.
    No job row or dispatch state is copied or modified.
    """
    from . import control, remote_backup, remote_archive

    for table, retention, comparison in (
        ('commands', control.RETENTION, '<'),
        ('remote_restore_jobs', remote_backup.HISTORY_SECONDS, '<'),
        ('remote_archive_jobs', remote_archive.HISTORY_SECONDS, '<'),
    ):
        cutoff = ts - retention
        # A read-only archive claim also expires at expires. After a long
        # outage, expiration and history pruning can happen in the same pass.
        # Never project this onto backup/import claims, which become uncertain.
        waiting = "j.status IN ('pending','claimed')" if table == 'remote_archive_jobs' else "j.status='pending'"
        _preserve(db, ts, table, f"(j.status IN ({_placeholders(_TERMINAL)}) AND j.finished{comparison}?) "
                  f"OR ({waiting} AND j.finished IS NULL AND j.expires<=? AND j.expires{comparison}?)",
                  (*_TERMINAL, cutoff, ts, cutoff), expire_pending=True)


def maintain(db, ts, retention_days=None):
    """Prune configured history and snapshot jobs before their normal cleanup."""
    from .store import number, settings

    if retention_days is None:
        retention_days = settings(db)['operations_days']
    number(retention_days, 1, 3650)
    db.execute('DELETE FROM operations WHERE ts<=?', (ts - retention_days * 86400,))
    snapshot_jobs(db, ts)
