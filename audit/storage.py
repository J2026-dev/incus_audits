"""Admin-only read-only preview and matching transactional deletion of historical rows."""
from .database import Postgres
from . import abuse
from .store import log, now, number, require

HISTORY = {'samples': 'ts', 'host_samples': 'ts', 'history_rollups': 'first_ts', 'pool_samples': 'ts',
           'hourly': 'hour', 'events': 'ended', 'reports': 'ts', 'abuse_cases': 'finished'}


def last_field(table, field):
    return 'last_ts' if table == 'history_rollups' else field


def window(table, start, end):
    # Manual deletion must cover every represented sample. A rollup's actual
    # inclusive endpoints need not coincide with its nominal bucket boundaries.
    field = HISTORY[table]
    where = f'{field}>=? AND {field}<?'
    args = [start, end - 3599 if table == 'hourly' else end]
    if table == 'history_rollups':
        where += ' AND last_ts>=first_ts AND last_ts<?'
        args.append(end)
    return where, args


def scope(db, data):
    node, start, end = (number(data[key]) for key in ('node', 'start', 'end'))
    require(start < end <= now() + 1, '请选择有效的历史时间范围')
    if node:
        require(db.execute('SELECT 1 FROM nodes WHERE id=?', (node,)).fetchone(), '节点不存在，请重新选择')
    for table, field in HISTORY.items():
        where, args = window(table, start, end)
        if node:
            where += ' AND node=?'
            args.append(node)
        if table == 'abuse_cases':
            guard, extra = abuse.history_guard(now())
            where += guard
            args.extend(extra)
        yield table, field, where, args


def _legacy_scope(db, data):
    # The original management dialog renders a fixed set of count labels.
    # Count each rollup once under the corresponding visible sample category.
    for table, field, where, args in scope(db, data):
        if table == 'history_rollups':
            yield 'samples', table, field, where + " AND target<>''", args
            yield 'host_samples', table, field, where + " AND target=''", args
        else:
            yield table, table, field, where, args


def preview(db, data):
    require(set(data) == {'node', 'start', 'end'})
    if data['end'] is None:
        data = dict(data, end=now())
    if isinstance(db, Postgres):
        size = db.execute('SELECT pg_database_size(current_database())').fetchone()[0]
    else:
        size = db.execute('PRAGMA page_count').fetchone()[0] * db.execute('PRAGMA page_size').fetchone()[0]
    counts, times = {}, []
    for label, table, field, where, args in _legacy_scope(db, data):
        row = db.execute(f'SELECT count(*),min({field}),max({last_field(table, field)}) '
                         f'FROM {table} WHERE {where}', args).fetchone()
        counts[label] = counts.get(label, 0) + row[0]
        if row[0]:
            times.extend([row[1], row[2]])
    return dict(size=size, end=data['end'], counts=counts, first=min(times, default=None), last=max(times, default=None))


def purge(db, data):
    require(set(data) == {'node', 'start', 'end', 'counts', 'confirm'})
    require(data['confirm'] == '清除历史', '确认文字不匹配')
    counts = data['counts']
    require(isinstance(counts, dict) and set(counts) == HISTORY.keys() - {'history_rollups'})
    for count in counts.values():
        number(count)
    # Called inside a write transaction. Any mismatch rolls back the entire request.
    deleted = dict.fromkeys(counts, 0)
    for label, table, _, where, args in _legacy_scope(db, data):
        deleted[label] += db.execute(f'DELETE FROM {table} WHERE {where}', args).rowcount
    require(deleted == counts, '历史数据已变化，请重新预览后再清理')
    # Transient evidence is not part of historical preview counts, but must not
    # survive deletion of the matching node/time range. Include in-flight jobs.
    where = 'created<? AND (finished IS NULL OR finished>=?)'
    args = [data['end'], data['start']]
    if data['node']:
        where += ' AND node=?'
        args.append(data['node'])
    db.execute(f'DELETE FROM inspection_jobs WHERE {where}', args)
    # Do not let a previously collected abuse window trigger a new action
    # after the administrator cleans related history. Already delivered work
    # cannot be recalled; retain its ability to send an acknowledgement.
    node = data['node'] or None
    abuse.cancel_waiting(db, node, 'history_purged')
    abuse.reset_observations(db, node)
    db.execute('UPDATE abuse_policies SET updated=?' + (' WHERE node=?' if node else ''),
               (now(), node) if node else (now(),))
    label = f"节点 #{data['node']}" if data['node'] else '全部节点'
    log(db, f"清除历史 · {label} · [{data['start']}, {data['end']}) · {sum(counts.values())} 条")
    return dict(deleted=counts)
