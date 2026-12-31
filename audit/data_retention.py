"""Automatic history retention; callers own authorization and the transaction."""

SCHEMA = '''
CREATE TABLE IF NOT EXISTS node_retention(
 node INTEGER PRIMARY KEY CHECK(node>0),
 raw_hours INTEGER NOT NULL CHECK(raw_hours BETWEEN 1 AND 336),
 trend_days INTEGER NOT NULL CHECK(trend_days BETWEEN 7 AND 365),
 event_days INTEGER NOT NULL CHECK(event_days BETWEEN 1 AND 365),
 cleanup_minute INTEGER NOT NULL DEFAULT -1 CHECK(cleanup_minute BETWEEN -1 AND 1439));
CREATE TABLE IF NOT EXISTS data_retention_runs(
 scope_node INTEGER PRIMARY KEY, utc_day INTEGER NOT NULL);
'''
NODE_FIELDS = ('raw_hours', 'trend_days', 'event_days')
GLOBAL_FIELDS = (*NODE_FIELDS, 'logs_days', 'operations_days')
CADENCE_SECONDS = 30
CONFIRM = '保存清理策略'


def listing(db, data):
    from . import store as s

    s.require(isinstance(data, dict) and not data)
    cfg = s.settings(db)
    nodes = s.records(db, 'SELECT r.node,r.raw_hours,r.trend_days,r.event_days,r.cleanup_minute FROM node_retention r '
                          'JOIN nodes n ON n.id=r.node ORDER BY r.node')
    return {'global': {key: cfg[key] for key in (*GLOBAL_FIELDS, 'cleanup_minute')},
            'nodes': nodes, 'cadence_seconds': CADENCE_SECONDS}


def configure(db, data):
    from . import store as s

    s.require(isinstance(data, dict))
    action = data.get('action')
    s.require(isinstance(action, str) and action in ('global', 'node', 'inherit'))
    fields = GLOBAL_FIELDS if action == 'global' else NODE_FIELDS if action == 'node' else ()
    keys = {'action', 'confirm', *fields}
    if action != 'global':
        keys.add('node')
    s.require(keys <= data.keys() <= keys | ({'cleanup_minute'} if fields else set()))
    s.require(data['confirm'] == CONFIRM, '请输入保存清理策略确认')
    # Validate the whole request before the first write, even for direct callers.
    values = {key: s.number(data[key], *s.RULES[key][1:]) for key in fields}
    if 'cleanup_minute' in data:
        values['cleanup_minute'] = s.number(data['cleanup_minute'], -1, 1439)
    if action == 'global':
        for key, value in values.items():
            s.put(db, key, value)
        label = '全局'
    else:
        node = s.number(data['node'], 1)
        s.require(db.execute('SELECT 1 FROM nodes WHERE id=?', (node,)).fetchone(), '节点不存在')
        if action == 'node':
            db.execute('INSERT INTO node_retention(node,raw_hours,trend_days,event_days,cleanup_minute) VALUES(?,?,?,?,COALESCE(?,-1)) '
                       'ON CONFLICT(node) DO UPDATE SET raw_hours=excluded.raw_hours,'
                       'trend_days=excluded.trend_days,event_days=excluded.event_days,'
                       'cleanup_minute=COALESCE(?,node_retention.cleanup_minute)',
                       (node, *(values[key] for key in NODE_FIELDS), values.get('cleanup_minute'), values.get('cleanup_minute')))
        else:
            db.execute('DELETE FROM node_retention WHERE node=?', (node,))
        label = f'节点 #{node}'
    detail = ', '.join(f'{key}={value}' for key, value in values.items()) if values else '继承全局'
    s.log(db, f'保存清理策略 · {label} · {detail}')
    return listing(db, {})


def effective(db, node, cfg=None):
    """Resolve one live node's history policy; unowned history uses global values."""
    from . import store as s

    # Resolve overrides and persisted defaults in one read, preserving history
    # readers' constant query count. A supplied maintenance snapshot skips kv.
    columns, args = [], []
    for key in NODE_FIELDS:
        fallback = f"(SELECT value FROM kv WHERE key='{key}')," if cfg is None else ''
        columns.append(f'COALESCE(r.{key},{fallback}?) AS {key}')
        args.append(s.RULES[key][0] if cfg is None else cfg[key])
    row = db.execute('SELECT ' + ','.join(columns) + ' FROM (SELECT CAST(? AS BIGINT) AS node) selected '
                     'LEFT JOIN nodes n ON n.id=selected.node LEFT JOIN node_retention r ON r.node=n.id',
                     (*args, node)).fetchone()
    return dict(row)


def maintain(db, ts, cfg):
    """Run each maintenance round, keeping work queues and live state independent."""
    from . import abuse

    # Rebinding preserves a node policy; revocation (including SQLite ID reuse)
    # must not let a replacement node inherit an unrelated override.
    db.execute('DELETE FROM node_retention WHERE NOT EXISTS '
               '(SELECT 1 FROM nodes WHERE nodes.id=node_retention.node)')
    db.execute('DELETE FROM data_retention_runs WHERE scope_node<>0 AND NOT EXISTS '
               '(SELECT 1 FROM nodes WHERE nodes.id=data_retention_runs.scope_node)')
    day, seconds = divmod(ts, 86400)
    minute = seconds // 60
    last_run = {row[0]: row[1] for row in db.execute('SELECT scope_node,utc_day FROM data_retention_runs')}
    overrides = [dict(row) for row in db.execute('SELECT * FROM node_retention')]

    def due(node, scheduled):
        return scheduled < 0 or scheduled <= minute and day > last_run.get(node, -1)

    global_due = due(0, cfg['cleanup_minute'])
    due_overrides = [row for row in overrides if due(row['node'], row['cleanup_minute'])]
    # Live safety evidence is independent of user retention and of the timezone.
    db.execute('DELETE FROM abuse_observations WHERE sampled<?', (ts - abuse.MAX_WINDOW * 60 - 120,))
    if not global_due and not due_overrides:
        return
    for table, field, policy, unit in (
        ('samples', 'ts', 'raw_hours', 3600),
        ('host_samples', 'ts', 'raw_hours', 3600),
        # A single expired sample expires the whole rollup, even if its tail is newer.
        ('history_rollups', 'first_ts', 'raw_hours', 3600),
        ('pool_samples', 'ts', 'raw_hours', 3600),
        ('pool_series', 'last_seen', 'raw_hours', 3600),
        ('hourly', 'hour', 'trend_days', 86400),
        ('events', 'ended', 'event_days', 86400),
        ('reports', 'ts', 'event_days', 86400),
        ('abuse_cases', 'finished', 'event_days', 86400),
    ):
        # The first bound lets the timestamp index skip all definitely retained
        # rows. The correlated lookup is by node primary key, not a node loop.
        minimum = min([cfg[policy], *(row[policy] for row in overrides)])
        where = (f'{field}<? AND {field}<?-COALESCE('
                 f'(SELECT r.{policy} FROM node_retention r WHERE r.node={table}.node),?)*?')
        args = [ts - minimum * unit, ts, cfg[policy], unit]
        if len(due_overrides) != len(overrides) or not global_due:
            where += (f' AND COALESCE((SELECT CASE WHEN r.cleanup_minute<0 OR '
                      '(r.cleanup_minute<=? AND COALESCE(run.utc_day,-1)<?) THEN 1 ELSE 0 END '
                      f'FROM node_retention r LEFT JOIN data_retention_runs run ON run.scope_node=r.node '
                      f'WHERE r.node={table}.node),?)=1')
            args.extend((minute, day, int(global_due)))
        if table == 'abuse_cases':
            guard, extra = abuse.history_guard(ts)
            where += guard
            args.extend(extra)
        db.execute(f'DELETE FROM {table} WHERE {where}', args)
    if global_due:
        db.execute('DELETE FROM logs WHERE ts<?', (ts - cfg['logs_days'] * 86400,))
        db.execute('DELETE FROM operations WHERE ts<=?', (ts - cfg['operations_days'] * 86400,))
    finished = [row['node'] for row in due_overrides if row['cleanup_minute'] >= 0]
    if global_due and cfg['cleanup_minute'] >= 0:
        finished.append(0)
    for node in finished:
        db.execute('INSERT INTO data_retention_runs(scope_node,utc_day) VALUES(?,?) '
                   'ON CONFLICT(scope_node) DO UPDATE SET utc_day=excluded.utc_day', (node, day))
