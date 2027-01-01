"""Optional, controller-only reduction of old raw samples, one bounded transaction at a time."""
from bisect import bisect_left
from collections import deque
from dataclasses import dataclass, field
import hashlib
import itertools
import json
import logging
import time

from . import data_cleanup, rollups, store as s
from .database import Postgres

SCHEMA = '''
CREATE TABLE IF NOT EXISTS history_rollups(
 node INTEGER NOT NULL,host_epoch TEXT NOT NULL,target TEXT NOT NULL,
 first_ts INTEGER NOT NULL,last_ts INTEGER NOT NULL CHECK(last_ts>=first_ts),
 step INTEGER NOT NULL CHECK(step IN (300,900,3600)),metrics TEXT NOT NULL,
 PRIMARY KEY(node,host_epoch,target,first_ts));
CREATE INDEX IF NOT EXISTS history_rollups_time ON history_rollups(first_ts);
CREATE TABLE IF NOT EXISTS downsample_policy(
 scope_node INTEGER PRIMARY KEY CHECK(scope_node>=0),
 after_hours INTEGER NOT NULL CHECK(after_hours BETWEEN 0 AND 335),
 bucket_minutes INTEGER NOT NULL CHECK(bucket_minutes IN (5,15,60)));
CREATE TABLE IF NOT EXISTS downsample_runs(
 node INTEGER PRIMARY KEY, updated INTEGER NOT NULL,status TEXT NOT NULL,
 raw_rows INTEGER NOT NULL DEFAULT 0,rollup_rows INTEGER NOT NULL DEFAULT 0,saved_bytes INTEGER NOT NULL DEFAULT 0,
 signature TEXT,through_ts INTEGER,page_end INTEGER,after_target TEXT);
'''
DEFAULT = dict(after_hours=0, bucket_minutes=15)
CONFIRM = '保存降采样策略'
CADENCE = 30
PREVIEW_LIMIT = 100000
PAGE_SIZE = 4096
MAX_PAGES = 16
MAX_TARGETS = 96
ROUND_SECONDS = 3
PAGE_SECONDS = 0.65


def listing(db, data):
    s.require(data == {})
    policies = s.records(db, 'SELECT scope_node AS node,after_hours,bucket_minutes FROM downsample_policy '
                             'WHERE scope_node=0 OR EXISTS (SELECT 1 FROM nodes WHERE id=scope_node) ORDER BY scope_node')
    default = DEFAULT.copy()
    if policies and policies[0]['node'] == 0:
        default = policies.pop(0)
        del default['node']
    runs = []
    for row in db.execute('''SELECT r.node,r.updated,r.status,r.raw_rows,r.rollup_rows,r.saved_bytes,
                           r.signature,r.through_ts,n.host_epoch,COALESCE(p.after_hours,?) AS after_hours,
                           COALESCE(p.bucket_minutes,?) AS bucket_minutes,COALESCE(t.raw_hours,?) AS hours
                           FROM downsample_runs r JOIN nodes n ON n.id=r.node
                           LEFT JOIN downsample_policy p ON p.scope_node=n.id
                           LEFT JOIN node_retention t ON t.node=n.id ORDER BY r.node''',
                          (default['after_hours'], default['bucket_minutes'], s.settings(db)['raw_hours'])):
        run = {key: row[key] for key in ('node', 'updated', 'status', 'raw_rows', 'rollup_rows', 'saved_bytes', 'through_ts')}
        if row['after_hours'] and row['hours'] <= row['after_hours']:
            run.update(status='not_applicable', through_ts=None)
        elif not row['after_hours'] or not row['host_epoch']:
            run.update(status='idle', through_ts=None)
        elif row['signature'] != _signature(row, row['bucket_minutes'] * 60):
            if row['status'] == 'running' or row['signature'] is not None:
                run['status'] = 'pending'
            run['through_ts'] = None
        runs.append(run)
    return {'global': default, 'nodes': policies, 'runs': runs, 'cadence_seconds': CADENCE}


def _validate(db, data):
    s.require(type(data) is dict and {'action', 'node'} <= data.keys())
    node = s.number(data['node'])
    if node:
        s.require(db.execute('SELECT 1 FROM nodes WHERE id=?', (node,)).fetchone(), '节点不存在')
    if data['action'] == 'inherit':
        s.require(node and set(data) == {'node', 'action'})
        value = db.execute('SELECT after_hours,bucket_minutes FROM downsample_policy WHERE scope_node=0').fetchone()
        return node, dict(value) if value else DEFAULT.copy()
    s.require(data['action'] == 'set' and set(data) == {'action', 'node', *DEFAULT})
    after = s.number(data['after_hours'], 0, 335)
    minutes = s.number(data['bucket_minutes'])
    s.require(minutes in (5, 15, 60), '汇总间隔只能为 5、15 或 60 分钟')
    return node, dict(after_hours=after, bucket_minutes=minutes)


def _bounds(ts, hours, policy):
    step = policy['bucket_minutes'] * 60
    # Only close whole UTC buckets. Never consume the fresh side of the age boundary.
    end = (ts - policy['after_hours'] * 3600) // step * step
    return max(0, ts - hours * 3600), end, step


def _scope(db, data, policy):
    # Bind approval to the setting and its effective scope, not a moving count of
    # samples. Regular heartbeats must not invalidate a pending confirmation.
    node = data['node']
    where = 'n.id=?' if node else 'p.scope_node IS NULL'
    nodes = s.records(db, 'SELECT n.id,n.host_epoch,n.management_revision,COALESCE(r.raw_hours,?) AS hours,'
                      'p.after_hours,p.bucket_minutes FROM nodes n LEFT JOIN node_retention r ON r.node=n.id '
                      'LEFT JOIN downsample_policy p ON p.scope_node=n.id WHERE ' + where + ' ORDER BY n.id',
                      (s.settings(db)['raw_hours'],) + ((node,) if node else ()))
    current = s.records(db, 'SELECT after_hours,bucket_minutes FROM downsample_policy WHERE scope_node=0')
    payload = json.dumps(['downsample', data, policy, current, nodes], sort_keys=True, separators=(',', ':'))
    return nodes, hashlib.sha256(payload.encode()).hexdigest()


def preview(db, data):
    node, policy = _validate(db, data)
    ts, candidates, inactive = s.now(), 0, 0
    with data_cleanup.budget(db) as deadline:
        nodes, fingerprint = _scope(db, data, policy)
        for n in nodes:
            if not policy['after_hours']:
                break
            if n['hours'] <= policy['after_hours']:
                inactive += 1
                continue
            if not n['host_epoch'] or candidates > PREVIEW_LIMIT:
                continue
            begin, end, _ = _bounds(ts, n['hours'], policy)
            for table, epoch in (('samples', 'host_epoch'), ('host_samples', 'epoch')):
                data_cleanup.check_deadline(db, deadline)
                candidates += db.execute(f'SELECT count(*) FROM (SELECT 1 FROM {table} WHERE node=? AND {epoch}=? '
                                         'AND ts>=? AND ts<? LIMIT ?) AS candidates',
                                         (n['id'], n['host_epoch'], begin, end, PREVIEW_LIMIT + 1 - candidates)).fetchone()[0]
                if candidates > PREVIEW_LIMIT:
                    break
    return dict(node=node, **policy, token=data_cleanup.preview_token(fingerprint),
                affected_nodes=len(nodes), inactive_nodes=inactive,
                eligible_rows=min(candidates, PREVIEW_LIMIT), truncated=candidates > PREVIEW_LIMIT)


def configure(db, data):
    s.require(type(data) is dict and data.get('confirm') == CONFIRM, '请输入保存降采样策略确认')
    request = {k: v for k, v in data.items() if k not in ('confirm', 'token')}
    node, policy = _validate(db, request)
    try:
        expected = data_cleanup.read_preview_token(data.get('token'))
    except ValueError:
        raise ValueError('降采样预览已过期或无效，请重新预览') from None
    s.require(_scope(db, request, policy)[1] == expected, '降采样策略或节点范围已变化，请重新预览')
    if data['action'] == 'inherit':
        db.execute('DELETE FROM downsample_policy WHERE scope_node=?', (node,))
        detail = '继承全局'
    else:
        db.execute('INSERT INTO downsample_policy(scope_node,after_hours,bucket_minutes) VALUES(?,?,?) '
                   'ON CONFLICT(scope_node) DO UPDATE SET after_hours=excluded.after_hours,bucket_minutes=excluded.bucket_minutes',
                   (node, policy['after_hours'], policy['bucket_minutes']))
        detail = (f"{policy['after_hours']} 小时前按 {policy['bucket_minutes']} 分钟汇总" if policy['after_hours'] else '关闭')
    if node:
        db.execute("UPDATE downsample_runs SET status='idle',signature=NULL WHERE node=?", (node,))
    else:
        db.execute("UPDATE downsample_runs SET status='idle',signature=NULL WHERE NOT EXISTS "
                   '(SELECT 1 FROM downsample_policy p WHERE p.scope_node=downsample_runs.node)')
    s.log(db, '历史降采样 · ' + (f'节点 #{node}' if node else '全局') + ' · ' + detail)
    return listing(db, {})


def _write_many(db, sql, rows, expected):
    if not rows:
        return
    if isinstance(db, Postgres):
        with db.conn.cursor() as cursor:
            cursor.executemany(sql.replace('?', '%s'), rows)
            count = cursor.rowcount
    else:
        count = db.executemany(sql, rows).rowcount
    s.require(count == expected, '汇总行数不匹配，本批已取消')


@dataclass
class Page:
    source: dict
    signature: str
    through: int
    page_end: int | None = None
    after_target: str | None = None
    status: str = 'idle'
    inserts: list = field(default_factory=list)
    host_deletes: list = field(default_factory=list)
    instance_deletes: list = field(default_factory=list)
    host_rows: int = 0
    instance_rows: int = 0
    savings: int = 0


def _compact(db, page, target, rows, step):
    """Plan one target in a read snapshot. Previously packed spans are hard boundaries."""
    if len(rows) < 2:
        return
    node, epoch = page.source['id'], page.source['host_epoch']
    # The width can change between passes. Never bridge an existing summary (such
    # as another UUID between two sparse runs) or roll an old summary up again.
    spans = db.execute('SELECT first_ts,last_ts FROM history_rollups WHERE node=? AND host_epoch=? AND target=? '
                       'AND first_ts>=? AND first_ts<=? AND last_ts>=? ORDER BY first_ts',
                       (node, epoch, target, rows[0]['ts'] // 3600 * 3600, rows[-1]['ts'], rows[0]['ts'])).fetchall()
    ends = [span['last_ts'] for span in spans]

    def identity(item):
        ts, metrics, _ = item
        index = bisect_left(ends, ts)
        s.require(index == len(spans) or ts < spans[index]['first_ts'], '原始采样与汇总重叠')
        return ts // step, metrics.get('uuid'), index

    observations = ((r['ts'], json.loads(r['metrics']), len(r['metrics'].encode())) for r in rows)
    previous = None
    for (_, uuid, _), run in itertools.groupby(observations, key=identity):
        batch = list(run)
        if len(batch) < 2 or (target and not uuid):
            previous = None
            continue
        packed = rollups.summarize([(ts, m) for ts, m, _ in batch], bool(target))
        saved = sum(size for _, _, size in batch) - len(packed.encode())
        if saved <= 0:
            previous = None
            continue
        first, last = batch[0][0], batch[-1][0]
        page.inserts.append((node, epoch, target, first, last, step, packed))
        # An indexed deletion can cover adjacent runs, never a kept raw row.
        if previous is None:
            previous = [node, epoch] + ([target] if target else []) + [first, last]
            (page.instance_deletes if target else page.host_deletes).append(previous)
        else:
            previous[-1] = last
        if target:
            page.instance_rows += len(batch)
        else:
            page.host_rows += len(batch)
        page.savings += saved


# Resolve the active rule together with its retention limit and progress. This query
# is repeated under the controller's write lock before each page, not cached at startup.
_ACTIVE = '''SELECT n.id,n.host_epoch,COALESCE(p.after_hours,g.after_hours,0) AS after_hours,
 COALESCE(p.bucket_minutes,g.bucket_minutes,15) AS bucket_minutes,
 COALESCE(t.raw_hours,(SELECT value FROM kv WHERE key='raw_hours'),?) AS hours,
 r.updated,r.status,r.signature,r.through_ts,r.page_end,r.after_target,r.raw_rows
 FROM nodes n LEFT JOIN downsample_policy g ON g.scope_node=0
 LEFT JOIN downsample_policy p ON p.scope_node=n.id
 LEFT JOIN node_retention t ON t.node=n.id LEFT JOIN downsample_runs r ON r.node=n.id
 WHERE n.host_epoch IS NOT NULL AND COALESCE(p.after_hours,g.after_hours,0)>0'''


def _signature(row, step):
    return f"{row['host_epoch']}:{row['hours']}:{row['after_hours']}:{step}"


def _window(row, ts):
    begin, end, step = _bounds(ts, row['hours'], row)
    signature = _signature(row, step)
    page_end = after = None
    if signature == row['signature']:
        begin = max(begin, row['through_ts'])
        if row['page_end'] and row['page_end'] > begin:
            # A backwards wall-clock adjustment can make a pending page fresh again.
            if row['page_end'] > end:
                return begin, begin, step, signature, None, None
            page_end, after = row['page_end'], row['after_target']
    return begin, end, step, signature, page_end, after


def _current(db, node):
    row = db.execute(_ACTIVE + ' AND n.id=?', (s.RULES['raw_hours'][0], node)).fetchone()
    return dict(row) if row else None


def _prepare(db, row, ts):
    """Keep range reads, JSON parsing and calculations out of the global writer lock."""
    begin, end, step, signature, page_end, after = _window(row, ts)
    if begin >= end:
        return None
    node, epoch = row['id'], row['host_epoch']
    deadline = time.monotonic() + PAGE_SECONDS
    if isinstance(db, Postgres):
        db.execute("SET LOCAL statement_timeout = '1800ms'")
    if not page_end:
        # One UTC hour holds at most 3600 accepted reports for a single target.
        first = end
        for table, key in (('host_samples', 'epoch'), ('samples', 'host_epoch')):
            earliest = db.execute(f'SELECT ts FROM {table} WHERE node=? AND {key}=? AND ts>=? AND ts<? '
                                  'ORDER BY ts LIMIT 1', (node, epoch, begin, first)).fetchone()
            if earliest:
                first = earliest[0]
        begin = first
        page_end = min(end, (first // 3600 + 1) * 3600)
    page = Page(row, signature, through=page_end, status='running' if page_end < end else 'idle')
    if begin >= page_end:
        return page
    if after is None:
        hosts = db.execute('SELECT ts,metrics FROM host_samples WHERE node=? AND epoch=? AND ts>=? AND ts<? '
                           'ORDER BY ts', (node, epoch, begin, page_end)).fetchall()
        _compact(db, page, '', hosts, step)
    # Both seeks use samples_target(node,target,ts). A single ORDER BY target,ts
    # with a time predicate can walk *all* hours or sort millions of rows per page.
    visited = total = 0
    while True:
        next_row = db.execute('SELECT target FROM samples WHERE node=? AND target>? ORDER BY target LIMIT 1',
                              (node, after or '')).fetchone()
        if not next_row:
            return page
        if visited >= MAX_TARGETS or (visited and (total >= PAGE_SIZE or time.monotonic() >= deadline)):
            break
        target = next_row[0]
        rows = db.execute('SELECT ts,metrics FROM samples WHERE node=? AND target=? AND ts>=? AND ts<? '
                          'AND host_epoch=? ORDER BY ts LIMIT ?',
                          (node, target, begin, page_end, epoch, PAGE_SIZE - total + 1)).fetchall()
        if total + len(rows) > PAGE_SIZE:
            s.require(visited, '单实例采样超过处理预算')
            break
        _compact(db, page, target, rows, step)
        visited += 1
        total += len(rows)
        after = target
    page.through, page.page_end, page.after_target, page.status = begin, page_end, after, 'running'
    return page


def _commit(db, page, ts):
    """Accepted history is append-only. Concurrent cleanup invalidates delete counts."""
    row = page.source
    node = row['id']
    if _current(db, node) != row or _window(row, ts)[1] < (page.page_end or page.through):
        return None  # Rebind, changed policy, clock rollback or another committed page.
    if isinstance(db, Postgres):
        db.execute("SET LOCAL statement_timeout = '1200ms'")
    _write_many(db, 'INSERT INTO history_rollups(node,host_epoch,target,first_ts,last_ts,step,metrics) '
                'VALUES(?,?,?,?,?,?,?)', page.inserts, len(page.inserts))
    _write_many(db, 'DELETE FROM host_samples WHERE node=? AND epoch=? AND ts>=? AND ts<=?',
                page.host_deletes, page.host_rows)
    _write_many(db, 'DELETE FROM samples WHERE node=? AND host_epoch=? AND target=? AND ts>=? AND ts<=?',
                page.instance_deletes, page.instance_rows)
    db.execute('''INSERT INTO downsample_runs(node,updated,status,raw_rows,rollup_rows,saved_bytes,signature,
                  through_ts,page_end,after_target) VALUES(?,?,?,?,?,?,?,?,?,?) ON CONFLICT(node) DO UPDATE SET
                  updated=excluded.updated,status=excluded.status,raw_rows=downsample_runs.raw_rows+excluded.raw_rows,
                  rollup_rows=downsample_runs.rollup_rows+excluded.rollup_rows,saved_bytes=downsample_runs.saved_bytes+excluded.saved_bytes,
                  signature=excluded.signature,through_ts=excluded.through_ts,page_end=excluded.page_end,after_target=excluded.after_target''',
               (node, ts, page.status, page.host_rows + page.instance_rows, len(page.inserts), page.savings,
                page.signature, page.through, page.page_end, page.after_target))
    return page.status


def process_page(db, node, ts):
    """Synchronous variant for offline validation in a caller-owned transaction."""
    row = _current(db, node)
    page = _prepare(db, row, ts) if row else None
    return _commit(db, page, ts) if page else None


def _record_failure(db, source, ts):
    # Don't attach a previous worker's failure to a replacement node or a newer cursor.
    if _current(db, source['id']) == source:
        db.execute("INSERT INTO downsample_runs(node,updated,status) VALUES(?,?,'error') "
                   "ON CONFLICT(node) DO UPDATE SET updated=excluded.updated,status='error'", (source['id'], ts))


def maintain(path, ts):
    """Fair rotation, with extra catch-up pages when a busy node is behind."""
    with s.connect(path) as db:
        if not db.execute('SELECT 1 FROM downsample_policy WHERE after_hours>0 LIMIT 1').fetchone():
            return
        rows = db.execute(_ACTIVE + ' ORDER BY COALESCE(r.updated,0),n.id', (s.RULES['raw_hours'][0],)).fetchall()
    due = deque()
    for row in rows:
        begin, end, *_ = _window(row, ts)
        if begin < end:
            due.append(row['id'])
    deadline = time.monotonic() + ROUND_SECONDS
    for _ in range(MAX_PAGES):
        if not due or time.monotonic() >= deadline:
            break
        node = due.popleft()
        source = None
        try:
            with s.connect(path) as db:
                source = _current(db, node)
                page = _prepare(db, source, ts) if source else None
            if page:
                with s.connect(path, True) as db:
                    status = _commit(db, page, min(ts, s.now()))
                if status == 'running':
                    due.append(node)
        except Exception as exc:
            logging.warning('Downsample page rolled back for node %d (%s)', node, type(exc).__name__)
            if source:
                with s.connect(path, True) as db:
                    _record_failure(db, source, ts)
