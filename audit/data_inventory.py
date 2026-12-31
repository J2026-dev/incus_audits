"""Bounded, read-only inventory of retained data; never return stored payloads.

Call with the connection supplied by database.connect(). Completed tables use
full scans, not sampling. Unknown counts/sizes are None, including any totals
which depend on an unfinished table. The caller owns authorization.
"""
from contextlib import AbstractContextManager
import sqlite3
from time import monotonic

from .database import Postgres
from . import store as s


# Deliberately independent of the schema catalogue: queues, credentials, settings
# and arbitrary future tables must not appear in this projection.
TABLES = {
    'nodes': 'id',
    'host_snapshot': 'node',
    'samples': 'node',
    'host_samples': 'node',
    'history_rollups': 'node',
    'pool_samples': 'node',
    'pool_series': 'node',
    'hourly': 'node',
    'events': 'node',
    'reports': 'node',
    'abuse_cases': 'node',
    'logs': None,
    'operations': None,  # Its node column describes the subject, not ownership.
}
TOTAL_SECONDS = 5.0
STATEMENT_SECONDS = 1.0
MAX_GROUPS = 4096
NOTE = (
    'logical_bytes 是白名单表非 NULL 字段转文本后的 UTF-8 payload 字节估算'
    '（nodes.hash 不计，NULL 计 0），不含行头、索引、共享空间及存储压缩差异；'
    '不是节点物理占用。physical_bytes 仅为整个数据库的物理大小：'
    'PostgreSQL 使用 pg_database_size，SQLite 使用 page_count × page_size'
    '（含空闲页，不含 WAL/SHM）。logs/operations 均属主控，计入 unassigned；'
    '其他无法归属有效节点 ID 的记录也计入 unassigned。'
    '完成的表为全量统计，无采样或比例外推；超时、超出分组预算或读取失败时返回 null，'
    '依赖该项的合计也为 null。'
)


def _quote(identifier):
    return '"' + identifier.replace('"', '""') + '"'


class _Reader(AbstractContextManager):
    """One request budget, with recoverable per-statement cancellation."""
    def __init__(self, db):
        self.db = db
        self.pg = isinstance(db, Postgres)
        self.deadline = monotonic() + TOTAL_SECONDS

    def __enter__(self):
        if self.pg:
            import psycopg
            self.errors = (psycopg.Error,)
            # Rolling back only our savepoint also restores local settings and
            # preserves changes made by the caller before inventory().
            self.db.execute('SAVEPOINT data_inventory_scope')
            self.old_timeout = int(self.db.execute(
                "SELECT setting FROM pg_settings WHERE name='statement_timeout'"
            ).fetchone()[0])
            self.utf8 = "octet_length(convert_to(CAST({} AS TEXT), 'UTF8'))"
        else:
            self.errors = (sqlite3.DatabaseError,)
            self.old_busy = self.db.execute('PRAGMA busy_timeout').fetchone()[0]
            self.db.execute(f'PRAGMA busy_timeout={min(self.old_busy, 250)}')
            self.utf16 = self.db.execute('PRAGMA encoding').fetchone()[0] != 'UTF-8'
            if self.utf16:
                # BLOB casts use the database encoding, which can be UTF-16.
                self.db.create_function('_inventory_utf8_bytes', 1,
                                        lambda value: 0 if value is None else len(value.encode('utf-8')),
                                        deterministic=True)
                self.utf8 = '_inventory_utf8_bytes(CAST({} AS TEXT))'
            else:
                self.utf8 = 'length(CAST(CAST({} AS TEXT) AS BLOB))'
        return self

    def __exit__(self, *exc):
        if self.pg:
            self.db.execute('ROLLBACK TO SAVEPOINT data_inventory_scope')
            self.db.execute('RELEASE SAVEPOINT data_inventory_scope')
        else:
            self.db.set_progress_handler(None, 0)
            if self.utf16:
                self.db.create_function('_inventory_utf8_bytes', 1, None)
            self.db.execute(f'PRAGMA busy_timeout={self.old_busy}')

    def read(self, sql, *, columns=False):
        remaining = min(STATEMENT_SECONDS, self.deadline - monotonic())
        if remaining <= 0:
            return None
        try:
            if self.pg:
                # psycopg's nested transaction supplies a savepoint: a timeout
                # must not poison the caller's surrounding transaction.
                with self.db.conn.transaction():
                    timeout = max(1, int(remaining * 1000))
                    if self.old_timeout:
                        timeout = min(timeout, self.old_timeout)
                    self.db.execute("SELECT set_config('statement_timeout', ?, true)", (str(timeout),))
                    return self._fetch(sql, columns)
            cutoff = monotonic() + remaining
            self.db.set_progress_handler(lambda: monotonic() >= cutoff, 1000)
            try:
                return self._fetch(sql, columns)
            finally:
                self.db.set_progress_handler(None, 0)
        except self.errors:
            # Never expose database exception messages or partial aggregates.
            return None

    def _fetch(self, sql, columns):
        cursor = self.db.execute(sql)
        if columns:
            return [column[0] for column in cursor.description]
        rows = cursor.fetchmany(MAX_GROUPS + 1)
        return rows if len(rows) <= MAX_GROUPS else None


def _item(table, rows=0, logical_bytes=0):
    return dict(table=table, rows=rows, logical_bytes=logical_bytes)


def _sum(items, field):
    values = [item[field] for item in items]
    return None if None in values else sum(values)


def inventory(db, data):
    """Accept only {}; return aggregates, with null for unavailable statistics."""
    s.require(type(data) is dict and not data)
    generated_at = s.now()
    tables, groups, incomplete = [], {}, []
    unassigned = dict(rows=0, logical_bytes=0)
    with _Reader(db) as reader:
        if reader.pg:
            size = reader.read('SELECT pg_database_size(current_database())')
            physical = int(size[0][0]) if size else None
        else:
            pages = reader.read('PRAGMA page_count')
            size = reader.read('PRAGMA page_size')
            physical = pages[0][0] * size[0][0] if pages and size else None
        names = reader.read(f'SELECT id,name FROM nodes ORDER BY id LIMIT {MAX_GROUPS + 1}')
        known = {row[0]: row[1] for row in names or ()}
        groups.update((ident, {}) for ident in known)
        for table, owner in TABLES.items():
            columns = reader.read(f'SELECT * FROM {_quote(table)} LIMIT 0', columns=True)
            rows = None
            if columns:
                payload = [column for column in columns if not (table == 'nodes' and column == 'hash')]
                expression = ' + '.join('COALESCE(' + reader.utf8.format(_quote(column)) + ',0)'
                                        for column in payload) or '0'
                # Restored legacy reports may have no node column at all.
                group = _quote(owner) if owner in columns else 'NULL'
                sql = (f'SELECT {group} AS node,COUNT(*) AS rows,'
                       f'COALESCE(SUM({expression}),0) AS logical_bytes FROM {_quote(table)}')
                if group != 'NULL':
                    sql += f' GROUP BY {group} LIMIT {MAX_GROUPS + 1}'
                rows = reader.read(sql)
                new_ids = {row[0] for row in rows or () if type(row[0]) is int and row[0] > 0}
                if len(groups.keys() | new_ids) > MAX_GROUPS:
                    rows = None
            if rows is None:
                incomplete.append(table)
                tables.append(_item(table, None, None))
                unassigned = dict(rows=None, logical_bytes=None)
                continue
            tables.append(_item(table, sum(row[1] for row in rows), sum(int(row[2]) for row in rows)))
            for row in rows:
                ident, count, size = row[0], row[1], int(row[2])
                if owner and type(ident) is int and ident > 0:
                    groups.setdefault(ident, {})[table] = _item(table, count, int(size))
                else:
                    if unassigned['rows'] is not None:
                        unassigned['rows'] += count
                        unassigned['logical_bytes'] += int(size)
    nodes = []
    for ident, entries in sorted(groups.items()):
        detail = [entries.get(table, _item(table, None, None) if table in incomplete else _item(table))
                  for table, owner in TABLES.items() if owner]
        nodes.append(dict(node=ident, name=known.get(ident), rows=_sum(detail, 'rows'),
                          logical_bytes=_sum(detail, 'logical_bytes'), tables=detail))
    note = NOTE
    if incomplete:
        note += ' 未完成的表：' + ', '.join(incomplete) + '。'
    if names is None:
        note += ' 节点名称列表未完成，部分当前节点可能未列出或名称为 null。'
    if physical is None:
        note += ' 数据库整体物理大小未能读取。'
    return dict(generated_at=generated_at, engine='postgresql' if reader.pg else 'sqlite',
                physical_bytes=physical, tables=tables, nodes=nodes, unassigned=unassigned,
                logical_bytes=_sum(tables, 'logical_bytes'), estimate_note=note)
