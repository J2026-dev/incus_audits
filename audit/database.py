"""PostgreSQL for the API, disposable SQLite only for the offline preview/tests."""
from contextlib import contextmanager
import sqlite3
import subprocess


class Record(dict):
    """Support both column names and scalar SELECT fetchone()[0]."""
    def __getitem__(self, key):
        if isinstance(key, int):
            return tuple(self.values())[key]
        return super().__getitem__(key)


def pg_row(cursor):
    columns = [c.name for c in cursor.description or ()]
    return lambda values: Record(zip(columns, values))


class Postgres:
    def __init__(self, conn):
        self.conn = conn

    def stream(self, sql, args):
        with self.conn.cursor(name='instance_history') as cursor:
            cursor.execute(sql.replace('?', '%s'), args)
            yield from cursor

    def execute(self, sql, args=()):
        return self.conn.execute(sql.replace('?', '%s'), args)


@contextmanager
def connect(path, write=False):
    if path is None:
        import psycopg
        with psycopg.connect(connect_timeout=8, row_factory=pg_row) as conn:
            if write:
                # Keep check-then-update transitions atomic across worker threads.
                conn.execute('SET LOCAL lock_timeout = \'10s\'')
                conn.execute('SELECT pg_advisory_xact_lock(41132025)')
            else:
                conn.execute('SET TRANSACTION ISOLATION LEVEL REPEATABLE READ READ ONLY')
            yield Postgres(conn)
        return
    db = sqlite3.connect(path, timeout=10)
    db.row_factory = sqlite3.Row
    try:
        with db:
            db.execute('BEGIN IMMEDIATE' if write else 'BEGIN')
            yield db
    finally:
        db.close()


def initialize(path, schema):
    with connect(path, True) as db:
        if path is None:
            sql = schema.replace('INTEGER PRIMARY KEY', 'BIGSERIAL PRIMARY KEY').replace('INTEGER', 'BIGINT')
            for statement in sql.split(';'):
                if statement.strip():
                    db.execute(statement)
        else:
            db.executescript('PRAGMA journal_mode=WAL;' + schema)


def dump_postgres(path):
    subprocess.run(['pg_dump', '--no-password', '--format=custom', '--no-owner', '--no-acl',
                    '--exclude-table=public.administrators',
                    '--exclude-table-data=public.pairing', '--exclude-table-data=public.outbox',
                    '--exclude-table-data=public.commands', '--exclude-table-data=public.inspection_jobs',
                    '--exclude-table-data=public.abuse_observations', '--exclude-table-data=public.backup_latest',
                    '--exclude-table-data=public.maintenance_holds', '--exclude-table-data=public.audit_receipts',
                    '--exclude-table-data=public.maintenance_boundaries',
                    '--exclude-table-data=public.remote_backup_workers', '--exclude-table-data=public.remote_backup_jobs',
                    '--exclude-table-data=public.remote_restore_workers', '--exclude-table-data=public.remote_restore_jobs',
                    '--exclude-table-data=public.remote_archive_workers', '--exclude-table-data=public.remote_archive_jobs',
                    '--exclude-table-data=public.remote_archive_catalog',
                    '--exclude-table-data=public.backup_schedules', '--exclude-table-data=public.backup_schedule_slots',
                    '--exclude-table-data=public.data_inventory_state', '--exclude-table-data=public.data_retention_runs',
                    '--exclude-table-data=public.downsample_runs', '--exclude-table-data=public.tg_capacity_breaches',
                    '--file', str(path)], timeout=1800, check=True)
    subprocess.run(['pg_restore', '--list', str(path)], stdout=subprocess.DEVNULL, check=True, timeout=60)
