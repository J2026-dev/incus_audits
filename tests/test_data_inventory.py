"""Aggregate-only inventory: SQLite offline, optional isolated PostgreSQL schema.

PostgreSQL cases follow the repository's PGDATABASE=ia_test opt-in. They create
and remove only a unique schema; no public tables or controller data are used.
"""
import json
import os
from pathlib import Path
import sqlite3
import tempfile
from time import monotonic
import unittest
from unittest.mock import patch
from uuid import uuid4

from audit import data_inventory as inv, store as s


NOW = 1800000000
SECRET = 'private-token-config-metrics-秘密'
REQUIRED = {'samples', 'host_samples', 'history_rollups', 'pool_samples', 'hourly', 'events', 'reports',
            'abuse_cases', 'logs', 'operations', 'nodes', 'host_snapshot'}


class InventoryCases:
    """Identical payload and ownership expectations on both SQL engines."""
    def seed(self, db):
        for ident, name, snapshot in ((1, '甲节点', '["快照"]'), (2, 'peer', '[]'), (3, 'idle', '[]')):
            db.execute('INSERT INTO nodes(id,name,hash,created,snapshot) VALUES(?,?,?,?,?)',
                       (ident, name, SECRET + str(ident), NOW, snapshot))
        db.execute('INSERT INTO host_snapshot VALUES(?,?,?)', (1, NOW, SECRET))
        for node, target, metrics in ((1, 'p/实例', SECRET), (1, 'p/a', ''), (2, 'p/b', None),
                                      (77, 'p/已撤销', 'old'), (None, None, 'legacy')):
            db.execute('INSERT INTO samples(ts,node,target,metrics) VALUES(?,?,?,?)', (NOW, node, target, metrics))
        db.execute('INSERT INTO host_samples VALUES(?,?,?,?)', (1, 'epoch', NOW, '{"cpu":1}'))
        for node, target in ((1, ''), (77, 'p/已撤销')):
            db.execute('INSERT INTO history_rollups VALUES(?,?,?,?,?,?,?)',
                       (node, 'private-epoch', target, NOW - 200, NOW - 10, 300, json.dumps({'uuid': SECRET})))
        db.execute('INSERT INTO pool_samples VALUES(?,?,?,?,?,?,?,?)',
                   (2, 'epoch', '存储池', 'series', NOW, 'ok', 0, 100))
        db.execute('INSERT INTO pool_series VALUES(?,?,?,?,?,?,?,?)',
                   (2, 'epoch', '存储池', 'series', 'zfs', 'host', NOW, NOW))
        db.execute('INSERT INTO hourly VALUES(?,?,?,?,?)', (NOW, 1, 3, 0, -1))
        db.execute('INSERT INTO events(id,node,host,target,detail,ended) VALUES(?,?,?,?,?,?)',
                   (1, 77, SECRET, 'p/a', 'historic', NOW))
        db.execute('INSERT INTO reports(id,ts,node,host,body,evidence) VALUES(?,?,?,?,?,?)',
                   (1, NOW, 2, 'peer', SECRET, '[]'))
        db.execute('INSERT INTO reports(id,ts,host,body) VALUES(?,?,?,?)', (2, NOW, 'old-host', SECRET))
        db.execute('INSERT INTO abuse_cases(id,node,target,uuid,created,status,policy,context,ai_status) '
                   'VALUES(?,?,?,?,?,?,?,?,?)', ('case', 1, 'p/a', 'uuid', NOW, 'closed', '{}', SECRET, 'disabled'))
        db.execute('INSERT INTO logs(id,ts,action) VALUES(?,?,?)', (1, NOW, SECRET))
        for ident, node in ((1, 1), (2, 77), (3, 999), (4, None)):
            db.execute('INSERT INTO operations(id,ts,actor,action,node,node_name,target,outcome) '
                       'VALUES(?,?,?,?,?,?,?,?)', (ident, NOW, 'root', 'node', node, SECRET, SECRET, 'applied'))
        # Neither the existence nor the contents of unrelated tables may leak.
        db.execute('CREATE TABLE private_inventory_fixture(secret TEXT)')
        db.execute('INSERT INTO private_inventory_fixture VALUES(?)', (SECRET * 30,))
        db.execute('INSERT INTO pairing VALUES(?,?,?)', (SECRET, 'pending', NOW))
        db.execute('INSERT INTO kv VALUES(?,?)', (SECRET, NOW))
        db.execute('INSERT INTO outbox(ts,body,kind) VALUES(?,?,?)', (NOW, SECRET, 'cpu'))

    def assert_totals(self, result):
        tables = result['tables']
        nodes = result['nodes']
        self.assertEqual(result['logical_bytes'], sum(row['logical_bytes'] for row in tables))
        self.assertEqual(sum(row['rows'] for row in tables),
                         sum(row['rows'] for row in nodes) + result['unassigned']['rows'])
        self.assertEqual(result['logical_bytes'],
                         sum(row['logical_bytes'] for row in nodes) + result['unassigned']['logical_bytes'])
        for node in nodes:
            self.assertEqual(set(node), {'node', 'name', 'rows', 'logical_bytes', 'tables'})
            self.assertEqual(node['rows'], sum(row['rows'] for row in node['tables']))
            self.assertEqual(node['logical_bytes'], sum(row['logical_bytes'] for row in node['tables']))
            self.assertNotIn('physical_bytes', node)
        for row in tables + [row for node in nodes for row in node['tables']]:
            self.assertEqual(set(row), {'table', 'rows', 'logical_bytes'})
            self.assertIs(type(row['rows']), int)
            self.assertIs(type(row['logical_bytes']), int)

    def test_empty_contract(self):
        with s.connect(self.path) as db, patch.object(s, 'now', return_value=NOW):
            result = inv.inventory(db, {})
        self.assertEqual(set(result), {'generated_at', 'engine', 'physical_bytes', 'tables', 'nodes',
                                      'unassigned', 'logical_bytes', 'estimate_note'})
        self.assertEqual(result['generated_at'], NOW)
        self.assertEqual(result['engine'], self.engine)
        self.assertTrue(REQUIRED <= {row['table'] for row in result['tables']})
        self.assertEqual({row['table'] for row in result['tables']}, set(inv.TABLES))
        self.assertEqual(result['nodes'], [])
        self.assertEqual(result['unassigned'], dict(rows=0, logical_bytes=0))
        self.assertEqual(result['logical_bytes'], 0)
        self.assertGreaterEqual(result['physical_bytes'], 0)
        self.assertIn('UTF-8', result['estimate_note'])
        self.assertIn('行头', result['estimate_note'])
        self.assertIn('索引', result['estimate_note'])
        self.assertIn('共享空间', result['estimate_note'])
        self.assertNotIn('未完成的表', result['estimate_note'])
        self.assert_totals(result)
        json.dumps(result, allow_nan=False)

    def test_validation_before_any_sql(self):
        with s.connect(self.path) as db, patch.object(inv, '_Reader', side_effect=AssertionError('SQL')):
            for data in (None, [], (), '', False, 0, {'node': 1}, {'table': 'samples'}, {'extra': None}):
                with self.subTest(data=data), self.assertRaises(ValueError):
                    inv.inventory(db, data)

    def test_full_scan_utf8_ownership_and_no_payload_disclosure(self):
        with s.connect(self.path, True) as db:
            self.seed(db)
        with s.connect(self.path) as db:
            result = inv.inventory(db, {})
            expected = {}
            for table in inv.TABLES:
                cursor = db.execute(f'SELECT * FROM {table}')
                columns = [column[0] for column in cursor.description]
                source = cursor.fetchall()
                size = sum(len(str(row[index]).encode('utf-8')) for row in source
                           for index, column in enumerate(columns)
                           if row[index] is not None and not (table == 'nodes' and column == 'hash'))
                expected[table] = dict(table=table, rows=len(source), logical_bytes=size)
        self.assertEqual(result['tables'], list(expected.values()))
        self.assertNotIn('未完成的表', result['estimate_note'])
        nodes = {row['node']: row for row in result['nodes']}
        self.assertEqual(list(nodes), [1, 2, 3, 77])
        self.assertEqual(nodes[1]['name'], '甲节点')
        self.assertEqual([next(r['rows'] for r in n['tables'] if r['table'] == 'history_rollups')
                          for n in nodes.values()], [1, 0, 0, 1])
        self.assertIsNone(nodes[77]['name'])
        self.assertEqual(nodes[3]['rows'], 1)  # Its nodes snapshot still exists.
        for node in nodes.values():
            self.assertFalse({'logs', 'operations'} & {row['table'] for row in node['tables']})
        self.assertEqual(result['unassigned']['rows'], 7)  # Five control logs and two NULL owners.
        encoded = json.dumps(result, ensure_ascii=False)
        for private in (SECRET, 'p/实例', '已撤销', 'old-host', 'private_inventory_fixture',
                        'pairing', 'outbox', 'commands', 'administrators', 'private-epoch',
                        'downsample_policy', 'downsample_runs'):
            self.assertNotIn(private, encoded)
        self.assert_totals(result)

    def test_revoked_node_does_not_reuse_historical_host_name(self):
        with s.connect(self.path, True) as db:
            db.execute('INSERT INTO nodes(id,name) VALUES(?,?)', (10, 'renamed'))
            db.execute('INSERT INTO reports(id,node,host,body) VALUES(?,?,?,?)', (1, 10, 'old-name', SECRET))
            db.execute('INSERT INTO samples(node,metrics) VALUES(?,?)', (10, SECRET))
            db.execute('DELETE FROM nodes WHERE id=10')
            result = inv.inventory(db, {})
        self.assertEqual([row['node'] for row in result['nodes']], [10])
        self.assertIsNone(result['nodes'][0]['name'])
        self.assertEqual(result['nodes'][0]['rows'], 2)
        self.assertNotIn('old-name', json.dumps(result))
        self.assert_totals(result)

    def test_missing_legacy_table_and_column_are_explicit(self):
        with s.connect(self.path, True) as db:
            db.execute('ALTER TABLE reports DROP COLUMN node')
            db.execute('INSERT INTO reports(id,body) VALUES(?,?)', (1, SECRET))
            db.execute('DROP TABLE host_samples')
            result = inv.inventory(db, {})
            # In particular, PostgreSQL's failed SELECT has been rolled back.
            self.assertEqual(db.execute('SELECT COUNT(*) FROM reports').fetchone()[0], 1)
        tables = {row['table']: row for row in result['tables']}
        self.assertEqual(tables['host_samples'], dict(table='host_samples', rows=None, logical_bytes=None))
        self.assertEqual(tables['reports']['rows'], 1)
        self.assertEqual(tables['operations']['rows'], 0)
        self.assertIsNone(result['logical_bytes'])
        self.assertIsNone(result['unassigned']['rows'])
        self.assertIn('未完成的表：host_samples', result['estimate_note'])
        self.assertNotIn('does not exist', result['estimate_note'])

    def test_budget_exhaustion_never_returns_zero_as_complete(self):
        with s.connect(self.path, True) as db:
            db.execute('INSERT INTO nodes(id,name) VALUES(1,?)', ('node',))
        with s.connect(self.path) as db, patch.object(inv, 'TOTAL_SECONDS', 0):
            result = inv.inventory(db, {})
            self.assertEqual(db.execute('SELECT 1').fetchone()[0], 1)
        self.assertIsNone(result['physical_bytes'])
        self.assertIsNone(result['logical_bytes'])
        self.assertEqual(result['unassigned'], dict(rows=None, logical_bytes=None))
        self.assertTrue(all(row['rows'] is None and row['logical_bytes'] is None for row in result['tables']))
        self.assertIn('未完成的表', result['estimate_note'])
        self.assertIn('无采样', result['estimate_note'])

    def test_group_budget_discards_incomplete_table(self):
        with s.connect(self.path, True) as db:
            for node in range(1, 5):
                db.execute('INSERT INTO samples(node,metrics) VALUES(?,?)', (node, SECRET))
        with s.connect(self.path) as db, patch.object(inv, 'MAX_GROUPS', 2):
            result = inv.inventory(db, {})
        sample = next(row for row in result['tables'] if row['table'] == 'samples')
        self.assertEqual(sample, dict(table='samples', rows=None, logical_bytes=None))
        self.assertEqual(result['nodes'], [])
        self.assertIsNone(result['logical_bytes'])

    def test_controller_log_failure_does_not_taint_agent_totals(self):
        with s.connect(self.path, True) as db:
            db.execute('INSERT INTO nodes(id,name,snapshot) VALUES(1,?,?)', ('node', SECRET))
            db.execute('DROP TABLE operations')
            result = inv.inventory(db, {})
            self.assertEqual(db.execute('SELECT COUNT(*) FROM nodes').fetchone()[0], 1)
        self.assertEqual(result['nodes'][0]['rows'], 1)
        self.assertIsInstance(result['nodes'][0]['logical_bytes'], int)
        self.assertIsNone(result['logical_bytes'])
        self.assertIsNone(result['unassigned']['rows'])


class SQLiteInventory(InventoryCases, unittest.TestCase):
    engine = 'sqlite'

    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.path = Path(temp.name) / 'inventory.sqlite'
        s.init(self.path)

    def test_read_only_sql_budget_and_no_external_actions(self):
        with s.connect(self.path, True) as db:
            self.seed(db)
        statements = []
        with s.connect(self.path) as db:
            before = '\n'.join(db.iterdump())
            db.execute('PRAGMA query_only=ON')
            def authorize(action, arg1, arg2, database, source):
                if action == sqlite3.SQLITE_PRAGMA:
                    return sqlite3.SQLITE_OK if arg1 in ('page_count', 'page_size', 'encoding', 'busy_timeout') else sqlite3.SQLITE_DENY
                allowed = (sqlite3.SQLITE_SELECT, sqlite3.SQLITE_READ, sqlite3.SQLITE_FUNCTION)
                return sqlite3.SQLITE_OK if action in allowed else sqlite3.SQLITE_DENY
            db.set_authorizer(authorize)
            db.set_trace_callback(statements.append)
            with (patch('socket.socket', side_effect=AssertionError('network')),
                  patch('subprocess.run', side_effect=AssertionError('subprocess')),
                  patch('builtins.open', side_effect=AssertionError('file')),
                  patch.object(s, 'maintain', side_effect=AssertionError('maintenance'))):
                result = inv.inventory(db, {})
            db.set_authorizer(None)
            db.set_trace_callback(None)
            self.assertEqual('\n'.join(db.iterdump()), before)
        self.assertNotIn('未完成的表', result['estimate_note'])
        self.assertLessEqual(len(statements), 2 * len(inv.TABLES) + 9)
        scans = [sql for sql in statements if 'COUNT(*) AS rows' in sql]
        self.assertEqual(len(scans), len(inv.TABLES))
        self.assertFalse(any('SELECT *' in sql and 'LIMIT 0' not in sql for sql in statements))

    def test_database_encoding_and_embedded_nul_are_utf8_bytes(self):
        for encoding in ('UTF-8', 'UTF-16le', 'UTF-16be'):
            with self.subTest(encoding=encoding), sqlite3.connect(':memory:') as db:
                self.addCleanup(db.close)
                db.row_factory = sqlite3.Row
                db.execute(f"PRAGMA encoding='{encoding}'")
                db.execute('CREATE TABLE samples(node INTEGER,metrics TEXT,empty TEXT)')
                payload = '中文😀\x00tail'
                db.execute('INSERT INTO samples VALUES(?,?,?)', (1, payload, None))
                with patch.dict(inv.TABLES, {'samples': 'node'}, clear=True):
                    result = inv.inventory(db, {})
                self.assertEqual(result['logical_bytes'], 1 + len(payload.encode('utf-8')))
                self.assertEqual(result['nodes'][0]['rows'], 1)
                self.assertNotIn(payload, json.dumps(result, ensure_ascii=False))
                self.assertEqual(db.execute('SELECT COUNT(*) FROM samples').fetchone()[0], 1)

    def test_sqlite_physical_capacity_includes_freelist_not_wal(self):
        with s.connect(self.path, True) as db:
            db.execute('CREATE TABLE space_fixture(payload TEXT)')
            db.execute('INSERT INTO space_fixture VALUES(?)', ('x' * 500000,))
            db.execute('DROP TABLE space_fixture')
        with s.connect(self.path) as db:
            pages = db.execute('PRAGMA page_count').fetchone()[0]
            page_size = db.execute('PRAGMA page_size').fetchone()[0]
            self.assertGreater(db.execute('PRAGMA freelist_count').fetchone()[0], 0)
            result = inv.inventory(db, {})
        self.assertEqual(result['physical_bytes'], pages * page_size)
        self.assertEqual(result['logical_bytes'], 0)

    def test_timeout_cancels_full_scan_and_restores_connection(self):
        with s.connect(self.path, True) as db:
            db.execute('INSERT INTO nodes(id,name) VALUES(1,?)', ('node',))
            # No sleep or sampling: this Cartesian product is interrupted by
            # the real SQLite VM progress callback, then the next table runs.
            db.execute('DROP TABLE samples')
            db.execute('CREATE TABLE scan_fixture(value INTEGER)')
            db.executemany('INSERT INTO scan_fixture VALUES(?)', [(n,) for n in range(100)])
            db.execute('CREATE VIEW samples AS SELECT 1 AS node,a.value AS metrics '
                       'FROM scan_fixture a,scan_fixture b,scan_fixture c,scan_fixture d')
            db.execute('PRAGMA busy_timeout=1234')
            start = monotonic()
            with patch.object(inv, 'STATEMENT_SECONDS', 0.02):
                result = inv.inventory(db, {})
            self.assertLess(monotonic() - start, 1.0)
            self.assertIn('未完成的表：samples', result['estimate_note'])
            self.assertIsNone(result['logical_bytes'])
            self.assertIsNone(result['nodes'][0]['rows'])
            self.assertIsNone(result['nodes'][0]['logical_bytes'])
            detail = {row['table']: row for row in result['nodes'][0]['tables']}
            self.assertEqual(detail['samples'], dict(table='samples', rows=None, logical_bytes=None))
            self.assertEqual(detail['nodes']['rows'], 1)
            self.assertEqual(db.execute('PRAGMA busy_timeout').fetchone()[0], 1234)
            self.assertEqual(db.execute('SELECT 42').fetchone()[0], 42)
            # Also check that an expired callback was removed, using >1000 VM ops.
            self.assertEqual(db.execute('SELECT SUM(a.value) FROM scan_fixture a,scan_fixture b').fetchone()[0], 495000)
            db.execute('INSERT INTO logs(ts,action) VALUES(?,?)', (NOW, 'after inventory'))

    def test_null_and_invalid_owners_are_unassigned(self):
        with s.connect(self.path, True) as db:
            for node in (None, 0, -1, 'unexpected-private-owner'):
                db.execute('INSERT INTO samples(node,metrics) VALUES(?,?)', (node, 'x'))
            result = inv.inventory(db, {})
        self.assertEqual(result['nodes'], [])
        self.assertEqual(result['unassigned']['rows'], 4)
        self.assertNotIn('unexpected-private-owner', json.dumps(result))
        self.assert_totals(result)


@unittest.skipUnless(os.getenv('PGDATABASE') == 'ia_test', 'requires isolated ia_test database')
class PostgreSQLInventory(InventoryCases, unittest.TestCase):
    path = None
    engine = 'postgresql'

    def setUp(self):
        import psycopg
        self.schema = 'inventory_test_' + uuid4().hex
        with psycopg.connect(connect_timeout=8) as conn:
            self.assertEqual(conn.execute('SELECT current_database()').fetchone()[0], 'ia_test')
            conn.execute('CREATE SCHEMA ' + self.schema)
        self.addCleanup(self.drop_schema)
        env = patch.dict(os.environ, {'PGOPTIONS': os.getenv('PGOPTIONS', '') + ' -c search_path=' + self.schema})
        env.start()
        self.addCleanup(env.stop)
        s.init(None)

    def drop_schema(self):
        import psycopg
        with psycopg.connect(connect_timeout=8) as conn:
            conn.execute('DROP SCHEMA ' + self.schema + ' CASCADE')

    def test_empty_contract(self):
        # The fixture schema is empty, but physical size walks the whole test
        # database, including filesystem churn from earlier archive/restore tests.
        # Keep the real size assertion; timeout behavior has separate coverage.
        with patch.multiple(inv, STATEMENT_SECONDS=5.0, TOTAL_SECONDS=15.0):
            super().test_empty_contract()

    def test_physical_size_is_database_wide(self):
        with s.connect(None) as db:
            expected = db.execute('SELECT pg_database_size(current_database())').fetchone()[0]
            # This filesystem traversal can be slow on Windows with antivirus.
            # Test its scope independently of the production timeout policy.
            with patch.multiple(inv, STATEMENT_SECONDS=5.0, TOTAL_SECONDS=15.0):
                result = inv.inventory(db, {})
        self.assertEqual(result['physical_bytes'], expected)

    def test_postgres_timeout_recovers_transaction_and_settings(self):
        with s.connect(None, True) as db:
            db.execute('DROP TABLE samples')
            db.execute('CREATE VIEW samples AS SELECT 1::bigint AS node,'
                       'pg_sleep(0.15)::text AS metrics FROM generate_series(1,10)')
            db.execute("SET LOCAL statement_timeout = '2000ms'")
            db.execute('INSERT INTO logs(ts,action) VALUES(?,?)', (NOW, 'before inventory'))
            start = monotonic()
            with patch.object(inv, 'STATEMENT_SECONDS', 0.03):
                result = inv.inventory(db, {})
            self.assertLess(monotonic() - start, 1.0)
            self.assertIn('未完成的表：samples', result['estimate_note'])
            self.assertEqual(db.execute('SHOW statement_timeout').fetchone()[0], '2s')
            self.assertEqual(db.execute('SELECT COUNT(*) FROM logs').fetchone()[0], 1)
            db.execute('INSERT INTO logs(ts,action) VALUES(?,?)', (NOW, 'after inventory'))
        with s.connect(None) as db:
            self.assertEqual(db.execute('SELECT COUNT(*) FROM logs').fetchone()[0], 2)


if __name__ == '__main__':
    unittest.main()
