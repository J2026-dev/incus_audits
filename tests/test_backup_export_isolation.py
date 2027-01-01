"""Offline SQLite archive isolation; uploads and the PG delegate are mocked."""
from contextlib import closing, nullcontext
import base64
import json
from pathlib import Path
import socket
import sqlite3
import tempfile
import unittest
from unittest.mock import Mock, patch
from uuid import uuid4

from audit import abuse, services, store as s
from audit.database import initialize


TRANSIENT = ('pairing', 'outbox', 'commands', 'inspection_jobs', 'abuse_observations',
             'backup_latest', 'maintenance_holds', 'maintenance_boundaries', 'remote_backup_jobs', 'remote_backup_workers',
             'remote_restore_jobs', 'remote_restore_workers', 'backup_schedules', 'backup_schedule_slots',
             'remote_archive_jobs', 'remote_archive_workers', 'remote_archive_catalog',
             'tg_capacity_breaches', 'downsample_runs', 'audit_receipts')
DAV = dict(DAV_URL='https://dav.invalid/private-backup', DAV_USER='export-private-user',
           DAV_PASSWORD='export-private-password')
INTEGRATIONS = dict(AI_BASE_URL='https://ai.invalid/v1', AI_MODEL='test-model',
                    AI_API_KEY='export-private-ai-token', TG_USER_ID='7', TG_TOKEN='export-private-tg-token')
UUID = '22222222-2222-4222-8222-222222222222'


class BackupExportIsolation(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.path = self.root / 'source.sqlite3'
        self.ts = 2_000_000_000
        self.enterContext(patch.object(s, 'now', return_value=self.ts))
        self.enterContext(patch.object(socket, 'create_connection', side_effect=AssertionError('offline only')))
        self.enterContext(patch.object(services, 'dump_postgres', side_effect=AssertionError('SQLite only')))
        s.init(self.path)
        self.markers = {}
        self.live_progress = json.dumps(dict(version=1, seq=4, phase='export', status='running', elapsed_ms=12345))
        with s.connect(self.path, True) as db:
            self.insert(db, 'nodes', id=1, name='retained-node', hash='retained-node-token-digest',
                        created=self.ts, seen=self.ts, sampled=self.ts, interval=15)
            self.insert(db, 'administrators', id='admin', username='private-admin',
                        password_hash=self.marker('password_hash'), revision='revision', superuser=1, permissions='[]')
            self.insert(db, 'pairing', hash=self.marker('pairing'), name='unclaimed-node', expires=self.ts + 600)
            self.insert(db, 'outbox', ts=self.ts, body=self.marker('outbox'), kind='disk')
            self.insert(db, 'audit_receipts', id='a' * 32, owner=self.marker('receipt_account'),
                        owner_revision='b' * 32, created=self.ts, level='snapshot', status='running',
                        trace=json.dumps({'request_id': self.marker('receipt_request')}))
            self.insert(db, 'downsample_runs', node=1, updated=self.ts, status='idle',
                        signature=self.marker('downsample_progress'))
            self.insert(db, 'downsample_policy', scope_node=0, after_hours=6, bucket_minutes=5)
            self.insert(db, 'downsample_policy', scope_node=1, after_hours=12, bucket_minutes=15)
            self.insert(db, 'history_rollups', node=1, host_epoch='epoch', target='p/ct',
                        first_ts=self.ts - 200, last_ts=self.ts - 100, step=300, metrics=json.dumps({'uuid': UUID}))
            self.insert(db, 'tg_capacity_breaches', node=1, epoch='epoch', pool='pool',
                        series=self.marker('capacity_breach'))
            self.insert(db, 'commands', id=self.marker('command'), node=1, target='p/ct', uuid=UUID,
                        action='ban', status='pending', created=self.ts, expires=self.ts + 300)
            self.insert(db, 'inspection_jobs', id=self.marker('inspection'), node=1, target='p/ct', uuid=UUID,
                        status='pending', evidence=self.marker('pending_evidence'), created=self.ts, expires=self.ts + 300)
            self.insert(db, 'abuse_observations', node=1, uuid=self.marker('observation'), target='p/ct',
                        sampled=self.ts, tcp=900)
            self.insert(db, 'backup_latest', node=1, sampled=self.ts, status=self.marker('local_receipt'))
            self.insert(db, 'maintenance_holds', node=1, epoch='epoch', target='', uuid='', source='admin',
                        reason=self.marker('maintenance'), created=self.ts, until_ts=self.ts + 600)
            self.insert(db, 'maintenance_boundaries', node=1, epoch=self.marker('maintenance_boundary'),
                        target='', uuid='', ended=self.ts)
            self.insert(db, 'remote_backup_workers', node=99123, seen=self.ts)
            self.insert(db, 'remote_archive_workers', node=1, scope=self.marker('archive_scope'), seen=self.ts)
            self.insert(db, 'remote_archive_jobs', id=str(uuid4()), node=1, scope=self.marker('archive_scope'),
                        node_revision='old', owner='owner', owner_revision='old', action='verify', status='pending',
                        target=self.marker('archive_target'), created=self.ts, expires=self.ts + 300)
            self.insert(db, 'remote_archive_catalog', node=1, scope=self.marker('archive_scope'), observed=self.ts,
                        truncated=0, object_count=1, objects=self.marker('archive_objects'), alert_level=0)
            self.insert(db, 'remote_restore_workers', node=1, seen=self.ts, project='recovery', pool='pool')
            self.insert(db, 'remote_restore_jobs', id=str(uuid4()), node=1, source_job=str(uuid4()),
                        source_uuid=UUID, artifact=self.marker('restore_artifact'), target=self.marker('restore_target'),
                        pool='pool', status='claimed', created=self.ts, expires=self.ts + 300, claimed=self.ts)
            plan = str(uuid4())
            self.insert(db, 'backup_schedules', id=plan, node=1, node_hash=self.marker('plan_generation'),
                        target='p/ct', uuid=UUID, owner='admin', enabled=1, cadence='daily', hour=1, minute=0,
                        window_minutes=10, allow_stop=0, created=self.ts, updated=self.ts, next_at=self.ts + 60, checked_at=self.ts)
            self.insert(db, 'backup_schedule_slots', plan=plan, slot=self.ts, cycle='daily:fixture', observed=self.ts, outcome='queued',
                        job=self.marker('scheduled_job'))
            for status in ('pending', 'claimed', 'succeeded', 'failed', 'uncertain', 'expired'):
                finished = status not in ('pending', 'claimed')
                self.insert(db, 'remote_backup_jobs', id=str(uuid4()), node=1,
                            target=self.marker('target_' + status), uuid=UUID, allow_stop=0, status=status,
                            created=self.ts, expires=self.ts + 300,
                            claimed=None if status == 'pending' else self.ts,
                            finished=self.ts if finished else None,
                            error=self.marker('error_' + status),
                            artifact=self.marker('artifact_' + status) + 'x' * 12000,
                            timeline=self.marker('timeline_' + status), progress=self.live_progress,
                            progress_at=self.ts)
            policy = json.dumps(abuse.default_policy() | {'enabled': True})
            self.insert(db, 'abuse_policies', node=1, enabled=1, config=policy, updated=self.ts, last_sampled=self.ts)
            # Durable audit evidence is retained, as in the PG archive contract.
            self.insert(db, 'abuse_cases', id='retained-case', node=1, target='p/ct', uuid=UUID,
                        created=self.ts, status='succeeded', policy=policy, context='{}', ai_status='unavailable',
                        evidence='retained-case-evidence')
            self.insert(db, 'reports', ts=self.ts, host='retained-node', target='p/ct', level='process',
                        body='retained-report', node=1, evidence='retained-report-evidence')
            self.insert(db, 'operations', ts=self.ts, actor='root', action='backup/request', node=1,
                        target='p/ct', job='retained-audit-reference', outcome='queued')
        self.service = services.Services(self.path, DAV | INTEGRATIONS)

    def marker(self, key):
        return self.markers.setdefault(key, 'EXPORT_MUST_REMOVE_' + key + '_' + 'q' * 40)

    @staticmethod
    def insert(db, table, **values):
        db.execute(f'INSERT INTO {table}({",".join(values)}) VALUES({",".join("?" for _ in values)})',
                   tuple(values.values()))

    def state(self, path=None):
        with s.connect(path or self.path) as db:
            names = [row[0] for row in db.execute(
                "SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%' ORDER BY name")]
            return {name: [tuple(row) for row in db.execute('SELECT * FROM ' + name)] for name in names}

    def dump(self):
        with s.connect(self.path) as db:
            return tuple(db.iterdump())

    def export(self, *, service=None, name='export.sqlite3', fail_upload=False):
        service = service or self.service
        target = self.root / name
        received = {}

        def upload(url, stream, headers, size):
            received.update(url=url, headers=headers, size=size, temporary=Path(stream.name))
            target.write_bytes(stream.read())
            self.assertEqual(target.stat().st_size, size)
            if fail_upload:
                raise OSError(DAV['DAV_PASSWORD'])

        with patch.object(services, 'request', side_effect=upload) as request:
            if fail_upload:
                with self.assertRaises(OSError):
                    service.backup()
            else:
                received['name'] = service.backup()
            request.assert_called_once()
        self.assertFalse(received['temporary'].parent.exists())
        return target, received

    def assert_live_data_unchanged(self, before):
        after = self.state()
        for name in before.keys() - {'kv', 'logs'}:
            self.assertEqual(after[name], before[name], name)

    def test_export_removes_all_runtime_and_secret_rows_but_preserves_source_and_history(self):
        before, dump = self.state(), self.dump()
        target = self.root / 'export.sqlite3'

        def upload(url, stream, headers, size):
            # The upload sees a sanitized copy; source cleanup never occurs.
            self.assertEqual(self.dump(), dump)
            target.write_bytes(stream.read())
            self.assertEqual(target.stat().st_size, size)
            self.assertEqual(headers['If-None-Match'], '*')
            self.assertEqual(headers['Authorization'], 'Basic ' + base64.b64encode(
                (DAV['DAV_USER'] + ':' + DAV['DAV_PASSWORD']).encode()).decode())

        with patch.object(services, 'request', side_effect=upload) as request:
            name = self.service.backup()
            request.assert_called_once()
        self.assertTrue(name.endswith('.sqlite3'))
        self.assert_live_data_unchanged(before)
        exported = self.state(target)
        self.assertNotIn('administrators', exported)
        for table in TRANSIENT:
            self.assertTrue(before[table], table)
            self.assertEqual(exported[table], [], table)
        for table in ('nodes', 'abuse_cases', 'reports', 'operations', 'downsample_policy', 'history_rollups'):
            self.assertEqual(exported[table], before[table], table)
        with s.connect(target) as db:
            self.assertEqual(db.execute('PRAGMA integrity_check').fetchone()[0], 'ok')
            self.assertEqual(db.execute('PRAGMA journal_mode').fetchone()[0], 'delete')
            policy = db.execute('SELECT enabled,last_sampled,config FROM abuse_policies').fetchone()
            self.assertEqual((policy['enabled'], policy['last_sampled']), (0, None))
            self.assertEqual(policy['config'], before['abuse_policies'][0][2])
        raw = target.read_bytes()
        for marker in (*self.markers.values(), self.live_progress, *DAV.values(),
                       INTEGRATIONS['AI_API_KEY'], INTEGRATIONS['TG_TOKEN']):
            self.assertNotIn(marker.encode(), raw)
        with s.connect(self.path) as db:
            self.assertEqual(db.execute("SELECT value FROM kv WHERE key='backup_ts'").fetchone()[0], self.ts)
            logs = [row[0] for row in db.execute('SELECT action FROM logs')]
            self.assertEqual(logs, ['WebDAV 备份完成 · ' + name])

    def test_freelist_remnants_from_previously_deleted_queue_payload_are_not_exported(self):
        historical = b'PREVIOUSLY_DELETED_PRIVATE_QUEUE_PAYLOAD_'
        with closing(sqlite3.connect(self.path)) as db:
            db.execute('PRAGMA secure_delete=OFF')
            db.execute('INSERT INTO outbox(ts,body,kind) VALUES(?,?,?)',
                       (self.ts - 1, historical.decode() * 6000, 'disk'))
            db.commit()
            db.execute('DELETE FROM outbox WHERE ts=?', (self.ts - 1,))
            db.commit()
            self.assertGreater(db.execute('PRAGMA freelist_count').fetchone()[0], 0)
        # Prove this fixture really contains raw deleted bytes in the source.
        self.assertIn(historical, self.path.read_bytes())
        before = self.state()
        target, _ = self.export()
        self.assertNotIn(historical, target.read_bytes())
        self.assert_live_data_unchanged(before)
        with s.connect(target) as db:
            self.assertEqual(db.execute('PRAGMA freelist_count').fetchone()[0], 0)

    def test_legacy_and_partial_schemas_do_not_require_optional_runtime_tables(self):
        for missing in (('remote_backup_workers',), ('remote_backup_jobs',), TRANSIENT[2:] + ('abuse_policies',)):
            with self.subTest(missing=missing):
                path = self.root / ('legacy-' + str(len(missing)) + '.sqlite3')
                with closing(sqlite3.connect(self.path)) as source, closing(sqlite3.connect(path)) as dest:
                    source.backup(dest)
                    for table in missing:
                        dest.execute('DROP TABLE ' + table)
                    dest.execute('DROP TABLE administrators')
                    dest.commit()
                before = self.state(path)
                target, _ = self.export(service=services.Services(path, DAV), name='legacy-export.sqlite3')
                exported = self.state(target)
                for table in TRANSIENT:
                    if table in before:
                        self.assertEqual(exported[table], [], table)
                    else:
                        self.assertNotIn(table, exported)
                for table in before.keys() - {'kv', 'logs'}:
                    self.assertEqual(self.state(path)[table], before[table], table)

    def test_older_base_schema_without_new_tables_still_exports(self):
        path = self.root / 'old.sqlite3'
        initialize(path, s.SCHEMA)
        service = services.Services(path, DAV)
        target, _ = self.export(service=service, name='old-export.sqlite3')
        with s.connect(target) as db:
            self.assertEqual(db.execute('PRAGMA quick_check').fetchone()[0], 'ok')
            self.assertEqual(db.execute('SELECT count(*) FROM commands').fetchone()[0], 0)

    def test_cleanup_failure_prevents_upload_and_preserves_source_tasks(self):
        with s.connect(self.path, True) as db:
            db.execute("CREATE TRIGGER refuse_export_cleanup BEFORE DELETE ON remote_backup_jobs "
                       "BEGIN SELECT RAISE(ABORT, 'private-cleanup-diagnostic'); END")
        before = self.state()
        with patch.object(services, 'request') as request, self.assertRaises(sqlite3.IntegrityError):
            self.service.backup()
        request.assert_not_called()
        self.assert_live_data_unchanged(before)
        after = self.state()
        self.assertEqual(after['kv'], before['kv'])
        self.assertEqual(after['logs'], [(1, self.ts, 'WebDAV 备份失败，请检查配置与剩余空间')])
        self.assertFalse(self.service.backup_lock.locked())
        self.assertEqual(set(self.root.iterdir()), {self.path})

    def test_upload_failure_does_not_retry_or_consume_source_runtime(self):
        before = self.state()
        target, _ = self.export(fail_upload=True)
        self.assert_live_data_unchanged(before)
        after = self.state()
        self.assertEqual(after['kv'], before['kv'])
        self.assertEqual(after['logs'], [(1, self.ts, 'WebDAV 备份失败，请检查配置与剩余空间')])
        self.assertFalse(self.service.backup_lock.locked())
        for table in TRANSIENT:
            self.assertEqual(self.state(target)[table], [], table)

    def test_pg_backup_still_delegates_without_sqlite_processing(self):
        service = services.Services(None, DAV)
        expected = b'mocked-postgres-custom-archive'

        def dump(path):
            self.assertEqual(path.suffix, '.dump')
            path.write_bytes(expected)

        def upload(url, stream, headers, size):
            self.assertEqual(stream.read(), expected)
            self.assertEqual(size, len(expected))

        with patch.object(services, 'dump_postgres', side_effect=dump) as pg_dump, \
                patch.object(services.sqlite3, 'connect', side_effect=AssertionError('no SQLite on PG path')) as sqlite, \
                patch.object(services.s, 'connect', return_value=nullcontext(Mock())), \
                patch.object(services.s, 'put') as put, patch.object(services.s, 'log') as log, \
                patch.object(services, 'request', side_effect=upload) as request:
            name = service.backup()
        pg_dump.assert_called_once()
        sqlite.assert_not_called()
        request.assert_called_once()
        self.assertTrue(name.endswith('.dump'))
        self.assertEqual(put.call_args.args[1:], ('backup_ts', self.ts))
        self.assertEqual(log.call_args.args[1], 'WebDAV 备份完成 · ' + name)


if __name__ == '__main__':
    unittest.main()
