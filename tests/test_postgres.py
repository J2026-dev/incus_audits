"""PostgreSQL tests.

Unit checks run offline. Integration tests require PGDATABASE=ia_test, psycopg 3,
matching pg_dump/pg_restore, and two dedicated, empty databases (ia_test and
ia_restore) on the same PostgreSQL server. Never point them at a real controller.
The test user must be able to create/drop app tables in both public schemas.
"""
from concurrent.futures import ThreadPoolExecutor
import json
import os
from pathlib import Path
import shlex
import shutil
import subprocess
import tempfile
from threading import Barrier
from types import SimpleNamespace
import unittest
from unittest.mock import patch
from uuid import uuid4

from audit import administrators, operations, abuse, control, inspection, storage, host_history, pool_history, maintenance, instance_meta, remote_backup, remote_restore, backup_schedules, health, notify, services, store as s
from audit import data_cleanup, data_retention
from audit.database import dump_postgres
from audit.services import evidence, telegram_command
from test_pool_history import pool, storage as pool_storage
from test_backup_projection import public_receipt
from backup_status import TIMELINE_PHASES


EPHEMERAL = ('pairing', 'outbox', 'commands', 'inspection_jobs', 'abuse_observations',
             'backup_latest', 'maintenance_holds', 'maintenance_boundaries', 'remote_backup_workers', 'remote_backup_jobs',
             'remote_restore_workers', 'remote_restore_jobs', 'backup_schedules', 'backup_schedule_slots',
             'remote_archive_workers', 'remote_archive_jobs', 'remote_archive_catalog',
             'data_inventory_state', 'data_retention_runs', 'tg_capacity_breaches', 'downsample_runs', 'audit_receipts')
TABLES = ('pairing', 'nodes', 'host_snapshot', 'host_samples', 'pool_samples', 'pool_series', 'samples', 'hourly', 'events',
          'backup_latest', 'maintenance_holds', 'maintenance_boundaries', 'instance_meta', 'reports', 'logs', 'kv', 'outbox', 'commands', 'inspection_jobs', 'abuse_observations', 'abuse_policies', 'abuse_cases', 'abuse_admissions', 'tg_capacity_breaches', 'remote_backup_workers', 'remote_backup_jobs', 'remote_restore_workers', 'remote_restore_jobs', 'backup_schedule_slots', 'backup_schedules', 'administrators', 'operations',
          'remote_archive_jobs', 'remote_archive_workers', 'remote_archive_catalog',
          'data_inventory_state', 'node_retention', 'data_retention_runs', 'downsample_runs', 'downsample_policy', 'history_rollups',
          'audit_receipts')
DEPLOY = Path(__file__).resolve().parents[1] / 'deploy' / 'iaudit'


def seed_budget_case(db, ts):
    ident = str(uuid4())
    db.execute('INSERT INTO abuse_cases(id,node,target,uuid,created,finished,status,policy,context,ai_status) '
               'VALUES(?,?,?,?,?,?,?,?,?,?)', (ident, 1, 'p/ct', str(uuid4()), ts, ts, 'failed',
                                               json.dumps(abuse.default_policy()), '{"reasons":[]}', 'disabled'))
    return ident


def seed_new_runtime(db, ts):
    """Legacy raw-dump fixtures deliberately retain armed state to test disarming."""
    db.execute('INSERT INTO audit_receipts(id,owner,owner_revision,created,level,status,trace) VALUES(?,?,?,?,?,?,?)',
               (uuid4().hex, 'fixture-account', uuid4().hex, ts, 'snapshot', 'running', '{}'))
    db.execute('INSERT INTO tg_capacity_breaches VALUES(?,?,?,?)', (2, 'epoch', 'pool', 'obsolete'))
    plan, job, source, uuid = (str(uuid4()) for _ in range(4))
    db.execute('INSERT INTO remote_archive_workers VALUES(?,?,?)', (2, 'scope', ts))
    db.execute('INSERT INTO remote_archive_catalog VALUES(?,?,?,?,?,?,?,?,?)', (2, 'scope', ts, 5, 95, 0, 0, '[]', 0))
    db.execute('INSERT INTO remote_archive_jobs(id,node,scope,node_revision,owner,owner_revision,action,status,created,expires) '
               'VALUES(?,?,?,?,?,?,?,?,?,?)', (str(uuid4()), 2, 'scope', 'old', 'owner', 'v1', 'list', 'pending', ts, ts + 300))
    db.execute('INSERT INTO remote_restore_workers(node,seen,project,pool) VALUES(?,?,?,?)', (2, ts, 'recovery', 'pool'))
    db.execute('INSERT INTO remote_restore_jobs(id,node,source_job,source_uuid,artifact,target,pool,status,created,expires,claimed) '
               'VALUES(?,?,?,?,?,?,?,?,?,?,?)',
               (job, 2, source, uuid, '{}', 'recovery/copy', 'pool', 'claimed', ts, ts + 300, ts))
    db.execute('INSERT INTO backup_schedules(id,node,node_hash,target,uuid,owner,enabled,cadence,weekday,hour,minute,'
               'window_minutes,allow_stop,created,updated,next_at,checked_at) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)',
               (plan, 2, 'test-generation', 'p/ct', uuid, 'old-owner', 1, 'daily', None, 1, 0, 10, 0, ts, ts, ts + 60, ts))
    db.execute('INSERT INTO backup_schedule_slots(plan,slot,cycle,observed,outcome,job) VALUES(?,?,?,?,?,?)',
               (plan, ts, 'daily:fixture', ts, 'queued', source))
    sampled = db.execute('SELECT sampled FROM nodes WHERE id=1').fetchone()[0]
    data_cleanup.capture(db, 1, sampled, True)
    db.execute('INSERT INTO data_retention_runs(scope_node,utc_day) VALUES(?,?)', (1, ts // 86400))


def deploy_args(tool, flag):
    """Read only the relevant command arguments, never execute the installer."""
    script = DEPLOY.read_text(encoding='utf-8').replace('\\' + '\n', '')
    lines = [shlex.split(line) for line in script.splitlines()
             if f' postgres {tool} ' in line and flag in line]
    if len(lines) != 1:
        raise AssertionError(f'Expected one deployment {tool} command with {flag}')
    args = lines[0][lines[0].index(tool) + 1:]
    return args[:next((i for i, arg in enumerate(args) if arg in ('<', '>')), len(args))]


def deploy_restore_sections():
    """Extract only the restore policy and post-confirmation branch for mocked Bash."""
    lines = DEPLOY.read_text(encoding='utf-8').splitlines()
    branch = next(i for i, line in enumerate(lines) if line.strip() == 'restore)')
    probe = next(i for i in range(branch, len(lines)) if lines[i].lstrip().startswith('archive_toc='))
    confirm = next(i for i in range(probe, len(lines)) if lines[i].lstrip().startswith('read -rp '))
    stop = next(i for i in range(confirm, len(lines)) if lines[i].strip() == '"${dc[@]}" stop api')
    end = next(i for i in range(stop, len(lines)) if lines[i].strip() == 'esac;;')
    return '\n'.join(lines[probe:confirm]), '\n'.join(lines[stop:end])


def deploy_cleanup_sql(archive):
    """Expand the real fixed SQL fragments using a real archive TOC, without Docker."""
    probe, body = deploy_restore_sections()
    cleanup = next(line.strip() for line in body.splitlines() if ' postgres psql ' in line)
    toc = subprocess.run(['pg_restore', '--list', str(archive)], capture_output=True, check=True, timeout=60)
    script = r'''set -euo pipefail
file=$1
fake_dc() {
    case "$*" in
        'exec -T postgres pg_restore --list') cat;;
        'exec -T postgres psql '*) [[ ${@: -2:1} == -c ]]; printf '%s\n' "${@: -1}";;
        *) return 99;;
    esac
}
dc=(fake_dc)
''' + probe + '\n' + cleanup.removesuffix(' >/dev/null')
    # Git Bash does not provide /dev/stdin redirection for a Python pipe.
    # Feed the genuine archive listing through a portable temporary file.
    with tempfile.TemporaryDirectory() as tmp:
        toc_file = Path(tmp) / 'archive.toc'
        toc_file.write_bytes(toc.stdout)
        result = subprocess.run([shutil.which('bash'), '-c', script, '--', toc_file.as_posix()],
                                capture_output=True, check=True, timeout=15)
    return result.stdout.decode('utf-8').strip()


def disposable_db_args(args, dbname):
    """Reuse deployment CLI options without its production DB or role names."""
    result = ['--no-password', f'--dbname={dbname}']
    args = iter(args)
    for arg in args:
        if arg in ('-U', '-d'):
            next(args)
        elif not arg.startswith('--role='):
            result.append(arg)
    return result


class PostgreSQLBackupUnit(unittest.TestCase):
    def test_dump_arguments(self):
        with patch('audit.database.subprocess.run') as run:
            dump_postgres(Path('test.dump'))
        dump, verify = run.call_args_list
        args = dump.args[0]
        self.assertEqual(args[0], 'pg_dump')
        for table in EPHEMERAL:
            self.assertIn(f'--exclude-table-data=public.{table}', args)
            self.assertNotIn(f'--exclude-table=public.{table}', args)
        self.assertFalse(any('abuse_admissions' in arg for arg in args))
        self.assertIn('--format=custom', args)
        self.assertIn('--exclude-table=public.administrators', args)
        self.assertTrue(dump.kwargs['check'])
        self.assertEqual(verify.args[0], ['pg_restore', '--list', 'test.dump'])
        self.assertTrue(verify.kwargs['check'])

    def test_dump_failure_propagates(self):
        for failure in (0, 1):
            with self.subTest(failure=failure), patch('audit.database.subprocess.run') as run:
                run.side_effect = [None] * failure + [subprocess.CalledProcessError(1, 'pg')]
                with self.assertRaises(subprocess.CalledProcessError):
                    dump_postgres(Path('test.dump'))
                self.assertEqual(run.call_count, failure + 1)

    def test_deploy_backup_restore_arguments(self):
        args = deploy_args('pg_dump', '-Fc')
        self.assertFalse(any('abuse_admissions' in arg for arg in args))
        self.assertIn('--exclude-table=public.administrators', args)
        for table in EPHEMERAL:
            self.assertIn(f'--exclude-table-data=public.{table}', args)
            self.assertNotIn(f'--exclude-table=public.{table}', args)
        args = deploy_args('pg_restore', '--clean')
        for flag in ('--clean', '--if-exists', '--single-transaction', '--exit-on-error', '--role=auditor'):
            self.assertIn(flag, args)
        cleanup = deploy_args('psql', 'public.commands')
        self.assertIn('ON_ERROR_STOP=1', cleanup)
        for table in ('abuse_observations', 'backup_latest', 'maintenance_holds', 'maintenance_boundaries',
                      'remote_backup_workers',
                      'remote_backup_jobs', 'remote_archive_jobs', 'remote_archive_workers', 'remote_archive_catalog',
                      'data_inventory_state', 'data_retention_runs', 'tg_capacity_breaches', 'audit_receipts'):
            self.assertIn(f'public.{table}', cleanup[cleanup.index('-c') + 1])
        self.assertIn('UPDATE public.abuse_policies SET enabled=0', cleanup[cleanup.index('-c') + 1])

    def mock_restore(self, toc, failure='none'):
        # Run the real preflight and post-confirmation branch with fake Compose and backup.
        probe, body = deploy_restore_sections()
        script = r'''set -euo pipefail
failure=$1
toc=$2
file=/dev/null
step() {
    printf 'STEP %s\n' "$1" >&2
    [[ $failure != "$1" ]]
}
fake_dc() {
    case "$*" in
        'stop api') step stop;;
        'start api') step start;;
        'exec -T postgres pg_restore --list') step list || return 1; printf '%s\n' "$toc";;
        'exec -T postgres pg_restore '*) step restore;;
        'exec -T postgres psql '*) step cleanup || return 1; printf 'SQL %s\n' "${@: -1}" >&2;;
        *) return 99;;
    esac
}
fake_backup() { [[ $* == backup ]] && step backup; }
dc=(fake_dc)
case restore in
    restore)
''' + probe + '\n' + body + '\nesac\n'
        result = subprocess.run([shutil.which('bash'), '-c', script, 'fake_backup', failure, toc],
                                capture_output=True, text=True, encoding='utf-8', errors='replace', timeout=10)
        steps = [line.removeprefix('STEP ') for line in result.stderr.splitlines() if line.startswith('STEP ')]
        return result, steps

    @unittest.skipUnless(shutil.which('bash'), 'requires Bash for mocked restore flow')
    def test_deploy_restore_fail_closed(self):
        for failure, expected in (
            ('list', ['list']),
            ('backup', ['list', 'stop', 'backup']),
            ('restore', ['list', 'stop', 'backup', 'restore']),
            ('cleanup', ['list', 'stop', 'backup', 'restore', 'cleanup']),
            ('none', ['list', 'stop', 'backup', 'restore', 'cleanup', 'start']),
        ):
            with self.subTest(failure=failure):
                result, steps = self.mock_restore('1; 0 1 TABLE DATA public nodes auditor', failure)
                self.assertEqual(steps, expected, result.stderr)
                self.assertEqual(result.returncode == 0, failure == 'none', result.stderr)

    @unittest.skipUnless(shutil.which('bash'), 'requires Bash for mocked restore flow')
    def test_restore_always_drops_audit_receipts(self):
        nodes = '1; 0 1 TABLE DATA public nodes auditor\n'
        schema = '2; 1259 2 TABLE public audit_receipts auditor\n'
        data = '3; 0 2 TABLE DATA public audit_receipts auditor\n'
        for extra in ('', schema, schema + data):
            with self.subTest(extra=extra):
                result, steps = self.mock_restore(nodes + extra)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual(steps[-2:], ['cleanup', 'start'])
                sql = next(line for line in result.stderr.splitlines() if line.startswith('SQL '))
                self.assertRegex(sql, r'DROP TABLE IF EXISTS [^;]*\bpublic\.audit_receipts\b')

    @unittest.skipUnless(shutil.which('bash'), 'requires Bash for mocked restore flow')
    def test_restore_budget_toc(self):
        nodes = '; Archive\n1; 0 1 TABLE DATA public nodes auditor\n'
        cases = '2; 0 2 TABLE DATA public abuse_cases auditor\n'
        budget = '3; 0 3 TABLE DATA public abuse_admissions auditor\n'
        retention = '4; 0 4 TABLE DATA public node_retention auditor\n'
        for extra, dropped in (
            ('', {'abuse_cases', 'abuse_admissions', 'node_retention'}),
            (cases + retention, {'abuse_admissions'}),
            (cases + budget, {'node_retention'}),
            (cases + budget + retention, set()),
            (cases + '8; 1259 5 TABLE public abuse_admissions auditor\n' + budget, {'node_retention'}),
        ):
            with self.subTest(extra=extra):
                result, steps = self.mock_restore(nodes + extra)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual(steps[-1], 'start')
                sql = next(line for line in result.stderr.splitlines() if line.startswith('SQL '))
                for table in ('abuse_cases', 'abuse_admissions', 'node_retention'):
                    self.assertEqual(f'public.{table}' in sql, table in dropped)
        for toc in ('', '; header only', cases, nodes + budget * 2, nodes + 'bad TOC',
                    nodes + '2; 0 2 TABLE DATA public', nodes + '2; 0 2 TABLE DATA public "abuse_admissions" owner',
                    nodes + '2; 1259 2 TABLE public abuse_admissions owner',
                    nodes + '2; 0 2 TABLE DATA other abuse_cases owner'):
            with self.subTest(ambiguous=toc):
                result, steps = self.mock_restore(toc)
                self.assertNotEqual(result.returncode, 0)
                self.assertEqual(steps, ['list'], result.stderr)


@unittest.skipUnless(os.getenv('PGDATABASE') == 'ia_test', 'requires isolated ia_test database')
class PostgreSQL(unittest.TestCase):
    def setUp(self):
        import psycopg
        self.psycopg = psycopg
        # Validate BOTH destinations before any DDL, including the effective schema.
        # A nonempty database must be refused rather than implicitly cleaned.
        for name in ('ia_test', 'ia_restore'):
            with patch.dict(os.environ, {'PGDATABASE': name}):
                # Same implicit libpq connection settings as the application.
                with psycopg.connect(connect_timeout=8) as conn:
                    self.assertEqual(conn.execute('SELECT current_database(), current_schema()').fetchone(),
                                     (name, 'public'))
                    self.assertEqual(conn.execute('''SELECT relname FROM pg_class
                        WHERE relnamespace = 'public'::regnamespace''').fetchall(), [],
                        f'{name} must have an empty public schema')
        self.addCleanup(self.clean_databases)
        self.ts = 1800000000
        for module in ('audit.store', 'audit.storage'):
            clock = patch(module + '.now', side_effect=lambda: self.ts)
            clock.start()
            self.addCleanup(clock.stop)
        s.init(None)

    def clean_databases(self):
        # Each case owns only these tables, created after the fresh-DB checks above.
        # No DROP DATABASE, CASCADE, or cleanup of databases outside this pair.
        for name in ('ia_test', 'ia_restore'):
            with self.psycopg.connect(dbname=name, connect_timeout=8) as conn:
                conn.execute('DROP TABLE IF EXISTS ' + ', '.join('public.' + t for t in TABLES))

    def test_background_audit_receipt_round_trip(self):
        from test_audit_receipts import verify_receipt_cycle
        verify_receipt_cycle(self, None)

    def test_downsample_round_trip(self):
        from test_downsample import verify_round_trip
        verify_round_trip(self, None, self.ts)

    def test_downsample_worker_read_snapshot_protected_against_cleanup(self):
        from audit import downsample as ds
        from test_downsample import observations, save, RULE
        observations(None, self.ts)
        with s.connect(None, True) as db:
            save(db, RULE)
        with s.connect(None) as db:
            source = ds._current(db, 1)
            first = ds._prepare(db, source, self.ts)
            with s.connect(None, True) as writer:
                writer.execute('DELETE FROM samples WHERE ts=?', (self.ts-10800,))
        with self.assertRaisesRegex(ValueError, '行数不匹配'):
            with s.connect(None, True) as db:
                ds._commit(db, first, self.ts)
        with s.connect(None) as db:
            self.assertEqual(db.execute('SELECT count(*) FROM host_samples').fetchone()[0], 37)
            self.assertEqual(db.execute('SELECT count(*) FROM history_rollups').fetchone()[0], 0)
        ds.maintain(None, self.ts)
        with s.connect(None, True) as db:
            ds._record_failure(db, source, self.ts)
            run, = ds.listing(db, {})['runs']
            self.assertEqual((run['raw_rows'], run['rollup_rows'], run['status']), (71, 4, 'idle'))
            self.assertEqual(run['through_ts'], self.ts-7200)

    def test_shared_node_order_and_fleet_budget_persist(self):
        with s.connect(None, True) as db:
            s.enroll(db, s.issue(db, 'pg-first'))
            s.enroll(db, s.issue(db, 'pg-second'))
            original = s.node_order_snapshot(db)
            s.set_node_order(db, original, [row['id'] for row in reversed(original)])
            db.execute('INSERT INTO abuse_admissions VALUES(?,?)', (str(uuid4()), self.ts))
        s.init(None)
        with s.connect(None, True) as db:
            s.enroll(db, s.issue(db, 'pg-next'))
            state = s.dashboard(db)
            self.assertEqual([row['name'] for row in state['nodes']], ['pg-first', 'pg-second', 'pg-next'])
            self.assertEqual(state['node_order_revision'], s.node_order_revision(s.node_order_snapshot(db)))
            self.assertEqual(db.execute('SELECT count(*) FROM abuse_admissions').fetchone()[0], 1)
            abuse.prune_fleet_budget(db, self.ts + 7 * 86400)
            self.assertEqual(db.execute('SELECT count(*) FROM abuse_admissions').fetchone()[0], 0)

    def test_fleet_budget_rebuild_with_stale_marker_and_pending_delivery(self):
        with s.connect(None, True) as db:
            db.execute('DROP TABLE abuse_admissions')
            s.put(db, 'abuse_fleet_budget_migrated', 1)
            expected = {}
            for i in range(40):
                created = self.ts - 2 * 86400 - i
                expected[seed_budget_case(db, created)] = created
            pending = str(uuid4())
            db.execute('INSERT INTO commands(id,node,target,uuid,action,status,created,expires) VALUES(?,?,?,?,?,?,?,?)',
                       (pending, 1, 'p/ct', str(uuid4()), 'auto_ban', 'pending', self.ts, self.ts + 600))
            expected[pending] = self.ts
        for _ in range(2):
            s.init(None)
            with s.connect(None) as db:
                ledger = {r['id']: r['created'] for r in db.execute('SELECT id,created FROM abuse_admissions')}
                self.assertEqual(ledger, expected)
                budget = abuse.fleet_budget(db, self.ts, exclude_id=pending)
                self.assertEqual(budget['fleet_budget_windows'], [7 * 86400])

    def test_pool_forecast_and_telegram_threshold_persist(self):
        with s.connect(None, True) as db:
            token = s.enroll(db, s.issue(db, 'forecast-pg'))
            services.configure_telegram_notifications(db, dict(pool_threshold=80, backup_results=False,
                                                                quiet_start=-1, quiet_end=-1, timezone='UTC'))
        for used in range(680, 821, 20):
            self.ts += 3 * 3600
            observation = dict(sampled=self.ts, version='test', arch='test', instances=[], host=dict(storage=pool_storage(
                self.ts, [pool(used=used, total=1000)])))
            with s.connect(None, True) as db:
                services.report_telegram_capacity(db, token, observation)
        s.init(None)
        with s.connect(None) as db:
            node = db.execute('SELECT id FROM nodes WHERE name=?', ('forecast-pg',)).fetchone()[0]
            result = pool_history.history(db, dict(node=node, pool='pool-a', hours=1))
            self.assertEqual(result['forecast']['bytes_per_day'], 160)
            self.assertEqual(db.execute('SELECT count(*) FROM tg_capacity_breaches').fetchone()[0], 1)
            self.assertEqual(db.execute('SELECT count(*) FROM outbox WHERE kind=?', (notify.POOL_CAPACITY,)).fetchone()[0], 1)

    def test_postgres(self):
        with s.connect(None, True) as db:
            self.assertEqual(s.dashboard(db)['nodes'], [], 'requires a fresh database')
            db.execute('ALTER TABLE nodes DROP COLUMN host_epoch')
            db.execute('ALTER TABLE nodes DROP COLUMN coverage_since')
            db.execute('DROP TABLE host_samples')
            db.execute('ALTER TABLE abuse_observations DROP COLUMN cadence')
            db.execute('ALTER TABLE abuse_observations DROP COLUMN prior_sampled')
            db.execute('ALTER TABLE reports DROP COLUMN node')
            db.execute('ALTER TABLE reports DROP COLUMN evidence')
            db.execute('ALTER TABLE reports DROP COLUMN audit_ref')
            db.execute('DROP TABLE audit_receipts')
            db.execute('ALTER TABLE outbox DROP COLUMN kind')
            db.execute('ALTER TABLE events DROP COLUMN end_reason')
            db.execute('ALTER TABLE events DROP COLUMN uuid')
            db.execute('ALTER TABLE remote_backup_jobs DROP COLUMN timeline')
            db.execute('ALTER TABLE remote_backup_jobs DROP COLUMN progress')
            db.execute('ALTER TABLE remote_backup_jobs DROP COLUMN progress_at')
            for table in ('samples', 'events', 'reports'):
                db.execute(f'ALTER TABLE {table} DROP COLUMN host_epoch')
            db.execute("INSERT INTO samples(ts,node,target,metrics) VALUES(?,1,'legacy/ct','{}')", (self.ts,))
            db.execute("INSERT INTO events(id,node,target) VALUES(-1,1,'legacy/ct')")
            db.execute("INSERT INTO reports(id,ts,target) VALUES(-1,?,'legacy/ct')", (self.ts,))
        s.init(None)
        with s.connect(None, True) as db:
            self.assertEqual(db.execute('SELECT current_database()').fetchone()[0], 'ia_test')
            self.assertEqual(db.execute('SELECT count(*) FROM audit_receipts').fetchone()[0], 0)
            self.assertIsNone(db.execute('SELECT audit_ref FROM reports WHERE id=-1').fetchone()[0])
            for table in ('samples', 'events', 'reports'):
                with self.subTest(table=table):
                    legacy = db.execute(f"SELECT host_epoch FROM {table} WHERE target='legacy/ct'").fetchone()
                    self.assertIsNotNone(legacy)
                    self.assertIsNone(legacy[0])
                db.execute(f"DELETE FROM {table} WHERE target='legacy/ct'")
            self.assertEqual(s.dashboard(db)['nodes'], [], 'requires a fresh database')
            token = s.enroll(db,s.issue(db,'test'))
            s.issue(db,'pending')
            s.configure(db,{'disk':70})
            observed = self.ts + 1
            ident = str(uuid4())
            receipt = public_receipt(self.ts)
            for i in range(2):
                self.ts += 1
                host = dict(cpu=42,storage=pool_storage(observed,[pool(used=82)]),backup_status=receipt)
                s.report(db,token,dict(arch='x86_64',version='test',sampled=s.now(),host=host,instances=[dict(
                    name='demo',project='default',status='Running',uuid=ident,disk=8,disk_total=10,tcp=25+i,rx_bytes=9,tx_bytes=3)]))
            instance_meta.configure(db,dict(node=1,target='default/demo',uuid=ident,tags=['qa'],note='local'))
            maintenance.configure(db,dict(node=1,target=None,uuid=None,minutes=1,reason='maintenance test'))
            s.maintain(db)
            data = s.dashboard(db)
            self.assertEqual(data['nodes'][0]['host']['cpu'],42)
            self.assertEqual(data['nodes'][0]['host']['backup_status'],receipt)
            self.assertEqual(data['nodes'][0]['maintenance']['reason'],'maintenance test')
            self.assertEqual(data['nodes'][0]['instances'][0]['meta']['tags'],['qa'])
            self.assertEqual(data['events'][0]['hits'],2)
            self.assertEqual(sum(x['rx'] for x in data['trend']),18)
            self.assertIn('series',evidence(db,1,'default/demo','hour')[1])
            chat = {'chat': {'type': 'private', 'id': 3}, 'from': {'id': 3}}
            self.assertIn('demo',telegram_command(db,dict(chat,text='/alerts'),3))
            self.assertIn('当前风险事件：活动 1',telegram_command(db,dict(chat,text='/digest'),3))
            self.assertEqual(data['unacked'], 1)
            s.acknowledge(db,1)
            self.assertEqual(s.dashboard(db)['unacked'], 0)
            s.configure(db, {'alert_disk': 0})
            self.assertEqual(s.dashboard(db)['events'][0]['end_reason'], 'disabled')
            history = s.network(db, dict(id=1, target='default/demo', hours=1))
            self.assertEqual(sum(b['traffic'] for b in history['rows']), 24)
            json.dumps(data)
            scope = dict(node=1, start=0, end=s.now()+1)
            preview = storage.preview(db, scope)
            self.assertGreater(preview['size'], 0)
            history = host_history.history(db, dict(node=1,hours=1))
            self.assertEqual(history['samples'], 2)
            self.assertEqual(next(b['cpu'] for b in history['rows'] if b['samples']), 42)
            self.assertEqual(history['summary']['cpu'], dict(count=2, mean=42, min=42, max=42,
                             first=observed, last=self.ts))
            self.assertEqual((history['first_sample'], history['last_sample']), (observed, self.ts))
            pool_query = dict(node=1,pool='pool-a',hours=1)
            pools = pool_history.history(db,pool_query)
            self.assertEqual((pools['samples'],pools['pressure'],pools['latest']['used']),(1,'warning',82))
            self.assertEqual(preview['counts']['pool_samples'], 1)
            self.assertEqual(preview['counts']['host_samples'], 2)
            self.assertEqual(preview['counts']['samples'], 2)
            storage.purge(db, dict(scope, counts=preview['counts'], confirm='清除历史'))
            self.assertEqual(storage.preview(db, scope)['counts']['samples'], 0)
            cleared = host_history.history(db, dict(node=1,hours=1))
            self.assertEqual(cleared['samples'], 0)
            self.assertIsNone(cleared['first_sample'])
            self.assertIsNone(cleared['last_sample'])
            self.assertEqual(cleared['summary']['cpu'], dict(count=0, mean=None, min=None,
                             max=None, first=None, last=None))
            self.assertEqual(pool_history.history(db,pool_query)['samples'], 0)
            self.assertEqual(s.dashboard(db)['nodes'][0]['host']['backup_status'], receipt)
            self.assertEqual(len(s.dashboard(db)['nodes'][0]['instances']), 1)

    def test_host_history_raw_summary_window_and_generation(self):
        first = self.ts
        with s.connect(None, True) as db:
            token = s.enroll(db, s.issue(db, 'history'))
            other = s.enroll(db, s.issue(db, 'other-history'))

            def push(host, bearer=token, sampled=None):
                return s.report(db, bearer, dict(arch='test', version='test', host=host,
                                instances=[], sampled=self.ts if sampled is None else sampled))

            def query(node=1, hours=1):
                return host_history.history(db, dict(node=node, hours=hours))

            push(dict(cpu=0, rx_rate=0))
            push(dict(cpu=99))  # Same timestamp is not a second accepted sample.
            self.ts += 15
            push(dict(cpu=100))
            self.ts += 15
            push({})  # An accepted report can have no valid CPU measurement.
            push(dict(cpu=99), bearer=other)
            data = query()
            self.assertEqual(data['samples'], 3)
            self.assertEqual(data['summary']['cpu'], dict(count=2, mean=50, min=0, max=100,
                             first=first, last=first + 15))
            self.assertEqual(next(r['cpu'] for r in data['rows'] if r['samples']), 50)
            self.assertEqual(data['summary']['rx_rate'], dict(count=1, mean=0, min=0, max=0,
                             first=first, last=first))
            self.assertEqual(data['summary']['tx_rate'], dict(count=0, mean=None, min=None,
                             max=None, first=None, last=None))
            self.assertEqual(data['summary']['running'], dict(count=3, mean=0, min=0, max=0,
                             first=first, last=self.ts))
            self.assertEqual((data['first_sample'], data['last_sample']), (first, self.ts))
            self.assertEqual(query(node=2)['summary']['cpu']['mean'], 99)
            self.assertNotIn('host_epoch', data)
            json.dumps(data, allow_nan=False)

            push(dict(cpu=7), sampled=self.ts + 2)
            self.assertEqual(query(), data)  # Future report is accepted but not yet visible.
            self.ts += 2
            self.assertEqual(query()['summary']['cpu'], dict(count=3, mean=35.667, min=0,
                             max=100, first=first, last=self.ts))

            self.ts = first + 3600
            s.configure(db, {'raw_hours': 1})
            retained = query(hours=6)
            self.assertEqual((retained['start'], retained['end']), (first + 1, self.ts + 1))
            self.assertEqual(retained['samples'], 3)
            self.assertEqual(retained['summary']['cpu'], dict(count=2, mean=53.5, min=7,
                             max=100, first=first + 15, last=first + 32))
            self.assertIsNone(retained['summary']['rx_rate']['mean'])

            token = s.enroll(db, s.rebind(db, dict(id=1, confirm='history')))
            self.assertEqual(query()['samples'], 0)
            self.assertIsNone(query()['first_sample'])
            push(dict(cpu=25), bearer=token)
            fresh = query()
            self.assertEqual(fresh['summary']['cpu'], dict(count=1, mean=25, min=25, max=25,
                             first=self.ts, last=self.ts))
            self.assertEqual((fresh['first_sample'], fresh['last_sample']), (self.ts, self.ts))
            scope = dict(node=1, start=0, end=self.ts + 1)
            counts = storage.preview(db, scope)['counts']
            self.assertEqual(counts['host_samples'], 5)
            storage.purge(db, dict(scope, counts=counts, confirm='清除历史'))
            self.assertEqual(query()['samples'], 0)
            self.assertEqual(query()['summary']['cpu']['count'], 0)
            self.assertEqual(query(node=2)['summary']['cpu']['mean'], 99)

    def seed_control(self):
        with s.connect(None, True) as db:
            self.token = s.enroll(db, s.issue(db, 'node'))
            self.other = s.enroll(db, s.issue(db, 'other'))
        self.instance = dict(project='p', name='ct', status='Running', uuid=str(uuid4()),
                             ban=False, ban_capable=True)
        self.request = dict(id=1, target='p/ct', confirm='p/ct', uuid=self.instance['uuid'], action='ban')
        self.report(self.instance)

    def report(self, *instances, token=None, response=True, sampled=None, inventory_complete=None):
        token = token or self.token
        with s.connect(None, True) as db:
            if sampled is None:
                # Most calls simulate a new sample; keep deliberately stale
                # protocol cases explicit rather than sharing a sample second.
                previous = db.execute('SELECT sampled FROM nodes WHERE hash=?', (s.digest(token),)).fetchone()
                if previous and previous[0] is not None and self.ts <= previous[0]:
                    self.ts = previous[0] + 1
                sampled = self.ts
            payload = dict(instances=list(instances), version='test', arch='test', sampled=sampled)
            if inventory_complete is not None:
                payload['inventory_complete'] = inventory_complete
            return s.report(db, token, payload, response=response)

    def enqueue(self, **changes):
        with s.connect(None, True) as db:
            return control.enqueue(db, dict(self.request, **changes))

    def ack(self, ident, token=None, ok=True, **fields):
        with s.connect(None, True) as db:
            return control.result(db, token or self.token, dict(id=ident, ok=ok, **fields))

    def tasks(self):
        with s.connect(None) as db:
            return s.records(db, 'SELECT * FROM commands ORDER BY seq')

    def current(self):
        with s.connect(None) as db:
            node = next(n for n in s.dashboard(db)['nodes'] if n['id'] == 1)
            return next(r for r in node['instances'] if r['name'] == 'ct')

    def maintain(self):
        with s.connect(None, True) as db:
            s.maintain(db)

    def cleanup_preview(self, **changes):
        with s.connect(None) as db:
            return data_cleanup.preview(db, {'mode': 'history', 'node': 1, 'before': self.ts} | changes)

    @staticmethod
    def cleanup_payload(preview):
        return {k: preview[k] for k in ('mode', 'node', 'start', 'before', 'counts', 'token')} | {
            'confirm': '清除历史',
        }

    def cleanup_confirm(self, payload):
        with s.connect(None, True) as db:
            return data_cleanup.clean(db, payload)

    def test_data_cleanup_signed_range_and_legacy_payload(self):
        self.seed_control()
        start, before = self.ts - 20, self.ts - 10
        with s.connect(None, True) as db:
            for ts in (start - 2, start, before - 1, before):
                db.execute("INSERT INTO samples(ts,node,target,metrics) VALUES(?,1,'p/archive','{}')", (ts,))
        legacy = self.cleanup_preview(before=before)
        self.assertEqual(legacy['counts']['samples'], 3)
        preview = self.cleanup_preview(start=start, before=before)
        self.assertEqual((preview['start'], preview['before'], preview['first'], preview['last']),
                         (start, before, start, before - 1))
        self.assertEqual(preview['counts']['samples'], 2)
        payload = self.cleanup_payload(preview)
        # Changing the signed lower bound must fail even if the selected rows don't change.
        with self.assertRaisesRegex(ValueError, '重新预览'):
            self.cleanup_confirm(payload | {'start': start - 1})
        with s.connect(None, True) as db:
            db.execute("UPDATE samples SET metrics='24' WHERE node=1 AND ts=?", (start,))
        # The PostgreSQL named cursor must detect an in-place change, not just row counts.
        with self.assertRaisesRegex(ValueError, '重新预览'):
            self.cleanup_confirm(payload)
        preview = self.cleanup_preview(start=start, before=before)
        self.assertEqual(self.cleanup_confirm(self.cleanup_payload(preview))['deleted'], preview['counts'])
        legacy = self.cleanup_preview(before=before)
        self.assertEqual(legacy['counts']['samples'], 1)
        payload = self.cleanup_payload(legacy)
        del payload['start']
        self.assertEqual(self.cleanup_confirm(payload)['deleted'], legacy['counts'])
        with s.connect(None) as db:
            self.assertEqual([row[0] for row in db.execute("SELECT ts FROM samples WHERE target='p/archive'")],
                             [before])

    def test_data_cleanup_log_range_keeps_outside_rows_and_receipt(self):
        start, before = self.ts - 20, self.ts - 10
        with s.connect(None, True) as db:
            for ts in (start - 1, start, before - 1, before):
                db.execute("INSERT INTO logs(ts,action) VALUES(?,'fixture')", (ts,))
                operations.record(db, ts, 'root', 'data/policy')
        preview = self.cleanup_preview(mode='logs', node=0, start=start, before=before)
        self.assertEqual(preview['counts'], {'logs': 2, 'operations': 2})
        self.assertEqual(self.cleanup_confirm(self.cleanup_payload(preview))['deleted'], preview['counts'])
        with s.connect(None) as db:
            self.assertEqual([row[0] for row in db.execute('SELECT ts FROM logs ORDER BY ts')],
                             [start - 1, before, self.ts])
            self.assertEqual([row[0] for row in db.execute('SELECT ts FROM operations ORDER BY ts')],
                             [start - 1, before])

    def test_data_cleanup_rolls_back_actual_delete_count_mismatch(self):
        self.seed_control()
        old = self.ts - 100
        with s.connect(None, True) as db:
            db.execute("INSERT INTO samples(ts,node,target,metrics) VALUES(?,1,'p/archive','{}')", (old,))
            db.execute("INSERT INTO host_samples VALUES(1,'archive',?,'{}')", (old,))
        preview = self.cleanup_preview()
        self.assertEqual((preview['counts']['samples'], preview['counts']['host_samples']), (1, 1))
        # A real PostgreSQL BEFORE DELETE trigger suppresses one deletion after
        # an earlier table was deleted; the outer transaction must roll back both.
        with self.assertRaisesRegex(ValueError, '重新预览'), s.connect(None, True) as db:
            db.execute('CREATE FUNCTION guard_archive() RETURNS trigger LANGUAGE plpgsql '
                       'AS $$ BEGIN RETURN NULL; END; $$')
            db.execute('CREATE TRIGGER guard_archive BEFORE DELETE ON host_samples '
                       'FOR EACH ROW EXECUTE FUNCTION guard_archive()')
            data_cleanup.clean(db, self.cleanup_payload(preview))
        self.assertEqual(self.cleanup_preview()['counts'], preview['counts'])

    def test_data_cleanup_orphans_require_current_complete_report(self):
        self.seed_control()
        first_report = self.ts
        start = first_report - 10
        with s.connect(None, True) as db:
            epoch = db.execute('SELECT host_epoch FROM nodes WHERE id=1').fetchone()[0]
            for ts in (start - 1, start):
                db.execute("INSERT INTO samples(ts,node,target,metrics,host_epoch) VALUES(?,1,'p/absent','{}',?)",
                           (ts, epoch))
            db.execute("INSERT INTO samples(ts,node,target,metrics,host_epoch) VALUES(?,1,'p/ct','{}',?)",
                       (start, epoch))
            db.execute("INSERT INTO samples(ts,node,target,metrics) VALUES(?,2,'p/absent','{}')", (start,))
        # A legacy report, and then a duplicate claiming completeness, cannot authorize deletion.
        self.report(self.instance, sampled=first_report, inventory_complete=True)
        skipped = self.cleanup_preview(mode='orphans', start=start)
        self.assertEqual(skipped['counts']['samples'], 0)
        self.assertEqual([row['node'] for row in skipped['skipped']], [1])
        self.report(self.instance, inventory_complete=True)
        accepted = self.cleanup_preview(mode='orphans', start=start)
        self.assertEqual(accepted['skipped'], [])
        self.assertEqual(accepted['counts']['samples'], 1)
        # A newer incomplete heartbeat invalidates the preview rather than reusing the old flag.
        self.report(self.instance, inventory_complete=False)
        with self.assertRaisesRegex(ValueError, '重新预览'):
            self.cleanup_confirm(self.cleanup_payload(accepted))
        self.report(self.instance, inventory_complete=True)
        accepted = self.cleanup_preview(mode='orphans', start=start)
        self.assertEqual(self.cleanup_confirm(self.cleanup_payload(accepted))['deleted'], accepted['counts'])
        with s.connect(None) as db:
            self.assertEqual([(r['node'], r['ts']) for r in db.execute(
                "SELECT node,ts FROM samples WHERE target='p/absent' ORDER BY node,ts")],
                [(1, start - 1), (2, start)])
            self.assertIsNotNone(db.execute("SELECT 1 FROM samples WHERE target='p/ct' AND ts=?", (start,)).fetchone())

    def test_data_cleanup_orphans_protects_renamed_uuid(self):
        self.seed_control()
        self.report(self.instance, inventory_complete=True)
        sampled = self.ts
        old = sampled - 10
        with s.connect(None, True) as db:
            epoch = db.execute('SELECT host_epoch FROM nodes WHERE id=1').fetchone()[0]
            for target, ident in (('p/old-name', self.instance['uuid'].upper()), ('p/gone', str(uuid4()))):
                db.execute('INSERT INTO samples(ts,node,target,metrics,host_epoch) VALUES(?,?,?,?,?)',
                           (old, 1, target, json.dumps({'uuid': ident}), epoch))
                db.execute('INSERT INTO events(node,target,ended,uuid,host_epoch) VALUES(?,?,?,?,?)',
                           (1, target, old, ident, epoch))
                db.execute('INSERT INTO history_rollups VALUES(1,?,?,?,?,300,?)',
                           (epoch, target, old-60, old, json.dumps({'uuid': ident, 'count': 2, 'stats': {}})))
            # A valid complete list only justifies deleting data before its sample time.
            db.execute("INSERT INTO samples(ts,node,target,metrics,host_epoch) "
                       "VALUES(?,1,'p/newer-than-inventory','{}',?)", (sampled, epoch))
        self.ts += 5
        preview = self.cleanup_preview(mode='orphans')
        self.assertEqual(preview['skipped'], [])
        self.assertEqual(preview['counts'], {'samples': 1, 'history_rollups': 1, 'events': 1, 'reports': 0})
        self.assertEqual(self.cleanup_confirm(self.cleanup_payload(preview))['deleted'], preview['counts'])
        with s.connect(None) as db:
            self.assertEqual([r[0] for r in db.execute("SELECT target FROM samples WHERE target<>'p/ct' ORDER BY ts")],
                             ['p/old-name', 'p/newer-than-inventory'])
            self.assertEqual([r[0] for r in db.execute('SELECT target FROM events')], ['p/old-name'])
            self.assertEqual([r[0] for r in db.execute('SELECT target FROM history_rollups')], ['p/old-name'])

    def test_data_cleanup_orphans_only_delete_current_host_epoch_after_rebind(self):
        self.seed_control()
        instance = dict(self.instance, name='retired', disk=100, disk_total=100)
        target = 'p/retired'
        self.report(instance, inventory_complete=True)
        with s.connect(None, True) as db:
            previous_epoch = db.execute('SELECT host_epoch FROM nodes WHERE id=1').fetchone()[0]
            self.assertIsNotNone(previous_epoch)
            db.execute('INSERT INTO reports(ts,node,target,host_epoch) VALUES(?,1,?,?)',
                       (self.ts, target, previous_epoch))
            # Legacy rows predate epoch stamping even though their node and target are known.
            db.execute("INSERT INTO samples(ts,node,target,metrics) VALUES(?,1,?,'{}')", (self.ts, target))
            db.execute('INSERT INTO events(node,target,ended) VALUES(1,?,?)', (target, self.ts))
            db.execute('INSERT INTO reports(ts,node,target) VALUES(?,1,?)', (self.ts, target))
            self.ts += 1
            replacement = s.enroll(db, s.rebind(db, {'id': 1, 'confirm': 'node'}))

        self.ts += 1
        self.report(instance, token=replacement, inventory_complete=True)
        with s.connect(None, True) as db:
            current_epoch = db.execute('SELECT host_epoch FROM nodes WHERE id=1').fetchone()[0]
            self.assertIsNotNone(current_epoch)
            self.assertNotEqual(current_epoch, previous_epoch)
            db.execute('INSERT INTO reports(ts,node,target,host_epoch) VALUES(?,1,?,?)',
                       (self.ts, target, current_epoch))

        # The first empty report closes the current incident. The next puts its
        # end time strictly before the complete inventory's exclusive cutoff.
        self.report(token=replacement, inventory_complete=True)
        self.report(token=replacement, inventory_complete=True)
        preview = self.cleanup_preview(mode='orphans')
        self.assertEqual(preview['skipped'], [])
        self.assertEqual(preview['counts'], {'samples': 1, 'history_rollups': 0, 'events': 1, 'reports': 1})
        self.assertEqual(self.cleanup_confirm(self.cleanup_payload(preview))['deleted'], preview['counts'])
        with s.connect(None) as db:
            for table in ('samples', 'events', 'reports'):
                with self.subTest(table=table):
                    self.assertCountEqual([r[0] for r in db.execute(
                        f'SELECT host_epoch FROM {table} WHERE node=1 AND target=?', (target,))],
                        [previous_epoch, None])

    def test_data_retention_legacy_policy_cutoff_and_rebind(self):
        self.seed_control()
        override = {'raw_hours': 48, 'trend_days': 14, 'event_days': 45}
        before = self.ts - 36 * 3600
        with s.connect(None, True) as db:
            policy = data_retention.configure(db, {'action': 'node', 'node': 1,
                                                  'confirm': data_retention.CONFIRM, **override})
            self.assertEqual(policy['global']['cleanup_minute'], -1)
            self.assertEqual(policy['nodes'], [{'node': 1, **override, 'cleanup_minute': -1}])
            for node in (1, 2, 999):
                db.execute("INSERT INTO samples(ts,node,target,metrics) VALUES(?,?,'p/archive','{}')", (before, node))
            for ts in (self.ts - 48 * 3600 - 1, self.ts - 48 * 3600):
                db.execute("INSERT INTO samples(ts,node,target,metrics) VALUES(?,1,'p/boundary','{}')", (ts,))
            self.assertEqual(db.execute("SELECT count(*) FROM samples WHERE target='p/archive'").fetchone()[0], 3)
        self.maintain()
        with s.connect(None, True) as db:
            self.assertEqual([r[0] for r in db.execute("SELECT node FROM samples WHERE target='p/archive'")], [1])
            self.assertEqual([r[0] for r in db.execute("SELECT ts FROM samples WHERE target='p/boundary'")],
                             [self.ts - 48 * 3600])
            replacement = s.enroll(db, s.rebind(db, {'id': 1, 'confirm': 'node'}))
            self.assertEqual(data_retention.listing(db, {})['nodes'], policy['nodes'])
        self.report(token=replacement)
        with s.connect(None, True) as db:
            s.update_node(db, {'id': 1, 'confirm': 'node'})
            self.assertEqual(data_retention.listing(db, {})['nodes'], [])

    def test_data_retention_daily_utc_independent_scope_and_legacy_update(self):
        day = self.ts // 86400
        midnight = day * 86400
        self.ts = midnight + 3599
        self.seed_control()
        global_policy = dict(action='global', confirm=data_retention.CONFIRM, raw_hours=24, trend_days=14,
                             event_days=30, logs_days=90, operations_days=90)
        node_policy = dict(action='node', node=1, confirm=data_retention.CONFIRM,
                           raw_hours=48, trend_days=14, event_days=45)
        with s.connect(None, True) as db:
            data_retention.configure(db, global_policy | {'cleanup_minute': 60})
            data_retention.configure(db, node_policy | {'cleanup_minute': 120})
            data_retention.configure(db, global_policy)
            policy = data_retention.configure(db, node_policy)
            self.assertEqual(policy['global']['cleanup_minute'], 60)
            self.assertEqual(policy['nodes'][0]['cleanup_minute'], 120)
        old = midnight - 3 * 86400

        def seed_archive():
            with s.connect(None, True) as db:
                for node in (1, 2):
                    db.execute("INSERT INTO samples(ts,node,target,metrics) VALUES(?,?,'p/archive','{}')", (old, node))

        def assert_state(nodes, runs):
            with s.connect(None) as db:
                self.assertEqual([r[0] for r in db.execute(
                    "SELECT node FROM samples WHERE target='p/archive' ORDER BY node")], nodes)
                self.assertEqual([(r[0], r[1]) for r in db.execute(
                    'SELECT scope_node,utc_day FROM data_retention_runs ORDER BY scope_node')], runs)

        seed_archive()
        self.maintain()
        assert_state([1, 2], [])
        self.ts = midnight + 3600
        self.maintain()
        assert_state([1], [(0, day)])
        self.ts = midnight + 7200
        self.maintain()
        assert_state([], [(0, day), (1, day)])
        seed_archive()
        self.ts += 30
        self.maintain()
        assert_state([1, 2], [(0, day), (1, day)])
        self.ts += 86400
        self.maintain()
        assert_state([], [(0, day + 1), (1, day + 1)])

    def test_data_retention_upgrades_pre_schedule_policy(self):
        self.seed_control()
        with s.connect(None, True) as db:
            db.execute('ALTER TABLE node_retention DROP COLUMN cleanup_minute')
            db.execute('DROP TABLE data_retention_runs')
            db.execute('INSERT INTO node_retention(node,raw_hours,trend_days,event_days) VALUES(1,48,14,45)')
        s.init(None)
        with s.connect(None) as db:
            policy = data_retention.listing(db, {})
            self.assertEqual(policy['global']['cleanup_minute'], -1)
            self.assertEqual(policy['nodes'], [dict(node=1, raw_hours=48, trend_days=14, event_days=45,
                                                    cleanup_minute=-1)])
            self.assertEqual(db.execute('SELECT count(*) FROM data_retention_runs').fetchone()[0], 0)

    def test_concurrent_duplicate_report_and_complete_hourly_rollup(self):
        self.seed_control()
        task = self.enqueue()
        self.ts += 1
        sampled = self.ts
        row = dict(self.instance, tcp=4, rx_bytes=10, tx_bytes=20)
        barrier = Barrier(2)

        def worker():
            barrier.wait(timeout=10)
            return self.report(row, sampled=sampled)

        with ThreadPoolExecutor(max_workers=2) as pool:
            results = list(pool.map(lambda _: worker(), range(2)))
        self.assertEqual(sum(r.get('command', {}).get('id') == task['id'] for r in results), 1)
        self.assertIn({'interval': 15}, results)
        self.ts += 1
        self.assertEqual(self.report(dict(row, tcp=999), sampled=sampled), {'interval': 15})
        self.assertEqual(self.report(dict(row, tcp=999), sampled=self.ts+600), {'interval': 15})
        self.ack(task['id'], ok=False)
        self.report(dict(row, rx_bytes=100, tx_bytes=None),
                    dict(row, name='other', uuid=str(uuid4()), rx_bytes=None, tx_bytes=200),
                    dict(row, name='stopped', uuid=str(uuid4()), status='Stopped', tcp=999))
        with s.connect(None) as db:
            rollup = db.execute('SELECT peak,rx,tx FROM hourly').fetchone()
            self.assertEqual((rollup['peak'], rollup['rx'], rollup['tx']), (8, 10, 20))
            self.assertEqual(db.execute('SELECT count(*) FROM samples').fetchone()[0], 4)

    def test_abuse_policy_and_snapshot_ack(self):
        self.seed_control()
        row = dict(self.instance, auto_ban_capable=True, tcp=801)
        p = abuse.default_policy() | {'enabled': True}
        for k,r in p['rules'].items(): r['enabled'] = (k == 'tcp')
        p['rules']['tcp']['observations'] = 1
        with s.connect(None,True) as db:
            abuse.configure(db,dict(id=1,policy=p,confirm='node'))
        self.ts += 15
        self.assertNotIn('command',self.report(row))
        self.ts += 60
        self.assertNotIn('command',self.report(row))  # Two old-style hits, but a missed heartbeat.
        request = dict(id=1, target=control.target_of(row), uuid=row['uuid'])
        with s.connect(None) as db:
            diagnostic = abuse.coverage_diagnostics(db, request)
            self.assertEqual(diagnostic['status'], 'available')
            self.assertEqual(diagnostic['rules']['tcp'], dict(window_minutes=30, required=2,
                                                             samples=1, first=self.ts, last=self.ts,
                                                             limited=False, interruption='gap_too_long'))
        self.ts += 15
        task = self.report(row)['command']
        self.assertEqual(task['action'],'auto_ban')
        self.ack(task['id'],snapshot=abuse.expected_snapshot(task['id']))
        with s.connect(None) as db:
            case = db.execute('SELECT * FROM abuse_cases WHERE id=?',(task['id'],)).fetchone()
            self.assertEqual(case['status'],'succeeded')
            self.assertEqual(case['snapshot'],abuse.expected_snapshot(task['id']))
            coverage = json.loads(case['context'])['reasons'][0]['coverage']
            self.assertEqual((coverage['samples'], coverage['max_gap_seconds']), (2, 20))
            node = next(n for n in s.dashboard(db)['nodes'] if n['id'] == 1)
            self.assertEqual(node['abuse_policy'], p)
            capacity = node['abuse_policy_capacity']
            self.assertEqual(capacity['interval_seconds'], 15)
            self.assertEqual(capacity['rules']['tcp'], dict(required=2, nominal_max=120, status='room'))
            self.assertEqual(db.execute('SELECT count(*) FROM abuse_observations').fetchone()[0],0)

    def test_concurrent_enqueue_and_partial_unique_indexes(self):
        self.seed_control()
        barrier = Barrier(2)

        def worker():
            barrier.wait(timeout=10)  # before acquiring the advisory write lock
            try:
                return self.enqueue()
            except ValueError as exc:
                self.assertIn('实例已有待执行操作', str(exc))
                return None

        with ThreadPoolExecutor(max_workers=2) as pool:
            futures = [pool.submit(worker) for _ in range(2)]
            results = [f.result(timeout=20) for f in futures]
        tasks = self.tasks()
        self.assertEqual(len(tasks), 1)
        self.assertEqual([r['id'] for r in results if r], [tasks[0]['id']])
        # The database constraints must also reject bypasses of the API check,
        # independently for node/target and node/UUID, rolling back on conflict.
        for target, uuid, index in (
            ('p/ct', str(uuid4()), 'commands_pending_target'),
            ('p/renamed', self.instance['uuid'], 'commands_pending_uuid'),
        ):
            with self.subTest(index=index):
                with self.assertRaises(self.psycopg.errors.UniqueViolation) as caught:
                    with s.connect(None, True) as db:
                        db.execute('''INSERT INTO commands(id,node,target,uuid,action,status,created,expires)
                                      VALUES(?,?,?,?,?,?,?,?)''',
                                   (str(uuid4()), 1, target, uuid, 'ban', 'pending', self.ts, self.ts + control.TTL))
                self.assertEqual(caught.exception.diag.constraint_name, index)
        self.assertEqual(self.tasks(), tasks)
        self.report(self.instance)
        self.ack(tasks[0]['id'])
        newer = self.enqueue()  # terminal rows no longer block either partial index
        self.assertEqual(self.current()['control'], newer)  # same-second ordering uses BIGSERIAL seq
        self.assertGreater(self.tasks()[1]['seq'], tasks[0]['seq'])

    def test_command_delivery_ack_and_cancellation(self):
        self.seed_control()
        task = self.enqueue()
        self.assertEqual(self.current()['control'], task)
        self.assertEqual(self.report(self.instance, response=False), 15)
        self.assertIsNone(self.tasks()[0]['delivered'])
        with self.assertRaises(ValueError):
            self.ack(task['id'])
        self.assertEqual(self.report(self.instance, token=self.other), {'interval': 15})
        command = dict(id=task['id'], project='p', name='ct', uuid=self.instance['uuid'],
                       action='ban', expires=task['expires'])
        self.assertEqual(self.report(self.instance), {'interval': 15, 'command': command})
        delivered = self.ts
        self.ts += 1
        banned = dict(self.instance, status='Stopped', ban=True)
        # Restart is not restore: a sent command retries with the original ID.
        s.init(None)
        self.assertEqual(self.report(banned), {'interval': 15, 'command': command})
        self.assertEqual(self.tasks()[0]['delivered'], delivered)
        self.assertEqual(self.current()['control']['status'], 'sent')
        with self.assertRaises(s.Denied):
            self.ack(task['id'], token=self.other)
        self.assertEqual(self.ack(task['id']), {'ok': True})
        self.ts += 1
        self.assertEqual(self.ack(task['id']), {'ok': True})
        self.assertEqual(self.tasks()[0]['finished'], self.ts - 1)
        with self.assertRaises(ValueError):
            self.ack(task['id'], ok=False)
        self.assertEqual(self.current()['control']['status'], 'succeeded')
        self.assertEqual(self.report(banned), {'interval': 15})
        unban = self.enqueue(action='unban')
        self.assertEqual(self.report(banned)['command']['id'], unban['id'])
        self.assertEqual(self.report(dict(banned, uuid=str(uuid4()))), {'interval': 15})
        self.assertNotIn('control', self.current())
        cancelled = self.tasks()[-1]
        self.assertEqual((cancelled['status'], cancelled['error']), ('cancelled', 'identity_changed'))
        self.assertEqual(self.report(banned), {'interval': 15})
        with self.assertRaises(ValueError):
            self.ack(unban['id'])
        self.assertEqual(self.current()['control']['status'], 'failed')
        retry = self.enqueue(action='unban')
        self.report(banned)
        self.ack(retry['id'], ok=False, error='private diagnostic ' + self.token)
        self.assertEqual(self.tasks()[-1]['error'], 'agent_error')
        self.assertEqual(self.current()['control']['error'], 'agent_error')

    def test_command_expiry_and_retention(self):
        self.seed_control()
        unsent = self.enqueue()
        self.ts = unsent['expires']
        self.assertEqual(self.current()['control']['status'], 'expired')
        self.assertEqual(self.report(self.instance), {'interval': 15})
        self.assertEqual(self.tasks()[0]['finished'], self.ts)
        with self.assertRaises(ValueError):
            self.ack(unsent['id'])
        sent = self.enqueue()
        self.assertEqual(self.report(self.instance)['command']['id'], sent['id'])
        self.ts = sent['expires']
        self.maintain()
        self.assertEqual(self.tasks()[-1]['status'], 'expired')
        self.assertEqual(self.report(self.instance), {'interval': 15})
        newer = self.enqueue()
        self.ts += control.ACK_GRACE - 1
        self.assertEqual(self.ack(sent['id']), {'ok': True})
        self.assertEqual(self.tasks()[-2]['status'], 'succeeded')
        self.assertEqual(self.current()['control'], newer)
        self.assertEqual(self.report(self.instance)['command']['id'], newer['id'])
        self.ts = newer['expires'] + control.ACK_GRACE
        with self.assertRaises(ValueError):
            self.ack(newer['id'])
        self.assertEqual(self.report(self.instance), {'interval': 15})
        self.assertEqual(self.tasks()[-1]['status'], 'expired')
        # Retention is based on finished, with a strict less-than cutoff.
        self.ts = unsent['expires'] + control.RETENTION
        self.maintain()
        self.assertEqual(self.tasks()[0]['id'], unsent['id'])
        self.ts += 1
        self.maintain()
        self.assertNotIn(unsent['id'], [r['id'] for r in self.tasks()])
        self.assertIn(sent['id'], [r['id'] for r in self.tasks()])
        self.ts = max(r['finished'] for r in self.tasks()) + control.RETENTION + 1
        self.maintain()
        self.assertEqual(self.tasks(), [])

    def test_command_rebind_and_revoke(self):
        self.seed_control()
        task = self.enqueue()
        self.report(self.instance)
        with s.connect(None, True) as db:
            code = s.rebind(db, dict(id=1, confirm='node'))
        self.assertEqual(self.tasks(), [])
        with self.assertRaises(s.Denied):
            self.ack(task['id'])
        between = self.enqueue()
        with s.connect(None, True) as db:
            new_token = s.enroll(db, code)
        self.assertEqual(self.tasks(), [])
        with self.assertRaises(s.Denied):
            self.ack(between['id'], token=new_token)
        with self.assertRaises(s.Denied):
            self.report(self.instance)
        self.token = new_token
        self.assertEqual(self.report(self.instance), {'interval': 15})
        task = self.enqueue()
        self.report(self.instance)
        with s.connect(None, True) as db:
            s.update_node(db, dict(id=1, confirm='node'))
        self.assertEqual(self.tasks(), [])
        with self.assertRaises(s.Denied):
            self.ack(task['id'])

    def test_remote_backup_claim_is_atomic(self):
        self.seed_control()
        instance = self.instance | {'ban_capable': False, 'status': 'Stopped'}
        self.report(instance)
        with s.connect(None, True) as db:
            self.assertIsNone(remote_backup.claim(db,self.token,{'ready':True})['job'])
            queued = remote_backup.enqueue(db,dict(id=1,target='p/ct',uuid=instance['uuid'],confirm='p/ct',allow_stop=False))
        threads = Barrier(2)

        def claim(_):
            threads.wait(timeout=5)
            with s.connect(None, True) as db:
                return remote_backup.claim(db,self.token,{'ready':True})['job']

        with ThreadPoolExecutor(max_workers=2) as pool:
            job, = filter(None, pool.map(claim, range(2)))
        self.assertEqual(job['id'],queued['id'])
        with s.connect(None, True) as db:
            remote_backup.result(db,self.token,dict(id=job['id'],status='failed',error='preflight'))
        with s.connect(None) as db:
            self.assertEqual(db.execute('SELECT status FROM remote_backup_jobs WHERE id=?',(job['id'],)).fetchone()[0], 'failed')

    def test_archive_claim_and_delivery_are_scoped_atomic_and_not_replayed(self):
        from audit import remote_archive as archive, archive_retention
        self.seed_control()
        grant = dict(ready=True, scope='d' * 64)
        with s.connect(None, True) as db:
            administrators._insert(db, 'auditor', administrators.DUMMY_HASH, False, ['backup'])
            self.assertIsNone(archive.claim(db, self.token, grant)['job'])
            task = archive.enqueue(db, dict(node=1, action='list', confirm='读取归档目录'), actor='auditor')
            operations.record(db, self.ts, 'auditor', 'backup/archive/request', node=1, job=task['id'], outcome='queued')
            self.assertTrue(remote_backup.busy(db, 1, self.ts))
            self.assertTrue(remote_restore.options(db, {'id': 1})['busy'])
            self.assertFalse(remote_backup.instance_busy(db, 1, self.ts))
        gate = Barrier(2)

        def claim(_):
            gate.wait(timeout=5)
            with s.connect(None, True) as db:
                return archive.claim(db, self.token, grant)['job']

        with ThreadPoolExecutor(max_workers=2) as pool:
            job, = filter(None, pool.map(claim, range(2)))
        self.assertEqual(job, {'id': task['id'], 'scope': grant['scope'], 'action': 'list'})
        # A transfer may be long or lose its receipt. Control still takes priority.
        command = self.enqueue()
        self.assertEqual(self.report(self.instance)['command']['id'], command['id'])
        self.ack(command['id'])
        answer = dict(id=job['id'], scope=job['scope'], result='listed',
                      catalog=dict(objects=[], quota_used=99, quota_available=1, truncated=False))
        with s.connect(None, True) as db:
            s.put(db, notify.BACKUP_ENABLED, 1)
            for _ in range(2):
                self.assertEqual(archive.result(db, self.token, answer), {'ok': True})
            self.assertEqual(db.execute('SELECT count(*) FROM outbox WHERE kind=?',
                (notify.BACKUP_RESULT + 'archive:capacity:critical',)).fetchone()[0], 1)
            self.assertFalse(remote_backup.busy(db, 1, self.ts))
            self.assertEqual(archive.listing(db, {'node': 1})['nodes'][0]['catalog'],
                             answer['catalog'] | {'observed': self.ts})
            self.assertEqual(len(archive.listing(db, {'node': None})['nodes']), 2)
            plan = archive_retention.from_controller(db, 1, 7, 2)
            self.assertIsNone(plan['catalog_issue'])
            self.assertEqual(plan['summary']['total'], dict(count=0, size_bytes=0))
            self.assertEqual(operations.listing(db, self.ts)['operations'][0]['status'], 'succeeded')
            s.maintain(db)
        with s.connect(None) as db:
            self.assertIsNone(db.execute("SELECT id FROM remote_archive_jobs WHERE status='pending'").fetchone())

    def test_batch_schedule_conflicting_writers_commit_exactly_once(self):
        from audit import backup_batch
        self.seed_control()
        self.instance.update(ban_capable=False, status='Stopped')
        other = self.instance | {'name': 'db', 'uuid': str(uuid4())}
        self.report(self.instance, other)
        with s.connect(None, True) as db:
            administrators._insert(db, 'planner', administrators.DUMMY_HASH, False, ['backup'])
            revision = db.execute('SELECT management_revision FROM nodes WHERE id=1').fetchone()[0]
        payload = dict(node=1, node_revision=revision, cadence='weekly', weekday=0, hour=2, minute=55,
                       spacing_minutes=10, window_minutes=10, enabled=True, confirm='创建 2 个计划',
                       targets=[dict(target='p/' + row['name'], uuid=row['uuid'], allow_stop=False)
                                for row in (self.instance, other)])
        threads = Barrier(2)

        def save(_):
            threads.wait(timeout=5)
            with s.connect(None, True) as db:
                try:
                    return backup_batch.configure(db, payload, actor='planner')['plans']
                except ValueError as exc:
                    self.assertIn('已有备份计划', str(exc))
                    return None

        with ThreadPoolExecutor(max_workers=2) as pool:
            saved, = filter(None, pool.map(save, range(2)))
        self.assertEqual([(r['hour'], r['minute']) for r in saved], [(2, 55), (3, 5)])
        with s.connect(None) as db:
            self.assertCountEqual(backup_schedules.listing(db, {})['rows'], saved)
            self.assertEqual(db.execute("SELECT COUNT(*) FROM operations WHERE action='backup/schedule'").fetchone()[0], 2)
            self.assertEqual(db.execute('SELECT COUNT(*) FROM remote_backup_jobs').fetchone()[0], 0)

    def test_scheduled_backup_and_restore_claims_are_atomic(self):
        self.seed_control()
        self.instance.update(ban_capable=False, status='Stopped')
        self.report(self.instance)
        with s.connect(None, True) as db:
            administrators.bootstrap(db, {'ADMIN_PASSWORD_HASH': administrators.password_hash('isolated-plan-test-password')}, '')
            plan = backup_schedules.configure(db, dict(action='create', node=1, target='p/ct',
                uuid=self.instance['uuid'], confirm='p/ct', enabled=True, cadence='daily', weekday=None,
                hour=1, minute=0, window_minutes=10, allow_stop=False), actor='incus')['plan']
        self.ts = plan['next_at']
        self.report(self.instance)
        with s.connect(None, True) as db:
            remote_backup.claim(db, self.token, {'ready': True})
        gate = Barrier(2)

        def tick(_):
            gate.wait(timeout=10)
            with s.connect(None, True) as db:
                return backup_schedules.tick(db, self.ts)['queued']

        with ThreadPoolExecutor(max_workers=2) as workers:
            self.assertCountEqual(workers.map(tick, range(2)), [0, 1])
        self.ts = plan['next_at'] + 599  # Manual requests would already have expired.
        self.report(self.instance)
        with s.connect(None, True) as db:
            job = remote_backup.claim(db, self.token, {'ready': True})['job']
            self.assertIsNotNone(job)
            remote_backup.result(db, self.token, dict(id=job['id'], status='succeeded', error=None,
                artifact=dict(object_name='ia-backup-' + 'a' * 64 + '.tar.gz', size_bytes=100, sha256='b' * 64)))
            remote_restore.claim(db, self.token, dict(ready=True, project='recovery', pool='pool'))
            restored = remote_restore.enqueue(db, dict(id=1, source_job=job['id'], new_name='copy', confirm='recovery/copy'))
        gate = Barrier(2)

        def claim(_):
            gate.wait(timeout=10)
            with s.connect(None, True) as db:
                return remote_restore.claim(db, self.token, dict(ready=True, project='recovery', pool='pool'))['job']

        with ThreadPoolExecutor(max_workers=2) as workers:
            claims = list(workers.map(claim, range(2)))
        claimed, = [row for row in claims if row]
        self.assertEqual(claimed['id'], restored['id'])
        with s.connect(None, True) as db:
            remote_restore.result(db, self.token, dict(id=restored['id'], status='succeeded', error=None, uuid=str(uuid4())))
        with s.connect(None) as db:
            db.execute('SET TRANSACTION READ ONLY')
            row, = remote_restore.listing(db, dict(node=1, before=None, limit=25))['rows']
            self.assertEqual(row['status'], 'succeeded')
            self.assertEqual(len(backup_schedules.listing(db, {})['rows']), 1)

    def test_removed_node_backup_plan_is_deletable_without_a_live_revision(self):
        self.seed_control()
        self.instance.update(ban_capable=False, status='Stopped')
        self.report(self.instance)
        with s.connect(None, True) as db:
            administrators._insert(db, 'owner', administrators.DUMMY_HASH, False, ['backup'])
            plan = backup_schedules.configure(db, dict(action='create', node=1, target='p/ct',
                uuid=self.instance['uuid'], confirm='p/ct', enabled=True, cadence='daily', weekday=None,
                hour=1, minute=0, window_minutes=10, allow_stop=False), actor='owner')['plan']
            self.assertNotIn('orphan_revision', plan)
            s.update_node(db, dict(id=1, confirm='node'))
        with s.connect(None) as db:
            row, = backup_schedules.listing(db, {})['rows']
            self.assertFalse(row['enabled'])
            request = dict(action='delete', node=1, id=plan['id'], confirm='p/ct',
                           orphan_revision=row['orphan_revision'])
        with s.connect(None, True) as db:
            self.assertTrue(backup_schedules.matches_orphan_delete(db, request))
            request.pop('orphan_revision')
            backup_schedules.configure(db, request, actor='owner')
            self.assertEqual(backup_schedules.listing(db, {})['rows'], [])
            self.assertEqual(db.execute('SELECT count(*) FROM remote_backup_jobs').fetchone()[0], 0)

    def test_read_only_backup_history_filters_and_pagination(self):
        self.seed_control()
        original_uuid = self.instance['uuid']
        replacement_uuid = str(uuid4())
        query = dict(node=1, target='p/ct', uuid=original_uuid, status='expired',
                     hours=24, before=None, limit=1)
        with s.connect(None, True) as db:
            for node, uuid, created, expires in (
                (1, original_uuid, self.ts, self.ts),
                (1, replacement_uuid, self.ts, self.ts),
                (2, original_uuid, self.ts, self.ts),
                (1, original_uuid, self.ts - 86401, self.ts),
                (1, original_uuid, self.ts, self.ts + 1),
                (1, original_uuid, self.ts + 1, self.ts),
                (1, original_uuid, self.ts, self.ts - 1),
            ):
                db.execute('INSERT INTO remote_backup_jobs(id,node,target,uuid,allow_stop,status,created,expires) '
                           "VALUES(?,?,?,?,?,'pending',?,?)",
                           (str(uuid4()), node, 'p/ct', uuid, 0, created, expires))
        with s.connect(None) as db:
            db.execute('SET TRANSACTION READ ONLY')
            first = remote_backup.listing(db, query)
            self.assertEqual(len(first['rows']), 1)
            self.assertEqual(first['rows'][0]['status'], 'expired')
            self.assertIsNotNone(first['next_before'])
            second = remote_backup.listing(db, query | {'before': first['next_before']})
            self.assertEqual(len(second['rows']), 1)
            self.assertLess(second['rows'][0]['seq'], first['rows'][0]['seq'])
            self.assertIsNone(second['next_before'])
            self.assertEqual(db.execute("SELECT count(*) FROM remote_backup_jobs WHERE status='pending'").fetchone()[0], 7)
            self.assertEqual(db.execute('SELECT count(*) FROM remote_backup_jobs WHERE finished IS NOT NULL').fetchone()[0], 0)

    def test_backup_progress_concurrent_sequences_and_terminal_isolation(self):
        self.seed_control()
        job = str(uuid4())
        with s.connect(None, True) as db:
            db.execute('INSERT INTO remote_backup_jobs('
                       'id,node,target,uuid,allow_stop,status,created,expires,claimed) '
                       "VALUES(?,?,?,?,?,'claimed',?,?,?)",
                       (job, 1, 'p/ct', self.instance['uuid'], 0, self.ts - 20,
                        self.ts + 300, self.ts - 10))
        gate = Barrier(4)

        def write(seq):
            gate.wait(timeout=8)
            value = dict(version=1, seq=seq, phase='export', status='running', elapsed_ms=seq)
            with s.connect(None, True) as db:
                return remote_backup.record_progress(db, self.token, dict(id=job, progress=value))

        with ThreadPoolExecutor(max_workers=4) as pool:
            self.assertEqual(list(pool.map(write, (2, 4, 1, 3))), [{'ok': True}] * 4)
        s.init(None)  # Nullable-column migrations remain idempotent with observations.
        query = dict(node=1, target='p/ct', uuid=self.instance['uuid'], status='', hours=24, before=None, limit=25)
        value = dict(version=1, seq=4, phase='export', status='running', elapsed_ms=4)
        with s.connect(None) as db:
            row, = remote_backup.listing(db, query)['rows']
            self.assertEqual(row['progress'], value)
            self.assertEqual(row['progress_at'], self.ts)
        with s.connect(None, True) as db:
            self.assertEqual(remote_backup.record_progress(db, self.token, dict(id=job, progress=value)), {'ok': True})
            with self.assertRaises(ValueError):
                remote_backup.record_progress(db, self.token, dict(id=job, progress=value | {'elapsed_ms': 5}))
            remote_backup.result(db, self.token, dict(id=job, status='failed', error='backup_failed'))
            with self.assertRaises(ValueError):
                remote_backup.record_progress(db, self.token, dict(id=job, progress=value))
        with s.connect(None) as db:
            row, = remote_backup.listing(db, query)['rows']
            self.assertEqual(row['status'], 'failed')
            self.assertNotIn('progress', row)
            self.assertNotIn('progress_at', row)

    def test_final_backup_timeline_concurrent_attachment_and_readonly_history(self):
        self.seed_control()
        job = str(uuid4())
        timeline = dict(version=1, duration_ms=14, stages=[dict(
            phase=phase, status='skipped' if phase in ('stop', 'recovery') else 'confirmed',
            started_ms=index * 2, finished_ms=index * 2 + 1)
            for index, phase in enumerate(TIMELINE_PHASES)])
        with s.connect(None, True) as db:
            db.execute('INSERT INTO remote_backup_jobs('
                       'id,node,target,uuid,allow_stop,status,created,expires,claimed,finished) '
                       "VALUES(?,?,?,?,?,'succeeded',?,?,?,?)",
                       (job, 1, 'p/ct', self.instance['uuid'], 0, self.ts - 20,
                        self.ts + 300, self.ts - 10, self.ts))
        gate = Barrier(2)

        def attach(_):
            gate.wait(timeout=5)
            with s.connect(None, True) as db:
                return remote_backup.record_timeline(db, self.token, dict(id=job, timeline=timeline))

        with ThreadPoolExecutor(max_workers=2) as pool:
            self.assertEqual(list(pool.map(attach, range(2))), [{'ok': True}, {'ok': True}])
        s.init(None)  # Idempotent upgrades preserve immutable retained observations.
        query = dict(node=1, target='p/ct', uuid=self.instance['uuid'], status='', hours=24, before=None, limit=25)
        with s.connect(None) as db:
            db.execute('SET TRANSACTION READ ONLY')
            rows = remote_backup.listing(db, query)['rows']
            self.assertEqual(len(rows), 1)
            self.assertEqual(rows[0]['timeline'], timeline)
            self.assertEqual(rows[0]['status'], 'succeeded')
            before = db.execute('SELECT timeline FROM remote_backup_jobs WHERE id=?', (job,)).fetchone()[0]
        with s.connect(None, True) as db:
            with self.assertRaises(ValueError):
                remote_backup.record_timeline(db, self.token, dict(id=job, timeline=timeline | {'duration_ms': 15}))
            self.assertEqual(db.execute('SELECT timeline FROM remote_backup_jobs WHERE id=?', (job,)).fetchone()[0], before)

    def test_read_only_system_health_postgres_capacity(self):
        self.seed_control()
        services = SimpleNamespace(enabled={'tg': False, 'ai': False, 'dav': False})
        geo = SimpleNamespace(lookup=lambda ips: {'databases': {}})
        with s.connect(None) as db:
            db.execute('SET TRANSACTION READ ONLY')
            before = db.execute('SELECT count(*) FROM logs').fetchone()[0]
            result = health.snapshot(db, services=services, geo=geo, uptime_seconds=60)
            checks = {item['id']: item for item in result['checks']}
            self.assertEqual(set(checks), {'controller', 'database', 'notifications', 'geodb', 'integrations', 'backup'})
            self.assertEqual(checks['database']['status'], 'ok')
            self.assertTrue(any('数据库容量：' in line for line in checks['database']['details']))
            self.assertEqual(result['nodes_total'], 2)
            self.assertFalse(result['nodes_truncated'])
            self.assertEqual(db.execute('SELECT count(*) FROM logs').fetchone()[0], before)

    def test_operations_preserve_terminal_result_across_rebind(self):
        self.seed_control()
        task = self.enqueue()
        self.report(self.instance)
        self.ack(task['id'])
        def revision(db, node_id):
            return next(n['revision'] for n in s.dashboard(db)['nodes'] if n['id'] == node_id)

        with s.connect(None, True) as db:
            before, other_before = revision(db, 1), revision(db, 2)
            operations.record(db, self.ts, 'incus', 'control/ban', node=1, target='p/ct',
                              job=task['id'], outcome='queued')
            code = s.rebind(db, dict(id=1, confirm='node'))
            self.assertNotEqual(revision(db, 1), before)
            post_issue = revision(db, 1)
            s.enroll(db, code)
            self.assertNotEqual(revision(db, 1), post_issue)
            self.assertEqual(revision(db, 2), other_before)
            self.assertEqual(db.execute('SELECT count(*) FROM commands').fetchone()[0], 0)
        with s.connect(None) as db:
            row = operations.listing(db, self.ts)['operations'][0]
            self.assertEqual((row['outcome'], row['status']), ('queued', 'succeeded'))
            self.assertIsNotNone(row['finished'])

    def test_admin_writes_and_restore_preserve_local_accounts(self):
        encoded = administrators.password_hash('postgres-qa-password')
        with s.connect(None, True) as db:
            administrators.bootstrap(db, {'ADMIN_PASSWORD_HASH': encoded}, '')
            administrators.change(db, ('create', 'secondary', True, [], encoded))
        concurrent = Barrier(2)

        def remove(name):
            concurrent.wait(timeout=10)
            try:
                with s.connect(None, True) as db:
                    administrators.change(db, ('delete', name, None, None, None))
            except ValueError:
                return False
            return True

        with ThreadPoolExecutor(max_workers=2) as workers:
            self.assertCountEqual(workers.map(remove, ('incus', 'secondary')), [True, False])
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / 'audit.dump'
            dump_postgres(path)
            listing = subprocess.check_output(['pg_restore', '--list', str(path)], text=True)
            self.assertNotIn('administrators', listing)
            # The target controller has its own credentials. A clean data restore
            # must neither replace their hash/revision, nor import source accounts.
            with patch.dict(os.environ, {'PGDATABASE': 'ia_restore'}):
                s.init(None)
                with s.connect(None, True) as db:
                    administrators.bootstrap(db, {'ADMIN_USERNAME': 'recovery', 'ADMIN_PASSWORD_HASH': encoded}, '')
                    before = dict(administrators.account(db, 'recovery'))
            args = disposable_db_args(deploy_args('pg_restore', '--clean'), 'ia_restore')
            subprocess.run(['pg_restore', *args, str(path)], check=True, timeout=45)
            with patch.dict(os.environ, {'PGDATABASE': 'ia_restore'}), s.connect(None) as db:
                self.assertEqual(dict(administrators.account(db, 'recovery')), before)
                self.assertEqual(len(administrators.listing(db)['administrators']), 1)

    @unittest.skipUnless(shutil.which('bash'), 'requires Bash to expand the actual restore policy')
    def test_backup_and_restore_never_replay_commands(self):
        self.seed_control()
        self.instance['inspect_capable'] = True
        other = dict(self.instance, name='ct2', uuid=str(uuid4()))
        self.report(self.instance, other)
        inspection_request = dict(id=1, target='p/ct', uuid=self.instance['uuid'])
        capture = dict(version=1,sampled=self.ts,duration_ms=20,process_count=1,scanned=1,truncated=False,
                       limitations=[],unattributed=0,network_coverage='complete',processes=[dict(
                           pid=1,ppid=0,comm='init',exe='init',flags=[],tcp_in=0,tcp_out=0,tcp_syn=0,udp=0,
                           peers=0,public_peers=0,remote_ports=0,remote_ports_sample=[],listen=[])])
        with s.connect(None, True) as db:
            inspected = inspection.enqueue(db, inspection_request)
        self.assertEqual(self.report(self.instance, other)['inspection']['id'], inspected['id'])
        with s.connect(None, True) as db:
            inspection.result(db,self.token,dict(id=inspected['id'],ok=True,evidence=capture))
            self.assertEqual(inspection.for_analysis(db,1,'p/ct',inspected['id']),capture)
            db.execute('INSERT INTO reports(ts,host,target,level,body,node,evidence) VALUES(?,?,?,?,?,?,?)',
                       (self.ts,'node','p/ct','process','ok',1,json.dumps(capture)))
        done = self.enqueue()
        self.report(self.instance, other)
        self.ack(done['id'])
        sent = self.enqueue()
        self.report(self.instance, other)
        queued = self.enqueue(target='p/ct2', confirm='p/ct2', uuid=other['uuid'])
        with s.connect(None, True) as db:
            s.issue(db, 'pending')
            db.execute('INSERT INTO outbox(ts,body,kind) VALUES(?,?,?)', (self.ts, 'pending alert', 'disk'))
            pending_inspection = inspection.enqueue(db, inspection_request)
            policy = abuse.default_policy() | {'enabled': True}
            abuse.configure(db,dict(id=1,policy=policy,confirm='node'))
            scope = dict(node=1,target=None,uuid=None,reason='temporary')
            maintenance.configure(db, dict(scope, minutes=10))
            maintenance.configure(db, dict(scope, minutes=0))
            self.assertEqual(maintenance.observation_boundaries(db, 1, self.ts), {maintenance.NODE_SCOPE: self.ts})
            maintenance.configure(db, dict(scope, minutes=10))
            # Seed legacy/inconsistent rows after the hold purges matching evidence.
            db.execute('INSERT INTO abuse_observations(node,uuid,target,sampled,tcp) VALUES(?,?,?,?,?)',
                       (1,self.instance['uuid'],'p/ct',self.ts,900))
            db.execute('INSERT INTO backup_latest VALUES(?,?,?)', (1,self.ts,json.dumps(public_receipt(self.ts))))
            # A live claim must neither reappear from an old dump nor survive
            # restore as a destination-only table. Use the second enrolled node.
            backup_id = str(uuid4())
            db.execute('INSERT INTO remote_backup_workers VALUES(?,?)', (2,self.ts))
            db.execute('INSERT INTO remote_backup_jobs(id,node,target,uuid,allow_stop,status,created,expires,claimed) '
                       'VALUES(?,?,?,?,?,?,?,?,?)',
                       (backup_id,2,'p/ct',self.instance['uuid'],0,'claimed',self.ts,self.ts+300,self.ts))
            seed_new_runtime(db, self.ts)
            data_retention.configure(db, dict(action='node', node=1, confirm=data_retention.CONFIRM,
                                              raw_hours=48, trend_days=14, event_days=45, cleanup_minute=60))
            saved_retention = data_retention.listing(db, {})
            db.execute('INSERT INTO downsample_policy VALUES(0,6,15)')
            db.execute("INSERT INTO downsample_runs(node,updated,status) VALUES(1,?,'running')", (self.ts,))
            db.execute("INSERT INTO history_rollups VALUES(1,'archived','',?,?,900,?)",
                       (self.ts-3600, self.ts-3500, json.dumps({'count': 7, 'stats': {}})))
            # Ledger-only reservations cannot be recovered by replaying case history.
            archived_id = str(uuid4())
            db.execute('INSERT INTO abuse_admissions VALUES(?,?)', (archived_id, self.ts))
            for table in EPHEMERAL:
                self.assertGreater(db.execute('SELECT count(*) FROM ' + table).fetchone()[0], 0)
        source = self.tasks()
        self.assertEqual([r['status'] for r in source], ['succeeded', 'pending', 'pending'])
        self.assertIsNotNone(source[1]['delivered'])
        self.assertIsNone(source[2]['delivered'])
        old_ids = {done['id'], sent['id'], queued['id']}
        old_inspections = {inspected['id'],pending_inspection['id']}

        with tempfile.TemporaryDirectory() as folder:
            archives = {kind: Path(folder) / (kind + '.dump') for kind in ('api', 'cli', 'full', 'pre_budget', 'legacy')}
            dump_postgres(archives['api'])
            # Exercise the actual iaudit backup arguments, substituting only the test DB/user.
            with archives['cli'].open('wb') as stream:
                subprocess.run(['pg_dump', *disposable_db_args(deploy_args('pg_dump', '-Fc'), 'ia_test')],
                               stdout=stream, check=True, timeout=60)
            self.assertEqual(self.tasks(), source)  # dumping must not consume the live queue
            with s.connect(None) as db:
                for table in ('pairing', 'outbox', 'data_inventory_state', 'data_retention_runs'):
                    self.assertEqual(db.execute('SELECT count(*) FROM ' + table).fetchone()[0], 1)
            raw_dump = ['pg_dump', '--no-password', '--dbname=ia_test', '-Fc', '--no-owner', '--no-acl']
            # Historical/incorrect backup with command data, and genuine pre-control schema.
            subprocess.run([*raw_dump, '-f', str(archives['full'])], check=True, timeout=60)
            with s.connect(None, True) as db:
                db.execute('DROP TABLE abuse_admissions')
                db.execute("DELETE FROM kv WHERE key='abuse_fleet_budget_migrated'")
                case_id = seed_budget_case(db, self.ts)
            subprocess.run([*raw_dump, '-f', str(archives['pre_budget'])], check=True, timeout=60)
            with s.connect(None, True) as db:
                db.execute('DROP TABLE audit_receipts')
                db.execute('DROP TABLE commands')
                db.execute('DROP TABLE inspection_jobs')
                db.execute('DROP TABLE abuse_observations')
                db.execute('DROP TABLE abuse_policies')
                db.execute('DROP TABLE abuse_cases')
                db.execute('DROP TABLE maintenance_holds,maintenance_boundaries')
                db.execute('DROP TABLE backup_latest')
                db.execute('DROP TABLE remote_backup_jobs,remote_backup_workers')
                db.execute('DROP TABLE remote_restore_jobs,remote_restore_workers,backup_schedule_slots,backup_schedules')
                db.execute('DROP TABLE data_inventory_state,data_retention_runs,node_retention')
                db.execute('DROP TABLE downsample_policy,downsample_runs,history_rollups')
            subprocess.run([*raw_dump, '-f', str(archives['legacy'])], check=True, timeout=60)

            restore_args = disposable_db_args(deploy_args('pg_restore', '--clean'), 'ia_restore')
            previous = previous_inspection = None
            for kind, archive in archives.items():
                with self.subTest(archive=kind):
                    cleanup_sql = deploy_cleanup_sql(archive)
                    for table in ('node_retention', 'downsample_policy', 'history_rollups'):
                        self.assertEqual(f'DROP TABLE IF EXISTS public.{table};' in cleanup_sql, kind == 'legacy')
                    self.assertEqual('DROP TABLE IF EXISTS public.abuse_admissions;' in cleanup_sql,
                                     kind in ('pre_budget', 'legacy'))
                    self.assertEqual('DROP TABLE IF EXISTS public.abuse_cases;' in cleanup_sql, kind == 'legacy')
                    # The current role owns both disposable databases. This reproduces
                    # pg_restore options and the actual cleanup SQL, not Docker/auth setup.
                    subprocess.run(['pg_restore', *restore_args, str(archive)], check=True, timeout=60)
                    with patch.dict(os.environ, {'PGDATABASE': 'ia_restore'}):
                        with s.connect(None) as db:
                            self.assertEqual(db.execute('SELECT count(*) FROM nodes').fetchone()[0], 2)
                            self.assertGreater(db.execute('SELECT count(*) FROM samples').fetchone()[0], 0)
                            self.assertGreater(db.execute('SELECT count(*) FROM logs').fetchone()[0], 0)
                            self.assertEqual(data_retention.listing(db, {}), saved_retention)
                            restored_ids = {r['id'] for r in db.execute('SELECT id FROM commands')}
                            restored_inspections = {r['id'] for r in db.execute('SELECT id FROM inspection_jobs')}
                            self.assertEqual(json.loads(db.execute('SELECT evidence FROM reports').fetchone()[0]),capture)
                            if kind in ('api', 'cli'):
                                for table in EPHEMERAL:
                                    self.assertEqual(db.execute('SELECT count(*) FROM ' + table).fetchone()[0], 0)
                            elif kind in ('full', 'pre_budget'):
                                self.assertEqual(restored_ids, old_ids)
                                self.assertEqual(restored_inspections,old_inspections)
                                self.assertEqual(db.execute('SELECT id FROM remote_backup_jobs').fetchone()[0], backup_id)
                            else:
                                # --clean only drops objects in the dump; a pre-control
                                # archive leaves destination-only commands intact.
                                self.assertEqual(restored_ids, {previous})
                                self.assertEqual(restored_inspections,{previous_inspection})
                            # Before cleanup, --clean has left the previous restore's
                            # unrelated ledger (and even its cases for pre-control dumps).
                            before = case_id if kind == 'legacy' else archived_id
                            self.assertEqual({r[0] for r in db.execute('SELECT id FROM abuse_admissions')}, {before})
                            if kind == 'legacy':
                                self.assertEqual({r[0] for r in db.execute('SELECT id FROM abuse_cases')}, {case_id})
                            if kind in ('full', 'pre_budget', 'legacy'):
                                self.assertEqual(db.execute('SELECT count(*) FROM audit_receipts').fetchone()[0], 1)
                                self.assertEqual(db.execute('SELECT complete FROM data_inventory_state').fetchone()[0], 1)
                                self.assertGreater(db.execute('SELECT count(*) FROM data_retention_runs').fetchone()[0], 0)
                        with s.connect(None, True) as db:
                            db.execute(cleanup_sql)
                            self.assertIsNone(db.execute("SELECT to_regclass('public.audit_receipts')").fetchone()[0])
                        s.init(None)  # exactly what a restarted controller does
                        self.assertEqual(self.tasks(), [])
                        with s.connect(None) as db:
                            for table in ('downsample_policy', 'history_rollups'):
                                self.assertEqual(db.execute('SELECT count(*) FROM ' + table).fetchone()[0], int(kind != 'legacy'))
                            self.assertEqual(db.execute('SELECT count(*) FROM downsample_runs').fetchone()[0], 0)
                            expected_retention = saved_retention | {'nodes': []} if kind == 'legacy' else saved_retention
                            self.assertEqual(data_retention.listing(db, {}), expected_retention)
                            expected_budget = {'legacy': set(), 'pre_budget': {case_id}}.get(kind, {archived_id})
                            self.assertEqual({r[0] for r in db.execute('SELECT id FROM abuse_admissions')}, expected_budget)
                            self.assertEqual({r[0] for r in db.execute('SELECT id FROM abuse_cases')},
                                             {case_id} if kind == 'pre_budget' else set())
                            for table in ('inspection_jobs', 'audit_receipts', 'abuse_observations', 'backup_latest', 'maintenance_holds', 'maintenance_boundaries',
                                          'remote_backup_workers', 'remote_backup_jobs', 'remote_restore_workers',
                                          'remote_restore_jobs', 'backup_schedules', 'backup_schedule_slots',
                                          'data_inventory_state', 'data_retention_runs'):
                                self.assertEqual(db.execute('SELECT count(*) FROM ' + table).fetchone()[0],0)
                            self.assertFalse(abuse.get_policy(db,1)[0]['enabled'])
                            for job in old_inspections | ({previous_inspection} if previous_inspection else set()):
                                with self.assertRaises(ValueError):
                                    inspection.for_analysis(db,1,'p/ct',job)
                        self.assertEqual(self.report(self.instance, other), {'interval': 15})
                        self.assertNotIn('control', self.current())
                        for ident in old_ids | ({previous} if previous else set()):
                            with self.assertRaises(s.Denied):
                                self.ack(ident)
                        # New explicit work remains possible; keep it sent in the
                        # destination so the next (including legacy) restore is non-vacuous.
                        new = self.enqueue()
                        previous = new['id']
                        self.assertEqual(self.report(self.instance, other)['command']['id'], previous)
                        with s.connect(None, True) as db:
                            previous_inspection=inspection.enqueue(db,inspection_request)['id']
                            db.execute('INSERT INTO remote_backup_workers VALUES(?,?)', (2,self.ts))
                            db.execute('INSERT INTO remote_backup_jobs(id,node,target,uuid,allow_stop,status,created,expires) '
                                       'VALUES(?,?,?,?,?,?,?,?)',
                                       (str(uuid4()),2,'p/ct',self.instance['uuid'],0,'pending',self.ts,self.ts+300))
                            seed_new_runtime(db, self.ts)


if __name__ == '__main__':
    unittest.main()
