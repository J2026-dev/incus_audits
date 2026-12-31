"""SQLite-only schedule acceptance tests. No sockets, subprocesses or host Worker."""
from contextlib import redirect_stdout
from datetime import datetime, timezone
from email.message import Message
import io
import json
from pathlib import Path
import tempfile
import threading
from types import SimpleNamespace
import unittest
from unittest.mock import patch
from uuid import uuid4

from controller import Handler, StaleNode
from audit import administrators, backup_schedules as plans, remote_backup as backup, store
from backup_status import TIMELINE_PHASES
from tools import scheduled_backup_e2e as tool


class ScheduledBackupAcceptance(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory(prefix='iaudit-e2e-')
        self.addCleanup(folder.cleanup)
        self.root = Path(folder.name).resolve()
        self.path = self.root / 'controller.sqlite3'
        self.ts = int(datetime(2026, 12, 31, 23, 59, 59, tzinfo=timezone.utc).timestamp())
        clock = patch.object(store, 'now', side_effect=lambda: self.ts)
        clock.start()
        self.addCleanup(clock.stop)
        store.init(self.path)
        with store.connect(self.path, True) as db:
            administrators._insert(db, 'owner', administrators.DUMMY_HASH, False, ['backup'])
            actor = administrators.account(db, 'owner')
            self.server = SimpleNamespace(path=self.path, demo=False, lock=threading.Lock(),
                                          sessions={'offline': (self.ts + 3600, actor['id'], actor['revision'])})
            self.token = store.enroll(db, store.issue(db, 'fixture'))
            instance = dict(project='default', name='scratch', uuid=str(uuid4()), status='Running',
                            ban=False, ban_capable=False)
            store.report(db, self.token, dict(sampled=self.ts, instances=[instance], version='test', arch='test'))
            self.assertIsNone(backup.claim(db, self.token, {'ready': True})['job'])
            self.revision = db.execute('SELECT management_revision FROM nodes').fetchone()[0]
            target = 'default/scratch'
            self.manual = dict(id=1, target=target, uuid=instance['uuid'], confirm=target, allow_stop=True)
            self.running = dict(self.manual, node_revision=self.revision)
            # As in the native runner, an earlier failed request must not count as a new job.
            previous = backup.enqueue(db, self.manual)
            backup.claim(db, self.token, {'ready': True})
            backup.result(db, self.token, dict(id=previous['id'], status='failed', error='backup_failed'))

    def request(self, route, data):
        """Use the actual admin dispatch and session checks, without a listening server."""
        self.assertIn(route, ('backup/schedule', 'backup/schedules', 'backup/history'))
        handler = object.__new__(Handler)
        handler.server = self.server
        handler.client_address = ('127.0.0.1', 10000)
        handler.path, handler.command = '/api/v1/' + route, 'POST'
        body = json.dumps(data).encode()
        handler.rfile = io.BytesIO(body)
        handler.headers = Message()
        handler.headers['Host'] = '127.0.0.1'
        handler.headers['Origin'] = 'http://127.0.0.1'
        handler.headers['X-Audit'] = '1'
        handler.headers['Cookie'] = 'ia=offline'
        handler.headers['Content-Length'] = str(len(body))
        handler.headers['Content-Type'] = 'application/json'
        responses = []
        handler.send = responses.append
        handler.dispatch()
        result, = responses
        return result

    def scheduled(self):
        return tool.scheduled_job(self.root, self, self.running)

    def consume(self, pending, *, progress=True, timeline=True, skipped=False):
        ident = pending['id']
        with store.connect(self.path, True) as db:
            job = backup.claim(db, self.token, {'ready': True})['job']
            self.assertEqual(job, dict(id=ident, target=self.manual['target'], uuid=self.manual['uuid'], allow_stop=True))
            self.assertIsNone(backup.claim(db, self.token, {'ready': True})['job'])
            if progress:
                value = dict(version=1, seq=7, phase='export', status='running', elapsed_ms=30)
                backup.record_progress(db, self.token, dict(id=ident, progress=value))
            artifact = dict(object_name='ia-backup-' + 'a' * 64 + '.tar.gz', size_bytes=50, sha256='b' * 64)
            backup.result(db, self.token, dict(id=ident, status='succeeded', error=None, artifact=artifact))
            if timeline:
                stages = [dict(phase=phase, started_ms=i * 10, finished_ms=i * 10 + 5,
                               status='skipped' if skipped and phase in ('stop', 'recovery') else 'confirmed')
                          for i, phase in enumerate(TIMELINE_PHASES)]
                receipt = dict(version=1, duration_ms=70, stages=stages)
                backup.record_timeline(db, self.token, dict(id=ident, timeline=receipt))

    def test_one_dispatch_across_utc_midnight_and_terminal_projection(self):
        output = io.StringIO()
        slot = self.ts - 59
        with redirect_stdout(output), self.scheduled() as pending:
            self.ts += 1  # New UTC day, still in the original maintenance window.
            self.consume(pending)
        with store.connect(self.path, True) as db:
            plan, = plans.listing(db, {})['rows']
            self.assertEqual((plan['hour'], plan['minute'], plan['next_at']), (23, 59, slot + 86400))
            self.assertEqual(plan['latest']['slot'], slot)
            self.assertEqual(plan['latest']['job']['id'], pending['id'])
            self.assertEqual(db.execute('SELECT count(*) FROM remote_backup_jobs').fetchone()[0], 2)
            self.assertIsNone(backup.claim(db, self.token, {'ready': True})['job'])
        self.assertIn('export=5ms', output.getvalue())
        self.assertNotIn(self.token, output.getvalue())
        self.assertNotIn(self.manual['uuid'], output.getvalue())

    def test_stale_revision_rejected_before_dispatch(self):
        self.running['node_revision'] = 'stale'
        with self.assertRaises(StaleNode), self.scheduled():
            self.fail('worker must not run')

    def test_real_unready_gate_refuses_to_dispatch(self):
        with store.connect(self.path, True) as db:
            backup.claim(db, self.token, {'ready': False})
        with self.assertRaisesRegex(tool.native.Failure, 'scheduled_dispatch_failed'), self.scheduled():
            self.fail('worker must not run')

    def test_extra_unlinked_job_rejected(self):
        with self.assertRaisesRegex(tool.native.Failure, 'scheduled_job_not_unique'), self.scheduled() as pending:
            self.consume(pending)
            with store.connect(self.path, True) as db:
                backup.enqueue(db, self.manual)

    def test_terminal_success_without_active_progress_is_insufficient(self):
        with self.assertRaisesRegex(tool.native.Failure, 'scheduled_progress_missing'), self.scheduled() as pending:
            self.consume(pending, progress=False)

    def test_terminal_success_without_timeline_is_insufficient(self):
        with self.assertRaisesRegex(tool.native.Failure, 'scheduled_terminal_projection_mismatch'), self.scheduled() as pending:
            self.consume(pending, timeline=False)

    def test_stopped_timeline_is_not_valid_for_running_case(self):
        with self.assertRaisesRegex(tool.native.Failure, 'scheduled_stage_not_confirmed'), self.scheduled() as pending:
            self.consume(pending, skipped=True)

    def test_missing_fixture_never_creates_or_selects_another_database(self):
        with self.assertRaisesRegex(tool.native.Failure, 'scheduled_fixture_database_required'):
            with tool.scheduled_job(self.root / 'iaudit-e2e-missing', self, self.running):
                self.fail('worker must not run')

    def test_entrypoint_delegates_consent_and_worker_to_native_runner(self):
        with patch.object(tool.native, 'main', return_value=1) as runner:
            self.assertEqual(tool.main([]), 1)
            runner.assert_called_once_with([], running_job_hook=tool.scheduled_job)
