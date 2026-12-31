"""Isolated host-worker tests; no network, Incus, systemd, or /etc changes."""
from contextlib import contextmanager, redirect_stderr
from dataclasses import replace
import io
import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

import remote_backup_worker as worker
from agent_backup import BackupConfig, BackupResult, BackupTarget, WebDAVConfig


ID = '11111111-1111-4111-8111-111111111111'
UUID = '22222222-2222-4222-8222-222222222222'
PAIR = dict(url='https://controller.invalid', token='not-a-real-token')
JOB = dict(id=ID, target='default/test-ct', uuid=UUID, allow_stop=False)
CONFIG = BackupConfig('/private/staging', WebDAVConfig('https://dav.invalid/backup', 'user', 'not-a-password'), enabled=True)
ARTIFACT = dict(object_name='ia-backup-' + 'a' * 64 + '.tar.gz', size_bytes=123, sha256='b' * 64)
SUCCESS = BackupResult(ok=True, snapshot='confirmed', export='confirmed', upload='confirmed', **ARTIFACT)


class Worker(unittest.TestCase):
    def setUp(self):
        self.pairing = self.start(worker, 'read_pairing', return_value=(PAIR, 'same'))
        self.authorized = self.start(worker, '_authorized', return_value=True)
        self.control = self.start(worker, 'control_disabled', return_value=True)
        self.config = self.start(worker, 'load_config', return_value=CONFIG)
        self.probe = self.start(worker, 'probe_local_incus', return_value='/verified/incus.socket')
        self.post = self.start(worker.agent, 'post', side_effect=[{'job': JOB}, {'ok': True}])
        self.engine = self.start(worker, 'run_backup', return_value=SUCCESS)
        self.stderr = io.StringIO()
        redirect = redirect_stderr(self.stderr)
        redirect.__enter__()
        self.addCleanup(redirect.__exit__, None, None, None)

    def start(self, obj, name, **kwargs):
        p = patch.object(obj, name, **kwargs)
        self.addCleanup(p.stop)
        return p.start()

    def assert_result(self, status, error, **extra):
        self.assertEqual(self.post.call_count, 2)
        self.post.assert_any_call(PAIR['url'], worker.CLAIM, PAIR['token'], {'ready': True})
        self.post.assert_called_with(PAIR['url'], worker.RESULT, PAIR['token'], dict(id=ID, status=status, error=error, **extra))

    def test_one_claim_and_safe_engine_call_with_success_artifact(self):
        self.assertEqual(worker._worker_once(), 0)
        self.engine.assert_called_once_with(replace(CONFIG, agent_control_disabled=True, exclusive_maintenance=True),
                                            BackupTarget('default', 'test-ct', UUID), allow_stop=False,
                                            incus_socket='/verified/incus.socket')
        self.assertEqual(self.pairing.call_count, 2)
        self.assertEqual(self.authorized.call_count, 2)
        self.assertEqual(self.control.call_count, 2)
        self.assert_result('succeeded', None, artifact=ARTIFACT)

    def test_unresolved_restore_fuse_blocks_polling_and_backup(self):
        with tempfile.TemporaryDirectory() as root, patch.object(worker, 'CONF', Path(root)):
            (Path(root) / 'remote-restore-pending.json').write_text('{}', encoding='utf-8')
            self.assertEqual(worker._worker_once(), 0)
        self.post.assert_not_called()
        self.engine.assert_not_called()

    def test_preflight_prevents_polling(self):
        for gate in (self.authorized, self.control):
            gate.return_value = False
            self.assertEqual(worker._worker_once(), 0)
            gate.return_value = True
        self.config.return_value = replace(CONFIG, enabled=False)
        self.assertEqual(worker._worker_once(), 0)
        self.config.side_effect = ValueError('not-a-password')
        self.assertEqual(worker._worker_once(), 0)
        self.post.assert_not_called()
        self.engine.assert_not_called()
        self.assertEqual(self.stderr.getvalue(), '')

    def test_selected_socket_probe_must_pass_before_ready(self):
        self.probe.side_effect = OSError('unreachable daemon')
        # A response to a negative readiness report must never execute a job.
        with patch.dict(os.environ, {'IA_INCUS_SOCKET': '/selected/incus.sock'}):
            self.assertEqual(worker._worker_once(), 0)
        self.probe.assert_called_once_with(CONFIG, '/selected/incus.sock')
        self.post.assert_called_once_with(PAIR['url'], worker.CLAIM, PAIR['token'], {'ready': False})
        self.engine.assert_not_called()

    def test_pairing_change_leaves_claim_unresolved_and_uses_no_stale_token(self):
        self.pairing.side_effect = [(PAIR, 'same'), (dict(PAIR, token='new-secret'), 'different')]
        self.assertEqual(worker._worker_once(), 1)
        self.post.assert_called_once_with(PAIR['url'], worker.CLAIM, PAIR['token'], {'ready': True})
        self.engine.assert_not_called()
        self.assertNotIn('new-secret', self.stderr.getvalue())

    def test_rechecks_authorization_control_and_config_after_claim(self):
        for gate, before, after in ((self.authorized, True, False), (self.control, True, False),
                                     (self.config, CONFIG, replace(CONFIG, max_snapshots=2))):
            with self.subTest(gate=gate):
                self.post.reset_mock(side_effect=True)
                self.post.side_effect = [{'job': JOB}, {'ok': True}]
                gate.side_effect = [before, after]
                self.assertEqual(worker._worker_once(), 0)
                self.assert_result('failed', 'preflight')
                self.engine.assert_not_called()
                gate.side_effect = None

    def test_malformed_jobs_do_not_run_or_echo_raw_details(self):
        for bad in (dict(JOB, allow_stop=1), dict(JOB, target='default/ct/extra'),
                    dict(JOB, target='default/../ct'), dict(JOB, uuid='not-a-password'),
                    dict(JOB, command='not-a-password')):
            with self.subTest(bad=bad):
                self.post.reset_mock(side_effect=True)
                self.post.side_effect = [{'job': bad}, {'ok': True}]
                self.assertEqual(worker._worker_once(), 0)
                self.assert_result('failed', 'preflight')
        self.engine.assert_not_called()
        self.assertNotIn('not-a-password', self.stderr.getvalue())

    def test_no_ack_for_unusable_id_or_envelope(self):
        for response in ({'job': dict(JOB, id=True)}, {'job': JOB, 'command': 'no'}):
            self.post.reset_mock(side_effect=True)
            self.post.side_effect = [response]
            self.assertEqual(worker._worker_once(), 1)
            self.post.assert_called_once()
        self.engine.assert_not_called()

    def test_classifies_no_effect_partial_and_invalid_artifact(self):
        cases = (
            (BackupResult(error='running_stop_not_authorized'), 'failed', 'backup_failed'),
            (BackupResult(error='not-a-password'), 'failed', 'backup_failed'),
            (BackupResult(snapshot='confirmed', export='failed'), 'uncertain', 'needs_review'),
            (BackupResult(stop='uncertain'), 'uncertain', 'needs_review'),
            (BackupResult(cleanup_error='not-a-password'), 'uncertain', 'needs_review'),
            (replace(SUCCESS, object_name='https://dav.invalid'), 'uncertain', 'needs_review'),
            (replace(SUCCESS, size_bytes=True), 'uncertain', 'needs_review'),
            (replace(SUCCESS, size_bytes=2**40 + 1), 'uncertain', 'needs_review'),
            (replace(SUCCESS, sha256='A' * 64), 'uncertain', 'needs_review'),
        )
        for result, status, error in cases:
            with self.subTest(status=status):
                self.assertEqual(worker._outcome(ID, result), dict(id=ID, status=status, error=error))

    def test_engine_exception_is_uncertain_and_failed_ack_is_not_retried(self):
        self.post.side_effect = [{'job': dict(JOB, allow_stop=True)}, OSError('not-a-password')]
        self.engine.side_effect = RuntimeError('not-a-password')
        self.assertEqual(worker._worker_once(), 1)
        self.engine.assert_called_once()
        self.assertIs(self.engine.call_args.kwargs['allow_stop'], True)
        self.assert_result('uncertain', 'needs_review')
        self.assertNotIn('not-a-password', self.stderr.getvalue())

    def test_idle_claim_does_not_call_engine_or_send_result(self):
        self.post.side_effect = [{'job': None}]
        self.assertEqual(worker._worker_once(), 0)
        self.post.assert_called_once_with(PAIR['url'], worker.CLAIM, PAIR['token'], {'ready': True})
        self.engine.assert_not_called()

    def test_claim_transport_loss_is_not_retried(self):
        self.post.side_effect = OSError('not-a-password')
        self.assertEqual(worker._worker_once(), 1)
        self.post.assert_called_once()
        self.engine.assert_not_called()
        self.assertNotIn('not-a-password', self.stderr.getvalue())

    def test_main_holds_shared_lock_through_engine_and_result_post(self):
        events = []

        @contextmanager
        def lock(fd):
            self.assertIsNone(fd)
            events.append('lock')
            yield
            events.append('unlock')

        def post(url, path, token, data):
            events.append(path)
            return {'job': JOB} if path == worker.CLAIM else {'ok': True}

        self.post.side_effect = post
        self.engine.side_effect = lambda *a, **kw: events.append('engine') or SUCCESS
        with patch.object(worker.sys, 'platform', 'linux'), patch.object(worker.os, 'geteuid', return_value=0, create=True), \
             patch.object(worker.os, 'umask'), patch.object(worker, 'maintenance_lock', lock):
            self.assertEqual(worker.main([]), 0)
        self.assertEqual(events, ['lock', worker.CLAIM, 'engine', worker.RESULT, 'unlock'])

    def test_busy_timed_run_is_quiet_and_does_not_claim(self):
        with patch.object(worker.sys, 'platform', 'linux'), patch.object(worker.os, 'geteuid', return_value=0, create=True), \
             patch.object(worker.os, 'umask'), patch.object(worker, 'maintenance_lock', side_effect=worker.LockBusy):
            self.assertEqual(worker.main([]), 0)
            self.assertEqual(self.stderr.getvalue(), '')
            self.assertEqual(worker.main(['--revoke']), 1)
        self.post.assert_not_called()


@unittest.skipUnless(sys.platform == 'linux' and getattr(os, 'geteuid', lambda: -1)() == 0, 'requires Linux root')
class NativeFiles(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.conf = Path(temp.name).resolve()
        self.auth = self.conf / 'remote-backup.json'
        self.lock = self.conf / 'backup-maintenance.lock'
        p = patch.multiple(worker, AUTH=self.auth, LOCK=self.lock)
        p.start()
        self.addCleanup(p.stop)

    def test_reuse_an_inherited_lock_without_unlocking_the_parent(self):
        import fcntl
        fd = os.open(self.lock, os.O_CREAT | os.O_WRONLY | os.O_TRUNC, 0o600)
        self.addCleanup(os.close, fd)
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        with worker.maintenance_lock(fd):
            pass
        with self.assertRaises(worker.LockBusy), worker.maintenance_lock():
            self.fail('independent open should not reacquire the lock')
        fcntl.flock(fd, fcntl.LOCK_UN)
        with worker.maintenance_lock():
            pass

    def test_consent_is_root_private_bound_and_revocable(self):
        with worker.maintenance_lock(), patch.object(worker, 'read_pairing', return_value=(PAIR, 'a' * 64)), \
             patch.object(worker.sys.stdin, 'isatty', return_value=False), patch('builtins.input') as ask:
            with self.assertRaises(ValueError):
                worker.authorize()
            ask.assert_not_called()
            self.assertFalse(self.auth.exists())
            worker.authorize(installer=True)
            self.assertTrue(worker._authorized('a' * 64))
            self.assertFalse(worker._authorized('b' * 64))
            self.auth.chmod(0o640)
            with self.assertRaises(ValueError):
                worker._authorized('a' * 64)
            self.auth.chmod(0o600)
            worker.revoke()
            self.assertFalse(self.auth.exists())

    def test_interactive_authorization_requires_exact_typed_consent(self):
        with worker.maintenance_lock(), patch.object(worker, 'read_pairing', return_value=(PAIR, 'a' * 64)), \
             patch.object(worker.sys.stdin, 'isatty', return_value=True), \
             patch.object(worker.sys.stdout, 'isatty', return_value=True), patch('builtins.print'), \
             patch('builtins.input', side_effect=[worker.CONSENT.lower(), worker.CONSENT]):
            with self.assertRaises(ValueError):
                worker.authorize()
            self.assertFalse(self.auth.exists())
            worker.authorize()
            self.assertTrue(worker._authorized('a' * 64))


if __name__ == '__main__':
    unittest.main()
