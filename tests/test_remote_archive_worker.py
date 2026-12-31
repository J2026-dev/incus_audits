"""Synthetic archive worker tests. No host files, services, subprocesses or network."""
import builtins
from contextlib import contextmanager, ExitStack
from dataclasses import asdict, replace
import io
import json
import os
from pathlib import Path
import stat
from types import SimpleNamespace
import unittest
from unittest.mock import call, Mock, patch

import remote_archive_worker as w
from agent_backup import BackupConfig, BackupError, WebDAVConfig

PAIR = dict(url='https://controller.invalid', token='synthetic-token')
FINGERPRINT = w.agent.pairing_fingerprint(PAIR)
DAV = WebDAVConfig('https://dav.invalid/private', 'synthetic-user', 'synthetic-password')
CONFIG = BackupConfig('/staging', DAV, enabled=True, max_bytes=123)
SCOPE = 'a' * 64
GRANT = dict(pairing_fingerprint=FINGERPRINT, config_digest=w._config_digest(CONFIG), scope=SCOPE)
ID = '12345678-1234-4234-8234-123456789abc'
LIST = dict(id=ID, scope=SCOPE, action='list')
ARTIFACT = dict(object_name='ia-backup-' + 'b' * 64 + '.tar.gz', size_bytes=123, sha256='c' * 64)
VERIFY = dict(LIST, action='verify', artifact=ARTIFACT)
ROW = dict(object_name=ARTIFACT['object_name'], size_bytes=None, modified=1234567890)
CATALOG = dict(objects=[ROW], quota_used=0, quota_available=None, truncated=False)
CLAIM = '/api/v1/backup/archive/claim'
RESULT = '/api/v1/backup/archive/result'
READY = dict(ready=True, scope=SCOPE)


class Worker(unittest.TestCase):
    def mock(self, obj, name, **kwargs):
        p = patch.object(obj, name, **kwargs)
        self.addCleanup(p.stop)
        return p.start()

    def setUp(self):
        self.pair = self.mock(w, 'read_pairing', return_value=(PAIR, FINGERPRINT))
        self.read = self.mock(w.agent, 'read_private_sampler_json', return_value=GRANT)
        self.slot = self.mock(w, 'private_config_slot')
        self.pending = self.mock(w, 'PENDING')
        self.pending.lstat.side_effect = FileNotFoundError
        self.load = self.mock(w, 'load_config', return_value=CONFIG)
        self.post = self.mock(w.agent, 'post')  # exercise the shared _post adapter
        self.catalog = self.mock(w.agent_archive, 'catalog', return_value=CATALOG)
        self.verify = self.mock(w.agent_archive, 'verify', return_value='verified')
        self.lock = self.mock(w, 'maintenance_lock')
        self.mock(w.sys, 'platform', new='linux')
        self.uid = self.mock(os, 'geteuid', return_value=0, create=True)
        self.mock(os, 'umask')
        self.stderr = self.mock(w.sys, 'stderr', new=io.StringIO())
        self.stdout = self.mock(w.sys, 'stdout', new=io.StringIO())
        self.stdout.isatty = Mock(return_value=True)
        self.stdin = self.mock(w.sys, 'stdin')
        self.stdin.isatty.return_value = True
        self.ask = self.mock(builtins, 'input', return_value=w.CONSENT)

    def tearDown(self):
        output = self.stderr.getvalue() + self.stdout.getvalue()
        for private in (DAV.url, DAV.password, DAV.username, PAIR['token'], PAIR['url'],
                        GRANT['config_digest'], FINGERPRINT, SCOPE, 'sensitive'):
            self.assertNotIn(private, output)

    def run_job(self, job, result, **extra):
        self.post.reset_mock()
        self.post.side_effect = [{'job': job}, {'ok': True}]
        self.assertEqual(w._worker_once(), 0)
        self.assertEqual(self.post.call_args_list, [
            call(PAIR['url'], CLAIM, PAIR['token'], READY),
            call(PAIR['url'], RESULT, PAIR['token'], dict(id=ID, scope=SCOPE, result=result, **extra))])

    def assert_no_read(self):
        self.catalog.assert_not_called()
        self.verify.assert_not_called()

    def test_exact_interactive_consent_only_and_new_scope_every_time(self):
        save = self.mock(w, '_save_consent')
        random = self.mock(w.secrets, 'token_hex', side_effect=[SCOPE, 'd' * 64])
        for terminal in (self.stdin, self.stdout):
            terminal.isatty.return_value = False
            self.assertEqual(w.main(['--authorize']), 1)
            terminal.isatty.return_value = True
        self.ask.assert_not_called()
        for text in ('', w.CONSENT.lower(), w.CONSENT + ' ', 'AUTHORIZE REMOTE BACKUP'):
            self.ask.return_value = text
            self.assertEqual(w.main(['--authorize']), 1)
        save.assert_not_called()
        random.assert_not_called()
        self.ask.return_value = w.CONSENT
        for scope in (SCOPE, 'd' * 64):
            self.assertEqual(w.main(['--authorize', '--maintenance-lock-fd', '9']), 0)
            self.lock.assert_called_with(9)
            save.assert_called_with(dict(GRANT, scope=scope))
        self.assertEqual(random.call_args_list, [call(32), call(32)])
        self.post.assert_not_called()
        self.assert_no_read()

    def test_consent_preconditions_and_changes_during_prompt(self):
        save = self.mock(w, '_save_consent')
        for gate, values in (
                (self.load, [replace(CONFIG, enabled=False)]), (self.load, [ValueError('sensitive')]),
                (self.load, [CONFIG, replace(CONFIG, webdav=replace(DAV, password='changed'))]),
                (self.pending.lstat, [object()]), (self.pending.lstat, [FileNotFoundError, object()]),
                (self.pair, [(PAIR, FINGERPRINT), (PAIR, 'd' * 64)])):
            gate.side_effect = values
            self.assertEqual(w.main(['--authorize']), 1)
            gate.side_effect = None
            self.pending.lstat.side_effect = FileNotFoundError
        save.assert_not_called()
        self.post.assert_not_called()

    def test_atomic_owner_only_grant_and_revoke_only_archive(self):
        self.assertEqual(w.AUTH, w.CONF / 'remote-archive.json')
        temp = str(w.CONF / '.remote-archive-synthetic')
        mk = self.mock(w.tempfile, 'mkstemp', return_value=(17, temp))
        stream = self.mock(os, 'fdopen').return_value.__enter__.return_value
        stream.fileno.return_value = 17
        chmod = self.mock(os, 'fchmod', create=True)
        sync = self.mock(os, 'fsync')
        rename = self.mock(os, 'replace')
        sync_dir = self.mock(w, '_sync_directory')
        unlink = self.mock(Path, 'unlink', autospec=True)
        w._save_consent(GRANT)
        self.slot.assert_called_once_with(w.AUTH)
        self.assertEqual(mk.call_args.kwargs['dir'], w.AUTH.parent)
        chmod.assert_called_once_with(17, 0o600)
        sync.assert_called_once_with(17)
        self.assertEqual(json.loads(''.join(c.args[0] for c in stream.write.call_args_list)), GRANT)
        rename.assert_called_once_with(temp, w.AUTH)
        sync_dir.assert_called_once_with(w.AUTH.parent)
        unlink.assert_called_once_with(Path(temp), missing_ok=True)
        self.assertEqual(w.main(['--revoke', '--maintenance-lock-fd', '9']), 0)
        self.lock.assert_called_once_with(9)
        unlink.assert_called_with(w.AUTH, missing_ok=True)
        self.assertEqual(sync_dir.call_count, 2)
        self.pending.lstat.assert_not_called()
        self.pair.assert_not_called()
        self.post.assert_not_called()

    def test_opt_out_legacy_grant_wrong_pair_and_invalid_scope_never_poll(self):
        for value in (FileNotFoundError(), PermissionError('sensitive'), None, {},
                      dict(pairing_fingerprint=FINGERPRINT), dict(GRANT, extra=True),
                      dict(GRANT, pairing_fingerprint='d' * 64), dict(GRANT, config_digest=True),
                      dict(GRANT, scope='A' * 64), dict(GRANT, scope=123), dict(GRANT, scope=SCOPE[:-1])):
            self.read.side_effect = [value]
            self.assertEqual(w._worker_once(), 0)
            self.read.assert_called_with(w.AUTH, w.AUTH_LIMIT)
        self.pair.side_effect = ValueError('sensitive')
        self.assertEqual(w._worker_once(), 0)
        self.load.assert_not_called()
        self.post.assert_not_called()
        self.assert_no_read()

    def test_disabled_changed_unsafe_or_pending_only_negative_readiness(self):
        for config in (replace(CONFIG, enabled=False), replace(CONFIG, max_bytes=124),
                       replace(CONFIG, query_seconds=1), replace(CONFIG, upload_seconds=1),
                       replace(CONFIG, network_idle_seconds=1), replace(CONFIG, reserve_bytes=1),
                       replace(CONFIG, webdav=replace(DAV, url='https://other.invalid/')),
                       replace(CONFIG, webdav=replace(DAV, username='another')),
                       replace(CONFIG, webdav=replace(DAV, password='another')), ValueError('sensitive')):
            self.load.side_effect = [config]
            self.negative_report()
            self.slot.assert_called_with(w.CONFIG)
            self.load.assert_called_with(w.CONFIG)
        self.load.side_effect = None
        self.slot.side_effect = PermissionError('sensitive')
        self.negative_report()
        self.slot.side_effect = None
        for marker in (object(), PermissionError('sensitive')):
            self.pending.lstat.side_effect = [marker]
            self.negative_report()
        self.assert_no_read()

    def negative_report(self):
        self.post.reset_mock()
        self.post.side_effect = [{'job': LIST}]
        self.assertEqual(w._worker_once(), 0)
        self.post.assert_called_once_with(PAIR['url'], CLAIM, PAIR['token'], {'ready': False})

    def test_closed_list_and_verify_protocol(self):
        self.run_job(LIST, 'listed', catalog=CATALOG)
        self.catalog.assert_called_once_with(CONFIG)
        self.verify.assert_not_called()
        for status in ('verified', 'missing', 'mismatch', 'failed'):
            self.verify.reset_mock()
            self.verify.return_value = status
            self.run_job(VERIFY, status)
            self.verify.assert_called_once_with(CONFIG, ARTIFACT)
        self.catalog.assert_called_once()

    def test_no_job_lost_or_unbound_claim_never_acknowledged(self):
        for reply in ({'job': None}, OSError('sensitive'), [], {}, {'job': LIST, 'extra': 1},
                      {'job': []}, {'job': dict(LIST, id=True)}, {'job': dict(LIST, id='0' * 36)},
                      {'job': dict(LIST, id=ID.upper())}, {'job': dict(LIST, scope='e' * 64)},
                      {'job': dict(LIST, scope=SCOPE.upper())}, {'job': {'id': ID, 'action': 'list'}}):
            self.post.reset_mock()
            self.post.side_effect = [reply]
            self.assertEqual(w._worker_once(), 0 if reply == {'job': None} else 1)
            self.post.assert_called_once_with(PAIR['url'], CLAIM, PAIR['token'], READY)
        self.assert_no_read()

    def test_forbidden_actions_fields_urls_paths_and_artifact_bounds(self):
        for job in (dict(LIST, action='delete'), dict(LIST, action=['list']), dict(LIST, action='verify'),
                    dict(LIST, artifact=ARTIFACT), dict(LIST, url=DAV.url), dict(VERIFY, token='sensitive'),
                    dict(VERIFY, max_bytes=1000), dict(VERIFY, action='restore')):
            self.run_job(job, 'failed')
        for artifact in (None, {}, dict(ARTIFACT, url=DAV.url), dict(ARTIFACT, sha256='A' * 64),
                         dict(ARTIFACT, sha256=1), dict(ARTIFACT, sha256='a' * 63),
                         *(dict(ARTIFACT, size_bytes=n) for n in (0, -1, 124, True, 1.0, '1', 2**40 + 1)),
                         *(dict(ARTIFACT, object_name=n) for n in (None, DAV.url, '../' + ROW['object_name'],
                           ROW['object_name'] + '?sensitive', ROW['object_name'].upper()))):
            self.run_job(dict(VERIFY, artifact=artifact), 'failed')
        self.assert_no_read()

    def test_untrusted_catalog_and_status_never_forwarded(self):
        for data in (None, dict(CATALOG, url=DAV.url), dict(CATALOG, quota_used=True),
                     dict(CATALOG, quota_available=2**63), dict(CATALOG, truncated=1),
                     dict(CATALOG, objects=[ROW, ROW]), dict(CATALOG, objects=[ROW] * 257),
                     *(dict(CATALOG, objects=[row]) for row in (dict(ROW, path='sensitive'),
                       dict(ROW, object_name=DAV.url), dict(ROW, size_bytes=-1), dict(ROW, modified=True)))):
            self.catalog.return_value = data
            self.run_job(LIST, 'failed')
        for status in ('listed', 'sensitive', {'verified': True}, None):
            self.verify.return_value = status
            self.run_job(VERIFY, 'failed')
        for engine, job in ((self.catalog, LIST), (self.verify, VERIFY)):
            engine.side_effect = TimeoutError('sensitive')
            self.run_job(job, 'failed')

    def test_recheck_before_use_and_withhold_metadata_after_change(self):
        for gate, good, changed in ((self.read, GRANT, dict(GRANT, scope='d' * 64)),
                                    (self.read, GRANT, FileNotFoundError()),
                                    (self.load, CONFIG, replace(CONFIG, max_bytes=124)),
                                    (self.pending.lstat, FileNotFoundError, object())):
            for count in (1, 2):
                self.catalog.reset_mock()
                gate.side_effect = [good] * count + [changed]
                self.run_job(LIST, 'failed')
                self.assertEqual(self.catalog.call_count, count - 1)
            gate.side_effect = None
        self.verify.assert_not_called()

    def test_changed_pair_before_or_after_read_never_uses_stale_token(self):
        for count in (1, 2):
            self.post.reset_mock()
            self.catalog.reset_mock()
            self.pair.side_effect = [(PAIR, FINGERPRINT)] * count + [(dict(PAIR, token='new'), 'd' * 64)]
            self.post.side_effect = [{'job': LIST}]
            self.assertEqual(w._worker_once(), 1)
            self.post.assert_called_once()
            self.assertEqual(self.catalog.call_count, count - 1)

    def test_unconfirmed_result_never_retries_read_or_receipt(self):
        for ack in (TimeoutError('sensitive'), None, {'ok': False}, {'ok': 1}, {'ok': True, 'extra': 'sensitive'}):
            self.verify.reset_mock()
            self.post.reset_mock()
            self.post.side_effect = [{'job': VERIFY}, ack]
            self.assertEqual(w._worker_once(), 1)
            self.verify.assert_called_once_with(CONFIG, ARTIFACT)
            self.assertEqual(self.post.call_count, 2)

    def test_lock_surrounds_entire_cycle_and_busy_timer_is_quiet(self):
        events = []

        @contextmanager
        def locked(fd):
            self.assertIsNone(fd)
            events.append('lock')
            yield
            events.append('unlock')

        self.lock.side_effect = locked
        self.post.side_effect = lambda url, path, token, data: events.append(path) or (
            {'job': LIST} if path == CLAIM else {'ok': True})
        self.catalog.side_effect = lambda config: events.append('read') or CATALOG
        self.assertEqual(w.main([]), 0)
        self.assertEqual(events, ['lock', CLAIM, 'read', RESULT, 'unlock'])
        self.lock.side_effect = w.LockBusy
        self.assertEqual(w.main([]), 0)
        self.assertEqual(self.stderr.getvalue(), '')
        self.assertEqual(w.main(['--revoke']), 1)
        self.assertEqual(self.post.call_count, 2)

    def test_root_linux_and_management_only_arguments(self):
        self.uid.return_value = 1000
        self.assertEqual(w.main([]), 1)
        self.uid.return_value = 0
        with patch.object(w.sys, 'platform', 'win32'):
            self.assertEqual(w.main(['--authorize']), 1)
        for argv in (['--authorize-install'], ['--auth'], ['--authorize', '--revoke'], ['--url', 'sensitive'],
                     ['--maintenance-lock-fd', '9'], ['--revoke', '--maintenance-lock-fd', '2']):
            with self.assertRaises(SystemExit) as error:
                w.main(argv)
            self.assertEqual(error.exception.code, 2)
        self.lock.assert_not_called()
        self.post.assert_not_called()


class PrivateFiles(unittest.TestCase):
    def test_real_business_config_validation_with_memory_only_file(self):
        # Absolute paths in the current platform's syntax, never opened on disk.
        path = Path(__file__).with_name('synthetic.json')
        config = replace(CONFIG, staging_dir=str(path.parent), incus_binary=str(path.with_name('incus')))
        directory = SimpleNamespace(st_mode=stat.S_IFDIR | 0o700, st_uid=0)
        file = SimpleNamespace(st_mode=stat.S_IFREG | 0o600, st_uid=0, st_nlink=1)
        with ExitStack() as stack:
            stack.enter_context(patch.object(w, 'CONFIG', path))
            stack.enter_context(patch.object(w, 'PENDING')).lstat.side_effect = FileNotFoundError
            stack.enter_context(patch.object(Path, 'resolve', lambda p, **kw: p))
            stack.enter_context(patch.object(Path, 'stat', return_value=directory))
            stack.enter_context(patch.object(Path, 'lstat', return_value=file))
            stack.enter_context(patch.object(os, 'geteuid', create=True, return_value=0))
            for flag in ('O_NOFOLLOW', 'O_NONBLOCK'):
                stack.enter_context(patch.object(os, flag, 0, create=True))
            stack.enter_context(patch.object(os, 'open', return_value=81))
            stack.enter_context(patch.object(os, 'fstat', return_value=file))
            fdopen = stack.enter_context(patch.object(os, 'fdopen'))
            stack.enter_context(patch('agent_backup.ssl.SSLContext'))  # No system CA lookup.
            stream = fdopen.return_value.__enter__.return_value
            stream.fileno.return_value = 81
            stream.read.return_value = json.dumps(asdict(config)).encode()
            self.assertEqual(w._config(), config)
            for invalid in (replace(config, enabled=False), replace(config, enabled=1),
                            replace(config, max_bytes=2**40 + 1), replace(config, query_seconds=61),
                            replace(config, upload_seconds=86401), replace(config, exclusive_maintenance=True),
                            replace(config, webdav=replace(DAV, url='http://dav.invalid/')),
                            replace(config, webdav=replace(DAV, url=DAV.url + '?sensitive'))):
                stream.read.return_value = json.dumps(asdict(invalid)).encode()
                with self.assertRaises((BackupError, ValueError)):
                    w._config()
            directory.st_mode = stat.S_IFDIR | 0o750
            with self.assertRaises(BackupError):
                w._config()
            directory.st_mode = stat.S_IFDIR | 0o700
            file.st_uid = 1000
            with self.assertRaises(BackupError):
                w._config()

    def test_real_private_reader_rejects_unsafe_synthetic_metadata_before_open(self):
        directory = SimpleNamespace(st_mode=stat.S_IFDIR | 0o700, st_uid=0)
        for parent, mode, uid, links in (
                (directory, stat.S_IFREG | 0o640, 0, 1), (directory, stat.S_IFLNK | 0o600, 0, 1),
                (directory, stat.S_IFREG | 0o600, 1, 1), (directory, stat.S_IFREG | 0o600, 0, 2),
                (SimpleNamespace(st_mode=stat.S_IFDIR | 0o755, st_uid=0), stat.S_IFREG | 0o600, 0, 1)):
            path = Mock()
            path.parent.lstat.return_value = parent
            path.parent.resolve.return_value = path.parent
            path.lstat.return_value = SimpleNamespace(st_mode=mode, st_uid=uid, st_nlink=links)
            with patch.object(w, 'AUTH', path), patch.object(os, 'open') as opened:
                with self.assertRaises(ValueError):
                    w._read_consent(FINGERPRINT)
                opened.assert_not_called()


if __name__ == '__main__':
    unittest.main()
