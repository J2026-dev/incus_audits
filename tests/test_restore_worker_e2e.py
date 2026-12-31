"""Offline restore drill contracts: no sockets, daemon, subprocess or host grants."""
from contextlib import redirect_stderr
from email.message import Message
import io
import json
import os
from pathlib import Path
import tempfile
import threading
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, call, patch
from uuid import uuid4

import agent_restore as engine
import remote_restore_worker as worker
from audit import administrators, remote_backup as backup, remote_restore as restore, store
from controller import Handler
from tools import restore_worker_e2e as tool

Failure = tool.native.Failure
ARTIFACT = dict(object_name='ia-backup-' + 'a' * 64 + '.tar.gz', size_bytes=123, sha256='b' * 64)
POLICY = engine.RestorePolicy('c' * 64, tool.PROJECT, tool.POOL, tool.native.GIB, tool.DISK, 2 * tool.native.GIB,
                              incus_recheck=True)
NAME = 'iaudit-restored-' + 'a' * 24
SNAP = 'ia-backup-' + 'b' * 32


class Isolation(unittest.TestCase):
    def test_native_consent_before_fixture_and_scoped_hook(self):
        original = tool.native.Fixture
        with patch.object(tool, 'RestoreFixture') as create, redirect_stderr(io.StringIO()):
            with self.assertRaises(SystemExit):
                tool.main([])
            create.assert_not_called()
            self.assertIs(tool.native.Fixture, original)

            def run(argv, *, running_job_hook, archive_hook):
                self.assertEqual(argv, ['--confirm', tool.native.CONFIRM])
                self.assertIs(running_job_hook, tool.archive.scheduled.scheduled_job)
                fixture = tool.native.Fixture('root', 'incus')
                archive_hook('archive', 'server', 'cfg', 'admin', 'request', 'done')
                verify.assert_called_once_with(fixture, 'archive', 'server', 'cfg', 'admin', 'request', 'done')
                return 1

            with patch.object(tool, 'restore_check') as verify, patch.object(tool.native, 'main', run):
                self.assertEqual(tool.main(['--confirm', tool.native.CONFIRM]), 1)
            self.assertIs(tool.native.Fixture, original)

    def test_no_default_discovery_or_replaced_socket_even_for_cleanup(self):
        for path in ('', 'relative', *tool.native.DEFAULT_SOCKETS):
            with patch.dict(os.environ, {tool.native.SOCKET_ENV: path}), self.assertRaises(Failure):
                tool._socket()
        fixture = object.__new__(tool.RestoreFixture)
        fixture.socket = ('/fixture', 1, 2)
        fixture.env = {'INCUS_SOCKET': '/fixture'}
        with patch.object(tool, '_socket', return_value=('/fixture', 1, 3)), \
                patch.object(tool.native, 'secret_command') as command, self.assertRaises(Failure):
            fixture.incus('delete', 'local:' + NAME)
        command.assert_not_called()

    def test_nonempty_daemon_rejected_before_source_creation(self):
        fixture = Mock(socket=('fixture', 1, 2))
        fixture.query.side_effect = [['/1.0/projects/default', '/1.0/projects/' + tool.PROJECT], ['existing']]
        with patch.object(engine, 'RestoreCLI') as cli, patch.object(worker, '_idle_daemon') as idle:
            with self.assertRaisesRegex(Failure, 'empty_disposable_daemon'):
                tool.RestoreFixture.storage_and_image(fixture)
        idle.assert_called_once_with(cli.return_value)
        cli.return_value.verify_environment.assert_called_once()
        fixture.incus.assert_not_called()

    def test_native_marker_is_bound_to_this_fixture(self):
        fixture = object.__new__(tool.RestoreFixture)
        fixture.name = 'scratch'
        marker = 'd' * 40
        with patch.object(fixture, 'check_socket'), patch.object(tool.native.Fixture, 'incus'):
            fixture.incus('exec', 'local:scratch', '--project', 'default', '--', 'sh', marker, tool.native.MARKER)
        self.assertEqual(fixture.marker, marker.encode())

    def test_fuse_stops_drill_without_review_or_delete_and_revokes_private_grant(self):
        folder = tempfile.TemporaryDirectory(prefix='iaudit-e2e-')
        self.addCleanup(folder.cleanup)
        root = Path(folder.name).resolve()
        fixture = Mock(root=root, binary='incus', marker=b'f' * 40)
        fixture.name = 'scratch'
        fixture.armed = {fixture.name: str(uuid4())}
        server = SimpleNamespace(RequestHandlerClass=object)
        cfg = SimpleNamespace(staging_dir=str(root / 'stage'), incus_binary='incus', max_bytes=tool.native.GIB,
                              webdav=SimpleNamespace(password='fixture'))
        admin = Mock(url='http://127.0.0.1:8000')
        pair = dict(url=admin.url, token='fixture', allow_control=False, allow_auto_ban=False)
        request = dict(id=1, target='default/scratch', uuid=fixture.armed['scratch'], node_revision='revision')
        done = dict(id=str(uuid4()), status='succeeded', artifact=ARTIFACT)
        admin.observed.return_value = (dict(id=1, revision='revision'), dict(status='Running', remote_backup=done))
        admin.request.side_effect = [{'rows': []}, {'ready': False}]
        env = dict(SSL_CERT_FILE=str(root / 'cert.pem'), SSL_CERT_DIR=str(root / 'empty-ca-dir'))
        original = worker.AUTH

        def invoke(args):
            self.assertEqual(worker.CONF, root)
            self.assertEqual(worker.PAIR, root / 'agent.json')
            self.assertEqual(worker.CONFIG, root / 'container-backup.json')
            self.assertEqual(worker.AUTH, root / 'remote-restore.json')
            self.assertEqual(worker.STATE, root / 'remote-restore-pending.json')
            if args == []:
                worker.STATE.touch()
            return 0

        with patch.dict(os.environ, env), patch.object(tool.archive, 'archive_check'), \
                patch.object(worker, 'read_pairing', return_value=(pair, POLICY.pairing_fingerprint)), \
                patch.object(worker, '_ready_config', return_value=(cfg, POLICY)), \
                patch.object(worker, 'main', side_effect=invoke) as run, patch.object(tool.native, 'report'), \
                patch.object(tool.native, 'snapshot_names', return_value={SNAP}), redirect_stderr(io.StringIO()), \
                self.assertRaisesRegex(Failure, 'worker_or_fuse'):
            tool.restore_check(fixture, root / 'received.tar.gz', server, cfg, admin, request, done)
        self.assertEqual(run.call_args_list, [call(['--authorize']), call([]), call(['--revoke'])])
        self.assertTrue((root / 'remote-restore-pending.json').is_file())
        self.assertEqual(worker.AUTH, original)
        self.assertIs(server.RequestHandlerClass, object)
        fixture.incus.assert_not_called()

    def test_one_independent_get_window_even_on_error(self):
        for calls, sent in (([], 0), (['GET'], 122), (['GET', 'GET'], 123), (['PROPFIND'], 123)):
            reads = tool.Download(None, ARTIFACT, 'fixture')

            def consume():
                self.assertEqual(reads.allowed, 'GET')
                reads.calls.extend(calls)
                reads.sent = sent

            with self.subTest(calls=calls, sent=sent), self.assertRaises(Failure):
                reads.consume_get(consume)
            self.assertIsNone(reads.allowed)
        reads = tool.Download(None, ARTIFACT, 'fixture')
        with self.assertRaises(KeyboardInterrupt):
            reads.consume_get(Mock(side_effect=KeyboardInterrupt))
        self.assertIsNone(reads.allowed)
        reads.calls.append('GET')  # Idle traffic must not satisfy the next job.
        with self.assertRaisesRegex(Failure, 'unexpected_read'):
            reads.consume_get(lambda: self.fail('must not claim'))


class WebFlow(unittest.TestCase):
    """Real admin dispatcher and queue, with in-memory HTTP streams and a fake consumer."""
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.path = Path(temp.name) / 'controller.sqlite3'
        store.init(self.path)
        self.uuid, self.new = str(uuid4()), str(uuid4())
        self.reads = tool.Download(None, ARTIFACT, 'fixture')
        with store.connect(self.path, True) as db:
            administrators._insert(db, 'owner', administrators.DUMMY_HASH, False, ['backup'])
            actor = administrators.account(db, 'owner')
            self.server = SimpleNamespace(path=self.path, demo=False, lock=threading.Lock(),
                                          sessions={'offline': (store.now() + 3600, actor['id'], actor['revision'])})
            self.token = store.enroll(db, store.issue(db, 'fixture'))
            row = dict(project='default', name='scratch', uuid=self.uuid, status='Running', ban=False, ban_capable=False)
            store.report(db, self.token, dict(sampled=store.now(), version='test', arch='test', instances=[row]))
            backup.claim(db, self.token, {'ready': True})
            data = dict(id=1, target='default/scratch', confirm='default/scratch', uuid=self.uuid, allow_stop=True)
            self.source = backup.enqueue(db, data)['id']
            backup.claim(db, self.token, {'ready': True})
            self.done = dict(id=self.source, status='succeeded', error=None, artifact=ARTIFACT)
            backup.result(db, self.token, self.done)
            revision = db.execute('SELECT management_revision FROM nodes').fetchone()[0]
            self.running = dict(data, node_revision=revision)
        self.windows = []
        self.tamper = {}

    def request(self, route, data, *, authenticated=True, expect=200):
        handler = object.__new__(Handler)
        handler.server, handler.client_address = self.server, ('127.0.0.1', 10000)
        handler.path, handler.command = '/api/v1/' + route, 'POST'
        body = json.dumps(data).encode()
        handler.rfile, handler.headers = io.BytesIO(body), Message()
        handler.headers['Host'] = '127.0.0.1'
        handler.headers['Origin'] = 'http://127.0.0.1'
        handler.headers['X-Audit'] = '1'
        handler.headers['Content-Length'] = str(len(body))
        handler.headers['Content-Type'] = 'application/json'
        if authenticated:
            handler.headers['Cookie'] = 'ia=offline'
        responses = []
        handler.send = lambda result, status=200: responses.append((result, status))
        handler.handle_api()
        (result, status), = responses
        self.assertEqual(status, expect, route)
        if route == 'restore/history' and result['rows']:
            result['rows'][0].update(self.tamper)
        return result

    def worker_once(self):
        self.windows.append(self.reads.allowed)
        with store.connect(self.path, True) as db:
            job = restore.claim(db, self.token, dict(ready=True, project=tool.PROJECT, pool=tool.POOL))['job']
            if job is None:
                self.assertIsNone(self.reads.allowed)
                return
            self.assertEqual(self.reads.allowed, 'GET')
            self.assertEqual(job['artifact'], ARTIFACT)
            self.reads.calls.append('GET')
            self.reads.sent = self.reads.size
            restore.result(db, self.token, dict(id=job['id'], status='succeeded', error=None, uuid=self.new))

    def exercise(self):
        return tool._exercise(self, self.running, self.done, NAME, self.reads, self.worker_once, POLICY)

    def test_web_request_claim_and_matching_receipt(self):
        job, uuid = self.exercise()
        self.assertEqual(self.windows, [None, 'GET'])
        self.assertEqual((job.source_job, job.source_uuid, job.name, uuid), (self.source, self.uuid, NAME, self.new))

    def test_success_with_another_source_is_not_accepted(self):
        self.tamper['source_job'] = str(uuid4())
        with self.assertRaisesRegex(Failure, 'receipt_mismatch'):
            self.exercise()

    def test_source_uuid_is_not_a_new_copy(self):
        self.tamper['uuid'] = self.uuid
        with self.assertRaisesRegex(Failure, 'receipt_mismatch'):
            self.exercise()


class QuarantineCleanup(unittest.TestCase):
    def setUp(self):
        self.uuid = str(uuid4())
        self.job = engine.parse_job(dict(id=str(uuid4()), source_job=str(uuid4()), source_uuid=str(uuid4()),
                                         target=tool.PROJECT + '/' + NAME, artifact=ARTIFACT), POLICY)
        self.fixture = Mock()
        self.fixture.pid.return_value = 42
        self.fixture.isolated.return_value = {'status': 'Running'}
        self.parent, self.snapshot = self.row(NAME, self.uuid), self.row(SNAP, str(uuid4()))
        self.fixture.cli.query.side_effect = lambda path: [self.snapshot if '/snapshots?' in path else self.parent]

    @staticmethod
    def row(name, uuid):
        config = engine.SAFE_CONFIG | {'volatile.uuid': uuid}
        disk = dict(type='disk', path='/', pool=tool.POOL, size=str(tool.DISK))
        return dict(name=name, project=tool.PROJECT, type='container', status='Stopped', status_code=102,
                    profiles=[], ephemeral=False, stateful=False, config=config, expanded_config=dict(config),
                    devices={'root': disk}, expanded_devices={'root': dict(disk)})

    def clean(self, marker=b'fixture'):
        with patch.object(tool, '_marker', return_value=marker), \
                patch.object(tool.native, 'snapshot_names', return_value={SNAP}):
            tool._verify_and_clean(self.fixture, POLICY, self.job, self.uuid, {SNAP}, b'fixture', 42)

    def test_only_confirmed_stopped_copy_deleted_and_empty_project_rechecked(self):
        self.clean()
        self.fixture.incus.assert_called_once_with('delete', 'local:' + NAME, '--project', tool.PROJECT)
        self.assertEqual(self.fixture.cli.verify_environment.call_args_list,
                         [call(POLICY, require_empty=False), call(POLICY, require_empty=False), call(POLICY)])

    def test_wrong_marker_or_changed_identity_never_deleted(self):
        with self.assertRaisesRegex(Failure, 'marker_mismatch'):
            self.clean(b'other')
        other = self.row(NAME, str(uuid4()))
        self.fixture.cli.query.side_effect = [[self.parent], [self.snapshot], [other]]
        with self.assertRaises(engine.RestoreError):
            self.clean()
        self.fixture.incus.assert_not_called()

    def test_unprotected_snapshot_or_wrong_disk_never_deleted(self):
        self.snapshot['expanded_config']['security.protection.start'] = 'false'
        with self.assertRaises(engine.RestoreError):
            self.clean()
        self.snapshot = self.row(SNAP, str(uuid4()))
        self.parent['devices']['root']['size'] = '1GiB'
        with self.assertRaises(engine.RestoreError):
            self.clean()
        self.fixture.incus.assert_not_called()

    def test_source_config_or_changed_running_source_never_deleted(self):
        self.snapshot['config'][tool.native.OWNER_KEY] = 'unexpected'
        with self.assertRaisesRegex(Failure, 'source_config_survived'):
            self.clean()
        self.snapshot = self.row(SNAP, str(uuid4()))
        self.fixture.pid.return_value = 43
        with self.assertRaisesRegex(Failure, 'source_changed'):
            self.clean()
        self.fixture.incus.assert_not_called()
