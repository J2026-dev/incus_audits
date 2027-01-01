"""Independent updater acceptance: synthetic inputs and temporary files only.

No network, credentials, services, Docker daemon or installation paths are used.
POSIX ownership is modeled explicitly so the guards also run on Windows.
"""
from contextlib import contextmanager
import io
import json
import os
import shutil
import sys
from pathlib import Path
import stat
import subprocess
import tarfile
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

import agent

import agent_update as update


OLD = 'a' * 40
NEW = 'b' * 40
OLD_IMAGE = 'sha256:' + 'c' * 64
OPT_IN = dict(version=1, enabled=True, series='0.12')
OLD_CODE = "VERSION = '0.12.0'\n# original runtime\n"
NEW_CODE = "VERSION = '0.12.1'\n# candidate runtime\n"


def state(status):
    return dict(version=1, status=status, checked_at=1,
                from_revision=OLD, to_revision=NEW)


class Isolated(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory())).resolve()
        for name, relative in (('BASE', 'runtime'), ('CONF', 'conf'),
                               ('SOURCE', 'checkout'), ('STATE_DIR', 'state'),
                               ('WRAPPER', 'bin/iaudit'), ('UNITS', 'units')):
            target = self.root / relative
            (target.parent if name == 'WRAPPER' else target).mkdir(parents=True, exist_ok=True)
            self.mock(update, name, target)
        self.process = self.mock(update.subprocess, 'Popen',
                                 side_effect=AssertionError('real processes forbidden'))

    def mock(self, obj, name, *args, **kwargs):
        return self.enterContext(patch.object(obj, name, *args, **kwargs))


class VersionAndCompatibility(Isolated):
    def setUp(self):
        super().setUp()
        self.candidate = self.root / 'candidate'
        (self.candidate / 'deploy').mkdir(parents=True)
        (self.candidate / 'agent.py').write_text(NEW_CODE, encoding='utf-8')
        (self.candidate / 'agent_update.py').write_text('AUTO_UPDATE_API = 2\n', encoding='utf-8')
        (self.candidate / 'deploy/install.sh').write_text('# begin-install --maintenance-lock-fd 9\n', encoding='utf-8')
        self.mock(update, '_read', return_value=OLD_CODE.encode())

    def test_version_and_api_are_read_without_executing_candidate(self):
        source = NEW_CODE + "raise RuntimeError('candidate must never execute')\n"
        self.assertEqual(update.version_from_source(source), (0, 12, 1))
        (self.candidate / 'agent.py').write_text(source, encoding='utf-8')
        (self.candidate / 'agent_update.py').write_text(
            "AUTO_UPDATE_API = 2\nraise RuntimeError('no imports')\n", encoding='utf-8')
        self.assertTrue(update._supported(self.candidate, '0.12'))
        self.process.assert_not_called()

    def test_missing_ambiguous_or_computed_version_is_rejected(self):
        for source in ('', 'VERSION = make_version()', 'VERSION = True',
                       "VERSION = '0.12'", "VERSION = '0.12.1-rc1'",
                       "VERSION = '0.12.1'\nVERSION = '0.12.2'", 'VERSION = ('):
            with self.subTest(source=source), self.assertRaises(update.UpdateError):
                update.version_from_source(source)

    def test_only_same_series_without_patch_downgrade_is_compatible(self):
        self.mock(update, '_read', return_value=b"VERSION = '0.12.3'\n")
        for version, allowed in (('0.12.2', False), ('0.12.3', True),
                                 ('0.12.4', True), ('0.13.0', False), ('1.12.3', False)):
            with self.subTest(version=version):
                (self.candidate / 'agent.py').write_text(f'VERSION = {version!r}\n', encoding='utf-8')
                self.assertIs(update._supported(self.candidate, '0.12'), allowed)
        self.assertFalse(update._supported(self.candidate, '0.11'))

    def test_api_marker_requires_exact_integer_and_installer_support(self):
        for marker in ('True', '1', "'2'"):
            with self.subTest(marker=marker):
                (self.candidate / 'agent_update.py').write_text(f'AUTO_UPDATE_API = {marker}\n', encoding='utf-8')
                self.assertFalse(update._supported(self.candidate, '0.12'))
        (self.candidate / 'agent_update.py').write_text('AUTO_UPDATE_API = 2\n', encoding='utf-8')
        (self.candidate / 'deploy/install.sh').write_text('# older installer\n', encoding='utf-8')
        self.assertFalse(update._supported(self.candidate, '0.12'))


class SourceBoundary(Isolated):
    def setUp(self):
        super().setUp()
        self.read = self.mock(update, '_read', return_value=str(update.SOURCE).encode())
        self.tree = self.mock(update, 'secure_tree')
        self.safe = self.mock(update, '_safe', side_effect=lambda path, **kw: Path(path))
        self.answers = {
            ('remote', 'get-url', '--all', 'origin'): update.REPOSITORY + '\n',
            ('branch', '--show-current'): 'main\n',
            ('status', '--porcelain'): '',
            ('config', '--local', '--no-includes', '--list'): (
                'core.repositoryformatversion=0\ncore.filemode=true\ncore.bare=false\n'
                'core.logallrefupdates=true\nremote.origin.url=' + update.REPOSITORY + '\n'
                'remote.origin.fetch=+refs/heads/*:refs/remotes/origin/*\n'
                'branch.main.remote=origin\nbranch.main.merge=refs/heads/main\n'),
            ('fetch', '--no-tags', '--no-recurse-submodules', 'origin', 'refs/heads/main'): '',
            ('rev-parse', '--verify', 'FETCH_HEAD^{commit}'): NEW + '\n',
            ('merge-base', '--is-ancestor', OLD, NEW): '',
            ('merge-base', '--is-ancestor', 'HEAD', NEW): '',
        }
        self.real_git = update._git
        self.git = self.mock(update, '_git', side_effect=self.git_answer)

    def git_answer(self, *args, **kwargs):
        answer = self.answers[args]
        if isinstance(answer, Exception):
            raise answer
        return answer

    def assert_no_fetch(self):
        self.assertFalse(any(call.args[0] == 'fetch' for call in self.git.call_args_list))

    def test_source_marker_and_tree_must_be_trusted_before_git(self):
        self.read.return_value = b'/unrelated/checkout'
        with self.assertRaises(update.UpdateError):
            update.source_candidate(OLD)
        self.git.assert_not_called()
        self.read.return_value = str(update.SOURCE).encode()
        self.tree.side_effect = update.UpdateError('unsafe_local_path')
        with self.assertRaises(update.UpdateError):
            update.source_candidate(OLD)
        self.git.assert_not_called()

    def test_wrong_origin_branch_or_dirty_checkout_cannot_fetch(self):
        cases = ((('remote', 'get-url', '--all', 'origin'), 'https://example.invalid/repo.git'),
                 (('remote', 'get-url', '--all', 'origin'), update.REPOSITORY + '\nhttps://example.invalid/other'),
                 (('branch', '--show-current'), 'development'),
                 (('status', '--porcelain'), ' M agent.py'))
        for key, answer in cases:
            with self.subTest(key=key, answer=answer):
                previous = self.answers[key]
                self.answers[key] = answer
                self.git.reset_mock()
                with self.assertRaises(update.UpdateError):
                    update.source_candidate(OLD)
                self.assert_no_fetch()
                self.answers[key] = previous

    def test_local_config_is_an_allowlist_not_a_denylist(self):
        key = ('config', '--local', '--no-includes', '--list')
        original = self.answers[key]
        for setting in ('include.path=/unused', 'url.https://example.invalid/.insteadof=https://github.com/',
                        'http.sslverify=false', 'filter.example.clean=unused',
                        'extensions.worktreeconfig=true', 'core.hookspath=/unused',
                        'remote.unexpected.url=https://example.invalid/repo.git', 'unknown.option=true'):
            with self.subTest(setting=setting):
                self.answers[key] = original + setting + '\n'
                self.git.reset_mock()
                with self.assertRaises(update.UpdateError):
                    update.source_candidate(OLD)
                # Reject before remote/branch/status can consume local config.
                self.git.assert_called_once_with(*key, output=True)
                self.assert_no_fetch()

    def test_candidate_is_immutable_and_descends_from_installed_and_source_head(self):
        self.assertEqual(update.source_candidate(OLD), NEW)
        args = [call.args for call in self.git.call_args_list]
        self.assertEqual(args[0], ('config', '--local', '--no-includes', '--list'))
        self.assertLess(args.index(('fetch', '--no-tags', '--no-recurse-submodules', 'origin', 'refs/heads/main')),
                        args.index(('rev-parse', '--verify', 'FETCH_HEAD^{commit}')))
        self.assertEqual(args[-2:], [('merge-base', '--is-ancestor', OLD, NEW),
                                     ('merge-base', '--is-ancestor', 'HEAD', NEW)])

    def test_invalid_revision_or_either_failed_ancestry_check_is_rejected(self):
        key = ('rev-parse', '--verify', 'FETCH_HEAD^{commit}')
        for revision in ('main', 'b' * 39, 'B' * 40, NEW + '\n' + OLD):
            with self.subTest(revision=revision):
                self.answers[key] = revision
                with self.assertRaises(update.UpdateError):
                    update.source_candidate(OLD)
        self.answers[key] = NEW
        for ancestor in (OLD, 'HEAD'):
            key = ('merge-base', '--is-ancestor', ancestor, NEW)
            self.answers[key] = update.UpdateError('command_failed')
            with self.subTest(ancestor=ancestor), self.assertRaises(update.UpdateError):
                update.source_candidate(OLD)
            self.answers[key] = ''

    def test_git_wrapper_disables_external_helpers_and_redirects(self):
        execute = self.mock(update, '_exec', return_value='')
        self.real_git('status', '--porcelain', output=True)
        command = execute.call_args.args[0]
        for setting in ('core.hooksPath=/dev/null', 'core.fsmonitor=false', 'submodule.recurse=false',
                        'http.followRedirects=false', 'http.sslVerify=true', 'credential.helper=',
                        'protocol.allow=never', 'protocol.https.allow=always'):
            self.assertIn(setting, command)
        self.assertEqual(command[-4:], ['-C', str(update.SOURCE), 'status', '--porcelain'])


class EnvironmentBoundary(Isolated):
    def setUp(self):
        super().setUp()
        (update.CONF / 'agent-socket.env').write_bytes(b'fixture only')
        self.read = self.mock(update, '_read', return_value=b'IA_INCUS_SOCKET=/run/test-incus/unix.socket\n')

    def test_only_fixed_environment_and_local_socket_reach_child(self):
        synthetic = dict(PATH='/untrusted/bin', TOKEN='synthetic-token', HTTPS_PROXY='https://proxy.invalid',
                         GIT_CONFIG_COUNT='1', GIT_ASKPASS='/unused/helper',
                         PYTHONPATH='/unused', INCUS_SOCKET='/untrusted/socket', IA_CONF='/untrusted/conf')
        with patch.dict(os.environ, synthetic, clear=True):
            result = update._environment()
        self.assertEqual(result['IA_INCUS_SOCKET'], '/run/test-incus/unix.socket')
        self.assertEqual(result['IA_CONF'], str(update.CONF))
        self.assertEqual(result['GIT_CONFIG_NOSYSTEM'], '1')
        self.assertEqual(result['GIT_CONFIG_GLOBAL'], '/dev/null')
        self.assertEqual(result['GIT_TERMINAL_PROMPT'], '0')
        self.assertEqual(result['PATH'], '/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin')
        self.assertEqual(set(result), {'PATH', 'HOME', 'LANG', 'GIT_CONFIG_NOSYSTEM', 'GIT_CONFIG_GLOBAL',
                                       'GIT_TERMINAL_PROMPT', 'PYTHONDONTWRITEBYTECODE', 'IA_CONF', 'IA_INCUS_SOCKET'})

    def test_multiple_relative_or_malformed_socket_settings_are_rejected(self):
        for value in (b'IA_INCUS_SOCKET=relative', b'INCUS_SOCKET=/run/test.sock',
                      b'IA_INCUS_SOCKET=/run/a\nIA_INCUS_SOCKET=/run/b',
                      b'IA_INCUS_SOCKET=/run/a\x00', b'IA_INCUS_SOCKET=/run/a\nEXTRA=value'):
            with self.subTest(value=value), self.assertRaises(update.UpdateError):
                self.read.return_value = value
                update._environment()


class ArchiveBoundary(Isolated):
    def extract(self, members):
        archive = self.root / 'source.tar'
        destination = self.root / 'extracted'
        destination.mkdir(exist_ok=True)
        with tarfile.open(archive, 'w') as stream:
            for name, kind, content in members:
                member = tarfile.TarInfo(name)
                member.type = kind
                if kind == tarfile.REGTYPE:
                    member.size = len(content)
                    stream.addfile(member, io.BytesIO(content))
                else:
                    member.linkname = 'unused-target'
                    stream.addfile(member)
        update.safe_extract(archive, destination)
        return destination

    def test_regular_git_archive_extracts_without_extractall(self):
        self.mock(tarfile.TarFile, 'extractall', side_effect=AssertionError('extractall forbidden'))
        destination = self.extract([('deploy', tarfile.DIRTYPE, b''),
                                    ('deploy/install.sh', tarfile.REGTYPE, b'installer fixture'),
                                    ('agent.py', tarfile.REGTYPE, NEW_CODE.encode())])
        self.assertEqual((destination / 'agent.py').read_bytes(), NEW_CODE.encode())
        self.assertEqual((destination / 'deploy/install.sh').read_bytes(), b'installer fixture')

    def test_traversal_absolute_and_backslash_paths_are_rejected(self):
        for name in ('../outside', 'nested/../../outside', '/absolute', 'nested\\outside'):
            with self.subTest(name=name), self.assertRaises(update.UpdateError):
                self.extract([(name, tarfile.REGTYPE, b'fixture')])
        self.assertFalse((self.root / 'outside').exists())

    def test_symbolic_hard_links_and_special_files_are_rejected(self):
        for kind in (tarfile.SYMTYPE, tarfile.LNKTYPE, tarfile.FIFOTYPE, tarfile.CHRTYPE, tarfile.BLKTYPE):
            with self.subTest(kind=kind), self.assertRaises(update.UpdateError):
                self.extract([('entry', kind, b'')])

    def test_duplicate_normalized_paths_are_rejected(self):
        with self.assertRaises(update.UpdateError):
            self.extract([('agent.py', tarfile.REGTYPE, b'first'),
                          ('./agent.py', tarfile.REGTYPE, b'second')])
        self.assertEqual((self.root / 'extracted/agent.py').read_bytes(), b'first')

    def test_archive_expansion_size_is_bounded(self):
        self.mock(update, 'MAX_SOURCE', 8)
        with self.assertRaises(update.UpdateError):
            self.extract([('agent.py', tarfile.REGTYPE, b'123456789')])
        self.assertFalse((self.root / 'extracted/agent.py').exists())

    def test_git_tree_links_submodules_and_oversized_blobs_are_rejected_before_archive(self):
        stage = self.root / 'stage'
        stage.mkdir()
        git = self.mock(update, '_git')
        for row in (f'120000 blob {NEW} 8\tlink\0', f'160000 commit {NEW} -\tsubmodule\0',
                    f'100644 blob {NEW} {update.MAX_SOURCE + 1}\tlarge\0'):
            with self.subTest(row=row), self.assertRaises(update.UpdateError):
                git.return_value = row
                git.reset_mock()
                update.export_candidate(NEW, stage)
            self.assertEqual(git.call_count, 1)
            self.assertFalse((stage / 'source.tar').exists())


class LocalPathBoundary(Isolated):
    def modeled_path(self, *, mode=stat.S_IFREG | 0o600, uid=0, links=1,
                     parent_mode=stat.S_IFDIR | 0o755, parent_uid=0, redirected=False):
        path, parent = Mock(), Mock()
        path.lstat.return_value = SimpleNamespace(st_mode=mode, st_uid=uid, st_nlink=links)
        path.resolve.return_value = object() if redirected else path
        path.parents = (parent,)
        parent.lstat.return_value = SimpleNamespace(st_mode=parent_mode, st_uid=parent_uid)
        self.mock(update, 'Path', return_value=path)
        return path

    def test_safe_rejects_symlink_hardlink_nonroot_and_writable_leaf(self):
        for changes in (dict(mode=stat.S_IFLNK | 0o777), dict(links=2), dict(uid=123),
                        dict(mode=stat.S_IFREG | 0o620), dict(mode=stat.S_IFIFO | 0o600),
                        dict(redirected=True)):
            with self.subTest(changes=changes), self.assertRaises(update.UpdateError):
                update._safe(self.modeled_path(**changes), private=True)

    def test_safe_rejects_writable_nonroot_or_non_directory_parent(self):
        for changes in (dict(parent_mode=stat.S_IFDIR | 0o1777), dict(parent_uid=123),
                        dict(parent_mode=stat.S_IFREG | 0o600)):
            with self.subTest(changes=changes), self.assertRaises(update.UpdateError):
                update._safe(self.modeled_path(**changes), private=True)

    def test_private_file_and_directory_modes_are_exact(self):
        for directory, mode in ((False, stat.S_IFREG | 0o600), (True, stat.S_IFDIR | 0o700)):
            path = self.modeled_path(mode=mode)
            self.assertIs(update._safe(path, directory=directory, private=True), path)
        for directory, mode in ((False, stat.S_IFREG | 0o644), (True, stat.S_IFDIR | 0o755)):
            with self.subTest(directory=directory), self.assertRaises(update.UpdateError):
                update._safe(self.modeled_path(mode=mode), directory=directory, private=True)

    def test_secure_tree_checks_nested_paths_and_enforces_size_and_count(self):
        folder = self.root / 'tree'
        (folder / 'nested').mkdir(parents=True)
        (folder / 'nested/first').write_bytes(b'1234')
        (folder / 'second').write_bytes(b'5678')
        safe = self.mock(update, '_safe', side_effect=lambda path, **kw: Path(path))
        update.secure_tree(folder, max_bytes=8, max_files=2)
        self.assertIn(folder / 'nested', [call.args[0] for call in safe.call_args_list])
        for bounds in (dict(max_bytes=7, max_files=2), dict(max_bytes=8, max_files=1)):
            with self.subTest(bounds=bounds), self.assertRaises(update.UpdateError):
                update.secure_tree(folder, **bounds)

    def test_atomic_rollback_accepts_only_a_shared_device_for_all_four_paths(self):
        backup = update.STATE_DIR / 'rollback'
        paths = (update.BASE, update.BASE.parent, backup, backup / 'runtime')
        with patch.object(Path, 'stat', autospec=True,
                          return_value=SimpleNamespace(st_dev=7)) as info:
            update.ensure_atomic_rollback(backup)
        self.assertEqual({call.args[0] for call in info.call_args_list}, set(paths))

    def test_atomic_rollback_rejects_each_cross_device_path(self):
        backup = update.STATE_DIR / 'rollback'
        paths = (update.BASE, update.BASE.parent, backup, backup / 'runtime')
        for different in paths:
            devices = {path: 8 if path == different else 7 for path in paths}
            with self.subTest(different=different), \
                 patch.object(Path, 'stat', autospec=True,
                              side_effect=lambda path: SimpleNamespace(st_dev=devices[path])), \
                 self.assertRaisesRegex(update.UpdateError, '^atomic_rollback_unavailable$'):
                update.ensure_atomic_rollback(backup)


class PipelineAcceptance(Isolated):
    """Run the real state machine, snapshots and rollback on temporary runtime files."""
    def setUp(self):
        super().setUp()
        self.config, self.saved_state = dict(OPT_IN), None
        self.events, self.writes = [], []
        self.locked = False
        self.on_lock = lambda: None
        self.preflight_error = self.installer_error = self.probe_error = None
        self.fail_progress_write = False
        (update.BASE / 'deploy').mkdir()
        (update.BASE / 'agent.py').write_text(OLD_CODE, encoding='utf-8')
        (update.BASE / 'compose.agent.yaml').write_text('old compose', encoding='utf-8')
        (update.BASE / 'compose.agent.inspection.yaml').write_text('old inspection', encoding='utf-8')
        update.WRAPPER.write_text('old wrapper', encoding='utf-8')
        (update.UNITS / update.AGENT_UNIT).write_text('old unit', encoding='utf-8')
        self.candidate = self.root / 'candidate'
        (self.candidate / 'deploy').mkdir(parents=True)
        (self.candidate / 'agent.py').write_text(NEW_CODE, encoding='utf-8')
        (self.candidate / 'agent_update.py').write_text('AUTO_UPDATE_API = 2\n', encoding='utf-8')
        (self.candidate / 'deploy/install.sh').write_text('# begin-install --maintenance-lock-fd 9\n', encoding='utf-8')
        self.mock(update, '_safe', side_effect=lambda path, **kw: Path(path))
        self.mock(update, 'read_config', side_effect=lambda: dict(self.config) if self.config else None)
        self.mock(update, 'read_state', side_effect=lambda: dict(self.saved_state) if self.saved_state else None)
        self.mock(update, 'write_private', side_effect=self.persist)
        self.lock = self.mock(update, 'maintenance_lock', side_effect=self.lock_context)
        self.mode = self.mock(update, '_mode', return_value='native')
        self.pair = dict(url='https://controller.invalid', token='synthetic-only-token', allow_inspection=False)
        self.mock(agent, 'read_private_sampler_json', return_value=self.pair)
        self.mock(agent, 'pairing_fingerprint', return_value='synthetic-pair')
        self.control = Mock(return_value=True)
        self.mock(update, '_agent_dependencies', return_value=(agent, self.control))
        self.mock(update, '_sync')
        self.real_service_state = update.service_state
        self.service = self.mock(update, 'service_state', return_value='enabled')
        self.revision = self.mock(update, 'installed_revision', return_value=OLD)
        self.source = self.mock(update, 'source_candidate', return_value=NEW)
        self.mock(update, '_read', return_value=OLD_CODE.encode())
        self.export = self.mock(update, 'export_candidate', return_value=self.candidate)
        self.digest = self.mock(update, 'configuration_digest', return_value='f' * 64)
        self.execute = self.mock(update, '_exec', side_effect=self.command)

    @contextmanager
    def lock_context(self, inherited=None):
        self.on_lock()
        self.locked = True
        self.events.append('lock')
        try:
            yield 9
        finally:
            self.events.append('unlock')
            self.locked = False

    def persist(self, path, value):
        self.writes.append((path, value))
        if path.name == 'agent-auto-update-state.json':
            record = json.loads(value)
            if self.fail_progress_write and record['status'] == 'in_progress':
                raise OSError('synthetic state write failure')
            self.saved_state = record
            self.events.append(record['status'])
        elif path.name == 'installed-revision':
            self.events.append('revision:' + value.decode().strip())

    def command(self, args, **kwargs):
        self.assertTrue(self.locked, 'commands must remain inside the maintenance lock')
        if args[0] == 'bash':
            self.assertEqual(self.saved_state['phase'], 'prepared')
            self.assertEqual(kwargs['pass_fds'], (9,))
            self.assertEqual(args[2:], ['--upgrade', self.mode.return_value,
                                        '--maintenance-lock-fd', '9', '--unattended-update'])
            self.assertEqual(kwargs['cwd'], self.candidate)
            self.assertEqual((update.STATE_DIR / 'rollback/runtime/agent.py').read_text(encoding='utf-8'), OLD_CODE)
            if self.preflight_error:
                raise self.preflight_error
            update.begin_install()
            self.events.append('installer')
            (update.BASE / 'agent.py').write_text(NEW_CODE, encoding='utf-8')
            update.WRAPPER.write_text('candidate wrapper', encoding='utf-8')
            (update.UNITS / update.AGENT_UNIT).write_text('candidate unit', encoding='utf-8')
            (update.UNITS / update.TIMER).write_text('new unit', encoding='utf-8')
            if self.installer_error:
                raise self.installer_error
        elif args == [str(update.WRAPPER), 'probe']:
            self.events.append('probe')
            if self.probe_error:
                raise self.probe_error
        elif args[:2] == ['systemctl', 'daemon-reload']:
            self.assert_old_runtime()
            self.events.append('rollback')
        return ''

    def assert_old_runtime(self):
        self.assertEqual((update.BASE / 'agent.py').read_text(encoding='utf-8'), OLD_CODE)
        self.assertEqual(update.WRAPPER.read_text(encoding='utf-8'), 'old wrapper')
        self.assertEqual((update.UNITS / update.AGENT_UNIT).read_text(encoding='utf-8'), 'old unit')
        self.assertFalse((update.UNITS / update.TIMER).exists())

    def assert_no_install(self):
        self.execute.assert_not_called()
        self.assert_old_runtime()

    def test_disabled_missing_or_busy_opt_in_cannot_modify_installation(self):
        for config in (None, dict(OPT_IN, enabled=False)):
            with self.subTest(config=config):
                self.config = config
                self.assertEqual(update.run_once(), 0)
        self.assertEqual(self.lock.call_count, 2)
        self.config = dict(OPT_IN)

        @contextmanager
        def busy():
            raise update.Busy('maintenance_busy')
            yield

        self.lock.side_effect = busy
        self.assertEqual(update.run_once(), 0)
        self.assertEqual(self.writes, [])
        # Another updater may legitimately be holding the lock with in_progress.
        # Do not relabel its state as a crash until we can acquire that lock.
        self.saved_state = state('in_progress')
        self.assertEqual(update.run_once(), 0)
        self.assertEqual(self.writes, [])
        self.assertEqual(self.saved_state['status'], 'in_progress')
        self.assert_no_install()

    def test_control_or_auto_ban_permission_defers_without_revoking_it(self):
        self.control.return_value = False
        self.assertEqual(update.run_once(), 0)
        self.assertEqual(self.saved_state['status'], 'deferred_control')
        self.control.assert_called_once_with(update.CONF / 'sampler/agent.json')
        self.service.assert_not_called()
        self.source.assert_not_called()
        self.assert_no_install()

    def test_unresolved_restore_fuse_defers_without_fetch_or_clearing_it(self):
        fuse = update.CONF / 'remote-restore-pending.json'
        fuse.write_text('{"phase":"claim"}', encoding='utf-8')
        self.assertEqual(update.run_once(), 0)
        self.assertEqual(self.saved_state['status'], 'deferred_busy')
        self.source.assert_not_called()
        self.assertEqual(fuse.read_text(encoding='utf-8'), '{"phase":"claim"}')
        self.assert_no_install()

    def test_stopped_or_unknown_service_defers_before_fetch(self):
        for error in (update.UpdateError('agent_not_running'), OSError('synthetic failure'),
                      subprocess.TimeoutExpired('synthetic-only', 1)):
            with self.subTest(error=type(error).__name__):
                self.service.side_effect = error
                self.assertEqual(update.run_once(), 0)
                self.assertEqual(self.saved_state['status'], 'deferred_stopped')
        self.source.assert_not_called()
        self.assert_no_install()

    def test_native_active_but_disabled_defers_before_fetch_or_install(self):
        self.service.side_effect = self.real_service_state

        def active_but_disabled(args, **kwargs):
            if args[:2] == ['systemctl', 'is-active']:
                return ''
            if args[:2] == ['systemctl', 'show']:
                return 'disabled\n'
            return self.command(args, **kwargs)

        self.execute.side_effect = active_but_disabled
        self.assertEqual(update.run_once(), 0)
        self.assertEqual(self.saved_state['status'], 'deferred_stopped')
        self.source.assert_not_called()
        self.assertFalse(any(call.args[0][0] == 'bash' for call in self.execute.call_args_list))
        self.assert_old_runtime()

    def test_failed_states_block_and_crashed_in_progress_requires_review(self):
        for status in ('update_failed', 'rollback_failed', 'needs_review'):
            with self.subTest(status=status):
                self.saved_state = state(status)
                self.assertEqual(update.run_once(), 1)
                self.assertEqual(self.saved_state['status'], status)
        self.saved_state = state('in_progress')
        self.assertEqual(update.run_once(), 1)
        self.assertEqual(self.saved_state['status'], 'needs_review')
        self.source.assert_not_called()
        self.assert_no_install()

    def test_disable_winning_lock_is_rechecked_before_any_pipeline_work(self):
        self.on_lock = lambda: self.config.update(enabled=False)
        self.assertEqual(update.run_once(), 0)
        self.source.assert_not_called()
        self.assert_no_install()

    def test_failure_winning_lock_is_rechecked_before_any_pipeline_work(self):
        self.on_lock = lambda: setattr(self, 'saved_state', state('update_failed'))
        self.assertEqual(update.run_once(), 1)
        self.source.assert_not_called()
        self.assert_no_install()

    def test_source_unavailable_is_retryable_without_install_side_effects(self):
        self.source.side_effect = [update.UpdateError('command_failed'), NEW]
        self.assertEqual(update.run_once(), 0)
        self.assertEqual(self.saved_state['status'], 'source_unavailable')
        self.assert_no_install()
        self.assertEqual(update.run_once(), 0)
        self.assertEqual(self.saved_state['status'], 'updated')

    def test_unknown_revision_does_not_fetch_or_claim_current(self):
        self.revision.side_effect = update.UpdateError('unknown_installed_revision')
        self.assertEqual(update.run_once(), 0)
        self.assertEqual(self.saved_state['status'], 'unknown_installed_revision')
        self.assertIsNone(update.status()['installed_revision'])
        self.saved_state = state('current')  # Stale pre-offline-install success.
        self.assertIsNone(update.status()['state'])
        self.source.assert_not_called()
        self.assert_no_install()

    def test_rejected_preflight_never_recreates_or_changes_installed_files(self):
        self.mode.return_value = 'docker'
        self.service.return_value = OLD_IMAGE
        self.preflight_error = update.UpdateError('command_failed')
        self.assertEqual(update.run_once(), 0)
        self.assertEqual(self.saved_state['status'], 'deferred_preflight')
        self.assertEqual([call.args[0][0] for call in self.execute.call_args_list], ['bash'])
        self.assertEqual(self.writes[-1][0].name, 'agent-auto-update-state.json')
        self.assertNotIn('revision:unknown', self.events)
        self.assert_old_runtime()

    def test_interruption_before_or_after_either_rename_resumes_files_only(self):
        self.installer_error = update.UpdateError('synthetic installer failure')
        original_replace = os.replace
        for stop in ('before-first', 'between', 'after-second', 'during-unit-copy'):
            with self.subTest(stop=stop):
                self.saved_state = None
                self.execute.reset_mock()
                self.source.reset_mock()
                cut = dict(before_first='failed-runtime', between='runtime',
                           after_second=update.WRAPPER.name, during_unit_copy=update.AGENT_UNIT)[stop.replace('-', '_')]

                def interrupt(source, dest):
                    if Path(dest).name == cut:
                        raise OSError('synthetic crash')
                    return original_replace(source, dest)

                with patch.object(update.os, 'replace', side_effect=interrupt), self.assertRaises(OSError):
                    update.run_once()
                self.assertEqual(self.saved_state['phase'], 'restoring_files')
                self.assertEqual(not update.BASE.exists(), stop == 'between')
                self.assertIsNone(update.status()['installed_revision'])
                if stop == 'between':
                    with self.assertRaisesRegex(update.UpdateError, 'file_recovery_required'):
                        update.check_manual_install()
                self.execute.reset_mock()
                self.source.reset_mock()
                with patch.object(update, 'read_config', side_effect=AssertionError('no consent needed to recover')):
                    self.assertEqual(update.run_once(worker=Mock(side_effect=AssertionError('no worker'))), 1)
                self.assert_old_runtime()
                self.assertEqual(self.saved_state['status'], 'needs_review')
                self.assertEqual(update.run_once(), 1)
                self.execute.assert_not_called()
                self.source.assert_not_called()

    def test_interrupted_installer_or_service_phase_is_never_replayed(self):
        for phase in ('prepared', 'installing', 'restoring_service'):
            with self.subTest(phase=phase):
                self.writes.clear()
                self.saved_state = dict(state('in_progress'), version=2, phase=phase,
                                        config_digest='f' * 64)
                self.assertEqual(update.run_once(), 1)
                self.assertEqual(self.saved_state['status'], 'needs_review')
                self.assertEqual(any(path.name == 'installed-revision' for path, _ in self.writes),
                                 phase == 'installing')
        self.assert_no_install()
        self.source.assert_not_called()

    def test_status_reports_authorized_series_without_exposing_config_fingerprint(self):
        self.saved_state = dict(state('in_progress'), version=2, phase='installing', config_digest='f' * 64)
        view = update.status()
        self.assertEqual((view['enabled'], view['authorization'], view['authorized_series']),
                         (True, 'authorized', '0.12'))
        self.assertIsNone(view['installed_revision'])
        self.assertEqual(view['state']['phase'], 'installing')
        self.assertNotIn('config_digest', view['state'])
        self.config['enabled'] = False
        self.assertEqual(update.status()['authorization'], 'not_authorized')
        self.assertIsNone(update.status()['authorized_series'])
        with patch.object(update, 'read_config', side_effect=ValueError):
            self.assertEqual(update.status()['authorization'], 'unknown')
            self.assertIsNone(update.status()['authorized_series'])

    def test_current_revision_does_not_export_or_install(self):
        self.source.return_value = OLD
        self.assertEqual(update.run_once(), 0)
        self.assertEqual(self.saved_state['status'], 'current')
        self.export.assert_not_called()
        self.assert_no_install()

    def test_missing_update_api_defers_without_snapshot_or_install(self):
        (self.candidate / 'agent_update.py').unlink()
        self.assertEqual(update.run_once(), 0)
        self.assertEqual(self.saved_state['status'], 'deferred_version')
        self.assertFalse((update.STATE_DIR / 'rollback').exists())
        self.assert_no_install()

    def test_old_installer_defers_without_snapshot_or_install(self):
        (self.candidate / 'deploy/install.sh').write_text('# old installer', encoding='utf-8')
        self.assertEqual(update.run_once(), 0)
        self.assertEqual(self.saved_state['status'], 'deferred_version')
        self.assertFalse((update.STATE_DIR / 'rollback').exists())
        self.assert_no_install()

    def test_in_progress_precedes_installer_and_revision_follows_probe(self):
        self.assertEqual(update.run_once(), 0)
        self.assertEqual(self.saved_state['status'], 'updated')
        for before, after in (('lock', 'in_progress'), ('in_progress', 'installer'),
                              ('installer', 'probe'), ('probe', 'revision:' + NEW),
                              ('revision:' + NEW, 'updated'), ('updated', 'unlock')):
            self.assertLess(self.events.index(before), self.events.index(after))
        self.assertFalse(any(path.name == 'agent-auto-update.json' for path, value in self.writes))
        self.process.assert_not_called()

    def test_progress_persistence_failure_cannot_execute_installer(self):
        self.fail_progress_write = True
        with self.assertRaises(OSError):
            update.run_once()
        self.assert_no_install()

    def test_cross_device_rollback_fails_before_progress_or_installer(self):
        backup = update.STATE_DIR / 'rollback'
        snapshot = self.mock(update, 'snapshot', return_value=backup)
        guard = self.mock(update, 'ensure_atomic_rollback',
                          side_effect=update.UpdateError('atomic_rollback_unavailable'))
        restore = self.mock(update, 'restore_files')
        with self.assertRaisesRegex(update.UpdateError, '^atomic_rollback_unavailable$'):
            update.run_once()
        snapshot.assert_called_once_with()
        guard.assert_called_once_with(backup)
        restore.assert_not_called()
        self.assertNotIn('in_progress', self.events)
        self.assertEqual(self.writes, [])
        self.assertIsNone(self.saved_state)
        self.assert_no_install()

    def test_installer_failure_restores_old_runtime_wrapper_units_and_blocks_retry(self):
        self.installer_error = update.UpdateError('synthetic installer failure')
        self.assertEqual(update.run_once(), 1)
        self.assert_old_runtime()
        self.assertEqual(self.saved_state['status'], 'update_failed')
        self.assertLess(self.events.index('installer'), self.events.index('rollback'))
        self.assertIn((update.CONF / 'installed-revision', (OLD + '\n').encode()), self.writes)
        self.execute.reset_mock()
        self.source.reset_mock()
        self.assertEqual(update.run_once(), 1)
        self.execute.assert_not_called()
        self.source.assert_not_called()

    def test_installer_timeout_or_interrupt_uses_old_rollback(self):
        for error in (subprocess.TimeoutExpired('synthetic-only', 1), KeyboardInterrupt()):
            with self.subTest(error=type(error).__name__):
                self.saved_state = None
                self.installer_error = error
                self.assertEqual(update.run_once(), 1)
                self.assert_old_runtime()
                self.assertEqual(self.saved_state['status'], 'update_failed')

    def test_probe_failure_after_successful_installer_uses_old_rollback(self):
        self.probe_error = update.UpdateError('synthetic probe failure')
        self.assertEqual(update.run_once(), 1)
        self.assert_old_runtime()
        self.assertEqual(self.saved_state['status'], 'update_failed')
        self.assertLess(self.events.index('probe'), self.events.index('rollback'))
        self.assertNotIn('revision:' + NEW, self.events)

    def test_changed_configuration_never_becomes_updated(self):
        self.digest.side_effect = ['f' * 64, 'e' * 64, 'e' * 64]
        self.assertEqual(update.run_once(), 1)
        self.assert_old_runtime()
        self.assertEqual(self.saved_state['status'], 'rollback_failed')
        self.assertNotIn('probe', self.events)
        self.assertNotIn('revision:' + NEW, self.events)

    def test_rollback_failure_remains_blocked(self):
        self.installer_error = update.UpdateError('synthetic installer failure')
        restore = self.mock(update, 'restore_service', side_effect=OSError('synthetic rollback failure'))
        self.assertEqual(update.run_once(), 1)
        restore.assert_called_once_with(update.STATE_DIR / 'rollback', 'native', 'enabled', False)
        self.assertEqual(self.saved_state['status'], 'rollback_failed')
        self.execute.reset_mock()
        self.assertEqual(update.run_once(), 1)
        self.execute.assert_not_called()

    def test_snapshot_replaces_previous_backup_with_exactly_one_private_slot(self):
        previous = update.STATE_DIR / 'rollback'
        previous.mkdir()
        (previous / 'obsolete').write_bytes(b'old backup')
        self.assertEqual(update.run_once(), 0)
        self.assertFalse((previous / 'obsolete').exists())
        self.assertEqual((previous / 'runtime/agent.py').read_text(encoding='utf-8'), OLD_CODE)
        self.assertEqual([path.name for path in update.STATE_DIR.iterdir()], ['rollback'])
        if os.name == 'posix':
            self.assertEqual(stat.S_IMODE(previous.stat().st_mode), 0o700)

    def test_docker_rollback_uses_immutable_image_and_preserves_overrides(self):
        self.mode.return_value = 'docker'
        self.service.return_value = OLD_IMAGE
        self.pair['allow_inspection'] = True
        (update.CONF / 'agent-dns.yaml').write_text('synthetic dns override', encoding='utf-8')
        self.installer_error = update.UpdateError('synthetic installer failure')
        self.assertEqual(update.run_once(), 1)
        self.assert_old_runtime()
        self.assertEqual(self.saved_state['status'], 'update_failed')
        override = update.STATE_DIR / 'rollback/image.json'
        self.assertEqual(json.loads(override.read_text(encoding='utf-8')),
                         {'services': {'agent': {'image': OLD_IMAGE}}})
        commands = [call.args[0] for call in self.execute.call_args_list]
        compose = next(command for command in commands if command[:2] == ['docker', 'compose'])
        self.assertIn('--no-build', compose)
        self.assertEqual(compose[compose.index('--pull') + 1], 'never')
        for path in (update.BASE / 'compose.agent.yaml', update.CONF / 'agent-dns.yaml',
                     update.BASE / 'compose.agent.inspection.yaml', override):
            self.assertIn(str(path), compose)
        self.assertFalse(any(command[:2] == ['docker', 'build'] for command in commands))


@unittest.skipUnless(sys.platform == 'linux' and getattr(os, 'geteuid', lambda: -1)() == 0,
                     'requires Linux root for updater ownership and flock checks')
class DurableRecovery(unittest.TestCase):
    def test_fresh_helper_resumes_after_process_dies_with_runtime_absent(self):
        # /tmp is deliberately rejected by the production ancestor checks.
        # The fixtures use a private temp dir under root's home, never host services.
        for mode in ('native', 'docker'):
            with self.subTest(mode=mode), tempfile.TemporaryDirectory(dir=Path.home()) as temp:
                root = Path(temp).resolve()
                helper = root / 'stable-update.py'
                shutil.copyfile(update.__file__, helper)
                fixture = r"""
import importlib.util, os, sys
from pathlib import Path
root = Path(sys.argv[1])
spec = importlib.util.spec_from_file_location('stable_update', root / 'stable-update.py')
m = importlib.util.module_from_spec(spec)
spec.loader.exec_module(m)
m.BASE, m.CONF, m.STATE_DIR = root / 'runtime', root / 'config', root / 'state'
m.WRAPPER, m.UNITS = root / 'iaudit', root / 'units'
def no_host_commands(*args, **kwargs):
    raise AssertionError('recovery must not restart services or load runtime modules')
m._exec = m._agent_dependencies = m._run_installed = no_host_commands
mode, command, old, new = sys.argv[2:]
if command != 'crash':
    raise SystemExit(m.main([command]))
os.umask(0o077)
for path in (m.BASE, m.CONF, m.UNITS):
    path.mkdir(mode=0o700)
(m.BASE / 'agent.py').write_text('previous code')
m.WRAPPER.write_text('previous wrapper')
(m.UNITS / m.AGENT_UNIT).write_text('previous unit')
m.write_private(m.CONF / 'mode', (mode + '\n').encode())
with m.maintenance_lock():
    backup = m.snapshot()
    m.ensure_atomic_rollback(backup)
    m.record('in_progress', old, new, phase='restoring_files', config_digest=m.configuration_digest())
    (m.BASE / 'agent.py').write_text('unconfirmed code')
    m.WRAPPER.write_text('unconfirmed wrapper')
    (m.UNITS / m.AGENT_UNIT).write_text('unconfirmed unit')
    replace = os.replace
    def interrupt(source, destination):
        replace(source, destination)
        if source == m.BASE:
            os._exit(93)
    os.replace = interrupt
    m.restore_files(backup)
"""
                def run(command, code=0):
                    result = subprocess.run([sys.executable, '-IB', '-c', fixture, str(root), mode,
                                             command, OLD, NEW], capture_output=True, text=True, timeout=15)
                    self.assertEqual(result.returncode, code, result.stderr)
                    return json.loads(result.stdout) if command == 'status' else None

                run('crash', 93)
                self.assertFalse((root / 'runtime').exists())
                self.assertEqual(run('status')['state']['phase'], 'restoring_files')
                run('recover')
                run('recover')  # Idempotent even after acquiring a new flock.
                status = run('status')
                self.assertEqual(status['state']['status'], 'needs_review')
                self.assertEqual(status['installed_revision'], OLD)
                self.assertEqual((root / 'runtime/agent.py').read_text(), 'previous code')
                self.assertEqual((root / 'iaudit').read_text(), 'previous wrapper')
                self.assertEqual((root / 'units' / update.AGENT_UNIT).read_text(), 'previous unit')


if __name__ == '__main__':
    unittest.main()
