"""Agent-only control tests; fake the local Incus API, never use a real socket."""
from copy import deepcopy
import json
from pathlib import Path
import tempfile
import time
import unittest
from unittest.mock import patch
from urllib.parse import parse_qs, urlsplit

import agent

UUID = '12345678-1234-4321-9234-123456789abc'
OTHER_UUID = 'abcdef12-1234-4321-9234-123456789abc'
TASK = '12345678-abcd-4321-9234-123456789abc'
OP = '12345678-5678-4321-9234-123456789abc'
STARTED = '2026-12-29T12:01:00Z'


class FakeIncus:
    def __init__(self, status='Running', local=None, profile=None):
        self.info = dict(auth='trusted', api_extensions=[agent.CONTROL_EXTENSION],
                         environment=dict(server='incus', server_clustered=True, server_name='member-a'))
        self.item = dict(name='ct-1', project='tenants', location='member-a', type='container', ephemeral=False,
                         stateful=False, status=status, last_used_at=STARTED,
                         config={'volatile.uuid': UUID, 'user.owner': 'secret-owner', **(local or {})},
                         expanded_devices={})
        self.profile = profile or {}
        self.refresh()
        self.etag = '"first"'
        self.calls = []
        self.mutations = []
        self.operation_status = 200
        self.operation_path = '/1.0/operations/' + OP
        self.stop_status = 'Stopped'
        self.patch_hook = None
        self.get_hook = None
        self.state_hook = None

    def refresh(self):
        self.item['expanded_config'] = {**self.profile, **self.item['config']}

    def change(self, **values):
        self.item.update(values)
        self.refresh()
        self.etag = '"changed"'

    def request(self, method, path, sock, data=None, etag=None, timeout=15):
        assert sock == '/fake/socket'
        self.calls.append((method, path, deepcopy(data), etag, timeout))
        url = urlsplit(path)
        if path == '/1.0':
            assert method == 'GET'
            return {'metadata': deepcopy(self.info)}, None
        if url.path.startswith('/1.0/operations/'):
            assert url.path == '/1.0/operations/' + OP + '/wait'
            assert method == 'GET'
            assert parse_qs(url.query) == {'project': ['tenants'], 'timeout': [str(agent.WAIT_SECONDS)]}
            assert timeout == agent.WAIT_SECONDS + 5
            return {'metadata': {'status_code': self.operation_status, 'err': 'private-error'}}, None
        assert url.path in ('/1.0/instances/ct-1', '/1.0/instances/ct-1/state')
        query = {'project': ['tenants']}
        if self.info['environment']['server_clustered']:
            query['target'] = ['member-a']
        assert parse_qs(url.query) == query
        if method == 'GET':
            assert not url.path.endswith('/state')
            if self.get_hook:
                self.get_hook(self)
            return {'metadata': deepcopy(self.item)}, self.etag
        assert etag == self.etag and etag
        self.mutations.append((method, deepcopy(data), etag))
        if method == 'PATCH':
            assert set(data) == {'config'} and set(data['config']) <= {agent.PROTECTION, agent.MARKER}
            if self.patch_hook:
                self.patch_hook(self, data)
            for key, value in data['config'].items():
                if value == '':
                    self.item['config'].pop(key, None)
                else:
                    self.item['config'][key] = value
            self.refresh()
            self.etag = f'"patch-{len(self.mutations)}"'
            return {'type': 'sync', 'status_code': 200}, None
        assert method == 'PUT' and url.path.endswith('/state')
        assert data['force'] is False and data['stateful'] is False and 0 < data['timeout'] <= 30
        if self.state_hook:
            self.state_hook(self, data)
        if self.operation_status == 200:
            if data['action'] == 'stop':
                assert self.item['config'][agent.PROTECTION] == 'true'
                assert agent.managed_marker(self.item) is not None
                self.item['status'] = self.stop_status
            elif data['action'] == 'start':
                assert agent.marker_absent(self.item) and agent.externally_unprotected(self.item)
                self.item['status'] = 'Running'
                self.item['last_used_at'] = '2026-12-29T12:02:00Z'
            else:
                raise AssertionError('arbitrary action')
        return {'type': 'async', 'operation': self.operation_path}, None

    def command(self, action='ban', enabled=True, rows=None, **overrides):
        cmd = dict(id=TASK, project='tenants', name='ct-1', uuid=UUID, action=action, expires=int(time.time()) + 300)
        cmd.update(overrides)
        if rows is None:
            rows = [dict(project='tenants', name='ct-1', uuid=UUID)]
        with patch('agent.incus_request', side_effect=self.request):
            return agent.control_result('/fake/socket', cmd, enabled, rows)

    def actions(self):
        return [data['action'] for method, data, _ in self.mutations if method == 'PUT']


class Control(unittest.TestCase):
    def assert_ok(self, result):
        self.assertEqual(result, {'id': TASK, 'ok': True})

    def assert_error(self, result, code):
        self.assertEqual(result, {'id': TASK, 'ok': False, 'error': code})

    def test_running_ban_unban_is_idempotent_and_preserves_owner(self):
        api = FakeIncus(local={agent.PROTECTION: 'False', 'security.protection.delete': 'true',
                               'user.incus-audits.other': 'owner-setting', 'boot.autostart': 'true'})
        original = deepcopy(api.item['config'])
        self.assert_ok(api.command())
        self.assertEqual(api.item['status'], 'Stopped')
        marker = agent.managed_marker(api.item)
        self.assertEqual((marker['uuid'], marker['task'], marker['previous'], marker['phase'], marker['resume']),
                         (UUID, TASK, 'False', 'banned', True))
        self.assertEqual(api.item['config'][agent.PROTECTION], 'true')
        count = len(api.mutations)
        self.assert_ok(api.command())
        self.assertEqual(len(api.mutations), count)
        self.assert_ok(api.command('unban'))
        self.assertEqual(api.item['status'], 'Running')
        self.assertEqual(api.item['config'], original)
        self.assertEqual(api.actions(), ['stop', 'start'])
        # If an admin stops it after release, retry must not start it again.
        api.item['status'] = 'Stopped'
        count = len(api.mutations)
        self.assert_ok(api.command('unban'))
        self.assertEqual(len(api.mutations), count)
        self.assertEqual(api.item['status'], 'Stopped')

    def test_standalone_uses_explicit_project_but_no_cluster_target(self):
        api = FakeIncus(status='Stopped')
        api.info['environment'].update(server_clustered=False, server_name='none')
        api.item['location'] = 'none'
        self.assert_ok(api.command())
        self.assert_ok(api.command('unban'))
        self.assertEqual(api.actions(), [])

    def test_stopped_ban_unban_never_starts_and_removes_local_override(self):
        api = FakeIncus(status='Stopped', profile={agent.PROTECTION: 'false'})
        original = deepcopy(api.item['config'])
        self.assert_ok(api.command())
        self.assert_ok(api.command('unban'))
        self.assertEqual(api.item['config'], original)
        self.assertEqual(api.item['expanded_config'][agent.PROTECTION], 'false')
        self.assertEqual(api.actions(), [])

    def test_external_protection_and_foreign_marker_never_changed(self):
        cases = [({'security.protection.start': 'true'}, {}, 'external_protection'),
                 ({}, {agent.PROTECTION: 'yes'}, 'external_protection'),
                 ({agent.MARKER: 'forged'}, {}, 'ownership_conflict'),
                 ({}, {agent.MARKER: 'inherited'}, 'ownership_conflict')]
        for local, profile, error in cases:
            with self.subTest(local=local, profile=profile):
                api = FakeIncus(local=local, profile=profile)
                for action in ('ban', 'unban'):
                    self.assert_error(api.command(action), error)
                self.assertFalse(api.mutations)

    def test_protection_drift_after_ban_is_not_overwritten(self):
        api = FakeIncus()
        self.assert_ok(api.command())
        api.item['config'][agent.PROTECTION] = 'false'
        api.refresh()
        before = deepcopy(api.item)
        self.assert_error(api.command('unban'), 'ownership_conflict')
        self.assertEqual(api.item, before)
        self.assertFalse(agent.ban_fields(api.item, 'member-a', True)['ban_capable'])

    def test_profile_changes_during_ban_are_preserved_no_resume(self):
        api = FakeIncus()
        self.assert_ok(api.command())
        api.profile[agent.PROTECTION] = 'true'
        api.refresh()
        self.assert_error(api.command('unban'), 'resume_skipped')
        self.assertNotIn(agent.PROTECTION, api.item['config'])
        self.assertNotIn(agent.MARKER, api.item['config'])
        self.assertEqual(api.item['expanded_config'][agent.PROTECTION], 'true')
        self.assertEqual(api.actions(), ['stop'])

    def test_stop_failure_keeps_protection_and_retries_without_force(self):
        api = FakeIncus()
        api.operation_status = 400
        self.assert_error(api.command(), 'operation_failed')
        self.assertEqual(api.item['status'], 'Running')
        self.assertEqual(agent.managed_marker(api.item)['phase'], 'pending')
        api.operation_status = 200
        self.assert_ok(api.command())
        self.assertEqual(api.actions(), ['stop', 'stop'])
        self.assertTrue(agent.managed_marker(api.item)['resume'])

    def test_lost_stop_outcome_or_admin_stop_does_not_authorize_resume(self):
        api = FakeIncus()
        api.operation_status = 103  # operation wait timed out
        self.assert_error(api.command(), 'operation_timeout')
        api.item['status'] = 'Stopped'
        api.operation_status = 200
        self.assert_ok(api.command())
        self.assertFalse(agent.managed_marker(api.item)['resume'])
        self.assert_ok(api.command('unban'))
        self.assertEqual(api.actions(), ['stop'])

    def test_resumption_failure_releases_keys_and_never_retries_start(self):
        api = FakeIncus()
        self.assert_ok(api.command())
        api.operation_status = 400
        self.assert_error(api.command('unban'), 'resume_not_confirmed')
        self.assertTrue(agent.marker_absent(api.item))
        self.assertTrue(agent.externally_unprotected(api.item))
        api.operation_status = 200
        self.assert_ok(api.command('unban'))
        self.assertEqual(api.actions(), ['stop', 'start'])
        self.assertEqual(api.item['status'], 'Stopped')

    def test_new_start_generation_or_saved_state_never_resumed(self):
        for change in ({'last_used_at': '2026-12-29T13:00:00Z'}, {'stateful': True}):
            with self.subTest(change=change):
                api = FakeIncus()
                self.assert_ok(api.command())
                api.change(**change)
                self.assert_error(api.command('unban'), 'resume_skipped')
                self.assertEqual(api.actions(), ['stop'])
                self.assertTrue(agent.marker_absent(api.item))

    def test_target_replacement_between_patch_and_stop_is_rejected(self):
        api = FakeIncus()
        def replace(fake):
            if fake.mutations:
                fake.item['config']['volatile.uuid'] = OTHER_UUID
                fake.refresh()
        api.get_hook = replace
        self.assert_error(api.command(), 'identity_mismatch')
        self.assertEqual(len(api.mutations), 1)
        self.assertEqual(api.actions(), [])

    def test_target_replacement_between_release_and_start_is_rejected(self):
        api = FakeIncus()
        self.assert_ok(api.command())
        def replace(fake):
            if agent.MARKER not in fake.item['config']:
                fake.item['config']['volatile.uuid'] = OTHER_UUID
                fake.refresh()
        api.get_hook = replace
        self.assert_error(api.command('unban'), 'identity_mismatch')
        self.assertEqual(api.actions(), ['stop'])

    def test_rejects_mismatch_ineligible_not_local_and_missing_etag_before_writes(self):
        for change, expected in [({'name': 'other'}, 'identity_mismatch'),
                                 ({'project': 'default'}, 'identity_mismatch'),
                                 ({'config': {'volatile.uuid': OTHER_UUID}}, 'identity_mismatch'),
                                 ({'location': 'member-b'}, 'not_local'),
                                 ({'ephemeral': True}, 'ineligible'),
                                 ({'type': 'virtual-machine'}, 'ineligible'),
                                 ({'status': 'Frozen'}, 'ineligible')]:
            with self.subTest(change=change):
                api = FakeIncus()
                api.change(**change)
                self.assert_error(api.command(), expected)
                self.assertFalse(api.mutations)
        for etag in (None, '', '*', 'W/"weak"', '"one", "two"'):
            api = FakeIncus()
            api.etag = etag
            self.assert_error(api.command(), 'missing_etag')
            self.assertFalse(api.mutations)

    def test_rejects_config_race_no_stop(self):
        api = FakeIncus()
        def conflict(fake, data):
            raise agent.IncusHTTPError(412)
        api.patch_hook = conflict
        self.assert_error(api.command(), 'config_changed')
        self.assertEqual(api.actions(), [])
        self.assertNotIn(agent.MARKER, api.item['config'])

    def test_validation_requires_explicit_opt_in_reported_identity_and_safe_command(self):
        for enabled in (False, None, 'true', 1):
            api = FakeIncus()
            self.assert_error(api.command(enabled=enabled), 'control_disabled')
            self.assertFalse(api.calls)
        for override in ({'name': '../other'}, {'project': 'default&all-projects=true'},
                         {'action': 'restart'}, {'uuid': 'invalid'}, {'expires': '300'}):
            api = FakeIncus()
            self.assert_error(api.command(**override), 'invalid_command')
            self.assertFalse(api.calls)
        api = FakeIncus()
        self.assert_error(api.command(expires=1), 'expired')
        self.assert_error(api.command(rows=[]), 'not_reported')
        self.assert_error(api.command(rows=[dict(project='tenants', name=n, uuid=UUID) for n in ('ct-1', 'ct-2')]), 'not_reported')
        self.assertFalse(api.calls)
        self.assertIsNone(api.command(id={'unsafe': True}))
        api.info['api_extensions'] = []
        self.assert_error(api.command(), 'unsupported')
        self.assertFalse(api.mutations)

    def test_reject_arbitrary_operation_path_and_bounds_wait(self):
        api = FakeIncus()
        api.operation_path = '/1.0/instances/unrelated/state'
        self.assert_error(api.command(), 'invalid_operation')
        self.assertFalse(any('/wait?' in path for _, path, *_ in api.calls))
        self.assertEqual(api.actions(), ['stop'])

    def test_expiry_rechecked_before_each_write(self):
        api = FakeIncus()
        # Initial validation and PATCH permitted, subsequent state mutation denied.
        with patch('agent.time.time', side_effect=[100, 100, 100, 200]):
            self.assert_error(api.command(expires=150), 'expired')
        self.assertEqual(api.actions(), [])
        self.assertEqual(agent.managed_marker(api.item)['phase'], 'pending')

    def test_reporting_uuid_ban_capable_opt_in_and_local_marker_only(self):
        api = FakeIncus(status='Stopped')
        sampler = agent.Sampler('/fake/socket', connections=False)
        self.assertEqual(agent.ban_fields(api.item, 'member-a', False), dict(uuid=UUID, ban=False, ban_capable=False))
        with patch('agent.incus_get', side_effect=[api.info, [api.item]]):
            sampler.allow_control = True
            rows = sampler.collect()
        self.assertTrue(rows[0]['ban_capable'])
        self.assertEqual(rows[0]['uuid'], UUID)
        self.assertNotIn('secret-owner', str(rows))
        self.assert_ok(api.command())
        self.assertEqual(agent.ban_fields(api.item, 'member-a', False), dict(uuid=UUID, ban=True, ban_capable=False))
        # Marker inherited from a profile, rather than stored locally, isn't ours.
        api.profile[agent.MARKER] = api.item['config'].pop(agent.MARKER)
        api.refresh()
        self.assertFalse(agent.ban_fields(api.item, 'member-a', True)['ban'])
        self.assertFalse(agent.ban_fields(api.item, 'member-a', True)['ban_capable'])


class AgentIntegration(unittest.TestCase):
    def test_atomic_local_cli_and_missing_configuration(self):
        initial = dict(url='https://controller.invalid', token='secret', record_peers=True, extra='preserved')
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder, 'agent.json')
            with self.assertRaises(FileNotFoundError):
                agent.set_control_config(path, True)
            path.write_text(json.dumps(initial))
            for flag, enabled in (('--enable-control', True), ('--disable-control', False)):
                with patch('sys.argv', ['agent.py', '--config', str(path), flag]), patch('agent.post') as post:
                    agent.main()
                post.assert_not_called()
                self.assertEqual(json.loads(path.read_text()), dict(initial, allow_control=enabled))
                self.assertEqual(list(path.parent.iterdir()), [path])
            with patch('agent.os.replace', side_effect=OSError('rename failed')):
                with self.assertRaises(OSError):
                    agent.set_control_config(path, True)
            self.assertEqual(json.loads(path.read_text()), dict(initial, allow_control=False))
            self.assertEqual(list(path.parent.iterdir()), [path])

    def test_run_only_commands_after_successful_report_and_posts_authenticated_result(self):
        api = FakeIncus(status='Stopped')
        sampler, host = agent.Sampler('/fake/socket'), agent.HostSampler()
        config = dict(url='https://controller.invalid', token='secret', allow_control=True)
        rows = [dict(project='tenants', name='ct-1', uuid=UUID)]
        cmd = dict(id=TASK, project='tenants', name='ct-1', uuid=UUID, action='ban', expires=int(time.time()) + 300)
        with (patch.object(sampler, 'collect', return_value=rows), patch.object(host, 'collect', return_value={}),
              patch('agent.incus_request', side_effect=api.request),
              patch('agent.post', side_effect=[TimeoutError(), dict(command=cmd, interval=15), dict(ok=True)]) as post,
              patch('agent.time.sleep', side_effect=[None, KeyboardInterrupt()]) as sleep,
              self.assertLogs(level='WARNING'), self.assertRaises(KeyboardInterrupt)):
            agent.run(sampler, host, config)
        self.assertEqual([c.args[0] for c in sleep.call_args_list], [30, 15])
        self.assertEqual([c.args[1] for c in post.call_args_list], ['/api/v1/report', '/api/v1/report', '/api/v1/control/result'])
        self.assertEqual(post.call_args_list[-1].args, (config['url'], '/api/v1/control/result', config['token'], {'id': TASK, 'ok': True}))

    def test_lost_result_post_replays_same_task_without_extra_mutation(self):
        api = FakeIncus(status='Stopped')
        sampler, host = agent.Sampler('/fake/socket'), agent.HostSampler()
        config = dict(url='https://controller.invalid', token='secret', allow_control=True)
        rows = [dict(project='tenants', name='ct-1', uuid=UUID)]
        cmd = dict(id=TASK, project='tenants', name='ct-1', uuid=UUID, action='ban', expires=int(time.time()) + 300)
        report = dict(command=cmd, interval=15)
        with (patch.object(sampler, 'collect', return_value=rows), patch.object(host, 'collect', return_value={}),
              patch('agent.incus_request', side_effect=api.request),
              patch('agent.post', side_effect=[report, TimeoutError(), report, dict(ok=True)]),
              patch('agent.time.sleep', side_effect=[None, KeyboardInterrupt()]) as sleep,
              self.assertLogs(level='WARNING'), self.assertRaises(KeyboardInterrupt)):
            agent.run(sampler, host, config)
        self.assertEqual([c.args[0] for c in sleep.call_args_list], [30, 15])
        self.assertEqual(len(api.mutations), 1)

    def test_once_opt_out_denies_command_and_never_touches_incus(self):
        sampler, host = agent.Sampler('/fake/socket'), agent.HostSampler()
        config = dict(url='https://controller.invalid', token='secret')
        with (patch.object(sampler, 'collect', return_value=[]), patch.object(host, 'collect', return_value={}),
              patch('agent.post', side_effect=[dict(command={'id': TASK}, interval=15), dict(ok=True)]) as post,
              patch('agent.incus_request') as incus, patch('builtins.print')):
            agent.run(sampler, host, config, once=True)
        incus.assert_not_called()
        self.assertEqual(post.call_args_list[-1].args[-1], {'id': TASK, 'ok': False, 'error': 'control_disabled'})


if __name__ == '__main__':
    unittest.main()
