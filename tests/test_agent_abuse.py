"""Agent-only automatic abuse tests; all Incus operations use a fake API."""
from copy import deepcopy
from pathlib import Path
import json
import ipaddress
import sys
import tempfile
import time
import unittest
from unittest.mock import patch
from urllib.parse import urlsplit, parse_qs

import agent
from test_agent_control import FakeIncus, UUID, OTHER_UUID, TASK, OP

NAME = 'iaudit-auto-' + TASK
ROWS = [dict(project='tenants', name='ct-1', uuid=UUID, status='Running',
             auto_ban_capable=True, inspect_capable=True)]


def command(**kwargs):
    return dict(dict(id=TASK, project='tenants', name='ct-1', uuid=UUID, action='auto_ban',
                     expires=int(time.time()) + 300, inspect=False), **kwargs)


class SnapshotIncus(FakeIncus):
    def __init__(self):
        super().__init__()
        self.item['description'] = 'operator description'
        self.snapshots = {}
        self.snapshot_failure = False
        self.after_snapshot = None
        self.keep_marker = False
        self.events = []

    def request(self, method, path, sock, data=None, etag=None, timeout=15, max_bytes=None):
        url = urlsplit(path)
        if '/snapshots' in url.path:
            self.assert_target(url)
            if method == 'GET':
                if url.path.endswith('/snapshots'):
                    assert timeout == 3 and max_bytes == 1024 * 1024
                    return {'metadata': [url.path + '/' + name for name in self.snapshots]}, None
                snapshot = self.snapshots.get(url.path.rsplit('/', 1)[-1])
                if snapshot is None:
                    raise agent.IncusHTTPError(404)
                return {'metadata': deepcopy(snapshot)}, 'snapshot-etag'
            assert method == 'POST' and etag == self.etag and self.item['status'] == 'Running'
            assert data == {'name': NAME, 'stateful': False, 'expires_at': agent.SNAPSHOT_NO_EXPIRY}
            assert agent.PROTECTION not in self.item['config']
            self.events.append('snapshot')
            if self.snapshot_failure:
                raise agent.IncusHTTPError(400)
            self.snapshots[NAME] = dict(name=NAME, description=self.item['description'], stateful=False,
                                       expires_at=data['expires_at'], config=deepcopy(self.item['config']),
                                       expanded_config=deepcopy(self.item['expanded_config']))
            if self.after_snapshot:
                self.after_snapshot(self)
            return {'type': 'async', 'operation': '/1.0/operations/' + OP}, None
        if method == 'PATCH' and agent.SNAPSHOT_MARKER in data.get('config', {}):
            self.assert_target(url)
            assert etag == self.etag and set(data) == {'config'} and set(data['config']) == {agent.SNAPSHOT_MARKER}
            value = data['config'][agent.SNAPSHOT_MARKER]
            if value:
                self.item['config'][agent.SNAPSHOT_MARKER] = value
                self.events.append('prepare')
            else:
                if not self.keep_marker:
                    self.item['config'].pop(agent.SNAPSHOT_MARKER)
                self.events.append('restore')
            self.refresh()
            self.etag = 'snapshot-marker-' + str(len(self.events))
            return {'type': 'sync', 'status_code': 200}, None
        if method == 'PATCH':
            self.events.append('ban-marker')
            assert agent.SNAPSHOT_MARKER not in self.item['config']
        if method == 'PUT':
            self.events.append('stop')
            assert NAME in self.snapshots
        return super().request(method, path, sock, data, etag, timeout)

    @staticmethod
    def assert_target(url):
        assert parse_qs(url.query) == {'project': ['tenants'], 'target': ['member-a']}

    def auto(self, cmd=None, **kw):
        with patch('agent.incus_request', side_effect=self.request):
            return agent.control_result('/fake/socket', cmd or command(), kw.get('control', True),
                                        kw.get('rows', ROWS), kw.get('auto', True), kw.get('inspection', False))


class AutomaticBan(unittest.TestCase):
    def test_opt_in_and_identity(self):
        api = SnapshotIncus()
        self.assertEqual(api.auto(control=False)['error'], 'control_disabled')
        self.assertEqual(api.auto(auto=False)['error'], 'auto_ban_disabled')
        self.assertEqual(api.auto(command(id='not-uuid'))['error'], 'invalid_command')
        self.assertEqual(api.auto(command(inspect=1))['error'], 'invalid_command')
        self.assertEqual(api.auto(command(uuid=OTHER_UUID))['error'], 'not_reported')
        self.assertEqual(api.auto(rows=[dict(ROWS[0], auto_ban_capable=False)])['error'], 'ineligible')
        self.assertEqual(api.events, [])
        self.assertEqual(api.calls, [])

    def test_success_retry_and_metadata(self):
        api = SnapshotIncus()
        expected = dict(id=TASK, ok=True, snapshot=NAME)
        self.assertEqual(api.auto(), expected)
        self.assertEqual(api.events, ['prepare', 'snapshot', 'restore', 'ban-marker', 'stop', 'ban-marker'])
        self.assertEqual(api.item['description'], 'operator description')
        self.assertEqual(api.snapshots[NAME]['description'], 'operator description')
        self.assertEqual(json.loads(api.snapshots[NAME]['config'][agent.SNAPSHOT_MARKER]), dict(task=TASK, uuid=UUID))
        self.assertEqual(api.auto(), expected)
        self.assertEqual(len(api.snapshots), 1)
        self.assertEqual(len(api.events), 6)

    def test_auto_snapshot_count_cap_does_not_touch_instance(self):
        api = SnapshotIncus()
        api.snapshots.update({'iaudit-auto-' + str(i): {} for i in range(agent.AUTO_SNAPSHOT_MAX_PER_INSTANCE)})
        api.snapshots['operator-manual'] = {}
        self.assertEqual(api.auto()['error'], 'snapshot_budget_exhausted')
        self.assertEqual(api.events, [])
        self.assertEqual(api.item['status'], 'Running')
        self.assertEqual(len(api.snapshots), agent.AUTO_SNAPSHOT_MAX_PER_INSTANCE + 1)
        del api.snapshots['iaudit-auto-0']
        self.assertTrue(api.auto()['ok'])
        # Exact previously owned snapshot remains replayable at the limit.
        self.assertTrue(api.auto()['ok'])
        self.assertEqual(api.events.count('snapshot'), 1)

    def test_auto_snapshot_blocks_when_inventory_cannot_be_verified(self):
        for value in ({}, ['wrong/instance'], [None], ['http://example.invalid/']):
            with self.subTest(value=value), patch('agent.storage_get', return_value=value):
                api = SnapshotIncus()
                self.assertEqual(api.auto()['error'], 'snapshot_inventory_unavailable')
                self.assertEqual(api.events, [])
        with patch('agent.storage_get', side_effect=OSError('private')):
            self.assertEqual(SnapshotIncus().auto()['error'], 'snapshot_inventory_unavailable')

    def test_snapshot_failure_does_not_ban(self):
        api = SnapshotIncus()
        api.snapshot_failure = True
        self.assertFalse(api.auto()['ok'])
        self.assertEqual(api.events, ['prepare', 'snapshot', 'restore'])
        self.assertEqual(api.item['status'], 'Running')
        self.assertNotIn(agent.MARKER, api.item['config'])

    def test_unowned_snapshot_and_changed_identity(self):
        api = SnapshotIncus()
        api.snapshots[NAME] = {'name': NAME, 'description': 'foreign'}
        self.assertEqual(api.auto()['error'], 'snapshot_conflict')
        self.assertEqual(api.events, [])
        api.snapshots.clear()
        api.after_snapshot = lambda api: api.change(config={'volatile.uuid': OTHER_UUID})
        self.assertEqual(api.auto()['error'], 'identity_mismatch')
        self.assertNotIn('stop', api.events)

    def test_expiry_after_snapshot_prevents_further_mutation(self):
        api = SnapshotIncus()
        cmd = command()
        api.after_snapshot = lambda _: cmd.update(expires=0)
        result = api.auto(cmd)
        self.assertEqual(result, dict(id=TASK, ok=False, error='expired', snapshot=NAME))
        self.assertEqual(api.events, ['prepare', 'snapshot'])

    def test_ambiguous_operation_leaves_marker_and_replay_reuses_snapshot(self):
        api = SnapshotIncus()
        def lost_response(_):
            raise TimeoutError()
        api.after_snapshot = lost_response
        self.assertEqual(api.auto(), dict(id=TASK, ok=False, error='incus_unavailable'))
        self.assertEqual(api.events, ['prepare', 'snapshot'])
        self.assertIn(agent.SNAPSHOT_MARKER, api.item['config'])
        api.after_snapshot = None
        self.assertEqual(api.auto(), dict(id=TASK, ok=True, snapshot=NAME))
        self.assertEqual(api.events, ['prepare', 'snapshot', 'restore', 'ban-marker', 'stop', 'ban-marker'])

    def test_preexisting_marker_without_snapshot_is_ambiguous(self):
        api = SnapshotIncus()
        api.item['config'][agent.SNAPSHOT_MARKER] = agent.marker_json(dict(task=TASK, uuid=UUID))
        api.refresh()
        self.assertEqual(api.auto(), dict(id=TASK, ok=False, error='snapshot_missing'))
        self.assertEqual(api.events, [])
        self.assertIn(agent.SNAPSHOT_MARKER, api.item['config'])

    def test_cleanup_failure_and_snapshot_properties(self):
        api = SnapshotIncus()
        api.keep_marker = True
        self.assertEqual(api.auto(), dict(id=TASK, ok=False, error='snapshot_cleanup_failed', snapshot=NAME))
        self.assertNotIn('stop', api.events)
        api.keep_marker = False
        api.snapshots[NAME]['stateful'] = True
        self.assertEqual(api.auto()['error'], 'snapshot_conflict')
        api.snapshots[NAME]['stateful'] = False
        api.snapshots[NAME]['expires_at'] = '2027-01-01T00:00:00Z'
        self.assertEqual(api.auto()['error'], 'snapshot_conflict')
        self.assertEqual(api.item['description'], 'operator description')
        self.assertNotIn('stop', api.events)

    def test_snapshot_survives_failed_stop_and_existing_marker_conflict(self):
        api = SnapshotIncus()
        api.stop_status = 'Running'
        self.assertEqual(api.auto(), dict(id=TASK, ok=False, error='stop_not_confirmed', snapshot=NAME))
        self.assertIn(NAME, api.snapshots)
        api.stop_status = 'Stopped'
        self.assertEqual(api.auto(), dict(id=TASK, ok=True, snapshot=NAME))
        self.assertEqual(api.events.count('snapshot'), 1)
        api = SnapshotIncus()
        api.item['config'][agent.SNAPSHOT_MARKER] = '{"task":"foreign"}'
        api.refresh()
        self.assertEqual(api.auto()['error'], 'snapshot_conflict')
        self.assertEqual(api.events, [])

    def test_inspection_exception_and_disabled_are_nonblocking(self):
        api = SnapshotIncus()
        self.assertEqual(api.auto(command(inspect=True)), dict(id=TASK, ok=True, snapshot=NAME,
                         inspection_error='inspection_disabled'))
        api = SnapshotIncus()
        with patch('agent.inspection_result', side_effect=RuntimeError('private')):
            self.assertEqual(api.auto(command(inspect=True), inspection=True),
                             dict(id=TASK, ok=True, snapshot=NAME, inspection_error='inspection_failed'))

    def test_inspection_best_effort_and_cached_ack(self):
        for success in (True, False):
            api = SnapshotIncus()
            sampler = agent.Sampler('/fake/socket')
            sampler.allow_control = sampler.allow_auto_ban = sampler.allow_inspection = True
            cmd = command(inspect=True)
            evidence = {'sampled': 123, 'processes': []}
            def inspect(*_):
                self.assertEqual(api.item['status'], 'Running')
                return dict(ok=True, evidence=evidence) if success else dict(ok=False, error='collection_failed')
            with patch('agent.incus_request', side_effect=api.request), patch('agent.inspection_result', side_effect=inspect) as collect:
                cache = agent.OrderedDict()
                result = agent.cached_control_result(cache, sampler, cmd, ROWS)
                self.assertEqual(result, dict(id=TASK, ok=True, snapshot=NAME,
                                              **({'evidence': evidence} if success else {'inspection_error': 'collection_failed'})))
                self.assertEqual(agent.cached_control_result(cache, sampler, cmd, []), result)
                collect.assert_called_once()

    def test_local_authorization_and_capability(self):
        with tempfile.TemporaryDirectory() as directory:
            cfg = Path(directory, 'agent.json')
            cfg.write_text(json.dumps(dict(url='https://example.invalid', token='t')))
            with self.assertRaises(ValueError):
                agent.set_auto_ban_config(cfg, True)
            agent.set_control_config(cfg, True)
            agent.set_auto_ban_config(cfg, True)
            self.assertTrue(json.loads(cfg.read_text())['allow_auto_ban'])
            agent.set_control_config(cfg, False)
            self.assertFalse(json.loads(cfg.read_text())['allow_auto_ban'])
        api = SnapshotIncus()
        api.item['state'] = {'pid': 42}
        sampler = agent.Sampler(connections=False)
        sampler.control_available = sampler.allow_control = True
        self.assertFalse(sampler.measure([api.item], 'member-a', 1)[0]['auto_ban_capable'])
        sampler.allow_auto_ban = True
        namespaces = {sampler.proc_root / '1' / 'ns' / 'net': 'net:[100]',
                      sampler.proc_root / '42' / 'ns' / 'net': 'net:[200]'}
        with patch('agent.os.readlink', side_effect=lambda path: namespaces[Path(path)]):
            self.assertTrue(sampler.measure([api.item], 'member-a', 2)[0]['auto_ban_capable'])
        self.assertTrue(api.auto()['ok'])
        self.assertTrue(sampler.measure([api.item], 'member-a', 3)[0]['auto_ban_capable'])

    def test_automatic_requires_known_distinct_network_namespaces(self):
        api = SnapshotIncus()
        api.item['state'] = {'pid': 42}
        sampler = agent.Sampler(connections=False)
        sampler.control_available = sampler.allow_control = sampler.allow_auto_ban = True
        host_path = sampler.proc_root / '1' / 'ns' / 'net'
        instance_path = sampler.proc_root / '42' / 'ns' / 'net'
        for host, instance in (('net:[100]', None), (None, 'net:[200]'),
                               (None, None), ('net:[100]', 'net:[100]')):
            with self.subTest(host=host, instance=instance):
                namespaces = {host_path: host, instance_path: instance}

                def readlink(path):
                    value = namespaces[Path(path)]
                    if value is None:
                        raise FileNotFoundError('synthetic namespace unavailable')
                    return value

                with patch('agent.os.readlink', side_effect=readlink):
                    row = sampler.measure([api.item], 'member-a', 1)[0]
                self.assertFalse(row['auto_ban_capable'])
                self.assertNotIn('subnet_scan', row)


    def test_automatic_excludes_raw_network_overrides_and_shared_pid(self):
        api = SnapshotIncus()
        api.item['state'] = {'pid': 42}
        sampler = agent.Sampler(connections=False)
        sampler.control_available = sampler.allow_control = sampler.allow_auto_ban = True
        other = deepcopy(api.item)
        other['name'] = 'another'
        other['config']['volatile.uuid'] = OTHER_UUID
        other['expanded_config']['volatile.uuid'] = OTHER_UUID
        self.assertTrue(all(not row['auto_ban_capable'] for row in sampler.measure([api.item,other], 'member-a', 1)))
        api.item['config']['raw.lxc'] = 'lxc.namespace.share.net = example'
        api.refresh()
        self.assertFalse(sampler.measure([api.item], 'member-a', 2)[0]['auto_ban_capable'])
        self.assertEqual(api.auto()['error'], 'ineligible')
        self.assertEqual(api.events, [])

def mapped_peer_fixture(root):
    net = root / '33' / 'net'
    net.mkdir(parents=True)

    def proc_ip(ip):
        packed = ipaddress.ip_address(ip).packed
        return ''.join(f'{int.from_bytes(packed[i:i+4], sys.byteorder):08X}' for i in range(0, len(packed), 4))

    def table(local, remote, base):
        return ('header\n' + f'0: {local}:0050 {remote}:0000 0A x\n' + ''.join(
            f'{i}: {local}:{port} {remote}:1234 01 0:0 0:0 0 1000 0 {base+i}\n'
            for i, port in enumerate(('0050', 'ABCD'), 1)))

    (net / 'tcp').write_text(table(proc_ip('127.0.0.1'), proc_ip('192.0.2.1'), 10))
    (net / 'tcp6').write_text(table(proc_ip('::1'), proc_ip('::ffff:192.0.2.1'), 20))


class TcpSampling(unittest.TestCase):
    def test_mapped_peer_counts_normalized_with_or_without_details(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            mapped_peer_fixture(root)
            for details in (False, True):
                identities = []
                p = agent.tcp_profile(33, root, details, identities)
                self.assertEqual((p['tcp'], p['src_count'], p['dst_count']), (4, 1, 1))
                self.assertEqual(len(identities[0][0]), 4)  # socket identities stay distinct
                if details:
                    self.assertEqual(p['src'], {'192.0.2.1': 2})
                    self.assertEqual(p['dst'], {'192.0.2.1': 2})
                else:
                    self.assertNotIn('src', p)
                    self.assertNotIn('dst', p)
            # Top-16 is applied to distinct canonical addresses, not raw
            # families. Add 16 other destinations (17 distinct in total).
            path = root / '33' / 'net' / 'tcp'
            with path.open('a') as stream:
                for i in range(1, 17):
                    packed = ipaddress.ip_address(f'198.51.100.{i}').packed
                    raw = f'{int.from_bytes(packed, sys.byteorder):08X}'
                    stream.write(f'{i+10}: 0100007F:ABCD {raw}:1234 01 0:0 0:0 0 1000 0 {100+i}\n')
            p = agent.tcp_profile(33, root, True)
            self.assertEqual((p['dst_count'], len(p['dst']), p['dst']['192.0.2.1']), (17, 16, 2))

    def test_report_timestamp_uses_capture_epoch_and_fake_fallback_is_fresh(self):
        sampler, host = agent.Sampler('/fake/socket'), agent.HostSampler()
        clock = [1000]
        config = dict(url='https://controller.invalid', token='demo')

        def get(path, sock):
            if path == '/1.0':
                return {'environment': {}}
            clock[0] += 5  # Incus collection completes later than loop start
            return []

        def measure(entries, member, at):
            self.assertEqual(at, 1005)
            clock[0] += 17  # costly measurement processing
            return []

        def host_collect():
            clock[0] += 3
            return {}

        with patch('agent.time.time', side_effect=lambda: clock[0]), \
                patch('agent.time.monotonic', side_effect=lambda: clock[0]), \
                patch('agent.incus_get', side_effect=get), patch.object(sampler, 'measure', side_effect=measure), \
                patch.object(host, 'collect', side_effect=host_collect), \
                patch('agent.post', return_value={'interval': 15}) as post, patch('builtins.print'):
            agent.run(sampler, host, config, once=True)
            self.assertEqual(post.call_args.args[3]['sampled'], 1005)
            self.assertEqual(clock[0], 1025)
            # Existing list-only collector fakes must not reuse the old epoch.
            with patch.object(sampler, 'collect', return_value=[]):
                agent.run(sampler, host, config, once=True)
                self.assertEqual(post.call_args.args[3]['sampled'], 1025)
                agent.run(sampler, host, config, once=True)
                self.assertEqual(post.call_args.args[3]['sampled'], 1028)

    def test_new_identity_span_incarnation_gaps_and_limits(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            net = root / '33' / 'net'
            net.mkdir(parents=True)
            def sockets(*inodes):
                (net / 'tcp').write_text('header\n' + ''.join(
                    f'{i}: 0100007F:ABCD 0100007F:1234 01 0:0 0:0 0 1000 0 {inode}\n'
                    for i, inode in enumerate(inodes)))
            api = SnapshotIncus()
            counters = dict(bytes_received=100, bytes_sent=90)
            api.item['state'] = dict(status='Running', pid=33, started_at='start', network={'eth0': {'counters': counters}})
            sampler = agent.Sampler(proc_root=root)
            def sample(now):
                return sampler.measure([api.item], 'member-a', now)[0]
            sockets(1, 2)
            self.assertNotIn('new_tcp', sample(1))
            counters['bytes_received'] += 10
            sockets(2, 3)
            row = sample(2.2)
            self.assertEqual((row['new_tcp'], row['sample_span'], row['rx_bytes']), (1, 2, 10))
            self.assertNotIn('0100007F', str(row))
            self.assertEqual(sample(3)['new_tcp'], 0)
            (net / 'tcp').unlink()
            self.assertNotIn('new_tcp', sample(4))
            sockets(4)
            self.assertNotIn('new_tcp', sample(5))
            self.assertEqual(sample(6)['new_tcp'], 0)
            api.item['config']['volatile.uuid'] = OTHER_UUID
            api.refresh()
            self.assertNotIn('new_tcp', sample(7))
            self.assertNotIn('sample_span', sample(700))
            sockets(5, 6)
            with patch('agent.TCP_ID_LIMIT', 1):
                self.assertNotIn('new_tcp', sample(701))
            self.assertNotIn('new_tcp', sample(702))
            self.assertEqual(sample(703)['new_tcp'], 0)


if __name__ == '__main__':
    unittest.main()
