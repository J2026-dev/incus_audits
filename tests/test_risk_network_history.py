"""Synthetic regressions for historical network lookups from a risk event."""
import http.client
import json
from pathlib import Path
import shutil
import subprocess
import tempfile
from threading import Thread
import unittest
from unittest.mock import patch

from audit import auth, rollups, store as s
from controller import Controller


UUID = '11111111-1111-4111-8111-111111111111'
OTHER_UUID = '22222222-2222-4222-8222-222222222222'
OLD_PEER, ROLLUP_PEER, OTHER_PEER = '192.0.2.1', '192.0.2.2', '198.51.100.1'
DEVICE_IP = '203.0.113.1'
TARGET = 'p/ct'
ROOT = Path(__file__).resolve().parents[1]


class RiskNetworkHistory(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.path = Path(folder.name) / 'test.sqlite3'
        self.clock = 1_800_000_000
        now = patch.object(s, 'now', side_effect=lambda: self.clock)
        now.start()
        self.addCleanup(now.stop)
        s.init(self.path)
        with s.connect(self.path, True) as db:
            self.token = s.enroll(db, s.issue(db, 'synthetic'))
            s.configure(db, {f'alert_{kind}': int(kind == 'cpu') for kind in s.ALERT_KINDS})
        self.report()
        with s.connect(self.path) as db:
            event, = s.dashboard(db)['events']
        self.binding = dict(event=event['id'], node=event['node'], target=event['target'],
                            uuid=event['uuid'], host_epoch=event['host_epoch'], hours=24)
        self.live = dict(id=event['node'], target=TARGET, hours=24)

    def report(self, *, uuid=UUID, name='ct', peer=OLD_PEER, cpu=300):
        self.clock += 1
        instance = dict(project='p', name=name, uuid=uuid, status='Running', cpu=cpu,
                        src={peer: 2}, src_count=1, ips=[DEVICE_IP])
        with s.connect(self.path, True) as db:
            s.report(db, self.token, dict(sampled=self.clock, instances=[instance],
                                         version='synthetic', arch='synthetic'))

    def read(self, payload=None):
        with s.connect(self.path) as db:
            return s.network(db, self.binding if payload is None else payload)

    def rebind(self):
        with s.connect(self.path, True) as db:
            self.token = s.enroll(db, s.rebind(db, dict(id=self.binding['node'], confirm='synthetic')))

    def assert_no_snapshot(self, result):
        self.assertEqual(result['instance_ips'], [])
        self.assertEqual(result['current'], {})
        self.assertEqual(result['counts'], dict(src=None, dst=None))

    def test_active_event_does_not_expose_current_snapshot(self):
        live = self.read(self.live)
        self.assertEqual(live['instance_ips'], [DEVICE_IP])
        self.assertEqual(live['current'], {'src': {OLD_PEER: 2}})
        result = self.read()
        self.assert_no_snapshot(result)
        self.assertEqual(result['rows'], live['rows'])
        self.assertEqual(result['peers'], {'src': {OLD_PEER: 2}, 'dst': {}})

    def test_original_target_and_uuid_filter_raw_and_rollups_after_name_reuse(self):
        epoch, node = self.binding['host_epoch'], self.binding['node']
        ts = self.clock - 1800
        packed = rollups.summarize([(ts, dict(uuid=UUID, src={ROLLUP_PEER: 4}, cpu=12)),
                                     (ts+3, dict(uuid=UUID, src={ROLLUP_PEER: 2}, cpu=22))], True)
        unrelated = rollups.summarize([(ts-300, dict(uuid=OTHER_UUID, src={OTHER_PEER: 8}, cpu=99))], True)
        with s.connect(self.path, True) as db:
            db.execute('INSERT INTO history_rollups VALUES(?,?,?,?,?,?,?)',
                       (node, epoch, TARGET, ts, ts+3, 300, packed))
            db.execute('INSERT INTO history_rollups VALUES(?,?,?,?,?,?,?)',
                       (node, epoch, TARGET, ts-300, ts-300, 3600, unrelated))
            for name, metrics in ((TARGET, {}), (TARGET, {'uuid': OTHER_UUID}), ('p/renamed', {'uuid': UUID})):
                db.execute('INSERT INTO samples(ts,node,target,metrics,host_epoch) VALUES(?,?,?,?,?)',
                           (self.clock, node, name, json.dumps(metrics | {'src': {OTHER_PEER: 9}}), epoch))
        self.report(name='renamed', peer=OTHER_PEER, cpu=707)
        self.report(uuid=OTHER_UUID, peer=OTHER_PEER, cpu=808)
        result = self.read()
        self.assert_no_snapshot(result)
        self.assertEqual(result['peers'], {'src': {OLD_PEER: 2, ROLLUP_PEER: 4}, 'dst': {}})
        self.assertEqual(result['peer_stats']['src'][ROLLUP_PEER], dict(observations=2, first=ts, last=ts+3))
        self.assertEqual((result['rollup_samples'], result['rollup_step'], result['step']), (2, 300, 900))
        self.assertEqual([(row['cpu'], row['samples']) for row in result['rows']], [(300, 1), (22, 2)])
        self.assertEqual(self.read(self.live)['peers']['src'], {OTHER_PEER: 9})

    def test_rebind_and_revocation_keep_old_epoch_even_with_identical_uuid(self):
        old_last = self.clock
        self.rebind()
        self.report(peer=OTHER_PEER, cpu=606)
        self.assertEqual(self.read(self.live)['peers']['src'], {OTHER_PEER: 2})
        with s.connect(self.path, True) as db:
            events = {event['id']: event for event in s.dashboard(db)['events']}
            new_epoch = next(event['host_epoch'] for event in events.values() if not event['ended'])
            # Exercise epoch filtering independently of the last-observation cutoff.
            db.execute('INSERT INTO samples(ts,node,target,metrics,host_epoch) VALUES(?,?,?,?,?)',
                       (old_last, self.binding['node'], TARGET,
                        json.dumps(dict(uuid=UUID, src={OTHER_PEER: 9})), new_epoch))
        self.assertEqual(events[self.binding['event']]['end_reason'], 'identity_changed')
        self.assertEqual(len({event['host_epoch'] for event in events.values()}), 2)

        bound = self.read()
        self.assert_no_snapshot(bound)
        self.assertEqual(bound['peers']['src'], {OLD_PEER: 2})
        with s.connect(self.path, True) as db:
            s.update_node(db, dict(id=self.binding['node'], confirm='synthetic'))
        self.assertEqual(self.read(), bound)

    def test_event_window_ends_at_last_observation_and_is_clamped_to_retention(self):
        self.clock += 5400
        self.report(peer=ROLLUP_PEER)
        last = self.clock
        self.report(peer=OTHER_PEER, cpu=20)
        peer_metrics = dict(uuid=UUID, src={OTHER_PEER: 9})
        with s.connect(self.path, True) as db:
            db.execute('INSERT INTO history_rollups VALUES(?,?,?,?,?,?,?)',
                       (self.binding['node'], self.binding['host_epoch'], TARGET, last-5, last+1, 300,
                        rollups.summarize([(last-5, peer_metrics), (last+1, peer_metrics)], True)))
        self.clock = last + 23 * 3600
        recent = self.binding | {'hours': 1}
        result = self.read(recent)
        self.assertEqual(result['event_end'], last)
        self.assertEqual(result['peers']['src'], {ROLLUP_PEER: 2})
        self.assertTrue(result['partial_rollup'])
        self.assertEqual(result['rollup_samples'], 0)
        self.assertEqual(self.read(self.live | {'hours': 1})['rows'], [])
        self.assertEqual(self.read(self.live)['peers']['src'], {ROLLUP_PEER: 2, OTHER_PEER: 9})

        self.clock = last + 24 * 3600 - 1  # The anchor is exactly the first retained second.
        self.assertEqual(self.read(recent)['peers']['src'], {ROLLUP_PEER: 2})
        self.clock += 1
        result = self.read(recent)
        self.assertEqual(result['event_end'], last)
        self.assertEqual(result['rows'], [])
        self.assertIsNone(result['peers'])
        self.assertFalse(result['partial_rollup'])

    def test_purged_samples_never_select_a_replacement(self):
        self.report(uuid=OTHER_UUID, peer=OTHER_PEER)
        with s.connect(self.path, True) as db:
            db.execute('DELETE FROM samples WHERE ts<?', (self.clock,))
            # Without a live target, the ordinary archived lookup would also
            # select the most recently observed UUID. The event lookup must not.
            db.execute("UPDATE nodes SET snapshot='[]'")
        self.assertEqual(self.read(self.live)['peers']['src'], {OTHER_PEER: 2})
        result = self.read()
        self.assert_no_snapshot(result)
        self.assertEqual(result['rows'], [])
        self.assertIsNone(result['peers'])
        self.assertEqual(result['peer_stats'], {'src': {}, 'dst': {}})

    def test_missing_or_stale_bindings_are_rejected_not_retried_by_name(self):
        for key in self.binding:
            with self.subTest(missing=key), self.assertRaises((KeyError, ValueError)):
                self.read({k: v for k, v in self.binding.items() if k != key})
        for change in (dict(event=True), dict(event=0), dict(event=999), dict(node=99), dict(node=True),
                       dict(target='p/renamed'), dict(target=''), dict(uuid=OTHER_UUID), dict(uuid=None),
                       dict(host_epoch=OTHER_UUID), dict(host_epoch=''), dict(hours=6), dict(id=1)):
            with self.subTest(change=change), self.assertRaises(ValueError):
                self.read(self.binding | change)
        for key in ('node', 'uuid', 'host_epoch'):
            with self.subTest(stray=key), self.assertRaises(ValueError):
                self.read(self.live | {key: self.binding[key]})

        self.rebind()
        self.report(peer=OTHER_PEER)
        with s.connect(self.path, True) as db:
            db.execute('DELETE FROM events WHERE id=?', (self.binding['event'],))
            db.execute('UPDATE events SET id=?', (self.binding['event'],))
        # The same event ID, node, target and UUID now represent a different epoch.
        with self.assertRaises(ValueError):
            self.read()

    def test_legacy_events_cannot_borrow_the_current_uuid_or_epoch(self):
        for field in ('uuid', 'host_epoch'):
            with self.subTest(field=field):
                with s.connect(self.path, True) as db:
                    db.execute(f'UPDATE events SET {field}=NULL WHERE id=?', (self.binding['event'],))
                    legacy = s.dashboard(db)['events'][0]
                self.assertIsNone(legacy[field])
                for payload in (self.binding, self.binding | {field: None}):
                    with self.assertRaises(ValueError):
                        self.read(payload)
                with s.connect(self.path, True) as db:
                    db.execute(f'UPDATE events SET {field}=? WHERE id=?', (self.binding[field], self.binding['event']))

    def test_network_route_geolocates_only_the_events_matching_historical_peers(self):
        self.report(uuid=OTHER_UUID, peer=OTHER_PEER)
        password = 'synthetic-test-password'
        api = Controller(self.path, '', 0, {'ADMIN_PASSWORD_HASH': auth.encode(password)})
        self.addCleanup(api.server_close)
        serving = Thread(target=api.serve_forever, kwargs={'poll_interval': 0.01}, daemon=True)
        serving.start()
        self.addCleanup(serving.join, 5)
        self.addCleanup(api.shutdown)
        cookie = api.login('incus', password)
        connection = http.client.HTTPConnection('127.0.0.1', api.server_port, timeout=5)
        self.addCleanup(connection.close)
        headers = {'Content-Type': 'application/json', 'X-Audit': '1', 'Cookie': 'ia=' + cookie,
                   'Origin': f'http://127.0.0.1:{api.server_port}'}
        with patch.object(api.geo, 'lookup', return_value={'locations': {}}) as lookup:
            connection.request('POST', '/api/v1/network', json.dumps(self.binding), headers)
            response = connection.getresponse()
            self.assertEqual(response.status, 200)
            self.assert_no_snapshot(json.load(response))
            lookup.assert_called_once_with({OLD_PEER})
            connection.request('POST', '/api/v1/network', json.dumps(self.binding | {'uuid': OTHER_UUID}), headers)
            response = connection.getresponse()
            self.assertEqual(response.status, 400)
            self.assertEqual(set(json.load(response)), {'error'})
            lookup.assert_called_once()


class RiskNetworkFrontend(unittest.TestCase):
    def test_event_history_submits_frozen_historical_selector_on_every_window(self):
        node = shutil.which('node')
        if not node:
            self.skipTest('Node is needed to run the production frontend functions')
        script = r'''
const assert = require('node:assert/strict');
const fs = require('node:fs');
const vm = require('node:vm');
const app = fs.readFileSync(process.argv[1], 'utf8');
function extract(name, next) {
  const start = app.indexOf(`function ${name}(`);
  const end = app.indexOf(`\nfunction ${next}(`, start);
  assert(start >= 0 && end > start);
  return app.slice(start, end);
}
const range = {}, panel = {isConnected:true}, calls = [], messages = [], modes = [];
const uuid = '11111111-1111-4111-8111-111111111111';
const host_epoch = '22222222-2222-4222-8222-222222222222';
const event = {id:7, node:2, target:'p/original', uuid, host_epoch};
const state = {events:[event], get nodes() { throw Error('not a live lookup'); }};
let failure;
const ctx = vm.createContext({state, date:String, esc:String, toast:m=>messages.push(m),
  showDetail: (title, _, body)=>{
    assert.equal(title, 'p/original');
    assert.match(body, /value="1">60 /);
  },
  $: key=>({'#network':panel, '#history-range':range})[key],
  api: async (route, data)=>{
    calls.push([route, JSON.parse(JSON.stringify(data))]);
    if (failure) throw Error(failure);
    return {step:60, retention:24, event_end:1800000001, partial_rollup:true, instance_ips:['203.0.113.1']};
  },
  historyRollupNotice:data=>{assert.equal(data.partial_rollup, false); return '';}, historyTable:()=>'',
  instanceAddressPanel:()=>{ throw Error('no current addresses'); },
  peerPanel:(_, prefs)=>modes.push(prefs.mode)
});
vm.runInContext(extract('historySection', 'showDetail') + '\n' +
                extract('loadNetworkHistory', 'agentCommand'), ctx);
(async ()=>{
  ctx.eventHistory(7);
  await new Promise(setImmediate);
  const selector = {event:7, node:2, target:'p/original', uuid, host_epoch};
  assert.deepEqual(calls, [['network', {...selector, hours:24}]]);
  assert.doesNotMatch(panel.innerHTML, /value="now"|203\.0\.113\.1/);
  assert.match(panel.innerHTML, /1800000001/);
  assert.match(panel.innerHTML, /\u7ec8\u70b9/);
  Object.assign(event, {target:'p/replacement', uuid:null, host_epoch:null});
  range.value = '1';
  await range.onchange();
  assert.deepEqual(calls[1], ['network', {...selector, hours:1}]);
  assert.deepEqual(modes, ['period','period']);
  failure = 'historical request rejected';
  await range.onchange();
  assert.equal(calls.length, 3);
  assert.deepEqual(calls[2], calls[1]);
  assert.equal(panel.textContent, failure);
  ctx.eventHistory(7);
  ctx.eventHistory(999);
  assert.equal(calls.length, 3);
  assert.equal(messages.length, 2);
})().catch(error=>{console.error(error); process.exitCode=1;});
'''
        result = subprocess.run([node, '-e', script, str(ROOT / 'frontend/app.js')], cwd=ROOT,
                                capture_output=True, text=True, encoding='utf-8', timeout=30)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)


if __name__ == '__main__':
    unittest.main()
