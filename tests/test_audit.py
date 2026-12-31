import json
import http.client
from pathlib import Path
import tempfile
import threading
import unittest
from unittest.mock import patch
from uuid import uuid4

import agent
from audit import store as s
from audit.services import Services, telegram_command
from controller import Controller


class Sampling(unittest.TestCase):
    def test_retry_until_reconnected(self):
        sampler, host = agent.Sampler(), agent.HostSampler()
        config = dict(url='https://example.invalid', token='demo')
        with (patch.object(sampler, 'collect', side_effect=[[i] for i in range(6)]),
              patch.object(host, 'collect', return_value={}),
              patch('agent.post', side_effect=[TimeoutError(), ConnectionError(), http.client.RemoteDisconnected(),
                                              {'interval': 12}, OSError(), {'interval': 15}]) as send,
              patch('agent.time.sleep', side_effect=[None]*5+[KeyboardInterrupt()]) as sleep,
              self.assertLogs(level='WARNING'), self.assertRaises(KeyboardInterrupt)):
            agent.run(sampler, host, config)
        self.assertEqual([c.args[0] for c in sleep.call_args_list], [30, 30, 30, 12, 30, 15])
        self.assertEqual([c.args[3]['instances'] for c in send.call_args_list], [[i] for i in range(6)])
        with (patch.object(sampler, 'collect', side_effect=TimeoutError()), self.assertRaises(TimeoutError)):
            agent.run(sampler, host, config, once=True)

    def test_socket_detection(self):
        valid = {'auth': 'trusted', 'environment': {'server': 'incus'}}
        paths = ['/run/missing', '/run/stale', '/run/stale', '/run/other', '/run/incus/unix.socket']
        with (patch.object(Path, 'is_socket', side_effect=[False, True, True, True]),
              patch.object(agent, 'incus_get', side_effect=[ConnectionRefusedError(), {}, valid]) as get,
              patch('builtins.print')):
            self.assertEqual(agent.detect_socket(paths), paths[-1])
            self.assertEqual(get.call_count, 3)
            get.assert_called_with('/1.0', paths[-1])
        with (patch.object(Path, 'is_socket', return_value=True), patch('builtins.print'),
              patch.object(agent, 'incus_get', return_value=dict(valid, auth='untrusted'))):
            with self.assertRaisesRegex(SystemExit, 'INCUS_SOCKET'):
                agent.detect_socket(['/srv/custom/unix.socket'])
            with self.assertRaisesRegex(SystemExit, '绝对'):
                agent.detect_socket(['relative'])

    def test_counters_and_allowance(self):
        counters = {'bytes_received': 32, 'bytes_sent': 123}
        state = dict(status='Running', pid=91, cpu={'usage': 1000000000},
                     network={'eth0': {'counters': counters}, 'lo': {'counters': counters}},
                     disk={'os': {'usage': 11}}, memory={'usage': 10})
        row = dict(name='ct', type='container', project='tenants', state=state, location='a',
                   expanded_config={'limits.cpu': '1', 'limits.cpu.allowance': '15%', 'limits.memory': '128MB',
                                    'user.user-data': 'tenant-password'},
                   expanded_devices={'os': {'type': 'disk', 'path': '/', 'size': '512MiB'},
                                     'eth0': {'type': 'nic', 'limits.max': '100Mbit'}})
        # Synthetic PID 91 must not resolve to an unrelated real host process.
        # A shared host netns correctly suppresses network attribution in the
        # sampler, so isolate procfs for this counters/allowance-only fixture.
        proc = tempfile.TemporaryDirectory()
        self.addCleanup(proc.cleanup)
        sampler = agent.Sampler(connections=False, proc_root=Path(proc.name))
        first = sampler.measure([row, dict(row, type='virtual-machine'),dict(row, location='b')], 'a', 1)
        self.assertEqual(len(first), 1)
        self.assertNotIn('tenant-password', str(first))
        self.assertNotIn('cpu', first[0])
        self.assertNotIn('rx_rate', first[0])
        counters['bytes_received'] += 12500000
        state['cpu']['usage'] += 150000000
        measured = s.clean(sampler.measure([row], 'a', 3)[0])
        self.assertEqual((measured['cpu'], measured['cpu_pct'], measured['rx_pct']), (7.5, 50, 50))
        self.assertEqual(measured['disk_total'], 536870912)
        self.assertEqual(measured['memory_total'], 128000000)
        counters['bytes_received'] = 1
        self.assertNotIn('rx_rate', sampler.measure([row], 'a', 4)[0])
        state['pid'] = 92
        self.assertNotIn('cpu', sampler.measure([row], 'a', 6)[0])

    def test_socket_counts(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            net = root/'20'/'net'
            net.mkdir(parents=True)
            for f in ('tcp','tcp6','udp'):
                (net/f).write_text('header\n0: x y 01 x\n1: x y 0A x\n')
            self.assertEqual(agent.socket_count(20,'tcp',root),2)
            self.assertEqual(agent.socket_count(20,'udp',root),2)
            self.assertIsNone(agent.socket_count(21,'tcp',root))

    def test_tcp_profile(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            net = root/'30'/'net'
            net.mkdir(parents=True)
            (net/'tcp').write_text('header\n0: 00000000:0050 00000000:0000 0A x\n'
                                   '1: 0100007F:0050 0100007F:AC00 01 x\n'
                                   '2: 0100007F:AC00 0100007F:0050 01 x\n'
                                   '3: 0100007F:AC00 0100007F:0050 06 x\n'
                                   '4: 0100007F:AC00 0100007F:0050 02 x\n')
            basic = agent.tcp_profile(30, root)
            self.assertEqual((basic['tcp'], basic['tcp_total'], basic['syn'], basic['time_wait']), (2,4,1,1))
            self.assertEqual(basic['listen'], [80])
            self.assertNotIn('src', basic)
            (net/'tcp6').write_text('header\n0: 00000000000000000000000001000000:AC01 00000000000000000000000001000000:0050 01 x\n')
            peers = agent.tcp_profile(30, root, True)
            self.assertEqual(peers['src'], {'127.0.0.1': 1})
            self.assertEqual(peers['dst'], {'127.0.0.1': 1, '::1': 1})
            self.assertEqual(agent.tcp_profile(31, root), {})

    def test_plaintext_rejected(self):
        with self.assertRaises(ValueError):
            agent.post('http://example.invalid','/','fake',{})


class Store(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.path = Path(self.tmp.name)/'audit.db'
        self.ts = 1800000000  # UTC hour/minute boundary; advance each real sample
        for module in ('audit.store', 'audit.storage'):
            clock = patch(module + '.now', side_effect=lambda: self.ts)
            clock.start()
            self.addCleanup(clock.stop)
        s.init(self.path)
        with s.connect(self.path, True) as db:
            self.code = s.issue(db, 'private-host')
            self.token = s.enroll(db, self.code)

    def push(self, *, advance=1, sampled=None, host=None, response=False, **extra):
        self.ts += advance
        row = dict(name='private-ct', project='p', status='Running', ips=['10.9.8.7'], cpu=1, rx_bytes=20)
        row.update(extra)
        with s.connect(self.path, True) as db:
            return s.report(db, self.token, dict(instances=[row], sampled=self.ts if sampled is None else sampled,
                            version='test', arch='arm64', host=host or {}), response=response)

    def test_pairing_once_expired_and_revocation(self):
        with s.connect(self.path, True) as db:
            with self.assertRaises(s.Denied):
                s.enroll(db,self.code)
            code = s.issue(db,'new')
            with patch('audit.store.now', return_value=s.now()+601), self.assertRaises(s.Denied):
                s.enroll(db,code)
            s.update_node(db,dict(id=1,interval=42))
        self.assertEqual(self.push(),42)
        with s.connect(self.path, True) as db:
            s.update_node(db,dict(id=1,confirm='private-host'))
        with self.assertRaises(s.Denied):
            self.push()

    def test_incident_and_retention(self):
        self.push(tcp=2100, tx_bytes=0)
        self.push(tcp=2200, tx_bytes=0)
        self.push(tcp=None, tx_bytes=0)
        with s.connect(self.path, True) as db:
            out = s.dashboard(db)
            self.assertEqual(out['active'],1)
            self.assertEqual(out['events'][0]['hits'],2)
            self.assertEqual(out['trend'][0]['rx'],60)
            self.assertEqual(out['unacked'], 1)
            s.acknowledge(db,1)
        self.push(tcp=2400)
        with s.connect(self.path) as db:
            out = s.dashboard(db)
            self.assertEqual((out['active'], out['unacked']), (1, 0))
        self.push(tcp=1)
        with s.connect(self.path, True) as db:
            self.assertEqual(s.dashboard(db)['active'],0)
            self.assertEqual(db.execute('SELECT count(*) FROM outbox').fetchone()[0],2)
            with patch('audit.store.now', return_value=s.now() + 32*86400):
                s.configure(db, {'alert_offline': 0})
                s.maintain(db)
            out = s.dashboard(db)
            self.assertEqual((out['events'],out['trend']),([],[]))
            self.assertTrue(out['nodes'][0]['instances'])
            self.assertTrue(out['logs'])

    def test_alert_policy_modes(self):
        self.push(memory=99, memory_total=100)
        with s.connect(self.path, True) as db:
            data = s.dashboard(db)
            self.assertEqual(data['events'], [])
            self.assertEqual(data['nodes'][0]['instances'][0]['memory'], 99)
            self.assertEqual(data['settings']['alert_memory_pct'], 0)
            s.configure(db, {'alert_memory_pct': 1, 'alert_processes': 0})
            with self.assertRaises(ValueError):
                s.configure(db, {'alert_cpu': 3})
        self.push(memory=98, memory_total=100, processes=900, tcp=2400)
        with s.connect(self.path, True) as db:
            data = s.dashboard(db)
            self.assertEqual({e['kind'] for e in data['events']}, {'memory_pct', 'tcp'})
            self.assertEqual([r[0] for r in db.execute('SELECT kind FROM outbox')], ['tcp'])
            s.configure(db, {'alert_memory_pct': 0, 'alert_tcp': 1})
            self.assertEqual(db.execute('SELECT count(*) FROM outbox').fetchone()[0], 0)
            data = s.dashboard(db)
            self.assertEqual(data['unacked'], 1)
            self.assertEqual(data['events'][-1]['end_reason'], 'disabled')
        self.push(memory=99, memory_total=100, tcp=1)
        with s.connect(self.path, True) as db:
            self.assertEqual(s.dashboard(db)['active'], 0)
            self.assertEqual(db.execute('SELECT count(*) FROM outbox').fetchone()[0], 0)
            s.configure(db, {'alert_memory_pct': 2})
        self.push(memory=99, memory_total=100)
        self.push(memory=10, memory_total=100)
        with s.connect(self.path) as db:
            self.assertEqual([r[0] for r in db.execute('SELECT kind FROM outbox')], ['memory_pct']*2)

    def test_legacy_policy_migration(self):
        with s.connect(self.path, True) as db:
            db.execute('ALTER TABLE outbox DROP COLUMN kind')
            db.execute('ALTER TABLE events DROP COLUMN end_reason')
            for i, kind in enumerate(('memory_pct', 'cpu'), 1):
                db.execute('INSERT INTO events(id,node,target,kind) VALUES(?,1,?,?)', (i, 'test', kind))
                db.execute('INSERT INTO outbox(ts,body) VALUES(?,?)', (s.now(), f'中风险 #{i} · test'))
        s.init(self.path)
        s.init(self.path)
        with s.connect(self.path) as db:
            data = s.dashboard(db)
            self.assertEqual((data['active'], data['unacked']), (1, 1))
            self.assertEqual(data['events'][1]['end_reason'], 'disabled')
            self.assertEqual([r[0] for r in db.execute('SELECT kind FROM outbox')], ['cpu'])

    def test_offline_policy(self):
        with s.connect(self.path, True) as db:
            db.execute('UPDATE nodes SET created=1,seen=2')
            s.configure(db, {'alert_offline': 0})
            s.maintain(db)
            self.assertEqual(s.dashboard(db)['active'], 0)
            s.configure(db, {'alert_offline': 1})
            s.maintain(db)
            self.assertEqual(s.dashboard(db)['unacked'], 1)
            self.assertEqual(db.execute('SELECT count(*) FROM outbox').fetchone()[0], 0)

    def test_network_event_types(self):
        self.push(src_count=120, dst_count=400, info={'network':'eth0'})
        with s.connect(self.path, True) as db:
            self.assertEqual(s.dashboard(db)['active'], 0)
            s.configure(db, dict(alert_src_count=1, alert_dst_count=2, alert_rate_limit=1, dst_count=250))
        self.push(src_count=120, dst_count=400, info={'network':'eth0'})
        with s.connect(self.path) as db:
            self.assertEqual({e['kind'] for e in s.dashboard(db)['events']}, {'src_count','dst_count','rate_limit'})
            self.assertEqual(db.execute('SELECT count(*) FROM outbox').fetchone()[0], 1)
        self.push(src_count=1, dst_count=2, info={'network':'eth0', 'rx_limit':'5Mbit', 'tx_limit':'5Mbit'})
        with s.connect(self.path) as db:
            self.assertEqual(s.dashboard(db)['active'], 0)

    def test_scoped_storage_and_rollback(self):
        from audit import storage
        scope = dict(node=1, start=3600, end=7200)
        with s.connect(self.path, True) as db:
            s.enroll(db, s.issue(db, 'other'))
            for node in (1,2):
                for ts in (3599,3600,7199,7200):
                    db.execute("INSERT INTO samples(ts,node,target,metrics) VALUES(?,?, 'p/c','{}')", (ts, node))
                for ts in (0,3600,7200):
                    db.execute('INSERT INTO hourly VALUES(?,?,0,0,0)', (ts,node))
                db.execute('INSERT INTO reports(ts,node) VALUES(4000,?)', (node,))
                db.execute('INSERT INTO events(node,ended) VALUES(?,4000)', (node,))
                db.execute('INSERT INTO events(node,ended) VALUES(?,NULL)', (node,))
            db.execute('INSERT INTO reports(ts) VALUES(4000)')
            counts = storage.preview(db, scope)['counts']
            self.assertEqual(counts, dict(samples=2,host_samples=0,pool_samples=0,hourly=1,events=1,reports=1,abuse_cases=0))
            self.assertEqual(storage.preview(db, dict(scope, start=3601))['counts']['hourly'], 0)
            for invalid in [dict(node=9),dict(start=7200),dict(node=False),dict(end=s.now()+7200)]:
                with self.assertRaises(ValueError):
                    storage.preview(db, dict(scope, **invalid))
        with self.assertRaises(ValueError), s.connect(self.path, True) as db:
            storage.purge(db, dict(scope, counts=dict(counts,reports=2), confirm='清除历史'))
        with s.connect(self.path, True) as db:
            self.assertEqual(storage.preview(db, scope)['counts'], counts)
            storage.purge(db, dict(scope, counts=counts, confirm='清除历史'))
            self.assertEqual(storage.preview(db, dict(scope, node=2))['counts'], counts)
            self.assertEqual(storage.preview(db, dict(scope, node=0))['counts']['reports'], 2)
            self.assertEqual(db.execute('SELECT count(*) FROM events WHERE ended IS NULL').fetchone()[0], 2)
            self.assertEqual([r[0] for r in db.execute('SELECT ts FROM samples WHERE node=1 ORDER BY ts')], [3599,7200])


    def test_network_history_and_alerts(self):
        with s.connect(self.path, True) as db:
            s.configure(db, {'alert_memory_pct': 2})
        self.push(tcp=5, processes=700, memory=95, memory_total=100, src={'192.0.2.1': 2}, src_count=3)
        self.push(tcp=3, processes=20, memory=10, memory_total=100, src={'192.0.2.1': 2}, src_count=1,
                  tx_bytes=42, rx_rate=5, tx_rate=7)
        with s.connect(self.path) as db:
            h = s.network(db, dict(id=1, target='p/private-ct', hours=1))
            b = h['rows'][0]
            self.assertEqual((b['tcp_min'],b['tcp'],b['traffic'],b['speed'],b['deltas'],b['samples']), (3,5,62,12,1,2))
            self.assertEqual(h['peers']['src'], {'192.0.2.1': 2})
            self.assertEqual(h['current']['src'], {'192.0.2.1': 2})
            self.assertEqual(h['counts']['src'], 1)
            self.assertEqual(h['limited_by_side'], {'src': True, 'dst': False})
            self.assertEqual(h['peer_stats']['src']['192.0.2.1'], dict(observations=2, first=b['ts']+1, last=b['ts']+2))
            self.assertEqual({e['kind'] for e in s.dashboard(db)['events'] if e['ended']}, {'memory_pct','processes'})
            with self.assertRaises(ValueError):
                s.network(db, dict(id=1, target='p/private-ct', hours=123))
        self.ts += 1
        with s.connect(self.path, True) as db:
            s.report(db,self.token,dict(instances=[],sampled=s.now(),version='test',arch='test'))
            self.assertTrue(s.network(db, dict(id=1, target='p/private-ct', hours=24))['rows'])

    def test_duplicate_and_stale_reports_are_noops(self):
        uid = str(uuid4())
        row = dict(uuid=uid, ban=False, ban_capable=True, inspect_capable=True,
                   tcp=2000, rx_bytes=10, tx_bytes=20)
        self.push(host={'cpu': 10}, **row)
        first = self.ts
        with s.connect(self.path, True) as db:
            manual = s.control.enqueue(db, dict(id=1, target='p/private-ct', uuid=uid,
                                               action='ban', confirm='p/private-ct'))
            job = s.inspection.enqueue(db, dict(id=1, target='p/private-ct', uuid=uid))
            before = {table: s.records(db, 'SELECT * FROM ' + table) for table in
                      ('nodes', 'host_snapshot', 'host_samples', 'samples', 'hourly', 'events', 'outbox',
                       'commands', 'inspection_jobs', 'abuse_observations')}
        # Duplicate, older, future-dated, and a newer-but-too-old sample.
        for advance, sampled in ((1, first), (1, first-1), (1, first+600), (60, first+1)):
            with self.subTest(sampled=sampled):
                stale_row = dict(row, tcp=1, status='Stopped', uuid=str(uuid4()), rx_bytes=999)
                self.assertEqual(self.push(advance=advance, sampled=sampled, host={'cpu': 99},
                                           response=True, **stale_row), {'interval': 15})
                with s.connect(self.path) as db:
                    for table, expected in before.items():
                        self.assertEqual(s.records(db, 'SELECT * FROM ' + table), expected, table)
        # The old future report did not poison the watermark. Only fresh data
        # may deliver the pending manual command; its inspection stays queued.
        self.assertEqual(self.push(response=True, host={'cpu': 30}, **row)['command']['id'], manual['id'])
        current = self.ts
        self.assertEqual(self.push(sampled=current, response=True, **row), {'interval': 15})
        with s.connect(self.path) as db:
            self.assertEqual(tuple(db.execute('SELECT count(*),sum(hits) FROM events').fetchone()), (1, 2))
            self.assertEqual(tuple(db.execute('SELECT rx,tx FROM hourly').fetchone()), (20, 40))
            self.assertEqual(db.execute('SELECT count(*) FROM samples').fetchone()[0], 2)
            self.assertIsNone(db.execute('SELECT delivered FROM inspection_jobs WHERE id=?', (job['id'],)).fetchone()[0])

    def test_report_freshness_inclusive_bounds_and_legacy_scalar(self):
        # An old agent needs neither capabilities nor sample_span. Bounds are
        # inclusive, but a far-future report must not poison the node watermark.
        start = self.ts
        self.assertEqual(self.push(advance=0, sampled=start-31), 15)
        with s.connect(self.path) as db:
            self.assertIsNone(db.execute('SELECT sampled FROM nodes').fetchone()[0])
        self.assertEqual(self.push(advance=0, sampled=start-30), 15)
        self.assertEqual(self.push(advance=0, sampled=start+31), 15)
        self.assertEqual(self.push(advance=0, sampled=start+30), 15)
        with s.connect(self.path) as db:
            self.assertEqual(db.execute('SELECT sampled FROM nodes').fetchone()[0], start+30)
            self.assertEqual(db.execute('SELECT count(*) FROM samples').fetchone()[0], 2)

    def test_hourly_complete_pairs_running_only_and_zero(self):
        self.push(rx_bytes=100, tx_bytes=None, tcp=3)
        self.push(rx_bytes=None, tx_bytes=200, tcp=5)
        self.push(status='Stopped', rx_bytes=900, tx_bytes=800, tcp=999)
        with s.connect(self.path) as db:
            self.assertEqual(tuple(db.execute('SELECT peak,rx,tx FROM hourly').fetchone()), (5, None, None))
            b = s.network(db, dict(id=1, target='p/private-ct', hours=1))['rows'][0]
            self.assertEqual((b['samples'], b['deltas']), (2, 0))
            self.assertNotIn('traffic', b)
        self.push(rx_bytes=0, tx_bytes=0, tcp=0)
        with s.connect(self.path) as db:
            self.assertEqual(tuple(db.execute('SELECT peak,rx,tx FROM hourly').fetchone()), (5, 0, 0))
        # Also avoid combining the missing directions from different containers
        # in the same report; only the third running row has a valid pair.
        self.ts += 1
        rows = [dict(project='p', name=name, status='Running', rx_bytes=rx, tx_bytes=tx, tcp=tcp)
                for name, rx, tx, tcp in (('rx', 100, None, 2), ('tx', None, 200, 3), ('both', 7, 8, 4))]
        with s.connect(self.path, True) as db:
            s.report(db, self.token, dict(instances=rows, sampled=self.ts, version='old', arch='test'))
            self.assertEqual(tuple(db.execute('SELECT peak,rx,tx FROM hourly').fetchone()), (9, 7, 8))

    def test_offline_and_recovery(self):
        self.push()
        with s.connect(self.path, True) as db:
            db.execute('UPDATE nodes SET created=1,seen=2')
            s.maintain(db)
            self.assertEqual(s.dashboard(db)['active'],1)
        self.push()
        with s.connect(self.path) as db:
            self.assertEqual(s.dashboard(db)['active'],0)

    def test_ai_privacy(self):
        self.push(tcp=12, src={'192.0.2.1': 1}, listen=[5555])
        service = Services(self.path, dict(AI_API_KEY='mock',AI_BASE_URL='https://example.invalid/v1',AI_MODEL='test'))
        with patch('audit.services.request', return_value={'choices':[{'message':{'content':'ok'}}]}) as request:
            for level in ['snapshot','hour','day']:
                service.analyze(dict(id=1,target='p/private-ct',level=level))
                url, body, _ = request.call_args.args
                self.assertTrue(url.endswith('/v1/chat/completions'))
                self.assertNotIn('private', str(body))
                self.assertNotIn('10.9.8.7', str(body))
                self.assertNotIn('192.0.2.1', str(body))
                self.assertEqual('series' in str(body),level!='snapshot')
        with s.connect(self.path) as db:
            self.assertEqual(len(s.dashboard(db)['reports']),3)

    def test_ai_cdn_and_scan_context_is_anonymous(self):
        from audit.services import evidence
        from unittest.mock import Mock
        geo = Mock()
        geo.lookup.return_value = {'locations': {
            '192.0.2.1': {'cdn': 'cloudflare', 'cdn_source': 'official_prefix', 'asn': 123, 'org': 'private-org'},
            '192.0.2.2': {'cdn': 'akamai', 'cdn_source': 'asn', 'ip2region': {'city': 'private-city'}},
            '192.0.2.3': {'country': 'private-country'}}}
        scan = dict(window_seconds=120, port=22, destinations=17, syn_sent=16, established=1, syn_only=16)
        later = dict(window_seconds=120, port=22, destinations=2, syn_sent=2, established=0, syn_only=2)
        peers = {'192.0.2.1': 2, '192.0.2.2': 1, '192.0.2.3': 1}
        self.push(dst=peers, dst_count=10, subnet_scan=scan)
        self.push(dst=peers, dst_count=10, subnet_scan=later)
        with s.connect(self.path) as db:
            _, payload = evidence(db, 1, 'p/private-ct', 'hour', geo)
        self.assertEqual(payload['dst_cdn_context'], dict(listed_destinations=3, observed_destinations=10,
                         official_prefix_matches=1, asn_reference_matches=1, unclassified=1))
        self.assertEqual(payload['subnet_scan'], later)
        self.assertEqual(payload['subnet_scan_peak'], scan)
        self.assertNotIn('192.0.2.', str(payload))
        self.assertNotIn('private-', str(payload))
        self.assertNotIn('cloudflare', str(payload))
        self.assertNotIn('akamai', str(payload))

    def test_dav_recovery(self):
        from audit import administrators
        self.push()
        with s.connect(self.path, True) as db:
            administrators.bootstrap(db, {}, 'local-test-only-password')
            encoded = administrators.account(db, 'incus')['password_hash']
        service = Services(self.path, dict(DAV_URL='https://example.invalid/folder',DAV_USER='mock',DAV_PASSWORD='mock'))
        copy = self.path.with_name('snapshot.db')
        def receive(url, stream, headers, size):
            copy.write_bytes(stream.read())
            self.assertEqual(size,copy.stat().st_size)
            self.assertIn('Basic ',headers['Authorization'])
        with patch('audit.services.request',side_effect=receive):
            service.backup()
        self.assertNotIn(encoded.encode('ascii'), copy.read_bytes())
        with s.connect(copy) as db:
            self.assertIsNone(db.execute("SELECT name FROM sqlite_master WHERE name='administrators'").fetchone())
            self.assertEqual(db.execute('PRAGMA integrity_check').fetchone()[0],'ok')
            self.assertEqual(db.execute('SELECT hash FROM nodes').fetchone()[0],s.digest(self.token))
            self.assertEqual(s.dashboard(db)['nodes'][0]['instances'][0]['tcp'],None)

    def test_telegram(self):
        self.push(tcp=3000)
        svc = Services(self.path,dict(TG_USER_ID='7',TG_TOKEN='mock'))
        msg = {'from':{'id':7},'chat':{'id':7,'type':'private'},'text':'/ack 1','date':s.now()}
        with s.connect(self.path,True) as db:
            self.assertIsNone(telegram_command(db,msg,8))
            self.assertIsNone(telegram_command(db,dict(msg,chat={'id':7,'type':'group'}),7))
        with patch.object(svc,'telegram',side_effect=[[dict(update_id=9,message=msg)],True,[],True]) as bot:
            svc.poll()
            svc.poll()
            self.assertEqual(bot.call_count,4)
        with s.connect(self.path,True) as db:
            self.assertTrue(s.dashboard(db)['events'][0]['ack'])
            self.assertEqual(s.dashboard(db)['unacked'], 0)
            self.assertEqual(s.settings(db)['offset'],10)
            self.assertIn('静音',telegram_command(db,dict(msg,text='/mute 20'),7))
            self.assertIn('恢复',telegram_command(db,dict(msg,text='/unmute'),7))


class Contract(unittest.TestCase):
    def test_api_contract(self):
        with tempfile.TemporaryDirectory() as tmp, Controller(Path(tmp)/'test.db','test',0,{}) as api:
            threading.Thread(target=api.serve_forever,daemon=True).start()
            headers={'Content-Type':'application/json'}
            def req(path, status, data=None):
                conn=http.client.HTTPConnection('127.0.0.1',api.server_port,timeout=5)
                try:
                    conn.request('GET' if data is None else 'POST',path,None if data is None else json.dumps(data),headers)
                    res=conn.getresponse()
                    self.assertEqual(res.status,status)
                    if res.getheader('Set-Cookie'):
                        headers['Cookie']=res.getheader('Set-Cookie').split(';')[0]
                    return json.load(res)
                finally:
                    conn.close()
            try:
                req('/',404)
                req('/api/v1/dashboard',401)
                req('/api/v1/login',401,{'username': 'incus', 'password':'test'})
                headers['X-Audit']='1'
                req('/api/v1/login',401,{'username': 'incus', 'password':'incorrect'})
                req('/api/v1/integrations',401)
                for route in ('storage', 'purge', 'network', 'host-history', 'pool-history', 'maintenance', 'instance-meta', 'backup', 'settings', 'pair', 'integrations', 'rebind', 'pair/cancel'):
                    req('/api/v1/' + route, 401, {})
                req('/api/v1/login',200,{'username': 'incus', 'password':'test'})
                api.services.file = Path(tmp)/'settings.json'
                req('/api/v1/integrations',200,dict(service='tg',action='save',fields=dict(TG_USER_ID='123',TG_TOKEN='123:fake-token')))
                self.assertEqual(req('/api/v1/integrations',200)['tg'], {'TG_USER_ID':'123', 'has_secret':True, 'TG_TONE':'cat'})
                self.assertNotIn('fake-token', str(req('/api/v1/dashboard',200)))
                code=req('/api/v1/pair',200,{'name':'one'})['code']
                origin='http://127.0.0.1:'+str(api.server_port)
                token=agent.post(origin,'/api/v1/enroll',code,{})['token']
                ident = str(uuid4())
                instance = dict(name='ct', project='default', uuid=ident, status='Stopped')
                report=dict(instances=[instance],sampled=s.now(),version=agent.VERSION,arch='test')
                self.assertEqual(agent.post(origin,'/api/v1/report',token,report),{'interval':15})
                state=req('/api/v1/dashboard',200)
                self.assertTrue({'nodes','trend','events','reports','settings','services','logs'}<=state.keys())
                self.assertNotIn('hash',state['nodes'][0])
                self.assertNotIn('host_epoch', state['nodes'][0])
                trends = req('/api/v1/host-history',200,dict(node=1,hours=1))
                self.assertEqual(trends['samples'], 1)
                req('/api/v1/host-history',400,dict(node=9,hours=1))
                meta = dict(node=1,target='default/ct',uuid=ident,tags=['test'],note='test admin note',
                            node_revision=state['nodes'][0]['revision'])
                req('/api/v1/instance-meta',400,dict(meta,uuid=str(uuid4())))
                req('/api/v1/instance-meta',200,meta)
                hold = dict(node=1,target=None,uuid=None,minutes=20,reason='test hold',
                            node_revision=req('/api/v1/dashboard',200)['nodes'][0]['revision'])
                req('/api/v1/maintenance',200,hold)
                node = req('/api/v1/dashboard',200)['nodes'][0]
                self.assertEqual(node['maintenance']['reason'],hold['reason'])
                self.assertEqual(node['instances'][0]['meta']['tags'],['test'])
                req('/api/v1/maintenance',200,dict(hold,minutes=0,reason='',node_revision=node['revision']))
                self.assertIsNone(req('/api/v1/dashboard',200)['nodes'][0]['maintenance'])
                self.assertEqual(req('/api/v1/pool-history',200,dict(node=1,pool='p1',hours=1))['pressure'], 'unknown')
                req('/api/v1/purge',400,{'confirm':'wrong'})
                history = dict(node=1, start=0, end=s.now())
                preview = req('/api/v1/storage',200,history)
                self.assertGreater(preview['size'], 0)
                req('/api/v1/purge',400,dict(history,confirm='wrong',counts=preview['counts']))
                req('/api/v1/purge',200,dict(history,confirm='清除历史',counts=preview['counts']))
                req('/api/v1/logout',200,{})
                req('/api/v1/dashboard',401)
            finally:
                api.shutdown()
