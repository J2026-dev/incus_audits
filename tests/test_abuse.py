"""Automatic abuse is disabled by default; all actions are synthetic queue tests."""
import copy
import http.client
import threading
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
from uuid import uuid4

import agent
from audit import abuse, control, storage, store as s
from test_agent_abuse import mapped_peer_fixture


class AutomaticAbuse(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.path = Path(self.tmp.name) / 'test.sqlite'
        self.clock = 1800000000
        self.fake_clock = patch('audit.store.now', side_effect=lambda: self.clock)
        self.fake_clock.start()
        self.addCleanup(self.fake_clock.stop)
        self.storage_clock = patch('audit.storage.now', side_effect=lambda: self.clock)
        self.storage_clock.start()
        self.addCleanup(self.storage_clock.stop)
        s.init(self.path)
        with s.connect(self.path, True) as db:
            self.token = s.enroll(db, s.issue(db, 'Test node'))
            self.other = s.enroll(db, s.issue(db, 'Other node'))
        self.row = dict(project='p',name='ct',uuid=str(uuid4()),status='Running',ban=False,
                        ban_capable=True,auto_ban_capable=True)

    def policy(self, rule=None, node=1, **overrides):
        p = abuse.default_policy()
        p['enabled'] = True
        if rule:
            for key, value in p['rules'].items():
                value['enabled'] = key == rule
        p.update(overrides)
        return p

    def save(self, p, node=1, confirm=None):
        with s.connect(self.path, True) as db:
            return abuse.configure(db, dict(id=node,policy=p,confirm=confirm if confirm is not None else
                       ('Test node' if node == 1 else 'Other node')))

    def push(self, advance=15, token=None, sampled=None, row=None, demo=False, **updates):
        self.clock += advance
        r = dict(self.row if row is None else row, **updates)
        with s.connect(self.path, True) as db:
            return s.report(db, token or self.token, dict(instances=[r],sampled=self.clock if sampled is None else sampled,
                            version='test',arch='amd64'), response=True, deliver_abuse=not demo)

    def cases(self):
        with s.connect(self.path) as db:
            return [dict(r) for r in db.execute('SELECT * FROM abuse_cases ORDER BY created,id')]

    def obs(self):
        with s.connect(self.path) as db:
            return db.execute('SELECT count(*) FROM abuse_observations').fetchone()[0]

    def ack(self, task, **kw):
        with s.connect(self.path, True) as db:
            return control.result(db,self.token,dict(id=task['id'], **kw))

    def test_defaults_and_validation(self):
        self.assertFalse(abuse.default_policy()['enabled'])
        for _ in range(20):
            self.assertNotIn('command', self.push(tcp=9999))
        self.assertEqual(self.obs(),0)
        self.assertEqual(self.cases(),[])
        p=self.policy('tcp')
        with self.assertRaises(ValueError): self.save(p,confirm='wrong')
        for field,value in [('window_minutes',0),('window_minutes',1441),('threshold',False),('observations',-1)]:
            invalid=copy.deepcopy(p); invalid['rules']['tcp'][field]=value
            with self.assertRaises(ValueError): self.save(invalid)
        self.assertEqual(self.save(p),{'policy':p})
        with s.connect(self.path) as db:
            nodes={n['id']:n for n in s.dashboard(db)['nodes']}
            self.assertEqual(nodes[1]['abuse_policy'],p)
            self.assertFalse(nodes[2]['abuse_policy']['enabled'])

    def test_new_connection_strict_observations_and_duplicate_samples(self):
        self.save(self.policy('new_tcp'))
        for _ in range(15):
            self.assertNotIn('command', self.push(new_tcp=500,sample_span=15))
        self.assertEqual(self.obs(),15)
        self.assertNotIn('command',self.push(advance=0,new_tcp=500,sample_span=15))
        self.assertEqual(self.obs(),15)
        result=self.push(new_tcp=500,sample_span=15)
        cmd=result['command']
        self.assertEqual(cmd['action'],'auto_ban')
        self.assertEqual(cmd['uuid'],self.row['uuid'])
        self.assertFalse(cmd['inspect'])
        reason=json.loads(self.cases()[0]['context'])['reasons'][0]
        self.assertEqual((reason['rule'],reason['hits'],reason['observations'],reason['value']),('new_tcp',16,15,500))
        self.assertEqual(self.obs(),0)
        self.assertEqual(self.push(new_tcp=600,sample_span=15)['command']['id'],cmd['id'])
        self.assertEqual(len(self.cases()),1)

    def test_tcp_and_sources_strict_threshold_per_window(self):
        for key,field,limit in [('tcp','tcp',800),('src','src_count',100),('dst','dst_count',100)]:
            with self.subTest(rule=key):
                p=self.policy(key)
                p['rules'][key]['observations']=2
                p['rules'][key]['window_minutes']=1
                self.save(p)
                self.row['uuid']=str(uuid4())
                for _ in range(3): self.assertNotIn('command',self.push(**{field:limit}))
                for _ in range(2): self.assertNotIn('command',self.push(**{field:limit+1}))
                # Previous two hot readings have aged out of the one-minute window.
                self.assertNotIn('command',self.push(advance=61,**{field:limit+1}))
                self.assertNotIn('command',self.push(**{field:limit+1}))
                cmd=self.push(**{field:limit+1})['command']
                self.assertEqual(json.loads(self.cases()[-1]['context'])['reasons'][0]['hits'],3)
                self.ack(cmd,ok=False,error='snapshot_failed')

    def test_default_ip_observations_thirty_is_not_enough(self):
        self.save(self.policy('src'))
        for _ in range(30): self.assertNotIn('command',self.push(src_count=101))
        self.assertEqual(self.push(src_count=101)['command']['action'],'auto_ban')

    def test_normalized_address_counts_do_not_trigger_ip_rules(self):
        p = self.policy('src')
        p['rules']['dst']['enabled'] = True
        for key in ('src', 'dst'):
            p['rules'][key].update(threshold=1, observations=1)
        self.save(p)
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            mapped_peer_fixture(root)
            for details in (False, True, False):
                profile = agent.tcp_profile(33, root, details)
                self.assertEqual(self.push(**profile), {'interval': 15})
        self.assertEqual(self.cases(), [])
        self.assertEqual(self.obs(), 3)

    def report_delayed_measurement(self, sampler, end, span, lag, rx):
        # The real collect/run path supplies sampled; only Incus and the
        # synthetic measured values are replaced. Process/HTTP lag changes
        # controller receive time without changing the true collection epoch.
        self.clock = end
        delivered = []

        def measure(entries, member, now):
            self.assertEqual(now, end)
            self.clock += lag
            return [dict(self.row, rx_bytes=rx, tx_bytes=0, sample_span=span)]

        def post(url, path, token, payload):
            self.assertEqual(path, '/api/v1/report')
            with s.connect(self.path, True) as db:
                result = s.report(db, token, payload, response=True)
            delivered.append(result)
            return result

        host = agent.HostSampler()
        with patch('agent.time.time', side_effect=lambda: self.clock), \
                patch('agent.time.monotonic', side_effect=lambda: self.clock), \
                patch('agent.incus_get', side_effect=[{'environment': {}}, []]), \
                patch.object(sampler, 'measure', side_effect=measure), patch.object(host, 'collect', return_value={}), \
                patch('agent.post', side_effect=post), patch('agent.cached_control_result', return_value=None), \
                patch('builtins.print'):
            agent.run(sampler, host, dict(url='https://controller.invalid', token=self.token), once=True)
        self.assertEqual(len(delivered), 1)
        return delivered[0]

    def test_variable_collection_latency_does_not_include_straddling_delta(self):
        p = self.policy('traffic')
        p['rules']['traffic'].update(window_minutes=1, threshold_gb=1)
        self.save(p)
        start = self.clock
        sampler = agent.Sampler('/fake/socket')
        self.assertEqual(self.report_delayed_measurement(sampler, start+50, 30, 10, 600_000_000), {'interval': 15})
        self.assertEqual(self.report_delayed_measurement(sampler, start+75, 25, 0, 0), {'interval': 15})
        self.assertEqual(self.report_delayed_measurement(sampler, start+90, 15, 0, 600_000_000), {'interval': 15})
        self.assertEqual(self.cases(), [])
        with s.connect(self.path) as db:
            self.assertEqual([tuple(r) for r in db.execute('SELECT sampled,span,rx FROM abuse_observations ORDER BY sampled')],
                             [(start+50, 30, 600_000_000), (start+75, 25, 0), (start+90, 15, 600_000_000)])

    def test_variable_collection_latency_keeps_nonoverlapping_deltas(self):
        p = self.policy('traffic')
        p['rules']['traffic'].update(window_minutes=1, threshold_gb=1)
        self.save(p)
        start = self.clock
        sampler = agent.Sampler('/fake/socket')
        self.assertEqual(self.report_delayed_measurement(sampler, start+15, 15, 4, 600_000_000), {'interval': 15})
        cmd = self.report_delayed_measurement(sampler, start+30, 15, 0, 600_000_000)['command']
        self.assertEqual(cmd['action'], 'auto_ban')
        reason = json.loads(self.cases()[0]['context'])['reasons'][0]
        self.assertEqual((reason['rx_bytes'], reason['first'], reason['last']), (1_200_000_000, start+15, start+30))

    def test_stale_report_never_retries_autoban_or_cancels_pending_identity(self):
        p = self.policy('tcp')
        p['rules']['tcp']['observations'] = 1
        self.save(p)
        self.push(tcp=900)
        cmd = self.push(tcp=900)['command']
        sampled = self.clock
        stale = dict(self.row, uuid=str(uuid4()), status='Stopped', auto_ban_capable=False)
        for stamp in (sampled, sampled-1, sampled+600):
            self.assertEqual(self.push(sampled=stamp, row=stale), {'interval': 15})
            self.assertEqual(self.cases()[0]['status'], 'sent')
            self.assertEqual(self.cases()[0]['dispatch_allowed'], 1)
        self.assertEqual(self.push(tcp=900)['command']['id'], cmd['id'])
        self.assertEqual(len(self.cases()), 1)

    def test_traffic_difference_and_window_boundary(self):
        self.save(self.policy('traffic'))
        self.assertNotIn('command',self.push(rx_bytes=60_000_000_000,tx_bytes=10_000_000_000,sample_span=15))
        cmd=self.push(rx_bytes=1,tx_bytes=0,sample_span=15)['command']
        reason=json.loads(self.cases()[0]['context'])['reasons'][0]
        self.assertEqual((reason['rx_bytes'],reason['tx_bytes']), (60_000_000_001,10_000_000_000))
        self.ack(cmd,ok=False,error='snapshot_failed')
        p=self.policy('traffic'); p['rules']['traffic']['window_minutes']=1
        self.save(p); self.row['uuid']=str(uuid4())
        self.assertNotIn('command',self.push(rx_bytes=30_000_000_000,tx_bytes=0,sample_span=15))
        self.assertNotIn('command',self.push(advance=61,rx_bytes=25_000_000_000,tx_bytes=0,sample_span=61))
        # This 61-second delta straddles the cutoff and is excluded in full.
        self.assertNotIn('command',self.push(rx_bytes=26_000_000_000,tx_bytes=0,sample_span=15))
        self.assertEqual(len(self.cases()),1)

    def test_missing_span_identity_replacement_and_node_isolation(self):
        p=self.policy('new_tcp'); p['rules']['new_tcp']['observations']=2; self.save(p)
        for _ in range(5): self.assertNotIn('command',self.push(new_tcp=900))
        for _ in range(2): self.assertNotIn('command',self.push(new_tcp=900,sample_span=15))
        old=self.row['uuid']; self.row['uuid']=str(uuid4())
        self.assertNotIn('command',self.push(new_tcp=900,sample_span=15))
        with s.connect(self.path) as db:
            self.assertEqual(db.execute('SELECT count(*) FROM abuse_observations WHERE uuid=?',(old,)).fetchone()[0],0)
        for _ in range(5): self.assertNotIn('command',self.push(token=self.other,new_tcp=900,sample_span=15))
        self.assertEqual(self.cases(),[])
        # No opt-in on Agent means no observations or operations, even where
        # the main controller policy is enabled.
        for _ in range(5): self.assertNotIn('command',self.push(auto_ban_capable=False,new_tcp=900,sample_span=15))
        self.assertEqual(self.obs(),0)
        self.assertNotIn('command',self.push(sampled=self.clock-600,new_tcp=900,sample_span=15))
        self.assertNotIn('command',self.push(demo=True,new_tcp=900,sample_span=15))

    def test_result_snapshot_required_authenticated_idempotent_notification(self):
        p=self.policy('tcp',auto_ai=True); p['rules']['tcp']['observations']=1; self.save(p)
        self.push(tcp=801); cmd=self.push(tcp=900)['command']
        self.assertTrue(cmd['inspect'])
        with self.assertRaises(ValueError): self.ack(cmd,ok=True)
        with self.assertRaises(ValueError): self.ack(cmd,ok=True,snapshot='bad')
        with self.assertRaises(s.Denied), s.connect(self.path,True) as db:
            control.result(db,self.other,dict(id=cmd['id'],ok=True,snapshot=abuse.expected_snapshot(cmd['id'])))
        payload=dict(ok=True,snapshot=abuse.expected_snapshot(cmd['id']),inspection_error='inspection_disabled')
        self.assertEqual(self.ack(cmd,**payload),{'ok':True})
        self.assertEqual(self.ack(cmd,**payload),{'ok':True})
        case=self.cases()[0]
        self.assertEqual((case['status'],case['snapshot'],case['ai_status'],case['inspection_error']),
                         ('succeeded',payload['snapshot'],'pending','inspection_disabled'))
        with s.connect(self.path) as db:
            msg=db.execute("SELECT body FROM outbox WHERE kind='abuse:1'").fetchall()
            self.assertEqual(len(msg),1)
            self.assertIn('TCP 已建立连接峰值 900',msg[0][0])
            self.assertIn(payload['snapshot'],msg[0][0])
            summary=s.dashboard(db)['nodes'][-1]['abuse_cases'][0]
            self.assertNotIn('evidence',summary)
            self.assertEqual(summary['status'],'succeeded')

    def test_disable_prevents_retry_accepts_inflight_result_and_no_new_ai(self):
        p=self.policy('tcp',auto_ai=True,telegram_details=False); p['rules']['tcp']['observations']=1; self.save(p)
        self.push(tcp=900); cmd=self.push(tcp=900)['command']
        p['enabled']=False; self.save(p)
        self.assertNotIn('command',self.push(tcp=900))
        self.ack(cmd,ok=True,snapshot=abuse.expected_snapshot(cmd['id']))
        self.assertEqual(self.cases()[0]['ai_status'],'unavailable')
        with s.connect(self.path) as db:
            text=db.execute("SELECT body FROM outbox WHERE kind='abuse:1'").fetchone()[0]
            self.assertNotIn('峰值',text); self.assertNotIn('保留快照',text)
        self.assertEqual(self.obs(),0)

    def test_policy_change_reset_history_purge_and_rebind(self):
        p=self.policy('tcp'); p['rules']['tcp']['observations']=2; self.save(p)
        self.push(tcp=900); self.push(tcp=900)
        self.save(p)
        self.assertNotIn('command',self.push(tcp=900))
        self.assertEqual(self.obs(),1)
        scope=dict(node=1,start=self.clock-300,end=self.clock+1)
        with s.connect(self.path,True) as db:
            preview=storage.preview(db,scope)
            storage.purge(db,dict(scope,counts=preview['counts'],confirm='清除历史'))
        self.assertEqual(self.obs(),0)
        with s.connect(self.path,True) as db:
            s.rebind(db,dict(id=1,confirm='Test node'))
            self.assertFalse(abuse.get_policy(db,1)[0]['enabled'])

    def test_repeated_synthetic_reports_without_real_delivery_do_not_ban(self):
        p=self.policy('tcp'); p['rules']['tcp']['observations']=1; self.save(p)
        for _ in range(3): self.assertNotIn('command',self.push(demo=True,tcp=900))
        self.assertEqual(self.cases(),[])
        self.assertEqual(self.obs(),0)


class AbuseAPI(unittest.TestCase):
    def test_admin_auth_and_demo_safety(self):
        from controller import Controller
        for demo in (False, True):
            with self.subTest(demo=demo), tempfile.TemporaryDirectory() as directory, \
                    Controller(Path(directory)/'test.db','test',0,{},demo=demo) as api:
                with s.connect(api.path,True) as db:
                    token=s.enroll(db,s.issue(db,'node'))
                thread=threading.Thread(target=api.serve_forever,daemon=True); thread.start()
                cookie=None
                def post(route,payload,status,*,admin=False,agent=False,csrf=True):
                    nonlocal cookie
                    headers={'Content-Type':'application/json'}
                    if admin and cookie: headers['Cookie']=cookie
                    if admin and csrf: headers['X-Audit']='1'
                    if agent: headers['Authorization']='Bearer '+token
                    conn=http.client.HTTPConnection('127.0.0.1',api.server_port,timeout=5)
                    try:
                        conn.request('POST','/api/v1/'+route,json.dumps(payload),headers)
                        res=conn.getresponse(); body=json.load(res)
                        self.assertEqual(res.status,status,body)
                        if res.getheader('Set-Cookie'): cookie=res.getheader('Set-Cookie').split(';')[0]
                        return body
                    finally: conn.close()
                try:
                    p=abuse.default_policy() | {'enabled':True}
                    request=dict(id=1,policy=p,confirm='node')
                    post('abuse/policy',request,401,admin=True)
                    post('login',{'password':'test'},200,admin=True)
                    post('abuse/policy',request,401,agent=True)
                    post('abuse/policy',request,401,admin=True,csrf=False)
                    post('abuse/policy',request,400 if demo else 200,admin=True)
                    post('control',dict(id=1,target='p/ct',uuid=str(uuid4()),action='auto_ban',confirm='p/ct'),400,admin=True)
                finally:
                    api.shutdown(); thread.join(timeout=5)


if __name__ == '__main__':
    unittest.main()
