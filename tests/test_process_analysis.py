import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from audit import process_analysis as pa
from audit import store as s
from audit.services import Services


def process(pid=2, **changes):
    return dict(pid=pid, ppid=1, comm='python3', exe='python3', flags=[], tcp_in=0,
                tcp_out=0, tcp_syn=0, udp=0, peers=0, public_peers=0, remote_ports=0,
                remote_ports_sample=[], listen=[]) | changes


def snapshot(processes):
    return dict(version=1, sampled=1800000000, duration_ms=400, process_count=len(processes),
                scanned=len(processes), truncated=False, limitations=[], processes=processes,
                unattributed=0, network_coverage='complete')


class ProcessAnalysis(unittest.TestCase):
    def test_explainable_signals(self):
        snap = snapshot([
            process(2, comm='squid', exe='squid', flags=['proxy_tool'], tcp_in=5, public_peers=3,
                    listen=[{'proto':'tcp','port':3128,'scope':'wildcard'}]),
            process(3, comm='ssh', exe='ssh', flags=['tunnel_args'], tcp_out=1),
            process(4, comm='poller', exe='poller', tcp_out=25, tcp_syn=30, peers=25, remote_ports=20,
                    remote_ports_sample=[22,443]),
            process(5, comm='worker', exe='python3', flags=['name_mismatch','exe_deleted']),
            process(6, comm='ordinary', exe='ordinary', tcp_syn=0, peers=80, remote_ports=1, tcp_out=80),
        ])
        evidence = pa.derived_evidence(snap)
        by_pid = {p: {x['code'] for x in evidence['signals'] if x['pid']==p} for p in range(2,7)}
        self.assertEqual(by_pid[2], {'proxy_indicators','proxy_listener'})
        self.assertEqual(by_pid[3], {'tunnel_indicators'})
        self.assertEqual(by_pid[4], {'scan_syn_fanout'})
        self.assertEqual(by_pid[5], {'name_mismatch','exe_deleted'})
        self.assertEqual(by_pid[6], set())
        self.assertEqual(evidence['signals'][0]['pid'], 4)
        self.assertIn('未验证', next(x['summary'] for x in evidence['signals'] if x['code']=='proxy_listener'))
        self.assertNotIn('signals',snap)

    def test_partial_is_not_zero_and_no_false_positive_from_only_ports(self):
        ev = pa.derived_evidence(snapshot([process(10, tcp_syn=None, peers=None, remote_ports=None, tcp_out=None,
                                                  listen=[{'proto':'tcp','port':1080,'scope':'loopback'}])]))
        self.assertEqual([x['code'] for x in ev['signals']], ['common_proxy_port'])
        self.assertEqual(ev['signals'][0]['severity'],'info')
        data=pa.model_evidence(ev)
        self.assertIsNone(data['process_rows'][0][data['process_columns'].index('tcp_syn')])
        self.assertEqual(data['process_rows'][0][data['process_columns'].index('listen')], [['tcp',1080,'loopback']])

    def test_model_allowlist_and_opaque_labels(self):
        r=process(2,comm='a'*40,exe='sshd',flags=['tunnel_tool'])
        r['argv']='--secret-key=mock-secret';r['ip']='192.0.2.1';r['path']='/private/bin/sshd'
        ev=pa.derived_evidence(snapshot([r,process(3)]));model=pa.model_evidence(ev)
        value=json.dumps(model)
        for excluded in ('mock-secret','192.0.2.1','/private/bin','a'*40): self.assertNotIn(excluded,value)
        self.assertIn('[opaque_label]',value)
        self.assertEqual(len(model['process_rows']),2)
        self.assertIn('未证实',pa.PROCESS_PROMPT)

    def test_rules_bounded_but_all_process_rows_retained(self):
        snap=snapshot([process(i+2,flags=['name_mismatch','proxy_tool']) for i in range(1024)])
        ev=pa.derived_evidence(snap)
        self.assertTrue(ev['signals_truncated']);self.assertEqual(ev['signals_total'],2048)
        self.assertEqual(len(ev['signals']),512)
        self.assertEqual(len(pa.model_evidence(ev)['process_rows']),1024)


class ProcessService(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory(); self.addCleanup(self.tmp.cleanup)
        self.path=Path(self.tmp.name)/'db.sqlite3';s.init(self.path)
        with s.connect(self.path,True) as db:
            token=s.enroll(db,s.issue(db,'private-host'))
            self.target='p/private-container'
            s.report(db, token, dict(version='test',arch='test',sampled=s.now(),instances=[dict(
                project='p',name='private-container',status='Running',tcp=1,src={'192.0.2.1':1})]))
        self.service=Services(self.path,dict(AI_API_KEY='fake-secret',AI_BASE_URL='https://example.invalid/v1',AI_MODEL='test'))
        self.data=dict(id=1,target=self.target,level='process',inspection='example-job')

    def test_process_model_and_saved_evidence(self):
        snap=snapshot([process(comm='squid',flags=['proxy_tool'])])
        with patch('audit.services.inspection.for_analysis',return_value=snap) as inspect, patch(
                'audit.services.request',return_value={'choices':[{'message':{'content':'## 风险等级：中'}}]}) as request:
            self.service.analyze(self.data)
        self.assertEqual(inspect.call_args.args[1:],(1,self.target,'example-job'))
        _, body, headers=request.call_args.args
        self.assertIn('进程伪装',body['messages'][0]['content'])
        outgoing=body['messages'][1]['content']
        self.assertIn('squid',outgoing)
        for excluded in ('private-host','private-container','192.0.2.1','fake-secret'):
            self.assertNotIn(excluded,outgoing)
        with s.connect(self.path) as db:
            r=db.execute('SELECT body,evidence FROM reports').fetchone()
            saved=json.loads(r['evidence'])
            self.assertEqual(saved['ai_status'],'succeeded')
            self.assertEqual(saved['signals'][0]['code'],'proxy_indicators')
            self.assertIn('风险等级',r['body'])

    def test_failed_model_still_saves_actual_snapshot(self):
        snap=snapshot([process(comm='sshd')])
        with patch('audit.services.inspection.for_analysis',return_value=snap), patch(
                'audit.services.request',side_effect=OSError('secret-url')):
            self.service.analyze(self.data)
        with s.connect(self.path) as db:
            row=db.execute('SELECT body,evidence FROM reports').fetchone()
            self.assertIn('AI 分析未完成',row['body']); self.assertNotIn('secret-url',row['body'])
            self.assertEqual(json.loads(row['evidence'])['ai_status'],'failed')

    def test_no_process_job_no_model_call(self):
        with patch('audit.services.request') as request:
            with self.assertRaises(ValueError):
                self.service.analyze(dict(id=1,target=self.target,level='process'))
            request.assert_not_called()
