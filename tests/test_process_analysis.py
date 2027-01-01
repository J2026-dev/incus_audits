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
                    remote_ports_sample=[22,443], tcp_syn_peers=15, tcp_syn_remote_ports=10,
                    tcp_out_peers=10, tcp_out_remote_ports=5),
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

    def test_abuse_activity_signals_and_false_positive_controls(self):
        def activity(**changes):
            return dict.fromkeys(pa.ACTIVITY_FIELDS, 0) | changes

        cases = [
            (process(flags=['proxy_tool'], tcp_activity=activity(in_public_peers=3, out_public_peers=3)),
             {'proxy_indicators', 'relay_public_both'}),
            (process(flags=['tunnel_tool'], exe='frpc', tcp_activity=activity(in_loopback_sockets=3, out_public_peers=1)),
             {'tunnel_indicators', 'relay_loopback_leg'}),
            (process(flags=['tunnel_tool'], exe='sshd', tcp_activity=activity(in_public_peers=3, out_public_peers=3)),
             {'tunnel_indicators'}),
            (process(flags=['proxy_tool'], tcp_activity=activity(in_public_peers=2, out_loopback_sockets=2)),
             {'proxy_indicators'}),
            (process(flags=['ssh_transport_proxy_args'], exe='ssh', tcp_activity=activity(in_public_peers=3, out_public_peers=3)),
             {'ssh_transport_proxy'}),
            (process(tcp_in=100, tcp_activity=activity(in_public_peers=40)), {'inbound_public_load'}),
            (process(tcp_in=99, tcp_activity=activity(in_public_peers=40)), set()),
            (process(tcp_out=100, public_peers=40, remote_ports_sample=[25]), set()),
            (process(tcp_out=20, tcp_activity=activity(smtp25_out_public_sockets=20, smtp25_out_public_peers=10)),
             {'smtp25_public_fanout'}),
            (process(tcp_syn=20, tcp_activity=activity(smtp25_syn_public_sockets=20, smtp25_syn_public_peers=10,
                                                       syn_retransmit_sockets=10)),
             {'smtp25_public_fanout', 'syn_retransmit_pressure'}),
            (process(tcp_syn=21, tcp_activity=activity(smtp25_syn_public_sockets=20, smtp25_syn_public_peers=9,
                                                       syn_retransmit_sockets=10)), set()),
            (process(tcp_in=500, tcp_syn=500, tcp_out=500, tcp_activity=None), set()),
            (process(flags=['miner_tool'], process_resources=None), {'miner_indicators'}),
            (process(flags=['kernel_name_user_exe']), {'kernel_name_user_exe'}),
            (process(process_resources=dict(age_s=59, cpu_avg_millicores=2000, rss_kib=0)), set()),
            (process(process_resources=dict(age_s=60, cpu_avg_millicores=1000, rss_kib=0)), {'process_resource_load'}),
            (process(process_resources=dict(age_s=1, cpu_avg_millicores=0, rss_kib=1024**2)), {'process_resource_load'}),
        ]
        for row, expected in cases:
            with self.subTest(row=row):
                signals = pa.derived_evidence(snapshot([row]))['signals']
                self.assertEqual({r['code'] for r in signals}, expected)
                self.assertFalse(any(r['severity'] == 'high' for r in signals))
                self.assertTrue(all(r['observed'] for r in signals))

    def test_activity_model_allowlist_and_unknowns(self):
        activity = dict.fromkeys(pa.ACTIVITY_FIELDS, 0)
        resources = dict(age_s=60, cpu_avg_millicores=1234, rss_kib=11)
        enriched = process(3, tcp_activity=activity | {'ip':'8.8.8.8'},
                           process_resources=resources | {'path':'/secret/path'})
        ev = pa.derived_evidence(snapshot([process(), enriched, process(4, tcp_activity=None, process_resources=None)]))
        model = pa.model_evidence(ev)
        rows = [dict(zip(model['process_columns'], values)) for values in model['process_rows']]
        self.assertEqual([r[pa.TCP_ACTIVITY] for r in rows], [None, activity, None])
        self.assertEqual([r[pa.RESOURCE_FIELD] for r in rows], [None, resources, None])
        for private in ('8.8.8.8', '/secret/path'):
            self.assertNotIn(private, json.dumps(model))
        for field in (pa.TCP_ACTIVITY, pa.RESOURCE_FIELD, *pa.ACTIVITY_FIELDS, *pa.RESOURCE_FIELDS):
            self.assertIn(field, pa.PROCESS_PROMPT)

    def test_scan_thresholds_use_only_matching_directional_counts(self):
        mixed = process(tcp_syn=20, tcp_out=25, tcp_in=30, udp=10, peers=60, remote_ports=50,
                        remote_ports_sample=[54321], tcp_syn_peers=1, tcp_syn_remote_ports=1,
                        tcp_out_peers=1, tcp_out_remote_ports=1)
        cases = [
            ({}, []),  # Many mixed peers/ports, only one actual outbound destination.
            (dict(tcp_syn=19, tcp_syn_peers=15, tcp_syn_remote_ports=15), []),
            (dict(tcp_syn_peers=14, tcp_syn_remote_ports=14), []),
            (dict(tcp_syn_peers=15), [('scan_syn_fanout', 'high')]),
            (dict(tcp_syn_remote_ports=15), [('scan_syn_ports', 'high')]),
            (dict(tcp_syn_peers=15, tcp_syn_remote_ports=None), [('scan_syn_fanout', 'high')]),
            (dict(tcp_syn_peers=None, tcp_syn_remote_ports=15), [('scan_syn_ports', 'high')]),
            (dict(tcp_syn=None, tcp_syn_peers=15, tcp_syn_remote_ports=15), []),
            (dict(tcp_out_peers=24, tcp_out_remote_ports=20), []),
            (dict(tcp_out_peers=25, tcp_out_remote_ports=19), []),
            (dict(tcp_out_peers=25, tcp_out_remote_ports=20), [('scan_peer_port_fanout', 'medium')]),
            (dict(tcp_out_peers=25, tcp_out_remote_ports=None), []),
            (dict(tcp_out=None, tcp_out_peers=25, tcp_out_remote_ports=20), []),
        ]
        for changes, expected in cases:
            with self.subTest(changes=changes):
                ev = pa.derived_evidence(snapshot([mixed | changes]))
                self.assertEqual([(r['code'], r['severity']) for r in ev['signals']], expected)
                for signal in ev['signals']:
                    # Aggregate remote ports can be inbound ephemeral ports; do not cite them as scan targets.
                    joined = ' '.join(signal['observed'])
                    self.assertNotIn('54321', joined)
                    self.assertNotIn(' 60', joined)
                    self.assertNotIn(' 50', joined)

    def test_legacy_and_unavailable_directional_evidence_abstains(self):
        keys = ('tcp_syn_peers', 'tcp_syn_remote_ports', 'tcp_out_peers', 'tcp_out_remote_ports')
        legacy = process(tcp_syn=40, tcp_out=40, peers=40, remote_ports=40,
                         flags=['scanner_tool'], comm='nmap', exe='nmap')
        fresh = process(3, tcp_syn=30, peers=20, remote_ports=16, tcp_syn_peers=20,
                        tcp_syn_remote_ports=16, tcp_out_peers=0, tcp_out_remote_ports=0)
        for row in (legacy, legacy | {k: None for k in keys}):
            with self.subTest(row=row):
                ev = pa.derived_evidence(snapshot([row, fresh]))
                self.assertEqual({(s['pid'], s['code']) for s in ev['signals']},
                                 {(2, 'scanner_indicators'), (3, 'scan_syn_fanout')})
                self.assertEqual(ev['processes'][0], row)  # No rewrite of historical evidence.
                model = pa.model_evidence(ev)
                old, new = [dict(zip(model['process_columns'], values)) for values in model['process_rows']]
                self.assertEqual([old[k] for k in keys], [None] * 4)
                self.assertEqual([new[k] for k in keys], [20, 16, 0, 0])
        for key in (*keys, 'remote_ports_sample'):
            self.assertIn(key, pa.PROCESS_PROMPT)

    def test_same24_syn_signal_and_model_allowlist(self):
        key = pa.SYN_24_FIELD
        clue = dict(port=2222, destinations=16, syn_sockets=20)
        row = process(tcp_syn=20, peers=16, remote_ports=1, tcp_syn_peers=16, tcp_syn_remote_ports=1,
                      **{key: [clue]})
        ev = pa.derived_evidence(snapshot([row]))
        self.assertEqual({(s['code'], s['severity']) for s in ev['signals']},
                         {('scan_syn_fanout', 'high'), ('scan_syn_same24_port', 'medium')})
        signal = next(s for s in ev['signals'] if s['code'] == 'scan_syn_same24_port')
        detail = ' '.join(signal['observed'])
        self.assertIn('TCP/2222', detail)
        self.assertIn('16', detail)
        self.assertIn('20', detail)
        self.assertIn('/24', detail)
        model = pa.model_evidence(ev)
        self.assertEqual(model['process_rows'][0][model['process_columns'].index(key)], [clue])
        # Defense in depth at the model projection: nested extra fields cannot
        # be sent even if a caller bypasses the controller's strict validator.
        raw = row | {key: [clue | {'prefix': '192.0.2.0/24', 'ip': '192.0.2.8', 'path': '/secret/path'}]}
        model = pa.model_evidence(pa.derived_evidence(snapshot([raw])))
        self.assertEqual(model['process_rows'][0][model['process_columns'].index(key)], [clue])
        for private in ('192.0.2.0', '192.0.2.8', '/secret/path'):
            self.assertNotIn(private, json.dumps(model))

    def test_same24_syn_signal_abstains_on_missing_weak_or_web_clues(self):
        key = pa.SYN_24_FIELD
        legacy = process(tcp_syn=50, peers=40, remote_ports=5, tcp_syn_peers=40, tcp_syn_remote_ports=5)
        for clues in (None, [], [dict(port=2222, destinations=15, syn_sockets=40)],
                      [dict(port=2222, destinations=16, syn_sockets=19)],
                      *([dict(port=p, destinations=20, syn_sockets=20)] for p in pa.SYN_24_WEB_PORTS)):
            with self.subTest(clues=clues):
                ev = pa.derived_evidence(snapshot([legacy | {key: clues}]))
                self.assertNotIn('scan_syn_same24_port', [s['code'] for s in ev['signals']])
        ev = pa.derived_evidence(snapshot([legacy, legacy | {'pid': 3, key: None}, legacy | {'pid': 4, key: []}]))
        self.assertNotIn('scan_syn_same24_port', [s['code'] for s in ev['signals']])
        model = pa.model_evidence(ev)
        idx = model['process_columns'].index(key)
        self.assertEqual([values[idx] for values in model['process_rows']], [None, None, []])
        for term in (key, 'destinations', 'syn_sockets', '80/443/8080/8443', 'CDN、多 IP', '不是恶意扫描或正常业务的证明',
                     '健康检查', '服务发现', '授权资产巡检', '连接失败重试', '不能当作重复独立证据',
                     '不得从匿名 /24 线索猜测具体网段、目标 IP、供应商或网络归属',
                     '没有逐套接字映射可将匿名线索与这些标签对应'):
            self.assertIn(term, pa.PROCESS_PROMPT)

    def test_prompt_explains_socket_metrics_and_unavailable_raw_records(self):
        for expected in ('tcp 为已建立 TCP 套接字数', 'tcp_in/tcp_out 为按方向估计的已建立 TCP 套接字数',
                         '非去重会话数', '同容器回环连接的两端套接字可各计一次',
                         'listen_count 为不同 TCP 监听端口数', 'window_seconds=0 表示最近已采样指标，非零秒观测',
                         '系统未保存逐套接字的本地/远端地址与端口配对', '未保存原始连接日志或原始流量日志',
                         '不得建议从本系统查询这些不存在的记录', '需由授权管理员另行提供'):
            with self.subTest(expected=expected):
                self.assertIn(expected, pa.PROCESS_PROMPT)

    def test_worker_comm_retained_in_qualified_evidence(self):
        p = process(comm='kworker/u8:2', exe='python3', flags=['name_mismatch'])
        ev = pa.derived_evidence(snapshot([p]))
        self.assertEqual([s['code'] for s in ev['signals']], ['name_mismatch'])
        self.assertIn('kworker/u8:2', ' '.join(ev['signals'][0]['observed']))
        model = pa.model_evidence(ev)
        self.assertEqual(model['process_rows'][0][model['process_columns'].index('comm')], 'kworker/u8:2')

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
        with patch('audit.services.inspection.require_for_analysis', return_value=json.dumps(snap)) as inspect, patch(
                'audit.services.request',return_value={'choices':[{'message':{'content':'## 风险等级：中'}}]}) as request:
            self.service.analyze(self.data)
        self.assertEqual(inspect.call_count, 2)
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
        with patch('audit.services.inspection.require_for_analysis', return_value=json.dumps(snap)), patch(
                'audit.services.request',side_effect=OSError('secret-url')):
            self.service.analyze(self.data)
        with s.connect(self.path) as db:
            row=db.execute('SELECT body,evidence FROM reports').fetchone()
            self.assertIn('AI 分析未完成',row['body']); self.assertNotIn('secret-url',row['body'])
            self.assertEqual(json.loads(row['evidence'])['ai_status'],'failed')

    def test_slow_model_preserves_snapshot_and_reports_actual_wait_without_retry(self):
        snap = snapshot([process(comm='sshd')])
        self.service.env['AI_TIMEOUT_SECONDS'] = 67
        with patch('audit.services.inspection.require_for_analysis', return_value=json.dumps(snap)), \
                patch('audit.services.request', side_effect=TimeoutError('private-provider-error')) as outbound:
            result = self.service.analyze(self.data)
            self.assertEqual((result['status'], result['ai_status'], result['report_id']), ('failed', 'failed', 1))
            outbound.assert_called_once()
            self.assertEqual(outbound.call_args.kwargs['ai_timeout'], 67)
        self.assertFalse(self.service.ai_lock.locked())
        with s.connect(self.path) as db:
            row, = list(db.execute('SELECT body,evidence FROM reports'))
            saved = json.loads(row['evidence'])
            self.assertNotIn('private-provider-error', row['body'] + row['evidence'])
            self.assertIn('超时', row['body'])
            self.assertIn('67 秒', row['body'])
            self.assertEqual(saved['processes'], snap['processes'])
            self.assertEqual(saved['ai_status'], 'failed')
            self.assertEqual(saved['ai_error']['code'], 'timeout')
            self.assertEqual(saved['ai_error']['timeout_seconds'], 67)
            self.assertIsNone(saved['ai_error']['http_status'])
            self.assertGreaterEqual(saved['ai_error']['elapsed_ms'], 0)

    def test_no_process_job_no_model_call(self):
        with patch('audit.services.request') as request:
            with self.assertRaises(ValueError):
                self.service.analyze(dict(id=1,target=self.target,level='process'))
            request.assert_not_called()
