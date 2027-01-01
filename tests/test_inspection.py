"""Offline process inspection protocol and privacy/identity boundaries."""
import http.client
import json
from pathlib import Path
import tempfile
import threading
import unittest
from unittest.mock import patch
from uuid import uuid4

from audit import control, inspection as i, storage, store as s
from audit.database import dump_postgres
from audit.services import Services
from controller import Controller


def evidence(ts=1000):
    return dict(version=1, sampled=ts, duration_ms=20, process_count=2, scanned=1,
                truncated=True, limitations=['process_limit'], unattributed=0, network_coverage='partial',
                processes=[dict(pid=11, ppid=1, comm='proxy', exe='proxy', flags=['proxy_tool'],
                                tcp_in=1, tcp_out=2, tcp_syn=0, udp=None, peers=2, public_peers=1,
                                remote_ports=1, remote_ports_sample=[443],
                                listen=[dict(proto='tcp', port=8080, scope='wildcard')])])


class Validation(unittest.TestCase):
    def test_exact_schema_and_private_fields(self):
        valid = evidence()
        self.assertEqual(json.loads(i.encode_evidence(valid)), valid)
        for change in (dict(version=True), dict(version=2), dict(sampled=1.5), dict(duration_ms=-1),
                       dict(scanned=0), dict(truncated=1), dict(limitations=['arbitrary']),
                       dict(network_coverage='unknown'), dict(processes=[{}] * 1025), dict(argv=['secret']),
                       dict(path='/etc/passwd'), dict(signals=[]), dict(unattributed=None)):
            with self.subTest(change=list(change)), self.assertRaises(ValueError):
                i.encode_evidence(dict(valid, **change))
        for change in (dict(pid=True), dict(pid=0), dict(ppid=-1), dict(comm='a' * 65),
                       dict(comm='10.0.0.1'), dict(comm='peer-10.0.0.1-a'), dict(comm='x y'),
                       dict(comm='../x'), dict(exe='/usr/bin/proxy'), dict(exe='C:\\secret'),
                       dict(exe='fe80::1'), dict(exe='x\n'), dict(flags=['arg']), dict(flags=['proxy_tool'] * 2),
                       dict(public_peers=-1), dict(tcp_in=True), dict(remote_ports_sample=[0]),
                       dict(remote_ports_sample=[65536]), dict(remote_ports_sample=[1] * 129),
                       dict(listen=[dict(proto='icmp', port=7, scope='public')]),
                       dict(listen=[dict(proto='tcp', port=7, scope='internet')]),
                       dict(listen=[dict(proto='tcp', port=7, scope='public', ip='8.8.8.8')]),
                       dict(cmdline='secret'), dict(argv=['secret']), dict(path='/private/file')):
            with self.subTest(change=list(change)), self.assertRaises(ValueError):
                i.encode_evidence(dict(valid, processes=[dict(valid['processes'][0], **change)]))
        with self.assertRaises(ValueError):
            i.encode_evidence(dict(valid, processes=valid['processes'] * 2, scanned=2))
        redacted = dict(valid['processes'][0], comm='[redacted]', exe=None)
        self.assertEqual(json.loads(i.encode_evidence(dict(valid, processes=[redacted])))['processes'][0], redacted)

    def test_incomplete_counts_and_network_coverage(self):
        partial = evidence()
        for change in (dict(limitations=[], truncated=False), dict(limitations=['exe_unreadable'], truncated=False),
                       dict(network_coverage='complete'), dict(scanned=i.MAX_PROCESSES + 1),
                       dict(scanned=2, limitations=[], truncated=False)):
            with self.subTest(change=change), self.assertRaises(ValueError):
                i.encode_evidence(dict(partial, **change))
        complete = dict(partial, process_count=1, network_coverage='complete', limitations=[], truncated=False)
        with self.assertRaises(ValueError):
            i.encode_evidence(complete)  # UDP is unknown.
        complete['processes'] = [dict(partial['processes'][0], udp=0)]
        self.assertEqual(json.loads(i.encode_evidence(complete)), complete)
        for change in (dict(unattributed=1), dict(limitations=['fd_unreadable'])):
            with self.assertRaises(ValueError):
                i.encode_evidence(dict(complete, **change))

    def test_optional_directional_counts_and_bounds(self):
        legacy = evidence()
        self.assertEqual(json.loads(i.encode_evidence(legacy)), legacy)
        directional = dict(tcp_syn_peers=0, tcp_syn_remote_ports=0, tcp_out_peers=2, tcp_out_remote_ports=1)
        row = dict(legacy['processes'][0], **directional)
        enriched = dict(legacy, processes=[row])
        self.assertEqual(json.loads(i.encode_evidence(enriched)), enriched)
        complete = dict(enriched, process_count=1, truncated=False, limitations=[], network_coverage='complete',
                        processes=[dict(row, udp=0)])
        self.assertEqual(json.loads(i.encode_evidence(complete)), complete)
        # Individually omitted optional fields are unknown, not synthesized zeroes.
        mixed = dict(complete, processes=[{k: v for k, v in complete['processes'][0].items() if k != 'tcp_out_peers'}])
        self.assertEqual(json.loads(i.encode_evidence(mixed)), mixed)
        unavailable = dict(enriched, processes=[dict(row, **{k: None for k in directional})])
        self.assertEqual(json.loads(i.encode_evidence(unavailable)), unavailable)
        with self.assertRaises(ValueError):
            i.encode_evidence(dict(complete, processes=[dict(complete['processes'][0], tcp_syn_peers=None)]))
        for change in (dict(tcp_syn_peers=1), dict(tcp_syn_remote_ports=1), dict(tcp_out_peers=3),
                       dict(tcp_out_remote_ports=2), dict(tcp_out_peers=True), dict(tcp_out_remote_ports=-1),
                       dict(tcp_out_peers=1.5), dict(tcp_out_peers='2'), dict(tcp_out=None),
                       dict(peers=1), dict(tcp_out_addresses=['10.0.0.1'])):
            with self.subTest(change=change), self.assertRaises(ValueError):
                i.encode_evidence(dict(enriched, processes=[dict(row, **change)]))

    def test_activity_and_resources_exact_optional_schema_and_bounds(self):
        legacy = evidence()
        activity = dict.fromkeys(i.ACTIVITY_FIELDS, 0) | dict(in_public_peers=1,
                    out_public_peers=1, smtp25_out_public_sockets=2, smtp25_out_public_peers=1)
        resources = dict(age_s=60, cpu_avg_millicores=2500, rss_kib=1234)
        row = dict(legacy['processes'][0], tcp_out_peers=2, tcp_out_remote_ports=1,
                   tcp_syn_peers=0, tcp_syn_remote_ports=0, tcp_activity=activity,
                   process_resources=resources, flags=['miner_tool', 'kernel_name_user_exe'])
        enriched = dict(legacy, processes=[row])
        self.assertEqual(json.loads(i.encode_evidence(enriched)), enriched)
        complete = dict(enriched, process_count=1, truncated=False, limitations=[], network_coverage='complete',
                        processes=[dict(row, udp=0, process_resources=None)])
        self.assertEqual(json.loads(i.encode_evidence(complete)), complete)
        self.assertEqual(json.loads(i.encode_evidence(dict(enriched, processes=[dict(row, tcp_activity=None)])))
                         ['processes'][0]['tcp_activity'], None)
        with self.assertRaises(ValueError):
            i.encode_evidence(dict(complete, processes=[dict(complete['processes'][0], tcp_activity=None)]))
        for bad in (activity | {'ip': '10.0.0.1'}, activity | {'path': '/secret'},
                    activity | {'out_public_peers': True}, activity | {'in_public_peers': -1},
                    activity | {'syn_retransmit_sockets': 1}, activity | {'smtp25_out_public_sockets': 3},
                    activity | {'smtp25_out_public_peers': 2}, activity | {'smtp25_out_public_peers': 0},
                    activity | {'out_loopback_sockets': 1}, activity | {'out_public_peers': 32769},
                    activity | {'out_public_peers': '1'}, activity | {'out_public_peers': 1.5}, {}, []):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                i.encode_evidence(dict(enriched, processes=[dict(row, tcp_activity=bad)]))
        for bad in (resources | {'argv': 'secret'}, resources | {'age_s': True}, resources | {'age_s': -1},
                    resources | {'rss_kib': '12'}, resources | {'cpu_avg_millicores': 2**53 + 1}, {}, []):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                i.encode_evidence(dict(enriched, processes=[dict(row, process_resources=bad)]))
        for change in (dict(tcp_syn_peers=None), dict(tcp_out_peers=0), dict(tcp_out_remote_ports=0),
                       dict(public_peers=0), dict(tcp_out=None)):
            with self.subTest(change=change), self.assertRaises(ValueError):
                i.encode_evidence(dict(enriched, processes=[row | change]))
        self.assertEqual(json.loads(i.encode_evidence(legacy)), legacy)

    def test_same24_syn_clue_optional_schema_and_privacy(self):
        legacy = evidence()
        clue = dict(port=2222, destinations=16, syn_sockets=20)
        second = dict(port=3333, destinations=17, syn_sockets=21)
        row = dict(legacy['processes'][0], tcp_syn=45, peers=35, remote_ports=3,
                   tcp_syn_peers=35, tcp_syn_remote_ports=3, **{i.SYN_24_FIELD: [clue, second]})
        enriched = dict(legacy, processes=[row])
        self.assertEqual(json.loads(i.encode_evidence(enriched)), enriched)
        complete = dict(enriched, process_count=1, truncated=False, limitations=[], network_coverage='complete',
                        processes=[dict(row, udp=0)])
        self.assertEqual(json.loads(i.encode_evidence(complete)), complete)
        for value in (None, []):
            partial = dict(enriched, processes=[dict(row, **{i.SYN_24_FIELD: value})])
            self.assertEqual(json.loads(i.encode_evidence(partial)), partial)
        self.assertNotIn(i.SYN_24_FIELD, json.loads(i.encode_evidence(legacy))['processes'][0])
        with self.assertRaises(ValueError):
            i.encode_evidence(dict(complete, processes=[dict(complete['processes'][0], **{i.SYN_24_FIELD: None})]))
        for bad in (dict(prefix='10.40.1.0/24'), dict(ip='10.40.1.1'), dict(addresses=['10.40.1.1']),
                    dict(network_id='opaque'), dict(destinations=15), dict(destinations=257),
                    dict(destinations=21), dict(destinations=True), dict(syn_sockets=19),
                    dict(syn_sockets=46), dict(syn_sockets='20'), dict(port=0), dict(port=65536),
                    dict(port=True), *(dict(port=p) for p in i.SYN_24_WEB_PORTS)):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                i.encode_evidence(dict(enriched, processes=[dict(row, **{i.SYN_24_FIELD: [dict(clue, **bad)]})]))
        for invalid in (clue, '10.0.0.0/24', [None], [{}], [clue] * (i.MAX_SYN_24_CLUES + 1),
                        [clue, dict(second, port=clue['port'])],
                        [dict(clue, syn_sockets=24), dict(second, syn_sockets=24)]):
            with self.subTest(invalid=invalid), self.assertRaises(ValueError):
                i.encode_evidence(dict(enriched, processes=[dict(row, **{i.SYN_24_FIELD: invalid})]))
        for bad_row in (dict(row, tcp_syn_peers=15), dict(row, tcp_syn_remote_ports=1),
                        dict(row, tcp_syn=None), {k: v for k, v in row.items() if k != 'tcp_syn_peers'}):
            with self.subTest(bad_row=bad_row), self.assertRaises(ValueError):
                i.encode_evidence(dict(enriched, processes=[bad_row]))
        self.assertEqual(json.loads(i.encode_evidence(dict(enriched, processes=[dict(row, **{i.SYN_24_FIELD: []})])))
                         ['processes'][0][i.SYN_24_FIELD], [])

    def test_kernel_worker_label_is_comm_only_and_strictly_bounded(self):
        valid = evidence()
        row = valid['processes'][0]
        for comm in ('kworker/u8:2', 'kworker/0:1H', 'kworker/12:345H'):
            with self.subTest(comm=comm):
                item = dict(row, comm=comm, exe='python3', flags=['name_mismatch'])
                self.assertEqual(json.loads(i.encode_evidence(dict(valid, processes=[item])))['processes'][0], item)
                with self.assertRaises(ValueError):
                    i.encode_evidence(dict(valid, processes=[dict(row, exe=comm)]))
        for comm in ('/etc/passwd', 'kworker/..', 'kworker/../x', 'kworker/secret', 'kworker/u8:2/x',
                     'kworker/u8:2.txt', 'kworker/u12345:12345', 'kworker/u8:2\n', 'kworker/10.0.0.1'):
            with self.subTest(comm=comm), self.assertRaises(ValueError):
                i.encode_evidence(dict(valid, processes=[dict(row, comm=comm)]))

    def test_encoded_size_limit(self):
        valid = evidence()
        p = dict(valid['processes'][0], listen=[dict(proto='tcp', scope='public', port=n) for n in range(1, 129)])
        valid.update(processes=[dict(p, pid=n) for n in range(1, 1025)], process_count=1024, scanned=1024)
        with self.assertRaisesRegex(ValueError, '大小限制'):
            i.encode_evidence(valid)


class Protocol(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.path = Path(tmp.name) / 'test.db'
        self.ts = 10000000
        clock = patch('audit.store.now', side_effect=lambda: self.ts)
        clock.start()
        self.addCleanup(clock.stop)
        s.init(self.path)
        with s.connect(self.path, True) as db:
            self.token = s.enroll(db, s.issue(db, 'node'))
            self.other = s.enroll(db, s.issue(db, 'other'))
        self.uid = str(uuid4())
        self.instance = dict(project='p', name='ct', status='Running', uuid=self.uid,
                             inspect_capable=True, ban_capable=True, ban=False)
        self.request = dict(id=1, target='p/ct', uuid=self.uid)

    def report(self, *instances, token=None, response=True):
        # Every simulated heartbeat represents a fresh sample, not a replay.
        self.ts += 1
        with s.connect(self.path, True) as db:
            return s.report(db, token or self.token, dict(instances=list(instances), sampled=self.ts,
                            version='test', arch='test'), response=response)

    def enqueue(self, **changes):
        with s.connect(self.path, True) as db:
            return i.enqueue(db, dict(self.request, **changes))

    def status(self, ident):
        with s.connect(self.path) as db:
            return i.status(db, dict(id=ident))

    def result(self, ident, *, token=None, **payload):
        with s.connect(self.path, True) as db:
            return i.result(db, token or self.token, dict(id=ident, **payload))

    def load(self, ident, node=1, target='p/ct'):
        with s.connect(self.path) as db:
            return i.for_analysis(db, node, target, ident)

    def jobs(self):
        with s.connect(self.path) as db:
            return s.records(db, 'SELECT * FROM inspection_jobs ORDER BY created,id')

    def complete(self):
        self.report(self.instance)
        task = self.enqueue()
        self.report(self.instance)
        self.assertEqual(self.result(task['id'], ok=True, evidence=evidence(self.ts)), {'ok': True})
        return task['id']

    def test_eligibility_and_old_agents(self):
        with self.assertRaises(ValueError):
            self.enqueue()
        old = dict(project='p', name='ct', status='Running')
        for instance in (old, dict(old, inspect_capable=True), dict(self.instance, uuid='invalid'),
                         dict(self.instance, status='Stopped'), dict(self.instance, inspect_capable=False),
                         dict(old, uuid=self.uid)):
            self.assertEqual(self.report(instance), {'interval': 15})
            with self.assertRaises(ValueError):
                self.enqueue()
        with self.assertRaises(ValueError):
            self.report(dict(self.instance, inspect_capable=1))
        self.report(self.instance, dict(self.instance, name='duplicate'))
        with self.assertRaises(ValueError):
            self.enqueue()
        self.report(self.instance)
        for change in (dict(id=True), dict(id=2), dict(uuid=str(uuid4())), dict(uuid='not-uuid'),
                       dict(uuid='00000000-0000-0000-0000-000000000000'), dict(target='p/CT'), dict(extra=1)):
            with self.subTest(change=change), self.assertRaises(ValueError):
                self.enqueue(**change)
        self.ts += 61
        with self.assertRaises(ValueError):
            self.enqueue()
        self.assertEqual(self.jobs(), [])

    def test_lifecycle_dedup_and_current_identity(self):
        second = dict(self.instance, name='other', uuid=str(uuid4()))
        self.report(self.instance, second)
        task = self.enqueue()
        self.assertEqual(task, self.enqueue())
        with self.assertRaises(ValueError):
            self.enqueue(target='p/other', uuid=second['uuid'])
        with self.assertRaises(ValueError):
            self.result(task['id'], ok=True, evidence=evidence())
        with self.assertRaises(ValueError):
            self.load(task['id'])
        self.assertEqual(self.report(self.instance, token=self.other), {'interval': 15})
        self.assertEqual(self.report(self.instance, second, response=False), 15)
        self.assertEqual(self.status(task['id'])['status'], 'pending')
        job = dict(id=task['id'], project='p', name='ct', uuid=self.uid, expires=task['expires'])
        for _ in range(i.MAX_DELIVERIES):
            self.assertEqual(self.report(self.instance, second)['inspection'], job)
        self.assertEqual(self.report(self.instance, second), {'interval': 15})
        self.assertEqual(self.jobs()[0]['attempts'], i.MAX_DELIVERIES)
        self.assertEqual(self.status(task['id'])['status'], 'sent')
        for token in ('bad', self.other):
            with self.assertRaises(s.Denied):
                self.result(task['id'], token=token, ok=True, evidence=evidence())
        for payload in (dict(ok=True, evidence=evidence(), error='failed'), dict(ok=False, error='/private/file'),
                        dict(ok=True, evidence=dict(evidence(), ip='10.0.0.1')), dict(ok=1, evidence=evidence())):
            with self.assertRaises(ValueError):
                self.result(task['id'], **payload)
        valid = evidence(self.ts)
        self.assertEqual(self.result(task['id'], ok=True, evidence=valid), {'ok': True})
        self.assertEqual(self.result(task['id'], ok=True, evidence=valid), {'ok': True})
        with self.assertRaises(ValueError):
            self.result(task['id'], ok=True, evidence=dict(valid, duration_ms=21))
        self.assertEqual(self.status(task['id']), dict(id=task['id'], status='succeeded', error=None,
                                                    expires=self.ts + i.RETENTION))
        self.assertEqual(self.load(task['id']), valid)
        self.assertEqual(self.load(task['id']), valid)
        for node, target in ((2, 'p/ct'), (1, 'p/other')):
            with self.assertRaises(ValueError):
                self.load(task['id'], node, target)
        self.ts += 61
        with self.assertRaises(ValueError):
            self.load(task['id'])
        # Observed identity loss irreversibly invalidates evidence even if the old UUID reappears.
        self.report(dict(self.instance, uuid=str(uuid4())))
        self.report(self.instance)
        self.assertEqual(self.status(task['id'])['status'], 'failed')
        self.assertIsNone(self.jobs()[0]['evidence'])
        with self.assertRaises(ValueError):
            self.load(task['id'])

    def test_request_binds_incarnation_and_restart_cancels_even_without_delivery(self):
        original = dict(self.instance, incarnation='a' * 64)
        restarted = dict(self.instance, incarnation='b' * 64)
        self.report(original)
        task = self.enqueue()
        self.assertEqual(self.jobs()[0]['incarnation'], original['incarnation'])
        self.assertEqual(self.enqueue(), task)
        self.report(restarted, response=False)
        self.assertEqual(self.jobs()[0]['attempts'], 0)
        self.assertEqual(self.status(task['id'])['error'], 'identity_changed')
        self.assertNotIn('inspection', self.report(original))
        self.report(restarted)
        retry = self.enqueue()
        self.assertNotEqual(task['id'], retry['id'])
        dispatched = self.report(restarted)['inspection']
        self.assertEqual(dispatched, dict(id=retry['id'], project='p', name='ct', uuid=self.uid,
                                          expires=retry['expires']))

    def test_bind_when_first_available_before_dispatch_but_never_relabel_legacy_capture(self):
        self.report(self.instance)
        legacy = self.enqueue()['id']
        self.assertEqual(self.report(self.instance)['inspection']['id'], legacy)
        captured = evidence(self.ts)
        self.result(legacy, ok=True, evidence=captured)
        waiting = self.enqueue()['id']
        current = dict(self.instance, incarnation='a' * 64)
        self.report(current, response=False)
        jobs = {row['id']: row for row in self.jobs()}
        self.assertIsNone(jobs[legacy]['incarnation'])
        self.assertEqual(self.load(legacy), captured)
        self.assertEqual(jobs[waiting]['incarnation'], current['incarnation'])
        self.assertIsNone(jobs[waiting]['delivered'])
        # Losing a known run ID doesn't fall back to UUID-only dispatch.
        self.assertNotIn('inspection', self.report(self.instance))
        self.assertEqual(self.status(waiting)['error'], 'identity_changed')

    def test_receipt_and_analysis_recheck_incarnation_independent_of_dispatch(self):
        self.instance['incarnation'] = 'a' * 64
        self.report(self.instance)
        ident = self.enqueue()['id']
        self.report(self.instance)
        captured = evidence(self.ts)
        # Exercise the callback/read guards separately from heartbeat cancellation.
        with patch.object(i, 'dispatch', return_value=None):
            self.report(dict(self.instance, incarnation='b' * 64))
            for payload in (dict(ok=True, evidence=captured), dict(ok=False, error='proc_unreadable')):
                with self.assertRaises(ValueError):
                    self.result(ident, **payload)
            self.assertEqual(self.status(ident)['status'], 'sent')
            self.report(self.instance)
            self.assertEqual(self.result(ident, ok=True, evidence=captured), {'ok': True})
            self.assertEqual(self.load(ident), captured)
            self.report(dict(self.instance, incarnation=None))
            with self.assertRaises(ValueError):
                self.result(ident, ok=True, evidence=captured)
            with self.assertRaises(ValueError):
                self.load(ident)
        self.report(dict(self.instance, incarnation='b' * 64))
        self.report(self.instance)
        self.assertEqual(self.status(ident)['error'], 'identity_changed')
        self.assertIsNone(self.jobs()[0]['evidence'])
        with self.assertRaises(ValueError):
            self.load(ident)

    def test_background_model_send_requires_still_valid_inspection(self):
        self.instance['incarnation'] = 'a' * 64
        ident = self.complete()
        service = Services(self.path, dict(AI_ENABLED='true', AI_BASE_URL='https://synthetic.invalid/v1',
                                          AI_MODEL='synthetic', AI_API_KEY='test-key'))
        request = dict(id=1, target='p/ct', level='process', inspection=ident)
        with (patch.object(service.audit_jobs, 'start', return_value={'status': 'running'}) as start,
              patch('audit.services.model_review') as model):
            self.assertEqual(service.analyze(request, background=(('owner', 'rev'), {})), {'status': 'running'})
            execute, release = start.call_args.args[-2:]
            try:
                self.report(dict(self.instance, incarnation='b' * 64))
                with self.assertRaises(ValueError):
                    execute()
            finally:
                release()
            model.assert_not_called()
            with s.connect(self.path) as db:
                self.assertIsNone(db.execute('SELECT 1 FROM reports').fetchone())
            self.instance['incarnation'] = 'b' * 64
            request['inspection'] = self.complete()
            model.return_value = 'synthetic report'
            self.assertEqual(service.analyze(request)['status'], 'succeeded')
            payload = model.call_args.args[2]
            self.assertIn('process_snapshot', payload)
            self.assertNotIn(self.instance['incarnation'], json.dumps(payload))

    def test_directional_evidence_round_trip_and_legacy_jobs(self):
        self.report(self.instance)
        task = self.enqueue()
        self.report(self.instance)
        enriched = evidence(self.ts)
        enriched['processes'][0].update(tcp_syn=20, peers=16, remote_ports=2, tcp_syn_peers=16, tcp_syn_remote_ports=1,
                                        tcp_out_peers=2, tcp_out_remote_ports=1,
                                        **{i.SYN_24_FIELD: [dict(port=2222, destinations=16, syn_sockets=20)]})
        self.assertEqual(self.result(task['id'], ok=True, evidence=enriched), {'ok': True})
        self.assertEqual(self.load(task['id']), enriched)
        # The upgraded controller still accepts old agents' unextended V1 rows.
        self.ts += 15
        legacy_id = self.complete()
        self.assertNotEqual(legacy_id, task['id'])
        self.assertEqual(self.load(legacy_id), evidence(self.ts))

    def test_capture_time_and_clock_skew(self):
        self.report(self.instance)
        task = self.enqueue()
        self.ts += 15
        self.report(self.instance)
        delivered = self.ts
        self.ts += 5
        for invalid in (evidence(delivered - i.CLOCK_SKEW - 1), evidence(self.ts + i.CLOCK_SKEW + 1),
                        dict(evidence(delivered), duration_ms=1000000)):
            with self.assertRaisesRegex(ValueError, '采样时间'):
                self.result(task['id'], ok=True, evidence=invalid)
        self.assertEqual(self.status(task['id'])['status'], 'sent')
        valid = evidence(delivered - i.CLOCK_SKEW)
        self.assertEqual(self.result(task['id'], ok=True, evidence=valid), {'ok': True})
        self.assertEqual(self.load(task['id']), valid)
        task = self.enqueue()
        self.report(self.instance)
        self.assertEqual(self.result(task['id'], ok=True, evidence=evidence(self.ts + i.CLOCK_SKEW)), {'ok': True})

    def test_control_priority_and_cancelled_job(self):
        self.report(self.instance)
        job = self.enqueue()
        with s.connect(self.path, True) as db:
            cmd = control.enqueue(db, dict(self.request, action='ban', confirm='p/ct'))
        response = self.report(self.instance)
        self.assertEqual(response['command']['id'], cmd['id'])
        self.assertNotIn('inspection', response)
        self.assertEqual(self.jobs()[0]['attempts'], 0)
        with s.connect(self.path, True) as db:
            control.result(db, self.token, dict(id=cmd['id'], ok=False, error='failed'))
        self.assertEqual(self.report(self.instance)['inspection']['id'], job['id'])
        self.assertEqual(self.report(dict(self.instance, status='Stopped')), {'interval': 15})
        self.assertEqual(self.status(job['id'])['error'], 'not_running')
        self.report(self.instance)
        with self.assertRaises(ValueError):
            self.result(job['id'], ok=True, evidence=evidence())
        retry = self.enqueue()
        self.report(self.instance)
        self.assertEqual(self.result(retry['id'], ok=False, error='proc_unreadable'), {'ok': True})
        self.assertEqual(self.result(retry['id'], ok=False, error='proc_unreadable'), {'ok': True})
        self.assertEqual(self.status(retry['id'])['status'], 'failed')
        for code in ('invalid_task', 'invalid_inspection'):
            bad = self.enqueue()
            self.report(self.instance)
            self.assertEqual(self.result(bad['id'], ok=False, error=code), {'ok': True})
            self.assertEqual(self.status(bad['id'])['error'], code)
        with self.assertRaises(ValueError):
            self.load(retry['id'])

    def test_expiry_cleanup_and_report_retention(self):
        ident = self.complete()
        self.ts += i.RETENTION
        self.report(self.instance)
        with self.assertRaises(ValueError):
            self.load(ident)
        self.assertEqual(self.jobs(), [])
        task = self.enqueue()
        self.report(self.instance)
        self.ts = task['expires']
        self.assertEqual(self.status(task['id'])['status'], 'expired')
        self.report(self.instance)
        with self.assertRaises(ValueError):
            self.result(task['id'], ok=True, evidence=evidence())
        self.assertNotEqual(self.enqueue()['id'], task['id'])
        self.ts += i.RETENTION
        with s.connect(self.path, True) as db:
            s.maintain(db)
            self.assertFalse(db.execute('SELECT 1 FROM inspection_jobs WHERE id=?', (task['id'],)).fetchone())
            db.execute('INSERT INTO reports(ts,host,target,level,body,node,evidence) VALUES(?,?,?,?,?,?,?)',
                       (self.ts - 31 * 86400, 'node', 'p/ct', 'process', 'old', 1, '{}'))
            s.maintain(db)
            self.assertFalse(db.execute('SELECT 1 FROM reports').fetchone())

    def test_rebind_revoke_and_purge(self):
        first = self.complete()
        self.report(self.instance, token=self.other)
        second = self.enqueue(id=2)
        with s.connect(self.path, True) as db:
            db.execute('INSERT INTO reports(ts,host,target,level,body,node,evidence) VALUES(?,?,?,?,?,?,?)',
                       (self.ts, 'node', 'p/ct', 'process', 'body', 1, json.dumps(evidence())))
            scope = dict(node=1, start=self.ts - 1, end=self.ts + 1)
            info = storage.preview(db, scope)
            storage.purge(db, dict(scope, counts=info['counts'], confirm='清除历史'))
            self.assertFalse(db.execute('SELECT 1 FROM reports').fetchone())
        self.assertEqual([r['id'] for r in self.jobs()], [second['id']])
        with self.assertRaises(ValueError):
            self.load(first)
        first = self.complete()
        with s.connect(self.path, True) as db:
            code = s.rebind(db, dict(id=1, confirm='node'))
        self.assertEqual([r['node'] for r in self.jobs()], [2])
        with self.assertRaises(s.Denied):
            self.result(first, ok=True, evidence=evidence())
        between = self.enqueue()
        with s.connect(self.path, True) as db:
            self.token = s.enroll(db, code)
        with self.assertRaises(s.Denied):
            self.result(between['id'], ok=True, evidence=evidence())
        self.complete()
        with s.connect(self.path, True) as db:
            s.update_node(db, dict(id=1, confirm='node'))
        self.assertEqual([r['node'] for r in self.jobs()], [2])

    def test_report_evidence_and_dashboard(self):
        ident = self.complete()
        captured = dict(self.load(ident), signals=[dict(code='proxy_tool')])
        with s.connect(self.path, True) as db:
            db.execute('INSERT INTO reports(ts,host,target,level,body,node,evidence) VALUES(?,?,?,?,?,?,?)',
                       (self.ts, 'node', 'p/ct', 'process', 'body', 1, json.dumps(captured)))
            db.execute('INSERT INTO reports(ts,host,target,level,body,node) VALUES(?,?,?,?,?,?)',
                       (self.ts, 'node', 'p/ct', 'basic', 'body', 1))
        with s.connect(self.path) as db:
            reports = s.dashboard(db)['reports']
            self.assertEqual([r['has_evidence'] for r in reports], [0, 1])
            self.assertFalse(any('evidence' in r for r in reports))
            self.assertEqual(i.report_evidence(db, dict(id=1)), {'evidence': captured})
            self.assertEqual(i.report_evidence(db, dict(id=2)), {'evidence': None})
            with self.assertRaises(ValueError):
                i.report_evidence(db, dict(id=3))


class MigrationAndArchive(unittest.TestCase):
    def test_upgrade_old_schema(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / 'old.db'
            with s.connect(path, True) as db:
                db.execute('CREATE TABLE reports(id INTEGER PRIMARY KEY,ts INTEGER,host TEXT,target TEXT,level TEXT,body TEXT)')
                db.execute("INSERT INTO reports VALUES(1,1,'n','p/ct','basic','old')")
            s.init(path)
            s.init(path)
            with s.connect(path) as db:
                self.assertEqual(i.report_evidence(db, dict(id=1)), {'evidence': None})
                self.assertEqual(s.dashboard(db)['reports'][0]['has_evidence'], 0)
                self.assertTrue(db.execute('SELECT * FROM inspection_jobs').description)

    def test_upgrade_existing_inspection_jobs_leaves_legacy_binding_unset(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / 'old.db'
            ident = str(uuid4())
            ts = s.now()
            with s.connect(path, True) as db:
                db.execute('CREATE TABLE inspection_jobs(id TEXT PRIMARY KEY NOT NULL,node INTEGER NOT NULL, '
                           'target TEXT NOT NULL,uuid TEXT NOT NULL,status TEXT NOT NULL,error TEXT,evidence TEXT, '
                           'created INTEGER NOT NULL,expires INTEGER NOT NULL,delivered INTEGER,finished INTEGER, '
                           'attempts INTEGER NOT NULL DEFAULT 0)')
                db.execute("INSERT INTO inspection_jobs VALUES(?,1,'p/ct',?,'succeeded',NULL,?,?,?,?,?,1)",
                           (ident, str(uuid4()), i.encode_evidence(evidence(ts)), ts - 2, ts + 300, ts - 1, ts))
            s.init(path)
            s.init(path)
            with s.connect(path) as db:
                task = i.lookup(db, ident, ts, evidence=True)
                self.assertIsNone(task['incarnation'])
                self.assertEqual(task['status'], 'succeeded')
                self.assertEqual(json.loads(task['evidence']), evidence(ts))

    def test_postgres_archive_excludes_jobs_not_schema(self):
        with patch('audit.database.subprocess.run') as run:
            dump_postgres(Path('test.dump'))
        args = run.call_args_list[0].args[0]
        self.assertIn('--exclude-table-data=public.inspection_jobs', args)
        self.assertNotIn('--exclude-table=public.inspection_jobs', args)


class API(unittest.TestCase):
    def test_demo_does_not_dispatch_or_analyze(self):
        env = dict(AI_API_KEY='test-secret', AI_BASE_URL='https://example.invalid/v1', AI_MODEL='test')
        with tempfile.TemporaryDirectory() as tmp, Controller(Path(tmp) / 'demo.db', 'test', 0, env, demo=True) as api:
            self.assertFalse(api.services.enabled['ai'])
            serve = threading.Thread(target=api.serve_forever, daemon=True)
            serve.start()
            uid = str(uuid4())
            with s.connect(api.path, True) as db:
                token = s.enroll(db, s.issue(db, 'node'))
            payload = dict(instances=[dict(project='p', name='ct', status='Running', uuid=uid,
                                           inspect_capable=True)], sampled=s.now(), version='test', arch='test')
            headers = {'Content-Type': 'application/json', 'X-Audit': '1'}

            def post(route, expected, data, agent=False):
                conn = http.client.HTTPConnection('127.0.0.1', api.server_port, timeout=5)
                try:
                    h = dict(headers, Authorization='Bearer ' + token) if agent else headers
                    conn.request('POST', '/api/v1/' + route, json.dumps(data), h)
                    res = conn.getresponse()
                    result = json.load(res)
                    self.assertEqual(res.status, expected, result)
                    if res.getheader('Set-Cookie'):
                        headers['Cookie'] = res.getheader('Set-Cookie').split(';')[0]
                    return result
                finally:
                    conn.close()

            try:
                post('login', 200, dict(username='incus', password='test'))
                post('report', 200, payload, agent=True)
                create = dict(id=1, target='p/ct', uuid=uid)
                with s.connect(api.path) as db:
                    revision = db.execute('SELECT management_revision FROM nodes WHERE id=1').fetchone()[0]
                post('inspection', 400, dict(create, node_revision=revision))
                # Even a job pre-seeded into a demo DB must not be dispatched or accepted.
                with s.connect(api.path, True) as db:
                    job = i.enqueue(db, create)
                self.assertEqual(post('report', 200, payload, agent=True), {'interval': 15})
                post('inspection/result', 401, dict(id=job['id'], ok=True, evidence=evidence(s.now())), agent=True)
                with patch.object(api.services, 'analyze') as analyze:
                    post('audit', 400, dict(id=1, target='p/ct', level='snapshot'))
                    post('audit', 400, dict(id=1, target='p/ct', level='process', inspection=job['id']))
                    analyze.assert_not_called()
            finally:
                api.shutdown()
                serve.join(timeout=5)

    def test_agent_admin_boundaries(self):
        with tempfile.TemporaryDirectory() as tmp, Controller(Path(tmp) / 'api.db', 'test', 0, {}) as api:
            serve = threading.Thread(target=api.serve_forever, daemon=True)
            serve.start()
            cookie = None

            def request(route, expected, payload=None, *, admin=False, token=None, audit=True, raw=None, cross=False, declared_size=None):
                nonlocal cookie
                headers = {'Content-Type': 'application/json'}
                if admin and cookie:
                    headers['Cookie'] = cookie
                if admin and audit:
                    headers['X-Audit'] = '1'
                if token:
                    headers['Authorization'] = 'Bearer ' + token
                if cross:
                    headers['Sec-Fetch-Site'] = 'cross-site'
                if declared_size is not None:
                    headers['Content-Length'] = str(declared_size)
                conn = http.client.HTTPConnection('127.0.0.1', api.server_port, timeout=5)
                try:
                    conn.request('GET' if payload is None and raw is None else 'POST', '/api/v1/' + route,
                                 raw if raw is not None else None if payload is None else json.dumps(payload), headers)
                    response = conn.getresponse()
                    body = json.load(response)
                    self.assertEqual(response.status, expected, body)
                    if response.getheader('Set-Cookie'):
                        cookie = response.getheader('Set-Cookie').split(';')[0]
                    return body
                finally:
                    conn.close()

            try:
                uid = str(uuid4())
                create = dict(id=1, target='p/ct', uuid=uid)
                request('inspection', 401, create, admin=True)
                request('login', 200, {'username': 'incus', 'password': 'test'}, admin=True)
                tokens = [request('enroll', 200, {}, token=request('pair', 200, {'name': name}, admin=True)['code'])['token']
                          for name in ('one', 'two')]
                payload = dict(instances=[dict(project='p', name='ct', status='Running', uuid=uid,
                                               inspect_capable=True)], sampled=s.now(), version='test', arch='test')
                request('report', 200, payload, token=tokens[0])
                request('inspection', 401, create, token=tokens[0])
                request('inspection', 401, create, admin=True, audit=False)
                request('inspection', 401, create, admin=True, cross=True)
                nodes = request('dashboard', 200, admin=True)['nodes']
                revision = next(node['revision'] for node in nodes if node['id'] == 1)
                job = request('inspection', 200, dict(create, node_revision=revision), admin=True)
                request('inspection/status', 401, dict(id=job['id']), token=tokens[0])
                request('inspection/status', 401, dict(id=job['id']), admin=True, audit=False)
                self.assertEqual(request('inspection/status', 200, dict(id=job['id']), admin=True), job)
                self.assertEqual(request('report', 200, payload, token=tokens[1]), {'interval': 15})
                payload['sampled'] += 1  # A fresh heartbeat from the first node.
                self.assertEqual(request('report', 200, payload, token=tokens[0])['inspection'],
                                 dict(id=job['id'], project='p', name='ct', uuid=uid, expires=job['expires']))
                ack = dict(id=job['id'], ok=True, evidence=evidence(s.now()))
                request('inspection/result', 401, ack, admin=True)
                request('inspection/result', 401, ack, token=tokens[1])
                request('inspection/result', 400, token=tokens[0], raw='{"id":"x","id":"y"}')
                # Reject oversized declared lengths before reading/allocating the body.
                request('inspection/result', 400, token=tokens[0], raw='', declared_size=i.MAX_RESULT_BYTES + 1)
                request('inspection/result', 200, ack, token=tokens[0])
                self.assertEqual(request('inspection/status', 200, dict(id=job['id']), admin=True)['status'], 'succeeded')
                with s.connect(api.path, True) as db:
                    db.execute('INSERT INTO reports(ts,host,target,level,body,node,evidence) VALUES(?,?,?,?,?,?,?)',
                               (s.now(), 'one', 'p/ct', 'process', 'report', 1, json.dumps(evidence())))
                request('audit/evidence', 401, dict(id=1), token=tokens[0])
                request('audit/evidence', 401, dict(id=1), admin=True, audit=False)
                self.assertEqual(request('audit/evidence', 200, dict(id=1), admin=True), dict(evidence=evidence()))
                dashboard = request('dashboard', 200, admin=True)
                self.assertTrue(dashboard['reports'][0]['has_evidence'])
                self.assertNotIn('evidence', dashboard['reports'][0])
                self.assertNotIn('processes', json.dumps(dashboard['reports']))
            finally:
                api.shutdown()
                serve.join(timeout=5)


if __name__ == '__main__':
    unittest.main()
