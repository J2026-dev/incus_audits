import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
from uuid import uuid4

from audit import store as s
from audit import abuse, inspection
from audit.database import dump_postgres
from audit.services import AUTO_REVIEW_MAX_AGE, AI_SAFETY_PROMPT, Services
from audit.process_analysis import PROCESS_PROMPT


ENV = dict(AI_API_KEY='private-api-key', AI_BASE_URL='https://model.invalid/v1', AI_MODEL='test-model',
           AI_SYSTEM_PROMPT='附加审计规则')
REPLY = {'choices': [{'message': {'content': '## 风险待人工复核'}}]}


def evidence():
    process = dict(pid=5, ppid=1, comm='squid', exe='squid', flags=['proxy_tool'], tcp_in=15,
                   tcp_out=20, tcp_syn=0, udp=0, peers=10, public_peers=5, remote_ports=1,
                   remote_ports_sample=[443], listen=[{'proto': 'tcp', 'port': 3128, 'scope': 'wildcard'}])
    return dict(version=1, sampled=s.now(), duration_ms=40, process_count=1, scanned=1, truncated=False,
                limitations=[], processes=[process], unattributed=0, network_coverage='complete')


class AbuseAI(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.path = Path(self.tmp.name) / 'test.sqlite3'
        s.init(self.path)
        self.svc = Services(self.path, ENV)
        self.target, self.uuid = 'private-project/private-guest', str(uuid4())
        with s.connect(self.path, True) as db:
            s.enroll(db, s.issue(db, 'private-host'))
        self.reasons = [dict(rule='traffic', window_minutes=60, threshold=50, hits=12, observations=12,
                             value=55, rx_bytes=55_000_000_000, tx_bytes=0, first=s.now()-60, last=s.now()),
                        dict(rule='new_tcp', window_minutes=15, threshold=500, hits=16, observations=15,
                             value=900, first=s.now()-60, last=s.now())]

    def case(self, *, status='succeeded', ai_status='pending', command_status='succeeded',
             finished=None, raw=None, error=None, context=None):
        ident = str(uuid4())
        finished = s.now() if finished is None else finished
        if context is None:
            context = dict(reasons=self.reasons, metrics={'tcp': 920, 'new_tcp': 900, 'rx_rate': 500})
        policy = abuse.default_policy() | {'auto_ai': True, 'enabled': True}
        with s.connect(self.path, True) as db:
            if command_status is not None:
                db.execute('INSERT INTO commands(id,node,target,uuid,action,status,created,expires,finished) '
                           'VALUES(?,?,?,?,?,?,?,?,?)', (ident, 1, self.target, self.uuid, 'auto_ban',
                            command_status, finished-60, finished+60, finished))
            db.execute('INSERT INTO abuse_cases(id,node,target,uuid,created,finished,status,snapshot,policy,context,'
                       'evidence,inspection_error,ai_status) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)',
                       (ident, 1, self.target, self.uuid, finished-60, finished, status, 'private-snapshot',
                        json.dumps(policy), json.dumps(context), inspection.encode_evidence(raw) if raw is not None
                        else None, error, ai_status))
        return ident

    def result(self, ident, path=None):
        with s.connect(path or self.path) as db:
            case = dict(db.execute('SELECT * FROM abuse_cases WHERE id=?', (ident,)).fetchone())
            report = db.execute('SELECT * FROM reports WHERE id=?', (case['ai_report'],)).fetchone()
        if report:
            report = dict(report)
            report['evidence'] = json.loads(report['evidence'])
        return case, report

    def test_verified_evidence_and_preban_context_only(self):
        raw = evidence()
        raw['processes'].append(raw['processes'][0] | {'pid': 6, 'comm': 'private-host', 'exe': ENV['AI_API_KEY']})
        raw['process_count'] = raw['scanned'] = 2
        context = dict(reasons=[self.reasons[0] | {'target': self.target}, self.reasons[1]],
                       metrics={'tcp': 920, 'new_tcp': 900, 'src': {'192.0.2.1': 5}, 'secret': 'private-api-key'})
        ident = self.case(raw=raw, context=context)

        def receive(url, body, headers, *, ai_timeout, ai_trace):
            self.assertEqual(headers['X-Client-Request-Id'], ai_trace.request_id)
            self.assertEqual(ai_timeout, 90)
            self.assertTrue(self.svc.ai_lock.locked())
            # Both read and write must remain available while waiting on the model.
            with s.connect(self.path, True) as db:
                self.assertEqual(db.execute('SELECT ai_status FROM abuse_cases WHERE id=?', (ident,)).fetchone()[0], 'running')
                s.put(db, 'ordinary_sampling', 1)
            prompt, outgoing = [m['content'] for m in body['messages']]
            self.assertIn('附加审计规则', prompt)
            self.assertIn('DDoS', prompt)
            for private in ('private-host', 'private-guest', 'private-project', 'private-snapshot', self.uuid,
                            ident, '192.0.2.1', ENV['AI_API_KEY']):
                self.assertNotIn(private, outgoing)
            payload = json.loads(outgoing)
            self.assertEqual(payload['current'], {'tcp': 920, 'new_tcp': 900})
            self.assertEqual(payload['reasons'], self.reasons)
            self.assertEqual(payload['review_scope'], 'process_and_metrics')
            self.assertEqual(payload['process_snapshot']['rule_signals'][0]['code'], 'proxy_indicators')
            self.assertIn('squid', outgoing)
            return REPLY

        with patch('audit.services.request', side_effect=receive) as call:
            self.svc.auto_review()
            self.svc.auto_review()
            call.assert_called_once()
        case, report = self.result(ident)
        self.assertEqual((case['status'], case['ai_status']), ('succeeded', 'succeeded'))
        self.assertEqual(report['level'], 'auto_abuse')
        self.assertEqual(report['id'], case['ai_report'])
        self.assertEqual(report['evidence']['ai_status'], 'succeeded')
        self.assertEqual(report['evidence']['ai_trace']['request_id'], call.call_args.args[2]['X-Client-Request-Id'])
        self.assertEqual(report['evidence']['ai_trace']['stage'], 'complete')
        self.assertEqual(report['evidence']['signals'][0]['code'], 'proxy_indicators')
        self.assertEqual(report['evidence']['processes'], raw['processes'])

    def test_missing_evidence_is_explicit_metric_only(self):
        ident = self.case(error='not_capable')
        with patch('audit.services.request', return_value=REPLY) as call:
            self.svc.auto_review()
        payload = json.loads(call.call_args.args[1]['messages'][1]['content'])
        self.assertEqual(payload['review_scope'], 'metrics_only')
        self.assertEqual(payload['inspection_error'], 'not_capable')
        self.assertNotIn('process_snapshot', payload)
        case, report = self.result(ident)
        self.assertEqual(case['ai_status'], 'succeeded')
        self.assertIn('仅指标复核', report['body'])
        self.assertNotIn('processes', report['evidence'])
        self.assertEqual(report['evidence']['abuse_context']['reasons'], self.reasons)

    def test_failed_or_unavailable_model_preserves_evidence(self):
        ident = self.case(raw=evidence())
        with patch('audit.services.request', side_effect=OSError('private-api-key')) as call:
            self.svc.auto_review()
            self.svc.auto_review()
            call.assert_called_once()
        case, report = self.result(ident)
        self.assertEqual(case['ai_status'], 'failed')
        self.assertEqual(report['evidence']['ai_status'], 'failed')
        self.assertIn('processes', report['evidence'])
        self.assertNotIn('private-api-key', report['body'])
        self.assertEqual(report['evidence']['ai_error']['code'], 'network')
        self.assertNotIn('private-api-key', json.dumps(report['evidence']))

        ident = self.case(raw=evidence())
        unconfigured = Services(self.path, {})
        with patch('audit.services.request') as call:
            unconfigured.auto_review()
            call.assert_not_called()
        case, report = self.result(ident)
        self.assertEqual(case['ai_status'], 'unavailable')
        self.assertEqual(report['evidence']['ai_status'], 'unavailable')
        self.assertIn('processes', report['evidence'])

    def test_running_recovery_and_stale_or_missing_command_do_not_send(self):
        interrupted = self.case(ai_status='running', raw=evidence())
        restored = self.case(command_status=None)
        stale = self.case(finished=s.now()-AUTO_REVIEW_MAX_AGE-1)
        wrong_command = self.case(command_status='failed')
        failed_action = self.case(status='failed')
        disabled = self.case(ai_status='disabled')
        with patch('audit.services.request') as call:
            for _ in range(6):
                self.svc.auto_review()
            call.assert_not_called()
        case, report = self.result(interrupted)
        self.assertEqual(case['ai_status'], 'failed')
        self.assertIn('不会自动重试', report['body'])
        self.assertIn('processes', report['evidence'])
        for ident in (restored, stale, wrong_command):
            case, report = self.result(ident)
            self.assertEqual(case['ai_status'], 'unavailable')
            self.assertIn('不会重放', report['body'])
        for ident in (failed_action, disabled):
            self.assertIsNone(self.result(ident)[1])

    def test_revocation_or_purge_during_request_does_not_save(self):
        for purge in (False, True):
            ident = self.case(raw=evidence())

            def revoke(*args, **kwargs):
                with s.connect(self.path, True) as db:
                    if purge:
                        db.execute('DELETE FROM abuse_cases WHERE id=?', (ident,))
                    else:
                        db.execute("UPDATE abuse_cases SET ai_status='unavailable' WHERE id=?", (ident,))
                return REPLY

            with patch('audit.services.request', side_effect=revoke) as call:
                self.svc.auto_review()
                call.assert_called_once()
            with s.connect(self.path) as db:
                self.assertEqual(db.execute('SELECT count(*) FROM reports').fetchone()[0], 0)
                if not purge:
                    case, report = self.result(ident)
                    self.assertEqual(case['ai_status'], 'unavailable')
                    self.assertIsNone(report)

    def test_lock_prevents_claim_and_start_uses_separate_worker(self):
        ident = self.case()
        with self.svc.ai_lock, patch('audit.services.request') as call:
            self.svc.auto_review()
            call.assert_not_called()
        self.assertEqual(self.result(ident)[0]['ai_status'], 'pending')
        with patch('audit.services.threading.Thread') as thread:
            self.svc.start()
            funcs = [c.kwargs['args'][0] for c in thread.call_args_list]
            self.assertEqual(funcs, [self.svc.tick, self.svc.poll, self.svc.auto_review])

    def test_backup_keeps_case_and_policy_but_cannot_replay(self):
        ident = self.case(raw=evidence())
        with s.connect(self.path, True) as db:
            db.execute('INSERT INTO abuse_policies(node,enabled,config,updated) VALUES(?,?,?,?)',
                       (1, 1, json.dumps(abuse.default_policy() | {'enabled': True}), s.now()))
            db.execute('INSERT INTO abuse_observations(node,uuid,target,sampled) VALUES(?,?,?,?)',
                       (1, self.uuid, self.target, s.now()))
        backup = Path(self.tmp.name) / 'backup.sqlite3'
        svc = Services(self.path, ENV | {'DAV_URL': 'https://dav.invalid/backup', 'DAV_USER': 'user',
                                        'DAV_PASSWORD': 'pass'})
        with patch('audit.services.request', side_effect=lambda url, stream, headers, size:
                   backup.write_bytes(stream.read())):
            svc.backup()
        for path, expected in ((backup, 0), (self.path, 1)):
            with s.connect(path) as db:
                for table in ('abuse_observations', 'commands'):
                    self.assertEqual(db.execute(f'SELECT count(*) FROM {table}').fetchone()[0], expected)
                for table in ('abuse_cases', 'abuse_policies'):
                    self.assertEqual(db.execute(f'SELECT count(*) FROM {table}').fetchone()[0], 1)
                self.assertEqual(db.execute('SELECT enabled FROM abuse_policies').fetchone()[0], expected)
        restored = Services(backup, ENV)
        with patch('audit.services.request') as call:
            restored.auto_review()
            call.assert_not_called()
        case, report = self.result(ident, backup)
        self.assertEqual(case['ai_status'], 'unavailable')
        self.assertIn('processes', report['evidence'])

    def test_pg_dump_filters_data_not_case_or_policy(self):
        with patch('audit.database.subprocess.run') as run:
            dump_postgres(Path('test.dump'))
        args = run.call_args_list[0].args[0]
        self.assertIn('--exclude-table-data=public.abuse_observations', args)
        self.assertIn('--exclude-table-data=public.commands', args)
        self.assertFalse(any('abuse_cases' in a or 'abuse_policies' in a for a in args))

    def test_default_prompts_focus_and_qualify(self):
        for prompt in (AI_SAFETY_PROMPT, PROCESS_PROMPT):
            for term in ('代理', '扫描', '爆破', 'DDoS', '隧道', '进程伪装', '替代解释', '未证实'):
                self.assertIn(term, prompt)


if __name__ == '__main__':
    unittest.main()
