"""Offline HTTP regressions for account-bound background audit receipts."""
from contextlib import ExitStack
import socket
from threading import Event, Thread, current_thread
import unittest
from unittest.mock import patch

import test_risk_audit_binding as binding


BODY = 'synthetic receipt report body'
REPLY = {'choices': [{'message': {'content': BODY}}]}


class AuditHistory(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        binding.HTTP.setUpClass()

    def setUp(self):
        stack = ExitStack()
        self.addCleanup(stack.close)
        self.enter = stack.enter_context
        resolve, connect = socket.getaddrinfo, socket.socket.connect

        def local_resolve(host, *args, **kwargs):
            self.assertEqual(host, '127.0.0.1')
            return resolve(host, *args, **kwargs)

        def local_connect(sock, address):
            self.assertEqual(address[0], '127.0.0.1')
            return connect(sock, address)

        self.enter(patch('socket.getaddrinfo', local_resolve))
        self.enter(patch.object(socket.socket, 'connect', local_connect))
        self.model = self.enter(patch('audit.services.request', return_value=REPLY))
        # Compose the fixture: unittest must not discover its existing test methods here.
        self.fx = binding.HTTP()
        self.addCleanup(self.fx.doCleanups)
        self.fx.setUp()
        self.request = self.fx.request
        self.owner = self.fx.auditor

    def submit(self, cookie, **changes):
        payload = dict(self.fx.payload, background=True, **changes)
        job = self.request('audit', 202, payload, cookie)[0]
        self.assertRegex(job['id'], r'^[0-9a-f]{32}\Z')
        self.assertEqual(job['status'], 'running')
        self.assertNotEqual(job['id'], job['request_id'])
        return job

    def complete(self, cookie, expected='succeeded', **changes):
        job = self.submit(cookie, **changes)
        done = self.fx.audit_terminal(job, cookie)
        self.assertEqual((done['id'], done['status']), (job['id'], expected))
        self.assertEqual(done['ai_status'], expected)
        self.assertEqual(done['ai_trace']['request_id'], job['request_id'])
        return done

    def history(self, cookie):
        page = self.request('audit/history', 200, {}, cookie)[0]
        self.assertEqual(set(page), {'retention_hours', 'limit', 'items'})
        self.assertEqual((page['retention_hours'], page['limit']), (24, 30))
        self.assertIsInstance(page['items'], list)
        self.assertLessEqual(len(page['items']), 30)
        for item in page['items']:
            self.assertLessEqual(item.keys(), {'id', 'created', 'finished', 'level', 'status', 'ai_trace',
                                               'ai_error', 'ai_status', 'error', 'report_id', 'report_unavailable', 'host', 'target'})
            self.assertRegex(item['id'], r'^[0-9a-f]{32}\Z')
            self.assertIn(item['level'], ('process', 'snapshot', 'hour', 'day'))
            self.assertIn(item['status'], ('running', 'succeeded', 'failed', 'interrupted'))
            self.assertIs(type(item['created']), int)
            self.assertLessEqual(item['created'], self.fx.ts)
            self.assertGreater(item['created'], self.fx.ts - 24 * 3600)
            if item['finished'] is None:
                self.assertIn(item['status'], ('running', 'interrupted'))
            else:
                self.assertNotEqual(item['status'], 'running')
                self.assertIs(type(item['finished']), int)
                self.assertGreaterEqual(item['finished'], item['created'])
            trace = item['ai_trace']
            self.assertLessEqual(trace.keys(), {'request_id', 'started_at', 'stream', 'stage', 'elapsed_ms',
                                                'sent_ms', 'headers_ms', 'response_status',
                                                'prompt_tokens', 'completion_tokens'})
            if 'ai_error' in item:
                self.assertLessEqual(item['ai_error'].keys(), {'code', 'http_status', 'timeout_seconds', 'elapsed_ms'})
            self.assertRegex(trace['request_id'], r'^[0-9a-f]{32}\Z')
            self.assertIs(type(trace['started_at']), int)
            self.assertIs(type(trace['stream']), bool)
        for hidden in (BODY, 'private-timeout', 'proxy_tool', binding.AI_ENV['AI_API_KEY'],
                       binding.AI_ENV['AI_BASE_URL'], self.fx.token, 'auditor'):
            self.assertNotIn(hidden, str(page))
        return page['items']

    def report(self, done, level):
        result = self.request('audit/report', 200, {'id': done['id']}, self.owner)[0]
        self.assertEqual(result['id'], done['id'])
        self.assertEqual(result['ai_status'], done['ai_status'])
        self.assertEqual(result['ai_trace'], done['ai_trace'])
        report = result['report']
        self.assertEqual(set(report), {'id', 'ts', 'host', 'target', 'node', 'level', 'body', 'has_evidence'})
        self.assertIs(type(report['id']), int)
        self.assertEqual(report['id'], done['report_id'])
        self.assertIs(type(report['ts']), int)
        self.assertEqual((report['host'], report['target'], report['node'], report['level']),
                         (binding.NODE_NAME, binding.TARGET, 1, level))
        self.assertIs(report['has_evidence'], level == 'process')
        return result

    def test_permission_owner_and_account_revision(self):
        done = self.complete(self.owner)
        query = {'id': done['id']}
        for route, data in [('audit/history', {}), ('audit/report', query), ('audit/status', query)]:
            self.request(route, 401, data)
            self.request(route, 403, data, self.fx.reader)
        self.request('audit/history', 400, {'limit': 100}, self.owner)
        self.request('audit/report', 400, query | {'retry': True}, self.owner)
        self.assertEqual(self.history(self.fx.full), [])
        self.request('audit/report', 400, query, self.fx.full)
        self.request('audit/status', 400, query, self.fx.full)
        for wrong in (done['report_id'], done['ai_trace']['request_id']):
            self.request('audit/report', 400, {'id': wrong}, self.owner)

        # A fresh session can read the same receipt, but even retaining audit
        # permission must not transfer a receipt to a new account revision.
        same = self.fx.login('auditor')
        item, = self.history(same)
        self.assertEqual(item['id'], done['id'])
        self.assertEqual(self.request('audit/report', 200, query, same)[0]['report']['id'], done['report_id'])
        self.request('administrators', 200, dict(action='update', username='auditor', superuser=False,
                                                 permissions=['audit', 'backup']), self.fx.full)
        self.request('audit/history', 401, {}, same)
        changed = self.fx.login('auditor')
        self.assertEqual(self.history(changed), [])
        self.request('audit/report', 400, query, changed)
        self.request('audit/status', 400, query, changed)
        self.model.assert_called_once()

    def test_timeout_with_and_without_process_evidence(self):
        self.model.side_effect = TimeoutError('private-timeout')
        metric = self.complete(self.owner, 'failed')
        self.assertNotIn('report_id', metric)
        self.assertEqual(metric['ai_error']['code'], 'timeout')

        # Deliver synthetic process evidence through the local agent HTTP routes.
        fx = self.fx
        job = self.request('inspection', 200, fx.inspection_payload, self.owner)[0]
        headers = {'Authorization': 'Bearer ' + fx.token, 'X-Audit': None}
        fx.ts += 1
        sample = dict(instances=[fx.instance], sampled=fx.ts, version='synthetic', arch='synthetic')
        claimed = self.request('report', 200, sample, headers=headers)[0]['inspection']
        self.assertEqual(claimed['id'], job['id'])
        ack = dict(id=job['id'], ok=True, evidence=binding.process_evidence(fx.ts))
        self.request('inspection/result', 200, ack, headers=headers)
        process = self.complete(self.owner, 'failed', level='process', inspection=job['id'])

        items = {item['id']: item for item in self.history(self.owner)}
        self.assertEqual(set(items), {metric['id'], process['id']})
        for task in (metric, process):
            item = items[task['id']]
            self.assertEqual(item['status'], 'failed')
            self.assertEqual(item['ai_trace'], task['ai_trace'])
            self.assertEqual(item['ai_error']['code'], 'timeout')
        self.assertNotIn('report_id', items[metric['id']])
        self.request('audit/report', 400, {'id': metric['id']}, self.owner)
        self.assertEqual(items[process['id']]['report_id'], process['report_id'])
        result = self.report(process, 'process')
        self.assertEqual(result['ai_status'], 'failed')
        self.assertEqual(result['ai_error']['code'], 'timeout')
        self.assertEqual(result['evidence']['processes'][0]['pid'], 11)
        self.assertNotIn('private-timeout', str(result))
        self.assertEqual(self.model.call_count, 2)

    def test_exact_report_outside_dashboard_and_per_account_history_window(self):
        first = self.complete(self.owner)
        self.model.return_value = {'choices': [{'message': {'content': 'newer report'}}]}
        newer = []
        for _ in range(31):
            self.fx.ts += 1  # Distinct seconds, still within the node's online window.
            newer.append(self.complete(self.fx.full)['id'])
        dashboard = self.request('dashboard', 200, None, self.owner, method='GET')[0]
        self.assertIs(dashboard.get('audit_history'), True)
        self.assertEqual(len(dashboard['reports']), 30)
        self.assertNotIn(first['report_id'], [r['id'] for r in dashboard['reports']])
        self.assertCountEqual([item['id'] for item in self.history(self.fx.full)], newer[-30:])
        self.request('audit/report', 400, {'id': newer[-1]}, self.owner)
        item, = self.history(self.owner)
        self.assertEqual((item['id'], item['status'], item['level'], item['report_id']),
                         (first['id'], 'succeeded', 'snapshot', first['report_id']))
        self.assertEqual(item['ai_trace'], first['ai_trace'])
        for _ in range(2):
            self.assertEqual(self.fx.audit_terminal(first, self.owner), first)
            result = self.report(first, 'snapshot')
            self.assertIn(BODY, result['report']['body'])
            self.assertIsNone(result['evidence'])

        # Sessions expire sooner than receipts. Reauthenticate after advancing the fixture clock.
        self.fx.ts = item['created'] + 24 * 3600 - 1
        fresh = self.fx.login('auditor')
        self.assertEqual([r['id'] for r in self.history(fresh)], [first['id']])
        self.fx.ts += 2
        self.assertEqual(self.history(fresh), [])
        self.request('audit/report', 400, {'id': first['id']}, fresh)
        self.assertEqual(self.model.call_count, 32)

    def test_cleaned_report_is_not_advertised_or_returned(self):
        # storage imports now directly, so its range check needs the fixture clock too.
        self.enter(patch('audit.storage.now', side_effect=lambda: self.fx.ts))
        done = self.complete(self.owner)
        report = self.report(done, 'snapshot')['report']
        scope = dict(mode='history', node=1, start=report['ts'], before=report['ts'] + 1)
        preview = self.request('data/preview', 200, scope, self.fx.full)[0]
        clean = dict(scope, counts=preview['counts'], token=preview['token'], confirm='清除历史')
        deleted = self.request('data/clean', 200, clean, self.fx.full)[0]['deleted']
        self.assertEqual(deleted['reports'], 1)
        self.request('audit/report', 400, {'id': done['id']}, self.owner)
        # Replacing a deleted report can reuse its numeric ID, not the receipt.
        replacement = dict(id=1, target=binding.TARGET, level='snapshot')
        self.request('audit', 200, replacement, self.fx.full)
        self.request('audit/report', 400, {'id': done['id']}, self.owner)
        item, = self.history(self.owner)
        status = self.request('audit/status', 200, {'id': done['id']}, self.owner)[0]
        for result in (item, status):
            self.assertNotIn('report_id', result)
            self.assertIs(result['report_unavailable'], True)
            self.assertEqual(result['ai_status'], 'succeeded')
        self.assertEqual(self.model.call_count, 2)

    def test_running_receipt_is_interrupted_on_restart_without_replay(self):
        started, release = Event(), Event()
        workers = []

        def blocked(*args, **kwargs):
            workers.append(current_thread())
            kwargs['ai_trace'].mark('headers')
            started.set()
            if not release.wait(15):
                raise TimeoutError
            return REPLY

        self.model.side_effect = blocked
        fx = self.fx
        job = self.submit(self.owner)
        query = {'id': job['id']}
        try:
            self.assertTrue(started.wait(3))
            poll = self.request('audit/status', 200, query, self.owner)[0]
            self.assertEqual((poll['status'], poll['stage'], poll['request_id']),
                             ('running', 'headers', job['request_id']))
            item, = self.history(self.owner)
            self.assertEqual((item['id'], item['status']), (job['id'], 'running'))
            self.assertEqual(item['ai_trace']['request_id'], job['request_id'])
            self.request('audit/report', 400, query, self.owner)

            # Hold the old worker outside SQLite until the replacement controller
            # has observed the unfinished receipt. No receipt rows are seeded or edited.
            fx.api.shutdown()
            fx.api = binding.Controller(fx.path, '', 0, binding.AI_ENV.copy())
            self.addCleanup(fx.api.server_close)
            serving = Thread(target=fx.api.serve_forever, kwargs={'poll_interval': .01}, daemon=True)
            serving.start()
            self.addCleanup(serving.join, 5)
            self.addCleanup(fx.api.shutdown)
            fx.origin = f'http://127.0.0.1:{fx.api.server_port}'
            fresh = fx.login('auditor')
            for _ in range(2):
                status = self.request('audit/status', 200, query, fresh)[0]
                self.assertEqual((status['id'], status['status']), (job['id'], 'interrupted'))
                item, = self.history(fresh)
                self.assertEqual((item['id'], item['status']), (job['id'], 'interrupted'))
                self.assertEqual(item['ai_trace']['request_id'], job['request_id'])
                self.request('audit/report', 400, query, fresh)
        finally:
            release.set()
            for worker in workers:
                worker.join(5)
        self.model.assert_called_once()


if __name__ == '__main__':
    unittest.main()
