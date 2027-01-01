"""Manual process audits through the loopback controller and a verified HTTPS relay.

Set IA_TEST_AI_LONG=1 to include the real 104 s / 18 s / 18 s network waits.
"""
from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import shutil
import ssl
import subprocess
import threading
import time
import unittest
from unittest.mock import patch

from audit import store as s
import test_management_api as fixture
from test_abuse_ai import evidence


OPENSSL = shutil.which('openssl')
if not OPENSSL and os.name == 'nt':
    candidate = Path(os.environ.get('ProgramFiles', 'C:/Program Files')) / 'Git/mingw64/bin/openssl.exe'
    if candidate.is_file():
        OPENSSL = str(candidate)

KEY = 'synthetic-relay-secret'
PROMPT = 'private-system-instruction'
PRIVATE = 'private-relay-metadata'
LOCAL_EXE = 'private-process-label-' + 'x' * 32
USAGE = dict(prompt_tokens=4321, completion_tokens=17)
PIDS = list(range(100, 244))


def replies(stream, truncated):
    usage = dict(USAGE, details=PRIVATE)
    if not stream:
        message = dict(content='模拟结论：' + KEY, reasoning_content=PRIVATE)
        return [json.dumps(dict(choices=[dict(message=message, finish_reason='stop')], usage=usage)).encode()]

    def event(**data):
        return ('data: ' + json.dumps(data, ensure_ascii=False) + '\n\n').encode()

    # Even a stop choice is not a complete stream without the final [DONE].
    return [event(choices=[dict(delta=dict(content='模拟', reasoning_content=PRIVATE))]),
            event(choices=[dict(delta=dict(content='结论：' + KEY), finish_reason='stop')]),
            event(choices=[], usage=usage) + (b'' if truncated else b'data: [DONE]\n\n')]


class Relay(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_POST(self):
        relay = self.server
        body = self.rfile.read(int(self.headers['Content-Length']))
        relay.calls.append((self.path, self.headers, json.loads(body)))
        if not relay.stream:
            time.sleep(relay.delay)
        try:
            self.send_response(200)
            self.send_header('Content-Type', 'text/event-stream' if relay.stream else 'application/json')
            self.send_header('Content-Length', str(sum(map(len, relay.parts))))
            self.end_headers()
            for part in relay.parts:
                if relay.stream and relay.delay:
                    time.sleep(relay.delay / len(relay.parts))
                self.wfile.write(part)
                self.wfile.flush()
        except (ConnectionError, ssl.SSLError):
            # The client has already closed its socket in the late-header case.
            if not relay.late_headers:
                raise


@contextmanager
def serve_relay(context, stream, truncated, delay, timeout):
    with ThreadingHTTPServer(('127.0.0.1', 0), Relay) as relay:
        relay.daemon_threads = False  # Join even the late writer before the next scenario.
        relay.socket = context.wrap_socket(relay.socket, server_side=True)
        relay.stream, relay.delay = stream, delay
        relay.late_headers = not stream and delay > timeout
        relay.parts = replies(stream, truncated)
        relay.calls = []
        thread = threading.Thread(target=relay.serve_forever, args=(0.02,), daemon=True)
        thread.start()
        try:
            yield relay
        finally:
            relay.shutdown()
            thread.join()


@unittest.skipUnless(OPENSSL, 'requires OpenSSL for the temporary loopback certificate')
class RelayHTTPS(unittest.TestCase):
    setUpClass = classmethod(fixture.ManagementAPI.setUpClass.__func__)
    request = fixture.ManagementAPI.request
    login = fixture.ManagementAPI.login

    def setUp(self):
        fixture.ManagementAPI.setUp(self)
        root = self.path.parent
        cert, key, empty = root / 'relay.pem', root / 'relay.key', root / 'empty-ca-dir'
        empty.mkdir()
        # Do not inherit host-specific OpenSSL certificate extensions.
        config = root / 'openssl.cnf'
        config.write_text('[req]\nprompt=no\ndistinguished_name=dn\nx509_extensions=server\n'
                          '[dn]\nCN=loopback-relay\n[server]\nsubjectAltName=IP:127.0.0.1\n'
                          'basicConstraints=critical,CA:FALSE\nextendedKeyUsage=serverAuth\n', encoding='ascii')
        subprocess.run([OPENSSL, 'req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-days', '1',
                        '-config', str(config), '-keyout', str(key), '-out', str(cert)],
                       check=True, capture_output=True, timeout=20)
        self.tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        self.tls.load_cert_chain(cert, key)
        self.trust = dict(SSL_CERT_FILE=str(cert), SSL_CERT_DIR=str(empty))
        self.report_ids = []
        self.outcomes = []

    def check_private(self, value):
        text = str(value)
        for marker in (KEY, PROMPT, PRIVATE, self.api.services.env['AI_BASE_URL'], self.full[3:]):
            self.assertNotIn(marker, text)

    def wait_for_result(self, receipt, delay, stream):
        deadline = time.monotonic() + delay + 10
        progress = 0
        while True:
            result, _ = self.request('audit/status', 200, {'id': receipt['id']}, self.full)
            self.check_private(result)
            self.assertNotIn(LOCAL_EXE, str(result))
            self.assertNotIn('模拟', str(result))
            self.assertEqual(result['id'], receipt['id'])
            if result['status'] != 'running':
                break
            self.assertEqual(result['request_id'], receipt['request_id'])
            if result['stage'] == ('body' if stream else 'headers'):
                progress = result['elapsed_ms']
            self.assertLess(time.monotonic(), deadline, result)
            time.sleep(0.5 if delay else 0.03)
        if delay:
            # In particular, the controller must still answer after the old 90 s default.
            self.assertGreaterEqual(progress, 90000 if delay == 104 else 10000)
        return result

    def audit(self, *, stream=False, truncated=False, delay=0, timeout=15, error=None):
        snapshot = evidence()
        processes = [dict(snapshot['processes'][0], pid=pid) for pid in PIDS]
        processes[0]['exe'] = LOCAL_EXE
        snapshot.update(processes=processes, process_count=len(PIDS), scanned=len(PIDS))
        target = 'private-project/private-guest'
        data = dict(id=self.node, target=target, level='process', inspection=fixture.UUID, background=True)
        with patch.dict(os.environ, self.trust), serve_relay(self.tls, stream, truncated, delay, timeout) as relay, \
                patch('audit.services.evidence', return_value=('management-node', {'current': {'tcp': 144}})), \
                patch('audit.services.inspection.require_for_analysis', return_value=json.dumps(snapshot)):
            self.api.services.env = dict(AI_BASE_URL=f'https://127.0.0.1:{relay.server_port}/v1',
                                         AI_API_KEY=KEY, AI_MODEL='local-model', AI_SYSTEM_PROMPT=PROMPT,
                                         AI_STREAM=stream, AI_TIMEOUT_SECONDS=timeout, AI_ENABLED=True)
            receipt, _ = self.request('audit', 202, data, self.full)
            self.check_private(receipt)
            self.assertNotIn(LOCAL_EXE, str(receipt))
            self.assertRegex(receipt['request_id'], r'^[0-9a-f]{32}$')
            self.assertEqual((receipt['status'], receipt['stage']), ('running', 'preparing'))
            self.assertIs(receipt['stream'], stream)
            self.assertNotEqual(receipt['id'], receipt['request_id'])
            result = self.wait_for_result(receipt, delay, stream)
            response, _ = self.request('audit/evidence', 200, {'id': result['report_id']}, self.full)

        self.check_request(relay, receipt, target)
        self.check_private(response)
        self.assertNotIn('模拟', str(response))
        saved = response['evidence']
        self.assertEqual(saved['processes'], processes)
        self.assertEqual((saved['process_count'], saved['scanned']), (144, 144))
        status = 'failed' if error else 'succeeded'
        self.assertEqual((result['status'], result['ai_status'], saved['ai_status']), (status,) * 3)
        self.assertEqual(saved['ai_trace'], result['ai_trace'])
        self.check_trace(result['ai_trace'], receipt, delay, timeout, error)
        self.check_report(result['report_id'], saved, error, timeout)

    def check_request(self, relay, receipt, target):
        stream = relay.stream
        self.assertEqual(len(relay.calls), 1)
        path, headers, body = relay.calls[0]
        self.assertEqual(path, '/v1/chat/completions')
        self.assertEqual(headers.get_all('X-Client-Request-Id'), [receipt['request_id']])
        self.assertEqual(headers['Authorization'], 'Bearer ' + KEY)
        self.assertIsNone(headers.get('Cookie'))
        self.assertEqual(headers.get('Accept'), 'text/event-stream' if stream else None)
        self.assertIs(body.get('stream', False), stream)
        self.assertIn(PROMPT, body['messages'][0]['content'])
        for marker in (KEY, LOCAL_EXE, 'management-node', *target.split('/'), self.full[3:], receipt['id']):
            self.assertNotIn(marker, str(body))
        sent = json.loads(body['messages'][-1]['content'])['process_snapshot']
        pid = sent['process_columns'].index('pid')
        self.assertEqual([row[pid] for row in sent['process_rows']], PIDS)

    def check_trace(self, trace, receipt, delay, timeout, error):
        stream = receipt['stream']
        self.assertEqual(trace['request_id'], receipt['request_id'])
        self.assertIs(trace['stream'], stream)
        self.assertLessEqual(trace['sent_ms'], trace['elapsed_ms'])
        if error == 'timeout':
            self.assertEqual(trace['stage'], 'headers')
            self.assertNotIn('headers_ms', trace)
            self.assertNotIn('response_status', trace)
            self.assertGreaterEqual(trace['elapsed_ms'] - trace['sent_ms'], timeout * 1000 - 500)
        else:
            self.assertEqual(trace['stage'], 'body' if error else 'complete')
            self.assertEqual(trace['response_status'], 200)
            self.assertLessEqual(trace['sent_ms'], trace['headers_ms'])
            self.assertLessEqual(trace['headers_ms'], trace['elapsed_ms'])
            wait = trace['elapsed_ms'] - trace['headers_ms'] if stream else trace['headers_ms'] - trace['sent_ms']
            self.assertGreaterEqual(wait, delay * 1000 - 500)

    def check_report(self, report_id, saved, error, timeout):
        trace = saved['ai_trace']
        self.report_ids.append(report_id)
        self.outcomes.append('failed' if error else 'applied')
        with s.connect(self.path) as db:
            reports = list(db.execute('SELECT * FROM reports ORDER BY id'))
            ops = list(db.execute("SELECT * FROM operations WHERE action='audit' ORDER BY id"))
            self.assertEqual([r['id'] for r in reports], self.report_ids)
            self.assertEqual([op['outcome'] for op in ops], self.outcomes)
            self.check_private([tuple(row) for row in reports])
            history = [tuple(row) for row in ops + list(db.execute('SELECT * FROM logs'))]
            self.check_private(history)
            self.assertNotIn(LOCAL_EXE, str(history))
            self.assertNotIn('模拟', str(history))
        report = reports[-1]
        self.assertEqual(json.loads(report['evidence']), saved)
        self.assertNotIn(LOCAL_EXE, report['body'])
        if error:
            self.assertEqual(saved['ai_error'], dict(code=error, timeout_seconds=timeout, http_status=None,
                                                     elapsed_ms=trace['elapsed_ms']))
            self.assertIn('AI 分析未完成', report['body'])
            self.assertNotIn('模拟', report['body'])
        else:
            self.assertNotIn('ai_error', saved)
            for key, value in USAGE.items():
                self.assertEqual(trace[key], value)
            self.assertIn('模拟结论：[密钥已隐藏]', report['body'])

    def test_background_json(self):
        self.audit()

    def test_background_sse(self):
        self.audit(stream=True)

    def test_truncated_sse_keeps_evidence_without_verdict(self):
        self.audit(stream=True, truncated=True, error='disconnected')

    @unittest.skipUnless(os.environ.get('IA_TEST_AI_LONG') == '1', 'opt in to real network waits')
    def test_long_header_wait_timeout_and_active_stream(self):
        self.audit(delay=104, timeout=180)
        self.audit(delay=18, timeout=15, error='timeout')
        self.audit(stream=True, delay=18, timeout=15)
