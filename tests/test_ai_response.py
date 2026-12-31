"""Chat failures using only synthetic HTTP streams, controller and process fixtures."""
import http.client
import json
import socket
import ssl
import unittest
from unittest.mock import patch

from audit import ai_response as ai, services, store as s
import test_management_api as fixture
from test_abuse_ai import evidence


DRAFT = dict(AI_BASE_URL='https://provider.invalid/v1', AI_API_KEY='synthetic-provider-token',
             AI_MODEL='model-a', AI_TIMEOUT_SECONDS=67)


class Reply(unittest.TestCase):
    def test_failure_codes_do_not_include_error_text(self):
        for exc, code in ((socket.gaierror('private'), 'dns'), (TimeoutError('private'), 'timeout'),
                          (ssl.SSLCertVerificationError('private'), 'tls'),
                          (http.client.IncompleteRead(b'private'), 'disconnected'),
                          (http.client.RemoteDisconnected('private'), 'disconnected'),
                          (OSError('private HTTP 401'), 'network'), (RuntimeError('private'), 'unknown'),
                          (ai.InvalidReply('private'), 'unknown'), (ai.HTTPStatus('private'), 'unknown')):
            with self.subTest(code=code), patch('audit.services.request', side_effect=exc) as request, \
                    patch('time.monotonic', side_effect=[1, 46.125]), self.assertRaises(ai.Failure) as ctx:
                services.Services.test_connection('ai', DRAFT)
            self.assertEqual(ctx.exception.details, dict(code=code, timeout_seconds=67, http_status=None, elapsed_ms=45125))
            self.assertNotIn('private', str(ctx.exception))
            request.assert_called_once()

    def test_error_status_does_not_read_raw_error_or_forward_secret(self):
        for status in (302, 400, 401, 402, 403, 404, 408, 413, 422, 429, 500, 502, 504, 524):
            with self.subTest(status=status), patch('http.client.HTTPSConnection') as connect:
                conn = connect.return_value
                resp = conn.getresponse.return_value
                resp.status = status
                resp.read.side_effect = AssertionError('provider text should not be read')
                with self.assertRaises(ai.Failure) as ctx:
                    services.model_review(DRAFT, 'test', {})
                connect.assert_called_once_with('provider.invalid', None, timeout=67)
                conn.request.assert_called_once()
                resp.read.assert_not_called()
                conn.close.assert_called_once()
                self.assertEqual(ctx.exception.details['http_status'], status)
                self.assertIn('HTTP ' + str(status), str(ctx.exception))
                self.assertNotIn(DRAFT['AI_API_KEY'], str(ctx.exception))

    def test_oversize_invalid_json_and_decoding_errors(self):
        for value, code in ((b'<html>private</html>', 'invalid_json'), (b'\x80', 'invalid_json'),
                            (b'x' * 2_000_001, 'too_large')):
            with self.subTest(code=code), patch('http.client.HTTPSConnection') as connect:
                resp = connect.return_value.getresponse.return_value
                resp.status = 200
                resp.read.return_value = value
                with self.assertRaises(ai.Failure) as ctx:
                    services.model_review(DRAFT, 'test', {})
                self.assertEqual(ctx.exception.details['code'], code)
                resp.read.assert_called_once_with(2_000_001)
                self.assertNotIn('private', str(ctx.exception))

    def test_incomplete_or_nontext_reply_is_not_a_verdict(self):
        for result, code in (({'error': {'message': 'private'}}, 'provider_error'), ([], 'invalid_format'),
                             ({'choices': []}, 'invalid_format'),
                             ({'choices': [{'message': {'reasoning_content': 'private'}}]}, 'empty'),
                             ({'choices': [{'message': {'content': '   '}}]}, 'empty'),
                             ({'choices': [{'message': {'content': 'abc\x00'}}]}, 'invalid_format'),
                             ({'choices': [{'message': {'content': '\ud800'}}]}, 'invalid_format'),
                             ({'choices': [{'message': {'content': [{'type': 'other'}]}}]}, 'invalid_format'),
                             ({'choices': [{'finish_reason': 'length', 'message': {'content': 'partial'}}]}, 'truncated'),
                             ({'choices': [{'message': {'refusal': 'private'}}]}, 'refused'),
                             ({'choices': [{'finish_reason': 'content_filter'}]}, 'refused')):
            with self.subTest(code=code), patch('audit.services.request', return_value=result), \
                    self.assertRaises(ai.Failure) as ctx:
                services.model_review(DRAFT, 'test', {})
            self.assertEqual(ctx.exception.details['code'], code)
            self.assertNotIn('private', str(ctx.exception))
            self.assertNotIn('partial', str(ctx.exception))

    def test_join_text_blocks_then_redact_credentials(self):
        blocks = [{'type': 'text', 'text': t} for t in ('model: synthetic-', 'provider-token')]
        with patch('audit.services.request', return_value={'choices': [{'message': {'content': blocks}}]}):
            self.assertEqual(services.model_review(DRAFT, 'test', {}), 'model: [密钥已隐藏]')


class HTTP(unittest.TestCase):
    setUpClass = classmethod(fixture.ManagementAPI.setUpClass.__func__)
    request = fixture.ManagementAPI.request
    login = fixture.ManagementAPI.login
    setUp = fixture.ManagementAPI.setUp

    def test_connect_metrics_and_process_failures_without_forging_a_report(self):
        self.api.services.env = DRAFT.copy()
        test = dict(service='ai', action='test', fields=DRAFT)
        data = dict(id=self.node, target='project/container', level='snapshot')
        with patch('audit.services.request', side_effect=TimeoutError('sensitive-provider-detail')) as outbound, \
                patch('audit.services.evidence', return_value=('example', {'current': {}})), \
                patch('audit.services.inspection.for_analysis', return_value=evidence()):
            self.request('integrations', 403, test, self.monitor)
            self.request('audit', 403, data, self.monitor)
            outbound.assert_not_called()
            for route, payload in (('integrations', test), ('audit', data)):
                response = self.request(route, 504, payload, self.full)[0]
                self.assertEqual(response['ai_error']['code'], 'timeout')
                self.assertNotIn('sensitive-provider-detail', str(response))
                self.assertNotIn(DRAFT['AI_API_KEY'], str(response))
            outbound.side_effect = ai.HTTPStatus(401)
            result = self.request('integrations', 502, test, self.full)[0]
            self.assertEqual(result['ai_error']['http_status'], 401)
            self.request('audit', 200, dict(data, level='process', inspection='dummy'), self.full)
            self.assertEqual(outbound.call_count, 4)
        with s.connect(self.path) as db:
            row, = list(db.execute('SELECT body,evidence FROM reports'))
            self.assertIn('HTTP 401', row['body'])
            self.assertEqual(json.loads(row['evidence'])['ai_error']['http_status'], 401)
            self.assertEqual(db.execute("SELECT count(*) FROM operations WHERE action='audit' AND outcome='failed'").fetchone()[0], 2)
            for table in ('operations', 'reports'):
                stored = str([tuple(row) for row in db.execute('SELECT * FROM ' + table)])
                for private in ('sensitive-provider-detail', DRAFT['AI_API_KEY'], DRAFT['AI_BASE_URL']):
                    self.assertNotIn(private, stored)
