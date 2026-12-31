"""Synthetic SSE fixtures only: no network, provider, services or database."""
import http.client
import io
import json
import unittest
from unittest.mock import Mock, patch

from audit import ai_response, ai_stream


DONE = b'data: [DONE]\n\n'


def event(value):
    return b'data: ' + json.dumps(value, ensure_ascii=False).encode() + b'\n\n'


def chunk(reason=None, **delta):
    return event({'choices': [{'index': 0, 'delta': delta, 'finish_reason': reason}]})


PART = chunk(content='partial')
STOP = chunk('stop')
TAIL = event({'choices': [], 'usage': {'prompt_tokens': 8, 'completion_tokens': 3,
                                       'total_tokens': 11, 'details': 'private'}})


class Stream(unittest.TestCase):
    def invalid(self, wire, code):
        with self.assertRaises(ai_response.InvalidReply) as caught:
            ai_stream.read(io.BytesIO(wire))
        self.assertEqual(caught.exception.args, (code,))
        self.assertIsNone(caught.exception.__context__)

    def test_chunked_http_response_split_across_utf8_and_crlf(self):
        body = (b': private\n\n' + chunk(role='assistant', content='', refusal=None)
                + chunk(reasoning_content='private', content=None) + chunk(reasoning='private')
                + b'event: message\nid: private\ndata:{"choices":\n: private\n'
                  b'data: [{"delta":{"content":"  A"}}], "model":"private", "usage":null}\n\n'
                + chunk('stop', content='好\n', reasoning='private') + TAIL + DONE).replace(b'\n', b'\r\n')
        # A real HTTPResponse over an in-memory file; each HTTP chunk is one byte.
        wire = b'HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n'
        wire += b''.join(b'1\r\n' + bytes([byte]) + b'\r\n' for byte in body) + b'0\r\n\r\n'
        sock = Mock()
        sock.makefile.return_value = io.BytesIO(wire)
        with http.client.HTTPResponse(sock) as response:
            response.begin()
            result = ai_stream.read(response)
        self.assertEqual(result, {'choices': [{'message': {'content': '  A好\n'}, 'finish_reason': 'stop'}],
                                  'usage': {'prompt_tokens': 8, 'completion_tokens': 3}})
        self.assertEqual(ai_response.text(result), '  A好\n')

    def test_done_returns_without_waiting_for_eof_or_closing(self):
        response = Mock()
        response.read1.side_effect = [PART, STOP, DONE, AssertionError('read after DONE')]
        self.assertEqual(ai_stream.read(response),
                         {'choices': [{'message': {'content': 'partial'}, 'finish_reason': 'stop'}]})
        response.close.assert_not_called()

    def test_usage_is_optional_and_allowlisted(self):
        for bad in (True, -1, 1.5, 'private', {}, None, 10**30):
            with self.subTest(bad=bad):
                final = event({'choices': [{'delta': {}, 'finish_reason': 'stop'}],
                               'usage': {'completion_tokens': bad, 'prompt_tokens': 0, 'private': 4}})
                self.assertEqual(ai_stream.read(io.BytesIO(PART + final + DONE))['usage'], {'prompt_tokens': 0})
        tail = event({'choices': [], 'usage': {'total_tokens': 1}})
        self.assertNotIn('usage', ai_stream.read(io.BytesIO(PART + STOP + tail + DONE)))

    def test_both_terminal_signals_and_blank_delimiter_required(self):
        for wire in (b'', b': ping\n\n', PART, PART + DONE, DONE, PART + STOP, PART + STOP + TAIL,
                     PART + STOP + DONE[:-1], PART + STOP + DONE[:-2], PART + b'data: {'):
            with self.subTest(wire=wire):
                self.invalid(wire, 'disconnected')

    def test_reasoning_and_whitespace_are_not_a_verdict(self):
        for delta in ({}, {'role': 'assistant'}, {'reasoning_content': 'private'},
                      {'content': None}, {'content': '\n\t \u3000', 'reasoning': 'private'}):
            with self.subTest(delta=delta):
                self.invalid(chunk(**delta) + STOP + DONE, 'empty')

    def test_failures_never_return_partial_content(self):
        for bad, code in ((chunk('length'), 'truncated'), (chunk('content_filter'), 'refused'),
                          (chunk(refusal='private'), 'refused'), (chunk('error'), 'provider_error'),
                          (event({'error': {'message': 'private'}}), 'provider_error'),
                          (b'event: error\ndata: private\n\n', 'provider_error'),
                          (chunk(error={}), 'provider_error'), (chunk('tool_calls'), 'invalid_format'),
                          (chunk('function_call'), 'invalid_format'), (chunk('private'), 'invalid_format'),
                          (chunk(tool_calls=[{'name': 'private'}]), 'invalid_format'),
                          (chunk(function_call={}), 'invalid_format')):
            with self.subTest(bad=bad):
                self.invalid(PART + bad + STOP + DONE, code)
        self.invalid(PART + STOP + event({'choices': [], 'usage': {}, 'error': {}}) + DONE, 'provider_error')

    def test_reject_malformed_or_out_of_order_chunks(self):
        for bad in (event([]), event({}), event({'choices': [None]}), event({'choices': [{}, {}]}),
                    event({'choices': [{'message': {'content': 'private'}}]}),
                    event({'choices': [{'index': False, 'delta': {}}]}),
                    event({'choices': [{'index': 1, 'delta': {}}]}), event({'choices': [{'delta': None}]}),
                    chunk(role='user'), chunk(content=[]), chunk(content=False), chunk(content='x\x00'),
                    b'data: {"choices":[{"delta":{"content":"\\ud800"}}]}\n\n',
                    b'{"choices":[]}\n\n', b'event: private\n\n', b': bad\rdata: private\n\n',
                    PART + chunk(role='assistant'), TAIL, STOP + PART, STOP + STOP,
                    STOP + event({'choices': []}), STOP + event({'choices': [], 'usage': 'private'}),
                    STOP + TAIL + TAIL):
            with self.subTest(bad=bad):
                self.invalid(bad + PART + STOP + DONE, 'invalid_format')

    def test_strict_utf8_and_json_including_ignored_fields(self):
        for bad in (b': \xff\n\n', b'data: "\x80"\n\n', b'data: private\n\n', b'data:\n\n',
                    b'data: {"error":"private","error":null}\n\n', b'data: {"private":NaN}\n\n',
                    b'data: ' + b'[' * 2000 + b'\n\n'):
            with self.subTest(bad=bad[:50]):
                self.invalid(PART + bad + STOP + DONE, 'invalid_json')

    def test_byte_and_event_limits_at_boundary(self):
        wire = chunk(content='好') + chunk('stop', content='a') + DONE
        with patch.multiple(ai_stream, _MAX_CONTENT=4, _MAX_BYTES=len(wire), _MAX_EVENTS=3):
            self.assertEqual(ai_response.text(ai_stream.read(io.BytesIO(wire))), '好a')
        for limits in ({'_MAX_CONTENT': 3}, {'_MAX_BYTES': len(wire) - 1}, {'_MAX_EVENTS': 2}):
            with self.subTest(limits=limits), patch.multiple(ai_stream, **limits):
                self.invalid(wire, 'too_large')
        with patch.object(ai_stream, '_MAX_LINE', 16):
            self.invalid(b':' + b'a' * 16, 'too_large')
        with patch.object(ai_stream, '_MAX_EVENT', 16):
            self.invalid(b'data: x\n' * 3, 'too_large')
        with patch.object(ai_stream, '_MAX_BYTES', 16):
            self.invalid(b':\n\n' * 6, 'too_large')

    def test_deadline_even_without_a_complete_line_or_event(self):
        for block in (b':', b': ping\n\n', PART, PART + STOP + DONE):
            with self.subTest(block=block), patch.object(ai_stream, 'time') as clock:
                clock.monotonic.side_effect = [1, 1, 601]
                response = Mock()
                response.read1.return_value = block
                with self.assertRaises(TimeoutError):
                    ai_stream.read(response)
                response.read1.assert_called_once()

    def test_total_budget_does_not_reset_on_activity(self):
        with patch.object(ai_stream, 'time') as clock:
            clock.monotonic.side_effect = range(0, 1200, 100)
            response = Mock()
            response.read1.return_value = b': keep-alive\n\n'
            with self.assertRaises(TimeoutError):
                ai_stream.read(response)
            self.assertEqual(response.read1.call_count, 3)

    def test_unterminated_line_is_bounded_across_reads(self):
        response = Mock()
        response.read1.side_effect = [b': ab', b'cde', AssertionError('unbounded read')]
        with patch.object(ai_stream, '_MAX_LINE', 6), self.assertRaises(ai_response.InvalidReply) as caught:
            ai_stream.read(response)
        self.assertEqual(caught.exception.args, ('too_large',))
        self.assertTrue(all(0 < call.args[0] <= 16_384 for call in response.read1.call_args_list))

    def test_io_exceptions_propagate_unchanged_without_retry(self):
        for exc in (TimeoutError(), ConnectionResetError(), http.client.IncompleteRead(b'private')):
            with self.subTest(exc=exc):
                response = Mock()
                response.read1.side_effect = [PART + STOP, exc]
                with self.assertRaises(type(exc)) as caught:
                    ai_stream.read(response)
                self.assertIs(caught.exception, exc)
                self.assertEqual(response.read1.call_count, 2)


if __name__ == '__main__':
    unittest.main()
