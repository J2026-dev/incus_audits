"""Offline WebDAV probe and service tests. No server, backup or settings file needed."""
import base64
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack, nullcontext
from http.client import HTTPException, HTTPMessage
from io import BytesIO
import secrets
import threading
import unittest
from unittest.mock import Mock, call, patch

from audit import services, webdav_check as dav


URL = 'https://dav.invalid:8443/private%20folder'
USER = 'probe-user'
PASSWORD = 'saved-test-password'
SAMPLE = b'private-sample!!' * 256
TAG = '"private-get-validator"'
METHODS = ('PROPFIND', 'PUT', 'GET', 'DELETE')


def auth(password):
    encoded = base64.b64encode(f'{USER}:{password}'.encode()).decode()
    return {'Authorization': 'Basic ' + encoded}


def response(status, body=b'private-server-body', headers=()):
    # Preserve duplicate headers and case-insensitive lookup just like HTTPResponse.
    message = HTTPMessage()
    for key, value in headers:
        message[key] = value
    return Mock(status=status, headers=message, read=Mock(side_effect=BytesIO(body).read))


class WebDAVProbe(unittest.TestCase):
    def setUp(self):
        stack = ExitStack()
        self.addCleanup(stack.close)
        self.https = stack.enter_context(patch.object(dav.http.client, 'HTTPSConnection'))
        self.timer = stack.enter_context(patch.object(dav.threading, 'Timer'))
        self.clock = stack.enter_context(patch.object(dav, 'time'))
        self.clock.monotonic.return_value = 0
        self.random = stack.enter_context(patch.object(dav, 'secrets', wraps=secrets))
        self.random.token_bytes.return_value = SAMPLE
        self.random.token_hex.return_value = 'ab' * 16
        self.name = 'iaudit-check-' + 'ab' * 16 + '.bin'

    def probe(self, last, cleanup, *, verified=False, reply=None):
        """Script only the expected exchanges. A retry or redirect exhausts the script."""
        replies = {
            'PROPFIND': response(207),
            'PUT': response(201, headers=[('ETag', '"put-only"')]),
            'GET': response(200, SAMPLE, [('Content-Length', '4096'), ('ETag', TAG)]),
            'DELETE': response(204),
        }
        if reply is not None:
            replies[last] = reply
        methods = METHODS[:METHODS.index(last) + 1]
        connections, timers = [], []
        for method in methods:
            conn = Mock()
            item = replies[method]
            conn.getresponse.side_effect = [item if isinstance(item, Exception) else nullcontext(item)]
            connections.append(conn)
            timers.append(Mock())
        self.https.side_effect = connections
        self.timer.side_effect = timers
        result = dav.verify(URL + '/', auth(PASSWORD))

        for method, conn, timer in zip(methods, connections, timers):
            conn.connect.assert_called_once_with()
            conn.request.assert_called_once()
            self.assertEqual(conn.request.call_args.args[0], method)
            conn.close.assert_called_once_with()
            timer.start.assert_called_once_with()
            timer.cancel.assert_called_once_with()
            if method != 'GET' and not isinstance(replies[method], Exception):
                replies[method].read.assert_not_called()
        self.assertEqual(set(result), {'verified', 'cleanup', 'object', 'message'})
        self.assertIs(result['verified'], verified)
        self.assertEqual(result['cleanup'], cleanup)
        self.assertEqual(result['object'], self.name if cleanup == 'pending' else None)
        message = result['message']
        self.assertTrue(message)
        for private in (USER, PASSWORD, auth(PASSWORD)['Authorization'].split()[1], 'dav.invalid',
                        'private%20folder', 'private-server', 'private-sample', 'private-get', self.name):
            self.assertNotIn(private, message)
        return message, connections

    def test_exact_create_read_and_conditional_delete(self):
        for status in (200, 204):
            with self.subTest(status=status):
                self.https.reset_mock()
                self.random.reset_mock()
                _, conns = self.probe('DELETE', 'removed', verified=True, reply=response(status))
                self.random.token_hex.assert_called_once_with(16)
                self.random.token_bytes.assert_called_once_with(4096)
                self.assertEqual(self.https.call_args_list, [call('dav.invalid', 8443, timeout=dav.IDLE_SECONDS)] * 4)
                directory = '/private%20folder/'
                target = directory + self.name
                common = auth(PASSWORD) | {'Accept-Encoding': 'identity', 'Cache-Control': 'no-store, no-cache'}
                conns[0].request.assert_called_once_with('PROPFIND', directory, body=None,
                                                       headers=common | {'Depth': '0', 'Content-Length': '0'})
                conns[1].request.assert_called_once_with('PUT', target, body=SAMPLE, headers=common | {
                    'If-None-Match': '*', 'Content-Type': 'application/octet-stream'})
                conns[2].request.assert_called_once_with('GET', target, body=None, headers=common)
                conns[3].request.assert_called_once_with('DELETE', target, body=None,
                                                       headers=common | {'If-Match': TAG})

    def test_rejections_stop_without_repeating_writes(self):
        for method, statuses, cleanup in (
            ('PROPFIND', (200, 401, 403, 404, 405, 500), 'not_needed'),
            ('PUT', (401, 403, 404, 405, 409, 412), 'not_needed'),
            ('PUT', (200, 204, 429, 500, 507), 'pending'),
            ('GET', (206, 401, 404, 500), 'pending'),
            ('DELETE', (202, 403, 404, 412, 500), 'pending'),
        ):
            for status in statuses:
                with self.subTest(method=method, status=status):
                    message, _ = self.probe(method, cleanup, verified=method == 'DELETE', reply=response(status))
                    self.assertIn(f'HTTP {status}', message)

    def test_redirects_never_follow_location(self):
        for method in METHODS:
            for status in (301, 302, 303, 307, 308):
                with self.subTest(method=method, status=status):
                    reply = response(status, headers=[('Location', 'https://private-server.invalid/leak')])
                    cleanup = 'not_needed' if method == 'PROPFIND' else 'pending'
                    message, _ = self.probe(method, cleanup, verified=method == 'DELETE', reply=reply)
                    self.assertIn('重定向', message)
                    self.assertIn(f'HTTP {status}', message)

    def test_lost_responses_are_not_retried_or_disclosed(self):
        for method in METHODS:
            for error in (TimeoutError, HTTPException, ValueError):
                with self.subTest(method=method, error=error):
                    detail = f'private-server-error {URL} {USER} {PASSWORD} {auth(PASSWORD)}'
                    cleanup = 'not_needed' if method == 'PROPFIND' else 'pending'
                    self.probe(method, cleanup, verified=method == 'DELETE', reply=error(detail))

    def test_total_deadline_includes_previous_requests_and_read(self):
        # The first connection consumes all but one second of the shared budget.
        now = dav.TOTAL_SECONDS - 1
        self.clock.monotonic.side_effect = lambda: now if self.https.called else 0

        def advance(_):
            nonlocal now
            now += 2
            return SAMPLE

        reply = response(200, headers=[('ETag', TAG)])
        reply.read.side_effect = advance
        self.probe('GET', 'pending', reply=reply)
        self.assertEqual(self.https.call_args.kwargs['timeout'], 1)
        self.assertEqual(self.timer.call_args.args[0], 1)
        reply.read.assert_called_once_with(4097)

    def test_connect_timeout_closes_without_sending_credentials(self):
        conn = self.https.return_value
        conn.connect.side_effect = TimeoutError('private-server-error')
        result = dav.verify(URL, auth(PASSWORD))
        self.assertFalse(result['verified'])
        self.assertEqual(result['cleanup'], 'not_needed')
        self.assertIsNone(result['object'])
        self.assertNotIn('private-server-error', result['message'])
        self.https.assert_called_once()
        conn.request.assert_not_called()
        conn.close.assert_called_once_with()
        self.timer.assert_not_called()

    def test_invalid_destination_rejected_before_connecting(self):
        for url in ('http://dav.invalid', 'https://user:password@dav.invalid', URL + '?token=private', URL + '#part'):
            with self.subTest(url=url), self.assertRaises(ValueError):
                dav.verify(url, auth(PASSWORD))
        self.https.assert_not_called()

    def test_mismatch_or_wrong_size_never_deleted(self):
        for data in (b'X' + SAMPLE[1:], SAMPLE[:-1], SAMPLE + b'x' * 4096):
            with self.subTest(length=len(data)):
                reply = response(200, data, [('ETag', TAG)])
                message, _ = self.probe('GET', 'pending', reply=reply)
                reply.read.assert_called_once_with(4097)
                self.assertIn('不一致', message)

    def test_ambiguous_or_transformed_bodies_are_not_read(self):
        length = ('Content-Length', '4096')
        for headers in ([('Content-Length', '4097')], [length, length], [length, ('Transfer-Encoding', 'chunked')],
                        [('Content-Range', 'bytes 0-4095/8192')], [('Content-Encoding', 'gzip')]):
            with self.subTest(headers=headers):
                reply = response(200, SAMPLE, headers + [('ETag', TAG)])
                self.probe('GET', 'pending', reply=reply)
                reply.read.assert_not_called()

    def test_ambiguous_or_missing_get_etag_disables_cleanup(self):
        for tags in ([], ['W/' + TAG, TAG], [TAG, TAG], [TAG, '"other"'], ['*'], ['unquoted'],
                     [TAG + ', "other"'], ['"' + 'x' * 257 + '"']):
            with self.subTest(tags=tags):
                reply = response(200, SAMPLE, [('etag', tag) for tag in tags])
                message, _ = self.probe('GET', 'pending', verified=True, reply=reply)
                self.assertIn('ETag', message)


    def weak_probe(self, properties, second=None):
        weak = 'W/"proxy-version"'
        replies = [response(207), response(201), response(200, SAMPLE, [('ETag', weak)]), properties]
        if second is not None:
            replies.append(second)
        replies.append(response(204))
        conns = [Mock() for _ in replies]
        for conn, reply in zip(conns, replies):
            conn.getresponse.return_value = nullcontext(reply)
        self.https.side_effect = conns
        result = dav.verify(URL, auth(PASSWORD))
        used = [c.request.call_args for c in conns if c.request.called]
        self.assertEqual([c.args[0] for c in used[:4]], ['PROPFIND', 'PUT', 'GET', 'PROPFIND'])
        for req in used[1:]:
            self.assertEqual(req.args[1], '/private%20folder/' + self.name)
        self.assertEqual(used[3].kwargs['headers']['Depth'], '0')
        for req in used[4:]:
            self.assertEqual(req.kwargs['headers']['If-Match'], TAG)
        self.assertTrue(result['verified'])
        self.assertNotIn('private', result['message'])
        return result, [c.args[0] for c in used[4:]]

    def metadata(self):
        return (f'<multistatus xmlns="DAV:"><response><href>/private%20folder/{self.name}</href>'
                f'<propstat><prop><getetag>{TAG}</getetag><getcontentlength>4096</getcontentlength>'
                '<resourcetype/></prop><status>HTTP/1.1 200 OK</status></propstat></response></multistatus>')

    def test_weak_get_tag_requires_dav_strong_tag_and_second_matching_read(self):
        for tag in (TAG, 'W/"proxy-version"'):
            with self.subTest(tag=tag):
                props = response(207, self.metadata().encode())
                result, methods = self.weak_probe(props, response(200, SAMPLE, [('ETag', tag)]))
                self.assertEqual(methods, ['GET', 'DELETE'])
                self.assertEqual(result['cleanup'], 'removed')
                self.assertIsNone(result['object'])
                props.read.assert_called_once_with(dav.MAX_METADATA + 1)

    def test_weak_tag_rejects_ambiguous_or_unrelated_properties(self):
        xml = self.metadata()
        for content in ('not xml', '<?xml version="1.0"?><!DOCTYPE foo>' + xml, xml + ' ' * dav.MAX_METADATA,
                        xml.replace('200 OK', '404 Missing'), xml.replace('4096', '4097'),
                        xml.replace('<resourcetype/>', '<resourcetype><collection/></resourcetype>'),
                        xml.replace('<href>/', '<href>https://other.invalid/'), xml.replace(self.name, 'other'),
                        xml.replace('</href>', '</href><href>other</href>'), xml.replace(TAG, 'W/' + TAG),
                        xml.replace('</getetag>', '</getetag><getetag>"other"</getetag>'),
                        xml.replace('</response>', '</response><response/>'), xml.replace(TAG, '*')):
            with self.subTest(case=content[:80]):
                result, methods = self.weak_probe(response(207, content.encode()))
                self.assertEqual(methods, [])
                self.assertEqual((result['cleanup'], result['object']), ('pending', self.name))
        for status in (302, 403, 500):
            result, methods = self.weak_probe(response(status, xml.encode()))
            self.assertEqual(methods, [])
            self.assertIn(str(status), result['message'])

    def test_weak_tag_recheck_refuses_changed_entity_or_version(self):
        for second in (response(412), response(302), response(200, SAMPLE),
                       response(200, SAMPLE, [('ETag', '"new-version"')]),
                       response(200, b'x' * 4096, [('ETag', TAG)])):
            result, methods = self.weak_probe(response(207, self.metadata().encode()), second)
            self.assertEqual(methods, ['GET'])
            self.assertEqual(result['cleanup'], 'pending')
            self.assertEqual(result['object'], self.name)


class WebDAVConfigure(unittest.TestCase):
    def setUp(self):
        self.saved = dict(DAV_URL=URL, DAV_USER=USER, DAV_PASSWORD=PASSWORD)
        self.service = services.Services(None, self.saved.copy())
        self.fields = dict(DAV_URL=URL + '/', DAV_USER=USER, DAV_PASSWORD='')
        self.data = dict(service='dav', action='verify', confirm='verify-dav', fields=self.fields)
        stack = ExitStack()
        self.addCleanup(stack.close)
        self.verify = stack.enter_context(patch.object(dav, 'verify'))
        self.request = stack.enter_context(patch.object(services, 'request'))
        self.save = stack.enter_context(patch.object(services.integrations, 'save'))
        self.connect = stack.enter_context(patch.object(services.s, 'connect'))

    def tearDown(self):
        self.assertEqual(self.service.env, self.saved)
        self.save.assert_not_called()
        self.connect.assert_not_called()

    def test_explicit_confirmation_and_strict_fields_required(self):
        for data in ({k: v for k, v in self.data.items() if k != 'confirm'},
                     self.data | {'confirm': 'dav'}, self.data | {'filename': 'chosen.bin'},
                     self.data | {'fields': self.fields | {'filename': 'chosen.bin'}},
                     self.data | {'service': 'ai'}, self.data | {'fields': None}):
            with self.subTest(data=data), self.assertRaises(ValueError):
                self.service.configure(data)
        self.verify.assert_not_called()
        self.request.assert_not_called()

    def test_directory_test_stays_read_only(self):
        self.service.configure(dict(service='dav', action='test', fields=self.fields))
        self.request.assert_called_once_with(URL + '/', None, auth(PASSWORD), method='PROPFIND')
        self.verify.assert_not_called()

    def test_draft_password_scope_and_no_persistence(self):
        self.verify.return_value = dict(verified=True, cleanup='removed', object=None, message='ok')
        self.assertEqual(self.service.configure(self.data), self.verify.return_value)
        self.verify.assert_called_once_with(URL, auth(PASSWORD))
        self.verify.reset_mock()
        other = 'https://other.invalid/dav'
        for change in (dict(DAV_URL=other), dict(DAV_URL=URL + '/other'),
                       dict(DAV_URL=URL.replace('8443', '443')), dict(DAV_USER='someone-else')):
            with self.subTest(change=change), self.assertRaises(ValueError):
                self.service.configure(self.data | {'fields': self.fields | change})
        self.verify.assert_not_called()
        draft = self.fields | dict(DAV_URL=other, DAV_PASSWORD=' fresh-password ')
        self.assertEqual(self.service.configure(self.data | {'fields': draft}), self.verify.return_value)
        self.verify.assert_called_once_with(other, auth(' fresh-password '))
        self.request.assert_not_called()

    def test_concurrent_verify_rejected_then_lock_released_after_success(self):
        entered, release = threading.Event(), threading.Event()

        def hold(url, headers):
            entered.set()
            self.assertTrue(release.wait(5))
            return {'verified': True}

        self.verify.side_effect = hold
        with ThreadPoolExecutor(max_workers=1) as pool:
            first = pool.submit(self.service.configure, self.data)
            try:
                self.assertTrue(entered.wait(5))
                with self.assertRaisesRegex(ValueError, '正在验证'):
                    self.service.configure(self.data)
                self.verify.assert_called_once()
            finally:
                release.set()
            self.assertEqual(first.result(), {'verified': True})
        self.assertEqual(self.service.configure(self.data), {'verified': True})
        self.assertEqual(self.verify.call_count, 2)

    def test_lock_released_after_exception(self):
        self.verify.side_effect = [RuntimeError('interrupted'), {'verified': False}]
        with self.assertRaises(RuntimeError):
            self.service.configure(self.data)
        self.assertEqual(self.service.configure(self.data), {'verified': False})
        self.assertEqual(self.verify.call_count, 2)


if __name__ == '__main__':
    unittest.main()
