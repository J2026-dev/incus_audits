"""Offline management API contracts over real loopback HTTP and temporary SQLite.

Run from the repository root:
    python -B -m unittest discover -s tests -p test_management_api.py -v
No background integration workers, external services or VPS are used.
"""
import base64
import http.client
import json
from pathlib import Path
import tempfile
from threading import Thread
import unittest
from unittest.mock import patch

from audit import administrators, auth, store as s
from controller import Controller
from backup_status import TIMELINE_PHASES


PASSWORD = 'local-management-test-password'
HISTORY = dict(node=None, target=None, uuid=None, status='', hours=24, before=None, limit=100)
UUID = 'a1111111-b111-4111-8111-c11111111111'
OTHER_UUID = '22222222-2222-4222-8222-222222222222'
ROUTES = (('backup/history', HISTORY), ('system/health', {}))
DAV_VERIFY = dict(service='dav', action='verify', confirm='verify-dav', fields=dict(
    DAV_URL='https://draft.invalid/private-collection', DAV_USER='draft-account', DAV_PASSWORD='draft-password'))


class ManagementAPI(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.password_hash = auth.encode(PASSWORD)

    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.path = Path(folder.name) / 'management.sqlite3'
        # An explicit local environment avoids reading ambient integration config.
        self.api = Controller(self.path, '', 0, {'ADMIN_PASSWORD_HASH': self.password_hash})
        self.addCleanup(self.api.server_close)
        with s.connect(self.path, True) as db:
            for username, permissions in (('backup', ['backup']), ('monitor', []), ('nodes', ['nodes'])):
                administrators.change(db, ('create', username, False, permissions, self.password_hash))
            code = s.issue(db, 'management-node')
        serving = Thread(target=self.api.serve_forever, kwargs={'poll_interval': 0.01}, daemon=True)
        serving.start()
        self.addCleanup(serving.join, 5)
        self.addCleanup(self.api.shutdown)
        self.origin = f'http://127.0.0.1:{self.api.server_port}'
        self.full = self.login('incus')
        self.backup = self.login('backup')
        self.monitor = self.login('monitor')
        enrolled, _ = self.request('enroll', 200, {}, headers={
            'Authorization': 'Bearer ' + code, 'X-Audit': None,
        })
        self.agent = enrolled['token']
        with s.connect(self.path, True) as db:
            self.node = db.execute('SELECT id FROM nodes WHERE name=?', ('management-node',)).fetchone()[0]
            self.other_agent = s.enroll(db, s.issue(db, 'other-management-node'))
            self.other_node = db.execute('SELECT id FROM nodes WHERE name=?', ('other-management-node',)).fetchone()[0]
            now = s.now()
            jobs = [
                (self.node, 'project/container', UUID, 'succeeded'),
                (self.node, 'project/other', OTHER_UUID, 'failed'),
                (self.other_node, 'project/container', UUID, 'succeeded'),
            ]
            for index, (node, target, uuid, status) in enumerate(jobs, 1):
                db.execute('INSERT INTO remote_backup_jobs('
                           'id,node,target,uuid,allow_stop,status,created,expires,claimed,finished,error) '
                           'VALUES(?,?,?,?,?,?,?,?,?,?,?)',
                           (f'33333333-3333-4333-8333-{index:012d}', node, target, uuid, 0, status,
                            now - 10 + index, now + 600, now - 5, now - 1,
                            'backup_failed' if status == 'failed' else None))

    def request(self, route, expected, data, cookie=None, *, headers=None, raw=None, method='POST'):
        connection = http.client.HTTPConnection('127.0.0.1', self.api.server_port, timeout=12)
        supplied = {'Content-Type': 'application/json', 'X-Audit': '1',
                    'Origin': self.origin, 'Sec-Fetch-Site': 'same-origin'}
        if cookie:
            supplied['Cookie'] = cookie
        for name, value in (headers or {}).items():
            if value is None:
                supplied.pop(name, None)
            else:
                supplied[name] = value
        body = None if method == 'GET' else json.dumps(data) if raw is None else raw
        try:
            connection.request(method, '/api/v1/' + route, body=body, headers=supplied)
            response = connection.getresponse()
            result = json.load(response)
            self.assertEqual(response.status, expected, (route, result))
            self.assertEqual(response.getheader('Cache-Control'), 'no-store')
            self.assertEqual(response.getheader('Connection'), 'close')
            self.assertIsNone(response.getheader('Access-Control-Allow-Origin'))
            if expected in (400, 401, 403):
                self.assertEqual(set(result), {'error'})
                self.assertIsInstance(result['error'], str)
            return result, (response.getheader('Set-Cookie') or '').split(';', 1)[0]
        finally:
            connection.close()

    def login(self, username):
        _, cookie = self.request('login', 200, dict(username=username, password=PASSWORD))
        self.assertTrue(cookie.startswith('ia='))
        return cookie

    def database_state(self):
        with s.connect(self.path) as db:
            return tuple(db.iterdump())

    def test_shared_node_order_permission_staleness_and_new_nodes(self):
        def dashboard(cookie):
            return self.request('dashboard', 200, None, cookie, method='GET')[0]

        def ids(state):
            return [node['id'] for node in state['nodes']]

        first = dashboard(self.full)
        self.assertEqual(ids(first), [self.other_node, self.node])
        payload = dict(order=list(reversed(ids(first))), revision=first['node_order_revision'])
        self.request('node/order', 401, payload)
        self.request('node/order', 403, payload, self.monitor)
        manager = self.login('nodes')
        for invalid in ([self.node], [self.node, self.node], [True, self.other_node], [self.node, 999999]):
            self.request('node/order', 400, payload | {'order': invalid}, manager)
        self.assertEqual(ids(dashboard(self.monitor)), ids(first))
        self.request('node/order', 200, payload, manager)
        ordered = dashboard(self.monitor)
        self.assertEqual(ids(ordered), payload['order'])
        self.assertEqual({n['id']: n['revision'] for n in first['nodes']},
                         {n['id']: n['revision'] for n in ordered['nodes']})
        self.assertNotEqual(ordered['node_order_revision'], first['node_order_revision'])
        self.request('node/order', 409, payload | {'order': ids(first)}, manager)
        with s.connect(self.path, True) as db:
            s.enroll(db, s.issue(db, 'third-agent'))
            s.enroll(db, s.issue(db, 'fourth-agent'))
        self.request('node/order', 409, dict(order=ids(first), revision=ordered['node_order_revision']), manager)
        s.init(self.path)
        latest = dashboard(self.monitor)
        self.assertEqual([n['name'] for n in latest['nodes']],
                         ['management-node', 'other-management-node', 'third-agent', 'fourth-agent'])
        with s.connect(self.path) as db:
            row = db.execute("SELECT actor,target FROM operations WHERE action='node/order' AND outcome='applied'").fetchone()
            self.assertEqual(tuple(row), ('nodes', None))

    def test_telegram_schedule_requires_full_admin_and_valid_utc_minutes(self):
        payload = dict(tg_digest_daily=480, tg_digest_weekly=-1)
        self.request('telegram/schedule', 401, payload)
        self.request('telegram/schedule', 403, payload, self.monitor)
        self.request('telegram/schedule', 400, payload | {'tg_digest_daily': 1440}, self.full)
        self.request('telegram/schedule', 400, payload | {'tg_digest_daily': True}, self.full)
        self.request('telegram/schedule', 400, {'tg_digest_daily': 0}, self.full)
        self.request('telegram/schedule', 200, payload, self.full)
        self.request('settings', 400, {'tg_digest_daily': 0}, self.full)
        state, _ = self.request('dashboard', 200, None, self.full, method='GET')
        self.assertEqual({key: state['settings'][key] for key in payload}, payload)
        with s.connect(self.path) as db:
            self.assertEqual(db.execute("SELECT outcome FROM operations WHERE action='telegram/schedule' "
                                        "AND outcome='applied'").fetchone()[0], 'applied')

    def webdav_operations(self, *private):
        listing, _ = self.request('operations', 200, None, self.full, method='GET')
        # Inspect raw storage (including legacy logs), not just the public projection.
        records = json.dumps(listing, ensure_ascii=False) + '\n'.join(self.database_state())
        for value in (*DAV_VERIFY['fields'].values(), 'draft.invalid', 'private-collection', *private):
            self.assertNotIn(value, records)
        return [op for op in listing['operations'] if op['action'] == 'integrations']

    def test_webdav_verify_requires_full_admin_before_calling_services(self):
        before = self.database_state()
        with patch.object(self.api.services, 'configure') as configure:
            self.request('integrations', 401, DAV_VERIFY)
            self.request('integrations', 403, DAV_VERIFY, self.monitor)
            self.request('integrations', 403, DAV_VERIFY, self.backup)
            configure.assert_not_called()
        self.assertEqual(self.database_state(), before)

    def test_webdav_verify_demo_blocks_even_full_admin(self):
        self.api.demo = True
        with patch.object(self.api.services, 'configure') as configure:
            result, _ = self.request('integrations', 400, DAV_VERIFY, self.full)
            self.assertIn('演示模式', result['error'])
            configure.assert_not_called()
        self.assertEqual([op['outcome'] for op in self.webdav_operations()], ['rejected'])

    def test_webdav_verify_requires_explicit_confirmation(self):
        with patch('audit.webdav_check.verify') as verify:
            self.request('integrations', 400, {k: v for k, v in DAV_VERIFY.items() if k != 'confirm'}, self.full)
            self.request('integrations', 400, DAV_VERIFY | {'confirm': 'private-wrong-confirm'}, self.full)
            verify.assert_not_called()
        records = self.webdav_operations('private-wrong-confirm')
        self.assertEqual([op['outcome'] for op in records], ['rejected', 'rejected'])

    def test_webdav_verify_records_outcomes_without_saving_or_logging_drafts(self):
        self.api.services.env.update(DAV_URL='https://saved.invalid/backups', DAV_USER='saved-account',
                                     DAV_PASSWORD='saved-password')
        saved = self.api.services.env.copy()
        public, _ = self.request('integrations', 200, None, self.full, method='GET')
        fields = DAV_VERIFY['fields']
        credentials = f"{fields['DAV_USER']}:{fields['DAV_PASSWORD']}".encode()
        token = base64.b64encode(credentials).decode()
        filename = 'iaudit-check-' + 'a' * 32 + '.bin'
        message = 'private-probe-message'
        cases = ((True, 'removed', 'applied'), (True, 'pending', 'failed'),
                 (False, 'pending', 'failed'), (False, 'not_needed', 'failed'))
        for count, (verified, cleanup, outcome) in enumerate(cases, 1):
            with self.subTest(verified=verified, cleanup=cleanup):
                expected = dict(verified=verified, cleanup=cleanup, message=message,
                                object=filename if cleanup == 'pending' else None)
                with (patch('http.client.HTTPSConnection', side_effect=AssertionError('External HTTPS is forbidden')) as external,
                      patch('audit.integrations.save') as save,
                      patch('audit.webdav_check.verify', return_value=expected.copy()) as verify):
                    result, _ = self.request('integrations', 200, DAV_VERIFY, self.full)
                self.assertEqual(result, expected)
                verify.assert_called_once_with(fields['DAV_URL'], {'Authorization': 'Basic ' + token})
                save.assert_not_called()
                external.assert_not_called()
                self.assertEqual(self.api.services.env, saved)
                self.assertEqual(self.request('integrations', 200, None, self.full, method='GET')[0], public)

                records = self.webdav_operations(token, filename, message)
                self.assertEqual(len(records), count)
                op = records[0]
                self.assertEqual((op['actor'], op['target'], op['outcome']),
                                 ('incus', 'WebDAV 写入与回读', outcome))

    def test_node_order_migration_and_heartbeat_do_not_move_nodes(self):
        with s.connect(self.path, True) as db:
            db.execute('ALTER TABLE nodes DROP COLUMN display_order')
        s.init(self.path)
        first, _ = self.request('dashboard', 200, None, self.full, method='GET')
        self.assertEqual([r['id'] for r in first['nodes']], [self.other_node, self.node])
        self.request('report', 200, dict(instances=[], sampled=s.now(), arch='test', version='test',
                     host=dict(disk_inodes_used=0, disk_inodes_total=2048, unexpected='not stored')),
                     headers={'Authorization': 'Bearer ' + self.agent, 'X-Audit': None})
        latest, _ = self.request('dashboard', 200, None, self.monitor, method='GET')
        self.assertEqual(first['node_order_revision'], latest['node_order_revision'])
        self.assertEqual(latest['nodes'][1]['host'], dict(disk_inodes_used=0, disk_inodes_total=2048))
        self.assertEqual(s.clean_host(dict(disk_inodes_used=10, disk_inodes_total=9)),
                         dict(disk_inodes_used=None, disk_inodes_total=None))

    def timeline(self):
        return dict(version=1, duration_ms=14, stages=[dict(
            phase=phase, status='skipped' if phase in ('stop', 'recovery') else 'confirmed',
            started_ms=index * 2, finished_ms=index * 2 + 1)
            for index, phase in enumerate(TIMELINE_PHASES)])

    def active_progress(self):
        job = '33333333-3333-4333-8333-000000000001'
        with s.connect(self.path, True) as db:
            db.execute("UPDATE remote_backup_jobs SET status='claimed',finished=NULL,error=NULL,claimed=? WHERE id=?",
                       (s.now(), job))
        return dict(id=job, progress=dict(version=1, seq=1, phase='export', status='running', elapsed_ms=10))

    def test_progress_agent_only_auth_strict_body_and_idempotency_over_http(self):
        payload = self.active_progress()
        before = self.database_state()
        for cookie in (None, self.full, self.backup, self.monitor):
            self.request('backup/progress', 401, payload, cookie)
        self.request('backup/progress', 401, payload,
                     headers={'Authorization': 'Bearer ' + self.other_agent})
        headers = {'Authorization': 'Bearer ' + self.agent, 'X-Audit': None, 'Origin': None}
        for bad in ({}, payload | {'secret': 'synthetic'},
                    payload | {'progress': payload['progress'] | {'seq': True}},
                    payload | {'progress': payload['progress'] | {'phase': 'unknown'}},
                    payload | {'progress': payload['progress'] | {'url': 'https://private.invalid'}}):
            self.request('backup/progress', 400, bad, headers=headers)
        raw = json.dumps(payload).replace('"seq": 1', '"seq": 1, "seq": 2')
        self.request('backup/progress', 400, payload, headers=headers, raw=raw)
        self.assertEqual(self.database_state(), before)
        self.request('backup/progress', 200, payload, headers=headers)
        frozen = self.database_state()
        self.request('backup/progress', 200, payload, headers=headers)
        self.assertEqual(self.database_state(), frozen)
        self.request('backup/progress', 400, payload | {
            'progress': payload['progress'] | {'elapsed_ms': 11}}, headers=headers)
        self.assertEqual(self.database_state(), frozen)
        history, _ = self.request('backup/history', 200, HISTORY, self.backup)
        row = next(row for row in history['rows'] if row['id'] == payload['id'])
        self.assertEqual(row['progress'], payload['progress'])
        self.assertIs(type(row['progress_at']), int)
        self.assertEqual(self.database_state(), frozen)

    def test_progress_after_result_is_rejected_and_not_projected(self):
        payload = self.active_progress()
        headers = {'Authorization': 'Bearer ' + self.agent}
        self.request('backup/progress', 200, payload, headers=headers)
        self.request('backup/result', 200, dict(id=payload['id'], status='failed', error='backup_failed'),
                     headers=headers)
        before = self.database_state()
        self.request('backup/progress', 400, payload, headers=headers)
        history, _ = self.request('backup/history', 200, HISTORY, self.backup)
        row = next(row for row in history['rows'] if row['id'] == payload['id'])
        self.assertEqual(row['status'], 'failed')
        self.assertNotIn('progress', row)
        self.assertNotIn('progress_at', row)
        self.assertEqual(self.database_state(), before)

    def test_progress_demo_mode_denies_even_valid_agent(self):
        payload = self.active_progress()
        self.api.demo = True
        before = self.database_state()
        self.request('backup/progress', 401, payload,
                     headers={'Authorization': 'Bearer ' + self.agent})
        self.assertEqual(self.database_state(), before)

    def test_final_timeline_agent_auth_and_browser_readonly_projection(self):
        job = '33333333-3333-4333-8333-000000000001'
        payload = dict(id=job, timeline=self.timeline())
        before = self.database_state()
        for cookie in (None, self.full, self.backup, self.monitor):
            self.request('backup/timeline', 401, payload, cookie)
        self.request('backup/timeline', 401, payload,
                     headers={'Authorization': 'Bearer ' + self.other_agent})
        self.assertEqual(self.database_state(), before)
        headers = {'Authorization': 'Bearer ' + self.agent, 'X-Audit': None, 'Origin': None}
        self.request('backup/timeline', 200, payload, headers=headers)
        frozen = self.database_state()
        self.request('backup/timeline', 200, payload, headers=headers)
        self.assertEqual(self.database_state(), frozen)
        history, _ = self.request('backup/history', 200, HISTORY, self.backup)
        row = next(row for row in history['rows'] if row['id'] == job)
        self.assertEqual(row['timeline'], payload['timeline'])
        self.assertEqual(row['status'], 'succeeded')
        self.assertEqual(self.database_state(), frozen)

    def test_final_timeline_strict_body_and_immutable_receipt(self):
        payload = dict(id='33333333-3333-4333-8333-000000000001', timeline=self.timeline())
        headers = {'Authorization': 'Bearer ' + self.agent}
        before = self.database_state()
        for bad in ({}, {'id': payload['id']}, payload | {'path': '/private'},
                    payload | {'timeline': None}, payload | {'timeline': self.timeline() | {'url': 'https://private.invalid'}},
                    payload | {'timeline': self.timeline() | {'version': True}}):
            with self.subTest(keys=list(bad)):
                self.request('backup/timeline', 400, bad, headers=headers)
                self.assertEqual(self.database_state(), before)
        raw = json.dumps(payload)[:-1] + ',"id":"' + payload['id'] + '"}'
        self.request('backup/timeline', 400, payload, headers=headers, raw=raw)
        self.request('backup/timeline', 200, payload, headers=headers)
        frozen = self.database_state()
        changed = payload | {'timeline': self.timeline() | {'duration_ms': 15}}
        self.request('backup/timeline', 400, changed, headers=headers)
        self.assertEqual(self.database_state(), frozen)

    def test_final_timeline_demo_mode_denies_even_valid_agent(self):
        self.api.demo = True
        before = self.database_state()
        self.request('backup/timeline', 401,
                     dict(id='33333333-3333-4333-8333-000000000001', timeline=self.timeline()),
                     headers={'Authorization': 'Bearer ' + self.agent})
        self.assertEqual(self.database_state(), before)

    def test_full_backup_and_monitor_permission_matrix(self):
        for account, cookie, history_status, health_status in (
                ('full', self.full, 200, 200), ('backup', self.backup, 200, 403),
                ('monitor', self.monitor, 403, 403)):
            for route, data, expected in (('backup/history', HISTORY, history_status),
                                          ('system/health', {}, health_status)):
                with self.subTest(account=account, route=route):
                    self.request(route, expected, data, cookie)

    def test_unauthenticated_and_unknown_sessions_are_denied(self):
        for route, data in ROUTES:
            for cookie in (None, 'ia=unknown-management-session'):
                with self.subTest(route=route, cookie=cookie):
                    self.request(route, 401, data, cookie)
                    self.request(route, 401, data, cookie, raw='{invalid-json')

    def test_valid_agent_bearer_does_not_replace_or_elevate_browser_session(self):
        bearer = {'Authorization': 'Bearer ' + self.agent}
        # Demonstrate that the bearer is actually valid on an Agent-only route.
        claim, _ = self.request('backup/claim', 200, {'ready': False},
                                headers=bearer | {'X-Audit': None})
        self.assertEqual(claim, {'job': None})
        for route, data in ROUTES:
            for audit in (None, '1'):
                with self.subTest(route=route, audit=audit):
                    self.request(route, 401, data, headers=bearer | {'X-Audit': audit})
            self.request(route, 403, data, self.monitor, headers=bearer)
        self.request('system/health', 403, {}, self.backup, headers=bearer)

    def test_same_origin_headers_and_audit_marker_are_required_when_present(self):
        for route, data in ROUTES:
            with self.subTest(route=route):
                self.request(route, 200, data, self.full)
                # Headerless local CLI requests retain the existing X-Audit contract.
                self.request(route, 200, data, self.full,
                             headers={'Origin': None, 'Sec-Fetch-Site': None})
            for headers in ({'X-Audit': None}, {'X-Audit': '0'}, {'Origin': 'null'},
                            {'Origin': f'http://localhost:{self.api.server_port}'},
                            {'Origin': self.origin + '/'},
                            {'Origin': f'https://127.0.0.1:{self.api.server_port}'},
                            {'Origin': f'http://127.0.0.1:{self.api.server_port + 1}'},
                            {'Sec-Fetch-Site': 'cross-site'}, {'Sec-Fetch-Site': 'same-site'},
                            {'Sec-Fetch-Site': 'none'}):
                with self.subTest(route=route, headers=headers):
                    self.request(route, 401, data, self.full, headers=headers)

    def test_new_routes_are_post_only(self):
        for route, _ in ROUTES:
            with self.subTest(route=route):
                result, _ = self.request(route, 404, None, self.full, method='GET')
                self.assertEqual(result, {})

    def test_health_accepts_only_an_empty_json_object(self):
        self.request('system/health', 200, {}, self.full, raw=' \n { } \t')
        for data in (None, [], [None], False, True, 0, '', 'object',
                     {'extra': None}, {'node': self.node}, {'refresh': False}, {'__proto__': {}}):
            with self.subTest(data=data):
                self.request('system/health', 400, data, self.full)
        for raw in ('', '{', '{"x":1,"x":2}', '{}{}'):
            with self.subTest(raw=raw):
                self.request('system/health', 400, {}, self.full, raw=raw)

    def test_history_requires_exact_parameter_keys_and_unique_json_fields(self):
        self.request('backup/history', 200, HISTORY, self.backup)
        for key in HISTORY:
            with self.subTest(missing=key):
                self.request('backup/history', 400, {k: v for k, v in HISTORY.items() if k != key}, self.backup)
        for data in (None, [], False, 'history', {}, HISTORY | {'extra': None}, HISTORY | {'refresh': False}):
            with self.subTest(data=data):
                self.request('backup/history', 400, data, self.backup)
        for raw in ('{', json.dumps(HISTORY)[:-1] + ',"limit":1}', '{}{}'):
            with self.subTest(raw=raw):
                self.request('backup/history', 400, HISTORY, self.backup, raw=raw)

    def test_history_rejects_wrong_types_ranges_and_enums(self):
        invalid = []
        for key in ('node', 'before'):
            invalid.extend({key: value} for value in (True, False, 0, -1, 1.0, '1', [], {}, 2**53 + 1))
        invalid.append({'node': 999999})
        invalid.extend({'limit': value} for value in (None, True, False, 0, -1, 101, 1.0, '10', [], {}))
        invalid.extend({'hours': value} for value in (None, True, False, 0, 1, 48, 719, 721, 24.0, '24', [], {}))
        invalid.extend({'status': value} for value in (None, True, 0, 'all', 'cancelled', 'Pending', [], {}))
        for changes in invalid:
            with self.subTest(changes=changes):
                self.request('backup/history', 400, HISTORY | changes, self.backup)

    def test_history_requires_a_valid_node_target_uuid_combination(self):
        invalid = [dict(target='project/container'), dict(uuid=UUID),
                   dict(target='project/container', uuid=UUID),
                   dict(node=self.node, target='project/container'), dict(node=self.node, uuid=UUID)]
        for target in ('', 'container', '/container', 'project/', 'p/c/extra', '../container',
                       'p/a..b', 'p/c ', 'p/c\n', 'p/a?b', 'p/' + 'a' * 129, 1, [], {}):
            invalid.append(dict(node=self.node, target=target, uuid=UUID))
        for uuid in ('', 'bad', UUID.replace('-', ''), '{' + UUID + '}',
                     '00000000-0000-0000-0000-000000000000', 1, [], {}):
            invalid.append(dict(node=self.node, target='project/container', uuid=uuid))
        for changes in invalid:
            with self.subTest(changes=changes):
                self.request('backup/history', 400, HISTORY | changes, self.backup)

    def test_history_filters_and_cursor_round_trip_over_http(self):
        result, _ = self.request('backup/history', 200, HISTORY, self.backup)
        self.assertEqual(set(result), {'generated_at', 'retention_days', 'rows', 'next_before'})
        self.assertEqual(result['retention_days'], 30)
        self.assertIs(type(result['generated_at']), int)
        self.assertIsNone(result['next_before'])
        self.assertEqual(len(result['rows']), 3)
        sequences = [row['seq'] for row in result['rows']]
        self.assertEqual(sequences, sorted(sequences, reverse=True))
        row_fields = {'seq', 'id', 'node', 'node_name', 'target', 'uuid', 'allow_stop', 'status',
                      'created', 'claimed', 'finished', 'error', 'artifact'}
        for row in result['rows']:
            self.assertEqual(set(row), row_fields)
            self.assertIs(row['allow_stop'], False)
        paged = []
        before = None
        for index in range(3):
            page, _ = self.request('backup/history', 200, HISTORY | {'limit': 1, 'before': before}, self.backup)
            self.assertEqual(len(page['rows']), 1)
            paged.append(page['rows'][0]['seq'])
            before = page['next_before']
            self.assertEqual(before, paged[-1] if index < 2 else None)
        self.assertEqual(paged, sequences)
        for hours in (24, 168, 720):
            for status in ('', 'pending', 'claimed', 'succeeded', 'failed', 'uncertain', 'expired'):
                with self.subTest(hours=hours, status=status):
                    filtered, _ = self.request('backup/history', 200, HISTORY | dict(
                        node=self.node, target='project/container', uuid=UUID, hours=hours, status=status), self.backup)
                    self.assertEqual(len(filtered['rows']), int(status in ('', 'succeeded')))
                    for row in filtered['rows']:
                        self.assertEqual((row['node'], row['target'], row['uuid'], row['status']),
                                         (self.node, 'project/container', UUID, 'succeeded'))
        empty, _ = self.request('backup/history', 200, HISTORY | {'before': 1}, self.backup)
        self.assertEqual(empty['rows'], [])
        self.assertIsNone(empty['next_before'])

    def test_permissions_are_checked_before_endpoint_parameter_validation(self):
        self.request('backup/history', 403, {}, self.monitor)
        self.request('system/health', 403, {'extra': True}, self.monitor)
        self.request('system/health', 403, {'extra': True}, self.backup)

    def test_backup_permission_revocation_invalidates_old_cookie_and_denies_new_login(self):
        self.request('backup/history', 200, HISTORY, self.backup)
        self.request('administrators', 200, dict(action='update', username='backup',
                                              superuser=False, permissions=[]), self.full)
        for route, data in ROUTES:
            with self.subTest(route=route):
                self.request(route, 401, data, self.backup)
        replacement = self.login('backup')
        for route, data in ROUTES:
            self.request(route, 403, data, replacement)
        self.request('backup/history', 200, HISTORY, self.full)
        self.request('system/health', 200, {}, self.full)

    def test_superuser_revocation_invalidates_old_cookie_and_rechecks_both_permissions(self):
        self.request('administrators', 200, dict(action='create', username='spare',
                                              superuser=True, permissions=[], password=PASSWORD), self.full)
        spare = self.login('spare')
        self.request('system/health', 200, {}, self.full)
        self.request('administrators', 200, dict(action='update', username='incus',
                                              superuser=False, permissions=['backup']), spare)
        for route, data in ROUTES:
            with self.subTest(route=route):
                self.request(route, 401, data, self.full)
        downgraded = self.login('incus')
        self.request('system/health', 403, {}, downgraded)
        self.request('backup/history', 200, HISTORY, downgraded)
        self.request('system/health', 200, {}, spare)

    def test_successful_reads_leave_database_unchanged_and_do_not_call_integrations(self):
        before = self.database_state()
        with patch('http.client.HTTPSConnection', side_effect=AssertionError('External HTTPS is forbidden')) as external:
            self.request('backup/history', 200, HISTORY, self.backup)
            result, _ = self.request('system/health', 200, {}, self.full)
            external.assert_not_called()
        self.assertEqual(set(result), {'generated_at', 'checks', 'nodes', 'nodes_total', 'nodes_truncated'})
        self.assertEqual(result['nodes_total'], 2)
        self.assertIs(result['nodes_truncated'], False)
        self.assertEqual({node['id'] for node in result['nodes']}, {self.node, self.other_node})
        self.assertEqual({check['id'] for check in result['checks']},
                         {'controller', 'database', 'notifications', 'geodb', 'integrations', 'backup'})
        self.assertEqual(self.database_state(), before)


if __name__ == '__main__':
    unittest.main()
