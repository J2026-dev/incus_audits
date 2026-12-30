"""Manual control queue tests: no Incus or external services required."""
import http.client
import json
from pathlib import Path
import tempfile
import threading
import unittest
from unittest.mock import patch
from uuid import UUID, uuid4

from audit import control, store as s
from controller import Controller


class Queue(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.path = Path(folder.name) / 'control.db'
        self.ts = 1000000
        clock = patch('audit.store.now', side_effect=lambda: self.ts)
        clock.start()
        self.addCleanup(clock.stop)
        s.init(self.path)
        with s.connect(self.path, True) as db:
            self.token = s.enroll(db, s.issue(db, 'node'))
            self.other = s.enroll(db, s.issue(db, 'other'))
        self.uuid = str(uuid4())
        self.instance = dict(project='p', name='ct', status='Running', uuid=self.uuid, ban=False, ban_capable=True)
        self.request = dict(id=1, target='p/ct', uuid=self.uuid, action='ban', confirm='p/ct')

    def report(self, *instances, token=None):
        token = token or self.token
        with s.connect(self.path, True) as db:
            # Each call here simulates a new sample, not a retransmission.
            previous = db.execute('SELECT sampled FROM nodes WHERE hash=?', (s.digest(token),)).fetchone()
            if previous and previous[0] is not None and self.ts <= previous[0]:
                self.ts = previous[0] + 1
            return s.report(db, token, dict(instances=list(instances),
                            version='test', arch='test', sampled=self.ts), response=True)

    def enqueue(self, **changes):
        with s.connect(self.path, True) as db:
            return control.enqueue(db, dict(self.request, **changes))

    def ack(self, ident, ok=True, token=None, **fields):
        with s.connect(self.path, True) as db:
            return control.result(db, token or self.token, dict(id=ident, ok=ok, **fields))

    def dashboard(self):
        with s.connect(self.path) as db:
            return s.dashboard(db)

    def current(self):
        return next(n['instances'][0] for n in self.dashboard()['nodes'] if n['id'] == 1)

    def tasks(self):
        with s.connect(self.path) as db:
            return s.records(db, 'SELECT * FROM commands ORDER BY seq')

    def test_validation_and_old_agent(self):
        with self.assertRaises(ValueError):
            self.enqueue()  # never reported
        old = dict(project='p', name='ct', status='Running')
        self.assertEqual(self.report(old), {'interval': 15})
        self.assertFalse(self.current()['ban_capable'])
        self.assertNotIn('uuid', self.current())
        self.assertNotIn('ban', self.current())
        self.assertNotIn('control', self.current())
        with self.assertRaises(ValueError):
            self.enqueue()
        for partial in (dict(self.instance, ban_capable=False), dict(self.instance, uuid='invalid'),
                        dict(old, uuid=self.uuid, ban_capable=True)):
            self.report(partial)
            self.assertFalse(self.current()['ban_capable'])
            with self.assertRaises(ValueError):
                self.enqueue()
        self.report(self.instance)
        for changes in (dict(confirm='ct'), dict(confirm='p/CT'), dict(uuid=str(uuid4())),
                        dict(uuid='not-a-uuid'), dict(target='p/no', confirm='p/no'),
                        dict(action='restart'), dict(action='unban'), dict(id=2), dict(id=True)):
            with self.subTest(changes=changes), self.assertRaises(ValueError):
                self.enqueue(**changes)
        self.report(self.instance, dict(self.instance, name='duplicate'))
        with self.assertRaises(ValueError):
            self.enqueue()
        self.report(self.instance)
        self.ts += 61
        with self.assertRaises(ValueError):
            self.enqueue()
        self.assertEqual(self.tasks(), [])

    def test_lifecycle_retries_and_latest_dashboard(self):
        self.assertEqual(self.report(self.instance), {'interval': 15})
        task = self.enqueue()
        self.assertEqual(UUID(task['id']).version, 4)
        self.assertEqual(task['status'], 'pending')
        self.assertEqual(task['expires'], self.ts + control.TTL)
        self.assertEqual(self.current()['control'], task)
        with self.assertRaises(ValueError):
            self.enqueue()
        with self.assertRaises(ValueError):
            self.ack(task['id'])  # even the correct token cannot ack before delivery
        command = dict(id=task['id'], project='p', name='ct', uuid=self.uuid,
                       action='ban', expires=task['expires'])
        self.assertEqual(self.report(self.instance, token=self.other), {'interval': 15})
        self.assertEqual(self.report(self.instance), {'interval': 15, 'command': command})
        self.assertEqual(self.report(self.instance), {'interval': 15, 'command': command})
        with self.assertRaises(s.Denied):
            self.ack(task['id'], token=self.other)
        with self.assertRaises(s.Denied):
            self.ack(task['id'], token='bad')
        banned = dict(self.instance, ban=True, status='Stopped')
        self.assertEqual(self.report(banned), {'interval': 15, 'command': command})
        # Snapshot alone is not an acknowledgement.
        self.assertEqual(self.current()['control']['status'], 'sent')
        self.assertEqual(self.ack(task['id']), {'ok': True})
        self.assertEqual(self.ack(task['id']), {'ok': True})
        with self.assertRaises(ValueError):
            self.ack(task['id'], False)
        self.assertEqual(self.current()['control']['status'], 'succeeded')
        self.assertEqual(self.report(banned), {'interval': 15})
        self.assertTrue(self.current()['ban'])
        with self.assertRaises(ValueError):
            self.enqueue()
        unban = self.enqueue(action='unban')
        self.assertEqual(self.current()['control'], unban)  # same-second ordering is deterministic
        self.assertEqual(self.report(banned)['command']['action'], 'unban')
        self.ack(unban['id'], False, error='protection_failed')
        self.assertEqual(self.ack(unban['id'], False, error='protection_failed'), {'ok': True})
        self.assertEqual(self.current()['control']['error'], 'protection_failed')
        self.assertEqual(self.current()['control']['status'], 'failed')
        unban = self.enqueue(action='unban')
        self.assertEqual(self.report(banned)['command']['id'], unban['id'])
        self.ack(unban['id'])
        self.report(self.instance)
        state = self.current()
        self.assertFalse(state['ban'])
        self.assertEqual(state['control']['status'], 'succeeded')
        self.assertEqual(state['control']['id'], unban['id'])
        public = json.dumps(self.dashboard())
        self.assertNotIn(self.token, public)
        self.assertNotIn(s.digest(self.token), public)

    def test_expiry_delivery_and_bounded_late_ack(self):
        self.report(self.instance)
        never = self.enqueue()
        self.ts = never['expires']
        self.assertEqual(self.current()['control']['status'], 'expired')  # no write needed to display expiry
        self.assertEqual(self.report(self.instance), {'interval': 15})
        with self.assertRaises(ValueError):
            self.ack(never['id'])
        sent = self.enqueue()
        self.assertEqual(self.report(self.instance)['command']['id'], sent['id'])
        self.ts = sent['expires']
        with s.connect(self.path, True) as db:
            s.maintain(db)
        self.assertEqual(self.report(self.instance), {'interval': 15})
        self.assertEqual(self.current()['control']['status'], 'expired')
        newer = self.enqueue()
        self.ts += control.ACK_GRACE - 1
        self.assertEqual(self.ack(sent['id']), {'ok': True})
        self.assertEqual(self.tasks()[-2]['status'], 'succeeded')
        self.assertEqual(self.current()['control']['id'], newer['id'])
        self.assertEqual(self.current()['control']['status'], 'pending')
        self.report(self.instance)
        too_late = newer
        self.report(self.instance)
        self.ts = too_late['expires'] + control.ACK_GRACE
        with self.assertRaises(ValueError):
            self.ack(too_late['id'])
        self.assertEqual(self.report(self.instance), {'interval': 15})
        self.assertEqual(self.current()['control']['status'], 'expired')
        with s.connect(self.path, True) as db:
            s.update_node(db, dict(id=1, interval=300))
        long = self.enqueue()
        self.assertEqual(long['expires'], self.ts + 330)
        self.ts += 300
        self.assertEqual(self.report(self.instance)['command']['id'], long['id'])

    def test_rename_replacement_downgrade_and_current_state(self):
        alternatives = [(dict(self.instance, name='renamed'), 'identity_changed'),
                        (dict(self.instance, uuid=str(uuid4())), 'identity_changed'),
                        (dict(project='p', name='ct', status='Running'), 'identity_changed'),
                        (dict(self.instance, ban_capable=False), 'not_capable'),
                        (dict(self.instance, ban=True), 'state_changed')]
        for replacement, error in alternatives:
            self.report(self.instance)
            task = self.enqueue()
            self.assertEqual(self.report(replacement), {'interval': 15})
            self.assertEqual(self.tasks()[-1]['status'], 'cancelled')
            self.assertEqual(self.tasks()[-1]['error'], error)
            if replacement.get('uuid') != self.uuid or replacement['name'] != 'ct':
                self.assertNotIn('control', self.current())
            # If the old identity reappears, don't resurrect the cancelled work.
            self.assertEqual(self.report(self.instance), {'interval': 15})
            self.assertEqual(self.current()['control']['id'], task['id'])
            self.assertEqual(self.current()['control']['status'], 'failed')
        task = self.enqueue()
        self.report(self.instance)
        self.assertEqual(self.report(), {'interval': 15})
        self.assertEqual(self.tasks()[-1]['status'], 'cancelled')
        with self.assertRaises(ValueError):
            self.ack(task['id'])

    def test_parallel_targets_and_error_privacy(self):
        other = dict(self.instance, name='ct2', uuid=str(uuid4()))
        self.report(self.instance, other)
        first = self.enqueue()
        second = self.enqueue(target='p/ct2', confirm='p/ct2', uuid=other['uuid'])
        self.assertEqual(self.report(self.instance, other)['command']['id'], first['id'])
        with self.assertRaises(ValueError):
            self.ack(first['id'], ok=1)
        with self.assertRaises(ValueError):
            self.ack(first['id'], False, error='a' * 129)
        self.ack(first['id'], False, error='unexpected diagnostic containing ' + self.token)
        self.assertEqual(self.tasks()[0]['error'], 'agent_error')
        self.assertNotIn(self.token, json.dumps(self.dashboard()))
        self.assertEqual(self.report(self.instance, other)['command']['id'], second['id'])

    def test_rebind_revoke_and_restart(self):
        self.report(self.instance)
        initial = self.enqueue()
        s.init(self.path)  # normal restart is not a restore; queued work persists
        self.assertEqual(self.report(self.instance)['command']['id'], initial['id'])
        with s.connect(self.path, True) as db:
            code = s.rebind(db, dict(id=1, confirm='node'))
        self.assertEqual(self.tasks(), [])
        with self.assertRaises(s.Denied):
            self.ack(initial['id'])
        between = self.enqueue()
        with s.connect(self.path, True) as db:
            new = s.enroll(db, code)
        self.assertEqual(self.tasks(), [])
        with self.assertRaises(s.Denied):
            self.ack(between['id'], token=new)
        with self.assertRaises(s.Denied):
            self.report(self.instance)
        self.token = new
        self.assertEqual(self.report(self.instance), {'interval': 15})
        pending = self.enqueue()
        with s.connect(self.path, True) as db:
            s.update_node(db, dict(id=2, confirm='other'))
            s.update_node(db, dict(id=1, confirm='node'))
        self.assertEqual(self.tasks(), [])
        with self.assertRaises(s.Denied):
            self.ack(pending['id'])
        with s.connect(self.path, True) as db:
            self.token = s.enroll(db, s.issue(db, 'node'))
        self.assertEqual(self.report(self.instance), {'interval': 15})
        self.assertNotIn('control', self.current())  # SQLite reused node ID 1 safely


class API(unittest.TestCase):
    def test_auth_confirmation_and_agent_contract(self):
        clock = [s.now()]
        with patch('audit.store.now', side_effect=lambda: clock[0]), \
                tempfile.TemporaryDirectory() as tmp, Controller(Path(tmp) / 'api.db', 'test', 0, {}) as api:
            serve = threading.Thread(target=api.serve_forever, daemon=True)
            serve.start()
            cookie = None

            def request(route, status, payload=None, *, admin=False, token=None, audit=True):
                nonlocal cookie
                if route == 'report':
                    # Advance collection and controller receive time together,
                    # even when the report fixture reuses the same body.
                    clock[0] += 1
                    payload = dict(payload, sampled=clock[0])
                headers = {'Content-Type': 'application/json'}
                if admin and cookie:
                    headers['Cookie'] = cookie
                if admin and audit:
                    headers['X-Audit'] = '1'
                if token:
                    headers['Authorization'] = 'Bearer ' + token
                conn = http.client.HTTPConnection('127.0.0.1', api.server_port, timeout=5)
                try:
                    conn.request('GET' if payload is None else 'POST', '/api/v1/' + route,
                                 None if payload is None else json.dumps(payload), headers)
                    response = conn.getresponse()
                    body = json.load(response)
                    self.assertEqual(response.status, status, body)
                    if response.getheader('Set-Cookie'):
                        cookie = response.getheader('Set-Cookie').split(';')[0]
                    return body
                finally:
                    conn.close()

            try:
                uid = str(uuid4())
                instance = dict(project='p', name='ct', status='Running', uuid=uid, ban=False, ban_capable=True)
                report = dict(instances=[instance], version='test', arch='test', sampled=s.now())
                cmd = dict(id=1, target='p/ct', uuid=uid, action='ban', confirm='p/ct')
                request('control', 401, cmd, admin=True)
                request('login', 200, {'username': 'incus', 'password': 'test'}, admin=True)
                tokens = [request('enroll', 200, {}, token=request('pair', 200, {'name': name}, admin=True)['code'])['token']
                          for name in ('one', 'two')]
                cmd['node_revision'] = request('dashboard', 200, admin=True)['nodes'][-1]['revision']
                old = dict(report, instances=[dict(project='p', name='ct', status='Running')])
                self.assertEqual(request('report', 200, old, token=tokens[0]), {'interval': 15})
                request('control', 400, cmd, admin=True)
                self.assertEqual(request('report', 200, report, token=tokens[0]), {'interval': 15})
                request('control', 401, cmd, token=tokens[0])
                request('control', 401, cmd, admin=True, audit=False)
                request('control', 400, dict(cmd, confirm='ct'), admin=True)
                task = request('control', 200, cmd, admin=True)
                request('control', 400, cmd, admin=True)
                self.assertEqual(request('report', 200, report, token=tokens[1]), {'interval': 15})
                command = request('report', 200, report, token=tokens[0])['command']
                self.assertEqual(command, dict(id=task['id'], project='p', name='ct', uuid=uid,
                                               action='ban', expires=task['expires']))
                ack = dict(id=task['id'], ok=True)
                request('control/result', 401, ack, admin=True)
                request('control/result', 401, ack, token=tokens[1])
                self.assertEqual(request('control/result', 200, ack, token=tokens[0]), {'ok': True})
                self.assertEqual(request('control/result', 200, ack, token=tokens[0]), {'ok': True})
                self.assertEqual(request('report', 200, report, token=tokens[0]), {'interval': 15})
                state = request('dashboard', 200, admin=True)
                row = next(n['instances'][0] for n in state['nodes'] if n['id'] == 1)
                self.assertEqual(row['control']['status'], 'succeeded')
                self.assertEqual(row['uuid'], uid)
                self.assertTrue(row['ban_capable'])
                self.assertNotIn(tokens[0], json.dumps(state))
            finally:
                api.shutdown()
                serve.join(timeout=5)


if __name__ == '__main__':
    unittest.main()
