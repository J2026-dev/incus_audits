"""Isolated integration test: reads Incus, starts only a temporary loopback API."""
import http.client
import json
from pathlib import Path
import platform
import secrets
import tempfile
import threading
import time

import agent
from controller import Controller


def smoke():
    password = secrets.token_urlsafe(24)
    with tempfile.TemporaryDirectory() as tmp, Controller(Path(tmp)/'test.db', password, 0, {}) as api:
        threading.Thread(target=api.serve_forever, daemon=True).start()
        origin = 'http://127.0.0.1:' + str(api.server_port)
        headers = {'Content-Type': 'application/json', 'X-Audit': '1'}

        def call(route, data=None):
            conn = http.client.HTTPConnection('127.0.0.1', api.server_port, timeout=10)
            try:
                conn.request('GET' if data is None else 'POST', '/api/v1/' + route,
                             None if data is None else json.dumps(data), headers)
                res = conn.getresponse()
                if res.getheader('Set-Cookie'):
                    headers['Cookie'] = res.getheader('Set-Cookie').split(';')[0]
                assert res.status == 200, res.status
                return json.load(res)
            finally:
                conn.close()

        try:
            call('login', {'username': 'incus', 'password': password})
            code = call('pair', {'name': 'smoke'})['code']
            key = agent.post(origin, '/api/v1/enroll', code, {})['token']
            revision = call('dashboard')['nodes'][0]['revision']
            call('node', {'id': 1, 'interval': 5, 'node_revision': revision})
            call('settings', {'disk': 1})
            sampler = agent.Sampler()
            for i in range(2):
                if i:
                    time.sleep(5)
                start = time.monotonic()
                rows = sampler.collect()
                print('collection_ms', round((time.monotonic()-start)*1000, 1), 'containers', len(rows))
                body = dict(instances=rows, sampled=int(time.time()), arch=platform.machine(), version=agent.VERSION)
                assert agent.post(origin, '/api/v1/report', key, body)['interval'] == 5
                board = call('dashboard')
                node = board['nodes'][0]
                assert node['online'] and len(node['instances']) == len(rows)
                for row in node['instances'][:3]:
                    print({k: row.get(k) for k in ('status','cpu','cpu_pct','memory','memory_total','disk','disk_total',
                                                   'rx','tx','rx_rate','tx_rate','tcp','udp')})
            print('events', [(e['kind'], e['hits']) for e in board['events']])
            if board['events']:
                call('ack', {'id': board['events'][0]['id']})
                assert call('dashboard')['events'][0]['ack']
            call('node', {'id': 1, 'confirm': 'smoke', 'node_revision': node['revision']})
            assert not call('dashboard')['nodes']
            print('PASS: paired, sampled twice, reported, checked events, revoked')
        finally:
            api.shutdown()


if __name__ == '__main__':
    smoke()
