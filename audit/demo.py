"""Isolated preview only; never imported during a regular deployment."""
import math
import random
import threading
import time

from . import VERSION, store as s


def seed(path):
    rng = random.Random(17)
    tokens = []
    with s.connect(path, True) as db:
        for name in ['FRA-04 · 法兰克福', 'SJC-03 · 圣何塞', 'HKG-02 · 香港', 'SIN-01 · 新加坡']:
            tokens.append(s.enroll(db, s.issue(db, name)))
        hour = s.now() // 3600
        for i in range(167, 0, -1):
            n = 2.8 + math.sin(i * 0.63) + rng.random() * 1.5
            db.execute('INSERT INTO hourly VALUES(?,?,?,?,?)',
                       ((hour-i)*3600, 1, int(n*1050), int(n*3e9), rng.randint(1, 18)*10**9))
        db.execute('UPDATE nodes SET seen=? WHERE id=1', (s.now()-450,))
        s.maintain(db)

    def refresh():
        with s.connect(path, True) as db:
            for j, token in enumerate(tokens):
                rows = []
                for i in range(6 + j * 2):
                    r = dict(name=f'ct-{j+1}0{i:02}', project='default', status='Running',
                             info=dict(image='Debian 13', pool='pool-01', quota='20GiB', cpu_limit='2', network='eth0 · incusbr0'),
                             ips=[f'192.0.2.{j*20+i+2}'], cpu=rng.randrange(8, 145), memory=rng.randrange(2, 18)*10**8,
                             memory_total=2**31, disk=(19 if not i and j == 3 else 4+i)*2**30, disk_total=20*2**30,
                             processes=31+i, syn=0, time_wait=2, listen=[22,443], listen_count=2, src_count=1, dst_count=1,
                             src={"192.0.2.1": 3}, dst={"2001:db8::1": 2}, tcp_total=7, tcp=5, udp=rng.randrange(1, 30), rx=(i+4)*10**9, tx=(i+2)*10**9,
                             rx_rate=rng.randrange(15, 275)*1000, tx_rate=rng.randrange(5, 120)*1000,
                             rx_bytes=1800000, tx_bytes=600000)
                    rows.append(r)
                if j == 0 or db.execute('SELECT 1 FROM nodes WHERE hash=?',(s.digest(token),)).fetchone() is None:
                    continue
                host = dict(mode='docker' if j % 2 else 'native', record_peers=True, cpu=26+j*7, cores=8, uptime=906215, memory=12*2**30, memory_total=32*2**30,
                            swap=0, swap_total=2**31, disk=75*2**30, disk_total=160*2**30, load1=1.8, load5=2.1,
                            load15=1.2, rx_rate=2456000, tx_rate=1420800, tcp=73)
                s.report(db, token, dict(instances=rows, host=host, sampled=s.now(), arch='x86_64', version=VERSION))
    refresh()

    def loop():
        while True:
            time.sleep(15)
            refresh()
    threading.Thread(target=loop, daemon=True).start()
