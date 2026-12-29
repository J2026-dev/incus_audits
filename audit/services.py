"""Outbound integrations. Secrets live outside snapshots, never in UI responses."""
import base64
import datetime as dt
import http.client
import json
import logging
import os
import secrets
from pathlib import Path
import sqlite3
import tempfile
import threading
import time
from urllib.parse import urlsplit

from . import store as s
from .database import dump_postgres

LEVELS = {'snapshot': 0, 'hour': 3600, 'day': 86400}


def request(url, data, headers=None, size=None):
    u = urlsplit(url)
    s.require(u.scheme == 'https' and u.hostname and not u.username and not u.fragment and not u.query,
              '外部服务需要不含凭据与查询参数的 HTTPS 地址')
    conn = http.client.HTTPSConnection(u.hostname, u.port, timeout=120 if size else 45)
    try:
        if size:
            conn.request('PUT', u.path, data, {**headers, 'Content-Length': str(size),
                                              'Content-Type': 'application/octet-stream'})
        else:
            conn.request('POST', u.path, json.dumps(data).encode(),
                         {'Content-Type': 'application/json', **(headers or {})})
        response = conn.getresponse()
        if not 200 <= response.status < 300:
            raise OSError(f'HTTP {response.status}')  # Never follow a redirect carrying a secret.
        return None if size else json.loads(response.read(2_000_000))
    finally:
        conn.close()


def evidence(db, node_id, target, level):
    s.require(level in LEVELS)
    node = db.execute('SELECT * FROM nodes WHERE id=?', (s.number(node_id),)).fetchone()
    s.require(node and s.online(node, s.now()), '请先等待节点上线')
    row = next((r for r in json.loads(node['snapshot']) if r['project'] + '/' + r['name'] == target), None)
    s.require(row and row['status'] == 'Running', '仅支持运行中的容器')
    metrics = {k: row[k] for k in s.METRICS if row.get(k) is not None}
    s.require(metrics, '暂未取得指标')
    window = LEVELS[level]
    payload = {'current': metrics, 'window_seconds': window}
    if window:
        buckets = {}
        for sample in db.execute('SELECT ts,metrics FROM samples WHERE node=? AND target=? AND ts>=? ORDER BY ts',
                                  (node_id, target, s.now() - window)):
            ts, raw = sample['ts'], sample['metrics']
            bucket = buckets.setdefault(ts // (300 if level == 'hour' else 3600), {})
            for k, v in json.loads(raw).items():
                if k not in s.METRICS or type(v) not in (float, int):
                    continue
                acc = bucket.setdefault(k, [0, 0, 0])
                acc[0] += v
                acc[1] += 1
                acc[2] = max(acc[2], v)
        if buckets:
            payload['series'] = [{'bucket': i - min(buckets),
                                  'mean_max_count': {k: [round(a/n, 2), m, n] for k, (a, n, m) in b.items()}}
                                 for i, b in buckets.items()]
            payload['bucket_seconds'] = 300 if level == 'hour' else 3600
    return node['name'], payload


def telegram_command(db, message, allowed):
    chat = message.get('chat', {})
    if (chat.get('type') != 'private' or chat.get('id') != allowed or
            message.get('from', {}).get('id') != allowed):
        return None
    parts = message.get('text', '').split()
    if not parts:
        return None
    cmd = parts[0].split('@')[0]
    nodes = s.records(db, 'SELECT name,seen,interval FROM nodes ORDER BY id')
    ts = s.now()
    if cmd == '/status':
        count = db.execute('SELECT count(*) FROM events WHERE ended IS NULL').fetchone()[0]
        muted = ' · 已静音' if s.settings(db).get('mute', 0) > ts else ''
        return f'节点在线 {sum(s.online(n,ts) for n in nodes)}/{len(nodes)} · 未恢复 {count}{muted}'
    if cmd == '/nodes':
        return '\n'.join(('在线 ' if s.online(n, ts) else '离线 ') + n['name'] for n in nodes)[:3500] or '暂无节点'
    if cmd == '/alerts':
        return '\n'.join(f"#{r['id']} {r['host']} {r['target']} {r['detail']}" for r in db.execute(
            'SELECT id,host,target,detail FROM events WHERE ended IS NULL ORDER BY last DESC LIMIT 15'))[:3500] or '无活动告警'
    try:
        if cmd == '/ack' and len(parts) == 2:
            s.acknowledge(db, int(parts[1]), 'TG')
            return '事件已确认'
        if cmd in ('/mute', '/unmute'):
            minutes = s.number(int(parts[1]), 1, 1440) if cmd == '/mute' else 0
            s.put(db, 'mute', ts + minutes * 60)
            msg = f'通知静音 {minutes} 分钟' if minutes else '已恢复通知'
            s.log(db, 'TG ' + msg)
            return msg
    except (IndexError, ValueError):
        return '参数无效或事件已处理，输入 /help 查看用法'
    return '/status 总览\n/nodes 节点\n/alerts 风险\n/ack 编号\n/mute 分钟 (1–1440)\n/unmute 恢复\n/help 帮助'


class Services:
    def __init__(self, path, env=None):
        self.path = Path(path) if path is not None else None
        self.env = os.environ if env is None else env
        self.backup_lock = threading.Lock()
        self.ai_lock = threading.Lock()
        self.enabled = {key: all(self.env.get(k) for k in keys) for key, keys in {
            'ai': ['AI_BASE_URL', 'AI_API_KEY', 'AI_MODEL'],
            'dav': ['DAV_URL', 'DAV_USER', 'DAV_PASSWORD'],
            'tg': ['TG_TOKEN', 'TG_USER_ID']}.items()}
        if self.enabled['tg']:
            s.number(int(self.env['TG_USER_ID']), 1)

    def analyze(self, data):
        s.require(self.enabled['ai'], '请先配置模型服务')
        s.require(self.ai_lock.acquire(False), '正在生成其他审计报告，请稍后再试')
        try:
            level, target = data['level'], s.text(data['target'], 257)
            with s.connect(self.path) as db:
                host, payload = evidence(db, data['id'], target, level)
            prompt = ('仅根据匿名容器指标用中文给出风险等级、证据、局限和不影响业务的排查建议。'
                      'CPU 为单核百分比，容量与流量为字节，rate 为字节/秒，TCP 为已建立连接数，UDP 为套接字数。'
                      '不得凭资源使用量断定违规。缺失不等于零。短期分析关注突增，全天分析关注持续性与周期。')
            body = {'model': self.env['AI_MODEL'], 'messages': [dict(role='system', content=prompt),
                    dict(role='user', content=json.dumps(payload))]}
            result = request(self.env['AI_BASE_URL'].rstrip('/') + '/chat/completions', body,
                             {'Authorization': 'Bearer ' + self.env['AI_API_KEY']})
            content = result['choices'][0]['message']['content']
            s.require(isinstance(content, str) and content.strip(), '模型未返回文本')
            with s.connect(self.path, True) as db:
                db.execute('INSERT INTO reports(ts,host,target,level,body) VALUES(?,?,?,?,?)',
                           (s.now(), host, target, level, content[:16000]))
                s.log(db, f'AI 审计 · {host} · {target} · {level}')
        finally:
            self.ai_lock.release()

    def backup(self):
        s.require(self.enabled['dav'], '请先配置 WebDAV')
        s.require(self.backup_lock.acquire(False), '备份进行中')
        try:
            stamp = dt.datetime.now(dt.timezone.utc).strftime('%Y%m%dT%H%M%S%fZ')
            suffix = 'dump' if self.path is None else 'sqlite3'
            name = f'incus-audits-{stamp}-{secrets.token_hex(6)}.{suffix}'
            with tempfile.TemporaryDirectory(dir=self.path.parent if self.path else None) as tmp:
                path = Path(tmp) / name
                if self.path is None:
                    dump_postgres(path)
                else:
                    src = sqlite3.connect(self.path)
                    dest = sqlite3.connect(path)
                    try:
                        src.backup(dest, pages=512)
                        dest.execute('PRAGMA journal_mode=DELETE')
                        dest.execute('DELETE FROM pairing')
                        dest.execute('DELETE FROM outbox')
                        dest.commit()
                        if dest.execute('PRAGMA quick_check').fetchone()[0] != 'ok':
                            raise OSError('Snapshot check failed')
                    finally:
                        src.close()
                        dest.close()
                auth = base64.b64encode((self.env['DAV_USER'] + ':' + self.env['DAV_PASSWORD']).encode()).decode()
                with path.open('rb') as f:
                    request(self.env['DAV_URL'].rstrip('/') + '/' + name, f,
                            {'Authorization': 'Basic ' + auth, 'If-None-Match': '*'}, path.stat().st_size)
            with s.connect(self.path, True) as db:
                s.put(db, 'backup_ts', s.now())
                s.log(db, 'WebDAV 备份完成 · ' + name)
            return name
        except Exception:
            with s.connect(self.path, True) as db:
                s.log(db, 'WebDAV 备份失败，请检查配置与剩余空间')
            raise
        finally:
            self.backup_lock.release()

    def telegram(self, method, **data):
        res = request('https://api.telegram.org/bot' + self.env['TG_TOKEN'] + '/' + method, data)
        if not res['ok']:
            raise OSError('Telegram error')
        return res['result']

    def poll(self):
        user = int(self.env['TG_USER_ID'])
        with s.connect(self.path) as db:
            cfg = s.settings(db)
            pending = s.records(db, 'SELECT * FROM outbox ORDER BY id LIMIT 8')
        for row in pending:
            if row['ts'] >= max(cfg.get('mute', 0), s.now() - 900):
                self.telegram('sendMessage', chat_id=user, text=row['body'])
            with s.connect(self.path, True) as db:
                db.execute('DELETE FROM outbox WHERE id=?', (row['id'],))
        updates = self.telegram('getUpdates', offset=cfg.get('offset', 0), timeout=3, allowed_updates=['message'])
        for item in updates:
            with s.connect(self.path, True) as db:
                msg = item.get('message', {})
                reply = telegram_command(db, msg, user) if msg.get('date', 0) > s.now() - 300 else None
                s.put(db, 'offset', item['update_id'] + 1)
            if reply:
                self.telegram('sendMessage', chat_id=user, text=reply)

    def tick(self):
        with s.connect(self.path, True) as db:
            s.maintain(db)
            cfg = s.settings(db)
        if self.enabled['dav'] and cfg['backup_hours'] and s.now() >= max(
                cfg.get('backup_ts', 0) + cfg['backup_hours'] * 3600, cfg.get('attempt', 0) + 900):
            with s.connect(self.path, True) as db:
                s.put(db, 'attempt', s.now())
            threading.Thread(target=self.scheduled_backup, daemon=True).start()

    def scheduled_backup(self):
        try:
            self.backup()
        except Exception:
            logging.warning('Scheduled backup failed')

    def start(self):
        def run(fn, delay):
            while True:
                try:
                    fn()
                except Exception as exc:
                    logging.warning('%s failed (%s)', fn.__name__, type(exc).__name__)
                    time.sleep(10)
                time.sleep(delay)
        threading.Thread(target=run, args=(self.tick, 30), daemon=True).start()
        if self.enabled['tg']:
            threading.Thread(target=run, args=(self.poll, 1), daemon=True).start()
