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

from . import integrations, inspection, process_analysis, store as s
from .database import dump_postgres

LEVELS = {'process': 0, 'snapshot': 0, 'hour': 3600, 'day': 86400}
AI_SAFETY_PROMPT = ('仅根据匿名容器指标用中文给出风险等级、证据、局限和不影响业务的排查建议。'
                    'CPU 为单核百分比，容量与流量为字节，rate 为字节/秒，TCP 为已建立连接数，UDP 为套接字数。'
                    '不得凭资源使用量断定违规。缺失不等于零。window_seconds=0 表示最近已采样指标而非零秒观测。'
                    '短期分析关注突增，全天分析关注持续性与周期；输出易读的中文 Markdown。')


def dav_headers(env):
    auth = base64.b64encode((env['DAV_USER'] + ':' + env['DAV_PASSWORD']).encode()).decode()
    return {'Authorization': 'Basic ' + auth}


def request(url, data, headers=None, size=None, method=None):
    integrations.https(url)  # Validate the complete request URL, not just the saved base.
    u = urlsplit(url)
    path = u.path or '/'
    conn = http.client.HTTPSConnection(u.hostname, u.port, timeout=120 if size else 45)
    try:
        if method == 'PROPFIND':
            conn.request('PROPFIND', path, headers={**headers, 'Depth': '0', 'Content-Length': '0'})
        elif method == 'GET':
            conn.request('GET', path, headers=headers or {})
        elif size:
            conn.request('PUT', path, data, {**headers, 'Content-Length': str(size),
                                              'Content-Type': 'application/octet-stream'})
        else:
            conn.request('POST', path, json.dumps(data).encode(),
                         {'Content-Type': 'application/json', **(headers or {})})
        response = conn.getresponse()
        if not 200 <= response.status < 300:
            raise OSError(f'HTTP {response.status}')  # Never follow a redirect carrying a secret.
        if method == 'PROPFIND':
            if response.status != 207:
                raise OSError('Expected DAV multistatus')
            return None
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
    s.require(metrics or level == 'process', '暂未取得指标')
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
        source = os.environ if env is None else env
        self.file = source.get('INTEGRATIONS_FILE')
        self.env = integrations.load(self.file, source)
        self.config_lock = threading.Lock()
        self.backup_lock = threading.Lock()
        self.ai_lock = threading.Lock()
        if self.enabled['tg']:
            s.number(int(self.env['TG_USER_ID']), 1)

    @property
    def enabled(self):
        env = self.env
        return {k: integrations.ai_ready(env) if k == 'ai' else all(env.get(field) for field in keys)
                for k, keys in integrations.FIELDS.items()}

    def configure(self, data):
        group, action = data.get('service'), data.get('action')
        s.require(group in integrations.FIELDS and (action in ('save', 'test', 'disable') or
                  (group == 'ai' and action == 'models')))
        if action in ('test', 'models'):
            fields = integrations.proposed(self.env, group, data.get('fields'), action)
            return self.list_models(fields) if action == 'models' else self.test_connection(group, fields)
        with self.config_lock:
            if action == 'disable':
                s.require(data.get('confirm') == group, '请确认禁用服务')
                fields = ({k: self.env[k] for k in integrations.group_keys(group) if k in self.env} |
                          {'AI_ENABLED': False}) if group == 'ai' else {}
            else:
                fields = integrations.proposed(self.env, group, data.get('fields'))
            updated = {k: v for k, v in self.env.items() if k not in integrations.group_keys(group)} | fields
            with s.connect(self.path, True) as db:
                if group == 'tg' and updated != self.env:
                    s.put(db, 'offset', 0)
                    db.execute('DELETE FROM outbox')
                disabled = action == 'disable' or (group == 'ai' and not integrations.ai_enabled(updated))
                s.log(db, ('禁用' if disabled else '更新') + '外部服务 · ' + integrations.NAMES[group])
                integrations.save(self.file, updated)
            self.env = updated
        return {'enabled': self.enabled[group]}

    @staticmethod
    def list_models(fields):
        try:
            key = fields['AI_API_KEY']
            reply = request(fields['AI_BASE_URL'] + '/models', None,
                            {'Authorization': 'Bearer ' + key, 'Accept': 'application/json'}, method='GET')
            if not isinstance(reply['data'], list):
                raise ValueError
            # Return only usable IDs, never entire provider responses or echoed credentials.
            models = set()
            for item in reply['data']:
                model = item.get('id') if isinstance(item, dict) else None
                if (isinstance(model, str) and 0 < len(model) <= 2048 and model.isprintable() and
                        model == model.strip() and key not in model):
                    models.add(model)
            return {'models': sorted(models)[:1000]}
        except Exception:
            raise ValueError('获取模型列表失败，请核对 HTTPS 地址、密钥及 /models 接口支持情况。') from None

    @staticmethod
    def test_connection(group, fields):
        try:
            if group == 'ai':
                reply = request(fields['AI_BASE_URL'] + '/chat/completions',
                                {'model': fields['AI_MODEL'], 'messages': [{'role': 'user', 'content': 'Reply only OK.'}]},
                                {'Authorization': 'Bearer ' + fields['AI_API_KEY']})
                if not reply['choices'][0]['message']['content'].strip():
                    raise ValueError
                return {'message': '模型已返回文本，未发送审计数据。'}
            if group == 'tg':
                reply = request('https://api.telegram.org/bot' + fields['TG_TOKEN'] + '/sendMessage',
                                {'chat_id': int(fields['TG_USER_ID']), 'text': 'Incus Audits · 通知测试成功'})
                if not reply['ok']:
                    raise ValueError
                return {'message': '已向指定私聊发送测试消息。'}
            request(fields['DAV_URL'] + '/', None, dav_headers(fields), method='PROPFIND')
            return {'message': '目录可访问。保存后请用「立即备份」验证写入权限。'}
        except Exception:
            raise ValueError({'ai': '测试失败，请核对地址、模型名称、密钥及额度。',
                              'tg': '发送失败，请检查 Token、私聊 ID，并先向机器人发送 /start。',
                              'dav': '目录检查失败，请核对地址、账户、应用密码和 PROPFIND 权限。'}[group]) from None

    def analyze(self, data):
        env = self.env
        s.require(integrations.ai_ready(env), '请先启用并配置模型服务')
        s.require(self.ai_lock.acquire(False), '正在生成其他审计报告，请稍后再试')
        try:
            level, target = data['level'], s.text(data['target'], 257)
            captured = None
            with s.connect(self.path) as db:
                host, payload = evidence(db, data['id'], target, level)
                if level == 'process':
                    s.require(set(data) == {'id', 'target', 'level', 'inspection'}, '进程快照需要本次取证任务')
                    captured = process_analysis.derived_evidence(inspection.for_analysis(
                        db, data['id'], target, data['inspection']))
                    payload['process_snapshot'] = process_analysis.model_evidence(captured)
            prompt = process_analysis.PROCESS_PROMPT if captured is not None else AI_SAFETY_PROMPT
            if env.get('AI_SYSTEM_PROMPT'):
                prompt += '\n\n以下为附加审计指令，仅在不与上述安全要求冲突时执行：\n' + env['AI_SYSTEM_PROMPT']
            body = {'model': env['AI_MODEL'], 'messages': [dict(role='system', content=prompt),
                    dict(role='user', content=json.dumps(payload, ensure_ascii=False, separators=(',', ':')))]}
            try:
                result = request(env['AI_BASE_URL'].rstrip('/') + '/chat/completions', body,
                                 {'Authorization': 'Bearer ' + env['AI_API_KEY']})
                content = result['choices'][0]['message']['content']
                s.require(isinstance(content, str) and content.strip(), '模型未返回文本')
                # Do not persist a provider echo of the configured credential.
                content = content.replace(env['AI_API_KEY'], '[密钥已隐藏]')
                if captured is not None:
                    captured['ai_status'] = 'succeeded'
            except Exception:
                if captured is None:
                    raise
                # The observed evidence remains valuable even if external analysis times out,
                # is rate-limited or returns an unusable response. Never pretend AI succeeded.
                captured['ai_status'] = 'failed'
                content = ('## AI 分析未完成\n模型请求失败或未返回文本，未生成 AI 风险判断。'
                           '\n\n**本次采集到的独立进程与网络证据已保存。** '
                           '请查看下方证据并检查模型配置或服务额度；需要时重新生成一次进程快照。')
            with s.connect(self.path, True) as db:
                db.execute('INSERT INTO reports(ts,host,target,level,body,node,evidence) VALUES(?,?,?,?,?,?,?)',
                           (s.now(), host, target, level, content[:16000], data['id'],
                            json.dumps(captured, ensure_ascii=False, separators=(',', ':')) if captured is not None else None))
                s.log(db, f'AI 审计 · {host} · {target} · {level}' +
                      (' · 已保存证据，AI失败' if captured is not None and captured['ai_status'] == 'failed' else ''))
        finally:
            self.ai_lock.release()

    def backup(self):
        env = self.env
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
                        dest.execute('PRAGMA secure_delete=ON')
                        dest.execute('DELETE FROM pairing')
                        dest.execute('DELETE FROM outbox')
                        # A restored snapshot must never replay queued container operations.
                        for table in ('commands', 'inspection_jobs'):
                            if dest.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name=?", (table,)).fetchone():
                                dest.execute('DELETE FROM ' + table)
                        dest.commit()
                        if dest.execute('PRAGMA quick_check').fetchone()[0] != 'ok':
                            raise OSError('Snapshot check failed')
                    finally:
                        src.close()
                        dest.close()
                with path.open('rb') as f:
                    request(env['DAV_URL'].rstrip('/') + '/' + name, f,
                            {**dav_headers(env), 'If-None-Match': '*'}, path.stat().st_size)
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

    def telegram(self, method, token, **data):
        res = request('https://api.telegram.org/bot' + token + '/' + method, data)
        if not res['ok']:
            raise OSError('Telegram error')
        return res['result']

    def poll(self):
        env = self.env
        if not env.get('TG_TOKEN') or not env.get('TG_USER_ID'):
            return
        user, token = int(env['TG_USER_ID']), env['TG_TOKEN']
        with s.connect(self.path) as db:
            cfg = s.settings(db)
            pending = s.records(db, 'SELECT * FROM outbox ORDER BY id LIMIT 8')
        for row in pending:
            if env is not self.env:
                return
            # A policy change may have removed this message since the batch was read.
            with s.connect(self.path) as db:
                if not db.execute('SELECT 1 FROM outbox WHERE id=?', (row['id'],)).fetchone():
                    continue
            if row['ts'] >= max(cfg.get('mute', 0), s.now() - 900):
                self.telegram('sendMessage', token, chat_id=user, text=row['body'])
            with s.connect(self.path, True) as db:
                db.execute('DELETE FROM outbox WHERE id=?', (row['id'],))
        updates = self.telegram('getUpdates', token, offset=cfg.get('offset', 0), timeout=3, allowed_updates=['message'])
        for item in updates:
            with self.config_lock, s.connect(self.path, True) as db:
                if env is not self.env:
                    return
                msg = item.get('message', {})
                reply = telegram_command(db, msg, user) if msg.get('date', 0) > s.now() - 300 else None
                s.put(db, 'offset', item['update_id'] + 1)
            if reply:
                self.telegram('sendMessage', token, chat_id=user, text=reply)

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
        threading.Thread(target=run, args=(self.poll, 1), daemon=True).start()
