"""Outbound integrations. Secrets live outside snapshots, never in UI responses."""
import base64
import datetime as dt
import http.client
import json
import logging
import math
import os
import secrets
from pathlib import Path
import re
import sqlite3
import tempfile
import threading
import time
from urllib.parse import urlsplit
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

from . import ai_jobs, ai_response, ai_stream, integrations, inspection, process_analysis, backup_schedules, operations, store as s
from .database import dump_postgres
from . import notify, pool_history, webdav_check, downsample, rollups

LEVELS = {'process': 0, 'snapshot': 0, 'hour': 3600, 'day': 86400}
TG_DIGEST_WINDOWS = {'tg_digest_daily': 1, 'tg_digest_weekly': 7}
TG_DIGEST_GRACE = notify.DIGEST_GRACE
TG_THRESHOLD = 'tg_pool_threshold'
TG_QUIET_ZONE = 'tg_quiet_zone:'
TG_QUIET_START, TG_QUIET_END = 'tg_quiet_start', 'tg_quiet_end'
TG_PREF_KEYS = frozenset((TG_THRESHOLD, notify.BACKUP_ENABLED, TG_QUIET_START, TG_QUIET_END))


def telegram_preferences(cfg):
    return dict(pool_threshold=cfg.get(TG_THRESHOLD, 0), backup_results=cfg.get(notify.BACKUP_ENABLED, 0) == 1,
                quiet_start=cfg.get(TG_QUIET_START, -1), quiet_end=cfg.get(TG_QUIET_END, -1),
                timezone=next((k[len(TG_QUIET_ZONE):] for k in cfg if k.startswith(TG_QUIET_ZONE)), 'UTC'))


def take_telegram_preferences(cfg):
    """Move the Telegram-only settings out of the general dashboard settings."""
    prefs = telegram_preferences(cfg)
    for key in tuple(cfg):
        if key in TG_PREF_KEYS or key.startswith(TG_QUIET_ZONE):
            del cfg[key]
    return prefs


def telegram_zone(name):
    return dt.timezone.utc if name == 'UTC' else ZoneInfo(name)


def configure_telegram_notifications(db, data):
    cfg = s.settings(db)
    previous = telegram_preferences(cfg)
    s.require(data.keys() == previous.keys())
    threshold = s.number(data['pool_threshold'], 0, 100)
    backup = data['backup_results']
    s.require(type(backup) is bool)
    start, end = (s.number(data[k], -1, 1439) for k in ('quiet_start', 'quiet_end'))
    s.require((start == end == -1) or (start >= 0 and end >= 0 and start != end), '请填写不同的夜间起止时间，或将两者留空')
    zone = s.text(data['timezone'], 128)
    s.require(re.fullmatch(r'[A-Za-z0-9_+-]+(?:/[A-Za-z0-9_+-]+)*', zone) and
              zone not in ('localtime', 'posixrules') and not zone.startswith(('posix/', 'right/')), '时区必须是 IANA 名称')
    try:
        telegram_zone(zone)
    except (ZoneInfoNotFoundError, ValueError):
        raise ValueError('主控不支持此 IANA 时区') from None
    # kv values are integers. Store the sole validated zone as a flag key.
    db.execute('DELETE FROM kv WHERE substr(key,1,?)=?', (len(TG_QUIET_ZONE), TG_QUIET_ZONE))
    for key, value in ((TG_THRESHOLD, threshold), (notify.BACKUP_ENABLED, int(backup)),
                       (TG_QUIET_START, start), (TG_QUIET_END, end), (TG_QUIET_ZONE + zone, 1)):
        s.put(db, key, value)
    if threshold != previous['pool_threshold']:
        db.execute('DELETE FROM tg_capacity_breaches')
        db.execute('DELETE FROM outbox WHERE kind=?', (notify.POOL_CAPACITY,))
    if not backup:
        db.execute('UPDATE remote_archive_catalog SET alert_level=0 WHERE alert_level<>0')
        db.execute('DELETE FROM outbox WHERE substr(kind,1,?)=?', (len(notify.BACKUP_RESULT), notify.BACKUP_RESULT))
    return data


def telegram_quiet(cfg, ts):
    prefs = telegram_preferences(cfg)
    start, end = prefs['quiet_start'], prefs['quiet_end']
    if not 0 <= start <= 1439 or not 0 <= end <= 1439 or start == end:
        return False
    try:
        local = dt.datetime.fromtimestamp(ts, telegram_zone(prefs['timezone']))
    except (ZoneInfoNotFoundError, ValueError):
        return True  # A removed timezone must not turn silent notices into audible ones.
    minute = local.hour * 60 + local.minute
    return start <= minute < end if start < end else minute >= start or minute < end


def prune_telegram_capacity(db):
    db.execute('DELETE FROM tg_capacity_breaches WHERE NOT EXISTS (SELECT 1 FROM pool_series c '
               'WHERE c.node=tg_capacity_breaches.node AND c.epoch=tg_capacity_breaches.epoch '
               'AND c.pool=tg_capacity_breaches.pool AND c.series=tg_capacity_breaches.series)')


def report_telegram_capacity(db, token, data, **options):
    # Compare the pool watermark inside the same transaction as ingestion. A
    # duplicate, stale report or cached/rejected pool measurement cannot notify.
    setting = db.execute('SELECT value FROM kv WHERE key=?', (TG_THRESHOLD,)).fetchone()
    threshold = setting[0] if setting else 0
    previous = (db.execute('SELECT id,pool_sampled FROM nodes WHERE hash=?', (s.digest(token),)).fetchone()
                if threshold else None)
    result = s.report(db, token, data, **options)
    if previous is None:
        return result
    node = db.execute('SELECT id,name,host_epoch,pool_sampled FROM nodes WHERE id=?', (previous['id'],)).fetchone()
    observed, ts = node['pool_sampled'], s.now()
    if observed is None or (previous['pool_sampled'] is not None and observed <= previous['pool_sampled']) or not (
            0 <= ts - observed <= pool_history.PRESSURE_AGE):
        return result
    pools = db.execute("SELECT c.pool,c.driver,c.scope,c.series,p.used,p.total FROM pool_series c "
                       "JOIN pool_samples p ON p.node=c.node AND p.epoch=c.epoch AND p.pool=c.pool "
                       "AND p.series=c.series AND p.ts=c.last_seen "
                       "WHERE c.node=? AND c.epoch=? AND c.last_seen=? AND p.status='ok' "
                       "AND p.total>0 AND p.used>=0 AND p.used<=p.total ORDER BY c.pool",
                       (node['id'], node['host_epoch'], observed)).fetchall()
    for pool in pools:
        key = (node['id'], node['host_epoch'], pool['pool'])
        if pool['used'] * 100 < threshold * pool['total']:
            db.execute('DELETE FROM tg_capacity_breaches WHERE node=? AND epoch=? AND pool=?', key)
            continue
        changed = db.execute('INSERT INTO tg_capacity_breaches(node,epoch,pool,series) VALUES(?,?,?,?) '
                             'ON CONFLICT(node,epoch,pool) DO UPDATE SET series=excluded.series '
                             'WHERE tg_capacity_breaches.series<>excluded.series', (*key, pool['series'])).rowcount
        if changed:
            db.execute('INSERT INTO outbox(ts,body,kind) VALUES(?,?,?)',
                       (observed, notify.pool_capacity(node['name'], pool, threshold, observed), notify.POOL_CAPACITY))
    return result


def configure_telegram_digest(db, data):
    s.require(set(data) == TG_DIGEST_WINDOWS.keys())
    values = {key: s.number(minute, -1, 1439) for key, minute in data.items()}
    cfg = s.settings(db)
    for key, minute in values.items():
        if cfg[key] != minute:
            s.put(db, key, minute)
            db.execute('DELETE FROM outbox WHERE kind=?', (key,))
    return values
AI_SAFETY_PROMPT = (
    '你是 Incus 容器滥用审计员，仅根据提供的匿名指标用中文 Markdown 输出风险等级（低/中/高/证据不足）、置信度、证据及局限。'
    '重点复核公共/开放代理、恶意扫描与爆破（暴力破解）、网络攻击/DDoS、隧道和转发、进程伪装等可能性。'
    '区分已观测事实、推测与未证实项，列出正常替代解释（Web/CDN、下载或备份、监控、合法 VPN/运维、服务扇出等）。'
    '没有进程快照、认证日志、包/流向信息或外部可达性验证时，不得编造或断言进程、公共代理、扫描、爆破、DDoS 或攻击源。'
    '连接数、流量、资源使用量或软件名称本身不能证明攻击或违规。缺失不等于零。'
    '合法 CDN 网站、对象存储或服务分发可连接多个地址及 ASN。若有 dst_cdn_context，仅代表当前已记录的部分去向 IP 与公开 CDN 网段或 ASN 参考的匿名匹配，未匹配不等于非 CDN。公共 CDN 网段不代表特定服务、域名、流量内容或无风险，不得把大量 Web IP 直接定性为扫描。'
    'subnet_scan 与 subnet_scan_peak 为当前或历史最强的一个匿名 IPv4 /24 同目的端口滑动窗口观察，非扫描速率；destinations、syn_sent、established、syn_only 都是不同目的 IP 数，可能重叠（syn_only 不与 established 重叠），不能加和重叠窗口。需考虑正常服务发现、健康检查、连接失败等解释；禁止将其作为自动封禁依据。'
    'CPU 为单核百分比，容量与流量为字节，rate 为字节/秒，TCP 为已建立套接字数（同容器回环连接两端可能各计一次，不等于去重会话）；UDP 为套接字数，listen_count 为不同 TCP 监听端口数。'
    'rollup_samples 指历史汇总覆盖的原始样本数，mean_max_count 按原始有效样本统计均值、峰值、数量；partial_rollup 表示窗口边界有不完整汇总被排除，不能推断桶内瞬时时序。'
    'window_seconds=0 表示最近已采样指标而非零秒观测；短期关注突增，全天关注持续性与周期。系统不保存原始逐连接端点配对、认证日志或流量载荷；不得建议从本系统查询未采集的记录。'
    '最后给出所需证据及不影响业务的人工排查建议，不建议主动扫描外网、直接停止业务或自动封禁。'
)
AUTO_REVIEW_PROMPT = (
    '本次为自动封禁后的独立 AI 复核；自动操作已成功，但不是违规或攻击成立的证据。'
    '只评估封禁前已保存的指标及聚合触发事实；如提供真实取证快照，可结合其进程证据，说明时间和覆盖局限。'
    '阈值触发是策略事实，不等于恶意行为，不要把动作结果当作证据。'
    'reasons 中 traffic 的 value/threshold 为窗口内上下行字节差的绝对值（十进制 GB），不是攻击流量；'
    'new_tcp 是采样间隔内新观察连接数而非每秒速率；tcp 为已建立套接字数（回环两端可能各计一次），src/dst 为独立地址计数。'
    'hits 为命中采样数、window_minutes 为窗口时长，非 traffic 的 observations 为设定次数阈值。'
    'review_scope=metrics_only 表示没有经验证的进程证据；必须明确仅指标复核及其限制；不得推测具体进程、PID、端口或连接方向。'
    'review_scope=process_and_metrics 时才允许引用提供的 process_snapshot。'
    '请独立给出判断与正常替代解释、人工复核事项；不得发起、建议自动执行或改变任何封禁操作。'
)
AUTO_REVIEW_MAX_AGE = 3600

# The case producer validates the context; keep a second narrow allowlist at
# the outbound boundary so accidental future schema additions cannot leak data.
TRIGGER_NAMES = {'traffic', 'new_tcp', 'tcp', 'src', 'dst'}
TRIGGER_NUMBERS = {'window_minutes', 'threshold', 'hits', 'observations', 'value',
                   'rx_bytes', 'tx_bytes', 'first', 'last'}


def aggregate_number(value):
    return (type(value) is int and abs(value) <= 2**63 - 1 or
            type(value) is float and math.isfinite(value))


def auto_context(raw):
    context = json.loads(raw)
    s.require(isinstance(context, dict) and isinstance(context.get('metrics'), dict) and
              isinstance(context.get('reasons'), list), '自动复核上下文无效')
    reasons = []
    for reason in context['reasons'][:len(TRIGGER_NAMES)]:
        if isinstance(reason, dict) and isinstance(reason.get('rule'), str) and reason['rule'] in TRIGGER_NAMES:
            reasons.append({'rule': reason['rule']} | {k: v for k, v in reason.items()
                                                       if k in TRIGGER_NUMBERS and aggregate_number(v)})
    return {'reasons': reasons, 'metrics': {k: v for k, v in context['metrics'].items()
                                          if k in s.METRICS and aggregate_number(v)}}


def _report_body(content):
    if len(content) <= 16000:
        return content
    notice = '**报告超出保存上限，仅保留开头部分；请结合原始证据核查。**\n\n'
    return notice + content[:16000 - len(notice)]


def _save_ai_failure(captured, exc):
    if not isinstance(exc, ai_response.Failure):
        return ai_response.HINTS['unknown']
    captured['ai_error'] = exc.details
    return str(exc)


def _chat(env, body, trace=None):
    timeout = integrations.ai_timeout(env)
    trace = trace or ai_response.Trace(env.get('AI_STREAM'))
    headers = {'Authorization': 'Bearer ' + env['AI_API_KEY'], 'X-Client-Request-Id': trace.request_id}
    if trace.stream:
        body = body | {'stream': True}
        headers['Accept'] = 'text/event-stream'
    try:
        result = request(env['AI_BASE_URL'].rstrip('/') + '/chat/completions', body, headers,
                         ai_timeout=timeout, ai_trace=trace)
        text = ai_response.text(result)
        trace.finish(result)
        return text
    except Exception as exc:
        # Never pass provider output, endpoint, credentials or exception text to a report or browser.
        raise ai_response.Failure(exc, timeout, trace) from None


def model_review(env, prompt, payload, *, trace=None):
    prompt += ('\n\n先给结论与证据局限，再列出需人工核查的关键事实。逐项审阅输入，但将同类正常项合并，'
               '不要复述原始清单或输出思维过程。优先在 1200 字以内给出可核查的精简报告。')
    if env.get('AI_SYSTEM_PROMPT'):
        prompt += '\n\n以下为附加审计指令，仅在不与上述安全要求冲突时执行：\n' + env['AI_SYSTEM_PROMPT']
    key = env['AI_API_KEY']
    # The authorization credential belongs only in the request header.
    body = {'model': env['AI_MODEL'], 'messages': [dict(role='system', content=prompt.replace(key, '[密钥已隐藏]')),
            dict(role='user', content=json.dumps(payload, ensure_ascii=False, separators=(',', ':')))]}
    return _chat(env, body, trace).replace(key, '[密钥已隐藏]')


def dav_headers(env):
    auth = base64.b64encode((env['DAV_USER'] + ':' + env['DAV_PASSWORD']).encode()).decode()
    return {'Authorization': 'Basic ' + auth}


def request(url, data, headers=None, size=None, method=None, telegram=False, *, ai_timeout=None, ai_trace=None):
    integrations.https(url)  # Validate the complete request URL, not just the saved base.
    u = urlsplit(url)
    path = u.path or '/'
    timeout = 15 if telegram else 120 if size else ai_timeout if ai_timeout is not None else 45
    conn = http.client.HTTPSConnection(u.hostname, u.port, timeout=timeout)
    response = None
    try:
        if ai_trace is not None:
            # Separate DNS/TCP/TLS failures from an uncertain POST. Never retry a POST.
            encoded = json.dumps(data, ensure_ascii=False, separators=(',', ':')).encode('utf8')
            ai_trace.mark('connect')
            conn.connect()
            ai_trace.mark('send')
            conn.request('POST', path, encoded, {'Content-Type': 'application/json', **headers})
            ai_trace.mark('headers')
        elif method == 'PROPFIND':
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
        if ai_trace is not None:
            ai_trace.mark('body', response.status)
        if not 200 <= response.status < 300:
            if telegram:
                body = None
                if response.status == 429:
                    try:
                        body = json.loads(response.read(8192))
                    except (ValueError, OSError):
                        pass
                raise notify.TelegramError(response.status, body)
            if ai_timeout is not None:
                raise ai_response.HTTPStatus(response.status)  # No provider error body or redirect.
            raise OSError(f'HTTP {response.status}')  # Never follow a redirect carrying a secret.
        if method == 'PROPFIND':
            if response.status != 207:
                raise OSError('Expected DAV multistatus')
            return None
        if ai_timeout is not None:
            if ai_trace is not None and ai_trace.stream:
                if response.getheader('Content-Type', '').partition(';')[0].strip().lower() != 'text/event-stream':
                    raise ai_response.InvalidReply('stream_format')
                reply = ai_stream.read(response)
                ai_trace.mark('decode')
                return reply
            raw = response.read(2_000_001)
            if len(raw) > 2_000_000:
                raise ai_response.InvalidReply('too_large')
            if ai_trace is not None:
                ai_trace.mark('decode')
            return json.loads(raw)
        return None if size else json.loads(response.read(2_000_000))
    finally:
        try:
            if response is not None and ai_trace is not None:
                response.close()  # Includes a stream whose [DONE] preceded HTTP EOF.
        finally:
            conn.close()


def cdn_context(row, geo):
    """Summarize recorded destinations without exporting addresses, ASN or geography."""
    peers = row.get('dst')
    if geo is None or not isinstance(peers, dict) or not peers:
        return None
    # At most the Agent's 16 retained destination addresses. No per-IP network lookup.
    try:
        locations = geo.lookup(peers.keys()).get('locations', {})
        prefix = asn = 0
        for address in peers:
            entry = locations.get(address, {})
            if entry.get('cdn'):
                source = entry.get('cdn_source')
                if source in ('prefix', 'official_prefix', 'official'):
                    prefix += 1
                elif source in ('asn', 'asn_hint'):
                    asn += 1
        return {'listed_destinations': len(peers), 'observed_destinations': row.get('dst_count'),
                'official_prefix_matches': prefix, 'asn_reference_matches': asn,
                'unclassified': len(peers)-prefix-asn}
    except Exception:
        return None  # Geographic data are optional and must not prevent AI review.


_METRIC_BINDING_FIELDS = frozenset(('uuid', 'node_revision'))


def _validate_metric_binding(db, data, target):
    """Verify the ordinary audit form's selection in the evidence transaction."""
    from . import control, remote_backup

    s.require(_METRIC_BINDING_FIELDS <= data.keys(), '指标审计身份字段不完整')
    uuid = control.identity(data['uuid'])
    revision = data['node_revision']
    s.require(uuid and isinstance(revision, str) and len(revision) == 32, '指标审计身份字段无效')
    node = db.execute('SELECT * FROM nodes WHERE id=?', (s.number(data['id'], 1),)).fetchone()
    s.require(node and node['management_revision'] == revision, '节点身份已变化，请刷新后重新选择审计对象')
    ts = s.now()
    s.require(remote_backup._current(node, ts) and not remote_backup._rebind_pending(db, node, ts),
              '节点离线、数据过期或正在重新绑定')
    rows = json.loads(node['snapshot'])
    matches = [row for row in rows if control.target_of(row) == target]
    s.require(len(matches) == 1 and matches[0].get('uuid') == uuid and
              sum(row.get('uuid') == uuid for row in rows) == 1 and matches[0]['status'] == 'Running',
              '实例身份已变化、不唯一或当前未运行，请刷新后重新选择审计对象')


def evidence(db, node_id, target, level, geo=None):
    s.require(level in LEVELS)
    node = db.execute('SELECT * FROM nodes WHERE id=?', (s.number(node_id),)).fetchone()
    current = s.now()
    s.require(node and s.online(node, current), '请先等待节点上线')
    row = next((r for r in json.loads(node['snapshot']) if r['project'] + '/' + r['name'] == target), None)
    s.require(row and row['status'] == 'Running', '仅支持运行中的容器')
    metrics = {k: row[k] for k in s.METRICS if row.get(k) is not None}
    s.require(metrics or level == 'process', '暂未取得指标')
    window = LEVELS[level]
    payload = {'current': metrics, 'window_seconds': window}
    if row.get('subnet_scan') is not None:
        payload['subnet_scan'] = s.clean_subnet_scan(row['subnet_scan'])
    context = cdn_context(row, geo)
    if context is not None:
        payload['dst_cdn_context'] = context
    if window:
        buckets, peak = {}, None
        skipped_identity = 0
        start, end, _ = rollups.instance_window(db, node_id, window, current)
        payload['window_seconds'] = end - start
        packed = 0
        for sample in rollups.instance_rows(db, node_id, node['host_epoch'], target, start, end):
            ts, raw = sample['ts'], sample['metrics']
            observation = json.loads(raw)
            compact = bool(sample['step'])
            same_identity = observation.get('uuid') == row.get('uuid')
            if ts < start or sample['last_ts'] >= end:
                if same_identity:
                    payload['partial_rollup'] = True
                continue
            if not same_identity:
                skipped_identity += observation['count'] if compact else 1
                continue
            # Age >= 1h means the hourly view is always raw. All chosen steps
            # divide the day view's UTC hour exactly, including after rule changes.
            bucket = buckets.setdefault(ts // (300 if level == 'hour' else 3600), {})
            if observation.get('subnet_scan') is not None:
                scan = s.clean_subnet_scan(observation['subnet_scan'])
                if peak is None or s.subnet_scan_rank(scan) > s.subnet_scan_rank(peak):
                    peak = scan
            if compact:
                packed += observation['count']
            for k, v in (observation['stats'] if compact else observation).items():
                if k not in s.METRICS or not compact and type(v) not in (float, int):
                    continue
                count, total, high = (v[0], v[1], v[3]) if compact else (1, v, v)
                acc = bucket.setdefault(k, [0, 0, 0])
                acc[0] += total
                acc[1] += count
                acc[2] = max(acc[2], high)
        if packed:
            payload['rollup_samples'] = packed
        if skipped_identity:
            payload['identity_excluded_samples'] = skipped_identity
        if peak is not None:
            payload['subnet_scan_peak'] = peak
        if buckets:
            payload['series'] = [{'bucket': i - min(buckets),
                                  'mean_max_count': {k: [round(a/n, 2), m, n] for k, (a, n, m) in b.items()}}
                                 for i, b in buckets.items()]
            payload['bucket_seconds'] = 300 if level == 'hour' else 3600
    return node['name'], payload


def telegram_digest(db, days, ts, tone):
    """Read only aggregates; never select names, event details or queue bodies."""
    start = ts - days * 86400
    events = db.execute('''
        SELECT count(CASE WHEN first>=? AND first<? THEN 1 END) AS started,
               count(CASE WHEN ended>=? AND ended<? THEN 1 END) AS ended,
               count(CASE WHEN ended IS NULL THEN 1 END) AS active,
               count(CASE WHEN ended IS NULL AND ack IS NULL THEN 1 END) AS unacked
        FROM events
    ''', (start, ts, start, ts)).fetchone()

    nodes = dict(online=0, offline=0, missing=0)
    for node in db.execute('SELECT seen,interval FROM nodes'):
        seen = node['seen']
        state = 'missing' if not seen or seen > ts else 'online' if s.online(node, ts) else 'offline'
        nodes[state] += 1

    # Prefer the automatic case when retained (including after restore); fall
    # back to the command record if the case is gone. Count each action once.
    # Without a receipt only known non-dispatch can rule out execution. The
    # cancellation codes below are the first-delivery gates in abuse.guard_queued.
    rows = db.execute('''
        WITH actions AS (
            SELECT 'auto' AS source,a.status,a.error,
                   CASE WHEN a.status='suppressed' THEN a.created ELSE a.finished END AS recorded,
                   CASE WHEN c.id IS NOT NULL THEN c.delivered IS NOT NULL END AS dispatched
            FROM abuse_cases a LEFT JOIN commands c ON c.id=a.id AND c.action='auto_ban'
            UNION ALL
            SELECT CASE WHEN c.action='auto_ban' THEN 'auto' ELSE 'manual' END,
                   c.status,c.error,c.finished,c.delivered IS NOT NULL
            FROM commands c WHERE c.action IN ('auto_ban','ban','unban')
              AND (c.action<>'auto_ban' OR NOT EXISTS (SELECT 1 FROM abuse_cases a WHERE a.id=c.id))
        ), outcomes AS (
            SELECT source, CASE
                WHEN status='suppressed' OR (source='auto' AND status='cancelled'
                    AND dispatched IS NOT TRUE AND error IN ('shared_anomaly','auto_action_unresolved',
                        'node_action_spacing','node_daily_budget','fleet_action_budget','auto_case_unresolved')) THEN 'suppressed'
                WHEN source='auto' AND status='cancelled' AND dispatched IS NOT TRUE
                    AND error IN ('maintenance_hold','observation_coverage') THEN 'not_run'
                WHEN status='succeeded' THEN 'succeeded'
                WHEN status='failed' THEN 'failed'
                WHEN error='result_missing' OR dispatched IS NOT FALSE THEN 'uncertain'
                ELSE 'not_run' END AS outcome
            FROM actions WHERE recorded>=? AND recorded<?
              AND status IN ('suppressed','succeeded','failed','expired','cancelled')
        )
        SELECT source,outcome,count(*) AS total FROM outcomes GROUP BY source,outcome
    ''', (start, ts))
    actions = {'auto': {}, 'manual': {}}
    for row in rows:
        actions[row['source']][row['outcome']] = row['total']

    queue = db.execute('SELECT count(*) FROM outbox').fetchone()[0]
    settings = {row['key']: row['value'] for row in db.execute(
        "SELECT key,value FROM kv WHERE key IN ('event_days','tg_expired_count','tg_suppressed_count')")}
    retention = settings.get('event_days', s.RULES['event_days'][0])
    return notify.digest(days, start, ts, events, nodes, actions, queue,
                         settings.get('tg_expired_count'), retention, tone,
                         suppressed=settings.get('tg_suppressed_count'))


def queue_telegram_digests(db, cfg, ts, tone):
    today = ts // 86400
    # Manual release clears the outbox cutoff, but a digest scheduled before
    # that release is still a missed slot and must not be replayed.
    muted_until = max(cfg.get('mute', 0), cfg.get('tg_unmuted_at', 0))
    for key, days in TG_DIGEST_WINDOWS.items():
        minute = cfg.get(key, -1)
        if not 0 <= minute <= 1439:
            continue
        day = today if days == 1 else today - (today + 3) % 7  # Monday UTC
        slot = day * 86400 + minute * 60
        if slot > ts:
            day -= days
            slot -= days * 86400
        marker = key + '_day'
        if ts - slot >= TG_DIGEST_GRACE or cfg.get(marker, -1) >= day:
            continue
        # Commit the marker with the optional enqueue, including a deliberately
        # suppressed slot. A lag or restart must not replay a missed digest.
        s.put(db, marker, day)
        if muted_until > slot:
            continue
        body = telegram_digest(db, days, ts, tone)
        db.execute('INSERT INTO outbox(ts,body,kind) VALUES(?,?,?)', (slot, body, key))


def telegram_command(db, message, allowed, tone='cat'):
    if not isinstance(message, dict):
        return None
    chat, sender = message.get('chat'), message.get('from')
    if (not isinstance(chat, dict) or not isinstance(sender, dict) or
            chat.get('type') != 'private' or chat.get('id') != allowed or sender.get('id') != allowed):
        return None
    text = message.get('text')
    if not isinstance(text, str) or not text.startswith('/'):
        return None
    parts = text.split()
    if not parts:
        return None
    cmd = parts[0].split('@', 1)[0].lower()
    ts = s.now()

    def say(text):
        return notify.voice(text, tone)

    def usage(text):
        return say('用法：' + text + '。输入 /help 查看命令。')

    if cmd in ('/help', '/start'):
        return notify.help_text(tone)
    if cmd == '/digest':
        if len(parts) > 2 or (len(parts) == 2 and parts[1] not in ('1', '7')):
            return usage('/digest [1|7]（天，默认 1）')
        return telegram_digest(db, int(parts[1]) if len(parts) == 2 else 1, ts, tone)
    if cmd in ('/status', '/unmute') and len(parts) != 1:
        return usage(cmd)
    if cmd == '/status':
        nodes = s.records(db, 'SELECT seen,interval FROM nodes')
        counts = db.execute('SELECT count(*) AS total,count(*)-count(ack) AS unacked FROM events WHERE ended IS NULL').fetchone()
        count, unacked = counts[0], counts[1]
        cfg = s.settings(db)
        mute = cfg.get('mute', 0)
        state = ('静音至 ' + notify.timestamp(mute) if mute > ts else
                 '夜间静默（关键结果仍正常推送）' if telegram_quiet(cfg, ts) else '正常推送')
        pending = db.execute('SELECT count(*) FROM outbox').fetchone()[0]
        expired = notify.count_text(cfg.get('tg_expired_count'))
        suppressed = notify.count_text(cfg.get('tg_suppressed_count'))
        return say('值班总览') + (f'\n节点在线：{sum(s.online(n,ts) for n in nodes)}/{len(nodes)}'
                f'\n活动风险：{count} · 待确认已阅：{unacked}\n通知：{state}\n'
                f'待发送：{pending} · 累计过期未送达：{expired} · 累计静音清理：{suppressed}\n'
                f'时间：{notify.timestamp(ts)}\n'
                '/nodes 查看节点 · /alerts 查看风险 · /health 查看容量')
    if cmd in ('/nodes', '/alerts', '/health'):
        try:
            if len(parts) > 2:
                raise ValueError
            page = s.number(int(parts[1]), 1, 1000000) if len(parts) == 2 else 1
        except ValueError:
            return usage(cmd + ' [页码≥1]')
        if cmd == '/health':
            # Use the same sample watermark as the dashboard; never request a new
            # observation or accidentally display a superseded host snapshot.
            nodes = s.records(db, 'SELECT n.id,n.name,n.seen,n.sampled,n.interval,h.metrics '
                              'FROM nodes n LEFT JOIN host_snapshot h ON h.node=n.id '
                              'AND h.sampled=n.sampled ORDER BY n.id')
            for node in nodes:
                host = json.loads(node.pop('metrics') or '{}')
                node.update(online=s.online(node, ts), storage=host.get('storage'))
            queue = db.execute('SELECT count(*) AS pending,min(ts) AS oldest FROM outbox').fetchone()
            return notify.health(nodes, queue['pending'], queue['oldest'], ts, page, tone)
        size = 15 if cmd == '/nodes' else 5
        offset = (page - 1) * size
        if cmd == '/nodes':
            total = db.execute('SELECT count(*) FROM nodes').fetchone()[0]
            rows = s.records(db, 'SELECT id,name,seen,interval FROM nodes ORDER BY id LIMIT ? OFFSET ?', (size,offset))
            entries = [f"#{r['id']} {'在线' if s.online(r,ts) else '离线'} · {r['name']}\n"
                       f"最近心跳：{notify.timestamp(r['seen'])} · 间隔 {r['interval']} 秒" for r in rows]
            title = '节点清单' if total else '暂无节点'
        else:
            total = db.execute('SELECT count(*) FROM events WHERE ended IS NULL').fetchone()[0]
            rows = s.records(db, 'SELECT id,host,target,detail,severity,first,last,hits,ack FROM events '
                             'WHERE ended IS NULL ORDER BY last DESC,id DESC LIMIT ? OFFSET ?', (size,offset))
            entries = [f"【风险：{r['severity']}】#{r['id']} · {'已确认已阅' if r['ack'] is not None else '待确认已阅'}\n"
                       f"{r['host']} / {r['target'] or '节点'}\n{r['detail']}\n"
                       f"首次 {notify.timestamp(r['first'])} · 最近 {notify.timestamp(r['last'])} · {r['hits']} 次"
                       + (f"\n/ack {r['id']} 确认已阅" if r['ack'] is None else '') for r in rows]
            title = '活动风险（非违规结论）' if total else '无活动告警'
        pages = max(1, (total + size - 1) // size)
        if page > pages:
            return say(f'该页不存在，共 {pages} 页。输入 {cmd} 1 返回首页。')
        footer = '\n' + (f'{cmd} {page+1} 下一页 · ' if page < pages else '') + '/status 返回总览'
        return say(f'{title} · 共 {total} 条 · {page}/{pages} 页') + '\n\n' + '\n\n'.join(
            notify.fit(entry, 700 if cmd == '/alerts' else 240) for entry in entries) + footer
    if cmd == '/ack':
        try:
            if len(parts) != 2:
                raise ValueError
            ident = s.number(int(parts[1].removeprefix('#')), 1)
        except ValueError:
            return usage('/ack 编号')
        row = db.execute('SELECT ack,ended,node,host,target FROM events WHERE id=?', (ident,)).fetchone()
        if not row or row['ended'] is not None:
            return say(f'事件 #{ident} 不存在或已结束；请用 /alerts 查看活动风险。')
        if row['ack'] is not None:
            return say(f'事件 #{ident} 此前已确认已阅，风险状态不变。')
        s.acknowledge(db, ident, 'TG')
        operations.record(db, ts, 'telegram', 'tg/ack', node=row['node'], node_name=row['host'], target=row['target'])
        return say(f'事件 #{ident} 已确认已阅；风险仍在监测，不代表违规确认或恢复。')
    if cmd == '/mute':
        try:
            if len(parts) != 2:
                raise ValueError
            minutes = s.number(int(parts[1]), 1, 1440)
        except ValueError:
            return usage('/mute 分钟（1–1440）')
        until = ts + minutes * 60
        s.expire_outbox(db, ts)  # Account for any timeouts before this mute starts.
        s.put(db, 'mute', until)
        s.expire_outbox(db, ts)
        s.log(db, f'TG 通知静音 {minutes} 分钟')
        operations.record(db, ts, 'telegram', 'tg/mute')
        return say(f'通知静音 {minutes} 分钟，至 {notify.timestamp(until)}。\n监测继续；静音期间告警不补发，/unmute 可提前恢复。')
    if cmd == '/unmute':
        if s.settings(db).get('mute', 0) > ts:
            # Drain muted rows before allowing a producer to enqueue again,
            # even if both transactions use the same wall-clock second.
            s.expire_outbox(db, ts)
            s.put(db, 'mute', 0)
            s.put(db, 'tg_unmuted_at', ts)
            s.log(db, 'TG 已恢复通知')
            operations.record(db, ts, 'telegram', 'tg/unmute')
            return say('已恢复通知，仅推送新的告警。/alerts 可查看当前风险。')
        return say('通知已处于恢复状态，无需重复操作。/alerts 可查看当前风险。')
    return say('暂不支持该命令，输入 /help 查看可用命令。')


class Services:
    def __init__(self, path, env=None, geo=None):
        self.geo = geo
        self.path = Path(path) if path is not None else None
        source = os.environ if env is None else env
        self.file = source.get('INTEGRATIONS_FILE')
        self.env = integrations.load(self.file, source)
        self.config_lock = threading.Lock()
        self.backup_lock = threading.Lock()
        self.dav_verify_lock = threading.Lock()
        self.ai_lock = threading.Lock()
        self.audit_jobs = ai_jobs.Jobs(self.path)
        self.tg_tone = 'plain' if self.env.get('TG_TONE', source.get('TG_TONE')) == 'plain' else 'cat'
        if 'TG_TONE' not in self.env and source.get('TG_TONE') in ('cat','plain'):
            self.env['TG_TONE'] = self.tg_tone
        self.tg_lock = threading.Lock()
        self.tg_identity = None
        self.tg_generation = 0
        self.tg_reply = None
        self.tg_delivered = []
        self.tg_poll_after = self.tg_send_after = 0
        if self.enabled['tg']:
            s.number(int(self.env['TG_USER_ID']), 1)

    @property
    def enabled(self):
        env = self.env
        return {k: integrations.ai_ready(env) if k == 'ai' else all(env.get(field) for field in keys)
                for k, keys in integrations.FIELDS.items()}

    def configure(self, data):
        group, action = data.get('service'), data.get('action')
        if group == 'dav' and action == 'verify':
            s.require(set(data) == {'service', 'action', 'confirm', 'fields'} and data['confirm'] == 'verify-dav',
                      '请确认创建并回读临时测试文件')
            fields = integrations.proposed(self.env, group, data['fields'], action)
            s.require(self.dav_verify_lock.acquire(blocking=False), '正在验证 WebDAV，请稍后再试')
            try:
                return webdav_check.verify(fields['DAV_URL'], dav_headers(fields))
            finally:
                self.dav_verify_lock.release()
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
            tg_changed = group == 'tg' and any(updated.get(k) != self.env.get(k) for k in integrations.FIELDS['tg'])
            with s.connect(self.path, True) as db:
                if tg_changed:
                    s.put(db, 'offset', 0)
                    db.execute('DELETE FROM outbox')
                    if s.settings(db).get(TG_THRESHOLD):
                        db.execute('DELETE FROM tg_capacity_breaches')
                disabled = action == 'disable' or (group == 'ai' and not integrations.ai_enabled(updated))
                s.log(db, ('禁用' if disabled else '更新') + '外部服务 · ' + integrations.NAMES[group])
                integrations.save(self.file, updated)
            if tg_changed:
                self.tg_generation += 1
            self.env = updated
            if group == 'tg':
                self.tg_tone = updated.get('TG_TONE', 'cat')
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
        if group == 'ai':
            trace = ai_response.Trace(fields.get('AI_STREAM'))
            _chat(fields, {'model': fields['AI_MODEL'], 'messages': [{'role': 'user', 'content': 'Reply only OK.'}]}, trace)
            return {'message': f'模型已返回文本，未发送审计数据。短测试不代表完整审计一定成功。请求号：{trace.request_id}',
                    'ai_trace': trace.snapshot()}
        try:
            if group == 'tg':
                reply = request('https://api.telegram.org/bot' + fields['TG_TOKEN'] + '/sendMessage',
                                notify.payload('【通知测试】Incus Audits · 消息通道正常（非风险告警）。', fields))
                if not reply['ok']:
                    raise ValueError
                return {'message': '已向指定私聊发送测试消息。'}
            request(fields['DAV_URL'] + '/', None, dav_headers(fields), method='PROPFIND')
            return {'message': '目录可访问。尚未验证写入权限；可选择「验证写入与回读」。'}
        except Exception:
            raise ValueError({'tg': '发送失败，请检查 Token、私聊 ID，并先向机器人发送 /start。',
                              'dav': '目录检查失败，请核对地址、账户、应用密码和 PROPFIND 权限。'}[group]) from None

    def analyze(self, data, *, background=None):
        from . import presets
        env = self.env
        s.require(integrations.ai_ready(env), '请先启用并配置模型服务')
        s.require(self.ai_lock.acquire(False), '正在生成其他审计报告，请稍后再试')
        transferred = False
        try:
            level, target = data['level'], s.text(data['target'], 257)
            preset = data.get('preset', presets.DEFAULT)
            label, _, _ = presets.select(preset)
            required = {'id', 'target', 'level'} | ({'inspection'} if level == 'process' else set())
            from . import risk_audit
            extras = {'preset'} | (risk_audit.FIELDS if 'event' in data else set())
            bound_metrics = ('event' not in data and level in ('snapshot', 'hour', 'day') and
                             bool(_METRIC_BINDING_FIELDS & data.keys()))
            if bound_metrics:
                extras |= _METRIC_BINDING_FIELDS
            s.require(set(data) - extras == required, '审计请求字段无效或缺少本次取证任务')
            captured = None
            inspection_id = data['inspection'] if level == 'process' else None
            with s.connect(self.path) as db:
                if bound_metrics:
                    _validate_metric_binding(db, data, target)
                else:
                    # Event-bound audits retain the full event guard. Requests
                    # with neither identity field keep the legacy contract.
                    risk_audit.validate(db, data)
                host, payload = evidence(db, data['id'], target, level, self.geo)
                # Bind the report to the same read snapshot as the evidence,
                # not a replacement host which may enroll during model I/O.
                source = db.execute('SELECT host_epoch FROM nodes WHERE id=?', (data['id'],)).fetchone()
                host_epoch = source['host_epoch'] if source else None
                if level == 'process':
                    captured = process_analysis.derived_evidence(inspection.for_analysis(
                        db, data['id'], target, inspection_id))
                    payload['process_snapshot'] = process_analysis.model_evidence(
                        captured, (host, *target.split('/'), env['AI_API_KEY']))
            # Release the evidence snapshot before scheduling the model call.
            # Process evidence is checked again against a fresh snapshot at send.
            trace = ai_response.Trace(env.get('AI_STREAM'))

            def execute(ticket=None):
                return self._manual_report(env, trace, data['id'], host, host_epoch, target, level, preset,
                                           label, payload, captured, ticket, inspection_id=inspection_id)

            if background is None:
                return execute()
            owner, operation = background
            receipt = self.audit_jobs.start(owner, operation | {'target': target}, level, trace, execute, self.ai_lock.release)
            transferred = True
            return receipt
        finally:
            if not transferred:
                self.ai_lock.release()

    def _manual_report(self, env, trace, node_id, host, host_epoch, target, level, preset, label, payload, captured,
                       ticket, *, inspection_id=None):
        from . import presets
        prompt = presets.apply(process_analysis.PROCESS_PROMPT if captured is not None else AI_SAFETY_PROMPT, preset)
        if inspection_id is not None:
            # Do not send or save a stale capture as a model-error report. Close
            # the read transaction before network I/O.
            with s.connect(self.path) as db:
                inspection.require_for_analysis(db, node_id, target, inspection_id)
        try:
            content = model_review(env, prompt, payload, trace=trace)
            status = 'succeeded'
        except Exception as exc:
            if captured is None:
                raise
            # A timeout may follow billing. Save evidence without replaying a POST.
            status = 'failed'
            reason = _save_ai_failure(captured, exc)
            content = ('## AI 分析未完成\n' + reason + '\n\n未生成 AI 风险判断。'
                       '\n\n**本次采集到的独立进程与网络证据已保存。** '
                       '请查看下方证据。系统不会自动重试，重新审计可能再次计费。')
        content = f"**审计重点：{label}**\n\n" + content
        diagnostic = trace.snapshot()
        if captured is not None:
            captured.update(audit_preset=preset, ai_status=status, ai_trace=diagnostic)
        with s.connect(self.path, True) as db:
            report_id = db.execute('INSERT INTO reports(ts,host,target,level,body,node,evidence,host_epoch,audit_ref) '
                                   'VALUES(?,?,?,?,?,?,?,?,?) RETURNING id',
                                   (s.now(), host, target, level, _report_body(content), node_id,
                                    json.dumps(captured, ensure_ascii=False, separators=(',', ':')) if captured is not None else None,
                                    host_epoch, ticket.report_ref if ticket else None)).fetchone()[0]
            s.log(db, f'AI 审计 · {host} · {target} · {level} · {label}' +
                  (' · 已保存证据，AI失败' if status == 'failed' else ''))
            result = dict(status=status, ai_status=status, report_id=report_id, ai_trace=diagnostic)
            if ticket is not None:
                if captured and captured.get('ai_error'):
                    result['ai_error'] = captured['ai_error']
                ticket.finish(db, result)
        return result

    def claim_auto_review(self):
        """Select one case and commit its claim before any evidence work or I/O.

        The single controller's ai_lock serializes review with manual analysis.
        A surviving running job may already have sent a request: never retry it.
        """
        now = s.now()
        cutoff = now - AUTO_REVIEW_MAX_AGE
        columns = 'a.*, n.name AS host'
        with s.connect(self.path, True) as db:
            row = db.execute(f"SELECT {columns} FROM abuse_cases a LEFT JOIN nodes n ON n.id=a.node "
                             "WHERE a.ai_status='running' ORDER BY a.finished,a.id LIMIT 1").fetchone()
            if row:
                return dict(row), 'interrupted'
            row = db.execute(f"SELECT {columns},n.host_epoch AS report_host_epoch FROM abuse_cases a JOIN commands c ON c.id=a.id "
                             "AND c.status='succeeded' LEFT JOIN nodes n ON n.id=a.node "
                             "WHERE a.status='succeeded' AND a.ai_status='pending' "
                             "AND a.finished>=? AND a.finished<=? "
                             "ORDER BY a.finished,a.id LIMIT 1", (cutoff, now)).fetchone()
            if row:
                db.execute("UPDATE abuse_cases SET ai_status='running' WHERE id=? AND ai_status='pending'",
                           (row['id'],))
                return dict(row) | {'ai_status': 'running'}, None
            # Backup/restore deliberately drops commands. Old or restored cases
            # receive a local notice, but can never cause an external call.
            row = db.execute(f"SELECT {columns} FROM abuse_cases a LEFT JOIN commands c ON c.id=a.id "
                             "AND c.status='succeeded' LEFT JOIN nodes n ON n.id=a.node "
                             "WHERE a.status='succeeded' AND a.ai_status='pending' AND "
                             "(c.id IS NULL OR a.finished IS NULL OR a.finished<? OR a.finished>?) "
                             "ORDER BY a.finished,a.id LIMIT 1", (cutoff, now)).fetchone()
            if row:
                return dict(row), 'stale'
        return None

    def finish_auto_review(self, case, captured, status, content):
        captured['ai_status'] = status
        encoded = json.dumps(captured, ensure_ascii=False, separators=(',', ':'))
        with s.connect(self.path, True) as db:
            row = db.execute('SELECT ai_status FROM abuse_cases WHERE id=?', (case['id'],)).fetchone()
            if not row or row['ai_status'] != case['ai_status']:
                return
            report_id = db.execute('INSERT INTO reports(ts,host,target,level,body,node,evidence,host_epoch) '
                                   'VALUES(?,?,?,?,?,?,?,?) RETURNING id',
                                   (s.now(), case['host'] or '未知节点', case['target'], 'auto_abuse',
                                    _report_body(content), case['node'], encoded, case.get('report_host_epoch'))).fetchone()[0]
            db.execute('UPDATE abuse_cases SET ai_status=?,ai_report=?,evidence=NULL WHERE id=?',
                       (status, report_id, case['id']))
            s.log(db, f'自动封禁复核 · {status} · 报告 #{report_id}')

    def auto_review(self):
        # A separate worker shares the manual AI lock without blocking sampling or TG.
        if not self.ai_lock.acquire(False):
            return
        try:
            claimed = self.claim_auto_review()
            if not claimed:
                return
            case, skipped = claimed
            captured = {}
            unavailable_context = False
            try:
                context = auto_context(case['context'])
            except (TypeError, ValueError):
                context = {'metrics': {}, 'reasons': []}
                unavailable_context = True
            env = self.env
            inspection_error = case['inspection_error']
            # Never transmit arbitrary diagnostic text. The controller/agent uses
            # fixed codes; unknown codes remain on the original local case only.
            if not isinstance(inspection_error, str) or inspection_error not in inspection.ERROR_CODES:
                inspection_error = 'inspection_failed' if inspection_error else None
            if case['evidence'] is not None:
                try:
                    raw = json.loads(case['evidence'])
                    inspection.encode_evidence(raw)
                    captured = process_analysis.derived_evidence(raw)
                except (TypeError, ValueError, KeyError):
                    inspection_error = 'invalid_inspection'
            scope = 'process_and_metrics' if captured else 'metrics_only'
            intro = '## 自动封禁事后复核\n自动封禁成功仅表示操作完成，聚合阈值触发不等于攻击或违规已证实。'
            if captured:
                intro += '\n\n已保存独立进程取证（覆盖与局限见证据详情）及封禁前指标。'
            else:
                intro += '\n\n**仅指标复核：没有经验证的进程证据，无法判断具体进程或证实攻击行为。**'
                if inspection_error:
                    intro += f' 取证状态：`{inspection_error}`。'
            payload = {'current': context['metrics'], 'window_seconds': 0, 'reasons': context['reasons'],
                       'review_scope': scope, 'inspection_error': inspection_error}
            if captured:
                payload['process_snapshot'] = process_analysis.model_evidence(captured, (
                    case['host'], *case['target'].split('/'), case['id'], case['uuid'],
                    case['snapshot'], env.get('AI_API_KEY')))
            captured.update(review_scope=scope, abuse_context=context, inspection_error=inspection_error)
            if skipped == 'interrupted':
                status, content = 'failed', '控制器重启或复核中断，原请求可能已发送；为避免重复调用，不会自动重试。'
            elif skipped == 'stale':
                status, content = 'unavailable', '操作记录已过期或恢复备份后不存在；不会重放历史 AI 请求。'
            elif unavailable_context:
                status, content = 'failed', '封禁前上下文不可用，未发送 AI 请求。'
            elif not integrations.ai_ready(env):
                status, content = 'unavailable', 'AI 未启用或模型配置不完整，未发送 AI 请求。'
            else:
                # Honor revocation while preparing the model input. During an
                # already-started request, finish_auto_review rechecks again.
                with s.connect(self.path) as db:
                    row = db.execute('SELECT ai_status FROM abuse_cases WHERE id=?', (case['id'],)).fetchone()
                    if not row or row['ai_status'] != 'running':
                        return
                trace = ai_response.Trace(env.get('AI_STREAM'))
                try:
                    prompt = process_analysis.PROCESS_PROMPT if scope == 'process_and_metrics' else AI_SAFETY_PROMPT
                    content = model_review(env, prompt + '\n\n' + AUTO_REVIEW_PROMPT, payload, trace=trace)
                    status = 'succeeded'
                except Exception as exc:
                    reason = _save_ai_failure(captured, exc)
                    status, content = 'failed', reason + '\n已保存本地证据，不自动重试。'
                captured['ai_trace'] = trace.snapshot()
            if status != 'succeeded':
                content = '## AI 分析未完成\n' + content + '\n请人工复核已保存的触发事实与可用证据。'
            self.finish_auto_review(case, captured, status, intro + '\n\n' + content)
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
                        # The offline fixture/preview export must not include password hashes either.
                        dest.execute('DROP TABLE IF EXISTS administrators')
                        dest.execute('DELETE FROM pairing')
                        dest.execute('DELETE FROM outbox')
                        # A restored snapshot must never replay queued container operations.
                        for table in ('commands', 'inspection_jobs', 'audit_receipts', 'abuse_observations',
                                      'backup_latest', 'maintenance_holds', 'maintenance_boundaries',
                                       'remote_backup_jobs', 'remote_backup_workers',
                                       'remote_restore_jobs', 'remote_restore_workers',
                                       'remote_archive_jobs', 'remote_archive_workers', 'remote_archive_catalog',
                                       'backup_schedules', 'backup_schedule_slots', 'data_inventory_state',
                                       'data_retention_runs', 'downsample_runs', 'tg_capacity_breaches'):
                            if dest.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name=?", (table,)).fetchone():
                                dest.execute('DELETE FROM ' + table)
                        if dest.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='abuse_policies'").fetchone():
                            dest.execute('UPDATE abuse_policies SET enabled=0,last_sampled=NULL')
                        dest.commit()
                        # Rebuild only the export: source freelist pages may
                        # still contain previously deleted credentials/jobs.
                        dest.execute('VACUUM')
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
        res = request('https://api.telegram.org/bot' + token + '/' + method, data, telegram=True)
        if not isinstance(res, dict) or res.get('ok') is not True or 'result' not in res:
            status = res.get('error_code') if isinstance(res, dict) else None
            raise notify.TelegramError(status, res)
        return res['result']

    def tg_delay(self, lane, error):
        # Retry independently: a failed getUpdates must not block outbound alerts.
        # A flood limit is shared by both directions, so pause the whole bot.
        retry = error.retry_after if isinstance(error, notify.TelegramError) else 0
        limited = isinstance(error, notify.TelegramError) and error.status == 429
        until = time.monotonic() + max(10, retry)
        if limited or lane == 'poll':
            self.tg_poll_after = max(self.tg_poll_after, until)
        if limited or lane == 'send':
            self.tg_send_after = max(self.tg_send_after, until)
        logging.warning('Telegram %s deferred', lane)  # Never log URLs, tokens or provider bodies.

    def tg_clear_delivered(self):
        if not self.tg_delivered:
            return
        with s.connect(self.path, True) as db:
            for row in self.tg_delivered:
                # IDs may be recycled after a policy removes an outbox row.
                db.execute('DELETE FROM outbox WHERE id=? AND ts=? AND kind=? AND body=?',
                           (row['id'], row['ts'], row['kind'], row['body']))
        self.tg_delivered = []

    def poll(self):
        if not self.tg_lock.acquire(False):
            return
        try:
            self.poll_telegram()
        finally:
            self.tg_lock.release()

    def poll_telegram(self):
        env = self.env
        token, user = env.get('TG_TOKEN'), env.get('TG_USER_ID')
        identity = (self.tg_generation, token, user)
        if identity != self.tg_identity:
            self.tg_identity = identity
            self.tg_reply = None
            self.tg_delivered = []
            self.tg_poll_after = self.tg_send_after = 0
        if not token or not user:
            return
        user = int(user)
        # If the previous send succeeded but DB cleanup failed, retry cleanup
        # instead of sending the confirmed batch again in this process.
        with self.config_lock:
            if env is not self.env:
                return
            self.tg_clear_delivered()
        with s.connect(self.path) as db:
            cfg = s.settings(db)
            pending = db.execute('SELECT 1 FROM outbox LIMIT 1').fetchone()
        if self.tg_reply and self.tg_reply[0] < s.now() - 300:
            self.tg_reply = None
        if self.tg_reply is None and time.monotonic() >= self.tg_poll_after:
            try:
                updates = self.telegram('getUpdates', token, offset=cfg.get('offset', 0),
                                        timeout=0 if pending else 3, limit=8, allowed_updates=['message'])
                if not isinstance(updates, list):
                    raise notify.TelegramError()
            except Exception as exc:
                self.tg_delay('poll', exc)
                updates = []
            valid = [item for item in updates if isinstance(item, dict) and
                     type(item.get('update_id')) is int and 0 <= item['update_id'] < 2**53]
            for item in sorted(valid, key=lambda item: item['update_id']):
                with self.config_lock, s.connect(self.path, True) as db:
                    if env is not self.env:
                        return
                    if item['update_id'] < s.settings(db).get('offset', 0):
                        continue  # Already committed; never repeat a command side effect.
                    msg = item.get('message')
                    date = msg.get('date') if isinstance(msg, dict) else None
                    reply = (telegram_command(db, msg, user, self.tg_tone)
                             if type(date) is int and s.now() - 300 < date <= s.now() + 60 else None)
                    s.put(db, 'offset', item['update_id'] + 1)
                if reply:
                    self.tg_reply = (s.now(), reply)
                    break  # The next offset fetch will return any remaining updates.
        if time.monotonic() < self.tg_send_after:
            return
        with self.config_lock:
            if env is not self.env:
                return
            if self.tg_reply:
                try:
                    self.telegram('sendMessage', token, **notify.payload(self.tg_reply[1], env))
                except Exception as exc:
                    self.tg_delay('send', exc)
                    return
                self.tg_reply = None
                return  # At most one bounded send per poll, prioritize command replies.
            if not pending:
                return  # Avoid a write transaction on every idle poll.
            with s.connect(self.path, True) as db:
                cfg = s.settings(db)
                ts = s.now()
                s.expire_outbox(db, ts)
                rows = s.records(db, 'SELECT * FROM outbox ORDER BY id LIMIT 8')
            if not rows:
                return
            silent = False
            if telegram_quiet(cfg, ts):
                # Telegram applies disable_notification per message. Never mix
                # critical and ordinary rows in the same quiet-hours batch.
                first_critical = notify.critical(rows[0]['kind'])
                silent = not first_critical
                for index, row in enumerate(rows[1:], 1):
                    if notify.critical(row['kind']) != first_critical:
                        rows = rows[:index]
                        break
            text, sent = notify.batch(rows, env, self.tg_tone, now=ts)
            payload = notify.payload(text, env)
            if silent:
                payload['disable_notification'] = True
            try:
                self.telegram('sendMessage', token, **payload)
            except Exception as exc:
                self.tg_delay('send', exc)
                return  # Keep unsent rows until expiry; a failure is not delivery.
            self.tg_delivered = sent
            self.tg_clear_delivered()

    def tick(self):
        with self.config_lock, s.connect(self.path, True) as db:
            s.maintain(db)
            ts = s.now()
            ai_jobs.prune(db, ts)
            backup_schedules.tick(db, ts)
            cfg = s.settings(db)
            if self.enabled['tg']:
                queue_telegram_digests(db, cfg, ts, self.tg_tone)
            if cfg.get(TG_THRESHOLD):
                prune_telegram_capacity(db)
        if self.enabled['dav'] and cfg['backup_hours'] and s.now() >= max(
                cfg.get('backup_ts', 0) + cfg['backup_hours'] * 3600, cfg.get('attempt', 0) + 900):
            with s.connect(self.path, True) as db:
                s.put(db, 'attempt', s.now())
            threading.Thread(target=self.scheduled_backup, daemon=True).start()

        # Separate transactions keep slow compression or a failed page out of live alert handling.
        downsample.maintain(self.path, ts)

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
        threading.Thread(target=run, args=(self.auto_review, 5), daemon=True, name='auto-abuse-review').start()
