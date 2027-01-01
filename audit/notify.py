"""Plain-text Telegram presentation, independent of audit storage and transport."""
import datetime as dt
import re
import unicodedata

LIMIT = 4096
DIGEST_GRACE = 900
POOL_CAPACITY = 'tg_pool_capacity'
BACKUP_RESULT = 'tg_backup:'
BACKUP_ENABLED = 'tg_backup_results'
TG_CAPACITY_SCHEMA = """CREATE TABLE IF NOT EXISTS tg_capacity_breaches (
    node BIGINT NOT NULL, epoch TEXT NOT NULL, pool TEXT NOT NULL, series TEXT NOT NULL,
    PRIMARY KEY(node, epoch, pool));"""
BACKUP_OUTCOMES = {
    'succeeded': ('备份成功', '已确认备份上传；不代表已验证可恢复。'),
    'failed': ('备份失败', '请在主控核查备份结果；不要假定已生成可用备份。'),
    'uncertain': ('备份结果未确认', '请核查节点、实例和备份状态，勿直接重试。'),
    'expired': ('备份未执行', '任务过期，未被领取。'),
}
EVENT = re.compile(r'^(高风险|中风险|低风险|已恢复) #(\d+) · (.+)$')
ABUSE = {
    '自动封禁成功': ('【已确认：封禁成功】', '策略操作成功，不代表违规成立；请在风险中心人工复核。'),
    '自动封禁未成功': ('【失败：自动封禁】', '请检查节点与操作结果，必要时人工处理。'),
    '自动封禁结果未确认': ('【未确认：自动封禁】', '请核对实例实际状态，勿假定已封禁。'),
}


def timestamp(value):
    if not value:
        return '暂无'
    return dt.datetime.fromtimestamp(value, dt.timezone.utc).strftime('%Y-%m-%d %H:%M:%S UTC')


def clean(value):
    # No markup mode: literal <, >, &, _, etc. are safe. Remove terminal and
    # direction controls (also prevents spoofed text and invalid surrogates).
    return ''.join(c if c == '\n' or unicodedata.category(c) not in ('Cc', 'Cf', 'Cs') else ' '
                   for c in str(value))


def units(text):
    return len(text.encode('utf-16-le')) // 2


def fit(text, limit=LIMIT):
    text = clean(text).strip()
    if units(text) <= limit:
        return text
    suffix = '\n… 内容过长，请在主控查看完整记录。'
    budget = limit - units(suffix)
    return text.encode('utf-16-le')[:max(0, budget)*2].decode('utf-16-le', 'ignore').rstrip() + suffix


def voice(text, tone='cat'):
    return '主人，' + text if tone == 'cat' else text


def help_text(tone='cat'):
    title = '主人，我是您的 Incus Audits 值班猫娘。' if tone == 'cat' else 'Incus Audits 值班助手'
    return title + ('\n/status — 总览与通知状态\n/nodes [页码] — 节点与心跳\n/alerts [页码] — 活动风险\n'
                    '/health [页码] — 节点健康与存储容量（只读快照）\n'
                    '/digest [1|7] — 风险与运维摘要（天，默认 1；按需查询）\n'
                    '/ack 编号 — 确认已阅（不关闭风险）\n/mute 分钟 — 暂停推送（1–1440）\n'
                    '/unmute — 恢复推送\n/help 或 /start — 命令帮助')


def count_text(value):
    return str(value) if type(value) is int and 0 <= value < 2**53 else '未记录'


def digest(days, start, now, events, nodes, actions, queue, expired, retention, tone, *, suppressed=None):
    def outcomes(counts):
        labels = (('succeeded', '确认成功'), ('failed', '失败回执'),
                  ('uncertain', '结果未确认'), ('not_run', '未下发已取消/过期'))
        return ' · '.join(f'{label} {counts.get(key, 0)}' for key, label in labels)

    auto = actions['auto']
    lines = [voice('风险与运维摘要（只读）', tone),
             f'近 {days} 天：[{timestamp(start)}，{timestamp(now)})（起点含，终点不含）',
             f"窗口内风险事件：开始 {events['started']} · 结束 {events['ended']}（结束不等于恢复）",
             f"当前风险事件：活动 {events['active']} · 待确认已阅 {events['unacked']}",
             f"当前节点：登记 {sum(nodes.values())} · 在线 {nodes['online']} · 离线 {nodes['offline']}"
             f" · 心跳缺失/异常 {nodes['missing']}",
             f"窗口内自动封禁：安全抑制 {auto.get('suppressed', 0)}（未执行） · {outcomes(auto)}",
             f"窗口内手动封禁/解封：{outcomes(actions['manual'])}",
             f'当前通知队列：待发送 {queue} · 累计过期未送达 {count_text(expired)}'
             f' · 累计静音清理 {count_text(suppressed)}（非窗口统计）',
             '事件和处置按留存记录计数，不是通知送达量；0 表示无匹配记录，未记录不等于 0。',
             '安全抑制按决策记录时间，其余处置按结果记录时间。',
             '风险提示与处置结果均非违规结论；失败或结果未确认时请核对实际状态。']
    if retention < days:
        lines.append(f'事件与自动处置历史配置仅保留 {retention} 天，窗口覆盖可能不完整。')
    return fit('\n'.join(lines))


# Incus pool/root observations are cached, unlike heartbeat/host capacity.
# Match the dashboard's 15-minute delayed-snapshot indicator.
HEALTH_STALE = 900
STORAGE_STATE = {'ok': '可用', 'partial': '部分可用', 'unavailable': '不可用'}
POOL_SCOPE = {'local': '本地驱动', 'shared': '共享后端', 'unknown': '归属未知'}


def health_freshness(value, now, online):
    if not value:
        return '时间缺失'
    if value > now + 30:
        return '时间异常'
    return '历史/延迟' if not online or now - value > HEALTH_STALE else '近期'


def health_time(value, now, online):
    try:
        label = timestamp(value)
    except (OverflowError, OSError, ValueError):
        return '时间异常'
    return f'{label}（{health_freshness(value, now, online)}）'


def inline_label(value, limit):
    # Keep untrusted names on one line and reserve space for the actual metrics.
    text = clean(value).replace('\n', ' ')
    if units(text) > limit:
        return text.encode('utf-16-le')[:(limit - 1)*2].decode('utf-16-le', 'ignore') + '…'
    return text


def byte_size(value):
    if value is None:
        return '未取得'
    for power, unit in reversed(list(enumerate(('KiB', 'MiB', 'GiB', 'TiB', 'PiB', 'EiB'), 1))):
        if value >= 1024**power:
            return f'{value / 1024**power:.2f} {unit}'
    return f'{value} B'


def capacity(state, used, total):
    if state != 'ok' or used is None or total is None or not 0 <= used <= total or not total:
        return '不可用（未取得容量）'
    return f'已用 {byte_size(used)} / 总量 {byte_size(total)} · 剩余 {byte_size(total-used)}（已用 {100*used/total:.1f}%）'


def health_node(node, now):
    online, storage = node['online'], node['storage']
    title = f"#{node['id']} {'在线' if online else '离线'} · {inline_label(node['name'], 120)}"
    lines = [title, f"最近心跳：{timestamp(node['seen'])} · 上报采样：{timestamp(node['sampled'])}"]
    if not storage:
        return '\n'.join(lines + ['存储：未上报（缺失不是零）'])
    at = storage['measured_at']
    lines += [f"存储：{STORAGE_STATE[storage['status']]} · Incus 采集 {health_time(at, now, online)}",
              f"系统文件系统：{capacity(storage['host_status'], storage['host_used'], storage['host_total'])}",
              f"文件系统采集：{health_time(storage['host_measured_at'], now, online)}"]
    for key, label in (('containers', '容器根盘已测（不含附加盘）'), ('logs', '实例日志已测分配')):
        state = STORAGE_STATE[storage[key + '_status']]
        lines.append(f"{label}：{byte_size(storage[key + '_bytes'])} · {state} · "
                     f"覆盖 {storage[key + '_measured']}/{storage['container_count']} 个本地容器")
    if 'logs_measured_at' in storage:
        lines.append(f"日志元数据采集：{health_time(storage['logs_measured_at'], now, online)}")
    if 'container_inventory_incomplete' in storage['limitations']:
        lines.append('容器清单不完整，覆盖仅按已知容器计。')
    pools = storage['pools']
    lines.append(f"存储池：{STORAGE_STATE[storage['pools_status']]} · 容量可用 "
                 f"{sum(p['status'] == 'ok' for p in pools)}/{len(pools)} 个已列池")
    if not pools:
        lines.append('未发现存储池' if storage['pools_status'] == 'ok' else '存储池清单或容量未取得')
    return '\n'.join(lines)


def health_pool(node, pool, now):
    return (f"#{node['id']} {'在线' if node['online'] else '离线'} · 存储池 {inline_label(pool['name'], 128)}\n"
            f"{inline_label(pool['driver'], 80)} · {POOL_SCOPE[pool['scope']]}\n"
            f"{capacity(pool['status'], pool['used'], pool['total'])}\n"
            f"Incus 采集：{health_time(node['storage']['measured_at'], now, node['online'])}")


def health(nodes, pending, oldest, now, page=1, tone='cat'):
    # Each pool is an independent observation, even when the same shared
    # backend is reported by multiple nodes. Only count observations, not bytes.
    entries = []
    online = reported = complete = partial = recent = host_available = pool_available = pool_count = 0
    for node in nodes:
        entries.append((node, None))
        online += node['online']
        storage = node['storage']
        if not storage:
            continue
        reported += 1
        complete += storage['status'] == 'ok'
        partial += storage['status'] == 'partial'
        recent += health_freshness(storage['measured_at'], now, node['online']) == '近期'
        host_available += storage['host_status'] == 'ok'
        pool_count += len(storage['pools'])
        pool_available += sum(p['status'] == 'ok' for p in storage['pools'])
        entries.extend((node, pool) for pool in storage['pools'])
    size = 5
    pages = max(1, (len(entries) + size - 1) // size)
    if page > pages:
        return voice(f'该页不存在，共 {pages} 页。输入 /health 1 返回首页。', tone)
    total = len(nodes)
    header = (voice('节点健康与容量（只读快照）', tone) + f' · {page}/{pages} 页\n'
              f'时间：{timestamp(now)}\n节点在线：{online}/{total} · 离线：{total-online}\n'
              f'存储已上报：{reported}/{total} · 未上报：{total-reported}\n'
              f'全量可用：{complete} · 部分可用：{partial} · 不可用：{reported-complete-partial}\n'
              f'Incus 近期采集：{recent}/{reported} · 历史/延迟/时间异常：{reported-recent}（离线或超过15分钟等）\n'
              f'系统文件系统容量可用：{host_available}/{total} 节点\n'
              f'存储池容量可用：{pool_available}/{pool_count} 条已列池记录（未去重）\n'
              f'TG 待发送：{pending}' + (f' · 最早入队：{timestamp(oldest)}' if pending else '') + '\n'
              '容量均为已记录值（含历史），缺失不是零；各池单列，不汇总共享或其他池容量。剩余=总量−已用，并非保证可分配量。')
    start = (page - 1) * size
    details = [fit(health_node(node, now) if pool is None else health_pool(node, pool, now), 680)
               for node, pool in entries[start:start+size]]
    footer = (f'/health {page+1} 下一页 · ' if page < pages else '') + '/status 返回总览'
    return fit('\n\n'.join([header] + (details or ['暂无节点']) + [footer]))


def pool_capacity(name, pool, threshold, observed):
    # Round down so the display cannot round an observation up to a threshold.
    tenths = pool['used'] * 1000 // pool['total']
    return (f'节点：{inline_label(name, 48)} · 存储池：{inline_label(pool["pool"], 128)}\n'
            f'驱动：{inline_label(pool["driver"], 128)} · {POOL_SCOPE[pool["scope"]]}\n'
            f'已用：{tenths // 10}.{tenths % 10}%（阈值 {threshold}%） · '
            f'{pool["used"]:,} / {pool["total"]:,} 字节\n'
            f'采集时间：{timestamp(observed)}\n仅此池的 Incus 用量；共享池可能在多个节点分别报告。')


def backup_result(name, target, error):
    detail = {'preflight': '未通过备份前置检查。', 'backup_failed': '工作端报告备份失败。'}.get(error)
    return f'节点：{inline_label(name, 48)} · 实例：{inline_label(target, 257)}' + (f'\n{detail}' if detail else '')


def critical(kind):
    return kind.startswith('abuse:') or kind in (BACKUP_RESULT + 'failed', BACKUP_RESULT + 'uncertain')


def alert(row, tone="cat"):
    if row['kind'] in ('tg_digest_daily', 'tg_digest_weekly'):
        title = '值班日报' if row['kind'] == 'tg_digest_daily' else '值班周报'
        return f'【{title}】\n{clean(row["body"])}'
    if row['kind'] == POOL_CAPACITY:
        return (f'【Incus 存储池容量】{voice("用量达到阈值", tone)}\n'
                f'{clean(row["body"])}')
    outcome = row['kind'].removeprefix(BACKUP_RESULT)
    if row['kind'].startswith(BACKUP_RESULT) and outcome in BACKUP_OUTCOMES:
        title, action = BACKUP_OUTCOMES[outcome]
        return (f'【容器备份】{voice(title, tone)}\n{clean(row["body"])}\n'
                f'结果时间：{timestamp(row["ts"])}\n{action}')
    first, _, detail = clean(row['body']).partition('\n')
    match = EVENT.fullmatch(first)
    if match and not row['kind'].startswith('abuse:'):
        severity, ident, target = match.groups()
        label = '恢复：已结束监测风险' if severity == '已恢复' else '风险：' + severity
        action = ('恢复不等于已证实安全。' if severity == '已恢复' else
                  f'阈值/监测提示，非违规结论。/ack {ident} 确认已阅')
        intro = ('主人，监测指标已恢复，仍需结合业务判断。' if severity == '已恢复' else '主人，我发现一条需要复核的风险喵。') if tone == 'cat' else ''
        return f'【{label}】#{ident}\n{intro + chr(10) if intro else ""}节点 / 实例：{target}\n时间：{timestamp(row["ts"])}\n{action}\n{detail}'
    if row['kind'].startswith('abuse:'):
        title, sep, node = first.partition(' · ')
        if sep and title in ABUSE:
            label, action = ABUSE[title]
            # Do not enrich this text from abuse_cases: policy may hide details.
            target, _, metrics = detail.partition('\n')
            intro = ({'自动封禁成功':'主人，已收到封禁成功回执。','自动封禁未成功':'主人，封禁操作未成功，请尽快检查。','自动封禁结果未确认':'主人，我还没有确认封禁结果，请核对实际状态。'}[title] if tone == 'cat' else '')
            return f'{label}\n{intro + chr(10) if intro else ""}节点：{node}\n实例：{target}\n时间：{timestamp(row["ts"])}\n{action}\n{metrics}'
    return f'【审计通知】\n{first}\n{detail}\n时间：{timestamp(row["ts"])}\n请在主控查看。'


def redact(text, env):
    secrets = [env.get(key) for key in ('TG_TOKEN', 'AI_API_KEY', 'DAV_PASSWORD')]
    for secret in sorted((v for v in secrets if isinstance(v, str) and v), key=len, reverse=True):
        text = text.replace(secret, '[已隐藏]')
    return text


def payload(text, env):
    return {'chat_id': int(env['TG_USER_ID']), 'text': fit(redact(text, env)),
            'link_preview_options': {'is_disabled': True}}


def batch(rows, env, tone="cat", now=None):
    """Fit a prefix of the live outbox into one send, without losing transitions."""
    parts, selected, seen = [], [], set()
    for row in rows:
        key = (row['kind'], row['body'], row['ts'])
        # Only de-duplicate identical event transitions, not distinct abuse cases
        # (their privacy-filtered text can legitimately be identical).
        if EVENT.match(row['body'].split('\n', 1)[0]) and key in seen and not row['kind'].startswith('abuse:'):
            selected.append(row)
            continue
        late = "【延迟送达】原始事件时间见下文。\n" if now is not None and row['ts'] < now - 900 else ""
        text = fit(redact(late + alert(row, tone), env))
        if parts and units('\n\n'.join(parts + [text])) > LIMIT:
            break
        parts.append(text)
        selected.append(row)
        seen.add(key)
    return '\n\n'.join(parts), selected


class TelegramError(OSError):
    """Transport metadata only, never retain provider descriptions or URLs."""
    def __init__(self, status=None, response=None):
        self.status = status
        params = response.get('parameters') if isinstance(response, dict) else None
        retry = params.get('retry_after') if isinstance(params, dict) else None
        self.retry_after = retry if type(retry) is int and 0 < retry <= 86400 else 0
        super().__init__('Telegram request failed')
