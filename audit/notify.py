"""Plain-text Telegram presentation, independent of audit storage and transport."""
import datetime as dt
import re
import unicodedata

LIMIT = 4096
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
                    '/ack 编号 — 确认已阅（不关闭风险）\n/mute 分钟 — 暂停推送（1–1440）\n'
                    '/unmute — 恢复推送\n/help 或 /start — 命令帮助')


def alert(row, tone="cat"):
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
