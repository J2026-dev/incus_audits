"""Read-only WebDAV archive notices. The caller owns the write transaction.

Persist the returned level per pairing and business destination in the same
transaction. Only pass local display labels and accepted, fresh observations;
never pass a DAV response, job, artifact, endpoint or error message here.
"""
import re

from . import notify


# Opt out together with backup results, but never impersonate a backup outcome
# or bypass quiet hours. The generic notify.alert route adds the event time.
PREFIX = notify.BACKUP_RESULT + 'archive:'
_CAPACITY = (('recovered', '容量已恢复（用量低于 80%）'),
             ('warning', '容量预警（用量达到 85%）'),
             ('critical', '容量临界（用量达到 95%）'))
_VERIFICATION = {
    'missing': '未找到归档。请核对归档目录和保留记录。',
    'mismatch': '归档大小或内容校验不一致。请先核查，不要直接用于恢复。',
    'failed': '回读未完成，无法确认归档完整性。请检查连接和读取权限。',
}
_NODE = re.compile(r'[\w .()（）·-]{1,48}')
_NAME = r'[A-Za-z0-9][A-Za-z0-9_.-]{0,127}'
_TARGET = re.compile(rf'(?:{_NAME}/)?{_NAME}')
_PRIVATE = re.compile(r'ia-backup-|[a-f0-9]{64}|www\.|\b(?:basic|bearer|password|token) ', re.I)


def _label(value, *, target=False):
    # Reject the whole field before truncation: a partial digest is still private.
    pattern = _TARGET if target else _NODE
    if (type(value) is not str or not pattern.fullmatch(value) or not value.strip() or
            _PRIVATE.search(value)):
        return '（标签已隐藏）'
    return notify.inline_label(value, 257 if target else 48)


def _enabled(db):
    row = db.execute('SELECT value FROM kv WHERE key=?', (notify.BACKUP_ENABLED,)).fetchone()
    return row is not None and row[0] == 1


def _enqueue(db, ts, kind, body):
    if type(ts) is not int or not 0 <= ts <= 253402300799:
        raise ValueError('invalid_archive_alert_time')
    db.execute('INSERT INTO outbox(ts,body,kind) VALUES(?,?,?)', (ts, body, PREFIX + kind))


def _bytes(value):
    return type(value) is int and 0 <= value < 2**63


def capacity(db, *, node_name, used, available, previous, ts) -> int:
    """Enter at 85/95%, leave below 80/90%. Only upgrades and full recovery enqueue."""
    if not _enabled(db):
        return 0  # Re-arm even if the next enabled sample is still high.
    if type(previous) is not int or previous not in (0, 1, 2):
        raise ValueError('invalid_archive_alert_level')
    if not _bytes(available):
        return previous
    if available == 0:
        level = 2  # Explicit exhaustion is meaningful even with unknown usage or 0/0.
        detail = '可用：0 字节'
    elif not _bytes(used):
        return previous
    else:
        # Integer arithmetic: neither threshold comparisons nor display round up.
        tenths = used * 1000 // (used + available)
        if tenths >= (900 if previous == 2 else 950):
            level = 2
        elif tenths >= (800 if previous else 850):
            level = 1
        else:
            level = 0
        detail = f'已用：{tenths // 10}.{tenths % 10}%（{used:,} 字节） · 可用：{available:,} 字节'
    if level > previous or (level == 0 and previous):
        kind, title = _CAPACITY[level]
        if available == 0:
            title = '容量临界（可用空间已耗尽）'
        _enqueue(db, ts, 'capacity:' + kind,
                 f'【WebDAV 归档目录】{title}\n节点：{_label(node_name)}\n{detail}')
    return level


def verification(db, *, node_name, target, result, ts) -> None:
    """Queue one accepted verification anomaly; the caller deduplicates job receipts."""
    if type(result) is not str or result not in _VERIFICATION or not _enabled(db):
        return
    _enqueue(db, ts, 'verification:' + result,
             f'【WebDAV 归档回读】{_VERIFICATION[result]}\n'
             f'节点：{_label(node_name)} · 实例：{_label(target, target=True)}')
