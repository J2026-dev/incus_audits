"""Read-only, bounded system health projection; no probes or maintenance."""
import math
import re
import sqlite3

from . import notify, store as s


NODE_LIMIT = 200
MAX_NUMBER = 2**53 - 1
GEO_MAX_AGE = 48 * 3600


def _number(value, minimum=0):
    return value if type(value) is int and minimum <= value <= MAX_NUMBER else None


def _stamp(value):
    return _number(value, 1)


def _mapping(value):
    return value if isinstance(value, dict) else {}


def _state(states):
    if 'warn' in states:
        return 'warn'
    if 'unknown' in states:
        return 'unknown'
    return 'ok'


def _check(ident, label, status, summary, details):
    return dict(id=ident, label=label, status=status, summary=summary, details=details)


def _lock(services, name):
    try:
        value = getattr(services, name).locked()
        return value if type(value) is bool else None
    except Exception:
        return None


def _lock_text(value):
    if value is None:
        return '本进程锁状态未知；未验证后台任务存活。'
    if value:
        return '本进程锁忙；未验证后台任务存活。'
    return '本进程锁空闲；未验证后台任务存活。'


class _Reader:
    def __init__(self, db):
        self.db = db
        self.failed = False

    def one(self, sql):
        try:
            return self.db.execute(sql).fetchone()
        except Exception:
            self.failed = True
            return None

    def rows(self, sql):
        try:
            return list(self.db.execute(sql))
        except Exception:
            self.failed = True
            return None


def _node(row, now):
    seen, sampled = _stamp(row['seen']), _stamp(row['sampled'])
    interval = _number(row['interval'], 1)
    online = s.online(dict(seen=seen, interval=interval), now) if interval is not None else False
    age = now - seen if seen is not None else None
    skew = sampled - seen if sampled is not None and seen is not None else None
    if (not online or (seen is not None and seen > now) or
            (sampled is not None and sampled > now) or (skew is not None and abs(skew) > 90)):
        status = 'warn'
    elif seen is None or sampled is None or interval is None:
        status = 'unknown'
    else:
        status = 'ok'
    name = row['name']
    if type(name) is not str or not name.isprintable() or not 0 < len(name) <= 48:
        name = '未命名节点'
    return dict(id=_number(row['id'], 1), name=name, online=online, seen=seen,
                sampled=sampled, interval=interval, heartbeat_age=age, clock_skew=skew, status=status)


def _time_detail(label, value, now):
    value = _stamp(value)
    if value is None:
        return 'warn', label + '时间缺失。'
    if value > now:
        return 'warn', label + f'时间在未来：{value}。'
    if now - value > GEO_MAX_AGE:
        return 'warn', label + f'已超过 48 小时：{now - value} 秒。'
    return 'ok', label + f'距今 {now - value} 秒。'


def _geodb(geo, now):
    try:
        databases = _mapping(_mapping(geo.lookup(set())).get('databases'))
    except Exception:
        databases = {}
    states, details = [], []
    for key, label in (('city', '城市库'), ('asn', '自治系统库')):
        if not isinstance(databases.get(key), dict):
            states.append('unknown')
            details.append(label + '未加载，状态未知。')
            continue
        entry = databases[key]
        state, text = _time_detail(label + '检查', entry.get('checked'), now)
        states.append(state)
        details.append(text)
        edition = entry.get('edition')
        if type(edition) is str and re.fullmatch(r'[0-9]{4}-[0-9]{2}', edition):
            year, month = int(edition[:4]), int(edition[5:])
            if 1 <= year <= 9999 and 1 <= month <= 12:
                details.append(label + f'版本月份：{year} 年 {month} 月。')
                continue
        details.append(label + '版本月份未知；未据此判断版本发布失败。')
    providers = _mapping(_mapping(databases.get('cdn')).get('providers'))
    for key, label in (('cloudflare', 'Cloudflare 网段库'), ('fastly', 'Fastly 网段库'),
                       ('cloudfront', 'CloudFront 网段库')):
        entry = _mapping(providers.get(key))
        count = _number(entry.get('prefixes'))
        if not entry or count is None or count == 0:
            states.append('unknown')
            details.append(label + '网段未就绪，状态未知。')
        else:
            details.append(label + f'前缀数：{count}。')
        state, text = _time_detail(label + '检查', entry.get('checked'), now)
        states.append(state)
        details.append(text)
    region = _mapping(databases.get('ip2region'))
    for key, label in (('ipv4', '区域参考库（地址族 4）'), ('ipv6', '区域参考库（地址族 6）')):
        entry = _mapping(region.get(key))
        if entry.get('ready') is not True:
            states.append('unknown')
            details.append(label + '未就绪，状态未知。')
        state, text = _time_detail(label + '检查', entry.get('checked'), now)
        states.append(state)
        details.append(text)
        updated = _stamp(entry.get('updated'))
        if updated is None or updated > now:
            states.append('warn')
            details.append(label + ('文件更新时间缺失。' if updated is None else '文件更新时间在未来。'))
        else:
            details.append(label + f'文件更新距今 {now - updated} 秒；上游未变更时每日检查不会更新文件时间。')
    status = _state(states) if databases else 'unknown'
    summary = {'ok': '已加载库的元信息在时效范围内。', 'warn': '地理库元信息存在缺失或时间异常。',
               'unknown': '部分或全部地理库未就绪，状态未知。'}[status]
    return _check('geodb', '地理库', status, summary, details)


def _notifications(queue, cfg, configured, lock, now):
    details = [_lock_text(lock), '队列记录不等于送达记录；本次不清理过期消息。']
    count = _number(queue['pending']) if queue is not None else None
    oldest = _stamp(queue['oldest']) if queue is not None else None
    status = 'unknown' if configured is None else 'ok' if configured else 'disabled'
    details.append('通知配置就绪；未测试连接或送达。' if configured else
                   '通知未配置；未验证送达。' if configured is False else '通知配置状态未知。')
    if count is None:
        status = 'unknown'
        details.append('待发送数量未知。')
    else:
        details.append(f'待发送数量：{count}。')
        if count:
            status = 'warn'
            details.append('最早入队时间缺失。' if oldest is None else
                           f'最早入队时间在未来：{oldest}。' if oldest > now else
                           f'最早入队距今 {now - oldest} 秒。')
    details.append(f"累计过期未送达：{notify.count_text(cfg.get('tg_expired_count'))}。")
    details.append(f"累计静音清理：{notify.count_text(cfg.get('tg_suppressed_count'))}。")
    mute = _number(cfg.get('mute'))
    if mute is None:
        details.append('静音截止时间未记录。')
    elif mute > now:
        details.append(f'静音截止时间：{mute}；剩余 {mute - now} 秒。')
        if status == 'ok':
            status = 'warn'
    else:
        details.append('当前无有效静音记录。')
    return _check('notifications', '通知', status,
                  {'ok': '通知配置就绪，未验证送达。', 'warn': '通知有积压、静音或时间异常。',
                   'unknown': '通知状态存在未知项。', 'disabled': '通知未配置。'}[status], details)


def _integrations(enabled, lock):
    details, states = [_lock_text(lock)], []
    for key, label in (('ai', '模型服务'), ('dav', '主控归档服务')):
        value = enabled.get(key)
        states.append(value)
        details.append(label + ('配置就绪；未测试连接。' if value is True else
                               '未配置。' if value is False else '配置状态未知。'))
    status = 'unknown' if None in states else 'disabled' if not any(states) else 'ok'
    return _check('integrations', '外部集成', status, '仅展示配置就绪状态，未验证连接。', details)


def _backup(cfg, configured, lock, now, settings_known):
    details = [_lock_text(lock), '恢复验证时间未知；上传完成不等于可恢复。',
               '仅展示主控数据库归档记录。']
    status = 'disabled' if configured is False else 'unknown'
    details.append('主控归档配置就绪；未测试连接。' if configured is True else
                   '主控归档未配置。' if configured is False else '主控归档配置状态未知。')
    hours = _number(cfg.get('backup_hours', s.RULES['backup_hours'][0])) if settings_known else None
    if hours is None or hours > s.RULES['backup_hours'][2]:
        hours = None
        details.append('自动归档周期未知。')
        status = 'unknown'
    elif hours:
        details.append(f'自动归档周期：{hours} 小时。')
        if configured is False:
            status = 'warn'
    else:
        details.append('自动归档未启用。')
    uploaded, attempt = _stamp(cfg.get('backup_ts')), _stamp(cfg.get('attempt'))
    for key, value, label in (('backup_ts', uploaded, '最近上传完成'), ('attempt', attempt, '最近调度尝试')):
        if value is None:
            details.append(label + '时间未记录。')
            if key in cfg and cfg[key] not in (None, 0):
                status = 'warn'
        else:
            details.append(label + f'时间：{value}。')
            if value > now:
                status = 'warn'
                details.append(label + '时间在未来。')
    if hours and configured is True and (uploaded is None or now - uploaded > hours * 3600):
        status = 'warn'
        details.append('未记录周期内的上传完成。')
    if attempt is not None and (uploaded is None or attempt > uploaded):
        details.append('最近调度尝试后尚无上传完成记录；结果未知。')
        status = 'warn'
    if not settings_known:
        status = 'unknown'
    return _check('backup', '主控数据库归档', status,
                  '恢复能力未知；需独立恢复验证。', details)


def snapshot(db, *, services, geo, uptime_seconds=None):
    """Project existing observations only, using the caller's DB connection.

    ``online`` follows store.online, even for future heartbeats; ``status``
    independently rejects future/missing samples. Ages and clock skew are
    signed seconds. Zero timestamps become None. Node health covers only
    heartbeat/sample timing, not host resource capacity or worker liveness.
    """
    now = s.now()
    reader = _Reader(db)
    probe = reader.one('SELECT 1')
    db_details = ['只读查询成功。' if probe is not None and probe[0] == 1 else '只读查询失败。']
    if isinstance(db, sqlite3.Connection):
        pages = reader.one('PRAGMA page_count')
        size = reader.one('PRAGMA page_size')
        free = reader.one('PRAGMA freelist_count')
        pages, size, free = (_number(row[0]) if row is not None else None for row in (pages, size, free))
        if pages is not None and size and free is not None and free <= pages:
            db_details += [f'已分配容量：{pages * size} 字节。',
                           f'空闲页容量：{free * size} 字节。',
                           '容量仅为数据库页统计，不代表磁盘剩余空间。']
        else:
            db_details.append('数据库容量未知。')
    else:
        capacity = reader.one('SELECT pg_database_size(current_database())')
        capacity = _number(capacity[0]) if capacity is not None else None
        db_details.append('数据库容量未知。' if capacity is None else f'数据库容量：{capacity} 字节。')
        db_details.append('容量不代表磁盘剩余空间。')
    total_row = reader.one('SELECT count(*) FROM nodes')
    total = _number(total_row[0]) if total_row is not None else None
    rows = reader.rows('SELECT id,name,seen,sampled,interval FROM nodes ORDER BY id LIMIT 200')
    nodes = [_node(row, now) for row in rows] if rows is not None else []
    settings = reader.rows("SELECT key,value FROM kv WHERE key IN "
                           "('mute','tg_expired_count','tg_suppressed_count','backup_ts','attempt','backup_hours')")
    cfg = {row['key']: row['value'] for row in settings} if settings is not None else {}
    queue = reader.one('SELECT count(*) AS pending,min(ts) AS oldest FROM outbox')
    try:
        raw_enabled = _mapping(services.enabled)
        enabled = {key: raw_enabled.get(key) if type(raw_enabled.get(key)) is bool else None
                   for key in ('tg', 'ai', 'dav')}
    except Exception:
        enabled = {}
    controller_details = [_lock_text(_lock(services, 'config_lock')),
                          '节点状态仅反映心跳与采样时间，不包含主机容量检查。']
    if (type(uptime_seconds) in (int, float) and 0 <= uptime_seconds <= MAX_NUMBER
            and math.isfinite(uptime_seconds)):
        controller_details.append(f'本进程运行时间：{int(uptime_seconds)} 秒。')
    else:
        controller_details.append('本进程运行时间未知。')
    states = [node['status'] for node in nodes]
    if total is None or rows is None:
        states.append('unknown')
        controller_details.append('节点清单或总数读取失败。')
        if total is None:
            controller_details.append('总数字段仅为本次已读取条数，实际总数未知。')
    else:
        controller_details.append(f'登记节点数：{total}；展示节点数：{len(nodes)}。')
    truncated = total is None or rows is None or total > len(nodes)
    if truncated:
        controller_details.append('节点清单不完整；最多展示按编号排序的前 200 个节点，其余状态未知。')
        states.append('unknown')
    checks = [
        _check('controller', '主控与节点', _state(states), '已生成本进程只读快照。', controller_details),
        _check('database', '数据库', 'warn' if reader.failed or probe is None or probe[0] != 1 else
               'unknown' if '数据库容量未知。' in db_details else 'ok',
               '仅验证只读查询与数据库容量统计。', db_details),
        _notifications(queue, cfg, enabled.get('tg'), _lock(services, 'tg_lock'), now),
        _geodb(geo, now),
        _integrations(enabled, _lock(services, 'ai_lock')),
        _backup(cfg, enabled.get('dav'), _lock(services, 'backup_lock'), now, settings is not None),
    ]
    if settings is None:
        checks[2]['status'] = 'unknown' if checks[2]['status'] != 'warn' else 'warn'
        checks[2]['details'].append('通知设置读取失败。')
    if reader.failed:
        checks[1]['details'].append('部分健康数据读取失败，缺失不等于零。')
    return dict(generated_at=now, checks=checks, nodes=nodes,
                nodes_total=total if total is not None else len(nodes), nodes_truncated=truncated)
