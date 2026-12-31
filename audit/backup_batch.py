"""Create staggered UTC backup plans inside the controller's write transaction."""
from . import backup_schedules, control, operations, store as s


_FIELDS = {'node', 'node_revision', 'targets', 'cadence', 'weekday', 'hour', 'minute',
           'window_minutes', 'spacing_minutes', 'enabled', 'confirm'}
_TARGET_FIELDS = {'target', 'uuid', 'allow_stop'}


def _requests(data):
    s.require(type(data) is dict and data.keys() == _FIELDS, '批量计划参数不正确')
    targets = data['targets']
    s.require(type(targets) is list and 1 <= len(targets) <= 20, '每次请选择 1 至 20 个容器')
    confirm = f'创建 {len(targets)} 个计划'
    s.require(data['confirm'] == confirm, f'请输入“{confirm}”确认')
    node = s.number(data['node'], 1)
    start = s.number(data['hour'], 0, 23) * 60 + s.number(data['minute'], 0, 59)
    window = s.number(data['window_minutes'], 1, 60)
    spacing = data['spacing_minutes']
    s.require(type(spacing) is int and 1 <= spacing <= 1440, '错开间隔须为 1 至 1440 分钟的整数')
    s.require(spacing >= window, '错开间隔不能小于备份窗口')
    span = (len(targets) - 1) * spacing
    s.require(start + span < 1440, '各计划开始时间不能跨 UTC 日')
    s.require(data['cadence'] != 'daily' or span + window <= 1440, '最后一个窗口与次日首个窗口重叠')

    names, uuids, requests = set(), set(), []
    for index, item in enumerate(targets):
        s.require(type(item) is dict and item.keys() == _TARGET_FIELDS, '容器参数不正确')
        target = s.text(item['target'], 257)
        uuid = control.identity(item['uuid'])
        s.require(uuid, '容器 UUID 无效')
        s.require(target not in names and uuid not in uuids, '容器名称或 UUID 重复')
        names.add(target)
        uuids.add(uuid)
        hour, minute = divmod(start + index * spacing, 60)
        requests.append(dict(action='create', node=node, target=target, uuid=uuid, confirm=target,
                             cadence=data['cadence'], weekday=data['weekday'], hour=hour, minute=minute,
                             window_minutes=window, enabled=data['enabled'], allow_stop=item['allow_stop']))
    return requests, names, uuids


def configure(db, data, *, actor):
    """Create only; the normal scheduler remains responsible for dispatch."""
    owner = backup_schedules._actor(db, actor)['username']
    requests, names, uuids = _requests(data)
    node = db.execute('SELECT name,hash,management_revision FROM nodes WHERE id=?', (data['node'],)).fetchone()
    s.require(node and node['management_revision'] and data['node_revision'] == node['management_revision'],
              '节点配置或绑定已变更，请刷新后重试')
    total = db.execute('SELECT COUNT(*) FROM backup_schedules').fetchone()[0]
    s.require(total + len(requests) <= backup_schedules.MAX_PLANS,
              f'最多允许 {backup_schedules.MAX_PLANS} 个业务备份计划')
    existing = db.execute('SELECT target,uuid FROM backup_schedules WHERE node=? AND node_hash=?',
                          (data['node'], node['hash'])).fetchall()
    s.require(not any(row['target'] in names or row['uuid'] in uuids for row in existing),
              '所选容器已有备份计划')

    # The caller may catch a failure and still commit unrelated work.
    plans = []
    db.execute('SAVEPOINT backup_batch')
    try:
        for request in requests:
            plan = backup_schedules.configure(db, request, actor=owner)['plan']
            operations.record(db, plan['created'], owner, 'backup/schedule', node=plan['node'],
                              node_name=node['name'], target=plan['target'])
            plans.append(plan)
    except BaseException:
        db.execute('ROLLBACK TO SAVEPOINT backup_batch')
        raise
    finally:
        db.execute('RELEASE SAVEPOINT backup_batch')
    return dict(ok=True, plans=plans)
