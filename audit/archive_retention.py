"""Read-only business archive projection over one controller detail snapshot."""
from collections import Counter, defaultdict

from . import control, remote_archive, remote_backup, store as s

DAY = 86400
CATALOG_MAX_AGE = DAY  # History retention does not guarantee freshness.
MAX_SAFE = 2**53 - 1


def _public(value):
    return value if type(value) is int and 0 <= value <= MAX_SAFE else None


def _catalog_issue(row, observed, snapshot_ts, ts):
    catalog = row['catalog']
    if catalog is None:
        return 'catalog_missing'
    if catalog.get('truncated') is True:
        return 'catalog_truncated'
    if catalog.get('truncated') is not False or not observed or observed > snapshot_ts:
        return 'catalog_invalid'
    if ts - observed > CATALOG_MAX_AGE:
        return 'catalog_stale'
    # A failed refresh can leave the previous successful catalog in listing().
    latest = row.get('latest')
    if latest is not None and type(latest) is not dict:
        return 'catalog_invalid'
    if latest and latest.get('action') == 'list' and latest.get('result') != 'listed':
        return 'catalog_unconfirmed'
    return None


def _matched(receipt, node, name):
    if (type(receipt) is not dict or _public(receipt.get('node')) != node or
            receipt.get('status') != 'succeeded' or not control.identity(receipt.get('id')) or
            not control.identity(receipt.get('uuid'))):
        return False
    target = receipt.get('target')
    if (type(target) is not str or target.count('/') != 1 or '..' in target or
            not all(remote_backup.NAME.fullmatch(part) for part in target.split('/'))):
        return False
    artifact = receipt.get('artifact')
    try:
        remote_backup._artifact(artifact)  # Same name, digest and length rules as the receipt.
    except ValueError:
        return False
    return artifact['object_name'] == name


def _verification_issue(verification, modified, snapshot_ts, ts):
    if verification is None:
        return 'verification_missing'
    if type(verification) is not dict or verification.get('result') != 'verified':
        return 'verification_failed'
    stamp = _public(verification.get('observed'))
    if not stamp or stamp > snapshot_ts or ts - stamp > remote_archive.HISTORY_SECONDS:
        return 'verification_invalid'
    if modified > stamp:
        return 'modified_after_verification'
    return None


def _classify(group, keep_last, cutoff):
    # Rank matched copies, not readback times. Keep all ties at either boundary.
    group.sort(key=lambda item: item['modified'], reverse=True)
    recent = group[min(keep_last, len(group)) - 1]['modified']
    usable = [item for item in group if item['reason'] is None]
    for item in usable:
        if item['modified'] >= recent:
            reason = 'keep_last'
        elif item['modified'] == usable[0]['modified']:
            reason = 'keep_verified'
        elif item['modified'] >= cutoff:
            reason = 'within_days'
        else:
            item.update(decision='candidate', reason='outside_policy')
            continue
        item.update(decision='keep', reason=reason)


def _summary(items):
    sizes = [item['size_bytes'] for item in items]
    return dict(count=len(sizes), size_bytes=None if None in sizes else _public(sum(sizes)))


def from_controller(db, node, keep_days, keep_last):
    """Use a single controller read snapshot. Never fetch, mutate or enqueue."""
    s.number(node, 1, MAX_SAFE)
    s.number(keep_days, 1, 3650)
    s.number(keep_last, 1, 100)
    data = remote_archive.listing(db, {'node': node})
    row, = data['nodes']
    if row['catalog']:
        # The overview only shows the latest job *of any kind*. An intervening
        # GET cannot turn an older failed list request into a fresh catalog.
        last_list = db.execute(
            'SELECT j.result,j.finished FROM remote_archive_jobs j JOIN remote_archive_workers w '
            'ON w.node=j.node AND w.scope=j.scope WHERE j.node=? AND j.action=\'list\' '
            'ORDER BY j.seq DESC LIMIT 1', (node,)).fetchone()
        if not last_list or last_list['result'] != 'listed' or last_list['finished'] != row['catalog']['observed']:
            row['latest'] = {'action': 'list', 'result': None}
        # Display history keeps the last accepted verification after a lost
        # response. This conservative projection must not count it as current.
        uncertain = {item[0] for item in db.execute(
            'SELECT j.source_job FROM remote_archive_jobs j JOIN (SELECT a.source_job,MAX(a.seq) AS seq '
            'FROM remote_archive_jobs a JOIN remote_archive_workers w ON a.node=w.node AND a.scope=w.scope '
            "WHERE a.node=? AND a.action='verify' GROUP BY a.source_job) last ON last.seq=j.seq "
            'WHERE j.receipt_digest IS NULL OR j.finished>?', (node, data['ts']))}
        for obj in row['catalog']['objects']:
            if obj['receipt'] and obj['receipt']['id'] in uncertain:
                obj['verification'] = None
    return preview(data, data['ts'], keep_days, keep_last) | {'node_revision': row['node_revision']}


def preview(listing, ts, keep_days, keep_last):
    """Pass remote_archive.listing(db, {'node': id}) intact, never a client inventory.

    ts is the controller evaluation time in Unix seconds. Items retain catalog order.
    Only 'candidate' meets all preview conditions. Matched copies with consistent
    metadata but no valid readback can occupy a recent slot, never the verified slot.
    Summary counts cover visible entries only. Null bytes mean unknown or unsafe for JS.
    """
    s.number(ts, 0, MAX_SAFE)
    s.number(keep_days, 1, 3650)
    s.number(keep_last, 1, 100)
    s.require(type(listing) is dict and type(listing.get('nodes')) is list and len(listing['nodes']) == 1,
              '需要单节点归档详情')
    snapshot_ts = s.number(listing.get('ts'), 0, ts)
    row = listing['nodes'][0]
    s.require(type(row) is dict and 'catalog' in row)
    node = s.number(row.get('node'), 1, MAX_SAFE)
    catalog = row['catalog']
    s.require(catalog is None or type(catalog) is dict)
    objects = [] if catalog is None else catalog.get('objects')
    s.require(type(objects) is list and len(objects) <= remote_archive.MAX_OBJECTS, '需要单节点归档详情')
    observed = _public(catalog.get('observed')) if catalog else None
    issue = _catalog_issue(row, observed, snapshot_ts, ts)
    cutoff = ts - keep_days * DAY

    items, names, jobs = [], Counter(), Counter()
    for obj in objects:
        s.require(type(obj) is dict)
        name = obj.get('object_name')
        if type(name) is not str or not remote_archive.OBJECT.fullmatch(name):
            name = None
        names[name] += 1
        receipt = obj.get('receipt')
        if type(receipt) is dict:
            jobs[control.identity(receipt.get('id'))] += 1
        items.append(dict(object_name=name, modified=_public(obj.get('modified')),
                          size_bytes=_public(obj.get('size_bytes')), target=None, uuid=None,
                          decision='review', reason=issue))

    groups = defaultdict(list)
    for obj, item in zip(objects, items):
        name, receipt = item['object_name'], obj.get('receipt')
        if not name or not _matched(receipt, node, name):
            item['reason'] = issue or 'unmatched'
            continue
        if names[name] != 1 or jobs[control.identity(receipt['id'])] != 1:
            item['reason'] = issue or 'ambiguous'
            continue
        item.update(target=receipt['target'], uuid=control.identity(receipt['uuid']))
        if issue:
            continue
        if not item['modified'] or item['modified'] > observed:
            item['reason'] = 'modified_invalid'
        elif item['size_bytes'] is None:
            item['reason'] = 'size_unknown'
        elif item['size_bytes'] != receipt['artifact']['size_bytes']:
            item['reason'] = 'size_mismatch'
        else:
            item['reason'] = _verification_issue(obj.get('verification'), item['modified'], snapshot_ts, ts)
            groups[node, item['target'], item['uuid']].append(item)

    for group in groups.values():
        _classify(group, keep_last, cutoff)
    summary = {key: _summary(item for item in items if item['decision'] == key)
               for key in ('keep', 'review', 'candidate')}
    summary['total'] = _summary(items)
    return dict(node=node, ts=ts, snapshot_ts=snapshot_ts, observed=observed, catalog_issue=issue,
                keep_days=keep_days, keep_last=keep_last, cutoff=cutoff, summary=summary, items=items,
                notes=['只读预览，仅统计快照可见对象；目录超过 24 小时不作建议。',
                       '按目录修改时间而非备份完成时间排序，保留边界同秒的所有副本。',
                       '回执和回读记录仅覆盖最近 30 天；校验只代表当时的字节一致，不保证可恢复。',
                       '字节合计未知或超出安全整数范围时为 null，不代表实际可释放空间。'])
