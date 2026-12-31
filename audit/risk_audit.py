"""Optional event-bound browser audit guard, evaluated with evidence/queue reads."""
import json

from . import control, remote_backup, store as s

FIELDS = frozenset(('event', 'uuid', 'node_revision'))


def validate(db, data):
    """Absent for legacy normal audits; all three fields required for shortcuts.

    A rejected shortcut never falls back to a name-only audit. Call this in the
    same transaction as evidence selection or inspection enqueue, before I/O.
    """
    if 'event' not in data:
        s.require(not (FIELDS & data.keys()), '风险审计身份字段不完整')
        return
    s.require(FIELDS <= data.keys(), '风险审计身份字段不完整')
    event_id, node_id = s.number(data['event'], 1), s.number(data['id'], 1)
    uuid = control.identity(data['uuid'])
    revision = data['node_revision']
    s.require(uuid and isinstance(revision, str) and len(revision) == 32, '风险审计身份字段无效')
    node = db.execute('SELECT * FROM nodes WHERE id=?', (node_id,)).fetchone()
    event = db.execute('SELECT node,target,uuid,node_revision,end_reason FROM events WHERE id=?', (event_id,)).fetchone()
    ts = s.now()
    s.require(node and remote_backup._current(node, ts) and not remote_backup._rebind_pending(db, node, ts),
              '节点离线、数据过期或正在重新绑定')
    s.require(node['management_revision'] == revision and event and
              (event['node'], event['target'], event['uuid'], event['node_revision']) ==
              (node_id, data.get('target'), uuid, revision) and event['end_reason'] != 'identity_changed',
              '风险事件或节点身份已变化，请刷新后重新确认')
    rows = json.loads(node['snapshot'])
    s.require(sum(row.get('uuid') == uuid for row in rows) == 1 and
              sum(control.target_of(row) == data['target'] for row in rows) == 1,
              '实例标识缺失或不唯一')
    instance = next((row for row in rows if control.target_of(row) == data['target'] and row.get('uuid') == uuid), None)
    s.require(instance and instance['status'] == 'Running', '实例身份已变化或当前未运行')
