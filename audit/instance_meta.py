"""Controller-only administrator metadata for current instance identities."""
from collections import Counter
import json

from . import control, store as s

SCHEMA = """
CREATE TABLE IF NOT EXISTS instance_meta(
 node INTEGER NOT NULL, host_epoch TEXT NOT NULL, target TEXT NOT NULL, uuid TEXT NOT NULL,
 tags TEXT NOT NULL, note TEXT NOT NULL, updated INTEGER NOT NULL,
 PRIMARY KEY(node,host_epoch,target,uuid));
"""
MAX_TAGS = 8
MAX_TAG_LENGTH = 32
MAX_NOTE_LENGTH = 512


def _identities(rows):
    """Identities unambiguous within one accepted inventory, including stopped instances."""
    pairs = [(control.target_of(row), control.identity(row.get('uuid'))) for row in rows]
    targets = Counter(target for target, _ in pairs)
    uuids = Counter(uuid for _, uuid in pairs)
    return {(target, uuid) for target, uuid in pairs
            if uuid is not None and uuids[uuid] == 1 and targets[target] == 1}


def configure(db, data):
    """Update or clear metadata inside an authenticated admin write transaction."""
    s.require(isinstance(data, dict) and set(data) == {'node', 'target', 'uuid', 'tags', 'note'})
    ident = s.number(data['node'], 1)
    target = s.text(data['target'], 257)
    parts = target.split('/')
    s.require(len(parts) == 2)
    for part in parts:
        s.text(part, 128)
    uuid = control.identity(data['uuid'])
    s.require(uuid, '实例标识无效，请刷新页面')
    tags = data['tags']
    s.require(isinstance(tags, list) and len(tags) <= MAX_TAGS)
    tags = [s.text(tag, MAX_TAG_LENGTH) for tag in tags]
    note = data['note']
    s.require(isinstance(note, str) and len(note) <= MAX_NOTE_LENGTH and (not note or note.isprintable()))

    node = db.execute('SELECT host_epoch,snapshot FROM nodes WHERE id=?', (ident,)).fetchone()
    # The last accepted inventory remains authoritative when heartbeats stop.
    # Neither metrics/events history nor a legacy snapshot without an epoch can authorize a write.
    s.require(node and node['host_epoch'] and (target, uuid) in _identities(json.loads(node['snapshot'] or '[]')),
              '实例已变更或标识不唯一，请刷新页面')
    key = (ident, node['host_epoch'], target, uuid)
    if not tags and not note:
        if db.execute('DELETE FROM instance_meta WHERE node=? AND host_epoch=? AND target=? AND uuid=?', key).rowcount:
            s.log(db, f'清除实例标签/备注 · 节点 #{ident} · {target}')
        return {'meta': None}

    updated = s.now()
    db.execute('INSERT INTO instance_meta(node,host_epoch,target,uuid,tags,note,updated) VALUES(?,?,?,?,?,?,?) '
               'ON CONFLICT(node,host_epoch,target,uuid) DO UPDATE SET '
               'tags=excluded.tags,note=excluded.note,updated=excluded.updated',
               (*key, json.dumps(tags, ensure_ascii=False, separators=(',', ':')), note, updated))
    s.log(db, f'更新实例标签/备注 · 节点 #{ident} · {target}')
    return {'meta': dict(tags=tags, note=note, updated=updated)}


def enrich(db, nodes):
    """Project only into the admin dashboard's current instances, never the stored snapshot."""
    saved = {}
    for row in db.execute('SELECT m.node,m.target,m.uuid,m.tags,m.note,m.updated FROM instance_meta m '
                          'JOIN nodes n ON n.id=m.node AND n.host_epoch=m.host_epoch'):
        saved.setdefault(row['node'], {})[(row['target'], row['uuid'])] = row
    for node in nodes:
        metadata = saved.get(node['id'], {})
        current = _identities(node['instances']) if metadata else set()
        for row in node['instances']:
            key = (control.target_of(row), control.identity(row.get('uuid')))
            meta = metadata.get(key) if key in current else None
            row['meta'] = (dict(tags=json.loads(meta['tags']), note=meta['note'], updated=meta['updated'])
                           if meta else None)


def reconcile(db, node, rows):
    """Prune lost identities after each accepted full inventory, in its write transaction.

    Call after host_epoch has been established. An accepted disappearance,
    rename, replacement, or ambiguity must not let metadata reappear on a
    later report. No report (e.g. an offline node) is not a disappearance.
    """
    saved = db.execute('SELECT m.host_epoch,m.target,m.uuid,n.host_epoch AS current_epoch '
                       'FROM instance_meta m JOIN nodes n ON n.id=m.node WHERE m.node=?', (node,)).fetchall()
    if not saved:
        return
    current = _identities(rows)
    for row in saved:
        key = row['target'], row['uuid']
        if row['host_epoch'] != row['current_epoch'] or key not in current:
            db.execute('DELETE FROM instance_meta WHERE node=? AND host_epoch=? AND target=? AND uuid=?',
                       (node, row['host_epoch'], *key))


def maintain(db):
    """Remove revoked node/old enrollment rows, with no time or liveness cutoff."""
    db.execute('DELETE FROM instance_meta WHERE NOT EXISTS '
               '(SELECT 1 FROM nodes n WHERE n.id=instance_meta.node AND n.host_epoch=instance_meta.host_epoch)')
