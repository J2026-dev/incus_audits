"""Only the newest accepted, opt-in backup receipt; admin dashboard projection."""
import json

from backup_status import validate_backup_status

SCHEMA = """
CREATE TABLE IF NOT EXISTS backup_latest(node INTEGER PRIMARY KEY, sampled INTEGER NOT NULL, status TEXT NOT NULL);
"""
# Standalone table: the operational snapshot, history and notification inputs
# never contain the receipt. Both PostgreSQL dump paths exclude its contents.


def capture(db, node, sampled, host, now):
    if 'backup_status' in host:
        try:
            # A report can arrive ahead of the controller clock (bounded by
            # the usual sample skew) but a publication must predate its report.
            status = validate_backup_status(host['backup_status'], now=min(now, sampled))
        except (ValueError, TypeError, KeyError):
            pass  # A malformed optional receipt must not suppress host telemetry.
        else:
            db.execute('INSERT INTO backup_latest(node,sampled,status) VALUES(?,?,?) '
                       'ON CONFLICT(node) DO UPDATE SET sampled=excluded.sampled,status=excluded.status',
                       (node, sampled, json.dumps(status, separators=(',', ':'))))
            return
    clear(db, node)


def clear(db, node):
    db.execute('DELETE FROM backup_latest WHERE node=?', (node,))


def enrich(db, nodes):
    receipts = {row['node']: json.loads(row['status']) for row in db.execute(
        'SELECT b.node,b.status FROM backup_latest b JOIN nodes n ON n.id=b.node AND n.sampled=b.sampled')}
    for node in nodes:
        if node['id'] in receipts:
            node['host']['backup_status'] = receipts[node['id']]
