"""Bounded, aggregate-only host resource history; no peer or instance identifiers."""
import json
import math
from uuid import uuid4

from . import store as s

SCHEMA = """
CREATE TABLE IF NOT EXISTS host_samples(node INTEGER NOT NULL,epoch TEXT NOT NULL,ts INTEGER NOT NULL,
 metrics TEXT NOT NULL, PRIMARY KEY(node,epoch,ts));
CREATE INDEX IF NOT EXISTS host_samples_time ON host_samples(ts);
"""
STEPS = {1: 60, 6: 300, 24: 900, 72: 1800, 168: 3600, 336: 7200}
METRICS = ('cpu', 'memory_pct', 'disk_pct', 'rx_rate', 'tx_rate', 'running', 'instances')


def percent(used, total):
    # Missing, zero denominators or impossible readings must not become zero
    # utilization or be silently clamped to 100%.
    if used is None or total is None or total <= 0 or used > total:
        return None
    return 100 * used / total


def record(db, node, sampled, host, instances):
    """Called only for an accepted report, inside the report transaction."""
    metrics = dict(cpu=host.get('cpu'),
                   memory_pct=percent(host.get('memory'), host.get('memory_total')),
                   disk_pct=percent(host.get('disk'), host.get('disk_total')),
                   rx_rate=host.get('rx_rate'), tx_rate=host.get('tx_rate'),
                   running=sum(row['status'] == 'Running' for row in instances),
                   instances=len(instances))
    epoch = node['host_epoch']
    if epoch is None:
        epoch = str(uuid4())
        db.execute('UPDATE nodes SET host_epoch=? WHERE id=?', (epoch, node['id']))
    db.execute('INSERT INTO host_samples(node,epoch,ts,metrics) VALUES(?,?,?,?)',
               (node['id'], epoch, sampled, json.dumps({k: v for k, v in metrics.items() if v is not None},
                                          separators=(',', ':'))))
    return epoch


def history(db, data):
    """Sample-weighted means, raw-sample summaries and per-metric counts.

    Empty buckets are explicit. The expected count is an approximation using
    the current configured sampling interval; intervals can change historically.
    """
    s.require(set(data) == {'node', 'hours'})
    ident = s.number(data['node'], lo=1)
    hours = s.number(data['hours'])
    s.require(hours in STEPS)
    node = db.execute('SELECT interval,host_epoch FROM nodes WHERE id=?', (ident,)).fetchone()
    s.require(node, '节点已撤销')
    from . import data_retention
    retention = data_retention.effective(db, ident)['raw_hours']
    end = s.now() + 1  # exclusive, includes a sample at the current second
    start = end - min(hours, retention) * 3600
    step = STEPS[hours]
    first = start // step * step
    buckets = {ts: dict(ts=ts, samples=0, coverage={key: 0 for key in METRICS},
                        **{key: None for key in METRICS})
               for ts in range(first, end, step)}
    total = 0
    first_sample = last_sample = None
    summary = {key: dict(count=0, mean=None, min=None, max=None, first=None, last=None)
               for key in METRICS}
    sums = dict.fromkeys(METRICS, 0)
    query = 'SELECT ts,metrics FROM host_samples WHERE node=? AND epoch=? AND ts>=? AND ts<? ORDER BY ts'
    for row in getattr(db, 'stream', db.execute)(query, (ident, node['host_epoch'], start, end)):
        bucket = buckets[row['ts'] // step * step]
        bucket['samples'] += 1
        total += 1
        if first_sample is None:
            first_sample = row['ts']
        last_sample = row['ts']
        metrics = json.loads(row['metrics'])
        for key in METRICS:
            value = metrics.get(key)
            if type(value) not in (int, float) or not math.isfinite(value) or value < 0:
                continue
            bucket[key] = (bucket[key] or 0) + value
            bucket['coverage'][key] += 1
            stats = summary[key]
            if not stats['count']:
                stats['min'] = stats['max'] = value
                stats['first'] = row['ts']
            else:
                stats['min'] = min(stats['min'], value)
                stats['max'] = max(stats['max'], value)
            stats['count'] += 1
            stats['last'] = row['ts']
            sums[key] += value
    for bucket in buckets.values():
        for key in METRICS:
            count = bucket['coverage'][key]
            if count:
                bucket[key] = round(bucket[key] / count, 3)
    for key, stats in summary.items():
        if stats['count']:
            stats['mean'] = round(sums[key] / stats['count'], 3)
    interval = node['interval']
    return dict(node=ident, hours=hours, start=start, end=end, step=step, retention=retention,
                rows=list(buckets.values()), samples=total, interval=interval,
                summary=summary, first_sample=first_sample, last_sample=last_sample,
                expected=(end - start + interval - 1) // interval)
