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


def _samples(db, ident, epoch, start, end):
    if epoch is None:
        return
    # One indexed stream, even when there are no rollups. A fragment
    # overlapping start cannot begin before its containing UTC hour.
    query = """SELECT first_ts,last_ts,step,metrics FROM history_rollups
               WHERE node=? AND host_epoch=? AND target=''
                 AND first_ts>=? AND first_ts<? AND last_ts>=? AND last_ts<?
               UNION ALL
               SELECT ts,ts,0,metrics FROM (
                   SELECT ts,metrics FROM host_samples
                   WHERE node=? AND epoch=? AND ts>=? AND ts<? ORDER BY ts
               ) AS raw"""
    args = (ident, epoch, start // 3600 * 3600, end, start, end, ident, epoch, start, end)
    yield from getattr(db, 'stream', db.execute)(query, args)


def _bucket(ts):
    return dict(ts=ts, samples=0, coverage=dict.fromkeys(METRICS, 0),
                **dict.fromkeys(METRICS, 0))


def _chart(buckets, start, end, base, step):
    # Combine sums before rounding. The final step is a multiple of both
    # the initial chart step and every source step, so no fragment is split.
    if step != base:
        merged = {}
        for ts, bucket in buckets.items():
            ts = ts // step * step
            if ts not in merged:
                merged[ts] = _bucket(ts)
            row = merged[ts]
            row['samples'] += bucket['samples']
            for key in METRICS:
                row[key] += bucket[key]
                row['coverage'][key] += bucket['coverage'][key]
        buckets = merged
    rows = []
    for ts in range(start // step * step, end, step):
        row = buckets.get(ts) or _bucket(ts)
        for key, count in row['coverage'].items():
            row[key] = round(row[key] / count, 3) if count else None
        rows.append(row)
    return rows


def history(db, data):
    """Sample-weighted means, sample extrema and per-metric counts.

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
    base = step = STEPS[hours]
    buckets = {}
    total = rollup_samples = rollup_step = 0
    partial_rollup = False
    first_sample = last_sample = None
    summary = {key: dict(count=0, mean=None, min=None, max=None, first=None, last=None)
               for key in METRICS}
    sums = dict.fromkeys(METRICS, 0)
    for row in _samples(db, ident, node['host_epoch'], start, end):
        first, last, source_step = row['first_ts'], row['last_ts'], row['step']
        if first < start:
            # Inclusive bounds: a straddling fragment cannot be prorated
            # without inventing values inside the requested window.
            partial_rollup = True
            continue
        metrics = json.loads(row['metrics'])
        samples = 1
        if source_step:
            samples = metrics['count']
            rollup_samples += samples
            rollup_step = max(rollup_step, source_step)
            step = math.lcm(step, source_step)
        # Keep only chart-sized accumulators, regardless of stream order.
        ts = first // base * base
        if ts not in buckets:
            buckets[ts] = _bucket(ts)
        bucket = buckets[ts]
        bucket['samples'] += samples
        total += samples
        first_sample = first if first_sample is None else min(first_sample, first)
        last_sample = last if last_sample is None else max(last_sample, last)
        for key in METRICS:
            if source_step:
                entry = metrics['stats'].get(key)
                if not entry or not entry[0]:
                    continue
                count, value, low, high, observed_first, observed_last, _ = entry
            else:
                value = metrics.get(key)
                if type(value) not in (int, float) or not math.isfinite(value) or value < 0:
                    continue
                count, low, high, observed_first, observed_last = 1, value, value, first, last
            bucket[key] += value
            bucket['coverage'][key] += count
            stats = summary[key]
            if not stats['count']:
                stats.update(min=low, max=high, first=observed_first, last=observed_last)
            else:
                stats['min'] = min(stats['min'], low)
                stats['max'] = max(stats['max'], high)
                stats['first'] = min(stats['first'], observed_first)
                stats['last'] = max(stats['last'], observed_last)
            stats['count'] += count
            sums[key] += value
    for key, stats in summary.items():
        if stats['count']:
            stats['mean'] = round(sums[key] / stats['count'], 3)
    interval = node['interval']
    return dict(node=ident, hours=hours, start=start, end=end, step=step, retention=retention,
                rows=_chart(buckets, start, end, base, step), samples=total, interval=interval,
                rollup_samples=rollup_samples, rollup_step=rollup_step, partial_rollup=partial_rollup,
                summary=summary, first_sample=first_sample, last_sample=last_sample,
                expected=(end - start + interval - 1) // interval)
