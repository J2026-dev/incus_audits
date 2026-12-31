"""Lossy time resolution with lossless sample counts, paired deltas and maxima."""
import json
import math

from . import host_history, store as s

PEERS = ('src', 'dst')
PEER_LIMIT = 16
NETWORK_PEAKS = ('cpu', 'disk', 'memory', 'processes', 'tcp', 'udp', 'syn', 'time_wait',
                 'new_tcp', 'src_count', 'dst_count')


def _value(v):
    return type(v) in (int, float) and math.isfinite(v) and v >= 0


def summarize(observations, instance):
    """Input is a nonempty, ascending run of one identity within a UTC bucket."""
    result = {'count': len(observations), 'stats': {}}
    if instance:
        result['uuid'] = observations[0][1]['uuid']
    for ts, metrics in observations:
        for key in s.METRICS if instance else host_history.METRICS:
            v = metrics.get(key)
            if not _value(v):
                continue
            # Valid count, sum, min, max, first/last valid timestamps, last value.
            a = result['stats'].setdefault(key, [0, 0, v, v, ts, ts, v])
            a[0] += 1
            a[1] += v
            a[2], a[3] = min(a[2], v), max(a[3], v)
            a[5], a[6] = ts, v
        if not instance:
            continue
        # Independent maxima, or two unrelated one-sided readings, are NOT a pair.
        if _value(metrics.get('rx_bytes')) and _value(metrics.get('tx_bytes')):
            pair = result.setdefault('pair', [0, 0, 0])
            pair[0] += 1
            pair[1] += metrics['rx_bytes']
            pair[2] += metrics['tx_bytes']
        if _value(metrics.get('rx_rate')) and _value(metrics.get('tx_rate')):
            result['speed'] = max(result.get('speed', 0), metrics['rx_rate'] + metrics['tx_rate'])
        scan = metrics.get('subnet_scan')
        if scan is not None:
            result['subnet_scan_samples'] = result.get('subnet_scan_samples', 0) + 1
            if 'subnet_scan' not in result or s.subnet_scan_rank(scan) > s.subnet_scan_rank(result['subnet_scan']):
                result['subnet_scan'] = scan
        for side in PEERS:
            if side not in metrics:
                continue
            peers = result.setdefault(side, {})
            if metrics.get(side + '_count', 0) > len(metrics[side]):
                result[side + '_limited'] = True
            for ip, count in metrics[side].items():
                entry = peers.setdefault(ip, [count, 0, ts, ts])
                entry[0] = max(entry[0], count)
                entry[1] += 1
                entry[3] = ts
    for side in PEERS:
        if len(result.get(side, {})) > PEER_LIMIT:
            ordered = sorted(result[side].items(), key=lambda item: (-item[1][0], -item[1][1], item[0]))
            result[side] = dict(ordered[:PEER_LIMIT])
            result[side + '_limited'] = True
    return json.dumps(result, separators=(',', ':'), allow_nan=False)


def instance_window(db, ident, seconds, now):
    """Use the same exclusive upper bound as host history, even before scheduled cleanup."""
    from . import data_retention
    retention = data_retention.effective(db, ident)['raw_hours']
    end = now + 1
    return end - min(seconds, retention * 3600), end, retention


def archived_target(db, ident, epoch, target, retained_from, start):
    """An empty chart can still belong to a known target in this host generation."""
    if not epoch:
        return False
    key = ident, epoch, target
    if retained_from < start:
        # Only check existence in the older, retained part not covered by the stream.
        for table, field in (('samples', 'ts'), ('history_rollups', 'first_ts')):
            if db.execute(f'SELECT 1 FROM {table} WHERE node=? AND host_epoch=? AND target=? '
                          f'AND {field}>=? AND {field}<? LIMIT 1', (*key, retained_from, start)).fetchone():
                return True
    # Incidents have their own retention policy and may outlive all samples.
    return db.execute('SELECT 1 FROM events WHERE node=? AND host_epoch=? AND target=? LIMIT 1', key).fetchone() is not None


def instance_rows(db, ident, epoch, target, start, end, *, newest=False):
    """One ordered stream. A rollup is indivisible; the caller handles partial edges."""
    if not epoch:
        return ()  # A newly rebound host must never inherit unversioned samples.
    # Every fragment fits in one UTC hour. Bound both sides of the first_ts
    # index range, including fragments that straddle the left edge.
    query = ("SELECT ts,ts AS last_ts,0 AS step,metrics FROM samples "
             "WHERE node=? AND host_epoch=? AND target=? AND ts>=? AND ts<? "
             "UNION ALL SELECT first_ts AS ts,last_ts,step,metrics FROM history_rollups "
             "WHERE node=? AND host_epoch=? AND target=? AND first_ts>=? AND first_ts<? AND last_ts>=? "
             "ORDER BY " + ('last_ts DESC' if newest else 'ts ASC'))
    key = ident, epoch, target
    args = (*key, start, end, *key, start // 3600 * 3600, end, start)
    return getattr(db, 'stream', db.execute)(query, args)


def add_network(bucket, metrics, compact):
    """Merge an individual report or summary into the same public graph bucket."""
    b, m = bucket, metrics
    b['samples'] += m['count'] if compact else 1
    pair = m.get('pair') if compact else (
        (1, m['rx_bytes'], m['tx_bytes']) if 'rx_bytes' in m and 'tx_bytes' in m else None)
    if pair:
        b['deltas'] += pair[0]
        b['traffic'] = b.get('traffic', 0) + pair[1] + pair[2]
    speed = m.get('speed') if compact else (
        m['rx_rate'] + m['tx_rate'] if 'rx_rate' in m and 'tx_rate' in m else None)
    _network_peaks(b, m, compact, speed)


def _network_peaks(b, m, compact, speed):
    if speed is not None:
        b['speed'] = max(b.get('speed', 0), speed)
    gauges = m['stats'] if compact else m
    for key in NETWORK_PEAKS:
        if key not in gauges:
            continue
        hi = gauges[key][3] if compact else gauges[key]
        b[key] = max(b.get(key, 0), hi)
        if key in ('tcp', 'src_count', 'dst_count'):
            low_key = key + '_min'
            lo = gauges[key][2] if compact else gauges.get(low_key, hi)
            b[low_key] = min(b.get(low_key, lo), lo)
    scan = m.get('subnet_scan')
    if scan is not None:
        b['subnet_scan_samples'] = b.get('subnet_scan_samples', 0) + m.get('subnet_scan_samples', 1)
        if 'subnet_scan' not in b or s.subnet_scan_rank(scan) > s.subnet_scan_rank(b['subnet_scan']):
            b['subnet_scan'] = scan


def network_chart(buckets, base, step):
    """Fold only chart-sized state after the selected UUID's precision is known."""
    if step != base:
        merged = {}
        for ts, row in buckets.items():
            t = ts // step * step
            b = merged.setdefault(t, dict(ts=t, samples=0, deltas=0))
            for key in ('samples', 'deltas', 'traffic'):
                if key in row:
                    b[key] = b.get(key, 0) + row[key]
            _network_peaks(b, row, False, row.get('speed'))
        buckets = merged
    return [buckets[t] for t in sorted(buckets, reverse=True)]
