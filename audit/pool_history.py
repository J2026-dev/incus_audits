"""Per-pool capacity observations; never aggregate distinct or shared pools."""
import json
import re
from fractions import Fraction
from statistics import median
from uuid import uuid4

from . import host_history, store as s

SCHEMA = """
CREATE TABLE IF NOT EXISTS pool_series(node INTEGER NOT NULL,epoch TEXT NOT NULL,pool TEXT NOT NULL,
 series TEXT NOT NULL,driver TEXT NOT NULL,scope TEXT NOT NULL,started INTEGER NOT NULL,last_seen INTEGER NOT NULL,
 PRIMARY KEY(node,epoch,pool));
CREATE INDEX IF NOT EXISTS pool_series_last_seen ON pool_series(last_seen);
CREATE TABLE IF NOT EXISTS pool_samples(node INTEGER NOT NULL,epoch TEXT NOT NULL,pool TEXT NOT NULL,
 series TEXT NOT NULL,ts INTEGER NOT NULL,status TEXT NOT NULL,used INTEGER,total INTEGER,
 PRIMARY KEY(node,epoch,pool,series,ts));
CREATE INDEX IF NOT EXISTS pool_samples_time ON pool_samples(ts);
CREATE INDEX IF NOT EXISTS pool_samples_node_time ON pool_samples(node,ts);
"""
POOL_INTERVAL = 300  # Agent storage cache is separate from the heartbeat cadence.
MAX_REPORT_AGE = 600
PRESSURE_AGE = 900
HOUR = 3600
DAY = 24 * HOUR
FORECAST_LOOKBACK = 7 * DAY
FORECAST_MAX_GAP = 6 * HOUR
FORECAST_MIN_SPAN = 18 * HOUR
FORECAST_MAX_ROWS = 4096
FORECAST_HORIZON = 30


def record(db, node, epoch, sampled, storage):
    """Project the bounded, already sanitized Incus measurement exactly once.

    Dedupe on the measurement timestamp, not on the report timestamp. Preserve
    the watermark across history purge so cached observations cannot reappear.
    """
    if not storage:
        return
    ts = storage['measured_at']
    if not sampled - MAX_REPORT_AGE <= ts <= sampled:
        return
    if node['pool_sampled'] is not None and ts <= node['pool_sampled']:
        return
    ident = node['id']
    db.execute('UPDATE nodes SET pool_sampled=? WHERE id=?', (ts, ident))
    names = [p['name'] for p in storage['pools']]
    placeholders = ','.join('?' for _ in names)
    current = {row['pool']: row for row in db.execute(
        f'SELECT * FROM pool_series WHERE node=? AND epoch=? AND pool IN ({placeholders})',
        (ident, epoch, *names))} if names else {}
    for pool in storage['pools']:
        name, driver, scope = pool['name'], pool['driver'], pool['scope']
        previous = current.get(name)
        # No stable pool UUID is available in telemetry. A known type change
        # or confirmed removal is enough to split, not to infer physical usage.
        if previous and (previous['driver'], previous['scope']) == (driver, scope):
            series = previous['series']
            db.execute('UPDATE pool_series SET last_seen=? WHERE node=? AND epoch=? AND pool=?',
                       (ts, ident, epoch, name))
        else:
            series = str(uuid4())
            db.execute('INSERT INTO pool_series(node,epoch,pool,series,driver,scope,started,last_seen) '
                       'VALUES(?,?,?,?,?,?,?,?) ON CONFLICT(node,epoch,pool) DO UPDATE SET '
                       'series=excluded.series,driver=excluded.driver,scope=excluded.scope,'
                       'started=excluded.started,last_seen=excluded.last_seen',
                       (ident, epoch, name, series, driver, scope, ts, ts))
        db.execute('INSERT INTO pool_samples(node,epoch,pool,series,ts,status,used,total) VALUES(?,?,?,?,?,?,?,?)',
                   (ident, epoch, name, series, ts, pool['status'], pool['used'], pool['total']))
    if storage['pools_status'] == 'ok':
        # Do not interpret incomplete, unavailable or truncated inventories as removal.
        absent = f' AND pool NOT IN ({placeholders})' if names else ''
        db.execute('DELETE FROM pool_series WHERE node=? AND epoch=?' + absent, (ident, epoch, *names))


def clear_node(db, node):
    # Retain old raw rows for scoped cleanup; never use them for a new series.
    db.execute('DELETE FROM pool_series WHERE node=?', (node,))


def maintain(db, cutoff):
    db.execute('DELETE FROM pool_samples WHERE ts<?', (cutoff,))
    db.execute('DELETE FROM pool_series WHERE last_seen<?', (cutoff,))


def forecast(observations, latest):
    """Estimate a positive trend from a contiguous, same-total, current tail.

    Take at most one point per hour. Require growth in both halves and an
    increase of at least 1% of capacity. Median long-baseline slopes reduce
    sensitivity to bursty workloads. This is advice, not an alert trigger.
    """
    points = []
    last_ts = latest['ts']
    total, used = latest['total'], latest['used']
    for observation in observations:  # descending by raw measurement time
        ts = observation['ts']
        value = observation['used']
        if (last_ts - ts > FORECAST_MAX_GAP or observation['status'] != 'ok' or
                observation['total'] != total or value is None or not 0 <= value <= total):
            break
        last_ts = ts
        if not points or points[-1][0] // HOUR != ts // HOUR:
            points.append((ts, value))
    if len(points) < 6 or points[0] != (latest['ts'], used):
        return None
    span = points[0][0] - points[-1][0]
    if span < FORECAST_MIN_SPAN or (used - points[-1][1]) * 100 < total:
        return None

    def rate(sequence):
        # The point list is bounded by the number of hours in the lookback.
        slopes = [Fraction((y1 - y0) * DAY, t1 - t0)
                  for i, (t1, y1) in enumerate(sequence)
                  for t0, y0 in sequence[i + 1:] if t1 - t0 >= 3 * HOUR]
        return median(slopes) if slopes else 0

    middle = len(points) // 2
    if rate(points[:middle + 1]) <= 0 or rate(points[middle:]) <= 0:
        return None
    daily = rate(points)
    if daily <= 0:
        return None

    def days_to(pct):
        remaining = Fraction(total * pct, 100) - used
        if remaining <= 0:
            return 0
        estimate = remaining / daily
        # Zero means the latest measured usage reached the threshold. Keep
        # tiny but positive estimates positive after rounding for display.
        return max(0.001, round(float(estimate), 3)) if estimate <= FORECAST_HORIZON else None

    return dict(bytes_per_day=max(1, round(daily)), samples=len(points), span_seconds=span,
                days_to_90=days_to(90), days_to_full=days_to(100))


def history(db, data):
    s.require(set(data) == {'node', 'pool', 'hours'})
    ident, hours = s.number(data['node'], 1), s.number(data['hours'])
    pool = data['pool']
    s.require(isinstance(pool, str) and re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9_.-]{0,127}', pool))
    s.require(hours in host_history.STEPS)
    node = db.execute('SELECT n.id,n.host_epoch,n.interval,n.seen,h.metrics FROM nodes n '
                      'LEFT JOIN host_snapshot h ON h.node=n.id AND h.sampled=n.sampled WHERE n.id=?', (ident,)).fetchone()
    s.require(node, '节点已撤销')
    catalog = db.execute('SELECT * FROM pool_series WHERE node=? AND epoch=? AND pool=?',
                         (ident, node['host_epoch'], pool)).fetchone()
    from . import data_retention
    retention = data_retention.effective(db, ident)['raw_hours']
    ts = s.now()
    end, start, step = ts + 1, ts + 1 - min(hours, retention) * 3600, host_history.STEPS[hours]
    first = start // step * step
    buckets = {t: dict(ts=t, status='missing', used=None, total=None, driver=None, scope=None, measured_at=None)
               for t in range(first, end, step)}
    count, latest, pressure, prediction = 0, None, 'unknown', None
    if catalog:
        for obs in db.execute('SELECT ts,status,used,total FROM pool_samples WHERE node=? AND epoch=? AND pool=? '
                              'AND series=? AND ts>=? AND ts<? ORDER BY ts',
                              (ident, node['host_epoch'], pool, catalog['series'], start, end)):
            measured = obs['ts']
            bucket = measured // step * step
            latest = dict(ts=measured, status=obs['status'], used=obs['used'], total=obs['total'],
                          driver=catalog['driver'], scope=catalog['scope'], measured_at=measured)
            buckets[bucket] = dict(latest, ts=bucket)
            count += 1
        snapshot = json.loads(node['metrics'] or '{}').get('storage') or {}
        # Current pressure may not be inferred from an older healthy snapshot
        # when the latest heartbeat omitted storage or had an incomplete scan.
        if (latest and latest['status'] == 'ok' and s.online(node, ts) and 0 <= ts - latest['ts'] <= PRESSURE_AGE
                and latest['ts'] == snapshot.get('measured_at')
                and any(p['name'] == pool and p['status'] == 'ok' and p['driver'] == latest['driver']
                        and p['scope'] == latest['scope'] and p['used'] == latest['used'] and p['total'] == latest['total']
                        for p in snapshot.get('pools', []))):
            used, total = latest['used'] * 100, latest['total']
            pressure = 'critical' if used >= 90 * total else 'warning' if used >= 80 * total else 'normal'
            if latest['scope'] in ('local', 'shared') and retention >= 24:
                observations = db.execute('SELECT ts,status,used,total FROM pool_samples '
                                          'WHERE node=? AND epoch=? AND pool=? AND series=? AND ts>=? AND ts<=? '
                                          'ORDER BY ts DESC LIMIT ?',
                                          (ident, node['host_epoch'], pool, catalog['series'],
                                           end - min(retention * HOUR, FORECAST_LOOKBACK), latest['ts'],
                                           FORECAST_MAX_ROWS))
                prediction = forecast(observations, latest)
    return dict(node=ident, pool=pool, hours=hours, start=start, end=end, step=step, retention=retention,
                rows=list(buckets.values()), samples=count, observed_buckets=sum(r['status'] != 'missing' for r in buckets.values()),
                latest=latest, pressure=pressure, forecast=prediction, interval=POOL_INTERVAL,
                series_started_at=catalog['started'] if catalog else None)
