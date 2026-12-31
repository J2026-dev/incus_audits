"""Pure validation for the opt-in host.backup_status heartbeat field."""
import re


RECEIPT_FIELDS = frozenset(('version', 'outcome', 'started_at', 'finished_at', 'phases',
                            'size_bytes', 'sha256', 'manual_reconcile'))
PHASES = {
    **{phase: ('not_attempted', 'confirmed', 'uncertain', 'failed')
       for phase in ('stop', 'snapshot', 'export', 'upload')},
    'recovery': ('not_needed', 'confirmed', 'manual_required'),
}

# Final, observational metadata only. These relative monotonic offsets are not
# wall-clock timestamps, live progress, execution permissions or retry advice.
TIMELINE_PHASES = ('preflight', 'stop', 'snapshot', 'export', 'recovery', 'upload', 'cleanup')
TIMELINE_STATUSES = frozenset(('not_attempted', 'skipped', 'confirmed', 'failed', 'uncertain'))
TIMELINE_MAX_MS = 52 * 3600 * 1000

PROGRESS_FIELDS = frozenset(('version', 'seq', 'phase', 'status', 'elapsed_ms'))
PROGRESS_STATUSES = frozenset(('running', 'confirmed', 'skipped', 'failed', 'uncertain'))
PROGRESS_MAX_BYTES = 1024


def validate_backup_progress(raw):
    """Detach one bounded observation; no outcome, permission or retry advice."""
    def require(condition):
        if not condition:
            raise ValueError('Invalid backup progress')

    require(type(raw) is dict and raw.keys() == PROGRESS_FIELDS)
    require(type(raw['version']) is int and raw['version'] == 1)
    require(type(raw['seq']) is int and 1 <= raw['seq'] <= 64)
    require(type(raw['phase']) is str and raw['phase'] in TIMELINE_PHASES)
    require(type(raw['status']) is str and raw['status'] in PROGRESS_STATUSES)
    require(raw['status'] != 'skipped' or raw['phase'] in ('stop', 'recovery', 'cleanup'))
    require(type(raw['elapsed_ms']) is int and 0 <= raw['elapsed_ms'] <= TIMELINE_MAX_MS)
    return dict(raw)


def validate_backup_timeline(raw, *, outcome=None):
    """Return detached final stage metadata, or reject without echoing input.

    A missing timeline is represented by omission, never fabricated from the
    overall outcome. No arbitrary error, name, path, URL or byte counter fits
    this schema. Durations describe the worker's observations, not recovery
    validation or the instance's present state.
    """
    def require(condition):
        if not condition:
            raise ValueError('Invalid backup timeline')

    require(outcome in (None, 'succeeded', 'failed', 'uncertain'))
    require(type(raw) is dict and raw.keys() == {'version', 'duration_ms', 'stages'})
    require(type(raw['version']) is int and raw['version'] == 1)
    duration = raw['duration_ms']
    require(type(duration) is int and 0 <= duration <= TIMELINE_MAX_MS)
    require(type(raw['stages']) is list and len(raw['stages']) == len(TIMELINE_PHASES))
    stages, previous = [], 0
    for expected, row in zip(TIMELINE_PHASES, raw['stages']):
        require(type(row) is dict and row.keys() == {'phase', 'status', 'started_ms', 'finished_ms'})
        phase, status = row['phase'], row['status']
        require(type(phase) is str and phase == expected and type(status) is str and status in TIMELINE_STATUSES)
        start, finish = row['started_ms'], row['finished_ms']
        if status == 'not_attempted':
            require(start is None and finish is None and phase not in ('preflight', 'cleanup'))
        else:
            require(type(start) is int and type(finish) is int and previous <= start <= finish <= duration)
            previous = finish
        require(status != 'skipped' or phase in ('stop', 'recovery', 'cleanup'))
        require(phase != 'preflight' or status in ('confirmed', 'failed', 'uncertain'))
        stages.append(dict(phase=phase, status=status, started_ms=start, finished_ms=finish))
    states = {row['phase']: row['status'] for row in stages}
    if outcome == 'succeeded':
        require(all(states[phase] == 'confirmed' for phase in ('preflight', 'snapshot', 'export', 'upload', 'cleanup')))
        require((states['stop'], states['recovery']) in (('skipped', 'skipped'), ('confirmed', 'confirmed')))
    if outcome == 'failed':
        require(all(states[phase] == 'not_attempted' for phase in ('snapshot', 'export', 'upload')))
        require(all(states[phase] in ('not_attempted', 'skipped') for phase in ('stop', 'recovery')))
        require(states['cleanup'] in ('confirmed', 'skipped'))
    return dict(version=1, duration_ms=duration, stages=stages)


def validate_receipt_state(data):
    """Internal state rules shared with the legacy local receipt format."""
    outcome, phases = data['outcome'], data['phases']
    size, digest, reconcile = data['size_bytes'], data['sha256'], data['manual_reconcile']
    if (type(data['version']) is not int or data['version'] != 1 or
            type(reconcile) is not bool or type(outcome) is not str):
        raise ValueError('Invalid backup receipt state')
    if data['finished_at'] is None:
        if outcome != 'uncertain' or phases is not None or size is not None or digest is not None or not reconcile:
            raise ValueError('Invalid unfinished backup receipt')
        return
    if (type(phases) is not dict or phases.keys() != PHASES.keys() or
            any(type(phases[key]) is not str or phases[key] not in allowed for key, allowed in PHASES.items())):
        raise ValueError('Invalid backup receipt phases')
    if phases['export'] == 'confirmed':
        if (type(size) is not int or not 2 < size <= 2**40 or
                type(digest) is not str or not re.fullmatch(r'[0-9a-f]{64}', digest)):
            raise ValueError('Invalid backup receipt export metadata')
    elif size is not None or digest is not None:
        raise ValueError('Unexpected backup receipt export metadata')
    if ('uncertain' in phases.values() or phases['recovery'] == 'manual_required') and not reconcile:
        raise ValueError('Invalid backup receipt reconciliation state')
    if reconcile:
        if outcome != 'uncertain':
            raise ValueError('Invalid backup receipt outcome')
    elif outcome == 'confirmed':
        if (phases['snapshot'] != 'confirmed' or phases['export'] != 'confirmed' or
                phases['upload'] != 'confirmed' or (phases['stop'], phases['recovery']) not in
                (('not_attempted', 'not_needed'), ('confirmed', 'confirmed'))):
            raise ValueError('Invalid confirmed backup receipt')
    elif outcome != ('partial' if 'confirmed' in phases.values() else 'failed'):
        raise ValueError('Invalid backup receipt outcome')


def validate_backup_status(raw, *, now):
    """Return a detached v1 public receipt or raise ValueError; never coerce.

    Call only for a present host.backup_status field. `now` is the receiver's
    current Unix second. Missing/unavailable are represented by field omission,
    not by a public receipt or null. Confirmed is not proof of recoverability.
    """
    if type(raw) is not dict or raw.keys() != (RECEIPT_FIELDS | {'published_at'}):
        raise ValueError('Invalid backup status fields')
    published, started, finished = raw['published_at'], raw['started_at'], raw['finished_at']
    if (type(now) is not int or type(published) is not int or type(started) is not int or
            not 0 <= started <= published <= now or
            (finished is not None and (type(finished) is not int or not started <= finished <= published))):
        raise ValueError('Invalid backup status timestamps')
    validate_receipt_state(raw)
    return dict(raw, phases=None if raw['phases'] is None else dict(raw['phases']))
