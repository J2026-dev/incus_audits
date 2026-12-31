#!/usr/bin/env python3
"""Opt-in scheduled backup acceptance on a disposable standalone Linux Incus host.

From the repository root, with the prerequisites of remote_backup_e2e.py:
    sudo python3 -B tools/scheduled_backup_e2e.py --confirm RUN-REAL-INCUS-E2E

Keep the native negative cases, Worker, loopback HTTPS PUT, import and cleanup.
Only the successful running case is scheduled. No Services thread runs: advance
only the new plan's next_at in the private SQLite fixture to this UTC minute,
then run production ticks against real time. Never change clocks or readiness.
"""
from contextlib import contextmanager
from datetime import datetime, timezone
import json

if __package__:
    from . import remote_backup_e2e as native
else:
    import remote_backup_e2e as native

require = native.require
WINDOW_MINUTES = 15


def _tick(path, expected):
    from audit import backup_schedules, store

    # Separate committed transactions, as in successive service iterations.
    with store.connect(path, True) as db:
        stats = backup_schedules.tick(db, store.now())
        require(stats == dict(queued=expected, skipped=0, disabled=0, cancelled=0),
                'scheduled_dispatch_failed' if expected else 'scheduled_tick_not_idle')


def _observe(path, admin, plan, slot, previous_seq, status):
    from audit import store

    plans = admin.request('backup/schedules', {'node': plan['node']})['rows']
    require(len(plans) == 1 and plans[0]['id'] == plan['id'] and plans[0]['enabled'] and
            plans[0]['next_at'] == slot + 86400, 'scheduled_next_slot_mismatch')
    latest = plans[0]['latest']
    require(latest and latest['slot'] == slot and latest['outcome'] == 'queued' and
            latest['reason'] is None and latest['job'] and latest['job']['status'] == status,
            'scheduled_job_state_mismatch')
    job = latest['job']
    with store.connect(path) as db:
        links = db.execute('SELECT plan,slot,job FROM backup_schedule_slots').fetchall()
        # The native stopped-only negative case already left a failed manual job.
        jobs = db.execute('SELECT * FROM remote_backup_jobs WHERE seq>?', (previous_seq,)).fetchall()
    require(len(links) == len(jobs) == 1 and tuple(links[0]) == (plan['id'], slot, job['id']),
            'scheduled_job_not_unique')
    row = jobs[0]
    require(row['id'] == job['id'] and row['status'] == status and row['allow_stop'] == 1 and
            all(row[key] == plan[key] for key in ('node', 'target', 'uuid')) and
            slot <= row['created'] < row['expires'] == slot + WINDOW_MINUTES * 60,
            'scheduled_job_binding_mismatch')
    return job, row


def _verify_stages(job, row):
    from backup_status import validate_backup_progress, validate_backup_timeline

    # Progress is coalesced. Only an active claim can post it, and terminal
    # projections intentionally hide it. Inspect the retained last sample.
    require(row['claimed'] is not None and row['created'] <= row['claimed'] < row['expires'] and
            row['progress'] and row['progress_at'] is not None and
            row['claimed'] <= row['progress_at'] <= row['finished'], 'scheduled_progress_missing')
    require('timeline' in job and 'progress' not in job and 'progress_at' not in job,
            'scheduled_terminal_projection_mismatch')
    try:
        progress = validate_backup_progress(json.loads(row['progress']))
        timeline = validate_backup_timeline(job['timeline'], outcome='succeeded')
    except (ValueError, TypeError):
        raise native.Failure('scheduled_invalid_observation') from None
    stages = timeline['stages']
    require(all(stage['status'] == 'confirmed' for stage in stages), 'scheduled_stage_not_confirmed')
    sample = next(stage for stage in stages if stage['phase'] == progress['phase'])
    require(progress['status'] in ('running', 'confirmed') and
            sample['started_ms'] <= progress['elapsed_ms'] <= sample['finished_ms'],
            'scheduled_progress_mismatch')
    durations = ' '.join(f"{s['phase']}={s['finished_ms'] - s['started_ms']}ms" for s in stages)
    print(f"scheduled claim and progress verified; timeline {timeline['duration_ms']}ms: {durations}", flush=True)


@contextmanager
def scheduled_job(root, admin, request):
    from audit import store

    # No DB argument, DSN, environment override or fallback to the production DB.
    path = root / 'controller.sqlite3'
    require(root.name.startswith('iaudit-e2e-') and path.is_file() and path.resolve(strict=True) == path
            and path.stat().st_nlink == 1, 'scheduled_fixture_database_required')
    slot = store.now() // 60 * 60
    utc = datetime.fromtimestamp(slot, timezone.utc)
    payload = dict(request, action='create', cadence='daily', weekday=None, hour=utc.hour,
                   minute=utc.minute, window_minutes=WINDOW_MINUTES, enabled=True)
    payload['node'] = payload.pop('id')
    plan = admin.request('backup/schedule', payload)['plan']
    require(plan['enabled'] and plan['allow_stop'] and plan['latest'] is None and
            all(plan[key] == payload[key] for key in ('node', 'target', 'uuid', 'hour', 'minute')) and
            plan['next_at'] == slot + 86400, 'scheduled_initial_plan_mismatch')
    with store.connect(path, True) as db:
        require(db.execute('SELECT count(*) FROM backup_schedules').fetchone()[0] == 1 and
                not db.execute('SELECT 1 FROM backup_schedule_slots').fetchone(), 'scheduled_fixture_not_fresh')
        previous_seq = db.execute('SELECT coalesce(max(seq),0) FROM remote_backup_jobs').fetchone()[0]
        # Creation normally selects tomorrow. Change ONLY this future deadline;
        # leave all ownership, window, clock high-water and claim gates intact.
        changed = db.execute('UPDATE backup_schedules SET next_at=? WHERE id=? AND next_at=? AND enabled=1',
                             (slot, plan['id'], plan['next_at']))
        require(changed.rowcount == 1, 'scheduled_slot_not_armed')

    _tick(path, 1)
    _tick(path, 0)
    pending, row = _observe(path, admin, plan, slot, previous_seq, 'pending')
    require(row['claimed'] is None, 'scheduled_already_claimed')
    print('one scheduled job pending after two UTC ticks', flush=True)
    yield pending  # Native runner invokes the unmodified Worker outside any DB transaction.

    _tick(path, 0)
    done, row = _observe(path, admin, plan, slot, previous_seq, 'succeeded')
    require(done['id'] == pending['id'], 'scheduled_job_changed')
    history = admin.request('backup/history', dict(node=plan['node'], target=plan['target'], uuid=plan['uuid'],
                                                   status='succeeded', hours=24, before=None, limit=2))
    require(len(history['rows']) == 1 and history['rows'][0]['claimed'] == row['claimed'] and
            all(history['rows'][0].get(key) == value for key, value in done.items()),
            'scheduled_history_mismatch')
    _verify_stages(done, row)


def main(argv=None, *, archive_hook=None):
    options = {} if archive_hook is None else {'archive_hook': archive_hook}
    return native.main(argv, running_job_hook=scheduled_job, **options)


if __name__ == '__main__':
    raise SystemExit(main())
