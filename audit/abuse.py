"""Per-node, opt-in automatic abuse policy and bounded sliding-window evidence.

Only fresh, identity-bound measurements are counted. A policy never acts on
ordinary alert hits (which may outlive a window), AI output, or missing data.
All transitions run inside the store's serialized write transaction.
"""
import json
from collections import Counter
from uuid import uuid4

from . import control, inspection, maintenance, operations, store as s

MAX_WINDOW = 1440  # minutes
DIAGNOSTICS_MAX_ROWS = 4096
COOLDOWN = 1800  # after a decision, prevents repeated snapshots during an incident
AUTO_TTL = 600
# Controller-owned limits: every admission consumes budget, even if it never
# reaches the Agent or its outcome is unknown. Not user policy fields.
NODE_ACTION_WINDOW = 1800
NODE_DAILY_WINDOW = 86400
NODE_DAILY_LIMIT = 3
# Controller-wide circuit breaker for correlated incidents across nodes. This
# non-refundable ledger contains only admitted task IDs and timestamps, not
# identities or evidence, and is independent of node/history deletion.
FLEET_BUDGETS = ((300, 3), (86400, 12), (7 * 86400, 40))
SUPPRESSION_INTERVAL = 1800
RULES = {
    'traffic': {'enabled': True, 'window_minutes': 60, 'threshold_gb': 50},
    'new_tcp': {'enabled': True, 'window_minutes': 30, 'threshold': 500, 'observations': 15},
    'tcp': {'enabled': True, 'window_minutes': 30, 'threshold': 800, 'observations': 15},
    'src': {'enabled': True, 'window_minutes': 30, 'threshold': 100, 'observations': 30},
    'dst': {'enabled': True, 'window_minutes': 30, 'threshold': 100, 'observations': 30},
}
METRIC_KEYS = {'new_tcp': 'new_tcp', 'tcp': 'tcp', 'src': 'src_count', 'dst': 'dst_count'}
LABELS = {'traffic': '上下行差值', 'new_tcp': '新观察 TCP 连接', 'tcp': 'TCP 已建立连接',
          'src': '来源 IP 数', 'dst': '去向 IP 数'}
SCHEMA = '''
CREATE TABLE IF NOT EXISTS abuse_policies(node INTEGER PRIMARY KEY,enabled INTEGER NOT NULL,
 config TEXT NOT NULL,updated INTEGER NOT NULL,last_sampled INTEGER);
CREATE TABLE IF NOT EXISTS abuse_observations(node INTEGER NOT NULL,uuid TEXT NOT NULL,target TEXT NOT NULL,
 sampled INTEGER NOT NULL,span INTEGER,rx INTEGER,tx INTEGER,new_tcp INTEGER,tcp INTEGER,src INTEGER,dst INTEGER,
 cadence INTEGER,prior_sampled INTEGER,
 PRIMARY KEY(node,uuid,target,sampled));
CREATE INDEX IF NOT EXISTS abuse_obs_time ON abuse_observations(node,sampled);
CREATE TABLE IF NOT EXISTS abuse_cases(id TEXT PRIMARY KEY,node INTEGER NOT NULL,target TEXT NOT NULL,
 uuid TEXT NOT NULL,created INTEGER NOT NULL,finished INTEGER,status TEXT NOT NULL,error TEXT,snapshot TEXT,
 policy TEXT NOT NULL,context TEXT NOT NULL,evidence TEXT,inspection_error TEXT,ai_status TEXT NOT NULL,
 ai_report INTEGER,dispatch_allowed INTEGER NOT NULL DEFAULT 1);
CREATE INDEX IF NOT EXISTS abuse_cases_node ON abuse_cases(node,created);
CREATE INDEX IF NOT EXISTS abuse_cases_identity ON abuse_cases(node,uuid,created);
CREATE INDEX IF NOT EXISTS abuse_cases_ai ON abuse_cases(ai_status,finished);
CREATE INDEX IF NOT EXISTS abuse_cases_admitted ON abuse_cases(created DESC,id) WHERE status<>'suppressed';
CREATE TABLE IF NOT EXISTS abuse_admissions(id TEXT PRIMARY KEY, created BIGINT NOT NULL);
CREATE INDEX IF NOT EXISTS abuse_admissions_created ON abuse_admissions(created);
'''


def default_policy():
    return dict(enabled=False, rules={key: dict(rule) for key, rule in RULES.items()},
                auto_ai=False, telegram=True, telegram_details=True)


def validate_policy(value):
    s.require(isinstance(value, dict) and set(value) == set(default_policy()), '自动处置策略字段无效')
    for key in ('enabled', 'auto_ai', 'telegram', 'telegram_details'):
        s.require(type(value[key]) is bool, '策略开关必须为布尔值')
    rules = value['rules']
    s.require(isinstance(rules, dict) and set(rules) == set(RULES), '规则列表不完整')
    for key, fields in RULES.items():
        rule = rules[key]
        s.require(isinstance(rule, dict) and set(rule) == set(fields), '规则字段无效')
        s.require(type(rule['enabled']) is bool)
        s.number(rule['window_minutes'], 1, MAX_WINDOW)
        if key == 'traffic':
            s.number(rule['threshold_gb'], 1, 1000000)
        else:
            s.number(rule['threshold'], 1, 10000000)
            s.number(rule['observations'], 1, 10000)
    s.require(not value['enabled'] or any(rule['enabled'] for rule in rules.values()), '至少启用一条自动封禁规则')
    # Return a detached JSON-safe object; the caller cannot mutate stored policy.
    return json.loads(json.dumps(value))


def dump(value):
    return json.dumps(value, separators=(',', ':'), ensure_ascii=False)


def get_policy(db, node):
    row = db.execute('SELECT enabled,config,updated FROM abuse_policies WHERE node=?', (node,)).fetchone()
    if not row:
        return default_policy(), 0
    policy = json.loads(row['config'])
    policy['enabled'] = bool(row['enabled'])
    return validate_policy(policy), row['updated']


def cadence_capacity(policy, interval):
    """Project a perfect configured schedule, not observed coverage or an admission limit."""
    if type(interval) is not int or not 5 <= interval <= 300:
        # An unavailable cadence must not break the dashboard or look like zero samples.
        return None
    rules = {}
    for key, rule in policy['rules'].items():
        seconds = rule['window_minutes'] * 60
        # Points in (cutoff, latest] need only their end timestamp. Deltas
        # require the entire preceding interval to be inside the window.
        nominal_max, remainder = divmod(seconds, interval)
        if key not in ('traffic', 'new_tcp') and remainder:
            nominal_max += 1
        required = 2 if key == 'traffic' else rule['observations'] + 1
        status = 'insufficient' if nominal_max < required else 'tight' if nominal_max == required else 'room'
        rules[key] = dict(required=required, nominal_max=nominal_max, status=status)
    return dict(interval_seconds=interval, rules=rules)


def cancel_waiting(db, node=None, error='policy_changed'):
    """Never resend after a policy change; a delivered action may still report.

    A controller cannot withdraw an already received operation. Keep those command
    IDs and accept their authenticated results rather than pretend they never ran.
    """
    where = 'status IN (\'pending\',\'sent\')' + (' AND node=?' if node is not None else '')
    params = (node,) if node is not None else ()
    db.execute(f'UPDATE abuse_cases SET dispatch_allowed=0 WHERE {where}', params)
    scope = ' AND node=?' if node is not None else ''
    ts = s.now()
    db.execute("UPDATE commands SET status='cancelled',error=?,finished=? WHERE action='auto_ban' "
               "AND status='pending' AND delivered IS NULL" + scope, (error, ts, *params))
    reconcile(db, ts, node)


def reset_observations(db, node=None, uuid=None):
    clauses, args = [], []
    if node is not None:
        clauses.append('node=?'); args.append(node)
    if uuid is not None:
        clauses.append('uuid=?'); args.append(uuid)
    db.execute('DELETE FROM abuse_observations' + (' WHERE ' + ' AND '.join(clauses) if clauses else ''), args)


def invalidate_identity(db, node, target, uuid, ts):
    """Discard evidence and prevent redispatch to a different incarnation."""
    if not uuid:
        return
    args = (node, uuid, target)
    db.execute('DELETE FROM abuse_observations WHERE node=? AND uuid=? AND target=?', args)
    db.execute("UPDATE abuse_cases SET dispatch_allowed=0 WHERE node=? AND uuid=? AND target=? AND status IN ('pending','sent')", args)
    db.execute("UPDATE commands SET status='cancelled',error='identity_changed',finished=? WHERE action='auto_ban' "
               "AND status='pending' AND delivered IS NULL AND node=? AND uuid=? AND target=?", (ts, *args))
    # Delivered actions may already have run. Keep their acknowledgement path.
    reconcile(db, ts, node)


def configure(db, data):
    s.require(set(data) == {'id', 'policy', 'confirm'})
    node_id = s.number(data['id'], 1)
    row = db.execute('SELECT id,name FROM nodes WHERE id=?', (node_id,)).fetchone()
    s.require(row, '被控不存在')
    policy = validate_policy(data['policy'])
    s.require(isinstance(data['confirm'], str))
    if policy['enabled']:
        s.require(data['confirm'] == row['name'], '自动封禁可能停止容器，请输入完整节点名称确认')
    ts = s.now()
    cancel_waiting(db, node_id)
    reset_observations(db, node_id)
    if not policy['enabled'] or not policy['auto_ai']:
        db.execute("UPDATE abuse_cases SET ai_status='unavailable' WHERE node=? AND ai_status IN ('pending','running')", (node_id,))
    if not policy['telegram'] or not policy['telegram_details']:
        db.execute('DELETE FROM outbox WHERE kind=?', ('abuse:' + str(node_id),))
    db.execute('INSERT INTO abuse_policies(node,enabled,config,updated) VALUES(?,?,?,?) '
               'ON CONFLICT(node) DO UPDATE SET enabled=excluded.enabled,config=excluded.config,updated=excluded.updated,last_sampled=NULL',
               (node_id, int(policy['enabled']), dump(policy), ts))
    s.log(db, f"{'启用' if policy['enabled'] else '关闭'}自动滥用处置 · {row['name']} · 观察窗口已重置")
    return {'policy': policy}


def clear_node(db, node, *, remove=False):
    cancel_waiting(db, node, 'node_rebound')
    reset_observations(db, node)
    db.execute('DELETE FROM outbox WHERE kind=?', ('abuse:' + str(node),))
    if remove:
        db.execute('DELETE FROM abuse_policies WHERE node=?', (node,))
        db.execute('DELETE FROM abuse_cases WHERE node=?', (node,))
    else:
        ts = s.now()
        db.execute('UPDATE abuse_policies SET enabled=0,updated=?,last_sampled=NULL WHERE node=?', (ts, node))
        db.execute("UPDATE abuse_cases SET status='cancelled',error='node_rebound',finished=?,dispatch_allowed=0,"
                   "ai_status=CASE WHEN ai_status='disabled' THEN 'disabled' ELSE 'unavailable' END "
                   "WHERE node=? AND status IN ('pending','sent')", (ts, node))
        db.execute("UPDATE abuse_cases SET ai_status='unavailable' WHERE node=? AND ai_status IN ('pending','running')", (node,))


def clean(raw, row):
    if 'auto_ban_capable' in raw:
        s.require(type(raw['auto_ban_capable']) is bool)
    row['auto_ban_capable'] = bool(row.get('ban_capable') and raw.get('auto_ban_capable') is True)
    span = raw.get('sample_span')
    if span is not None:
        row['sample_span'] = s.number(span, 1, 600)


def fresh(node, sampled, ts):
    # The Agent's sample second is the deduplication key, not HTTP receive time.
    # A severely delayed or future-dated measurement never causes an action.
    slop = min(120, max(30, 2 * node['interval']))
    return (type(sampled) is int and ts - slop <= sampled <= ts + 30 and
            (node['sampled'] is None or sampled > node['sampled']))


def observation(row, previous, sampled, since):
    span = row.get('sample_span')
    # The entire measurement interval must be within this policy generation.
    # Also reject overlapping retransmitted deltas (one second for integer
    # timestamp rounding), rather than summing the same traffic twice.
    valid_span = (span is not None and sampled - span >= since and
                  (previous is None or sampled - span >= previous - 1))
    rx, tx = row.get('rx_bytes'), row.get('tx_bytes')
    if not valid_span or rx is None or tx is None:
        rx = tx = None
    new = row.get('new_tcp') if valid_span else None
    return (span if valid_span else None, rx, tx, new, row.get('tcp'), row.get('src_count'), row.get('dst_count'))


def coverage_limit(interval):
    # Permit collection/HTTP jitter, but not a lost ordinary heartbeat at the
    # configured cadence. Never extrapolate the length of an interval.
    return interval + max(3, min(30, interval // 3))


def coverage_segment(eligible, key, cutoff, interval):
    """Consecutive measurements plus the first rejected boundary, if observed."""
    limit = coverage_limit(interval)
    column = {'new_tcp': 'new_tcp', 'tcp': 'tcp', 'src': 'src', 'dst': 'dst'}.get(key)
    suffix = []
    interruption = None
    for row in reversed(eligible):
        if row['cadence'] != interval:  # Includes migration rows without coverage proof.
            interruption = 'cadence_mismatch'
        elif ((column is not None and row[column] is None) or
              (key == 'traffic' and (row['rx'] is None or row['tx'] is None))):
            interruption = 'measurement_missing'
        elif key in ('traffic', 'new_tcp') and (row['span'] is None or not 1 <= row['span'] <= limit
                                                or row['sampled'] - row['span'] < cutoff):
            interruption = 'delta_span_unusable'
        elif suffix:
            newer = suffix[-1]
            if newer['prior_sampled'] != row['sampled']:
                interruption = 'prior_sample_missing'
            elif not 0 < newer['sampled'] - row['sampled'] <= limit:
                interruption = 'gap_too_long'
            elif key in ('traffic', 'new_tcp') and abs(newer['sampled'] - newer['span'] - row['sampled']) > 1:
                interruption = 'delta_discontinuous'
        if interruption:
            break
        suffix.append(row)
    return suffix[::-1], interruption


def coverage_suffix(eligible, key, cutoff, interval):
    """Return only consecutive accepted reports with a valid rule measurement."""
    return coverage_segment(eligible, key, cutoff, interval)[0]


def coverage_diagnostics(db, data):
    """An admin-only explanation of sample counts, not a replay of a decision."""
    s.require(isinstance(data, dict) and set(data) == {'id', 'target', 'uuid'})
    ident = s.number(data['id'], 1)
    target = s.text(data['target'], 257)
    uuid = control.identity(data['uuid'])
    s.require(uuid, '实例标识无效，请刷新页面')
    node = db.execute('SELECT seen,sampled,interval,coverage_since,snapshot FROM nodes WHERE id=?',
                      (ident,)).fetchone()
    s.require(node, '节点已变更，请刷新页面')
    rows = json.loads(node['snapshot'])
    instance = next((row for row in rows if control.target_of(row) == target), None)
    s.require(instance and instance.get('uuid') == uuid, '实例已变更，请刷新页面')
    ts = s.now()
    sampled, interval = node['sampled'], node['interval']
    valid_interval = type(interval) is int and 5 <= interval <= 300
    limit = coverage_limit(interval) if valid_interval else None
    result = dict(status='available', sampled=sampled, interval_seconds=interval if valid_interval else None,
                  max_gap_seconds=limit, rules={})

    def unavailable(status):
        return dict(result, status=status)

    policy, since = get_policy(db, ident)
    if not policy['enabled']:
        return unavailable('policy_disabled')
    if maintenance.is_held(maintenance.active_scopes(db, ident, ts), target, uuid):
        return unavailable('maintenance')
    if (instance['status'] != 'Running' or instance.get('ban') is not False or
            instance.get('auto_ban_capable') is not True or sum(row.get('uuid') == uuid for row in rows) != 1):
        return unavailable('instance_ineligible')
    if limit is None:
        return unavailable('cadence_unavailable')
    if sampled is None or node['seen'] is None:
        return unavailable('no_report')
    if not s.online(node, ts) or not ts - limit <= sampled <= ts + 30:
        return unavailable('stale_report')
    last_policy = db.execute('SELECT last_sampled FROM abuse_policies WHERE node=?', (ident,)).fetchone()[0]
    boundary = maintenance.observation_after(maintenance.observation_boundaries(db, ident, ts), target, uuid)
    generation = max(since, node['coverage_since'] or since, boundary)
    if last_policy != sampled or sampled <= generation:
        return unavailable('policy_sample_unavailable')

    rules = {key: rule for key, rule in policy['rules'].items() if rule['enabled']}
    oldest = max(generation, sampled - max(rule['window_minutes'] for rule in rules.values()) * 60)
    # Restrict the PK range scan to one identity. Read at most one extra row
    # to identify a budget boundary; never scan the node or count all history.
    history = db.execute('SELECT sampled,span,rx,tx,new_tcp,tcp,src,dst,cadence,prior_sampled FROM abuse_observations '
                         'WHERE node=? AND uuid=? AND target=? AND sampled>? AND sampled<=? '
                         'ORDER BY sampled DESC LIMIT ?',
                         (ident, uuid, target, oldest, sampled, DIAGNOSTICS_MAX_ROWS + 1)).fetchall()
    extra = history.pop()['sampled'] if len(history) > DIAGNOSTICS_MAX_ROWS else None
    history.reverse()
    current_observed = bool(history and history[-1]['sampled'] == sampled)
    for key, rule in rules.items():
        window = rule['window_minutes']
        cutoff = max(generation, sampled - window * 60)
        if current_observed:
            eligible = [row for row in history if row['sampled'] > cutoff]
            suffix, interruption = coverage_segment(eligible, key, cutoff, interval)
        else:
            suffix, interruption = [], 'no_current_observation'
        limited = extra is not None and extra > cutoff and len(suffix) == DIAGNOSTICS_MAX_ROWS
        result['rules'][key] = dict(window_minutes=window, required=2 if key == 'traffic' else rule['observations'] + 1,
                                    samples=len(suffix), first=suffix[0]['sampled'] if suffix else None,
                                    last=sampled if suffix else None, limited=limited, interruption=interruption)
    return result


def evaluate(policy, observations, sampled, *, interval, coverage_since=None):
    """Return current reasons. interval=None is a veto-only pre-coverage comparison."""
    reasons = []
    if not observations or observations[-1]['sampled'] != sampled:
        return reasons
    for key, rule in policy['rules'].items():
        if not rule['enabled']:
            continue
        window = rule['window_minutes']
        cutoff = sampled - window * 60
        if interval is not None and coverage_since is not None:
            cutoff = max(cutoff, coverage_since)
        eligible = [r for r in observations if cutoff < r['sampled'] <= sampled]
        coverage = {}
        if interval is not None:
            eligible = coverage_suffix(eligible, key, cutoff, interval)
            if not eligible:
                continue
            limit = coverage_limit(interval)
            coverage['coverage'] = dict(max_gap_seconds=limit, max_span_seconds=limit,
                                        first=eligible[0]['sampled'], last=sampled, samples=len(eligible))
        if key == 'traffic':
            valid = eligible
            if interval is None:
                valid = [r for r in eligible if r['span'] is not None and r['sampled'] - r['span'] >= cutoff
                         and r['rx'] is not None and r['tx'] is not None]
                if not valid or valid[-1]['sampled'] != sampled:
                    continue
                start = len(valid) - 1
                while start > 0 and abs(valid[start]['sampled'] - valid[start]['span'] - valid[start - 1]['sampled']) <= 1:
                    start -= 1
                valid = valid[start:]
            elif len(valid) < 2:
                # One exceptionally large interval is not sustained imbalance.
                continue
            rx, tx = sum(r['rx'] for r in valid), sum(r['tx'] for r in valid)
            threshold = rule['threshold_gb']
            difference = abs(rx - tx)
            if difference > threshold * 1_000_000_000:
                reasons.append(dict(rule=key,window_minutes=window,threshold=threshold,
                                    hits=len(valid),observations=len(valid),value=round(difference / 1e9, 6),
                                    rx_bytes=rx,tx_bytes=tx,first=valid[0]['sampled'],last=sampled,**coverage))
            continue
        column = {'new_tcp':'new_tcp','tcp':'tcp','src':'src','dst':'dst'}[key]
        threshold = rule['threshold']
        if key == 'new_tcp':
            if interval is None:
                eligible = [r for r in eligible if r['span'] is not None and r['sampled'] - r['span'] >= cutoff]
            meets = lambda n: n is not None and n >= threshold
        else:
            meets = lambda n: n is not None and n > threshold
        # A real zero or low value can cover an interval, never count as a hit.
        if not eligible or eligible[-1]['sampled'] != sampled or not meets(eligible[-1][column]):
            continue
        hits = [r for r in eligible if meets(r[column])]
        if len(hits) > rule['observations']:
            reasons.append(dict(rule=key,window_minutes=window,threshold=threshold,
                                hits=len(hits),observations=rule['observations'],
                                value=max(r[column] for r in hits),first=hits[0]['sampled'],last=sampled,**coverage))
    return reasons


def safety_budget(db, node, ts, *, exclude_id=None):
    """Count distinct admissions, not successful stops or deliveries.

    Cases survive missing commands (e.g. restores); commands survive history
    purges. Use both, counting each ID once and aging from its latest known
    transition. A first delivery can exclude its own reservation, never other
    attempts. Unknown/nonterminal states never release an outstanding slot.
    """
    cutoff = ts - NODE_DAILY_WINDOW
    terminal = "('succeeded','failed','expired','cancelled')"
    recent = f'(created>? OR finished>? OR finished IS NULL OR status NOT IN {terminal})'
    rows = db.execute(
        'SELECT id,created,finished,status,CAST(NULL AS BIGINT) AS delivered,CAST(NULL AS BIGINT) AS expires FROM abuse_cases '
        "WHERE node=? AND status<>'suppressed' AND " + recent +
        ' UNION ALL SELECT id,created,finished,status,delivered,expires FROM commands '
        "WHERE node=? AND action='auto_ban' AND (" + recent + ' OR delivered>? OR '
        "(status='expired' AND delivered IS NOT NULL AND expires>?))",
        (node, cutoff, cutoff, node, cutoff, cutoff, cutoff, ts - control.ACK_GRACE)).fetchall()
    attempts, outstanding = {}, set()
    for row in rows:
        ident = row['id']
        if ident == exclude_id:
            continue
        latest = max(v for v in (row['created'], row['finished'], row['delivered']) if v is not None)
        attempts[ident] = max(attempts.get(ident, latest), latest)
        if (row['status'] not in ('succeeded', 'failed', 'expired', 'cancelled') or
                row['finished'] is None or
                (row['status'] == 'expired' and row['delivered'] is not None and
                 ts < row['expires'] + control.ACK_GRACE)):
            outstanding.add(ident)
    return dict(outstanding=len(outstanding),
                recent=sum(t > ts - NODE_ACTION_WINDOW for t in attempts.values()),
                daily=sum(t > cutoff for t in attempts.values()),
                minimum_spacing_seconds=NODE_ACTION_WINDOW,
                daily_window_seconds=NODE_DAILY_WINDOW, daily_limit=NODE_DAILY_LIMIT)


def migrate_fleet_budget(db, ts):
    """Reconcile even after a downgrade; never refund ledger-only admissions.

    First delivery excludes the task's own reservation, so the largest cap
    needs one additional distinct ID. IDs are unique within each source; its
    top N contains every candidate for the combined top N (including ties).
    """
    cutoff = ts - max(span for span, _ in FLEET_BUDGETS)
    limit = 1 + max(cap for _, cap in FLEET_BUDGETS)
    db.execute("""WITH recent_cases AS (
                    SELECT id,created FROM abuse_cases WHERE created>? AND status<>'suppressed'
                    ORDER BY created DESC,id LIMIT ?
                  ), recent_commands AS (
                    SELECT id,created FROM commands WHERE created>? AND action='auto_ban'
                    ORDER BY created DESC,id LIMIT ?
                  )
                  INSERT INTO abuse_admissions(id,created)
                  SELECT id,MAX(created) FROM (
                    SELECT * FROM recent_cases UNION ALL SELECT * FROM recent_commands
                  ) AS known GROUP BY id ORDER BY MAX(created) DESC,id LIMIT ?
                  ON CONFLICT(id) DO UPDATE SET created=excluded.created
                  WHERE abuse_admissions.created<excluded.created""",
               (cutoff, limit, cutoff, limit, limit))


def fleet_budget(db, ts, *, exclude_id=None):
    # Once the largest configured cap is met this can be a bounded index scan:
    # the newest rows are enough to test each nested window. Never count this
    # task's own reservation against its first delivery.
    recent = [row['created'] for row in db.execute(
        'SELECT created FROM abuse_admissions WHERE created>? AND id<>? ORDER BY created DESC LIMIT ?',
        (ts - FLEET_BUDGETS[-1][0], exclude_id or '', max(cap for _, cap in FLEET_BUDGETS))).fetchall()]
    exceeded = [span for span, cap in FLEET_BUDGETS if sum(at > ts - span for at in recent) >= cap]
    return dict(fleet_budget_windows=exceeded)


def safety_causes(safety, qualified_instances):
    causes = []
    if qualified_instances > 1:
        causes.append('shared_anomaly')
    if safety['outstanding']:
        causes.append('auto_action_unresolved')
    if safety['recent']:
        causes.append('node_action_spacing')
    if safety['daily'] >= NODE_DAILY_LIMIT:
        causes.append('node_daily_budget')
    if safety.get('fleet_budget_windows'):
        causes.append('fleet_action_budget')
    return causes


def guard_queued(db, node, ts, qualified, *, held_potential=0, coverage_potential=0):
    """Cancel blocked reservations lacking a delivery marker before dispatch.

    A queued task admitted before the current limits must not bypass them at
    first delivery. A delivered ID is deliberately untouched, including its
    acknowledgement path after expiry. Cancellation does not refund budget or
    assert that an inconsistent legacy record never ran.
    """
    ident = node['id']
    permitted = set()
    queued = db.execute("SELECT c.id,c.target,c.uuid,a.status AS case_status,a.context FROM commands c "
                        'LEFT JOIN abuse_cases a ON a.id=c.id AND a.node=c.node AND a.uuid=c.uuid AND a.target=c.target '
                        "WHERE c.node=? AND c.action='auto_ban' "
                        "AND c.status='pending' AND c.delivered IS NULL", (ident,)).fetchall()
    for task in queued:
        safety = safety_budget(db, ident, ts, exclude_id=task['id']) | fleet_budget(db, ts, exclude_id=task['id'])
        causes = safety_causes(safety, len(qualified) + held_potential + coverage_potential)
        # A missing or inconsistent case is not authorization for first delivery.
        if task['case_status'] != 'pending':
            causes.append('auto_case_unresolved')
        saved = json.loads(task['context']) if task['context'] is not None else {}
        refreshed = qualified.get((task['target'], task['uuid']))
        saved_rules = {r['rule'] for r in saved.get('reasons', [])}
        matching = [r for r in refreshed['reasons'] if r['rule'] in saved_rules] if refreshed else []
        if not matching:
            causes.append('observation_coverage')
        if not causes:
            db.execute('UPDATE abuse_cases SET context=? WHERE id=?',
                       (dump(dict(refreshed, reasons=matching)), task['id']))
            permitted.add(task['id'])
            continue
        error = causes[0]
        safety.update(causes=causes, qualified_instances=len(qualified), phase='first_delivery')
        if held_potential:
            safety['held_potential'] = held_potential
        if coverage_potential:
            safety['coverage_potential'] = coverage_potential
        db.execute("UPDATE commands SET status='cancelled',error=?,finished=? WHERE id=? "
                   "AND status='pending' AND delivered IS NULL", (error, ts, task['id']))
        if task['context'] is not None:
            context = dict(json.loads(task['context']), safety=safety)
            db.execute('UPDATE abuse_cases SET context=?,dispatch_allowed=0 WHERE id=?', (dump(context), task['id']))
        s.log(db, f"自动封禁下发已抑制 · {node['name']} · {task['target']} · {error}")
    if queued:
        reconcile(db, ts, ident)
    return permitted


def record_suppression(db, node, row, ts, policy, context, safety):
    """A local decision only: no command, inspection, AI work or notification."""
    ident, uuid, target = node['id'], row['uuid'], control.target_of(row)
    error = safety['causes'][0]
    # Keep a bounded audit trail of persistent conditions without making a new
    # case every heartbeat. A change of primary cause is separately auditable.
    if db.execute("SELECT 1 FROM abuse_cases WHERE node=? AND uuid=? AND target=? AND status='suppressed' "
                  'AND error=? AND created>? LIMIT 1',
                  (ident, uuid, target, error, ts - SUPPRESSION_INTERVAL)).fetchone():
        return
    context = dict(context, safety=safety)
    db.execute('INSERT INTO abuse_cases(id,node,target,uuid,created,finished,status,error,policy,context,ai_status,dispatch_allowed) '
               'VALUES(?,?,?,?,?,?,?,?,?,?,?,?)',
               (str(uuid4()), ident, target, uuid, ts, ts, 'suppressed', error, dump(policy), dump(context), 'disabled', 0))
    s.log(db, f"自动封禁已抑制 · {node['name']} · {target} · {error}")


def could_trigger(policy, row, values):
    if values[1] is not None and policy['rules']['traffic']['enabled']:
        return True
    for key, metric in METRIC_KEYS.items():
        rule, value = policy['rules'][key], row.get(metric)
        if rule['enabled'] and value is not None and (value >= rule['threshold'] if key == 'new_tcp' else value > rule['threshold']):
            return True
    return False


def rebuilding_peer(policy, row, history, sampled, boundary, interval):
    """An abnormal peer with evidence reset by maintenance is veto-only.

    Require an actual threshold hit now; simply receiving traffic or a normal
    measurement after maintenance must not block another instance's decision.
    Once there are enough clean samples to judge a rule, use the ordinary
    evidence path, not this missing-history precaution.
    """
    if not boundary:
        return False
    for key, rule in policy['rules'].items():
        cutoff = sampled - rule['window_minutes'] * 60
        if not rule['enabled'] or boundary <= cutoff:
            continue
        if key == 'traffic':
            rx, tx = row.get('rx_bytes'), row.get('tx_bytes')
            hit = rx is not None and tx is not None and abs(rx - tx) > rule['threshold_gb'] * 1_000_000_000
            required = 2
        else:
            value = row.get(METRIC_KEYS[key])
            hit = value is not None and (value >= rule['threshold'] if key == 'new_tcp' else value > rule['threshold'])
            required = rule['observations'] + 1
        if hit:
            eligible = [r for r in history if r['sampled'] > max(cutoff, boundary)]
            if len(coverage_suffix(eligible, key, max(cutoff, boundary), interval)) < required:
                return True
    return False


def on_report(db, node, rows, sampled, ts, *, deliver):
    """Collect evidence and return (valid retry context, first-delivery IDs)."""
    held = maintenance.enforce(db, node['id'], ts)
    if maintenance.NODE_SCOPE in held:
        return False, set()
    policy, since = get_policy(db, node['id'])
    if not policy['enabled'] or not fresh(node, sampled, ts) or sampled < since:
        return False, set()
    ident = node['id']
    previous = db.execute('SELECT last_sampled FROM abuse_policies WHERE node=?', (ident,)).fetchone()[0]
    if previous is not None and sampled <= previous:
        return False, set()
    db.execute('UPDATE abuse_policies SET last_sampled=? WHERE node=?', (sampled, ident))
    previous = max((v for v in (previous, node['sampled']) if v is not None), default=None)
    max_window = max(rule['window_minutes'] for rule in policy['rules'].values() if rule['enabled'])
    cutoff = max(since, sampled - max_window * 60)
    boundaries = maintenance.observation_boundaries(db, ident, ts)
    db.execute('DELETE FROM abuse_observations WHERE node=? AND sampled<=?', (ident, cutoff))
    counts = Counter(r.get('uuid') for r in rows if r.get('uuid'))
    candidates = [r for r in rows if r.get('auto_ban_capable') is True and r.get('ban') is False
                  and r['status'] == 'Running' and counts.get(r.get('uuid')) == 1]
    active = {(r['uuid'], control.target_of(r)) for r in candidates}
    for prior in db.execute('SELECT DISTINCT uuid,target FROM abuse_observations WHERE node=?', (ident,)).fetchall():
        if (prior['uuid'], prior['target']) not in active:
            db.execute('DELETE FROM abuse_observations WHERE node=? AND uuid=? AND target=?',
                       (ident, prior['uuid'], prior['target']))
    control.expire(db, ts)
    reconcile(db, ts, ident)
    busy = bool(db.execute("SELECT 1 FROM commands WHERE node=? AND status='pending' LIMIT 1", (ident,)).fetchone())
    qualified = []
    held_potential = coverage_potential = 0
    for row in candidates:
        uuid, target = row['uuid'], control.target_of(row)
        boundary = maintenance.observation_after(boundaries, target, uuid)
        values = observation(row, previous, sampled, max(since, boundary))
        if maintenance.is_held(held, target, uuid):
            # No evidence or decisions for this instance. Conservatively count
            # a possible qualifying peer so a hold cannot bypass the shared-
            # anomaly guard for another instance in this same report.
            if deliver and could_trigger(policy, row, values):
                held_potential += 1
            continue
        if sampled <= boundary or all(v is None for v in values[1:]):
            if deliver and rebuilding_peer(policy, row, [], sampled, boundary, node['interval']):
                held_potential += 1
            continue
        db.execute('INSERT INTO abuse_observations(node,uuid,target,sampled,span,rx,tx,new_tcp,tcp,src,dst,cadence,prior_sampled) '
                   'VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?) ON CONFLICT(node,uuid,target,sampled) DO NOTHING',
                   (ident, uuid, target, sampled, *values, node['interval'], previous))
        if not deliver:
            continue
        # Skip expensive scans when none of the current values could trigger.
        if not could_trigger(policy, row, values) and not (boundary and rebuilding_peer(
                policy, row, [], sampled, boundary, node['interval'])):
            continue
        history = db.execute('SELECT sampled,span,rx,tx,new_tcp,tcp,src,dst,cadence,prior_sampled FROM abuse_observations '
                             'WHERE node=? AND uuid=? AND target=? AND sampled>? ORDER BY sampled',
                             (ident, uuid, target, max(cutoff, boundary))).fetchall()
        baseline = {r['rule'] for r in evaluate(policy, history, sampled, interval=None)}
        if not baseline:
            if rebuilding_peer(policy, row, history, sampled, boundary, node['interval']):
                held_potential += 1
            continue
        # The stricter suffix can discard balancing traffic; an absolute
        # difference on that suffix alone must not create a new rule hit.
        covered = evaluate(policy, history, sampled, interval=node['interval'],
                           coverage_since=max(node['coverage_since'] or 0, boundary))
        reasons = [r for r in covered if r['rule'] in baseline]
        if not reasons:
            # Tightening the gate must not turn a shared anomaly into a
            # single admitted target. Old-style matches can only veto.
            coverage_potential += 1
            continue
        metrics = {k: row[k] for k in s.METRICS if row.get(k) is not None}
        qualified.append((row, {'reasons': reasons, 'metrics': metrics}))

    if not deliver:
        return True, set()
    # Also check existing reservations, even if nothing qualifies right now.
    # This runs before control.dispatch and never alters a delivered command.
    permit = set()
    if busy:
        by_identity = {(control.target_of(row), row['uuid']): context for row, context in qualified}
        permit = guard_queued(db, node, ts, by_identity, held_potential=held_potential,
                              coverage_potential=coverage_potential)
    if not qualified:
        return True, permit
    # Decide only after seeing every candidate in this report. Multiple distinct
    # instances meeting existing rules are a shared anomaly, not an invitation
    # to pick the first container to stop. Include targets still in cooldown in
    # this check, since a previous disposition does not rule out a shared cause.
    safety = safety_budget(db, ident, ts) | fleet_budget(db, ts)
    causes = safety_causes(safety, len(qualified) + held_potential + coverage_potential)
    safety.update(causes=causes, qualified_instances=len(qualified), phase='admission')
    if held_potential:
        safety['held_potential'] = held_potential
    if coverage_potential:
        safety['coverage_potential'] = coverage_potential
    for row, context in qualified:
        uuid, target = row['uuid'], control.target_of(row)
        # Suppressions are not admissions and must not extend action cooldown.
        if db.execute("SELECT 1 FROM abuse_cases WHERE node=? AND uuid=? AND status<>'suppressed' AND created>? LIMIT 1",
                      (ident, uuid, ts - COOLDOWN)).fetchone():
            continue
        if causes:
            record_suppression(db, node, row, ts, policy, context, safety)
            continue
        if busy:
            continue
        task_id = str(uuid4())
        db.execute('INSERT INTO abuse_admissions(id,created) VALUES(?,?)', (task_id, ts))
        expires = ts + max(AUTO_TTL, node['interval'] + 60)
        db.execute('INSERT INTO commands(id,node,target,uuid,action,status,created,expires) VALUES(?,?,?,?,?,?,?,?)',
                   (task_id, ident, target, uuid, 'auto_ban', 'pending', ts, expires))
        db.execute('INSERT INTO abuse_cases(id,node,target,uuid,created,status,policy,context,ai_status) '
                   'VALUES(?,?,?,?,?,?,?,?,?)',
                   (task_id, ident, target, uuid, ts, 'pending', dump(policy), dump(context),
                    'pending' if policy['auto_ai'] else 'disabled'))
        operations.record(db, ts, 'system', 'control/auto_ban', node=ident, node_name=node['name'],
                          target=target, job=task_id, outcome='queued')
        permit.add(task_id)
        s.log(db, f"自动封禁请求 · {node['name']} · {target} · " + '、'.join(LABELS[r['rule']] for r in context['reasons']))
        busy = True  # Preserve the existing node-level serialization gate.
    return True, permit


def dispatch_info(db, task):
    case = db.execute('SELECT status,dispatch_allowed,policy FROM abuse_cases WHERE id=? AND node=? AND uuid=? AND target=?',
                      (task['id'], task['node'], task['uuid'], task['target'])).fetchone()
    if not case or case['status'] not in ('pending', 'sent') or not case['dispatch_allowed']:
        return None
    policy, _ = get_policy(db, task['node'])
    if not policy['enabled']:
        return None
    if task['delivered'] is None:
        # Defense in depth for a first delivery; the report path above supplies
        # shared-anomaly cancellation and its audit record. Never gate a valid
        # same-ID retry on its own admission or invalidate a delivered result.
        ts = s.now()
        if case['status'] != 'pending' or safety_causes(
                safety_budget(db, task['node'], ts, exclude_id=task['id']) | fleet_budget(db, ts, exclude_id=task['id']), 0):
            return None
    return {'inspect': bool(json.loads(case['policy'])['auto_ai'])}


def sent(db, task_id):
    db.execute("UPDATE abuse_cases SET status='sent' WHERE id=? AND status='pending'", (task_id,))


def expected_snapshot(ident):
    return 'iaudit-auto-' + ident


def validate_result(db, task, data, ts):
    case = db.execute('SELECT policy FROM abuse_cases WHERE id=?', (task['id'],)).fetchone()
    s.require(case, '自动封禁记录不存在')
    s.require({'id','ok'} <= set(data) <= {'id','ok','error','snapshot','evidence','inspection_error'})
    snap = data.get('snapshot')
    s.require(snap is None or snap == expected_snapshot(task['id']), '快照名称与任务不匹配')
    s.require(not data['ok'] or snap is not None, '自动封禁必须确认已保留快照')
    evidence, inspect_error = None, data.get('inspection_error')
    requested = json.loads(case['policy'])['auto_ai']
    if inspect_error is not None:
        s.require(isinstance(inspect_error,str) and inspect_error in inspection.ERROR_CODES, '取证结果无效')
    if data.get('evidence') is not None:
        s.require(requested and inspect_error is None, '未授权或互相矛盾的取证结果')
        try:
            evidence = inspection.encode_evidence(data['evidence'])
            sampled = data['evidence']['sampled']
            latest = min(ts, task['expires']) + inspection.CLOCK_SKEW
            s.require(task['delivered'] - inspection.CLOCK_SKEW <= sampled <= latest and
                      sampled * 1000 + data['evidence']['duration_ms'] <= (latest + 1) * 1000)
        except (TypeError, ValueError, KeyError):
            evidence, inspect_error = None, 'collection_failed'
    if requested and evidence is None and inspect_error is None:
        inspect_error = 'inspection_failed'
    return snap, evidence, inspect_error


def notify(db, case, name, status, snapshot, error):
    policy, context = json.loads(case['policy']), json.loads(case['context'])
    current, _ = get_policy(db, case['node'])
    if not policy['telegram'] or not current['telegram']:
        return
    title = {'succeeded':'自动封禁成功','failed':'自动封禁未成功','expired':'自动封禁结果未确认'}.get(status)
    if not title:
        return
    message = f"{title} · {name}\n{case['target']}"
    if policy['telegram_details'] and current['telegram_details']:
        for reason in context['reasons']:
            label = LABELS[reason['rule']]
            if reason['rule'] == 'traffic':
                message += f"\n{label} {reason['value']:.2f} GB（>{reason['threshold']} GB；{reason['window_minutes']} 分钟）"
                message += f"\n下行 {reason['rx_bytes']/1e9:.2f} GB / 上行 {reason['tx_bytes']/1e9:.2f} GB"
            else:
                message += f"\n{label}峰值 {reason['value']} · {reason['hits']} 次超限（{reason['window_minutes']} 分钟）"
        m = context['metrics']
        metrics = [f"TCP {m['tcp']}"] if 'tcp' in m else []
        if 'new_tcp' in m: metrics.append(f"新观察 TCP {m['new_tcp']}")
        if 'cpu' in m: metrics.append(f"CPU {m['cpu']:.1f}%")
        if 'memory' in m: metrics.append(f"内存 {m['memory']/1e6:.0f} MB")
        if metrics: message += '\n封禁前指标：' + ' · '.join(metrics)
        if snapshot: message += '\n保留快照：' + snapshot
        if error: message += '\n结果代码：' + error
    db.execute('INSERT INTO outbox(ts,body,kind) VALUES(?,?,?)', (s.now(), message[:3500], 'abuse:' + str(case['node'])))


def finish(db, task, name, status, error, ts, result):
    case = db.execute('SELECT * FROM abuse_cases WHERE id=?', (task['id'],)).fetchone()
    if not case:
        return
    snapshot, evidence, inspect_error = result
    policy = json.loads(case['policy'])
    current, _ = get_policy(db, task['node'])
    ai = ('pending' if status == 'succeeded' and current['enabled'] and current['auto_ai'] else 'unavailable') if policy['auto_ai'] else 'disabled'
    db.execute('UPDATE abuse_cases SET status=?,error=?,finished=?,snapshot=?,evidence=?,inspection_error=?,ai_status=?,dispatch_allowed=0 WHERE id=?',
               (status,error,ts,snapshot,evidence,inspect_error,ai,task['id']))
    reset_observations(db, task['node'], task['uuid'])
    notify(db,case,name,status,snapshot,error)
    s.log(db, f"自动封禁{'成功' if status == 'succeeded' else '未成功'} · {name} · {task['target']}")


def reconcile(db, ts, node=None):
    where = "a.status IN ('pending','sent')" + (' AND a.node=?' if node is not None else '')
    args = (node,) if node is not None else ()
    rows = db.execute('SELECT a.*,c.status AS command_status,c.error AS command_error,c.delivered AS command_delivered,'
                      'c.finished AS command_finished,n.name AS node_name FROM abuse_cases a LEFT JOIN commands c '
                      "ON c.id=a.id AND c.node=a.node AND c.target=a.target AND c.uuid=a.uuid AND c.action='auto_ban' "
                      'LEFT JOIN nodes n ON n.id=a.node WHERE ' + where, args).fetchall()
    for case in rows:
        command_status = case['command_status']
        if command_status == 'pending':
            continue
        if command_status in ('succeeded','failed'):
            # Normal acknowledgements update both records atomically. A legacy or
            # interrupted restore with no corresponding evidence cannot invent success.
            status, error = 'cancelled', 'result_missing'
        elif command_status == 'expired':
            status, error = 'expired', case['command_error'] or 'expired'
        else:
            status, error = 'cancelled', case['command_error'] or 'cancelled'
        finished = case['command_finished']
        # A verified terminal command may have ended days before maintenance
        # runs. Do not restart its budget from the reconciliation timestamp.
        if (command_status not in ('succeeded', 'failed', 'expired', 'cancelled') or
                finished is None or finished < case['created']):
            finished = ts
        db.execute('UPDATE abuse_cases SET status=?,error=?,finished=?,dispatch_allowed=0,ai_status=CASE '
                   "WHEN ai_status='disabled' THEN 'disabled' ELSE 'unavailable' END WHERE id=?",
                   (status,error,finished,case['id']))
        if status == 'expired' and case['command_delivered'] is not None:
            notify(db,case,case['node_name'] or '未知节点',status,case['snapshot'],error)


def history_guard(ts):
    """Keep reservations, active reviews and the full safety-budget horizon.

    Case rows may be the only remaining evidence after restoring an archive
    without command rows, so a history purge must not replenish the budget.
    Only append this constant predicate to queries against abuse_cases.
    """
    terminal = "('succeeded','failed','expired','cancelled','suppressed')"
    cutoff = ts - NODE_DAILY_WINDOW
    return (f" AND status IN {terminal} AND ai_status NOT IN ('pending','running')"
            " AND (status='suppressed' OR (created<=? AND finished<=?))"
            ' AND NOT EXISTS (SELECT 1 FROM commands c WHERE c.id=abuse_cases.id AND '
            "(c.status='pending' OR (c.status='expired' AND c.delivered IS NOT NULL AND c.expires+?>?)))",
            (cutoff, cutoff, control.ACK_GRACE, ts))


def prune_fleet_budget(db, ts):
    db.execute('DELETE FROM abuse_admissions WHERE created<=?', (ts - FLEET_BUDGETS[-1][0],))


def maintain(db, ts, retention_days):
    reconcile(db, ts)
    prune_fleet_budget(db, ts)
    db.execute('DELETE FROM abuse_observations WHERE sampled<?', (ts - MAX_WINDOW * 60 - 120,))
    guard, args = history_guard(ts)
    db.execute('DELETE FROM abuse_cases WHERE finished<?' + guard, (ts - retention_days * 86400, *args))


def enrich(db, nodes):
    for node in nodes:
        node['abuse_policy'], _ = get_policy(db, node['id'])
        node['abuse_policy_capacity'] = cadence_capacity(node['abuse_policy'], node['interval'])
        node['abuse_cases'] = []
        for case in db.execute('SELECT id,target,created,finished,status,error,snapshot,context,ai_status,ai_report,inspection_error '
                               'FROM abuse_cases WHERE node=? ORDER BY created DESC,id DESC LIMIT 10', (node['id'],)):
            summary = dict(case)
            context = json.loads(summary.pop('context'))
            summary['reasons'] = context['reasons']
            if 'safety' in context:
                summary['safety'] = context['safety']
            node['abuse_cases'].append(summary)
        for row in node['instances']:
            row.setdefault('auto_ban_capable', False)
