"""Private, expiring receipts for manual audits. This is not a work queue."""
import json
import logging
import re
import secrets
import threading

from . import administrators, ai_response, operations, store as s


HOURS, LIMIT, FLEET_LIMIT = 24, 30, 1024
SCHEMA = """
CREATE TABLE IF NOT EXISTS audit_receipts(
 seq INTEGER PRIMARY KEY,id TEXT UNIQUE NOT NULL,owner TEXT NOT NULL,owner_revision TEXT NOT NULL,
 created BIGINT NOT NULL,finished BIGINT,level TEXT NOT NULL,trace TEXT NOT NULL,
 status TEXT NOT NULL CHECK(status IN ('running','succeeded','failed')),
 ai_status TEXT,ai_error TEXT,report_id BIGINT,report_ref TEXT);
CREATE INDEX IF NOT EXISTS audit_receipts_owner ON audit_receipts(owner,owner_revision,seq DESC);
CREATE INDEX IF NOT EXISTS audit_receipts_age ON audit_receipts(created);
"""
_UNAVAILABLE = '审计任务不可用或已过期。请先查看最近报告，不要直接重复提交。'
_INTERRUPTED = '主控已失去任务进度，无法确认是否已发送或计费。请核对中转记录和最近报告，不要直接重试。'
_UNSAVED = '主控无法确认报告已保存。请核对最近报告及中转记录，勿直接重试。'


def prune(db, ts):
    db.execute('DELETE FROM audit_receipts WHERE created<=? OR NOT EXISTS '
               '(SELECT 1 FROM administrators a WHERE a.id=audit_receipts.owner AND a.revision=audit_receipts.owner_revision)',
               (ts - HOURS * 3600,))


def _authorize(db, owner):
    account = administrators.current(db, *owner)
    if not account:
        raise s.Denied
    administrators.authorize(account, 'audit')


def _job_id(data):
    s.require(set(data) == {'id'} and type(data['id']) is str and re.fullmatch('[0-9a-f]{32}', data['id']),
              '审计任务编号无效')
    return data['id']


def _trace(data, *, initial=False):
    # Only these three fields are known across a crash. Never infer the last
    # network stage from the absence of a committed final result.
    summary = {k: data[k] for k in ('request_id', 'stream', 'started_at')}
    if not initial:
        if data.get('stage') in ('preparing', 'connect', 'send', 'headers', 'body', 'decode', 'complete'):
            summary['stage'] = data['stage']
        for k in ('elapsed_ms', 'sent_ms', 'headers_ms', 'response_status', 'prompt_tokens', 'completion_tokens'):
            if type(data.get(k)) is int and 0 <= data[k] <= 10**9:
                summary[k] = data[k]
    return summary


class Ticket:
    def __init__(self, operation):
        self.ident = secrets.token_hex(16)
        # Not the job ID or upstream request ID. A newly inserted SQLite report
        # can reuse the numeric ID of a deleted report, but not this binding.
        self.report_ref = secrets.token_hex(16)
        self.operation = operation

    def reserve(self, db, owner, level, trace):
        _authorize(db, owner)
        ts = s.now()
        prune(db, ts)
        db.execute('INSERT INTO audit_receipts(id,owner,owner_revision,created,level,trace,status) '
                   "VALUES(?,?,?,?,?,?,'running')", (self.ident, *owner, ts, level, json.dumps(_trace(trace, initial=True))))
        db.execute('DELETE FROM audit_receipts WHERE owner=? AND owner_revision=? AND seq <= '
                   '(SELECT seq FROM audit_receipts WHERE owner=? AND owner_revision=? ORDER BY seq DESC LIMIT 1 OFFSET ?)',
                   (*owner, *owner, LIMIT))
        db.execute('DELETE FROM audit_receipts WHERE seq <= (SELECT seq FROM audit_receipts ORDER BY seq DESC LIMIT 1 OFFSET ?)',
                   (FLEET_LIMIT,))

    def finish(self, db, result):
        # Called in the same transaction as the report insert. No prompt,
        # process evidence, host/target names, exception text or response copy.
        status, report_id = result['status'], result.get('report_id')
        error = result.get('ai_error')
        if error:
            error = json.dumps({k: error[k] for k in ('code', 'http_status', 'timeout_seconds', 'elapsed_ms')})
        ts = s.now()
        db.execute('UPDATE audit_receipts SET finished=?,status=?,ai_status=?,ai_error=?,trace=?,report_id=?,report_ref=? '
                   "WHERE id=? AND status='running'", (ts, status, result.get('ai_status'), error,
                   json.dumps(_trace(result['ai_trace'])), report_id, self.report_ref if report_id else None, self.ident))
        # Operation history is best effort; a reporting error must not discard
        # the report or poison the surrounding PostgreSQL transaction.
        db.execute('SAVEPOINT audit_operation')
        try:
            operations.record(db, ts, **self.operation, outcome='applied' if status == 'succeeded' else 'failed')
        except Exception as exc:
            db.execute('ROLLBACK TO SAVEPOINT audit_operation')
            logging.warning('Audit operation record unavailable: %s', type(exc).__name__)
        db.execute('RELEASE SAVEPOINT audit_operation')


class Jobs:
    # Exactly one controller process owns live traces. Nothing reads the table
    # to schedule work. A missing worker ALWAYS means unknown outcome, not retry.
    def __init__(self, path):
        self.path = path
        self._lock = threading.Lock()
        self._entries = {}

    def _item(self, row):
        ident = row['id']
        item = dict(id=ident, status=row['status'], ai_trace=json.loads(row['trace']))
        if row['status'] == 'running':
            live = self._entries.get(ident)
            if live is None:
                item.update(status='interrupted', error=_INTERRUPTED)
            else:
                item['ai_trace'] = live.snapshot()
            return item
        if row['ai_status']:
            item['ai_status'] = row['ai_status']
        if row['ai_error']:
            item['ai_error'] = json.loads(row['ai_error'])
        if row['linked_id'] is not None:
            item['report_id'] = row['linked_id']
        elif row['report_id'] is not None:
            item.update(report_unavailable=True, error='对应审计报告已清理或不可用。')
        elif row['ai_error']:
            item['error'] = ai_response.failure_hint(item['ai_error'], item['ai_trace'])
        else:
            item['error'] = _UNSAVED
        return item

    def _read(self, owner, route, data):
        history = route == 'history'
        if history:
            s.require(not data)
        else:
            ident = _job_id(data)
        extra = ',r.ts,r.node,r.body,r.evidence' if route == 'report' else ''
        # Read the live trace and DB state as a pair: a worker unregisters
        # only after its terminal transaction commits and releases the DB.
        with self._lock, s.connect(self.path) as db:
            _authorize(db, owner)
            now = s.now()
            sql = ('SELECT a.*,r.id AS linked_id,r.host,r.target' + extra + ' FROM audit_receipts a '
                   'LEFT JOIN reports r ON r.id=a.report_id AND r.audit_ref=a.report_ref AND r.level=a.level '
                   'WHERE a.owner=? AND a.owner_revision=? AND a.created>? AND a.created<=? ')
            args = (*owner, now - HOURS * 3600, now)
            if history:
                items = []
                for row in db.execute(sql + 'ORDER BY a.seq DESC LIMIT ?', (*args, LIMIT)):
                    item = self._item(row)
                    item.update(level=row['level'], created=row['created'], finished=row['finished'])
                    if row['linked_id'] is not None:
                        item.update(host=row['host'], target=row['target'])
                    items.append(item)
                return dict(limit=LIMIT, retention_hours=HOURS, items=items)
            row = db.execute(sql + 'AND a.id=?', (*args, ident)).fetchone()
            s.require(row, _UNAVAILABLE)
            item = self._item(row)
            if route == 'report':
                s.require(row['linked_id'] is not None, '对应审计报告已清理、尚未完成或不可用。')
                report = {k: row[k] for k in ('ts', 'host', 'target', 'node', 'level', 'body')}
                report.update(id=row['linked_id'], has_evidence=row['evidence'] is not None)
                item.update(report=report, evidence=json.loads(row['evidence']) if report['has_evidence'] else None)
            elif item['status'] == 'running':
                return dict(id=ident, status='running', **item['ai_trace'])  # original polling shape
            return item

    def status(self, owner, data):
        return self._read(owner, 'status', data)

    def history(self, owner, data):
        return self._read(owner, 'history', data)

    def report(self, owner, data):
        return self._read(owner, 'report', data)

    def start(self, owner, operation, level, trace, execute, release):
        ticket = Ticket(operation)
        ident = ticket.ident
        receipt = dict(id=ident, status='running', **trace.snapshot())

        def worker():
            try:
                try:
                    execute(ticket)  # commits the report and terminal receipt together
                    return
                except ai_response.Failure as exc:  # Metric-only failure, no process report.
                    failure = dict(status='failed', ai_status='failed', ai_error=exc.details, ai_trace=exc.trace)
                except Exception:
                    failure = dict(status='failed', ai_trace=trace.snapshot())
                try:
                    with s.connect(self.path, True) as db:
                        ticket.finish(db, failure)
                except Exception as exc:
                    # The original admission remains visible as interrupted.
                    logging.warning('Audit receipt update unavailable: %s', type(exc).__name__)
            finally:
                with self._lock:
                    self._entries.pop(ident, None)
                release()

        # Commit the admission before the first possible outbound byte. If it
        # cannot be saved no worker starts. Don't keep a DB lock during I/O.
        with self._lock:
            with s.connect(self.path, True) as db:
                ticket.reserve(db, owner, level, receipt)
            self._entries[ident] = trace
            try:
                threading.Thread(target=worker, name='manual-audit', daemon=True).start()
            except Exception:
                del self._entries[ident]
                with s.connect(self.path, True) as db:
                    db.execute('DELETE FROM audit_receipts WHERE id=?', (ident,))
                raise
        return receipt
