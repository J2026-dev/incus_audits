"""Bounded, single-controller receipts for manual audits. Never replay model calls."""
import logging
import re
import secrets
import threading
import time

from . import ai_response, operations, store as s


class Jobs:
    # The service's existing AI lock excludes parallel manual/automatic work.
    # Keep only the trace and result identifiers after dispatch, never a model
    # request, API key, session cookie, process snapshot, or provider response.
    def __init__(self, path):
        self.path = path
        self._lock = threading.Lock()
        self._entries = {}

    def _prune(self):
        cutoff = time.monotonic() - 1800
        for ident, (_, _, _, finished) in list(self._entries.items()):
            if finished is not None and finished <= cutoff:
                del self._entries[ident]

    @staticmethod
    def _running(ident, trace):
        return dict(id=ident, status='running', **trace.snapshot())

    def status(self, owner, data):
        s.require(set(data) == {'id'} and type(data['id']) is str and re.fullmatch('[0-9a-f]{32}', data['id']),
                  '审计任务编号无效')
        ident = data['id']
        with self._lock:
            self._prune()
            entry = self._entries.get(ident)
            s.require(entry and entry[0] == owner, '审计任务不可用或已过期。请先查看最近报告，不要直接重复提交。')
            _, trace, result, _ = entry
            return self._running(ident, trace) if result is None else dict(result, id=ident)

    def start(self, owner, operation, trace, execute, release):
        ident = secrets.token_hex(16)  # Independent from the ID sent to the relay.
        receipt = self._running(ident, trace)

        def worker():
            try:
                try:
                    result = execute()
                except ai_response.Failure as exc:  # Metric-only failure: no saved process report.
                    result = dict(status='failed', ai_status='failed', error=str(exc),
                                  ai_error=exc.details, ai_trace=exc.trace)
                except Exception:
                    # Persistence can fail after a billable call. Don't leak exception text.
                    result = dict(status='failed', error='主控无法确认报告已保存。请核对最近报告及中转记录，勿直接重试。',
                                  ai_trace=trace.snapshot())
                try:
                    with s.connect(self.path, True) as db:
                        operations.record(db, s.now(), **operation,
                                          outcome='applied' if result['status'] == 'succeeded' else 'failed')
                except Exception as exc:
                    logging.warning('Audit operation record unavailable: %s', type(exc).__name__)
                with self._lock:
                    self._entries[ident] = (owner, trace, result, time.monotonic())
            finally:
                release()

        with self._lock:
            self._prune()
            while len(self._entries) >= 64:
                del self._entries[next(iter(self._entries))]
            self._entries[ident] = (owner, trace, None, None)
            try:
                threading.Thread(target=worker, name='manual-audit', daemon=True).start()
            except Exception:
                del self._entries[ident]
                raise  # Caller retains responsibility for the AI lock until start succeeds.
        return receipt
