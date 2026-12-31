"""Offline receipt persistence, collision and failure boundaries for both stores."""
import json
import multiprocessing
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from audit import administrators, ai_jobs, ai_response, services, store as s


ENV = dict(AI_BASE_URL='https://model.invalid/v1', AI_API_KEY='private-test-key',
           AI_MODEL='private-test-model', AI_ENABLED=True, AI_SYSTEM_PROMPT='private-test-prompt')
TARGET = dict(id=1, target='synthetic/private-target', level='snapshot')
OP = dict(actor='operator', action='audit')


def make_owner(path, name='operator'):
    with s.connect(path, True) as db:
        administrators.change(db, ('create', name, False, ['audit'], 'fixture-only'))
        row = administrators.account(db, name)
        return row['id'], row['revision']


def _crash_after_simulated_send(path, owner):
    """Disposable child only: interrupt the worker without a finally/commit."""
    def relay(*args, **kwargs):
        trace = kwargs['ai_trace']
        trace.mark('headers')
        path.with_suffix('.sent').write_text(trace.request_id, encoding='ascii')
        os._exit(27)

    svc = services.Services(path, ENV)
    with patch('audit.services.evidence', return_value=('node', {})), \
            patch('audit.services.request', side_effect=relay):
        svc.analyze(TARGET, background=(owner, OP))
        svc.ai_lock.acquire(timeout=8)  # Keep the child alive until the simulated send.


def verify_receipt_cycle(case, path):
    owner = make_owner(path)
    svc = services.Services(path, ENV)
    during = []

    def relay(*args, **kwargs):
        trace = kwargs['ai_trace']
        trace.mark('headers')
        # A separate writer must not be blocked during remote I/O.
        with s.connect(path, True) as db:
            row = dict(db.execute('SELECT * FROM audit_receipts').fetchone())
            s.put(db, 'receipt_test', 1)
        cold = ai_jobs.Jobs(path).status(owner, {'id': row['id']})
        during.append((row, cold))
        trace.mark('body', 200)
        return {'choices': [{'message': {'content': 'private-response'}}], 'usage': {'prompt_tokens': 42}}

    def broken_operation(db, *args, **kwargs):
        # Exercise a real failed SQL statement, not just a Python exception:
        # PostgreSQL refuses further statements until rollback to the savepoint.
        db.execute('SELECT * FROM missing_receipt_operation_fixture')

    with patch('audit.services.evidence', return_value=('private-node', {'test': 'private-input'})), \
            patch('audit.services.request', side_effect=relay) as send:
        with patch('audit.ai_jobs.operations.record', side_effect=broken_operation) as record, \
                case.assertLogs(level='WARNING') as logs:
            receipt = svc.analyze(TARGET, background=(owner, OP))
            case.assertTrue(svc.ai_lock.acquire(timeout=12))
            svc.ai_lock.release()
        record.assert_called_once()
        case.assertNotIn('missing_receipt_operation_fixture', str(logs.output))
        query = dict(id=receipt['id'])
        (initial, interrupted), = during
        case.assertEqual(initial['status'], 'running')
        case.assertEqual(interrupted['status'], 'interrupted')
        case.assertEqual(set(interrupted['ai_trace']), {'started_at', 'request_id', 'stream'})
        case.assertEqual(interrupted['ai_trace']['request_id'], receipt['request_id'])
        case.assertNotIn('ai_status', interrupted)
        case.assertNotIn('report_id', interrupted)
        s.init(path)  # Idempotent upgrade must not reset or replay a receipt.
        jobs = ai_jobs.Jobs(path)
        terminal = jobs.status(owner, query)
        case.assertEqual(terminal['status'], 'succeeded')
        case.assertEqual(terminal['ai_trace']['prompt_tokens'], 42)
        report = jobs.report(owner, query)['report']
        case.assertIn('private-response', report['body'])
        case.assertNotIn('audit_ref', report)
        case.assertEqual(terminal['report_id'], report['id'])
        with s.connect(path, True) as db:
            final = dict(db.execute('SELECT * FROM audit_receipts').fetchone())
            case.assertNotIn('private-', json.dumps([initial, final]))
            case.assertNotIn(owner[0], json.dumps(terminal))
            # Even reusing every displayed identifier must not reattach an old receipt.
            db.execute('DELETE FROM reports WHERE id=?', (report['id'],))
            db.execute('INSERT INTO reports(id,ts,host,target,level,body,node) VALUES(?,?,?,?,?,?,?)',
                       tuple(report[k] for k in ('id', 'ts', 'host', 'target', 'level', 'body', 'node')))
        missing, = jobs.history(owner, {})['items']
        case.assertFalse({'target', 'host', 'report_id'} & missing.keys())
        case.assertIs(missing['report_unavailable'], True)
        with case.assertRaises(ValueError):
            jobs.report(owner, query)
        send.assert_called_once()


class ReceiptBoundaries(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.path = Path(tmp.name) / 'receipts.sqlite3'
        s.init(self.path)

    def test_cold_start_and_reused_id(self):
        verify_receipt_cycle(self, self.path)

    def test_abrupt_process_exit_does_not_replay_or_infer_delivery(self):
        owner = make_owner(self.path)
        child = multiprocessing.get_context('spawn').Process(
            target=_crash_after_simulated_send, args=(self.path, owner))
        child.start()
        try:
            child.join(20)
            self.assertEqual(child.exitcode, 27)
        finally:
            if child.is_alive():
                child.kill()
                child.join()
            child.close()
        sent = self.path.with_suffix('.sent').read_text(encoding='ascii')
        with patch('audit.services.request') as send:
            for _ in range(2):
                s.init(self.path)
                jobs = services.Services(self.path, ENV).audit_jobs
                item, = jobs.history(owner, {})['items']
                self.assertEqual(item['status'], 'interrupted')
                self.assertEqual(item['ai_trace']['request_id'], sent)
                self.assertNotIn('stage', item['ai_trace'])
                self.assertNotIn('report_id', item)
                self.assertEqual(jobs.status(owner, {'id': item['id']})['status'], 'interrupted')
                with self.assertRaises(ValueError):
                    jobs.report(owner, {'id': item['id']})
            send.assert_not_called()

    def test_same_name_recreated_while_waiting_cannot_inherit_receipt(self):
        owner = make_owner(self.path)
        svc = services.Services(self.path, ENV)
        replacements = []

        def relay(*args, **kwargs):
            with s.connect(self.path, True) as db:
                administrators.change(db, ('delete', 'operator', None, None, None))
                ai_jobs.prune(db, s.now())
            replacements.append(make_owner(self.path))
            return {'choices': [{'message': {'content': 'synthetic result'}}]}

        with patch('audit.services.evidence', return_value=('node', {})), \
                patch('audit.services.request', side_effect=relay) as send:
            receipt = svc.analyze(TARGET, background=(owner, OP))
            self.assertTrue(svc.ai_lock.acquire(timeout=5))
            svc.ai_lock.release()
        send.assert_called_once()
        replacement, = replacements
        self.assertNotEqual(replacement[0], owner[0])
        jobs = svc.audit_jobs
        self.assertEqual(jobs.history(replacement, {})['items'], [])
        for read in (jobs.status, jobs.report):
            with self.assertRaises(s.Denied):
                read(owner, {'id': receipt['id']})
            with self.assertRaises(ValueError):
                read(replacement, {'id': receipt['id']})
        # A finished review is still a normal report, not a new private receipt.
        with s.connect(self.path) as db:
            self.assertEqual(db.execute('SELECT count(*) FROM reports').fetchone()[0], 1)
            self.assertEqual(db.execute('SELECT count(*) FROM audit_receipts').fetchone()[0], 0)

    def test_no_admission_no_model_contact(self):
        owner = make_owner(self.path)
        svc = services.Services(self.path, ENV)
        with patch('audit.services.evidence', return_value=('node', {})), patch('audit.services.request') as send:
            with patch.object(ai_jobs.Ticket, 'reserve', side_effect=OSError('database offline')):
                with self.assertRaises(OSError):
                    svc.analyze(TARGET, background=(owner, OP))
            with self.assertRaises(s.Denied):
                svc.analyze(TARGET, background=((owner[0], 'not-current'), OP))
            send.assert_not_called()
            self.assertFalse(svc.ai_lock.locked())
            self.assertEqual(svc.audit_jobs.history(owner, {})['items'], [])

    def test_missing_completion_never_reports_success_or_retries(self):
        owner = make_owner(self.path)
        svc = services.Services(self.path, ENV)
        with patch('audit.services.evidence', return_value=('node', {})), \
                patch('audit.services.request', return_value={'choices': [{'message': {'content': 'ok'}}]}) as send, \
                patch.object(ai_jobs.Ticket, 'finish', side_effect=OSError('unlogged-error')), \
                self.assertLogs(level='WARNING') as logs:
            receipt = svc.analyze(TARGET, background=(owner, OP))
            self.assertTrue(svc.ai_lock.acquire(timeout=5))
            svc.ai_lock.release()
            for _ in range(2):
                result = svc.audit_jobs.status(owner, {'id': receipt['id']})
                self.assertEqual(result['status'], 'interrupted')
                self.assertNotIn('ai_status', result)
            with s.connect(self.path) as db:
                self.assertEqual(db.execute('SELECT count(*) FROM reports').fetchone()[0], 0)
            send.assert_called_once()
        self.assertNotIn('unlogged-error', str(logs.output))

    def test_admission_order_caps_clock_boundary_and_revision_cleanup(self):
        alice, bob = make_owner(self.path), make_owner(self.path, 'observer')
        jobs = ai_jobs.Jobs(self.path)
        ts, tickets = 2_000_000_000, []
        with patch('audit.store.now', return_value=ts), patch.object(ai_jobs, 'LIMIT', 2), \
                patch.object(ai_jobs, 'FLEET_LIMIT', 3), s.connect(self.path, True) as db:
            for owner in (alice, bob, alice, alice, bob):
                ticket = ai_jobs.Ticket(OP)
                ticket.reserve(db, owner, 'hour', ai_response.Trace(False).snapshot())
                tickets.append(ticket.ident)
        with patch('audit.store.now', return_value=ts):
            self.assertEqual([i['id'] for i in jobs.history(alice, {})['items']], [tickets[3], tickets[2]])
            self.assertEqual([i['id'] for i in jobs.history(bob, {})['items']], [tickets[4]])
        with s.connect(self.path, True) as db:
            administrators.reset(db, 'observer', 'fixture-only')
            ai_jobs.prune(db, ts + 86399)
            self.assertEqual(db.execute('SELECT count(*) FROM audit_receipts').fetchone()[0], 2)
        with patch('audit.store.now', return_value=ts + 86400):
            self.assertEqual(jobs.history(alice, {})['items'], [])
        with s.connect(self.path, True) as db:
            ai_jobs.prune(db, ts + 86400)
            self.assertEqual(db.execute('SELECT count(*) FROM audit_receipts').fetchone()[0], 0)
