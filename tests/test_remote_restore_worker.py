"""Host protocol/consent/fuse/review tests; no live controller or Incus daemon."""
from contextlib import redirect_stderr
from dataclasses import asdict, replace
import io
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import Mock, patch

import remote_restore_worker as w
from agent_restore import RestoreResult
from test_agent_restore import CONFIG, POLICY, RAW, NEW, SOURCE, ID

PAIR = dict(url='https://controller.invalid', token='synthetic-token')


class Worker(unittest.TestCase):
    def setUp(self):
        for name, kwargs in {
            'read_pairing': {'return_value': (PAIR, POLICY.pairing_fingerprint)},
            '_ready_config': {'return_value': (CONFIG, POLICY)},
            '_has_fuse': {'return_value': False}, 'probe_restore': {'return_value': '/verified/incus.socket'},
            '_atomic_json': {}, '_clear_fuse': {},
            '_post': {'side_effect': [{'job': RAW}, {'ok': True}]},
            'run_restore': {'return_value': RestoreResult('succeeded', None, NEW)},
        }.items():
            p = patch.object(w, name, **kwargs)
            setattr(self, name, p.start())
            self.addCleanup(p.stop)
        self.stderr = io.StringIO()
        cm = redirect_stderr(self.stderr)
        cm.__enter__()
        self.addCleanup(cm.__exit__, None, None, None)

    def test_success_one_claim_local_scope_persistent_fuse_before_network(self):
        order = []
        self._atomic_json.side_effect = lambda *a: order.append('fuse')
        def post(pair, path, payload):
            order.append(path)
            return {'job': RAW} if path == w.CLAIM else {'ok': True}
        self._post.side_effect = post
        self.assertEqual(w._worker_once(), 0)
        self.assertEqual(order[:2], ['fuse', w.CLAIM])
        self._post.assert_any_call(PAIR, w.CLAIM, dict(ready=True, project=POLICY.project, pool=POLICY.pool))
        self._post.assert_called_with(PAIR, w.RESULT, dict(id=ID, status='succeeded', error=None, uuid=NEW))
        self.run_restore.assert_called_once()
        self.assertEqual(self.run_restore.call_args.kwargs['incus_socket'], '/verified/incus.socket')
        self.assertTrue(self.run_restore.call_args.kwargs['maintenance_authorized'])
        self._clear_fuse.assert_called_once()

    def test_opted_out_no_network_and_no_fuse_writes(self):
        self._ready_config.side_effect = ValueError('not-a-password')
        self.assertEqual(w._worker_once(), 0)
        self._post.assert_not_called()
        self._atomic_json.assert_not_called()
        self.assertEqual(self.stderr.getvalue(), '')

    def test_existing_fuse_negative_readiness_never_executes(self):
        self._has_fuse.return_value = True
        self.assertEqual(w._worker_once(), 0)
        self._post.assert_called_once_with(PAIR, w.CLAIM, dict(ready=False, project=None, pool=None))
        self.run_restore.assert_not_called()
        self._atomic_json.assert_not_called()
        self._clear_fuse.assert_not_called()

    def test_probe_failure_negative_readiness(self):
        self.probe_restore.side_effect = ValueError('not-a-password')
        self.assertEqual(w._worker_once(), 0)
        self._post.assert_called_once_with(PAIR, w.CLAIM, dict(ready=False, project=None, pool=None))
        self._atomic_json.assert_not_called()
        self.run_restore.assert_not_called()

    def test_fuse_write_failure_no_claim(self):
        self._atomic_json.side_effect = OSError('not-a-password')
        self.assertEqual(w._worker_once(), 1)
        self._post.assert_not_called()
        self._clear_fuse.assert_not_called()

    def test_lost_claim_malformed_claim_and_unknown_identity_keep_fuse(self):
        for response in (TimeoutError('not-a-password'), {}, {'job': {'id': 'x'}}, {'job': RAW, 'extra': 1}):
            self._post.reset_mock()
            self._post.side_effect = [response]
            with self.subTest(response=type(response)):
                self.assertEqual(w._worker_once(), 1)
                self._clear_fuse.assert_not_called()
                self.run_restore.assert_not_called()
                self.assertEqual(self._post.call_count, 1)

    def test_no_job_clears_only_after_confirmed_claim_reply(self):
        self._post.side_effect = [{'job': None}]
        self.assertEqual(w._worker_once(), 0)
        self._clear_fuse.assert_called_once()
        self.run_restore.assert_not_called()

    def test_rebinding_during_claim_no_old_token_receipt(self):
        self.read_pairing.side_effect = [(PAIR, POLICY.pairing_fingerprint), (PAIR, 'changed')]
        self.assertEqual(w._worker_once(), 1)
        self.assertEqual(self._post.call_count, 1)
        self._clear_fuse.assert_not_called()
        self.run_restore.assert_not_called()

    def test_revoked_authorization_or_changed_job_refused_before_engine(self):
        self._ready_config.side_effect = [(CONFIG, POLICY), ValueError('revoked')]
        self.assertEqual(w._worker_once(), 0)
        self.run_restore.assert_not_called()
        self._post.assert_called_with(PAIR, w.RESULT, dict(id=ID, status='failed', error='preflight', uuid=None))
        self._clear_fuse.assert_called_once()

    def test_revalidate_callback_rechecks_pair_policy_and_config(self):
        self.assertEqual(w._worker_once(), 0)
        callback = self.run_restore.call_args.kwargs['revalidate']
        callback()
        self._ready_config.return_value = (replace(CONFIG, max_bytes=99), POLICY)
        with self.assertRaises(Exception):
            callback()

    def test_uncertain_interrupted_or_original_uuid_keep_fuse(self):
        for outcome in (RestoreResult('uncertain', 'needs_review'), KeyboardInterrupt(),
                        RestoreResult('succeeded', None, SOURCE), object()):
            self._post.side_effect = [{'job': RAW}, {'ok': True}]
            self.run_restore.side_effect = outcome if isinstance(outcome, BaseException) else None
            self.run_restore.return_value = outcome
            with self.subTest(outcome=type(outcome)):
                self.assertEqual(w._worker_once(), 0)
                self._post.assert_called_with(PAIR, w.RESULT, dict(id=ID, status='uncertain', error='needs_review', uuid=None))
                self._clear_fuse.assert_not_called()

    def test_lost_or_nonexact_ack_keeps_fuse_without_retry(self):
        for ack in (TimeoutError(), {'ok': 1}, {'ok': True, 'extra': 0}, False):
            self._post.reset_mock()
            self._post.side_effect = [{'job': RAW}, ack]
            with self.subTest(ack=type(ack)):
                self.assertEqual(w._worker_once(), 1)
                self.assertEqual(self._post.call_count, 2)
                self._clear_fuse.assert_not_called()


class Policy(unittest.TestCase):
    def test_policy_is_strict_and_bound_to_pairing(self):
        with patch.object(w.agent, 'read_private_sampler_json', return_value=asdict(POLICY)):
            self.assertEqual(w._read_policy(POLICY.pairing_fingerprint), POLICY)
            with self.assertRaises(Exception):
                w._read_policy('changed')
        for data in (dict(asdict(POLICY), url='https://remote.invalid'), {'project': 'default'}, []):
            with patch.object(w.agent, 'read_private_sampler_json', return_value=data), self.assertRaises(Exception):
                w._read_policy(POLICY.pairing_fingerprint)

    def test_control_disabled_and_business_backup_enabled_required(self):
        with patch.object(w, '_read_policy', return_value=POLICY), \
                patch.object(w, 'control_disabled', return_value=False), self.assertRaises(Exception):
            w._ready_config(POLICY.pairing_fingerprint)

    def test_authorize_never_nontty_autoauthorize_or_clear_fuse(self):
        with patch.object(w, 'private_config_slot'), patch.object(w, '_has_fuse', return_value=False), \
                patch.object(w.sys.stdin, 'isatty', return_value=False), \
                patch.object(w, '_atomic_json') as save, self.assertRaises(Exception):
            w.authorize()
        save.assert_not_called()

    def test_authorize_refuses_existing_fuse_even_if_interactive(self):
        with patch.object(w, 'private_config_slot'), patch.object(w, '_has_fuse', return_value=True), \
                patch('builtins.input') as prompt, self.assertRaises(Exception):
            w.authorize()
        prompt.assert_not_called()

    def test_revoke_retains_fuse(self):
        with tempfile.TemporaryDirectory() as temp:
            auth, state = Path(temp) / 'auth', Path(temp) / 'fuse'
            auth.write_text('consent')
            state.write_text('pending')
            with patch.object(w, 'AUTH', auth), patch.object(w, 'STATE', state), \
                    patch.object(w, 'private_config_slot'), patch.object(w, '_sync_directory'):
                w.revoke()
            self.assertFalse(auth.exists())
            self.assertEqual(state.read_text(), 'pending')


class Review(unittest.TestCase):
    def setUp(self):
        for obj, name, kwargs in (
                (w.sys, 'platform', {'new': 'linux'}), (w.os, 'geteuid', {'return_value': 0, 'create': True}),
                (w.sys.stdin, 'isatty', {'return_value': True}), (w.sys.stdout, 'isatty', {'return_value': True}),
                (w, '_has_fuse', {'return_value': True}), (w, 'private_config_slot', {}),
                (w, 'read_pairing', {'return_value': (PAIR, POLICY.pairing_fingerprint)}),
                (w, 'load_config', {'return_value': CONFIG}), (w, '_local_socket', {'return_value': '/verified/socket'}),
                (w, 'RestoreCLI', {}), (w, '_post', {'return_value': {'ok': True}}),
                (w, 'revoke', {}), (w, '_clear_fuse', {}),
        ):
            p = patch.object(obj, name, **kwargs)
            value = p.start()
            if obj is w:
                setattr(self, name, value)
            self.addCleanup(p.stop)
        self.cli = self.RestoreCLI.return_value
        self.cli.query.return_value = {}
        self.input = patch('builtins.input', return_value=w.REVIEW_CONSENT)
        self.prompt = self.input.start()
        self.addCleanup(self.input.stop)
        self.print_patch = patch('builtins.print')
        self.print_patch.start()
        self.addCleanup(self.print_patch.stop)

    def test_review_readonly_exact_receipt_revokes_before_clear(self):
        actions = []
        self._post.side_effect = lambda *a: actions.append('post') or {'ok': True}
        self.revoke.side_effect = lambda: actions.append('revoke')
        self._clear_fuse.side_effect = lambda: actions.append('clear')
        w.review()
        self.assertEqual(actions, ['post', 'revoke', 'clear'])
        self._post.assert_called_once_with(PAIR, w.RECONCILE, {'confirm': 'RECONCILE RESTORE'})
        self.assertEqual(self.cli.query.call_count, 3)
        self.cli.query.assert_called_with('/1.0/operations?all-projects=true')
        self.cli.start.assert_not_called()
        self.cli.stop.assert_not_called()
        self.cli._command.assert_not_called()

    def test_no_fuse_no_review(self):
        self._has_fuse.return_value = False
        with self.assertRaises(Exception):
            w.review()
        self._post.assert_not_called()
        self._clear_fuse.assert_not_called()

    def test_nonroot_or_nontty_no_review(self):
        for path, value in (('geteuid', 1000),):
            with patch.object(w.os, path, return_value=value), self.assertRaises(Exception):
                w.review()
        with patch.object(w.sys.stdin, 'isatty', return_value=False), self.assertRaises(Exception):
            w.review()
        self._post.assert_not_called()
        self._clear_fuse.assert_not_called()

    def test_wrong_or_cancelled_phrase_keeps_fuse(self):
        self.prompt.return_value = 'yes'
        with self.assertRaises(Exception):
            w.review()
        self._post.assert_not_called()
        self._clear_fuse.assert_not_called()

    def test_any_operation_even_completed_or_malformed_refused(self):
        for ops in ({'running': ['/1.0/operations/x']}, {'success': ['/1.0/operations/x']},
                    {'pending': ['/1.0/operations/x']}, {'unknown': []}, [], {'running': None}):
            self.cli.query.return_value = ops
            with self.subTest(ops=ops), self.assertRaises(Exception):
                w.review()
        self._post.assert_not_called()
        self._clear_fuse.assert_not_called()

    def test_operation_appearing_during_prompt_or_ack_keeps_fuse(self):
        for responses in ([{}, {'running': ['/1.0/operations/x']}],
                          [{}, {}, {'success': ['/1.0/operations/x']}]):
            self.cli.query.side_effect = responses
            with self.subTest(responses=responses), self.assertRaises(Exception):
                w.review()
        self._clear_fuse.assert_not_called()

    def test_pairing_changed_keeps_fuse(self):
        self.read_pairing.side_effect = [(PAIR, POLICY.pairing_fingerprint), (PAIR, 'different')]
        with self.assertRaises(Exception):
            w.review()
        self._post.assert_not_called()
        self._clear_fuse.assert_not_called()

    def test_ack_loss_nonexact_or_revoke_failure_keep_fuse(self):
        for ack in (TimeoutError(), {'ok': 1}, {'ok': True, 'extra': 1}, {'ok': False}):
            self._post.side_effect = [ack]
            with self.subTest(ack=type(ack)), self.assertRaises(Exception):
                w.review()
        self._clear_fuse.assert_not_called()
        self._post.side_effect = None
        self._post.return_value = {'ok': True}
        self.revoke.side_effect = OSError()
        with self.assertRaises(Exception):
            w.review()
        self._clear_fuse.assert_not_called()


if __name__ == '__main__':
    unittest.main()
