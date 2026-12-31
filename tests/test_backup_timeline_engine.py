"""Final timeline metadata, using the existing fully offline lifecycle fixture."""
from contextlib import contextmanager
from dataclasses import asdict, replace
import itertools
import json
import signal
import ssl
import unittest
from unittest.mock import Mock, patch

import agent_backup as backup
from backup_status import validate_backup_timeline
if __package__:
    from .test_agent_backup import Fixture, TARGET
else:
    from test_agent_backup import Fixture, TARGET


class TimelineEngineTests(unittest.TestCase):
    def states(self, result, outcome=None):
        timeline = validate_backup_timeline(result.timeline, outcome=outcome)
        self.assertEqual(timeline, result.timeline)
        self.assertIsNot(timeline, result.timeline)
        self.assertIsNot(timeline['stages'], result.timeline['stages'])
        return {row['phase']: row['status'] for row in timeline['stages']}

    def assert_unattempted(self, result, *phases):
        rows = {row['phase']: row for row in result.timeline['stages']}
        for phase in phases:
            self.assertEqual(rows[phase], dict(phase=phase, status='not_attempted',
                                              started_ms=None, finished_ms=None))

    def fail_cleanup(self, fixture, error):
        @contextmanager
        def stage(root):
            with fixture.stage(root) as directory:
                try:
                    yield directory
                finally:
                    raise error
        return patch.object(backup, '_stage', side_effect=stage)

    def test_legacy_result_defaults_to_no_timeline(self):
        self.assertIsNone(backup.BackupResult().timeline)
        self.assertIsNone(asdict(backup.BackupResult())['timeline'])

    def test_running_success(self):
        fixture = Fixture(self)
        result = fixture.go()
        self.assertTrue(result.ok, result)
        self.assertEqual(set(self.states(result, 'succeeded').values()), {'confirmed'})
        self.assertEqual(fixture.actions(), ['stop', 'snapshot', 'export', 'start', 'connect'])

    def test_stopped_success(self):
        fixture = Fixture(self, 'Stopped')
        result = fixture.go(allow_stop=False)
        self.assertTrue(result.ok, result)
        states = self.states(result, 'succeeded')
        self.assertEqual((states['stop'], states['recovery']), ('skipped', 'skipped'))
        self.assertEqual(fixture.actions(), ['snapshot', 'export', 'connect'])

    def test_disabled_preflight_skips_cleanup(self):
        fixture = Fixture(self)
        fixture.config = replace(fixture.config, enabled=False)
        result = fixture.go()
        states = self.states(result, 'failed')
        self.assertEqual(states['preflight'], 'failed')
        self.assertEqual(states['cleanup'], 'skipped')
        self.assertEqual(fixture.commands, [])

    def test_configuration_target_and_authorization_preflight_failures(self):
        for kind in ('config', 'maintenance', 'target', 'permission', 'webdav'):
            with self.subTest(kind=kind):
                fixture = Fixture(self)
                target, kwargs = TARGET, {}
                if kind == 'config':
                    fixture.config = replace(fixture.config, max_bytes=-1)
                elif kind == 'maintenance':
                    fixture.config = replace(fixture.config, exclusive_maintenance=False)
                elif kind == 'target':
                    target = replace(target, uuid='invalid')
                elif kind == 'permission':
                    kwargs['allow_stop'] = False
                else:
                    fixture.config = replace(fixture.config, webdav=replace(
                        fixture.config.webdav, url='http://invalid.example/'))
                result = fixture.go(target, **kwargs)
                states = self.states(result, 'failed')
                self.assertFalse(result.ok)
                self.assertEqual(states['preflight'], 'failed')
                self.assertEqual(states['cleanup'], 'confirmed' if kind == 'permission' else 'skipped')
                self.assert_unattempted(result, 'stop', 'snapshot', 'export', 'recovery', 'upload')
                self.assertEqual(fixture.actions(), [])
                fixture.connection.assert_not_called()

    def test_capabilities_capacity_identity_and_snapshot_budget_are_preflight(self):
        for kind in ('capabilities', 'capacity', 'identity', 'budget'):
            with self.subTest(kind=kind):
                fixture = Fixture(self)
                if kind == 'capabilities':
                    fixture.server['api_extensions'] = []
                elif kind == 'capacity':
                    backup._space.side_effect = backup.BackupError('staging_space')
                elif kind == 'identity':
                    fixture.uuid = 'replacement'
                else:
                    fixture.config = replace(fixture.config, max_snapshots=1)
                result = fixture.go()
                states = self.states(result, 'failed')
                self.assertEqual((states['preflight'], states['cleanup']), ('failed', 'confirmed'))
                self.assert_unattempted(result, 'stop', 'snapshot', 'export', 'recovery', 'upload')
                self.assertEqual(fixture.actions(), [])

    def test_stopped_preflight_budget_failure_still_skips_stop_and_recovery(self):
        fixture = Fixture(self, 'Stopped')
        fixture.config = replace(fixture.config, max_snapshots=1)
        result = fixture.go()
        states = self.states(result, 'failed')
        self.assertEqual((states['preflight'], states['stop'], states['recovery'], states['cleanup']),
                         ('failed', 'skipped', 'skipped', 'confirmed'))
        self.assertEqual(fixture.actions(), [])

    def test_staging_entry_failure_skips_cleanup(self):
        fixture = Fixture(self)
        with patch.object(backup, '_stage', side_effect=OSError('private staging diagnostic')):
            result = fixture.go()
        states = self.states(result, 'failed')
        self.assertEqual((states['preflight'], states['cleanup']), ('failed', 'skipped'))
        self.assertEqual(fixture.commands, [])

    def test_stop_failure_is_uncertain_without_restart(self):
        fixture = Fixture(self)
        fixture.after_stop = Mock(side_effect=backup.BackupError('incus_timeout'))
        result = fixture.go()
        states = self.states(result, 'uncertain')
        self.assertEqual((states['stop'], states['cleanup']), ('uncertain', 'confirmed'))
        self.assert_unattempted(result, 'snapshot', 'export', 'recovery', 'upload')
        self.assertEqual(fixture.actions(), ['stop'])

    def test_snapshot_failure_is_uncertain_without_export_or_restart(self):
        fixture = Fixture(self)
        fixture.after_snapshot = Mock(side_effect=backup.BackupError('incus_timeout'))
        result = fixture.go()
        states = self.states(result, 'uncertain')
        self.assertEqual((states['stop'], states['snapshot']), ('confirmed', 'uncertain'))
        self.assert_unattempted(result, 'export', 'recovery', 'upload')
        self.assertEqual(fixture.actions(), ['stop', 'snapshot'])

    def test_invisible_snapshot_is_uncertain(self):
        fixture = Fixture(self)
        fixture.after_snapshot = lambda: fixture.snapshots.pop()
        result = fixture.go()
        self.assertEqual(self.states(result, 'uncertain')['snapshot'], 'uncertain')
        self.assert_unattempted(result, 'export', 'recovery', 'upload')
        self.assertEqual(fixture.actions(), ['stop', 'snapshot'])

    def test_export_failure_is_uncertain_without_restart_or_upload(self):
        fixture = Fixture(self)
        fixture.after_export = Mock(side_effect=backup.BackupError('incus_timeout'))
        result = fixture.go()
        states = self.states(result, 'uncertain')
        self.assertEqual((states['snapshot'], states['export']), ('confirmed', 'uncertain'))
        self.assert_unattempted(result, 'recovery', 'upload')
        self.assertEqual(fixture.actions(), ['stop', 'snapshot', 'export'])

    def test_invalid_completed_export_is_failed_and_still_recovers(self):
        fixture = Fixture(self)
        fixture.payload = b'invalid gzip data'
        result = fixture.go()
        states = self.states(result, 'uncertain')
        self.assertEqual((states['export'], states['recovery'], states['cleanup']),
                         ('failed', 'confirmed', 'confirmed'))
        self.assert_unattempted(result, 'upload')
        self.assertEqual(fixture.actions(), ['stop', 'snapshot', 'export', 'start'])

    def test_restart_failure_keeps_export_and_upload_confirmed(self):
        for error in (backup.BackupError('incus_timeout'), OSError('private restart diagnostic')):
            with self.subTest(error=type(error).__name__):
                fixture = Fixture(self)
                fixture.after_start = Mock(side_effect=error)
                result = fixture.go()
                states = self.states(result, 'uncertain')
                self.assertFalse(result.ok)
                self.assertTrue(result.manual_reconcile)
                self.assertEqual((states['export'], states['recovery'], states['upload']),
                                 ('confirmed', 'uncertain', 'confirmed'))
                self.assertEqual(fixture.actions(), ['stop', 'snapshot', 'export', 'start', 'connect'])
                fixture.connection.assert_called_once()
                with self.assertRaises(ValueError):
                    validate_backup_timeline(result.timeline, outcome='succeeded')

    def test_restart_requires_running_observation(self):
        fixture = Fixture(self)
        fixture.after_start = lambda: setattr(fixture, 'status', 'Stopped')
        result = fixture.go()
        states = self.states(result, 'uncertain')
        self.assertEqual((states['recovery'], states['upload']), ('uncertain', 'confirmed'))
        self.assertEqual(fixture.actions().count('start'), 1)

    def test_revalidation_blocks_unexecuted_stop(self):
        fixture = Fixture(self)
        def change():
            if fixture.query_count == 2:
                fixture.uuid = 'replacement'
        fixture.before_query = change
        result = fixture.go()
        states = self.states(result, 'failed')
        self.assertEqual(states['preflight'], 'confirmed')
        self.assert_unattempted(result, 'stop', 'snapshot', 'export', 'recovery', 'upload')
        self.assertEqual(fixture.actions(), [])

    def test_revalidation_blocks_unexecuted_snapshot_but_allows_safe_restart(self):
        fixture = Fixture(self)
        def fill_budget():
            fixture.snapshots[:] = ['existing'] * fixture.config.max_snapshots
        fixture.after_stop = fill_budget
        result = fixture.go()
        states = self.states(result, 'uncertain')
        self.assertEqual((states['stop'], states['recovery']), ('confirmed', 'confirmed'))
        self.assert_unattempted(result, 'snapshot', 'export', 'upload')
        self.assertEqual(fixture.actions(), ['stop', 'start'])

    def test_revalidation_blocks_unexecuted_restart_and_upload(self):
        fixture = Fixture(self)
        def change():
            if fixture.query_count == 8:
                fixture.cfg['security.protection.start'] = 'true'
        fixture.before_query = change
        result = fixture.go()
        states = self.states(result, 'uncertain')
        self.assertEqual(states['export'], 'confirmed')
        self.assert_unattempted(result, 'recovery', 'upload')
        self.assertEqual(fixture.actions(), ['stop', 'snapshot', 'export'])

    def test_upload_disconnect_and_rejection_are_uncertain(self):
        for failure in ('send', 'response'):
            with self.subTest(failure=failure):
                fixture = Fixture(self)
                if failure == 'send':
                    fixture.http.send.side_effect = OSError('private transfer diagnostic')
                else:
                    fixture.http.getresponse.return_value.status = 412
                result = fixture.go()
                states = self.states(result, 'uncertain')
                self.assertEqual((states['recovery'], states['upload'], states['cleanup']),
                                 ('confirmed', 'uncertain', 'confirmed'))
                fixture.connection.assert_called_once()

    def test_connection_attempt_is_uncertain_even_before_put(self):
        fixture = Fixture(self)
        fixture.http.connect.side_effect = ssl.SSLCertVerificationError('private TLS diagnostic')
        result = fixture.go()
        self.assertEqual(result.upload, 'not_attempted')
        self.assertEqual(self.states(result, 'uncertain')['upload'], 'uncertain')
        fixture.http.putheader.assert_not_called()
        fixture.http.send.assert_not_called()
        fixture.connection.assert_called_once()

    def test_cleanup_exceptions_are_uncertain_after_real_context_exit(self):
        for error in (OSError('private cleanup diagnostic'), RuntimeError('private cleanup diagnostic'),
                      backup.BackupError('staging_cleanup_failed'), KeyboardInterrupt()):
            with self.subTest(error=type(error).__name__):
                fixture = Fixture(self)
                with self.fail_cleanup(fixture, error):
                    result = fixture.go()
                states = self.states(result, 'uncertain')
                self.assertEqual(states['cleanup'], 'uncertain')
                self.assertEqual(result.cleanup_error, 'staging_cleanup_failed')
                self.assertFalse(result.ok)
                self.assertTrue(result.manual_reconcile)
                self.assertEqual(fixture.actions(), ['stop', 'snapshot', 'export', 'start', 'connect'])
                fixture.connection.assert_called_once()

    def test_cleanup_also_runs_after_preflight_failure(self):
        fixture = Fixture(self)
        fixture.server['api_extensions'] = []
        with self.fail_cleanup(fixture, OSError('private cleanup diagnostic')):
            result = fixture.go()
        states = self.states(result, 'uncertain')
        self.assertEqual((states['preflight'], states['cleanup']), ('failed', 'uncertain'))
        self.assertEqual(fixture.actions(), [])

    def test_keyboard_interrupt_keeps_safety_finally_and_never_replays(self):
        for phase, actions in (
                ('stop', ['stop']),
                ('snapshot', ['stop', 'snapshot']),
                ('export', ['stop', 'snapshot', 'export']),
                ('recovery', ['stop', 'snapshot', 'export', 'start']),
                ('upload', ['stop', 'snapshot', 'export', 'start', 'connect'])):
            with self.subTest(phase=phase):
                fixture = Fixture(self)
                hook = dict(stop='after_stop', snapshot='after_snapshot', export='after_export',
                            recovery='after_start').get(phase)
                if hook:
                    setattr(fixture, hook, Mock(side_effect=KeyboardInterrupt))
                else:
                    fixture.http.send.side_effect = KeyboardInterrupt
                result = fixture.go()
                states = self.states(result, 'uncertain')
                self.assertEqual(result.error, 'backup_interrupted')
                self.assertFalse(result.ok)
                self.assertEqual((states[phase], states['cleanup']), ('uncertain', 'confirmed'))
                self.assertEqual(result.cleanup_error, '')
                self.assertEqual(fixture.actions(), actions)
                for action in ('stop', 'snapshot', 'export', 'start', 'connect'):
                    self.assertLessEqual(fixture.actions().count(action), 1)

    def test_keyboard_interrupt_between_operations_still_runs_original_recovery(self):
        fixture = Fixture(self)
        space = backup._space
        def interrupt_after_snapshot(*_):
            if space.call_count == 3:
                raise KeyboardInterrupt()
        space.side_effect = interrupt_after_snapshot
        result = fixture.go()
        states = self.states(result, 'uncertain')
        self.assertEqual((states['snapshot'], states['recovery'], states['cleanup']),
                         ('confirmed', 'confirmed', 'confirmed'))
        self.assert_unattempted(result, 'export', 'upload')
        self.assertEqual(fixture.actions(), ['stop', 'snapshot', 'start'])

    def test_sigint_during_export_is_a_conservative_final_receipt(self):
        fixture = Fixture(self)
        old_handler = signal.signal(signal.SIGINT, signal.default_int_handler)
        try:
            fixture.after_export = lambda: signal.raise_signal(signal.SIGINT)
            result = fixture.go()
        finally:
            signal.signal(signal.SIGINT, old_handler)
        states = self.states(result, 'uncertain')
        self.assertEqual((states['export'], states['cleanup']), ('uncertain', 'confirmed'))
        self.assertEqual(result.error, 'backup_interrupted')
        self.assertEqual(fixture.actions(), ['stop', 'snapshot', 'export'])

    def test_preflight_interrupt_and_staging_entry_interrupt(self):
        for before_entry in (False, True):
            with self.subTest(before_entry=before_entry):
                fixture = Fixture(self)
                if before_entry:
                    context = patch.object(backup, '_stage', side_effect=KeyboardInterrupt)
                else:
                    context = patch.object(backup.IncusCLI, 'preflight', side_effect=KeyboardInterrupt)
                with context:
                    result = fixture.go()
                states = self.states(result, 'failed')
                self.assertEqual(states['preflight'], 'uncertain')
                self.assertEqual(states['cleanup'], 'skipped' if before_entry else 'confirmed')
                self.assertEqual(result.error, 'backup_interrupted')
                self.assertEqual(result.cleanup_error, '')
                self.assertEqual(fixture.actions(), [])

    def test_offsets_cover_operations_and_actual_staging_exit(self):
        fixture = Fixture(self)
        clock = [10_000_000_000]
        def advance():
            clock[0] += 7_000_000
        for hook in ('after_stop', 'after_snapshot', 'after_export', 'after_start'):
            setattr(fixture, hook, advance)
        fixture.http.send.side_effect = lambda chunk: (fixture.send(chunk), advance())
        @contextmanager
        def stage(root):
            with fixture.stage(root) as directory:
                yield directory
                clock[0] += 13_000_000
        with patch.object(backup.time, 'monotonic_ns', side_effect=lambda: clock[0]), \
             patch.object(backup, '_stage', side_effect=stage):
            result = fixture.go()
        self.states(result, 'succeeded')
        rows = {row['phase']: row for row in result.timeline['stages']}
        for phase in ('stop', 'snapshot', 'export', 'recovery'):
            self.assertEqual(rows[phase]['finished_ms'] - rows[phase]['started_ms'], 7)
        self.assertEqual(rows['cleanup']['finished_ms'] - rows['cleanup']['started_ms'], 13)
        self.assertEqual(result.timeline['duration_ms'], (clock[0] - 10_000_000_000) // 1_000_000)

    def test_wall_clock_rollback_does_not_affect_offsets(self):
        fixture = Fixture(self)
        with patch.object(backup.time, 'monotonic_ns', side_effect=itertools.count(1_000_000, 1_000_000)), \
             patch.object(backup.time, 'time', side_effect=[1000, 1, -1000]) as wall_clock:
            result = fixture.go()
        self.states(result, 'succeeded')
        wall_clock.assert_not_called()
        self.assertGreater(result.timeline['duration_ms'], 0)

    def test_bad_clock_data_discards_only_timeline(self):
        for data in ([0, -1], [0, None], [0, True], [0, float('nan')],
                     [0, 52 * 3600 * 1_000_000_000 + 1]):
            with self.subTest(data=data):
                fixture = Fixture(self)
                with patch.object(backup.time, 'monotonic_ns', side_effect=data):
                    result = fixture.go()
                self.assertIsNone(result.timeline)
                self.assertTrue(result.ok, result)
                self.assertEqual(fixture.actions(), ['stop', 'snapshot', 'export', 'start', 'connect'])
                fixture.connection.assert_called_once()

    def test_exact_duration_limit_is_accepted_but_larger_is_discarded(self):
        for extra in (0, 1):
            with self.subTest(extra=extra):
                fixture = Fixture(self)
                clock = [0]
                fixture.after_export = lambda: clock.__setitem__(0, 52 * 3600 * 1_000_000_000 + extra)
                with patch.object(backup.time, 'monotonic_ns', side_effect=lambda: clock[0]):
                    result = fixture.go()
                self.assertTrue(result.ok)
                if extra:
                    self.assertIsNone(result.timeline)
                else:
                    self.states(result, 'succeeded')
                    self.assertEqual(result.timeline['duration_ms'], 52 * 3600 * 1000)

    def test_clock_exceptions_at_every_read_do_not_change_operations(self):
        reference = Fixture(self)
        with patch.object(backup.time, 'monotonic_ns', return_value=0) as clock:
            self.assertTrue(reference.go().ok)
        for failing_read in range(1, clock.call_count + 1):
            with self.subTest(failing_read=failing_read):
                fixture = Fixture(self)
                calls = 0
                def read_clock():
                    nonlocal calls
                    calls += 1
                    if calls == failing_read:
                        raise KeyboardInterrupt()
                    return calls * 1_000_000
                with patch.object(backup.time, 'monotonic_ns', side_effect=read_clock):
                    result = fixture.go()
                self.assertTrue(result.ok, result)
                self.assertIsNone(result.timeline)
                self.assertEqual(fixture.events, reference.events)
                self.assertEqual(fixture.query_count, reference.query_count)
                self.assertEqual(len(fixture.commands), len(reference.commands))
                fixture.connection.assert_called_once()

    def test_recorder_faults_never_escape_into_recovery_or_cleanup(self):
        original = backup._BackupTimeline.mark
        for broken_phase in backup._BackupTimeline.PHASES:
            with self.subTest(phase=broken_phase):
                fixture = Fixture(self)
                def record(timeline, phase, status):
                    if phase == broken_phase:
                        raise RuntimeError('private telemetry diagnostic')
                    return original(timeline, phase, status)
                with patch.object(backup._BackupTimeline, 'mark', record):
                    result = fixture.go()
                self.assertTrue(result.ok)
                self.assertIsNone(result.timeline)
                self.assertEqual(fixture.actions(), ['stop', 'snapshot', 'export', 'start', 'connect'])

    def test_telemetry_failure_in_error_finally_preserves_original_result(self):
        fixture = Fixture(self)
        fixture.after_export = Mock(side_effect=backup.BackupError('incus_timeout'))
        with patch.object(backup._BackupTimeline, '_close', side_effect=SystemExit):
            result = fixture.go()
        self.assertEqual((result.error, result.export, result.recovery),
                         ('incus_timeout', 'uncertain', 'manual_required'))
        self.assertIsNone(result.timeline)
        self.assertEqual(fixture.actions(), ['stop', 'snapshot', 'export'])

    def test_recorder_initialization_and_finalization_failures_are_optional(self):
        for method in ('__init__', 'finish'):
            with self.subTest(method=method):
                fixture = Fixture(self)
                with patch.object(backup._BackupTimeline, method, side_effect=RuntimeError('private telemetry')):
                    result = fixture.go()
                self.assertTrue(result.ok)
                self.assertIsNone(result.timeline)
                self.assertEqual(fixture.actions(), ['stop', 'snapshot', 'export', 'start', 'connect'])

    def test_timeline_has_no_paths_credentials_instance_identifiers_or_diagnostics(self):
        fixture = Fixture(self)
        fixture.http.send.side_effect = OSError('PRIVATE_EXCEPTION_DIAGNOSTIC')
        result = fixture.go()
        self.states(result, 'uncertain')
        serialized = json.dumps(result.timeline)
        for secret in (str(fixture.root), fixture.config.incus_binary, TARGET.name, TARGET.project,
                       TARGET.uuid, 'DAV_SECRET', 'backup-user', 'backup.example', 'private/archive',
                       result.snapshot_name, result.object_name, result.sha256, 'PRIVATE_EXCEPTION_DIAGNOSTIC'):
            self.assertTrue(secret)
            self.assertNotIn(secret, serialized)
        self.assertEqual(set(result.timeline), {'version', 'duration_ms', 'stages'})
        for row in result.timeline['stages']:
            self.assertEqual(set(row), {'phase', 'status', 'started_ms', 'finished_ms'})


if __name__ == '__main__':
    unittest.main()
