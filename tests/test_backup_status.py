import io
import json
import os
import stat
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from datetime import datetime, timezone
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock, patch

import agent
import agent_backup_cli as cli
from backup_status import validate_backup_status


NOW = 1_800_000_000
PAIRING = dict(url='https://synthetic-controller.invalid', token='synthetic-private-token')
CONFIRMED = dict(version=1, published_at=NOW, outcome='confirmed', started_at=NOW-9, finished_at=NOW-1,
                 phases=dict(stop='not_attempted', snapshot='confirmed', export='confirmed',
                             upload='confirmed', recovery='not_needed'),
                 size_bytes=123, sha256='a'*64, manual_reconcile=False)
PENDING = dict(CONFIRMED, outcome='uncertain', finished_at=None, phases=None,
               size_bytes=None, sha256=None, manual_reconcile=True)


def local_receipt(status):
    receipt = {key: value for key, value in status.items() if key != 'published_at'}
    for key in ('started_at', 'finished_at'):
        if receipt[key] is not None:
            receipt[key] = datetime.fromtimestamp(receipt[key], timezone.utc).isoformat(timespec='seconds')
    return receipt


class PublicContract(unittest.TestCase):
    def test_valid_receipts_are_detached_and_keep_distinct_outcomes(self):
        failed = dict(CONFIRMED, outcome='failed', size_bytes=None, sha256=None,
                      phases=dict(stop='not_attempted', snapshot='failed', export='not_attempted',
                                  upload='not_attempted', recovery='not_needed'))
        partial = dict(CONFIRMED, outcome='partial', phases=dict(CONFIRMED['phases'], upload='failed'))
        uncertain = dict(CONFIRMED, outcome='uncertain', manual_reconcile=True,
                         phases=dict(CONFIRMED['phases'], upload='uncertain'))
        for receipt in (CONFIRMED, PENDING, failed, partial, uncertain):
            with self.subTest(outcome=receipt['outcome']):
                result = validate_backup_status(receipt, now=NOW)
                self.assertEqual(result, receipt)
                self.assertIsNot(result, receipt)
                if receipt['phases'] is not None:
                    self.assertIsNot(result['phases'], receipt['phases'])

    def test_invalid_or_private_fields_are_rejected_not_stripped(self):
        for changes in (dict(version=True), dict(version=2), dict(outcome='missing'), dict(outcome='unavailable'),
                        dict(outcome='uncertain'), dict(published_at=NOW+1), dict(published_at=None),
                        dict(started_at=True), dict(started_at=-1), dict(started_at=str(NOW)),
                        dict(started_at=None), dict(finished_at=NOW-10), dict(finished_at=NOW+1),
                        dict(finished_at=None), dict(finished_at=False), dict(manual_reconcile=1),
                        dict(phases=[]), dict(phases=dict(CONFIRMED['phases'], recovery='verified')),
                        dict(phases=dict(CONFIRMED['phases'], recovery='manual_required')),
                        dict(phases=dict(CONFIRMED['phases'], upload='not_attempted')),
                        dict(phases=dict(CONFIRMED['phases'], raw_error='private')),
                        dict(size_bytes=2), dict(size_bytes=True), dict(size_bytes=2**40+1),
                        dict(sha256=None), dict(sha256='A'*64), dict(sha256='https://synthetic.invalid'),
                        dict(pairing_fingerprint='a'*64), dict(path='/private/path'), dict(object_name='private'),
                        dict(url=PAIRING['url']), dict(uuid='private'), dict(raw_error='private')):
            with self.subTest(changes=changes), self.assertRaises(ValueError):
                validate_backup_status(dict(CONFIRMED, **changes), now=NOW)
        for raw in (None, {}, [], {key: value for key, value in CONFIRMED.items() if key != 'sha256'},
                    dict(PENDING, manual_reconcile=False), dict(PENDING, sha256='a'*64)):
            with self.subTest(raw=raw), self.assertRaises(ValueError):
                validate_backup_status(raw, now=NOW)


class LocalPublication(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory())).resolve()
        self.root.chmod(0o700)
        self.sampler = self.root / 'sampler'
        self.sampler.mkdir(mode=0o700)
        self.sampler.chmod(0o700)
        self.pair = self.sampler / 'agent.json'
        self.receipt = self.root / 'container-backup-last-run.json'
        self.publication = self.sampler / agent.BACKUP_PUBLICATION_NAME
        self.enterContext(patch.object(cli, 'PAIR', self.pair))
        self.enterContext(patch.object(cli, 'RECEIPT', self.receipt))
        if os.name != 'posix' or os.geteuid() != 0:
            # Exercise real temp-file I/O; the root/mode checks are tested separately.
            self.enterContext(patch.object(cli, 'private_dir', side_effect=lambda path: path))
            self.enterContext(patch.object(agent, '_is_private_sampler_directory', side_effect=lambda path: path.is_dir()))
            for module, name in ((agent, '_is_private_sampler_file'), (cli, '_private_receipt_file')):
                self.enterContext(patch.object(module, name, side_effect=lambda info:
                                                  stat.S_ISREG(info.st_mode) and info.st_nlink == 1))
        if os.name != 'posix':
            for flag in ('O_NOFOLLOW', 'O_NONBLOCK'):
                self.enterContext(patch.object(os, flag, 0, create=True))
            self.enterContext(patch.object(os, 'fchmod', create=True))
            self.enterContext(patch.object(cli, '_sync_receipt_directory'))
        self.enterContext(patch.object(os, 'geteuid', return_value=0, create=True))
        self.enterContext(patch.object(cli.time, 'time', return_value=NOW))
        self.write_json(self.pair, PAIRING)

    def write_json(self, path, data):
        path.write_text(json.dumps(data), encoding='utf-8')
        path.chmod(0o600)

    def invoke(self, *args, reply='PUBLISH', tty=True):
        with patch.object(cli.sys.stdin, 'isatty', return_value=tty), patch('builtins.input', return_value=reply) as ask, \
                patch.object(cli, 'run_backup') as worker, patch.object(agent, 'post') as network, \
                redirect_stdout(io.StringIO()) as out, redirect_stderr(io.StringIO()) as err:
            result = cli.main(args)
            worker.assert_not_called()
            network.assert_not_called()
        output = out.getvalue() + err.getvalue()
        for private in (*PAIRING.values(), str(self.receipt), agent.pairing_fingerprint(PAIRING)):
            self.assertNotIn(private, output)
        return result, output, ask

    def report(self, config=None):
        sampler = SimpleNamespace(collect=lambda: [], sock='/fake', proc_root=Path('/fake/proc'), record_peers=False)
        host = SimpleNamespace(collect=lambda: {'cores': 2})
        with patch.object(agent, 'post', return_value={'interval': 10}) as post, redirect_stdout(io.StringIO()):
            agent.run(sampler, host, PAIRING if config is None else config, once=True, config_path=self.pair)
        post.assert_called_once()
        self.assertEqual(post.call_args.args[1], '/api/v1/report')
        return post.call_args.args[3]['host']

    def test_default_and_cancel_publish_only_with_interactive_consent(self):
        self.write_json(self.receipt, local_receipt(CONFIRMED))
        self.assertNotIn('backup_status', self.report())
        for options in (dict(tty=False), dict(reply=''), dict(reply='ENABLE')):
            self.assertEqual(self.invoke('publish-status', **options)[0], 1)
            self.assertFalse(self.publication.exists())
        self.assertEqual(self.invoke('publish-status', '')[0], 1)
        code, output, ask = self.invoke('publish-status')
        self.assertEqual(code, 0)
        self.assertIn('SHA-256', output)
        ask.assert_called_once()
        raw = self.publication.read_text(encoding='utf-8')
        for secret in PAIRING.values():
            self.assertNotIn(secret, raw)
        envelope = json.loads(raw)
        self.assertEqual(envelope, dict(status=CONFIRMED, pairing_fingerprint=agent.pairing_fingerprint(PAIRING)))
        if os.name == 'posix':
            self.assertEqual(stat.S_IMODE(self.publication.stat().st_mode), 0o600)
        for mode in ('docker', 'native'):
            with patch.dict(os.environ, {'IA_AGENT_MODE': mode}):
                self.assertEqual(self.report(), {'cores': 2, 'mode': mode, 'record_peers': False,
                                                 'backup_status': CONFIRMED})
        self.assertEqual(self.invoke('publish-status', reply='NO')[0], 1)
        self.assertEqual(self.publication.read_text(encoding='utf-8'), raw)

    def test_agent_main_uses_publication_next_to_paired_config(self):
        self.write_json(self.receipt, local_receipt(PENDING))
        self.assertEqual(self.invoke('publish-status')[0], 0)
        sampler = SimpleNamespace(collect=lambda: [], sock='/fake', proc_root=Path('/fake/proc'))
        host = SimpleNamespace(collect=lambda: {'cores': 2})
        with patch('sys.argv', ['agent.py', '--config', str(self.pair), '--once']), \
                patch.object(agent, 'Sampler', return_value=sampler), patch.object(agent, 'HostSampler', return_value=host), \
                patch.object(agent, 'post', return_value={'interval': 10}) as post, redirect_stdout(io.StringIO()):
            agent.main()
        post.assert_called_once()
        self.assertEqual(post.call_args.args[3]['host']['backup_status'], PENDING)

    def test_missing_unavailable_and_future_dont_publish_uncertain_is_distinct(self):
        code, output, ask = self.invoke('publish-status')
        self.assertEqual(code, 1)
        self.assertIn('backup_receipt_missing', output)
        ask.assert_not_called()
        self.write_json(self.receipt, dict(local_receipt(CONFIRMED), object_name='private-object'))
        code, output, ask = self.invoke('publish-status')
        self.assertEqual(code, 1)
        self.assertIn('backup_receipt_unavailable', output)
        self.assertNotIn('private-object', output)
        ask.assert_not_called()
        self.write_json(self.receipt, local_receipt(dict(CONFIRMED, finished_at=NOW+1)))
        code, output, ask = self.invoke('publish-status')
        self.assertEqual(code, 1)
        self.assertIn('backup_receipt_unavailable', output)
        ask.assert_not_called()
        self.assertNotIn('backup_status', self.report())
        self.write_json(self.receipt, local_receipt(PENDING))
        self.assertEqual(self.invoke('publish-status')[0], 0)
        self.assertEqual(self.report()['backup_status'], PENDING)

    def test_pairing_change_suppresses_disk_and_running_config_mismatches(self):
        self.write_json(self.receipt, local_receipt(CONFIRMED))
        self.assertEqual(self.invoke('publish-status')[0], 0)
        for change in (dict(url='https://new-controller.invalid'), dict(token='rotated')):
            with self.subTest(change=change):
                config = dict(PAIRING, **change)
                self.assertNotIn('backup_status', self.report(config))
                self.write_json(self.pair, config)
                self.assertNotIn('backup_status', self.report())
                self.assertNotIn('backup_status', self.report(config))
                self.write_json(self.pair, PAIRING)
        self.write_json(self.pair, dict(PAIRING, allow_control=True))
        self.assertEqual(self.report()['backup_status'], CONFIRMED)
        self.pair.unlink()
        self.assertNotIn('backup_status', self.report())
        code, output, ask = self.invoke('publish-status')
        self.assertEqual(code, 1)
        self.assertIn('backup_status_pairing_unavailable', output)
        ask.assert_not_called()

    def test_pairing_or_receipt_changed_during_consent_is_not_published(self):
        def change_receipt(_):
            self.write_json(self.receipt, local_receipt(PENDING))
            return 'PUBLISH'

        def rotate_token(_):
            self.write_json(self.pair, dict(PAIRING, token='rotated'))
            return 'PUBLISH'

        for change in (change_receipt, rotate_token):
            self.write_json(self.receipt, local_receipt(CONFIRMED))
            with patch.object(cli.sys.stdin, 'isatty', return_value=True), patch('builtins.input', side_effect=change), \
                    redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()) as err:
                self.assertEqual(cli.main(['publish-status']), 1)
            self.assertIn('backup_status_pairing_or_receipt_changed', err.getvalue())
            self.assertFalse(self.publication.exists())

    def test_each_heartbeat_rereads_only_publication_and_withdrawal_is_idempotent(self):
        self.write_json(self.receipt, local_receipt(CONFIRMED))
        self.assertEqual(self.invoke('publish-status')[0], 0)
        sampler = SimpleNamespace(collect=lambda: [], sock='/fake', proc_root=Path('/fake/proc'), record_peers=False)
        host = SimpleNamespace(collect=lambda: {})
        sent = []

        def post(_url, path, _token, payload):
            self.assertEqual(path, '/api/v1/report')
            sent.append(payload['host'])
            return {'interval': 10}

        def next_heartbeat(_):
            if len(sent) == 1:
                self.write_json(self.receipt, local_receipt(PENDING))  # Simulate a subsequent backup.
            elif len(sent) == 2:
                with redirect_stdout(io.StringIO()):
                    self.assertEqual(cli.main(['unpublish-status']), 0)
                    self.assertEqual(cli.main(['unpublish-status']), 0)
            elif len(sent) == 3:
                raise StopIteration

        with patch.object(agent, 'post', side_effect=post), patch.object(agent.time, 'sleep', side_effect=next_heartbeat):
            with self.assertRaises(StopIteration):
                agent.run(sampler, host, PAIRING, config_path=self.pair)
        self.assertEqual([item.get('backup_status') for item in sent], [CONFIRMED, CONFIRMED, None])
        self.assertNotIn('backup_status', sent[-1])
        self.assertFalse(self.publication.exists())
        self.assertEqual(self.report().get('backup_status'), None)
        self.assertEqual(cli._read_receipt(self.receipt), local_receipt(PENDING))

    def test_malformed_publication_does_not_break_heartbeat_or_prevent_withdrawal(self):
        envelope = dict(pairing_fingerprint=agent.pairing_fingerprint(PAIRING), status=CONFIRMED)
        for raw in (b'{' * (agent.BACKUP_PUBLICATION_LIMIT + 1), b'{broken', b'\xff',
                    json.dumps(dict(envelope, extra='private')).encode(),
                    json.dumps(dict(envelope, status=dict(CONFIRMED, published_at=NOW+1))).encode(),
                    json.dumps(dict(envelope, status=dict(CONFIRMED, path='/private/path'))).encode(),
                    b'{"status":null,' + json.dumps(envelope).encode()[1:]):
            with self.subTest(raw=raw[:50]):
                self.publication.write_bytes(raw)
                self.publication.chmod(0o600)
                self.assertNotIn('backup_status', self.report())
        self.assertEqual(self.invoke('unpublish-status', tty=False)[0], 0)
        self.assertFalse(self.publication.exists())

    def test_failed_atomic_replace_preserves_previous_publication(self):
        self.write_json(self.receipt, local_receipt(CONFIRMED))
        self.assertEqual(self.invoke('publish-status')[0], 0)
        self.write_json(self.receipt, local_receipt(PENDING))
        with patch.object(os, 'replace', side_effect=OSError('private-path')):
            code, output, _ = self.invoke('publish-status')
        self.assertEqual(code, 1)
        self.assertNotIn('private-path', output)
        self.assertEqual(self.report()['backup_status'], CONFIRMED)
        self.assertFalse(cli._receipt_temp(self.publication).exists())


class SamplerFileSecurity(unittest.TestCase):
    def test_required_metadata(self):
        regular = dict(st_mode=stat.S_IFREG | 0o600, st_uid=0, st_nlink=1)
        self.assertTrue(agent._is_private_sampler_file(SimpleNamespace(**regular)))
        for changes in (dict(st_mode=stat.S_IFREG | 0o640), dict(st_mode=stat.S_IFLNK | 0o600),
                        dict(st_mode=stat.S_IFIFO | 0o600), dict(st_nlink=2), dict(st_uid=1)):
            self.assertFalse(agent._is_private_sampler_file(SimpleNamespace(**dict(regular, **changes))))
        directory = dict(st_mode=stat.S_IFDIR | 0o700, st_uid=0)
        path = Mock()
        path.resolve.return_value = path
        path.lstat.return_value = SimpleNamespace(**directory)
        self.assertTrue(agent._is_private_sampler_directory(path))
        for changes in (dict(st_mode=stat.S_IFDIR | 0o750), dict(st_mode=stat.S_IFLNK | 0o700), dict(st_uid=1)):
            path.lstat.return_value = SimpleNamespace(**dict(directory, **changes))
            self.assertFalse(agent._is_private_sampler_directory(path))
        path.lstat.return_value = SimpleNamespace(**directory)
        path.resolve.return_value = Mock()
        self.assertFalse(agent._is_private_sampler_directory(path))


if __name__ == '__main__':
    unittest.main()
