"""Report ownership survives a node rebind during a model call; entirely local."""
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from audit import data_cleanup, storage, store as s
from audit.services import Services


class DataReportEpoch(unittest.TestCase):
    def test_manual_report_is_bound_to_evidence_host_not_replacement(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / 'test.sqlite'
            s.init(path)
            clock = 2_000_000_000
            instance = dict(project='p', name='original', status='Running', cpu=23)
            service = Services(path, dict(AI_ENABLED='true', AI_BASE_URL='https://synthetic.invalid/v1',
                                          AI_MODEL='synthetic', AI_API_KEY='test-key'))

            def send(db, token, instances):
                s.report(db, token, dict(instances=instances, sampled=clock, arch='test', version='test',
                                        inventory_complete=True))

            with (patch.object(s, 'now', side_effect=lambda: clock),
                  patch.object(storage, 'now', side_effect=lambda: clock)):
                with s.connect(path, True) as db:
                    send(db, s.enroll(db, s.issue(db, 'test-host')), [instance])
                    original = db.execute('SELECT host_epoch FROM nodes WHERE id=1').fetchone()[0]
                    self.assertTrue(original)

                replacement = None

                def replace_host_while_model_runs(_env, _prompt, payload, *, trace):
                    nonlocal clock, replacement
                    self.assertEqual(payload['current']['cpu'], 23)
                    clock += 15
                    with s.connect(path, True) as db:
                        replacement = s.enroll(db, s.rebind(db, dict(id=1, confirm='test-host')))
                        send(db, replacement, [])
                    return 'synthetic report'

                with patch('audit.services.model_review', side_effect=replace_host_while_model_runs):
                    service.analyze(dict(id=1, target='p/original', level='snapshot'))

                clock += 15
                with s.connect(path, True) as db:
                    send(db, replacement, [])
                with s.connect(path) as db:
                    current = db.execute('SELECT host_epoch FROM nodes WHERE id=1').fetchone()[0]
                    self.assertTrue(current)
                    self.assertNotEqual(current, original)
                    self.assertEqual(db.execute('SELECT host_epoch FROM reports').fetchone()[0], original)
                    scope = dict(node=1, before=clock)
                    self.assertEqual(data_cleanup.preview(db, dict(scope, mode='orphans'))['counts']['reports'], 0)
                    self.assertEqual(data_cleanup.preview(db, dict(scope, mode='history'))['counts']['reports'], 1)
                    self.assertNotIn('host_epoch', s.dashboard(db)['reports'][0])
