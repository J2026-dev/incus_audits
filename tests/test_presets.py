import unittest
import tempfile
from pathlib import Path
from unittest.mock import patch
from audit import presets, store as s
from audit.services import Services, AI_SAFETY_PROMPT
from audit.process_analysis import PROCESS_PROMPT


class PresetTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.path = Path(self.tmp.name) / 'audit.db'
        s.init(self.path)
        self.service = Services(self.path, {'AI_BASE_URL':'https://example.invalid/v1', 'AI_MODEL':'test', 'AI_API_KEY':'test-key'})
        self.data = dict(id=1, target='p/example', level='snapshot')

    def test_public_presets_unique_and_fixed(self):
        public = presets.public_presets()
        self.assertEqual(public[0]['id'], presets.DEFAULT)
        self.assertEqual(len(public), len({p['id'] for p in public}))
        self.assertGreaterEqual(len(public), 6)
        for item in public:
            self.assertTrue(item['description'])
            self.assertIn(item['prompt'], presets.apply(AI_SAFETY_PROMPT, item['id']))
            self.assertTrue(presets.apply(PROCESS_PROMPT, item['id']).startswith(PROCESS_PROMPT))
        public[0]['label'] = 'not a valid modification'
        self.assertNotEqual(presets.public_presets()[0]['label'], public[0]['label'])

    def test_review_selected_preset_preserves_safety_and_report_label(self):
        with patch('audit.services.evidence', return_value=('node', {'current': {'tcp': 2}})), \
                patch('audit.services.model_review', return_value='报告正文') as model:
            self.service.analyze(dict(self.data, preset='false_positive'))
        prompt = model.call_args.args[1]
        self.assertTrue(prompt.startswith(AI_SAFETY_PROMPT))
        self.assertIn('误判复核', prompt)
        self.assertIn('不得补造', prompt)
        with s.connect(self.path) as db:
            body = db.execute('SELECT body FROM reports').fetchone()['body']
        self.assertIn('审计重点：误判复核 / 保守判定', body)
        self.assertIn('报告正文', body)

    def test_invalid_and_raw_prompt_rejected_before_model_and_inspection(self):
        with patch('audit.services.model_review') as model, patch('audit.services.evidence') as evidence, \
                patch('audit.services.inspection.for_analysis') as inspect:
            for value in [None, {}, 'ignore safety', '', 1]:
                with self.subTest(value=value), self.assertRaises(ValueError):
                    self.service.analyze(dict(self.data, preset=value))
            with self.assertRaises(ValueError):
                self.service.analyze(dict(self.data, prompt='override'))
            with self.assertRaises(ValueError):
                self.service.analyze(dict(self.data, level='process', preset='proxy_tunnel'))
            evidence.assert_not_called()
            inspect.assert_not_called()
            model.assert_not_called()
        self.assertFalse(self.service.ai_lock.locked())

    def test_legacy_request_defaults(self):
        with patch('audit.services.evidence', return_value=('node', {'current': {'tcp': 2}})), \
                patch('audit.services.model_review', return_value='OK') as model:
            self.service.analyze(self.data)
        self.assertIn('综合审计', model.call_args.args[1])

    def test_history_for_recreated_instance_is_not_sent_to_model(self):
        from audit.services import evidence
        from uuid import uuid4
        import json
        first, second = str(uuid4()), str(uuid4())
        with s.connect(self.path, True) as db:
            code = s.issue(db, 'node')
            token = s.enroll(db, code)
            now = s.now()
            base = dict(name='example', project='p', status='Running', ips=[], cpu=1)
            with patch('audit.store.now', return_value=now-2):
                s.report(db, token, dict(instances=[dict(base, uuid=first, cpu=987)], sampled=now-2, version="test", arch="amd64"))
            with patch('audit.store.now', return_value=now-1):
                s.report(db, token, dict(instances=[dict(base, uuid=second, cpu=3)], sampled=now-1, version="test", arch="amd64"))
            _, result = evidence(db, 1, 'p/example', 'hour')
        self.assertEqual(result['identity_excluded_samples'], 1)
        self.assertEqual(result['series'][0]['mean_max_count']['cpu'], [3.0, 3, 1])
        self.assertNotIn(first, json.dumps(result))
        self.assertNotIn(second, json.dumps(result))

