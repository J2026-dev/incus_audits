"""Offline risk-center audit identity guards; Chrome suite is run separately."""
import json
from pathlib import Path
import shutil
import subprocess
import unittest


ROOT = Path(__file__).resolve().parents[1]


class RiskAuditFrontend(unittest.TestCase):
    def test_production_identity_guards_with_node_only(self):
        node = shutil.which('node')
        if not node:
            self.skipTest('Node is needed to execute the unchanged frontend guards')
        result = subprocess.run([node, str(ROOT / 'tools/risk_audit_ui_test.cjs'), '--unit'],
                                cwd=ROOT, capture_output=True, text=True, encoding='utf-8', timeout=30)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        report = json.loads(result.stdout)
        self.assertEqual(report['mode'], 'unit')
        self.assertGreaterEqual(report['passed'], 40)
        for name in ('same name different uuid', 'legacy evidence not inferred from current uuid',
                     'permission missing', 'node rebound', 'host event',
                     'missing event rejects frozen binding'):
            self.assertIn(name, report['cases'])

    def test_shortcut_keeps_permission_and_server_binding_contract(self):
        source = (ROOT / 'frontend/app.js').read_text(encoding='utf-8')
        self.assertIn('riskAudit: "audit"', source)
        self.assertIn('${riskAuditButton(e)}', source)
        self.assertIn('case "riskAudit":\n        await openRiskAudit(id);', source)
        self.assertIn('f.riskAuditBinding = riskBinding;', source)
        self.assertIn('payload.event = riskBinding.event;', source)
        self.assertIn('payload.uuid = riskBinding.uuid;', source)
        self.assertIn('postNodeAction(f, "audit", payload, riskBinding.node_revision)', source)
        self.assertIn('...(riskBinding ? {event:riskBinding.event} : {})', source)


if __name__ == '__main__':
    unittest.main()
