"""Synthetic regressions for ordinary, identity-bound manual metric audits."""
from pathlib import Path
import shutil
import subprocess
from threading import Thread
import unittest
from unittest.mock import patch

from audit import auth, services, store as s
from controller import Controller
import test_management_api as management
import test_risk_audit_binding as fixture


class MetricAuditBinding(fixture.BindingFixture):
    def setUp(self):
        super().setUp()
        self.event_payload = self.payload.copy()
        self.payload.pop('event')

    def assert_rejected_before_evidence(self, data, *, background=None):
        with patch.object(services, 'evidence') as evidence, patch.object(services, 'model_review') as model, \
                patch.object(self.service.audit_jobs, 'start') as dispatch:
            with self.assertRaises(ValueError):
                self.service.analyze(data, background=background)
        evidence.assert_not_called()
        model.assert_not_called()
        dispatch.assert_not_called()
        self.assertEqual(self.report_count(), 0)
        self.assertFalse(self.service.ai_lock.locked())

    def test_all_bound_metric_scopes_work_without_process_capability(self):
        self.report(self.instance | dict(uuid=fixture.OTHER_UUID, cpu=909))
        self.report(self.instance | dict(inspect_capable=False, cpu=12))
        with patch.object(services, 'model_review', return_value='Synthetic report') as model:
            for level in ('snapshot', 'hour', 'day'):
                with self.subTest(level=level):
                    result = self.service.analyze(self.payload | dict(level=level))
                    self.assertEqual(result['status'], 'succeeded')
                    evidence = model.call_args.args[2]
                    self.assertEqual(evidence['current']['cpu'], 12)
                    if level != 'snapshot':
                        self.assertEqual(evidence['identity_excluded_samples'], 1)
                        self.assertLess(max(row['mean_max_count']['cpu'][1] for row in evidence['series']), 909)
        self.assertEqual(model.call_count, 3)
        self.assertEqual(self.report_count(), 3)

    def test_recreated_same_name_rejected_for_all_scopes_including_background(self):
        self.report(self.instance | dict(uuid=fixture.OTHER_UUID))
        for level in ('snapshot', 'hour', 'day'):
            with self.subTest(level=level):
                self.assert_rejected_before_evidence(self.payload | dict(level=level))
                self.assert_rejected_before_evidence(self.payload | dict(level=level), background=(None, {}))

    def test_pending_rebind_and_reenrollment_reject_even_if_uuid_is_unchanged(self):
        with s.connect(self.path, True) as db:
            code = s.rebind(db, dict(id=1, confirm=fixture.NODE_NAME))
        self.assert_rejected_before_evidence(self.payload)
        # Even a dashboard opened after pairing was issued still sees the old
        # instance until enrollment. Its newly rotated revision is not enough.
        pending = self.payload | dict(node_revision=self.node()['management_revision'])
        self.assert_rejected_before_evidence(pending)
        with s.connect(self.path, True) as db:
            token = s.enroll(db, code)
        self.report(token=token)
        self.assert_rejected_before_evidence(self.payload)
        self.assert_rejected_before_evidence(pending)

    def test_partial_invalid_or_misplaced_binding_has_no_legacy_fallback(self):
        for key in ('uuid', 'node_revision'):
            with self.subTest(missing=key):
                self.assert_rejected_before_evidence({k: v for k, v in self.payload.items() if k != key})
        for change in (dict(uuid=None), dict(uuid='00000000-0000-0000-0000-000000000000'),
                       dict(node_revision=None), dict(node_revision='f' * 32), dict(id=True),
                       dict(target='p/absent'), dict(level='process', inspection='unused'),
                       dict(event=None), dict(event=self.event_id + 1000)):
            with self.subTest(change=change):
                self.assert_rejected_before_evidence(self.payload | change)

    def test_missing_ambiguous_or_stopped_instance_is_not_a_bound_target(self):
        for rows in ([self.instance | dict(uuid=None)], [self.instance, self.instance | dict(name='other')],
                     [self.instance, self.instance | dict(uuid=fixture.OTHER_UUID)],
                     [self.instance | dict(status='Stopped')], []):
            with self.subTest(rows=rows):
                self.snapshot(rows)
                self.assert_rejected_before_evidence(self.payload)

    def test_stale_sample_on_online_node_is_not_a_bound_target(self):
        self.sql('UPDATE nodes SET sampled=? WHERE id=1', (self.ts - 3600,))
        self.assert_rejected_before_evidence(self.payload)

    def test_legacy_name_only_and_valid_event_requests_still_work(self):
        with patch.object(services, 'model_review', return_value='Synthetic report') as model:
            self.service.analyze(self.event_payload)
            self.report(self.instance | dict(uuid=None))
            self.service.analyze(dict(id=1, target=fixture.TARGET, level='snapshot'))
        self.assertEqual(model.call_count, 2)
        self.assertEqual(self.report_count(), 2)

    def test_replacement_between_validation_and_evidence_cannot_mix_read_snapshots(self):
        original = self.node()
        read = services.evidence

        def replace_then_read(db, *args):
            self.assertTrue(db.in_transaction)
            # WAL permits a second connection to commit this while the first
            # is reading. The model must only get the pre-replacement snapshot.
            with s.connect(self.path, True) as writer:
                code = s.rebind(writer, dict(id=1, confirm=fixture.NODE_NAME))
                token = s.enroll(writer, code)
            self.report(self.instance | dict(uuid=fixture.OTHER_UUID, cpu=909), token=token)
            self.assertNotEqual(self.node()['host_epoch'], original['host_epoch'])
            return read(db, *args)

        with patch.object(services, 'evidence', side_effect=replace_then_read), \
                patch.object(services, 'model_review', return_value='Synthetic report') as model:
            result = self.service.analyze(self.payload | dict(level='hour'))
        observed = model.call_args.args[2]
        self.assertEqual(observed['current']['cpu'], self.instance['cpu'])
        self.assertEqual(observed['series'][0]['mean_max_count']['cpu'], [300, 300, 1])
        with s.connect(self.path) as db:
            report = db.execute('SELECT host_epoch FROM reports WHERE id=?', (result['report_id'],)).fetchone()
        self.assertEqual(report['host_epoch'], original['host_epoch'])


class MetricAuditHTTP(fixture.BindingFixture):
    request = management.ManagementAPI.request
    login = management.ManagementAPI.login
    audit_terminal = fixture.HTTP.audit_terminal

    def test_dashboard_binding_round_trip_and_stale_post_rejection(self):
        env = fixture.AI_ENV | dict(ADMIN_PASSWORD_HASH=auth.encode(management.PASSWORD))
        self.api = Controller(self.path, '127.0.0.1', 0, env)
        self.addCleanup(self.api.server_close)
        serving = Thread(target=self.api.serve_forever, kwargs={'poll_interval': 0.01}, daemon=True)
        serving.start()
        self.addCleanup(serving.join, 5)
        self.addCleanup(self.api.shutdown)
        self.origin = f'http://127.0.0.1:{self.api.server_port}'
        cookie = self.login('incus')
        dashboard, _ = self.request('dashboard', 200, None, cookie, method='GET')
        node = next(n for n in dashboard['nodes'] if n['id'] == 1)
        row = node['instances'][0]
        data = dict(id=node['id'], target=s.control.target_of(row), uuid=row['uuid'],
                    node_revision=node['revision'], level='snapshot')
        with patch.object(services, 'model_review', return_value='Synthetic report') as model:
            receipt, _ = self.request('audit', 202, data | dict(background=True), cookie)
            self.assertEqual(self.audit_terminal(receipt, cookie)['status'], 'succeeded')
            self.report(self.instance | dict(uuid=fixture.OTHER_UUID))
            self.request('audit', 400, data, cookie)
            self.request('audit', 400, data | dict(background=True), cookie)
        model.assert_called_once()
        self.assertEqual(self.report_count(), 1)


class MetricAuditFrontend(unittest.TestCase):
    def test_metric_post_uses_captured_option_and_never_falls_back_to_name_only(self):
        node = shutil.which('node')
        if not node:
            self.skipTest('Node is needed to execute the production audit form code')
        root = Path(__file__).resolve().parents[1]
        result = subprocess.run([node, '-'], cwd=root, input=r'''
const assert = require('node:assert/strict');
const fs = require('node:fs');
const vm = require('node:vm');
const app = fs.readFileSync('frontend/app.js', 'utf8');
const section = (start, end) => {
  const i = app.indexOf(start), j = app.indexOf(end, i);
  assert.ok(i >= 0 && j > i);
  return app.slice(i, j);
};
const uuid = '11111111-1111-4111-8111-111111111111', other = '22222222-2222-4222-8222-222222222222';
const revision = 'a'.repeat(32);
const instance = {project:'p', name:'ct', status:'Running', uuid};
const first = {...instance, name:'first', uuid:other};
const state = {services:{ai:true}, administrator:{username:'auditor'}, reports:[],
  audit_presets:[{id:'comprehensive'}], nodes:[{id:1, name:'node', revision, online:true, instances:[first, instance]}]};
const calls = [], failures = [];
const cx = vm.createContext({state, dashboardReady:true, modal:{open:true}, target:r=>r.project+'/'+r.name,
  inspectionReason:()=> 'No process authorization', hasPermission:()=>true,
  levels:{snapshot:0,hour:1,day:2,process:3}, esc:String, $:()=>({}),
  api:(route,data)=>{calls.push([route, data]);return {status:'succeeded', report_id:1};},
  validReportId:()=>true, openAuditResult:()=>{}, failure:err=>failures.push(err.message), auditPendingHint:()=>''});
vm.runInContext(section('function metricAuditIdentityReason(', 'const processPrivacy =') +
  section('async function submitReview(', '// Small, deliberately non-HTML'), cx);
const form = (targets, scope) => {
  const elements = Object.assign([], {index:{value:'1'}, level:{value:scope}, preset:{value:'comprehensive'}});
  const progress = {dataset:{}};
  return {elements, auditTargets:targets, isConnected:true, querySelector:s=>s.includes('progress')?progress:{}};
};
(async () => {
  const captured = cx.targets();
  assert.equal(captured[1].metricReason, '');
  // Change both identity components AFTER the choices were displayed.
  state.nodes[0].revision = 'b'.repeat(32);
  state.nodes[0].instances = [({...first, uuid}), ({...instance, uuid:other})];
  for (const level of ['snapshot', 'hour', 'day']) {
    state.audit_background = level === 'day';
    await cx.submitReview(form(captured, level));
    assert.deepEqual(JSON.parse(JSON.stringify(calls.pop())),
      ['audit', {id:1,target:'p/ct',level,uuid,node_revision:revision,preset:'comprehensive',
                 ...(state.audit_background?{background:true}:{})}]);
    assert.equal(calls.length, 0);  // No inspection request or UUID lookup before POST.
  }
  const current = state.nodes[0];
  for (const invalid of [
    {...current, instances:[first, {...instance, uuid:null}]},
    {...current, instances:[first, {...instance, uuid:other}]},
    {...current, instances:[{...first, name:'ct'}, instance]},
    {...current, revision:null},
  ]) {
    state.nodes = [invalid];
    const targets = cx.targets();
    assert.ok(targets[1].metricReason);
    await cx.submitReview(form(targets, 'snapshot'));
    assert.equal(failures.pop(), targets[1].metricReason);
    assert.equal(calls.length, 0);
  }
  assert.deepEqual(failures, []);
})().catch(err => { console.error(err); process.exitCode = 1; });
''', capture_output=True, text=True, encoding='utf-8', timeout=15)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)


if __name__ == '__main__':
    unittest.main()
