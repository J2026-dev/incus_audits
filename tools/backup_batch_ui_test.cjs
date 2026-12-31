#!/usr/bin/env node
'use strict';

// Chrome, synthetic loopback only. The shared harness intercepts all requests,
// serves the working frontend (including new modules), and blocks other origins.
// No controller, filesystem reports, accounts, containers or WebDAV required.
const assert = require('node:assert/strict');
const {chromium} = require('playwright');
const {expect} = require('playwright/test');
const {harness, outside, geometry, ORIGIN, NOW, SOURCE, JOB, NEW_UUID, XSS} = require('./restore_ui_test.cjs');
const endpoint = '/api/v1/backup/schedules/batch';
const uuid = i => `bbbbbbbb-bbbb-4bbb-8bbb-${String(i).padStart(12,'0')}`;
const instance = (name, uuid, status='Stopped', extra={}) => ({project:'default',name,uuid,status,ban:false,...extra});
const source = instance('source',SOURCE), alpha = instance('alpha',JOB,'Running'), beta = instance('beta',NEW_UUID,'Running');
const existing = extra => ({node:10,id:uuid(100),target:'default/source',uuid:SOURCE,allow_stop:false,
  enabled:false,cadence:'daily',weekday:null,hour:3,minute:0,window_minutes:30,disabled_reason:'disabled',...extra});
const target = row => ({target:`${row.project}/${row.name}`,uuid:row.uuid,allow_stop:row.status==='Running'});
const confirm = count => `创建 ${count} 个计划`;

function receipt(q) {
  const {node,cadence,weekday,window_minutes,enabled} = q;
  return {ok:true,plans:q.targets.map((item,i) => {
    const time = q.hour*60 + q.minute + i*q.spacing_minutes;
    return {id:uuid(200+i),node,...item,cadence,weekday,window_minutes,enabled,hour:Math.floor(time/60),minute:time%60,
      created:NOW,updated:NOW,owner:'synthetic-admin',disabled_reason:enabled?null:'disabled',latest:null};
  })};
}

async function fixture(browser, options) {
  const h = await harness(browser, options), p = h.page;
  h.writes = [];
  h.reply = async (route, body) => { h.schedules.push(...body.plans); await route.fulfill({json:body}); };
  await p.route(ORIGIN+endpoint, async route => {
    try {
      const req = route.request(), q = req.postDataJSON();
      h.writes.push(q);
      assert.equal(req.method(),'POST');
      assert.equal(req.headers()['x-audit'],'1');
      assert.match(req.headers()['content-type'],/application\/json/);
      assert.deepEqual(Object.keys(q).sort(),['node','node_revision','targets','cadence','weekday','hour','minute',
        'window_minutes','spacing_minutes','enabled','confirm'].sort());
      assert.ok([10,11].includes(q.node));
      assert.equal(typeof q.enabled,'boolean');
      assert.ok(q.targets.length>=1 && q.targets.length<=20);
      assert.equal(q.confirm,confirm(q.targets.length));
      assert.equal(new Set(q.targets.map(t=>t.target)).size,q.targets.length);
      assert.equal(new Set(q.targets.map(t=>t.uuid.toLowerCase())).size,q.targets.length);
      for (const t of q.targets) {
        assert.deepEqual(Object.keys(t).sort(),['allow_stop','target','uuid']);
        assert.equal(typeof t.allow_stop,'boolean');
      }
      for (const [field,min,max] of [['hour',0,23],['minute',0,59],['window_minutes',1,60],['spacing_minutes',q.window_minutes,1440]])
        assert.ok(Number.isSafeInteger(q[field]) && q[field]>=min && q[field]<=max, field);
      assert.ok(q.hour*60+q.minute+(q.targets.length-1)*q.spacing_minutes<1440);
      await h.reply(route,receipt(q));
    } catch (e) {
      if (!h.closing) h.errors.push(e.stack || String(e));
      await route.abort().catch(()=>{});
    }
  });
  h.form = p.locator('#backup-batch-form');
  h.field = name => h.form.locator(`[name="${name}"]`);
  h.pick = name => h.form.locator(`#backup-batch-choices input[value="default/${name}"]`);
  h.preview = h.form.locator('#backup-batch-preview');
  h.alert = h.form.locator('[role=alert]');
  h.launch = p.locator('#backup-plan-view [data-action=backupPlanBatch]');
  h.submit = h.form.locator('[type=submit]');
  h.confirm = (n=1) => h.field('confirm').fill(confirm(n));
  h.invoke = (action,id='') => p.evaluate(([a,id])=>globalThis.__restoreUiTest.managementViews.handleAction(a,id),[action,id]);
  // Enter through the existing management list, not the separate page's navigation.
  h.list = async (id='10') => { await h.invoke('backupPlans',id); await expect(h.launch).toBeVisible(); };
  h.open = async (instances=[source], changes={}) => {
    await h.patchNode({instances,...changes}); await h.list();
    await h.launch.click(); await expect(h.form).toBeVisible();
  };
  h.ready = async () => { await h.open(); await h.pick('source').check(); await h.confirm(); };
  h.resubmit = () => h.form.evaluate(form=>form.requestSubmit());
  return h;
}

async function main() {
  const args = process.argv.slice(2);
  if (args.length) { assert.equal(args.length,2); assert.equal(args[0],'--channel'); }
  const channel = args[1] || 'chrome';
  assert.ok(['chrome','chromium'].includes(channel));
  const browser = await chromium.launch({channel,headless:true,args:['--disable-background-networking','--disable-component-update']});
  let passed = 0, failed = 0;
  async function test(name, run, options={}) {
    const h = await fixture(browser,options);
    try {
      await h.load(); await run(h); await h.flush();
      assert.equal(await h.page.evaluate(()=>globalThis.__xss),0);
      assert.deepEqual(h.violations,[]); assert.deepEqual(h.errors,[]);
      assert.ok(!h.requests.some(r=>r.path==='/api/v1/backup/schedule' || r.path==='/api/v1/backup/request'));
      console.log('PASS',name); passed++;
    } catch (error) {
      console.error('FAIL',name,error.stack,h.errors,h.violations); failed++;
      if (h.violations.length || !await h.page.locator('#shell').isVisible()) throw error;
    } finally { await h.close(); }
  }
  try {
    await test('ordered weekly UTC slots, separate stop consent and exact payload',async h=>{
      await h.open([source,alpha,beta],{management_revision:'bound',remote_backup_ready:false});
      await outside(h,false);
      await expect(h.field('enabled')).not.toBeChecked(); await expect(h.submit).toBeDisabled();
      await expect(h.field('weekday')).toBeHidden();
      await h.field('cadence').selectOption('weekly'); await h.field('weekday').selectOption('6');
      await h.field('hour').fill('21'); await h.field('minute').fill('59');
      await h.field('window_minutes').fill('40'); await h.field('spacing_minutes').fill('60');
      for (const name of ['beta','source','alpha']) await h.pick(name).check();
      await expect(h.preview.locator('article')).toHaveText([
        /default\/beta.*每周日 21:59 UTC/s,/default\/source.*每周日 22:59 UTC/s,/default\/alpha.*每周日 23:59 UTC/s]);
      const stops = h.field('allow_stop');
      await expect(stops).toHaveCount(2); await expect(h.preview.locator('input:checked')).toHaveCount(0);
      await h.confirm(3); await h.submit.click(); await expect(h.alert).toContainText('default/beta');
      await stops.first().check(); await h.submit.click(); await expect(h.alert).toContainText('default/alpha');
      await stops.last().check(); assert.equal(h.writes.length,0);
      for (const text of ['创建 3 个计划 ','创建 03 个计划','创建 2 个计划','创建3个计划']) {
        await h.field('confirm').fill(text); await h.submit.click(); await expect(h.alert).toContainText('确认文字不匹配');
      }
      await h.confirm(3); await h.submit.click(); await expect(h.page.locator('dialog')).toContainText('已创建 3 个计划');
      assert.deepEqual(h.writes,[{node:10,node_revision:'bound',targets:[beta,source,alpha].map(target),cadence:'weekly',weekday:6,
        hour:21,minute:59,window_minutes:40,spacing_minutes:60,enabled:false,confirm:confirm(3)}]);
      await h.page.locator('[data-action=backupPlanBack]').click(); await expect(h.page.locator('.management-plan-card')).toHaveCount(3);
    },{timezone:'America/Los_Angeles'});

    await test('selection and node switches clear consent; stopped never authorizes', async h=>{
      await h.open([alpha,beta]); await h.pick('alpha').check(); await h.field('allow_stop').check(); await h.confirm();
      await h.pick('beta').check(); await expect(h.field('confirm')).toHaveValue('');
      await expect(h.preview.locator('input:checked')).toHaveCount(0);
      await h.pick('alpha').uncheck(); await h.pick('alpha').check();
      await expect(h.preview.locator('article').first()).toContainText('default/beta');
      await h.field('allow_stop').first().check(); await h.field('minute').fill('10');
      await expect(h.preview.locator('input:checked')).toHaveCount(0);
      await h.field('allow_stop').first().check(); await h.field('enabled').check(); await h.confirm(2);
      await h.field('node').selectOption('11'); await expect(h.field('enabled')).not.toBeChecked();
      await expect(h.field('confirm')).toHaveValue(''); await expect(h.form.locator('input:checked')).toHaveCount(0);
      await h.field('node').selectOption('10'); await h.pick('alpha').check(); await expect(h.field('allow_stop')).not.toBeChecked();
      await h.field('node').selectOption('11'); await h.pick('source').check(); await expect(h.field('allow_stop')).toHaveCount(0);
      await h.field('spacing_minutes').fill('1440'); await h.field('enabled').check(); await h.confirm(); await h.submit.click();
      await expect(h.page.locator('dialog')).toContainText('已创建 1 个计划');
      assert.deepEqual(h.writes,[{node:11,node_revision:'synthetic-management-revision',targets:[target(source)],cadence:'daily',weekday:null,
        hour:3,minute:10,window_minutes:30,spacing_minutes:1440,enabled:true,confirm:confirm(1)}]);
    });

    await test('integer, window and UTC boundaries',async h=>{
      await h.open([source,instance('second',JOB)]); await h.pick('source').check(); await h.pick('second').check();
      for (const [name,bad,good] of [['hour','24','0'],['minute','','0'],['minute','60','0'],['window_minutes','61','30'],
        ['window_minutes','0','30'],['spacing_minutes','0','30'],['spacing_minutes','30.1','30'],['spacing_minutes','29','30'],
        ['spacing_minutes','1441','30'],['spacing_minutes','1440','30'],['spacing_minutes','1439','30']]) {
        await h.field(name).fill(bad); await expect(h.submit).toBeDisabled(); await h.resubmit(); assert.equal(h.writes.length,0);
        await h.field(name).fill(good); await expect(h.submit).toBeEnabled();
      }
      await h.field('hour').fill('23'); await h.field('minute').fill('59'); await h.field('window_minutes').fill('1');
      await h.field('spacing_minutes').fill('1'); await expect(h.preview).toContainText('跨 UTC 日');
      await h.field('minute').fill('58'); await expect(h.preview).toContainText('23:59 UTC');
      await h.confirm(2); await h.submit.click(); await expect(h.page.locator('dialog')).toContainText('已创建 2 个计划');
      assert.equal(h.writes.length,1);
    });

    await test('same-generation name or UUID conflict, eligibility and recycled binding',async h=>{
      h.schedules = [existing({uuid:uuid(9)}),existing({id:uuid(101),target:'default/old',uuid:JOB}),
        existing({id:uuid(102),target:'default/beta',uuid:NEW_UUID,binding_changed:true}),existing({id:uuid(103),node:11,uuid:NEW_UUID})];
      await h.open([source,alpha,beta,instance('x',uuid(1)),instance('y',uuid(1)),instance('dup',uuid(2)),instance('dup',uuid(3)),
        instance('ban',uuid(4),'Stopped',{ban:true}),instance('managed',uuid(5),'Stopped',{ban_capable:true}),
        instance('frozen',uuid(6),'Frozen'),instance('bad','bad'),instance(XSS,uuid(7))]);
      await expect(h.form.locator('#backup-batch-choices input')).toHaveCount(3);
      await expect(h.pick('source')).toBeDisabled(); await expect(h.pick('alpha')).toBeDisabled(); await h.pick('beta').check();
      await expect(h.pick('source')).toBeDisabled(); await h.field('allow_stop').check(); await h.confirm(); await h.submit.click();
      await expect(h.page.locator('dialog')).toContainText('已创建 1 个计划'); assert.deepEqual(h.writes[0].targets,[target(beta)]);
    });

    await test('maximum 20 distinct targets', async h=>{
      await h.open(Array.from({length:21},(_,i)=>instance('c'+i,uuid(i))));
      for (let i=0;i<20;i++) await h.pick('c'+i).check();
      await expect(h.pick('c20')).toBeDisabled(); await h.pick('c0').uncheck(); await h.pick('c20').check();
      await expect(h.preview.locator('article')).toHaveCount(20); await h.confirm(20); await h.submit.click();
      await expect(h.page.locator('dialog')).toContainText('已创建 20 个计划'); assert.equal(h.writes[0].targets.length,20);
    });

    await test('320px with long node, project and target names',async h=>{
      const name = 'a'.repeat(128);
      await h.open([{...alpha,project:name,name}],{name:name+XSS});
      await h.field('instance').check(); await geometry(h); await expect(h.form.locator('img')).toHaveCount(0);
      await h.field('allow_stop').check(); await h.confirm(); await h.submit.click();
      await expect(h.page.locator('dialog')).toContainText('已创建 1 个计划'); await geometry(h);
      await expect(h.page.locator('dialog img')).toHaveCount(0);
    },{width:320});

    await test('demo and permission gates, list-only action', async h=>{
      await h.invoke('backupPlanBatch'); await expect(h.form).toHaveCount(0);
      await h.patch({demo:true}); await h.list(); await expect(h.launch).toBeDisabled();
      await assert.rejects(h.invoke('backupPlanBatch'),/演示模式/);
      await h.patch({demo:false,administrator:{permissions:[]}}); await assert.rejects(h.invoke('backupPlanBatch'),/备份权限/);
      assert.equal(h.writes.length,0);
    });
    for (const [name,change,reason] of [
      ['binding changed',{revision:'changed'},'版本'],['stale snapshot',{sampled:NOW-300},'过期'],['offline',{online:false},'离线'],
      ['UUID changed',{instances:[{...source,uuid:JOB}]},'身份'],['now running',{instances:[{...source,status:'Running'}]},'运行状态'],
      ['new ban',{instances:[{...source,ban:true}]},'资格']
    ]) await test(name+' before submit', async h=>{
      await h.ready(); await h.patchNode(change); await h.submit.click(); await expect(h.alert).toContainText(reason);
      await expect(h.submit).toBeDisabled(); assert.equal(h.writes.length,0);
    });
    await test('running became stopped, no stale grants',async h=>{
      await h.open([alpha]); await h.pick('alpha').check(); await h.field('allow_stop').check(); await h.confirm();
      await h.patchNode({instances:[{...alpha,status:'Stopped'}]}); await h.submit.click();
      await expect(h.alert).toContainText('运行状态'); await expect(h.field('allow_stop')).not.toBeChecked(); assert.equal(h.writes.length,0);
    });
    await test('concurrent disabled plan blocks entire batch',async h=>{
      await h.open([source,instance('other',JOB)]); await h.pick('source').check(); await h.pick('other').check(); await h.confirm(2);
      h.schedules=[existing()]; await h.submit.click(); await expect(h.alert).toContainText('已有备份计划');
      await h.resubmit(); assert.equal(h.writes.length,0);
    });
    await test('capacity across all nodes is rechecked',async h=>{
      h.schedules=Array.from({length:99},(_,i)=>existing({node:11,id:uuid(i)}));
      await h.open([source,alpha]); await h.pick('source').check(); await expect(h.pick('alpha')).toBeDisabled();
      h.schedules.push(existing({node:11,id:uuid(99)})); await h.confirm(); await h.submit.click();
      await expect(h.alert).toContainText('全局最多 100'); assert.equal(h.writes.length,0);
    });
    for (const [name,change,reason] of [
      ['permission revoked',h=>h.patch({administrator:{permissions:[]}}),'备份权限'],
      ['owner changed',h=>h.patch({administrator:{username:'different',permissions:['backup']}}),'账号已变化'],
      ['demo mode',h=>h.patch({demo:true}),'演示模式'],
      ['revision changed',h=>h.patchNode({management_revision:'different'}),'版本'],
      ['instance replaced',h=>h.patchNode({instances:[{...source,uuid:NEW_UUID}]}),'身份']
    ]) await test(name+' during preflight',async h=>{
      await h.ready(); const call=h.enqueue('backup/schedules',{delay:true}); await h.submit.click();
      await expect.poll(()=>call.query).toEqual({node:null}); await h.resubmit(); await change(h); await h.release(call);
      await expect(h.alert).toContainText(reason); await expect(h.submit).toBeDisabled(); assert.equal(h.writes.length,0);
    });
    await test('close during preflight cancels write',async h=>{
      await h.ready(); const call=h.enqueue('backup/schedules',{delay:true}); await h.submit.click();
      await expect.poll(()=>call.query).toEqual({node:null}); await h.closeModal(); await h.release(call);
      assert.equal(h.writes.length,0); await expect(h.page.locator('dialog')).not.toBeVisible();
    });
    await test('malformed list fails closed',async h=>{
      await h.list(); h.enqueue('backup/schedules',{body:{timezone:'UTC',rows:[existing({uuid:null})]}}); await h.launch.click();
      await expect(h.page.locator('#backup-batch-loading [role=alert]')).toContainText('有效的 UTC');
      await expect(h.form).toHaveCount(0); assert.equal(h.writes.length,0);
    });
    await test('one write only, delayed reply never replaces another dialog', async h=>{
      let release;
      const waiting = new Promise(resolve=>{release=resolve;});
      h.reply = async (route,json)=>{await waiting; await route.fulfill({json});};
      try {
        await h.ready(); await h.submit.click(); await expect.poll(()=>h.writes.length).toBe(1);
        await h.resubmit(); await expect(h.submit).toBeDisabled();
        await h.form.locator('[data-action=backupPlanBack]').click(); await expect(h.launch).toBeVisible();
        await assert.rejects(h.invoke('backupPlanBatch'),/仍在提交/);
        const received=h.page.waitForResponse(ORIGIN+endpoint); release(); await received; await h.flush();
        await expect(h.launch).toBeVisible(); assert.equal(h.writes.length,1);
      } finally { release(); }
    });
    for (const [name,change,reason] of [
      ['permission revoked',h=>h.patch({administrator:{permissions:[]}}),'备份权限'],
      ['instance replaced',h=>h.patchNode({instances:[{...source,uuid:JOB}]}),'身份']
    ]) await test(name+' while awaiting batch receipt',async h=>{
      h.reply=async (route,json)=>{ await change(h); await route.fulfill({json}); };
      await h.ready(); await h.submit.click(); await expect(h.alert).toContainText(reason);
      await expect(h.alert).toContainText('未能确认整批结果'); await h.resubmit(); assert.equal(h.writes.length,1);
    });
    for (const [name,reply] of [
      ['conflict',route=>route.fulfill({status:409,json:{error:'计划冲突'}})],
      ['denied',route=>route.fulfill({status:403,json:{error:'权限已撤销'}})],
      ['old API',route=>route.fulfill({status:404,json:{error:XSS}})],
      ['network error',route=>route.abort('failed')],
      ['partial acknowledgement',(route,json)=>route.fulfill({json:{...json,plans:json.plans.slice(1)}})],
      ['duplicate plan ID',(route,json)=>{json.plans[1].id=json.plans[0].id;return route.fulfill({json});}],
      ['wrong slot',(route,json)=>{json.plans[1].minute++;return route.fulfill({json});}],
      ['wrong consent',(route,json)=>{json.plans[1].allow_stop=true;return route.fulfill({json});}]
    ]) await test(name+' never retries or falls back',async h=>{
      h.reply=reply; await h.open([source,instance('other',JOB)]); await h.pick('source').check(); await h.pick('other').check();
      await h.confirm(2); await h.submit.click(); await expect(h.alert).toContainText('不会自动重试');
      await expect(h.alert).toContainText('刷新核对'); await expect(h.form.locator('img')).toHaveCount(0);
      await expect(h.submit).toBeDisabled(); await h.resubmit(); assert.equal(h.writes.length,1);
    });
  } finally {
    await browser.close(); console.log(`RESULT ${passed} passed, ${failed} failed`);
    if (failed) process.exitCode=1;
  }
}
if (require.main===module) main().catch(error=>{ console.error(error.stack||String(error)); process.exitCode=1; });
