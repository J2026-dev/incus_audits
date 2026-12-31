#!/usr/bin/env node
'use strict';

// Chrome business-backup plan regression. The shared harness serves the actual
// working tree and fulfils only synthetic, exact-shape local API fixtures.
// No network server, real account, worker, container or WebDAV is contacted.
const assert=require('node:assert/strict');
const fs=require('node:fs');
const path=require('node:path');
const crypto=require('node:crypto');
const {chromium}=require('playwright');
const {expect}=require('playwright/test');
const {harness,outside,geometry,ROOT,ORIGIN,NOW,SOURCE,JOB,XSS}=require('./restore_ui_test.cjs');
const OUTPUT=path.join(ROOT,'.local','backup-plans-ui');
const PLAN='77777777-7777-4777-8777-777777777777';
const FILES=['app.js','management.js','style.css'];
const hash=name=>crypto.createHash('sha256').update(fs.readFileSync(path.join(ROOT,'frontend',name))).digest('hex');
const plan=extra=>({id:PLAN,node:10,target:'default/source',uuid:SOURCE,owner:'original-owner',enabled:false,
  disabled_reason:'disabled',cadence:'daily',weekday:null,hour:3,minute:0,window_minutes:30,allow_stop:false,
  created:NOW-1000,updated:NOW-500,next_at:null,next_utc:null,latest:null,...extra});

const REV='0abc1234'.repeat(8);
const orphan=extra=>plan({node:12,disabled_reason:'node_removed',orphan_revision:REV,...extra});
const deleteButton='[data-action=backupPlanDelete]';
const windowNote=/只限制下发\/领取.*从计划时刻起.*窗口结束.*已领取任务不会被中断.*手动备份请求.*5 分钟/;
const invoke=(h,action,index=0)=>h.page.evaluate(([action,index])=>
  globalThis.__restoreUiTest.managementViews.handleAction('backupPlan'+action,String(index)),[action,index]);

async function openAll(h,rows=[orphan()]) {
  h.schedules=rows;
  await h.page.locator('nav [data-action=page][data-id=settings]').click();await h.openPlans();
  assert.deepEqual(h.reads().at(-1).query,{node:null});
  await expect(h.page.locator('.management-plan-card')).toHaveCount(rows.length);
}

// The shared fixture only accepts node_revision. Keep its normal-plan checks intact.
async function mockOrphanDelete(h,status=200,json={ok:true,id:PLAN}) {
  const path='/api/v1/backup/schedule';
  await h.page.route(ORIGIN+path,async route=>{
    const req=route.request();
    const entry={method:req.method(),path,query:req.postDataJSON()};h.requests.push(entry);
    try {
      assert.equal(entry.method,'POST');assert.equal(req.headers()['x-audit'],'1');
      assert.match(req.headers()['content-type'],/application\/json/);
      assert.deepEqual(entry.query,{action:'delete',node:12,id:PLAN,confirm:'default/source',orphan_revision:REV});
    } catch(e) {h.errors.push(e.message);return route.abort();}
    if(status===200&&json.id===PLAN)h.schedules=h.schedules.filter(p=>p.id!==PLAN);
    await route.fulfill({status,json});
  });
}

async function main() {
  const args=process.argv.slice(2);let channel='chrome';
  if(args.length){assert.equal(args.length,2);assert.equal(args[0],'--channel');channel=args[1];}
  assert.ok(['chrome','chromium'].includes(channel));fs.mkdirSync(OUTPUT,{recursive:true});
  const report={fixtureOnly:true,started:new Date().toISOString(),sourceHashes:Object.fromEntries(FILES.map(n=>[n,hash(n)])),cases:[]};
  const browser=await chromium.launch({channel,headless:true,args:['--disable-background-networking','--disable-component-update']});
  report.browserVersion=browser.version();
  async function test(name,run,options={}) {
    const h=await harness(browser,options),p=h.page,result={name,status:'passed'};
    h.writes=()=>h.requests.filter(r=>r.path==='/api/v1/backup/schedule');
    h.reads=()=>h.requests.filter(r=>r.path==='/api/v1/backup/schedules');
    h.openPlans=async()=>{await p.locator('main [data-action=backupPlans]').first().click();await expect(p.locator('#backup-plan-view')).not.toContainText('正在读取');};
    h.create=async()=>{await h.openPlans();await p.locator('[data-action=backupPlanCreate]').click();await expect(p.locator('#backup-plan-form')).toBeVisible();};
    h.edit=async()=>{await h.openPlans();await p.locator('[data-action=backupPlanEdit]').first().click();await expect(p.locator('#backup-plan-form')).toBeVisible();};
    h.confirm=target=>p.locator('#backup-plan-form [name=confirm]').fill(target||'default/source');
    h.save=()=>p.locator('#backup-plan-form [type=submit]').click();
    try {await h.load();await run(h,result);assert.equal(await p.evaluate(()=>globalThis.__xss),0);assert.deepEqual(h.violations,[]);assert.deepEqual(h.errors,[]);}
    catch(e){result.status='failed';result.error=e.stack||String(e);}
    result.requests=h.requests.filter(r=>r.path.startsWith('/api/v1/'));result.errors=h.errors;result.violations=h.violations;
    if(name.includes('layout')||result.status==='failed')await p.screenshot({path:path.join(OUTPUT,name+'.png'),fullPage:true}).catch(()=>{});
    report.cases.push(result);await h.close();console.log(result.status.toUpperCase(),name);if(result.error)console.error(result.error);
  }
  try {
    await test('01-empty-list-readonly-no-dispatch',async h=>{
      await h.openPlans();await expect(h.page.locator('#backup-plan-view')).toContainText('当前范围暂无计划');
      await expect(h.page.locator('dialog')).toContainText(windowNote);assert.equal(h.writes().length,0);
      assert.deepEqual(h.reads()[0].query,{node:10});await outside(h,true);
    });
    await test('02-create-default-off-no-stop-authorization',async h=>{
      await h.create();const f=h.page.locator('#backup-plan-form');
      await expect(f).toContainText(windowNote);await expect(f.locator('[name=enabled]')).not.toBeChecked();await expect(f.locator('[name=allow_stop]')).not.toBeChecked();
      await expect(f.locator('[name=weekday]')).toBeDisabled();await expect(h.page.locator('dialog')).not.toHaveAttribute('data-backdrop-dismiss','');
      await outside(h,false);await h.confirm();await h.save();await expect(h.page.locator('dialog')).toContainText('计划配置已保存');
      assert.deepEqual(h.writes()[0].query,{action:'create',node:10,target:'default/source',uuid:SOURCE,cadence:'daily',weekday:null,
        hour:3,minute:0,window_minutes:30,allow_stop:false,enabled:false,confirm:'default/source',node_revision:'synthetic-management-revision'});
      await expect(h.page.locator('dialog')).toContainText('没有执行备份');await expect(h.page.locator('dialog')).toContainText('已停用，无调度');
    });
    await test('03-weekly-enabled-explicit-utc-window',async h=>{
      await h.create();const f=h.page.locator('#backup-plan-form');await f.locator('[name=cadence]').selectOption('weekly');
      await expect(f.locator('[name=weekday]')).toBeEnabled();await f.locator('[name=weekday]').selectOption('6');
      await f.locator('[name=hour]').fill('23');await f.locator('[name=minute]').fill('59');await f.locator('[name=window_minutes]').fill('60');
      await f.locator('[name=enabled]').check();await h.confirm();await h.save();await expect(h.page.locator('dialog')).toContainText('每周日 23:59 UTC');
      const q=h.writes()[0].query;assert.equal(q.weekday,6);assert.equal(q.hour,23);assert.equal(q.minute,59);assert.equal(q.window_minutes,60);assert.equal(q.enabled,true);
      await expect(h.page.locator('dialog')).toContainText(new Date((NOW+3600)*1000).toISOString().replace('.000Z','Z'));
    },{timezone:'America/New_York'});
    await test('04-edit-full-replacement-no-owner-from-client',async h=>{
      h.schedules=[plan({cadence:'weekly',weekday:2,hour:7,minute:10,window_minutes:5,allow_stop:true})];await h.edit();
      const f=h.page.locator('#backup-plan-form');await expect(f.locator('[name=node]')).toBeDisabled();
      await expect(f.locator('[name=allow_stop]')).not.toBeChecked();await f.locator('[name=cadence]').selectOption('daily');
      await f.locator('[name=hour]').fill('9');await f.locator('[name=minute]').fill('45');await f.locator('[name=window_minutes]').fill('1');
      await h.confirm();await h.save();await expect(h.page.locator('dialog')).toContainText('计划配置已保存');
      const q=h.writes()[0].query;assert.equal(q.action,'update');assert.equal(q.id,PLAN);assert.equal(q.weekday,null);
      assert.equal(q.hour,9);assert.equal(q.minute,45);assert.equal(q.window_minutes,1);assert.equal(q.allow_stop,false);
      assert.ok(!Object.hasOwn(q,'owner'));assert.equal(h.schedules[0].owner,'synthetic-admin');
    });
    await test('05-disable-offline-missing-instance-still-available',async h=>{
      h.schedules=[plan({enabled:true,disabled_reason:null,allow_stop:true,next_at:NOW+3600})];await h.openPlans();
      await h.patchNode({online:false,instances:[]});await h.page.locator('[data-action=backupPlanDisable]').click();
      await expect(h.page.locator('dialog')).toContainText('已经领取的任务不能撤回');await outside(h,false);
      await h.confirm();await h.save();await expect(h.page.locator('dialog')).toContainText('计划已停用');
      const q=h.writes()[0].query;assert.equal(q.action,'update');assert.equal(q.enabled,false);assert.equal(q.allow_stop,true);
      assert.equal(q.target,'default/source');assert.equal(q.uuid,SOURCE);assert.equal(q.id,PLAN);
    });
    await test('06-delete-requires-target-confirmation-no-dispatch',async h=>{
      h.schedules=[plan()];await h.openPlans();await h.page.locator('[data-action=backupPlanDelete]').click();
      await expect(h.page.locator('dialog')).toContainText('不删除已生成的归档');await outside(h,false);
      await h.confirm('default/wrong');await h.save();await expect(h.page.locator('#backup-plan-form [role=alert]')).toContainText('确认不匹配');assert.equal(h.writes().length,0);
      await h.confirm();await h.save();await expect(h.page.locator('dialog')).toContainText('计划已删除');
      assert.deepEqual(h.writes()[0].query,{action:'delete',node:10,id:PLAN,confirm:'default/source',node_revision:'synthetic-management-revision'});
      assert.equal(h.schedules.length,0);
    });
    await test('07-running-requires-explicit-stop-even-disabled-draft',async h=>{
      await h.patchNode({instances:[{project:'default',name:'source',uuid:SOURCE,status:'Running',ban:false}]});await h.create();
      await expect(h.page.locator('#backup-plan-instance-note')).toContainText('Running');await h.confirm();await h.save();assert.equal(h.writes().length,0);
      await h.page.locator('[name=allow_stop]').check();await h.save();await expect(h.page.locator('dialog')).toContainText('计划配置已保存');
      assert.equal(h.writes()[0].query.allow_stop,true);assert.equal(h.writes()[0].query.enabled,false);
    });
    await test('08-running-status-change-before-submit-cannot-sneak-stop',async h=>{
      await h.create();await h.confirm();await h.patchNode({instances:[{project:'default',name:'source',uuid:SOURCE,status:'Running',ban:false}]});
      await h.save();await expect(h.page.locator('#backup-plan-form [role=alert]')).toContainText('必须明确勾选停机授权');assert.equal(h.writes().length,0);
    });
    await test('09-worker-not-ready-is-not-configuration-condition',async h=>{
      await h.patchNode({remote_backup_ready:false});await h.create();await h.confirm();await h.save();
      await expect(h.page.locator('dialog')).toContainText('计划配置已保存');assert.equal(h.writes().length,1);
    });
    await test('10-ambiguous-banned-controlled-instance-not-selectable',async h=>{
      await h.patchNode({instances:[
        {project:'default',name:'source',uuid:SOURCE,status:'Stopped',ban:false},
        {project:'default',name:'other',uuid:SOURCE,status:'Stopped',ban:false},
        {project:'default',name:'controlled',uuid:JOB,status:'Stopped',ban:false,ban_capable:true},
        {project:'default',name:'banned',uuid:PLAN,status:'Stopped',ban:true}
      ]});await h.create();await expect(h.page.locator('[name=instance]')).toHaveValue('');
      await expect(h.page.locator('#backup-plan-instance-note')).toContainText('没有身份唯一');await h.confirm();await h.save();assert.equal(h.writes().length,0);
    });
    await test('11-required-target-and-number-boundaries',async h=>{
      await h.create();await h.save();assert.equal(h.writes().length,0);await h.confirm('default/wrong');await h.save();
      await expect(h.page.locator('#backup-plan-form [role=alert]')).toContainText('确认不匹配');await h.confirm();
      for(const [field,bad,good] of [['hour','24','0'],['minute','60','0'],['window_minutes','0','1'],['window_minutes','61','60']]) {
        await h.page.locator(`[name=${field}]`).fill(bad);await h.save();assert.equal(h.writes().length,0);await h.page.locator(`[name=${field}]`).fill(good);
      }
      await h.save();await expect(h.page.locator('dialog')).toContainText('计划配置已保存');assert.equal(h.writes().length,1);
    });
    for(const [name,change,node] of [
      ['12-permission-downgrade',{administrator:{username:'reader',superuser:false,permissions:[]}}],
      ['13-demo-mode-before-submit',{demo:true}],['14-node-revision-before-submit',null,{revision:'rebound-revision'}],
      ['15-node-offline-before-submit',null,{online:false}],['16-instance-uuid-change-before-submit',null,
        {instances:[{project:'default',name:'source',uuid:JOB,status:'Stopped',ban:false}]}]
    ])await test(name,async h=>{
      await h.create();await h.confirm();if(change)await h.patch(change);if(node)await h.patchNode(node);
      await h.save();await expect(h.page.locator('#backup-plan-form [role=alert]')).toBeVisible();assert.equal(h.writes().length,0);
    });
    await test('17-reader-has-no-entry-or-forged-action',async h=>{
      await expect(h.page.locator('main [data-action=backupPlans]')).toHaveCount(0);
      const error=await h.page.evaluate(async()=>{try{await globalThis.__restoreUiTest.managementViews.handleAction('backupPlans','10');return null;}catch(e){return e.message;}});
      assert.match(error,/备份权限/);assert.equal(h.reads().length,0);assert.equal(h.writes().length,0);
    },{role:'reader'});
    await test('18-one-inflight-write-no-repeat',async h=>{
      await h.create();await h.confirm();const call=h.enqueue('backup/schedule',{delay:true});await h.save();await call.started.promise;
      await expect(h.page.locator('#backup-plan-form [type=submit]')).toBeDisabled();
      await h.page.locator('#backup-plan-form').evaluate(f=>{f.requestSubmit();f.requestSubmit();});assert.equal(h.writes().length,1);
      await h.release(call);await expect(h.page.locator('dialog')).toContainText('计划配置已保存');
    });
    for(const [name,response] of [
      ['19-conflict-not-success',{status:409}],['20-server-error-escaped',{status:500,error:XSS}],
      ['21-network-result-unknown',{networkError:true}],['22-malformed-ack-not-success',{body:{ok:true}}],
      ['23-mismatched-ack-not-success',{body:{ok:true,plan:plan({target:'default/wrong'})}}]
    ])await test(name,async h=>{
      await h.create();await h.confirm();h.enqueue('backup/schedule',response);await h.save();
      await expect(h.page.locator('#backup-plan-form [role=alert]')).toContainText('不会自动重试');
      await expect(h.page.locator('dialog')).not.toContainText('计划配置已保存');await expect(h.page.locator('dialog img')).toHaveCount(0);
      await expect(h.page.locator('#backup-plan-form [type=submit]')).toBeDisabled();
      await h.page.locator('#backup-plan-form').evaluate(f=>f.requestSubmit());assert.equal(h.writes().length,1);
    });
    await test('24-close-write-late-response-does-not-overwrite-history',async h=>{
      await h.create();await h.confirm();const call=h.enqueue('backup/schedule',{delay:true});await h.save();await call.started.promise;
      await h.closeModal();await h.openBackup();await h.release(call);await expect(h.page.locator('#backup-history-view')).toBeVisible();
      await expect(h.page.locator('dialog')).not.toContainText('计划配置已保存');
    });
    await test('25-permission-revoked-during-write-no-success',async h=>{
      await h.create();await h.confirm();const call=h.enqueue('backup/schedule',{delay:true});await h.save();await call.started.promise;
      await h.patch({administrator:{username:'reader',superuser:false,permissions:[]}});await h.release(call);
      await expect(h.page.locator('dialog')).not.toContainText('计划配置已保存');assert.equal(h.writes().length,1);
    });
    await test('26-plan-list-scope-late-response-isolation',async h=>{
      const slow=h.enqueue('backup/schedules',{delay:true,body:{generated_at:NOW,timezone:'UTC',rows:[plan({owner:'STALE-OWNER'})]}});
      await h.page.locator('main [data-action=backupPlans]').click();await slow.started.promise;
      await h.page.locator('#backup-plan-node').selectOption('11');await expect(h.page.locator('#backup-plan-view')).toContainText('当前范围暂无计划');
      await h.release(slow);await expect(h.page.locator('#backup-plan-view')).not.toContainText('STALE-OWNER');assert.equal(h.writes().length,0);
    });
    await test('27-read-failure-clears-old-plan-controls',async h=>{
      h.schedules=[plan()];await h.openPlans();await expect(h.page.locator('.management-plan-card')).toHaveCount(1);
      h.enqueue('backup/schedules',{status:503});await h.page.locator('[data-action=backupPlanRefresh]').first().click();
      await expect(h.page.locator('#backup-plan-view [role=alert]')).toBeVisible();await expect(h.page.locator('.management-plan-card')).toHaveCount(0);
      await h.page.locator('#backup-plan-view [data-action=backupPlanRefresh]').click();await expect(h.page.locator('.management-plan-card')).toHaveCount(1);
    });
    await test('28-status-next-utc-latest-slot-reasons-and-safe-text',async h=>{
      h.schedules=[plan({owner:XSS,enabled:true,disabled_reason:null,next_at:NOW+3600,
        latest:{slot:NOW-100,observed:NOW-90,outcome:'queued',reason:null,job:{id:JOB,status:'pending'}}}),
        plan({id:JOB,disabled_reason:'owner_revoked',latest:{slot:NOW-100,observed:NOW-90,outcome:'skipped',reason:'worker_unready',job:null}}),
        plan({id:SOURCE,latest:{slot:NOW-100,observed:NOW-90,outcome:'cancelled',reason:'window_closed',job:null}}),
        plan({id:'88888888-8888-4888-8888-888888888888',disabled_reason:XSS,latest:{slot:NOW-100,observed:NOW-90,outcome:XSS,reason:XSS,job:{id:JOB,status:'unavailable'}}})];
      await h.openPlans();const cards=h.page.locator('.management-plan-card');await expect(cards).toHaveCount(4);
      await expect(cards.nth(0)).toContainText('已排队，不代表备份成功');await expect(cards.nth(0)).toContainText(new Date((NOW+3600)*1000).toISOString().replace('.000Z','Z'));
      await expect(cards.nth(1)).toContainText('所有者账号或备份权限已撤销');await expect(cards.nth(1)).toContainText('Worker 未就绪');
      await expect(cards.nth(2)).toContainText('领取窗口已关闭');await expect(cards.nth(3)).toContainText('时段结果未知');
      await expect(cards.nth(3)).toContainText('任务记录已不保留');await expect(h.page.locator('dialog img')).toHaveCount(0);
    });
    await test('29-max-100-and-malformed-list-fail-closed',async h=>{
      h.schedules=Array.from({length:100},(_,i)=>plan({id:`99999999-9999-4999-8999-${String(i).padStart(12,'0')}`}));
      await h.openPlans();await expect(h.page.locator('[data-action=backupPlanCreate]')).toBeDisabled();
      for(const body of [{generated_at:NOW,timezone:'local',rows:[]},{generated_at:NOW,timezone:'UTC',rows:[plan(),plan()]},
        {generated_at:NOW,timezone:'UTC',rows:[plan({node:11})]}]) {
        h.enqueue('backup/schedules',{body});await h.page.locator('[data-action=backupPlanRefresh]').first().click();
        await expect(h.page.locator('#backup-plan-view [role=alert]')).toContainText('有效的 UTC 备份计划');await expect(h.page.locator('.management-plan-card')).toHaveCount(0);
      }
      assert.equal(h.writes().length,0);
    });
    await test('30-instance-history-navigation-exact-identity',async h=>{
      h.schedules=[plan()];await h.openPlans();await h.page.locator('[data-action=backupPlanHistory]').click();
      await expect(h.page.locator('#backup-history-view')).toBeVisible();
      const q=h.requests.filter(r=>r.path==='/api/v1/backup/history').at(-1).query;
      assert.equal(q.node,10);assert.equal(q.target,'default/source');assert.equal(q.uuid,SOURCE);assert.equal(h.writes().length,0);
    });
    await test('31-edit-missing-original-identity-not-silently-retargeted',async h=>{
      h.schedules=[plan({target:'default/gone',uuid:JOB})];await h.edit();
      await expect(h.page.locator('[name=instance]')).toHaveValue('');await expect(h.page.locator('#backup-plan-full-target')).toHaveText('无可配置的当前实例');
      await h.confirm('default/gone');await h.save();assert.equal(h.writes().length,0);
    });
    await test('32-changing-instance-clears-stop-consent',async h=>{
      await h.patchNode({instances:[{project:'default',name:'source',uuid:SOURCE,status:'Stopped',ban:false},
        {project:'default',name:'other',uuid:JOB,status:'Running',ban:false}]});await h.create();
      await h.page.locator('[name=allow_stop]').check();await h.page.locator('[name=instance]').selectOption('1');
      await expect(h.page.locator('[name=allow_stop]')).not.toBeChecked();await expect(h.page.locator('#backup-plan-full-target')).toHaveText('default/other');
      await h.confirm('default/other');await h.save();assert.equal(h.writes().length,0);
      await h.page.locator('[name=allow_stop]').check();await h.save();await expect(h.page.locator('dialog')).toContainText('计划配置已保存');assert.equal(h.writes()[0].query.uuid,JOB);
    });
    await test('33-node-selection-rebinds-form-only-after-explicit-change',async h=>{
      await h.create();await h.page.locator('[name=node]').selectOption('11');await h.confirm();await h.save();
      await expect(h.page.locator('dialog')).toContainText('计划配置已保存');assert.equal(h.writes()[0].query.node,11);
    });
    await test('34-settings-entry-is-all-nodes-history-entry-follows-filter',async h=>{
      await h.openBackup();await h.page.locator('#backup-history-node').selectOption('11');await expect(h.page.locator('#backup-history-view')).toContainText('暂无保留任务');
      await h.page.locator('dialog [data-action=backupPlans]').click();await expect(h.page.locator('#backup-plan-view')).not.toContainText('正在读取');assert.equal(h.reads().at(-1).query.node,11);
      await h.closeModal();await h.page.locator('nav [data-action=page][data-id=settings]').click();await h.openPlans();assert.equal(h.reads().at(-1).query.node,null);
    });
    for(const width of [1440,768,390,320])await test('35-layout-'+width,async(h,result)=>{
      h.schedules=[plan({owner:XSS.repeat(8),latest:{slot:NOW-100,observed:NOW-90,outcome:'skipped',reason:XSS.repeat(8)}})];
      await h.openPlans();result.list=await geometry(h);await h.page.locator('[data-action=backupPlanCreate]').click();
      await expect(h.page.locator('#backup-plan-form')).toBeVisible();result.form=await geometry(h);
      await h.page.evaluate(()=>document.documentElement.dataset.theme='dark');result.dark=await geometry(h);
    },{width});
    await test('36-orphan-delete-only-exact-confirm-and-payload',async h=>{
      await mockOrphanDelete(h);await openAll(h,[orphan(),plan({id:JOB})]);
      const card=h.page.locator('.management-plan-card').first();
      await expect(card).toContainText('遗留计划仅可删除');await expect(card.locator('button')).toHaveCount(1);
      for(const action of ['Edit','Disable','History'])await assert.rejects(invoke(h,action),/仅可删除/);
      assert.equal(h.historyCalls().length,0);await card.locator(deleteButton).click();
      const f=h.page.locator('#backup-plan-form');await expect(f).toContainText('原节点 #12');
      await expect(f).toContainText(PLAN);await expect(f).toContainText(SOURCE);await expect(f.locator('input,select')).toHaveCount(1);
      await h.confirm('source');await h.save();await expect(f.locator('[role=alert]')).toContainText('确认不匹配');
      assert.equal(h.writes().length,0);await h.confirm();await h.save();
      await expect(h.page.locator('dialog')).toContainText('计划已删除');assert.equal(h.writes().length,1);
      await h.page.locator('[data-action=backupPlanBack]').click();await expect(h.page.locator('.management-plan-card')).toHaveCount(1);
      await expect(h.page.locator('[data-action=backupPlanEdit]')).toBeEnabled();
    });
    await test('37-old-client-missing-invalid-or-inconsistent-revision',async h=>{
      const rows=[plan({node:12,disabled_reason:'node_removed'}),orphan({enabled:true}),orphan({node:10}),
        orphan({node:11,orphan_revision:null}),...[null,REV.slice(1),REV+'a',REV.toUpperCase(),'g'.repeat(64),[REV],XSS]
          .map(orphan_revision=>orphan({orphan_revision}))];
      await openAll(h,rows.map((row,i)=>({...row,id:`99999999-9999-4999-8999-${String(i).padStart(12,'0')}`})));
      await expect(h.page.locator('.management-plan-card button:enabled,dialog img')).toHaveCount(0);
      await expect(h.page.locator('#backup-plan-view')).toContainText('刷新仪表板');
      for(const i of rows.keys())await assert.rejects(invoke(h,'Delete',i),/刷新/);
      await h.patch({nodes:[]});await assert.rejects(invoke(h,'Delete',2),/刷新/);
      assert.equal(h.writes().length,0);
    });
    await test('38-orphan-node-reappears-no-retarget-or-history',async h=>{
      await openAll(h);await h.patch({nodes:[{...h.dash.nodes[0],id:12}]});
      for(const action of ['Edit','Disable','History','Delete'])await assert.rejects(invoke(h,action),/刷新/);
      assert.equal(h.historyCalls().length,0);assert.equal(h.writes().length,0);
    });
    await test('39-orphan-demo-no-delete',async h=>{
      h.dash.demo=true;await h.patch({demo:true});await openAll(h);await expect(h.page.locator(deleteButton)).toBeDisabled();
      await assert.rejects(invoke(h,'Delete'),/演示模式/);assert.equal(h.writes().length,0);
    });
    for(const [name,change,reason] of [
      ['40-orphan-reappears-before-submit',{nodes:[{id:12,revision:'synthetic-management-revision'}]},'刷新仪表板'],
      ['41-orphan-permission-revoked',{administrator:{permissions:[]}},'备份权限'],
      ['42-orphan-demo-before-submit',{demo:true},'演示模式']
    ])await test(name,async h=>{
      await openAll(h);await h.page.locator(deleteButton).click();await h.confirm();await h.patch(change);await h.save();
      await expect(h.page.locator('#backup-plan-form [role=alert]')).toContainText(reason);assert.equal(h.writes().length,0);
    });
    for(const [name,status,body] of [
      ['43-orphan-conflict-no-fallback',409,{error:'计划已变化'}],
      ['44-orphan-old-controller-no-fallback',400,{error:XSS}],
      ['45-orphan-mismatched-ack',200,{ok:true,id:JOB}]
    ])await test(name,async h=>{
      await mockOrphanDelete(h,status,body);await openAll(h);await h.page.locator(deleteButton).click();await h.confirm();await h.save();
      const f=h.page.locator('#backup-plan-form');await expect(f.locator('[role=alert]')).toContainText('刷新核对');
      await expect(f.locator('[type=submit]')).toBeDisabled();await expect(f.locator('img')).toHaveCount(0);
      await f.evaluate(form=>form.requestSubmit());assert.equal(h.writes().length,1);
    });
    for(const [name,extra] of [
      ['46-reused-id-old-client-node-removed',{disabled_reason:'node_removed'}],
      ['47-reused-id-binding-changed',{binding_changed:true}]
    ])await test(name,async h=>{
      await openAll(h,[orphan({node:10,...extra})]);
      const card=h.page.locator('.management-plan-card');
      await expect(card.locator(deleteButton)).toBeDisabled();await assert.rejects(invoke(h,'Delete'),/刷新/);
      h.schedules=[plan(extra)];await h.page.locator('[data-action=backupPlanRefresh]').click();
      await expect(card).toContainText('原绑定已变更');await expect(card).not.toContainText('QA node');
      await expect(card.locator('button')).toHaveCount(1);
      for(const action of ['Edit','Disable','History'])await assert.rejects(invoke(h,action),/仅可删除/);
      await card.locator(deleteButton).click();const f=h.page.locator('#backup-plan-form');
      await expect(f).toContainText('原绑定已变更');await expect(f).not.toContainText('QA node');
      await h.confirm();await h.save();await expect(h.page.locator('dialog')).toContainText('计划已删除');
      assert.equal(h.historyCalls().length,0);assert.equal(h.writes().length,1);
      assert.deepEqual(h.writes()[0].query,{action:'delete',node:10,id:PLAN,confirm:'default/source',node_revision:'synthetic-management-revision'});
    });
    await test('48-binding-changed-revision-must-still-match',async h=>{
      await openAll(h,[plan({binding_changed:true})]);await h.page.locator(deleteButton).click();await h.confirm();
      await h.patchNode({management_revision:'replaced-again'});await h.save();
      await expect(h.page.locator('#backup-plan-form [role=alert]')).toContainText('刷新');assert.equal(h.writes().length,0);
    });
    await test('49-stale-list-node-replaced-before-action',async h=>{
      h.schedules=[plan()];await h.openPlans();await h.patchNode({revision:'replacement'});
      for(const action of ['Edit','Disable','History','Delete'])await assert.rejects(invoke(h,action),/刷新/);
      assert.equal(h.historyCalls().length,0);assert.equal(h.writes().length,0);
    });
  } finally {
    await browser.close();report.finished=new Date().toISOString();report.passed=report.cases.filter(c=>c.status==='passed').length;
    report.failed=report.cases.length-report.passed;report.sourceChangedDuringRun=FILES.filter(n=>hash(n)!==report.sourceHashes[n]);
    fs.writeFileSync(path.join(OUTPUT,'report.json'),JSON.stringify(report,null,2)+'\n');
    console.log(`RESULT ${report.passed} passed, ${report.failed} failed; report: .local/backup-plans-ui/report.json`);
    if(report.failed||report.sourceChangedDuringRun.length)process.exitCode=1;
  }
}
if(require.main===module)main().catch(e=>{console.error(e.stack||String(e));process.exitCode=1;});
