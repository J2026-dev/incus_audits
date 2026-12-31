#!/usr/bin/env node
'use strict';

// Actual operation UI, synthetic read-only API responses. No live server,
// worker, plan dispatch or integration is used.
const assert=require('node:assert/strict');
const fs=require('node:fs');
const path=require('node:path');
const crypto=require('node:crypto');
const {chromium}=require('playwright');
const {expect}=require('playwright/test');
const {harness,outside,geometry,ROOT,NOW,SOURCE,JOB,XSS}=require('./restore_ui_test.cjs');
const OUTPUT=path.join(ROOT,'.local','backup-records-ui');
const PLAN='77777777-7777-4777-8777-777777777777';
const FILES=['app.js','management.js','style.css'];
const hash=name=>crypto.createHash('sha256').update(fs.readFileSync(path.join(ROOT,'frontend',name))).digest('hex');
const record=extra=>({id:1,ts:NOW,actor:'original-plan-owner',action:'backup/scheduled',node:10,node_name:'QA node',
  target:'default/source',outcome:'queued',status:'pending',job:JOB,finished:null,
  schedule:{plan:PLAN,uuid:SOURCE,slot:NOW-100},...extra});

async function main() {
  const args=process.argv.slice(2);let channel='chrome';
  if(args.length){assert.equal(args.length,2);assert.equal(args[0],'--channel');channel=args[1];}
  assert.ok(['chrome','chromium'].includes(channel));fs.mkdirSync(OUTPUT,{recursive:true});
  const report={fixtureOnly:true,started:new Date().toISOString(),sourceHashes:Object.fromEntries(FILES.map(n=>[n,hash(n)])),cases:[]};
  const browser=await chromium.launch({channel,headless:true,args:['--disable-background-networking','--disable-component-update']});
  report.browserVersion=browser.version();
  async function test(name,run,options={}) {
    const h=await harness(browser,{role:'full',...options}),p=h.page,result={name,status:'passed'};
    h.openRecords=()=>p.evaluate(()=>globalThis.__restoreUiTest.loadOperations());
    try {await h.load();await run(h,result);assert.equal(await p.evaluate(()=>globalThis.__xss),0);
      assert.deepEqual(h.violations,[]);assert.deepEqual(h.errors,[]);
      assert.equal(h.requests.filter(r=>r.path.startsWith('/api/')&&r.method!=='GET').length,0,'Records must not issue mutations');}
    catch(e){result.status='failed';result.error=e.stack||String(e);}
    result.requests=h.requests.filter(r=>r.path.startsWith('/api/'));result.errors=h.errors;result.violations=h.violations;
    if(name.includes('layout')||result.status==='failed')await p.screenshot({path:path.join(OUTPUT,name+'.png'),fullPage:true}).catch(()=>{});
    report.cases.push(result);await h.close();console.log(result.status.toUpperCase(),name);if(result.error)console.error(result.error);
  }
  try {
    await test('01-scheduled-actor-plan-identity-and-utc',async h=>{
      h.operations=[record()];await h.openRecords();const row=h.page.locator('.operations-table tbody tr');
      await expect(row.locator('td').nth(1)).toHaveText('original-plan-owner');
      await expect(row.locator('td').nth(2)).toContainText('计划自动触发容器备份');
      await expect(row).toContainText('来源计划：'+PLAN);await expect(row).toContainText('绑定实例 UUID：'+SOURCE);
      await expect(row).toContainText('触发时段 UTC：'+new Date((NOW-100)*1000).toISOString().replace('.000Z','Z'));
      await expect(row).toContainText('已排队');await expect(row).toContainText('待下发');await expect(row).not.toContainText('执行成功');
      await expect(h.page.locator('dialog')).toContainText('按主控数据保留策略独立保留');await expect(h.page.locator('dialog')).toContainText('最近 100 条');
      await outside(h,true);
    },{timezone:'Asia/Shanghai'});
    await test('02-restore-and-plan-config-route-labels',async h=>{
      h.operations=[record({id:1,action:'restore/request',schedule:undefined}),
        record({id:2,action:'backup/schedule',schedule:undefined,outcome:'applied',status:null,job:null})];
      await h.openRecords();const rows=h.page.locator('.operations-table tbody tr');
      await expect(rows.nth(0)).toContainText('请求恢复到新实例');await expect(rows.nth(1)).toContainText('配置计划备份');
      await expect(rows).toHaveCount(2);await expect(h.page.locator('#operation-records')).not.toContainText('来源计划：');
    });
    await test('03-absent-incomplete-invalid-source-not-inferred',async h=>{
      h.operations=[record({schedule:null}),record({id:2,schedule:{plan:PLAN,uuid:SOURCE,slot:true}}),
        record({id:3,schedule:{plan:XSS,uuid:SOURCE,slot:NOW}}),record({id:4,schedule:{plan:PLAN,uuid:SOURCE,slot:-1}}),
        record({id:5,schedule:{plan:PLAN,uuid:SOURCE,slot:253402300800}})];
      await h.openRecords();const rows=h.page.locator('.operations-table tbody tr');await expect(rows).toHaveCount(5);
      for(const row of await rows.all())await expect(row).toContainText('计划来源信息未提供或不完整');
      await expect(h.page.locator('#operation-records')).not.toContainText('来源计划：');await expect(h.page.locator('dialog img')).toHaveCount(0);
    });
    await test('04-unknown-source-keys-are-never-rendered',async h=>{
      h.operations=[record({actor:XSS,schedule:{plan:PLAN,uuid:SOURCE,slot:NOW,unknown_private_field:'SYNTHETIC-DO-NOT-DISPLAY'}})];
      await h.openRecords();await expect(h.page.locator('#operation-records')).toContainText(PLAN);
      await expect(h.page.locator('#operation-records')).not.toContainText('SYNTHETIC-DO-NOT-DISPLAY');
      await expect(h.page.locator('dialog img')).toHaveCount(0);await expect(h.page.locator('.operations-table tbody tr td').nth(1)).toHaveText(XSS);
    });
    await test('05-deleted-plan-source-still-readable-no-plan-api-needed',async h=>{
      h.schedules=[];h.operations=[record()];await h.openRecords();await expect(h.page.locator('#operation-records')).toContainText(PLAN);
      await expect(h.page.locator('dialog')).toContainText('计划删除不删除操作记录');
      assert.equal(h.requests.filter(r=>r.path.includes('schedule')).length,0);
    });
    await test('06-epoch-zero-valid-utc-and-unknown-action-escaped',async h=>{
      h.operations=[record({schedule:{plan:PLAN,uuid:SOURCE,slot:0}}),record({id:2,action:XSS,schedule:undefined})];
      await h.openRecords();await expect(h.page.locator('#operation-records')).toContainText('1970-01-01T00:00:00Z');
      await expect(h.page.locator('.operations-table tbody tr').nth(1)).toContainText(XSS);await expect(h.page.locator('dialog img')).toHaveCount(0);
    });
    await test('07-non-superuser-cannot-fetch-records',async h=>{
      h.operations=[record()];await h.openRecords();assert.equal(h.requests.filter(r=>r.path==='/api/v1/operations').length,0);
      await expect(h.page.locator('#operation-records')).toHaveCount(0);
    },{role:'backup'});
    for(const width of [1440,320])await test('08-layout-'+width,async(h,result)=>{
      h.operations=[record({actor:XSS.repeat(10),node_name:XSS.repeat(10)})];await h.openRecords();
      result.geometry=await geometry(h);await expect(h.page.locator('#operation-records')).toContainText(PLAN);
    },{width});
  } finally {
    await browser.close();report.finished=new Date().toISOString();report.passed=report.cases.filter(c=>c.status==='passed').length;
    report.failed=report.cases.length-report.passed;report.sourceChangedDuringRun=FILES.filter(n=>hash(n)!==report.sourceHashes[n]);
    fs.writeFileSync(path.join(OUTPUT,'report.json'),JSON.stringify(report,null,2)+'\n');
    console.log(`RESULT ${report.passed} passed, ${report.failed} failed; report: .local/backup-records-ui/report.json`);
    if(report.failed||report.sourceChangedDuringRun.length)process.exitCode=1;
  }
}
if(require.main===module)main().catch(e=>{console.error(e.stack||String(e));process.exitCode=1;});
