#!/usr/bin/env node
'use strict';

// Real local Chrome; every resource/API is fulfilled from memory or this tree.
// No server, installation, live API or external network access is needed.
// NODE_PATH may supply Playwright: node tools/backup_progress_ui_test.cjs
// Optional: --channel chrome|chromium. Generated evidence: .local/backup-progress-ui.
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const crypto = require('node:crypto');
const {chromium} = require('playwright');
const {expect} = require('playwright/test');
const ROOT = path.resolve(__dirname, '..');
const OUTPUT = path.join(ROOT, '.local', 'backup-progress-ui');
const ORIGIN = 'http://backup-progress.test';
const NOW = 2000000000;
const UUID = '11111111-1111-4111-8111-111111111111';
const XSS = '<img src=x onerror="globalThis.__xss=1"><script>globalThis.__xss=1</script>';
const SOURCES = ['index.html', 'style.css', 'api.js', 'app.js', 'data.js', 'backups.js', 'management.js', 'preferences.js', 'version.js'];
const PHASES = ['preflight', 'stop', 'snapshot', 'export', 'recovery', 'upload', 'cleanup'];
const LABELS = ['前置检查', '停止实例', '创建快照', '导出归档', '恢复原状态', '上传归档', '清理临时文件'];
const STATES = {running:'执行中（被控报告）', confirmed:'已确认（被控报告）',
  skipped:'已跳过（被控报告）', failed:'失败（被控报告）', uncertain:'不确定（被控报告）'};
// In-memory exports only, matching management_ui_test.cjs. Production functions
// and API transports are exercised unchanged through public entry points.
const HOOK = '\n;globalThis.__backupProgressUiTest = Object.freeze({refresh, remoteBackupSummary});\n';
const hash = source => crypto.createHash('sha256').update(source).digest('hex');
const deferred = () => {let resolve;const promise=new Promise(r=>{resolve=r;});return {promise,resolve};};
const progress = extra => ({version:1,seq:1,phase:'export',status:'running',elapsed_ms:12001,...extra});
const job = extra => ({seq:1,id:'00000000-0000-4000-8000-000000000001',node:10,node_name:'Synthetic node',
  target:'default/synthetic',uuid:UUID,allow_stop:false,status:'claimed',created:NOW-100,
  claimed:NOW-90,finished:null,progress:progress(),progress_at:NOW-10,...extra});
function timeline(outcome='succeeded') {
  const value={version:1,duration_ms:7000,stages:PHASES.map((phase,i)=>
    ({phase,status:'confirmed',started_ms:i*1000,finished_ms:(i+1)*1000}))};
  if(outcome==='failed')for(const stage of value.stages)Object.assign(stage,
    stage.phase==='preflight'?{status:'failed'}:stage.phase==='cleanup'?{status:'skipped'}:
      {status:'not_attempted',started_ms:null,finished_ms:null});
  if(outcome==='uncertain') {
    value.stages[3].status='uncertain';
    Object.assign(value.stages[5],{status:'not_attempted',started_ms:null,finished_ms:null});
  }
  return value;
}
function dashboard(row=job()) {
  return {version:'synthetic',ts:NOW,demo:false,active:0,unacked:0,
    administrator:{username:'progress-qa',superuser:false,permissions:['backup']},
    settings:{raw_hours:24,trend_days:30},services:{},logs:[],reports:[],events:[],hourly:[],pending:[],
    nodes:[{id:10,name:'Synthetic node',revision:'synthetic',sampled:NOW,seen:NOW,online:true,interval:15,
      version:'synthetic',arch:'test',remote_backup_ready:true,remote_backup_busy:true,abuse_cases:[],
      host:{mode:'native',cpu:0,cores:2,memory:0,memory_total:1048576,disk:0,disk_total:1048576,rx_rate:0,tx_rate:0},
      instances:[{name:'synthetic',project:'default',uuid:UUID,status:'Stopped',ban:false,ips:[],cpu:0,
        memory:0,memory_total:1048576,disk:0,disk_total:1048576,tcp:0,udp:0,rx:0,tx:0,rx_rate:0,tx_rate:0,
        remote_backup:row}]}]};
}
async function harness(browser,width) {
  const context=await browser.newContext({viewport:{width,height:1000},locale:'zh-CN',timezoneId:'UTC',serviceWorkers:'block'});
  const h={context,dash:dashboard(),rows:[job()],historyAt:NOW,requests:[],violations:[],errors:[],queue:[],gates:new Set()};
  h.enqueue=(endpoint,body)=>{
    const call={endpoint,body,started:deferred(),done:deferred(),gate:deferred()};
    h.queue.push(call);h.gates.add(call.gate);return call;
  };
  await context.route('**/*',async route=>{
    const req=route.request(),url=new URL(req.url()),entry={method:req.method(),path:url.pathname};
    h.requests.push(entry);
    try {
      if(url.origin!==ORIGIN){h.violations.push({kind:'external',url:req.url()});return await route.abort('blockedbyclient');}
      if(!url.pathname.startsWith('/api/v1/')) {
        const name=url.pathname==='/'?'index.html':url.pathname.slice(1);
        if(name==='favicon.ico'&&req.method()==='GET')return await route.fulfill({status:204});
        assert.equal(req.method(),'GET');assert.equal(url.search,'');assert.ok(SOURCES.includes(name));
        const body=fs.readFileSync(path.join(ROOT,'frontend',name),'utf8')+(name==='app.js'?HOOK:'');
        return await route.fulfill({body,contentType:name.endsWith('.js')?'application/javascript':
          name.endsWith('.css')?'text/css':'text/html'});
      }
      const endpoint=url.pathname.slice('/api/v1/'.length);assert.equal(url.search,'');
      let body;
      if(endpoint==='dashboard') {assert.equal(req.method(),'GET');body=h.dash;}
      else if(['backup/history','network'].includes(endpoint)) {
        assert.equal(req.method(),'POST');assert.equal(req.headers()['x-audit'],'1');
        assert.ok(req.headers()['content-type'].includes('application/json'));
        const q=entry.query=req.postDataJSON();
        if(endpoint==='backup/history') {
          assert.deepEqual(Object.keys(q).sort(),['before','hours','limit','node','status','target','uuid']);
          assert.ok(q.node===null||q.node===10);assert.ok(q.before===null||Number.isSafeInteger(q.before)&&q.before>0);
          assert.ok(q.status===''||['pending','claimed','succeeded','failed','uncertain','expired'].includes(q.status));
          assert.ok([24,168,720].includes(q.hours));assert.equal(q.limit,25);
          assert.equal(q.target===null,q.uuid===null);
          if(q.target!==null){assert.equal(q.node,10);assert.equal(q.target,'default/synthetic');assert.equal(q.uuid,UUID);}
          body={generated_at:h.historyAt,retention_days:30,next_before:null,
            rows:h.rows.filter(r=>!q.status||r.status===q.status)};
        } else {
          assert.deepEqual(Object.keys(q).sort(),['hours','id','target']);assert.equal(q.id,10);
          assert.equal(q.target,'default/synthetic');assert.ok([1,24,168,336].includes(q.hours));
          body={step:60,retention:24,rows:[],instance_ips:[],current:{},peers:{},locations:{},databases:{}};
        }
      } else {h.violations.push({kind:'api',...entry});return await route.abort('blockedbyclient');}
      const index=h.queue.findIndex(c=>c.endpoint===endpoint),call=index<0?null:h.queue.splice(index,1)[0];
      body=structuredClone(call?call.body:body);
      if(call){call.started.resolve();await call.gate.promise;}
      try {if(!h.closing)await route.fulfill({json:body});}finally{call?.done.resolve();}
    } catch(e) {if(!h.closing)h.errors.push(e.stack||String(e));await route.abort('blockedbyclient').catch(()=>{});}
  });
  if(context.routeWebSocket)await context.routeWebSocket('**/*',socket=>{
    h.violations.push({kind:'websocket',url:socket.url()});socket.close();
  });
  const p=h.page=await context.newPage();p.setDefaultTimeout(5000);
  p.on('pageerror',e=>h.errors.push(e.message));
  p.on('dialog',async d=>{h.violations.push({kind:'dialog',message:d.message()});await d.dismiss();});
  await p.addInitScript(()=>{
    localStorage.pause='yes';globalThis.__xss=0;globalThis.__progressTimers={timeout:0,interval:0};
    for(const [name,key] of [['setTimeout','timeout'],['setInterval','interval']]) {
      const original=globalThis[name];globalThis[name]=function(...args){globalThis.__progressTimers[key]++;return original.apply(this,args);};
    }
  });
  h.load=async(page='agents')=>{await p.goto(ORIGIN+'/#'+page);await expect(p.locator('#shell')).toBeVisible();};
  h.openHistory=async()=>{
    await p.locator('main [data-action=backupHistory]').first().click();
    await expect(p.locator('.management-history-card')).toHaveCount(h.rows.length);
  };
  h.openReceipt=async()=>{await p.locator('[data-action=backupHistoryDetail]').first().click();
    await expect(p.locator('.remote-backup-summary')).toBeVisible();};
  h.closeModal=async()=>{await p.locator('#close').click();await expect(p.locator('dialog')).not.toBeVisible();};
  h.openInstance=async()=>{await p.locator('#instances [data-action=detail]').first().click();
    await expect(p.locator('.remote-backup-summary')).toBeVisible();};
  h.render=(row,options={snapshotAt:NOW,historical:true})=>p.evaluate(({row,options})=>{
    document.querySelector('.remote-backup-summary').outerHTML=globalThis.__backupProgressUiTest.remoteBackupSummary(row,options);
  },{row,options});
  h.baseline=async()=>({requests:h.requests.length,timers:await p.evaluate(()=>globalThis.__progressTimers)});
  h.noSideEffects=async before=>{
    assert.equal(h.requests.length,before.requests,'Rendering must not add requests');
    assert.deepEqual(await p.evaluate(()=>globalThis.__progressTimers),before.timers,'Rendering must not add timers');
    assert.equal(await p.evaluate(()=>globalThis.__xss),0);
    await expect(p.locator('.remote-backup-summary img,.remote-backup-summary script,.remote-backup-summary [role=progressbar],.remote-backup-summary progress')).toHaveCount(0);
  };
  h.release=async call=>{call.gate.resolve();h.gates.delete(call.gate);await call.done.promise;
    await p.evaluate(()=>new Promise(r=>requestAnimationFrame(()=>requestAnimationFrame(r))));};
  h.close=async()=>{h.closing=true;for(const gate of h.gates)gate.resolve();await context.close();};
  return h;
}
async function openReceipt(h) {await h.load();await h.openHistory();await h.openReceipt();return h.baseline();}
async function geometry(h) {
  const result=await h.page.evaluate(()=>({viewport:innerWidth,client:document.documentElement.clientWidth,
    scroll:document.documentElement.scrollWidth,panels:[...document.querySelectorAll('dialog[open],.remote-backup-summary,.remote-backup-observation,.remote-backup-observation dl,.remote-backup-observation dd')]
      .filter(e=>e.getClientRects().length).map(e=>{const r=e.getBoundingClientRect();return {
        selector:e.className||e.tagName,left:r.left,right:r.right,client:e.clientWidth,scroll:e.scrollWidth};})}));
  assert.ok(result.scroll<=result.client+1,JSON.stringify(result));
  for(const panel of result.panels) {
    assert.ok(panel.left>=-1&&panel.right<=result.viewport+1,JSON.stringify(panel));
    assert.ok(panel.scroll<=panel.client+1,JSON.stringify(panel));
  }
  return result;
}
async function main() {
  const args=process.argv.slice(2);let channel='chrome';
  if(args.length){assert.equal(args.length,2);assert.equal(args[0],'--channel');channel=args[1];}
  assert.ok(['chrome','chromium'].includes(channel));fs.mkdirSync(OUTPUT,{recursive:true});
  const relative=path.relative(fs.realpathSync(ROOT),fs.realpathSync(OUTPUT));
  assert.equal(relative,path.join('.local','backup-progress-ui'));
  const sourceHashes=Object.fromEntries(SOURCES.map(name=>[name,hash(fs.readFileSync(path.join(ROOT,'frontend',name)))]));
  const report={started:new Date().toISOString(),fixtureOnly:true,channel,sourceHashes,cases:[],
    allowlist:['GET dashboard','POST backup/history (seven fixed keys)','POST network (three fixed read-only keys)'],
    boundaries:['No new requests or timers from observation rendering','Only claimed + valid progress shows a recent observation',
      'Snapshot freshness uses server query time; >120 seconds expires; stale does not imply task failure',
      'A retained dialog is not a live connection; final timelines remain independent']};
  const browser=await chromium.launch({headless:true,...(channel==='chrome'?{channel}:{}),args:[
    '--disable-background-networking','--disable-component-update','--disable-domain-reliability','--disable-sync',
    '--no-first-run','--no-default-browser-check','--host-resolver-rules=MAP * ~NOTFOUND']});
  report.browserVersion=browser.version();console.log('Real Chrome:',report.browserVersion);
  async function test(name,run,width=1440) {
    const h=await harness(browser,width),result={name,width,status:'passed',assertions:[]};
    try {await run(h,result);}catch(e){result.status='failed';result.error=e.stack||String(e);}
    try {
      assert.deepEqual(h.violations,[]);assert.deepEqual(h.errors,[]);assert.equal(h.queue.length,0);
      assert.equal(await h.page.evaluate(()=>globalThis.__xss),0);
    }catch(e){result.status='failed';result.error=[result.error,e.stack||String(e)].filter(Boolean).join('\n');}
    result.requests=h.requests.filter(r=>r.path.startsWith('/api/v1/'));result.violations=h.violations;result.errors=h.errors;
    try {
      const observation=h.page.locator('.remote-backup-observation');
      if(await observation.count())await observation.scrollIntoViewIfNeeded();
      const shot=path.join(OUTPUT,name+'.png');await h.page.screenshot({path:shot});
      result.screenshot=path.relative(ROOT,shot).split(path.sep).join('/');
    }catch(e){result.status='failed';result.error=[result.error,e.stack||String(e)].filter(Boolean).join('\n');}
    report.cases.push(result);await h.close();console.log(result.status.toUpperCase(),name);
    if(result.error)console.error(result.error);
  }
  try {
    await test('01-legacy-missing-no-inference',async(h,r)=>{
      const baseline=await openReceipt(h),p=h.page;
      for(const fields of [{progress:undefined},{progress:null},{progress:undefined,progress_at:NOW}]) {
        await h.render(job(fields));
        await expect(p.locator('[aria-label="最近阶段观测"]')).toHaveCount(0);
        await expect(p.locator('.remote-backup-observation')).toContainText('尚未收到阶段观测');
        await expect(p.locator('.remote-backup-observation')).toContainText('旧版 Agent');
        await expect(p.locator('.remote-backup-observation')).toContainText('已领取不能用于推断当前阶段');
        await expect(p.locator('.remote-backup-stage .badge')).toHaveText(Array(7).fill('未知'));
      }
      await h.noSideEffects(baseline);r.assertions.push('Absent/null legacy observations never infer stages from claimed or its timestamp');
    });
    await test('02-phase-status-and-skipping-allowlist',async(h,r)=>{
      const baseline=await openReceipt(h),p=h.page;let accepted=0,rejected=0;
      for(const [i,phase] of PHASES.entries())for(const [status,label] of Object.entries(STATES)) {
        await h.render(job({progress:progress({phase,status})}));
        if(status==='skipped'&&!['stop','recovery','cleanup'].includes(phase)) {
          rejected++;await expect(p.locator('[aria-label="最近阶段观测"]')).toHaveCount(0);
          await expect(p.locator('.remote-backup-observation')).toContainText('格式无效');continue;
        }
        accepted++;const section=p.locator('[aria-label="最近阶段观测"]');
        await expect(section.locator('.badge')).toHaveText(label);
        await expect(section.locator('dd').first()).toHaveText(LABELS[i]);
        await expect(section).toContainText('被控相对耗时');await expect(section).toContainText('12.001秒');
        await expect(section).toContainText('不是本阶段耗时');
        await expect(section).toContainText('不是完成百分比或已完成备份');
        await expect(section.locator('.badge')).toHaveClass(status==='failed'||status==='uncertain'?'badge warn':'badge gray');
      }
      await h.noSideEffects(baseline);r.assertions.push(`${accepted} permitted phase/status pairs; ${rejected} forbidden skipped phases; no success inference`);
    });
    await test('03-strict-types-ranges-keys-and-xss',async(h,r)=>{
      const baseline=await openReceipt(h),p=h.page;
      const invalid=[false,true,[],{},'progress',0,
        ...[true,false,'1',2,null].map(version=>progress({version})),
        ...[0,-1,65,1.5,'1',true,false,null,Number.MAX_SAFE_INTEGER].map(seq=>progress({seq})),
        ...[-1,187200001,0.5,'0',true,false,null].map(elapsed_ms=>progress({elapsed_ms})),
        ...[null,true,[],{},'future','__proto__','constructor',XSS].map(phase=>progress({phase})),
        ...[null,true,[],{},'not_attempted','future','__proto__','constructor',XSS].map(status=>progress({status})),
        progress({extra:XSS}),...['version','seq','phase','status','elapsed_ms'].map(key=>{
          const value=progress();delete value[key];return value;})];
      for(const value of invalid) {
        await h.render(job({progress:value}));
        await expect(p.locator('[aria-label="最近阶段观测"]')).toHaveCount(0);
        await expect(p.locator('.remote-backup-observation')).toContainText('格式无效或版本不受支持');
        await expect(p.locator('.remote-backup-observation dd')).toHaveCount(0);
      }
      // Also test values JSON cannot express, plus inherited fields/keys.
      const jsOnly=await p.evaluate(()=>{
        const base={version:1,seq:1,phase:'export',status:'running',elapsed_ms:0};
        const values=[{...base,seq:NaN},{...base,elapsed_ms:Infinity},{...base,elapsed_ms:undefined},
          Object.assign(Object.create({version:1}),{seq:1,phase:'export',status:'running',elapsed_ms:0})];
        return values.map(progress=>globalThis.__backupProgressUiTest.remoteBackupSummary({status:'claimed',progress},{snapshotAt:2000000000}));
      });
      for(const html of jsOnly)assert.ok(!html.includes('aria-label="最近阶段观测"'));
      await h.render(job({id:XSS,progress:progress({phase:XSS,status:XSS}),progress_at:XSS}));
      await expect(p.locator('.remote-backup-summary')).toContainText(XSS);
      await h.noSideEffects(baseline);r.assertions.push(`${invalid.length} malformed JSON and ${jsOnly.length} JS-only fixtures rejected; request IDs escaped; no injected elements or requests`);
    });
    await test('04-inclusive-boundaries-and-server-time',async(h,r)=>{
      const baseline=await openReceipt(h),p=h.page,section=p.locator('[aria-label="最近阶段观测"]');
      for(const [seq,elapsed_ms,text] of [[1,0,'0秒'],[64,187200000,'52小时'],[2,1,'0.001秒']]) {
        await h.render(job({progress:progress({seq,elapsed_ms})}));await expect(section).toContainText(text);
      }
      // The browser's clock is intentionally unrelated to the server clock.
      for(const [age,text] of [[0,'尚未过期'],[120,'尚未过期'],[121,'观测已过期'],[10000,'观测已过期'],[-1,'时序异常']]) {
        await h.render(job({progress_at:NOW-age}));await expect(section).toContainText(text);
      }
      for(const progress_at of [undefined,null,false,true,0,-1,0.5,'2000000000',XSS,8640000000001]) {
        await h.render(job({progress_at}));await expect(section).toContainText('未提供有效时间');
        await expect(section).toContainText('无法判断是否过期');await expect(section).not.toContainText('Invalid Date');
      }
      for(const snapshotAt of [null,false,'2000000000',0,-1,1.5,8640000000001]) {
        await h.render(job(),{snapshotAt,historical:true});await expect(section).toContainText('无法判断是否过期');
      }
      await h.noSideEffects(baseline);r.assertions.push('seq 1/64; elapsed 0/1ms/52h; server-only freshness at 0/120/121s, stale/future/missing/invalid times');
    });
    await test('05-history-uses-query-time-retains-snapshot',async(h,r)=>{
      h.historyAt=NOW+600;await h.load();await h.openHistory();await h.openReceipt();const p=h.page;
      const section=p.locator('[aria-label="最近阶段观测"]');
      await expect(section).toContainText('观测已过期');await expect(section).toContainText('10分 10秒');
      await expect(section).toContainText('请返回任务历史手动刷新');
      const baseline=await h.baseline();await h.noSideEffects(baseline);await p.clock.install();
      await p.evaluate(()=>{localStorage.pause='no';});await p.clock.fastForward(16000);
      await expect(section).toContainText('窗口保留的是查询快照，不保证实时连接');
      assert.equal(h.requests.length,baseline.requests,'Retained dialogs must not poll');
      // Playwright's virtual clock schedules its own one-shot timeouts. Check
      // production timer creation above, and the existing polling interval here.
      assert.equal(await p.evaluate(()=>globalThis.__progressTimers.interval),baseline.timers.interval);
      await expect(section).toContainText('12.001秒');await expect(section).toContainText('10分 10秒');
      r.assertions.push('History generated_at overrides old dashboard.ts; retained dialog has no timer/request or advancing elapsed value');
    });
    await test('05b-history-missing-query-time-does-not-use-dashboard-clock',async(h,r)=>{
      h.historyAt=undefined;await openReceipt(h);
      await expect(h.page.locator('[aria-label="最近阶段观测"]')).toContainText('无法判断是否过期');
      await expect(h.page.locator('[aria-label="最近阶段观测"]')).not.toContainText('尚未过期');
      r.assertions.push('Missing historical generated_at stays unknown rather than falling back to an unrelated dashboard timestamp');
    });
    await test('06-instance-manual-refresh-claimed-to-terminal-and-late-metadata',async(h,r)=>{
      await h.load('nodes');await h.openInstance();const p=h.page;
      await expect(p.locator('[aria-label="最近阶段观测"]')).toContainText('执行中（被控报告）');
      await expect(p.locator('.remote-backup-observation')).toContainText('请使用“刷新备份状态”');
      for(const outcome of ['succeeded','failed','uncertain','expired']) {
        h.dash=dashboard(job({status:outcome,finished:NOW,progress:progress({seq:64,phase:'upload',status:'confirmed'})}));
        const before=h.requests.filter(r=>r.path==='/api/v1/dashboard').length;
        await p.locator('[data-action=refreshRemoteBackup]').click();
        await expect(p.locator('.remote-backup-observation')).toHaveCount(0);
        await expect(p.locator('.remote-backup-stage .badge')).toHaveText(Array(7).fill('未知'));
        assert.equal(h.requests.filter(r=>r.path==='/api/v1/dashboard').length,before+1);
        if(outcome!=='expired') {
          h.dash.nodes[0].instances[0].remote_backup.timeline=timeline(outcome);
          await p.locator('[data-action=refreshRemoteBackup]').click();
          await expect(p.locator('.remote-backup-timeline')).toContainText('任务总耗时：7秒');
          await expect(p.locator('.remote-backup-observation')).toHaveCount(0);
        }
      }
      r.assertions.push('Existing explicit dashboard refresh only; all terminal outcomes discard old observations; optional final timeline may arrive later');
    });
    await test('07-nonclaimed-statuses-never-show-progress',async(h,r)=>{
      const baseline=await openReceipt(h),p=h.page;
      for(const status of ['pending','succeeded','failed','uncertain','expired','future',XSS,null,true,['claimed']]) {
        await h.render(job({status,progress:progress({status:'confirmed'}),timeline:timeline()}));
        await expect(p.locator('.remote-backup-observation')).toHaveCount(0);
        await expect(p.locator('.remote-backup-stage')).toHaveCount(7);
      }
      await h.noSideEffects(baseline);r.assertions.push('Strict claimed equality; pending, every terminal and unknown/wrongly typed statuses cannot publish observations');
    });
    await test('08-late-dashboard-response-after-terminal',async(h,r)=>{
      await h.load('nodes');await h.openInstance();const p=h.page;
      const late=h.enqueue('dashboard',dashboard(job({progress:progress({seq:2})})));
      await p.locator('[data-action=refreshRemoteBackup]').click();await late.started.promise;
      await h.closeModal();h.dash=dashboard(job({status:'succeeded',finished:NOW,timeline:timeline()}));
      await p.evaluate(()=>globalThis.__backupProgressUiTest.refresh());await h.openInstance();
      await expect(p.locator('.remote-backup-observation')).toHaveCount(0);await h.release(late);
      await expect(p.locator('.remote-backup-observation')).toHaveCount(0);
      await expect(p.locator('.remote-backup-stage .badge')).toHaveText(Array(7).fill('已报告确认'));
      r.assertions.push('Delayed claimed dashboard response cannot overwrite a reopened terminal instance detail');
    });
    await test('09-late-history-response-after-close-reopen',async(h,r)=>{
      await h.load();const p=h.page;
      const late=h.enqueue('backup/history',{generated_at:NOW,retention_days:30,next_before:null,rows:[job()]});
      await p.locator('main [data-action=backupHistory]').first().click();await late.started.promise;
      await h.closeModal();h.rows=[job({status:'succeeded',finished:NOW,timeline:timeline()})];
      await h.openHistory();await h.openReceipt();await h.release(late);
      await expect(p.locator('.remote-backup-observation')).toHaveCount(0);
      await expect(p.locator('.remote-backup-stage .badge')).toHaveText(Array(7).fill('已报告确认'));
      r.assertions.push('Late historical claimed rows cannot overwrite a reopened terminal receipt');
    });
    for(const width of [1440,390,320])await test('10-layout-light-dark-'+width,async(h,r)=>{
      h.rows=[job({id:'synthetic-'+XSS.repeat(6),progress:progress({seq:64,elapsed_ms:187200000,status:'uncertain'}),progress_at:NOW-121})];
      await h.load();await h.openHistory();await h.openReceipt();const p=h.page;
      await expect(p.locator('.remote-backup-observation')).toContainText('52小时');
      r.geometry=[await geometry(h)];
      for(const theme of ['light','dark']) {
        await p.evaluate(theme=>document.documentElement.dataset.theme=theme,theme);
        r.geometry.push(await geometry(h));
        await p.locator('.remote-backup-observation').scrollIntoViewIfNeeded();
        await p.screenshot({path:path.join(OUTPUT,`observation-${width}-${theme}.png`)});
      }
      await h.closeModal();h.dash=dashboard(h.rows[0]);
      await p.evaluate(()=>globalThis.__backupProgressUiTest.refresh());
      await p.locator('nav [data-action=page][data-id=nodes]').click();await h.openInstance();
      r.geometry.push(await geometry(h));
      assert.equal(await p.locator('.remote-backup-observation').evaluate(e=>getComputedStyle(e).borderRadius),'8px');
      r.assertions.push('History and instance detail, long escaped IDs, warning state, 52h, light/dark, small corners; no horizontal overflow');
    },width);
  } finally {
    await browser.close();report.finished=new Date().toISOString();
    report.passed=report.cases.filter(c=>c.status==='passed').length;report.failed=report.cases.length-report.passed;
    report.sourceChangedDuringRun=SOURCES.filter(name=>hash(fs.readFileSync(path.join(ROOT,'frontend',name)))!==sourceHashes[name]);
    report.externalRequests=report.cases.flatMap(c=>c.violations).filter(v=>['external','websocket'].includes(v.kind)).length;
    report.javascriptErrors=report.cases.reduce((n,c)=>n+c.errors.length,0);
    report.fulfilledMutationRequests=0;
    fs.writeFileSync(path.join(OUTPUT,'report.json'),JSON.stringify(report,null,2)+'\n');
    fs.writeFileSync(path.join(OUTPUT,'report.md'),[
      '# Backup progress UI Chrome regression','',`${report.passed} passed; ${report.failed} failed. Chrome ${report.browserVersion}.`,
      `External requests: ${report.externalRequests}; JavaScript/route errors: ${report.javascriptErrors}; fulfilled mutations: 0.`,
      '',...report.boundaries.map(s=>'- '+s),'',...report.cases.map(c=>
        `- ${c.status.toUpperCase()} ${c.name}${c.error?'\n\n```text\n'+c.error+'\n```\n':''}`)].join('\n')+'\n');
    console.log(`RESULT ${report.passed} passed, ${report.failed} failed; report: .local/backup-progress-ui/report.json`);
    if(report.failed||report.sourceChangedDuringRun.length)process.exitCode=1;
  }
}
main().catch(e=>{console.error(e.stack||String(e));process.exitCode=1;});
