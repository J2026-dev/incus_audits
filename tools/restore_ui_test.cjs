#!/usr/bin/env node
'use strict';

// Actual app sources in Chrome, synthetic requests only. No live controller,
// WebDAV, container, external URL or credentials are used. Run with NODE_PATH
// pointing at the installed Playwright modules. Reports stay under .local/.
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const crypto = require('node:crypto');
const {chromium} = require('playwright');
const {expect} = require('playwright/test');
const ROOT = path.resolve(__dirname, '..');
const OUTPUT = path.join(ROOT, '.local', 'restore-ui');
const ORIGIN = 'http://restore-ui.test';
const NOW = 2000000000;
const SOURCE = '11111111-1111-4111-8111-111111111111';
const JOB = '22222222-2222-4222-8222-222222222222';
const REQUEST = '33333333-3333-4333-8333-333333333333';
const NEW_UUID = '44444444-4444-4444-8444-444444444444';
const XSS = '<img src=x onerror="globalThis.__xss=1">';
const deferred = () => {let resolve; const promise = new Promise(r => {resolve=r;}); return {promise,resolve};};
const HOOK = '\n;globalThis.__restoreUiTest=Object.freeze({managementViews,loadOperations,' +
  'patch:change=>Object.assign(state,change),patchNode:change=>Object.assign(state.nodes[0],change)});\n';
const sourceFiles = ['app.js', 'management.js', 'style.css'];
const hash = name => crypto.createHash('sha256').update(fs.readFileSync(path.join(ROOT,'frontend',name))).digest('hex');

function dashboard(role='backup') {
  const node = (id,name) => ({id,name,revision:'synthetic-management-revision',online:true,
    sampled:NOW,seen:NOW,interval:15,arch:'test',version:'test',remote_backup_ready:true,
    remote_backup_busy:false,instances:[{project:'default',name:'source',uuid:SOURCE,status:'Stopped',
      ban:false,ips:[],cpu:0,memory:0,memory_total:1024,disk:0,disk_total:1024,
      tcp:0,udp:0,rx:0,tx:0,rx_rate:0,tx_rate:0}],abuse_cases:[],
    host:{mode:'native',cpu:0,cores:2,memory:0,memory_total:1024,disk:0,disk_total:1024,rx_rate:0,tx_rate:0}});
  return {version:'test',ts:NOW,demo:false,active:0,unacked:0,
    administrator:{username:'synthetic-admin',superuser:role==='full',permissions:role==='backup'?['backup']:[]},
    settings:{raw_hours:24,trend_days:30},services:{},nodes:[node(10,'QA node'),node(11,'Other node')],
    logs:[],reports:[],events:[],hourly:[],pending:[]};
}
const backup = extra => ({seq:30,id:JOB,node:10,node_name:'QA node',target:'default/source',uuid:SOURCE,
  status:'succeeded',allow_stop:false,created:NOW-1000,claimed:NOW-900,finished:NOW-500,error:null,
  artifact:{object_name:'ia-backup-'+'a'.repeat(64)+'.tar.gz',size_bytes:12345,sha256:'b'.repeat(64)},...extra});
const restored = extra => ({seq:10,id:REQUEST,node:10,node_name:'QA node',source_job:JOB,
  target:'restore-project/restored',source_uuid:SOURCE,status:'succeeded',created:NOW-100,
  claimed:NOW-80,finished:NOW-10,error:null,uuid:NEW_UUID,reviewed:null,...extra});

async function harness(browser, {width=1280,role='backup',timezone='UTC'}={}) {
  const context = await browser.newContext({viewport:{width,height:900},locale:'zh-CN',timezoneId:timezone,serviceWorkers:'block'});
  const h={context,dash:dashboard(role),backups:[backup()],restores:[restored()],
    options:{ready:true,project:'restore-project',pool:'restore-pool',busy:false},
    schedules:[],operations:[],requests:[],queue:[],gates:[],violations:[],errors:[],closing:false};
  h.enqueue=(endpoint,config={})=>{const call={endpoint,...config,started:deferred(),done:deferred()};
    if(config.delay){call.gate=deferred();h.gates.push(call.gate);}h.queue.push(call);return call;};
  await context.route('**/*',async route=>{
    const req=route.request(),url=new URL(req.url()),entry={method:req.method(),path:url.pathname};
    h.requests.push(entry);
    try {
      if(url.origin!==ORIGIN){h.violations.push(req.url());return await route.abort('blockedbyclient');}
      if(!url.pathname.startsWith('/api/v1/')) {
        const name=url.pathname==='/'?'index.html':url.pathname.slice(1);
        if(name==='favicon.ico')return await route.fulfill({status:204});
        // Serve checked local frontend filenames only. Optional cache/version
        // modules are served unchanged; the development entry has no timer.
        if(req.method()!=='GET'||url.search||!/^[a-zA-Z0-9_.-]+\.(js|css|html)$/.test(name)||
            !fs.existsSync(path.join(ROOT,'frontend',name))){h.violations.push(entry);return await route.abort();}
        const body=fs.readFileSync(path.join(ROOT,'frontend',name),'utf8');
        return await route.fulfill({body:body+(name==='app.js'?HOOK:''),contentType:
          name.endsWith('.js')?'application/javascript':name.endsWith('.css')?'text/css':'text/html'});
      }
      const endpoint=url.pathname.slice('/api/v1/'.length);
      if(endpoint==='dashboard'&&req.method()==='GET'&&!url.search)return await route.fulfill({json:h.dash});
      if(endpoint==='operations'&&req.method()==='GET'&&!url.search) {
        assert.equal(h.dash.administrator.superuser,true);
        return await route.fulfill({json:{operations:h.operations}});
      }
      assert.equal(req.method(),'POST');assert.equal(url.search,'');assert.equal(req.headers()['x-audit'],'1');
      assert.ok(req.headers()['content-type'].includes('application/json'));
      const q=entry.query=req.postDataJSON();
      if(endpoint==='backup/history') {
        assert.deepEqual(Object.keys(q).sort(),['before','hours','limit','node','status','target','uuid']);
        assert.equal(q.limit,25);
      } else if(endpoint==='restore/options') assert.deepEqual(q,{id:10});
      else if(endpoint==='restore/history') {
        assert.deepEqual(Object.keys(q).sort(),['before','limit','node']);assert.equal(q.limit,25);
        assert.ok(q.node===null||[10,11].includes(q.node));assert.ok(q.before===null||Number.isSafeInteger(q.before)&&q.before>0);
      } else if(endpoint==='restore/request') {
        assert.deepEqual(Object.keys(q).sort(),['confirm','id','new_name','node_revision','source_job']);
        assert.equal(q.id,10);assert.equal(q.source_job,JOB);assert.equal(q.node_revision,'synthetic-management-revision');
        assert.equal(q.confirm,'restore-project/'+q.new_name);
        assert.match(q.new_name,/^[A-Za-z](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?$/);
      } else if(endpoint==='backup/schedules') {
        assert.deepEqual(Object.keys(q).sort(),['node']);assert.ok(q.node===null||[10,11].includes(q.node));
      } else if(endpoint==='backup/schedule') {
        assert.ok(['create','update','delete'].includes(q.action));
        const keys=q.action==='delete'?['action','node','id','confirm','node_revision']:
          ['action','node','target','uuid','cadence','weekday','hour','minute','window_minutes','allow_stop','confirm','enabled','node_revision',...(q.action==='update'?['id']:[])];
        assert.deepEqual(Object.keys(q).sort(),keys.sort());
        assert.ok([10,11].includes(q.node));assert.equal(q.node_revision,'synthetic-management-revision');
        if(q.action!=='delete') {
          assert.ok(['daily','weekly'].includes(q.cadence));
          assert.ok(q.cadence==='daily'?q.weekday===null:Number.isSafeInteger(q.weekday)&&q.weekday>=0&&q.weekday<=6);
          for(const [key,min,max] of [['hour',0,23],['minute',0,59],['window_minutes',1,60]])assert.ok(Number.isSafeInteger(q[key])&&q[key]>=min&&q[key]<=max);
          assert.equal(typeof q.enabled,'boolean');assert.equal(typeof q.allow_stop,'boolean');assert.equal(q.confirm,q.target);
        }
      } else {h.violations.push(entry);return await route.abort('blockedbyclient');}
      const i=h.queue.findIndex(call=>call.endpoint===endpoint);
      const call=i<0?{started:deferred(),done:deferred()}:h.queue.splice(i,1)[0];
      call.query=q;call.started.resolve(q);
      let body;
      if(endpoint==='backup/history')body={generated_at:NOW,rows:h.backups.filter(r=>q.node===null||r.node===q.node),next_before:null};
      else if(endpoint==='restore/options')body=h.options;
      else if(endpoint==='restore/history') {
        const rows=h.restores.filter(r=>(q.node===null||r.node===q.node)&&(q.before===null||r.seq<q.before));
        body={generated_at:NOW,rows:rows.slice(0,25),next_before:rows.length>25?rows[24].seq:null};
      } else if(endpoint==='backup/schedules')body={generated_at:NOW,timezone:'UTC',max_plans:100,rows:h.schedules.filter(p=>q.node===null||p.node===q.node)};
      else if(endpoint==='backup/schedule') {
        if(q.action==='delete') {
          body={ok:true,id:q.id};
          if(!call.status)h.schedules=h.schedules.filter(p=>p.id!==q.id);
        } else {
          const prior=h.schedules.find(p=>p.id===q.id);
          const {confirm,node_revision,action,...fields}=q;
          const plan={...fields,id:q.id||'66666666-6666-4666-8666-666666666666',owner:'synthetic-admin',
            disabled_reason:q.enabled?null:'disabled',created:prior?.created||NOW,updated:NOW,
            next_at:q.enabled?NOW+3600:null,next_utc:q.enabled?new Date((NOW+3600)*1000).toISOString():null,latest:null};
          body={ok:true,plan};
          if(!call.status)h.schedules=[...h.schedules.filter(p=>p.id!==plan.id),plan];
        }
      } else body={id:REQUEST,status:'pending'};
      body=structuredClone(call.body??body);
      if(call.gate)await call.gate.promise;
      try {
        if(!h.closing) {
          if(call.networkError)await route.abort('failed');
          else await route.fulfill({status:call.status||200,json:call.status?{error:call.error||'合成拒绝恢复'}:body});
        }
      } finally {call.done.resolve();}
    } catch(error) {
      if(!h.closing)h.errors.push(error.stack||String(error));
      await route.abort('blockedbyclient').catch(()=>{});
    }
  });
  if(context.routeWebSocket)await context.routeWebSocket('**/*',s=>{h.violations.push('websocket');s.close();});
  const p=h.page=await context.newPage();p.setDefaultTimeout(5000);
  p.on('pageerror',e=>h.errors.push(e.stack||e.message));
  p.on('console',m=>{if(m.type()==='error'&&/Pattern attribute|not a valid regular expression/.test(m.text()))h.errors.push(m.text());});
  p.on('dialog',async d=>{h.violations.push('JS dialog: '+d.message());await d.dismiss();});
  await p.addInitScript(()=>{localStorage.pause='yes';globalThis.__xss=0;});
  h.load=async()=>{await p.goto(ORIGIN+'/#agents');await expect(p.locator('#shell')).toBeVisible();};
  h.openBackup=async()=>{
    await p.locator('main [data-action=backupHistory]').click();
    await expect(p.locator('#backup-history-view .management-history-card')).toHaveCount(h.backups.length);
  };
  h.receipt=async()=>{await h.openBackup();await p.locator('[data-action=backupHistoryDetail]').first().click();};
  h.form=async()=>{await h.receipt();await p.locator('[data-action=restoreOpen]').click();
    await expect(p.locator('#restore-request-form')).toBeVisible();};
  h.fill=async(name='restored')=>{
    await p.locator('[name=new_name]').fill(name);await p.locator('[name=confirm]').fill('restore-project/'+name);
    await p.locator('[name=consent]').check();
  };
  h.submit=()=>p.locator('#restore-request-form [type=submit]').click();
  h.mutations=()=>h.requests.filter(r=>r.path==='/api/v1/restore/request');
  h.historyCalls=()=>h.requests.filter(r=>r.path==='/api/v1/restore/history');
  h.closeModal=async()=>{await p.locator('#close').click();await expect(p.locator('dialog')).not.toBeVisible();};
  h.patch=change=>p.evaluate(change=>globalThis.__restoreUiTest.patch(change),change);
  h.patchNode=change=>p.evaluate(change=>globalThis.__restoreUiTest.patchNode(change),change);
  h.flush=()=>p.evaluate(()=>new Promise(r=>requestAnimationFrame(()=>requestAnimationFrame(r))));
  h.release=async call=>{call.gate.resolve();await call.done.promise;await h.flush();};
  h.close=async()=>{h.closing=true;for(const gate of h.gates)gate.resolve();await context.close();};
  return h;
}

async function outside(h,shouldClose) {
  const box=await h.page.locator('dialog').boundingBox();assert.ok(box&&box.x>1);
  await h.page.mouse.click(Math.max(1,box.x/2),Math.max(1,box.y+10));
  if(shouldClose)await expect(h.page.locator('dialog')).not.toBeVisible();
  else await expect(h.page.locator('dialog')).toBeVisible();
}
async function geometry(h) {
  const measurements=await h.page.evaluate(()=>({client:document.documentElement.clientWidth,
    scroll:document.documentElement.scrollWidth,panels:[...document.querySelectorAll('dialog[open],.management-restore-form,.management-restore-summary,.management-restore-target,.management-history-card')]
    .filter(e=>e.getClientRects().length).map(e=>({name:e.className||e.tagName,width:e.clientWidth,scroll:e.scrollWidth,
      left:e.getBoundingClientRect().left,right:e.getBoundingClientRect().right}))}));
  assert.ok(measurements.scroll<=measurements.client+1,JSON.stringify(measurements));
  for(const panel of measurements.panels){assert.ok(panel.left>=-1&&panel.right<=measurements.client+1,JSON.stringify(panel));
    assert.ok(panel.scroll<=panel.width+1,JSON.stringify(panel));}
  return measurements;
}

async function main() {
  const args=process.argv.slice(2);let channel='chrome';
  if(args.length){assert.equal(args.length,2);assert.equal(args[0],'--channel');channel=args[1];}
  assert.ok(['chrome','chromium'].includes(channel));
  fs.mkdirSync(OUTPUT,{recursive:true});
  const report={fixtureOnly:true,started:new Date().toISOString(),sourceHashes:Object.fromEntries(sourceFiles.map(n=>[n,hash(n)])),cases:[]};
  const browser=await chromium.launch({channel,headless:true,args:['--disable-background-networking','--disable-component-update']});
  report.browserVersion=browser.version();
  async function test(name,run,options) {
    const h=await harness(browser,options),result={name,status:'passed'};
    try{await h.load();await run(h,result);assert.equal(await h.page.evaluate(()=>globalThis.__xss),0);
      assert.deepEqual(h.violations,[]);assert.deepEqual(h.errors,[]);}
    catch(e){result.status='failed';result.error=e.stack||String(e);}
    result.requests=h.requests.filter(r=>r.path.startsWith('/api/v1/'));
    result.errors=h.errors;result.violations=h.violations;
    try{if(result.status==='failed'||name.includes('layout'))await h.page.screenshot({path:path.join(OUTPUT,name+'.png'),fullPage:true});}
    catch(e){result.screenshotError=e.message;}
    report.cases.push(result);await h.close();console.log(result.status.toUpperCase(),name);
    if(result.error)console.error(result.error);
  }
  try {
    await test('01-explicit-entry-no-automatic-write',async h=>{
      await h.receipt();await expect(h.page.locator('[data-action=restoreOpen]')).toBeVisible();
      assert.equal(h.requests.filter(r=>r.path.startsWith('/api/v1/restore/')).length,0);
      await outside(h,true);await h.openBackup();await h.page.locator('[data-action=restoreHistory]').click();
      await expect(h.page.locator('#restore-history-view')).toContainText('Stopped 新身份');assert.equal(h.mutations().length,0);
      await outside(h,true);
    });
    await test('02-success-exact-contract-one-submit-no-auto-start',async h=>{
      await h.form();await expect(h.page.locator('dialog')).not.toHaveAttribute('data-backdrop-dismiss','');
      await expect(h.page.locator('dialog')).toContainText('默认不启动');await outside(h,false);
      await expect(h.page.locator('dialog form select,dialog form [name=url],dialog form [name=password]')).toHaveCount(0);
      await h.fill();await expect(h.page.locator('#restore-full-target')).toHaveText('restore-project/restored');
      await h.submit();await expect(h.page.locator('dialog')).toContainText('恢复请求已登记');
      await expect(h.page.locator('dialog')).toContainText('不代表被控导入完成或业务可用');
      assert.equal(h.mutations().length,1);
      assert.deepEqual(h.mutations()[0].query,{id:10,source_job:JOB,new_name:'restored',confirm:'restore-project/restored',node_revision:'synthetic-management-revision'});
      await h.page.locator('[data-action=restoreHistory]').click();await expect(h.page.locator('#restore-history-view')).toContainText(NEW_UUID);
      assert.equal(h.mutations().length,1);
    });
    await test('03-validation-name-confirm-consent-and-existing-target',async h=>{
      await h.form();await h.submit();assert.equal(h.mutations().length,0);
      await h.fill();await h.page.locator('[name=confirm]').fill('restore-project/wrong');await h.submit();
      await expect(h.page.locator('#restore-request-form [role=alert]')).toContainText('确认不匹配');assert.equal(h.mutations().length,0);
      await h.fill();await h.page.locator('[name=consent]').uncheck();await h.submit();assert.equal(h.mutations().length,0);
      await h.fill('bad-');await h.submit();assert.equal(h.mutations().length,0);
      await h.patchNode({instances:[{project:'restore-project',name:'exists'}]});await h.fill('exists');await h.submit();
      await expect(h.page.locator('#restore-request-form [role=alert]')).toContainText('不会覆盖原实例');assert.equal(h.mutations().length,0);
    });
    await test('04-inflight-double-submit-is-one-request',async h=>{
      await h.form();await h.fill();const call=h.enqueue('restore/request',{delay:true});await h.submit();await call.started.promise;
      await expect(h.page.locator('#restore-request-form [type=submit]')).toBeDisabled();
      await h.page.locator('#restore-request-form').evaluate(f=>{f.requestSubmit();f.requestSubmit();});
      assert.equal(h.mutations().length,1);await h.release(call);await expect(h.page.locator('dialog')).toContainText('恢复请求已登记');
    });
    for(const scenario of [
      ['05-http-conflict',{status:409}],['06-network-unknown',{networkError:true}],
      ['07-malformed-success',{body:{ok:true}}],['08-unexpected-succeeded-not-queued',{body:{id:REQUEST,status:'succeeded'}}],
      ['09-server-error-escaped',{status:500,error:XSS}]
    ])await test(scenario[0],async h=>{
      await h.form();await h.fill();h.enqueue('restore/request',scenario[1]);await h.submit();
      await expect(h.page.locator('#restore-request-form [role=alert]')).toBeVisible();
      await expect(h.page.locator('#restore-request-form [role=alert]')).toContainText('不会自动重试');
      await expect(h.page.locator('dialog')).not.toContainText('恢复请求已登记');
      await expect(h.page.locator('#restore-request-form [type=submit]')).toBeDisabled();
      await h.page.locator('#restore-request-form').evaluate(f=>f.requestSubmit());assert.equal(h.mutations().length,1);
      await expect(h.page.locator('dialog img')).toHaveCount(0);
      await h.page.locator('[data-action=restoreHistory]').click();await expect(h.page.locator('#restore-history-view')).toBeVisible();
    });
    for(const [name,change,nodeChange] of [
      ['10-permission-downgrade',{administrator:{username:'reader',superuser:false,permissions:[]}}],
      ['11-demo-before-submit',{demo:true}],['12-revision-before-submit',null,{revision:'new-management-revision'}],
      ['13-offline-before-submit',null,{online:false}]
    ])await test(name,async h=>{
      await h.form();await h.fill();if(change)await h.patch(change);if(nodeChange)await h.patchNode(nodeChange);
      await h.submit();await expect(h.page.locator('#restore-request-form [role=alert]')).toBeVisible();assert.equal(h.mutations().length,0);
    });
    await test('14-no-backup-permission-cannot-open-forged-action',async h=>{
      await expect(h.page.locator('main [data-action=backupHistory]')).toHaveCount(0);
      const error=await h.page.evaluate(async()=>{try{await globalThis.__restoreUiTest.managementViews.handleAction('restoreHistory','10');return null;}catch(e){return e.message;}});
      assert.match(error,/备份权限/);assert.equal(h.requests.filter(r=>r.path.startsWith('/api/v1/restore/')).length,0);
    },{role:'reader'});
    for(const [name,options] of [
      ['15-no-host-authorization',{ready:false,project:null,pool:null,busy:false}],
      ['16-host-busy',{ready:true,project:'restore-project',pool:'restore-pool',busy:true}],
      ['17-malformed-options',{ready:true,project:XSS,pool:'restore-pool',busy:false}]
    ])await test(name,async h=>{
      h.options=options;await h.receipt();await h.page.locator('[data-action=restoreOpen]').click();
      await expect(h.page.locator('#restore-options-view')).not.toContainText('正在读取');
      await expect(h.page.locator('#restore-request-form')).toHaveCount(0);assert.equal(h.mutations().length,0);
      await expect(h.page.locator('dialog img')).toHaveCount(0);await outside(h,true);
    });
    await test('18-failed-or-incomplete-backup-no-restore-entry',async h=>{
      h.backups=[backup({status:'failed',artifact:null}),backup({id:'bad-id',status:'succeeded',artifact:null})];
      await h.receipt();await expect(h.page.locator('[data-action=restoreOpen]')).toHaveCount(0);
      await h.page.locator('[data-action=backupHistoryBack]').click();await h.page.locator('[data-action=backupHistoryDetail]').nth(1).click();
      await expect(h.page.locator('[data-action=restoreOpen]')).toHaveCount(0);assert.equal(h.mutations().length,0);
    });
    await test('19-close-options-late-response-does-not-open-confirm',async h=>{
      await h.receipt();const call=h.enqueue('restore/options',{delay:true});await h.page.locator('[data-action=restoreOpen]').click();await call.started.promise;
      await outside(h,true);await h.openBackup();await h.release(call);
      await expect(h.page.locator('#backup-history-view')).toBeVisible();await expect(h.page.locator('#restore-request-form')).toHaveCount(0);
    });
    await test('20-permission-downgrade-while-options-inflight',async h=>{
      await h.receipt();const call=h.enqueue('restore/options',{delay:true});await h.page.locator('[data-action=restoreOpen]').click();await call.started.promise;
      await h.patch({administrator:{username:'reader',superuser:false,permissions:[]}});await h.release(call);
      await expect(h.page.locator('#restore-request-form')).toHaveCount(0);assert.equal(h.mutations().length,0);
    });
    await test('21-close-submit-late-response-keeps-new-view',async h=>{
      await h.form();await h.fill();const call=h.enqueue('restore/request',{delay:true});await h.submit();await call.started.promise;
      await h.closeModal();await h.openBackup();await h.release(call);
      await expect(h.page.locator('#backup-history-view')).toBeVisible();await expect(h.page.locator('dialog')).not.toContainText('恢复请求已登记');
      assert.equal(h.mutations().length,1);
    });
    await test('22-submit-response-after-permission-revoke-not-success',async h=>{
      await h.form();await h.fill();const call=h.enqueue('restore/request',{delay:true});await h.submit();await call.started.promise;
      await h.patch({administrator:{username:'reader',superuser:false,permissions:[]}});await h.release(call);
      await expect(h.page.locator('dialog')).not.toContainText('恢复请求已登记');assert.equal(h.mutations().length,1);
    });
    await test('23-restore-history-pagination-filter-no-mutation',async h=>{
      h.restores=Array.from({length:30},(_,i)=>restored({seq:30-i,id:`55555555-5555-4555-8555-${String(i).padStart(12,'0')}`}));
      await h.openBackup();await h.page.locator('[data-action=restoreHistory]').click();
      await expect(h.page.locator('#restore-history-view .management-history-card')).toHaveCount(25);
      assert.deepEqual(h.historyCalls().at(-1).query,{node:10,before:null,limit:25});
      await h.page.locator('[data-action=restoreHistoryNext]').click();await expect(h.page.locator('#restore-history-view .management-history-card')).toHaveCount(5);
      assert.equal(h.historyCalls().at(-1).query.before,6);
      await h.page.locator('#restore-history-node').selectOption('11');await expect(h.page.locator('#restore-history-view')).toContainText('暂无保留恢复任务');
      assert.deepEqual(h.historyCalls().at(-1).query,{node:11,before:null,limit:25});
      await h.page.locator('#restore-history-node').selectOption('');await expect(h.page.locator('#restore-history-view .management-history-card')).toHaveCount(25);
      assert.equal(h.historyCalls().at(-1).query.node,null);assert.equal(h.mutations().length,0);
    });
    await test('24-history-late-response-filter-isolation',async h=>{
      await h.openBackup();const slow=h.enqueue('restore/history',{delay:true,body:{generated_at:NOW,rows:[restored({node_name:'STALE-REPLY'})],next_before:null}});
      await h.page.locator('[data-action=restoreHistory]').click();await slow.started.promise;
      await h.page.locator('#restore-history-node').selectOption('11');await expect(h.page.locator('#restore-history-view')).toContainText('暂无保留恢复任务');
      await h.release(slow);await expect(h.page.locator('#restore-history-view')).not.toContainText('STALE-REPLY');
    });
    await test('25-history-uncertain-invalid-identity-and-escaping',async h=>{
      h.restores=[restored({node_name:XSS,error:XSS,status:'uncertain',uuid:null}),restored({seq:9,uuid:SOURCE}),
        restored({seq:8,status:'future-state',uuid:null}),restored({seq:7,uuid:null})];
      await h.openBackup();await h.page.locator('[data-action=restoreHistory]').click();
      const cards=h.page.locator('#restore-history-view .management-history-card');await expect(cards).toHaveCount(4);
      await expect(cards.nth(0)).toContainText('结果未确认');await expect(cards.nth(1)).toContainText('新身份未确认');
      await expect(cards.nth(2)).toContainText('状态未知');await expect(cards.nth(3)).toContainText('新身份未确认');
      await expect(h.page.locator('dialog img')).toHaveCount(0);await expect(h.page.locator('dialog')).not.toContainText('被控确认导入 · Stopped 新身份');
    });
    await test('26-history-failure-removes-old-success-and-retries-read-only',async h=>{
      await h.openBackup();await h.page.locator('[data-action=restoreHistory]').click();await expect(h.page.locator('#restore-history-view')).toContainText(NEW_UUID);
      h.enqueue('restore/history',{status:503});await h.page.locator('[data-action=restoreHistoryRefresh]').first().click();
      await expect(h.page.locator('#restore-history-view [role=alert]')).toBeVisible();await expect(h.page.locator('#restore-history-view .management-history-card')).toHaveCount(0);
      await h.page.locator('[data-action=restoreHistoryRetry]').click();await expect(h.page.locator('#restore-history-view')).toContainText(NEW_UUID);
      assert.equal(h.mutations().length,0);
    });
    await test('27-malformed-or-cross-node-history-rejected',async h=>{
      h.enqueue('restore/history',{body:{generated_at:NOW,rows:[restored({node:11})],next_before:null}});
      await h.openBackup();await h.page.locator('[data-action=restoreHistory]').click();
      await expect(h.page.locator('#restore-history-view [role=alert]')).toContainText('范围不匹配');
      await expect(h.page.locator('#restore-history-view .management-history-card')).toHaveCount(0);
      h.enqueue('restore/history',{body:{generated_at:NOW,rows:[],next_before:'bad'}});await h.page.locator('[data-action=restoreHistoryRetry]').click();
      await expect(h.page.locator('#restore-history-view [role=alert]')).toContainText('有效的恢复历史');assert.equal(h.mutations().length,0);
    });
    for(const width of [1440,768,390,320])await test('28-layout-'+width,async(h,result)=>{
      h.dash.nodes[0].name='QA '+XSS.repeat(8);h.backups[0].node_name=h.dash.nodes[0].name;
      // Dashboard has already loaded; update only the synthetic in-memory UI state.
      await h.patchNode({name:h.dash.nodes[0].name});await h.form();await h.fill('a'.repeat(63));
      result.form=await geometry(h);await h.page.evaluate(()=>document.documentElement.dataset.theme='dark');
      result.dark=await geometry(h);await h.page.locator('[data-action=backupHistoryBack]').click();
      h.restores[0].node_name='QA '+XSS.repeat(8);await h.page.locator('[data-action=restoreHistory]').click();
      await expect(h.page.locator('#restore-history-view .management-history-card')).toHaveCount(1);result.history=await geometry(h);
    },{width});
    await test('29-options-revision-change-cannot-open-confirm',async h=>{
      await h.receipt();const call=h.enqueue('restore/options',{delay:true});await h.page.locator('[data-action=restoreOpen]').click();await call.started.promise;
      await h.patchNode({revision:'rebound-revision'});await h.release(call);
      await expect(h.page.locator('#restore-options-view [role=alert]')).toContainText('身份或管理状态已变更');
      await expect(h.page.locator('#restore-request-form')).toHaveCount(0);assert.equal(h.mutations().length,0);
    });
    await test('30-close-history-late-response-does-not-replace-receipt',async h=>{
      await h.openBackup();const slow=h.enqueue('restore/history',{delay:true});await h.page.locator('[data-action=restoreHistory]').click();await slow.started.promise;
      await outside(h,true);await h.receipt();await h.release(slow);
      await expect(h.page.locator('#backup-receipt-view')).toBeVisible();await expect(h.page.locator('#restore-history-view')).toHaveCount(0);
    });
    await test('31-history-response-after-permission-revoke-not-painted',async h=>{
      await h.openBackup();const slow=h.enqueue('restore/history',{delay:true});await h.page.locator('[data-action=restoreHistory]').click();await slow.started.promise;
      await h.patch({administrator:{username:'reader',superuser:false,permissions:[]}});await h.release(slow);
      await expect(h.page.locator('#restore-history-view .management-history-card')).toHaveCount(0);assert.equal(h.mutations().length,0);
    });
    await test('32-incomplete-success-timestamps-not-confirmed',async h=>{
      h.restores=[restored({finished:null}),restored({seq:9,finished:NOW-1000}),restored({seq:8,claimed:null}),
        restored({seq:7,source_uuid:'abcdefab-abcd-4abc-8abc-abcdefabcdef',uuid:'ABCDEFAB-ABCD-4ABC-8ABC-ABCDEFABCDEF'})];
      await h.openBackup();await h.page.locator('[data-action=restoreHistory]').click();
      await expect(h.page.locator('#restore-history-view .management-history-card')).toHaveCount(4);
      await expect(h.page.locator('#restore-history-view .badge')).toHaveText(Array(4).fill('结果需核查 · 新身份未确认'));
      assert.equal(h.mutations().length,0);
    });
    await test('33-history-entry-follows-current-backup-node-filter',async h=>{
      await h.openBackup();await h.page.locator('#backup-history-node').selectOption('11');
      await expect(h.page.locator('#backup-history-view')).toContainText('暂无保留任务');
      await h.page.locator('[data-action=restoreHistory]').click();await expect(h.page.locator('#restore-history-view')).toContainText('暂无保留恢复任务');
      assert.deepEqual(h.historyCalls().at(-1).query,{node:11,before:null,limit:25});
    });
    await test('34-new-name-preview-is-text-and-cannot-inject',async h=>{
      await h.form();await h.page.locator('[name=new_name]').fill(XSS);
      await expect(h.page.locator('#restore-full-target')).toHaveText('restore-project/'+XSS);
      await expect(h.page.locator('dialog img')).toHaveCount(0);
      await h.page.locator('[name=confirm]').fill('restore-project/'+XSS);await h.page.locator('[name=consent]').check();await h.submit();
      assert.equal(h.mutations().length,0);
    });
    await test('35-missing-node-revision-never-queries-host-options',async h=>{
      await h.receipt();await h.patchNode({revision:null});await h.page.locator('[data-action=restoreOpen]').click();
      await expect(h.page.locator('dialog .error:visible')).toContainText('管理版本缺失');
      assert.equal(h.requests.filter(r=>r.path==='/api/v1/restore/options').length,0);
    });
    await test('36-management-revision-field-preferred-over-legacy-alias',async h=>{
      await h.patchNode({management_revision:'synthetic-management-revision',revision:'older-alias'});
      await h.form();await h.fill();await h.submit();await expect(h.page.locator('dialog')).toContainText('恢复请求已登记');
      assert.equal(h.mutations()[0].query.node_revision,'synthetic-management-revision');
    });
    await test('37-uncertain-unreviewed-pauses-business-writes-root-only-help',async h=>{
      h.restores=[restored({status:'uncertain',uuid:null,reviewed:null})];await h.openBackup();await h.page.locator('[data-action=restoreHistory]').click();
      await expect(h.page.locator('#restore-history-view')).toContainText('待本机root核查，节点业务写已暂停');
      await expect(h.page.locator('#restore-history-view code')).toHaveText('sudo iaudit remote-restore-review');
      await expect(h.page.locator('#restore-history-view')).toContainText('网页不能解除此暂停');
      await expect(h.page.locator('#restore-history-view button[data-action*=review]')).toHaveCount(0);assert.equal(h.mutations().length,0);
    });
    await test('38-root-reviewed-is-not-import-success',async h=>{
      h.restores=[restored({status:'uncertain',uuid:null,reviewed:NOW-5})];await h.openBackup();await h.page.locator('[data-action=restoreHistory]').click();
      await expect(h.page.locator('#restore-history-view')).toContainText('root已记录人工核实，不等于导入成功');
      await expect(h.page.locator('#restore-history-view')).toContainText(new Date((NOW-5)*1000).toISOString().replace('.000Z','Z'));
      await expect(h.page.locator('#restore-history-view')).not.toContainText('节点业务写已暂停');
      await expect(h.page.locator('#restore-history-view .badge')).toHaveText('结果未确认');assert.equal(h.mutations().length,0);
    });
    await test('39-invalid-review-timestamp-never-clears-root-pause',async h=>{
      h.restores=[restored({status:'uncertain',uuid:null,reviewed:XSS}),restored({seq:9,status:'uncertain',uuid:null,reviewed:true})];
      await h.openBackup();await h.page.locator('[data-action=restoreHistory]').click();
      await expect(h.page.locator('#restore-history-view .management-history-card')).toHaveCount(2);
      for(const card of await h.page.locator('#restore-history-view .management-history-card').all())
        await expect(card).toContainText('待本机root核查，节点业务写已暂停');
      await expect(h.page.locator('dialog img')).toHaveCount(0);assert.equal(h.mutations().length,0);
    });
  } finally {
    await browser.close();report.finished=new Date().toISOString();report.passed=report.cases.filter(c=>c.status==='passed').length;
    report.failed=report.cases.length-report.passed;report.sourceChangedDuringRun=sourceFiles.filter(n=>hash(n)!==report.sourceHashes[n]);
    fs.writeFileSync(path.join(OUTPUT,'report.json'),JSON.stringify(report,null,2)+'\n');
    console.log(`RESULT ${report.passed} passed, ${report.failed} failed; report: .local/restore-ui/report.json`);
    if(report.failed||report.sourceChangedDuringRun.length)process.exitCode=1;
  }
}
if(require.main===module)main().catch(e=>{console.error(e.stack||String(e));process.exitCode=1;});
module.exports={harness,outside,geometry,dashboard,backup,restored,ROOT,ORIGIN,NOW,SOURCE,JOB,REQUEST,NEW_UUID,XSS};
