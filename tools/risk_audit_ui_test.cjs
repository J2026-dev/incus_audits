#!/usr/bin/env node
'use strict';

// Only local source and synthetic same-origin responses. No AI provider, live
// dashboard, SSH host or Incus instance is contacted. --unit needs Node only.
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');
const crypto = require('node:crypto');
const ROOT = path.resolve(__dirname, '..');
const OUTPUT = path.join(ROOT, '.local', 'risk-audit-ui');
const ORIGIN = 'http://risk-audit.test';
const NOW = 2000000000;
const JOB = 'a1'.repeat(16), REQUEST = 'b2'.repeat(16);
const running = (stage='headers',extra={}) => ({id:JOB,status:'running',stage,elapsed_ms:2300,request_id:REQUEST,...extra});
const savedReport = (id,level='process') => ({id,level,ts:NOW,node:10,host:'Synthetic node',target:'default/synthetic',
  body:'Synthetic report #'+id,has_evidence:level==='process'||level==='auto_abuse'});
const historyJob = (key,status,level,extra={}) => ({id:('a'+key).repeat(16),created:NOW-120,
  finished:status==='running'?null:NOW-60,status,level,host:'Synthetic node',target:'default/synthetic',
  ai_trace:{request_id:('b'+key).repeat(16),started_at:NOW-119,stream:true,...(status==='succeeded'?{stage:'complete'}:{})},...extra});
const historyList = items => ({retention_hours:24,limit:30,items});
function historyReport(job) {
  const report={...savedReport(job.report_id,job.level),ts:job.finished,body:'Archived receipt #'+job.report_id};
  return {id:job.id,report,ai_status:job.ai_status,ai_trace:job.ai_trace,ai_error:job.ai_error,
    evidence:report.has_evidence?{sampled:job.created,signals:[{severity:'info',summary:'Archived process signal'}]}:null};
}
const UUID = '11111111-1111-4111-8111-111111111111';
const OTHER_UUID = '22222222-2222-4222-8222-222222222222';
const SOURCES = ['index.html','style.css','app.js','api.js','data.js','backups.js','management.js','preferences.js','version.js'];
const HOOK = '\n;globalThis.__riskAuditTest=Object.freeze({refresh,riskAuditReason,openRiskAudit,review});\n';
const clone = value => structuredClone(value);
const defer = () => {let resolve;const promise = new Promise(r=>{resolve=r;});return {promise,resolve};};
const event = extra => ({id:1,node:10,host:'Synthetic node',target:'default/synthetic',kind:'cpu',severity:'中风险',
  uuid:UUID,node_revision:'revision-qa',detail:'Synthetic metric evidence',first:NOW-60,last:NOW-5,hits:3,
  ack:null,ended:null,end_reason:null,...extra});
const instance = extra => ({project:'default',name:'synthetic',uuid:UUID,status:'Running',inspect_capable:true,
  ips:[],cpu:1,memory:1,memory_total:1048576,disk:1,disk_total:1048576,tcp:1,udp:0,rx_rate:0,tx_rate:0,
  ...extra});
function dashboard() {
  return {version:'synthetic',ts:NOW,demo:false,active:1,unacked:1,
    administrator:{username:'risk-qa',superuser:false,permissions:['audit','alerts']},
    services:{ai:true},settings:{raw_hours:24,trend_days:30},logs:[],reports:[],hourly:[],pending:[],
    audit_presets:[{id:'comprehensive',label:'综合审计',description:'Synthetic comprehensive focus',prompt:'Synthetic general prompt'},
      {id:'process_identity',label:'进程身份复核',description:'Synthetic identity focus',prompt:'Synthetic identity prompt'}],
    events:[event()],nodes:[{id:10,name:'Synthetic node',revision:'revision-qa',online:true,seen:NOW,sampled:NOW,
      interval:15,version:'synthetic',arch:'synthetic',host:{cpu:0,cores:2,memory:1,memory_total:1048576,
        disk:1,disk_total:1048576,rx_rate:0,tx_rate:0},instances:[instance()],abuse_cases:[]}]};
}

function unit() {
  const app = fs.readFileSync(path.join(ROOT,'frontend/app.js'),'utf8');
  // Execute production pure guards unchanged; no mock implementation of the guard.
  const section = (start,end) => {const from=app.indexOf(start),to=app.indexOf(end,from);
    assert.ok(from>=0&&to>from,'Guard extraction contract changed');return app.slice(from,to);};
  const context=vm.createContext({hasPermission:(permission,d)=>d?.administrator?.superuser===true||
    d?.administrator?.permissions?.includes(permission)===true,target:r=>r.project+'/'+r.name});
  vm.runInContext(section('function riskAuditReason(','function riskAuditButton(')+
    section('function riskAuditMatches(','async function openRiskAudit('),context);
  const results=[];
  function check(name,change,expected,ready=true) {
    const d=dashboard();change(d);const reason=context.riskAuditReason(d.events[0],d,ready);
    if(expected===null)assert.equal(reason,'',name);else assert.match(reason,expected,name);
    results.push(name);
  }
  check('valid identity',()=>{},null);
  check('acked event remains auditable',d=>d.events[0].ack=NOW,null);
  check('recovered event remains auditable',d=>d.events[0].ended=NOW,null);
  check('permission missing',d=>d.administrator.permissions=[],/权限/);
  check('superuser accepted',d=>{d.administrator.permissions=[];d.administrator.superuser=true;},null);
  check('controller stale',()=>{},/连接中断/,false);
  check('demo cannot execute',d=>d.demo=true,/演示模式/);
  check('event missing',d=>d.events=[],/事件已不存在/);
  for(const id of [0,-1,1.5,'1',true,Number.MAX_SAFE_INTEGER+1])
    check('invalid event id '+id,d=>d.events[0].id=id,/事件已不存在/);
  check('host event',d=>{d.events[0].target='';d.events[0].kind='offline';},/宿主机事件/);
  for(const uuid of [undefined,null,'','invalid','00000000-0000-0000-0000-000000000000'])
    check('missing or malformed event uuid '+uuid,d=>d.events[0].uuid=uuid,/历史事件缺少/);
  check('legacy revision missing',d=>delete d.events[0].node_revision,/历史事件缺少/);
  check('legacy evidence not inferred from current uuid',d=>{delete d.events[0].uuid;delete d.events[0].node_revision;},/历史事件缺少/);
  check('node removed',d=>d.nodes=[],/节点已移除/);
  check('node rebound',d=>d.nodes[0].revision='revision-next',/节点版本已变化/);
  check('node offline',d=>d.nodes[0].online=false,/节点离线/);
  check('same name different uuid',d=>d.nodes[0].instances[0].uuid=OTHER_UUID,/身份已变化/);
  check('renamed instance',d=>d.nodes[0].instances[0].name='renamed',/身份已变化/);
  check('duplicate uuid',d=>d.nodes[0].instances.push(instance({name:'duplicate'})),/不唯一/);
  check('instance removed',d=>d.nodes[0].instances=[],/身份已变化/);
  check('instance stopped',d=>d.nodes[0].instances[0].status='Stopped',/未运行/);
  check('AI off',d=>d.services.ai=false,/尚未启用/);
  check('AI boolean required',d=>d.services.ai=1,/尚未启用/);
  check('AI unconfigured',d=>d.services={},/尚未启用/);
  check('process collection not authorized can choose metrics',d=>d.nodes[0].instances[0].inspect_capable=false,null);
  const binding={event:1,id:10,target:'default/synthetic',uuid:UUID,node_revision:'revision-qa'};
  assert.equal(context.riskAuditMatches(event(),binding),true);
  for(const [field,value] of Object.entries({id:2,node:11,target:'default/other',uuid:OTHER_UUID,node_revision:'new'})) {
    assert.equal(context.riskAuditMatches(event({[field]:value}),binding),false);
    results.push('frozen binding rejects '+field);
  }
  assert.equal(context.riskAuditMatches(undefined,binding),false);results.push('missing event rejects frozen binding');
  console.log(JSON.stringify({mode:'unit',passed:results.length,cases:results}));
}

async function harness(browser,width=1440) {
  const {expect}=require('playwright/test');
  const context=await browser.newContext({viewport:{width,height:1000},locale:'zh-CN',timezoneId:'UTC',serviceWorkers:'block'});
  const h={context,dash:dashboard(),requests:[],mutations:[],errors:[],violations:[],gates:[],queue:[],closing:false,evidence:{},statuses:[]};
  h.enqueue=(endpoint,body,status=200)=>{
    const call={endpoint,body,status,started:defer(),gate:defer(),done:defer()};h.queue.push(call);h.gates.push(call.gate);return call;
  };
  await context.route('**/*',async route=>{
    const req=route.request(),url=new URL(req.url());
    try {
      assert.equal(url.origin,ORIGIN,'No external network');assert.equal(url.search,'');
      if(!url.pathname.startsWith('/api/v1/')) {
        const name=url.pathname==='/'?'index.html':url.pathname.slice(1);
        assert.equal(req.method(),'GET');
        if(name==='favicon.ico')return await route.fulfill({status:204});
        assert.ok(SOURCES.includes(name),'Unexpected asset '+name);
        const body=fs.readFileSync(path.join(ROOT,'frontend',name),'utf8')+(name==='app.js'?HOOK:'');
        return await route.fulfill({body,contentType:name.endsWith('.js')?'application/javascript':name.endsWith('.css')?'text/css':'text/html'});
      }
      const endpoint=url.pathname.slice('/api/v1/'.length),entry={endpoint,method:req.method()};h.requests.push(entry);
      let body;
      if(endpoint==='dashboard') {assert.equal(req.method(),'GET');body=clone(h.dash);}
      else {
        assert.equal(req.method(),'POST');assert.equal(req.headers()['x-audit'],'1');
        entry.body=req.postDataJSON();h.mutations.push(entry);
        if(h.historyOnly) {
          // Each click authorizes exactly one queued read. No polling, replay, or separate evidence fetch.
          const next=h.queue[0];
          assert.equal(endpoint,next?.endpoint,'Unexpected history request: '+endpoint);
          assert.deepEqual(entry.body,endpoint==='audit/history'?{}:{id:next.expectedJobId});
        } else if(endpoint==='inspection') {
          assert.deepEqual(entry.body,{id:10,target:'default/synthetic',uuid:UUID,...(h.manual?{}:{event:1}),node_revision:'revision-qa'});
          body={id:'qa-inspection',status:'succeeded',expires:NOW+120};
        } else if(endpoint==='inspection/status') {
          assert.deepEqual(entry.body,{id:'qa-inspection'});body={id:'qa-inspection',status:'succeeded',expires:NOW+120};
        } else if(endpoint==='audit') {
          assert.ok(['process','snapshot','hour','day'].includes(entry.body.level));
          const expected={id:10,target:'default/synthetic',level:entry.body.level,preset:h.expectedPreset||'comprehensive'};
          if(!h.manual||entry.body.level!=='process')Object.assign(expected,{uuid:UUID,node_revision:'revision-qa'});
          if(!h.manual)expected.event=1;
          if(h.dash.audit_background===true)expected.background=true;
          if(entry.body.level==='process')expected.inspection='qa-inspection';
          assert.deepEqual(entry.body,expected);body=h.auditReply||{ok:true};
        } else if(endpoint==='audit/status') {
          assert.deepEqual(entry.body,{id:JOB});
          assert.ok(h.statuses.length||h.queue.some(q=>q.endpoint===endpoint),'Unexpected status poll');
          body=h.statuses.shift();
        } else if(endpoint==='audit/evidence') {
          assert.ok(Object.hasOwn(h.evidence,entry.body.id),'Unexpected evidence ID');
          assert.deepEqual(entry.body,{id:Number(entry.body.id)});body={evidence:h.evidence[entry.body.id]};
        } else if(endpoint==='ack') {assert.deepEqual(entry.body,{id:1});body={ok:true};}
        else throw Error('Unexpected API mutation '+endpoint);
      }
      const i=h.queue.findIndex(q=>q.endpoint===endpoint),call=i<0?null:h.queue.splice(i,1)[0];
      if(call) {body=clone(call.body);call.started.resolve();await call.gate.promise;}
      try {
        if(!h.closing) {
          if(call?.status===0)await route.abort('failed');
          else await route.fulfill({status:call?.status??(endpoint==='audit'&&body.status==='running'?202:200),json:body});
        }
      } finally {call?.done.resolve();}
    } catch(err) {if(!h.closing)h.violations.push(err.stack||String(err));await route.abort('blockedbyclient').catch(()=>{});}
  });
  if(context.routeWebSocket)await context.routeWebSocket('**/*',socket=>{h.violations.push('Unexpected WebSocket');socket.close();});
  const page=h.page=await context.newPage();page.setDefaultTimeout(6000);
  page.on('pageerror',err=>h.errors.push(err.message));
  await page.addInitScript(()=>{localStorage.pause='yes';globalThis.__xss=0;});
  h.row=(id=1)=>page.locator('.risk-row').filter({has:page.locator(`[data-action=riskAudit][data-id="${id}"]`)});
  h.button=(id=1)=>page.locator(`[data-action=riskAudit][data-id="${id}"]`);
  h.load=async()=>{await page.goto(ORIGIN+'/#events');await expect(page.locator('.risk-row')).toHaveCount(h.dash.events.length);};
  h.open=async(id=1)=>{await h.button(id).click();await expect(page.locator('#review')).toBeVisible();};
  h.closeModal=async()=>{await page.locator('#close').click();await expect(page.locator('dialog')).not.toBeVisible();};
  h.release=async call=>{call.gate.resolve();await call.done.promise;
    await page.evaluate(()=>new Promise(r=>requestAnimationFrame(()=>requestAnimationFrame(r))));};
  h.loadReports=async()=>{await page.goto(ORIGIN+'/#audit');await expect(page.locator('.audit-reports')).toBeVisible();};
  h.submit=async(level='process',manual=false)=>{
    h.manual=manual;
    if(manual){await h.loadReports();await page.locator('[data-action=review]').click();}
    else {await h.load();await h.open();}
    await page.locator('#review [name=level]').selectOption(level);
    // Hold only the audit polling interval. Network requests and DOM updates remain asynchronous.
    await page.evaluate(()=>{
      const schedule=window.setTimeout.bind(window);
      globalThis.__auditTimers=[];
      window.setTimeout=(fn,ms,...args)=>ms===2000 ? __auditTimers.push(()=>fn(...args)) : schedule(fn,ms,...args);
    });
    await page.locator('#review button[type=submit]').click();
    await expect.poll(()=>h.requests.filter(r=>r.endpoint==='audit').length).toBe(1);
  };
  h.tick=async()=>{
    await expect.poll(()=>page.evaluate(()=>__auditTimers.length)).toBe(1);
    await page.evaluate(()=>__auditTimers.shift()());
  };
  h.afterAudit=()=>h.requests.slice(h.requests.findIndex(r=>r.endpoint==='audit')).map(r=>r.endpoint);
  h.progress=page.locator('#review .inspection-progress');
  h.noMutation=()=>assert.equal(h.mutations.length,0,'No audit, inspection, or acknowledgement should have been submitted');
  h.close=async()=>{h.closing=true;for(const gate of h.gates)gate.resolve();await context.close();};
  return h;
}

async function browserTests() {
  const {chromium}=require('playwright'),{expect}=require('playwright/test');
  const args=process.argv.slice(2),channel=args.includes('--channel')?args[args.indexOf('--channel')+1]:'chrome';
  assert.ok(['chrome','chromium'].includes(channel));fs.mkdirSync(OUTPUT,{recursive:true});
  const hashes=()=>Object.fromEntries(SOURCES.map(name=>[name,crypto.createHash('sha256')
    .update(fs.readFileSync(path.join(ROOT,'frontend',name))).digest('hex')]));
  const report={started:new Date().toISOString(),fixtureOnly:true,sourceHashes:hashes(),cases:[]};
  const browser=await chromium.launch({headless:true,...(channel==='chromium'?{}:{channel}),args:[
    '--disable-background-networking','--disable-component-update','--disable-domain-reliability','--disable-sync',
    '--no-first-run','--no-default-browser-check','--host-resolver-rules=MAP * ~NOTFOUND']});
  report.browserVersion=browser.version();
  async function test(name,run,width=1440) {
    const h=await harness(browser,width),result={name,status:'passed'};
    try {await run(h);assert.deepEqual(h.errors,[]);assert.deepEqual(h.violations,[]);}
    catch(error) {result.status='failed';result.error=error.stack||String(error);}
    finally {
      result.mutations=h.mutations;result.pageErrors=[...h.errors];result.violations=[...h.violations];
      await h.page.screenshot({path:path.join(OUTPUT,name+'.png'),animations:'disabled'}).catch(()=>{});
      await h.close();report.cases.push(result);console.log(result.status.toUpperCase()+' '+name+(result.error?'\n'+result.error:''));
    }
  }
  async function historyPage(h) {
    h.historyOnly=true;h.dash.audit_history=true;
    await h.loadReports();
    const page=h.page,entry=page.locator('[data-action=auditHistory]'),modal=page.locator('#modal');
    const row=job=>modal.locator(`[data-audit-job="${job.id}"]`);
    const refresh=modal.locator('[data-action=auditHistoryRefresh]');
    await expect(entry).toBeVisible();await expect(entry).toContainText('我的审计任务');h.noMutation();
    async function read(button,body,{job,status=200,hold=false}={}) {
      if(Array.isArray(body))body=historyList(body);
      const call=h.enqueue(job?'audit/report':'audit/history',body,status);
      call.expectedJobId=job?.id; // Validate against the clicked row, not the possibly mismatched response.
      await button.click();await expect.poll(()=>h.queue.includes(call)).toBe(false);
      if(hold)return call;
      await h.release(call);
    }
    return {modal,row,rows:modal.locator('[data-audit-job]:visible'),refresh,
      notice:modal.getByRole('status'),content:modal.locator('.report-content:visible'),
      open:(body,options)=>read(entry,body,options),
      reload:(body,options)=>read(refresh,body,options),
      view:(job,body=historyReport(job),options)=>read(row(job).locator('[data-action=auditHistoryReport]'),body,{...options,job}),
      fits:async()=>assert.equal(await page.evaluate(()=>[document.documentElement,document.querySelector('dialog'),
        document.querySelector('#modal'),document.querySelector('#modal .detail-scroll')].every(el=>el.scrollWidth<=el.clientWidth+1)),true,'History must fit without horizontal scrolling')};
  }
  try {
    for(const width of [1440,320])await test('01-configure-without-auto-submit-'+width,async h=>{
      h.dash.events.push(event({id:2,ack:NOW-20}),event({id:3,ended:NOW-10}));
      await h.load();await expect(h.page.locator('[data-action=riskAudit]')).toHaveCount(3);
      await h.open();const form=h.page.locator('#review');
      await expect(form.locator('[name=index] option')).toHaveCount(1);
      await expect(form.locator('[name=index] option')).toHaveText('Synthetic node · default/synthetic');
      await expect(form.locator('[name=level]')).toHaveValue('process');
      await form.locator('[name=preset]').selectOption('process_identity');
      await expect(form.locator('#preset-prompt')).toHaveText('Synthetic identity prompt');
      await expect(form).toContainText('来自风险事件 #1');h.noMutation();
      await h.closeModal();await h.open(2);h.noMutation();await h.closeModal();await h.open(3);h.noMutation();
      assert.equal(await h.page.evaluate(()=>document.documentElement.scrollWidth<=innerWidth+1),true);
    },width);
    const disabled=[
      ['legacy-uuid',d=>delete d.events[0].uuid,/历史事件缺少/],
      ['legacy-revision',d=>delete d.events[0].node_revision,/历史事件缺少/],
      ['same-name-replacement',d=>d.nodes[0].instances[0].uuid=OTHER_UUID,/身份已变化/],
      ['offline-node',d=>d.nodes[0].online=false,/节点离线/],
      ['removed-node',d=>d.nodes=[],/节点已移除/],
      ['rebound-node',d=>d.nodes[0].revision='new',/节点版本已变化/],
      ['stopped-container',d=>d.nodes[0].instances[0].status='Stopped',/未运行/],
      ['permission-missing',d=>d.administrator.permissions=['alerts'],/权限/],
      ['AI-disabled',d=>d.services.ai=false,/尚未启用/],
      ['host-event',d=>{d.events[0].target='';d.events[0].kind='offline';},/宿主机事件/],
      ['duplicate-uuid',d=>d.nodes[0].instances.push(instance({name:'duplicate'})),/不唯一/],
      ['demo',d=>d.demo=true,/演示模式/]
    ];
    for(const [name,change,reason] of disabled)await test('02-disabled-'+name,async h=>{
      change(h.dash);await h.load();await expect(h.button()).toBeDisabled();await expect(h.button()).toHaveAttribute('title',reason);h.noMutation();
    });
    for(const [name,change] of [
      ['uuid',d=>d.nodes[0].instances[0].uuid=OTHER_UUID],
      ['permission',d=>d.administrator.permissions=[]],
      ['AI',d=>d.services.ai=false],
      ['node-revision',d=>d.nodes[0].revision='changed'],
      ['event-binding',d=>{d.events[0].uuid=OTHER_UUID;d.nodes[0].instances[0].uuid=OTHER_UUID;}],
      ['event-removed',d=>d.events=[]]
    ])await test('03-recheck-before-open-'+name,async h=>{
      await h.load();change(h.dash);await h.button().click();
      await expect(h.page.locator('#modal .error')).toBeVisible();await expect(h.page.locator('#review')).toHaveCount(0);h.noMutation();
    });
    await test('04-close-discards-late-open',async h=>{
      await h.load();const call=h.enqueue('dashboard',h.dash);await h.button().click();await call.started.promise;
      await expect(h.page.locator('[data-risk-audit-check]')).toBeVisible();await h.closeModal();await h.release(call);
      await expect(h.page.locator('dialog')).not.toBeVisible();await expect(h.page.locator('#review')).toHaveCount(0);h.noMutation();
    });
    for(const level of ['snapshot','hour','day'])await test('05-'+level+'-explicit-confirmation-and-preset',async h=>{
      await h.load();await h.open();h.expectedPreset='process_identity';
      await h.page.locator('#review [name=level]').selectOption(level);
      await h.page.locator('#review [name=preset]').selectOption('process_identity');h.noMutation();
      await h.page.locator('#review button[type=submit]').click();
      await expect.poll(()=>h.mutations.filter(m=>m.endpoint==='audit').length).toBe(1);
      assert.equal(h.mutations.filter(m=>m.endpoint==='inspection').length,0);
    });
    await test('06-process-explicit-confirmation',async h=>{
      await h.load();await h.open();h.noMutation();await h.page.locator('#review button[type=submit]').click();
      await expect.poll(()=>h.mutations.filter(m=>m.endpoint==='audit').length).toBe(1);
      assert.equal(h.mutations.filter(m=>m.endpoint==='inspection').length,1);
    });
    for(const [name,change] of [
      ['uuid',d=>d.nodes[0].instances[0].uuid=OTHER_UUID],
      ['permission',d=>d.administrator.permissions=[]],
      ['AI',d=>d.services.ai=false],
      ['rebound',d=>d.nodes[0].revision='changed'],
      ['event-binding',d=>{d.events[0].uuid=OTHER_UUID;d.nodes[0].instances[0].uuid=OTHER_UUID;}]
    ])await test('07-recheck-metric-submit-'+name,async h=>{
      await h.load();await h.open();await h.page.locator('#review [name=level]').selectOption('snapshot');
      change(h.dash);await h.page.locator('#review button[type=submit]').click();
      await expect(h.page.locator('#modal .error')).toBeVisible();h.noMutation();
    });
    for(const [name,change] of [
      ['uuid',d=>d.nodes[0].instances[0].uuid=OTHER_UUID],
      ['permission',d=>d.administrator.permissions=[]],
      ['AI',d=>d.services.ai=false],
      ['revision',d=>d.nodes[0].revision='new']
    ])await test('08-check-again-after-process-collection-'+name,async h=>{
      await h.load();await h.open();const call=h.enqueue('inspection',{id:'qa-inspection',status:'succeeded',expires:NOW+120});
      await h.page.locator('#review button[type=submit]').click();await call.started.promise;
      change(h.dash);await h.release(call);await expect(h.page.locator('#modal .error')).toBeVisible();
      assert.equal(h.mutations.filter(m=>m.endpoint==='audit').length,0);
    });
    await test('09-close-during-submit-recheck',async h=>{
      await h.load();await h.open();await h.page.locator('#review [name=level]').selectOption('snapshot');
      const call=h.enqueue('dashboard',h.dash);await h.page.locator('#review button[type=submit]').click();await call.started.promise;
      await h.closeModal();await h.release(call);await expect(h.page.locator('dialog')).not.toBeVisible();h.noMutation();
    });
    await test('10-inspection-conflict-no-unguarded-retry',async h=>{
      await h.load();await h.open();const call=h.enqueue('inspection',{error:'Synthetic identity conflict'},409);
      await h.page.locator('#review button[type=submit]').click();await call.started.promise;await h.release(call);
      await expect(h.page.locator('#review')).toHaveAttribute('inert','');
      await expect(h.page.locator('#modal .error')).toContainText('本次请求未执行');
      assert.equal(h.mutations.filter(m=>m.endpoint==='inspection').length,1);assert.equal(h.mutations.filter(m=>m.endpoint==='audit').length,0);
    });
    await test('11-audit-conflict-no-unguarded-retry',async h=>{
      await h.load();await h.open();await h.page.locator('#review [name=level]').selectOption('snapshot');
      const call=h.enqueue('audit',{error:'Synthetic identity conflict'},409);
      await h.page.locator('#review button[type=submit]').click();await call.started.promise;await h.release(call);
      await expect(h.page.locator('#review')).toHaveAttribute('inert','');assert.equal(h.mutations.length,1);
    });
    await test('12-process-unavailable-explicit-metrics-choice',async h=>{
      h.dash.nodes[0].instances[0].inspect_capable=false;await h.load();await h.open();
      await expect(h.page.locator('#review button[type=submit]')).toBeDisabled();
      await expect(h.page.locator('#review-capability')).toContainText('未授权');h.noMutation();
      await h.page.locator('#review [name=level]').selectOption('snapshot');
      await expect(h.page.locator('#review button[type=submit]')).toBeEnabled();h.noMutation();
    });
    await test('13-click-does-not-ack-or-open-row-action',async h=>{
      await h.load();await h.page.evaluate(()=>{globalThis.__riskClicks=0;window.addEventListener('click',e=>{
        if(e.target.closest('[data-action=riskAudit]'))globalThis.__riskClicks++;
      });document.querySelector('.risk-row').dataset.action='history';});
      await h.open();assert.equal(await h.page.evaluate(()=>globalThis.__riskClicks),0);h.noMutation();
    });
    await test('14-controller-unreachable-disables-shortcut',async h=>{
      await h.load();const call=h.enqueue('dashboard',{error:'Synthetic unavailable'},503);
      const pending=h.page.evaluate(()=>globalThis.__riskAuditTest.refresh());await call.started.promise;await h.release(call);await pending;
      await expect(h.button()).toBeDisabled();await expect(h.button()).toHaveAttribute('title',/连接中断/);
      // A forged/re-enabled stale element must still fail the guard, no request.
      await h.button().evaluate(b=>{b.disabled=false;b.removeAttribute('aria-disabled');});
      const before=h.requests.length;await h.button().click();
      await expect(h.page.locator('#toast')).toContainText('连接中断');assert.equal(h.requests.length,before);h.noMutation();
    });
    await test('15-event-node-not-the-selected-node',async h=>{
      const other=clone(h.dash.nodes[0]);other.id=20;other.name='Other synthetic node';
      other.instances=[instance({name:'other',uuid:OTHER_UUID})];h.dash.nodes.unshift(other);
      await h.load();await h.open();await expect(h.page.locator('#review [name=index] option')).toHaveText('Synthetic node · default/synthetic');
      await h.page.locator('#review [name=level]').selectOption('snapshot');
      await h.page.locator('#review button[type=submit]').click();
      await expect.poll(()=>h.mutations.filter(m=>m.endpoint==='audit').length).toBe(1);
    });
    await test('16-event-and-preset-html-remains-text',async h=>{
      const xss='<img src=x onerror="globalThis.__xss=1"><script>globalThis.__xss=1</script>';
      h.dash.events[0].host=xss;h.dash.events[0].detail=xss;
      h.dash.audit_presets[0].description=xss;h.dash.audit_presets[0].prompt=xss;
      await h.load();await expect(h.row().locator('.risk-target strong')).toHaveText(xss);
      await expect(h.row().locator('img,script')).toHaveCount(0);await h.open();
      await expect(h.page.locator('#preset-prompt')).toHaveText(xss);
      await expect(h.page.locator('#review img,#review script')).toHaveCount(0);
      assert.equal(await h.page.evaluate(()=>globalThis.__xss),0);h.noMutation();
    });
    await test('17-missing-permission-cannot-be-forced-by-enabling-button',async h=>{
      h.dash.administrator.permissions=[];await h.load();await expect(h.button()).toBeDisabled();
      const before=h.requests.length;await h.button().evaluate(b=>{b.disabled=false;b.removeAttribute('aria-disabled');});await h.button().click();
      await expect(h.page.locator('#toast')).toContainText('权限');
      assert.equal(h.requests.length,before);await expect(h.page.locator('#review')).toHaveCount(0);h.noMutation();
    });
    await test('18-close-during-inspection-does-not-start-AI',async h=>{
      await h.load();await h.open();const call=h.enqueue('inspection',{id:'qa-inspection',status:'succeeded',expires:NOW+120});
      await h.page.locator('#review button[type=submit]').click();await call.started.promise;await h.closeModal();await h.release(call);
      await expect(h.page.locator('dialog')).not.toBeVisible();
      assert.equal(h.mutations.filter(m=>m.endpoint==='inspection').length,1);
      assert.equal(h.mutations.filter(m=>m.endpoint==='audit').length,0);
    });
    await test('19-unauthorized-response-does-not-reopen-review',async h=>{
      await h.load();const call=h.enqueue('dashboard',{error:'Synthetic session expired'},401);
      await h.button().click();await call.started.promise;await h.release(call);
      await expect(h.page.locator('#login')).toBeVisible();await expect(h.page.locator('dialog')).not.toBeVisible();
      await expect(h.page.locator('#review')).toHaveCount(0);h.noMutation();
    });
    await test('20-background-risk-process-failed-exact-report',async h=>{
      h.dash.audit_background=true;h.auditReply=running();
      h.statuses.push(running('body',{elapsed_ms:4520}),{id:JOB,status:'failed',ai_status:'failed',report_id:41});
      await h.submit();await expect(h.progress).toContainText('本机已发出请求');
      await expect(h.progress).toContainText('不代表已计费');await expect(h.progress).toContainText('已用时 2.3 秒');
      await expect(h.progress).toContainText(REQUEST);await expect(h.progress).toContainText('关闭窗口');
      assert.deepEqual(h.afterAudit(),['audit']);
      await h.tick();await expect(h.progress).toContainText('已收到响应头，正在读取正文');
      assert.deepEqual(h.afterAudit(),['audit','audit/status']);
      h.dash.reports=[savedReport(42),savedReport(41)];
      h.evidence[41]={ai_status:'failed',ai_error:{code:'timeout',elapsed_ms:91000,timeout_seconds:90},
        ai_trace:{request_id:REQUEST,stage:'headers',elapsed_ms:91001,sent_ms:17,stream:false}};
      await h.tick();await expect(h.page.locator('.audit-report[open]')).toHaveAttribute('data-report-id','41');
      await expect(h.page.locator('#toast')).toContainText('证据已保存，未生成 AI 结论');
      const report=h.page.locator('.audit-report[open]');
      await expect(report.locator('.report-ai h3')).toHaveText('AI 分析失败');
      await expect(report.locator('.report-ai .badge')).toContainText('未生成结论');
      await expect(report.locator('.evidence-ai-failure')).toHaveCount(0);
      const summary=report.locator('.ai-diagnostics');
      for(const part of ['timeout','91000 ms','90 秒','91001 ms','17 ms','不代表已计费',REQUEST,'否'])
        await expect(summary).toContainText(part);
      assert.deepEqual(h.mutations.map(r=>r.endpoint),['inspection','audit','audit/status','audit/status','audit/evidence']);
    });
    await test('21-manual-background-metrics-success-not-newest',async h=>{
      h.dash.audit_background=true;h.auditReply=running('preparing',{request_id:undefined});
      await h.submit('hour',true);await expect(h.progress).toContainText('正在准备请求');
      await expect(h.progress).not.toContainText('请求号');
      h.dash.reports=[savedReport(42,'hour'),savedReport(41,'hour')];
      h.statuses.push({status:'succeeded',ai_status:'succeeded',report_id:41,ai_trace:{request_id:REQUEST,stage:'complete'}});await h.tick();
      await expect(h.page.locator('.audit-report[open] .report-ai .badge')).toContainText('AI 分析成功');
      await expect(h.page.locator('.audit-report[open] .ai-diagnostics')).toContainText(REQUEST);
      await expect(h.page.locator('.audit-report[open]')).toHaveAttribute('data-report-id','41');
      assert.deepEqual(h.mutations.map(r=>r.endpoint),['audit','audit/status']);
    });
    await test('22-close-before-first-poll',async h=>{
      h.dash.audit_background=true;h.auditReply=running('connect');await h.submit('snapshot');
      await expect(h.progress).toContainText('正在连接模型服务');await h.closeModal();
      await expect(h.page.locator('#toast')).toContainText('最近报告');await expect(h.page.locator('#toast')).toContainText('计费');
      await h.tick();assert.deepEqual(h.afterAudit(),['audit']);
    });
    await test('23-close-during-poll-discards-late-response',async h=>{
      h.dash.audit_background=true;h.auditReply=running('send');
      const poll=h.enqueue('audit/status',{id:JOB,status:'succeeded',ai_status:'succeeded',report_id:41});
      await h.submit('snapshot');await expect(h.progress).toContainText('正在发送请求');await h.tick();
      await expect.poll(()=>h.afterAudit()).toEqual(['audit','audit/status']);
      await h.closeModal();await h.open();await h.release(poll);
      await expect(h.page.locator('#review')).toBeVisible();await expect(h.progress).toBeHidden();
      assert.equal(h.page.url(),ORIGIN+'/#events');assert.equal(await h.page.evaluate(()=>__auditTimers.length),0);
    });
    await test('24-disconnected-no-repost',async h=>{
      h.dash.audit_background=true;h.auditReply=running('decode');const poll=h.enqueue('audit/status',{},0);
      await h.submit('day',true);await expect(h.progress).toContainText('正在解析响应');await h.tick();
      await expect.poll(()=>h.afterAudit()).toEqual(['audit','audit/status']);await h.release(poll);
      await expect(h.progress).toContainText('已停止查询');await expect(h.progress).toContainText('最近报告');
      await expect(h.progress).toContainText('计费');await expect(h.page.locator('#review button[type=submit]')).toBeDisabled();
      await h.page.locator('#review').evaluate(f=>f.requestSubmit());
      assert.equal(await h.page.evaluate(()=>__auditTimers.length),0);assert.deepEqual(h.afterAudit(),['audit','audit/status']);
    });
    await test('25-offline-event-stops-pending-timer',async h=>{
      h.dash.audit_background=true;h.auditReply=running();await h.submit('snapshot',true);
      await expect(h.progress).toContainText(REQUEST);await h.page.evaluate(()=>window.dispatchEvent(new Event('offline')));
      await expect(h.progress).toContainText('连接中断');await h.tick();assert.deepEqual(h.afterAudit(),['audit']);
    });
    await test('26-metrics-failed-no-report-no-guess',async h=>{
      h.dash.audit_background=true;h.auditReply=running();await h.submit('snapshot');
      await expect(h.progress).toContainText(REQUEST);h.dash.reports=[savedReport(42,'snapshot')];
      h.statuses.push({status:'failed',ai_status:'failed',error:'合成错误 <img src=x>',ai_error:{code:'stream_format'}});await h.tick();
      await expect(h.progress.locator('.ai-diagnostics')).toContainText('stream_format');
      await expect(h.progress).toContainText('未生成报告');await expect(h.progress).toContainText('合成错误 <img src=x>');
      await expect(h.progress.locator('img')).toHaveCount(0);assert.deepEqual(h.afterAudit(),['audit','audit/status']);
    });
    await test('27-invalid-task-id-not-polled',async h=>{
      h.dash.audit_background=true;h.auditReply=running('headers',{id:JOB.toUpperCase()});
      await h.submit('snapshot');await expect(h.progress).toContainText('已停止查询');
      assert.equal(await h.page.evaluate(()=>__auditTimers.length),0);assert.deepEqual(h.afterAudit(),['audit']);
    });
    await test('28-task-id-change-discard-terminal',async h=>{
      h.dash.audit_background=true;h.auditReply=running();h.statuses.push({id:REQUEST,status:'succeeded',ai_status:'succeeded',report_id:41});
      await h.submit('snapshot');await h.tick();await expect(h.progress).toContainText('已停止查询');
      assert.deepEqual(h.afterAudit(),['audit','audit/status']);
    });
    await test('29-legacy-sync-only-fallback',async h=>{
      const call=h.enqueue('audit',{});await h.submit('snapshot',true);
      h.dash.reports=[savedReport(41,'snapshot')];await h.release(call);
      await expect(h.page.locator('.audit-report[open]')).toHaveAttribute('data-report-id','41');
      assert.deepEqual(h.mutations.map(r=>r.endpoint),['audit']);
    });
    await test('30-sync-exact-id-not-in-recent-never-guess',async h=>{
      h.dash.audit_background='true';const call=h.enqueue('audit',{ok:true,report_id:41});await h.submit('snapshot',true);
      h.dash.reports=[savedReport(42,'snapshot')];await h.release(call);
      await expect(h.page.locator('#toast')).toContainText('#41');await expect(h.page.locator('.audit-report[open]')).toHaveCount(0);
      assert.deepEqual(h.mutations.map(r=>r.endpoint),['audit']);
    });
    await test('31-background-risk-permission-still-checked-after-inspection',async h=>{
      h.dash.audit_background=true;await h.load();await h.open();const call=h.enqueue('inspection',{id:'qa-inspection',status:'succeeded'});
      await h.page.locator('#review button[type=submit]').click();await call.started.promise;
      h.dash.administrator.permissions=[];await h.release(call);await expect(h.page.locator('#modal .error')).toContainText('权限');
      assert.deepEqual(h.mutations.map(r=>r.endpoint),['inspection']);
    });
    for(const width of [1440,320])await test('32-success-report-trace-'+width,async h=>{
      h.dash.reports=[savedReport(51)];
      h.evidence[51]={ai_status:'succeeded',ai_trace:{request_id:REQUEST,stage:'complete',started_at:NOW,
        elapsed_ms:4356,sent_ms:0,headers_ms:123,response_status:200,stream:true,prompt_tokens:3201,completion_tokens:0}};
      await h.loadReports();const report=h.page.locator('.audit-report');
      await expect(report.locator('.report-ai .badge')).toHaveText('AI 状态未知');
      await report.locator('summary').click();await expect(report.locator('.report-ai .badge')).toContainText('AI 分析成功');
      const summary=report.locator('.ai-diagnostics');
      for(const part of [REQUEST,'响应处理完成','2033','4356 ms','0 ms','123 ms','HTTP 200','是','3201'])
        await expect(summary).toContainText(part);
      await expect(summary.locator('dd').last()).toHaveText('0');
      await expect(summary.locator('dt')).toHaveCount(10);
      await summary.scrollIntoViewIfNeeded();
      assert.ok(await summary.evaluate(el=>el.scrollWidth<=el.clientWidth+1&&document.documentElement.scrollWidth<=innerWidth+1));
    },width);
    await test('33-metrics-only-and-unavailable',async h=>{
      h.dash.reports=[savedReport(52,'auto_abuse')];
      h.evidence[52]={ai_status:'unavailable',review_scope:'metrics_only',inspection_error:'合成取证错误'};
      await h.loadReports();const report=h.page.locator('.audit-report');await report.locator('summary').click();
      await expect(report.locator('.report-ai h3')).toHaveText('AI 不可用');
      await expect(report.locator('.report-ai .badge')).toContainText('指标已保存');
      await expect(report.locator('summary > .badge')).toHaveText('仅指标复核');
      await expect(report.locator('.evidence-body')).toContainText('合成取证错误');
      await expect(report.locator('.ai-diagnostics,.evidence-ai-failure,.evidence-processes')).toHaveCount(0);
    });
    await test('34-legacy-no-inference-and-untrusted-diagnostics',async h=>{
      const untrusted='<img src=x onerror="globalThis.__xss=1">';
      h.dash.reports=[53,54,55,56].map(id=>({...savedReport(id),body:'## AI 分析未完成'}));
      h.evidence[53]={};h.evidence[54]=null;
      h.evidence[55]={ai_status:untrusted,ai_error:{code:untrusted,http_status:600,elapsed_ms:-1,timeout_seconds:301,message:untrusted},
        ai_trace:{stage:'__proto__',request_id:REQUEST.toUpperCase(),started_at:NOW*1000,elapsed_ms:1e15,sent_ms:'18',
          headers_ms:3.2,response_status:99,stream:'false',prompt_tokens:-1,completion_tokens:1000000001,raw:untrusted}};
      h.evidence[56]={ai_status:'succeeded',ai_trace:{request_id:REQUEST+'f',stage:['complete'],prompt_tokens:true},
        ai_error:{code:'not_a_known_error',elapsed_ms:'90',timeout_seconds:false,http_status:'429'}};
      await h.loadReports();
      for(const id of [53,54,55,56]) {
        const report=h.page.locator('.audit-report[data-report-id="'+id+'"]');await report.locator('summary').click();
        await expect(report.locator('.report-evidence')).toHaveAttribute('data-loaded','true');
        await expect(report.locator('.report-ai .badge')).toContainText(id===56?'AI 分析成功':'AI 状态未知');
        await expect(report.locator('.ai-diagnostics,img,script')).toHaveCount(0);
        await expect(report).not.toContainText(untrusted);await expect(report).not.toContainText('not_a_known_error');
      }
      assert.equal(await h.page.evaluate(()=>globalThis.__xss),0);
    });
    await test('35-http-error-on-metrics-only-audit',async h=>{
      h.dash.reports=[savedReport(57,'auto_abuse')];
      h.evidence[57]={ai_status:'failed',review_scope:'metrics_only',ai_error:{code:'http',http_status:429,timeout_seconds:300},
        ai_trace:{stage:'body',response_status:429,request_id:REQUEST}};
      await h.loadReports();const report=h.page.locator('.audit-report');await report.locator('summary').click();
      await expect(report.locator('.report-ai .badge')).toContainText('指标已保存');
      const summary=report.locator('.ai-diagnostics');
      await expect(summary).toContainText('已收到响应头，正在读取正文');await expect(summary).toContainText('300 秒');
      await expect(summary.locator('dd',{hasText:'HTTP 429'})).toHaveCount(2);
      await expect(summary.locator('dd').filter({hasText:/^http$/})).toHaveCount(1);
      await expect(report.locator('.evidence-processes,.evidence-ai-failure')).toHaveCount(0);
    });
    await test('36-manual-process-background-immediate-terminal',async h=>{
      h.dash.audit_background=true;h.evidence[58]={ai_status:'succeeded'};
      const call=h.enqueue('audit',{status:'succeeded',ai_status:'succeeded',report_id:58});
      await h.submit('process',true);h.dash.reports=[savedReport(59),savedReport(58)];await h.release(call);
      await expect(h.page.locator('.audit-report[open] .report-ai .badge')).toContainText('AI 分析成功');
      assert.deepEqual(h.mutations.map(r=>r.endpoint),['inspection','audit','audit/evidence']);
    });
    await test('37-status-permission-revoked-no-retry',async h=>{
      h.dash.audit_background=true;h.auditReply=running();const call=h.enqueue('audit/status',{error:'合成拒绝'},403);
      await h.submit('snapshot');await h.tick();await expect.poll(()=>h.afterAudit()).toEqual(['audit','audit/status']);
      await h.release(call);await expect(h.progress).toContainText('权限不足');
      await expect(h.page.locator('#review button[type=submit]')).toBeDisabled();assert.equal(await h.page.evaluate(()=>__auditTimers.length),0);
    });
    for(const source of ['receipt','running'])await test('37-manual-background-interrupted-request-from-'+source,async h=>{
      h.dash.audit_background=true;h.dash.reports=[savedReport(41,'snapshot')];
      h.auditReply=source==='receipt'?running('preparing',{request_id:undefined}):running();
      h.statuses.push({id:JOB,status:'interrupted',ai_trace:source==='receipt'?{request_id:REQUEST,started_at:NOW-1,stream:true}:{}});
      await h.submit('snapshot',true);
      await expect(h.progress).toContainText(source==='receipt'?'正在准备请求':'请求号：'+REQUEST);
      h.dash.reports.unshift(savedReport(42,'snapshot')); // An unrelated newer report must not be selected.
      await h.tick();await expect(h.progress).toContainText('后台审计已中断');
      await expect(h.progress).toBeVisible();
      for(const part of ['请求号：'+REQUEST,'可能已计费','不会自动补发','核对','账单'])await expect(h.progress).toContainText(part);
      await expect(h.page.locator('#review button[type=submit]')).toBeDisabled();
      await expect(h.page.locator('main .audit-report[open]')).toHaveCount(0);
      assert.equal(await h.page.evaluate(()=>__auditTimers.length),0);
      assert.deepEqual(h.afterAudit(),['audit','audit/status']);
    });
    await test('38-untrusted-progress-and-invalid-report-id',async h=>{
      h.dash.audit_background=true;h.auditReply=running('<img src=x>',{elapsed_ms:-1,request_id:REQUEST.toUpperCase()});
      await h.submit('snapshot',true);await expect(h.progress).toContainText('后台审计进行中');
      await expect(h.progress).not.toContainText(/img|已用时|请求号/);await expect(h.progress.locator('img')).toHaveCount(0);
      h.dash.reports=[savedReport(41,'snapshot')];
      h.statuses.push({status:'succeeded',ai_status:'succeeded',report_id:'41'});await h.tick();
      await expect(h.progress).toContainText('未返回有效报告编号');assert.deepEqual(h.afterAudit(),['audit','audit/status']);
    });

    for(const [name,flag] of [['absent',undefined],['disabled',false],['string','true'],['number',1]])
      await test('39-history-gate-'+name,async h=>{
        if(flag!==undefined)h.dash.audit_history=flag;
        await h.loadReports();await expect(h.page.locator('[data-action=auditHistory]')).toHaveCount(0);h.noMutation();
      });
    await test('39-history-no-audit-permission',async h=>{
      h.dash.audit_history=true;h.dash.administrator.permissions=['alerts'];
      await h.page.goto(ORIGIN+'/#audit');await expect(h.page.locator('#session-account')).toContainText('risk-qa');
      await expect(h.page.locator('[data-action=auditHistory]')).toHaveCount(0);h.noMutation();
    });
    const active=historyJob(1,'running','snapshot'),saved=historyJob(2,'succeeded','process',{report_id:41,ai_status:'succeeded'});
    active.ai_trace.stage='headers';active.ai_trace.elapsed_ms=2300;
    const failed=historyJob(3,'failed','hour',{ai_status:'failed',ai_error:{code:'timeout',timeout_seconds:90},
      error:'合成超时 <img src=x onerror="globalThis.__xss=1">'});
    const stopped=historyJob(4,'interrupted','day');
    for(const width of [1440,320])await test('40-history-local-filters-and-refresh-'+width,async h=>{
      const ui=await historyPage(h),items=[active,saved,failed,stopped];
      await ui.open(items);await expect(ui.rows).toHaveCount(items.length);
      await expect(ui.modal).toContainText(/24\s*小时/);await expect(ui.modal).toContainText(/30\s*条/);
      for(const job of items)await expect(ui.row(job)).toContainText(job.ai_trace.request_id);
      await expect(ui.row(active)).toContainText(/进行中|运行中|执行中/);
      await expect(ui.row(saved)).toContainText(/成功|完成/);
      await expect(ui.row(active)).toContainText('等待响应头');await expect(ui.row(active)).toContainText('2.3 秒');
      await expect(ui.row(failed)).toContainText('失败');await ui.row(failed).locator('summary').click();
      const diagnostics=ui.row(failed).locator('.ai-diagnostics');await expect(diagnostics).toBeVisible();
      await expect(diagnostics).toContainText('timeout');await expect(diagnostics).toContainText('90 秒');
      await expect(ui.modal.locator('img,script')).toHaveCount(0);assert.equal(await h.page.evaluate(()=>globalThis.__xss),0);
      await expect(ui.row(stopped)).toContainText(/中断/);
      await expect(ui.row(stopped)).toContainText(/先.{0,12}(核对|检查|确认|核查|查看).{0,32}(记录|报告|账单|回执)/s);
      await expect(ui.modal.locator('[data-action=auditHistoryReport]:not(:disabled)')).toHaveCount(1);
      await expect(ui.row(saved).locator('[data-action=auditHistoryReport]')).toBeEnabled();
      await expect(ui.modal.locator('[data-action=review],[data-action=riskAudit],#review')).toHaveCount(0);
      await expect(ui.modal.getByRole('button',{name:/重放|重跑|重新审计|重新提交|重新执行|再次执行|重试/})).toHaveCount(0);
      await ui.fits();
      const filter=ui.modal.locator('#audit-history-filter'),status=ui.modal.locator('#audit-history-status');
      const all=await status.inputValue();
      await status.selectOption('interrupted');await expect(ui.rows).toHaveCount(1);await expect(ui.row(stopped)).toBeVisible();
      await filter.fill(saved.ai_trace.request_id);await expect(ui.rows).toHaveCount(0);
      await status.selectOption(all);await expect(ui.rows).toHaveCount(1);await expect(ui.row(saved)).toBeVisible();
      await filter.fill('');await expect(ui.rows).toHaveCount(items.length);
      assert.deepEqual(h.mutations.map(r=>r.endpoint),['audit/history']);
      await ui.reload([historyJob(1,'succeeded','snapshot',{finished:NOW,report_id:42,ai_status:'succeeded'})]);
      await expect(ui.rows).toHaveCount(1);await expect(ui.row(active)).toContainText(/成功|完成/);
      await expect(ui.row(active)).toContainText('响应处理完成');
      await expect(ui.row(active).locator('[data-action=auditHistoryReport]')).toBeEnabled();
      assert.deepEqual(h.mutations.map(r=>r.endpoint),['audit/history','audit/history']);
    },width);
    await test('41-history-succeeded-report-cleaned',async h=>{
      const ui=await historyPage(h),cleaned=historyJob(2,'succeeded','process',{ai_status:'succeeded',
        host:undefined,target:undefined,error:'对应审计报告已清理或不可用。'});
      await ui.open([saved]);await expect(ui.row(saved).locator('[data-action=auditHistoryReport]')).toBeEnabled();
      await ui.reload([cleaned]);const row=ui.row(cleaned);
      await expect(row).toContainText(cleaned.ai_trace.request_id);await expect(row).toContainText('已成功');
      await expect(row.locator('[data-action=auditHistoryReport]')).toHaveCount(0);
      await expect(row.getByText('报告已清理或不可用')).toBeVisible();
      assert.deepEqual(h.mutations.map(r=>r.endpoint),['audit/history','audit/history']);
    });
    await test('41-history-no-invalid-report-actions',async h=>{
      const ui=await historyPage(h);
      const invalid=[null,0,-1,1.5,'41',true,Number.MAX_SAFE_INTEGER+1].map((report_id,i)=>
        historyJob(i+1,'succeeded','snapshot',{report_id}));
      const valid=historyJob(8,'succeeded','snapshot',{report_id:42});
      await ui.open([...invalid,{...saved,id:JOB.toUpperCase()},valid]);
      await expect(ui.row(valid).locator('[data-action=auditHistoryReport]')).toBeEnabled();
      await expect(ui.modal.locator('[data-action=auditHistoryReport]:not(:disabled)')).toHaveCount(1);
      await ui.reload([]);await expect(ui.rows).toHaveCount(0);await expect(ui.refresh).toBeEnabled();
      await expect(ui.notice).toContainText(/暂无|没有/);
    });
    for(const width of [1440,320])await test('42-history-exact-archived-report-and-back-'+width,async h=>{
      // Same target and level, but every dashboard report is newer than the clicked receipt.
      h.dash.reports=Array.from({length:30},(_,i)=>savedReport(71-i));
      const ui=await historyPage(h),metric=historyJob(5,'succeeded','hour',{report_id:40,ai_status:'succeeded'});
      await expect(h.page.locator('main .audit-report')).toHaveCount(30);
      await ui.open([metric,saved]);await ui.view(saved);
      await expect(ui.content.getByText('Archived receipt #41')).toBeVisible();await expect(ui.content).toContainText('Archived process signal');
      await expect(ui.content).toContainText(saved.ai_trace.request_id);await expect(ui.content).not.toContainText('Synthetic report #');
      await expect(ui.content).toContainText('AI 分析成功');
      await expect(h.page.locator('main .audit-report[open]')).toHaveCount(0);await ui.fits();
      await ui.modal.locator('[data-action=auditHistoryBack]').click();await expect(ui.rows).toHaveCount(2);
      await ui.view(metric);await expect(ui.content.getByText('Archived receipt #40')).toBeVisible();
      await expect(ui.content).toContainText(metric.ai_trace.request_id);await expect(ui.content).not.toContainText('Archived process signal');
      await ui.fits();assert.deepEqual(h.mutations.map(r=>r.endpoint),['audit/history','audit/report','audit/report']);
    },width);
    await test('42-history-failed-ai-with-saved-evidence',async h=>{
      const ui=await historyPage(h),job=historyJob(6,'failed','process',{report_id:39,ai_status:'failed',
        ai_error:{code:'http',http_status:429}});
      await ui.open([job]);await ui.view(job);
      await expect(ui.content).toContainText('Archived process signal');await expect(ui.content).toContainText('HTTP 429');
      await expect(ui.content).toContainText(/AI.{0,8}失败|未生成结论/);await expect(ui.content).not.toContainText('AI 分析成功');
    });
    for(const [name,change] of [
      ['task',reply=>reply.id=active.id],['report',reply=>reply.report.id=42],['typed-report',reply=>reply.report.id='41']
    ])await test('43-history-reject-mismatched-'+name,async h=>{
      h.dash.reports=[savedReport(42)];const ui=await historyPage(h),reply=historyReport(saved);change(reply);
      await ui.open([active,saved]);await ui.view(saved,reply);
      await expect(ui.notice).toContainText(/不匹配|不一致|无效|不符|校验失败/);
      await expect(ui.modal).not.toContainText(/Archived receipt|Archived process signal|Synthetic report #/);
      await expect(h.page.locator('main .audit-report[open]')).toHaveCount(0);
    });
    await test('44-history-permission-error-no-retry',async h=>{
      const ui=await historyPage(h);await ui.open({error:'合成权限拒绝'},{status:403});
      await expect(ui.notice).toContainText(/无权|权限|拒绝/);await expect(ui.rows).toHaveCount(0);
      assert.deepEqual(h.mutations.map(r=>r.endpoint),['audit/history']);
    });
    await test('44-history-expired-report-no-fallback',async h=>{
      h.dash.reports=[savedReport(42)];const ui=await historyPage(h);await ui.open([saved]);
      await ui.view(saved,{error:'合成报告已过期'},{status:404});
      await expect(ui.notice).toContainText(/过期|不存在|读取报告失败|找不到|无法/);
      await expect(h.page.locator('main .audit-report[open]')).toHaveCount(0);
      assert.deepEqual(h.mutations.map(r=>r.endpoint),['audit/history','audit/report']);
    });
    await test('45-history-back-discards-previous-report',async h=>{
      const ui=await historyPage(h),other=historyJob(7,'succeeded','day',{report_id:38,ai_status:'succeeded'});
      await ui.open([saved,other]);const late=await ui.view(saved,historyReport(saved),{hold:true});
      await ui.modal.locator('[data-action=auditHistoryBack]').click();await ui.view(other);
      await expect(ui.content).toContainText('Archived receipt #38');await h.release(late);
      await expect(ui.content).toContainText('Archived receipt #38');await expect(ui.modal).not.toContainText('Archived receipt #41');
    });
    for(const phase of ['list','refresh','report'])await test('45-history-close-discards-late-'+phase,async h=>{
      const ui=await historyPage(h);
      if(phase!=='list')await ui.open([saved]);
      const late=phase==='list'?await ui.open([stopped],{hold:true}):phase==='refresh'?
        await ui.reload([stopped],{hold:true}):await ui.view(saved,historyReport(saved),{hold:true});
      await h.closeModal();await h.page.locator('main [data-action=review]').click();
      await expect(h.page.locator('#review')).toBeVisible();const before=await ui.modal.innerHTML();
      await h.release(late);await expect(h.page.locator('#review')).toBeVisible();
      assert.equal(await ui.modal.innerHTML(),before,'Late history response must not overwrite a different dialog');
      assert.equal(h.page.url(),ORIGIN+'/#audit');
    });
  } finally {
    await browser.close();report.finished=new Date().toISOString();
    report.passed=report.cases.filter(c=>c.status==='passed').length;report.failed=report.cases.length-report.passed;
    report.sourceChangedDuringRun=SOURCES.filter(name=>hashes()[name]!==report.sourceHashes[name]);
    fs.writeFileSync(path.join(OUTPUT,'report.json'),JSON.stringify(report,null,2)+'\n');
    console.log(`RESULT ${report.passed} passed, ${report.failed} failed; report: .local/risk-audit-ui/report.json`);
    if(report.failed||report.sourceChangedDuringRun.length)process.exitCode=1;
  }
}

if(process.argv.includes('--unit'))unit();
else browserTests().catch(err=>{console.error(err.stack||String(err));process.exitCode=1;});
