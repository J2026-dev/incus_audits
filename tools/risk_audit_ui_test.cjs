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
  const h={context,dash:dashboard(),requests:[],mutations:[],errors:[],violations:[],gates:[],queue:[],closing:false};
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
        if(endpoint==='inspection') {
          assert.deepEqual(entry.body,{id:10,target:'default/synthetic',uuid:UUID,event:1,node_revision:'revision-qa'});
          body={id:'qa-inspection',status:'succeeded',expires:NOW+120};
        } else if(endpoint==='inspection/status') {
          assert.deepEqual(entry.body,{id:'qa-inspection'});body={id:'qa-inspection',status:'succeeded',expires:NOW+120};
        } else if(endpoint==='audit') {
          assert.ok(['process','snapshot','hour','day'].includes(entry.body.level));
          const expected={id:10,target:'default/synthetic',level:entry.body.level,event:1,uuid:UUID,
            node_revision:'revision-qa',preset:h.expectedPreset||'comprehensive'};
          if(entry.body.level==='process')expected.inspection='qa-inspection';
          assert.deepEqual(entry.body,expected);body={ok:true};
        } else if(endpoint==='ack') {assert.deepEqual(entry.body,{id:1});body={ok:true};}
        else throw Error('Unexpected API mutation '+endpoint);
      }
      const i=h.queue.findIndex(q=>q.endpoint===endpoint),call=i<0?null:h.queue.splice(i,1)[0];
      if(call) {body=clone(call.body);call.started.resolve();await call.gate.promise;}
      try {if(!h.closing)await route.fulfill({status:call?.status||200,json:body});}finally{call?.done.resolve();}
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
