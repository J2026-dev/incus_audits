#!/usr/bin/env node
'use strict';

// Real Chrome, synthetic routes only; no HTTP server or live API is contacted.
// NODE_PATH may supply Playwright: node tools/management_ui_test.cjs
// Optional --channel chrome|chromium. All output stays in .local/management-ui.
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const crypto = require('node:crypto');
const {chromium} = require('playwright');
const {expect} = require('playwright/test');
const ROOT = path.resolve(__dirname, '..');
const OUTPUT = path.join(ROOT, '.local', 'management-ui');
const ORIGIN = 'http://management.test';
const NOW = 2000000000;
const UUID = '11111111-1111-4111-8111-111111111111';
const OLD_UUID = '22222222-2222-4222-8222-222222222222';
const XSS = '<img src=x onerror="globalThis.__xss=1">';
const SOURCES = new Set(['index.html', 'style.css', 'api.js', 'app.js', 'data.js', 'backups.js', 'management.js', 'preferences.js', 'version.js']);
const STATES = ['pending', 'claimed', 'succeeded', 'failed', 'uncertain', 'expired'];
// In-memory test hook follows host_history_ui_test.cjs. It does not replace any
// production implementation. Public settings/instance entry points run separately;
// component tests can then proceed even if those entries fetch unrelated APIs.
const HOOK = '\n;globalThis.__managementUiTest = Object.freeze({refresh, managementViews, remoteBackupSummary});\n';
const sha = source => crypto.createHash('sha256').update(source).digest('hex');
const deferred = () => {let resolve; const promise = new Promise(r => {resolve = r;}); return {promise, resolve};};
const admin = role => ({username: role === 'full' ? 'qa-root' : 'qa-' + role,
  superuser: role === 'full', permissions: role === 'backup' ? ['backup'] : []});
const PHASES = ['preflight','stop','snapshot','export','recovery','upload','cleanup'];
const PHASE_LABELS = ['前置检查','停止实例','创建快照','导出归档','恢复原状态','上传归档','清理临时文件'];
const timeline = () => ({version:1,duration_ms:7000,stages:PHASES.map((phase,i)=>
  ({phase,status:'confirmed',started_ms:i*1000,finished_ms:(i+1)*1000}))});
const receipt = extra => ({...jobs().find(row=>row.status==='succeeded'),...extra});

function dashboard(role) {
  const instance = (name, cpu, uuid) => ({name, project:'default', uuid, status:'Stopped', ban:false,
    ips:[], cpu, memory:cpu * 1024, memory_total:1048576, disk:1024, disk_total:1048576,
    tcp:0, udp:0, rx:0, tx:0, rx_rate:cpu, tx_rate:0});
  const node = (id, name) => ({id, name, revision:'synthetic-revision', sampled:NOW, seen:NOW,
    online:true, interval:15, version:'test', arch:'test', remote_backup_ready:true,
    remote_backup_busy:false, instances:[instance('same-name', 80, UUID),
      instance('another', 20, '33333333-3333-4333-8333-333333333333')], abuse_cases:[],
    host:{mode:'native', cpu:0, cores:2, memory:0, memory_total:1048576, disk:0,
      disk_total:1048576, rx_rate:0, tx_rate:0}});
  return {version:'test', ts:NOW, demo:false, active:0, unacked:0, administrator:admin(role),
    settings:{raw_hours:24, trend_days:30}, services:{}, nodes:[node(10,'QA node A'), node(11,'QA node B')],
    logs:[], reports:[], events:[], hourly:[], pending:[]};
}
function health() {
  return {generated_at:NOW, nodes_total:2, nodes_truncated:false,
    checks:[['database','数据库','ok'], ['queue','通知队列','warn'], ['geo','GeoDB','unknown'],
      ['integrations','集成配置','disabled'], ['future','未来检查','future-state']].map(([id,label,status]) =>
      ({id,label,status,summary:'合成只读快照 ' + id,details:['未执行外部连接测试。']})),
    nodes:[{id:10,name:'QA node A',online:true,status:'ok',seen:NOW,sampled:NOW,
      interval:15,heartbeat_age:0,clock_skew:0}, {id:11,name:'QA node B',online:false,status:'warn',
      seen:NOW-500,sampled:NOW-700,interval:15,heartbeat_age:500,clock_skew:-200}]};
}
function jobs() {
  return Array.from({length:60}, (_, i) => {
    const seq = 60-i, node = seq % 5 === 0 ? 11 : 10, status = STATES[seq % STATES.length];
    return {seq,id:`00000000-0000-4000-8000-${String(seq).padStart(12,'0')}`,node,
      node_name:node === 10 ? 'QA node A' : 'QA node B', target:'default/same-name',
      uuid:seq % 2 === 0 ? UUID : OLD_UUID, allow_stop:seq % 2 === 0, status,
      created:NOW-seq*3600,claimed:status === 'pending' ? null : NOW-300,
      finished:['pending','claimed'].includes(status) ? null : NOW-100,
      error:status === 'failed' ? 'backup_failed' : null,
      artifact:status === 'succeeded' ? {object_name:'ia-backup-'+'a'.repeat(64)+'.tar.gz',
        size_bytes:12345,sha256:'b'.repeat(64)} : null};
  });
}
function history(query, rows) {
  const filtered = rows.filter(row => (query.node === null || row.node === query.node) &&
    (query.target === null || row.target === query.target && row.uuid === query.uuid) &&
    (!query.status || row.status === query.status) && row.created >= NOW-query.hours*3600 &&
    row.created <= NOW && (query.before === null || row.seq < query.before));
  const page = filtered.slice(0,query.limit);
  return {generated_at:NOW,retention_days:30,rows:page,
    next_before:filtered.length > query.limit ? page.at(-1).seq : null};
}
function validateHistory(q) {
  assert.deepEqual(Object.keys(q).sort(), ['before','hours','limit','node','status','target','uuid']);
  assert.ok(q.node === null || [10,11].includes(q.node));
  assert.ok(q.before === null || Number.isSafeInteger(q.before) && q.before > 0);
  assert.ok(Number.isSafeInteger(q.limit) && q.limit >= 1 && q.limit <= 100);
  assert.ok([24,168,720].includes(q.hours));
  assert.ok(q.status === '' || STATES.includes(q.status));
  assert.equal(q.target === null, q.uuid === null);
  if (q.target !== null) {
    assert.ok(q.node !== null);
    assert.match(q.target,/^[A-Za-z0-9_.-]+\/[A-Za-z0-9_.-]+$/);
    assert.match(q.uuid,/^[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}$/);
  }
}

async function harness(browser, width, role) {
  const context = await browser.newContext({viewport:{width,height:1000},locale:'zh-CN',
    timezoneId:'UTC',serviceWorkers:'block'});
  const h = {context, dash:dashboard(role), rows:jobs(), health:health(), requests:[],
    violations:[], routeErrors:[], pageErrors:[], consoleErrors:[], queue:[], gates:new Set(), closing:false};
  h.enqueue = (endpoint, config={}) => {
    const call = {endpoint,...config,started:deferred(),done:deferred()};
    if (config.delay) {call.gate=deferred();h.gates.add(call.gate);}
    h.queue.push(call); return call;
  };
  await context.route('**/*', async route => {
    const req=route.request(), url=new URL(req.url());
    const entry={method:req.method(),path:url.pathname}; h.requests.push(entry);
    try {
      if (url.origin !== ORIGIN) {
        h.violations.push({kind:'external',url:req.url()}); return await route.abort('blockedbyclient');
      }
      if (!url.pathname.startsWith('/api/v1/')) {
        const name=url.pathname === '/' ? 'index.html' : url.pathname.slice(1);
        if (name === 'favicon.ico' && req.method() === 'GET') return await route.fulfill({status:204});
        if (req.method() !== 'GET' || url.search || !SOURCES.has(name)) {
          h.violations.push({kind:'resource',...entry});return await route.abort('blockedbyclient');
        }
        // Read the current working tree dynamically; never serve a bundled copy.
        const body=fs.readFileSync(path.join(ROOT,'frontend',name),'utf8');
        return await route.fulfill({body:body+(name === 'app.js' ? HOOK : ''),contentType:
          name.endsWith('.js') ? 'application/javascript' : name.endsWith('.css') ? 'text/css' : 'text/html'});
      }
      const endpoint=url.pathname.slice('/api/v1/'.length);
      if (endpoint === 'dashboard' && req.method() === 'GET' && !url.search)
        return await route.fulfill({json:h.dash});
      // Existing settings/instance entry points also read these local-only
      // fixtures. Permit only their exact read contracts, never integration
      // writes, network probes, or any other API.
      if (endpoint === 'integrations' && req.method() === 'GET' && !url.search) {
        assert.equal(h.dash.administrator.superuser, true);
        return await route.fulfill({json:{ai:{AI_ENABLED:false,has_secret:false}}});
      }
      if (endpoint === 'network' && req.method() === 'POST' && !url.search) {
        const query=req.postDataJSON();entry.query=query;
        assert.equal(req.headers()['x-audit'],'1');
        assert.deepEqual(Object.keys(query).sort(),['hours','id','target']);
        assert.ok([10,11].includes(query.id));
        assert.ok(['default/same-name','default/another'].includes(query.target));
        assert.ok([1,24,168,336].includes(query.hours));
        return await route.fulfill({json:{step:60,retention:24,rows:[],instance_ips:[],
          current:{},peers:{},locations:{},databases:{}}});
      }
      if (!['system/health','backup/history'].includes(endpoint) || req.method() !== 'POST' || url.search) {
        h.violations.push({kind:'non-allowlisted-api',...entry});return await route.abort('blockedbyclient');
      }
      const query=req.postDataJSON();entry.query=query;
      assert.equal(req.headers()['x-audit'],'1');
      assert.ok(req.headers()['content-type'].includes('application/json'));
      if (endpoint === 'system/health') assert.deepEqual(query,{}); else validateHistory(query);
      const index=h.queue.findIndex(c=>c.endpoint===endpoint);
      const call=index < 0 ? {started:deferred(),done:deferred()} : h.queue.splice(index,1)[0];
      call.query=query;
      const body=structuredClone(call.body ?? (endpoint === 'system/health' ? h.health : history(query,h.rows)));
      call.started.resolve(query);
      if (call.gate) await call.gate.promise;
      try {if (!h.closing) await route.fulfill({status:call.status || 200,
        json:call.status ? {error:'合成读取失败，请重试'} : body});}
      finally {call.done.resolve();}
    } catch(error) {
      if (!h.closing) h.routeErrors.push(error.stack || String(error));
      await route.abort('blockedbyclient').catch(()=>{});
    }
  });
  if (context.routeWebSocket) await context.routeWebSocket('**/*', socket=>{
    h.violations.push({kind:'websocket',url:socket.url()});socket.close();
  });
  const p=h.page=await context.newPage();p.setDefaultTimeout(5000);
  p.on('pageerror',e=>h.pageErrors.push(e.message));
  p.on('console',m=>{if(m.type()==='error')h.consoleErrors.push(m.text());});
  p.on('dialog',async d=>{h.violations.push({kind:'javascript-dialog',message:d.message()});await d.dismiss();});
  await p.addInitScript(()=>{
    localStorage.pause='yes';globalThis.__xss=0;globalThis.__receiptTimers={timeout:0,interval:0};
    for(const [name,key] of [['setTimeout','timeout'],['setInterval','interval']]) {
      const original=globalThis[name];
      globalThis[name]=function(...args){globalThis.__receiptTimers[key]++;return original.apply(this,args);};
    }
  });
  h.view=p.locator('#backup-history-view');h.cards=h.view.locator('.management-history-card');
  h.apiRequests=()=>h.requests.filter(r=>r.path.startsWith('/api/v1/'));
  h.lastQuery=()=>h.apiRequests().filter(r=>r.path==='/api/v1/backup/history').at(-1)?.query;
  h.load=async (page='agents')=>{await p.goto(ORIGIN+'/#'+page);await expect(p.locator('#shell')).toBeVisible();};
  h.nav=async page=>{await p.locator(`nav [data-action=page][data-id=${page}]`).click();
    await expect(p).toHaveURL(new RegExp('#'+page+'$'));};
  h.ready=async()=>{await expect(h.view.locator('.management-history-list')).toBeVisible();};
  h.openHistory=async()=>{await p.locator('main [data-action=backupHistory]').first().click();await h.ready();};
  h.openHealth=()=>p.evaluate(()=>globalThis.__managementUiTest.managementViews.openHealth());
  h.refreshDashboard=()=>p.evaluate(()=>globalThis.__managementUiTest.refresh());
  h.closeModal=async()=>{await p.locator('#close').click();await expect(p.locator('dialog')).not.toBeVisible();
    await p.evaluate(()=>new Promise(r=>requestAnimationFrame(()=>requestAnimationFrame(r))));};
  h.release=async call=>{
    const response=p.waitForResponse(r=>r.url()===ORIGIN+'/api/v1/'+call.endpoint &&
      JSON.stringify(r.request().postDataJSON())===JSON.stringify(call.query));
    call.gate.resolve();h.gates.delete(call.gate);await (await response).finished();await call.done.promise;
    await p.evaluate(()=>new Promise(r=>requestAnimationFrame(()=>requestAnimationFrame(r))));
  };
  h.close=async()=>{h.closing=true;for(const g of h.gates)g.resolve();await context.close();};
  return h;
}

async function geometry(h, label) {
  const value=await h.page.evaluate(()=>{
    const root=document.documentElement;
    return {viewport:innerWidth,client:root.clientWidth,scroll:root.scrollWidth,
      panels:[...document.querySelectorAll('dialog[open],#workspace,main,.management-filters,.management-history-card,.management-health-card,.remote-backup-summary,.remote-backup-timeline,.remote-backup-stage')]
        .filter(e=>e.getClientRects().length).map(e=>{const r=e.getBoundingClientRect();
          return {selector:e.className||e.id||e.tagName,left:r.left,right:r.right,client:e.clientWidth,scroll:e.scrollWidth};})};
  });
  assert.ok(value.scroll<=value.client+1,label+': '+JSON.stringify(value));
  for(const p of value.panels) {
    assert.ok(p.left>=-1&&p.right<=value.viewport+1,label+': '+JSON.stringify(p));
    if(p.selector.startsWith('remote-backup'))assert.ok(p.scroll<=p.client+1,label+': '+JSON.stringify(p));
  }
  return value;
}
async function backdrop(h) {
  const box=await h.page.locator('dialog').boundingBox();
  assert.ok(box && box.x>1,'Expected visible space outside the modal');
  await h.page.mouse.click(Math.max(1,box.x/2),Math.max(1,box.y+10));
  await expect(h.page.locator('dialog')).not.toBeVisible();
}
async function preferences(h, {sort='cpu',direction='asc',columns=['identity','resources']}={}) {
  const p=h.page;await p.locator('[data-action=instanceDisplay]').click();
  const form=p.locator('#instance-display-form');
  await expect(form.locator('[value=identity]')).toBeDisabled();
  await form.locator('[name=sort]').selectOption(sort);
  await form.locator('[name=direction]').selectOption(direction);
  for(const input of await form.locator('[name=column]:not(:disabled)').all())
    await input.setChecked(columns.includes(await input.getAttribute('value')));
  await form.locator('[type=submit]').click();await expect(p.locator('dialog')).not.toBeVisible();
}

async function openReceipt(h, row) {
  h.rows=[row];await h.load();await h.openHistory();
  const baseline={requests:h.requests.length,apiRequests:h.apiRequests().length,timers:await h.page.evaluate(()=>globalThis.__receiptTimers)};
  await h.cards.first().locator('[data-action=backupHistoryDetail]').click();
  await expect(h.page.locator('.remote-backup-stage')).toHaveCount(7);
  await receiptReadonly(h,baseline);return baseline;
}
async function receiptReadonly(h, baseline) {
  const p=h.page;
  await p.evaluate(()=>new Promise(r=>requestAnimationFrame(()=>requestAnimationFrame(r))));
  assert.equal(h.requests.length,baseline.requests,'Receipt rendering must not add any request');
  assert.deepEqual(await p.evaluate(()=>globalThis.__receiptTimers),baseline.timers,'Receipt rendering must not add timers');
  await expect(p.locator('dialog')).toHaveAttribute('data-backdrop-dismiss','');
  await expect(p.locator('dialog form,dialog input,dialog select,dialog [data-action=remoteBackup],dialog [data-action=refreshRemoteBackup],dialog [role=progressbar],dialog progress')).toHaveCount(0);
  await expect(p.locator('.remote-backup-timeline button,.remote-backup-timeline a')).toHaveCount(0);
}

async function main() {
  const args=process.argv.slice(2);let channel='chrome';
  if(args.length){assert.equal(args.length,2);assert.equal(args[0],'--channel');channel=args[1];}
  assert.ok(['chrome','chromium'].includes(channel));
  fs.mkdirSync(OUTPUT,{recursive:true});
  const realRoot=fs.realpathSync(ROOT),relative=path.relative(realRoot,fs.realpathSync(OUTPUT));
  assert.ok(relative.startsWith('.local'+path.sep+'management-ui')&&!path.isAbsolute(relative));
  const sourceHashes=Object.fromEntries([...SOURCES].map(name=>[name,sha(fs.readFileSync(path.join(ROOT,'frontend',name)))]));
  const report={started:new Date().toISOString(),fixtureOnly:true,sourceHashes,channel,cases:[],
    testHook:'Exports refresh/managementViews/remoteBackupSummary; production functions remain unchanged',
    allowlist:['GET dashboard','POST system/health {}','POST backup/history (fixed seven keys)',
      'GET integrations (full account, empty synthetic config)', 'POST network (fixed read-only instance query)']};
  const browser=await chromium.launch({headless:true,...(channel==='chrome'?{channel}:{}),args:[
    '--disable-background-networking','--disable-component-update','--disable-domain-reliability',
    '--disable-sync','--no-first-run','--no-default-browser-check','--host-resolver-rules=MAP * ~NOTFOUND']});
  report.browserVersion=browser.version();console.log('Real Chrome:',report.browserVersion);
  async function test(name,run,{width=1440,role='backup'}={}) {
    const h=await harness(browser,width,role),result={name,width,role,status:'passed',assertions:[]};
    try {await run(h,result);}catch(e){result.status='failed';result.error=e.stack||String(e);}
    try {
      assert.deepEqual(h.violations,[],'Only explicitly allowlisted read-only fixture APIs are permitted');
      assert.deepEqual(h.routeErrors,[],'Route contract errors');
      assert.deepEqual(h.pageErrors,[],'Uncaught browser JavaScript errors');
      assert.equal(await h.page.evaluate(()=>globalThis.__xss),0,'XSS must remain inert');
      assert.equal(h.queue.length,0,'Queued fixture was not requested');
    }catch(e){result.status='failed';result.error=[result.error,e.stack||String(e)].filter(Boolean).join('\n');}
    result.requests=h.apiRequests();result.violations=h.violations;result.routeErrors=h.routeErrors;
    result.pageErrors=h.pageErrors;result.consoleErrors=h.consoleErrors;
    const shot=path.join(OUTPUT,name+'.png');
    try{
      const finalReceipt=name.includes('timeline');
      if(finalReceipt)await h.page.locator('.remote-backup-timeline').scrollIntoViewIfNeeded();
      await h.page.screenshot({path:shot,fullPage:!finalReceipt});result.screenshot=path.relative(ROOT,shot).split(path.sep).join('/');
    }
    catch(e){result.status='failed';result.error=[result.error,'Screenshot: '+e.message].filter(Boolean).join('\n');}
    report.cases.push(result);await h.close();console.log(result.status.toUpperCase(),name);
    if(result.error)console.error(result.error);
  }
  try {
    await test('01-health-readonly-unknown-warning-refresh',async h=>{
      await h.load();await h.openHealth();
      const p=h.page,panel=p.locator('#system-health-view');
      await expect(panel.locator('.management-health-card')).toHaveCount(5);
      await expect(panel).toContainText('需关注');await expect(panel).toContainText('未确认');
      await expect(panel.locator('.management-health-card').last()).toContainText('未确认');
      await expect(panel).toContainText('采样 − 接收：-200 秒');
      const bad=h.enqueue('system/health',{status:503});
      await p.locator('dialog [data-action=systemHealth]').click();await bad.done.promise;
      await expect(panel.locator('[role=alert]')).toContainText('合成读取失败');
      await expect(panel.locator('.management-health-card')).toHaveCount(0);
      await p.locator('dialog [data-action=systemHealth]').click();
      await expect(panel.locator('.management-health-card')).toHaveCount(5);await backdrop(h);
    },{role:'full'});
    await test('02-history-seven-key-filters-pagination-refresh',async h=>{
      await h.load('settings');await h.openHistory();
      assert.deepEqual(h.lastQuery(),{node:null,target:null,uuid:null,status:'',hours:720,before:null,limit:25});
      await expect(h.cards).toHaveCount(25);
      const first=h.lastQuery(),ids=await h.cards.locator('small:first-of-type').allTextContents();
      await h.page.locator('[data-action=backupHistoryNext]').click();await h.ready();
      assert.equal(h.lastQuery().before,history(first,h.rows).next_before);
      assert.equal(ids.length,25);await expect(h.view).toContainText('后续页');
      await h.page.locator('[data-action=backupHistoryRefresh]').first().click();await h.ready();
      assert.equal(h.lastQuery().before,null);
      for(const [id,value,key,expected] of [['node','11','node',11],['status','failed','status','failed'],['hours','24','hours',24]]){
        await h.page.locator('#backup-history-'+id).selectOption(value);await h.ready();
        assert.equal(h.lastQuery()[key],expected);assert.equal(h.lastQuery().before,null);
      }
      const expected=history(h.lastQuery(),h.rows);await expect(h.cards).toHaveCount(expected.rows.length);
      await backdrop(h);
    });
    await test('03-history-empty-failure-retry-clears-old',async h=>{
      await h.load();await h.openHistory();
      const bad=h.enqueue('backup/history',{status:503});
      await h.page.locator('[data-action=backupHistoryRefresh]').first().click();await bad.done.promise;
      await expect(h.view.locator('[role=alert]')).toBeVisible();await expect(h.cards).toHaveCount(0);
      h.rows=[];await h.page.locator('[data-action=backupHistoryRetry]').click();await h.ready();
      await expect(h.view).toContainText('所选条件下暂无保留任务');
      await expect(h.page.locator('[data-action=backupHistoryNext]')).toBeDisabled();
    });
    await test('04-history-uuid-scoping-and-artifact-copy',async h=>{
      await h.load();await h.openHistory();await h.page.locator('#backup-history-status').selectOption('succeeded');await h.ready();
      await h.cards.first().locator('[data-action=backupHistoryDetail]').click();
      await expect(h.page.locator('dialog')).toContainText('所选历史任务回执');
      await expect(h.page.locator('dialog')).not.toContainText('最近记录（可能来自此前的请求）');
      await expect(h.page.locator('#remote-backup-object')).toHaveText('ia-backup-'+'a'.repeat(64)+'.tar.gz');
      await h.page.locator('[data-action=copy][data-id=remote-backup-object]').click();
      await expect(h.page.locator('[data-action=copy][data-id=remote-backup-object]')).toHaveText(/已复制|请手动复制/);
      await expect(h.page.locator('dialog')).toContainText('不代表归档已验证可恢复');
      await h.page.locator('[data-action=backupHistoryBack]').click();await h.ready();
      await h.page.locator('#backup-history-status').selectOption('');await h.ready();
      const row=history(h.lastQuery(),h.rows).rows[0];
      await h.cards.first().locator('[data-action=backupHistoryOnly]').click();await h.ready();
      assert.deepEqual([h.lastQuery().node,h.lastQuery().target,h.lastQuery().uuid],[row.node,row.target,row.uuid]);
      const expected=history(h.lastQuery(),h.rows).rows;
      await expect(h.cards).toHaveCount(expected.length);
      for(const text of await h.cards.allTextContents()) {assert.ok(text.includes(row.uuid));assert.ok(!text.includes(row.uuid===UUID?OLD_UUID:UUID));}
      await h.page.locator('[data-action=backupHistoryClear]').click();await h.ready();assert.equal(h.lastQuery().uuid,null);
    });
    await test('05-late-filter-and-close-reopen-responses',async h=>{
      await h.load();await h.openHistory();
      const stale=h.enqueue('backup/history',{delay:true,body:{generated_at:NOW,retention_days:30,
        next_before:null,rows:[{...jobs()[0],node_name:'STALE FILTER'}]}});
      await h.page.locator('[data-action=backupHistoryRefresh]').first().click();await stale.started.promise;
      await h.page.locator('#backup-history-node').selectOption('11');await h.ready();
      await h.release(stale);await expect(h.view).not.toContainText('STALE FILTER');
      const closed=h.enqueue('backup/history',{delay:true,body:{generated_at:NOW,retention_days:30,
        next_before:null,rows:[{...jobs()[0],node_name:'STALE CLOSED'}]}});
      await h.page.locator('[data-action=backupHistoryRefresh]').first().click();await closed.started.promise;
      await h.closeModal();await h.openHistory();await h.release(closed);
      await expect(h.view).not.toContainText('STALE CLOSED');
    });
    await test('06-health-late-close-reopen-and-xss-labels',async h=>{
      await h.load();h.health.checks[0].label=XSS;h.health.nodes[0].name=XSS;
      await h.openHealth();await expect(h.page.locator('#system-health-view')).toContainText(XSS);
      await expect(h.page.locator('#system-health-view img')).toHaveCount(0);
      const old=h.enqueue('system/health',{delay:true,body:{...health(),checks:[{id:'stale',label:'STALE HEALTH',status:'ok',summary:'old',details:[]}]}});
      await h.page.locator('dialog [data-action=systemHealth]').click();await old.started.promise;
      await h.closeModal();await h.openHealth();await h.release(old);
      await expect(h.page.locator('#system-health-view')).not.toContainText('STALE HEALTH');
    },{role:'full'});
    await test('07-history-xss-text-only',async h=>{
      await h.load();h.rows=[{...jobs()[0],node:10,node_name:XSS,target:XSS}];await h.openHistory();
      await expect(h.cards.first()).toContainText(XSS);await expect(h.view.locator('img')).toHaveCount(0);
      await h.cards.first().locator('[data-action=backupHistoryDetail]').click();
      await expect(h.page.locator('dialog')).toContainText(XSS);await expect(h.page.locator('dialog img')).toHaveCount(0);
    });
    for(const role of ['full','backup','reader'])await test('08-permissions-public-entry-'+role,async(h,result)=>{
      await h.load('settings');const p=h.page;
      await expect(p.locator('main [data-action=systemHealth]')).toHaveCount(role==='full'?1:0);
      await expect(p.locator('nav [data-action=page][data-id=backups]')).toHaveCount(role==='reader'?0:1);
      await expect(p.locator('main [data-action=backupHistory]')).toHaveCount(role==='reader'?0:1);
      await h.nav('agents');await expect(p.locator('main [data-action=backupHistory]')).toHaveCount(role==='reader'?0:1);
      await h.nav('nodes');await p.locator('#instances button[data-action=detail]').first().click();
      await expect(p.locator('[data-action=instanceBackupHistory]')).toHaveCount(role==='reader'?0:1);
      if(role!=='reader') {await p.locator('[data-action=instanceBackupHistory]').click();await h.ready();
        assert.deepEqual([h.lastQuery().node,h.lastQuery().target,h.lastQuery().uuid],[10,'default/same-name',UUID]);}
      result.assertions.push('Settings/agents/instance permission buttons and public entry checked; only fixed read-only auxiliary fixtures permitted');
    },{role});
    await test('09-preferences-save-sort-columns-refresh-and-account-isolation',async h=>{
      await h.load('nodes');const p=h.page;
      await preferences(h);await expect(p.locator('#instances th')).toHaveCount(2);
      await expect(p.locator('#instances th[data-column=identity]')).toBeVisible();
      await expect(p.locator('#instances tbody tr').first()).toContainText('another');
      await h.refreshDashboard();await expect(p.locator('#instances th')).toHaveCount(2);
      await p.reload();await expect(p.locator('#instances th')).toHaveCount(2);
      await expect(p.locator('[data-action=sort][data-id=cpu]')).toHaveAttribute('aria-label',/升序/);
      h.dash.administrator={username:'qa-second',superuser:false,permissions:[]};await h.refreshDashboard();
      await expect(p.locator('#instances th')).toHaveCount(8);
      await expect(p.locator('[data-action=sort][data-id=speed]')).toHaveAttribute('aria-pressed','true');
      await preferences(h,{sort:'disk',direction:'desc',columns:['identity','disk']});
      h.dash.administrator=admin('backup');await h.refreshDashboard();
      await expect(p.locator('#instances th[data-column=resources]')).toBeVisible();
      await expect(p.locator('#instances th[data-column=disk]')).toHaveCount(0);
      await p.locator('[data-action=sort][data-id=cpu]').click();await p.reload();
      await expect(p.locator('[data-action=sort][data-id=cpu]')).toHaveAttribute('aria-label',/降序/);
      await p.locator('[data-action=instanceDisplay]').click();await p.locator('[data-action=resetInstanceDisplay]').click();
      await p.reload();await expect(p.locator('#instances th')).toHaveCount(8);
      const storage=await p.evaluate(()=>({...localStorage}));
      assert.ok(Object.keys(storage).some(k=>k.endsWith(':qa-second')));
      assert.ok(!Object.keys(storage).some(k=>k.endsWith(':qa-backup')));
    });
    for(const width of [1440,768,390,320])await test('10-layout-'+width,async(h,result)=>{
      await h.load('nodes');result.geometry=[await geometry(h,'instances')];
      await preferences(h,{columns:['identity']});result.geometry.push(await geometry(h,'saved columns'));
      await h.nav('agents');await h.openHistory();result.geometry.push(await geometry(h,'history'));
      await h.page.locator('#backup-history-status').selectOption('succeeded');await h.ready();
      await h.cards.first().locator('[data-action=backupHistoryDetail]').click();
      result.geometry.push(await geometry(h,'artifact'));await h.closeModal();
      h.dash.administrator=admin('full');await h.refreshDashboard();await h.openHealth();
      result.geometry.push(await geometry(h,'health'));await backdrop(h);
    },{width});
    await test('11-timeline-final-success-readonly-no-new-requests',async(h,result)=>{
      const baseline=await openReceipt(h,receipt({timeline:timeline()})),p=h.page;
      await expect(p.locator('.remote-backup-summary > .annotation-heading')).toContainText('报告成功');
      assert.deepEqual(await p.locator('.remote-backup-stage b').allTextContents(),PHASE_LABELS);
      await expect(p.locator('.remote-backup-stage .badge')).toHaveText(Array(7).fill('已报告确认'));
      await expect(p.locator('.remote-backup-stage').nth(5)).toContainText('开始偏移：+5秒 · 阶段耗时：1秒');
      await expect(p.locator('.remote-backup-timeline')).toContainText('任务总耗时：7秒');
      await expect(p.locator('.remote-backup-timeline')).toContainText('不是实时阶段进度');
      await expect(p.locator('.remote-backup-timeline')).toContainText('上传确认不等于已验证可恢复');
      await expect(p.locator('.remote-backup-timeline')).toContainText('恢复原状态不等于当前仍在运行');
      await expect(p.locator('dialog [data-action=restoreOpen]')).toBeVisible();
      await expect(p.locator('dialog')).toContainText('默认不启动');
      await expect(p.locator('dialog')).not.toContainText('完整阶段进度尚未提供');
      await receiptReadonly(h,baseline);
      result.assertions.push('All seven reported confirmations; overall result and recovery caveats retained; no new requests or timers');
    });
    await test('12-timeline-partial-failure-skipped-not-attempted',async(h,result)=>{
      const value=timeline(),states=['confirmed','skipped','confirmed','failed','uncertain','not_attempted','skipped'];
      value.stages.forEach((stage,i)=>Object.assign(stage,{status:states[i]},states[i]==='not_attempted'?{started_ms:null,finished_ms:null}:{}));
      const baseline=await openReceipt(h,receipt({status:'uncertain',error:'needs_review',timeline:value}));
      const p=h.page;await expect(p.locator('.remote-backup-summary > .annotation-heading')).toContainText('结果不确定');
      await expect(p.locator('.remote-backup-stage .badge')).toHaveText(['已报告确认','已跳过','已报告确认','已报告失败','结果不确定','未尝试','已跳过']);
      await expect(p.locator('.remote-backup-stage').nth(5)).toContainText('开始偏移：未尝试 · 阶段耗时：—');
      await expect(p.locator('.control-error')).toContainText('备份可能已部分执行');
      await expect(p.locator('.remote-backup-artifact')).toHaveCount(0);
      const failed={version:1,duration_ms:0,stages:PHASES.map(phase=>({phase,
        status:phase==='preflight'?'failed':phase==='cleanup'?'skipped':'not_attempted',
        started_ms:['preflight','cleanup'].includes(phase)?0:null,finished_ms:['preflight','cleanup'].includes(phase)?0:null}))};
      await p.evaluate(row=>{document.querySelector('.remote-backup-summary').outerHTML=
        globalThis.__managementUiTest.remoteBackupSummary(row,{historical:true});},receipt({status:'failed',timeline:failed}));
      await expect(p.locator('.remote-backup-summary > .annotation-heading')).toContainText('报告失败');
      await expect(p.locator('.remote-backup-stage .badge')).toHaveText(['已报告失败','未尝试','未尝试','未尝试','未尝试','未尝试','已跳过']);
      await receiptReadonly(h,baseline);
      result.assertions.push('Uncertain partial failure and early overall failure remain visible; skipped cleanup and not-attempted upload are not inferred');
    });
    await test('13-timeline-absent-old-agent-and-malformed',async(h,result)=>{
      const baseline=await openReceipt(h,receipt({})),p=h.page;
      const absent=[{}, {timeline:null}, ...STATES.map(status=>({status})), {status:'future-status'}];
      for(const extra of absent) {
        await p.evaluate(row=>{document.querySelector('.remote-backup-summary').outerHTML=
          globalThis.__managementUiTest.remoteBackupSummary(row,{historical:true});},receipt(extra));
        await expect(p.locator('.remote-backup-stage .badge')).toHaveText(Array(7).fill('未知'));
        for(const text of ['尚未收到','尚未送达','旧版 Agent 未提供','字段缺失','不能由任务结果推断'])
          await expect(p.locator('.remote-backup-timeline')).toContainText(text);
      }
      const malformed=[false,[],{},'old-format', {...timeline(),version:2}, {...timeline(),version:true},
        {...timeline(),extra:XSS}, {...timeline(),stages:null},
        ...[-1,187200001,1.5,'7000',null,true,false].map(duration_ms=>({...timeline(),duration_ms})),
        {...timeline(),stages:timeline().stages.slice(1)}, {...timeline(),stages:[...timeline().stages,timeline().stages[0]]},
        {...timeline(),stages:timeline().stages.toReversed()}, {...timeline(),stages:timeline().stages.map(()=>null)}];
      for(const value of malformed) {
        await p.evaluate(row=>{document.querySelector('.remote-backup-summary').outerHTML=
          globalThis.__managementUiTest.remoteBackupSummary(row,{historical:true});},receipt({timeline:value}));
        await expect(p.locator('.remote-backup-stage .badge')).toHaveText(Array(7).fill('未知'));
        await expect(p.locator('.remote-backup-summary > .annotation-heading')).toContainText('报告成功');
        await expect(p.locator('.remote-backup-timeline')).toContainText('格式无效或版本不受支持');
      }
      for(const status of ['pending','claimed','expired','future-status','failed']) {
        await p.evaluate(row=>{document.querySelector('.remote-backup-summary').outerHTML=
          globalThis.__managementUiTest.remoteBackupSummary(row,{historical:true});},receipt({status,timeline:timeline()}));
        await expect(p.locator('.remote-backup-stage .badge')).toHaveText(Array(7).fill('未知'));
      }
      await receiptReadonly(h,baseline);result.assertions.push(`${absent.length} absent/legacy, ${malformed.length} malformed and five inconsistent outcome fixtures; no inference or requests`);
    });
    await test('14-timeline-invalid-stage-and-xss-safe-text',async(h,result)=>{
      const baseline=await openReceipt(h,receipt({timeline:timeline()})),p=h.page;
      const invalid=[{status:XSS+'" class="confirmed'}, {status:'__proto__'}, {status:{}}, {status:true},
        {status:'not_attempted'}, {status:'confirmed',started_ms:null,finished_ms:null},
        {started_ms:-1}, {started_ms:0.5}, {started_ms:'0'}, {started_ms:false}, {finished_ms:true}, {finished_ms:null}, {finished_ms:7001},
        {started_ms:1001,finished_ms:1000}, {status:'not_attempted',started_ms:null},
        {extra:XSS}, {phase:true}, {index:1,started_ms:500}, {index:1,started_ms:0,finished_ms:0},
        ...[0,6].map(index=>({index,status:'not_attempted',started_ms:null,finished_ms:null})),
        ...[0,2,3,5].map(index=>({index,status:'skipped'}))];
      for(const change of invalid) {
        const value=timeline(),{index=0,...fields}=change;Object.assign(value.stages[index],fields);
        await p.evaluate(row=>{document.querySelector('.remote-backup-summary').outerHTML=
          globalThis.__managementUiTest.remoteBackupSummary(row,{historical:true});},receipt({timeline:value}));
        await expect(p.locator('.remote-backup-stage .badge')).toHaveText(Array(7).fill('未知'));
        await expect(p.locator('.remote-backup-stage').nth(index)).toContainText('开始偏移：未知 · 阶段耗时：未知');
        await expect(p.locator('.remote-backup-timeline img,.remote-backup-timeline script,.remote-backup-timeline .confirmed')).toHaveCount(0);
        if(typeof fields.status==='string' && !['not_attempted','skipped','confirmed'].includes(fields.status))
          await expect(p.locator('.remote-backup-stage').nth(index)).toContainText(fields.status);
      }
      await receiptReadonly(h,baseline);result.assertions.push(`${invalid.length} invalid stage fixtures; raw statuses escaped and never used as class names`);
      const across=timeline();Object.assign(across.stages[1],{status:'not_attempted',started_ms:null,finished_ms:null});
      across.stages[2].started_ms=500;
      await p.evaluate(row=>{document.querySelector('.remote-backup-summary').outerHTML=
        globalThis.__managementUiTest.remoteBackupSummary(row,{historical:true});},receipt({status:'uncertain',timeline:across}));
      await expect(p.locator('.remote-backup-stage .badge')).toHaveText(Array(7).fill('未知'));
      const zero={version:1,duration_ms:0,stages:PHASES.map(phase=>
        ({phase,status:phase==='preflight'?'confirmed':'not_attempted',started_ms:phase==='preflight'?0:null,finished_ms:phase==='preflight'?0:null}))};
      for(const phase of ['stop','recovery','cleanup'])Object.assign(zero.stages[PHASES.indexOf(phase)],
        {status:'skipped',started_ms:0,finished_ms:0});
      await p.evaluate(row=>{document.querySelector('.remote-backup-summary').outerHTML=
        globalThis.__managementUiTest.remoteBackupSummary(row,{historical:true});},receipt({status:'uncertain',timeline:zero}));
      await expect(p.locator('.remote-backup-stage .badge')).toHaveText(['已报告确认','已跳过','未尝试','未尝试','已跳过','未尝试','已跳过']);
      await expect(p.locator('.remote-backup-timeline')).toContainText('任务总耗时：0秒');
      await receiptReadonly(h,baseline);
      result.assertions.push('Zero duration, null not-attempted times and all three permitted skipped phases accepted');
      const stopped=timeline();for(const index of [1,4])stopped.stages[index].status='skipped';
      await p.evaluate(row=>{document.querySelector('.remote-backup-summary').outerHTML=
        globalThis.__managementUiTest.remoteBackupSummary(row,{historical:true});},receipt({timeline:stopped}));
      await expect(p.locator('.remote-backup-stage .badge')).toHaveText(['已报告确认','已跳过','已报告确认','已报告确认','已跳过','已报告确认','已报告确认']);
      stopped.stages[4].status='confirmed';
      await p.evaluate(row=>{document.querySelector('.remote-backup-summary').outerHTML=
        globalThis.__managementUiTest.remoteBackupSummary(row,{historical:true});},receipt({timeline:stopped}));
      await expect(p.locator('.remote-backup-stage .badge')).toHaveText(Array(7).fill('未知'));
      await receiptReadonly(h,baseline);
      result.assertions.push('Successful stopped-instance skip pair accepted; mismatched stop/recovery pair rejected');
    });
    for(const width of [1440,320])await test('15-timeline-52h-layout-'+width,async(h,result)=>{
      const value=timeline();value.duration_ms=187200000;
      Object.assign(value.stages[5],{started_ms:86400000,finished_ms:187199999});
      Object.assign(value.stages[6],{started_ms:187199999,finished_ms:187200000});
      const baseline=await openReceipt(h,receipt({timeline:value})),p=h.page;
      await expect(p.locator('.remote-backup-timeline')).toContainText('任务总耗时：52小时');
      await expect(p.locator('.remote-backup-stage').last()).toContainText('开始偏移：+51小时 59分 59.999秒 · 阶段耗时：0.001秒');
      result.geometry=[await geometry(h,'52h receipt')];
      const long=structuredClone(value);long.stages[0].status='future-state-'+XSS.repeat(20);
      await p.evaluate(row=>{document.querySelector('.remote-backup-summary').outerHTML=
        globalThis.__managementUiTest.remoteBackupSummary(row,{historical:true});},receipt({timeline:long}));
      await expect(p.locator('.remote-backup-stage .badge').first()).toHaveText('未知');
      await expect(p.locator('.remote-backup-timeline img')).toHaveCount(0);
      result.geometry.push(await geometry(h,'long unknown safe text'));
      const overlap=structuredClone(value);overlap.stages[1].started_ms=500;
      const extra=structuredClone(value);extra.stages[2].extra=true;
      const wrongOrder=structuredClone(value);[wrongOrder.stages[1],wrongOrder.stages[2]]=[wrongOrder.stages[2],wrongOrder.stages[1]];
      for(const invalid of [overlap,extra,wrongOrder,{...value,duration_ms:true},{...value,extra:true}]) {
        await p.evaluate(row=>{document.querySelector('.remote-backup-summary').outerHTML=
          globalThis.__managementUiTest.remoteBackupSummary(row,{historical:true});},receipt({timeline:invalid}));
        await expect(p.locator('.remote-backup-stage .badge')).toHaveText(Array(7).fill('未知'));
        result.geometry.push(await geometry(h,'strict invalid receipt'));
      }
      await receiptReadonly(h,baseline);
      // Also exercise the existing live-instance summary path using the same metadata.
      await h.closeModal();h.dash.nodes[0].instances[0].remote_backup=receipt({timeline:value});
      await h.refreshDashboard();await h.nav('nodes');await p.locator('#instances button[data-action=detail]').first().click();
      await expect(p.locator('.remote-backup .remote-backup-stage')).toHaveCount(7);
      result.geometry.push(await geometry(h,'instance receipt'));
      await h.closeModal();await h.nav('agents');await h.openHistory();
      await h.cards.first().locator('[data-action=backupHistoryDetail]').click();
      await p.evaluate(()=>document.documentElement.dataset.theme='dark');
      result.geometry.push(await geometry(h,'dark 52h receipt'));
      assert.equal(baseline.apiRequests,2,'Only dashboard and explicit history read are needed');
      result.assertions.push('52h inclusive boundary, millisecond precision, historical and instance summaries, dark theme, no overflow');
    },{width});
  }finally{
    await browser.close();report.finished=new Date().toISOString();
    report.passed=report.cases.filter(c=>c.status==='passed').length;report.failed=report.cases.length-report.passed;
    report.sourceChangedDuringRun=[...SOURCES].filter(name=>sha(fs.readFileSync(path.join(ROOT,'frontend',name)))!==sourceHashes[name]);
    report.externalRequests=report.cases.flatMap(c=>c.violations).filter(v=>['external','websocket'].includes(v.kind)).length;
    report.javascriptErrors=report.cases.reduce((n,c)=>n+c.pageErrors.length,0);
    report.nonAllowlistedRequests=report.cases.flatMap(c=>c.violations).filter(v=>v.kind==='non-allowlisted-api');
    report.fulfilledMutationRequests=0;
    fs.writeFileSync(path.join(OUTPUT,'report.json'),JSON.stringify(report,null,2)+'\n');
    const lines=[`# Management UI Chrome regression`, ``,`${report.passed} passed; ${report.failed} failed. Chrome ${report.browserVersion}.`,
      `External requests: ${report.externalRequests}; JavaScript errors: ${report.javascriptErrors}; fulfilled mutations: 0.`, '',
      ...report.cases.map(c=>`- ${c.status.toUpperCase()} ${c.name}${c.error?'\n\n```text\n'+c.error+'\n```\n':''}`)];
    fs.writeFileSync(path.join(OUTPUT,'report.md'),lines.join('\n')+'\n');
    console.log(`RESULT ${report.passed} passed, ${report.failed} failed; report: .local/management-ui/report.json`);
    if(report.failed||report.sourceChangedDuringRun.length)process.exitCode=1;
  }
}
main().catch(e=>{console.error(e.stack||String(e));process.exitCode=1;});
