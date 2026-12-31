#!/usr/bin/env node
'use strict';

// Offline: node tools/data_ui_test.cjs. Add --browser with Playwright on NODE_PATH
// for real-browser checks. All requests are synthetic; no files are generated.
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const ROOT = path.resolve(__dirname, '..');
const source = fs.readFileSync(path.join(ROOT, 'frontend/data.js'), 'utf8');
const NOW = 2000000000;
const ORIGIN = 'http://data.test';
const XSS = '<img src=x onerror="globalThis.__xss=1">';
const deferred = () => { let resolve; const promise = new Promise(r => {resolve = r;}); return {promise,resolve}; };
const globalPolicy = () => ({raw_hours:24,trend_days:30,event_days:30,logs_days:30,operations_days:90});
const datetime = ts => new Date(ts*1000).toISOString().slice(0,19).replace(/:00$/, '');
const previewValue = (scope, token = 'opaque-token') => {
  const start = scope.start ?? 0, before = scope.before ?? NOW;
  return {...scope,start,before,counts:scope.mode === 'logs' ? {logs:2,operations:3} : {samples:2,events:1},
    first:Math.max(start,before-100),last:before-1,token,
    ...(scope.mode === 'orphans' ? {skipped:[{node:11,reason:'旧 Agent 未标明完整盘点 / 离线或采样过期 '+XSS}]} : {})};
};

async function pure() {
  const m = await import('data:text/javascript;base64,'+Buffer.from(source).toString('base64'));
  const scope = {mode:'history',node:0,before:null}, value = previewValue(scope);
  assert.equal(m.validateDataPreview(value,scope),value);
  const request = m.dataCleanRequest({...value,skipped:[{node:11,reason:'offline'}],futureMetadata:'ignored'},'清除历史');
  assert.deepEqual(Object.keys(request).sort(),['mode','node','start','before','counts','token','confirm'].sort());
  assert.deepEqual(request,{mode:'history',node:0,start:0,before:NOW,counts:{samples:2,events:1},token:'opaque-token',confirm:'清除历史'});
  assert.notEqual(request.counts,value.counts);
  assert.throws(()=>m.dataCleanRequest(value,' 清除历史'));
  for (const patch of [{mode:'logs'},{node:1},{before:NaN},{before:null},{before:0},{start:-1},{start:undefined},
    {start:'0'},{start:1},{counts:{samples:-1}},
    {counts:{samples:1.5}},{counts:[]},{counts:{a:Number.MAX_SAFE_INTEGER,b:1}},
    {first:NOW,last:NOW-1},{token:''},{skipped:[{node:0,reason:'invalid'}]}])
    assert.throws(()=>m.validateDataPreview({...value,...patch},scope));
  const bounded = {...scope,start:NOW-200,before:NOW};
  const tightened = previewValue({...bounded,before:NOW-40});
  assert.equal(m.validateDataPreview(tightened,bounded),tightened);
  assert.equal(m.dataCleanRequest(tightened,'清除历史').before,NOW-40);
  assert.equal(m.dataCleanRequest(tightened,'清除历史').start,bounded.start);
  for (const patch of [{before:NOW+1},{before:bounded.start},{start:bounded.start-1},{start:bounded.start+1}])
    assert.throws(()=>m.validateDataPreview({...tightened,...patch},bounded));
  assert.throws(()=>m.validateDataPreview(previewValue({mode:'logs',node:10,before:null}),{mode:'logs',node:10,before:null}));
  m.validateDataPreview(previewValue({mode:'orphans',node:0,before:null}),{mode:'orphans',node:0,before:null});
  console.log('PASS pure preview validation and exact cleanup contract');
}

function dashboard(role) {
  const instance = {project:'default',name:'same-name',uuid:'11111111-1111-4111-8111-111111111111',status:'Running',
    ban:false,ips:[],cpu:0,memory:0,memory_total:1024,disk:0,disk_total:1024,tcp:0,udp:0,rx:0,tx:0,rx_rate:0,tx_rate:0};
  const node = id => ({id,name:id === 10 ? 'Data node A' : 'Offline node '+XSS,revision:'revision-1',sampled:NOW,seen:NOW,
    online:id === 10,interval:15,version:'test',instances:[instance],abuse_cases:[],
    host:{mode:'native',cpu:0,cores:2,memory:0,memory_total:1024,disk:0,disk_total:1024,rx_rate:0,tx_rate:0}});
  return {version:'test',ts:NOW,demo:false,active:0,unacked:0,
    administrator:{username:'qa',superuser:role === 'root',permissions:role === 'none' ? [] : role === 'settings' ? ['settings'] : ['data']},
    settings:{...globalPolicy(),backup_hours:0},services:{},nodes:[node(10),node(11)],logs:[],reports:[],events:[],trend:[],hourly:[],pending:[]};
}
const inventory = () => ({generated_at:NOW,engine:'SQLite',physical_bytes:4096,logical_bytes:1024,
  tables:[{table:'samples '+XSS,rows:3,logical_bytes:1000}],
  nodes:[{node:10,name:'Data node A',rows:3,logical_bytes:1000,tables:[{table:'samples',rows:3,logical_bytes:1000}]},
    {node:99,name:null,rows:2,logical_bytes:24,tables:[{table:'samples',rows:2,logical_bytes:24}]}],
  unassigned:{rows:0,logical_bytes:24},estimate_note:'估算逻辑数据，并非精确物理占用'});

async function browserTests() {
  const {chromium} = require('playwright'), {expect} = require('playwright/test');
  const browser = await chromium.launch({headless:true,channel:process.env.IA_TEST_CHANNEL || 'chrome',
    args:['--disable-background-networking','--disable-component-update','--disable-sync','--no-first-run']});
  let tests = 0;
  async function run(name, role, work, width = 1000, hash = 'data', timezoneId = 'UTC') {
    const context = await browser.newContext({viewport:{width,height:1000},locale:'zh-CN',timezoneId,serviceWorkers:'block'});
    const h = {dash:dashboard(role),retention:{global:globalPolicy(),nodes:[],cadence_seconds:30},requests:[],errors:[],queue:[],gates:[],closing:false};
    h.enqueue = (endpoint, extra = {}) => {
      const call = {endpoint,...extra,started:deferred(),done:deferred()};
      if (extra.delay) { call.gate = deferred(); h.gates.push(call.gate); }
      h.queue.push(call); return call;
    };
    let token = 0;
    await context.route('**/*',async route => {
      const req = route.request(), url = new URL(req.url());
      try {
        assert.equal(url.origin,ORIGIN,'Unexpected external request');
        if (!url.pathname.startsWith('/api/v1/')) {
          const file = url.pathname === '/' ? 'index.html' : url.pathname.slice(1);
          if (file === 'favicon.ico') return await route.fulfill({status:204});
          assert.ok(['index.html','app.js','api.js','data.js','backups.js','management.js','preferences.js','style.css','version.js'].includes(file));
          let body = fs.readFileSync(path.join(ROOT,'frontend',file),'utf8');
          if (file === 'app.js') body += '\n;globalThis.__dataUiTest={refresh};';
          return await route.fulfill({body,contentType:file.endsWith('.js') ? 'application/javascript' : file.endsWith('.css') ? 'text/css' : 'text/html'});
        }
        const endpoint = url.pathname.slice('/api/v1/'.length);
        if (endpoint === 'dashboard') {
          assert.equal(req.method(),'GET'); h.requests.push({endpoint});
          return await route.fulfill({json:structuredClone(h.dash)});
        }
        if (endpoint === 'integrations') return await route.fulfill({json:{ai:{AI_ENABLED:false,has_secret:false}}});
        assert.ok(['data/inventory','data/retention','data/preview','data/clean','data/policy'].includes(endpoint),'Unexpected API '+endpoint);
        assert.equal(req.method(),'POST'); assert.equal(req.headers()['x-audit'],'1');
        const query = req.postDataJSON(); h.requests.push({endpoint,query});
        if (['data/inventory','data/retention'].includes(endpoint)) assert.deepEqual(query,{});
        if (endpoint === 'data/preview') {
          assert.deepEqual(Object.keys(query).sort(),Object.hasOwn(query,'start') ? ['before','mode','node','start'] : ['before','mode','node']);
          if (Object.hasOwn(query,'start')) assert.ok(Number.isSafeInteger(query.start) && query.start >= 0);
          assert.ok(query.before === null || Number.isSafeInteger(query.before));
          if (query.mode === 'logs') { assert.equal(h.dash.administrator.superuser,true); assert.equal(query.node,0); }
        }
        if (endpoint === 'data/clean') {
          assert.deepEqual(Object.keys(query).sort(),['before','confirm','counts','mode','node','start','token']);
          assert.ok(Number.isSafeInteger(query.start) && query.start >= 0 && query.start < query.before);
          assert.equal(query.confirm,'清除历史');
          if (query.mode === 'logs') { assert.equal(h.dash.administrator.superuser,true); assert.equal(query.node,0); }
        }
        if (endpoint === 'data/policy') {
          assert.equal(query.confirm,'保存清理策略');
          const keys = query.action === 'global' ? ['action','confirm','cleanup_minute',...Object.keys(globalPolicy())] :
            query.action === 'node' ? ['action','confirm','node','node_revision','raw_hours','trend_days','event_days','cleanup_minute'] : ['action','confirm','node','node_revision'];
          assert.deepEqual(Object.keys(query).sort(),keys.sort());
          if (query.action !== 'inherit') assert.ok(Number.isInteger(query.cleanup_minute) && query.cleanup_minute >= -1 && query.cleanup_minute < 1440);
          if (query.action === 'global') assert.equal(h.dash.administrator.superuser,true);
          else assert.equal(query.node_revision,h.dash.nodes.find(n=>n.id === query.node).revision);
        }
        const index = h.queue.findIndex(c=>c.endpoint === endpoint), call = index < 0 ? {started:deferred(),done:deferred()} : h.queue.splice(index,1)[0];
        call.query = query;
        let body = Object.hasOwn(call,'body') ? call.body : (endpoint === 'data/inventory' ? inventory() : endpoint === 'data/retention' ? h.retention :
          endpoint === 'data/preview' ? previewValue(query,'opaque-'+(++token)) : {ok:true});
        body = structuredClone(body); call.started.resolve(query);
        if (call.gate) await call.gate.promise;
        if (!call.status && endpoint === 'data/policy') {
          if (query.action === 'global') for (const key of [...Object.keys(globalPolicy()),'cleanup_minute']) h.retention.global[key] = query[key];
          else {
            h.retention.nodes = h.retention.nodes.filter(n=>n.node !== query.node);
            if (query.action === 'node') h.retention.nodes.push({node:query.node,raw_hours:query.raw_hours,trend_days:query.trend_days,event_days:query.event_days,cleanup_minute:query.cleanup_minute});
          }
        }
        if (!h.closing) await route.fulfill({status:call.status || 200,contentType:'application/json',
          body:JSON.stringify(call.status ? {error:'数据已变化，请重新预览或载入'} : body)});
        call.done.resolve();
      } catch (error) {
        if (!h.closing) h.errors.push(error.stack || String(error));
        await route.abort().catch(()=>{});
      }
    });
    const p = h.page = await context.newPage(); p.setDefaultTimeout(6000);
    p.on('pageerror',e=>h.errors.push(e.message));
    h.calls = endpoint => h.requests.filter(r=>r.endpoint === endpoint);
    h.refresh = () => p.evaluate(()=>globalThis.__dataUiTest.refresh());
    h.preview = async (mode = 'history') => {
      await p.locator('#data-preview-form [name=mode]').selectOption(mode);
      await p.locator('#data-preview-form button').click();
      await expect(p.locator('#data-clean-form')).toBeVisible();
    };
    try {
      await p.goto(ORIGIN+'/#'+hash);
      await expect(p.locator('#title')).toHaveText(hash === 'data' && role !== 'none' && role !== 'settings' ? '数据与清理' : hash === 'settings' ? '系统设置' : '总览');
      if (hash === 'data' && !['none','settings'].includes(role)) await expect(p.locator('#data-node-policy-form')).toBeVisible();
      await work(h);
      assert.deepEqual(h.errors,[]); tests++; console.log('PASS',name);
    } finally {
      h.closing = true; h.gates.forEach(g=>g.resolve()); await context.close();
    }
  }
  try {
    await run('settings entry, mobile layout, escaped inventory, no automatic writes','data',async h => {
      const p=h.page;
      await p.locator('[data-action=purge]').click();
      await expect(p).toHaveURL(/#data$/);
      await expect(p.locator('#data-inventory')).toContainText('4 KiB');
      await expect(p.locator('.data-notes')).not.toContainText(/重置|取消尚未下发|解封/);
      await expect(p.locator('#data-global-policy-form')).toHaveCount(0);
      assert.deepEqual(await p.locator('#data-preview-form [name=mode] option').evaluateAll(es=>es.map(e=>e.value)),['history','orphans']);
      assert.equal(h.calls('data/clean').length+h.calls('data/policy').length,0);
      assert.equal(await p.evaluate(()=>globalThis.__xss),undefined);
      assert.equal(await p.evaluate(()=>document.documentElement.scrollWidth <= innerWidth),true);
      await p.locator('#theme').click();
      assert.equal(await p.evaluate(()=>document.documentElement.dataset.theme),'dark');
    },320,'settings');
    await run('polling preserves cutoff, confirmation, and policy drafts','root',async h => {
      const p=h.page;
      await p.clock.install();
      await p.locator('#data-preview-form [name=before]').fill('2030-01-02T03:04:05');
      await h.preview();
      await p.locator('#data-clean-form input').fill('清除');
      await p.locator('#data-global-policy-form [name=raw_hours]').fill('48');
      await p.locator('#data-node-policy-form [name=event_days]').fill('60');
      await p.locator('#data-node-policy-form [name=confirm]').fill('保存');
      await p.locator('#title').click();
      const inventories=h.calls('data/inventory').length;
      const dashboards=h.calls('dashboard').length;
      await p.clock.fastForward(5001);
      await expect.poll(()=>h.calls('dashboard').length).toBeGreaterThan(dashboards);
      await h.refresh();
      await expect(p.locator('#data-preview-form [name=before]')).toHaveValue('2030-01-02T03:04:05');
      await expect(p.locator('#data-clean-form input')).toHaveValue('清除');
      await expect(p.locator('#data-global-policy-form [name=raw_hours]')).toHaveValue('48');
      await expect(p.locator('#data-node-policy-form [name=event_days]')).toHaveValue('60');
      await expect(p.locator('#data-node-policy-form [name=confirm]')).toHaveValue('保存');
      assert.equal(h.calls('data/inventory').length,inventories);
      assert.equal(h.calls('data/preview').at(-1).query.before,Date.parse('2030-01-02T03:04:05Z')/1000);
    });
    await run('budgeted inventory nulls remain unknown and long notes collapse','data',async h => {
      const p=h.page, body=inventory();
      body.physical_bytes=null; body.logical_bytes=null;
      body.tables[0].rows=null; body.tables[0].logical_bytes=null;
      body.nodes[0].rows=null; body.nodes[0].logical_bytes=null; body.nodes[0].tables=null;
      body.unassigned={rows:null,logical_bytes:null};
      body.estimate_note=('统计预算有限，部分结果未取得。'+XSS+'\n').repeat(60);
      const call=h.enqueue('data/inventory',{body});
      await p.locator('[data-action=dataRefresh]').click(); await call.done.promise;
      await expect(p.locator('.data-metrics strong').nth(0)).toHaveText('—');
      await expect(p.locator('.data-metrics strong').nth(1)).toHaveText('—');
      await expect(p.locator('.data-metrics strong').nth(2)).toHaveText('— 条');
      await expect(p.locator('#data-inventory table td').nth(1)).toHaveText('—');
      await expect(p.locator('#data-inventory table td').nth(2)).toHaveText('—');
      await expect(p.locator('.data-estimate-note')).toHaveJSProperty('open',false);
      await p.locator('.data-estimate-note summary').click();
      await expect(p.locator('.data-estimate-note p')).toHaveText(body.estimate_note.trim());
      assert.equal(await p.evaluate(()=>globalThis.__xss),undefined);
      const unavailable=h.enqueue('data/inventory',{body:null});
      await p.locator('[data-action=dataRefresh]').click(); await unavailable.done.promise;
      await expect(p.locator('#data-inventory')).toContainText('—（占用统计暂不可用');
    },320);
    await run('scope changes discard delayed preview; orphans display skipped nodes','data',async h => {
      const p=h.page, old=h.enqueue('data/preview',{delay:true});
      await p.locator('#data-preview-form button').click(); await old.started.promise;
      await h.preview('orphans');
      await expect(p.locator('.data-skipped')).toContainText('旧 Agent 未标明完整盘点');
      await expect(p.locator('#data-mode-note')).toContainText('同名重建');
      old.gate.resolve(); await old.done.promise;
      await expect(p.locator('#data-preview-result')).toContainText('孤立 target');
      assert.equal(await p.evaluate(()=>globalThis.__xss),undefined);
      await p.locator('#data-preview-form [name=node]').selectOption('10');
      await expect(p.locator('#data-clean-form')).toHaveCount(0);
    });
    await run('revoked inventory nodes can be targeted only in history', 'data', async h => {
      const p=h.page, form=p.locator('#data-preview-form'), node=form.locator('[name=node]');
      await expect(p.locator('#data-inventory')).toContainText('#99 · 已撤销节点');
      await expect(p.locator('#data-node-policy-form [name=node] option[value="99"]')).toHaveCount(0);
      await node.selectOption('99'); await h.preview();
      await expect(p.locator('#data-preview-result')).toContainText('#99 · 已撤销节点');
      assert.deepEqual(h.calls('data/preview').at(-1).query,{mode:'history',node:99,before:null});
      await form.locator('[name=mode]').selectOption('orphans');
      await expect(node).toHaveValue('');
      await expect(node.locator('option[value="99"]')).toHaveCount(0);
      await expect(p.locator('#data-clean-form')).toHaveCount(0);
      await form.locator('button').click();
      assert.equal(h.calls('data/preview').length,1,'Do not fall back to all nodes');
      await form.locator('[name=mode]').selectOption('history');
      await node.selectOption('99'); await h.preview();
      await p.locator('#data-clean-form input').fill('清除历史');
      await p.locator('#data-clean-form button').click();
      await expect(p.locator('#data-clean-status')).toContainText('清理完成');
      assert.equal(h.calls('data/clean').at(-1).query.node,99);
    });
    await run('explicit signed bounds, reversed dates, and stale start edits', 'data', async h => {
      const p=h.page, form=p.locator('#data-preview-form'), start=form.locator('[name=start]'), before=form.locator('[name=before]');
      const scope={mode:'orphans',node:0,start:NOW-200,before:NOW};
      await form.locator('[name=mode]').selectOption('orphans');
      await expect(p.locator('#data-mode-note')).toContainText('每个节点仅清理其采样点之前');
      await before.fill(datetime(scope.before)); await start.fill(datetime(scope.before));
      await form.locator('button').click();
      await expect(p.locator('#data-clean-status')).toContainText('起始时间须早于截止时间');
      assert.equal(h.calls('data/preview').length,0);
      await start.fill(datetime(scope.start));
      await h.preview('orphans');
      assert.deepEqual(h.calls('data/preview').at(-1).query,scope);
      await expect(p.locator('#data-preview-result')).toContainText('起始（含）：');
      await expect(p.locator('#data-preview-result')).not.toContainText('主控已收紧');
      await start.fill(datetime(scope.start+10));
      await expect(p.locator('#data-clean-form')).toHaveCount(0);
      await start.fill(datetime(scope.start));
      const widened=h.enqueue('data/preview',{body:previewValue({...scope,before:NOW+1})});
      await form.locator('button').click(); await widened.done.promise;
      await expect(p.locator('#data-clean-status')).toContainText('范围不符');
      await expect(p.locator('#data-clean-form')).toHaveCount(0);
      const narrowed={...scope,before:NOW-40};
      h.enqueue('data/preview',{body:previewValue(narrowed,'narrowed')});
      await h.preview('orphans');
      await expect(p.locator('#data-preview-result')).toContainText('主控已收紧');
      await p.locator('#data-clean-form input').fill('清除');
      await p.locator('#data-clean-form button').click();
      assert.equal(h.calls('data/clean').length,0);
      await p.locator('#data-clean-form input').fill('清除历史');
      await p.locator('#data-clean-form button').click();
      await expect(p.locator('#data-clean-status')).toContainText('清理完成');
      assert.deepEqual(h.calls('data/clean').at(-1).query,{...narrowed,counts:{samples:2,events:1},token:'narrowed',confirm:'清除历史'});
    });
    await run('cleanup exact fields, duplicate prevention, conflict invalidation','data',async h => {
      const p=h.page; await h.preview();
      await p.locator('#data-clean-form input').fill('清除历史');
      const conflict=h.enqueue('data/clean',{delay:true,status:409});
      await p.locator('#data-clean-form button').click(); await conflict.started.promise;
      await p.locator('#data-clean-form').dispatchEvent('submit');
      assert.equal(h.calls('data/clean').length,1);
      conflict.gate.resolve(); await conflict.done.promise;
      await expect(p.locator('#data-clean-form')).toHaveCount(0);
      await expect(p.locator('#data-clean-status')).toContainText('重新预览');
      await h.preview();
      await p.locator('#data-clean-form input').fill('清除历史');
      await p.locator('#data-clean-form button').click();
      await expect(p.locator('#data-clean-status')).toContainText('清理完成');
      assert.equal(h.calls('data/clean').length,2);
      assert.equal(h.calls('data/clean').at(-1).query.start,0);
      await expect(p.locator('#data-clean-status')).not.toContainText(/重置|解封/);
      assert.notEqual(h.calls('data/clean')[0].query.token,h.calls('data/clean')[1].query.token);
    });
    await run('expired preview is not submitted','data',async h => {
      const p=h.page; await p.clock.install(); await h.preview();
      await p.clock.fastForward(300001);
      await p.locator('#data-clean-form input').fill('清除历史');
      await p.locator('#data-clean-form button').click();
      await expect(p.locator('#data-clean-status')).toContainText('过期');
      assert.equal(h.calls('data/clean').length,0);
    });
    await run('logs root-only node zero and exact cleanup','root',async h => {
      const p=h.page;
      await p.locator('#data-preview-form [name=node]').selectOption('10');
      await h.preview('logs');
      await expect(p.locator('#data-preview-form [name=node]')).toBeDisabled();
      assert.equal(h.calls('data/preview').at(-1).query.node,0);
      await p.locator('#data-clean-form input').fill('清除历史');
      await p.locator('#data-clean-form button').click();
      await expect(p.locator('#data-clean-status')).toContainText('清理完成');
      assert.equal(h.calls('data/clean')[0].query.mode,'logs');
    });
    await run('global, node override, inherit, and stale revision','root',async h => {
      const p=h.page;
      const global=p.locator('#data-global-policy-form');
      await global.locator('[name=raw_hours]').fill('48'); await global.locator('[name=confirm]').fill('保存清理策略');
      await global.locator('button[type=submit]').click();
      await expect(p.locator('#data-policy-status')).toContainText('已保存');
      assert.equal(h.calls('data/policy').at(-1).query.raw_hours,48);
      assert.equal(h.calls('data/policy').at(-1).query.cleanup_minute,-1);
      let node=p.locator('#data-node-policy-form');
      await node.locator('[name=event_days]').fill('60'); await node.locator('[name=confirm]').fill('保存清理策略');
      h.dash.nodes[0].revision='revision-2'; await h.refresh();
      await expect(node.locator('[name=event_days]')).toBeDisabled();
      assert.equal(h.calls('data/policy').length,1);
      await p.locator('[data-action=dataNodeReload]').click();
      await expect(node.locator('[name=event_days]')).toBeEnabled();
      await node.locator('[name=event_days]').fill('60'); await node.locator('[name=confirm]').fill('保存清理策略');
      await node.locator('button[value=node]').click();
      await expect(p.locator('#data-policy-status')).toContainText('已保存');
      assert.equal(h.calls('data/policy').at(-1).query.node_revision,'revision-2');
      await node.locator('[name=confirm]').fill('保存清理策略'); await node.locator('button[value=inherit]').click();
      await expect(p.locator('#data-node-policy-note')).toContainText('当前继承全局');
      assert.equal(h.calls('data/policy').at(-1).query.action,'inherit');
    });
    await run('UTC retention schedules round-trip and node inherits global', 'root', async h => {
      const p=h.page, global=p.locator('#data-global-policy-form'), node=p.locator('#data-node-policy-form');
      const schedule=form=>form.locator('[name=cleanup_schedule]'), time=form=>form.locator('[name=cleanup_time]');
      const confirm=form=>form.locator('[name=confirm]').fill('保存清理策略');
      await expect(p.locator('#data-retention')).toContainText('主控同日重启不会重复执行');
      await expect(schedule(global)).toHaveValue('continuous'); // Old fixture omits cleanup_minute.
      await expect(time(global)).toBeHidden();
      await schedule(global).selectOption('daily');
      await expect(time(global)).toBeVisible();
      await confirm(global); await global.locator('button[type=submit]').click();
      assert.equal(h.calls('data/policy').length,0);
      await time(global).fill('23:59'); await global.locator('button[type=submit]').click();
      await expect(p.locator('#data-policy-status')).toContainText('已保存');
      assert.equal(h.calls('data/policy').at(-1).query.cleanup_minute,1439);
      await expect(schedule(node)).toHaveValue('daily'); await expect(time(node)).toHaveValue('23:59');
      await time(node).fill('00:00'); await confirm(node); await node.locator('button[value=node]').click();
      await expect(p.locator('#data-policy-status')).toContainText('已保存');
      assert.equal(h.calls('data/policy').at(-1).query.cleanup_minute,0);
      await expect(time(node)).toHaveValue('00:00'); await expect(time(global)).toHaveValue('23:59');
      await schedule(node).selectOption('continuous');
      await expect(time(node)).toBeHidden();
      await confirm(node); await node.locator('button[value=node]').click();
      await expect(p.locator('#data-policy-status')).toContainText('已保存');
      assert.equal(h.calls('data/policy').at(-1).query.cleanup_minute,-1);
      await schedule(node).selectOption('daily');
      await expect(time(node)).toHaveValue('');
      await confirm(node); await node.locator('button[value=inherit]').click();
      await expect(p.locator('#data-node-policy-note')).toContainText('当前继承全局');
      assert.equal(h.calls('data/policy').at(-1).query.action,'inherit');
      assert.equal(Object.hasOwn(h.calls('data/policy').at(-1).query,'cleanup_minute'),false);
      await expect(time(node)).toHaveValue('23:59');
    },320,'data','Asia/Shanghai');
    await run('latest inventory wins and navigation discards old requests','data',async h => {
      const p=h.page, old=h.enqueue('data/inventory',{delay:true,body:{...inventory(),engine:'STALE'}});
      await p.locator('[data-action=dataRefresh]').click(); await old.started.promise;
      const fresh=h.enqueue('data/inventory',{body:{...inventory(),engine:'LATEST'}});
      await p.locator('[data-action=dataRefresh]').click(); await fresh.done.promise;
      old.gate.resolve(); await old.done.promise;
      await expect(p.locator('#data-inventory')).toContainText('LATEST');
      await expect(p.locator('#data-inventory')).not.toContainText('STALE');
      const oldPreview=h.enqueue('data/preview',{delay:true});
      await p.locator('#data-preview-form button').click(); await oldPreview.started.promise;
      await p.locator('nav [data-id=overview]').click();
      await p.locator('nav [data-id=data]').click();
      await expect(p.locator('#data-node-policy-form')).toBeVisible();
      oldPreview.gate.resolve(); await oldPreview.done.promise;
      await expect(p.locator('#data-clean-form')).toHaveCount(0);
    });
    await run('permission downgrade removes privileged forms and stale responses','root',async h => {
      const p=h.page, old=h.enqueue('data/preview',{delay:true});
      await p.locator('#data-preview-form [name=mode]').selectOption('logs');
      await p.locator('#data-preview-form button').click(); await old.started.promise;
      h.dash.administrator.superuser=false; await h.refresh();
      await expect(p.locator('#data-global-policy-form')).toHaveCount(0);
      old.gate.resolve(); await old.done.promise;
      await expect(p.locator('#data-clean-form')).toHaveCount(0);
      await p.locator('#data-preview-form [name=mode]').evaluate(e=>{const o=document.createElement('option');o.value='logs';e.append(o);e.value='logs';});
      await p.locator('#data-preview-form button').click();
      await expect(p.locator('#data-clean-status')).toContainText('仅全权管理员');
      assert.equal(h.calls('data/preview').length,1);
      h.dash.administrator.permissions=[]; await h.refresh();
      await expect(p.locator('#data-page')).toHaveCount(0);
      await expect(p.locator('nav [data-id=data]')).toHaveCount(0);
      await p.evaluate(()=>{location.hash='data';});
      await expect(p).toHaveURL(/#overview$/);
    });
    await run('without data permission direct hash and forged delegated page blocked','none',async h => {
      const p=h.page;
      await expect(p.locator('nav [data-id=data]')).toHaveCount(0);
      await p.evaluate(()=>{const b=document.createElement('button');b.dataset.action='page';b.dataset.id='data';document.body.append(b);b.click();b.remove();});
      await expect(p.locator('#data-page')).toHaveCount(0);
      assert.equal(h.requests.filter(r=>r.endpoint.startsWith('data/')).length,0);
    });
    await run('settings permission has no global retention editor','settings',async h => {
      await expect(h.page.locator('#config [name=raw_hours]')).toHaveCount(0);
      await expect(h.page.locator('#config [name=trend_days]')).toHaveCount(0);
      await expect(h.page.locator('[data-action=purge]')).toHaveCount(0);
    },1000,'settings');
    console.log(`PASS ${tests} synthetic browser scenarios`);
  } finally { await browser.close(); }
}

pure().then(()=>process.argv.includes('--browser') ? browserTests() : undefined).catch(error=>{console.error(error.stack || error);process.exitCode=1;});
