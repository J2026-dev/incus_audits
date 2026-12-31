#!/usr/bin/env node
'use strict';

// node tools/downsample_ui_test.cjs [--browser]. All traffic stays in Playwright routes.
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const read = name => fs.readFileSync(path.join(__dirname, '../frontend', name), 'utf8');
const ORIGIN = 'http://downsample.test', NOW = 2000000000, CONFIRM = '保存降采样策略';
const LIST = 'data/downsample', PREVIEW = LIST + '/preview', SAVE = LIST + '/save';
const policy = (after_hours, bucket_minutes) => ({after_hours, bucket_minutes});
const listing = () => ({global:policy(8, 15), nodes:[{node:11, ...policy(0, 5)}], cadence_seconds:30,
  runs:['running','idle','error'].map((status,i) => ({node:10+i, updated:NOW, status, raw_rows:12000, rollup_rows:500, saved_bytes:2048}))});
const dashboard = () => ({ts:NOW, version:'test', demo:false, active:0, unacked:0,
  administrator:{username:'qa', superuser:true, permissions:['data']}, settings:{raw_hours:24, trend_days:30},
  nodes:[10,11,12].map(id => ({id, name:id === 11 ? '离线<img src=x onerror="window.xss=1">' : '主机'+id,
    revision:'fallback-'+id, ...(id === 10 ? {management_revision:'management-A'} : {}), instances:[], seen:NOW, online:false})),
  logs:[], reports:[], events:[], hourly:[], trend:[], pending:[], services:{}});
const preview = (request, global) => ({node:request.node, ...(request.action === 'inherit' ? global : policy(request.after_hours,request.bucket_minutes)),
  token:'scope-token', affected_nodes:request.node ? 1 : 2, inactive_nodes:request.node ? 0 : 1, eligible_rows:100000, truncated:true});

async function pure() {
  const {validateDownsampleListing:list, validateDownsamplePreview:check} = await import('data:text/javascript;base64,'+Buffer.from(read('data.js')).toString('base64'));
  const data = listing(), run = data.runs[0], request = {node:10, action:'set', ...policy(335,60)}, result = preview(request);
  assert.equal(list(data), data);
  for (const patch of [{global:policy(-1,5)},{global:policy(336,5)},{global:policy(1.5,5)},{global:policy(1,30)},
    {nodes:[...data.nodes,...data.nodes]},{nodes:[{node:0,...policy(1,5)}]},{runs:null},{cadence_seconds:0},
    ...[{status:'unknown'},{updated:'0'},{saved_bytes:-1},{raw_rows:1.5},{rollup_rows:null}].map(change=>({runs:[{...run,...change}]}))])
    assert.throws(()=>list({...data,...patch}));
  assert.equal(check(result,request), result);
  for (const patch of [{node:0},{after_hours:1},{bucket_minutes:5},{affected_nodes:null},{inactive_nodes:-1},{inactive_nodes:2},
    {eligible_rows:Number.MAX_SAFE_INTEGER+1},{truncated:1},{token:''},{token:undefined}]) assert.throws(()=>check({...result,...patch},request));
  assert.throws(()=>check(result,{node:10,action:'inherit'},data.global));
  console.log('PASS listing and preview validation');
}

async function browserTests() {
  const {chromium} = require('playwright'), {expect} = require('playwright/test');
  const browser = await chromium.launch({headless:true, channel:process.env.IA_TEST_CHANNEL || 'chrome',
    args:['--disable-background-networking','--disable-component-update','--disable-sync','--no-first-run']});
  let total = 0;
  async function run(name, test, {width=1000, root=true, demo=false}={}) {
    const ctx = await browser.newContext({viewport:{width,height:900}, locale:'zh-CN', serviceWorkers:'block'});
    const p = await ctx.newPage(), errors = [], calls = [], queue = [], pending = [];
    const dash = dashboard(), data = listing();
    dash.administrator.superuser = root; dash.demo = demo;
    p.setDefaultTimeout(5000);
    p.on('pageerror', e => errors.push(e.message));
    function enqueue(endpoint, body, status=200, hold=false) {
      const item = {endpoint, body, status};
      if (hold) {
        item.gate = new Promise(resolve => { item.release = resolve; });
        pending.push(item);
      }
      queue.push(item);
      return async () => {
        item.release();
        await expect.poll(()=>item.done).toBe(true);
        await p.evaluate(()=>new Promise(requestAnimationFrame));
      };
    }
    await ctx.route('**/*', async route => {
      const req = route.request(), url = new URL(req.url());
      try {
        assert.equal(url.origin, ORIGIN);
        if (!url.pathname.startsWith('/api/v1/')) {
          const file = url.pathname.slice(1) || 'index.html';
          if (file === 'favicon.ico') return await route.fulfill({status:204});
          assert.match(file,/^(?:index\.html|[a-z_-]+\.(?:js|css))$/);
          const body = read(file) + (file === 'app.js' ? '\n;window.refreshForTest=refresh;' : '');
          return await route.fulfill({body, contentType:file.endsWith('.js') ? 'application/javascript' : file.endsWith('.css') ? 'text/css' : 'text/html'});
        }
        const endpoint = url.pathname.slice('/api/v1/'.length);
        if (endpoint === 'dashboard') return await route.fulfill({json:dash});
        assert.equal(req.method(),'POST'); assert.equal(req.headers()['x-audit'],'1');
        const q = req.postDataJSON();
        calls.push({endpoint,q});
        const tables = [{table:'history_rollups',rows:2,logical_bytes:1024}];
        if (endpoint === 'data/inventory') return await route.fulfill({json:{generated_at:NOW,engine:'SQLite',physical_bytes:4096,
          logical_bytes:1024,tables,nodes:[{node:10,name:'主机10',rows:2,logical_bytes:1024,tables}],unassigned:null,estimate_note:'估算'}});
        if (endpoint === 'data/retention') return await route.fulfill({json:{global:{raw_hours:24,trend_days:30,event_days:30,logs_days:30,operations_days:90},nodes:[],cadence_seconds:30}});
        if (endpoint === 'data/preview') return await route.fulfill({json:{...q,start:0,before:NOW,counts:{history_rollups:2},token:'opaque',first:1,last:2}});
        assert.ok([LIST,PREVIEW,SAVE].includes(endpoint),endpoint);
        if (endpoint === LIST) assert.deepEqual(q,{});
        const index = queue.findIndex(item => item.endpoint === endpoint);
        const item = index < 0 ? {} : queue.splice(index,1)[0];
        if (endpoint === SAVE && !item.body) {
          assert.equal(q.confirm,CONFIRM);
          if (!q.node) data.global = policy(q.after_hours,q.bucket_minutes);
          else {
            data.nodes = data.nodes.filter(n=>n.node !== q.node);
            if (q.action === 'set') data.nodes.push({node:q.node,...policy(q.after_hours,q.bucket_minutes)});
          }
        }
        const json = structuredClone(item.body || (endpoint === PREVIEW ? preview(q,data.global) : data));
        if (item.gate) await item.gate;
        await route.fulfill({status:item.status || 200,json});
        item.done = true;
      } catch (e) { errors.push(e.stack); await route.abort().catch(()=>{}); }
    });
    const form = p.locator('#data-downsample-form'), save = p.locator('#data-downsample-save-form');
    const status = p.locator('#data-downsample-status'), refresh = p.locator('[data-action=dataDownsampleRefresh]');
    const field = name => form.locator(`[name=${name}]`);
    const queries = endpoint => calls.filter(c=>c.endpoint === endpoint).map(c=>c.q);
    const open = async () => { await refresh.click(); await expect(form).toBeVisible(); };
    const submit = async () => { await form.locator('button').click(); await expect(save).toBeVisible(); };
    const confirm = async () => { await save.locator('input').fill(CONFIRM); await save.locator('button').click(); };
    const poll = () => p.evaluate(()=>window.refreshForTest());
    try {
      await p.goto(ORIGIN+'/#data');
      await expect(p.locator('#data-node-policy-form')).toBeVisible();
      assert.deepEqual(queries(LIST),[]);
      await test({p,form,save,field,status,refresh,open,submit,confirm,queries,enqueue,poll,dash,data});
      assert.deepEqual(errors,[]); assert.deepEqual(queue,[]);
      console.log('PASS', name); total++;
    } finally {
      pending.forEach(item=>item.release());
      await ctx.close();
    }
  }
  try {
    await run('mobile, table labels, run counters, truncated preview and exact global save', async h => {
      const {p,field,save,queries} = h;
      await expect(p.locator('#data-inventory')).toContainText('历史汇总（history_rollups）');
      await expect(p.locator('#data-inventory .data-node-list')).toContainText('历史汇总');
      await p.locator('#data-preview-form button').click();
      await expect(p.locator('#data-preview-result dt')).toHaveText('历史汇总（history_rollups）');
      await h.open();
      const runs = p.locator('#data-downsample-runs');
      for (const text of ['30 秒','运行中','空闲','执行出错']) await expect(runs).toContainText(text);
      await runs.locator('summary').first().click();
      await expect(runs.locator('details[open] dd')).toHaveText(['12,000','500','2 KiB']);
      await field('after_hours').fill('335'); await field('bucket_minutes').selectOption('60');
      await h.submit();
      const request = {node:0,action:'set',...policy(335,60)};
      assert.deepEqual(queries(PREVIEW),[request]);
      for (const text of ['至少 100,000','下限','历史保留期','不可逆']) await expect(p.locator('#data-downsample-result')).toContainText(text);
      assert.equal(await p.evaluate(()=>document.documentElement.scrollWidth <= innerWidth && !window.xss),true);
      await save.locator('input').fill('保存'); await save.dispatchEvent('submit');
      await expect(h.status).toContainText('完整输入'); assert.deepEqual(queries(SAVE),[]);
      await h.poll(); await expect(save.locator('input')).toHaveValue('保存');
      const release = h.enqueue(SAVE,undefined,200,true);
      await save.locator('input').fill(CONFIRM);
      await save.evaluate(form=>{form.requestSubmit(); form.requestSubmit();});
      await expect(h.refresh).toBeDisabled();
      await expect(p.locator('#data-clean-form')).toHaveCount(0);
      await expect.poll(()=>queries(SAVE)).toEqual([{...request,confirm:CONFIRM,token:'scope-token'}]);
      await release(); await expect(h.status).toContainText('已保存');
      await expect(field('after_hours')).toHaveValue('335'); await expect(save).toHaveCount(0);
    },{width:320});
    await run('data permission, override, disable, inherit and revision on node saves only', async h => {
      const {field,queries,p,status} = h;
      await h.open();
      await expect(field('node').locator('option[value="0"]')).toHaveCount(0);
      await expect(field('mode')).toHaveValue('inherit');
      await field('mode').selectOption('enable'); await field('after_hours').fill('1'); await field('bucket_minutes').selectOption('5');
      const requests = [{node:10,action:'set',...policy(1,5)},{node:10,action:'set',...policy(0,5)},
        {node:10,action:'inherit'},{node:11,action:'inherit'}];
      for (const [i,q] of requests.entries()) {
        if (i === 1) await field('mode').selectOption('disable');
        if (i === 3) {
          await field('node').selectOption('11');
          await expect(field('mode')).toHaveValue('disable');
        }
        if (i >= 2) await field('mode').selectOption('inherit');
        h.enqueue(PREVIEW,{...preview(q,h.data.global),eligible_rows:0,truncated:false});
        await h.submit();
        await expect(p.locator('#data-downsample-result')).not.toContainText('至少');
        assert.deepEqual(queries(PREVIEW)[i],q);
        await h.confirm(); await expect(status).toContainText('已保存');
        assert.deepEqual(queries(SAVE)[i],{...q,confirm:CONFIRM,token:'scope-token',node_revision:i === 3 ? 'fallback-11' : 'management-A'});
        await expect(field('node')).toHaveValue(String(q.node));
      }
      await expect(p.locator('#data-downsample-current')).toContainText('当前继承全局');
      await field('node').evaluate(el=>{el.add(new Option('伪造','0'));el.value='0';});
      await h.form.dispatchEvent('submit'); await expect(status).toContainText('仅全权管理员');
      assert.equal(queries(PREVIEW).length,4); assert.equal(queries(SAVE).length,4);
    },{root:false});
    await run('invalid ranges, altered inputs, expired and mismatched previews cannot save', async h => {
      const {p,form,field,save,status,queries} = h;
      await p.clock.install(); await h.open();
      for (const value of ['0','-1','1.5','336','']) {
        await field('after_hours').fill(value); await form.dispatchEvent('submit');
        await expect(status).toContainText('335');
      }
      assert.deepEqual(queries(PREVIEW),[]);
      await field('after_hours').fill('12');
      h.enqueue(PREVIEW,preview({node:11,...policy(12,15)}));
      await form.locator('button').click(); await expect(status).toContainText('不符'); await expect(save).toHaveCount(0);
      await h.submit(); await field('after_hours').evaluate(el=>{el.value='13';});
      await h.confirm(); await expect(status).toContainText('已变化'); await expect(save).toHaveCount(0);
      await h.submit(); await p.clock.fastForward(300001); await h.confirm();
      await expect(status).toContainText('已过期'); assert.deepEqual(queries(SAVE),[]);
    });
    await run('status refresh retains drafts, cancels confirmation and ignores out-of-order replies', async h => {
      const {p,field,form,refresh,status,queries} = h;
      await h.open(); await field('after_hours').fill('23'); await h.submit();
      const release = h.enqueue(LIST,listing(),200,true);
      await refresh.click(); await expect(h.save).toHaveCount(0);
      await expect.poll(()=>queries(LIST).length).toBe(2);
      h.data.runs[0].raw_rows = 4444;
      await refresh.click(); await expect(status).toContainText('已更新'); await release();
      await expect(p.locator('#data-downsample-runs')).toContainText('4,444');
      await expect(field('after_hours')).toHaveValue('23');
      const late = h.enqueue(PREVIEW,undefined,200,true);
      await form.locator('button').click(); await expect.poll(()=>queries(PREVIEW).length).toBe(2);
      await field('after_hours').fill('22'); await h.submit(); await late();
      await expect(p.locator('#data-downsample-result')).toContainText('22 小时后');
      await field('bucket_minutes').selectOption('60'); await expect(h.save).toHaveCount(0);
      h.data.global = policy(3,5); await refresh.click(); await expect(field('after_hours')).toHaveValue('3');
      assert.deepEqual(queries(SAVE),[]);
    });
    await run('management revision change during and after preview, missing revision, removed node', async h => {
      const {form,field,save,status,dash,queries} = h;
      await h.open();
      const late = h.enqueue(PREVIEW,undefined,200,true);
      await form.locator('button').click(); await expect.poll(()=>queries(PREVIEW).length).toBe(1);
      dash.nodes[0].management_revision = 'management-B'; await h.poll(); await late();
      await expect(status).toContainText('版本已变化'); await expect(save).toHaveCount(0);
      await h.open(); await h.submit(); await save.locator('input').fill(CONFIRM);
      dash.nodes[0].management_revision = 'management-C'; await h.poll(); await expect(save).toHaveCount(0);
      await h.open(); await h.submit(); await h.confirm(); await expect(status).toContainText('已保存');
      assert.deepEqual(queries(SAVE),[{node:10,action:'inherit',confirm:CONFIRM,token:'scope-token',node_revision:'management-C'}]);
      dash.nodes[0].management_revision = ''; await h.poll(); await h.open();
      await expect(form.locator('button')).toBeDisabled();
      await field('node').selectOption('11'); await h.submit();
      dash.nodes.splice(1,1); await h.poll(); await expect(save).toHaveCount(0);
      assert.equal(queries(SAVE).length,1);
    },{root:false});
    await run('old controller, invalid listing, conflict and explicit recovery', async h => {
      const {p,form,status,refresh,queries} = h;
      h.enqueue(LIST,{error:'接口不存在'},404); await refresh.click();
      await expect(status).toContainText('暂不可用'); await expect(form).toHaveCount(0);
      await p.locator('#data-preview-form button').click(); await expect(p.locator('#data-clean-form')).toBeVisible();
      h.enqueue(LIST,{...listing(),runs:null}); await refresh.click(); await expect(status).toContainText('未返回完整');
      await h.open(); h.enqueue(PREVIEW,{error:'预览失败'},500);
      await form.locator('button').click(); await expect(status).toContainText('预览失败'); await expect(h.save).toHaveCount(0);
      await h.submit(); h.enqueue(SAVE,{error:'版本冲突'},409); await h.confirm();
      await expect(status).toContainText('核实保存结果'); await expect(h.save).toHaveCount(0); await expect(form).toHaveCount(0);
      await h.open(); assert.equal(queries(SAVE).length,1);
    });
    await run('navigation and permission downgrade discard pending save and preview', async h => {
      const {p,dash,field,form,queries} = h;
      await h.open(); await h.submit();
      const saved = h.enqueue(SAVE,listing(),200,true);
      await h.confirm(); await expect.poll(()=>queries(SAVE).length).toBe(1);
      await p.locator('nav [data-id=overview]').click(); await p.locator('nav [data-id=data]').click();
      await h.open(); await field('after_hours').fill('42'); await saved();
      await expect(field('after_hours')).toHaveValue('42');
      const pending = h.enqueue(PREVIEW,undefined,200,true);
      await form.locator('button').click(); await expect.poll(()=>queries(PREVIEW).length).toBe(2);
      dash.administrator.superuser = false; await h.poll(); await pending(); await expect(h.save).toHaveCount(0);
      await h.open(); await expect(field('node').locator('option[value="0"]')).toHaveCount(0);
      dash.administrator.permissions = []; await h.poll(); await expect(p.locator('#data-downsample')).toHaveCount(0);
    });
    await run('disabled global policy, no runs, zero candidates, and retention reload', async h => {
      h.data.global = policy(0,15); h.data.runs = [];
      await h.open(); await expect(h.field('mode')).toHaveValue('disable');
      await expect(h.field('after_hours')).toBeHidden();
      await expect(h.p.locator('#data-downsample-runs')).toContainText('暂无记录');
      const q = {node:0,action:'set',...policy(0,15)};
      const result = {...preview(q),inactive_nodes:0,eligible_rows:0,truncated:false};
      h.enqueue(PREVIEW,result); await h.submit();
      await h.p.locator('[data-action=dataRetentionRefresh]').click(); await expect(h.save).toHaveCount(0);
      h.enqueue(PREVIEW,result); await h.submit(); await h.confirm(); await expect(h.status).toContainText('已保存');
      assert.deepEqual(h.queries(SAVE),[{...q,confirm:CONFIRM,token:'scope-token'}]);
      h.dash.nodes = []; h.dash.administrator.superuser = false; await h.poll(); await h.refresh.click();
      await expect(h.p.locator('#data-downsample-editor')).toContainText('暂无可配置节点');
      await expect(h.form).toHaveCount(0);
    });
    await run('demo previews are read-only', async h => {
      await h.open(); await h.form.locator('button').click();
      await expect(h.p.locator('#data-downsample-result')).toContainText('演示模式');
      await expect(h.save).toHaveCount(0); assert.deepEqual(h.queries(SAVE),[]);
    },{demo:true});
  } finally { await browser.close(); }
  console.log(`PASS ${total} downsample browser scenarios`);
}

pure().then(()=>process.argv.includes('--browser') ? browserTests() : undefined)
  .catch(error=>{console.error(error.stack || error); process.exitCode=1;});
