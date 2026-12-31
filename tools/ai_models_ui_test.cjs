#!/usr/bin/env node
'use strict';

// Real Chrome with synthetic same-origin routes only. No provider is contacted.
// NODE_PATH may supply Playwright: node tools/ai_models_ui_test.cjs
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const crypto = require('node:crypto');
const {chromium} = require('playwright');
const {expect} = require('playwright/test');
const ROOT = path.resolve(__dirname, '..');
const OUTPUT = path.join(ROOT, '.local', 'ai-models-ui');
const ORIGIN = 'http://ai-models.test';
const FILES = ['index.html','style.css','api.js','app.js','data.js','backups.js','management.js','preferences.js','version.js'];
const MODELS = ['qa-alpha','qa-beta','qa-gamma','qa-delta'];
const XSS = '<img src=x onerror="globalThis.__xss=1">';
const sha = name => crypto.createHash('sha256').update(fs.readFileSync(path.join(ROOT,'frontend',name))).digest('hex');
const hashes = () => Object.fromEntries(FILES.map(name => [name,sha(name)]));
const deferred = () => {let resolve; const promise = new Promise(r=>{resolve=r;}); return {promise,resolve};};

async function harness(browser, width) {
  const context = await browser.newContext({viewport:{width,height:1000},locale:'zh-CN',serviceWorkers:'block'});
  const h = {context, calls:[], violations:[], errors:[], modelReply:{models:MODELS}, modelStatus:200,
    saved:{AI_ENABLED:true,AI_BASE_URL:'https://provider.invalid/v1',AI_MODEL:MODELS[0],AI_SYSTEM_PROMPT:'',has_secret:true}};
  await context.route('**/*',async route=>{
    const req=route.request(), url=new URL(req.url());
    try {
      assert.equal(url.origin,ORIGIN,'External requests are forbidden');
      assert.equal(url.search,'');
      if (!url.pathname.startsWith('/api/v1/')) {
        assert.equal(req.method(),'GET');
        const name=url.pathname==='/'?'index.html':url.pathname.slice(1);
        if (name==='favicon.ico') return await route.fulfill({status:204});
        assert.ok(FILES.includes(name),'Unexpected asset');
        return await route.fulfill({body:fs.readFileSync(path.join(ROOT,'frontend',name)),
          contentType:name.endsWith('.js')?'application/javascript':name.endsWith('.css')?'text/css':'text/html'});
      }
      if(url.pathname==='/api/v1/dashboard'&&req.method()==='GET') return await route.fulfill({json:{
        version:'test',ts:2000000000,demo:false,active:0,unacked:0,
        administrator:{username:'qa-admin',superuser:true,permissions:[]},settings:{raw_hours:24,trend_days:30},
        services:{ai:h.saved.AI_ENABLED},nodes:[],pending:[],logs:[],reports:[],events:[],hourly:[]}});
      assert.equal(url.pathname,'/api/v1/integrations','Only the integration fixture may receive API calls');
      if(req.method()==='GET') return await route.fulfill({json:{ai:{...h.saved}}});
      assert.equal(req.method(),'POST');
      assert.equal(req.headers()['x-audit'],'1');
      const data=req.postDataJSON();
      assert.deepEqual(Object.keys(data).sort(),['action','fields','service']);
      assert.equal(data.service,'ai');
      assert.ok(['models','test','save'].includes(data.action));
      assert.ok(Object.keys(data.fields).every(key=>['AI_BASE_URL','AI_API_KEY','AI_ENABLED','AI_MODEL','AI_SYSTEM_PROMPT','AI_TIMEOUT_SECONDS','AI_STREAM'].includes(key)));
      assert.ok([true,false].includes(data.fields.AI_ENABLED));
      assert.ok(['','synthetic-key'].includes(data.fields.AI_API_KEY));
      assert.ok(['https://provider.invalid/v1','https://other.invalid/v1'].includes(data.fields.AI_BASE_URL));
      h.calls.push(structuredClone(data));
      if(data.action==='models') {
        assert.ok(!Object.hasOwn(data.fields,'AI_MODEL'));
        assert.ok(!Object.hasOwn(data.fields,'AI_SYSTEM_PROMPT'));
        assert.ok(!Object.hasOwn(data.fields,'AI_TIMEOUT_SECONDS'));
        assert.ok(!Object.hasOwn(data.fields,'AI_STREAM'));
        if(h.gate) await h.gate.promise;
        return await route.fulfill({status:h.modelStatus,json:h.modelStatus===200?h.modelReply:{error:'合成模型列表读取失败'}});
      }
      const seconds=data.fields.AI_TIMEOUT_SECONDS;
      assert.ok(Number.isInteger(seconds)&&seconds>=15&&seconds<=300);
      assert.equal(typeof data.fields.AI_STREAM,'boolean');
      if(data.action==='test') return await route.fulfill({json:{message:'合成连接测试通过'}});
      h.saved={...h.saved,...data.fields,has_secret:true}; delete h.saved.AI_API_KEY;
      return await route.fulfill({json:{enabled:h.saved.AI_ENABLED}});
    } catch(error) {
      h.violations.push(error.message);
      await route.abort('blockedbyclient').catch(()=>{});
    }
  });
  if(context.routeWebSocket) await context.routeWebSocket('**/*',socket=>{
    h.violations.push('Unexpected WebSocket');socket.close();
  });
  h.page=await context.newPage();h.page.setDefaultTimeout(5000);
  h.page.on('pageerror',error=>h.errors.push(error.message));
  await h.page.addInitScript(()=>{localStorage.pause='yes';globalThis.__xss=0;});
  h.form=h.page.locator('#ai-integration');
  h.model=h.form.locator('[name=AI_MODEL]');
  h.picker=h.form.locator('#ai-model-picker');
  h.list=h.form.locator('#ai-model-options');
  h.search=h.form.locator('#ai-model-search');
  h.load=async()=>{await h.page.goto(ORIGIN+'/#settings');await expect(h.form).toBeVisible();};
  h.fetch=async()=>{
    const count=h.calls.filter(c=>c.action==='models').length;
    await h.form.locator('button[value=models]').click();
    await expect.poll(()=>h.calls.filter(c=>c.action==='models').length).toBe(count+1);
    await expect(h.form.locator('button[value=models]')).toBeEnabled();
  };
  h.noSave=()=>assert.equal(h.calls.filter(c=>c.action==='save'||c.action==='test').length,0);
  h.clean=()=>{assert.deepEqual(h.violations,[]);assert.deepEqual(h.errors,[]);};
  return h;
}

async function main() {
  fs.mkdirSync(OUTPUT,{recursive:true});
  const report={started:new Date().toISOString(),fixtureOnly:true,sourceHashes:hashes(),cases:[]};
  const channel=process.argv.includes('--channel')?process.argv[process.argv.indexOf('--channel')+1]:'chrome';
  const browser=await chromium.launch({headless:true,...(channel==='chromium'?{}:{channel}),args:[
    '--disable-background-networking','--disable-component-update','--disable-domain-reliability','--disable-sync',
    '--no-first-run','--no-default-browser-check','--host-resolver-rules=MAP * ~NOTFOUND']});
  report.browserVersion=browser.version();
  async function test(name,run,width=1440) {
    const h=await harness(browser,width), result={name,status:'passed'};
    try {await h.load();await run(h);h.clean();}
    catch(error) {result.status='failed';result.error=error.stack||String(error);}
    finally {
      result.violations=[...h.violations];result.pageErrors=[...h.errors];
      result.actions=h.calls.map(call=>call.action); // Never store credential fields in reports.
      if(h.gate) h.gate.resolve();
      await h.page.screenshot({path:path.join(OUTPUT,name+'.png')}).catch(()=>{});
      await h.context.close();report.cases.push(result);
      console.log(result.status.toUpperCase()+' '+name+(result.error?'\n'+result.error:''));
    }
  }
  try {
    await test('01-complete-list-and-select-no-save',async h=>{
      await h.fetch();await expect(h.picker).toBeVisible();await expect(h.picker).toHaveAttribute('open','');
      assert.deepEqual(await h.list.locator('option').allTextContents(),MODELS);
      await h.list.selectOption(MODELS[3]);await expect(h.model).toHaveValue(MODELS[3]);
      await expect(h.list.locator('option')).toHaveCount(4);h.noSave();
    });
    for(const width of [1440,320])await test('01b-filled-gpt-model-full-list-expanded-'+width,async h=>{
      const candidates=['gpt-6.1-sol',...MODELS.slice(1)]; // Synthetic IDs, no provider request.
      h.saved.AI_MODEL=candidates[0];h.modelReply={models:candidates};
      await h.page.reload();await expect(h.model).toHaveValue('gpt-6.1-sol');
      await expect(h.page.locator('datalist')).toHaveCount(0);
      assert.equal(await h.model.getAttribute('list'),null);
      await h.fetch();await expect(h.picker).toBeVisible();await expect(h.picker).toHaveAttribute('open','');
      await expect(h.picker.locator('summary')).toHaveText('选择已读取模型（4）');
      await expect(h.list).toBeVisible();await expect(h.list).toHaveAttribute('size','6');
      await expect(h.search).toHaveValue('');assert.deepEqual(await h.list.locator('option').allTextContents(),candidates);
      await expect(h.form.locator('[role=status]')).toContainText('已展开“选择已读取模型”完整列表');
      await expect(h.form.locator('[role=status]')).not.toContainText('已读取4个模型，可在模型名称中选择或手动输入');
      await h.model.fill('manual-name-with-no-matching-candidate');
      assert.deepEqual(await h.list.locator('option').allTextContents(),candidates);
      await h.search.fill('beta');await expect(h.list.locator('option')).toHaveCount(1);
      await h.picker.locator('summary').click();await expect(h.picker).not.toHaveAttribute('open','');
      await h.model.fill('gpt-6.1-sol');await h.fetch();
      await expect(h.picker).toHaveAttribute('open','');await expect(h.search).toHaveValue('');
      assert.deepEqual(await h.list.locator('option').allTextContents(),candidates);
      await h.picker.scrollIntoViewIfNeeded();
      const geometry=await h.list.evaluate(list=>{
        const box=list.getBoundingClientRect();return {top:box.top,bottom:box.bottom,
          options:[...list.options].map(option=>{const rect=option.getBoundingClientRect();
            return {top:rect.top,bottom:rect.bottom,height:rect.height};})};
      });
      assert.equal(geometry.options.length,4);
      assert.ok(geometry.options.every(option=>option.height>0&&option.top>=geometry.top&&option.bottom<=geometry.bottom),JSON.stringify(geometry));
      h.noSave();
    },width);
    await test('02-search-keyboard-enter-and-manual',async h=>{
      await h.fetch();await h.search.fill('BETA');await expect(h.list.locator('option')).toHaveText(['qa-beta']);
      await h.search.press('Enter');h.noSave();
      await h.search.fill('no-such-model');await expect(h.list).toBeDisabled();
      await expect(h.form.locator('#ai-model-match-count')).toContainText('没有匹配');
      await h.search.fill('');await expect(h.list.locator('option')).toHaveCount(4);
      await h.list.focus();await h.list.press('ArrowDown');await h.list.press('Enter');
      await expect(h.model).toHaveValue('qa-beta');h.noSave();
      await h.model.fill('manual-model');await expect(h.list.locator('option')).toHaveCount(4);h.noSave();
      assert.equal(await h.search.getAttribute('name'),null);assert.equal(await h.list.getAttribute('name'),null);
    });
    await test('03-explicit-save-and-reload',async h=>{
      await h.fetch();await h.list.selectOption('qa-delta');h.noSave();
      await h.form.locator('button[value=save]').click();
      await expect.poll(()=>h.calls.filter(c=>c.action==='save').length).toBe(1);
      await expect(h.form.locator('[role=status]')).toContainText('配置已保存');
      assert.equal(h.calls.at(-1).fields.AI_MODEL,'qa-delta');
      assert.equal(h.calls.at(-1).fields.AI_API_KEY,'');
      await h.page.reload();await expect(h.model).toHaveValue('qa-delta');await expect(h.picker).toBeHidden();
    });
    await test('03b-chat-timeout-validation-and-roundtrip',async h=>{
      const timeout=h.form.locator('[name=AI_TIMEOUT_SECONDS]');
      const check=h.form.locator('button[value=test]'),save=h.form.locator('button[value=save]');
      await expect(timeout).toHaveValue('90');await expect(timeout).toHaveAttribute('max','300');
      for(const value of ['','14','15.5','301']) {
        await timeout.fill(value);await check.click();
        await expect(h.form.locator('.error')).toBeVisible();
        await expect(h.form.locator('.error')).toContainText('15–300');
        await save.click();
      }
      await h.fetch();await expect(h.picker).toBeVisible();h.noSave();
      await timeout.fill('15');await check.click();
      await expect(h.form.locator('[role=status]')).toContainText('合成连接测试通过');
      assert.equal(h.calls.at(-1).fields.AI_TIMEOUT_SECONDS,15);
      assert.ok(!Object.hasOwn(h.saved,'AI_TIMEOUT_SECONDS'));
      await timeout.fill('300');await save.click();
      await expect(h.form.locator('[role=status]')).toContainText('配置已保存');
      assert.equal(h.calls.at(-1).fields.AI_TIMEOUT_SECONDS,300);
      await h.page.reload();await expect(timeout).toHaveValue('300');
    });
    await test('03c-stream-opt-in-both-booleans-and-models-exclusion',async h=>{
      const stream=h.form.locator('[name=AI_STREAM]');
      await expect(stream).not.toBeChecked();
      await expect(h.form).toContainText('不会自动回退或重试');
      await expect(h.form).toContainText('连接测试仍为同步等待');
      for(const enabled of [true,false]) {
        await stream.setChecked(enabled);await h.fetch();
        assert.ok(!Object.hasOwn(h.calls.at(-1).fields,'AI_STREAM'));
        const before=h.saved.AI_STREAM;
        await h.form.locator('button[value=test]').click();
        await expect(h.form.locator('[role=status]')).toContainText('合成连接测试通过');
        assert.equal(h.calls.at(-1).fields.AI_STREAM,enabled);assert.equal(h.saved.AI_STREAM,before);
        await h.form.locator('button[value=save]').click();
        await expect(h.form.locator('[role=status]')).toContainText('配置已保存');
        assert.equal(h.calls.at(-1).fields.AI_STREAM,enabled);assert.equal(h.saved.AI_STREAM,enabled);
        await h.page.reload();await expect(stream).toBeChecked({checked:enabled});
      }
      h.saved.AI_STREAM='false';h.saved.AI_TIMEOUT_SECONDS=301;
      await h.page.reload();await expect(stream).not.toBeChecked();
      await expect(h.form.locator('[name=AI_TIMEOUT_SECONDS]')).toHaveValue('90');
    });
    await test('04-empty-and-failure-clear-stale',async h=>{
      await h.fetch();h.modelReply={models:[]};await h.fetch();await expect(h.picker).toBeHidden();
      await expect(h.list.locator('option')).toHaveCount(0);await expect(h.model).toHaveValue('qa-alpha');
      h.modelReply={models:MODELS};await h.fetch();h.modelStatus=500;await h.fetch();
      await expect(h.picker).toBeHidden();await expect(h.list.locator('option')).toHaveCount(0);
      await expect(h.form.locator('.error')).toContainText('合成模型列表读取失败');h.noSave();
    });
    await test('05-credential-changes-clear-stale',async h=>{
      await h.fetch();await h.form.locator('[name=AI_API_KEY]').fill('synthetic-key');
      await expect(h.picker).toBeHidden();await h.fetch();
      await h.form.locator('[name=AI_BASE_URL]').fill('https://other.invalid/v1');
      await expect(h.picker).toBeHidden();await expect(h.list.locator('option')).toHaveCount(0);
      await expect(h.form.locator('[name=AI_API_KEY]')).toHaveValue('');h.noSave();
    });
    await test('06-untrusted-long-and-invalid-identifiers',async h=>{
      const long='qa-'+ 'x'.repeat(600);
      h.modelReply={models:[...MODELS,MODELS[0],null,1,'','trailing ','bad\u0000id','x'.repeat(2049),XSS,long]};
      await h.fetch();await expect(h.list.locator('option')).toHaveCount(6);
      await h.list.selectOption(XSS);await expect(h.model).toHaveValue(XSS);
      assert.equal(await h.page.evaluate(()=>globalThis.__xss),0);
      await expect(h.form.locator('img')).toHaveCount(0);
      await h.list.selectOption(long);await expect(h.model).toHaveValue(long);h.noSave();
    });
    await test('07-bounded-candidate-count',async h=>{
      h.modelReply={models:Array.from({length:1005},(_,i)=>'qa-'+i)};await h.fetch();
      await expect(h.list.locator('option')).toHaveCount(1000);h.noSave();
    });
    await test('08-late-response-after-navigation',async h=>{
      h.gate=deferred();
      await h.form.locator('button[value=models]').click();
      await expect.poll(()=>h.calls.filter(c=>c.action==='models').length).toBe(1);
      await h.page.locator('nav [data-action=page][data-id=agents]').click();
      await expect(h.form).toHaveCount(0);h.gate.resolve();
      await h.page.locator('nav [data-action=page][data-id=settings]').click();
      await expect(h.form).toBeVisible();await expect(h.picker).toBeHidden();
      await expect(h.model).toHaveValue('qa-alpha');h.noSave();
    });
    for(const width of [1440,768,390,320]) await test('09-layout-'+width,async h=>{
      h.modelReply={models:[...MODELS,'qa-'+ 'long-name-'.repeat(80),XSS]};await h.fetch();
      await h.picker.scrollIntoViewIfNeeded();
      const geometry=await h.page.evaluate(()=>{
        const list=document.querySelector('#ai-model-options'),picker=document.querySelector('#ai-model-picker');
        return {viewport:innerWidth,page:document.documentElement.scrollWidth,list:list.getBoundingClientRect().width,
          picker:picker.getBoundingClientRect().width,height:list.getBoundingClientRect().height,
          optionHeights:[...list.options].map(option=>option.getBoundingClientRect().height)};
      });
      assert.ok(geometry.page<=geometry.viewport+1,JSON.stringify(geometry));
      assert.ok(geometry.list<=geometry.picker+1,JSON.stringify(geometry));h.noSave();
      assert.ok(geometry.height<=240,JSON.stringify(geometry));
      assert.ok(geometry.optionHeights.every(height=>height<=48),JSON.stringify(geometry));
    },width);
  } finally {
    await browser.close();report.finished=new Date().toISOString();
    report.sourceChangedDuringRun=FILES.filter(name=>sha(name)!==report.sourceHashes[name]);
    report.passed=report.cases.filter(c=>c.status==='passed').length;report.failed=report.cases.length-report.passed;
    fs.writeFileSync(path.join(OUTPUT,'report.json'),JSON.stringify(report,null,2)+'\n');
    console.log(`RESULT ${report.passed} passed, ${report.failed} failed; .local/ai-models-ui/report.json`);
    if(report.failed||report.sourceChangedDuringRun.length)process.exitCode=1;
  }
}
main().catch(error=>{console.error(error.stack||String(error));process.exitCode=1;});
