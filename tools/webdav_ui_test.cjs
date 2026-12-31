#!/usr/bin/env node
'use strict';

// NODE_PATH may supply Playwright: node tools/webdav_ui_test.cjs
// Chrome is offline. Every allowed request is fulfilled from source or synthetic data.
const assert = require('node:assert/strict');
const path = require('node:path');
const {chromium} = require('playwright');
const {expect} = require('playwright/test');
const ORIGIN = 'http://webdav.test';
const FILES = ['index.html', 'style.css', 'app.js', 'api.js', 'data.js', 'backups.js', 'management.js', 'preferences.js', 'version.js'];
const saved = {DAV_URL:'https://stored.invalid/backups/', DAV_USER:'fixture', DAV_PASSWORD:''};
const draft = {DAV_URL:'https://draft.invalid/files/', DAV_USER:'other', DAV_PASSWORD:'synthetic-only'};
const removed = {verified:true, cleanup:'removed', object:null, message:'合成校验成功'};

async function run(browser) {
  const context = await browser.newContext({offline:true, serviceWorkers:'block', locale:'zh-CN'});
  const errors = [], posts = [], prompts = [];
  let demo = false, hasSecret = true, accept = false, reply, gate;
  await context.route('**/*', async route => {
    const req = route.request(), url = new URL(req.url());
    try {
      assert.equal(url.origin, ORIGIN);
      assert.equal(url.search, '');
      if (req.method() === 'GET') {
        if (url.pathname === '/api/v1/dashboard') return await route.fulfill({json:{
          version:'test', ts:2000000000, demo, active:0, unacked:0, services:{dav:hasSecret},
          administrator:{username:'qa', superuser:true, permissions:[]}, settings:{raw_hours:24, trend_days:30},
          nodes:[], pending:[], logs:[], reports:[], events:[], hourly:[],
        }});
        if (url.pathname === '/api/v1/integrations') return await route.fulfill({json:{
          dav:hasSecret ? {DAV_URL:saved.DAV_URL, DAV_USER:saved.DAV_USER, has_secret:true} : {}, tg:{}, ai:{},
        }});
        if (url.pathname === '/favicon.ico') return await route.fulfill({status:204});
        const file = url.pathname.slice(1) || 'index.html';
        assert.ok(FILES.includes(file), 'Unexpected asset: ' + file);
        return await route.fulfill({path:path.join(__dirname, '..', 'frontend', file)});
      }
      assert.equal(req.method(), 'POST');
      assert.equal(url.pathname, '/api/v1/integrations');
      assert.equal(req.headers()['x-audit'], '1');
      const data = req.postDataJSON();
      posts.push(data);
      assert.ok(['test', 'verify'].includes(data.action), 'No save or backup allowed');
      if (gate) await gate;
      await route.fulfill(reply);
    } catch (err) {
      errors.push(err.message);
      await route.abort().catch(() => {});
    }
  });
  const page = await context.newPage();
  page.setDefaultTimeout(5000);
  page.on('pageerror', err => errors.push(err.message));
  page.on('dialog', async dialog => {
    prompts.push(dialog.message());
    if (dialog.type() !== 'confirm') errors.push('Expected a confirmation');
    if (accept) await dialog.accept(); else await dialog.dismiss();
  });
  await page.addInitScript(() => { localStorage.pause = 'yes'; });
  const form = page.locator('#integration');
  const status = form.locator('[role=status]'), error = page.locator('#modal .error');
  const test = form.locator('[value=test]'), verify = form.locator('[value=verify]');
  const open = async (id = 'dav') => {
    await page.locator(`[data-action=integration][data-id=${id}]`).first().click();
    await expect(form).toBeVisible();
  };
  const fillDraft = async () => {
    for (const [key, value] of Object.entries(draft)) await form.locator(`[name=${key}]`).fill(value);
  };
  const checkNotice = text => {
    for (const words of ['随机', '4 KiB', '测试文件', '回读', '仅在', '删除', '手动清理', '不会上传数据库', '不会保存'])
      assert.ok(text.includes(words), 'Missing notice: ' + words);
    assert.ok(!text.includes(draft.DAV_PASSWORD));
  };
  const confirmWrite = async (response, fields) => {
    const count = posts.length, before = prompts.length;
    reply = response;
    accept = true;
    await verify.click();
    accept = false;
    assert.equal(prompts.length, before + 1);
    checkNotice(prompts.at(-1));
    await expect.poll(() => posts.length).toBe(count + 1);
    assert.deepEqual(posts.at(-1), {service:'dav', action:'verify', confirm:'verify-dav', fields});
  };

  await page.goto(ORIGIN + '/#settings');
  await open('tg');
  await expect(test).toHaveText('测试连接');
  await expect(verify).toHaveCount(0);
  await page.locator('#close').click();
  await open();
  await expect(test).toHaveText('测试目录（只读）');
  await expect(verify).toHaveText('验证写入与回读');
  checkNotice(await form.innerText());
  reply = {json:{message:'只读目录正常'}};
  await test.click();
  await expect(status).toContainText('只读目录正常');
  assert.deepEqual(posts, [{service:'dav', action:'test', fields:saved}]);
  assert.equal(prompts.length, 0);
  await verify.click(); // Dismiss the native confirmation.
  assert.equal(prompts.length, 1);
  checkNotice(prompts[0]);
  await expect(status).toContainText('只读目录正常');
  assert.equal(posts.length, 1);
  console.log('PASS directory-only test, cancellation and Telegram isolation');

  let release;
  gate = new Promise(resolve => { release = resolve; });
  await confirmWrite({json:removed}, saved);
  await expect(status).toBeHidden();
  await expect(form.locator('button:enabled, input:enabled')).toHaveCount(0);
  await form.evaluate(f => f.requestSubmit(f.querySelector('[value=verify]')));
  release();
  gate = null;
  await expect(status).toContainText('测试文件已删除');
  await expect(status).toContainText(removed.message);
  await expect(status).toContainText('未保存');
  await expect(verify).toBeEnabled();
  assert.equal(posts.length, 2);
  assert.equal(prompts.length, 2);
  console.log('PASS blank saved password, in-flight lock and removed result');

  await fillDraft();
  await expect(status).toBeHidden();
  const object = 'probe-' + 'x'.repeat(180) + '<img src=x>.bin';
  const message = '<b>合成清理提示</b>';
  await confirmWrite({json:{verified:true, cleanup:'pending', object, message}}, draft);
  await expect(status).toHaveClass(/\bwarn\b/);
  for (const text of ['验证通过', '警告', '待清理', '手动删除', object, message]) await expect(status).toContainText(text);
  await expect(status.locator('*')).toHaveCount(0);
  await expect(form).not.toContainText(draft.DAV_PASSWORD);
  for (const width of [1280, 390, 320]) {
    await page.setViewportSize({width, height:740});
    assert.ok(await page.locator('dialog').evaluate(d => [d, ...d.querySelectorAll('button, [role=status]')]
      .every(el => el.scrollWidth <= el.clientWidth + 1)), `Overflow at ${width}px`);
  }
  await expect(status).toBeVisible();
  console.log('PASS draft credentials, pending warning, literal filename/message and responsive layout');

  await confirmWrite({json:{verified:false, cleanup:'not_needed', object:null, message:'合成写入失败'}}, draft);
  await expect(status).toContainText('未通过');
  await expect(status).toContainText('无需清理');
  await expect(status).not.toContainText(object);
  await confirmWrite({status:400, json:{error:'请重新输入密码 <b>fixture</b>'}}, draft);
  await expect(error).toHaveText('请重新输入密码 <b>fixture</b>');
  await expect(status).toBeHidden();
  await expect(verify).toBeEnabled();
  await expect(form.locator('[name=DAV_PASSWORD]')).toHaveValue(draft.DAV_PASSWORD);
  console.log('PASS failed verification, not_needed and API validation error');

  gate = new Promise(resolve => { release = resolve; });
  await confirmWrite({status:400, json:{error:'旧请求错误'}}, draft);
  await expect(error).toBeHidden();
  await page.locator('#close').click();
  await open();
  const finished = page.waitForEvent('requestfinished', req => req.method() === 'POST');
  release();
  gate = null;
  await finished;
  await expect(form.locator('[name=DAV_USER]')).toHaveValue(saved.DAV_USER);
  await expect(error).toBeHidden();
  await expect(status).toBeHidden();
  await expect(verify).toBeEnabled();
  console.log('PASS late error cannot affect a reopened dialog');

  hasSecret = false;
  await page.reload();
  await open();
  const before = prompts.length;
  await verify.click();
  assert.equal(prompts.length, before, 'Missing required fields must block verification');
  await fillDraft();
  await confirmWrite({json:{verified:false, cleanup:'pending', object:'left.bin', message:'回读失败'}}, draft);
  await expect(status).toContainText('未通过');
  await expect(status).toContainText('left.bin');
  demo = true;
  await page.reload();
  await open();
  await expect(verify).toBeDisabled();
  await expect(test).toBeDisabled();
  assert.equal(posts.length, 7);
  assert.deepEqual(errors, []);
  console.log('PASS fresh configuration, failed readback with pending file and demo mode');
}

(async () => {
  const browser = await chromium.launch({channel:'chrome', headless:true, args:[
    '--disable-background-networking', '--disable-component-update', '--disable-sync', '--host-resolver-rules=MAP * ~NOTFOUND',
  ]});
  try {
    console.log('Offline Chrome', browser.version());
    await run(browser);
  } finally {
    await browser.close();
  }
})().catch(err => { console.error(err); process.exitCode = 1; });
