#!/usr/bin/env node
'use strict';

// Real browser, synthetic in-memory responses only. NODE_PATH can supply Playwright.
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const {chromium} = require('playwright');
const {expect} = require('playwright/test');
const ORIGIN = 'http://node-order.test';
const NOW = 1800000000;
const root = path.resolve(__dirname, '..', 'frontend');
const files = Object.fromEntries(['index.html', 'style.css', 'api.js', 'app.js', 'data.js', 'backups.js', 'management.js', 'preferences.js', 'version.js']
  .map(name => [name, fs.readFileSync(path.join(root, name), 'utf8')]));

async function verify(browser, width, manager, full = false) {
  const context = await browser.newContext({viewport:{width,height:800}, serviceWorkers:'block'});
  const page = await context.newPage();
  const nodes = [
    {id:3, name:'节点 C', host:{disk_inodes_used:0,disk_inodes_total:2048}},
    {id:2, name:'节点 B', host:{disk_inodes_used:null,disk_inodes_total:null}},
    {id:1, name:'节点 A', host:{}},
  ].map(n => ({...n, online:true, seen:NOW, sampled:NOW, interval:15, instances:[]}));
  const state = {administrator:{username:'qa',superuser:full,permissions:manager?['nodes']:[]},
    node_order_revision:'initial', nodes, version:'test', ts:NOW,
    settings:{tg_digest_daily:480,tg_digest_weekly:-1}, services:{tg:true},
    active:0, unacked:0, trend:[], pending:[], events:[], reports:[], logs:[]};
  const issues = [], posted = [], schedules = [];
  page.on('pageerror', error => issues.push(String(error)));
  await context.route('**/*', async route => {
    const req = route.request(), url = new URL(req.url());
    if (url.origin === ORIGIN && req.method() === 'GET') {
      if (url.pathname === '/api/v1/dashboard') return route.fulfill({json:state});
      if (full && url.pathname === '/api/v1/integrations') return route.fulfill({json:{ai:{}}});
      if (url.pathname === '/favicon.ico') return route.fulfill({status:204});
      const name = url.pathname === '/' ? 'index.html' : url.pathname.slice(1);
      if (Object.hasOwn(files, name)) return route.fulfill({body:files[name],
        contentType:name.endsWith('.js')?'text/javascript':name.endsWith('.css')?'text/css':'text/html'});
    }
    if (manager && url.origin === ORIGIN && req.method() === 'POST' && url.pathname === '/api/v1/node/order') {
      const data = req.postDataJSON(); posted.push(data);
      if (data.revision !== state.node_order_revision) return route.fulfill({status:409,json:{error:'conflict'}});
      state.nodes = data.order.map(id => nodes.find(n => n.id === id));
      state.node_order_revision = 'saved';
      return route.fulfill({json:{}});
    }
    if (full && url.origin === ORIGIN && req.method() === 'POST' && url.pathname === '/api/v1/telegram/schedule') {
      const data = req.postDataJSON(); schedules.push(data); Object.assign(state.settings, data);
      return route.fulfill({json:data});
    }
    issues.push(`${req.method()} ${req.url()}`);
    return route.abort('blockedbyclient');
  });
  try {
    await page.goto(ORIGIN + '/#nodes');
    const list = page.locator('.nodes button[data-action=select]');
    const sort = page.getByRole('button',{name:'节点排序',exact:true});
    const details = page.locator('dialog');
    await expect(list).toHaveCount(3);
    await expect(page.getByText('0 / 2,048 已用 / 总量')).toBeVisible();
    await list.nth(1).click();
    await expect(page.getByText('未取得 · 不代表 0').first()).toBeVisible();
    if (manager) {
      await sort.click();
      await expect(details.getByRole('button',{name:'上移 节点 C'})).toBeDisabled();
      await expect(details.getByRole('button',{name:'下移 节点 A'})).toBeDisabled();
      const save = details.getByRole('button',{name:'保存顺序'});
      await expect(save).toBeDisabled();
      const up = details.getByRole('button',{name:'上移 节点 A'});
      await up.focus(); await page.keyboard.press('Enter');
      await expect(up).toBeFocused(); await page.keyboard.press('Enter');
      await expect(details.getByRole('status')).toHaveText('节点 A 已移至第 1 位');
      assert.equal(await details.evaluate(el => el.scrollWidth <= el.clientWidth + 1), true);
      await save.click();
      await expect(details).not.toBeVisible();
      await expect(list.first()).toContainText('节点 A');
      await expect(list.last()).toHaveClass(/active/); // Existing selection did not move to the first node.
      assert.deepEqual(posted[0], {order:[1,3,2], revision:'initial'});
      await page.reload();
      await expect(list.first()).toContainText('节点 A');
      await sort.click();
      await details.getByRole('button',{name:'下移 节点 A'}).click();
      state.node_order_revision = 'other-admin';
      await details.getByRole('button',{name:'保存顺序'}).click();
      await expect(details.getByRole('alert')).toContainText('本次未保存');
      await expect(details.locator('form[inert]')).toHaveCount(1);
      await details.locator('#close').click();
      await expect(details).not.toBeVisible();
    } else await expect(sort).toHaveCount(0);
    await page.locator('[data-action=page][data-id=agents]').first().click();
    const picker = page.getByRole('combobox',{name:'选择管理节点'});
    await expect(picker.locator('option').first()).toContainText(manager ? '节点 A' : '节点 C');
    if (manager) await expect(sort).toBeVisible();
    else await expect(sort).toHaveCount(0);
    await page.locator('[data-action=page][data-id=settings]').first().click();
    const schedule = page.locator('#telegram-schedule');
    if (full) {
      const daily = schedule.locator('[name="tg_digest_daily"]'), weekly = schedule.locator('[name="tg_digest_weekly"]');
      await expect(daily).toHaveValue('08:00');
      await expect(weekly).toHaveValue('');
      await daily.fill(''); await weekly.fill('17:05');
      await schedule.getByRole('button', {name:'保存摘要设置'}).click();
      await expect(page.getByText('操作完成', {exact:true})).toBeVisible();
      assert.deepEqual(schedules, [{tg_digest_daily:-1,tg_digest_weekly:1025}]);
      await expect(daily).toHaveValue('');
      await expect(weekly).toHaveValue('17:05');
    } else await expect(schedule).toHaveCount(0);
    assert.deepEqual(issues, []);
  } finally { await context.close(); }
}

(async () => {
  const browser = await chromium.launch({headless:true, channel:'chrome', args:['--disable-background-networking']});
  try {
    for (const [width, manager, full] of [[1440,true,true], [320,true,false], [390,false,false]]) {
      await verify(browser, width, manager, full);
      console.log(`PASS ${width}px · ${full ? 'full admin' : manager ? 'node manager' : 'read-only'}`);
    }
  } finally { await browser.close(); }
})().catch(error=>{ console.error(error); process.exitCode=1; });
