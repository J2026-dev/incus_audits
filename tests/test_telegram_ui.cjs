#!/usr/bin/env node
'use strict';

// Headless, with every request intercepted. No preview server, bot, or real data.
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const {chromium} = require('playwright');
const {expect} = require('playwright/test');
const ORIGIN = 'http://telegram-settings.test';
const root = path.resolve(__dirname, '..', 'frontend');
const assets = Object.fromEntries(['index.html', 'style.css', 'api.js', 'app.js', 'data.js', 'backups.js', 'management.js', 'preferences.js', 'version.js']
  .map(name => [name, fs.readFileSync(path.join(root, name), 'utf8')]));
const initialPrefs = {pool_threshold:90, backup_results:true, timezone:'Asia/Shanghai', quiet_start:1320, quiet_end:420};
const changedPrefs = {pool_threshold:87, backup_results:false, timezone:'America/New_York', quiet_start:1385, quiet_end:425};
const disabledPrefs = {pool_threshold:0, backup_results:true, timezone:'America/New_York', quiet_start:-1, quiet_end:-1};
const timezoneError = 'Synthetic error: unsupported timezone';

async function test(browser, {width, mode}) {
  const context = await browser.newContext({viewport:{width,height:900}, serviceWorkers:'block'});
  const page = await context.newPage();
  const isAdmin = mode !== 'scoped';
  const state = {
    administrator:{username:'fixture',superuser:isAdmin,permissions:['settings']},
    telegram_notifications: {...initialPrefs},
    settings:{tg_digest_daily:600,tg_digest_weekly:-1}, services:{tg:mode !== 'no-bot'}, demo:mode === 'demo',
    nodes:[], pending:[], events:[], reports:[], logs:[], trend:[], active:0, unacked:0,
    version:'fixture', ts:1800000000,
  };
  if (mode === 'legacy') delete state.telegram_notifications;
  const issues = [], writes = [], schedules = [];
  let reads = 0;
  page.on('pageerror', error => issues.push(error.message));
  await context.route('**/*', async route => {
    const request = route.request(), url = new URL(request.url());
    if (url.origin === ORIGIN && request.method() === 'GET') {
      if (url.pathname === '/api/v1/dashboard') { ++reads; return route.fulfill({json:state}); }
      if (isAdmin && url.pathname === '/api/v1/integrations') return route.fulfill({json:{ai:{},tg:{}}});
      if (url.pathname === '/favicon.ico') return route.fulfill({status:204});
      const name = url.pathname === '/' ? 'index.html' : url.pathname.slice(1);
      if (Object.hasOwn(assets, name)) return route.fulfill({body:assets[name],
        contentType:name.endsWith('.js')?'text/javascript':name.endsWith('.css')?'text/css':'text/html'});
    }
    if (mode === 'admin' && url.origin === ORIGIN && request.method() === 'POST') {
      assert.equal(request.headers()['x-audit'], '1');
      const data = request.postDataJSON();
      if (url.pathname === '/api/v1/telegram/notifications') {
        writes.push(data);
        if (data.timezone === 'Invalid/Fixture') return route.fulfill({status:400,json:{error:timezoneError}});
        state.telegram_notifications = {...data};
        return route.fulfill({json:data});
      }
      if (url.pathname === '/api/v1/telegram/schedule') {
        schedules.push(data);
        Object.assign(state.settings,data);
        return route.fulfill({json:data});
      }
    }
    issues.push(`${request.method()} ${request.url()}`);
    return route.abort('blockedbyclient');
  });
  try {
    await page.goto(ORIGIN + '/#settings');
    await expect.poll(() => reads).toBeGreaterThan(0);
    await expect(page.getByText('深色模式')).toBeVisible();
    const form = page.locator('#telegram-notifications'), schedule = page.locator('#telegram-schedule');
    if (mode !== 'admin') {
      await expect(form).toHaveCount(0);
      if (mode === 'legacy') await expect(schedule).toBeVisible();
      else await expect(schedule).toHaveCount(0);
      if (mode === 'scoped') {
        // Even an injected form cannot dispatch the privileged browser action.
        await page.evaluate(() => {
          const fake = document.createElement('form');
          fake.id = 'telegram-notifications';
          document.body.appendChild(fake);
          fake.requestSubmit();
          fake.remove();
        });
        await expect(page.getByText('当前账号没有此操作的权限。')).toBeVisible();
      }
      assert.deepEqual(issues, []);
      return;
    }

    const capacity = form.getByLabel('Incus 存储池用量阈值', {exact:false});
    const backup = form.getByLabel('推送容器备份结果', {exact:false});
    const zone = form.getByLabel('IANA 时区', {exact:false});
    const start = form.getByLabel('静默开始'), end = form.getByLabel('静默结束');
    const save = form.getByRole('button',{name:'保存 Telegram 通知设置'});
    const daily = schedule.locator('[name=tg_digest_daily]'), weekly = schedule.locator('[name=tg_digest_weekly]');
    await expect(form).toBeVisible();
    await expect(capacity).toHaveValue('90');
    await expect(backup).toBeChecked();
    await expect(zone).toHaveValue('Asia/Shanghai');
    await expect(start).toHaveValue('22:00');
    await expect(end).toHaveValue('07:00');
    await expect(daily).toHaveValue('10:00');
    const overflow = await form.evaluate(element => {
      const {right} = element.getBoundingClientRect();
      return [...element.querySelectorAll('*')].filter(child => child.getBoundingClientRect().right > right + 1)
        .map(child => `${child.tagName}.${child.className}:${child.getAttribute('name') || ''}`);
    });
    assert.deepEqual(overflow, []);

    // Invalid server response is visible inline, and does not discard unsaved settings.
    await capacity.fill('87'); await backup.uncheck();
    await zone.fill('Invalid/Fixture'); await start.fill('23:05'); await end.fill('07:05');
    await save.click();
    await expect(page.getByText(timezoneError,{exact:true})).toBeVisible();
    await expect(save).toBeEnabled();
    await expect(capacity).toHaveValue('87');
    await expect(backup).not.toBeChecked();
    assert.deepEqual(writes[0], {...changedPrefs,timezone:'Invalid/Fixture'});
    assert.deepEqual(state.telegram_notifications, initialPrefs);

    await zone.fill(' America/New_York ');
    await save.click();
    await expect(page.getByText('操作完成',{exact:true})).toBeVisible();
    assert.deepEqual(writes[1], changedPrefs);
    await page.reload();
    await expect(backup).not.toBeChecked();
    await expect(zone).toHaveValue('America/New_York');
    await expect(start).toHaveValue('23:05');
    await expect(end).toHaveValue('07:05');

    await capacity.fill('0'); await backup.check(); await start.fill(''); await end.fill('');
    const oldForm = await form.elementHandle();
    await save.click();
    await expect.poll(() => oldForm.evaluate(element => element.isConnected)).toBe(false);
    assert.equal(writes.length, 3);
    assert.deepEqual(writes[2], disabledPrefs);
    await expect(start).toHaveValue('');
    await expect(end).toHaveValue('');
    await expect(daily).toHaveValue('10:00');

    await daily.fill(''); await weekly.fill('17:05');
    const oldSchedule = await schedule.elementHandle();
    await schedule.getByRole('button',{name:'保存摘要设置'}).click();
    await expect.poll(() => oldSchedule.evaluate(element => element.isConnected)).toBe(false);
    assert.equal(schedules.length, 1);
    assert.deepEqual(schedules, [{tg_digest_daily:-1,tg_digest_weekly:1025}]);
    assert.equal(writes.length, 3);
    await expect(zone).toHaveValue('America/New_York');

    // A hostile fixture from the dashboard must remain a literal input value.
    state.telegram_notifications.timezone = 'UTC" data-telegram-injected="yes';
    await page.reload();
    await expect(zone).toHaveValue(state.telegram_notifications.timezone);
    await expect(form.locator('[data-telegram-injected]')).toHaveCount(0);
    assert.deepEqual(issues, []);
  } finally {
    await context.close();
  }
}

(async () => {
  const browser = await chromium.launch({headless:true,channel:'chrome',args:['--disable-background-networking']});
  try {
    for (const [width, mode] of [[1440,'admin'],[320,'admin'],[390,'scoped'],[390,'demo'],[390,'no-bot'],[390,'legacy']]) {
      await test(browser, {width,mode});
      console.log(`PASS ${width}px · ${mode}`);
    }
  } finally { await browser.close(); }
})().catch(error=>{ console.error(error); process.exitCode=1; });
