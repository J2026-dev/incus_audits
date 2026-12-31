#!/usr/bin/env node
'use strict';

// Offline Chromium regression. Run with Playwright on NODE_PATH:
// node tools/pool_storage_ui_test.cjs [--channel chrome|chromium]
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const {chromium} = require('playwright');
const {expect} = require('playwright/test');

const ORIGIN = 'http://pool-storage.test';
const NOW = 1800000000, GiB = 1024 ** 3;
const root = path.resolve(__dirname, '..', 'frontend');
const files = Object.fromEntries(['index.html', 'style.css', 'app.js', 'api.js', 'data.js', 'backups.js', 'management.js', 'preferences.js', 'version.js']
  .map(name => [name, fs.readFileSync(path.join(root, name), 'utf8')]));
const base = {driver:'zfs', scope:'local', status:'ok', used:92 * GiB, total:100 * GiB};
const pools = [
  {...base, name:'primary', breakdown:{
    snapshots:{bytes:null, measured:0, count:3, status:'unavailable'},
    roots:{bytes:96 * GiB, measured:2, count:3, status:'partial'},
    other:{bytes:123, measured:1, count:1, status:'ok'},
    logs:{bytes:0, measured:0, count:0, status:'ok'},
    custom:{bytes:9 * GiB, measured:1, count:null, status:'partial'},
  }},
  {...base, name:'shared', scope:'shared', breakdown:{custom:{bytes:20 * GiB, measured:1, count:1, status:'ok'}}},
  {...base, name:'legacy'},
];
const dashboard = {
  ts:NOW, version:'test', administrator:{username:'viewer', permissions:[]},
  settings:{raw_hours:168, trend_days:30}, services:{}, pending:[], events:[], reports:[], logs:[], trend:[],
  nodes:[{id:10, name:'Storage fixture', online:true, sampled:NOW, seen:NOW, interval:10, instances:[],
    host:{storage:{status:'ok', pools_status:'ok', measured_at:NOW, pools, logs_bytes:2 * GiB, logs_status:'ok'}}}],
};
const estimate = {bytes_per_day:2 * GiB, samples:12, span_seconds:172800, days_to_90:0, days_to_full:4};
function history(query, age) {
  const pool = pools.find(p => p.name === query.pool);
  const latest = {status:pool.status, used:pool.used, total:pool.total, driver:pool.driver, scope:pool.scope, measured_at:NOW - age};
  return {...query, start:NOW + 1 - query.hours * 3600, end:NOW + 1, step:1800, latest,
    rows:[{...latest, ts:NOW - age}], samples:4, observed_buckets:1, retention:168, interval:300,
    pressure:'critical', series_started_at:NOW - 172800 - age};
}

async function verify(browser) {
  const context = await browser.newContext({viewport:{width:1440,height:900}, locale:'en-US', serviceWorkers:'block'});
  const page = await context.newPage();
  const issues = [], queries = [];
  let forecast = estimate, age = 0;
  page.on('pageerror', error => issues.push(String(error)));
  await page.addInitScript(() => { localStorage.pause = 'yes'; });
  await context.route('**/*', async route => {
    const req = route.request(), url = new URL(req.url());
    if (url.origin === ORIGIN && req.method() === 'GET') {
      if (url.pathname === '/api/v1/dashboard') return route.fulfill({json:dashboard});
      if (url.pathname === '/favicon.ico') return route.fulfill({status:204});
      const name = url.pathname === '/' ? 'index.html' : url.pathname.slice(1);
      if (Object.hasOwn(files, name)) return route.fulfill({body:files[name],
        contentType:name.endsWith('.js') ? 'text/javascript' : name.endsWith('.css') ? 'text/css' : 'text/html'});
    }
    if (url.origin === ORIGIN && req.method() === 'POST' && url.pathname === '/api/v1/pool-history') {
      const query = req.postDataJSON();
      queries.push(query);
      const result = history(query, age);
      if (query.pool === 'primary') result.forecast = forecast;
      if (query.pool === 'shared') result.forecast = null;
      return route.fulfill({json:result});
    }
    issues.push(`${req.method()} ${req.url()}`);
    return route.abort('blockedbyclient');
  });
  try {
    await page.goto(ORIGIN + '/#agents');
    const cards = page.locator('.capacity-pool');
    await expect(cards).toHaveCount(3);
    const breakdown = cards.first().locator('.capacity-breakdown');
    const rows = breakdown.locator('li');
    await expect(rows.locator('b')).toHaveText(['本地容器根盘', '自定义卷', '快照', '专用日志卷']);
    await expect(rows.locator('strong')).toHaveText(['96 GiB', '9 GiB', '—', '0 B']);
    await expect(rows.locator('.badge')).toHaveText(['部分覆盖', '部分覆盖', '未取得', '完整（本口径）']);
    await expect(rows.locator('.capacity-breakdown-values small')).toHaveText([
      '已测 2 / 3 项', '已测 1 项 · 总数未知', '已测 0 / 3 项', '已测 0 / 0 项',
    ]);
    await expect(breakdown).toContainText('不相加、不计算池占比');
    await expect(breakdown.locator('svg, [role=img], .capacity-meter')).toHaveCount(0);
    await expect(page.locator('.capacity-kpis')).toContainText('2 GiB'); // Separate host log metric.
    await expect(cards.nth(1).locator('.capacity-breakdown li')).toHaveCount(1);
    await expect(cards.nth(2).locator('.capacity-breakdown')).toContainText('未上报分类数据');
    assert.deepEqual(queries, []);

    const pool = page.locator('#pool-history-pool'), range = page.locator('#pool-history-range');
    const refresh = page.locator('#pool-history-refresh');
    const prediction = page.locator('.pool-history-forecast');
    await expect(range).toBeDisabled();
    await pool.selectOption('primary');
    await expect(prediction.locator('dd')).toHaveText(['+2 GiB / 天', '已达到', '4 天']);
    await expect(prediction).toContainText('依据 12 次观测，跨度 48 小时');
    await expect(page.locator('.pool-history-chart')).toBeVisible();

    for (const width of [1440, 390, 320]) {
      await page.setViewportSize({width,height:900});
      assert.ok(await page.locator('#incus-storage').evaluate(el => el.scrollWidth <= el.clientWidth + 1), `storage overflow at ${width}px`);
    }

    forecast = {...estimate, bytes_per_day:-1 * GiB, days_to_full:null};
    await range.selectOption('72');
    await expect(prediction.locator('dd')).toHaveText(['−1 GiB / 天', '已达到', '30 天内无预计时间']);
    age = 1200;
    await refresh.click();
    await expect(prediction).toContainText('当前容量观测已更新、延迟或不可用');
    await expect(prediction.locator('dd')).toHaveCount(0);
    age = 0;
    await pool.selectOption('shared');
    await expect(prediction).toContainText('请检查明细保留设置');
    await expect(prediction.locator('dd')).toHaveCount(0);
    await pool.selectOption('legacy');
    await expect(prediction).toContainText('当前主控未返回预测');
    await expect(prediction.locator('dd')).toHaveCount(0);
    assert.deepEqual(queries, [
      {node:10, pool:'primary', hours:24}, {node:10, pool:'primary', hours:72},
      {node:10, pool:'primary', hours:72}, {node:10, pool:'shared', hours:72}, {node:10, pool:'legacy', hours:72},
    ]);
    assert.deepEqual(issues, []);
  } finally { await context.close(); }
}

(async () => {
  const channel = process.argv[2] === '--channel' ? process.argv[3] : 'chrome';
  const browser = await chromium.launch({headless:true, channel, args:['--disable-background-networking']});
  try { await verify(browser); }
  finally { await browser.close(); }
  console.log('Per-pool breakdown and forecast UI passed');
})().catch(error => { console.error(error); process.exitCode = 1; });
