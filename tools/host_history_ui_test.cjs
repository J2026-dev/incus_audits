#!/usr/bin/env node
'use strict';

// Offline browser regression. Run from any working directory with Playwright
// available through NODE_PATH: node tools/host_history_ui_test.cjs
// Optional: --channel chrome|chromium --screenshots .local/host-history-ui/screenshots
// No server is started: every browser request is fulfilled or aborted by routes.
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const crypto = require('node:crypto');
const {chromium} = require('playwright');
const {expect} = require('playwright/test');

const ROOT = path.resolve(__dirname, '..');
const LOCAL = path.join(ROOT, '.local');
const OUTPUT = path.join(LOCAL, 'host-history-ui');
const ORIGIN = 'http://host-history.test';
const NOW = 1800000000;
const LABELS = ['CPU（整机）', '内存', '宿主机锚点文件系统',
  '默认路由网卡 · 下行', '默认路由网卡 · 上行', '运行中实例', '全部实例'];
const KEYS = ['cpu', 'memory_pct', 'disk_pct', 'rx_rate', 'tx_rate', 'running', 'instances'];
const LEGACY = '旧主控未提供原始采样极值与观测时间';
const files = Object.fromEntries(['index.html', 'app.js', 'api.js', 'data.js', 'backups.js', 'management.js', 'preferences.js', 'style.css', 'version.js']
  .map(name => [name, fs.readFileSync(path.join(ROOT, 'frontend', name), 'utf8')]));
const hashes = Object.fromEntries(Object.entries(files).map(([name, source]) =>
  [name, crypto.createHash('sha256').update(source).digest('hex')]));
// Only the routed in-memory module receives this export. The production source
// and its history validation/rendering remain untouched.
const TEST_EXPORT = '\n;globalThis.__hostHistoryUiTest = Object.freeze({refresh});\n';

function options() {
  let channel = 'chrome', screenshots = path.join(OUTPUT, 'screenshots');
  const args = process.argv.slice(2);
  for (let i = 0; i < args.length; i++) {
    if (args[i] === '--channel' && args[i + 1]) channel = args[++i];
    else if (args[i] === '--screenshots' && args[i + 1]) screenshots = path.resolve(ROOT, args[++i]);
    else throw Error('Usage: node tools/host_history_ui_test.cjs [--channel chrome|chromium] [--screenshots .local/dir]');
  }
  assert.ok(['chrome', 'chromium'].includes(channel), 'Unsupported browser channel');
  const relative = path.relative(LOCAL, screenshots);
  assert.ok(relative && relative !== '..' && !relative.startsWith('..' + path.sep) && !path.isAbsolute(relative),
    'Screenshots must stay inside the ignored project .local directory');
  fs.mkdirSync(screenshots, {recursive: true});
  // Also reject symlink/junction parents that resolve outside .local.
  const physical = path.relative(fs.realpathSync(LOCAL), fs.realpathSync(screenshots));
  assert.ok(physical !== '..' && !physical.startsWith('..' + path.sep) && !path.isAbsolute(physical),
    'Screenshot directory resolves outside .local');
  return {channel, screenshots};
}

function dashboard() {
  const instance = {name: 'synthetic-container', project: 'default', status: 'Running',
    ips: [], tcp: 0, udp: 0, rx_rate: 0, tx_rate: 0};
  const node = (id, name) => ({id, name, revision: 'synthetic-revision-1', seen: NOW,
    sampled: NOW, online: true, interval: 15, version: '0.10.0', arch: 'synthetic',
    instances: [structuredClone(instance)], abuse_cases: [],
    host: {mode: 'native', cpu: 0, cores: 2, memory: 0, memory_total: 1024 ** 3,
      disk: 0, disk_total: 1024 ** 3, rx_rate: 0, tx_rate: 0}});
  return {version: '0.10.0', ts: NOW, demo: false, active: 0, unacked: 0,
    administrator: {username: 'synthetic-reader', superuser: false, permissions: []},
    services: {}, settings: {raw_hours: 24, trend_days: 30},
    nodes: [node(10, 'QA 节点 A'), node(11, 'QA 节点 B')],
    logs: [], reports: [], events: [], hourly: [], pending: []};
}

// All values are derived from these synthetic raw records. The default CPU has
// 0 and 100 in one bucket (mean 50), followed by a real zero and a missing report.
// This also distinguishes the raw weighted mean (33.33) from bucket mean (25).
function history(query, mode = 'normal', marker = null) {
  const hours = query.hours, retention = 24;
  const end = mode === 'rollup' ? NOW - 60 : NOW; // Allow a fragment to straddle the left edge.
  const start = end - Math.min(hours, retention) * 3600, step = mode === 'rollup' ? 3600 : 60;
  const first = Math.floor((start + 300) / step) * step;
  const raw = [
    {ts: first + 5, cpu: 0, memory_pct: 20, disk_pct: 40, rx_rate: 0, tx_rate: 1024, running: 0, instances: 2},
    {ts: first + 25, cpu: 100, memory_pct: 40, disk_pct: 60, rx_rate: 2048, tx_rate: 3072, running: 2, instances: 4},
    {ts: first + step + 5, cpu: 0, memory_pct: 60, disk_pct: 80, rx_rate: 0, tx_rate: 0, running: 0, instances: 2},
    {ts: first + step * 3 + 5},
  ];
  if (mode === 'same-bucket') raw.splice(2);
  if (mode === 'empty') raw.length = 0;
  if (mode === 'partial') {
    for (const row of raw) delete row.disk_pct;
    delete raw[1].memory_pct;
    delete raw[2].memory_pct;
    delete raw[2].rx_rate;
    delete raw[0].instances;
  }
  if (marker !== null) for (const row of raw) row.cpu = marker;
  const summary = {};
  for (const key of KEYS) {
    const valid = raw.filter(row => Number.isFinite(row[key]));
    summary[key] = {count: valid.length,
      mean: valid.length ? valid.reduce((sum, row) => sum + row[key], 0) / valid.length : null,
      min: valid.length ? Math.min(...valid.map(row => row[key])) : null,
      max: valid.length ? Math.max(...valid.map(row => row[key])) : null,
      first: valid[0]?.ts ?? null, last: valid.at(-1)?.ts ?? null};
  }
  const rows = [];
  for (let ts = Math.floor(start / step) * step; ts < end; ts += step) {
    const records = raw.filter(row => row.ts >= ts && row.ts < ts + step);
    const row = {ts, samples: records.length, coverage: {}};
    for (const key of KEYS) {
      const valid = records.filter(record => Number.isFinite(record[key]));
      row.coverage[key] = valid.length;
      row[key] = valid.length ? valid.reduce((sum, record) => sum + record[key], 0) / valid.length : null;
    }
    rows.push(row);
  }
  const data = {node: query.node, hours, start, end, step, retention, interval: 15,
    expected: (end - start) / 15, samples: raw.length, rows, summary,
    first_sample: raw[0]?.ts ?? null, last_sample: raw.at(-1)?.ts ?? null};
  if (mode !== 'legacy') Object.assign(data, {rollup_samples: mode === 'rollup' ? 2 : 0,
    rollup_step: mode === 'rollup' ? 3600 : 0, partial_rollup: mode === 'rollup'});
  if (mode === 'legacy') {
    delete data.summary;
    delete data.first_sample;
    delete data.last_sample;
  }
  return data;
}

function deferred() {
  let resolve;
  const promise = new Promise(done => {resolve = done;});
  return {promise, resolve};
}

async function harness(browser, width = 1440) {
  const context = await browser.newContext({viewport: {width, height: 1000},
    locale: 'zh-CN', timezoneId: 'UTC', serviceWorkers: 'block'});
  const h = {context, dash: dashboard(), auth: true, mode: 'normal', queue: [],
    requests: [], violations: [], pageErrors: [], routeErrors: [], consoleErrors: [],
    gates: new Set(), closing: false};
  h.enqueue = (config = {}) => {
    const call = {...config, started: deferred(), done: deferred()};
    if (config.delay) {
      call.gate = deferred();
      h.gates.add(call.gate);
    }
    h.queue.push(call);
    return call;
  };
  await context.route('**/*', async route => {
    const req = route.request(), url = new URL(req.url());
    const entry = {method: req.method(), path: url.pathname};
    h.requests.push(entry);
    try {
      if (url.origin !== ORIGIN) {
        h.violations.push({kind: 'external-request-blocked', url: req.url()});
        return await route.abort('blockedbyclient');
      }
      if (!url.pathname.startsWith('/api/v1/')) {
        const name = url.pathname === '/' ? 'index.html' : url.pathname.slice(1);
        if (name === 'favicon.ico') return await route.fulfill({status: 204, body: ''});
        if (req.method() !== 'GET' || !Object.hasOwn(files, name)) {
          h.violations.push({kind: 'unexpected-resource-blocked', ...entry});
          return await route.abort('blockedbyclient');
        }
        return await route.fulfill({status: 200, body: files[name] + (name === 'app.js' ? TEST_EXPORT : ''),
          contentType: name.endsWith('.js') ? 'application/javascript' : name.endsWith('.css') ? 'text/css' : 'text/html'});
      }
      const endpoint = url.pathname.slice('/api/v1/'.length);
      // Deny by default; POST is allowed only for the read-only history fixtures.
      if (endpoint === 'dashboard' && req.method() === 'GET' && !url.search) {
        return await route.fulfill({status: h.auth ? 200 : 401, contentType: 'application/json',
          body: JSON.stringify(h.auth ? h.dash : {error: 'Synthetic unauthenticated session'})});
      }
      if (endpoint === 'network' && h.network && req.method() === 'POST' && !url.search) {
        entry.query = req.postDataJSON();
        assert.deepEqual(entry.query, {id: 10, target: 'default/synthetic-container', hours: h.network.hours});
        return await route.fulfill({status: 200, contentType: 'application/json', body: JSON.stringify(h.network)});
      }
      if (endpoint !== 'host-history' || req.method() !== 'POST' || url.search) {
        h.violations.push({kind: 'non-readonly-api-blocked', ...entry});
        return await route.abort('blockedbyclient');
      }
      const query = req.postDataJSON();
      entry.query = query;
      assert.deepEqual(Object.keys(query).sort(), ['hours', 'node']);
      assert.ok([10, 11].includes(query.node), 'Only synthetic nodes are allowed');
      assert.ok([1, 6, 24, 72, 168, 336].includes(query.hours));
      const call = h.queue.shift() || {started: deferred(), done: deferred()};
      const body = call.body ? structuredClone(call.body) : history(query, call.mode || h.mode, call.marker ?? null);
      call.query = query;
      call.body = body;
      call.started.resolve(query);
      if (call.gate) await call.gate.promise;
      try {
        if (!h.closing) await route.fulfill({status: call.status || 200, contentType: 'application/json',
          body: JSON.stringify(call.status ? {error: '合成历史刷新失败'} : body)});
      } finally {
        call.done.resolve();
      }
    } catch (error) {
      if (!h.closing) h.routeErrors.push(error.stack || String(error));
      await route.abort('blockedbyclient').catch(() => {});
    }
  });
  if (context.routeWebSocket) await context.routeWebSocket('**/*', socket => {
    h.violations.push({kind: 'websocket-blocked', url: socket.url()});
    socket.close();
  });
  const page = await context.newPage();
  h.page = page;
  page.setDefaultTimeout(7000);
  page.on('pageerror', error => h.pageErrors.push(error.message));
  page.on('console', message => {if (message.type() === 'error') h.consoleErrors.push(message.text());});
  // Pause normal polling. The exported production refresh function is explicitly
  // invoked when testing dashboard snapshots and revision changes.
  await page.addInitScript(() => {localStorage.pause = 'yes';});
  h.result = page.locator('#host-history-result');
  h.cards = h.result.locator('.host-history-card');
  h.historyRequests = () => h.requests.filter(req => req.path === '/api/v1/host-history');
  h.refreshDashboard = () => page.evaluate(() => globalThis.__hostHistoryUiTest.refresh());
  h.open = async (mode = h.mode) => {
    h.mode = mode;
    await page.goto(ORIGIN + '/#agents');
    await expect(page.locator('#agent-select')).toHaveValue('10');
    assert.equal(h.historyRequests().length, 0, 'Agent page must not auto-query host history');
    await page.locator('[data-action=selectHostHistory]').click();
    await expect(page.locator('#title')).toHaveText('节点与实例');
    await h.ready();
  };
  h.ready = () => expect(h.result.locator('.host-history-summary')).toBeVisible();
  h.refresh = async config => {
    const call = h.enqueue(config);
    await page.locator('[data-action=refreshHostHistory]').click();
    await expect.poll(() => Boolean(call.query)).toBe(true);
    if (!config?.delay) {
      await call.done.promise;
      if (config?.status) await expect(h.result.locator('[role=alert]')).toBeVisible();
      else await h.ready();
    }
    return call;
  };
  h.release = async call => {
    assert.ok(call.gate, 'Expected a delayed response');
    const responsePromise = page.waitForResponse(response => response.url() === ORIGIN + '/api/v1/host-history' &&
      response.request().postDataJSON().node === call.query.node &&
      response.request().postDataJSON().hours === call.query.hours);
    call.gate.resolve();
    h.gates.delete(call.gate);
    const response = await responsePromise;
    await response.finished();
    await call.done.promise;
    // Let the JSON/fetch continuation and rendering finish before asserting that
    // the already visible newer result has survived the late response.
    await page.evaluate(() => new Promise(resolve => requestAnimationFrame(() => requestAnimationFrame(resolve))));
  };
  h.cpu = () => h.cards.nth(0).locator('.host-history-metric strong');
  h.close = async () => {
    h.closing = true;
    for (const gate of h.gates) gate.resolve();
    await context.close();
  };
  return h;
}

async function observedText(page, first, last, prefix = '有效观测 ') {
  return page.evaluate(({first, last, prefix}) => prefix +
    new Date(first * 1000).toLocaleString('zh-CN', {hour12: false}) + ' 至 ' +
    new Date(last * 1000).toLocaleString('zh-CN', {hour12: false}), {first, last, prefix});
}

async function noOverflow(page) {
  const geometry = await page.evaluate(() => {
    const root = document.documentElement;
    const selectors = ['body', '#workspace', 'main', '#host-history', '#host-history-body',
      '#host-history-result', '.host-history-toolbar', '.host-history-charts', '.host-history-card'];
    return {viewport: innerWidth, scrollWidth: root.scrollWidth, clientWidth: root.clientWidth,
      elements: selectors.flatMap(selector => [...document.querySelectorAll(selector)]
        .filter(el => el.getClientRects().length).map(el => {
          const rect = el.getBoundingClientRect();
          return {selector, left: rect.left, right: rect.right, clientWidth: el.clientWidth, scrollWidth: el.scrollWidth};
        }))};
  });
  assert.ok(geometry.scrollWidth <= geometry.clientWidth + 1, JSON.stringify(geometry));
  for (const element of geometry.elements) {
    assert.ok(element.left >= -1 && element.right <= geometry.viewport + 1,
      'Element outside viewport: ' + JSON.stringify(element));
    assert.ok(element.scrollWidth <= element.clientWidth + 1,
      'Element has horizontal overflow: ' + JSON.stringify(element));
  }
  return geometry;
}

async function main() {
  const config = options();
  fs.mkdirSync(OUTPUT, {recursive: true});
  const report = {started: new Date().toISOString(), browser: {}, sourceHashes: hashes,
    fixtureOnly: true, cases: [], screenshots: [], requests: []};
  const launch = {headless: true, args: ['--disable-background-networking', '--disable-component-update',
    '--disable-domain-reliability', '--disable-sync', '--no-first-run', '--no-default-browser-check',
    '--host-resolver-rules=MAP * ~NOTFOUND']};
  if (config.channel !== 'chromium') launch.channel = config.channel;
  const browser = await chromium.launch(launch);
  report.browser = {channel: config.channel, version: browser.version()};
  console.log('Real browser:', JSON.stringify(report.browser));
  async function test(name, run, width = 1440) {
    const h = await harness(browser, width);
    const result = {name, width, status: 'passed'};
    try {
      await run(h);
    } catch (error) {
      result.status = 'failed';
      result.error = error.stack || String(error);
    }
    try {
      assert.deepEqual(h.violations, [], 'All requests must use the offline read-only allowlist');
      assert.deepEqual(h.routeErrors, [], 'Route fixture errors');
      assert.deepEqual(h.pageErrors, [], 'Browser JavaScript errors');
      assert.equal(h.queue.length, 0, 'Expected history queries were not sent');
    } catch (error) {
      result.status = 'failed';
      result.error = [result.error, error.stack || String(error)].filter(Boolean).join('\n');
    }
    const screenshot = path.join(config.screenshots, name + (result.status === 'failed' ? '-FAILED' : '') + '.png');
    try {
      await h.page.screenshot({path: screenshot, fullPage: true});
      result.screenshot = path.relative(ROOT, screenshot).split(path.sep).join('/');
      report.screenshots.push(result.screenshot);
    } catch (error) {
      result.status = 'failed';
      result.error = [result.error, 'Screenshot failed: ' + error.message].filter(Boolean).join('\n');
    }
    result.apiRequests = h.requests.filter(req => req.path.startsWith('/api/v1/'));
    result.violations = h.violations;
    result.pageErrors = h.pageErrors;
    result.consoleErrors = h.consoleErrors;
    report.requests.push(...result.apiRequests);
    report.cases.push(result);
    await h.close();
    console.log(result.status.toUpperCase() + ' ' + name);
    if (result.error) console.error(result.error);
  }
  try {
    await test('01-initial-username-blank', async h => {
      h.auth = false;
      await h.page.goto(ORIGIN + '/#agents');
      await expect(h.page.locator('#login')).toBeVisible();
      await expect(h.page.locator('#sign [name=username]')).toHaveValue('');
      await expect(h.page.locator('#sign [name=password]')).toHaveValue('');
      assert.equal(h.historyRequests().length, 0);
    });

    await test('02-agent-jump-seven-metrics', async h => {
      await h.open();
      await expect(h.page.locator('#host-history-toggle')).toHaveAttribute('aria-expanded', 'true');
      await expect(h.cards).toHaveCount(7);
      await expect(h.cards.locator('.host-history-metric > b')).toHaveText(LABELS);
      const data = history({node: 10, hours: 24});
      for (let i = 0; i < KEYS.length; i++) {
        const card = h.cards.nth(i), stats = data.summary[KEYS[i]];
        await expect(card.locator('.host-history-metric')).toContainText('有效原始采样平均');
        await expect(card).toContainText(`指标覆盖 ${stats.count} / 4 条实际记录 · 缺测 ${4 - stats.count} 条`);
        await expect(card.locator('.host-history-observed')).toHaveText(await observedText(h.page, stats.first, stats.last));
      }
      await expect(h.cpu()).toHaveText('33.33%');
      await expect(h.cards.locator('.host-history-metric strong')).toHaveText(
        ['33.33%', '40%', '60%', '682.67 B/s', '1.33 KiB/s', '0.67 个', '2.67 个']);
      await expect(h.cards.locator('.host-history-extrema span:first-child b')).toHaveText(
        ['0%', '20%', '40%', '0 B/s', '0 B/s', '0 个', '2 个']);
      await expect(h.cards.locator('.host-history-extrema span:last-child b')).toHaveText(
        ['100%', '60%', '80%', '2 KiB/s', '3 KiB/s', '2 个', '4 个']);
      const reportTimes = await observedText(h.page, data.first_sample, data.last_sample, '实际首末报告 ');
      await expect(h.result.locator('.host-history-summary')).toContainText(reportTimes + '；两者之间不代表持续采样。');
      assert.deepEqual(h.historyRequests().map(req => req.query), [{node: 10, hours: 24}]);
    });

    await test('03-same-bucket-zero-hundred', async h => {
      await h.open('same-bucket');
      await expect(h.cpu()).toHaveText('50%');
      const cpu = h.cards.nth(0);
      await expect(cpu.locator('.host-history-extrema b')).toHaveText(['0%', '100%']);
      await expect(cpu).toContainText('指标覆盖 2 / 2 条实际记录 · 缺测 0 条');
      await expect(cpu.locator('.host-history-point')).toHaveCount(1);
      await expect(cpu.locator('.host-history-point title')).toContainText('平均 50%');
    });

    await test('04-real-zero-gaps-and-coverage', async h => {
      await h.open();
      const cpu = h.cards.nth(0);
      await expect(cpu.locator('.host-history-point')).toHaveCount(2);
      await expect(cpu.locator('.host-history-point title').nth(1)).toContainText('平均 0% · 有效 1 / 1 条');
      await expect(cpu).toContainText('指标覆盖 3 / 4 条实际记录 · 缺测 1 条');
      assert.ok(await cpu.locator('.host-history-gap').count() > 0);
      await expect(h.result).toContainText('不包括未收到的报告');
      await expect(h.result).toContainText('桶内少量采样不代表整桶完整覆盖');
      await expect(h.cards.nth(5).locator('.host-history-point title').nth(1)).toContainText('平均 0 个');
      // A missing whole bucket breaks the path rather than connecting/interpolating.
      const data = history({node: 10, hours: 24});
      const target = data.rows.find(row => row.samples === 0 && row.ts > data.summary.cpu.last + data.step);
      target.samples = 1; target.cpu = 25; target.coverage.cpu = 1;
      data.samples += 1;
      data.summary.cpu = {count: 4, mean: 31.25, min: 0, max: 100,
        first: data.summary.cpu.first, last: target.ts + 5};
      await h.refresh({body: data});
      await expect(cpu.locator('.host-history-point')).toHaveCount(3);
      const line = await cpu.locator('.host-history-line').getAttribute('d');
      assert.equal((line.match(/M/g) || []).length, 2, 'Line must restart across the missing bucket');
      assert.equal((line.match(/L/g) || []).length, 1);
    });

    await test('05-missing-fields-partial-coverage', async h => {
      await h.open('partial');
      await expect(h.cards).toHaveCount(7);
      const memory = h.cards.nth(1), disk = h.cards.nth(2), rx = h.cards.nth(3);
      await expect(memory).toContainText('指标覆盖 1 / 4 条实际记录 · 缺测 3 条');
      await expect(memory.locator('.host-history-metric strong')).toHaveText('20%');
      await expect(memory.locator('.host-history-extrema b')).toHaveText(['20%', '20%']);
      const stats = history({node: 10, hours: 24}, 'partial').summary.memory_pct;
      await expect(memory.locator('.host-history-observed')).toHaveText(await observedText(h.page, stats.first, stats.last));
      await expect(disk).toContainText('指标覆盖 0 / 4 条实际记录 · 缺测 4 条');
      await expect(disk.locator('.host-history-metric strong')).toHaveText('—');
      await expect(disk.locator('.host-history-extrema b')).toHaveText(['—', '—']);
      await expect(disk).toContainText('该指标没有有效观测');
      await expect(disk).toContainText('该指标暂无有效采样');
      await expect(disk.locator('.host-history-point')).toHaveCount(0);
      await expect(rx).toContainText('指标覆盖 2 / 4 条实际记录 · 缺测 2 条');
      await expect(rx.locator('.host-history-metric strong')).toHaveText('1 KiB/s');
      await expect(h.result).not.toContainText(LEGACY);
    });

    await test('06-no-data-not-zero', async h => {
      await h.open('empty');
      await expect(h.result).toContainText('实际记录 0 条');
      await expect(h.result).toContainText('所选时段暂无宿主机采样');
      await expect(h.result).toContainText('缺失数据不补零');
      await expect(h.cards).toHaveCount(0);
      await expect(h.result.locator('.host-history-point')).toHaveCount(0);
      await expect(h.result).not.toContainText('实际首末报告');
    });

    await test('07-legacy-no-invented-raw-extrema', async h => {
      await h.open('legacy');
      await expect(h.cards).toHaveCount(7);
      for (let i = 0; i < 7; i++) {
        const card = h.cards.nth(i);
        await expect(card.locator('.host-history-extrema b')).toHaveText(['—', '—']);
        await expect(card.locator('.host-history-observed')).toHaveText(LEGACY);
        await expect(card).toContainText('有效采样加权平均（分桶近似）');
      }
      await expect(h.cpu()).toHaveText('33.33%');
      await expect(h.cards.nth(0)).toContainText('指标覆盖 3 / 4 条实际记录 · 缺测 1 条');
      await expect(h.result).not.toContainText('实际首末报告');
    });

    await test('08-missing-one-summary-metric', async h => {
      await h.open();
      const data = history({node: 10, hours: 24});
      delete data.summary.cpu;
      await h.refresh({body: data});
      await expect(h.cards.nth(0).locator('.host-history-observed')).toHaveText(LEGACY);
      await expect(h.cards.nth(0).locator('.host-history-extrema b')).toHaveText(['—', '—']);
      await expect(h.cards.nth(1)).toContainText('有效原始采样平均');
      await expect(h.cards.nth(1).locator('.host-history-extrema b')).toHaveText(['20%', '60%']);
    });

    await test('09-retention-truncation-and-window', async h => {
      await h.open();
      await expect(h.result.locator('.host-history-retention')).toHaveCount(0);
      await h.page.locator('#host-history-range').selectOption('72');
      await expect(h.result.locator('.host-history-retention')).toContainText('所选 72 小时 超过历史保留范围，仅查询最近 24 小时');
      assert.deepEqual(h.historyRequests().at(-1).query, {node: 10, hours: 72});
      await h.page.locator('#host-history-range').selectOption('6');
      await h.ready();
      await expect(h.result.locator('.host-history-retention')).toHaveCount(0);
      assert.deepEqual(h.historyRequests().at(-1).query, {node: 10, hours: 6});
      assert.equal(history({node: 10, hours: 72}).end - history({node: 10, hours: 72}).start, 86400);
    });

    await test('10-late-response-after-window-change', async h => {
      await h.open();
      const old = await h.refresh({delay: true, marker: 91});
      await expect(h.result).toContainText('正在读取宿主机历史');
      h.enqueue({marker: 27});
      await h.page.locator('#host-history-range').selectOption('6');
      await expect(h.cpu()).toHaveText('27%');
      await h.release(old);
      await expect(h.cpu()).toHaveText('27%');
      await expect(h.page.locator('#host-history-range')).toHaveValue('6');
      assert.deepEqual(h.historyRequests().at(-1).query, {node: 10, hours: 6});
    });

    await test('11-late-response-after-node-change', async h => {
      await h.open();
      const old = await h.refresh({delay: true, marker: 91});
      h.enqueue({marker: 28});
      await h.page.locator('.nodes [data-action=select][data-id="11"]').click();
      await expect(h.cpu()).toHaveText('28%');
      await h.release(old);
      await expect(h.cpu()).toHaveText('28%');
      await expect(h.page.locator('.nodes [data-id="11"]')).toHaveClass(/active/);
      assert.deepEqual(h.historyRequests().at(-1).query, {node: 11, hours: 24});
    });

    await test('12-same-node-revision-rejects-old-result', async h => {
      await h.open();
      const old = await h.refresh({delay: true, marker: 91});
      const fresh = h.enqueue({delay: true, marker: 29});
      // Same id, unchanged seen timestamp, changed revision: seen alone cannot
      // invalidate this request. No rebind/write API is called.
      h.dash.nodes[0].revision = 'synthetic-revision-2';
      await h.refreshDashboard();
      await expect.poll(() => Boolean(fresh.query)).toBe(true);
      assert.deepEqual(fresh.query, old.query);
      await h.release(old);
      await expect(h.result).toContainText('正在读取宿主机历史');
      await expect(h.cards).toHaveCount(0);
      await h.release(fresh);
      await expect(h.cpu()).toHaveText('29%');
    });

    await test('13-refresh-error-and-retry', async h => {
      await h.open();
      await h.refresh({status: 502});
      await expect(h.result.locator('[role=alert]')).toContainText('历史加载失败');
      await expect(h.result.locator('[role=alert]')).toContainText('合成历史刷新失败');
      await expect(h.result.locator('[role=alert]')).toContainText('可刷新历史重试');
      await expect(h.cards).toHaveCount(0);
      await h.refresh({marker: 30});
      await expect(h.cpu()).toHaveText('30%');
      await expect(h.result.locator('[role=alert]')).toHaveCount(0);
    });

    await test('14-collapsed-no-query-and-late-result', async h => {
      await h.open();
      const old = await h.refresh({delay: true, marker: 91});
      const count = h.historyRequests().length;
      await h.page.locator('#host-history-toggle').click();
      await expect(h.page.locator('#host-history-body')).toBeHidden();
      await expect(h.page.locator('#host-history-toggle')).toHaveAttribute('aria-expanded', 'false');
      await h.release(old);
      await h.refreshDashboard();
      await h.page.locator('.nodes [data-action=select][data-id="11"]').click();
      await h.refreshDashboard();
      assert.equal(h.historyRequests().length, count, 'Collapsed polling and node selection must not query history');
      await expect(h.result).toBeEmpty();
      h.enqueue({marker: 31});
      await h.page.locator('#host-history-toggle').click();
      await expect(h.cpu()).toHaveText('31%');
      assert.equal(h.historyRequests().length, count + 1);
      assert.deepEqual(h.historyRequests().at(-1).query, {node: 11, hours: 24});
    });

    await test('15-polling-retains-snapshot-without-query', async h => {
      await h.open();
      const before = await h.result.innerHTML(), count = h.historyRequests().length;
      h.dash.ts += 60; h.dash.nodes[0].seen += 60;
      await h.refreshDashboard();
      await h.refreshDashboard();
      assert.equal(h.historyRequests().length, count);
      assert.equal(await h.result.innerHTML(), before);
      await expect(h.cpu()).toHaveText('33.33%');
    });

    await test('16-mismatched-response-explicit-error', async h => {
      await h.open();
      const data = history({node: 11, hours: 24});
      const call = h.enqueue({body: data});
      await h.page.locator('[data-action=refreshHostHistory]').click();
      await expect.poll(() => Boolean(call.query)).toBe(true);
      await expect(h.result.locator('[role=alert]')).toContainText('历史响应与当前选择不一致或格式无效');
      await expect(h.cards).toHaveCount(0);
      await h.refresh({marker: 32});
      await expect(h.cpu()).toHaveText('32%');
    });

    for (const width of [1440, 768, 390, 320]) {
      await test('17-layout-' + width, async h => {
        await h.open();
        await expect(h.cards).toHaveCount(7);
        await noOverflow(h.page);
        await h.page.locator('#host-history-range').selectOption('336');
        await expect(h.result.locator('.host-history-retention')).toBeVisible();
        await noOverflow(h.page);
      }, width);
    }

    await test('18-rollup-weighting-and-boundary', async h => {
      await h.open('rollup');
      const summary = h.result.locator('.host-history-summary');
      await expect(summary).toContainText('每桶 1 小时');
      await expect(summary).toContainText('历史保留 24 小时（含原始采样和汇总）');
      await expect(summary).toContainText('已计入 2 条低精度汇总样本，最长汇总周期 60 分钟');
      await expect(summary).toContainText('均值按各指标的有效样本数加权');
      await expect(summary).toContainText('汇总片段跨越查询起点');
      await expect(summary).not.toContainText('对端 IP');
      await expect(h.cards.first()).toContainText('有效采样加权平均');
      await expect(h.cpu()).toHaveText('33.33%');
      await expect(h.cards.first().locator('.host-history-extrema b')).toHaveText(['0%', '100%']);
      await noOverflow(h.page);
      await h.refresh({mode: 'legacy'});
      await expect(summary).not.toContainText('低精度汇总样本');
      await expect(summary).not.toContainText('汇总片段跨越查询起点');
    }, 390);

    await test('19-only-skipped-fragment', async h => {
      const data = history({node: 10, hours: 24}, 'empty');
      h.enqueue({body: {...data, partial_rollup: true}});
      await h.open();
      await expect(h.result).toContainText('部分汇总已略过');
      await expect(h.result).toContainText('所选时段没有可计入的宿主机采样');
      await expect(h.result).not.toContainText('低精度汇总样本');
      await expect(h.cards).toHaveCount(0);
    });

    await test('20-instance-network-rollup-notices', async h => {
      await h.open();
      h.network = {hours: 1, retention: 24, step: 900, rollup_step: 300, rollup_samples: 7,
        partial_rollup: true, rows: [{ts: NOW - 900, samples: 7}]};
      await h.page.locator('button[data-action=detail]').first().click();
      const panel = h.page.locator('#network');
      await expect(panel).toContainText('每 15 分钟一行');
      await expect(panel).toContainText('已计入 7 条低精度汇总样本，最长汇总周期 5 分钟');
      await expect(panel).toContainText('较早的对端 IP 仅保留有限摘要');
      await expect(panel).toContainText('汇总片段跨越查询起点');
      h.network = {hours: 168, retention: 24, step: 3600, rows: [], rollup_samples: 0,
        rollup_step: 0, partial_rollup: true};
      await h.page.locator('#history-range').selectOption('168');
      await expect(panel).toContainText('所选时段没有可计入的网络采样');
      await expect(panel).toContainText('部分汇总已略过');
      await expect(panel).not.toContainText('低精度汇总样本');
      h.network = {hours: 24, retention: 24, step: 900, rows: []};
      await h.page.locator('#history-range').selectOption('24');
      await expect(panel).toContainText('所选时段还没有采样');
      await expect(panel).not.toContainText('有限摘要');
      await expect(panel).not.toContainText('部分汇总已略过');
    });
  } finally {
    await browser.close();
    report.finished = new Date().toISOString();
    report.passed = report.cases.filter(result => result.status === 'passed').length;
    report.failed = report.cases.filter(result => result.status === 'failed').length;
    report.sourceChangedDuringRun = Object.keys(files).filter(name =>
      crypto.createHash('sha256').update(fs.readFileSync(path.join(ROOT, 'frontend', name))).digest('hex') !== hashes[name]);
    const reportPath = path.join(OUTPUT, 'report.json');
    fs.writeFileSync(reportPath, JSON.stringify(report, null, 2) + '\n');
    console.log(`RESULT ${report.passed} passed, ${report.failed} failed`);
    console.log('Report:', path.relative(ROOT, reportPath));
    console.log('Screenshots:', path.relative(ROOT, config.screenshots));
    if (report.sourceChangedDuringRun.length) console.error('Source changed during run:', report.sourceChangedDuringRun.join(', '));
    if (report.failed || report.sourceChangedDuringRun.length) process.exitCode = 1;
  }
}

main().catch(error => {console.error(error.stack || String(error)); process.exitCode = 1;});
