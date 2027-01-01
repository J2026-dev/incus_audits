#!/usr/bin/env node
'use strict';

// Exercise the external services row with synthetic dashboard settings; no browser or Bot needed.
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');
const source = fs.readFileSync(path.join(__dirname, '..', 'frontend', 'app.js'), 'utf8');
const section = (from, to) => {
  const start = source.indexOf(from);
  const end = source.indexOf(to, start + 1);
  assert.ok(start >= 0 && end > start, `${from} .. ${to}`);
  return source.slice(start, end);
};
const render = vm.runInNewContext([
  section('const unit =', 'const bytes ='),
  section('function telegramCount(', 'function telegramSettings('),
  'integrationSettings',
].join('\n'), {
  state: {services: {tg: true, dav: true}, tg_queue: {pending: 0}},
  integrations: {tg: {title: 'Telegram Bot', summary: 'tg'}, dav: {title: 'WebDAV', summary: 'dav'}},
  head: () => '', icon: () => '', tag: () => '', btn: () => '', telegramSettings: () => '',
});
for (const [settings, expected] of [
  [{}, '累计过期未送达 未记录 · 累计静音清理 未记录'],
  [{tg_expired_count: null, tg_suppressed_count: 0}, '累计过期未送达 未记录 · 累计静音清理 0'],
  [{tg_expired_count: 0, tg_suppressed_count: 4}, '累计过期未送达 0 · 累计静音清理 4'],
  [{tg_expired_count: 2, tg_suppressed_count: -1}, '累计过期未送达 2 · 累计静音清理 未记录'],
]) {
  const html = render(settings);
  assert.ok(html.includes(`<small>待发送 0 · ${expected}</small>`), html);
  assert.equal(html.split('累计过期未送达').length, 2, 'only the Telegram row shows the counters');
}
console.log('PASS Telegram external-services counters (4 synthetic cases)');
