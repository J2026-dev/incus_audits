#!/usr/bin/env node
'use strict';

// Real Chrome, synthetic origin only. Uses the real builder + version detector,
// not business logic hooks. Routed cases intentionally disable the browser HTTP
// cache. A separate real loopback HTTP case verifies actual browser-cache reuse;
// deployed headers are also covered by actual Caddy loopback tests.
// IA_TEST_PYTHON can choose the Python executable. Output stays in .local/.
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const crypto = require('node:crypto');
const http = require('node:http');
const {execFileSync} = require('node:child_process');
const {chromium} = require('playwright');
const {expect} = require('playwright/test');
const ROOT = path.resolve(__dirname, '..');
const OUTPUT = path.join(ROOT, '.local', 'frontend-cache-ui');
const ORIGIN = 'http://frontend-cache.test';
const sha = bytes => crypto.createHash('sha256').update(bytes).digest('hex');
const versionSource = fs.readFileSync(path.join(ROOT, 'frontend/version.js'));

function release(label) {
  const source = path.join(OUTPUT, 'source-' + label), output = path.join(OUTPUT, 'public-' + label);
  fs.mkdirSync(source, {recursive:true});
  const files = {'index.html': `<!doctype html><html><head><meta charset="UTF-8">
    <meta name="ia-frontend-build" content="development" />
    <link rel="stylesheet" href="/style.css">
    <script type="module" src="/app.js"></script><script type="module" src="/version.js"></script>
    </head><body><form><label>未保存内容<input id="draft"></label></form>
    <dialog><label>弹窗草稿<input id="dialog-draft"></label></dialog></body></html>`,
    'app.js': `import {label} from './api.js'; window.fixtureLabel=label; window.fixtureIdentity=Math.random();`,
    'api.js': `export const label=${JSON.stringify(label)};`,
    'style.css': 'body { font: 16px sans-serif; } button { margin: 4px; }',
    'version.js': versionSource};
  for (const [name, content] of Object.entries(files)) fs.writeFileSync(path.join(source, name), content);
  execFileSync(process.env.IA_TEST_PYTHON || 'python', ['-B', path.join(ROOT, 'tools/build_frontend.py'),
    '--source', source, '--output', output], {stdio:'pipe'});
  const index = fs.readFileSync(path.join(output, 'index.html'), 'utf8');
  const assets = Object.fromEntries(fs.readdirSync(path.join(output, 'assets'))
    .map(name=>['/assets/'+name, fs.readFileSync(path.join(output,'assets',name))]));
  return {index, assets, version:index.match(/name="ia-frontend-build" content="([a-f0-9]{64})"/)[1]};
}

async function main() {
  fs.mkdirSync(OUTPUT,{recursive:true});
  const A = release('A'), B = release('B');
  assert.notEqual(A.version, B.version);
  const assets = {...A.assets, ...B.assets};
  const report = {fixtureOnly:true, sourceHash:sha(versionSource), cases:[]};
  const browser = await chromium.launch({headless:true,channel:'chrome',args:[
    '--disable-background-networking','--disable-component-update','--disable-domain-reliability',
    '--disable-sync','--no-first-run','--no-default-browser-check','--host-resolver-rules=MAP * ~NOTFOUND, EXCLUDE 127.0.0.1']});
  report.browserVersion = browser.version();
  async function test(name, work) {
    const context = await browser.newContext({serviceWorkers:'block'});
    const h = {root:A, probe:A.index, status:200, type:'text/html; charset=utf-8', requests:[], errors:[], violations:[]};
    await context.addCookies([{name:'synthetic-admin', value:'not-a-real-secret', url:ORIGIN}]);
    await context.route('**/*', async route=>{
      const req = route.request(), url = new URL(req.url());
      try {
        assert.equal(url.origin,ORIGIN,'External request forbidden');
        assert.equal(req.method(),'GET','No writes allowed');
        assert.equal(url.search,'','Version delivery does not depend on cache-buster queries');
        h.requests.push({path:url.pathname, headers:req.headers()});
        if (url.pathname==='/favicon.ico') return await route.fulfill({status:204});
        if (url.pathname==='/') return await route.fulfill({body:h.root.index,contentType:'text/html',headers:{'Cache-Control':'no-store'}});
        if (url.pathname==='/index.html') {
          assert.equal(req.headers()['cookie'],undefined,'Probe must not carry session credentials');
          return await route.fulfill({status:h.status,body:h.probe,contentType:h.type,
            headers:{'Cache-Control':'no-store', ...(h.location?{Location:h.location}:{})}});
        }
        assert.ok(Object.hasOwn(assets,url.pathname),'Only built fingerprint assets are served');
        return await route.fulfill({body:assets[url.pathname],contentType:url.pathname.endsWith('.js')?'text/javascript':'text/css',
          headers:{'Cache-Control':'public, max-age=31536000, immutable'}});
      } catch (error) {
        h.violations.push(error.message);
        await route.abort('blockedbyclient').catch(()=>{});
      }
    });
    const page = await context.newPage();
    page.setDefaultTimeout(5000);
    page.on('pageerror', error=>h.errors.push(error.message));
    await page.clock.install({time:new Date('2026-12-29T12:00:00Z')});
    await page.addInitScript(()=>{
      window.testVisibility='visible';
      Object.defineProperty(document,'visibilityState',{configurable:true,get:()=>window.testVisibility});
    });
    h.page = page;
    h.notice = page.locator('#frontend-version-notice');
    h.probes = ()=>h.requests.filter(r=>r.path==='/index.html').length;
    h.tick = async()=>{
      const before=h.probes();
      await page.clock.fastForward(60001);
      await expect.poll(h.probes).toBe(before+1);
      await page.evaluate(()=>new Promise(resolve=>requestAnimationFrame(()=>resolve())));
    };
    try {
      await page.goto(ORIGIN+'/');
      await expect.poll(()=>page.evaluate(()=>window.fixtureLabel)).toBe('A');
      await expect.poll(h.probes).toBe(1);
      await work(h);
      assert.deepEqual(h.violations,[]);
      assert.deepEqual(h.errors,[]);
      report.cases.push({name,status:'passed'});
      console.log('PASS',name);
    } catch (error) {
      report.cases.push({name,status:'failed',error:error.stack||String(error),violations:h.violations,errors:h.errors});
      console.error('FAIL',name,error.message);
    } finally { await context.close(); }
  }
  try {
    // No routing/interception in this case: Playwright routing would disable
    // HTTP caching. Only our private ephemeral loopback server is referenced.
    {
      const name='actual-http-browser-cache-new-release';
      let current=A;
      const counts=new Map(), requests=[], errors=[];
      const server=http.createServer((req,res)=>{
        const url=new URL(req.url,'http://127.0.0.1');
        counts.set(url.pathname,(counts.get(url.pathname)||0)+1);
        if(url.pathname==='/'||url.pathname==='/index.html') {
          res.writeHead(200,{'Content-Type':'text/html; charset=utf-8','Cache-Control':'no-store'});
          return res.end(current.index);
        }
        if(Object.hasOwn(assets,url.pathname)) {
          res.writeHead(200,{'Content-Type':url.pathname.endsWith('.js')?'text/javascript':'text/css',
            'Cache-Control':'public, max-age=31536000, immutable'});
          return res.end(assets[url.pathname]);
        }
        res.writeHead(url.pathname==='/favicon.ico'?204:404,{'Cache-Control':'no-store'});res.end();
      });
      await new Promise(resolve=>server.listen(0,'127.0.0.1',resolve));
      const context=await browser.newContext({serviceWorkers:'block'});
      const origin='http://127.0.0.1:'+server.address().port;
      try {
        const page=await context.newPage();page.setDefaultTimeout(5000);
        page.on('request',req=>requests.push(req.url()));
        page.on('pageerror',error=>errors.push(error.message));
        await page.goto(origin+'/');
        await expect.poll(()=>page.evaluate(()=>window.fixtureLabel)).toBe('A');
        const first=Object.fromEntries(Object.keys(A.assets).map(key=>[key,counts.get(key)||0]));
        assert.ok(Object.values(first).every(count=>count===1),'First graph must reach HTTP server');
        await page.goto(origin+'/index.html');
        await expect.poll(()=>page.evaluate(()=>window.fixtureLabel)).toBe('A');
        for(const [key,count] of Object.entries(first)) assert.equal(counts.get(key),count,'Immutable browser cache reused: '+key);
        current=B;
        await page.goto(origin+'/');
        await expect.poll(()=>page.evaluate(()=>window.fixtureLabel)).toBe('B');
        for(const key of Object.keys(B.assets)) assert.equal(counts.get(key),1,'New graph fetched, shared assets reused: '+key);
        assert.ok(requests.every(url=>new URL(url).origin===origin));
        assert.deepEqual(errors,[]);
        report.cases.push({name,status:'passed'});console.log('PASS',name);
      } catch(error) {
        report.cases.push({name,status:'failed',error:error.stack||String(error),errors});console.error('FAIL',name,error.message);
      } finally {
        await context.close();
        server.closeAllConnections();
        await new Promise(resolve=>server.close(resolve));
      }
    }
    await test('fingerprinted-module-graph-loads',async h=>{
      await expect(h.notice).toHaveCount(0);
      const paths=h.requests.map(r=>r.path).filter(p=>p.startsWith('/assets/'));
      assert.equal(paths.length,4);
      for (const p of paths) assert.equal(sha(assets[p]),p.split('.').at(-2));
    });
    await test('update-preserves-form-modal-and-focus',async h=>{
      await h.page.locator('#draft').fill('unsaved main');
      await h.page.evaluate(()=>document.querySelector('dialog').showModal());
      await h.page.locator('#dialog-draft').fill('unsaved modal');
      const id=await h.page.evaluate(()=>window.fixtureIdentity);
      h.probe=B.index;
      await h.tick();
      await expect(h.notice).toHaveCount(1);
      await expect(h.page.locator('#draft')).toHaveValue('unsaved main');
      await expect(h.page.locator('dialog')).toBeVisible();
      await expect(h.page.locator('#dialog-draft')).toBeFocused();
      await expect(h.page.locator('#dialog-draft')).toHaveValue('unsaved modal');
      assert.equal(await h.page.evaluate(()=>window.fixtureIdentity),id);
    });
    await test('dismiss-is-not-a-reload-or-repeat-nag',async h=>{
      await h.page.locator('#draft').fill('keep draft');
      h.probe=B.index;await h.tick();
      await h.notice.getByRole('button',{name:'稍后',exact:true}).click();
      await h.tick();await expect(h.notice).toHaveCount(0);
      await expect(h.page.locator('#draft')).toHaveValue('keep draft');
      assert.equal(await h.page.evaluate(()=>window.fixtureLabel),'A');
      h.probe=B.index.replace(B.version,'e'.repeat(64));
      await h.tick();await expect(h.notice).toHaveCount(1);
    });
    await test('explicit-refresh-confirmation-can-cancel',async h=>{
      await h.page.locator('#draft').fill('keep draft');
      h.probe=B.index;await h.tick();
      h.page.once('dialog',dialog=>dialog.dismiss());
      await h.notice.getByRole('button',{name:'保存完成后刷新',exact:true}).click();
      await expect(h.page.locator('#draft')).toHaveValue('keep draft');
      assert.equal(await h.page.evaluate(()=>window.fixtureLabel),'A');
    });
    await test('explicit-accepted-refresh-loads-new-graph',async h=>{
      h.probe=B.index;h.root=B;await h.tick();
      h.page.once('dialog',dialog=>dialog.accept());
      await h.notice.getByRole('button',{name:'保存完成后刷新',exact:true}).click();
      await expect.poll(()=>h.page.evaluate(()=>window.fixtureLabel)).toBe('B');
      await expect(h.notice).toHaveCount(0);
    });
    await test('focus-throttle-and-hidden-tab',async h=>{
      const before=h.probes();
      await h.page.evaluate(()=>{for(let i=0;i<20;i++)window.dispatchEvent(new Event('focus'));});
      assert.equal(h.probes(),before);
      await h.page.evaluate(()=>{window.testVisibility='hidden';});
      await h.page.clock.fastForward(120001);
      assert.equal(h.probes(),before);
      h.probe=B.index;
      await h.page.evaluate(()=>{window.testVisibility='visible';document.dispatchEvent(new Event('visibilitychange'));});
      await expect(h.notice).toHaveCount(1);
      assert.equal(h.probes(),before+1);
    });
    for (const [name,configure] of [
      ['invalid-meta',h=>{h.probe='<html><meta name="ia-frontend-build" content="not-a-hash"></html>';}],
      ['duplicate-meta',h=>{h.probe=B.index.replace('</head>',`<meta name="ia-frontend-build" content="${A.version}"></head>`);}],
      ['wrong-content-type',h=>{h.type='application/json';h.probe=JSON.stringify({version:B.version});}],
      ['oversized-html',h=>{h.probe=B.index+'x'.repeat(262144);}],
      ['upstream-error',h=>{h.status=503;h.probe=B.index;}],
      ['redirect-is-not-followed',h=>{h.status=302;h.location='https://external.invalid/';h.probe='';}],
    ]) await test(name,async h=>{
      configure(h);await h.tick();await expect(h.notice).toHaveCount(0);
      h.status=200;h.type='text/html';h.location=null;h.probe=B.index;
      await h.tick();await expect(h.notice).toHaveCount(1);
    });
    await test('probe-html-stays-inert',async h=>{
      h.probe=B.index.replace('</body>', '<script>window.probeExecuted=true</script><img src="https://external.invalid/pixel"><iframe src="https://external.invalid/frame"></iframe></body>');
      await h.tick();await expect(h.notice).toHaveCount(1);
      assert.equal(await h.page.evaluate(()=>window.probeExecuted),undefined);
    });
    await test('mobile-notice-fits-without-focus-steal',async h=>{
      await h.page.setViewportSize({width:320,height:600});
      await h.page.locator('#draft').focus();
      h.probe=B.index;await h.tick();await expect(h.notice).toBeVisible();
      const box=await h.notice.boundingBox();assert.ok(box.x>=0&&box.x+box.width<=320);
      await expect(h.page.locator('#draft')).toBeFocused();
    });
  } finally {
    await browser.close();
    report.sourceChanged=sha(fs.readFileSync(path.join(ROOT,'frontend/version.js')))!==report.sourceHash;
    report.passed=report.cases.filter(c=>c.status==='passed').length;
    report.failed=report.cases.length-report.passed;
    fs.writeFileSync(path.join(OUTPUT,'report.json'),JSON.stringify(report,null,2)+'\n');
    console.log(`RESULT ${report.passed} passed, ${report.failed} failed; .local/frontend-cache-ui/report.json`);
    if(report.failed||report.sourceChanged)process.exitCode=1;
  }
}
main().catch(error=>{console.error(error.stack||String(error));process.exitCode=1;});
