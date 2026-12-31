#!/usr/bin/env node
'use strict';
// Offline module test: node tools/backup_center_ui_test.cjs. No server, storage or external packages.
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const source = fs.readFileSync(path.join(__dirname, '../frontend/backups.js'), 'utf8');
const now = 2000000000;
const uuid = i => `12345678-1234-4234-8234-${String(i).padStart(12,'0')}`;
const name = i => `ia-backup-${i.toString(16).padStart(64,'0')}.tar.gz`;
const escapeHTML = v => String(v ?? '').replaceAll('&','&amp;').replaceAll('<','&lt;').replaceAll('>','&gt;').replaceAll('"','&quot;');
const xss = '<img src=x onerror="fail()">';
const defer = () => { let resolve; const promise = new Promise(r => {resolve = r;}); return {promise,resolve}; };
function object(i) {
  return {object_name:name(i), size_bytes:1024, modified:now-5, verification:null,
    receipt:{id:uuid(i), node:1, target:'default/source', uuid:uuid(1000+i), status:'succeeded',
      artifact:{object_name:name(i), size_bytes:1024, sha256:'b'.repeat(64)}}};
}
function snapshot(node, objects = [object(1)]) {
  return {ts:now, nodes:(node === null ? [1,2] : [node]).map(id => ({node:id, node_revision:`m${id}`,
    ready:true, busy:false, restore_ready:true, restore_busy:false, latest:null,
    catalog:id === 2 ? null : {observed:now-2, quota_used:0, quota_available:null, truncated:false,
      ...(node === null ? {count:objects.length} : {objects})}}))};
}
function task(status) {
  return {id:uuid(999), action:'verify', status, result:status === 'succeeded' ? 'verified' : null,
    created:now-10, finished:status === 'succeeded' ? now : null, source_job:uuid(1)};
}

// Minimal DOM surface used by the injected view. Detached controls remain callable
// so races can replay old buttons and submissions after a render, close or dispose.
function dom() {
  let html = '', controls = [], selectors = {}, form;
  const main = {
    isConnected:true,
    get innerHTML() { return html; },
    set innerHTML(value) {
      for (const c of controls) c.isConnected = false;
      controls = []; selectors = {}; html = value;
      if (html.includes('id="backups-page"')) selectors['#backups-page'] = {};
      for (const [,id,attrs,options] of html.matchAll(/<select id="([^"]+)"([^>]*)>([\s\S]*?)<\/select>/g)) {
        const selected = options.match(/value="([^"]*)" selected/);
        const c = {value:selected?.[1] ?? '', isConnected:true, disabled:attrs.includes('disabled'), focus(){}};
        controls.push(c); selectors['#'+id] = c;
      }
      for (const [,action,id,attrs] of html.matchAll(/<button [^>]*data-action="([^"]+)" data-id="([^"]*)"([^>]*)>/g))
        controls.push({dataset:{action,id}, isConnected:true, disabled:attrs.includes('disabled')});
    },
    querySelector:selector => selectors[selector],
    replaceChildren() { this.innerHTML = ''; },
    contains:b => controls.includes(b),
    ownerDocument:{querySelector:selector => selector === '#archive-confirm' ? form : null},
  };
  function showDetail(title, subtitle, body) {
    assert.match(body, /<form id="archive-confirm"/);
    assert.match(body, /name="confirm"/);
    if (form) form.isConnected = false;
    const dialog = {open:true, close() { this.open = false; }};
    const alert = {hidden:true};
    form = {title, subtitle, body, alert, dialog, isConnected:true, elements:{confirm:{value:''}},
      closest:s => s === 'dialog' ? dialog : null, querySelector:s => s === '[role="alert"]' ? alert : null,
      addEventListener(type,listener) { assert.equal(type,'submit'); this.submit = listener; },
      async send(value) {
        this.elements.confirm.value = value;
        let prevented = false, stopped = false;
        await this.submit({preventDefault(){prevented = true;},stopPropagation(){stopped = true;}});
        assert.ok(prevented && stopped, 'submit must not reach the app form handler');
      }};
  }
  const find = (action,id) => controls.find(b => b.dataset?.action === action && (id === undefined || b.dataset.id === String(id)));
  return {main, showDetail, find, form:() => form};
}

function harness(createBackupViews) {
  const ui = dom();
  const state = {demo:false, administrator:{username:'test', superuser:false, permissions:['backup']},
    nodes:[1,2].map(id => ({id, name:id === 1 ? '节点'+xss : '节点二', online:true,
      revision:'alias', management_revision:`m${id}`, remote_backup_ready:true, remote_backup_busy:false}))};
  const calls = [], histories = [], restored = [];
  const h = {...ui, state, calls, histories, restored, active:true,
    read:node => snapshot(node), write:() => ({id:uuid(999),status:'pending'}),
    writes:() => calls.filter(c => c.route === 'backup/archive/request'),
    html:() => ui.main.innerHTML, select:which => ui.main.querySelector('#archive-'+which),
    change(which, value) {
      const c = this.select(which);
      assert.ok(c && !c.disabled,`expected enabled filter ${which}`);
      c.value = String(value); return c.onchange();
    },
    click(action,id) {
      const b = ui.find(action,id);
      assert.ok(b && !b.disabled, `expected enabled ${action} ${id || ''}`);
      return this.view.handleAction(action,b);
    },
    mount() { return this.view.mount(ui.main); },
    async enter() { await this.mount(); await this.change('node',1); },
  };
  h.view = createBackupViews({getState:() => state, hasPermission:p => state.administrator.permissions.includes(p),
    isActive:() => h.active, escapeHTML, formatDate:t => 'T'+t, formatBytes:n => n+' B', showDetail:ui.showDetail,
    openHistory:q => histories.push(q), openRestore:r => restored.push(r),
    api:async(route,body) => {
      calls.push({route,body});
      if (route === 'backup/archives') return h.read(body.node);
      assert.equal(route,'backup/archive/request');
      return h.write(body);
    }});
  return h;
}

async function navigation(h) {
  await h.mount();
  assert.deepEqual(h.calls,[{route:'backup/archives',body:{node:null}}]);
  for (const command of ['container-backup-config','remote-backup-enable','remote-restore-enable','remote-archive-enable'])
    assert.ok(h.html().includes(command));
  for (const action of ['backupPlans','backupHistory','restoreHistory']) {
    assert.ok(h.find(action,1) && h.find(action,2));
    assert.equal(await h.view.handleAction(action,h.find(action,2)),false);
  }
  assert.match(h.html(),/目录未知/);
  assert.match(h.html(),/配额已用 0 B · 可用 未知/);
  assert.ok(!h.html().includes(xss) && h.html().includes(escapeHTML(xss)));
  assert.ok(!h.find('archiveList'));
  await h.click('archiveNode',1);
  assert.deepEqual(h.calls[1],{route:'backup/archives',body:{node:1}});
  const control = h.select('node');
  h.state.ts = now+1; h.state.nodes.reverse(); await h.mount();
  assert.equal(h.select('node').value,'1');
  assert.equal(control.isConnected,false);
  const next = h.select('node');
  for (let i=0;i<5;i++) { h.state.ts++; await h.mount(); }
  assert.equal(h.select('node'),next);
  assert.equal(h.calls.length,2);
  await h.click('archiveRefresh');
  await h.change('node',2);
  assert.ok(h.find('archiveList') && !h.find('archiveRestore'));
  await h.change('node','');
  assert.deepEqual(h.calls.map(c => c.body),[{node:null},{node:1},{node:1},{node:2},{node:null}]);
  assert.equal(h.writes().length,0);
}

async function matching(h) {
  const objects = Array.from({length:11}, (_,i) => object(i+1));
  objects[0].verification = {observed:now-1,result:'verified'};
  objects[1].size_bytes = null;
  objects[2].size_bytes = 100;
  objects[3].receipt = null; objects[3].object_name = xss;
  objects[4].receipt.node = 2;
  objects[5].receipt.artifact.object_name = name(5);
  objects[6].receipt.status = 'failed';
  objects[7].receipt.artifact.sha256 = 'invalid';
  objects[8].receipt.target = '../source';
  objects[9].receipt.uuid = 'invalid';
  objects[10].receipt.id = 'invalid';
  h.read = node => {
    const data = snapshot(node,objects);
    data.nodes[0].catalog.truncated = true;
    return data;
  };
  await h.enter();
  assert.match(h.html(),/已匹配 3 · 未匹配 8/);
  assert.match(h.html(),/目录已截断/); assert.match(h.html(),/长度冲突/);
  assert.match(h.html(),/目录长度 未知/); assert.match(h.html(),/回读结果未知/);
  assert.match(h.html(),/字节一致/); assert.match(h.html(),/不是可恢复证明/);
  assert.ok(!h.html().includes(xss));
  assert.equal((h.html().match(/data-action="archiveRestore"/g)||[]).length,2);
  assert.ok(!h.find('archiveRestore',uuid(3)) && !h.find('archiveVerify',uuid(4)));
  await h.click('archiveHistory',uuid(2));
  assert.deepEqual(h.histories,[{node:1,target:'default/source',uuid:uuid(1002)}]);
  await h.click('archiveRestore',uuid(1));
  await h.click('archiveRestore',uuid(2));
  assert.deepEqual(h.restored,[objects[0].receipt,objects[1].receipt]);
  const old = h.find('archiveRestore',uuid(1));
  const key = 'default/source@'+uuid(1002);
  await h.change('instance',key);
  assert.ok(!h.html().includes(name(1)) && h.html().includes(name(2)));
  h.state.nodes[0].remote_backup_ready = false;
  await h.mount();
  assert.equal(h.select('instance').value,key);
  assert.equal(h.calls.length,2);
  assert.ok(!h.find('archiveVerify').disabled, 'archive authorization is independent');
  await h.click('archiveRefresh');
  assert.equal(h.select('instance').value,key);
  await h.change('instance','unmatched');
  assert.ok(!h.find('archiveHistory') && !h.find('archiveVerify') && !h.find('archiveRestore'));
  await h.view.handleAction('archiveRestore',old);
  assert.equal(h.restored.length,2);
  assert.equal(h.writes().length,0);
}

async function confirmation(h) {
  await h.enter();
  await h.click('archiveList');
  const first = h.form();
  await first.send('读取归档目录 ');
  assert.equal(first.alert.hidden,false);
  assert.equal(h.writes().length,0);
  h.state.nodes[0].online = false;
  await h.mount(); await first.send('读取归档目录');
  assert.equal(h.writes().length,0);
  assert.ok(h.find('archiveList').disabled);
  h.state.nodes[0].online = true; await h.mount();
  first.dialog.close(); await first.send('读取归档目录');
  assert.equal(h.writes().length,0);
  await h.click('archiveList');
  const pending = defer(); h.write = () => pending.promise;
  const form = h.form(), sent = form.send('读取归档目录');
  await form.send('读取归档目录'); await h.mount();
  assert.deepEqual(h.writes(),[{route:'backup/archive/request',body:{node:1,node_revision:'m1',action:'list',confirm:'读取归档目录'}}]);
  assert.ok(h.select('node').disabled);
  pending.resolve({id:uuid(990),status:'pending'}); await sent;
  assert.match(h.html(),/已排队/); assert.ok(h.find('archiveVerify').disabled);
  assert.equal(h.calls.length,3,'no implicit refresh or re-submit');
  await h.click('archiveRefresh');
  assert.ok(h.find('archiveList').disabled,'old snapshot must not unlock a pending submission');
  h.read = node => {
    const data = snapshot(node);
    data.nodes[0].latest = {...task('succeeded'),id:uuid(990),action:'list',result:'listed',source_job:null};
    return data;
  };
  await h.click('archiveRefresh');
  await h.click('archiveVerify',uuid(1));
  const verify = h.form();
  assert.ok(verify.body.includes(name(1)) && verify.body.includes(uuid(1)));
  await verify.send('读取归档目录');
  assert.equal(h.writes().length,1);
  await verify.send('回读校验');
  assert.deepEqual(h.writes()[1],{route:'backup/archive/request',body:{node:1,node_revision:'m1',action:'verify',source_job:uuid(1),confirm:'回读校验'}});
  assert.equal(h.calls.length,6);
}
async function interlocks(h) {
  const row = {};
  h.read = node => { const d = snapshot(node); Object.assign(d.nodes[0],row); return d; };
  await h.enter();
  for (const patch of [{busy:true}, {restore_busy:true}, {latest:task('claimed')}, {latest:task('pending')},
    {ready:false}, {restore_ready:false}]) {
    for (const key of Object.keys(row)) delete row[key];
    Object.assign(row,patch); await h.click('archiveRefresh');
    for (const action of ['archiveVerify','archiveList','archiveRestore']) {
      const expected = action === 'archiveRestore' ? patch.ready !== false : patch.restore_ready !== false;
      assert.equal(h.find(action).disabled,expected,action+JSON.stringify(patch));
    }
    await h.click('archiveHistory');
  }
  delete row.restore_ready;
  await h.click('archiveRefresh');
  const node = h.state.nodes[0];
  for (const [key,value] of [['remote_backup_busy',true],['online',false]]) {
    const b = h.find('archiveRestore');
    node[key] = value;
    await h.view.handleAction('archiveRestore',b);
    await h.view.handleAction('archiveVerify',h.find('archiveVerify'));
    assert.equal(h.restored.length,0); assert.ok(!h.form());
    await h.mount();
    assert.ok(h.find('archiveList').disabled && h.find('archiveRestore').disabled);
    node[key] = !value; await h.mount();
  }
  h.state.demo = true; await h.enter();
  for (const action of ['archiveList','archiveVerify','archiveRestore']) {
    const b = h.find(action); assert.ok(b.disabled);
    b.disabled = false; await h.view.handleAction(action,b);
  }
  assert.ok(!h.form()); assert.equal(h.restored.length,0);
  h.state.administrator.permissions = []; await h.mount();
  assert.equal(h.html(),'');
  assert.equal(h.writes().length,0);
}

async function stale(h) {
  const pending = defer();
  h.read = () => pending.promise;
  const loading = h.mount();
  await h.mount(); assert.equal(h.calls.length,1);
  h.read = node => snapshot(node);
  await h.change('node',1);
  pending.resolve(snapshot(null)); await loading;
  assert.ok(h.html().includes(name(1)));
  const delayed = defer(); h.read = () => delayed.promise;
  const older = h.click('archiveRefresh');
  h.read = node => snapshot(node);
  await h.change('node',2);
  delayed.resolve(snapshot(1)); await older;
  assert.equal(h.select('node').value,'2'); assert.ok(!h.html().includes(name(1)));
  await h.change('node',1);
  await h.click('archiveVerify');
  const form = h.form(), old = h.find('archiveRestore');
  h.state.nodes[0].management_revision = 'new';
  await form.send('回读校验'); await h.view.handleAction('archiveRestore',old);
  assert.equal(h.writes().length,0); assert.equal(h.restored.length,0);
  await h.mount();
  assert.ok(!form.dialog.open && !h.html().includes(name(1)));
  assert.match(h.html(),/节点版本已变化/);
  h.state.nodes[0].management_revision = 'm1'; await h.enter();
  await h.click('archiveVerify');
  const unprivileged = h.form();
  h.state.administrator.permissions = [];
  await unprivileged.send('回读校验'); await h.mount();
  assert.equal(h.writes().length,0); assert.equal(h.html(),'');
  h.state.administrator.permissions = ['backup']; await h.enter();
  const write = defer(); h.write = () => write.promise;
  await h.click('archiveList'); const inFlight = h.form().send('读取归档目录');
  h.state.administrator.username = 'another'; await h.mount();
  write.resolve({id:uuid(999),status:'pending'}); await inFlight;
  assert.ok(!h.html().includes(uuid(999)) && !h.html().includes(name(1)));
  const late = defer(); h.read = () => late.promise;
  const opening = h.change('node',1);
  h.view.dispose(); h.read = node => snapshot(node); await h.mount();
  late.resolve(snapshot(1)); await opening;
  assert.ok(!h.html().includes(name(1)));
  h.active = false; await h.mount(); assert.equal(h.html(),'');
}

async function generation(h) {
  await h.mount();
  const late = defer(); h.read = () => late.promise;
  const old = h.change('node',1);
  h.state.nodes[0].management_revision = 'replacement';
  h.read = node => {
    const d = snapshot(node);
    d.nodes[0].node_revision = 'replacement';
    return d;
  };
  await h.mount();
  late.resolve(snapshot(1)); await old;
  assert.equal(h.select('node').value,'');
  assert.ok(!h.html().includes(name(1)) && !h.find('archiveRestore'));
  await h.change('node',1);
  await h.click('archiveList');
  const oldForm = h.form();
  h.state.nodes.shift();
  h.read = () => ({ts:now,nodes:snapshot(2).nodes});
  await h.mount(); await oldForm.send('读取归档目录');
  assert.ok(!h.html().includes(name(1)) && !oldForm.dialog.open);
  assert.equal(h.writes().length,0);
}

async function recheck(h) {
  const objects = ['missing','mismatch','failed','verified'].map((result,i) =>
    ({...object(i+1),verification:{observed:now-1,result}}));
  h.read = node => snapshot(node,objects);
  await h.enter();
  for (let i=1; i<=3; i++) {
    assert.ok(!h.find('archiveRestore',uuid(i)));
    assert.ok(!h.find('archiveVerify',uuid(i)).disabled);
  }
  assert.match(h.html(), /请先重新回读校验/);
  assert.match(h.html(), /仅代表当时状态/);
  assert.ok(h.find('archiveRestore',uuid(4)));
  objects[0].verification = {observed:now,result:'verified'};
  await h.click('archiveRefresh');
  assert.ok(h.find('archiveRestore',uuid(1)));
  objects[0].verification.observed = now+1;
  await h.click('archiveRefresh');
  assert.match(h.html(),/快照不完整/);
  assert.ok(!h.find('archiveRestore'));
}

async function malformed(h) {
  await h.enter();
  for (const bad of [null, snapshot(2), snapshot(1,[object(1),object(1)]),
    snapshot(1,Array.from({length:257},(_,i) => object(i+1))), snapshot(1,[{...object(1),size_bytes:-1}])]) {
    h.read = () => bad; await h.click('archiveRefresh');
    assert.match(h.html(),/role="alert"/);
    assert.ok(!h.find('archiveRestore') && h.find('archiveList').disabled);
  }
  h.read = () => { throw Error(xss); }; await h.click('archiveRefresh');
  assert.ok(!h.html().includes(xss) && h.html().includes(escapeHTML(xss)));
  h.read = () => snapshot(1,[]); await h.click('archiveRefresh');
  assert.match(h.html(),/本次目录快照为空/);
  h.write = () => ({id:'bad',status:'pending'});
  await h.click('archiveList'); await h.form().send('读取归档目录');
  assert.match(h.html(),/未收到有效的排队回执/);
  assert.ok(h.find('archiveList').disabled);
  await h.click('archiveRefresh'); await h.click('archiveList');
  h.write = () => { throw Error(xss); }; await h.form().send('读取归档目录');
  assert.ok(!h.html().includes(xss) && h.html().includes(escapeHTML(xss)));
  assert.equal(h.writes().length,2);
}

(async () => {
  const {createBackupViews} = await import('data:text/javascript;base64,'+Buffer.from(source).toString('base64'));
  for (const test of [navigation,matching,confirmation,interlocks,stale,generation,recheck,malformed]) {
    const h = harness(createBackupViews);
    await test(h); h.view.dispose();
    console.log('PASS',test.name);
  }
})().catch(error => { console.error(error.stack?.replace(/data:text\/javascript;base64,[\w+/=]+/g,'backups.js') || error); process.exitCode = 1; });
