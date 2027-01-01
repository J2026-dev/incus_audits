#!/usr/bin/env node
"use strict";

// Dependency-free synthetic DOM, clock and network; runs the real app and API modules.
const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
const {test} = require("node:test");
const vm = require("node:vm");
const read = file => fs.readFileSync(path.join(__dirname, "..", file), "utf8");
const app = read("frontend/app.js").replace(/^import\b[^;]+;\n/gm, "");
const transport = read("frontend/api.js").replace(/^export /gm, "");
const policyDefaults = {quota_pct:90, cpu:180, memory_pct:90, processes:512, disk:85, tcp:1000,
  subnet_scan:16, src_count:100, dst_count:100, mbps:500, backup_hours:0};
const flush = () => new Promise(resolve => setImmediate(resolve));

function dashboard(ts, username = "alice", nodes = []) {
  return {ts, administrator:{username, permissions:["settings", "nodes"]}, nodes, services:{},
    trend:[], events:[], pending:[], reports:[], logs:[], active:0, unacked:0, version:"test",
    settings:{...policyDefaults, raw_hours:24, trend_days:7}};
}
function element() {
  const attrs = new Map();
  return {hidden:true, textContent:"", innerHTML:"", scrollIntoView() {},
    setAttribute(name, value) { attrs.set(name, value); }, getAttribute(name) { return attrs.get(name); },
    removeAttribute(name) { attrs.delete(name); }, toggleAttribute() {}};
}
function harness(hash = "overview") {
  let now = 0, timerId = 0, modalError, modalForm;
  const requests = [], timers = new Map(), handles = new Map(), inlineForms = new Set();
  const modalEl = {...element(), open:false, addEventListener() {}, showModal() { this.open = true; },
    close() { if (this.open) { this.open = false; setImmediate(() => this.onclose()); } },
    contains(f) { return f === modalForm; }};
  const modalBody = {replaceChildren() { this.innerHTML = ""; },
    set innerHTML(value) {
      if (modalForm) modalForm.isConnected = false;
      modalForm = null;
      modalError = value ? element() : null;
      this.html = value;
    }};
  const main = {...element(), replaceChildren() {
    for (const f of inlineForms) f.isConnected = false;
    inlineForms.clear();
  }};
  const risk = element();
  const sign = {elements:{username:{value:""}, password:{value:""}}};
  const elements = new Map([["dialog", modalEl], ["#modal", modalBody], ["main", main], ["#sign", sign]]);
  for (const selector of ["#login", "#shell", "#session-account", "#toast", "#error", "#stamp", "#health", "#policy", "#theme", "#close", "#title", "nav"])
    elements.set(selector, {...element(), replaceChildren() { this.innerHTML = ""; }});
  const doc = {
    documentElement:{dataset:{}}, hidden:false, activeElement:{matches:() => false},
    querySelector(sel) { return sel === "#modal .error" ? modalError : elements.get(sel) || null; },
    querySelectorAll:sel => sel === "[data-action=riskAudit]" ? [risk] : [],
    addEventListener(type, fn) { handles.set(type, fn); }, createElement:element,
  };
  function schedule(fn, ms, repeat = false) {
    timers.set(++timerId, {fn, time:now + ms, repeat, ms});
    return timerId;
  }
  async function advance(to) {
    while (true) {
      const [id, task] = [...timers].filter(([, t]) => t.time <= to)
        .sort((a, b) => a[1].time - b[1].time)[0] || [];
      if (!task) break;
      now = task.time;
      if (task.repeat) task.time += task.ms; else timers.delete(id);
      task.fn();
      await flush();
    }
    now = to;
  }
  const disabledViews = () => ({dispose() {}, handlesForm:() => false});
  const context = vm.createContext({AbortController, console, document:doc, localStorage:{},
    location:{hash:"#" + hash}, window:{innerWidth:900, getSelection:() => "", scrollTo() {}, addEventListener() {}},
    matchMedia:() => ({matches:false}), createDataViews:disabledViews, createManagementViews:disabledViews,
    createBackupViews:disabledViews, defaultPreferences:() => ({}),
    loadPreferences:() => ({columns:[], sort:"speed", descending:true}),
    FormData:class { constructor(f) { return Object.entries(f.draft); } },
    setTimeout:schedule, setInterval:(fn, ms) => schedule(fn, ms, true), clearTimeout:id => timers.delete(id),
    fetch(url, init) {
      const request = {route:url.replace("/api/v1/", ""), time:now, signal:init.signal,
        payload:init.body && JSON.parse(init.body), pending:true};
      requests.push(request);
      return new Promise((resolve, reject) => {
        request.reply = (data, status = 200) => {
          request.pending = false;
          resolve({status, ok:status < 400, json:async () => data, headers:{get:() => "application/json"}});
        };
        request.signal?.addEventListener("abort", () => {
          if (request.ignoreAbort) return; // Simulate a response already queued for delivery.
          request.pending = false;
          reject(request.signal.reason);
        }, {once:true});
      });
    },
  });
  vm.runInContext(`${transport}\n${app}\nthis.ui = {refresh, show, go, overview, systemSettings,
    alertKinds, current: () => ({ts:state?.ts, account:state?.administrator?.username, ready:dashboardReady})};`, context);
  function attach(id, draft, inModal = false) {
    const b = {textContent:"保存", disabled:false};
    const form = {draft, isConnected:true, nodeRevision:"revision-1", button:b,
      elements:id === "sign" ? sign.elements : {},
      getAttribute:key => key === "id" ? id : null,
      querySelector(sel) { return sel === "button" ? b : sel === "[data-submit-error]" ? this.error : null; },
      append(node) { this.error = node; }};
    if (inModal) {
      context.ui.show(`<form id="${id}"></form>`);
      modalForm = form;
    } else if (id !== "sign") inlineForms.add(form);
    return form;
  }
  return {ui:context.ui, requests, advance, attach, main, modal:modalEl, modalBody, risk, elements,
    modalError:() => modalError, submit:f => handles.get("submit")({target:f, preventDefault() {}})};
}
async function signedIn(hash, nodes) {
  const h = harness(hash);
  assert.equal(h.requests.length, 1);
  h.requests[0].reply(dashboard(1, "alice", nodes));
  await flush();
  assert.equal(h.ui.current().ts, 1);
  return h;
}

for (const latency of [4000, 6000]) {
  test(`F08: ${latency / 1000}s responses keep applying without overlapping polls`, async () => {
    const h = await signedIn();
    const applied = [], started = [];
    for (const time of [5000, latency < 5000 ? 10000 : 15000, latency < 5000 ? 15000 : 25000]) {
      await h.advance(time);
      const req = h.requests.at(-1);
      started.push(req.time);
      if (latency > 5000) {
        await h.advance(time + 5000);
        assert.strictEqual(h.requests.at(-1), req, "next tick must not supersede a slow poll");
      }
      await h.advance(time + latency);
      assert.strictEqual(h.requests.at(-1), req);
      req.reply(dashboard(time));
      await flush();
      applied.push(h.ui.current().ts);
    }
    assert.deepEqual(applied, started);
    assert.equal(h.requests.length, 4);
  });
}

test("F08: repeated timeouts mark stale data and a later poll recovers", async () => {
  const h = await signedIn();
  await h.advance(75000);
  const timeouts = h.requests.slice(1).filter(req => req.signal.aborted);
  assert.equal(timeouts.length, 2);
  assert.deepEqual(h.requests.map(req => req.time), [0, 5000, 40000, 75000]);
  assert.equal(h.ui.current().ts, 1);
  assert.equal(h.ui.current().ready, false);
  assert.equal(h.risk.disabled, true);
  assert.equal(h.elements.get("#stamp").textContent, "数据已过期");
  h.ui.go("events");
  assert.equal(h.elements.get("#stamp").textContent, "数据已过期", "navigating does not claim stale data is fresh");
  // The request from the previous page is isolated; the next tick can start after it settles.
  h.requests.at(-1).reply(dashboard(2));
  await flush();
  await h.advance(80000);
  h.requests.at(-1).reply(dashboard(3));
  await flush();
  assert.equal(h.ui.current().ts, 3);
  assert.equal(h.ui.current().ready, true);
  assert.match(h.elements.get("#stamp").textContent, /更新于/);
});

test("F08: manual refresh supersedes a poll; subsequent ticks do not supersede the manual refresh", async () => {
  const h = await signedIn();
  await h.advance(5000);
  const poll = h.requests.at(-1);
  poll.ignoreAbort = true;
  const manual = h.ui.refresh();
  const latest = h.requests.at(-1);
  assert.notStrictEqual(latest, poll);
  assert.equal(poll.signal.aborted, true);
  await h.advance(10000);
  assert.strictEqual(h.requests.at(-1), latest);
  latest.reply(dashboard(10));
  await manual;
  poll.reply(dashboard(5));
  await flush();
  assert.equal(h.ui.current().ts, 10);
});

test("F08: a page round trip and a modal open/close both invalidate old polling work", async () => {
  const h = await signedIn();
  await h.advance(5000);
  h.ui.go("events");
  h.ui.go("overview");
  h.requests.at(-1).reply(dashboard(2));
  await flush();
  assert.equal(h.ui.current().ts, 1);
  await h.advance(10000);
  const pollBeforeModal = h.requests.at(-1);
  h.attach("rename", {name:"draft"}, true);
  await h.advance(15000);
  assert.strictEqual(h.requests.at(-1), pollBeforeModal);
  h.modal.close();
  await flush();
  pollBeforeModal.reply({error:"old page error"}, 403);
  await flush();
  assert.equal(h.ui.current().ready, true);
  await h.advance(20000);
  h.requests.at(-1).reply(dashboard(3));
  await flush();
  assert.equal(h.ui.current().ts, 3);
});

test("F08: a late 401 from an old dashboard request cannot sign out a new session", async () => {
  const h = await signedIn();
  await h.advance(5000);
  const old = h.requests.at(-1);
  old.ignoreAbort = true;
  const expired = h.ui.refresh();
  h.requests.at(-1).reply({}, 401);
  await expired;
  assert.equal(h.ui.current().account, undefined);
  assert.equal(h.elements.get("#shell").hidden, true);
  const signin = h.submit(h.attach("sign", {username:"bob", password:"test only"}));
  assert.equal(h.requests.at(-1).route, "login");
  h.requests.at(-1).reply({});
  await flush();
  h.requests.at(-1).reply(dashboard(2, "bob"));
  await signin;
  old.reply({}, 401);
  await flush();
  assert.equal(h.ui.current().account, "bob");
  assert.equal(h.elements.get("#shell").hidden, false);
});

test("F19: rendered bounds match store rules; invalid numeric drafts stay visible and are never posted", async () => {
  const h = await signedIn("settings");
  const html = h.ui.systemSettings(policyDefaults);
  assert.match(html, /<form id="config" novalidate>/);
  const store = read("audit/store.py");
  for (const key of Object.keys(policyDefaults)) {
    const [, min, max] = store.match(new RegExp(`'${key}': \\(\\d+, (\\d+), (\\d+)\\)`));
    assert.match(html, new RegExp(`name="${key}"[^>]+min="${min}" max="${max}" step="1"`));
  }
  const form = h.attach("config", Object.fromEntries(Object.entries(policyDefaults).map(([k, v]) => [k, String(v)])));
  for (const [key, draft, limits] of [["disk", "101", /1–100/], ["disk", "0", /1–100/], ["disk", "80.5", /1–100/],
    ["backup_hours", "721", /0–720/], ["backup_hours", "", /0–720/]]) {
    const old = form.draft[key];
    form.draft[key] = draft;
    await h.submit(form);
    assert.equal(h.requests.length, 1);
    assert.equal(form.button.disabled, false);
    assert.equal(form.error.hidden, false);
    assert.equal(form.error.getAttribute("role"), "alert");
    assert.match(form.error.textContent, /本次未保存/);
    assert.match(form.error.textContent, limits);
    assert.equal(form.draft[key], draft);
    form.draft[key] = old;
  }
  assert.equal(h.elements.get("#toast").hidden, true);
});

test("F19: backend failures are attached to the submitting form, and retries post integer bounds", async () => {
  const h = await signedIn("settings");
  const config = h.attach("config", {...Object.fromEntries(Object.entries(policyDefaults).map(([k, v]) => [k, String(v)])), disk:"100", backup_hours:"720"});
  const policies = h.attach("policies", Object.fromEntries(Object.keys(h.ui.alertKinds).map(k => ["alert_" + k, "2"])));
  const save = h.submit(config);
  const configRequest = h.requests.at(-1);
  assert.equal(configRequest.route, "settings");
  assert.deepEqual(configRequest.payload, {...policyDefaults, disk:100, backup_hours:720});
  configRequest.reply({error:"config rejected"}, 400);
  await save;
  assert.match(config.error.textContent, /本次未保存：config rejected/);
  assert.equal(config.draft.backup_hours, "720");
  assert.equal(policies.error, undefined);
  const policySave = h.submit(policies);
  const policyRequest = h.requests.at(-1);
  assert.equal(policyRequest.payload.alert_cpu, 2);
  policyRequest.reply({error:"policy rejected"}, 403);
  await policySave;
  assert.match(policies.error.textContent, /本次未保存：policy rejected/);
  assert.match(config.error.textContent, /config rejected/);
  assert.equal(policies.draft.alert_cpu, "2");
  const retry = h.submit(config);
  assert.equal(config.error.hidden, true);
  h.requests.at(-1).reply({});
  await flush();
  assert.equal(h.requests.at(-1).route, "dashboard");
  h.requests.at(-1).reply(dashboard(2));
  await retry;
  assert.equal(h.ui.current().ts, 2);
});

for (const [formId, status] of [["rename", 200], ["rename", 409], ["rename", 400], ["pair", 200], ["rebind", 200]]) {
  test(`F20: a late ${formId} ${status} response leaves the new interval modal untouched`, async () => {
    const h = await signedIn();
    const original = h.attach(formId, {id:"1", name:"old draft", confirm:"node-one"}, true);
    const saving = h.submit(original);
    const request = h.requests.at(-1);
    assert.equal(request.route, formId === "rename" ? "node" : formId);
    if (formId !== "pair") assert.equal(request.payload.node_revision, "revision-1");
    h.modal.close();
    const newForm = h.attach("interval", {id:"1", interval:"45"}, true);
    const content = h.modalBody.html;
    request.reply(status === 200 ? {code:"must-not-be-displayed"} : {error:"old error"}, status);
    await saving;
    await flush();
    assert.equal(h.requests.length, 2, "a stale completion should not refresh or replace the new modal");
    assert.equal(h.modal.open, true);
    assert.equal(h.modalBody.html, content);
    assert.equal(newForm.isConnected, true);
    assert.equal(newForm.draft.interval, "45");
    assert.equal(h.modalError().hidden, true);
  });
}

test("F20: reopening the same form does not give an old request ownership of the new draft", async () => {
  const h = await signedIn();
  const old = h.attach("rename", {id:"1", name:"first draft"}, true);
  const save = h.submit(old);
  h.modal.close();
  const reopened = h.attach("rename", {id:"1", name:"second draft"}, true);
  h.requests.at(-1).reply({});
  await save;
  await flush();
  assert.equal(h.modal.open, true);
  assert.equal(reopened.isConnected, true);
  assert.equal(reopened.draft.name, "second draft");
});

test("F20: an inline settings save cannot close a modal opened while it was pending", async () => {
  const h = await signedIn("settings");
  const config = h.attach("config", Object.fromEntries(Object.entries(policyDefaults).map(([k, v]) => [k, String(v)])));
  const save = h.submit(config);
  const interval = h.attach("interval", {id:"1", interval:"45"}, true);
  h.requests.at(-1).reply({});
  await save;
  assert.equal(h.modal.open, true);
  assert.equal(interval.isConnected, true);
  assert.equal(interval.draft.interval, "45");
});

test("F20: an active modal gets its own error, and a successful retry closes it", async () => {
  const h = await signedIn("nodes");
  const rename = h.attach("rename", {id:"1", name:"retained"}, true);
  const failure = h.submit(rename);
  h.requests.at(-1).reply({error:"name rejected"}, 400);
  await failure;
  assert.equal(h.modal.open, true);
  assert.equal(h.modalError().hidden, false);
  assert.equal(h.modalError().textContent, "name rejected");
  assert.equal(rename.draft.name, "retained");
  const save = h.submit(rename);
  h.requests.at(-1).reply({});
  await flush();
  assert.equal(h.modal.open, false);
  assert.deepEqual(h.requests.map(req => req.route), ["dashboard", "node", "node", "dashboard"]);
  h.requests.at(-1).reply(dashboard(2));
  await save;
  assert.equal(h.ui.current().ts, 2);
});

test("F25: the overview uses a neutral heading for the first five nodes in custom display order", async () => {
  const nodes = [5, 2, 1, 4, 3, 6].map(id => ({id, name:`Test node ${id}`, seen:id, instances:[]}));
  const h = await signedIn("overview", nodes);
  const html = h.ui.overview();
  assert.match(html, /节点概览/);
  assert.doesNotMatch(html, /最近接入节点/);
  assert.deepEqual([...html.matchAll(/<b>Test node (\d)<\/b>/g)].map(m => +m[1]), [5, 2, 1, 4, 3]);
  assert.deepEqual(nodes.map(n => n.id), [5, 2, 1, 4, 3, 6]);
});
