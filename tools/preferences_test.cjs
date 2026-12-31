#!/usr/bin/env node
"use strict";

// Offline, dependency-free: node tools/preferences_test.cjs (from any cwd).
const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
const {test} = require("node:test");

const source = fs.readFileSync(path.join(__dirname, "../frontend/preferences.js"), "utf8");
const modulePromise = import(`data:text/javascript;base64,${Buffer.from(source).toString("base64")}`);
const SORT_KEYS = ["speed", "risk_count", "connections", "src_count", "dst_count", "rx", "tx",
  "rx_rate", "tx_rate", "tcp", "cpu", "memory", "disk"];
const COLUMN_KEYS = ["identity", "resources", "disk", "speed", "connections", "peers", "traffic", "control"];
const DEFAULTS = {version: 1, sort: "speed", descending: true, columns: COLUMN_KEYS};
const PREFIX = "incus:instance-preferences:v1:";

function memoryStorage() {
  const data = new Map();
  const calls = [];
  return {
    data, calls,
    getItem(key) { calls.push(["get", key]); return data.get(key) ?? null; },
    setItem(key, value) { calls.push(["set", key]); data.set(key, value); },
    removeItem(key) { calls.push(["remove", key]); data.delete(key); },
    clear() { throw Error("Must never clear other accounts or unrelated storage"); },
  };
}

test("exports match the actual sort fields and eight table columns", async () => {
  const m = await modulePromise;
  assert.deepEqual(Object.keys(m).sort(), ["INSTANCE_COLUMNS", "INSTANCE_SORT_KEYS", "clearPreferences",
    "defaultPreferences", "loadPreferences", "normalizePreferences", "savePreferences"].sort());
  assert.deepEqual(m.INSTANCE_SORT_KEYS, SORT_KEYS);
  assert.deepEqual(m.INSTANCE_COLUMNS, [
    {key: "identity", label: "容器 / 项目", required: true},
    {key: "resources", label: "CPU / 内存"},
    {key: "disk", label: "系统盘"},
    {key: "speed", label: "实时速率"},
    {key: "connections", label: "连接"},
    {key: "peers", label: "来源 / 去向 IP"},
    {key: "traffic", label: "累计收发"},
    {key: "control", label: "手动处置"},
  ]);
  assert.ok(Object.isFrozen(m.INSTANCE_SORT_KEYS));
  assert.ok(Object.isFrozen(m.INSTANCE_COLUMNS));
  assert.ok(m.INSTANCE_COLUMNS.every(Object.isFrozen));
});

test("defaults and loaded results are fresh, independent objects", async () => {
  const m = await modulePromise;
  const first = m.defaultPreferences();
  assert.deepEqual(first, DEFAULTS);
  first.sort = "disk";
  first.columns.length = 0;
  assert.deepEqual(m.defaultPreferences(), DEFAULTS);
  const storage = memoryStorage();
  const loaded = m.loadPreferences(storage, "alice");
  loaded.columns.pop();
  assert.deepEqual(m.loadPreferences(storage, "alice"), DEFAULTS);
  assert.ok(storage.calls.every(([operation]) => operation === "get"));
});

test("two accounts are isolated and casing/whitespace normalize to one scope", async () => {
  const m = await modulePromise;
  const storage = memoryStorage();
  const alice = {version: 1, sort: "cpu", descending: false, columns: ["disk", "identity"]};
  const bob = {version: 1, sort: "risk_count", descending: true, columns: ["connections", "peers"]};
  assert.equal(m.savePreferences(storage, " Alice ", alice), true);
  assert.equal(m.savePreferences(storage, "BOB", bob), true);
  assert.deepEqual([...storage.data.keys()], [PREFIX + "alice", PREFIX + "bob"]);
  assert.deepEqual(m.loadPreferences(storage, "ALICE"), m.normalizePreferences(alice));
  assert.deepEqual(m.loadPreferences(storage, " bob "), m.normalizePreferences(bob));
  assert.deepEqual(m.loadPreferences(storage, "charlie"), DEFAULTS);
  assert.equal(m.savePreferences(storage, "alice2", alice), true);
  assert.equal(storage.data.size, 3);
});

test("username scopes match administrator format and never share an anonymous key", async () => {
  const m = await modulePromise;
  const storage = memoryStorage();
  for (const scope of [undefined, null, 7, {}, [], "", " ", "-admin", "_admin", ".admin", "alice/bob",
    "alice:bob", "alice bob", "管理员", "K", "<script>", "alice\nadmin", "a".repeat(33), "a".repeat(10000),
    {toString() { throw Error("Do not coerce scopes"); }}]) {
    assert.deepEqual(m.loadPreferences(storage, scope), DEFAULTS);
    assert.equal(m.savePreferences(storage, scope, DEFAULTS), false);
    assert.equal(m.clearPreferences(storage, scope), false);
  }
  assert.equal(storage.calls.length, 0);
  for (const scope of ["a", "A.B_c-9", "9" + "x".repeat(31)]) {
    assert.equal(m.savePreferences(storage, scope, DEFAULTS), true);
    assert.ok(storage.data.has(PREFIX + scope.toLowerCase()));
  }
});

test("invalid schema/version and corrupted/oversized JSON safely fall back", async () => {
  const m = await modulePromise;
  const storage = memoryStorage();
  for (const raw of ["{", "undefined", "", "null", "[]", "true", "12", '"text"', "{}",
    '{"version":0}', '{"version":2,"sort":"cpu","columns":[]}', '{"version":"1"}',
    '{"version":null}', '{"version":1,"sort":"' + "x".repeat(5000) + '"}']) {
    storage.data.set(PREFIX + "alice", raw);
    assert.deepEqual(m.loadPreferences(storage, "alice"), DEFAULTS);
  }
  for (const value of [undefined, null, false, 1, "text", [], {}, {sort: "cpu"},
    {version: 2, sort: "cpu"}, {version: "1"}, {version: NaN}]) {
    assert.deepEqual(m.normalizePreferences(value), DEFAULTS);
  }
  const crowded = Object.fromEntries(Array.from({length: 1000}, (_, i) => ["extra" + i, "secret"]));
  assert.deepEqual(m.normalizePreferences({...crowded, version: 1, sort: "cpu", columns: []}), DEFAULTS);
  assert.deepEqual(m.normalizePreferences({version: 1, columns: new Array(100000)}), DEFAULTS);
});

test("only allowed sort enums and actual booleans survive normalization", async () => {
  const m = await modulePromise;
  for (const sort of SORT_KEYS) {
    assert.equal(m.normalizePreferences({version: 1, sort, descending: false}).sort, sort);
  }
  for (const sort of ["name", "risk", "constructor", "__proto__", "toString", "<img onerror=alert(1)>",
    "cpu".repeat(10000), null, {}, ["cpu"], 1]) {
    assert.equal(m.normalizePreferences({version: 1, sort}).sort, "speed");
  }
  for (const descending of ["false", "true", 0, 1, null, {}, [], new Boolean(false)]) {
    assert.equal(m.normalizePreferences({version: 1, descending}).descending, true);
  }
  assert.equal(m.normalizePreferences({version: 1, descending: false}).descending, false);
});

test("columns are allowlisted, deduplicated, ordered and always include identity", async () => {
  const m = await modulePromise;
  assert.deepEqual(m.normalizePreferences({version: 1, columns: []}).columns, ["identity"]);
  assert.deepEqual(m.normalizePreferences({version: 1, columns: ["control", "disk", "control", "speed"]}).columns,
    ["identity", "disk", "speed", "control"]);
  assert.deepEqual(m.normalizePreferences({version: 1, columns: [...COLUMN_KEYS].reverse()}).columns, COLUMN_KEYS);
  assert.deepEqual(m.normalizePreferences({version: 1, columns: ["__proto__", "prototype", "constructor", "unknown",
    "<svg/onload=alert(1)>", "x".repeat(10000), 1, null, {}, ["disk"]]}).columns, ["identity"]);
  for (const columns of [undefined, null, false, {}, "disk"]) {
    assert.deepEqual(m.normalizePreferences({version: 1, columns}).columns, COLUMN_KEYS);
  }
});

test("prototype keys, inherited fields, getters and proxies cannot inject data or execute accessors", async () => {
  const m = await modulePromise;
  for (const key of ["__proto__", "constructor", "prototype"]) {
    const value = JSON.parse(`{"version":1,"sort":"cpu","${key}":{"polluted":true}}`);
    assert.deepEqual(m.normalizePreferences(value), DEFAULTS);
  }
  assert.equal(Object.prototype.polluted, undefined);
  const inherited = Object.create({version: 1, sort: "cpu", descending: false, columns: []});
  assert.deepEqual(m.normalizePreferences(inherited), DEFAULTS);
  const nullPrototype = Object.assign(Object.create(null), {version: 1, sort: "cpu", columns: []});
  assert.deepEqual(m.normalizePreferences(nullPrototype), {...DEFAULTS, sort: "cpu", columns: ["identity"]});
  let calls = 0;
  const input = {version: 1};
  for (const key of ["sort", "descending", "columns"]) {
    Object.defineProperty(input, key, {get() { calls++; throw Error("getter"); }});
  }
  assert.deepEqual(m.normalizePreferences(input), DEFAULTS);
  const columns = ["disk"];
  Object.defineProperty(columns, 0, {get() { calls++; throw Error("column getter"); }});
  assert.deepEqual(m.normalizePreferences({version: 1, columns}).columns, ["identity"]);
  const withVersionGetter = Object.defineProperty({}, "version", {get() { calls++; throw Error("version getter"); }});
  assert.deepEqual(m.normalizePreferences(withVersionGetter), DEFAULTS);
  assert.equal(calls, 0);
  for (const proxy of [new Proxy({}, {getPrototypeOf() { throw Error("prototype"); }}),
    new Proxy({}, {ownKeys() { throw Error("keys"); }}),
    new Proxy({version: 1}, {getOwnPropertyDescriptor() { throw Error("descriptor"); }})]) {
    assert.deepEqual(m.normalizePreferences(proxy), DEFAULTS);
  }
  const revoked = Proxy.revocable({}, {});
  revoked.revoke();
  assert.deepEqual(m.normalizePreferences(revoked.proxy), DEFAULTS);
});

test("serialization contains exactly four canonical fields and no raw or sensitive input", async () => {
  const m = await modulePromise;
  const storage = memoryStorage();
  const value = {version: 1, sort: "tx_rate", descending: false, columns: ["traffic", "identity", "traffic", "invalid"],
    nodes: [{name: "private-node"}], instances: ["private-instance"], search: "private-search",
    token: "private-token", password: "private-password", credentials: "private-credentials",
    authentication: "private-auth", notes: "private-note", raw: "private-input",
    toJSON() { throw Error("Input serialization must never execute"); }};
  value.self = value;
  assert.equal(m.savePreferences(storage, "alice", value), true);
  const raw = storage.data.get(PREFIX + "alice");
  assert.equal(raw, '{"version":1,"sort":"tx_rate","descending":false,"columns":["identity","traffic"]}');
  assert.deepEqual(Object.keys(JSON.parse(raw)), ["version", "sort", "descending", "columns"]);
  assert.equal(raw.includes("private-"), false);
  assert.equal(raw.includes("alice"), false);
  assert.deepEqual(m.loadPreferences(storage, "alice"), m.normalizePreferences(value));
  assert.equal(m.savePreferences(storage, "alice", {version: 9, token: "private-token"}), true);
  assert.equal(storage.data.get(PREFIX + "alice"), JSON.stringify(DEFAULTS));
});

test("storage denials, quota errors and throwing method getters never escape", async () => {
  const m = await modulePromise;
  const denied = {
    getItem() { throw Error("SecurityError"); },
    setItem() { throw Error("QuotaExceededError"); },
    removeItem() { throw Error("SecurityError"); },
  };
  const throwingGetters = {};
  for (const key of ["getItem", "setItem", "removeItem"]) {
    Object.defineProperty(throwingGetters, key, {get() { throw Error("Storage denied"); }});
  }
  for (const storage of [undefined, null, {}, denied, throwingGetters]) {
    assert.deepEqual(m.loadPreferences(storage, "alice"), DEFAULTS);
    assert.equal(m.savePreferences(storage, "alice", DEFAULTS), false);
    assert.equal(m.clearPreferences(storage, "alice"), false);
  }
  const storage = memoryStorage();
  m.savePreferences(storage, "alice", {...DEFAULTS, sort: "cpu"});
  const before = storage.data.get(PREFIX + "alice");
  storage.setItem = denied.setItem;
  assert.equal(m.savePreferences(storage, "alice", DEFAULTS), false);
  assert.equal(storage.data.get(PREFIX + "alice"), before);
  storage.removeItem = denied.removeItem;
  assert.equal(m.clearPreferences(storage, "alice"), false);
  assert.equal(storage.data.get(PREFIX + "alice"), before);
});

test("reset removes only the current scope and loading afterward returns defaults", async () => {
  const m = await modulePromise;
  const storage = memoryStorage();
  storage.data.set("unrelated-setting", "keep");
  storage.data.set("incus:instance-preferences:v2:alice", "keep-future-version");
  m.savePreferences(storage, "alice", {...DEFAULTS, sort: "cpu"});
  m.savePreferences(storage, "bob", {...DEFAULTS, sort: "memory", columns: []});
  const bob = storage.data.get(PREFIX + "bob");
  storage.calls.length = 0;
  assert.equal(m.clearPreferences(storage, " ALICE "), true);
  assert.deepEqual(storage.calls, [["remove", PREFIX + "alice"]]);
  assert.equal(storage.data.has(PREFIX + "alice"), false);
  assert.equal(storage.data.get(PREFIX + "bob"), bob);
  assert.equal(storage.data.get("unrelated-setting"), "keep");
  assert.equal(storage.data.get("incus:instance-preferences:v2:alice"), "keep-future-version");
  assert.deepEqual(m.loadPreferences(storage, "alice"), DEFAULTS);
  assert.equal(m.clearPreferences(storage, "alice"), true);
});
