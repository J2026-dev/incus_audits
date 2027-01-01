import { api, onUnauthorized } from "./api.js";
import {createManagementViews} from "./management.js";
import {createDataViews} from "./data.js";
import {createBackupViews} from "./backups.js";
import {INSTANCE_COLUMNS, INSTANCE_SORT_KEYS, defaultPreferences, normalizePreferences,
  loadPreferences, savePreferences, clearPreferences} from "./preferences.js";

onUnauthorized(() => {
  const username = state?.administrator?.username;
  const wasSignedIn = !!state;
  ++seq;
  dashboardRequest?.controller.abort();
  dashboardRequest = null;
  dashboardError = "";
  state = null;
  dashboardReady = false;
  dataViews.dispose();
  backupViews.dispose();
  resetHostHistory();
  resetPoolHistory();
  preferenceScope = null;
  instancePreferences = defaultPreferences();
  modal.close();
  $("#modal").replaceChildren();
  $("main").replaceChildren();
  $("nav").replaceChildren();
  $("#session-account").textContent = "";
  $("#shell").hidden = true;
  $("#login").hidden = false;
  $("#toast").hidden = true;
  if (username) $("#sign").elements.username.value = username;
  if (wasSignedIn) $("#error").textContent = "会话已失效，请重新登录。";
});
const $ = (selector) => document.querySelector(selector);
const esc = (x) =>
  String(x ?? "").replace(
    /[&<>"']/g,
    (c) =>
      ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" })[
        c
      ],
  );
const paths = {
  moon: "M20 15A9 9 0 0 1 9 3a9.2 9.2 0 1 0 11 12Z",
  sun: "M12 2v2M12 20v2M2 12h2M20 12h2M5 5l1.5 1.5M17.5 17.5 19 19M5 19l1.5-1.5M17.5 6.5 19 5M17 12a5 5 0 1 0-10 0 5 5 0 1 0 10 0",
  arrow: "M9 5l7 7-7 7",
  box: "M12 2 2 7.5v10L12 23l10-5.5v-10L12 2ZM2 7.5 12 13l10-5.5M12 13v10M7 5l10 5.5",
  overview: "M3 3h7v9H3zM14 3h7v5h-7zM3 16h7v5H3zM14 12h7v9h-7z",
  nodes: "M3 3h18v7H3zM3 14h18v7H3zM7 6.5h1M7 17.5h1",
  events: "M12 2 3 6v6q1 7 9 10 8-3 9-10V6zM12 8v5M12 16v.1",
  agents: "M3 9q9-10 18 0M6 12q6-7 12 0M9 15q3-4 6 0M12 19h.1",
  audit:
    "M10 2q0 8-8 9 8 1 8 10 1-9 9-10-8-1-9-9ZM19 2v5M16.5 4.5h5M19 16v6M16 19h6",
  backups: "M3 4h18v5H3zM5 9v11h14V9M9 13h6",
  settings: "M4 7h4M12 7h8M4 17h8M16 17h4M8 4h4v6H8zM12 14h4v6h-4z",
  data: "M3 6c0-4 18-4 18 0s-18 4-18 0Zm0 0v6c0 4 18 4 18 0V6M3 12v6c0 4 18 4 18 0v-6",
  traffic: "M7 21V3L2 8M7 3l5 5M17 3v18l5-5M17 21l-5-5",
  plus: "M4 12h16M12 4v16",
  save: "M5 3h12l4 4v14H3V3h2ZM7 3v6h10V3M7 21v-8h10v8",
  refresh: "M20 7V3l-3 3a8 8 0 1 0 3 8M20 3v5h-5",
  play: "M7 4l14 8-14 8V4Z",
  alert: "M12 3 1 21h22L12 3ZM12 9v5M12 17v.1",
};
const icon = (id, n = 18) =>
  `<svg width="${n}" height="${n}" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.75" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="${paths[id]}"/></svg>`;
const pages = {
  overview: "总览",
  nodes: "节点与实例",
  events: "风险中心",
  agents: "Agent 管理",
  audit: "AI 审计",
  backups: "备份与恢复",
  data: "数据与清理",
  settings: "系统设置",
};
const mobile = {
  overview: "总览",
  nodes: "实例",
  events: "风险",
  agents: "节点",
  audit: "审计",
  backups: "备份",
  data: "数据",
  settings: "设置",
};
const levels = { process: "进程快照", snapshot: "指标快照（旧版）", hour: "1 小时趋势", day: "24 小时复核" };
const reportLevel = level => level === "auto_abuse" ? "自动滥用处置" : levels[level] || level;
// Keep these ranges in sync with audit/store.py RULES (checked by the UI regression test).
const systemFields = {
  quota_pct: ["套餐占用率 (%)", 1, 100],
  cpu: ["CPU 单核使用率 (%)", 1, 100000],
  memory_pct: ["内存使用率 (%)", 1, 100],
  processes: ["进程数 (个)", 1, 1000000],
  disk: ["系统盘使用率 (%)", 1, 100],
  tcp: ["已建立 TCP 连接 (个)", 1, 10000000],
  subnet_scan: ["同 /24 定向端口风险 (不同 IP 数)", 1, 256],
  src_count: ["不同来源 IP (个)", 1, 10000000],
  dst_count: ["不同去向 IP (个)", 1, 10000000],
  mbps: ["上下行合计 (Mbps)", 1, 1000000],
  backup_hours: ["自动备份 (小时，0 关闭)", 0, 720],
};
const unit = (n, s = "") =>
  n == null ? "—" : Number(n.toFixed(2)).toLocaleString() + s;
const bytes = (n) => {
  if (n == null) return "—";
  const i = Math.max(
    0,
    Math.min(5, Math.floor(Math.log(Math.max(1, n)) / Math.log(1024))),
  );
  return unit(n / 1024 ** i, " " + ["B", "KiB", "MiB", "GiB", "TiB", "PiB"][i]);
};
const date = (t) =>
  t
    ? new Date(t * 1000).toLocaleString("zh-CN", { hour12: false })
    : "尚未上报";
// Hide protected controls as well as checking delegated events. The API still authorizes every request.
const SUPERUSER = "superuser";
const actionPermissions = {
  pair: "nodes", cancelPair: "nodes", rebind: "nodes", rename: "nodes", interval: "nodes", revoke: "nodes",
  nodeOrder: "nodes", moveNodeOrder: "nodes",
  nodeMaintenance: "nodes", instanceMaintenance: "nodes", instanceMeta: "nodes",
  ack: "alerts", review: "audit", riskAudit: "audit", loadEvidence: "audit",
  auditHistory: "audit", auditHistoryRefresh: "audit", auditHistoryReport: "audit", auditHistoryBack: "audit",
  containerControl: "control", abusePolicy: "control",
  backup: "backup", remoteBackup: "backup", refreshRemoteBackup: "backup", restoreGuide: "backup",
  archiveNode: "backup", archiveRefresh: "backup", archiveList: "backup", archiveVerify: "backup",
  archiveHistory: "backup", archiveRestore: "backup", archivePreview: "backup",
  backupHistory: "backup", instanceBackupHistory: "backup", systemHealth: SUPERUSER,
  restoreOpen: "backup", restoreHistory: "backup", restoreHistoryRefresh: "backup",
  restoreHistoryRetry: "backup", restoreHistoryNext: "backup",
  backupPlans: "backup", backupPlanRefresh: "backup", backupPlanBack: "backup", backupPlanCreate: "backup", backupPlanBatch: "backup",
  backupPlanEdit: "backup", backupPlanDisable: "backup", backupPlanDelete: "backup", backupPlanHistory: "backup",
  purge: "data", policyPage: "settings",
  dataRefresh: "data", dataRetentionRefresh: "data", dataNodeReload: "data",
  loadAI: SUPERUSER, integration: SUPERUSER, disableIntegration: SUPERUSER,
  operations: SUPERUSER, administrators: SUPERUSER, createAdministrator: SUPERUSER, editAdministrator: SUPERUSER, deleteAdministrator: SUPERUSER,
};
const formPermissions = {
  pair: "nodes", rebind: "nodes", rename: "nodes", interval: "nodes", revoke: "nodes",
  "archive-confirm": "backup", "archive-preview-form": "backup", "backup-batch-form": "backup",
  "maintenance-form": "nodes", "instance-meta-form": "nodes", "node-order-form": "nodes", review: "audit",
  "container-control-form": "control", "abuse-policy-form": "control", "remote-backup-form": "backup",
  policies: "settings", config: "settings", purge: "data",
  "data-preview-form": "data", "data-clean-form": "data",
  "data-global-policy-form": SUPERUSER, "data-node-policy-form": "data",
  integration: SUPERUSER, "ai-integration": SUPERUSER, "administrator-form": SUPERUSER, "telegram-schedule": SUPERUSER,
  "telegram-notifications": SUPERUSER,
};
const hasPermission = (permission, dashboard = state) => {
  const administrator = dashboard?.administrator;
  return !permission || administrator?.superuser === true ||
    (permission !== SUPERUSER && administrator?.permissions?.includes(permission) === true);
};
const permissionDenied = () => Error("当前账号没有此操作的权限。");
const btn = (label, action, id = "", css = "") => hasPermission(actionPermissions[action])
  ? `<button type="button" class="${css}" data-action="${action}" data-id="${esc(id)}">${label}</button>` : "";
const tag = (msg, css = "") => `<span class="badge ${css}">${esc(msg)}</span>`;
const status = (n) =>
  tag(n.online ? "在线" : n.seen ? "离线" : "等待上报", n.online ? "" : "gray");
const head = (t) => `<div><h2>${t}</h2></div>`;
const title = (desc, act = "") =>
  `<div class="title"><div><p>${desc}</p></div><div class="spacer"></div>${act}</div>`;
const empty = (msg, more = "") =>
  `<div class="empty">${icon("box", 28)}<strong>${msg}</strong>${more}</div>`;
const options = (opts, selected) =>
  Object.entries(opts)
    .map(
      ([k, v]) =>
        `<option value="${esc(k)}" ${selected === k ? "selected" : ""}>${esc(v)}</option>`,
    )
    .join("");
const target = (r) => r.project + "/" + r.name;
let state,
  dashboardReady = false,
  page = Object.hasOwn(pages, location.hash.slice(1))
    ? location.hash.slice(1)
    : "overview";
let selected,
  period = 24,
  query = "",
  filter = "",
  riskFilter = "",
  eventNode = "",
  eventQuery = "",
  sort = "speed",
  descending = true,
  eventKind = "",
  severity = "",
  phase = "",
  timer,
  seq = 0;
const node = () => state.nodes.find((n) => n.id === selected) || state.nodes[0];
const modal = $("dialog");
let detailBackdropDown = false;
let dashboardRequest = null, dashboardView = 0, dashboardError = "";
const hostHistoryWindows = {1:"1 小时", 6:"6 小时", 24:"24 小时", 72:"3 天", 168:"7 天", 336:"14 天"};
let hostHistoryOpen = false, hostHistoryHours = 24, hostHistoryRequest = null;
let poolHistorySelection = null, poolHistoryHours = 24, poolHistoryRequest = null;
let preferenceScope = null, instancePreferences = defaultPreferences();
function preferenceStorage() { try { return window.localStorage; } catch { return null; } }
function syncInstancePreferences() {
  const scope = state?.administrator?.username || "";
  if (preferenceScope === scope) return;
  preferenceScope = scope;
  instancePreferences = loadPreferences(preferenceStorage(), scope);
  sort = instancePreferences.sort;
  descending = instancePreferences.descending;
}
function persistInstancePreferences() {
  instancePreferences = normalizePreferences({...instancePreferences, sort, descending});
  return savePreferences(preferenceStorage(), preferenceScope, instancePreferences);
}
function resetHostHistory() {
  hostHistoryOpen = false;
  hostHistoryRequest = null;
}
document
  .querySelectorAll(".brand")
  .forEach(
    (e) =>
      (e.innerHTML = `<span class="logo">${icon("box", 25)}</span><div>Incus Audits</div>`),
  );
function toast(msg) {
  clearTimeout(timer);
  $("#toast").textContent = msg;
  $("#toast").hidden = false;
  timer = setTimeout(() => ($("#toast").hidden = true), 3800);
}
function show(content, {readOnly = false} = {}) {
  ++dashboardView;
  detailBackdropDown = false;
  modal.toggleAttribute("data-backdrop-dismiss", readOnly);
  $("#modal").innerHTML = content + '<p class="error" role="alert" hidden></p>';
  if ($(".detail-scroll")) {
    $(".detail-scroll").append($("#modal > .error"));
    $("#close").setAttribute("autofocus", "");
  } else $("#close").removeAttribute("autofocus");
  if (!modal.open) modal.showModal();
}
function failure(e) {
  if (modal.open) {
    $("#modal .error").textContent = e.message;
    $("#modal .error").hidden = false;
    $("#modal .error").scrollIntoView({block:"nearest"});
  } else toast(e.message);
}
// The revision belongs to the displayed form, not a submit-time dashboard read.
async function postNodeAction(f, route, payload, revision = f.nodeRevision) {
  let conflict;
  if (typeof revision !== "string" || !revision) {
    conflict = Error("主控未提供节点版本，本次操作未提交。");
  } else {
    try {
      return await api(route, {...payload, node_revision: revision});
    } catch (err) {
      if (err.status !== 409) throw err;
      conflict = err;
    }
  }
  if (modal.open && f.isConnected) {
    // Keep the stale confirmation visible but prevent another submission.
    f.inert = true;
    const reopen = document.createElement("button");
    reopen.type = "button";
    reopen.textContent = "关闭并刷新";
    reopen.onclick = () => modal.close();
    $("#modal .error").after(reopen);
    reopen.focus({preventScroll: true});
  }
  const message = conflict.status === 409 ? "节点状态已变更或操作发生冲突，本次请求未执行。" : conflict.message;
  throw Object.assign(Error(message + "请刷新并检查最新状态，再重新打开表单确认。", {cause: conflict}), {status: conflict.status});
}
async function refresh({automatic = false} = {}) {
  // Interval ticks never supersede in-flight work. Explicit refreshes may do so.
  if (modal.open || (automatic && dashboardRequest)) return;
  const id = ++seq;
  dashboardRequest?.controller.abort();
  const request = dashboardRequest = {controller: new AbortController(), view: dashboardView};
  // Release the polling slot even if a connection hangs without returning a response.
  const timeout = setTimeout(() => request.controller.abort(Error("主控响应超时。")), 30000);
  const current = () => id === seq && request.view === dashboardView && !modal.open;
  try {
    const next = await api("dashboard", undefined, {signal: request.controller.signal});
    if (!current()) return;
    state = next;
    dashboardReady = true;
    $("#login").hidden = true;
    $("#shell").hidden = false;
    // Keep a mobile administrator's place in the wide instance table across polling.
    const previousTable = $("#instances");
    const scroll = previousTable && [previousTable.scrollLeft, previousTable.scrollTop];
    render();
    const currentTable = $("#instances");
    if (scroll && currentTable) [currentTable.scrollLeft, currentTable.scrollTop] = scroll;
  } catch (e) {
    if (!current()) return;
    if (state) {
      dashboardReady = false;
      document.querySelectorAll("[data-action=riskAudit]").forEach(b => { b.disabled = true; b.title = "主控连接中断，请刷新后重试。"; b.setAttribute("aria-disabled", "true"); });
      document.querySelectorAll("[data-action=containerControl], [data-action=abusePolicy], [data-action=nodeMaintenance], [data-action=instanceMaintenance], [data-action=instanceMeta], [data-action=nodeOrder]").forEach(b => { b.disabled = true; b.title = "主控连接中断"; });
      if ($("[data-abuse-local]")) $("[data-abuse-local]").textContent = "数据过期，本机能力待核实";
      if ($("[data-abuse-health]")) $("[data-abuse-health]").textContent = "待核实";
      const poolPanel = $("#pool-history-result");
      if (poolPanel && poolHistoryRequest?.status === "ready") poolPanel.innerHTML = poolHistoryResult();
      dashboardError = e.status === 403 ? "主控拒绝访问" : "主控连接中断";
      renderDashboardFreshness();
    } else if ($("#login").hidden) {
      $("#login").hidden = false;
      $("#error").textContent = e.message;
    }
  } finally {
    clearTimeout(timeout);
    if (dashboardRequest === request) dashboardRequest = null;
  }
}
function renderDashboardFreshness() {
  if (!dashboardReady) {
    $("#stamp").textContent = "数据已过期";
    $("#health").textContent = dashboardError || "主控状态未更新";
    return;
  }
  dashboardError = "";
  $("#stamp").textContent = (state.demo ? "模拟数据 · " : "") + "更新于 " + date(state.ts).split(" ").pop();
  $("#health").innerHTML = '<span class="dot">审计服务正常</span>';
}
const canVisit = key => key === "backups" ? hasPermission("backup") :
  !["audit", "data"].includes(key) || hasPermission(key);
function render() {
  syncInstancePreferences();
  if (!canVisit(page)) {
    ++dashboardView;
    page = "overview";
    history.replaceState(null, "", "#overview");
  }
  if (page !== "audit" && modal.open && $("#modal .audit-history")) modal.close();
  $("#title").textContent = pages[page];
  const administrator = state.administrator;
  const account = $("#session-account");
  account.textContent = administrator?.username ?
    `${administrator.username} · ${administrator.superuser ? "全权管理员" : administrator.permissions?.length ? "受限管理员" : "监控只读"}` : "";
  account.title = account.textContent;
  $("nav").innerHTML = Object.entries(pages)
    .filter(([key]) => canVisit(key))
    .map(([k, v]) =>
      btn(
        icon(k, 21) +
          `<span>${v}</span><span class="mobile">${mobile[k]}</span>` +
          (k === "events" && state.unacked ? `<em>${state.unacked}</em>` : ""),
        "page",
        k,
        page === k ? "active" : "",
      ),
    )
    .join("");
  renderDashboardFreshness();
  $("#policy").textContent =
    `历史 ${state.settings.raw_hours}h · 趋势 ${state.settings.trend_days}d · v${state.version}`;
  // Dashboard polling recreates markup, not the selected history request.
  if (page !== "nodes" || !node()) resetHostHistory();
  else if (hostHistoryRequest && !hostHistoryCurrent(hostHistoryRequest)) hostHistoryRequest = null;
  if (!selectedHistoryPool()) resetPoolHistory();
  else if (poolHistoryRequest && !poolHistoryCurrent(poolHistoryRequest)) poolHistoryRequest = null;
  if (page !== "data") dataViews.dispose();
  if (page !== "backups") backupViews.dispose();
  if (page === "data") dataViews.mount($("main"));
  else if (page === "backups") backupViews.mount($("main"));
  else {
    $("main").replaceChildren();
    $("main").innerHTML = { overview, nodes, events, agents, audit, settings }[page]();
  }
  if (page === "settings" && hasPermission(SUPERUSER)) loadAIIntegration();
  if (page === "nodes" && hostHistoryOpen && !hostHistoryRequest) loadHostHistory();
  if (poolHistorySelection && !poolHistoryRequest) loadPoolHistory();
}
function go(key, {refreshOnPause = true} = {}) {
  if (!Object.hasOwn(pages, key)) return;
  if (!canVisit(key)) throw permissionDenied();
  if (page !== key) ++dashboardView;
  page = key;
  location.hash = key;
  render();
  if (refreshOnPause && localStorage.pause === "yes") refresh();
  window.scrollTo(0, 0);
}
window.onhashchange = () => {
  if (state && page !== location.hash.slice(1)) {
    const next = location.hash.slice(1) || "overview";
    if (!canVisit(next)) {
      history.replaceState(null, "", "#overview");
      go("overview");
    } else go(next);
  }
};
function stat(id, label, value, sub) {
  return `<section class="card stat"><div class="metric"><i>${icon(id, 19)}</i>${label}</div><strong>${value}</strong><small>${sub}</small></section>`;
}
function chart() {
  const days = period === 7,
    n = days ? 7 : 24,
    width = Math.max(
      280,
      Math.min(940, window.innerWidth * (window.innerWidth < 730 ? 0.81 : 0.5)),
    ),
    h = window.innerWidth < 730 ? 190 : 240;
  const currentHour = Math.floor(state.ts / 3600) * 3600;
  const start = new Date((days ? state.ts : currentHour) * 1000);
  if (days) start.setHours(0, 0, 0, 0);
  const bins = Array.from({ length: n }, (_, i) => {
    let d = new Date(start);
    if (days) d.setDate(d.getDate() + i - n + 1);
    else d.setTime(d.valueOf() + (i - n + 1) * 3600000);
    return {
      ts: +d / 1000,
      label: days
        ? `${d.getMonth() + 1}/${d.getDate()}`
        : `${String(d.getHours()).padStart(2, "0")}:${String(d.getMinutes()).padStart(2, "0")}`,
      peak: null,
      total: null,
    };
  });
  for (const r of state.trend) {
    // Guard the current bucket even when an older backend returns future data.
    if (!Number.isSafeInteger(r.hour) || r.hour > currentHour) continue;
    const b = bins.findLast((b) => b.ts <= r.hour);
    if (!b) continue;
    if (r.peak != null) b.peak = Math.max(b.peak || 0, r.peak);
    if (r.rx != null || r.tx != null)
      b.total = (b.total || 0) + (r.rx || 0) + (r.tx || 0);
  }
  if (bins.every((b) => b.peak == null && b.total == null))
    return empty("等待有效采样", "节点连续上报后显示趋势，缺失时段不补零。");
  const left = 40,
    base = h - 29,
    plot = base - 16,
    step = (width - left - 44) / n,
    x = (i) => left + step * (i + 0.5);
  const peak = Math.max(4, ...bins.map((b) => b.peak)),
    volume = Math.max(1, ...bins.map((b) => b.total));
  const scale =
    volume >= 2 ** 30
      ? 2 ** 30
      : volume >= 2 ** 20
        ? 2 ** 20
        : volume >= 1024
          ? 1024
          : 1;
  const cap = Math.ceil(peak / 4) * 4,
    max = Math.max(4, Math.ceil(volume / scale / 4) * 4),
    y = (b) => base - (plot * b.peak) / cap;
  let grid = "",
    bars = "",
    line = "",
    points = "";
  for (let i = 0; i <= 4; i++) {
    const yy = base - (plot * i) / 4;
    grid += `<path d="M${left} ${yy}H${width - 44}" stroke="var(--line)"/><text x="${left - 7}" y="${yy + 4}" text-anchor="end">${unit((cap * i) / 4)}</text><text x="${width - 36}" y="${yy + 4}">${unit((max * i) / 4)}</text>`;
  }
  bins.forEach((b, i) => {
    const bh = (plot * b.total) / scale / max,
      w = Math.min(30, step * 0.48);
    if (b.total != null)
      bars += `<rect x="${x(i) - w / 2}" y="${base - bh}" height="${bh}" width="${w}" fill="var(--bars)" rx="3"><title>${b.label} · ${bytes(b.total)}</title></rect>`;
    if (b.peak != null) {
      line += (bins[i - 1]?.peak != null ? " L" : " M") + x(i) + " " + y(b);
      points += `<circle cx="${x(i)}" cy="${y(b)}" r="2.8" fill="var(--surface)" stroke="var(--blue)" stroke-width="1.7"><title>${b.label} · ${b.peak} 个连接</title></circle>`;
    }
    if (i % Math.max(1, Math.ceil(51 / step)) === 0)
      grid += `<text x="${x(i)}" y="${h - 6}" text-anchor="middle">${b.label}</text>`;
  });
  return `<div class="row legend"><span><i class="green"></i>TCP 峰值（个）</span><span><i></i>双向流量（${bytes(scale).split(" ")[1]}）</span></div><svg role="img" aria-label="连接峰值和流量趋势" class="chart" viewBox="0 0 ${width} ${h}" font-size="11" fill="var(--dim)">${grid}${bars}<path fill="none" stroke="var(--blue)" stroke-width="2.6" stroke-linejoin="round" d="${line}"/>${points}</svg>`;
}
function overview() {
  const all = state.nodes.length,
    live = state.nodes.filter((n) => n.online),
    count = live.length,
    ratio = all ? Math.round((100 * count) / all) : null;
  const rows = live.flatMap((n) => n.instances),
    running = rows.filter((r) => r.status === "Running");
  const validRates = running.filter(r => r.rx_rate != null && r.tx_rate != null);
  const sum = k => validRates.length ? validRates.reduce((total,r) => total+r[k],0) / 125000 : null;
  const rx = sum("rx_rate"), tx = sum("tx_rate"), rateComplete = validRates.length === running.length && validRates.length > 0;
  return `<div class="cards">${stat("nodes", "已接入节点", all, `${count} 在线 · ${all - count} 离线或等待`)}${stat("box", "在线节点实例", rows.length, `${running.length} 运行中 · ${rows.length - running.length} 其他`)}${stat("traffic", rateComplete ? "当前总速率" : "已测实例速率", `${rx == null || tx == null ? "—" : unit(rx + tx)} <span>Mbps</span>`, `↓ ${unit(rx)} · ↑ ${unit(tx)} · 覆盖 ${validRates.length}/${running.length}${rateComplete ? "" : "（非全量）"}`)}${stat("alert", "未恢复风险", state.active, `待处理 ${state.unacked} · 已确认 ${state.active - state.unacked}`)}</div>
  <div class="grid"><section class="card"><div class="row">${head("连接峰值与时段流量")}<div class="spacer"></div><div class="segments">${[24, 7].map((i) => btn(i === 24 ? "24 小时" : "7 天", "period", i, i === period ? "active" : "")).join("")}</div></div>${chart()}<small>各节点小时峰值之和 · 流量按有效采样累计，缺失期间可能低估。</small></section>
  <section class="card">${head("节点健康度")}<div class="donut"><svg viewBox="0 0 120 120" fill="none" stroke-width="8"><circle stroke="var(--soft)" cx="60" cy="60" r="52"/><circle stroke="#3482ff" cx="60" cy="60" r="52" pathLength="100" stroke-dasharray="${ratio || 0} 100"/></svg><div><strong>${unit(ratio, "%")}</strong><small>在线率</small></div></div><div class="line row muted"><span class="dot">在线节点</span><div class="spacer"></div>${count}</div><div class="line row muted"><span class="dot off">离线或等待</span><div class="spacer"></div>${all - count}</div></section></div>
  <section class="card"><div class="row">${head("节点概览")}<div class="spacer"></div>${btn("查看全部 " + icon("arrow", 15), "page", "nodes", "link")}</div><div class="list">${
    state.nodes
      .slice(0, 5)
      .map(
        (n) =>
          `<div class="row line"><span class="node-icon">${icon("nodes")}</span><div><b>${esc(n.name)}</b><small>${n.instances.length} 个实例 · ${esc(n.arch || "未知架构")}${n.host?.cpu != null ? ` · CPU ${unit(n.host.cpu, "%")} · 内存 ${bytes(n.host.memory)} / ${bytes(n.host.memory_total)}` : ""}</small></div><div class="spacer"></div><small>${date(n.seen)}</small>${status(n)}${btn('<span aria-label="节点详情">' + icon("arrow") + "</span>", "select", n.id, "link")}</div>`,
      )
      .join("") ||
    empty("尚未接入节点", btn("添加第一个节点", "pair", "", "primary"))
  }</div></section>`;
}
function hostPanel(n) {
  const h = n.host;
  if (!h || !Object.keys(h).length)
    return `<div class="note">${n.seen ? "暂无宿主机指标，请将被控 Agent 更新到 0.3.0 或更高版本。" : "等待被控首次上报宿主机状态。"}</div>`;
  const span = h.uptime == null ? "—" : `${Math.floor(h.uptime / 86400)} 天 ${Math.floor(h.uptime / 3600) % 24} 时 ${Math.floor(h.uptime / 60) % 60} 分`;
  const ratio = k => h[k] == null || !h[k + "_total"] ? null : h[k] / h[k + "_total"] * 100;
  const resource = (name, k) => [name, k === "swap" && h.swap_total === 0 ? "未启用" : unit(ratio(k), "%"), `${bytes(h[k])} / ${bytes(h[k + "_total"])}`, ratio(k)];
  const inodeRatio = h.disk_inodes_used == null || !h.disk_inodes_total ? null : h.disk_inodes_used / h.disk_inodes_total * 100;
  const inodeCount = value => new Intl.NumberFormat("zh-CN").format(value);
  const values = [
    ["CPU", unit(h.cpu, "%"), unit(h.cores, " 个逻辑核心"), h.cpu],
    resource("内存", "memory"), resource("系统盘", "disk"),
    ["系统文件系统 inode", unit(inodeRatio, "%"), inodeRatio == null ? "未取得 · 不代表 0" : `${inodeCount(h.disk_inodes_used)} / ${inodeCount(h.disk_inodes_total)} 已用 / 总量`, inodeRatio],
    resource("Swap", "swap"),
    ["系统负载", [h.load1, h.load5, h.load15].map(x => unit(x)).join(" / "), "1 / 5 / 15 分钟"],
    ["下行", h.rx_rate == null ? "—" : bytes(h.rx_rate)+"/s", "默认出口网卡"],
    ["上行", h.tx_rate == null ? "—" : bytes(h.tx_rate)+"/s", "默认出口网卡"],
    ["运行时长", span, `宿主网络 TCP 已建立 ${unit(h.tcp)}`],
  ];
  return `<div class="row host-title"><b>宿主机状态</b>${tag(n.online ? "整机采样" : "离线快照", n.online ? "" : "gray")}</div>
    <div class="host-grid">${values.map(([title, value, note, pct]) => `<div><small>${title}</small><b>${value}</b><small>${note}</small>${pct == null ? "" : `<div class="meter"><i style="width:${Math.min(100,pct)}%"></i></div>`}</div>`).join("")}</div>
    <small>CPU 以整机为 100%，速率使用两次采样的差值。— 表示未取得数据。</small>`;
}


// Host history is queried only on demand. Keep one request for the visible
// selection, rather than fetching again whenever the dashboard snapshot polls.
function hostHistoryControls() {
  return `<div class="row host-history-heading"><div><b>宿主机资源历史</b><small>主控已保存的整机资源趋势 · 只读</small></div><div class="spacer"></div>
    <button id="host-history-toggle" data-action="toggleHostHistory" aria-expanded="${hostHistoryOpen}" aria-controls="host-history-body">${hostHistoryOpen ? "收起历史" : "查看历史"}</button></div>
    <div id="host-history-body" ${hostHistoryOpen ? "" : "hidden"}>
      <div class="row host-history-toolbar"><select id="host-history-range" aria-label="宿主机历史时间范围">${options(hostHistoryWindows, String(hostHistoryHours))}</select>
      ${btn(icon("refresh", 15) + " 刷新历史", "refreshHostHistory")}<small>按所选节点与时段查询 · 不触发被控采集</small></div>
      <div id="host-history-result">${hostHistoryOpen ? hostHistoryResult() : ""}</div>
    </div>`;
}
function hostHistoryCurrent(request) {
  return Boolean(state && page === "nodes" && hostHistoryOpen &&
    hostHistoryRequest === request && node()?.id === request.node &&
    node().revision === request.revision &&
    (!request.seen || node().seen >= request.seen) && hostHistoryHours === request.hours);
}
function paintHostHistory(request) {
  const panel = $("#host-history-result");
  if (panel && hostHistoryCurrent(request)) panel.innerHTML = hostHistoryResult();
}
async function loadHostHistory() {
  if (!state || page !== "nodes" || !hostHistoryOpen || !node()) return;
  const request = {node:node().id, revision:node().revision, seen:node().seen, hours:hostHistoryHours, status:"loading"};
  hostHistoryRequest = request;
  paintHostHistory(request);
  try {
    const data = await api("host-history", {node:request.node, hours:request.hours});
    if (!hostHistoryCurrent(request)) return;
    if (data?.node !== request.node || data.hours !== request.hours ||
        !Number.isFinite(data.start) || !Number.isFinite(data.end) || data.end <= data.start ||
        !Number.isFinite(data.step) || data.step <= 0 || !Array.isArray(data.rows))
      throw Error("历史响应与当前选择不一致或格式无效，请重试。");
    request.data = data;
    request.status = "ready";
    paintHostHistory(request);
  } catch (err) {
    if (!hostHistoryCurrent(request)) return;
    request.error = err.message || "无法查询宿主机历史";
    request.status = "error";
    paintHostHistory(request);
  }
}
const hostHistoryMetrics = [
  {key:"cpu", coverage:"cpu", label:"CPU（整机）", kind:"pct"},
  {key:"memory_pct", coverage:"memory_pct", label:"内存", kind:"pct"},
  {key:"disk_pct", coverage:"disk_pct", label:"宿主机锚点文件系统", kind:"pct"},
  {key:"rx_rate", coverage:"rx_rate", label:"默认路由网卡 · 下行", kind:"rate"},
  {key:"tx_rate", coverage:"tx_rate", label:"默认路由网卡 · 上行", kind:"rate"},
  {key:"running", coverage:"running", label:"运行中实例", kind:"count"},
  {key:"instances", coverage:"instances", label:"全部实例", kind:"count"},
];
const historyNumber = n => Number.isFinite(n) && n >= 0 ? n : null;
function historyRollupNotice(data, network = false) {
  const count = historyNumber(data.rollup_samples), step = historyNumber(data.rollup_step);
  let notice = "";
  if (count > 0) {
    const period = step > 0 ? `，最长汇总周期 ${unit(step / 60, " 分钟")}` : "";
    const detail = network ? "较早的对端 IP 仅保留有限摘要，地址列表与观察次数可能不完整。" : "均值按各指标的有效样本数加权。";
    notice = `<small>已计入 ${unit(count)} 条低精度汇总样本${period}。${detail}</small>`;
  }
  if (data.partial_rollup === true)
    notice += "<small><strong>部分汇总已略过：</strong>汇总片段跨越查询起点，无法单独统计窗口内的采样。</small>";
  return notice;
}
function historyValue(row, metric) {
  const count = historyNumber(row.coverage?.[metric.coverage]);
  const value = historyNumber(row[metric.key]);
  return count > 0 && value != null ? {value, count} : null;
}
const historyFormat = (metric, value) => value == null ? "—" :
  metric.kind === "rate" ? bytes(value) + "/s" : unit(value, metric.kind === "pct" ? "%" : " 个");
function historyCeiling(n) {
  if (n <= 1) return 1;
  const power = 10 ** Math.floor(Math.log10(n));
  return power * ([1, 2, 5, 10].find(x => x * power >= n) || 10);
}
function hostHistoryRows(data) {
  // The first/last epoch-aligned buckets may straddle the query boundaries.
  return data.rows.filter(r => r && Number.isFinite(r.ts) && r.ts + data.step > data.start && r.ts < data.end)
    .sort((a, b) => a.ts - b.ts);
}
function hostHistoryStats(data, metric) {
  // Peaks must come from raw accepted samples, never from bucket means. Keep
  // older controllers useful, but do not invent their missing extrema/times.
  const stats = data.summary?.[metric.key], total = historyNumber(data.samples);
  if (!stats || !Number.isInteger(stats.count) || stats.count < 0 || total == null || stats.count > total) return null;
  if (stats.count === 0) return stats.mean == null && stats.min == null && stats.max == null ? stats : null;
  if (![stats.mean, stats.min, stats.max].every(v => historyNumber(v) != null) ||
      stats.min > stats.max || stats.min - stats.mean > 0.00051 || stats.mean - stats.max > 0.00051 ||
      !Number.isInteger(stats.first) || !Number.isInteger(stats.last) || stats.first > stats.last ||
      stats.first < data.start || stats.last >= data.end) return null;
  return stats;
}
function hostHistoryChart(data, rows, metric, cap) {
  const valid = rows.flatMap(r => {
    const v = historyValue(r, metric);
    return v ? [{...v, ts:r.ts, samples:historyNumber(r.samples)}] : [];
  });
  const stats = hostHistoryStats(data, metric);
  const count = stats ? stats.count : valid.reduce((sum, v) => sum + v.count, 0);
  const average = stats ? stats.mean : count ? valid.reduce((sum, v) => sum + v.value * v.count, 0) / count : null;
  const total = historyNumber(data.samples);
  const missing = total == null ? null : Math.max(0, total - count);
  const averageLabel = historyNumber(data.rollup_samples) > 0 ? "有效采样加权平均" : "有效原始采样平均";
  const heading = `<div class="host-history-metric"><b>${metric.label}</b><small>${stats ? averageLabel : "有效采样加权平均（分桶近似）"}</small><strong>${historyFormat(metric, average)}</strong>
    <small>指标覆盖 ${unit(count)} / ${unit(total)} 条实际记录 · 缺测 ${unit(missing)} 条</small></div>
    <div class="host-history-extrema"><span>采样最低<b>${stats ? historyFormat(metric, stats.min) : "—"}</b></span><span>采样最高<b>${stats ? historyFormat(metric, stats.max) : "—"}</b></span></div>
    <small class="host-history-observed">${stats?.count ? `有效观测 ${date(stats.first)} 至 ${date(stats.last)}` : stats ? "该指标没有有效观测" : "旧主控未提供原始采样极值与观测时间"}</small>`;
  if (!valid.length) return `<div class="host-history-card">${heading}<div class="host-history-empty">该指标暂无有效采样</div></div>`;
  const w = 340, h = 120, left = 82, right = w - 10, top = 10, base = h - 10;
  const x = t => left + (right - left) * (t - data.start) / (data.end - data.start);
  const y = value => base - (base - top) * value / cap;
  let grid = "", gaps = "", line = "", points = "", previous = null, cursor = data.start;
  for (let i = 0; i <= 2; i++) {
    const value = i * cap / 2, yy = y(value);
    grid += `<path d="M${left} ${yy}H${right}" class="host-history-gridline"/><text x="${left - 6}" y="${yy + 4}" text-anchor="end">${historyFormat(metric, value)}</text>`;
  }
  const gap = (a, b) => b > a ? `<rect x="${x(a)}" y="${top}" width="${x(b) - x(a)}" height="${base - top}" class="host-history-gap"/>` : "";
  for (const v of valid) {
    const from = Math.max(data.start, v.ts), to = Math.min(data.end, v.ts + data.step);
    // Missing rows/zero coverage break the series; a measured zero is valid.
    gaps += gap(cursor, from);
    cursor = Math.max(cursor, to);
    const xx = x((from + to) / 2), yy = y(v.value);
    line += `${previous !== null && v.ts === previous + data.step ? "L" : "M"}${xx} ${yy} `;
    points += `<circle cx="${xx}" cy="${yy}" r="2.4" class="host-history-point"><title>${date(from)} – ${date(to)}（不含） · 平均 ${historyFormat(metric, v.value)} · 有效 ${unit(v.count)} / ${unit(v.samples)} 条</title></circle>`;
    previous = v.ts;
  }
  gaps += gap(cursor, data.end);
  const shortTime = t => new Date(t * 1000).toLocaleString("zh-CN", {month:"numeric", day:"numeric", hour:"2-digit", minute:"2-digit", hour12:false});
  return `<div class="host-history-card">${heading}
    <svg class="host-history-chart" viewBox="0 0 ${w} ${h}" role="img" aria-label="${metric.label}分桶平均趋势，空白时段无有效数据">${gaps}${grid}<path class="host-history-line" d="${line}"/>${points}</svg>
    <div class="host-history-axis"><small>${shortTime(data.start)}</small><small>${shortTime(data.end)}</small></div></div>`;
}
function hostHistoryResult() {
  const request = hostHistoryRequest;
  if (!request || request.status === "loading") return '<p class="host-history-message" role="status">正在读取宿主机历史…</p>';
  if (request.status === "error") return `<div class="host-history-message" role="alert"><b>历史加载失败</b><small>${esc(request.error)} · 可刷新历史重试。</small></div>`;
  const data = request.data, rows = hostHistoryRows(data);
  const samples = historyNumber(data.samples), expected = historyNumber(data.expected);
  const interval = historyNumber(data.interval), retention = historyNumber(data.retention);
  const first = data.first_sample, last = data.last_sample;
  const observed = Number.isInteger(first) && Number.isInteger(last) && first >= data.start && first <= last && last < data.end;
  const duration = data.step >= 3600 ? unit(data.step / 3600, " 小时") : data.step >= 60 ? unit(data.step / 60, " 分钟") : unit(data.step, " 秒");
  const caps = {pct:100, rate:1, count:1};
  for (const row of rows) for (const metric of hostHistoryMetrics) {
    const v = historyValue(row, metric);
    if (v) caps[metric.kind] = Math.max(caps[metric.kind], v.value);
  }
  // Shared scales for related metrics make the small charts comparable.
  caps.rate = historyCeiling(caps.rate);
  caps.count = historyCeiling(caps.count);
  const noSamples = () => data.partial_rollup === true
    ? empty("所选时段没有可计入的宿主机采样", "缺失数据不补零。")
    : empty("所选时段暂无宿主机采样", "可能尚未上报、超出保留范围或节点已重新绑定；缺失数据不补零。");
  return `<div class="host-history-summary" role="status"><b>${date(data.start)} 至 ${date(data.end)}（不含）</b>
      <small>实际记录 ${unit(samples)} 条 · 当前采样周期 ${unit(interval, " 秒")} · 按当前周期估算约 ${unit(expected)} 次（非采样可靠率，历史周期可能不同）</small>
      <small>每桶 ${duration} · 历史保留 ${unit(retention, " 小时")}（含原始采样和汇总） · 重新绑定后从新时间线开始显示。</small>
      ${historyRollupNotice(data)}
      ${observed ? `<small>实际首末报告 ${date(first)} 至 ${date(last)}；两者之间不代表持续采样。</small>` : ""}
      ${retention != null && request.hours > retention ? `<small class="host-history-retention">所选 ${unit(request.hours, " 小时")} 超过历史保留范围，仅查询最近 ${unit(retention, " 小时")}；不会补回已清理或升级前的数据。</small>` : ""}</div>
    ${samples === 0 ? noSamples() : `<div class="host-history-charts">${hostHistoryMetrics.map(m => hostHistoryChart(data, rows, m, caps[m.kind])).join("")}</div>
      <small class="host-history-note"><i></i>阴影 / 断线 = 整桶没有该指标有效数据，不作插值；桶内少量采样不代表整桶完整覆盖。曲线点为桶内平均值，采样最高/最低取自有效采样，不是曲线极值，也不代表采样间隔内的真实瞬时峰值。缺测数只计算已接收报告中缺失的指标，不包括未收到的报告。实例数为上报数量，磁盘为宿主机所测锚点文件系统（非存储池合计），速率为默认路由所选网卡的字节/秒（非全部网卡或容器流量合计）。</small>`}
    <small>仅展开、切换节点或时段、节点绑定/配置版本变更、点击刷新历史时读取；普通实时快照更新不会重复查询历史。</small>`;
}

// Each measurement has its own denominator. Several pools can share one
// backing filesystem, and root-volume usage is not deduplicated allocation.
const storageCoverage = {ok:"完整（本口径）", partial:"部分覆盖", unavailable:"未取得"};
const storageLimit = {
  pool_inventory_unavailable:"无法读取存储池清单", pool_usage_incomplete:"部分存储池容量不可用或达到采集预算",
  container_inventory_incomplete:"本地容器清单可能不完整", root_usage_incomplete:"部分容器根盘未报告占用",
  logs_incomplete:"部分日志目录或文件无法安全计量", logs_unavailable:"当前方式未提供日志空间统计",
  host_capacity_unavailable:"系统文件系统容量不可用",
};
function storageBadge(value) { return tag(storageCoverage[value] || "未取得", value === "ok" ? "" : value === "partial" ? "warn" : "gray"); }
function usageBar(used,total) {
  if (!Number.isFinite(used) || !Number.isFinite(total) || used < 0 || total <= 0 || used > total) return "";
  const ratio = 100 * used / total;
  return `<div class="capacity-meter" role="img" aria-label="已用 ${storageRatio(used,total)}"><i style="width:${ratio}%" class="${ratio >= 90 ? "capacity-critical" : ratio >= 75 ? "capacity-warn" : ""}"></i></div>`;
}
function storageRatio(used,total) {
  if (!Number.isFinite(used) || !Number.isFinite(total) || used < 0 || total <= 0 || used > total) return "—";
  const pct = 100*used/total;
  return pct > 0 && pct < 0.01 ? "＜0.01%" : unit(pct,"%");
}
const storagePools = n => Array.isArray(n?.host?.storage?.pools) ? n.host.storage.pools : [];
const storagePoolScopes = new Map([["local", "本地驱动"], ["shared", "共享后端"], ["unknown", "后端归属未确定"]]);
const storageFreshSeconds = 900;
const poolBreakdownCategories = [
  ["roots", "本地容器根盘", "仅本地容器根盘报告，不含附加盘。"],
  ["custom", "自定义卷", "不含日志卷；卷可能由多个实例共享。"],
  ["snapshots", "快照", "驱动报告值，不是去重后的实际占用。"],
  ["logs", "专用日志卷", "仅统计已确认的 Incus 专用日志卷；宿主机实例日志另列。"],
];
function poolBreakdown(breakdown) {
  const rows = poolBreakdownCategories.map(([key, label, note]) => {
    const item = breakdown?.[key];
    if (!item || typeof item !== "object") return "";
    const coverage = item.count == null ? `${unit(item.measured)} 项 · 总数未知` : `${unit(item.measured)} / ${unit(item.count)} 项`;
    return `<li><div class="row capacity-label"><b>${label}</b>${storageBadge(item.status)}</div>
      <div class="row capacity-breakdown-values"><strong>${bytes(item.bytes)}</strong><small>已测 ${coverage}</small></div>
      <small>${note}</small></li>`;
  }).join("");
  return `<div class="capacity-breakdown"><b>分类占用</b>${rows ? `<ul class="capacity-breakdown-list">${rows}</ul>
    <small>各类口径可能重叠，不相加、不计算池占比；未取得或未上报不代表 0。</small>` :
    `<small>未上报分类数据（旧版 Agent 可能不支持），不代表 0。</small>`}</div>`;
}
function resetPoolHistory() {
  poolHistorySelection = null;
  poolHistoryRequest = null;
}
function selectedHistoryPool() {
  const n = state && page === "agents" && node();
  if (!n || poolHistorySelection?.node !== n.id) return null;
  return storagePools(n).find(p => p.name === poolHistorySelection.pool) || null;
}
function poolHistoryCurrent(request) {
  const pool = selectedHistoryPool();
  return pool && poolHistoryRequest === request && node().id === request.node &&
    pool.name === request.pool && pool.driver === request.driver && pool.scope === request.scope &&
    (node().seen || 0) >= request.seen && poolHistoryHours === request.hours;
}
function poolHistoryControls(pools) {
  const selectedPool = selectedHistoryPool()?.name || "";
  const controlsDisabled = selectedPool ? "" : "disabled";
  return `<section class="pool-history" aria-labelledby="pool-history-heading">
    <div class="row capacity-heading"><div><b id="pool-history-heading">存储池容量历史</b><small>单池查询 · 只读，不触发采集</small></div></div>
    ${pools.length ? `<div class="row pool-history-toolbar">
      <select id="pool-history-pool" aria-label="查询存储池"><option value="">选择存储池</option>${pools.map(p => `<option value="${esc(p.name)}" ${p.name === selectedPool ? "selected" : ""}>${esc(p.name)}</option>`).join("")}</select>
      <select id="pool-history-range" aria-label="存储池历史时间范围" ${controlsDisabled}>${options(hostHistoryWindows, String(poolHistoryHours))}</select>
      <button id="pool-history-refresh" data-action="refreshPoolHistory" ${controlsDisabled}>${icon("refresh", 15)} 刷新历史</button>
    </div><div id="pool-history-result" aria-live="polite">${poolHistoryResult()}</div>` : '<small class="pool-history-message">当前节点没有可选的存储池。</small>'}
  </section>`;
}
async function loadPoolHistory() {
  const pool = selectedHistoryPool(), panel = $("#pool-history-result");
  if (!pool || !panel) return;
  const request = {node:node().id, pool:pool.name, driver:pool.driver, scope:pool.scope,
    hours:poolHistoryHours, seen:node().seen || 0, status:"loading"};
  poolHistoryRequest = request;
  panel.innerHTML = poolHistoryResult();
  try {
    const data = await api("pool-history", {node:request.node, pool:request.pool, hours:request.hours});
    if (!poolHistoryCurrent(request)) return;
    if (data?.node !== request.node || data.pool !== request.pool || data.hours !== request.hours ||
        !Number.isFinite(data.start) || !Number.isFinite(data.end) || data.end <= data.start ||
        !Number.isFinite(data.step) || data.step <= 0 || !Array.isArray(data.rows))
      throw Error("历史响应与当前选择不一致或格式无效，请重试。");
    request.data = data;
    request.status = "ready";
  } catch (err) {
    if (!poolHistoryCurrent(request)) return;
    request.error = err.message || "无法查询存储池历史";
    request.status = "error";
  }
  // The dashboard can replace this element while the query is in flight.
  const currentPanel = $("#pool-history-result");
  if (currentPanel && poolHistoryCurrent(request)) currentPanel.innerHTML = poolHistoryResult();
}
const poolHistoryTime = t => Number.isFinite(t) && t > 0 ? date(t) : "—";
const poolHistoryDuration = seconds => !Number.isFinite(seconds) || seconds <= 0 ? "—" :
  seconds % 3600 === 0 ? unit(seconds / 3600, " 小时") : seconds % 60 === 0 ? unit(seconds / 60, " 分钟") : unit(seconds, " 秒");
const poolHistoryRatio = r => r?.status === "ok" && storageRatio(r.used, r.total) !== "—" ? 100 * (r.used / r.total) : null;
function poolHistoryChart(data, rows) {
  const w = 680, h = 100, top = 6, base = h - 6;
  const x = t => 4 + (w - 8) * (t - data.start) / (data.end - data.start);
  let gaps = "", line = "", points = "", previous = null, cursor = data.start;
  const band = (from, to, css) => to > from ? `<rect x="${x(from)}" y="${top}" width="${x(to) - x(from)}" height="${base - top}" class="${css}"/>` : "";
  for (const row of rows) {
    const from = Math.max(data.start, row.ts), to = Math.min(data.end, row.ts + data.step);
    const pct = poolHistoryRatio(row);
    if (pct === null && row.status !== "unavailable") continue;
    gaps += band(cursor, from, "host-history-gap");
    cursor = Math.max(cursor, to);
    if (pct === null) {
      gaps += band(from, to, "pool-history-unavailable");
      previous = null;
      continue;
    }
    const xx = x((from + to) / 2), yy = base - (base - top) * pct / 100;
    // Only consecutive buckets with a known matching driver and scope may join.
    const join = previous && row.ts === previous.ts + data.step && row.driver && row.scope &&
      row.driver === previous.driver && row.scope === previous.scope;
    line += `${join ? "L" : "M"}${xx} ${yy} `;
    points += `<circle cx="${xx}" cy="${yy}" r="2.8" class="host-history-point"><title>${poolHistoryTime(row.measured_at)} · ${storageRatio(row.used, row.total)} · ${bytes(row.used)} / ${bytes(row.total)} · ${esc(row.driver || "—")} · ${esc(storagePoolScopes.get(row.scope) || row.scope || "—")}</title></circle>`;
    previous = row;
  }
  const axis = `<div class="pool-history-axis"><small>${poolHistoryTime(data.start)}</small><small>${poolHistoryTime(data.end)}（不含）</small></div>`;
  if (!points) return `<small class="pool-history-message">所选时段没有可绘制的容量观测。</small>${axis}`;
  gaps += band(cursor, data.end, "host-history-gap");
  return `<div class="pool-history-plot"><div class="pool-history-scale" aria-hidden="true"><small>100%</small><small>50%</small><small>0%</small></div>
    <svg class="pool-history-chart" role="img" aria-label="所选存储池已用比例。缺采样、容量不可用或采集口径变化时断线。" viewBox="0 0 ${w} ${h}" preserveAspectRatio="none">
      ${gaps}${[top, (top + base) / 2, base].map(y => `<path class="host-history-gridline" d="M4 ${y}H${w - 4}"/>`).join("")}
      <path class="host-history-line" d="${line}"/>${points}
    </svg></div>
    ${axis}
    <div class="pool-history-legend"><small><i class="host-history-gap"></i>缺采样</small><small><i class="pool-history-unavailable"></i>容量不可用</small><small>断线不补零、不跨口径</small></div>`;
}
function poolHistoryForecast(data, currentPool, n) {
  const f = data.forecast, latest = data.latest;
  const validDays = d => d === null || (Number.isFinite(d) && d >= 0 && d <= 30);
  const valid = f && Number.isInteger(f.bytes_per_day) && Number.isInteger(f.samples) && f.samples > 0 &&
    Number.isInteger(f.span_seconds) && f.span_seconds > 0 && validDays(f.days_to_90) && validDays(f.days_to_full);
  // A ready history response survives dashboard polls. Do not reuse its estimate
  // once the current snapshot is stale, no longer comparable, or has advanced.
  const current = dashboardReady && n.online && currentPool?.status === "ok" && latest?.status === "ok" &&
    Number.isFinite(latest.measured_at) && state.ts - latest.measured_at <= storageFreshSeconds &&
    latest.measured_at >= (n.host?.storage?.measured_at ?? 0) &&
    latest.driver === currentPool.driver && latest.scope === currentPool.scope && latest.total === currentPool.total;
  if (!valid || !current) {
    const guidance = valid ? "当前容量观测已更新、延迟或不可用；请在节点有新鲜采样时刷新历史。" :
      data.forecast === undefined ? "当前主控未返回预测；可更新主控后刷新历史。" :
      "预测需要同一总容量下足够、近期且持续增长的观测。请检查明细保留设置，或等待更多采样后刷新历史。";
    return `<div class="pool-history-forecast pool-history-message"><b>容量预测暂不可用</b><small>${guidance}</small></div>`;
  }
  const rate = `${f.bytes_per_day < 0 ? "−" : f.bytes_per_day > 0 ? "+" : ""}${bytes(Math.abs(f.bytes_per_day))} / 天`;
  const target = d => d === null ? "30 天内无预计时间" : d === 0 ? "已达到" : d < 0.01 ? "＜0.01 天" : unit(d, " 天");
  return `<div class="pool-history-forecast pool-history-summary"><b>容量预测 · 未来 30 天</b>
    <dl class="pool-history-forecast-values">
      <div><dt>已用变化速率</dt><dd>${rate}</dd></div>
      <div><dt>预计到达 90%</dt><dd>${target(f.days_to_90)}</dd></div>
      <div><dt>预计到达 100%</dt><dd>${target(f.days_to_full)}</dd></div>
    </dl>
    <small>依据 ${unit(f.samples)} 次观测，跨度 ${poolHistoryDuration(f.span_seconds)}。预测采样不受图表时段限制，按查询时趋势估算，仅供参考。</small></div>`;
}
function poolHistoryResult() {
  const request = poolHistoryRequest;
  if (!poolHistorySelection) return '<small class="pool-history-message">选择一个存储池后查看容量历史和预测。</small>';
  if (!request || request.status === "loading") return '<p class="pool-history-message" role="status">正在读取存储池历史…</p>';
  if (request.status === "error") return `<div class="pool-history-message" role="alert"><b>历史加载失败</b><small>${esc(request.error)} · 可刷新重试。</small></div>`;
  const data = request.data, latest = data.latest;
  const rows = hostHistoryRows(data).filter(r => !Number.isFinite(data.series_started_at) ||
    (Number.isFinite(r.measured_at) ? r.measured_at >= data.series_started_at : r.ts + data.step > data.series_started_at));
  const unavailable = rows.filter(r => r.status === "unavailable").length;
  const latestRatio = poolHistoryRatio(latest);
  const n = node(), currentPool = selectedHistoryPool();
  const currentMeasurement = n.host?.storage?.measured_at;
  const pressure = dashboardReady && n.online && currentPool?.status === "ok" && latestRatio !== null &&
    (!Number.isFinite(currentMeasurement) || latest.measured_at >= currentMeasurement) ? data.pressure : "unknown";
  const pressureBadge = pressure === "normal" ? tag("容量正常") : pressure === "warning" ? tag("容量偏高", "warn") :
    pressure === "critical" ? tag("容量紧张", "red") : tag("容量压力未知", "gray");
  return `<div class="pool-history-summary"><div class="row capacity-heading"><b>${esc(data.pool)} · 最新原始观测</b><div class="spacer"></div>${pressureBadge}</div>
      <div class="pool-history-values"><strong>${latestRatio === null ? "—" : storageRatio(latest.used, latest.total)}</strong><small>已用 / 总量：${latestRatio === null ? "— / —" : `${bytes(latest.used)} / ${bytes(latest.total)}`}</small></div>
      <small>${latest ? `${esc(latest.driver || "—")} · ${esc(storagePoolScopes.get(latest.scope) || latest.scope || "—")} · 采集于 ${poolHistoryTime(latest.measured_at)}${latest.status === "unavailable" ? " · 容量不可用" : ""}` : "暂无原始观测"}</small>
      <small>容量压力仅作查询时的只读提示（≥80% 偏高，≥90% 紧张），不发送通知。</small></div>
    ${poolHistoryForecast(data, currentPool, n)}
    <small class="pool-history-caption">去重观测 ${unit(historyNumber(data.samples))} 次 · 有观测 ${unit(historyNumber(data.observed_buckets))} 桶${unavailable ? ` · 容量不可用 ${unit(unavailable)} 桶` : ""} · 每桶 ${poolHistoryDuration(data.step)} 仅取最近观测</small>
    ${poolHistoryChart(data, rows)}
    <small class="pool-history-caption">名义采集间隔 ${poolHistoryDuration(data.interval)} · 保留 ${unit(historyNumber(data.retention), " 小时")} · 本序列始于 ${poolHistoryTime(data.series_started_at)}</small>
    <small>仅显示当前序列，不汇总各池。已知驱动/归属变更或确认移除后另起序列；存储池无稳定 UUID，未观测到的同名重建可能无法识别。</small>`;
}
function incusStorage(n) {
  const s = n?.host?.storage;
  if (!s) return `<section class="card incus-capacity" id="incus-storage"><div class="row capacity-heading">${head("Incus 存储与占用")}<div class="spacer"></div>${tag("尚未上报", "gray")}</div><div class="note">旧版或尚未提供存储指标。请更新 Agent 后等待下一次上报；缺失不是零。</div></section>`;
  const pools = storagePools(n);
  const coverageText = (n,total) => `${unit(n)} / ${unit(total)} 个本地容器`;
  const logShare = storageRatio(s.logs_bytes,s.logs_fs_used);
  const limitations = Array.isArray(s.limitations) ? s.limitations.map(k=>storageLimit[k]).filter(Boolean) : [];
  const age = s.measured_at && Number.isFinite(state.ts) ? Math.max(0,state.ts-s.measured_at) : null;
  return `<section class="card incus-capacity" id="incus-storage">
    <div class="row capacity-heading">${head("Incus 存储与占用")}<div class="spacer"></div>${s.incus_version ? tag("Incus v"+s.incus_version,"gray") : ""}${storageBadge(s.status)}${!n.online || age > storageFreshSeconds ? tag("历史 / 延迟快照","warn") : ""}</div>
    <small>Incus 采集 ${date(s.measured_at)} · 系统文件系统 ${date(s.host_measured_at)}${s.logs_measured_at ? ` · 日志元数据 ${date(s.logs_measured_at)}` : ""} · 存储池/日志每约 5 分钟刷新</small>
    <div class="capacity-kpis">
      <div><div class="row capacity-label"><small>系统文件系统</small>${storageBadge(s.host_status)}</div><strong>${bytes(s.host_used)} <span> / ${bytes(s.host_total)}</span></strong>${usageBar(s.host_used,s.host_total)}<small>已用 ${storageRatio(s.host_used,s.host_total)} · 剩余 ${s.host_used == null || s.host_total == null ? "—" : bytes(s.host_total-s.host_used)}</small></div>
      <div><div class="row capacity-label"><small>容器根盘已测占用</small>${storageBadge(s.containers_status)}</div><strong>${bytes(s.containers_bytes)}</strong><small>${coverageText(s.containers_measured,s.container_count)} · 不含附加盘</small><small>驱动报告值，不是各池唯一实际分配</small></div>
      <div><div class="row capacity-label"><small>实例日志已测分配</small>${storageBadge(s.logs_status)}</div><strong>${bytes(s.logs_bytes)}</strong><small>${coverageText(s.logs_measured,s.container_count)} · 仅日志元数据</small><small>${logShare === "—" ? "日志所在盘占比未取得" : `占日志所在文件系统已用 ${logShare}${s.logs_status === "partial" ? "（已测部分）" : ""}`}</small></div>
    </div>
    <div class="row capacity-heading"><b>各存储池</b><small>${pools.filter(p=>p.status === "ok").length} / ${pools.length} 个容量可用</small><div class="spacer"></div>${storageBadge(s.pools_status)}</div>
    <div class="capacity-pools">${pools.map(p=>`<article class="capacity-pool"><div class="row capacity-heading"><div><b>${esc(p.name)}</b><small>${esc(p.driver)} · ${storagePoolScopes.get(p.scope) || "后端归属未知"}</small></div><div class="spacer"></div>${storageBadge(p.status)}</div><div class="capacity-figures"><span><small>已用</small><b>${bytes(p.used)}</b></span><span><small>总量</small><b>${bytes(p.total)}</b></span><span><small>已用比例</small><b>${storageRatio(p.used,p.total)}</b></span></div>${usageBar(p.used,p.total)}${poolBreakdown(p.breakdown)}</article>`).join("") || `<div class="note">${s.pools_status === "ok" ? "未发现存储池" : "存储池清单或容量不可用"}</div>`}</div>
    ${poolHistoryControls(pools)}
    ${limitations.length ? `<div class="note capacity-note">${limitations.map(esc).join("；")}。</div>` : ""}
    <small>不同存储池可能共用同一物理后端，不汇总为整机容量。快照、共享卷、数据库及其他文件不按根盘/日志简单拆分；缺少同口径分母时不显示虚假占比。日志不会读取内容。Docker 模式只共享宿主定时任务生成的单次聚合结果，可在本机停用。</small>
  </section>`;
}

const sortFields = {
  speed: "当前速率", risk_count: "近期未恢复风险", connections: "连接", src_count: "来源 IP", dst_count: "去向 IP",
  rx: "累计流量入", tx: "累计流量出", rx_rate: "下行", tx_rate: "上行", tcp: "TCP", cpu: "CPU", memory: "内存", disk: "磁盘",
};
function sortButtons() {
  return Object.entries(sortFields).map(([key, label]) => {
    const active = key === sort;
    return `<button data-action="sort" data-id="${key}" aria-pressed="${active}" aria-label="${label}${active ? descending ? '，降序' : '，升序' : ''}">${label} <span>${active ? descending ? '↓' : '↑' : '↕'}</span></button>`;
  }).join("");
}
function editInstanceDisplay() {
  showDetail("实例列表显示", "仅保存在本浏览器，按管理员账号区分；不改变采集、权限、告警或节点配置。", `
    <form id="instance-display-form"><label>默认排序<select name="sort">${options(sortFields, sort)}</select></label>
      <label>排序方向<select name="direction">${options({desc:"降序", asc:"升序"}, descending ? "desc" : "asc")}</select></label>
      <fieldset class="instance-column-options"><legend>显示列</legend>${INSTANCE_COLUMNS.map(column => `<label><input type="checkbox" name="column" value="${column.key}" ${instancePreferences.columns.includes(column.key) ? "checked" : ""} ${column.required ? "disabled" : ""}><span>${esc(column.label)}${column.required ? "（固定显示）" : ""}</span></label>`).join("")}</fieldset>
      <div class="row management-actions"><button type="submit" class="primary">保存显示偏好</button>${btn("恢复默认", "resetInstanceDisplay")}</div>
      <small>只保存列名、排序字段和方向，不保存搜索内容、实例标识或任何凭据。浏览器无法保存时，本次显示仍生效。</small></form>`, {readOnly:true});
}
function saveInstanceDisplay(form) {
  const values = new FormData(form);
  instancePreferences = normalizePreferences({version:1, sort:values.get("sort"),
    descending:values.get("direction") === "desc", columns:values.getAll("column")});
  sort = instancePreferences.sort;
  descending = instancePreferences.descending;
  const saved = persistInstancePreferences();
  modal.close();
  render();
  toast(saved ? "实例列表显示偏好已保存在本浏览器。" : "显示已应用，但浏览器未能保存偏好；下次打开可能恢复默认。");
}
const sumPair = (x, y) => x == null || y == null ? null : x + y;
function nodeRisks(id) {
  const found = (state.events || []).filter(e => e.node === id && !e.ended);
  const perTarget = new Map();
  for (const e of found) {
    const counts = perTarget.get(e.target) || {total:0, pending:0, high:0};
    counts.total++; if (!e.ack) counts.pending++; if (e.severity === "高风险") counts.high++;
    perTarget.set(e.target, counts);
  }
  return {total:found.length, pending:found.filter(e => !e.ack).length, perTarget};
}
function instanceRisk(r, risk) {
  const summary = risk.perTarget.get(target(r));
  if (!summary?.total) return "";
  return `<div class="risk-badges">${tag(`${summary.high ? "高风险" : "风险"} ${summary.total}`, summary.high ? "red" : "warn")}${summary.pending ? tag(`待处理 ${summary.pending}`, "gray") : tag("已确认", "gray")}</div>`;
}
const maintenanceHold = item => {
  const h = item?.maintenance;
  return Number.isFinite(h?.until) && h.until > (state?.ts || 0) && ["admin", "unban"].includes(h.source) ? h : null;
};
const holdSource = source => source === "unban" ? "解封保护" : "管理员暂停";
function maintenanceSources(h) {
  if (!h) return [];
  // The winning hold remains the compatibility view; individual deadlines may be absent on older controllers.
  return ["admin", "unban"].flatMap(source => {
    const until = h.source === source ? h.until : h[`${source}_until`];
    return Number.isFinite(until) && until > (state?.ts || 0) ? [{source, until}] : [];
  });
}
const metadataTags = r => Array.isArray(r.meta?.tags) ? r.meta.tags.filter(t => typeof t === "string") : [];
const metadataNote = r => typeof r.meta?.note === "string" ? r.meta.note : "";
function maintenanceSummary(h, scope) {
  if (!h) return "";
  const sources = maintenanceSources(h);
  return `<div class="annotation-current"><div class="row annotation-heading">${tag(scope + "已暂停", "warn")}${sources.map(({source, until}) => `<small>${holdSource(source)} · 至 ${date(until)}</small>`).join("")}</div>${h.reason ? `<small class="annotation-text">${sources.length > 1 ? `${holdSource(h.source)}原因：` : ""}${esc(h.reason)}</small>` : ""}</div>`;
}
function uuidForAnnotation(value) {
  return typeof value === "string" && /^[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}$/i.test(value) &&
    value !== "00000000-0000-0000-0000-000000000000" ? value.toLowerCase() : null;
}
function instanceAnnotationIdentity(n, r) {
  const uuid = uuidForAnnotation(r.uuid);
  if (!uuid || ![r.project, r.name].every(v => typeof v === "string" && v && !v.includes("/"))) return null;
  const key = target(r);
  const byTarget = n.instances.filter(item => target(item) === key);
  if (byTarget.length !== 1 || uuidForAnnotation(byTarget[0].uuid) !== uuid ||
      n.instances.filter(item => uuidForAnnotation(item.uuid) === uuid).length !== 1) return null;
  return {node:n.id, target:key, uuid};
}
function annotationReason(available, identity) {
  if (!hasPermission("nodes")) return "需要节点与实例设置权限";
  if (!available) return "当前主控未提供此功能";
  if (state.demo) return "演示模式不可修改";
  if (!dashboardReady) return "主控连接中断，请刷新后重试";
  if (!identity) return "实例身份缺失或不唯一";
  return "";
}
function annotationButton(label, action, id, reason) {
  return `<button type="button" data-action="${action}" data-id="${esc(id)}" ${reason ? `disabled title="${esc(reason)}"` : ""}>${label}</button>`;
}
const maintenanceHint = "仅暂停自动封禁，普通告警和手动处置不受影响。已下发的操作无法撤回。";
function maintenancePanel(n, r = null, i = "") {
  const item = r || n, scope = r ? "实例" : "节点";
  const available = Object.hasOwn(item, "maintenance");
  if (!available && !(r && maintenanceHold(n))) return "";
  const reason = annotationReason(available, r ? instanceAnnotationIdentity(n, r) : n);
  const hold = maintenanceHold(item);
  return `<div class="annotation-panel"><div class="row annotation-heading"><div><b>${scope}维护暂停</b><small>${hold ? "此范围有活动暂停" : "此范围未暂停"}</small></div><div class="spacer"></div>${available ? annotationButton(hold ? "管理暂停" : "设置暂停", r ? "instanceMaintenance" : "nodeMaintenance", r ? i : n.id, reason) : ""}</div>
    ${maintenanceSummary(hold, scope)}${r ? maintenanceSummary(maintenanceHold(n), "所属节点") : ""}<small>${maintenanceHint}</small>${reason && available ? `<small>${esc(reason)}</small>` : ""}</div>`;
}
function instanceMetaPanel(n, r, i) {
  if (!Object.hasOwn(r, "meta")) return "";
  const reason = annotationReason(true, instanceAnnotationIdentity(n, r));
  const tags = metadataTags(r), note = metadataNote(r);
  return `<div class="annotation-panel"><div class="row annotation-heading"><b>实例标签与备注</b><div class="spacer"></div>${annotationButton("编辑", "instanceMeta", i, reason)}</div>
    ${tags.length ? `<div class="annotation-tags">${tags.map(t => tag(t, "annotation-tag")).join("")}</div>` : ""}
    ${note ? `<p class="annotation-text">${esc(note)}</p>` : ""}${r.meta ? `<small>更新于 ${Number.isFinite(r.meta.updated) ? date(r.meta.updated) : "—"}</small>` : '<small>未设置标签或备注。</small>'}
    <small>标签仅用于管理，不构成自动封禁豁免。${reason ? ` ${esc(reason)}。` : ""}</small></div>`;
}
function instanceAnnotationPreview(n, r) {
  const tags = metadataTags(r), note = metadataNote(r), holds = maintenanceSources(maintenanceHold(r));
  return `<div class="annotation-tags">${holds.map(({source}) => tag(holdSource(source), "warn")).join("")}${maintenanceHold(n) ? tag("节点维护暂停", "warn") : ""}${tags.slice(0,3).map(t => tag(t, "annotation-tag")).join("")}${tags.length > 3 ? tag(`+${tags.length - 3}`, "gray") : ""}</div>
    ${note ? `<small class="instance-note-preview">${esc(note)}</small>` : ""}`;
}
function instanceSearchText(r) {
  const h = maintenanceHold(r), updated = r.meta?.updated;
  return [target(r), r.uuid, ...r.ips, ...metadataTags(r), metadataNote(r),
    Number.isFinite(updated) ? `${updated} ${date(updated)}` : "", h?.reason,
    ...maintenanceSources(h).map(({source, until}) => `${holdSource(source)} ${date(until)}`)].join(" ").toLowerCase();
}
function editMaintenance(n, r = null) {
  const identity = r ? instanceAnnotationIdentity(n, r) : {node:n.id, target:null, uuid:null};
  const reason = annotationReason(Object.hasOwn(r || n, "maintenance"), identity);
  if (reason) throw Error(reason);
  const h = maintenanceHold(r || n), admin = maintenanceSources(h).find(({source}) => source === "admin");
  const adminUnknown = h?.source === "unban" && !Object.hasOwn(h, "admin_until");
  const minutes = admin ? Math.min(1440, Math.max(1, Math.ceil((admin.until - state.ts) / 60))) : 60;
  showDetail(r ? "实例维护暂停" : "节点维护暂停", r ? `${n.name} · ${identity.target}` : n.name, `
    <p class="note">${maintenanceHint} ${r ? "清除实例暂停不影响节点级暂停。" : "此范围覆盖节点下的所有实例。"}</p>
    ${maintenanceSummary(h, r ? "实例" : "节点")}
    <form id="maintenance-form" class="annotation-form">
      <label>从保存起暂停（1–1440 分钟）<input name="minutes" type="number" min="1" max="1440" step="1" required value="${minutes}"></label>
      <label>维护原因（最多 256 字）<input name="reason" maxlength="512" autocomplete="off" required value="${h?.source === "admin" ? esc(h.reason) : ""}"></label>
      <div class="row annotation-heading"><button type="submit" class="primary">保存暂停</button><button type="submit" value="clear" formnovalidate ${admin || adminUnknown ? "" : 'disabled title="此范围没有活动的管理员暂停"'}>清除管理员暂停</button></div>
      <small>清除只移除此范围的管理员暂停，不移除解封保护。${adminUnknown ? "当前主控未单列管理员暂停；如有重叠，仍可单独清除。" : ""}</small>
    </form>`);
  const f = $("#maintenance-form");
  f.annotationIdentity = identity;
  f.nodeRevision = n.revision;
}
function editInstanceMeta(n, r) {
  const identity = instanceAnnotationIdentity(n, r), reason = annotationReason(Object.hasOwn(r, "meta"), identity);
  if (reason) throw Error(reason);
  const tags = metadataTags(r);
  showDetail("编辑实例标签与备注", `${n.name} · ${identity.target}`, `<form id="instance-meta-form" class="annotation-form">
    <div><b>标签</b><small>最多 8 个，每个 32 字；每格一个，留空跳过。</small></div>
    <div class="annotation-tag-fields">${Array.from({length:8}, (_, i) => `<input name="tag" aria-label="标签 ${i + 1}" placeholder="标签 ${i + 1}" maxlength="64" autocomplete="off" value="${esc(tags[i])}">`).join("")}</div>
    <label>备注（单行，最多 512 字）<textarea name="note" rows="3" maxlength="1024">${esc(metadataNote(r))}</textarea></label>
    <small>仅保存在主控，不发送给 Agent、AI 或通知服务。标签不是处置豁免。全部留空并保存即可清除。</small>
    <div class="row"><button type="submit" class="primary">保存标签与备注</button></div>
  </form>`);
  const f = $("#instance-meta-form");
  f.annotationIdentity = identity;
  f.nodeRevision = n.revision;
}
// Match the backend's printable-text rule, with Unicode code points as the length unit.
const validAnnotationText = (text, max) => [...text].length <= max && !/[\p{C}\p{Z}]/u.test(text.replaceAll(" ", ""));
async function submitAnnotation(f, submitter) {
  const identity = f.annotationIdentity;
  if (!identity || f.dataset.saving) return;
  const maintenance = f.id === "maintenance-form", clear = maintenance && submitter?.value === "clear";
  const formData = new FormData(f);
  let payload;
  if (maintenance) {
    const minutes = clear ? 0 : Number(formData.get("minutes")), reason = clear ? "" : formData.get("reason").trim();
    if (!clear && (!Number.isInteger(minutes) || minutes < 1 || minutes > 1440 || !reason || !validAnnotationText(reason, 256)))
      return failure(Error("请输入 1–1440 分钟及不超过 256 字的有效维护原因。"));
    payload = {...identity, minutes, reason};
  } else {
    const tags = formData.getAll("tag").map(t => t.trim()).filter(Boolean), note = formData.get("note");
    if (tags.length > 8 || tags.some(t => !validAnnotationText(t, 32)) || !validAnnotationText(note, 512))
      return failure(Error("标签每个最多 32 字，备注最多 512 字；请勿输入换行或控制字符。"));
    payload = {...identity, tags, note};
  }
  const buttons = [...f.querySelectorAll("button")].filter(b => !b.disabled);
  f.dataset.saving = "true";
  buttons.forEach(b => b.disabled = true);
  $("#modal .error").hidden = true;
  try {
    const fresh = await api("dashboard");
    if (!state || !modal.open || !f.isConnected) return;
    if (!hasPermission("nodes", fresh)) throw permissionDenied();
    const n = fresh.nodes.find(n => n.id === identity.node);
    if (!n || fresh.demo) throw Error("节点不存在或当前模式不允许修改。");
    const r = identity.target === null ? null : n.instances.find(r => target(r) === identity.target && uuidForAnnotation(r.uuid) === identity.uuid);
    if (identity.target !== null && (!r || !instanceAnnotationIdentity(n, r))) throw Error("实例已不存在、身份已变更或不唯一，请重新选择。");
    if (!Object.hasOwn(r || n, maintenance ? "maintenance" : "meta")) throw Error("当前主控未提供此功能。");
    await postNodeAction(f, maintenance ? "maintenance" : "instance-meta", payload);
    if (!state || !f.isConnected) return;
    modal.close();
    await refresh();
    toast(maintenance ? clear ? "已请求清除管理员暂停；解封保护不受影响。" : "维护暂停已保存" : "实例标签与备注已保存");
  } catch (err) {
    if (modal.open && f.isConnected) failure(err);
  } finally {
    delete f.dataset.saving;
    buttons.forEach(b => b.disabled = false);
  }
}
function nodeOrderButton() {
  return state.node_order_revision && state.nodes.length > 1 ? btn("节点排序", "nodeOrder") : "";
}
function paintNodeOrder(f, focusId, direction) {
  const items = f.orderDraft;
  const move = (item, index, step, text) => `<button type="button" data-action="moveNodeOrder" data-id="${item.id}"
    data-step="${step}" aria-label="${text} ${esc(item.name)}"${items[index + step] ? "" : " disabled"}>${text}</button>`;
  f.querySelector("ol").innerHTML = items.map((item, i) => `<li><span class="node-order-name">${esc(item.name)}
    <small>#${item.id}</small></span><div class="row node-order-btns">${move(item, i, -1, "上移")}${move(item, i, 1, "下移")}</div></li>`).join("");
  f.querySelector('button[type="submit"]').disabled = items.every((item, i) => item.id === f.savedOrder[i]);
  if (focusId != null) {
    const buttons = Array.from(f.querySelectorAll('button[data-action="moveNodeOrder"]')).filter(b => Number(b.dataset.id) === focusId && !b.disabled);
    (buttons.find(b => Number(b.dataset.step) === direction) || buttons[0])?.focus({preventScroll:true});
    const index = items.findIndex(item => item.id === focusId);
    f.querySelector("[role=status]").textContent = `${items[index].name} 已移至第 ${index + 1} 位`;
  }
}
function editNodeOrder() {
  if (!dashboardReady || !state.node_order_revision) throw Error("主控节点列表未就绪，请刷新后重试。");
  if (state.nodes.length < 2) return;
  show(`<h2>节点排序</h2><form id="node-order-form"><p>使用上移、下移调整顺序。保存后对所有管理员生效，实例页和节点管理使用同一顺序。</p>
    <ol class="node-order-list" aria-label="被控节点顺序"></ol><small class="node-order-status" role="status" aria-live="polite"></small>
    <button type="submit" class="primary" disabled>保存顺序</button></form>`);
  const f = $("#node-order-form");
  f.orderRevision = state.node_order_revision;
  f.orderDraft = state.nodes.map(({id, name}) => ({id, name}));
  f.savedOrder = f.orderDraft.map(item => item.id);
  paintNodeOrder(f);
}
function moveNodeOrder(b) {
  const f = b.closest("#node-order-form");
  if (!f?.orderDraft || f.busy || f.inert) return;
  const id = Number(b.dataset.id), step = Number(b.dataset.step);
  const index = f.orderDraft.findIndex(item => item.id === id), next = index + step;
  if (index < 0 || Math.abs(step) !== 1 || !f.orderDraft[next]) return;
  [f.orderDraft[index], f.orderDraft[next]] = [f.orderDraft[next], f.orderDraft[index]];
  paintNodeOrder(f, id, step);
}
async function submitNodeOrder(f) {
  const submit = f.querySelector('button[type="submit"]');
  if (!f.orderDraft || f.busy || submit.disabled) return;
  f.busy = submit.disabled = true;
  try {
    await api("node/order", {order:f.orderDraft.map(item => item.id), revision:f.orderRevision});
    if (modal.open && f.isConnected) modal.close();
    await refresh();
    if (state) toast("节点顺序已保存。");
  } catch (err) {
    if (!modal.open || !f.isConnected) return;
    if (err.status === 409) {
      f.inert = true;
      failure(Error("节点列表或顺序已变化，本次未保存。请关闭窗口，再打开节点排序重试。"));
      $("#close").focus({preventScroll:true});
    } else {
      submit.disabled = false;
      failure(err);
    }
  } finally { f.busy = false; }
}
function nodes() {
  const n = node();
  if (!n)
    return `<section class="card">${empty("暂无节点", btn("添加节点", "pair", "", "primary"))}</section>`;
  const risks = nodeRisks(n.id), running = n.instances.filter(r => r.status === "Running"), scanReady = running.filter(r => r.subnet_scan != null).length;
  return (
    title(
      "按项目与实例 ID 区分容器，单击实例所在行查看详情。",
      `<div class="row node-order-toolbar">${tag(localStorage.pause === "yes" ? "已暂停刷新" : "每 5 秒刷新")}${nodeOrderButton()}</div>`,
    ) +
    `<div class="split"><div class="card nodes">${state.nodes.map((a) => btn(`<span class="node-icon">${icon("nodes")}</span><div>${esc(a.name)}<small class="dot ${a.online ? "" : "off"}">#${a.id} · ${a.instances.length} 实例</small>${nodeRisks(a.id).pending ? `<small class="warn">待处理 ${nodeRisks(a.id).pending}</small>` : ""}</div>`, "select", a.id, n.id === a.id ? "active" : "")).join("")}</div>
  <section class="card"><div class="row">${head(esc(n.name))}<div class="spacer"></div>${status(n)}</div><p>${n.online ? "最近上报" : "以下为历史快照"} · ${date(n.seen)}</p>
  ${maintenancePanel(n)}${hostPanel(n)}<section id="host-history" class="host-history">${hostHistoryControls()}</section><div class="row host-title"><b>Incus 存储与占用</b><div class="spacer"></div>${btn("查看存储池", "page", "agents", "link")}</div><div class="host-grid"><div><small>容器根盘已测</small><b>${bytes(n.host?.storage?.containers_bytes)}</b><small>${unit(n.host?.storage?.containers_measured)} / ${unit(n.host?.storage?.container_count)} 个本地容器</small></div><div><small>实例日志已测</small><b>${bytes(n.host?.storage?.logs_bytes)}</b><small>${storageCoverage[n.host?.storage?.logs_status] || "未取得"}</small></div><div><small>存储池容量可用</small><b>${Array.isArray(n.host?.storage?.pools) ? n.host.storage.pools.filter(p=>p.status === "ok").length + " / " + n.host.storage.pools.length : "—"}</b><small>各池单独显示，避免重复累计</small></div></div><div class="host-title"><b>容器实例 · ${n.instances.length}</b></div>
  <div class="instance-kpis"><div><small>运行中 / 全部</small><strong>${running.length} / ${n.instances.length}</strong></div><div><small>可见未恢复 / 待处理</small><strong>${risks.total} / ${risks.pending}</strong></div><div><small>同网段采样覆盖</small><strong>${scanReady} / ${running.length}</strong></div></div>
  <small>风险仅关联最近 500 条事件中的项目/名称；未显示风险不代表已确认安全。缺少新字段可能为旧 Agent 或采样受限。</small>
  <div class="toolbar"><input id="search" aria-label="搜索实例" placeholder="搜索实例、IP、标签或备注" value="${esc(query)}"><select aria-label="运行状态" id="filter">${options({ "": "全部状态", Running: "运行中", Stopped: "已停止" }, filter)}</select><select aria-label="风险与覆盖" id="risk-filter">${options({"":"全部风险与覆盖",active:"可见未恢复风险",pending:"可见待处理风险",high:"可见高风险",missing:"运行中 · 同网段采样缺失",banned:"已受管封禁"},riskFilter)}</select></div>
  <div class="row management-actions instance-display-toolbar"><small>排序与列显隐按账号保存在本浏览器</small><div class="spacer"></div>${btn("列表显示设置", "instanceDisplay")}</div>
  <div id="sort-bar" role="group" aria-label="实例排序">${sortButtons()}</div><div class="scroll" id="instances">${instances()}</div></section></div>`
  );
}
const controlLabels = { pending: "待下发", sent: "已下发", succeeded: "执行成功", failed: "执行失败", expired: "已过期", cancelled: "已取消" };
const controlActions = { ban: "封禁", unban: "解封", auto_ban: "自动封禁" };
const controlAction = r => r.ban === true ? "unban" : "ban";
function controlReason(n, r) {
  if (!hasPermission("control")) return "需要封禁与解封权限";
  if (state.demo) return "演示模式不执行手动处置";
  if (!dashboardReady) return "主控状态未更新，请刷新后重试";
  if (!n.online) return "节点离线或尚未上报";
  if (r.ban_capable !== true || n.ban_capable === false || n.control_enabled === false)
    return "Agent 未启用控制能力、版本过旧或实例不支持";
  if (typeof r.uuid !== "string" || !/^[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}$/i.test(r.uuid) ||
      r.uuid === "00000000-0000-0000-0000-000000000000" || typeof r.project !== "string" || !r.project ||
      typeof r.name !== "string" || !r.name || typeof r.ban !== "boolean") return "实例身份或受管封禁状态不可用";
  if (n.instances.filter(item => item.uuid === r.uuid).length !== 1) return "实例标识不唯一";
  if (r.control && !["succeeded", "failed", "expired", "cancelled"].includes(r.control.status))
    return "已有未结束的控制请求，请等待节点确认";
  return "";
}
function controlPanel(n, r, detailed = false) {
  const action = controlAction(r), reason = controlReason(n, r), c = r.control;
  const identity = esc(JSON.stringify(controlIdentity(n, r)));
  const managed = r.ban === true ? tag("受管封禁", "warn") : r.ban === false ? tag("未受管封禁", "gray") : tag("封禁状态未知", "gray");
  const outcome = c ? tag(`${controlActions[c.action] || "控制"} · ${controlLabels[c.status] || "状态未知"}`,
    c.status === "succeeded" ? "" : ["failed", "expired", "cancelled"].includes(c.status) ? "warn" : "gray") : "";
  return `<div class="container-control ${detailed ? "control-detail" : ""}">
    ${detailed ? `<b>容器处置</b><small>仅显示 Agent 报告的受管封禁状态，下发请求不代表执行成功。</small><small>本机自动封禁能力：${r.auto_ban_capable === true ? "已报告支持" : r.auto_ban_capable === false ? "未启用或不支持" : "未上报"} · 自动封禁后仍可手动解封。</small>` : ""}
    <div class="control-badges">${managed}${outcome}</div>
    ${c?.error ? `<small class="control-error">${esc(c.error)}</small>` : ""}
    ${c?.status === "succeeded" && typeof r.ban === "boolean" && ["ban", "unban", "auto_ban"].includes(c.action) && r.ban !== (c.action !== "unban") ?
      '<small>最近请求已确认成功，但当前实例上报状态与请求结果不同，请刷新核对。</small>' : ""}
    ${detailed && c?.id ? `<small>请求 ID：${esc(c.id)}</small>` : ""}
    ${c?.expires ? `<small>请求有效期至 ${esc(date(c.expires))}</small>` : ""}
    <div class="control-buttons"><button type="button" class="${action === "ban" ? "danger" : ""}" data-action="containerControl" data-control="${identity}"
      ${reason ? `disabled title="${esc(reason)}"` : ""}>${controlActions[action]}</button>
      ${detailed ? `<button type="button" data-action="refreshControl" data-control="${identity}">刷新状态</button>` : ""}</div>
    ${reason ? `<small class="control-reason">${esc(reason)}</small>` : ""}</div>`;
}
function controlIdentity(n, r) {
  return { id: n.id, target: target(r), uuid: r.uuid, action: controlAction(r) };
}
async function currentControl(identity) {
  ++seq;
  let fresh;
  try {
    fresh = await api("dashboard");
  } catch (err) {
    dashboardReady = false;
    document.querySelectorAll("[data-action=containerControl]").forEach(b => { b.disabled = true; b.title = "主控连接中断"; });
    throw err;
  }
  ++seq;
  state = fresh;
  dashboardReady = true;
  const n = fresh.nodes.find(n => n.id === identity.id);
  if (n) selected = n.id;
  render();
  const i = n?.instances.findIndex(r => target(r) === identity.target && r.uuid === identity.uuid) ?? -1;
  if (i < 0) throw Error("该实例已不存在或身份已改变，请重新选择。");
  return { n, r: n.instances[i], i };
}
async function confirmControl(identity) {
  const detailPanel = $(".control-detail");
  const { n: current, r: row, i } = await currentControl(identity);
  if (detailPanel && (!modal.open || !detailPanel.isConnected)) return;
  const reason = controlReason(current, row);
  if (reason || identity.action !== controlAction(row)) {
    if (detailPanel) detail(i);
    throw Error(reason || "受管封禁状态已变更，请重新选择操作。");
  }
  const label = controlActions[identity.action];
  show(`<h2>确认${label}容器</h2><p>节点：${esc(current.name)}</p><p>目标：<strong>${esc(identity.target)}</strong></p>
    <p>${identity.action === "ban" ? "封禁可能影响容器业务。" : "仅请求解除由 Agent 管理的封禁。"} 请求由 Agent 异步处理，以后续状态为准。</p>
    <form id="container-control-form"><label>请输入完整的项目/名称确认<input name="confirm" required autocomplete="off" spellcheck="false" placeholder="${esc(identity.target)}"></label>
    <button class="${identity.action === "ban" ? "danger" : "primary"}">确认${label}</button></form>`);
  const f = $("#container-control-form");
  f.controlRequest = identity;
  f.nodeRevision = current.revision;
}
async function submitControl(f, button, confirmation) {
  const identity = f.controlRequest;
  if (confirmation !== identity.target) return failure(Error("请输入完全一致的项目/名称。"));
  button.disabled = true;
  const old = button.textContent;
  button.textContent = "正在核对并提交…";
  $("#modal .error").hidden = true;
  try {
    const { n, r } = await currentControl(identity);
    if (!modal.open || !f.isConnected) return;
    const reason = controlReason(n, r);
    if (reason) throw Error(reason);
    if (identity.action !== controlAction(r)) throw Error("受管封禁状态已变更，请重新选择操作。");
    // Until a fresh dashboard is received, don't allow controls on the stale snapshot.
    dashboardReady = false;
    render();
    await postNodeAction(f, "control", { ...identity, confirm: confirmation });
    if (f.isConnected) modal.close();
    await refresh();
    toast("控制请求已提交，等待 Agent 确认。请查看最新处置状态。");
  } catch (err) {
    if (f.isConnected) failure(err);
  } finally {
    button.disabled = false;
    button.textContent = old;
  }
}
function instances() {
  const n = node();
  const risk = nodeRisks(n.id);
  const rows = n.instances.map((r, i) => ({ ...r, i, risk_count:risk.perTarget.get(target(r))?.total || 0, speed: sumPair(r.rx_rate, r.tx_rate), connections: sumPair(r.tcp, r.udp) }))
    .filter(
      (r) =>
        (!filter || r.status === filter) &&
        (!riskFilter || riskFilter === "active" && r.risk_count > 0 || riskFilter === "pending" && risk.perTarget.get(target(r))?.pending > 0 || riskFilter === "high" && risk.perTarget.get(target(r))?.high > 0 || riskFilter === "missing" && r.status === "Running" && r.subnet_scan == null || riskFilter === "banned" && r.ban === true) &&
        instanceSearchText(r).includes(query.toLowerCase()),
    )
    .sort((a, b) => {
      const x = a[sort], y = b[sort];
      if (x == null || y == null) return Number(x == null) - Number(y == null);
      return (descending ? y - x : x - y) || target(a).localeCompare(target(b)) || String(a.uuid || "").localeCompare(String(b.uuid || ""));
    });
  const visible = new Set(instancePreferences.columns);
  const cell = (key, content, css = "") => visible.has(key) ? `<td data-column="${key}" class="${css}">${content}</td>` : "";
  return rows.length
    ? `<table><thead><tr>${INSTANCE_COLUMNS.filter(column => visible.has(column.key)).map(column => `<th data-column="${column.key}">${esc(column.label)}</th>`).join("")}</tr></thead><tbody>${rows.map(r => `<tr data-action="detail" data-id="${r.i}">
      ${cell("identity", `${btn(esc(r.name), "detail", r.i, "link")}<small class="dot ${r.status === "Running" ? "" : "off"}">${esc(r.project)} · ${esc(r.ips[0] || r.status)}</small>${instanceRisk(r,risk)}${instanceAnnotationPreview(n,r)}`)}
      ${cell("resources", `${unit(r.cpu, "%")}<small>${bytes(r.memory)}</small>`)}
      ${cell("disk", `${bytes(r.disk)}<small>/ ${bytes(r.disk_total)}</small>`)}
      ${cell("speed", `${r.speed == null ? "—" : bytes(r.speed)+"/s"}<small>↓ ${bytes(r.rx_rate)}/s<br>↑ ${bytes(r.tx_rate)}/s</small>`)}
      ${cell("connections", `${unit(r.connections)}<small>TCP ${unit(r.tcp)} · UDP ${unit(r.udp)}<br>新增 TCP ${unit(r.new_tcp)}</small>${r.subnet_scan?.destinations ? `<small>同网段 · ${unit(r.subnet_scan.destinations)} IP / ${unit(r.subnet_scan.port)} 端口</small>` : ""}`)}
      ${cell("peers", `${unit(r.src_count)} / ${unit(r.dst_count)}<small>${r.src || r.dst ? "查看已采集地址" : "仅数量或未采集"}</small>`)}
      ${cell("traffic", `↓ ${bytes(r.rx)}<small>↑ ${bytes(r.tx)}</small>`)}
      ${cell("control", controlPanel(n, r), "control-cell")}</tr>`).join("")}</tbody></table>`
    : empty("没有匹配的容器");
}
function historyTable(result) {
  if (!result.rows.length) return empty(result.partial_rollup === true ? "所选时段没有可计入的网络采样" : "所选时段还没有采样");
  const span = (b, k) => `${unit(b[k + "_min"])} / ${unit(b[k])}`;
  const rows = result.rows.map((b) => `<tr>
    <td>${new Date(b.ts * 1000).toLocaleString("zh-CN", {month:"2-digit", day:"2-digit", hour:"2-digit", minute:"2-digit", hour12:false})}</td>
    <td>${bytes(b.traffic)}${b.deltas < b.samples ? " *" : ""}<small>${bytes(b.speed)}/s</small></td>
    <td>CPU ${unit(b.cpu, "%")} · ${unit(b.processes)} 进程<small>内存 ${bytes(b.memory)} · 磁盘 ${bytes(b.disk)}</small></td>
    <td>${span(b, "tcp")}<small>UDP 峰值 ${unit(b.udp)}</small></td>
    <td>来源 ${span(b, "src_count")}<small>去向 ${span(b, "dst_count")}</small></td>
    <td>${scanDescription(b.subnet_scan)}${b.subnet_scan?.destinations ? `<small>仅 SYN ${unit(b.subnet_scan.syn_only)} · 已建立 ${unit(b.subnet_scan.established)}</small>` : ""}<small>${b.subnet_scan_samples == null ? "" : `${unit(b.subnet_scan_samples)} 次有效采样`}</small></td><td>${b.samples}</td></tr>`).join("");
  return `<div class="scroll history"><table><thead><tr><th>时间</th><th>区间流量 / 峰速</th><th>资源峰值</th><th>TCP 低 / 峰</th><th>IP 低 / 峰</th><th>同网段观察峰值</th><th>样本</th></tr></thead><tbody>${rows}</tbody></table></div>`;
}
function historySection(eventBound = false) {
  const recent = eventBound ? "" : "最近 ";
  return `<div class="row"><b>网络历史与峰值</b><div class="spacer"></div>
      <select id="history-range" aria-label="网络历史范围"><option value="1">${recent}60 分钟</option><option value="24">${recent}24 小时</option><option value="168">${recent}7 天</option><option value="336">${recent}14 天</option></select></div>
      <div id="network"></div>`;
}
function eventHistory(id) {
  const event = state?.events?.find((item) => item.id === id);
  if (!event || !Number.isSafeInteger(id) || id <= 0) return toast("风险事件已不存在，请刷新后重试。");
  if (!event.target) return toast("宿主机事件没有对应的容器网络历史。");
  const validIdentity = value => typeof value === "string" &&
    /^[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}$/i.test(value) && value !== "00000000-0000-0000-0000-000000000000";
  if (!Number.isSafeInteger(event.node) || event.node <= 0 || !validIdentity(event.uuid) || !validIdentity(event.host_epoch))
    return toast("历史事件缺少实例 UUID 或宿主机代际，无法安全查询其网络历史。");
  const selection = Object.freeze({event:id, node:event.node, target:event.target, uuid:event.uuid, host_epoch:event.host_epoch});
  showDetail(event.target, `事件 #${id} · ${date(event.first)} · ${event.detail}`,
    `<small>以事件最近记录为窗口终点（含该秒），只显示当前保留期内的历史采样，不使用当前快照。</small>${historySection(true)}`, {readOnly: true});
  $("#history-range").value = "24";
  loadNetworkHistory(selection);
}
function showDetail(title, subtitle, body, options) {
  show(`<div class="detail-heading"><h2>${esc(title)}</h2><small>${esc(subtitle)}</small></div>
    <div class="detail-scroll" tabindex="0">${body}</div>`, options);
}
const managementViews = createManagementViews({api, showDetail, hasPermission, getState:() => state,
  escapeHTML:esc, formatDate:date, formatBytes:bytes,
  renderBackupSummary:(row, options) => remoteBackupSummary(row, {...options, historical:true})});
const backupViews = createBackupViews({api, hasPermission, getState:() => state,
  isActive:() => page === "backups" && location.hash === "#backups",
  escapeHTML:esc, formatDate:date, formatBytes:bytes, showDetail,
  openHistory:managementViews.openHistory, openRestore:managementViews.openRestore});
const dataViews = createDataViews({api, hasPermission, getState:() => state,
  isActive:() => page === "data" && location.hash === "#data",
  escapeHTML:esc, formatDate:date, formatBytes:bytes});
const cdnNames = {cloudflare:"Cloudflare", fastly:"Fastly", cloudfront:"Amazon CloudFront", akamai:"Akamai"};
const cdnLabel = loc => cdnNames[loc.cdn] || loc.cdn;
const regions = typeof Intl.DisplayNames === "function" ? new Intl.DisplayNames(["zh-CN"], {type:"region"}) : null;
function countryName(loc) {
  if (loc.special) return "内网或保留地址";
  return (regions && /^[A-Z]{2}$/.test(loc.code) && regions.of(loc.code)) || loc.country || "未知地区";
}
function geoDisplay(loc) {
  const ref = loc.ip2region || {}, referenceAvailable = Boolean(ref.code || ref.country);
  const dbAvailable = Boolean(loc.code || loc.country || loc.region || loc.city);
  const countryConflict = Boolean(loc.code && ref.code && loc.code !== ref.code);
  const useRef = !loc.special && referenceAvailable && (!dbAvailable || (ref.code === "CN" && !countryConflict));
  const shown = useRef ? ref : loc;
  const place = x => [...new Set([countryName(x), x.region, x.city].filter(Boolean))].join(" · ");
  return {country:countryName(shown), place:place(shown), source:loc.special ? "" : useRef ? "ip2region" : dbAvailable ? "DB-IP" : "",
    secondary:useRef && dbAvailable ? `DB-IP 参考 · ${place(loc)}` : !useRef && referenceAvailable ? `ip2region 参考 · ${place(ref)}` : "",
    conflict:countryConflict, isp:ref.isp || "", asn:[loc.asn ? `AS${loc.asn}` : "", loc.org].filter(Boolean).join(" · ")};
}
function geoLabels(loc) {
  if (loc.special) return tag("内网 / 保留", "gray");
  if (!loc.cdn) return tag("CDN 未确认", "gray");
  const official = loc.cdn_source === "official_prefix";
  return tag(`${cdnLabel(loc)} · ${official ? "官方网段" : "ASN 参考"}`, official ? "" : "gray");
}
function geoDetails(loc, g = geoDisplay(loc)) {
  return `<div class="peer-place"><b>${esc(g.place)}</b>${g.source ? `<small>${esc(g.source)}</small>` : ""}</div>
    ${g.conflict ? `<small class="geo-conflict">两库国家/地区判定不同，请结合其他证据核实。</small>` : ""}
    ${g.isp ? `<small>运营商 · ${esc(g.isp)} <span class="geo-source">(ip2region)</span></small>` : ""}
    ${g.asn ? `<small>ASN · ${esc(g.asn)} <span class="geo-source">(DB-IP)</span></small>` : ""}
    ${g.secondary ? `<small>${esc(g.secondary)}</small>` : ""}`;
}
function instanceAddressPanel(data) {
  if (!Array.isArray(data.instance_ips) || !data.instance_ips.length) return "";
  const cards = data.instance_ips.map(ip => {
    const loc = data.locations?.[ip] || {};
    return `<div class="instance-ip"><b>${esc(ip)}</b><div class="peer-labels">${geoLabels(loc)}</div>${geoDetails(loc)}</div>`;
  }).join("");
  return `<div class="instance-addresses"><b>实例网卡地址 · ${unit(data.instance_ips.length)}</b><div>${cards}</div><small>仅显示已上报的网卡地址；不代表 NAT 后的公网出口。</small></div>`;
}
function scanDescription(scan) {
  if (!scan || typeof scan.destinations !== "number") return "— 未采集";
  if (!scan.destinations) return `${unit(scan.window_seconds)} 秒 · 无可见命中组`;
  return `${unit(scan.window_seconds)} 秒 · 端口 ${unit(scan.port)} · ${unit(scan.destinations)} 个同 /24 IP`;
}
function scanPanel(scan) {
  return `<div class="scan-summary"><b>同 /24 定向端口观察</b><small>${scanDescription(scan)}</small>${scan?.destinations ? `<div class="peer-totals"><span>SYN_SENT ${unit(scan.syn_sent)} 个 IP</span><span>仅 SYN ${unit(scan.syn_only)} 个 IP</span><span>已建立 ${unit(scan.established)} 个 IP</span></div>` : ""}<small>被动滑动采样，不能据此确定扫描。常见 Web 目的端口只按仅 SYN 的地址判定风险；旧版 Agent 未上报时显示 —。</small></div>`;
}
function peerPanel(data, prefs) {
  const side = $("#peer-side"), mode = $("#peer-range"), search = $("#peer-filter"), out = $("#peer-list");
  side.value = prefs.side;
  mode.value = prefs.mode;
  search.value = prefs.query;
  const db = data.databases || {};
  const edition = (key, label) => `${label} ${esc(db[key]?.edition || "未就绪")}${db[key]?.checked ? " · 检查于 " + date(db[key].checked) : ""}`;
  const checked = t => t ? ` · 检查于 ${date(t)}` : "";
  const regionStatus = family => {
    const r = db.ip2region?.[family];
    return `${family.toUpperCase()} ${r?.ready ? "已就绪" : "未就绪"}${checked(r?.checked)}`;
  };
  const providerStatus = Object.keys(cdnNames).filter(p => p !== "akamai").map(p => {
    const r = db.cdn?.providers?.[p];
    return `${cdnNames[p]} ${r?.checked ? `${unit(r.prefixes)} 网段${checked(r.checked)}` : "未就绪"}`;
  });
  $("#geo-info").innerHTML = `${edition("city", "DB-IP 城市库")} · ${edition("asn", "ASN 库")}<br>ip2region · ${regionStatus("ipv4")} · ${regionStatus("ipv6")}<br>CDN · ${providerStatus.join("<br>")}<br>本地离线查询 · 每日检查更新 · 库中无匹配不等于非 CDN，归属地并非用户真实位置。<br><a href="https://db-ip.com/" target="_blank" rel="noopener noreferrer">DB-IP</a> (CC BY 4.0) · <a href="https://github.com/lionsoul2014/ip2region" target="_blank" rel="noopener noreferrer">ip2region</a>`;
  function renderPeers() {
    Object.assign(prefs, {side: side.value, mode: mode.value, query: search.value});
    const k = prefs.side, current = prefs.mode === "now", q = prefs.query.trim().toLowerCase();
    const list = current ? data.current?.[k] : data.peers?.[k];
    if (!list) {
      out.innerHTML = `<small>没有对端明细。被控默认只统计地址数，记录 IP 需在配对时开启。</small>`;
      return;
    }
    const values = Object.entries(list).map(([ip, count]) => {
      const loc = data.locations?.[ip] || {}, stats = data.peer_stats?.[k]?.[ip] || {};
      const g = geoDisplay(loc);
      return {ip, count, loc, g, country:g.country, stats, peak:data.peers?.[k]?.[ip]};
    });
    const entries = values.filter(x => [x.ip,x.g.place,x.g.asn,x.g.isp,x.g.secondary,x.loc.code,x.loc.ip2region?.code,cdnLabel(x.loc),x.loc.cdn_source].join(" ").toLowerCase().includes(q))
      .sort((a,b) => b.count - a.count || a.ip.localeCompare(b.ip));
    const total = current ? data.counts?.[k] : values.length;
    const limited = current ? total > values.length : data.limited_by_side?.[k];
    const groups = new Map();
    let sum = 0;
    for (const entry of entries) {
      const g = groups.get(entry.country) || {ips:0, count:0};
      g.ips++;
      g.count += current ? entry.count : entry.stats.observations || 0;
      groups.set(entry.country, g);
      sum += current ? entry.count : entry.stats.observations || 0;
    }
    const measure = current ? "连接" : "观察";
    const countries = [...groups].sort((a,b) => b[1].ips-a[1].ips).map(([name,g]) =>
      `<div class="country"><b>${esc(name)}</b><span>${unit(g.ips * 100 / entries.length)}%</span>
       <small>${unit(g.ips)} 个 IP · ${unit(g.count)} ${current ? "条" : "次"}${measure}</small></div>`).join("");
    const cdnCount = entries.filter(x => x.loc.cdn).length;
    const cards = entries.map(({ip,count,loc,g,stats,peak},i) => {
      return `<div class="peer"><div class="peer-heading"><b id="peer-${i}">${esc(ip)}</b>${btn("复制","copy","peer-"+i,"link")}</div>
       <div class="peer-labels">${geoLabels(loc)}</div>${geoDetails(loc,g)}
       <div class="peer-totals">${current ? `<b>当前 ${unit(count)} 条</b>` : ""}<span>峰值 ${unit(peak)} 条</span><span>观察 ${unit(stats.observations)} 次</span></div>
       ${stats.first ? `<small>首次 ${date(stats.first)} · 最近 ${date(stats.last)}</small>` : ""}</div>`; }).join("");
    out.innerHTML = `<div class="peer-summary">
      <div><small>不同 IP</small><b>${unit(total)}${!current && limited ? "+" : ""}</b></div>
      <div><small>${q ? "筛选匹配" : "已列出"}</small><b>${unit(entries.length)}</b></div>
      <div><small>${current ? "列出连接数" : "列出观察次数"}</small><b>${unit(sum)}</b></div></div>
      <small>已列出/筛选地址中 ${unit(cdnCount)} 个具有 CDN 网络线索；多 CDN IP 常见于网站访问，但不是无异常证明。</small>
      ${limited ? "<small>仅记录部分地址，汇总仅统计列出的明细。</small>" : ""}
      ${entries.length ? `<div class="peer-columns"><div><b>国家与地区 · IP 占比</b><div class="scroll peers">${countries}</div></div>
      <div><b>地址明细 · 按${current ? "连接数" : "并发峰值"}排序</b><div class="scroll peers">${cards}</div></div></div>` : `<small>${q ? "未匹配到地址" : "当前范围没有记录到地址"}</small>`}`;
  }
  side.onchange = mode.onchange = search.oninput = renderPeers;
  renderPeers();
}
function profile(n, r) {
  const rate = value => value == null ? "—" : bytes(value) + "/s";
  const metrics = {
    "当前总速率":rate(sumPair(r.rx_rate, r.tx_rate)), "下行速率":rate(r.rx_rate), "上行速率":rate(r.tx_rate), CPU:unit(r.cpu,"%"),
    "累计接收":bytes(r.rx), "累计发送":bytes(r.tx), 内存:bytes(r.memory), 磁盘:bytes(r.disk),
    进程:unit(r.processes), "TCP 非监听":unit(r.tcp_total), "UDP 套接字":unit(r.udp), ESTABLISHED:unit(r.tcp),
    "新增 TCP（本次采样）":unit(r.new_tcp), TIME_WAIT:unit(r.time_wait), SYN:unit(r.syn), "来源 IP":unit(r.src_count), "去向 IP":unit(r.dst_count),
  };
  $("#net-metrics").innerHTML = Object.entries(metrics).map(([k,v]) => `<div><small>${k}</small><b>${v}</b></div>`).join("");
  loadNetworkHistory({id:n.id, target:target(r)}, n, r);
}
function loadNetworkHistory(selection, n, r) {
  const panel = $("#network"), range = $("#history-range");
  const archived = "event" in selection;
  const prefs = {side:"src", mode:archived ? "period" : "now", query:""};
  let sequence = 0;
  async function load() {
    const request = ++sequence;
    panel.innerHTML = "<small>正在读取采样…</small>";
    try {
      const data = await api("network", {...selection, hours:+range.value});
      if (request !== sequence || !panel.isConnected) return;
      panel.innerHTML = `${archived ? `<small>窗口截至 ${esc(date(data.event_end))}</small>` : ""}<small>每 ${data.step / 60} 分钟一行 · 历史保留 ${data.retention} 小时（含原始采样和汇总） · * 部分采样缺少流量增量</small>
        ${historyRollupNotice(archived ? {...data, partial_rollup:false} : data, true)}
        ${archived && data.partial_rollup === true ? "<small><strong>部分汇总已略过：</strong>汇总片段跨越窗口起点或终点，无法单独统计窗口内的采样。</small>" : ""}
        ${historyTable(data)}
        ${archived ? "" : instanceAddressPanel(data)}
        <div class="row"><b>连接分布</b><div class="spacer"></div><select aria-label="统计窗口" id="peer-range" ${archived ? "disabled" : ""}>${archived ? "" : `<option value="now">${n.online ? "当前快照" : "离线快照"}</option>`}<option value="period">所选历史时段</option></select></div>
        <div class="row"><select aria-label="连接方向" id="peer-side"><option value="src">来源 IP</option><option value="dst">去向 IP</option></select><input id="peer-filter" aria-label="筛选对端" placeholder="IP、地区、ASN、运营商或 CDN"></div>
        <div id="peer-list"></div><small>按本地 TCP 监听端口推断方向，可能受 NAT、端口复用影响。峰值和观察次数按上方所选时段计算，同一地址每次采样最多计一次观察。</small>
        <small id="geo-info"></small>
        ${archived ? "" : `<div><b>TCP 监听端口 · ${unit(r.listen_count)}</b><p>${r.listen?.map((p)=>tag(p)).join(" ") || (r.listen ? "无" : "未采集")}${r.listen_count > 128 ? "（仅前 128 个）" : ""}</p></div>`}`;
      peerPanel(data, prefs);
    } catch (e) {
      if (request === sequence && panel.isConnected) panel.textContent = e.message;
    }
  }
  range.onchange = load;
  load();
}
function agentCommand() {
  const url = location.protocol === "https:" ? location.origin : "https://audit.example.com";
  return esc(`setup=$(curl -fsSL https://raw.githubusercontent.com/J2026-dev/incus_audits/main/install.sh) && bash -c "$setup" -- agent ${url}`);
}

const remoteBackupErrors = {
  not_claimed: "被控未在有效期内领取请求。",
  preflight: "实例状态、身份或被控配置已变化，未开始备份。",
  backup_failed: "被控未能开始备份，请检查实例与本机备份配置。",
  needs_review: "备份可能已部分执行，请在被控核对原实例状态、快照及 WebDAV 文件。",
};
const remoteBackupStatuses = {
  pending: ["等待领取", "gray"], claimed: ["Agent 已领取 · 结果待确认", "gray"],
  succeeded: ["报告成功", ""], failed: ["报告失败", "warn"],
  uncertain: ["结果不确定", "warn"], expired: ["请求已过期", "warn"],
};
function remoteBackupIdentity(n, r) {
  const identity = instanceAnnotationIdentity(n, r);
  if (!identity || ![r.project, r.name].every(value => /^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$/.test(value) && !value.includes(".."))) return null;
  return {id: n.id, target: identity.target, uuid: identity.uuid};
}
const remoteBackupActive = r => ["pending", "claimed"].includes(r.remote_backup?.status);
function remoteBackupReason(dashboard, n, r, identity) {
  if (!hasPermission("backup", dashboard)) return "需要备份权限。";
  if (dashboard.demo) return "演示模式不可提交备份。";
  if (!n.online) return "节点离线或尚未上报。";
  if (n.remote_backup_ready !== true) return "节点尚未报告远程备份就绪。";
  if (!identity) return "容器身份缺失、无效或不唯一；项目名和实例名各不得超过 128 个字符。";
  if (r.ban !== false) return "仅可备份明确报告为未受管封禁的容器。";
  if (r.ban_capable === true) return "容器仍报告控制能力；请在被控端关闭本机控制授权并等待新上报。";
  if (!["Running", "Stopped"].includes(r.status)) return "仅可为运行中或已停止的容器请求备份。";
  // Use the controller clock and the same freshness window as backup enqueue.
  if (!Number.isFinite(dashboard.ts) || !Number.isFinite(n.sampled) || n.sampled <= 0 ||
      !Number.isFinite(n.interval) || n.interval <= 0 || Math.abs(dashboard.ts - n.sampled) > Math.max(60, 2 * n.interval + 15))
    return "节点的实例采样缺失或不在有效时间窗口内，请等待新上报后刷新。";
  if (remoteBackupActive(r)) return "此容器已有备份请求未结束，请刷新查看结果。";
  if (n.remote_backup_busy === true || n.instances.some(remoteBackupActive))
    return "此节点已有备份请求未结束，请等待后刷新。";
  return "";
}
const remoteBackupPhases = [
  ["preflight", "前置检查"], ["stop", "停止实例"], ["snapshot", "创建快照"],
  ["export", "导出归档"], ["recovery", "恢复原状态"], ["upload", "上传归档"], ["cleanup", "清理临时文件"],
];
const remoteBackupStageStatuses = {
  not_attempted: ["未尝试", "gray"], skipped: ["已跳过", "gray"],
  confirmed: ["已报告确认", ""], failed: ["已报告失败", "warn"], uncertain: ["结果不确定", "warn"],
};
function remoteBackupElapsed(ms) {
  const hours = Math.floor(ms / 3600000), minutes = Math.floor(ms % 3600000 / 60000);
  const seconds = ms % 60000 / 1000;
  return `${hours ? hours + "小时 " : ""}${minutes ? minutes + "分 " : ""}${seconds || !hours && !minutes ? seconds + "秒" : ""}`.trim();
}
const remoteBackupProgressStatuses = {
  running: ["执行中（被控报告）", "gray"], confirmed: ["已确认（被控报告）", "gray"],
  skipped: ["已跳过（被控报告）", "gray"], failed: ["失败（被控报告）", "warn"],
  uncertain: ["不确定（被控报告）", "warn"],
};
function validRemoteBackupProgress(progress) {
  const keys = ["version", "seq", "phase", "status", "elapsed_ms"];
  return progress !== null && typeof progress === "object" && !Array.isArray(progress) &&
    Object.keys(progress).length === keys.length && keys.every(key => Object.hasOwn(progress, key)) &&
    progress.version === 1 && Number.isSafeInteger(progress.seq) && progress.seq >= 1 && progress.seq <= 64 &&
    typeof progress.phase === "string" && remoteBackupPhases.some(([phase]) => phase === progress.phase) &&
    typeof progress.status === "string" && Object.hasOwn(remoteBackupProgressStatuses, progress.status) &&
    Number.isSafeInteger(progress.elapsed_ms) && progress.elapsed_ms >= 0 && progress.elapsed_ms <= 187200000 &&
    (progress.status !== "skipped" || ["stop", "recovery", "cleanup"].includes(progress.phase));
}
function remoteBackupObservation(summary, {snapshotAt, historical}) {
  if (summary.status !== "claimed") return "";
  const progress = summary.progress, valid = validRemoteBackupProgress(progress);
  const snapshotNote = `窗口保留的是查询快照，不保证实时连接；${historical ? "请返回任务历史手动刷新以读取新报告。" : "请使用“刷新备份状态”读取新报告。"}`;
  if (!valid) return `<section class="remote-backup-observation" aria-label="阶段观测提示">
    <b>尚未收到有效阶段观测</b><small>${progress == null ?
      "尚未收到阶段观测：可能为旧版 Agent 未提供或字段缺失。" :
      "阶段观测格式无效或版本不受支持，未采用其中的阶段、状态或耗时。"}已领取不能用于推断当前阶段。</small>
    <small>${snapshotNote}</small></section>`;
  // Compare controller timestamps only. No browser-clock extrapolation, timer,
  // inferred phases or locally accumulated elapsed time belongs in this view.
  const validTime = value => Number.isSafeInteger(value) && value > 0 && value <= 8640000000000;
  const received = validTime(summary.progress_at), queried = validTime(snapshotAt);
  const age = received && queried ? snapshotAt - summary.progress_at : null;
  const freshness = age === null ? "无法判断是否过期：服务器接收时间或查询时间缺失、无效。" :
    age < 0 ? "接收时间晚于本次查询，时序异常；当前阶段需核实。" :
    age > 120 ? `观测已过期（本次查询距接收 ${remoteBackupElapsed(age * 1000)}）；当前阶段需重新核实。` :
    `本次查询时尚未过期（距接收 ${remoteBackupElapsed(age * 1000)}）。`;
  const [label, tone] = remoteBackupProgressStatuses[progress.status];
  const title = remoteBackupPhases.find(([phase]) => phase === progress.phase)[1];
  return `<section class="remote-backup-observation" aria-label="最近阶段观测">
    <div class="row"><b>最近阶段观测</b>${tag(label, tone)}</div>
    <dl><div><dt>报告阶段</dt><dd>${esc(title)}</dd></div>
      <div><dt>被控相对耗时</dt><dd>${esc(remoteBackupElapsed(progress.elapsed_ms))}<small>自本次备份开始起，由被控报告；不是本阶段耗时。</small></dd></div>
      <div><dt>服务器接收时间</dt><dd>${received ? esc(date(summary.progress_at)) : "未提供有效时间"}</dd></div>
      <div><dt>本次查询服务器时间</dt><dd>${queried ? esc(date(snapshotAt)) : "未提供有效时间"}</dd></div></dl>
    <small class="${age === null || age < 0 || age > 120 ? "control-error" : ""}">${esc(freshness)}</small>
    <small>按本次查询时间判断，超过 120 秒标为过期；过期不代表任务失败。${snapshotNote}</small>
    <small>这是单次阶段观测，不是完成百分比或已完成备份；其他阶段未知。阶段确认不等于任务成功，上传确认不等于已验证可恢复。</small>
  </section>`;
}
function validRemoteBackupTimeline(timeline, outcome) {
  // Match the strict final-metadata contract, including outcome consistency.
  // Validation can reject a receipt; it must never manufacture stage outcomes.
  const exactKeys = (value, keys) => value !== null && typeof value === "object" && !Array.isArray(value) &&
    Object.keys(value).length === keys.length && keys.every(key => Object.hasOwn(value, key));
  if (!["succeeded", "failed", "uncertain"].includes(outcome) ||
      !exactKeys(timeline, ["version", "duration_ms", "stages"]) || timeline.version !== 1 ||
      !Number.isSafeInteger(timeline.duration_ms) || timeline.duration_ms < 0 || timeline.duration_ms > 52 * 3600000 ||
      !Array.isArray(timeline.stages) || timeline.stages.length !== remoteBackupPhases.length) return false;
  let previous = 0;
  for (const [i, [phase]] of remoteBackupPhases.entries()) {
    const stage = timeline.stages[i];
    if (!exactKeys(stage, ["phase", "status", "started_ms", "finished_ms"]) || stage.phase !== phase ||
        typeof stage.status !== "string" || !Object.hasOwn(remoteBackupStageStatuses, stage.status)) return false;
    if (stage.status === "not_attempted") {
      if (stage.started_ms !== null || stage.finished_ms !== null || ["preflight", "cleanup"].includes(phase)) return false;
    } else {
      if (!Number.isSafeInteger(stage.started_ms) || !Number.isSafeInteger(stage.finished_ms) ||
          previous > stage.started_ms || stage.started_ms > stage.finished_ms || stage.finished_ms > timeline.duration_ms) return false;
      previous = stage.finished_ms;
    }
    if (stage.status === "skipped" && !["stop", "recovery", "cleanup"].includes(phase)) return false;
  }
  const statuses = Object.fromEntries(timeline.stages.map(stage => [stage.phase, stage.status]));
  if (outcome === "succeeded" && (!["preflight", "snapshot", "export", "upload", "cleanup"].every(phase => statuses[phase] === "confirmed") ||
      !(statuses.stop === statuses.recovery && ["skipped", "confirmed"].includes(statuses.stop)))) return false;
  if (outcome === "failed" && (!["snapshot", "export", "upload"].every(phase => statuses[phase] === "not_attempted") ||
      !["stop", "recovery"].every(phase => ["not_attempted", "skipped"].includes(statuses[phase])) ||
      !["confirmed", "skipped"].includes(statuses.cleanup))) return false;
  return true;
}
function remoteBackupTimeline(timeline, outcome) {
  const valid = validRemoteBackupTimeline(timeline, outcome);
  const missing = timeline == null;
  return `<section class="remote-backup-timeline" aria-label="最终阶段回执">
    <b>最终阶段回执</b><small>${valid ? `任务总耗时：${remoteBackupElapsed(timeline.duration_ms)}。这是最终回执，不是实时阶段进度。` : missing ?
      "尚未收到阶段时间线：可能是最终元数据尚未送达、旧版 Agent 未提供或字段缺失；各阶段未知，不能由任务结果推断。" :
      "阶段时间线格式无效或版本不受支持；各阶段未知，不能由任务结果推断。"}</small>
    <ol class="remote-backup-stages">${remoteBackupPhases.map(([phase, title], i) => {
      const rawStage = Array.isArray(timeline?.stages) ? timeline.stages[i] : null;
      const stage = rawStage?.phase === phase ? rawStage : null;
      const known = stage && typeof stage.status === "string" && Object.hasOwn(remoteBackupStageStatuses, stage.status);
      const attempted = valid && stage.status !== "not_attempted";
      const [label, tone] = valid ? remoteBackupStageStatuses[stage.status] : ["未知", "gray"];
      const unknown = stage && !known && typeof stage.status === "string" ? `<small>未知状态：${esc(stage.status)}</small>` : "";
      return `<li class="remote-backup-stage"><div class="row"><b>${title}</b>${tag(label, tone)}</div>
        <small>开始偏移：${valid ? attempted ? "+" + remoteBackupElapsed(stage.started_ms) : "未尝试" : "未知"} · 阶段耗时：${valid ? attempted ? remoteBackupElapsed(stage.finished_ms - stage.started_ms) : "—" : "未知"}</small>${unknown}</li>`;
    }).join("")}</ol>
    <small>阶段状态仅为被控报告。上传确认不等于已验证可恢复；恢复原状态不等于当前仍在运行，也不是从归档还原。</small>
  </section>`;
}
function remoteBackupSummary(summary, {historical = false, snapshotAt = historical ? null : state?.ts} = {}) {
  if (!summary) return "<small>暂无远程备份请求记录。</small>";
  const [label, tone] = Object.hasOwn(remoteBackupStatuses, summary.status) ? remoteBackupStatuses[summary.status] : ["状态未知", "warn"];
  const artifact = summary.status === "succeeded" ? summary.artifact : null;
  return `<div class="remote-backup-summary">
    <div class="row annotation-heading"><b>${historical ? "所选历史任务回执" : "最近记录（可能来自此前的请求）"}</b>${tag(label, tone)}</div>
    ${summary.id != null ? `<small>请求 ID：${esc(summary.id)}</small>` : ""}
    ${summary.created ? `<small>创建时间：${esc(date(summary.created))}</small>` : ""}
    ${summary.finished ? `<small>结束时间：${esc(date(summary.finished))}</small>` : ""}
    ${typeof summary.error === "string" && summary.error ? `<small class="control-error">${esc(Object.hasOwn(remoteBackupErrors, summary.error) ? remoteBackupErrors[summary.error] : "报告了无法识别的备份错误。")}</small>` : ""}
    ${["uncertain", "expired", "failed"].includes(summary.status) || label === "状态未知" ? "<small>再次提交前，请在被控端核对容器与备份结果。</small>" : ""}
    ${artifact ? `<div class="remote-backup-artifact"><b>归档信息</b>
      ${typeof artifact.object_name === "string" && artifact.object_name ? `<div><small>对象名称</small>${commandBox(esc(artifact.object_name), "remote-backup-object")}</div>` : ""}
      ${Number.isSafeInteger(artifact.size_bytes) && artifact.size_bytes >= 0 ? `<small>归档大小：${artifact.size_bytes.toLocaleString()} 字节</small>` : ""}
      ${typeof artifact.sha256 === "string" && /^[0-9a-f]{64}$/i.test(artifact.sha256) ? `<div><small>SHA-256</small>${commandBox(esc(artifact.sha256), "remote-backup-sha256")}</div>` : ""}
      <small>此记录不代表归档已验证可恢复。</small></div>` : ""}
    ${remoteBackupObservation(summary, {snapshotAt, historical})}
    ${remoteBackupTimeline(summary.timeline, summary.status)}</div>`;
}
function remoteBackupPanel(n, r, i) {
  if (!hasPermission("backup")) return "";
  const identity = remoteBackupIdentity(n, r);
  const reason = !dashboardReady ? "主控连接中断，请刷新后重试。" : remoteBackupReason(state, n, r, identity);
  return `<section class="remote-backup" aria-labelledby="remote-backup-heading">
    <b id="remote-backup-heading" tabindex="-1">远程容器备份</b>
    <small>主控仅提交异步请求，由被控 Agent 执行。提交或领取不代表备份成功。</small>
    ${remoteBackupSummary(r.remote_backup)}
    <div class="control-buttons"><button type="button" data-action="remoteBackup" data-id="${i}" ${reason ? "disabled" : ""}>请求备份</button>
    ${identity ? btn("刷新备份状态", "refreshRemoteBackup", i) + btn("此实例备份历史", "instanceBackupHistory", i) : ""}</div>
    ${reason ? `<small>${esc(reason)}</small>` : ""}
    ${n.remote_backup_ready !== true ? "<small>请在被控宿主机运行 <kbd>sudo iaudit container-backup-config</kbd> 和 <kbd>sudo iaudit remote-backup-enable</kbd>。远程备份通常要求关闭本机控制授权。</small>" : ""}</section>`;
}
function confirmRemoteBackup(n, r) {
  const identity = remoteBackupIdentity(n, r);
  const reason = !dashboardReady ? "主控连接中断，请刷新后重试。" : remoteBackupReason(state, n, r, identity);
  if (reason) throw Error(reason);
  const running = r.status === "Running";
  show(`<h2>确认远程容器备份</h2><p>节点：${esc(n.name)}</p><p>目标：<strong>${esc(identity.target)}</strong></p>
    <p class="note">${running ? "备份可能停止容器并中断业务；备份后不保证恢复运行。请确认当前处于允许停机的维护窗口。" : "容器当前已停止。本次请求不授权停机。"}</p>
    <form id="remote-backup-form"><label>输入完整目标（项目/实例）确认
      <input name="confirm" required autofocus autocomplete="off" autocapitalize="none" spellcheck="false"></label>
      ${running ? '<label class="remote-backup-consent"><input type="checkbox" name="allow_stop" required><span>我明确允许为此次备份停止此容器。</span></label>' : ""}
      <button type="submit" class="${running ? "danger" : "primary"}">提交备份请求</button></form>`);
  const f = $("#remote-backup-form");
  f.backupIntent = {identity, running};
  f.nodeRevision = n.revision;
  f.elements.confirm.focus();
}
function findRemoteBackupInstance(dashboard, identity) {
  const n = dashboard.nodes.find(item => item.id === identity.id);
  const i = n?.instances.findIndex(item => target(item) === identity.target && uuidForAnnotation(item.uuid) === identity.uuid) ?? -1;
  const r = n?.instances[i];
  if (!r || !remoteBackupIdentity(n, r)) throw Error("容器已不存在或身份已改变，请关闭后重新选择。");
  return {n, r, i};
}
function openUpdatedBackupDetail(dashboard, n, i) {
  ++seq;
  state = dashboard;
  dashboardReady = true;
  selected = n.id;
  render();
  detail(i);
  $("#remote-backup-heading").focus();
}
async function refreshRemoteBackup(button, identity) {
  if (!identity) return;
  button.disabled = true;
  $("#modal .error").hidden = true;
  try {
    const fresh = await api("dashboard");
    if (!modal.open || !button.isConnected) return;
    const {n, i} = findRemoteBackupInstance(fresh, identity);
    openUpdatedBackupDetail(fresh, n, i);
  } catch (err) {
    if (modal.open && button.isConnected) failure(err);
  } finally {
    button.disabled = false;
  }
}
async function submitRemoteBackup(f) {
  const {identity, running} = f.backupIntent;
  const b = f.querySelector("button[type=submit]");
  const active = () => modal.open && f.isConnected;
  const validate = () => {
    if (f.elements.confirm.value !== identity.target) throw Error("请输入完全匹配的项目/实例全名。");
    if (running && !f.elements.allow_stop?.checked) throw Error("必须明确同意停机，才能为运行中的容器提交备份请求。");
  };
  if (b.disabled) return;
  let posted = false;
  try {
    validate();
    $("#modal .error").hidden = true;
    b.disabled = true;
    b.textContent = "核对状态并提交…";
    const fresh = await api("dashboard");
    if (!active()) return;
    const {n, r, i} = findRemoteBackupInstance(fresh, identity);
    const reason = remoteBackupReason(fresh, n, r, identity);
    if (reason || (r.status === "Running") !== running) {
      openUpdatedBackupDetail(fresh, n, i);
      failure(Error(reason || "容器运行状态已变化，请重新确认是否允许停机。"));
      return;
    }
    validate();
    posted = true;
    const summary = await postNodeAction(f, "backup/request", {...identity, confirm: identity.target, allow_stop: running});
    if (!active()) return;
    r.remote_backup = summary;
    openUpdatedBackupDetail(fresh, n, i);
    toast("主控已返回请求状态；请查看最近记录。");
  } catch (err) {
    if (active()) failure(posted && !f.inert && err.status !== 403 ? Error(`未能确认请求结果：${err.message}。请关闭窗口并刷新备份状态后再决定是否重试。`) : err);
  } finally {
    b.disabled = posted;
    b.textContent = posted ? "请查看备份状态" : "提交备份请求";
  }
}

function localBackupPanel(n,r) {
  if (!hasPermission("backup")) return "";
  const names = [r.project,r.name], valid = names.every(x=>typeof x === "string" && /^[A-Za-z0-9][A-Za-z0-9_.-]{0,254}$/.test(x)) && typeof r.uuid === "string" && /^[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}$/.test(r.uuid) && r.uuid !== "00000000-0000-0000-0000-000000000000" && n.instances.filter(x=>x.uuid===r.uuid).length===1;
  return `<details class="local-backup"><summary>容器业务备份（本机操作）</summary><p>独立 WebDAV，不使用审计数据库备份的凭据或目录。下方命令仅在被控宿主机执行，与网页远程请求分开。</p>${valid ? `<small>UUID：${esc(r.uuid)}</small>${commandBox(esc(`sudo iaudit container-backup ${r.project} ${r.name} ${r.uuid}`), "instance-backup-command")}` : `<div class="note">实例身份缺失、重复或不可用，不能生成安全备份命令。</div>`}<small>需要 Agent v0.10.0 或更高版本；先运行 sudo iaudit container-backup-config，暂停本机控制与其他 Incus 写入任务。初始运行的实例会在安全条件下尝试恢复；失败、快照及上传结果须在本机核验。归档恢复请在本机核验后操作。</small></details>`;
}
function detail(i) {
  const n = node(), r = n?.instances[i];
  if (!r) return;
  const a = r.info || {};
  const values = {
    项目: r.project,
    状态: r.status,
    镜像: a.image,
    "IP 地址": r.ips.join(" · "),
    "CPU 配置": [a.cpu_limit, a.cpu_allowance].filter(Boolean).join(" / "),
    单核使用率: unit(r.cpu, "%"),
    "CPU 配额占用": unit(r.cpu_pct, "%"),
    内存: bytes(r.memory) + " / " + (a.memory_limit || bytes(r.memory_total)),
    系统盘: bytes(r.disk) + " / " + bytes(r.disk_total),
    存储池: a.pool,
    网卡: a.network,
    "下行 / 上行": bytes(r.rx_rate) + "/s · " + bytes(r.tx_rate) + "/s",
    带宽配额占用: unit(r.rx_pct, "%") + " / " + unit(r.tx_pct, "%"),
  };
  showDetail(r.name,
    `${r.project} · ${n.name} · ${r.status} · 上报于 ${date(n.seen)}${n.online ? "" : " · 离线快照"}`,
    `${controlPanel(n, r, true)}${remoteBackupPanel(n, r, i)}${maintenancePanel(n, r, i)}${instanceMetaPanel(n, r, i)}<div id="net-metrics"></div>${scanPanel(r.subnet_scan)}
    <details class="instance-coverage" data-abuse-coverage="instance" data-status="idle"><summary>实际采样覆盖</summary>
      <div class="instance-coverage-body"><div data-abuse-coverage-result role="status"></div><button id="abuse-coverage-refresh" type="button">刷新覆盖</button></div></details>${historySection()}${localBackupPanel(n,r)}<details><summary>实例配置与套餐</summary><div class="details">${Object.entries(values)
        .map(([k, v]) => `<span>${k}</span><b>${esc(v || "—")}</b>`)
        .join(
          "",
        )}</div></details><p>累计收发是当前网卡计数，不是套餐月流量。— 表示数据不可用。</p>` +
      (n.online && r.status === "Running"
        ? btn("选择审计级别", "review", i, "primary")
        : ""),
    {readOnly: true},
  );
  mountInstanceCoverage(n, r);
  profile(n, r);
}
function commandBox(text, key) {
  return `<div class="command-box"><code id="${key}">${text}</code>${btn("复制", "copy", key)}</div>`;
}
// The controller policy and the Agent's explicit local permission are separate gates.
const abuseRules = {
  traffic: { label: "上下行流量差", window_minutes: 60, threshold_gb: 50, description: "窗口内 |累计下行增量 − 累计上行增量| 严格 > 阈值（十进制 GB，1 GB = 10⁹ 字节）。" },
  new_tcp: { label: "新增 TCP 连接", window_minutes: 30, threshold: 500, observations: 15, description: "每次采样中新观测到的 TCP 连接数 ≥ 阈值（不是 SYN 数）；仅统计完整落在窗口内的采样跨度，且命中次数严格 > 观察次数时触发。" },
  tcp: { label: "已建立 TCP 连接", window_minutes: 30, threshold: 800, observations: 15, description: "每次采样连接数严格 > 阈值，且窗口内命中次数严格 > 观察次数。" },
  src: { label: "不同来源 IP", window_minutes: 30, threshold: 100, observations: 30, description: "每次采样来源 IP 数严格 > 阈值，且窗口内命中次数严格 > 观察次数。" },
  dst: { label: "不同去向 IP", window_minutes: 30, threshold: 100, observations: 30, description: "每次采样去向 IP 数严格 > 阈值，且窗口内命中次数严格 > 观察次数。" },
};
const instanceCoverageStatuses = {
  policy_disabled: "自动滥用处置策略未启用，暂无实际采样覆盖。",
  maintenance: "处于维护暂停或解封保护期，暂无实际采样覆盖。",
  instance_ineligible: "当前实例不符合覆盖评估条件。",
  cadence_unavailable: "无法确认当前采样间隔，暂不能评估覆盖。",
  no_report: "尚无可用上报，暂不能评估覆盖。",
  stale_report: "最近上报已过期，暂不能评估当前覆盖。",
  policy_sample_unavailable: "尚无可用于当前策略的采样，暂不能评估覆盖。",
};
const instanceCoverageBoundaries = {
  cadence_mismatch: "采样间隔不一致",
  measurement_missing: "所需指标缺测",
  delta_span_unusable: "增量跨度不可用",
  prior_sample_missing: "缺少可用的前一采样",
  gap_too_long: "记录间隔超出连续性限制",
  delta_discontinuous: "增量记录不连续",
  no_current_observation: "最近采样没有可用观测",
};
const coverageCount = value => Number.isSafeInteger(value) && value >= 0;
const coveragePositive = value => coverageCount(value) && value > 0;
const coverageTimestamp = value => coveragePositive(value) && value <= 8640000000000;
function instanceCoverageBody(data) {
  const keys = Object.keys(abuseRules).filter(key => Object.hasOwn(data.rules, key));
  const interval = coveragePositive(data.interval_seconds) ? `${unit(data.interval_seconds)} 秒` : "—";
  const gap = coveragePositive(data.max_gap_seconds) ? ` · 连续性允许最大间隔 ${unit(data.max_gap_seconds)} 秒` : "";
  const sampled = coverageTimestamp(data.sampled) ? esc(date(data.sampled)) : "—";
  return `<small>采样间隔 ${interval}${gap}</small><small>最近采样 ${sampled}</small>
    ${keys.length ? `<ul class="instance-coverage-list" role="list">${keys.map(key => {
      const row = data.rules[key];
      const label = abuseRules[key].label;
      if (!coverageCount(row?.samples) || !coveragePositive(row.required) || !coveragePositive(row.window_minutes)) {
        return `<li data-abuse-coverage-rule="${key}"><b>${label}</b><small>该规则的覆盖数据不可用。</small></li>`;
      }
      const enough = row.samples >= row.required;
      const limited = row.limited === true;
      const countLabel = key === "traffic" ? "有效流量区间" : "有效观测";
      const countStatus = enough ? "达到最低观测数" : limited ? "仅凭已知下限无法确认是否达到最低数" : "少于最低观测数";
      const range = row.samples > 0 && coverageTimestamp(row.first) && coverageTimestamp(row.last) && row.first <= row.last
        ? `${esc(date(row.first))}${row.first === row.last ? "" : ` 至 ${esc(date(row.last))}`}` : "暂无可用范围";
      const boundary = typeof row.interruption === "string" && Object.hasOwn(instanceCoverageBoundaries, row.interruption)
        ? `<small>连续计数边界：${instanceCoverageBoundaries[row.interruption]}</small>` : "";
      return `<li data-abuse-coverage-rule="${key}"><b>${label}</b><small>回看 ${unit(row.window_minutes)} 分钟</small>
        <span>连续${countLabel}：<strong>${limited ? "至少 " : ""}${unit(row.samples)}</strong> / 最低 <strong>${unit(row.required)}</strong></span>
        <small>${countStatus} · 已知连续范围：${range}</small>${boundary}</li>`;
    }).join("")}</ul><small>测得的 0 计为有效观测，不计为命中。达到最低观测数不代表规则命中或封禁。边界提示仅描述已存记录，不能据此确定具体原因。</small>` : "<small>当前响应未包含可显示的已启用规则。</small>"}`;
}
function mountInstanceCoverage(n, r) {
  const panel = modal.querySelector('[data-abuse-coverage="instance"]');
  const result = panel.querySelector("[data-abuse-coverage-result]");
  const refreshButton = panel.querySelector("#abuse-coverage-refresh");
  const identity = instanceAnnotationIdentity(n, r);
  const payload = identity && coveragePositive(n.id) ? {id:n.id, target:target(r), uuid:r.uuid} : null;
  const active = () => modal.open && panel.isConnected;
  const blockReason = () => {
    if (state?.demo) return "演示模式不读取实际采样覆盖。";
    if (!payload) return "实例身份缺失或不唯一，无法读取实际采样覆盖。";
    const current = state && node();
    const instance = current?.id === payload.id && current.instances.find(item => target(item) === payload.target);
    if (!instance || instanceAnnotationIdentity(current, instance)?.uuid !== identity.uuid)
      return "实例身份或节点已变更，请重新打开实例详情。";
    return "";
  };
  const paint = (status, body) => {
    panel.dataset.status = status;
    result.innerHTML = body;
    refreshButton.disabled = status === "loading" || status === "unavailable";
    refreshButton.textContent = status === "error" ? "重试" : "刷新覆盖";
  };
  const fail = () => paint("error", "<small>无法读取实际采样覆盖。当前主控可能暂时不可用，或尚不支持此功能。</small>");
  const load = async () => {
    if (!active() || !panel.open || panel.dataset.status === "loading") return;
    const blocked = blockReason();
    if (blocked) return paint("unavailable", `<small>${esc(blocked)}</small>`);
    paint("loading", "<small>正在读取实际采样覆盖…</small>");
    try {
      const data = await api("abuse/coverage", payload);
      if (!active()) return;
      const changed = blockReason();
      if (changed) return paint("unavailable", `<small>${esc(changed)}</small>`);
      if (typeof data?.status === "string" && Object.hasOwn(instanceCoverageStatuses, data.status)) {
        const freshness = data.status === "stale_report" && coverageTimestamp(data.sampled)
          ? `<small>最近接受的采样：${esc(date(data.sampled))}${coveragePositive(data.max_gap_seconds) ? ` · 诊断时效 ${unit(data.max_gap_seconds)} 秒` : ""}。过期不一定表示网络断联。</small>` : "";
        paint(data.status, `<small>${instanceCoverageStatuses[data.status]}</small>${freshness}`);
      } else if (data?.status === "available" && data.rules && typeof data.rules === "object" && !Array.isArray(data.rules)) {
        paint("available", instanceCoverageBody(data));
      } else fail();
    } catch {
      if (!active()) return;
      const changed = blockReason();
      if (changed) paint("unavailable", `<small>${esc(changed)}</small>`);
      else fail();
    }
  };
  const blocked = blockReason();
  if (blocked) paint("unavailable", `<small>${esc(blocked)}</small>`);
  panel.addEventListener("toggle", () => {
    if (panel.dataset.status === "idle") load();
  });
  refreshButton.addEventListener("click", load);
}
const abuseCapacityLabels = { insufficient: "名义容量不足", tight: "名义容量刚好", room: "名义容量有余量" };
const abuseCapacityAssumptions = "按准时采样且无缺测估算；连接和 IP 规则按每次观测都命中估算。仅供参考，不代表实际覆盖或处置结果。";
const abuseCapacityInterval = value => Number.isInteger(value) && value >= 5 && value <= 300;
function abuseDraftCapacity(key, interval, windowMinutes, observations) {
  // Delta rules need full intervals; gauges only need the sample timestamp.
  const spans = windowMinutes * 60 / interval;
  const nominal_max = key === "traffic" || key === "new_tcp" ? Math.floor(spans) : Math.ceil(spans);
  const required = key === "traffic" ? 2 : observations + 1;
  const status = nominal_max < required ? "insufficient" : nominal_max === required ? "tight" : "room";
  return {required, nominal_max, status};
}
function abuseCapacityText(key, capacity) {
  const {required, nominal_max, status} = capacity;
  const count = key === "traffic" ? "个有效流量区间" : "次命中";
  return `${abuseCapacityLabels[status]}：至少需 ${required} ${count}，名义最多 ${nominal_max} ${count}。`;
}
function abuseSavedCapacity(n) {
  const policy = n.abuse_policy;
  if (!policy) return "";
  const keys = Object.keys(abuseRules).filter(key => policy.rules?.[key]?.enabled === true);
  const projection = n.abuse_policy_capacity;
  let body;
  if (policy.enabled !== true) body = "<p>已保存的策略未启用。</p>";
  else if (!keys.length) body = "<p>已保存的策略没有启用规则。</p>";
  else if (!abuseCapacityInterval(projection?.interval_seconds) || !projection.rules) body = "<p>已保存的名义容量估算不可用。</p>";
  else body = `<p>名义采样间隔：${projection.interval_seconds} 秒。${abuseCapacityAssumptions}</p><ul class="abuse-capacity-list" role="list">${keys.map(key => {
    const row = projection.rules[key];
    const valid = row && Number.isSafeInteger(row.required) && row.required >= 2 && Number.isSafeInteger(row.nominal_max) && row.nominal_max >= 0 && typeof row.status === "string" && Object.hasOwn(abuseCapacityLabels, row.status);
    return `<li data-abuse-capacity-rule="${key}" data-status="${valid ? row.status : "unavailable"}"><b>${abuseRules[key].label}</b><span>${valid ? abuseCapacityText(key, row) : "该规则的名义容量估算不可用。"}</span></li>`;
  }).join("")}</ul>`;
  return `<section class="abuse-capacity" data-abuse-capacity="saved" aria-labelledby="abuse-saved-capacity-title"><h3 id="abuse-saved-capacity-title">已保存策略 · 名义采样容量</h3>${body}</section>`;
}
function abuseHealth(n) {
  const running = n.instances.filter(r => r.status === "Running"), capable = running.filter(r => r.auto_ban_capable === true).length;
  const unknown = running.filter(r => typeof r.auto_ban_capable !== "boolean").length;
  const local = n.online && dashboardReady ? running.length ? capable ? `${capable} / ${running.length} 个运行实例已报告支持` : unknown === running.length ? "本机能力未上报" : "无运行实例报告支持" : "暂无运行实例，无法确认本机能力" : "节点离线或数据过期，本机能力待核实";
  return {local, capable, running: running.length, unknown};
}
const abuseCaseLabels = { pending: "待处理", queued: "待下发", sent: "已下发", running: "处理中", processing: "处理中", succeeded: "自动封禁成功", banned: "自动封禁成功", failed: "处置失败", expired: "已过期", cancelled: "已取消", skipped: "已跳过", suppressed: "未执行 · 安全门槛", snapshot_failed: "快照失败", stop_failed: "停止失败" };
const abuseAILabels = { pending: "等待 AI", queued: "等待 AI", running: "AI 分析中", sent: "取证已下发", inspecting: "正在取证", succeeded: "AI 已完成", completed: "AI 已完成", failed: "AI 分析失败", expired: "AI 已过期", cancelled: "AI 已取消", skipped: "未执行 AI", disabled: "未启用 AI", inspection_failed: "取证失败", not_requested: "未请求 AI", unavailable: "AI 不可用" };
const knownStatus = (labels, value) => Object.hasOwn(labels, value) ? labels[value] : value || "未记录";
const abuseTime = t => t ? date(t) : "—";
const decimalGB = n => typeof n === "number" ? `${unit(n / 1e9, " GB")}（${n.toLocaleString()} B）` : "—";
function abuseCoverage(coverage, delta) {
  if (!coverage || ![coverage.first, coverage.last, coverage.samples].every(Number.isFinite)) return "";
  return `<div class="abuse-coverage"><b>连续采样覆盖 · 已通过门槛</b>${evidenceDetail({
    "相邻样本间隔上限（秒）": coverage.max_gap_seconds,
    ...(delta ? {"计数区间跨度上限（秒）": coverage.max_span_seconds} : {}),
    "连续段首个样本": abuseTime(coverage.first), "连续段末次样本": abuseTime(coverage.last),
    "连续段样本数": coverage.samples,
  })}<small>样本数包含实测低值和零值，不等于命中次数。</small></div>`;
}
function abuseReason(reason) {
  const rule = Object.hasOwn(abuseRules, reason.rule) ? abuseRules[reason.rule] : null, traffic = reason.rule === "traffic";
  const threshold = `${reason.rule === "new_tcp" ? "≥" : ">"} ${reason.threshold ?? "—"}${traffic ? " GB" : ""}`;
  return `<article class="abuse-reason"><b>${esc(rule?.label || reason.rule || "规则")}</b>${evidenceDetail({
    "窗口（分钟）": reason.window_minutes, "阈值": threshold, "触发记录值": reason.value == null ? null : `${reason.value}${traffic ? " GB" : ""}`,
    ...(traffic ? {"有效流量样本": reason.observations, "样本命中记录": reason.hits} : {"观察次数阈值（严格 >）": reason.observations, "窗口内命中次数": reason.hits}),
    ...(reason.first || reason.last ? {"首个样本": abuseTime(reason.first), "末次样本": abuseTime(reason.last)} : {}),
    ...(reason.rx_bytes != null || reason.tx_bytes != null ? {"窗口接收": decimalGB(reason.rx_bytes), "窗口发送": decimalGB(reason.tx_bytes)} : {})
  })}${abuseCoverage(reason.coverage, traffic || reason.rule === "new_tcp")}</article>`;
}
const abuseSafetyCauses = {
  shared_anomaly:"多个实例同时命中规则（节点级共享异常）",
  auto_action_unresolved:"节点已有未完成的自动处置",
  node_action_spacing:"未达到节点自动处置最小间隔",
  node_daily_budget:"已达到节点每日自动处置预算",
  fleet_action_budget:"已达到跨节点自动处置预算，需人工复核",
  auto_case_unresolved:"自动处置预约状态不一致，需人工复核",
  observation_coverage:"当前目标缺少同规则的连续有效证据",
};
function abuseSafety(c) {
  const safety = c.safety || {};
  const causes = Array.isArray(safety.causes) && safety.causes.length ? safety.causes : c.error ? [c.error] : [];
  const reasons = causes.map(cause => Object.hasOwn(abuseSafetyCauses, cause) ? abuseSafetyCauses[cause] : "其他安全门槛");
  return `<div class="abuse-safety"><b>未执行 · 安全门槛</b><small>${reasons.length ? esc(reasons.join("；")) : "未记录具体门槛"}${Number.isFinite(safety.qualified_instances) ? ` · 满足连续覆盖 ${unit(safety.qualified_instances)} 个` : ""}${Number.isFinite(safety.held_potential) && safety.held_potential > 0 ? ` · 维护中或恢复观察中的异常 ${unit(safety.held_potential)} 个（只用于抑制）` : ""}${Number.isFinite(safety.coverage_potential) && safety.coverage_potential > 0 ? ` · 旧口径疑似但缺覆盖 ${unit(safety.coverage_potential)} 个（只用于抑制）` : ""}</small><small>未下发自动封禁或取证任务；不代表没有风险。</small></div>`;
}
function abuseCase(c) {
  const canAudit = hasPermission("audit");
  const reportId = canAudit ? (typeof c.ai_report === "object" ? c.ai_report?.id : c.ai_report) : null;
  const report = reportId != null && state.reports?.find(r => String(r.id) === String(reportId));
  const numericId = /^[1-9]\d*$/.test(String(reportId ?? "")) && Number.isSafeInteger(Number(reportId));
  const reportBody = report?.body || (typeof c.ai_report === "object" ? c.ai_report?.body : !numericId && typeof c.ai_report === "string" ? c.ai_report : "");
  const suppressed = c.status === "suppressed" || (c.status === "cancelled" && Array.isArray(c.safety?.causes) && c.safety.causes.length > 0);
  const held = c.status === "cancelled" && c.error === "maintenance_hold";
  const coverageCancelled = c.status === "cancelled" && c.error === "observation_coverage";
  const notRun = suppressed || held || coverageCancelled;
  const showAI = canAudit && !notRun;
  const caseLabel = coverageCancelled ? "未下发 · 采样覆盖或证据不足" : held ? "未下发 · 维护暂停" : suppressed ? "未执行 · 安全门槛" : knownStatus(abuseCaseLabels, c.status);
  const snapshot = c.snapshot || "—";
  const caseError = {snapshot_budget_exhausted:"实例已达到自动处置快照数上限；未创建新快照或停止实例",
    snapshot_inventory_unavailable:"无法核验实例的快照清单；未创建新快照或停止实例"}[c.error] || c.error;
  const failed = !notRun && ["failed", "expired", "snapshot_failed", "stop_failed", "cancelled"].includes(c.status);
  const succeeded = ["succeeded", "banned"].includes(c.status);
  return `<details class="abuse-case"><summary><span><b>${esc(c.target || "未知实例")}</b><small>${esc(abuseTime(c.created))} · #${esc(c.id)}</small></span><span class="abuse-badges">${tag(caseLabel, failed ? "warn" : succeeded ? "" : "gray")}${!canAudit ? "" : notRun ? tag("未请求 AI", "gray") : tag(knownStatus(abuseAILabels, c.ai_status), ["failed", "inspection_failed", "unavailable"].includes(c.ai_status) ? "warn" : "gray")}</span></summary>
    <div class="abuse-case-body">${evidenceDetail({"记录 ID": c.id, "目标": c.target, "创建时间": abuseTime(c.created), "完成时间": abuseTime(c.finished), "处置状态": caseLabel, ...(notRun ? {"自动任务":"未下发", "AI 状态":"未请求 AI"} : {"处置错误": caseError, "封禁前快照": snapshot, "AI 状态": knownStatus(abuseAILabels, c.ai_status), ...(canAudit ? {"取证错误": c.inspection_error, ...(numericId ? {"AI 报告 ID": reportId} : {})} : {})})})}
    ${coverageCancelled ? '<p class="note">因连续采样覆盖不足或证据不够新鲜，首发自动封禁预约已取消，未下发，不触发自动 AI。此取消不表示实例已恢复或风险已解除。</p>' : held ? '<p class="note">维护期间取消了尚未下发的自动封禁；不代表风险已解除。</p>' : suppressed ? abuseSafety(c) : caseError ? `<p class="note abuse-error">处置错误：${esc(caseError)}</p>` : ""}
    ${showAI && c.inspection_error ? `<p class="note abuse-error">取证未完成：${esc(c.inspection_error)}</p>` : ""}
    ${showAI && ["failed", "inspection_failed"].includes(c.ai_status) ? '<p class="note abuse-error">AI 或取证未完成。规则命中记录仍可核查；如已保存进程证据，可继续读取，不代表 AI 已成功或无风险。</p>' : ""}
    <div><b>触发原因 · ${Array.isArray(c.reasons) ? c.reasons.length : 0}</b><div class="abuse-reasons">${Array.isArray(c.reasons) && c.reasons.length ? c.reasons.map(abuseReason).join("") : "<p>未记录触发详情。</p>"}</div></div>
    ${showAI && reportBody ? `<div class="report-ai"><div class="report-section-title"><h3>AI 报告 · 仅供参考</h3></div><div class="markdown">${markdown(reportBody)}</div></div>` : ""}
    ${showAI && numericId ? `<section class="report-evidence"><div class="report-section-title"><h3>关联报告的封禁前证据</h3></div>${btn("读取已保存证据", "loadEvidence", reportId)}<div class="evidence-body" aria-live="polite"></div></section>` : ""}
    <small>${notRun ? "此记录仅表示当时未执行自动处置；当前状态请在实例详情核对。" : "此记录仅表示当时的处置结果；当前状态请在实例详情核对，已受管封禁仍可手动解封。"}</small></div></details>`;
}
function abusePanel(n) {
  const policy = n.abuse_policy, h = abuseHealth(n), cases = n.abuse_cases;
  const ruleCount = Object.keys(abuseRules).filter(k => policy?.rules?.[k]?.enabled === true).length;
  const health = !dashboardReady || !n.online ? "待核实" : policy?.enabled !== true ? "策略未启用" : !ruleCount ? "无启用规则" : h.capable ? "部分或全部实例具备能力" : "本机能力不足或未知";
  return `<section class="card abuse-panel"><div class="row agent-heading"><div><h2>自动滥用处置 · ${esc(n.name)}</h2><small>按节点独立配置，默认关闭；仅在策略和 Agent 本机许可均满足时才可自动封禁。</small></div><div class="spacer"></div><button type="button" data-action="abusePolicy" data-id="${esc(n.id)}" ${!hasPermission("control") ? 'disabled title="需要封禁与解封权限"' : !policy || state.demo || !dashboardReady ? "disabled" : ""}>编辑策略</button></div>
    ${maintenancePanel(n)}<div class="abuse-health"><div><small>主控策略</small>${tag(!policy ? "未提供" : policy.enabled === true ? "已启用" : "已关闭", policy?.enabled === true ? "warn" : "gray")}<small>${ruleCount} / 5 条规则启用</small></div><div><small>本机自动封禁能力</small><b data-abuse-local>${esc(h.local)}</b><small>${h.unknown ? `${h.unknown} 个运行实例能力未知 · ` : ""}须在宿主机显式许可</small></div><div><small>健康状态</small><b data-abuse-health>${esc(health)}</b><small>${n.online ? "节点在线" : "节点离线或未上报"} · 上报于 ${esc(date(n.seen))}</small></div><div><small>后续分析与通知</small><b>${!policy ? "—" : `AI ${policy.auto_ai ? state.services.ai ? "开" : "未配置服务" : "关"} · Telegram ${policy.telegram ? state.services.tg ? "开" : "未配置服务" : "关"}`}</b><small>${policy?.telegram && policy.telegram_details ? "发送详细信息" : "不发送详细信息"}</small></div></div>
    ${abuseSavedCapacity(n)}
    <p class="note">网页不能开启本机许可。需在此节点宿主机显式执行 <code class="abuse-inline-code">sudo iaudit auto-ban-enable</code>。自动封禁先创建快照，再停止实例；快照创建失败则不得自动封禁。</p>
    ${!policy ? '<p>当前主控未提供自动处置策略，无法编辑。</p>' : state.demo ? '<p>演示模式仅供查看，不可保存。</p>' : ""}
    <div class="abuse-history"><div class="row"><h2>最近 10 条处置记录</h2><div class="spacer"></div>${tag(Array.isArray(cases) ? `${Math.min(cases.length, 10)} 条` : "未提供", "gray")}</div>
    ${Array.isArray(cases) && cases.length ? cases.slice().sort((a,b) => (b.created || 0) - (a.created || 0)).slice(0,10).map(abuseCase).join("") : `<p>${Array.isArray(cases) ? "暂无自动处置记录。" : "当前主控未提供处置记录。"}</p>`}</div></section>`;
}
function abuseSwitch(name, label, checked, description = "") {
  return `<label class="abuse-switch"><span><b>${esc(label)}</b>${description ? `<small>${esc(description)}</small>` : ""}</span><input type="checkbox" role="switch" name="${esc(name)}" ${checked === true ? "checked" : ""}></label>`;
}
function abuseNumber(name, label, value, max, hintId = "") {
  return `<label>${esc(label)}<input name="${name}" type="number" inputmode="numeric" min="1" max="${max}" step="1" value="${esc(value)}"${hintId ? ` aria-describedby="${hintId}"` : ""} required></label>`;
}
function bindAbuseDraftCapacity(f, interval) {
  if (!abuseCapacityInterval(interval)) return;
  const el = f.elements;
  for (const key of Object.keys(abuseRules)) {
    const enabled = el[`${key}_enabled`], windowInput = el[`${key}_window_minutes`];
    const threshold = el[`${key}_${key === "traffic" ? "threshold_gb" : "threshold"}`];
    const observations = el[`${key}_observations`];
    const hint = f.querySelector(`[data-abuse-capacity-rule="${key}"]`);
    function update() {
      const valid = enabled.checked && windowInput.validity.valid && threshold.validity.valid && (!observations || observations.validity.valid);
      const capacity = valid ? abuseDraftCapacity(key, interval, windowInput.valueAsNumber, observations?.valueAsNumber) : null;
      if (capacity) hint.dataset.status = capacity.status;
      else delete hint.dataset.status;
      const text = capacity ? abuseCapacityText(key, capacity) : "";
      if (hint.textContent !== text) hint.textContent = text;
    }
    enabled.addEventListener("change", update);
    for (const input of [windowInput, threshold, observations]) input?.addEventListener("input", update);
    update();
  }
}
function editAbusePolicy(n) {
  if (state.demo || !dashboardReady || !n.abuse_policy) throw Error("当前无法安全编辑策略，请刷新主控状态。");
  const p = n.abuse_policy;
  showDetail("自动滥用处置策略", n.name, `<form id="abuse-policy-form">
    ${abuseSwitch("enabled", "启用主控自动封禁策略", p.enabled, "默认关闭；启用后保存必须输入完整节点名称。")}
    <div class="note">危险操作：规则达到阈值可能影响正常业务。必须另在宿主机显式执行 <code class="abuse-inline-code">sudo iaudit auto-ban-enable</code> 才具备本机许可；网页不能替代此操作。自动封禁先创建快照，再停止实例；快照失败则不封禁。保存任何策略都会重置观察窗口。</div>
    <div class="note"><b>固定采样门槛：</b>断联或指标缺测后从最新连续段重算；计数区间过长不能用于封禁；不影响日常告警或已下发回执。</div>
    <section data-abuse-capacity="draft" aria-labelledby="abuse-draft-capacity-title">
      <div class="abuse-capacity"><h3 id="abuse-draft-capacity-title">未保存的草稿 · 名义采样容量</h3><p>${abuseCapacityInterval(n.interval) ? `按 ${n.interval} 秒名义间隔估算。即使主控策略关闭，也会估算勾选的规则；查看提示不会启用策略或更改设置。${abuseCapacityAssumptions}若名义容量不足或刚好，可考虑延长规则窗口，或在节点设置中缩短采样间隔。` : "节点未提供有效的名义采样间隔，无法估算。"}</p></div>
      <div class="abuse-rule-grid">${Object.entries(abuseRules).map(([key, rule]) => {
        const current = p.rules?.[key] || {};
        const field = key === "traffic" ? "threshold_gb" : "threshold";
        const hintId = `abuse-draft-capacity-${key}`;
        return `<section class="abuse-rule">${abuseSwitch(`${key}_enabled`, rule.label, current.enabled ?? true)}<p>${esc(rule.description)}</p><div class="abuse-rule-fields">${abuseNumber(`${key}_window_minutes`, "窗口（1–1440 分钟）", current.window_minutes ?? rule.window_minutes, 1440, hintId)}${abuseNumber(`${key}_${field}`, key === "traffic" ? "阈值（GB）" : "阈值（个）", current[field] ?? rule[field], key === "traffic" ? 1000000 : 10000000)}${key === "traffic" ? "" : abuseNumber(`${key}_observations`, "观察次数阈值", current.observations ?? rule.observations, 10000, hintId)}</div><div id="${hintId}" data-abuse-capacity-rule="${key}" role="status" aria-atomic="true"></div></section>`;
      }).join("")}</div>
    </section>
    <section class="abuse-rule">${abuseSwitch("auto_ai", "自动 AI 审计", p.auto_ai, "尝试进程取证并生成 AI 报告；AI 结论不决定封禁。")}${abuseSwitch("telegram", "Telegram 通知", p.telegram ?? true)}${abuseSwitch("telegram_details", "Telegram 详细信息", p.telegram_details ?? true, "仅在 Telegram 通知开启时生效。")}</section>
    <p>保存后以主控与 Agent 的最新状态为准。禁用策略不会自动解封已处置的容器。</p>
    <label id="abuse-confirm">请输入完整节点名称 <strong>${esc(n.name)}</strong> 确认启用<input name="confirm" autocomplete="off" spellcheck="false" placeholder="${esc(n.name)}"></label><button type="submit" class="primary">保存策略</button></form>`);
  const f = $("#abuse-policy-form"), enabled = f.elements.enabled, confirm = f.elements.confirm, b = f.querySelector('button[type="submit"]');
  f.abuseNode = { id: n.id, name: n.name };
  f.nodeRevision = n.revision;
  function sync() {
    $("#abuse-confirm").hidden = !enabled.checked;
    confirm.required = enabled.checked;
    if (!enabled.checked) confirm.value = "";
    b.disabled = enabled.checked && confirm.value !== n.name;
    b.classList.toggle("danger", enabled.checked);
    b.classList.toggle("primary", !enabled.checked);
    b.textContent = enabled.checked ? "确认并保存启用策略" : "保存关闭的策略";
  }
  enabled.onchange = confirm.oninput = sync;
  sync();
  bindAbuseDraftCapacity(f, n.interval);
}
async function submitAbusePolicy(f) {
  if (f.busy) return;
  const {id, name} = f.abuseNode, el = f.elements, b = f.querySelector('button[type="submit"]');
  if (state.demo || !dashboardReady) return failure(Error("主控状态未更新，未保存策略。"));
  if (!f.reportValidity()) return;
  const policy = { enabled: el.enabled.checked, rules: {}, auto_ai: el.auto_ai.checked, telegram: el.telegram.checked, telegram_details: el.telegram_details.checked };
  const confirm = policy.enabled ? el.confirm.value : "";
  if (policy.enabled && confirm !== name) return failure(Error("必须输入完整且完全一致的节点名称。"));
  for (const key of Object.keys(abuseRules)) {
    const field = key === "traffic" ? "threshold_gb" : "threshold";
    const rule = {enabled: el[`${key}_enabled`].checked, window_minutes: el[`${key}_window_minutes`].valueAsNumber, [field]: el[`${key}_${field}`].valueAsNumber};
    if (key !== "traffic") rule.observations = el[`${key}_observations`].valueAsNumber;
    if (!Number.isSafeInteger(rule.window_minutes) || rule.window_minutes < 1 || rule.window_minutes > 1440 || !Number.isSafeInteger(rule[field]) || rule[field] < 1 || rule[field] > (key === "traffic" ? 1000000 : 10000000) || (key !== "traffic" && (!Number.isSafeInteger(rule.observations) || rule.observations < 1 || rule.observations > 10000))) return failure(Error("窗口、阈值和观察次数必须为有效整数。"));
    policy.rules[key] = rule;
  }
  if (policy.enabled && !Object.values(policy.rules).some(rule => rule.enabled)) return failure(Error("启用自动封禁时至少需要开启一条规则。"));
  f.busy = true;
  $("#modal .error").hidden = true;
  const controls = [...el], old = b.textContent;
  controls.forEach(x => x.disabled = true);
  b.textContent = "保存中…";
  try {
    await postNodeAction(f, "abuse/policy", {id, policy, confirm});
    if (f.isConnected) modal.close();
    toast("策略已保存 · 观察窗口已重置");
    await refresh();
  } catch (err) {
    if (f.isConnected) failure(err);
    else toast(err.message);
  } finally {
    f.busy = false;
    controls.forEach(x => x.disabled = false);
    b.textContent = old;
  }
}
const receiptOutcomes = new Map([
  ["confirmed", ["回执确认", ""]], ["partial", ["部分完成", "warn"]],
  ["failed", ["运行失败", "red"]], ["uncertain", ["结果待核对", "warn"]],
]);
const receiptPhases = new Map([["stop", "停机"], ["snapshot", "快照"], ["export", "导出"], ["upload", "上传"], ["recovery", "实例运行状态恢复"]]);
const receiptPhaseStates = new Map([
  ["not_attempted", ["未尝试", "gray"]], ["not_needed", ["无需执行", "gray"]], ["confirmed", ["已确认", ""]],
  ["uncertain", ["待核对", "warn"]], ["failed", ["失败", "red"]], ["manual_required", ["需人工处理", "warn"]],
]);
const receiptBadge = (dictionary, value) => tag(...(dictionary.get(value) || ["未记录", "gray"]));
const receiptTime = t => Number.isFinite(t) ? new Date(t * 1000).toLocaleString("zh-CN", {hour12:false}) : "—";
function backupReceipt(n) {
  const r = n.host?.backup_status;
  const published = r?.version === 1 && Number.isFinite(r.published_at);
  return `<section class="backup-receipt" aria-labelledby="backup-receipt-heading"><div class="row annotation-heading"><div><b id="backup-receipt-heading">最近公开的备份回执</b><small>由被控管理员手动发布，主控只读</small></div><div class="spacer"></div>${published ? receiptBadge(receiptOutcomes, r.outcome) : tag("暂无公开回执", "gray")}${!n.online || !dashboardReady ? tag("非实时快照", "gray") : ""}</div>
    ${published ? `<div class="backup-receipt-body">
      <div class="backup-receipt-grid"><div><small>手动发布时间</small><b>${receiptTime(r.published_at)}</b></div><div><small>开始时间</small><b>${receiptTime(r.started_at)}</b></div><div><small>结束时间</small><b>${receiptTime(r.finished_at)}</b></div></div>
      ${r.phases ? `<div class="backup-receipt-phases">${Array.from(receiptPhases, ([key, label]) => `<span>${label} ${receiptBadge(receiptPhaseStates, r.phases[key])}</span>`).join("")}</div>` : '<small>回执尚未记录阶段结果。</small>'}
      <small>归档大小：${bytes(historyNumber(r.size_bytes))}</small>
      ${typeof r.sha256 === "string" && /^[0-9a-f]{64}$/.test(r.sha256) ? `<small>SHA-256</small><code>${esc(r.sha256)}</code>` : ""}
      ${r.manual_reconcile === true ? `<p class="note">需要在被控终端人工核对，不要仅凭此回执假定备份或实例状态。</p>` : "<small>未标记为需要人工核对。</small>"}
    </div>` : '<small>未收到可显示的回执：可能未发布、已撤回，或 Agent 版本不支持。不能据此判断备份是否配置或完成。</small>'}
    <small>已确认上传 ≠ 已验证可恢复。运行状态恢复指原实例恢复运行，不是从归档还原。此处仅显示最近心跳快照，离线时不保证实时。</small>
    <div class="backup-receipt-grid backup-receipt-commands"><div><small>在被控手动发布</small>${commandBox("sudo iaudit container-backup-publish-status", "backup-receipt-publish")}</div><div><small>在被控撤回发布（随心跳更新）</small>${commandBox("sudo iaudit container-backup-unpublish-status", "backup-receipt-unpublish")}</div></div>
  </section>`;
}
function agents() {
  const n = node(), total = state.nodes.length, online = state.nodes.filter(x => x.online).length;
  const running = n?.instances.filter(r => r.status === "Running") || [];
  const readable = running.filter(r => r.tcp != null && r.udp != null).length;
  const mode = {native: "原生 systemd", docker: "Docker"}[n?.host?.mode] || "未上报";
  const pending = hasPermission("nodes") ? state.pending || [] : [];
  const summary = n ? `<section class="card">
    <div class="line row agent-heading"><div><h2>节点管理</h2><small>${total} 个节点 · ${online} 在线 · ${total-online} 离线或等待</small></div><div class="spacer"></div>
    ${nodeOrderButton()}<select id="agent-select" aria-label="选择管理节点">${state.nodes.map(a=>`<option value="${a.id}" ${a.id === n.id ? "selected" : ""}>${esc(a.name)} · ${a.online ? "在线" : "离线或等待"}</option>`).join("")}</select></div>
    <div class="row agent-heading"><span class="node-icon">${icon("agents")}</span><b>${esc(n.name)}</b>${status(n)}${tag(n.version ? "v"+n.version : "等待上报", n.version === state.version ? "" : "warn")}${n.seen && Math.abs(n.sampled-n.seen)>90 ? tag("时钟偏差", "warn") : ""}<div class="spacer"></div>${btn("整机状态", "select", n.id)}${btn("资源历史", "selectHostHistory", n.id)}${btn("重命名", "rename", n.id)}</div>
    <div class="host-grid agent-metrics">
    <div><small>运行方式</small><b>${mode}</b><small>${esc(n.arch || "—")} · 主控 v${state.version}</small></div>
    <div><small>上报周期</small><b>${n.interval} 秒</b><small>${n.host?.record_peers == null ? "对端策略未上报" : n.host.record_peers ? "记录对端 IP" : "仅统计对端数量"}</small></div>
    <div><small>运行容器 / 全部</small><b>${running.length} / ${n.instances.length}</b><small>${running.length ? `${readable} 个可读取 TCP/UDP` : "暂无运行实例"}</small></div>
    <div><small>上次收到报告</small><b>${n.seen ? unit(Math.max(0,state.ts-n.seen), " 秒前") : "等待首次上报"}</b><small>${date(n.seen)}</small></div></div>
    <div class="row agent-heading"><div><b>验证 Agent 连接</b><small>以最近认证上报为准。Agent 0.4.0 起失败后每 30 秒重试，成功后恢复原周期。</small></div><div class="spacer"></div>${btn("采集周期", "interval", n.id)}${btn("验证连接", "verify", n.id, "primary")}</div>
    </section>` : "";
  return title("被控主动上报，主控不在宿主机执行远程命令。", btn(icon("plus") + "添加节点", "pair", "", "primary")) + summary + (n ? incusStorage(n) + abusePanel(n) : "") +
    (n && hasPermission("backup") ? `<section class="card row management-actions"><div><h2>容器备份任务</h2><small>按节点、实例身份、状态和创建时间查看保留任务及回执。</small></div><div class="spacer"></div>${btn("计划备份", "backupPlans", n.id)}${btn("备份任务历史", "backupHistory", n.id)}</section>` : "") +
    `${hasPermission("nodes") ? `<div class="agent-steps">
      <section class="card"><small class="step">01 · 安装或重新绑定</small><h2>在被控宿主机执行</h2>
      <p>以 root 运行安装向导，选择原生或 Docker 模式。到达配对提示后再生成一次性配对码。</p>
      ${commandBox(agentCommand(), "install-command")}
      <div class="row agent-heading">${btn("新节点配对", "pair")}${n ? btn("重新绑定此节点", "rebind", n.id) : ""}</div></section>
      <section class="card"><small class="step">02 · 检查与维护</small><h2>本机维护命令</h2><p>在对应被控终端运行。诊断会核对本地实例和连接可见性，不会修改 Incus。</p>
      <small>检查采集环境</small>${commandBox("sudo iaudit probe", "probe-command")}<small>更新 Agent 并保留配对</small>${commandBox("sudo iaudit update", "update-command")}</section>
    </div>` : ""}
    ${n && hasPermission("backup") ? `<section class="card"><div class="row capacity-heading">${head("容器业务备份 · 独立 WebDAV")}<div class="spacer"></div>${tag("本机手动","gray")}</div><p>在被控宿主机配置专用目录和凭据，不复用主控审计数据库备份。下方命令用于本机手动备份；远程请求及其状态在实例详情中查看。</p><div class="agent-steps"><div><small>初次独立配置（均需 Agent 更新）</small>${commandBox("sudo iaudit container-backup-config", "backup-config-command")}</div><div><small>查询本机独立配置与最近一次运行回执（不显示凭据）</small>${commandBox("sudo iaudit container-backup-status", "backup-status-command")}</div></div><small>在「节点与实例 → 实例详情」复制身份绑定的备份命令。最近一次本机运行回执包含各阶段、结果、时间戳及可用时的归档大小与 SHA-256；并非主控任务状态，也不代表上传后已验证可恢复。安全停机、快照、导出和恢复操作由本机确认；本机回执与远程请求状态分别显示。</small>${backupReceipt(n)}</section>` : ""}
    ${pending.length ? `<section class="card">${head("待使用的配对码")}${pending.map((p,i)=>`<div class="line row"><b>${esc(p.name)}</b><small>有效至 ${date(p.expires)}</small><div class="spacer"></div>${btn("取消配对码", "cancelPair", i, "danger")}</div>`).join("")}</section>` : ""}
    ${n && hasPermission("nodes") ? `<section class="card"><div class="row agent-heading"><h2>卸载与解绑 · ${esc(n.name)}</h2><div class="spacer"></div>${btn("解除绑定", "revoke", n.id, "danger")}</div>
    <p>先在被控终端卸载 Agent，再解除绑定。主控会撤销令牌并移除当前快照，保留历史记录。不会删除或停止 Incus 实例。</p>
    ${commandBox("sudo iaudit uninstall-agent", "remove-command")}<small>重新绑定和卸载命令需要 Agent 0.3.0 及以上版本。旧版请先更新。</small></section>` : ""}`;
}

const eventClosures = new Map([
  ["disabled", ["告警已停用", "停用于"]],
  ["identity_changed", ["身份变化 · 未证实恢复", "身份变化结束于"]],
  ["node_revoked", ["节点已撤销 · 未证实恢复", "撤销结束于"]],
]);

function eventPhase(e) {
  return e.ended ? (eventClosures.has(e.end_reason) ? e.end_reason : "closed") : e.ack ? "acked" : "active";
}

function matchingEvents() {
  const q = eventQuery.trim().toLowerCase();
  return (state.events || []).filter(e => (!severity || e.severity === severity) && (!eventKind || e.kind === eventKind) &&
    (!eventNode || String(e.node) === eventNode) && (!q || [e.id,e.target,e.host,e.detail,alertKinds[e.kind]].join(" ").toLowerCase().includes(q)) &&
    (!phase || phase === eventPhase(e)));
}
// Events are historical evidence. Never resolve an old target name to a new UUID.
// Nullable identity fields on legacy events deliberately disable this shortcut.
function riskAuditReason(e, dashboard = state, ready = dashboardReady) {
  if (!hasPermission("audit", dashboard)) return "需要 AI 审计与进程证据权限。";
  if (!ready) return "主控连接中断或状态未更新，请刷新后重试。";
  if (dashboard?.demo) return "演示模式不执行 AI 审计。";
  if (!e || !Number.isSafeInteger(e.id) || e.id <= 0) return "风险事件已不存在，请刷新后重试。";
  if (!e.target) return "宿主机事件没有对应的容器审计对象。";
  if (typeof e.uuid !== "string" || !/^[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}$/i.test(e.uuid) ||
      e.uuid === "00000000-0000-0000-0000-000000000000" || typeof e.node_revision !== "string" || !e.node_revision)
    return "历史事件缺少实例 UUID 或节点版本证据，不能按同名实例发起审计；请到节点与实例重新选择并确认当前对象。";
  const n = dashboard?.nodes?.find(n => n.id === e.node);
  if (!n) return "事件所属节点已移除或尚未重新上报。";
  if (n.revision !== e.node_revision) return "事件所属节点版本已变化，请重新选择并确认当前实例。";
  if (!n.online) return "节点离线，暂时不能审计该容器。";
  const matching = n.instances.filter(r => target(r) === e.target && r.uuid === e.uuid);
  if (matching.length !== 1 || n.instances.filter(r => r.uuid === e.uuid).length !== 1)
    return "事件实例身份已变化、缺失或不唯一，不会审计同名新容器。";
  if (matching[0].status !== "Running") return "容器当前未运行，请核对实例状态后再审计。";
  if (dashboard.services?.ai !== true) return "主控 AI 尚未启用或配置，请由管理员完成模型配置。";
  return "";
}
function riskAuditButton(e) {
  const reason = riskAuditReason(e);
  return `<button type="button" data-action="riskAudit" data-id="${esc(e.id)}" title="${esc(reason || "选择审计范围和提示词，确认后才执行 AI 审计。")}" ${reason ? `disabled aria-disabled="true" aria-label="${esc("AI 审计不可用：" + reason)}"` : ""}>AI 审计</button>`;
}
function riskAuditMatches(e, binding) {
  return e?.id === binding.event && e.node === binding.id && e.target === binding.target &&
    e.uuid === binding.uuid && e.node_revision === binding.node_revision;
}
async function openRiskAudit(id) {
  const e = state.events?.find(e => e.id === +id), reason = riskAuditReason(e);
  if (reason) throw Error(reason);
  const binding = Object.freeze({event:e.id, id:e.node, target:e.target, uuid:e.uuid, node_revision:e.node_revision});
  show('<h2>核对风险审计对象</h2><p data-risk-audit-check role="status">正在核对当前事件、实例身份与审计权限；尚未提交审计。</p>');
  const panel = $("[data-risk-audit-check]"), username = state.administrator?.username;
  const active = () => modal.open && panel.isConnected && state && state.administrator?.username === username;
  try {
    const fresh = await api("dashboard");
    if (!active()) return;
    const event = fresh.events?.find(e => e.id === binding.event);
    const reason = riskAuditReason(event, fresh, true);
    if (reason) throw Error(reason);
    if (!riskAuditMatches(event, binding)) throw Error("风险事件身份已变化，请刷新后重新确认，不会改用其他实例。");
    state = fresh;
    dashboardReady = true;
    review("", binding);
  } catch (err) {
    if (active()) {
      panel.textContent = "未打开审计配置，也未提交审计。";
      failure(err);
    }
  }
}
function eventRows(rows) {
  return rows.map(e => {
    const [closedLabel, closedAt] = eventClosures.get(e.end_reason) ?? ["已恢复", "恢复于"];
    return `<article class="risk-row"><div class="risk-top">${tag(e.severity,e.severity === "高风险" ? "red" : "warn")}<b>${esc(alertKinds[e.kind] || e.kind)}</b><span class="spacer"></span><small>#${esc(e.id)}</small></div>
    <div class="risk-target"><strong>${esc(e.host)}</strong><span>${esc(e.target || "宿主机")}</span></div><p>${esc(e.detail)}</p>
    <div class="risk-foot"><small>首次 ${date(e.first)} · 最近 ${date(e.last)} · 累计 ${unit(e.hits)} 次${e.ended ? ` · ${closedAt} ${date(e.ended)}` : ""}</small><div class="risk-actions">${riskAuditButton(e)}${e.target ? btn("网络历史","history",e.id) : ""}${e.ended ? tag(closedLabel,"gray") : e.ack ? tag("已确认") : btn("确认事件","ack",e.id)}</div></div></article>`;
  }).join("") || empty("没有符合条件的风险事件");
}
function events() {
  const rows = matchingEvents(), nodes = {"":"全部节点"};
  for (const e of state.events || []) if (e.node != null) nodes[e.node] = e.host;
  for (const n of state.nodes || []) nodes[n.id] = n.name;
  return title(`待处理 ${state.unacked} 条 · 显示最近 500 条，待处理优先。确认后移除红点，继续监控至恢复。`, btn("告警设置", "policyPage")) +
    `<section class="card"><div class="instance-kpis"><div><small>全部未恢复</small><strong>${unit(state.active)}</strong></div><div><small>待处理</small><strong>${unit(state.unacked)}</strong></div><div><small>当前筛选</small><strong id="event-count">${rows.length}</strong></div></div>
    <div class="toolbar risk-filters"><input id="event-search" aria-label="搜索事件" placeholder="搜索编号、实例或证据" value="${esc(eventQuery)}"><select id="event-node" aria-label="节点">${options(nodes,eventNode)}</select><select id="severity" aria-label="风险等级">${options({ "": "全部等级", 中风险: "中风险", 高风险: "高风险" }, severity)}</select><select id="event-kind" aria-label="风险事件">${options({"": "全部风险事件", ...alertKinds}, eventKind)}</select><select id="phase" aria-label="处理状态">${options({ "": "全部状态", active: "待处理", acked: "已确认", closed: "已恢复", identity_changed: "实例身份变化", node_revoked: "节点已撤销", disabled: "已停用" }, phase)}</select></div><div id="event-list">${eventRows(rows)}</div></section>`;
}
function inspectionReason(n, r, dashboard = state) {
  if (!hasPermission("audit", dashboard)) return "需要 AI 审计与进程证据权限。";
  if (dashboard.demo) return "演示模式不执行进程取证。";
  if (!n.online || r.status !== "Running") return "仅在线节点的 Running 实例可采集进程快照。";
  if (r.inspect_capable !== true) return "Agent 版本过旧、未授权进程取证或实例不支持。";
  if (typeof r.uuid !== "string" || !/^[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}$/i.test(r.uuid) ||
      r.uuid === "00000000-0000-0000-0000-000000000000" || n.instances.filter(x => x.uuid === r.uuid).length !== 1)
    return "实例 UUID 缺失、无效或不唯一，无法安全取证。";
  return "";
}
function metricAuditIdentityReason(n, r) {
  if (typeof n.revision !== "string" || !n.revision) return "主控未提供节点版本，不能安全提交指标审计。";
  if (typeof r.uuid !== "string" || !/^[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}$/i.test(r.uuid) ||
      r.uuid === "00000000-0000-0000-0000-000000000000" || n.instances.filter(x => x.uuid === r.uuid).length !== 1 ||
      n.instances.filter(x => target(x) === target(r)).length !== 1)
    return "实例身份缺失、无效或不唯一，不能安全提交指标审计。";
  return "";
}
function targets() {
  // Snapshot the identity shown in each option. A later dashboard must not
  // replace that identity (or resolve the same name to a different UUID).
  return Object.freeze(state.nodes.flatMap(n => n.online ? n.instances.filter(r => r.status === "Running").map(r => Object.freeze({
    id: n.id, target: target(r), uuid: r.uuid, revision: n.revision,
    label: n.name + " · " + target(r), reason: inspectionReason(n, r), metricReason: metricAuditIdentityReason(n, r),
  })) : []));
}
const processPrivacy = "进程审计仅向配置的模型发送进程名、可执行文件 basename、PID、已脱敏的端口与连接统计和规则标记；不发送原始参数、路径、IP、环境变量或业务文件。";
function review(i, riskBinding = null) {
  if (riskBinding) {
    const e = state.events?.find(e => e.id === riskBinding.event), reason = riskAuditReason(e);
    if (reason || !riskAuditMatches(e, riskBinding)) throw Error(reason || "风险事件身份已变化，请重新确认。");
  }
  const list = targets().filter(t => !riskBinding || t.id === riskBinding.id && t.target === riskBinding.target &&
    t.uuid === riskBinding.uuid && t.revision === riskBinding.node_revision);
  if (!list.length) {
    modal.close();
    toast("暂无正在运行的在线容器");
    return;
  }
  const source = !riskBinding && i !== "" ? node() : null, instance = source?.instances[i];
  const pre = riskBinding ? 0 : i === "" ? Math.max(0, list.findIndex(t => !t.reason)) : list.findIndex(t =>
    instance && t.id === source.id && t.target === target(instance) && t.uuid === instance.uuid);
  if (pre < 0) throw Error("所选实例当前不可审计，请刷新后重新选择审计对象。");
  const presets = Array.isArray(state.audit_presets) && state.audit_presets.length ? state.audit_presets : [{id:"comprehensive",label:"综合审计",description:"全面复核常见风险。"}];
  show(head("新建审计") + `<form id="review">${riskBinding ? `<p class="note">来自风险事件 #${esc(riskBinding.event)} · ${esc(riskBinding.target)}。仅审计该身份的当前容器，不重演历史现场；请选择范围和提示词并确认。</p>` : ""}<label>审计对象<select name="index">${options(list.map(x => x.label), String(pre))}</select></label>
    <label>分析范围<select name="level">${options(levels, "process")}</select></label>
    <label>审计重点 / 提示词<select name="preset">${options(Object.fromEntries(presets.map(p => [p.id,p.label])), "comprehensive")}</select></label>
    <div class="audit-focus"><b id="preset-title"></b><small id="preset-description"></small><details><summary>查看本次预设提示词</summary><p id="preset-prompt"></p></details></div>
    <div id="review-capability" class="note" role="status"></div><p id="review-privacy"></p><small>报告及规则信号仅作参考，不等于违规，不自动处置。可能产生 API 费用。${state.audit_background === true ? "后台审计提交后，关闭窗口只会停止查询，主控仍可能继续执行。" : ""}</small>
    <div class="inspection-progress" role="status" aria-live="polite" hidden></div>
    ${state.services.ai ? '<button class="primary" type="submit">采集并生成报告</button>' : '<div class="note">请先由全权管理员在「系统设置 → OpenAI 兼容审计」启用并配置模型。</div>'}</form>`);
  const f = $("#review");
  f.auditTargets = list;
  f.auditPresets = presets;
  f.riskAuditBinding = riskBinding;
  const update = () => {
    const t = list[+f.elements.index.value], process = f.elements.level.value === "process";
    const eventReason = riskBinding ? riskAuditReason(state.events?.find(e => e.id === riskBinding.event)) : "";
    const reason = eventReason || (!dashboardReady ? "主控状态未更新，请刷新后重试。" :
      process ? t.reason : riskBinding ? "" : t.metricReason);
    const preset = presets.find(p => p.id === f.elements.preset.value) || presets[0];
    f.querySelector("#preset-title").textContent = preset.label;
    f.querySelector("#preset-description").textContent = preset.description;
    f.querySelector("#preset-prompt").textContent = preset.prompt || preset.description;
    const info = f.querySelector("#review-capability"), b = f.querySelector('button[type="submit"]');
    info.innerHTML = eventReason ? esc(eventReason) : process ? reason ? `${esc(reason)}<br>请在被控本机执行 <code>sudo iaudit update</code> 更新 Agent，再按需执行 <code>sudo iaudit inspection-enable</code> 授权并等待上报。也可手动选择指标快照；不会自动降级。` : "支持进程取证 · 将先采集一次新快照，成功后才提交 AI 审计。" : reason ? esc(reason) : "指标审计仅使用所选实例的现有采样，不发起进程取证。";
    info.classList.toggle("inspection-unavailable", !!reason);
    f.querySelector("#review-privacy").textContent = process ? processPrivacy : "仅向已配置的模型发送数值指标与统计摘要，不发送名称、IP、文件或命令。";
    if (b) { b.disabled = !!reason; b.textContent = process ? "采集并生成报告" : "生成报告"; }
    f.querySelector(".inspection-progress").hidden = true;
    $("#modal .error").hidden = true;
  };
  f.onchange = update;
  update();
}
const inspectionLabels = { pending: "待下发", sent: "已下发 · 正在采集", succeeded: "采集成功", failed: "采集失败", expired: "采集已过期" };
const aiStages = {
  preparing: "正在准备请求", connect: "正在连接模型服务", send: "正在发送请求",
  headers: "本机已发出请求，正在等待响应头（不代表已计费）",
  body: "已收到响应头，正在读取正文", decode: "正在解析响应", complete: "响应处理完成",
};
const aiStage = stage => typeof stage === "string" && Object.hasOwn(aiStages, stage) ? aiStages[stage] : "";
const validAuditId = id => typeof id === "string" && /^[0-9a-f]{32}$/.test(id);
const validReportId = id => Number.isSafeInteger(id) && id > 0;
const canReadAuditHistory = () => state?.audit_history === true && hasPermission("audit");
const auditBillingHint = "结果未确认时不会自动补发。请求可能已计费，请先按请求号核对中转或服务商账单，避免重复提交。";
const aiInteger = (value, min, max) => Number.isSafeInteger(value) && value >= min && value <= max;
const validAIMillis = value => aiInteger(value, 0, 86_400_000);
const auditPendingHint = () => "主控仍可能继续执行，本次请求可能计费。请到「AI 审计」核对" +
  (canReadAuditHistory() ? "「我的审计任务」和最近报告" : "最近报告") + "，避免重复提交。";

async function pollAudit(result, active, paint) {
  const id = result.id;
  if (!validAuditId(id)) throw Error("主控未返回有效的审计任务 ID。");
  let request = "";
  while (result.status === "running") {
    if (result.id !== id) throw Error("审计任务 ID 不匹配。");
    if (validAuditId(result.request_id)) request = result.request_id;
    const elapsed = validAIMillis(result.elapsed_ms) ? "已用时 " + (result.elapsed_ms / 1000).toFixed(1) + " 秒" : "";
    paint(aiStage(result.stage) || "后台审计进行中", [elapsed, request && "请求号：" + request,
      "关闭窗口将停止查询。" + auditPendingHint()].filter(Boolean).join(" · "), "waiting");
    await new Promise(resolve => setTimeout(resolve, 2000));
    if (!active()) return;
    result = await api("audit/status", {id});
    if (!active()) return;
    if (!result || (Object.hasOwn(result, "id") && result.id !== id)) throw Error("审计任务状态无法核对。");
  }
  // An interrupted receipt may omit the request number shown during polling.
  if (result.status === "interrupted" && request && !result.request_id) return {...result, request_id:request};
  return result;
}
async function openAuditResult(result, {exact, failed, username, priorReports, t, level}) {
  go("audit", {refreshOnPause: false});
  modal.close();
  await refresh();
  if (page !== "audit" || !state || state.administrator?.username !== username || modal.open || !hasPermission("audit")) return;
  const reportId = exact ? result.report_id : state.reports.find(r => !priorReports.has(r.id) &&
    r.target === t.target && r.level === level && (r.node == null || r.node === t.id))?.id;
  const detail = [...document.querySelectorAll(".audit-report")].find(el => el.dataset.reportId === String(reportId));
  if (detail) {
    // Metric reports do not persist process evidence. Use only this exact receipt, never the body, as proof of status.
    if (exact && !detail.querySelector(".report-evidence")) {
      const ai = detail.querySelector(".report-ai");
      ai.querySelector(".report-section-title").innerHTML = reportAIHeading(result);
      ai.insertAdjacentHTML("beforeend", aiDiagnostics(result));
    }
    detail.open = true;
    detail.scrollIntoView({ block: "start" });
  }
  const message = failed ? "证据已保存，未生成 AI 结论。" : "报告请求已结束。";
  toast(message + (detail ? "请核查报告及证据。" : exact && canReadAuditHistory() && validAuditId(result.id) ?
    "请从「我的审计任务」核对报告 #" + reportId + "。" : "请在最近报告中确认" + (exact ? " #" + reportId : "") + "。"));
}

async function submitReview(f) {
  if (f.busy || f.auditStopped || !state.services.ai) return;
  const t = f.auditTargets[+f.elements.index.value], level = f.elements.level.value;
  if (!t || !Object.hasOwn(levels, level)) return;
  const b = f.querySelector('button[type="submit"]'), old = b.textContent, inputs = [...f.elements];
  const progress = f.querySelector(".inspection-progress"), error = $("#modal .error");
  const username = state.administrator?.username;
  const active = () => modal.open && f.isConnected && state?.administrator?.username === username && hasPermission("audit");
  const paint = (label, detail = "", kind = "") => {
    if (!active()) return;
    progress.hidden = false;
    progress.dataset.kind = kind;
    progress.innerHTML = `<b>${esc(label)}</b>${detail ? `<small>${esc(detail)}</small>` : ""}`;
  };
  let job, analyzing = false, polling = false, auditDashboard = state;
  const stopWaiting = (message, hint = auditPendingHint()) => {
    f.auditPending = false;
    f.auditStopped = true;
    b.textContent = "已停止等待";
    paint(message, hint, "failure");
  };
  const priorReports = new Set(state.reports.map(r => r.id));
  f.busy = true;
  inputs.forEach(x => x.disabled = true);
  b.textContent = "处理中…";
  error.hidden = true;
  try {
    const payload = { id: t.id, target: t.target, level };
    const riskBinding = f.riskAuditBinding;
    let riskFresh;
    const checkRisk = async () => {
      const fresh = await api("dashboard");
      if (!active()) return null;
      const e = fresh.events?.find(e => e.id === riskBinding.event), reason = riskAuditReason(e, fresh, true);
      if (reason || !riskAuditMatches(e, riskBinding)) throw Error(reason || "风险事件身份已变化，不会改用其他实例。");
      if (t.id !== riskBinding.id || t.target !== riskBinding.target || t.uuid !== riskBinding.uuid || t.revision !== riskBinding.node_revision)
        throw Error("审计对象与风险事件身份不匹配，未提交审计。");
      return fresh;
    };
    if (riskBinding) {
      paint("正在复核风险事件与当前容器", "提交前重新核对权限、节点版本和 UUID；不会按名称切换目标。", "waiting");
      riskFresh = await checkRisk();
      if (!riskFresh) return;
      payload.event = riskBinding.event;
      payload.uuid = riskBinding.uuid;
    } else if (level !== "process") {
      if (!dashboardReady || t.metricReason) throw Error(t.metricReason || "主控状态未更新，请刷新后重试。");
      payload.uuid = t.uuid;
      payload.node_revision = t.revision;
    }
    if (state.audit_presets?.length) payload.preset = f.elements.preset.value;
    if (level === "process") {
      if (t.reason || !dashboardReady) throw Error(t.reason || "主控状态未更新");
      paint("正在核对实例身份与取证授权", "关闭窗口将停止浏览器等待流程，不会撤销已下发的采集请求。", "waiting");
      const fresh = riskFresh || await api("dashboard");
      auditDashboard = fresh;
      if (!active()) return;
      const n = fresh.nodes.find(x => x.id === t.id), r = n?.instances.find(x => target(x) === t.target && x.uuid === t.uuid);
      if (!n || !r) throw Error("实例身份已变化，请关闭后重新选择目标。");
      const reason = inspectionReason(n, r, fresh);
      if (reason) throw Error(reason + " 请尝试 sudo iaudit update / sudo iaudit inspection-enable 后重新上报。");
      paint("正在创建进程取证请求", "等待 Agent 确认…", "waiting");
      job = await postNodeAction(f, "inspection", { id: t.id, target: t.target, uuid: t.uuid,
        ...(riskBinding ? {event:riskBinding.event} : {}) }, t.revision);
      if (!active()) return;
      if (typeof job.id !== "string" || !job.id) throw Error("主控未返回有效的取证请求 ID。" );
      const jobId = job.id, started = Date.now();
      for (;;) {
        if (!active()) return;
        const status = job.status;
        const detail = [job.expires ? "有效期至 " + date(job.expires) : "", "请求 ID：" + jobId, job.error].filter(Boolean).join(" · ");
        paint(inspectionLabels[status] || "未知采集状态", detail, ["pending", "sent"].includes(status) ? "waiting" : status === "succeeded" ? "success" : "failure");
        if (status === "succeeded") break;
        if (status === "failed" || status === "expired") throw Error(inspectionLabels[status] + (job.error ? "：" + job.error : "") + "。未提交 AI 审计，也未改用指标快照。");
        if (status !== "pending" && status !== "sent") throw Error("主控返回未知采集状态，已停止，未提交 AI 审计。");
        if (Date.now() > Math.max(started + 300000, Math.min((Number(job.expires) || 0) * 1000 + 15000, started + 1800000))) throw Error("等待采集超时，未提交 AI 审计。请核对 Agent 后重试。");
        await new Promise(resolve => setTimeout(resolve, 1500));
        if (!active()) return;
        job = await api("inspection/status", { id: jobId });
        if (job.id && job.id !== jobId) throw Error("取证请求 ID 不匹配，已停止。");
      }
      payload.inspection = jobId;
    }
    if (!active()) return;
    if (riskBinding) {
      auditDashboard = level === "process" ? await checkRisk() : riskFresh;
      if (!auditDashboard || !active()) return;
    }
    const background = auditDashboard.audit_background === true;
    if (background) payload.background = true;
    analyzing = true;
    f.auditPending = background;
    f.onAuditOffline = () => {
      if (active() && f.auditPending) stopWaiting("连接中断，已停止查询，不会自动重发。");
    };
    paint(level === "process" ? "进程采集成功 · 正在生成 AI 报告" : "正在生成指标审计报告",
      background ? "关闭窗口将停止查询。" + auditPendingHint() : "请等待模型响应。关闭窗口不会取消已提交的报告生成。", "waiting");
    let result = riskBinding ? await postNodeAction(f, "audit", payload, riskBinding.node_revision) : await api("audit", payload);
    if (!active() || f.auditStopped) return;
    polling = result?.status === "running";
    if (polling) {
      f.auditPending = true;
      result = await pollAudit(result, () => active() && !f.auditStopped, paint);
      if (!active() || f.auditStopped) return;
    }
    if (result?.status === "interrupted") {
      const request = result.ai_trace?.request_id ?? result.request_id;
      return stopWaiting("后台审计已中断", [validAuditId(request) && "请求号：" + request, auditBillingHint,
        canReadAuditHistory() ? "可在「我的审计任务」核对报告和证据。" : "请核对最近报告。"].filter(Boolean).join(" "));
    }
    const terminal = ["succeeded", "failed"].includes(result?.status);
    if (!result || typeof result !== "object" || Array.isArray(result) ||
        ((background || polling || Object.hasOwn(result, "status")) && !terminal)) {
      return stopWaiting("无法确认审计状态，已停止查询。");
    }
    f.auditPending = false;
    const failed = result.status === "failed" || result.ai_status === "failed";
    const exact = validReportId(result.report_id);
    if (result.report_unavailable === true) {
      stopWaiting("报告已清理或不可用", "仅保留原任务的请求摘要，不会自动重试。请先核对中转记录。");
      progress.insertAdjacentHTML("beforeend", aiDiagnostics(result));
      return;
    }
    // Only the original synchronous response lacked both status and a report ID.
    const legacy = !background && !polling && Object.keys(result).every(key => key === "ok" && result.ok === true);
    if (!exact && failed) {
      const reason = typeof result.error === "string" ? result.error.slice(0, 512) : "";
      paint(result.ai_status === "failed" ? "AI 分析失败，未生成报告" : "未确认报告是否保存",
        [reason, "本次请求可能计费，不会自动重试。请先核对最近报告。"].filter(Boolean).join(" "), "failure");
      progress.insertAdjacentHTML("beforeend", aiDiagnostics(result));
      return;
    }
    if (!exact && !legacy) return stopWaiting("未返回有效报告编号，无法定位本次报告。");
    await openAuditResult(result, {exact, failed, username, priorReports, t, level});
  } catch (err) {
    if (!active() || f.auditStopped) return;
    // A rejected initial submission still needs its original identity/permission error.
    const rejected = !polling && [400, 403, 409, 422, 429].includes(err.status);
    if (f.auditPending && !f.inert && !rejected) {
      stopWaiting(err.status === 403 ? "权限不足，已停止查询。" : "无法确认审计结果，已停止查询，不会自动重发。");
      return;
    }
    f.auditPending = false;
    paint(analyzing ? "报告生成请求失败" : "采集流程未完成", analyzing ? "若主控已保存证据或失败报告，可关闭后前往 AI 审计查看。" : "未提交 AI 审计；没有自动改用指标快照。", "failure");
    failure(err);
  } finally {
    f.busy = false;
    if (!f.auditStopped) {
      inputs.forEach(x => x.disabled = false);
      b.textContent = old;
    }
  }
}
// Small, deliberately non-HTML Markdown renderer. All user/model fragments go through esc;
// no URL, image, arbitrary tag, syntax highlighter or external resource is interpreted.
function markdownInline(text) {
  const token = /(`[^`\n]+`|\*\*[^*\n]+\*\*|__[^_\n]+__|\*[^*\n]+\*|_[^_\n]+_)/g;
  return String(text).split(token).map((part, i) => {
    if (!(i % 2)) return esc(part);
    if (part.startsWith("`")) return `<code>${esc(part.slice(1, -1))}</code>`;
    if (part.startsWith("**") || part.startsWith("__")) return `<strong>${esc(part.slice(2, -2))}</strong>`;
    return `<em>${esc(part.slice(1, -1))}</em>`;
  }).join("");
}
const tableCells = line => line.trim().replace(/^\|/, "").replace(/\|$/, "").split(/(?<!\\)\|/).map(x => x.trim().replace(/\\\|/g, "|"));
const tableStart = (line, next = "") => line.includes("|") && next.includes("|") && tableCells(next).length === tableCells(line).length && tableCells(next).every(c => /^:?-{3,}:?$/.test(c));
function markdown(body) {
  const lines = String(body ?? "").replace(/\r\n?/g, "\n").split("\n"), parts = [];
  const listRe = /^\s*(?:([-+*])|(\d+)\.)\s+(.+)$/;
  const fenceRe = /^\s*(`{3,}|~{3,})(.*)$/;
  for (let i = 0; i < lines.length;) {
    const line = lines[i], fence = line.match(fenceRe), heading = line.match(/^\s*(#{1,6})\s+(.+)$/), item = line.match(listRe);
    if (!line.trim()) { i++; continue; }
    if (fence) {
      const content = [], marker = fence[1];
      i++;
      while (i < lines.length && !(lines[i].trim().startsWith(marker) && /^(`+|~+)$/.test(lines[i].trim()))) content.push(lines[i++]);
      if (i < lines.length) i++;
      parts.push(`<pre><code>${esc(content.join("\n"))}</code></pre>`);
    } else if (heading) {
      const h = Math.min(6, heading[1].length + 2);
      parts.push(`<h${h}>${markdownInline(heading[2].replace(/\s+#+\s*$/, ""))}</h${h}>`); i++;
    } else if (tableStart(line, lines[i + 1])) {
      const headers = tableCells(line), rows = [];
      i += 2;
      while (i < lines.length && lines[i].trim() && lines[i].includes("|")) {
        const cells = tableCells(lines[i++]);
        rows.push(`<tr>${headers.map((_, j) => `<td>${markdownInline(cells[j] || "")}</td>`).join("")}</tr>`);
      }
      parts.push(`<div class="scroll md-table" tabindex="0"><table><thead><tr>${headers.map(x => `<th>${markdownInline(x)}</th>`).join("")}</tr></thead><tbody>${rows.join("")}</tbody></table></div>`);
    } else if (item) {
      const tag = item[2] ? "ol" : "ul", items = [];
      while (i < lines.length) {
        const match = lines[i].match(listRe);
        if (!match || !!match[2] !== !!item[2]) break;
        items.push(`<li>${markdownInline(match[3])}</li>`); i++;
      }
      parts.push(`<${tag}>${items.join("")}</${tag}>`);
    } else if (/^\s*(?:-{3,}|\*{3,}|_{3,})\s*$/.test(line)) { parts.push("<hr>"); i++; }
    else {
      const paragraph = [line]; i++;
      while (i < lines.length && lines[i].trim() && !fenceRe.test(lines[i]) && !listRe.test(lines[i]) && !/^\s*#{1,6}\s+/.test(lines[i]) && !tableStart(lines[i], lines[i + 1])) paragraph.push(lines[i++]);
      parts.push(`<p>${paragraph.map(markdownInline).join("<br>")}</p>`);
    }
  }
  return parts.join("");
}
const evidenceValue = (value) => value == null || value === "" ? "—" : Array.isArray(value) ? (value.length ? value.map(evidenceValue).join(" · ") : "无") : typeof value === "object" ? (Object.entries(value).map(([k,v]) => `${k}：${evidenceValue(v)}`).join(" · ") || "无") : typeof value === "boolean" ? (value ? "是" : "否") : String(value);
const ev = value => esc(evidenceValue(value));
const evidenceCodes = {
  proc_unreadable: "进程信息不可读", process_limit: "达到进程数量上限", fd_limit: "达到文件描述符上限",
  time_limit: "达到采集时间上限", socket_limit: "达到套接字数量上限", net_unreadable: "网络信息不可读",
  identity_changed: "实例或进程身份变化", namespace_partial: "命名空间覆盖不完整", fd_unreadable: "文件描述符不可读",
  exe_unreadable: "可执行文件不可读", cmdline_unreadable: "进程参数不可读",
};
const explainEvidenceCodes = value => Array.isArray(value) ? value.map(code => Object.hasOwn(evidenceCodes, code) ? `${evidenceCodes[code]} (${code})` : code) : value;
const evidenceMetrics = values => `<div class="evidence-metrics">${Object.entries(values).map(([label, value]) => `<div><small>${esc(label)}</small><b>${ev(value)}</b></div>`).join("")}</div>`;
const evidenceDetail = values => `<dl class="evidence-detail">${Object.entries(values).map(([label,value]) => `<dt>${esc(label)}</dt><dd>${ev(value)}</dd>`).join("")}</dl>`;
function reportAIHeading(e, saved = e?.review_scope === "metrics_only" ? "指标已保存" : "证据已保存") {
  switch (e?.ai_status) {
    case "succeeded": return '<h3>AI 审计报告</h3>' + tag("AI 分析成功 · 仅供参考");
    case "failed": return '<h3>AI 分析失败</h3>' + tag(saved + " · 未生成结论", "warn");
    case "unavailable": return '<h3>AI 不可用</h3>' + tag(saved + " · 未完成复核", "warn");
    default: return '<h3>审计记录</h3>' + tag("AI 状态未知", "gray");
  }
}
const aiErrorCodes = new Set([
  "http", "timeout", "dns", "tls", "disconnected", "network", "invalid_json", "too_large", "invalid_format",
  "provider_error", "empty", "refused", "truncated", "stream_format", "unknown",
]);
function aiDiagnostics(e) {
  // Never render arbitrary provider fields, error text, or unvalidated identifiers.
  const error = e.ai_error || {}, trace = e.ai_trace || {}, fields = {};
  if (validAuditId(trace.request_id)) fields["请求号"] = trace.request_id;
  if (aiInteger(trace.started_at, 1, 4_102_444_800)) fields["开始时间（本地）"] = date(trace.started_at);
  const stage = aiStage(trace.stage);
  if (stage) fields["最后记录阶段"] = stage + " (" + trace.stage + ")";
  if (typeof trace.stream === "boolean") fields["流式接收"] = trace.stream;
  if (validAIMillis(trace.sent_ms)) fields["开始至发出请求"] = trace.sent_ms + " ms";
  if (validAIMillis(trace.headers_ms)) fields["开始至收到响应头"] = trace.headers_ms + " ms";
  if (validAIMillis(trace.elapsed_ms)) fields["请求耗时"] = trace.elapsed_ms + " ms";
  if (aiInteger(trace.response_status, 100, 599)) fields["响应状态"] = "HTTP " + trace.response_status;
  if (aiInteger(trace.prompt_tokens, 0, 1_000_000_000)) fields["输入 Token"] = trace.prompt_tokens;
  if (aiInteger(trace.completion_tokens, 0, 1_000_000_000)) fields["输出 Token"] = trace.completion_tokens;
  if (aiErrorCodes.has(error.code)) fields["错误代码"] = error.code;
  if (aiInteger(error.http_status, 300, 599)) fields["错误状态"] = "HTTP " + error.http_status;
  if (validAIMillis(error.elapsed_ms)) fields["报错耗时"] = error.elapsed_ms + " ms";
  if (validAITimeout(error.timeout_seconds)) fields["读写超时"] = error.timeout_seconds + " 秒";
  if (!Object.keys(fields).length) return "";
  return '<section class="ai-diagnostics"><h3>模型请求摘要</h3>' + evidenceDetail(fields) +
    '<small>仅列出已记录的字段。主控记录不能确认是否计费，请以服务商账单为准。</small></section>';
}
function paintEvidence(panel, e, {includeSummary = true} = {}) {
  const report = panel.closest(".audit-report");
  if (!e || typeof e !== "object" || Array.isArray(e)) {
    if (report) {
      report.querySelector(".report-evidence .report-section-title").innerHTML = '<h3>关联证据</h3>' + tag("证据缺失", "gray");
      report.querySelector("summary > .badge").textContent = "证据缺失";
    }
    panel.innerHTML = '<p class="note">此报告没有已保存的进程取证数据（缺失或旧版）；不能据此判断无风险。</p>';
    return;
  }
  const context = e.abuse_context;
  const autoContext = context && typeof context === "object" ? `<section class="abuse-evidence-context"><div class="evidence-intro"><b>自动处置触发时的本地记录</b><small>规则命中不等于攻击已证实。以下不是模型生成的内容。</small></div><div class="abuse-reasons">${Array.isArray(context.reasons) ? context.reasons.map(abuseReason).join("") : ""}</div>${context.metrics && typeof context.metrics === "object" ? `<b>封禁前采样指标（原始值）</b>${evidenceMetrics(context.metrics)}` : ""}</section>` : "";
  const heading = reportAIHeading(e);
  if (report) report.querySelector(".report-ai .report-section-title").innerHTML = heading;
  const summary = includeSummary ? (report ? "" : '<div class="report-section-title">' + heading + '</div>') + aiDiagnostics(e) : "";
  if (e.review_scope === "metrics_only") {
    if (report) {
      report.querySelector(".report-evidence .report-section-title").innerHTML = '<h3>已保存指标</h3>' + tag("仅指标复核", "gray");
      report.querySelector("summary > .badge").textContent = "仅指标复核";
    }
    panel.innerHTML = `${summary}${autoContext}<p class="note">仅指标复核：没有经验证的进程证据，不可据此确认具体进程或攻击。${e.inspection_error ? ` 取证错误：${esc(e.inspection_error)}` : ""}</p>`;
    return;
  }
  const processes = Array.isArray(e.processes) ? e.processes.filter(p => p && typeof p === "object") : [];
  const signals = Array.isArray(e.signals) ? e.signals.filter(s => s && typeof s === "object") : [];
  const severity = { high: "高关注", medium: "中关注", info: "信息" };
  const signalList = signals.map(s => {
    const p = processes.find(p => s.pid != null && p.pid === s.pid);
    return `<article class="evidence-signal"><div class="row">${tag(Object.hasOwn(severity, s.severity) ? severity[s.severity] : "未知级别", s.severity === "high" ? "signal-high" : s.severity === "medium" ? "warn" : "gray")}<b>${ev(s.summary)}</b></div><small>规则：${ev(s.code)} · PID：${ev(s.pid)}${p ? " · " + ev(p.comm || p.exe) : ""}</small>${Array.isArray(s.observed) && s.observed.length ? `<ul>${s.observed.map(x => `<li>${ev(x)}</li>`).join("")}</ul>` : '<small>无具体观测值</small>'}</article>`;
  }).join("");
  panel.innerHTML = `${summary}${autoContext}<div class="evidence-intro"><b>已保存取证 · Agent 实测与主控规则</b><small>以下数据来自报告关联的证据 API，不是模型生成。规则信号是待核实风险线索，不等于违规，也不代表完整取证。</small></div>
    ${evidenceMetrics({ "采集时间": e.sampled ? date(e.sampled) : null, "耗时 (ms)": e.duration_ms, "进程总数": e.process_count, "已扫描": e.scanned, "已保存进程": Array.isArray(e.processes) ? processes.length : null, "证据版本": e.version })}
    <div class="evidence-limits"><b>覆盖范围与局限</b>${evidenceDetail({ "是否截断": e.truncated, "采集限制": explainEvidenceCodes(e.limitations), "未归属连接": e.unattributed, "网络覆盖": e.network_coverage === "partial" ? "部分覆盖 (partial)" : e.network_coverage === "complete" ? "完整覆盖 (complete)" : e.network_coverage })}<small>— 表示缺失或未上报，不等于 0。${e.truncated === true ? "采集结果已截断；未列出的进程和连接不可推断。" : "采集仅反映当时可观测范围。"}</small></div>
    <div class="evidence-signals"><h3>规则信号 <span class="badge gray">${signals.length} / ${ev(e.signals_total)}</span></h3>${e.signals_truncated ? '<p class="note">规则信号已截断，仅展示保存的部分。</p>' : ""}${signalList || `<p>${Array.isArray(e.signals) ? "未保存规则信号，不代表不存在风险。" : "此证据未提供规则信号。"}</p>`}</div>
    <section class="evidence-processes"><h3>进程明细</h3><p>TCP 为套接字数，回环两端可能各计一次；方向目标数不可用时不以混合对端数替代。CPU 为进程生命周期均值；SYN 重传不是失败登录次数，TCP/25 连接不证明垃圾邮件。AI 成功仅表示模型返回了报告，结论仍须核对证据。表格可横向滚动。</p>
      <div class="evidence-tools"><label>筛选进程<input type="search" data-process-filter placeholder="PID / 名称 / 端口 / 标记"></label><label>排序<select data-process-sort>${options({pid:"PID ↑",tcp_out:"TCP 出站 ↓",tcp_syn:"SYN ↓",peers:"对端数 ↓",public_peers:"公网对端数 ↓",listen:"监听端口数 ↓",comm:"名称 ↑"}, "pid")}</select></label></div><small data-process-count></small>
      <div class="scroll evidence-table" tabindex="0" aria-label="进程取证表，可横向滚动"><table><thead><tr>${["PID / PPID", "名称 / 可执行文件", "标记", "TCP 入 / 出 / SYN", "UDP", "对端 / 公网对端", "远端端口 / 样本", "监听端口 (协议 · 端口 · 范围)"].map(x => `<th>${x}</th>`).join("")}</tr></thead><tbody></tbody></table></div></section>`;
  const filter = panel.querySelector("[data-process-filter]"), sort = panel.querySelector("[data-process-sort]"), tbody = panel.querySelector("tbody");
  const resources = p => p.process_resources ? `<small>CPU 生命周期均值：${p.process_resources.cpu_avg_millicores == null ? "—" : unit(p.process_resources.cpu_avg_millicores / 10, "%")} · RSS ${p.process_resources.rss_kib == null ? "—" : bytes(p.process_resources.rss_kib * 1024)}</small><small>进程年龄：${ev(p.process_resources.age_s)} 秒</small>` : "<small>进程资源：—</small>";
  const activity = p => p.tcp_activity ? `<small>公网 IP 入/出/SYN：${ev(p.tcp_activity.in_public_peers)} / ${ev(p.tcp_activity.out_public_peers)} / ${ev(p.tcp_activity.syn_public_peers)}</small><small>回环套接字 入/出：${ev(p.tcp_activity.in_loopback_sockets)} / ${ev(p.tcp_activity.out_loopback_sockets)}</small><small>SYN 重传套接字：${ev(p.tcp_activity.syn_retransmit_sockets)}</small><small>公网 TCP/25 出向 / SYN（套接字 · IP）：${ev(p.tcp_activity.smtp25_out_public_sockets)} · ${ev(p.tcp_activity.smtp25_out_public_peers)} / ${ev(p.tcp_activity.smtp25_syn_public_sockets)} · ${ev(p.tcp_activity.smtp25_syn_public_peers)}</small>` : "<small>方向细分：—</small>";
  const scanClues = p => Array.isArray(p.tcp_syn_ipv4_24_port_clues) ? p.tcp_syn_ipv4_24_port_clues.map(x => x && typeof x === "object" ? `TCP/${evidenceValue(x.port)} · ${evidenceValue(x.destinations)} IP · ${evidenceValue(x.syn_sockets)} SYN` : "—") : null;
  const listens = p => Array.isArray(p.listen) ? p.listen.map(l => l && typeof l === "object" ? `${evidenceValue(l.proto)} ${evidenceValue(l.port)} · ${evidenceValue(l.scope)}` : evidenceValue(l)) : p.listen;
  const render = () => {
    const q = filter.value.toLowerCase().trim(), key = sort.value;
    const rows = processes.filter(p => !q || [p.pid,p.ppid,p.comm,p.exe,p.flags,p.remote_ports,p.remote_ports_sample,scanClues(p),listens(p),p.tcp_activity ? "公网 SMTP TCP/25 SYN 重传 回环" : "",p.process_resources ? "CPU RSS 进程资源" : ""].some(v => evidenceValue(v).toLowerCase().includes(q))).sort((a,b) => {
      if (key === "comm") return String(a.comm || "").localeCompare(String(b.comm || ""));
      const num = p => key === "listen" ? (Array.isArray(p.listen) ? p.listen.length : -1) : typeof p[key] === "number" ? p[key] : -1;
      if (key === "pid") return (num(a) < 0 ? Infinity : num(a)) - (num(b) < 0 ? Infinity : num(b));
      return num(b) - num(a);
    });
    panel.querySelector("[data-process-count]").textContent = `显示 ${rows.length} / ${processes.length} 条已保存记录`;
    tbody.innerHTML = rows.map(p => `<tr><td><b>${ev(p.pid)}</b><small>PPID ${ev(p.ppid)}</small></td><td><b>${ev(p.comm)}</b><small>${ev(p.exe)}</small>${resources(p)}</td><td>${ev(p.flags)}</td><td>${ev(p.tcp_in)} / ${ev(p.tcp_out)} / ${ev(p.tcp_syn)}<small>出向目标 IP / 端口：${ev(p.tcp_out_peers)} / ${ev(p.tcp_out_remote_ports)}</small><small>SYN 目标 IP / 端口：${ev(p.tcp_syn_peers)} / ${ev(p.tcp_syn_remote_ports)}</small><small>匿名 /24 定向：${scanClues(p)?.length ? ev(scanClues(p)) : scanClues(p) ? "未命中" : "—"}</small>${activity(p)}</td><td>${ev(p.udp)}</td><td>${ev(p.peers)} / ${ev(p.public_peers)}</td><td>${ev(p.remote_ports)}<small>${ev(p.remote_ports_sample)}</small></td><td>${ev(listens(p))}</td></tr>`).join("") || '<tr><td colspan="8">无可显示的进程记录。</td></tr>';
  };
  filter.oninput = render;
  sort.onchange = render;
  render();
}
async function loadReportEvidence(button, id) {
  const panel = button.closest(".report-evidence"), out = panel.querySelector(".evidence-body");
  if (!hasPermission("audit") || button.disabled || panel.dataset.loaded) return;
  button.disabled = true;
  button.textContent = "读取证据中…";
  try {
    const reply = await api("audit/evidence", { id: +id });
    if (!panel.isConnected) return;
    paintEvidence(out, reply.evidence);
    panel.dataset.loaded = "true";
    button.hidden = true;
  } catch (err) {
    out.innerHTML = `<p class="error" role="alert">读取证据失败：${esc(err.message)}</p>`;
    button.textContent = "重试读取证据";
  } finally { button.disabled = false; }
}
// Opening an evidence-bearing report fetches the stored evidence and allows explicit retry.
document.addEventListener("toggle", e => {
  if (!e.target.matches?.(".audit-report[open]")) return;
  const b = e.target.querySelector('[data-action="loadEvidence"]');
  if (b) loadReportEvidence(b, b.dataset.id);
}, true);
const hasReportEvidence = r => r.level === "process" || r.level === "auto_abuse" || r.has_evidence === true;
const reportEvidenceLabel = r => r.level === "auto_abuse" ? "封禁前证据" : "进程取证";
function reportAIContent(r, receipt, saved) {
  return `<div class="report-ai"><div class="report-section-title">${reportAIHeading(receipt, saved)}</div><div class="markdown">${markdown(r.body) || "<p>无报告正文</p>"}</div></div>`;
}

const auditHistoryStates = {running:"进行中", succeeded:"已成功", failed:"失败", interrupted:"已中断"};
const auditHistoryTime = ts => aiInteger(ts, 1, 4_102_444_800) ? date(ts) : "—";
const auditRequestId = job => validAuditId(job.ai_trace?.request_id) ? job.ai_trace.request_id : "";
function auditHistoryRow(job) {
  const trace = job.ai_trace || {}, hasReport = validReportId(job.report_id);
  const scope = [job.host, job.target].filter(s => typeof s === "string" && s).join(" · ");
  const level = Object.hasOwn(levels, job.level) ? levels[job.level] : "手动审计";
  const badge = tag(auditHistoryStates[job.status], job.status === "running" ? "gray" : job.status === "succeeded" ? "" : "warn");
  const progress = [aiStage(trace.stage), validAIMillis(trace.elapsed_ms) && `耗时 ${(trace.elapsed_ms / 1000).toFixed(1)} 秒`].filter(Boolean).join(" · ");
  const summary = aiDiagnostics(job);
  let hint = "";
  if (!hasReport && (job.report_unavailable === true || job.status === "succeeded")) {
    hint = "报告已清理或不可用，仅保留本次请求摘要。";
  } else if (job.status === "failed" || job.ai_status === "failed") {
    hint = hasReport ? "请查看报告，核实是否保存了证据。" : "未关联有效报告，无法确认是否保存了证据。";
  } else if (job.status === "interrupted") hint = "结果未确认，请先核对中转记录。";
  return `<article data-audit-job="${esc(job.id)}">
    <div class="row">${badge}<b>${esc(scope ? scope + " · " + level : level)}</b></div>
    <small>创建：${esc(auditHistoryTime(job.created))}${job.finished != null ? " · 结束：" + esc(auditHistoryTime(job.finished)) : ""}</small>
    <small>请求号：<span class="audit-request-id">${esc(auditRequestId(job) || "未记录")}</span></small>
    ${progress ? `<small>${esc(progress)}</small>` : ""}
    ${hint ? `<small class="warn">${hint}</small>` : ""}
    ${summary ? `<details><summary>请求详情</summary>${summary}</details>` : ""}
    ${hasReport ? btn("查看报告", "auditHistoryReport", job.id) : ""}</article>`;
}

function paintAuditHistoryReport(out, reply) {
  const r = reply.report, evidence = reply.evidence;
  const returned = evidence && typeof evidence === "object" && !Array.isArray(evidence);
  const saved = returned ? (evidence.review_scope === "metrics_only" ? "指标已保存" : "证据已保存") : "未返回进程证据";
  out.innerHTML = `<div><b>报告 #${esc(r.id)} · ${esc(r.host)} · ${esc(r.target)}</b>
    <small>${esc(auditHistoryTime(r.ts))} · ${esc(reportLevel(r.level))}</small></div>
    ${reportAIContent(r, reply, saved)}${aiDiagnostics(reply)}
    ${returned ? `<section class="report-evidence"><div class="report-section-title"><h3>取证摘要与已保存证据</h3></div><div class="evidence-body"></div></section>` :
      hasReportEvidence(r) ? '<p class="note">本次未返回进程证据，不能据此判断无风险。</p>' : '<p class="muted">指标报告不包含进程取证证据。</p>'}`;
  if (returned) paintEvidence(out.querySelector(".evidence-body"), evidence, {includeSummary:false});
}

function openAuditHistory() {
  if (modal.open || page !== "audit" || !canReadAuditHistory()) return;
  const username = state.administrator.username;
  showDetail("我的审计任务", "当前账号近 24 小时内的手动后台审计，最多 30 条。仅手动刷新。", `
      <div class="audit-history-list">
        <p class="note">${auditBillingHint}</p>
        <div class="audit-history-tools">
          <label>请求号<input id="audit-history-filter" type="search" placeholder="输入完整或部分请求号" autocomplete="off"></label>
          <label>任务状态<select id="audit-history-status">${options({"":"全部状态", ...auditHistoryStates}, "")}</select></label>
          ${btn("刷新", "auditHistoryRefresh")}
        </div>
        <small role="status"></small><div class="audit-history-rows"></div>
      </div>
      <div class="audit-history-detail" hidden></div>`, {readOnly:true});
  const panel = $("#modal .detail-scroll"), list = panel.querySelector(".audit-history-list"), detail = panel.querySelector(".audit-history-detail");
  panel.classList.add("audit-history");
  panel.setAttribute("aria-label", "我的审计任务");
  const filter = $("#audit-history-filter"), status = $("#audit-history-status"), refreshButton = list.querySelector('[data-action="auditHistoryRefresh"]');
  const count = list.querySelector('[role="status"]'), rows = list.querySelector(".audit-history-rows");
  const active = () => modal.open && panel.isConnected && page === "audit" && canReadAuditHistory() && state.administrator.username === username;
  let jobs = null, origin, scrollTop;
  function filterJobs() {
    if (!jobs || !active()) return;
    const query = filter.value.trim().toLowerCase();
    const matches = jobs.filter(job => (!status.value || status.value === job.status) && auditRequestId(job).includes(query));
    count.textContent = !jobs.length ? "近 24 小时暂无手动后台审计任务。" : !matches.length ? "没有符合筛选条件的任务。" : `显示 ${matches.length} / ${jobs.length} 条任务`;
    rows.innerHTML = matches.map(auditHistoryRow).join("");
  }
  filter.oninput = status.onchange = filterJobs;
  async function loadJobs() {
    if (refreshButton.disabled || list.hidden) return;
    refreshButton.disabled = true;
    jobs = null;
    rows.replaceChildren();
    count.textContent = "正在读取审计任务…";
    try {
      const result = await api("audit/history", {});
      if (!active()) return;
      if (!Array.isArray(result?.items)) {
        count.textContent = "无法核对任务列表，请手动刷新。";
        return;
      }
      const items = result.items.slice(0, 30).filter(job => validAuditId(job?.id) &&
        typeof job.status === "string" && Object.hasOwn(auditHistoryStates, job.status));
      // A task ID must identify exactly one receipt before it can open a report.
      if ((!items.length && result.items.length) || new Set(items.map(job => job.id)).size !== items.length) {
        count.textContent = "无法核对任务信息，请手动刷新。";
        return;
      }
      jobs = items;
      filterJobs();
    } catch (err) {
      if (active()) count.textContent = err.status === 403 ? "当前账号无权读取审计任务。" : "读取审计任务失败，请手动刷新。";
    } finally {
      if (active()) refreshButton.disabled = false;
    }
  }
  async function openReport(button) {
    if (list.hidden || !rows.contains(button)) return;
    const job = jobs?.find(j => j.id === button.dataset.id);
    if (!validReportId(job?.report_id)) return;
    origin = button;
    scrollTop = panel.scrollTop;
    list.hidden = true;
    detail.hidden = false;
    detail.innerHTML = `${btn("返回列表", "auditHistoryBack")}<p role="status">正在核对报告…</p><div class="report-content"></div>`;
    panel.scrollTop = 0;
    detail.querySelector("button").focus();
    // Each visit owns a fresh output node. Back, close and reopen detach it.
    const out = detail.querySelector(".report-content"), notice = detail.querySelector('[role="status"]');
    try {
      const reply = await api("audit/report", {id:job.id});
      if (!active() || !out.isConnected) return;
      if (reply?.id !== job.id || reply.report?.id !== job.report_id) {
        notice.textContent = "任务 ID 或报告 ID 不匹配，未展示报告和证据。";
        return;
      }
      paintAuditHistoryReport(out, reply);
      notice.textContent = "已核对任务和报告编号。";
    } catch (err) {
      if (!active() || !out.isConnected) return;
      out.replaceChildren();
      notice.textContent = err.status === 403 ? "当前账号无权读取此报告。" : "读取报告失败，请返回列表核对任务。";
    }
  }
  panel.handleAuditHistory = button => {
    if (!active() || !button.isConnected) return;
    if (button === refreshButton) return loadJobs();
    if (button.dataset.action === "auditHistoryReport") return openReport(button);
    if (button.dataset.action === "auditHistoryBack" && !detail.hidden) {
      detail.replaceChildren();
      detail.hidden = true;
      list.hidden = false;
      panel.scrollTop = scrollTop;
      origin.focus({preventScroll:true});
    }
  };
  if (matchMedia("(pointer: fine)").matches) filter.focus();
  return loadJobs();
}

function audit() {
  const descriptions = { process: "默认 · 按需采集进程及连接统计，再由模型复核", snapshot: "复用最近一次指标，不含进程证据", hour: "按 5 分钟汇总，关注突增", day: "按小时汇总，关注持续性与周期" };
  const actions = (canReadAuditHistory() ? btn("我的审计任务", "auditHistory") : "") + btn(icon("plus") + "新建审计", "review", "", "primary");
  return title("按需进程取证与指标审计，以及自动滥用处置报告。AI 结论仅供核实，不作为自动封禁条件。", `<div class="row audit-actions">${actions}</div>`) +
    `<div class="audit-levels">${Object.entries(levels).map(([k,v]) => `<section class="card ${k === "process" ? "default-level" : ""}"><h2>${v}${k === "process" ? tag("默认") : ""}</h2><p>${descriptions[k]}</p></section>`).join("")}</div>
    <section class="card audit-reports"><div class="row">${head("最近 30 份报告")}<div class="spacer"></div>${tag(state.services.ai ? "模型已启用" : "模型未启用", state.services.ai ? "" : "warn")}</div><div class="list">${state.reports.map(r => `<details class="audit-report" data-report-id="${esc(r.id)}"><summary><span><b>${esc(r.host)} · ${esc(r.target)}</b><small>${esc(date(r.ts))} · ${esc(reportLevel(r.level))}</small></span>${tag(hasReportEvidence(r) ? r.has_evidence === false ? "证据缺失" : reportEvidenceLabel(r) : "指标报告", hasReportEvidence(r) ? r.has_evidence === false ? "warn" : "" : "gray")}</summary>
    <div class="report-content">${reportAIContent(r)}${hasReportEvidence(r) ? `<section class="report-evidence"><div class="report-section-title"><h3>${r.level === "auto_abuse" ? "封禁前指标与已保存证据" : "取证摘要与已保存证据"}</h3>${tag("真实证据")}</div>${btn("读取取证证据", "loadEvidence", r.id)}<div class="evidence-body" aria-live="polite"></div></section>` : '<p class="muted">指标报告不包含进程取证证据。</p>'}</div></details>`).join("") || empty("还没有审计报告")}</div></section>`;
}

const defaultAuditPrompt = "重点核查容器是否提供面向不特定公众的代理服务、是否存在恶意扫描、爆破、DDoS 或其他网络攻击、隧道/中转及进程伪装（进程名与真实可执行文件、用途、连接行为是否一致）；逐项给出可核查证据、置信度、正常业务的可能解释及缺失信息，区分正常 CDN 多 IP 访问与短时间同 /24 同端口扇出，禁止仅凭工具名、端口或连接数量定性。";
const davVerifyNotice = "将在当前目录写入一个随机命名、含 4 KiB 随机数据的测试文件，并回读校验。仅在能确认是本次写入的文件时才尝试删除，可能需要手动清理。不会上传数据库，也不会保存配置。";
const integrations = {
  tg: {
    title: "Telegram Bot", summary: "接收告警与恢复通知，通过私聊指令管理节点。",
    guide: "在 Telegram 向 @BotFather 发送 /newbot 创建机器人，复制 Token，再向自己的机器人发送 /start。填入你的数字用户 ID，不是 @用户名或群组 ID。",
    note: "测试会发送一条私聊消息。保存后发送 /help 查看命令。更换接收人或机器人会清空待发通知。",
    fields: [["TG_USER_ID", "私聊用户 ID", "例如 123456789"], ["TG_TOKEN", "Bot Token", "由 BotFather 提供", "password"]],
  },
  dav: {
    title: "WebDAV 备份", summary: "设置远端备份目录、用户名和应用密码。",
    guide: "先在 WebDAV 服务中创建备份目录，填写完整 HTTPS 目录地址，不要填分享链接。建议使用仅能访问该目录的应用密码。",
    note: `「测试目录」只读，不写入文件。「验证写入与回读」${davVerifyNotice}`,
    fields: [["DAV_URL", "WebDAV 目录地址", "https://dav.example.com/backups/", "url"], ["DAV_USER", "用户名", "WebDAV 账户"], ["DAV_PASSWORD", "应用密码", "输入 WebDAV 密码", "password"]],
  },
};
// Known OpenAI-compatible bases. Unknown providers (including Pipio) use custom.
const aiPresets = {
  openai: { label: "OpenAI", base: "https://api.openai.com/v1" },
  deepseek: { label: "DeepSeek", base: "https://api.deepseek.com/v1" },
  openrouter: { label: "OpenRouter", base: "https://openrouter.ai/api/v1" },
  custom: { label: "自定义 OpenAI 兼容服务", base: "" },
};
const normalizedBase = value => (value || "").trim().replace(/\/+$/, "");
const presetFor = base => Object.entries(aiPresets).find(([id, p]) => id !== "custom" && p.base === normalizedBase(base))?.[0] || "custom";
function createAIModelPicker(form) {
  const picker = form.querySelector("#ai-model-picker"), search = form.querySelector("#ai-model-search"),
    list = form.querySelector("#ai-model-options"), count = form.querySelector("#ai-model-count"),
    matches = form.querySelector("#ai-model-match-count"), model = form.elements.AI_MODEL;
  let models = [];
  function render() {
    const query = search.value.trim().toLowerCase();
    const shown = models.filter(id => id.toLowerCase().includes(query));
    list.replaceChildren(...shown.map(id => {
      const option = document.createElement("option");
      option.value = option.textContent = id;
      option.title = id;
      return option;
    }));
    // This search is independent of AI_MODEL. An existing/manual model name
    // must never silently filter out the other choices returned by the API.
    list.selectedIndex = shown.indexOf(model.value);
    list.disabled = !shown.length;
    matches.textContent = shown.length ? `显示 ${shown.length} / ${models.length} 个模型；选择后仍需保存设置。` :
      "没有匹配的模型；可清空搜索查看全部，或在模型名称中手动输入。";
  }
  const clear = () => {
    models = [];
    list.replaceChildren();
    search.value = "";
    count.textContent = "0";
    matches.textContent = "";
    picker.open = false;
    picker.hidden = true;
  };
  search.oninput = render;
  picker.addEventListener("keydown", event => {
    // Search/selection confirmation must not trigger the parent form's
    // implicit submit (which would save integration credentials/settings).
    if (event.key === "Enter" && (event.target === search || event.target === list)) event.preventDefault();
  });
  list.onchange = () => {
    if (form.busy || !models.includes(list.value)) return;
    model.value = list.value;
    model.dispatchEvent(new Event("input", {bubbles:true}));
  };
  return {clear, set(values) {
    clear();
    models = [...new Set((Array.isArray(values) ? values.slice(0, 1000) : []).filter(id =>
      typeof id === "string" && id.length > 0 && id.length <= 2048 && id.trim() === id &&
      !/[\u0000-\u001f\u007f-\u009f]/.test(id)))];
    if (models.length) {
      count.textContent = String(models.length);
      picker.hidden = false;
      picker.open = true;
      render();
    }
    return models.length;
  }};
}
async function loadAIIntegration() {
  const panel = $("#ai-config");
  if (!panel || !hasPermission(SUPERUSER)) return;
  panel.innerHTML = '<p role="status">正在读取 AI 配置…</p>';
  try {
    const reply = await api("integrations");
    if (panel.isConnected) paintAIIntegration(panel, reply.ai || {});
  } catch (err) {
    if (panel.isConnected) panel.innerHTML = `<p class="error" role="alert">${esc(err.message)}</p>${btn("重新加载 AI 配置", "loadAI")}`;
  }
}
function validAITimeout(seconds) {
  return aiInteger(seconds, 15, 300);
}
function paintAIIntegration(panel, saved) {
  const timeout = validAITimeout(saved.AI_TIMEOUT_SECONDS) ? saved.AI_TIMEOUT_SECONDS : 90;
  const base = saved.AI_BASE_URL || "", enabled = saved.AI_ENABLED ?? state.services.ai;
  const ready = enabled && base && saved.AI_MODEL && saved.has_secret;
  const savedStatus = ready ? "已启用" : enabled ? "配置不完整" : "未启用";
  const badge = panel.closest(".ai-card").querySelector(".ai-card-status");
  badge.textContent = savedStatus;
  badge.className = "ai-card-status badge " + (ready ? "" : enabled ? "warn" : "gray");
  panel.innerHTML = `<form id="ai-integration" autocomplete="off">
    <div class="ai-heading"><label class="ai-enable"><span><b>启用 AI 审计</b><small>关闭仅暂停审计，保留同一地址的配置与密钥。</small></span>
      <input type="checkbox" role="switch" name="AI_ENABLED" ${enabled ? "checked" : ""}></label></div>
    <div class="ai-options">
      <label><span>服务预设</span><select id="ai-provider">${options(Object.fromEntries(Object.entries(aiPresets).map(([id, p]) => [id, p.label])), presetFor(base))}</select><small>支持 OpenAI、DeepSeek、OpenRouter 及自定义兼容服务（含 Pipio）。</small></label>
      <label><span>OpenAI 兼容 Base URL</span><input type="url" name="AI_BASE_URL" value="${esc(base)}" placeholder="https://api.example.com/v1" maxlength="2048" spellcheck="false" autocomplete="off"><small>仅允许 HTTPS 公网地址；自动追加 /chat/completions 或 /models。</small></label>
      <label><span>模型名称</span><input name="AI_MODEL" value="${esc(saved.AI_MODEL)}" placeholder="手动输入或从下方已读取列表选择" maxlength="2048" spellcheck="false" autocomplete="off"><small>可手动输入；读取后在下方完整列表中选择，不受当前名称过滤。</small></label>
      <label><span class="ai-key-title">API Key <span id="ai-key-badge" class="badge" ${saved.has_secret ? "" : "hidden"}>已配置</span></span><input type="password" name="AI_API_KEY" placeholder="${saved.has_secret ? "留空则保持现有 Key" : "输入服务商 API Key"}" maxlength="2048" spellcheck="false" autocomplete="new-password"><small id="ai-credential-hint"></small></label>
      <label><span>AI 等待超时（秒）</span><input type="number" name="AI_TIMEOUT_SECONDS" value="${timeout}" min="15" max="300" step="1" required><small>15–300 秒，默认 90 秒。仅用于连接测试、手动和自动审计的网络读写超时，不是总耗时上限，不影响读取模型列表。</small></label>
    </div>
    <label class="ai-enable"><span><b>流式接收模型回复</b><small>默认关闭。仅在服务兼容流式响应时开启。回复未完成时不会自动回退或重试；连接测试仍为同步等待，可能产生费用。</small></span>
      <input type="checkbox" role="switch" name="AI_STREAM" ${saved.AI_STREAM === true ? "checked" : ""}></label>
    <details id="ai-model-picker" class="ai-model-picker" hidden><summary>选择已读取模型（<span id="ai-model-count">0</span>）</summary>
      <label>搜索已读取模型<input id="ai-model-search" type="search" placeholder="留空显示全部模型" maxlength="2048" autocomplete="off"></label>
      <label>可用模型列表<select id="ai-model-options" size="6" aria-describedby="ai-model-match-count"></select></label>
      <small id="ai-model-match-count" aria-live="polite"></small>
      <small>鼠标或键盘选择会填入上方模型名称，不会自动保存或测试。列表只保留在当前页面；模型访问权限仍以连接测试结果为准。</small>
    </details>
    <label class="ai-prompt">系统提示词<textarea name="AI_SYSTEM_PROMPT" rows="5" maxlength="2000" placeholder="${esc(defaultAuditPrompt)}">${esc(saved.AI_SYSTEM_PROMPT)}</textarea><small>留空使用默认审计重点（如上占位提示）。内置安全提示始终保留，自定义内容仅作为附加指令。请勿填写密钥或敏感数据。</small></label>
    <details class="ai-prompt-default"><summary>查看完整默认审计重点</summary><p>${esc(defaultAuditPrompt)}</p></details>
    <div class="ai-actions"><button class="primary" value="save" ${state.demo ? "disabled" : ""}>${icon("save")}保存 AI 设置</button><button type="button" value="models" ${state.demo ? "disabled" : ""}>${icon("refresh")}读取模型列表</button><button type="button" value="test" ${state.demo ? "disabled" : ""}>${icon("play")}测试连接</button></div>
    <small>测试发送固定的简短提示，可能产生费用；读取模型不发送审计数据。两者均不会保存配置。</small>
    <div class="note" role="status" ${state.demo ? "" : "hidden"}>演示模式仅预览，请勿输入真实凭据。</div><p class="error" role="alert" hidden></p>
    </form>`;
  const f = panel.querySelector("form"), url = f.elements.AI_BASE_URL, key = f.elements.AI_API_KEY, model = f.elements.AI_MODEL;
  const provider = f.querySelector("#ai-provider"), hint = f.querySelector("#ai-credential-hint");
  f.modelPicker = createAIModelPicker(f);
  const credentialHint = () => {
    const keep = saved.has_secret && normalizedBase(url.value) === normalizedBase(base);
    key.placeholder = keep ? "留空则保持现有 Key" : "输入服务商 API Key";
    f.querySelector("#ai-key-badge").hidden = !keep;
    hint.textContent = keep ? "地址未变时，密钥留空保留原值。" : saved.has_secret ?
      "地址已变更，必须重新输入密钥才能启用或测试；保存为禁用且留空将移除旧密钥。" : "密钥仅写入主控配置文件，不会在页面回显。";
  };
  credentialHint();
  const clearStatus = () => {
    f.querySelector(".error").hidden = true;
    if (!state.demo) f.querySelector('[role="status"]').hidden = true;
  };
  let lastBase = normalizedBase(url.value);
  function baseChanged() {
    if (normalizedBase(url.value) !== lastBase) {
      key.value = "";
      f.modelPicker.clear();
      lastBase = normalizedBase(url.value);
    }
    credentialHint();
    clearStatus();
  }
  provider.onchange = () => {
    if (provider.value === "custom") return;
    const next = aiPresets[provider.value].base;
    if (normalizedBase(url.value) !== next) model.value = "";
    url.value = next;
    baseChanged();
  };
  url.oninput = () => { provider.value = presetFor(url.value); baseChanged(); };
  key.oninput = () => f.modelPicker.clear();
  f.oninput = clearStatus;
  f.querySelectorAll('button[type="button"]').forEach(button => {
    button.onclick = () => updateAIIntegration(f, button, Object.fromEntries(new FormData(f)));
  });
}
async function updateAIIntegration(f, button, fields) {
  if (state.demo || f.busy) return;
  const action = button.value || "save", old = button.innerHTML;
  fields.AI_ENABLED = f.elements.AI_ENABLED.checked;
  const inputs = [...f.elements].filter(el => !el.disabled), status = f.querySelector('[role="status"]'), error = f.querySelector(".error");
  if (action === "models") {
    delete fields.AI_MODEL;
    delete fields.AI_TIMEOUT_SECONDS;
    delete fields.AI_STREAM;
  } else {
    const timeout = f.elements.AI_TIMEOUT_SECONDS;
    if (!validAITimeout(timeout.valueAsNumber)) {
      status.hidden = true;
      error.textContent = "AI 网络读写超时须为 15–300 秒的整数。";
      error.hidden = false;
      timeout.focus();
      return;
    }
    fields.AI_TIMEOUT_SECONDS = timeout.valueAsNumber;
    fields.AI_STREAM = f.elements.AI_STREAM.checked;
  }
  if (action !== "save") delete fields.AI_SYSTEM_PROMPT;
  f.busy = true;
  if (action === "models") f.modelPicker.clear();
  inputs.forEach(el => el.disabled = true);
  button.textContent = { models: "获取中…", test: "测试中…", save: "保存中…" }[action];
  error.hidden = status.hidden = true;
  try {
    const reply = await api("integrations", { service: "ai", action, fields });
    if (!f.isConnected) return;
    if (action === "models") {
      const count = f.modelPicker.set(reply.models);
      status.textContent = count ? `已获取 ${count} 个模型，已展开“选择已读取模型”完整列表；可搜索或手动输入。未保存修改。` : "未返回可用模型，请手动输入模型名称。";
    } else if (action === "test") {
      status.textContent = reply.message + " 测试不会保存修改。";
    } else {
      state.services.ai = reply.enabled;
      const panel = f.parentElement;
      f.elements.AI_API_KEY.value = "";
      let saved;
      try {
        saved = (await api("integrations")).ai;
      } catch {
        if (panel.isConnected) panel.innerHTML = `<p class="note" role="status">配置已保存，但无法重新读取。请重新加载。</p>${btn("重新加载 AI 配置", "loadAI")}`;
        return;
      }
      if (!panel.isConnected) return;
      paintAIIntegration(panel, saved || {});
      const message = panel.querySelector('[role="status"]');
      message.textContent = reply.enabled ? "配置已保存，AI 审计已启用。" : "配置已保存，AI 审计已禁用。";
      message.hidden = false;
      return;
    }
    status.hidden = false;
  } catch (err) {
    if (f.isConnected) { error.textContent = err.message; error.hidden = false; }
  } finally {
    f.busy = false;
    inputs.forEach(el => el.disabled = false);
    button.innerHTML = old;
  }
}
async function editIntegration(id) {
  const info = integrations[id], saved = (await api("integrations"))[id];
  if (!state || page !== "settings" || modal.open) return;
  const inputs = info.fields.map(([key, title, hint, type = "text"]) => {
    const secret = type === "password", keep = secret && saved.has_secret;
    return `<label>${title}<input type="${type}" name="${key}" autocomplete="${secret ? "new-password" : "off"}" spellcheck="false" maxlength="2048" ${keep ? "" : "required"} value="${secret ? "" : esc(saved[key])}" placeholder="${keep ? "已保存，留空保留" : hint}"></label>`;
  }).join("");
  show(`<h2>${info.title}</h2><p>${info.guide}</p>
    <form id="integration" data-service="${id}" autocomplete="off">${inputs}
    ${id === "tg" ? `<label>通知话术<select name="TG_TONE">${options({cat:"猫娘女仆 · 克制提醒",plain:"标准运维通知"},saved.TG_TONE || "cat")}</select><small>不会改变风险等级、证据、告警阈值或处置结果；更改话术不清空待发送通知。</small></label>` : ""}
    ${saved.has_secret ? "<small>更改服务地址或账户时，须重新输入密钥或密码。</small>" : ""}
    <small>${info.note}</small><div class="note" role="status" ${state.demo ? "" : "hidden"}>演示模式仅预览，请勿输入真实凭据。</div>
    <div class="integration-actions">
      <button class="primary" value="save" ${state.demo ? "disabled" : ""}>保存配置</button>
      <button value="test" ${state.demo ? "disabled" : ""}>${id === "dav" ? "测试目录（只读）" : "测试连接"}</button>
      ${id === "dav" ? `<button value="verify" ${state.demo ? "disabled" : ""}>验证写入与回读</button>` : ""}
      ${saved.has_secret ? '<button type="button" class="danger" data-action="disableIntegration" data-id="'+id+'">禁用</button>' : ""}
    </div></form>`);
  const f = $("#integration");
  f.oninput = () => {
    $("#modal .error").hidden = true;
    if (!state.demo) f.querySelector('[role="status"]').hidden = true;
  };
}
function davVerificationResult({verified, cleanup, object, message}) {
  const outcome = verified ? "写入与回读验证通过。" : "写入与回读验证未通过。";
  let detail = "警告：清理状态未知，请核对远端目录。";
  if (cleanup === "removed") detail = "测试文件已删除。";
  if (cleanup === "not_needed") detail = "无需清理测试文件。";
  if (cleanup === "pending") detail = `警告：测试文件待清理，请在远端核对后手动删除：\n${object}`;
  return [outcome, detail, message, "本次验证未保存配置。"].join("\n");
}
async function updateIntegration(f, button, fields) {
  if (state.demo || f.busy || button.disabled || !modal.open || !f.isConnected) return;
  const service = f.dataset.service, action = button.value || "save";
  const verify = action === "verify";
  if (verify && (service !== "dav" || !window.confirm(`确认写入并回读 WebDAV 测试文件？\n\n${davVerifyNotice}`))) return;
  const controls = [...f.elements].filter(el => !el.disabled);
  const old = button.textContent;
  f.busy = true;
  controls.forEach(el => el.disabled = true);
  button.textContent = verify ? "验证中…" : action === "test" ? "测试中…" : "保存中…";
  $("#modal .error").hidden = true;
  const result = f.querySelector('[role="status"]');
  if (result) result.hidden = true;
  try {
    const confirm = verify ? "verify-dav" : action === "disable" ? service : undefined;
    const reply = await api("integrations", { service, action, fields, confirm });
    if (action === "test" || verify) {
      if (!modal.open || !f.isConnected) return;
      result.classList.toggle("warn", verify && (!reply.verified || reply.cleanup === "pending"));
      result.textContent = verify ? davVerificationResult(reply) : reply.message + " 测试不会保存修改。";
      result.hidden = false;
      result.scrollIntoView({block:"nearest"});
    } else {
      if (f.isConnected) modal.close();
      await refresh();
      toast(integrations[service].title + (reply.enabled ? "已保存" : "已禁用"));
    }
  } catch (err) {
    if (modal.open && f.isConnected) failure(err);
  } finally {
    f.busy = false;
    controls.forEach(el => el.disabled = false);
    button.textContent = old;
  }
}

const alertKinds = {
  cpu: "CPU 使用率", memory_pct: "内存使用率", disk: "磁盘使用率", processes: "进程数",
  tcp: "连接压力偏高", subnet_scan: "同网段定向端口探测线索", src_count: "来源 IP 分布异常", dst_count: "去向 IP 分布异常",
  mbps: "网络速率风险", rate_limit: "限速配置提醒", quota_pct: "套餐占用率", offline: "节点离线",
};
function policyPanel(c) {
  const modes = {0: "关闭告警", 1: "仅站内", 2: "站内 + Telegram"};
  return `<section class="card" id="alert-policy">${head("告警与通知")}
    <p>关闭告警仍采集指标，已有事件将标记为已停用。仅站内保留风险中心提醒，不发送 Telegram 消息。IP 分布按不同地址数量判断；同网段定向端口探测默认为仅站内风险线索，不自动封禁；CDN 网络线索不是白名单。限速提醒仅检查单网卡是否报告双向限速，不代表实际未限速。</p>
    <form id="policies"><div class="fields">${Object.entries(alertKinds).map(([kind, label]) =>
      `<label>${label}${["memory_pct", "src_count", "dst_count", "rate_limit"].includes(kind) ? "（默认关闭）" : kind === "subnet_scan" ? "（默认仅站内）" : ""}<select name="alert_${kind}">${options(modes, String(c["alert_"+kind]))}</select></label>`
    ).join("")}</div>
    <div class="row line"><small>${state.services.tg ? "Telegram 同时推送告警与恢复消息。" : "Telegram 尚未配置。可先保存策略，再由全权管理员配置机器人。"}</small><div class="spacer"></div><button class="primary">保存通知策略</button></div></form></section>`;
}
function restoreGuide() {
  showDetail("恢复备份", "在主控终端执行 · 会替换当前数据库", `
    <b>1 · 准备可信归档</b>
    <p>从 WebDAV 私有目录下载对应的 .dump 到主控受限目录，或使用 /var/backups/incus-audits 中的本地备份。请先核对来源、备份时间与可用空间。</p>
    <b>2 · 进入恢复向导</b>
    ${commandBox("sudo iaudit restore", "restore-cmd")}
    <p>按提示输入文件绝对路径。归档目录校验通过后输入 RESTORE，系统会停用 API，先备份现库，再以单个事务恢复并重启 API。请记下自动备份路径，必要时可用它回退。</p>
    <b>3 · 验证主控与被控</b>
    ${commandBox("sudo iaudit probe", "restore-probe")}
    <p>检查 HTTPS、数据库、最近上报和历史记录。换机请先停旧主控，在新机安装兼容版本并切换域名解析。管理员密码、域名和第三方凭据不在归档中，须单独配置。备份后新绑定或换过令牌的被控需要重新绑定。</p>`, {readOnly: true});
}
function manageStorage() {
  showDetail("历史数据管理", "只清理主控数据库，不操作被控或远端备份。", `
    <div id="storage-size">正在计算数据库占用…</div>
    <form id="preview-storage">
      <label>被控节点<select name="node"><option value="0">全部节点（含已撤销）</option>${state.nodes.map(n => `<option value="${n.id}">#${n.id} · ${esc(n.name)}</option>`).join("")}</select></label>
      <div class="storage-range"><label>起始时间（含）<input type="datetime-local" name="start"></label><label>结束时间（不含）<input type="datetime-local" name="end"></label></div>
      <small>按浏览器本地时间。留空表示最早至预览时。只清理完整覆盖的小时趋势、按结束时间匹配的已结束事件、按记录时间匹配的采样和报告。已完成的自动处置记录按完成时间匹配；旧版无节点编号的报告仅在选择全部节点时清理。</small>
      <p class="note">清理会重置所选节点的实时自动处置观察窗口，并取消尚未下发的自动封禁请求；不会删除 Incus 快照，也不会自动解封容器。</p>
      <button>预览清理范围</button>
    </form>
    <div id="storage-result" aria-live="polite"></div>`);
  const form = $("#preview-storage"), result = $("#storage-result");
  let sequence = 0;
  form.oninput = () => {
    sequence++;
    result.replaceChildren();
    $("#modal .error").hidden = true;
  };
  form.onsubmit = async e => {
    e.preventDefault();
    e.stopPropagation();
    const id = ++sequence;
    const {node, start, end} = Object.fromEntries(new FormData(form));
    const scope = {node:+node, start:start ? new Date(start).getTime()/1000 : 0, end:end ? new Date(end).getTime()/1000 : null};
    result.textContent = "正在统计…";
    $("#modal .error").hidden = true;
    try {
      if (!hasPermission("data")) throw permissionDenied();
      const data = await api("storage",scope);
      if (id !== sequence || !result.isConnected) return;
      scope.end = data.end;
      const {counts} = data;
      const total = Object.values(counts).reduce((a,b) => a+b,0);
      $("#storage-size").innerHTML = `<b>数据库总占用 · ${bytes(data.size)}</b><small>包含索引和可复用空间，逻辑删除后文件不一定立即缩小。</small>`;
      result.innerHTML = `<b>${esc(form.elements.node.selectedOptions[0].text)} · 匹配 ${unit(total)} 条</b>
        <small>${scope.start ? date(scope.start) : "最早"} 至 ${date(scope.end)}（不含）</small>
        <div class="host-grid">${Object.entries({samples:"实例采样明细",host_samples:"宿主机资源采样",pool_samples:"存储池容量采样",hourly:"小时趋势",events:"已结束事件",reports:"审计报告",abuse_cases:"已结束处置与抑制记录"}).map(([k,label]) => `<div><small>${label}</small><b>${unit(counts[k])}</b></div>`).join("")}</div>
        ${total ? `<p>匹配记录：${date(data.first)} 至 ${date(data.last)}。保留节点、最新快照、活动告警、操作日志和系统配置。删除不可撤销，建议先备份。</p>
        <form id="purge"><label>输入「清除历史」确认<input required name="confirm" autocomplete="off" pattern="清除历史"></label><button class="danger">永久清除 ${unit(total)} 条</button></form>` : "<small>此范围没有可清理的历史记录。</small>"}`;
      if (total) $("#purge").preview = {...scope, counts};
    } catch (err) {
      if (id === sequence && result.isConnected) result.textContent = err.message;
    }
  };
  form.requestSubmit();
}
function systemSettings(c) {
  return policyPanel(c) + `<section class="card">${head("告警阈值与备份设置")}<form id="config" novalidate><div class="fields">${Object.entries(systemFields)
    .map(([k, [label, min, max]]) => `<label>${label}<input type="number" required name="${k}" value="${esc(c[k])}" min="${min}" max="${max}" step="1"></label>`).join("")}
    </div><div class="row line"><p>套餐占用取可识别的 CPU、单网卡上下行配额占用中的最大值。</p><div class="spacer"></div><button class="primary">保存设置</button></div></form></section>`;
}
function settingsPayload(formId, draft) {
  const rules = formId === "config" ? Object.entries(systemFields) :
    Object.entries(alertKinds).map(([key, label]) => ["alert_" + key, [label, 0, 2]]);
  return Object.fromEntries(rules.map(([key, [label, min, max]]) => {
    const raw = draft[key], value = Number(raw);
    if (typeof raw !== "string" || !raw.trim() || !Number.isSafeInteger(value) || value < min || value > max)
      throw Error(`${label}：请输入 ${min}–${max} 之间的整数。`);
    return [key, value];
  }));
}
function telegramCount(value) {
  return Number.isSafeInteger(value) && value >= 0 ? unit(value) : "未记录";
}
function integrationSettings(c) {
  return `<section class="card ai-card"><div class="ai-card-header row"><h2>OpenAI 兼容审计</h2><div class="spacer"></div><span class="ai-card-status badge gray">读取中</span>${icon("audit", 21)}</div><div id="ai-config"></div></section>
    <section class="card">${head("外部服务")}<div class="list">${Object.entries(integrations).map(([id, info]) =>
      `<div class="line row service-row"><div><b>${info.title}</b><small>${info.summary}</small>${id === "tg" ? `<small>待发送 ${unit(state.tg_queue?.pending)} · 累计过期未送达 ${telegramCount(c.tg_expired_count)} · 累计静音清理 ${telegramCount(c.tg_suppressed_count)}${state.tg_queue?.oldest ? " · 最早 " + date(state.tg_queue.oldest) : ""}</small>` : ""}</div><div class="spacer"></div>${tag(state.services[id] ? "已配置" : "未配置", state.services[id] ? "" : "gray")}${btn(state.services[id] ? "编辑" : "配置", "integration", id)}</div>`
    ).join("")}</div></section>
    ${telegramSettings(c)}`;
}
function telegramSettings(c) {
  if (!state.services.tg || state.demo) return "";
  const time = value => Number.isInteger(value) && value >= 0 && value <= 1439
    ? `${String(Math.floor(value / 60)).padStart(2,"0")}:${String(value % 60).padStart(2,"0")}` : "";
  const prefs = state.telegram_notifications;
  return `${prefs ? `<section class="card">${head("Telegram 通知设置")}
    <form id="telegram-notifications"><div class="fields">
    <label>Incus 存储池用量阈值（%，0 关闭）<input type="number" name="pool_threshold" required min="0" max="100" step="1" value="${esc(prefs.pool_threshold)}"><small>按单池当前有效用量提醒；持续超限不重复，降至阈值以下后重新触发。</small></label>
    <label class="remote-backup-consent"><input type="checkbox" name="backup_results" ${prefs.backup_results ? "checked" : ""}><span>推送容器备份结果及归档提醒<br><small>含手动读取业务目录时的容量预警与回读异常。不发送备份文件、对象名或凭据。</small></span></label>
    <label>IANA 时区<input name="timezone" required maxlength="128" value="${esc(prefs.timezone)}" placeholder="例如 Asia/Shanghai"><small>夜间静默使用本地时间，自动处理夏令时。摘要仍按 UTC 调度。</small></label>
    <label>静默开始<input type="time" name="quiet_start" value="${time(prefs.quiet_start)}"></label>
    <label>静默结束<input type="time" name="quiet_end" value="${time(prefs.quiet_end)}"></label></div>
    <div class="row line"><small>支持跨午夜；起止均留空关闭。夜间普通推送无声送达，自动封禁结果及备份失败或结果未确认仍正常推送。手动 /mute 优先。</small><div class="spacer"></div><button class="primary">保存 Telegram 通知设置</button></div></form></section>` : ""}
    ${Object.hasOwn(c,"tg_digest_daily") ? `<section class="card">${head("Telegram 定时值班摘要")}
    <form id="telegram-schedule"><div class="fields"><label>日报（UTC，留空关闭）<input type="time" name="tg_digest_daily" value="${time(c.tg_digest_daily)}"></label>
    <label>周报（每周一 UTC，留空关闭）<input type="time" name="tg_digest_weekly" value="${time(c.tg_digest_weekly)}"></label></div>
    <div class="row line"><small>仅发送风险、在线及处置数量，不含实例和 IP。手动 /mute 或主控长时间离线时跳过，不补发。</small><div class="spacer"></div><button class="primary">保存摘要设置</button></div></form></section>` : ""}`;
}
function telegramMinute(text) {
  return text ? text.split(":").reduce((h,m) => +h * 60 + +m) : -1;
}
function dataSettings(c) {
  const canBackup = hasPermission("backup"), canManageData = hasPermission("data");
  if (!canBackup && !canManageData) return "";
  return `<section class="card">${head("数据管理")}
    ${canBackup ? `<div class="row line"><div><b>上传一致性快照</b><small>上次成功：${c.backup_ts ? date(c.backup_ts) : "暂无记录"}</small>${state.services.dav ? "" : '<small>尚未配置 WebDAV，需由全权管理员配置。</small>'}</div><div class="spacer"></div>${state.services.dav ? btn("立即备份", "backup") : btn("配置 WebDAV", "integration", "dav")}</div>
      <div class="row line"><div><b>恢复数据库</b><small>本地备份与 WebDAV 归档的恢复步骤、换机与回退。</small></div><div class="spacer"></div>${btn("恢复指引", "restoreGuide")}</div>` : ""}
    ${canManageData ? `<div class="row line"><div><b>数据与清理</b><small>独立查看主控库占用、预览清理范围与设置保留策略。</small></div><div class="spacer"></div>${btn("查看与清理", "purge")}</div>` : ""}</section>`;
}
function settings() {
  const c = state.settings, full = hasPermission(SUPERUSER);
  return title("调整显示偏好；系统、数据和外部服务操作按账号权限开放。") +
    `<section class="card preferences"><label class="row"><b>深色模式</b><input type="checkbox" role="switch" id="night" ${document.documentElement.dataset.theme === "dark" ? "checked" : ""}></label><label class="row"><div><b>自动刷新</b><small>每 5 秒更新页面，不改变节点采样周期</small></div><input type="checkbox" role="switch" id="auto" ${localStorage.pause === "yes" ? "" : "checked"}></label></section>` +
    (full ? `<section class="card row administrator-toolbar"><div><h2>管理员账号</h2><small>添加、删除管理员，或编辑权限和重置密码。</small></div><div class="spacer"></div>${btn("管理账号", "administrators", "", "primary")}</section>` : "") +
    (full ? `<section class="card row management-actions"><div><h2>系统健康中心</h2><small>主控、数据库、队列、GeoDB、集成配置与归档状态的只读检查。</small></div><div class="spacer"></div>${btn("查看健康快照", "systemHealth")}</section>` : "") +
    (hasPermission("backup") ? `<section class="card row management-actions"><div><h2>容器备份任务历史</h2><small>与审计数据库备份分开；查询不执行备份或恢复。</small></div><div class="spacer"></div>${btn("计划备份", "backupPlans")}${btn("查看任务历史", "backupHistory")}</section>` : "") +
    (hasPermission("settings") ? systemSettings(c) : "") +
    (full ? integrationSettings(c) : "") + dataSettings(c) +
    `<section class="card"><div class="row operations-toolbar"><h2>最近操作</h2><div class="spacer"></div>${btn("统一操作记录", "operations")}</div>${state.logs.map((r) => `<div class="line row"><small>${date(r.ts)}</small>${esc(r.action)}</div>`).join("") || empty("暂无操作记录")}</section>`;
}


const operationActions = new Map([
  ["rebind", "重新绑定节点"], ["pair", "生成配对码"], ["pair/cancel", "取消配对码"],
  ["node/rename", "重命名节点"], ["node/interval", "修改采集周期"], ["node/revoke", "撤销节点"],
  ["node/order", "调整节点顺序"],
  ["tg/ack", "Telegram 确认已阅"], ["tg/mute", "Telegram 暂停推送"], ["tg/unmute", "Telegram 恢复推送"],
  ["telegram/schedule", "调整 Telegram 值班摘要计划"],
  ["control/auto_ban", "自动封禁任务"],
  ["maintenance", "修改维护暂停"], ["instance-meta", "编辑实例标签与备注"], ["abuse/policy", "修改自动处置策略"],
  ["control/ban", "请求封禁"], ["control/unban", "请求解封"], ["backup/request", "请求容器备份"],
  ["backup/archive/request", "请求读取归档目录或回读校验"],
  ["backup/scheduled", "计划自动触发容器备份"], ["backup/schedule", "配置计划备份"], ["restore/request", "请求恢复到新实例"],
  ["inspection", "请求进程取证"], ["ack", "确认事件"], ["settings", "修改系统设置"],
  ["purge", "清理数据"], ["integrations", "操作外部服务配置"],
  ["data/clean", "清理主控历史"], ["data/policy", "修改数据保留策略"], ["data/downsample/save", "修改历史降采样策略"],
  ["administrators/create", "添加管理员"], ["administrators/update", "修改管理员"], ["administrators/delete", "删除管理员"],
  ["audit", "请求 AI 审计"], ["backup", "备份主控"], ["root/passwd", "重置主控管理员密码"],
]);
const operationOutcomes = new Map([
  ["applied", ["已应用", ""]], ["queued", ["已排队", "warn"]],
  ["failed", ["请求失败", "red"]], ["rejected", ["已拒绝", "red"]],
]);
const operationJobStatuses = new Map([
  ["pending", ["待下发", "warn"]], ["delivered", ["已交付 · 等待回执", "warn"]],
  ["sent", ["已交付 · 等待回执", "warn"]], ["claimed", ["已领取", "warn"]],
  ["succeeded", ["执行成功", ""]], ["failed", ["执行失败", "red"]],
  ["expired", ["已过期", "warn"]], ["cancelled", ["已取消", "gray"]],
  ["uncertain", ["结果不确定", "warn"]], ["unknown", ["未知状态", "warn"]],
]);
const operationValue = value => value == null || value === "" ? "—" : esc(value);
const operationTime = value => value === 0 ? "—" : Number.isFinite(value) ? esc(date(value)) : operationValue(value);
const operationBadge = (labels, value) => value == null || value === "" ? "—" : tag(...(labels.get(value) || [value, "gray"]));
function operationSchedule(record) {
  if (record.action !== "backup/scheduled") return "";
  const source = record.schedule;
  const uuid = value => typeof value === "string" && /^[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}$/i.test(value);
  if (!source || !uuid(source.plan) || !uuid(source.uuid) || !Number.isSafeInteger(source.slot) || source.slot < 0 || source.slot > 253402300799)
    return '<small>计划来源信息未提供或不完整；不能推断触发计划。</small>';
  return `<small>来源计划：${esc(source.plan)}</small><small>绑定实例 UUID：${esc(source.uuid)}</small>
    <small>触发时段 UTC：${esc(new Date(source.slot * 1000).toISOString().replace(".000Z", "Z"))}</small>`;
}
function operationTable(records) {
  if (!records.length) return empty("暂无统一操作记录");
  return `<div class="scroll" tabindex="0" role="region" aria-label="操作记录表格，可横向滚动"><table class="operations-table">
    <thead><tr><th scope="col">提交时间 / 记录</th><th scope="col">操作者</th><th scope="col">操作</th><th scope="col">节点 / 目标</th><th scope="col">请求结果</th><th scope="col">Agent 作业现态</th><th scope="col">完成时间</th></tr></thead>
    <tbody>${records.map(r => {
      const action = operationActions.get(r.action);
      const jobHint = r.status === "expired" ? "过期不代表未执行，请核对实际结果。" :
        ["uncertain", "unknown"].includes(r.status) ? "请在节点上人工核对。" : "";
      return `<tr><td>${operationTime(r.ts)}${r.id != null ? `<small>记录 #${esc(r.id)}</small>` : ""}</td>
        <td>${operationValue(r.actor)}</td><td>${action ? `${esc(action)}<small>${esc(r.action)}</small>` : operationValue(r.action)}${operationSchedule(r)}</td>
        <td>${operationValue(r.node_name || (r.node == null ? null : "#" + r.node))}${r.target != null ? `<small>目标：${operationValue(r.target)}</small>` : ""}</td>
        <td>${operationBadge(operationOutcomes, r.outcome)}</td>
        <td>${operationBadge(operationJobStatuses, r.status)}${jobHint ? `<small>${esc(jobHint)}</small>` : ""}${r.job != null ? `<small>作业：${operationValue(r.job)}</small>` : ""}</td>
        <td>${operationTime(r.finished)}</td></tr>`;
    }).join("")}</tbody></table></div>`;
}
async function loadOperations() {
  if (!hasPermission(SUPERUSER)) return;
  if (!$("#operation-records")) {
    showDetail("统一操作记录", "请求结果与 Agent 作业现态独立显示；排队、下发或领取不代表执行成功。",
      `${btn(icon("refresh", 15) + " 刷新记录", "operations")}<small>统一操作记录按主控数据保留策略独立保留，此处最多显示最近 100 条；计划删除不删除操作记录。操作者列为当次记录的账号，计划来源为历史标识，不代表计划目前仍启用或存在。</small><div id="operation-records"></div>`, {readOnly: true});
  }
  const panel = $("#operation-records"), button = $("#modal [data-action=operations]");
  const active = () => modal.open && panel.isConnected && hasPermission(SUPERUSER);
  button.disabled = true;
  $("#modal .error").hidden = true;
  panel.innerHTML = '<p role="status">正在读取操作记录…</p>';
  try {
    const reply = await api("operations");
    if (!active()) return;
    if (!Array.isArray(reply?.operations)) throw Error("主控未返回有效的操作记录列表。");
    panel.innerHTML = operationTable(reply.operations);
  } catch (err) {
    if (active()) {
      panel.replaceChildren();
      failure(err);
    }
  } finally {
    button.disabled = false;
  }
}

const lastSuperuser = (listing, account) => account?.superuser === true &&
  !listing.administrators.some(a => a.superuser === true && a.username !== account.username);
function paintAdministrators(listing, notice = "") {
  const labels = new Map(listing.permissions.map(({id, label}) => [id, label]));
  show(`<div id="administrator-list"><div class="row administrator-toolbar"><h2>管理员账号</h2><div class="spacer"></div>${btn("添加管理员", "createAdministrator", "", "primary")}</div>
    <p>所有账号均可查看监控。全权管理员可使用全部功能并管理其他账号。</p>
    ${notice ? `<p class="note" role="status">${esc(notice)}</p>` : ""}
    <div class="list">${listing.administrators.map(a => `<div class="line row administrator-row">
      <div class="administrator-name"><b>${esc(a.username)}</b>${a.username === state.administrator.username ? tag("当前账号", "gray") : ""}
      <small>${a.superuser ? "全权管理员" : a.permissions.length ? esc(a.permissions.map(id => labels.get(id) || id).join("、")) : "监控只读"}</small></div>
      <div class="row administrator-actions">${btn("编辑", "editAdministrator", a.username)}${lastSuperuser(listing, a) ?
        '<button type="button" class="danger" disabled title="必须保留至少一个全权管理员">删除</button>' : btn("删除", "deleteAdministrator", a.username, "danger")}</div>
    </div>`).join("") || empty("暂无管理员")}</div>
    <small>必须保留至少一个全权管理员。修改权限、重置密码或删除账号会使受影响账号的已有会话失效。</small></div>`);
  $("#administrator-list").listing = listing;
}
async function loadAdministrators() {
  show('<div id="administrator-loading"><h2>管理员账号</h2><p role="status">正在读取账号列表…</p></div>');
  const panel = $("#administrator-loading");
  try {
    const listing = await api("administrators");
    if (modal.open && panel.isConnected && hasPermission(SUPERUSER)) paintAdministrators(listing);
  } catch (err) {
    if (modal.open && panel.isConnected) {
      panel.innerHTML = `<h2>管理员账号</h2>${btn("重试", "administrators")}`;
      failure(err);
    }
  }
}
function editAdministrator(action, username) {
  const listing = $("#administrator-list")?.listing;
  if (!listing) return;
  const account = listing.administrators.find(a => a.username === username), create = action === "create";
  if (!account && !create) return;
  const current = account?.username === state.administrator.username;
  const onlyFull = lastSuperuser(listing, account);
  if (action === "delete") {
    if (onlyFull) return;
    show(`<h2>删除管理员</h2><p>确定删除 <b>${esc(account.username)}</b>？此操作无法撤销，其已有会话将立即失效。</p>
      ${current ? '<p class="note">这是当前登录的账号。删除后，你将需要使用其他账号登录。</p>' : ""}
      <form id="administrator-form"><div class="row administrator-actions">${btn("返回列表", "administrators")}<button type="submit" class="danger">确认删除</button></div></form>`);
  } else {
    const granted = new Set(account?.permissions || []);
    show(`<h2>${create ? "添加管理员" : "编辑管理员"}</h2><form id="administrator-form">
      ${create ? '<label>用户名<input name="username" autocomplete="off" autocapitalize="none" spellcheck="false" required pattern="[A-Za-z0-9][A-Za-z0-9_.\\-]{0,31}" maxlength="32" placeholder="例如：operator"></label><small>1–32 个字母、数字、点、连字符或下划线，以字母或数字开头。不区分大小写。</small>' : `<p>账号：<b>${esc(account.username)}</b></p>`}
      <label class="row administrator-checkbox"><input name="superuser" type="checkbox" ${account?.superuser ? "checked" : ""} ${onlyFull ? "disabled" : ""}>全权管理员</label>
      ${onlyFull ? '<small>这是唯一的全权管理员，不能取消全权权限。</small>' : ""}
      <fieldset class="administrator-permissions" ${account?.superuser ? "disabled" : ""}><legend>指定权限（全权管理员自动获得全部权限）</legend>
      ${listing.permissions.map(({id, label}) => `<label class="row administrator-checkbox"><input name="permission" type="checkbox" value="${esc(id)}" ${granted.has(id) ? "checked" : ""}>${esc(label)}</label>`).join("")}</fieldset>
      <label>${create ? "初始密码" : "新密码（可选）"}<input name="password" type="password" autocomplete="new-password" minlength="16" maxlength="1024" ${create ? "required" : 'placeholder="留空保留原密码"'}></label>
      <small>密码至少 16 个字符。${current ? "修改当前账号的权限或密码后需要重新登录。" : "修改权限或密码会使该账号的已有会话失效。"}</small>
      <div class="row administrator-actions">${btn("返回列表", "administrators")}<button type="submit" class="primary">${create ? "添加管理员" : "保存修改"}</button></div></form>`);
    const f = $("#administrator-form");
    f.elements.superuser.onchange = () => { f.querySelector("fieldset").disabled = f.elements.superuser.checked; };
  }
  const f = $("#administrator-form");
  f.changeAction = action;
  f.accountName = account?.username;
}
async function submitAdministrator(f) {
  if (f.busy) return;
  const submit = f.querySelector('button[type="submit"]'), back = f.querySelector('[data-action="administrators"]');
  const action = f.changeAction, username = f.accountName ?? f.elements.username.value.trim();
  const self = username === state.administrator.username;
  const payload = {action, username};
  if (action !== "delete") {
    payload.superuser = f.elements.superuser.checked;
    payload.permissions = new FormData(f).getAll("permission");
    if (action === "create" || f.elements.password.value !== "") payload.password = f.elements.password.value;
  }
  f.busy = submit.disabled = back.disabled = true;
  $("#modal .error").hidden = true;
  try {
    const listing = await api("administrators", payload);
    const notice = {create: "管理员已添加。", update: "管理员已更新。", delete: "管理员已删除。"}[action];
    if (self && state) {
      modal.close();
      await refresh();
      if (!state) $("#error").textContent = `${notice}当前会话已失效，请重新登录。`;
      else toast(notice);
    } else if (modal.open && f.isConnected && hasPermission(SUPERUSER)) {
      paintAdministrators(listing, notice);
    } else if (state) toast(notice);
  } catch (err) {
    if (state) failure(err);
  } finally {
    f.busy = submit.disabled = back.disabled = false;
  }
}
function form(name, title, body, submit, nodeSnapshot) {
  show(
    `<h2>${title}</h2><form id="${name}">${body}<button class="primary">${submit}</button></form>`,
  );
  if (nodeSnapshot) $(`#${name}`).nodeRevision = nodeSnapshot.revision;
}
function theme(dark) {
  document.documentElement.dataset.theme = dark ? "dark" : "light";
  $("#theme").innerHTML = icon(dark ? "sun" : "moon", 21);
}
theme(
  localStorage.theme
    ? localStorage.theme === "dark"
    : matchMedia("(prefers-color-scheme:dark)").matches,
);
$("#theme").onclick = () => {
  theme(document.documentElement.dataset.theme !== "dark");
  localStorage.theme = document.documentElement.dataset.theme;
  if ($("#night")) $("#night").checked = localStorage.theme === "dark";
};
$("#close").onclick = () => modal.close();
// Only opt-in read-only views close on a click that starts and ends on the backdrop.
const outsideModal = e => {
  const r = modal.getBoundingClientRect();
  return e.target === modal && (e.clientX < r.left || e.clientX >= r.right || e.clientY < r.top || e.clientY >= r.bottom);
};
modal.addEventListener("pointerdown", e => {
  detailBackdropDown = e.isPrimary && e.button === 0 && modal.hasAttribute("data-backdrop-dismiss") && outsideModal(e);
});
modal.addEventListener("pointercancel", () => { detailBackdropDown = false; });
modal.addEventListener("click", e => {
  if (e.detail > 0 && detailBackdropDown && modal.hasAttribute("data-backdrop-dismiss") && outsideModal(e)) modal.close();
  detailBackdropDown = false;
});
window.addEventListener("offline", () => $("#review")?.onAuditOffline?.());
modal.onclose = () => {
  if (modal.open) return; // Ignore a queued close event after another detail has opened.
  modal.removeAttribute("data-backdrop-dismiss");
  detailBackdropDown = false;
  if ($("#review")?.auditPending && state) toast("已停止查询。" + auditPendingHint());
  const staleForm = $("#modal form[inert]");
  $("#modal").replaceChildren();
  if (state && dashboardRequest?.view !== dashboardView && (staleForm || page === "agents" || page === "nodes")) refresh();
};
document.addEventListener("click", async (e) => {
  const b = e.target.closest("[data-action]");
  if (!b || b.disabled) return;
  if (b.matches("tr") && window.getSelection().toString()) return;
  const { action, id } = b.dataset;
  if (action === "riskAudit") { e.preventDefault(); e.stopPropagation(); }
  if (!state) return;
  const n = state.nodes.find((n) => n.id === +id);
  try {
    if (!hasPermission(actionPermissions[action])) throw permissionDenied();
    if (await dataViews.handleAction(action, b)) return;
    if (await backupViews.handleAction(action, b)) return;
    if (await managementViews.handleAction(action, id || "")) return;
    switch (action) {
      case "nodeOrder":
        editNodeOrder();
        return;
      case "moveNodeOrder":
        moveNodeOrder(b);
        return;
      case "instanceDisplay":
        editInstanceDisplay();
        return;
      case "resetInstanceDisplay": {
        const cleared = clearPreferences(preferenceStorage(), preferenceScope);
        instancePreferences = defaultPreferences();
        sort = instancePreferences.sort;
        descending = instancePreferences.descending;
        modal.close();
        render();
        toast(cleared ? "已恢复默认列表显示。" : "本次已恢复默认，但浏览器未能清除已保存的偏好。");
        return;
      }
      case "instanceBackupHistory": {
        const n = node(), r = n?.instances[+id];
        const identity = r && remoteBackupIdentity(n, r);
        if (!identity) throw Error("实例身份缺失或已变化，请刷新后重试。");
        await managementViews.openHistory({node:n.id, target:identity.target, uuid:identity.uuid});
        return;
      }
      case "logout":
        await api("logout", {});
        location.reload();
        return;
      case "operations":
        await loadOperations();
        return;
      case "administrators":
        await loadAdministrators();
        return;
      case "createAdministrator":
      case "editAdministrator":
      case "deleteAdministrator":
        editAdministrator({createAdministrator: "create", editAdministrator: "update", deleteAdministrator: "delete"}[action], id);
        return;
      case "policyPage":
        go("settings");
        $("#alert-policy").scrollIntoView({block: "start"});
        return;
      case "page":
        go(id);
        return;
      case "sort":
        if (!INSTANCE_SORT_KEYS.includes(id)) return;
        descending = sort === id ? !descending : true;
        sort = id;
        if (!persistInstancePreferences()) toast("排序已应用，但浏览器未能保存偏好。");
        $("#sort-bar").innerHTML = sortButtons();
        $(`#sort-bar [data-id="${id}"]`).focus({preventScroll: true});
        $("#instances").innerHTML = instances();
        return;
      case "toggleHostHistory":
        hostHistoryOpen = !hostHistoryOpen;
        if (!hostHistoryOpen) hostHistoryRequest = null;
        $("#host-history").innerHTML = hostHistoryControls();
        $("#host-history-toggle").focus({preventScroll:true});
        if (hostHistoryOpen) loadHostHistory();
        return;
      case "refreshHostHistory":
        await loadHostHistory();
        return;
      case "refreshPoolHistory":
        await loadPoolHistory();
        return;
      case "period":
        period = +id;
        render();
        return;
      case "selectHostHistory":
        if (!n) return;
        selected = n.id;
        query = filter = riskFilter = "";
        hostHistoryOpen = true;
        hostHistoryRequest = null;
        go("nodes");
        $("#host-history")?.scrollIntoView({block:"start"});
        return;
      case "select":
        selected = +id;
        query = filter = riskFilter = "";
        go("nodes");
        return;
      case "abusePolicy":
        if (n) editAbusePolicy(n);
        return;
      case "nodeMaintenance":
        if (n) editMaintenance(n);
        return;
      case "instanceMaintenance":
      case "instanceMeta": {
        const current = node(), r = current?.instances[+id];
        if (!r) return;
        if (action === "instanceMaintenance") editMaintenance(current, r);
        else editInstanceMeta(current, r);
        return;
      }
      case "history":
        eventHistory(+id);
        return;
      case "riskAudit":
        await openRiskAudit(id);
        return;
      case "detail":
        detail(+id);
        return;
      case "remoteBackup":
      case "refreshRemoteBackup": {
        const current = node(), r = current?.instances[+id];
        if (!r) return;
        if (action === "remoteBackup") confirmRemoteBackup(current, r);
        else await refreshRemoteBackup(b, remoteBackupIdentity(current, r));
        return;
      }
      case "containerControl":
        await confirmControl(JSON.parse(b.dataset.control));
        return;
      case "refreshControl": {
        const panel = $(".control-detail");
        const { i } = await currentControl(JSON.parse(b.dataset.control));
        if (modal.open && panel?.isConnected) detail(i);
        return;
      }
      case "review":
        review(id);
        return;
      case "auditHistory":
        if (b.isConnected) await openAuditHistory();
        return;
      case "auditHistoryRefresh":
      case "auditHistoryReport":
      case "auditHistoryBack":
        await b.closest(".audit-history")?.handleAuditHistory(b);
        return;
      case "loadEvidence":
        await loadReportEvidence(b, id);
        return;
      case "copy": {
        const el = document.getElementById(id);
        try {
          await navigator.clipboard.writeText(el.textContent);
          b.textContent = "已复制";
          setTimeout(() => b.textContent = "复制", 1800);
        } catch {
          window.getSelection().selectAllChildren(el);
          b.textContent = "请手动复制";
        }
        return;
      }
      case "verify": {
        const fresh = await api("dashboard"), current = fresh.nodes.find(x=>x.id === +id);
        if (!current) throw Error("节点已被移除");
        state = fresh;
        render();
        const age = current.seen ? Math.max(0, fresh.ts-current.seen) : null;
        show(`<h2>${esc(current.name)} · ${current.online ? "连接正常" : "未收到近期上报"}</h2><p>最近认证上报：${date(current.seen)}${age == null ? "" : `（${age} 秒前）`}。在线判定窗口为 ${Math.max(60,current.interval*3+15)} 秒。</p><p>${current.online ? `主控已接收 ${current.instances.length} 个实例的快照。` : "请检查被控服务、主控域名解析、证书和配对状态。"}</p>${commandBox("sudo iaudit probe", "verify-command")}`, {readOnly: true});
        return;
      }
      case "rename":
        form("rename", "重命名节点", `<input type="hidden" name="id" value="${n.id}"><label>新名称<input name="name" value="${esc(n.name)}" maxlength="48" required></label><small>不改变历史记录和令牌。尚未使用的重新绑定码会失效。</small>`, "保存名称", n);
        return;
      case "rebind":
        form("rebind", "重新绑定", `<input type="hidden" name="id" value="${n.id}"><p>保留节点 ID、周期及历史记录；宿主机资源趋势将在新码兑换后从新时间线开始显示。旧令牌失效，当前快照重置。仅为同一宿主机使用；替换机器请添加新节点。</p><label>输入 ${esc(n.name)} 确认<input name="confirm" required></label>`, "生成重新绑定码", n);
        return;
      case "cancelPair":
        await api("pair/cancel", state.pending[+id]);
        toast("配对码已取消");
        break;
      case "pair":
        form(
          "pair",
          "添加节点",
          '<label>节点名称<input autofocus name="name" placeholder="例如：node-01" maxlength="48" required></label><p>同名未使用的配对码会失效。</p>',
          "生成配对码",
        );
        return;
      case "interval":
        form(
          "interval",
          "采集周期 · " + esc(n.name),
          `<input type="hidden" name="id" value="${n.id}"><label>秒（5–300）<input name="interval" type="number" min="5" max="300" value="${n.interval}" required></label><p>下次上报后生效。</p>`,
          "保存", n,
        );
        return;
      case "revoke":
        form(
          "revoke",
          "撤销节点",
          `<input type="hidden" name="id" value="${n.id}"><label>令牌立即失效。请输入 ${esc(n.name)} 确认<input name="confirm" required></label>`,
          "确认撤销", n,
        );
        return;
      case "restoreGuide":
        restoreGuide();
        return;
      case "purge":
        go("data");
        return;
      case "ack":
        await api("ack", { id: +id });
        toast("已确认事件");
        break;
      case "loadAI":
        await loadAIIntegration();
        return;
      case "integration":
        await editIntegration(id);
        return;
      case "disableIntegration":
        show(`<h2>禁用 ${integrations[id].title}？</h2><p>将移除该服务的配置及密钥，重新启用需要再次填写。不删除已有报告或远端备份。</p><form id="integration" data-service="${id}"><button class="danger" value="disable">确认禁用</button></form>`);
        return;
      case "backup":
        b.disabled = true;
        b.textContent = "备份中…";
        try {
          await api("backup", {});
          toast("快照已上传");
        } finally {
          b.disabled = false;
          b.textContent = "立即备份";
        }
        break;
    }
    await refresh();
  } catch (err) {
    failure(err);
  }
});
document.addEventListener("submit", async (e) => {
  e.preventDefault();
  const f = e.target, formId = f.getAttribute("id");
  if (f.inert || (formId !== "sign" && !state)) return;
  if (!hasPermission(formPermissions[formId])) return failure(permissionDenied());
  if (dataViews.handlesForm(formId)) return dataViews.handleSubmit(f, e.submitter);
  if (formId === "administrator-form") return submitAdministrator(f);
  if (formId === "instance-display-form") return saveInstanceDisplay(f);
  if (formId === "node-order-form") return submitNodeOrder(f);
  if (formId === "remote-backup-form") return submitRemoteBackup(f);
  if (formId === "maintenance-form" || formId === "instance-meta-form") return submitAnnotation(f, e.submitter);
  const d = Object.fromEntries(new FormData(f)),
    b = f.querySelector("button"),
    old = b?.textContent;
  if (formId === "integration") return updateIntegration(f, e.submitter || b, d);
  if (formId === "ai-integration") return updateAIIntegration(f, e.submitter || f.querySelector('button[value="save"]'), d);
  if (formId === "review") return submitReview(f);
  if (formId === "container-control-form") return submitControl(f, b, d.confirm);
  if (formId === "abuse-policy-form") return submitAbusePolicy(f);
  const inModal = modal.contains(f);
  const formActive = () => f.isConnected && (!inModal || modal.open);
  if (!b || b.disabled || !formActive()) return;
  let submitError = inModal ? $("#modal .error") : f.querySelector("[data-submit-error]");
  if (submitError) submitError.hidden = true;
  b.disabled = true;
  b.textContent = "处理中…";
  try {
    switch (formId) {
      case "sign":
        await api("login", {username: d.username.trim(), password: d.password});
        f.elements.password.value = "";
        $("#error").textContent = "";
        break;
      case "rename":
        await postNodeAction(f, "node", {id: +d.id, name: d.name});
        break;
      case "rebind":
      case "pair": {
        const rebound = formId === "rebind";
        const res = rebound
          ? await postNodeAction(f, "rebind", {id: +d.id, confirm: d.confirm})
          : await api("pair", d);
        if (!formActive()) return;
        show(`<h2>${esc(rebound ? d.confirm : d.name)} · 配对码已生成</h2>
          <p>10 分钟内仅可使用一次。${rebound ? "在已安装 Agent 的原被控执行下方命令；若为重装系统，请使用完整安装命令。" : "在被控端以 root 执行安装命令。"}</p>
          ${commandBox(rebound ? "sudo iaudit rebind" : agentCommand(), "pair-install")}
          <p>将下方配对码粘贴到终端提示中。关闭后不再显示。</p>${commandBox(esc(res.code), "pair-secret")}`);
        return;
      }
      case "telegram-schedule":
        await api("telegram/schedule", {tg_digest_daily:telegramMinute(d.tg_digest_daily), tg_digest_weekly:telegramMinute(d.tg_digest_weekly)});
        break;
      case "telegram-notifications":
        await api("telegram/notifications", {pool_threshold: +d.pool_threshold, backup_results: d.backup_results === "on",
          timezone: d.timezone.trim(), quiet_start: telegramMinute(d.quiet_start), quiet_end: telegramMinute(d.quiet_end)});
        break;
      case "policies":
      case "config":
        await api("settings", settingsPayload(formId, d));
        break;
      case "interval":
        await postNodeAction(f, "node", { id: +d.id, interval: +d.interval });
        break;
      case "revoke":
        await postNodeAction(f, "node", { id: +d.id, confirm: d.confirm });
        break;
      case "purge":
        await api("purge", {...f.preview, confirm:d.confirm});
        break;
    }
    if (!formActive()) return;
    if (inModal) modal.close();
    const view = dashboardView;
    await refresh();
    if (formId !== "sign" && state && view === dashboardView && !modal.open) toast("操作完成");
  } catch (err) {
    if (!formActive()) return;
    if (formId === "sign") $("#error").textContent = err.message;
    else if (inModal) failure(err);
    else {
      if (!submitError) {
        submitError = document.createElement("p");
        submitError.className = "error";
        submitError.setAttribute("role", "alert");
        submitError.setAttribute("data-submit-error", "");
        f.append(submitError);
      }
      submitError.textContent = "本次未保存：" + err.message;
      submitError.hidden = false;
      if (!modal.open) submitError.scrollIntoView({block:"nearest"});
    }
  } finally {
    b.disabled = false;
    b.textContent = old;
  }
});
document.addEventListener("input", (e) => {
  if (dataViews.handleInput(e)) return;
  if (e.target.id === "search") {
    query = e.target.value;
    $("#instances").innerHTML = instances();
  } else if (e.target.id === "event-search") {
    eventQuery = e.target.value;
    const rows = matchingEvents();
    $("#event-list").innerHTML = eventRows(rows);
    $("#event-count").textContent = rows.length;
  }
});
document.addEventListener("change", (e) => {
  if (dataViews.handleChange(e)) return;
  if (managementViews.handleChange(e)) return;
  const { id, value } = e.target;
  if (id === "night") {
    $("#theme").click();
    return;
  }
  if (id === "auto") {
    localStorage.pause = e.target.checked ? "no" : "yes";
    return;
  }
  if (id === "host-history-range") {
    if (!Object.hasOwn(hostHistoryWindows, value)) return;
    hostHistoryHours = +value;
    loadHostHistory();
    return;
  }
  if (id === "pool-history-pool" && state && page === "agents" && node()) {
    const n = node(), pool = storagePools(n).find(p => p.name === value);
    resetPoolHistory();
    if (pool) poolHistorySelection = {node:n.id, pool:pool.name};
    $("#pool-history-range").disabled = !pool;
    $("#pool-history-refresh").disabled = !pool;
    if (pool) loadPoolHistory();
    else $("#pool-history-result").innerHTML = poolHistoryResult();
    return;
  }
  if (id === "pool-history-range") {
    if (Object.hasOwn(hostHistoryWindows, value) && selectedHistoryPool()) {
      poolHistoryHours = +value;
      loadPoolHistory();
    }
    return;
  }
  if (id === "agent-select") selected = +value;
  else if (id === "event-kind") eventKind = value;
  else if (id === "filter") filter = value;
  else if (id === "risk-filter") riskFilter = value;
  else if (id === "event-node") eventNode = value;
  else if (id === "severity") severity = value;
  else if (id === "phase") phase = value;
  else return;
  render();
});
refresh();
setInterval(() => {
  if (
    state &&
    localStorage.pause !== "yes" &&
    !document.hidden &&
    !modal.open &&
    page !== "settings" &&
    !document.querySelector("details[open]") &&
    !document.activeElement.matches("input,select") &&
    !window.getSelection().toString()
  )
    refresh({automatic: true});
}, 5000);
