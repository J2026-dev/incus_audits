// Standalone controller-database views; transport, session and formatting are injected.
const MODES = {history:"历史记录", orphans:"孤立 target", logs:"日志与操作记录"};
const NODE_FIELDS = ["raw_hours", "trend_days", "event_days"];
const GLOBAL_FIELDS = [...NODE_FIELDS, "logs_days", "operations_days"];
const LABELS = {raw_hours:"采样明细（小时）", trend_days:"趋势（天）", event_days:"事件与报告（天）",
  logs_days:"日志（天）", operations_days:"操作记录（天）"};
const integer = value => Number.isSafeInteger(value) && value >= 0;
const timestamp = value => value === null || integer(value);
const record = value => value !== null && typeof value === "object" && !Array.isArray(value);
const cleanupMinute = policy => policy.cleanup_minute === undefined ? -1 : policy.cleanup_minute;
const validCleanupMinute = minute => minute === -1 || (integer(minute) && minute < 1440);

export function validateDataPreview(value, scope) {
  if (!record(value) || !Object.hasOwn(MODES, value.mode) || value.mode !== scope.mode ||
      !integer(value.node) || value.node !== scope.node || (value.mode === "logs" && value.node !== 0) ||
      !integer(value.start) || value.start !== (scope.start ?? 0) ||
      !integer(value.before) || value.before <= value.start || (scope.before !== null && value.before > scope.before) ||
      !record(value.counts) || Object.values(value.counts).some(n => !integer(n)) ||
      !integer(Object.values(value.counts).reduce((sum,n) => sum+n, 0)) ||
      typeof value.token !== "string" || !value.token || !timestamp(value.first) || !timestamp(value.last) ||
      (value.first !== null && value.last !== null && value.first > value.last) ||
      (value.skipped !== undefined && (!Array.isArray(value.skipped) || value.skipped.some(row =>
        !record(row) || !integer(row.node) || row.node === 0 || typeof row.reason !== "string"))))
    throw Error("主控返回的清理预览不完整或范围不符，请重新预览。");
  return value;
}

export function dataCleanRequest(preview, confirm) {
  if (confirm !== "清除历史") throw Error("请完整输入「清除历史」。");
  validateDataPreview(preview, preview);
  // Metadata (first/last/skipped) is display-only; never send it to data/clean.
  const {mode, node, start, before, counts, token} = preview;
  return {mode, node, start, before, counts:{...counts}, token, confirm};
}

export function createDataViews({api, hasPermission, getState, isActive,
  escapeHTML:esc, formatDate:date, formatBytes:bytes}) {
  let root = null, identity = null, epoch = 0, preview = null, previewAt = 0;
  let retention = null, retentionRevisions = new Map(), nodeSignature = "", revisionSignature = "", writing = false;
  let revokedNodes = new Set();
  const requests = Object.create(null);
  const $ = selector => root?.querySelector(selector);
  const nodes = () => getState()?.nodes || [];
  const nodeFor = id => nodes().find(n => n.id === id);
  const revisionOf = node => node?.management_revision ?? node?.revision;
  const context = () => JSON.stringify([getState()?.administrator?.username,
    hasPermission("data"), hasPermission("superuser"), getState()?.demo,
    [...(getState()?.administrator?.permissions || [])].sort()]);
  const active = () => !!root?.isConnected && isActive() && hasPermission("data") && identity === context();
  const button = (label, action) => `<button type="button" data-action="${action}">${esc(label)}</button>`;
  const options = (rows, selected) => rows.map(([value,label]) =>
    `<option value="${esc(value)}" ${String(value) === String(selected) ? "selected" : ""}>${esc(label)}</option>`).join("");
  const revokedLabel = "已撤销节点";
  const nodeName = id => nodeFor(id)?.name ?? (revokedNodes.has(id) ? revokedLabel : "节点");
  const canTargetNode = (mode, id) => id === 0 || (mode !== "logs" &&
    (!!nodeFor(id) || (mode === "history" && revokedNodes.has(id))));
  const time = value => value === null ? "无匹配记录" : esc(date(value));
  const total = counts => Object.values(counts).reduce((sum,n) => sum+n,0);
  const count = n => n == null ? "—" : Number(n).toLocaleString("zh-CN");
  const revisions = () => JSON.stringify(nodes().map(n => [n.id,revisionOf(n)]));
  function ticket(channel) {
    const version = requests[channel] = (requests[channel] || 0) + 1, generation = epoch;
    return () => active() && epoch === generation && requests[channel] === version;
  }
  function message(selector, text, error = false) {
    const panel = $(selector);
    if (!panel) return;
    panel.textContent = text;
    panel.classList.toggle("error", error);
    panel.setAttribute("role", error ? "alert" : "status");
  }
  function dispose() {
    ++epoch;
    root = null; identity = null; preview = null; retention = null; writing = false; revokedNodes = new Set();
  }
  function invalidatePreview(text = "范围已变化，请重新预览。") {
    requests.preview = (requests.preview || 0) + 1;
    preview = null;
    const result = $("#data-preview-result");
    if (result) result.replaceChildren();
    message("#data-clean-status", text);
  }
  function requireAccess(mode, mutation = false) {
    if (!active()) throw Error("当前页面或数据权限已变化，请重新进入数据与清理。");
    if (mode === "logs" && !hasPermission("superuser")) throw Error("日志预览与清理仅全权管理员可操作。");
    if (mutation && getState()?.demo) throw Error("演示模式不提交清理或策略修改。");
  }
  function mount(container) {
    if (!hasPermission("data") || !isActive()) { dispose(); return; }
    if (!active() || root?.parentElement !== container) {
      dispose(); identity = context();
      container.innerHTML = `<div id="data-page">
        <div class="title"><p>主控数据库占用、手动清理与保留策略</p></div>
        <section class="card data-notes"><h2>清理边界</h2>
          <p>仅按主控库清理，不操作被控 Agent、Incus 快照或本地及远端备份。逻辑删除不会缩小数据库物理文件；空间可由数据库复用。</p>
          <p>逻辑占用为估算，不能视为每个 Agent 的精确物理占用。</p>
          <p>本页不会自动发起清理。手动清理必须先预览，再输入文字二次确认；保留策略由主控按周期处理。</p>
        </section>
        <section class="card"><div class="row data-actions"><h2>数据库占用</h2><div class="spacer"></div>${button("刷新占用", "dataRefresh")}</div><div id="data-inventory" aria-live="polite"></div></section>
        <section class="card"><h2>预览与手动清理</h2>
          <form id="data-preview-form" class="data-form">
            <div class="data-fields"><label>清理类型<select name="mode">${options(Object.entries(MODES).filter(([key]) => key !== "logs" || hasPermission("superuser")), "history")}</select></label>
              <label>节点<select name="node" required><option value="0">全部节点</option></select></label>
              <label>起始时间（可选，本地时间）<input type="datetime-local" name="start" step="1"></label>
              <label>截止时间（可选，本地时间）<input type="datetime-local" name="before" step="1"></label></div>
            <p id="data-mode-note"></p>
            <p>起始时间留空表示不设起始限制；截止时间留空由主控确定。若超过单次清理预算，可缩短时间段后分别预览和确认。最终范围以预览为准。</p>
            <button type="submit">预览清理范围</button>
          </form><p id="data-clean-status" role="status" aria-live="polite"></p><div id="data-preview-result"></div>
        </section>
        <section class="card"><div class="row data-actions"><h2>保留策略</h2><div class="spacer"></div>${button("重新载入策略", "dataRetentionRefresh")}</div>
          <p id="data-policy-status" role="status" aria-live="polite"></p><div id="data-retention"></div></section>
      </div>`;
      root = container.querySelector("#data-page");
      nodeSignature = ""; revisionSignature = revisions();
      syncNodes(); syncMode();
      void loadInventory(); void loadRetention();
    } else syncNodes();
  }
  function syncNodes() {
    const next = JSON.stringify(nodes().map(n => [n.id,n.name]));
    if (next !== nodeSignature) {
      nodeSignature = next;
      syncPreviewNodes();
      const form = $("#data-node-policy-form");
      if (form) {
        const selected = Number(form.elements.node.value);
        form.elements.node.innerHTML = options(nodes().map(n => [n.id,`#${n.id} · ${n.name}`]), selected);
        if (!nodeFor(selected)) {
          form.policyIntent = null;
          form.querySelector("fieldset").disabled = true;
          message("#data-node-policy-note", "所选节点已移除，请重新选择节点或重新载入策略。", true);
        }
      }
    }
    const nextRevisions = revisions();
    if (revisionSignature !== nextRevisions) {
      revisionSignature = nextRevisions;
      invalidatePreview("节点版本已变化，请重新预览清理范围。");
    }
    const form = $("#data-node-policy-form");
    if (form?.policyIntent && revisionOf(nodeFor(form.policyIntent.node)) !== form.policyIntent.revision) {
      form.policyIntent = null;
      form.querySelector("fieldset").disabled = true;
      message("#data-node-policy-note", "节点版本已变化，草稿未提交；请重新载入节点策略后确认。", true);
    }
  }
  function syncPreviewNodes() {
    const form = $("#data-preview-form"), mode = form.elements.mode.value, select = form.elements.node;
    const selected = select.value;
    const rows = [[0, mode === "history" ? "全部节点（含已撤销节点）" : "全部节点"]];
    if (mode !== "logs") rows.push(...nodes().map(n => [n.id,`#${n.id} · ${n.name}`]));
    if (mode === "history") for (const id of revokedNodes) {
      if (!nodeFor(id)) rows.push([id,`#${id} · ${revokedLabel}`]);
    }
    const keep = rows.some(([id]) => String(id) === selected);
    select.innerHTML = '<option value="" disabled hidden>请选择节点范围</option>' +
      options(rows, mode === "logs" ? 0 : selected);
    if (mode !== "logs" && !keep) {
      select.value = "";
      if (selected) invalidatePreview("所选节点不适用于当前范围，请重新选择节点并预览。");
    }
  }
  function syncMode() {
    const form = $("#data-preview-form"), mode = form.elements.mode.value;
    syncPreviewNodes();
    form.elements.node.disabled = mode === "logs";
    $("#data-mode-note").textContent = mode === "orphans"
      ? "仅清理明确在线、新鲜且标明完整盘点的当前快照中已不存在的 target；旧 Agent、离线或采样过期节点跳过。每个节点仅清理其采样点之前的记录；当前同名重建的 target 暂保守保留。"
      : mode === "logs" ? "仅全权管理员可清理主控日志与操作记录，不按被控节点区分。"
      : "可按全部节点或单个节点清理历史记录，包括占用清单中仍有历史数据的已撤销节点。";
  }
  function table(rows, heading = "表名") {
    if (rows === null) return '<p>—</p>';
    return `<div class="table-wrap data-table-wrap"><table><thead><tr><th>${heading}</th><th>记录数</th><th>估算逻辑占用</th></tr></thead><tbody>${rows.map(row =>
      `<tr><td>${esc(row.table)}</td><td>${count(row.rows)}</td><td>${esc(bytes(row.logical_bytes))}</td></tr>`).join("")}</tbody></table></div>`;
  }
  async function loadInventory() {
    if (!active()) return;
    const current = ticket("inventory");
    message("#data-inventory", "正在读取数据库占用…");
    try {
      const data = await api("data/inventory", {});
      if (!current()) return;
      if (data === null) { message("#data-inventory", "—（占用统计暂不可用，请稍后刷新）"); return; }
      const statistic = n => n === null || integer(n);
      const validRows = rows => rows === null || Array.isArray(rows) && rows.every(row => record(row) && typeof row.table === "string" && statistic(row.rows) && statistic(row.logical_bytes));
      if (!record(data) || !integer(data.generated_at) || typeof data.engine !== "string" ||
          !statistic(data.physical_bytes) || !statistic(data.logical_bytes) || !validRows(data.tables) ||
          (data.nodes !== null && (!Array.isArray(data.nodes) || data.nodes.some(n => !record(n) || !integer(n.node) || n.node === 0 ||
            (n.name !== null && typeof n.name !== "string") || !statistic(n.rows) || !statistic(n.logical_bytes) || !validRows(n.tables)))) ||
          (data.unassigned !== null && (!record(data.unassigned) || !statistic(data.unassigned.rows) || !statistic(data.unassigned.logical_bytes))) ||
          typeof data.estimate_note !== "string") throw Error("主控未返回有效的占用清单，请重试。");
      if (data.nodes !== null) {
        revokedNodes = new Set(data.nodes.filter(n => n.name === null).map(n => n.node));
        syncPreviewNodes();
      }
      $("#data-inventory").innerHTML = `<small>${esc(data.engine)} · 生成于 ${esc(date(data.generated_at))}</small>
        <div class="data-metrics"><div><small>数据库物理占用</small><strong>${esc(bytes(data.physical_bytes))}</strong></div><div><small>估算逻辑占用</small><strong>${esc(bytes(data.logical_bytes))}</strong></div><div><small>未归属节点</small><strong>${count(data.unassigned?.rows)} 条</strong><small>${esc(bytes(data.unassigned?.logical_bytes))}</small></div></div>
        <details class="data-estimate-note"><summary>估算说明与统计限制</summary><p>${esc(data.estimate_note)}</p></details>${table(data.tables)}
        <h3>按节点估算</h3><div class="data-node-list">${data.nodes === null ? '<p>—</p>' : data.nodes.map(n => `<details><summary>#${n.node} · ${esc(n.name ?? revokedLabel)} · ${count(n.rows)} 条 · ${esc(bytes(n.logical_bytes))}</summary>${table(n.tables)}</details>`).join("") || '<p>暂无可归属节点的数据。</p>'}</div>`;
    } catch (error) { if (current()) message("#data-inventory", error.message, true); }
  }
  function readScope(form) {
    const mode = form.elements.mode.value, node = Number(form.elements.node.value);
    const rawStart = form.elements.start.value, rawBefore = form.elements.before.value;
    const start = rawStart ? new Date(rawStart).getTime()/1000 : 0;
    const before = rawBefore ? new Date(rawBefore).getTime()/1000 : null;
    if (!Object.hasOwn(MODES, mode) || !form.elements.node.value || !integer(node) || !canTargetNode(mode,node))
      throw Error("清理范围无效，请重新选择。");
    if (!integer(start) || !timestamp(before) || (before !== null && start >= before))
      throw Error("请选择有效的时间范围，起始时间须早于截止时间。");
    return {mode,node,before,...(rawStart ? {start} : {})};
  }
  async function loadPreview(form) {
    if (writing) return;
    invalidatePreview("");
    const current = ticket("preview"), nodeVersions = revisions();
    try {
      const scope = readScope(form);
      requireAccess(scope.mode);
      message("#data-clean-status", "正在预览，尚未执行清理…");
      const value = await api("data/preview", scope);
      if (!current() || nodeVersions !== revisions()) return;
      requireAccess(scope.mode);
      validateDataPreview(value, scope);
      preview = structuredClone(value); previewAt = Date.now();
      const skipped = value.skipped || [], matched = total(value.counts);
      $("#data-preview-result").innerHTML = `<div class="data-preview-summary"><b>${esc(MODES[value.mode])} · ${value.node ? `#${value.node} · ${esc(nodeName(value.node))}` : "全部节点"} · 匹配 ${count(matched)} 条</b>
        <small>起始（含）：${value.start === 0 ? "不限" : esc(date(value.start))}；截止（不含）：${esc(date(value.before))}${scope.before !== null && value.before < scope.before ? "（主控已收紧）" : ""}</small>
        <small>匹配记录：${time(value.first)} 至 ${time(value.last)}</small>
        <dl class="data-counts">${Object.entries(value.counts).map(([name,n]) => `<div><dt>${esc(name)}</dt><dd>${count(n)}</dd></div>`).join("")}</dl>
        ${skipped.length ? `<div class="data-skipped"><b>以下节点已跳过</b><ul>${skipped.map(row => `<li>#${row.node} · ${esc(nodeFor(row.node)?.name || "节点")}：${esc(row.reason)}</li>`).join("")}</ul></div>` : ""}
        <p>签名预览有效期 5 分钟。数据变化、签名过期或冲突时必须重新预览。删除不可撤销，建议先备份。</p>
        ${matched ? `<form id="data-clean-form" class="data-form"><label>输入「清除历史」二次确认<input name="confirm" required autocomplete="off" spellcheck="false" pattern="清除历史"></label><button type="submit" class="danger" ${getState()?.demo ? "disabled" : ""}>永久清除预览记录</button></form>` : "<p>此范围没有可清理的记录。</p>"}</div>`;
      message("#data-clean-status", "预览已就绪，尚未执行清理。");
    } catch (error) { if (current()) message("#data-clean-status", error.message, true); }
  }
  function policyFields(keys, values) {
    return `<div class="data-fields">${keys.map(key => `<label>${LABELS[key]}<input name="${key}" type="number" min="1" step="1" required value="${esc(values[key])}"></label>`).join("")}</div>`;
  }
  const scheduleFields = `<div class="data-fields">
    <label>执行时段<select name="cleanup_schedule"><option value="continuous">连续（每个维护轮次）</option><option value="daily">每日（UTC）</option></select></label>
    <label hidden>每日执行时间（UTC）<input type="time" name="cleanup_time" step="60" disabled></label>
  </div>`;
  function syncPolicySchedule(form) {
    const daily = form.elements.cleanup_schedule.value === "daily", input = form.elements.cleanup_time;
    input.closest("label").hidden = !daily;
    input.disabled = !daily;
    input.required = daily;
  }
  function fillPolicySchedule(form, policy) {
    const minute = cleanupMinute(policy), pad = n => String(n).padStart(2,"0");
    form.elements.cleanup_schedule.value = minute === -1 ? "continuous" : "daily";
    form.elements.cleanup_time.value = minute === -1 ? "" : `${pad(Math.floor(minute/60))}:${pad(minute%60)}`;
    syncPolicySchedule(form);
  }
  function readPolicySchedule(form) {
    if (form.elements.cleanup_schedule.value === "continuous") return -1;
    const match = /^([01][0-9]|2[0-3]):([0-5][0-9])$/.exec(form.elements.cleanup_time.value);
    if (form.elements.cleanup_schedule.value !== "daily" || !match) throw Error("请填写有效的 UTC 执行时间（时:分）。");
    return Number(match[1])*60 + Number(match[2]);
  }
  const confirmation = () => '<label>输入「保存清理策略」确认<input name="confirm" required autocomplete="off" spellcheck="false" pattern="保存清理策略"></label>';
  async function loadRetention() {
    if (!active() || writing) return;
    const current = ticket("retention"), loadedRevisions = new Map(nodes().map(n => [n.id,revisionOf(n)]));
    retention = null;
    $("#data-retention").replaceChildren();
    message("#data-policy-status", "正在读取保留策略…");
    try {
      const data = await api("data/retention", {});
      if (!current()) return;
      const positive = n => integer(n) && n > 0;
      if (!record(data) || !record(data.global) || !GLOBAL_FIELDS.every(key => positive(data.global[key])) ||
          !validCleanupMinute(cleanupMinute(data.global)) ||
          !positive(data.cadence_seconds) || !Array.isArray(data.nodes) ||
          data.nodes.some(n => !record(n) || !positive(n.node) || !validCleanupMinute(cleanupMinute(n)) ||
            !(NODE_FIELDS.every(key => positive(n[key])) || NODE_FIELDS.every(key => n[key] === null))) ||
          new Set(data.nodes.map(n => n.node)).size !== data.nodes.length) throw Error("主控未返回有效的保留策略，请重试。");
      retention = data; retentionRevisions = loadedRevisions;
      $("#data-retention").innerHTML = `<p>主控每 ${data.cadence_seconds} 秒检查保留策略；保存后可能在后续周期清理超期数据。节点可继承全局，或覆盖历史保留时长和执行时段。</p>
        <p>连续：每个维护轮次均可清理。每日：到达所选 UTC 时间后，当天最多完成一次；主控同日重启不会重复执行。</p>
        ${hasPermission("superuser") ? `<form id="data-global-policy-form" class="data-form"><h3>全局保留（仅全权管理员）</h3>${policyFields(GLOBAL_FIELDS, data.global)}${scheduleFields}${confirmation()}<button type="submit" ${getState()?.demo ? "disabled" : ""}>保存全局清理策略</button></form>` : ""}
        <form id="data-node-policy-form" class="data-form"><h3>节点保留覆盖</h3><label>当前节点<select name="node">${options(nodes().map(n => [n.id,`#${n.id} · ${n.name}`]), nodes()[0]?.id)}</select></label>
          <p id="data-node-policy-note" role="status"></p><fieldset>${policyFields(NODE_FIELDS, data.global)}${scheduleFields}${confirmation()}<div class="row data-actions"><button type="submit" name="action" value="node">保存节点覆盖</button><button type="submit" name="action" value="inherit" formnovalidate>恢复继承全局</button></div></fieldset>
          ${button("重新载入节点策略", "dataNodeReload")}</form>`;
      const globalForm = $("#data-global-policy-form");
      if (globalForm) fillPolicySchedule(globalForm, data.global);
      fillNodePolicy();
      message("#data-policy-status", "");
    } catch (error) { if (current()) message("#data-policy-status", error.message, true); }
  }
  function fillNodePolicy() {
    const form = $("#data-node-policy-form");
    if (!form || !retention || writing) return;
    const node = nodeFor(Number(form.elements.node.value)), revision = retentionRevisions.get(node?.id);
    const row = retention.nodes.find(n => n.node === node?.id);
    const inherited = !row || NODE_FIELDS.every(key => row[key] === null);
    const values = inherited ? retention.global : row;
    for (const key of NODE_FIELDS) form.elements[key].value = values[key];
    fillPolicySchedule(form, values);
    form.elements.confirm.value = "";
    form.policyIntent = node && typeof revision === "string" && revision && revisionOf(node) === revision ? {node:node.id,revision} : null;
    form.querySelector("fieldset").disabled = !form.policyIntent || !!getState()?.demo;
    message("#data-node-policy-note", form.policyIntent ? (inherited ? "当前继承全局；保存将建立节点覆盖。" : "当前使用节点覆盖；恢复继承将删除覆盖。") : "无可配置节点、revision 缺失或已变化，请重新载入策略。", !form.policyIntent);
  }
  function setWriting(value) {
    writing = value;
    // Freeze controls during an irreversible request; polling never rebuilds them.
    root.querySelectorAll("button,input,select").forEach(control => {
      if (value) { control.dataWasDisabled = control.disabled; control.disabled = true; }
      else { control.disabled = control.dataWasDisabled; delete control.dataWasDisabled; }
    });
  }
  async function clean(form) {
    if (writing) return;
    const current = ticket("clean");
    let sent = false;
    try {
      requireAccess(preview?.mode, true);
      if (!preview || Date.now() - previewAt >= 300000) {
        invalidatePreview("预览已过期或失效，请重新预览。"); return;
      }
      const payload = dataCleanRequest(preview, form.elements.confirm.value);
      setWriting(true); sent = true;
      message("#data-clean-status", "正在清理，已提交签名预览…");
      await api("data/clean", payload);
      if (!current()) return;
      invalidatePreview("清理完成。再次清理需重新预览。");
      void loadInventory();
    } catch (error) {
      if (current()) {
        if (sent) invalidatePreview();
        message("#data-clean-status", sent ? `${error.message} 请重新预览；请求异常时请先核实当前数据，不要重复提交旧预览。` : error.message, true);
      }
    } finally { if (current() && writing) setWriting(false); }
  }
  async function savePolicy(form, submitter) {
    if (writing) return;
    const current = ticket("policy");
    let sent = false;
    try {
      requireAccess(null, true);
      const global = form.id === "data-global-policy-form";
      const action = global ? "global" : submitter?.value;
      if (global && !hasPermission("superuser")) throw Error("全局保留策略仅全权管理员可修改。");
      if (!["global","node","inherit"].includes(action)) throw Error("请选择保存节点覆盖或恢复继承。");
      if (form.elements.confirm.value !== "保存清理策略") throw Error("请完整输入「保存清理策略」。");
      const payload = {action,confirm:form.elements.confirm.value};
      if (!global) {
        const intent = form.policyIntent;
        if (!intent || intent.node !== Number(form.elements.node.value) ||
            revisionOf(nodeFor(intent.node)) !== intent.revision) throw Error("节点版本已变化，请重新载入节点策略后确认。");
        payload.node = intent.node; payload.node_revision = intent.revision;
      }
      if (action !== "inherit") {
        for (const key of global ? GLOBAL_FIELDS : NODE_FIELDS) {
          const value = form.elements[key].value, number = Number(value);
          if (!value || !integer(number) || number < 1) throw Error("保留时长须为正整数，具体范围由主控校验。");
          payload[key] = number;
        }
        payload.cleanup_minute = readPolicySchedule(form);
      }
      setWriting(true); sent = true;
      message("#data-policy-status", "正在保存保留策略…");
      await api("data/policy", payload);
      if (!current()) return;
      setWriting(false);
      invalidatePreview("保留策略已变化，请重新预览后再手动清理。");
      await loadRetention();
      if (current() && retention) message("#data-policy-status", "清理策略已保存，主控将在后续周期检查。");
    } catch (error) {
      if (current()) {
        if (sent && !form.isConnected) return;
        if (sent) {
          form.policyIntent = null;
          form.querySelectorAll('button[type="submit"]').forEach(b => { b.dataWasDisabled = true; b.disabled = true; });
        }
        message("#data-policy-status", sent ? `${error.message} 请重新载入策略并核实后再次确认。` : error.message, true);
      }
    } finally { if (current() && writing) setWriting(false); }
  }
  const handlesForm = id => ["data-preview-form","data-clean-form","data-global-policy-form","data-node-policy-form"].includes(id);
  async function handleSubmit(form, submitter) {
    if (!handlesForm(form.id) || !active() || !root.contains(form)) return;
    if (form.id === "data-preview-form") await loadPreview(form);
    else if (form.id === "data-clean-form") await clean(form);
    else await savePolicy(form, submitter);
  }
  async function handleAction(action, source) {
    if (!["dataRefresh","dataRetentionRefresh","dataNodeReload"].includes(action)) return false;
    requireAccess(null);
    if (!root.contains(source) || writing) return true;
    if (action === "dataRefresh") await loadInventory();
    else await loadRetention();
    return true;
  }
  function handleInput(event) {
    if (!active() || !root.contains(event.target)) return false;
    if (event.target.closest("#data-preview-form")) invalidatePreview();
    return true;
  }
  function handleChange(event) {
    if (!active() || !root.contains(event.target)) return false;
    const form = event.target.closest("form");
    if (form?.id === "data-preview-form") {
      invalidatePreview();
      if (event.target.name === "mode") syncMode();
    }
    if (form?.id === "data-node-policy-form" && event.target.name === "node") fillNodePolicy();
    if (!writing && ["data-global-policy-form","data-node-policy-form"].includes(form?.id) && event.target.name === "cleanup_schedule")
      syncPolicySchedule(form);
    return true;
  }
  return {mount, dispose, handlesForm, handleSubmit, handleAction, handleInput, handleChange};
}
