// Standalone controller-database views; transport, session and formatting are injected.
const MODES = {history:"历史记录", orphans:"孤立 target", logs:"日志与操作记录"};
const NODE_FIELDS = ["raw_hours", "trend_days", "event_days"];
const GLOBAL_FIELDS = [...NODE_FIELDS, "logs_days", "operations_days"];
const LABELS = {raw_hours:"采样历史（小时，含汇总）", trend_days:"趋势（天）", event_days:"事件与报告（天）",
  logs_days:"日志（天）", operations_days:"操作记录（天）"};
const integer = value => Number.isSafeInteger(value) && value >= 0;
const timestamp = value => value === null || integer(value);
const record = value => value !== null && typeof value === "object" && !Array.isArray(value);
const cleanupMinute = policy => policy.cleanup_minute === undefined ? -1 : policy.cleanup_minute;
const validCleanupMinute = minute => minute === -1 || (integer(minute) && minute < 1440);
const tableLabel = name => name === "history_rollups" ? "历史汇总（history_rollups）" : name;
const BUCKETS = [5, 15, 60];
const DOWNSAMPLE_CONFIRM = "保存降采样策略";
const RUN_LABELS = {idle:"空闲", running:"运行中", error:"执行出错", pending:"等待按当前策略处理", not_applicable:"当前保留期不适用"};
const validDownsamplePolicy = row => record(row) && integer(row.after_hours) && row.after_hours <= 335 &&
  BUCKETS.includes(row.bucket_minutes);
const samePolicy = (a, b) => a?.after_hours === b?.after_hours && a?.bucket_minutes === b?.bucket_minutes;

export function validateDownsampleListing(value) {
  const byNode = (rows, valid) => Array.isArray(rows) && rows.every(row => record(row) && integer(row.node) &&
    row.node > 0 && valid(row)) && new Set(rows.map(row => row.node)).size === rows.length;
  if (!record(value) || !validDownsamplePolicy(value.global) || !integer(value.cadence_seconds) || !value.cadence_seconds ||
      !byNode(value.nodes, validDownsamplePolicy) || !byNode(value.runs, run => timestamp(run.updated) &&
        typeof run.status === "string" && Object.hasOwn(RUN_LABELS, run.status) && integer(run.raw_rows) &&
        integer(run.rollup_rows) && integer(run.saved_bytes)))
    throw Error("主控未返回完整的降采样策略与运行状态。请刷新重试。");
  return value;
}

export function validateDownsamplePreview(value, request, global) {
  const expected = request.action === "inherit" ? global : request;
  if (!validDownsamplePolicy(value) || value.node !== request.node || !samePolicy(value, expected) ||
      !integer(value.affected_nodes) || !integer(value.inactive_nodes) || value.inactive_nodes > value.affected_nodes ||
      !integer(value.eligible_rows) || typeof value.token !== "string" || !value.token ||
      typeof value.truncated !== "boolean")
    throw Error("降采样预览不完整或与当前策略不符，请刷新策略后重新预览。");
  return value;
}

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
  let downsample = null, downsamplePreview = null, downsampleLoading = false;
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
  function advance(channel) {
    requests[channel] = (requests[channel] || 0) + 1;
    return requests[channel];
  }
  function ticket(channel) {
    const version = advance(channel), generation = epoch;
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
    downsample = downsamplePreview = null; downsampleLoading = false;
    root = null; identity = null; preview = null; retention = null; writing = false; revokedNodes = new Set();
  }
  function invalidatePreview(text = "范围已变化，请重新预览。") {
    advance("preview");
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
        <div class="title"><p>主控数据库占用、手动清理、保留策略与历史降采样</p></div>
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
        <section class="card" id="data-downsample">
          <div class="row data-actions"><h2>自动历史降采样</h2><div class="spacer"></div>${button("查看策略与状态", "dataDownsampleRefresh")}</div>
          <p>在保留期内，近期保留原始采样，较早的宿主与实例数据自动汇总。存储池、小时趋势和风险证据不变。</p>
          <p>例如保留 24 小时、6 小时后按 15 分钟汇总：最近 6 小时可看明细，6–24 小时看汇总，到期仍按保留策略清理。</p>
          <p><b>降采样不可逆，关闭也无法恢复原始明细。</b>保留加权统计、流量和峰值，旧 IP 每个汇总段按方向最多保留 16 个。</p>
          <div id="data-downsample-editor" class="data-form" hidden></div>
          <p id="data-downsample-status" role="status" aria-live="polite"></p>
          <div id="data-downsample-result" hidden></div>
          <div id="data-downsample-runs" class="data-node-list" hidden></div>
        </section>
      </div>`;
      root = container.querySelector("#data-page");
      nodeSignature = ""; revisionSignature = revisions();
      syncNodes(); syncMode();
      void loadInventory(); void loadRetention();
    } else syncNodes();
  }
  function syncNodes() {
    const next = JSON.stringify(nodes().map(n => [n.id,n.name]));
    const nextRevisions = revisions();
    if ((downsample || downsampleLoading) && (next !== nodeSignature || nextRevisions !== revisionSignature)) {
      resetDownsample("节点列表或版本已变化，请刷新降采样策略后重新预览。");
    }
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
      ? "仅清理明确在线、新鲜且标明完整盘点的当前快照中已不存在的 target；旧 Agent、离线或采样过期节点跳过。每个节点仅清理其采样点之前的记录；当前同名重建的 target 暂保守保留。历史汇总仅在整段落入范围时清理。"
      : mode === "logs" ? "仅全权管理员可清理主控日志与操作记录，不按被控节点区分。"
      : "可按全部节点或单个节点清理历史记录，包括占用清单中仍有历史数据的已撤销节点。历史汇总和小时趋势仅在整段落入范围时清理。";
  }
  function table(rows, heading = "表名") {
    if (rows === null) return '<p>—</p>';
    return `<div class="table-wrap data-table-wrap"><table><thead><tr><th>${heading}</th><th>记录数</th><th>估算逻辑占用</th></tr></thead><tbody>${rows.map(row =>
      `<tr><td>${esc(tableLabel(row.table))}</td><td>${count(row.rows)}</td><td>${esc(bytes(row.logical_bytes))}</td></tr>`).join("")}</tbody></table></div>`;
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
        <dl class="data-counts">${Object.entries(value.counts).map(([name,n]) => `<div><dt>${esc(tableLabel(name))}</dt><dd>${count(n)}</dd></div>`).join("")}</dl>
        ${skipped.length ? `<div class="data-skipped"><b>以下节点已跳过</b><ul>${skipped.map(row => `<li>#${row.node} · ${esc(nodeFor(row.node)?.name || "节点")}：${esc(row.reason)}</li>`).join("")}</ul></div>` : ""}
        <p>签名预览有效期 5 分钟。数据变化、签名过期或冲突时必须重新预览。删除不可撤销，建议先备份。</p>
        ${matched ? `<form id="data-clean-form" class="data-form"><label>输入「清除历史」二次确认<input name="confirm" required autocomplete="off" spellcheck="false" pattern="清除历史"></label><button type="submit" class="danger" ${getState()?.demo ? "disabled" : ""}>永久清除预览记录</button></form>` : "<p>此范围没有可清理的记录。</p>"}</div>`;
      message("#data-clean-status", "预览已就绪，尚未执行清理。");
    } catch (error) { if (current()) message("#data-clean-status", error.message, true); }
  }
  const downsampleStatus = (text, error) => message("#data-downsample-status", text, error);
  const policyText = row => row.after_hours ? `${row.after_hours} 小时后，每 ${row.bucket_minutes} 分钟汇总` : "关闭";
  const overrideFor = (listing, id) => listing?.nodes.find(row => row.node === id);
  function invalidateDownsample(text = "") {
    advance("downsamplePreview");
    downsamplePreview = null;
    const result = $("#data-downsample-result");
    result.replaceChildren(); result.hidden = true;
    downsampleStatus(text);
  }
  function resetDownsample(text) {
    advance("downsampleList");
    downsample = null; downsampleLoading = false;
    invalidateDownsample();
    for (const area of [$("#data-downsample-editor"), $("#data-downsample-runs")]) {
      area.replaceChildren(); area.hidden = true;
    }
    downsampleStatus(text, true);
  }
  function renderDownsampleRuns() {
    const area = $("#data-downsample-runs"), runs = new Map(downsample.runs.map(row => [row.node, row]));
    const expanded = new Set([...area.querySelectorAll("details[open]")].map(el => Number(el.dataset.node)));
    const names = new Map(nodes().map(n => [n.id, n.name]));
    const overrides = new Map(downsample.nodes.map(row => [row.node, row]));
    const ids = new Set([...names.keys(), ...runs.keys()]);
    area.hidden = false;
    area.innerHTML = `<h3>最近运行状态</h3><small>主控每 ${downsample.cadence_seconds} 秒检查一次。展开节点查看累计统计；节省量仅计指标（metrics）逻辑字节，不代表磁盘释放量。</small>` +
      ([...ids].map(id => {
        const run = runs.get(id), state = run?.status, override = overrides.get(id);
        const tone = state === "error" ? "red" : state === "running" ? "" : "gray";
        return `<details data-node="${esc(id)}" ${expanded.has(id) ? "open" : ""}><summary>#${esc(id)} · ${esc(names.get(id) ?? "节点")}
          <span class="badge ${tone}">${run ? RUN_LABELS[state] : "暂无记录"}</span> ${run?.updated ? esc(date(run.updated)) : ""}</summary>
          <p>${override ? "节点覆盖" : "继承全局"}：${policyText(override || downsample.global)}</p>
          ${integer(run?.through_ts) && state === "running" ? `<small>正在处理 ${esc(date(run.through_ts))} 起的历史</small>` : ""}
          ${state === "error" ? "<small>本批已回滚，主控将从上次进度重试。</small>" : ""}
          ${state === "not_applicable" ? "<small>明细保留期不长于降采样起点，当前无可处理范围。以下累计保持不变。</small>" : ""}
          <dl class="data-counts"><div><dt>累计原始行</dt><dd>${count(run?.raw_rows)}</dd></div>
            <div><dt>累计汇总行</dt><dd>${count(run?.rollup_rows)}</dd></div>
            <div><dt>累计逻辑节省</dt><dd>${esc(bytes(run?.saved_bytes))}</dd></div></dl></details>`;
      }).join("") || "<p>暂无节点运行记录。</p>");
  }
  function syncDownsampleMode(form) {
    const enabled = form.elements.mode.value === "enable";
    form.elements.after_hours.closest(".data-fields").hidden = !enabled;
    form.elements.after_hours.disabled = form.elements.bucket_minutes.disabled = !enabled;
  }
  function fillDownsample(form) {
    const fields = form.elements, id = Number(fields.node.value), row = overrideFor(downsample, id);
    const policy = row || downsample.global, revision = revisionOf(nodeFor(id));
    const modes = [["enable", id ? "节点覆盖 · 开启" : "开启"], ["disable", id ? "节点覆盖 · 关闭" : "关闭"]];
    if (id) modes.unshift(["inherit", "继承全局"]);
    fields.mode.innerHTML = options(modes, id && !row ? "inherit" : policy.after_hours ? "enable" : "disable");
    fields.after_hours.value = policy.after_hours || 6;
    fields.bucket_minutes.value = policy.bucket_minutes;
    syncDownsampleMode(form);
    const missing = id && (typeof revision !== "string" || !revision);
    form.querySelector("button").disabled = !!missing;
    message("#data-downsample-current", missing ? "节点版本缺失，请刷新后再试。" : id ?
      `当前${row ? "节点覆盖" : "继承全局"}：${policyText(policy)}。继承将移除覆盖，单独关闭则不再跟随全局。` :
      "全局策略仅影响继承它的节点，已有节点覆盖不变。", !!missing);
  }
  function showDownsample(data, refresh = false) {
    const editor = $("#data-downsample-editor"), form = $("#data-downsample-form");
    const scopes = nodes().map(n => [n.id, `#${n.id} · ${n.name}`]);
    if (hasPermission("superuser")) scopes.unshift([0,"全局（仅全权管理员）"]);
    const id = form ? Number(form.elements.node.value) : scopes[0]?.[0];
    const keepDraft = refresh && form && samePolicy(data.global, downsample.global) &&
      samePolicy(overrideFor(data, id), overrideFor(downsample, id));
    downsample = data;
    $("[data-action=dataDownsampleRefresh]").textContent = "刷新策略与状态";
    renderDownsampleRuns();
    editor.hidden = false; editor.inert = false;
    if (keepDraft) return;
    editor.innerHTML = `<p><b>当前全局：</b>${policyText(data.global)}${hasPermission("superuser") ? "" : "（仅全权管理员可修改）"}</p>
      ${scopes.length ? `<form id="data-downsample-form" class="data-form">
        <div class="data-fields"><label>配置范围<select name="node" required>${options(scopes, id)}</select></label>
          <label>目标策略<select name="mode" required></select></label></div>
        <p id="data-downsample-current"></p>
        <div class="data-fields"><label>采样后多久汇总（1–335 小时）<input name="after_hours" type="number" inputmode="numeric" min="1" max="335" step="1" required></label>
          <label>汇总间隔<select name="bucket_minutes">${options(BUCKETS.map(n => [n, `${n} 分钟`]))}</select></label></div>
        <button type="submit">预览降采样影响</button></form>` : "<p>暂无可配置节点。</p>"}`;
    if (scopes.length) fillDownsample($("#data-downsample-form"));
  }
  async function loadDownsample() {
    const current = ticket("downsampleList");
    downsampleLoading = true;
    $("#data-downsample-editor").inert = true;
    invalidateDownsample("正在读取降采样策略与状态…");
    try {
      const data = await api("data/downsample", {});
      if (!current()) return;
      downsampleLoading = false;
      showDownsample(validateDownsampleListing(data), true);
      downsampleStatus("策略与状态已更新。保存前请先预览。");
    } catch (error) {
      if (!current()) return;
      const reason = [404,405,501].includes(error.status) ? "当前主控可能尚未支持此功能。" : error.message;
      resetDownsample(`降采样暂不可用。${reason} 其他数据功能不受影响，可稍后重试。`);
    }
  }
  function downsampleIntent() {
    requireAccess(null);
    const fields = $("#data-downsample-form")?.elements;
    if (!downsample || downsampleLoading || !fields?.node.value) throw Error("请先刷新降采样策略。");
    const node = Number(fields.node.value), mode = fields.mode.value;
    if (!integer(node) || (node && !nodeFor(node))) throw Error("请选择有效的节点。");
    if (!node && !hasPermission("superuser")) throw Error("仅全权管理员可修改全局策略。");
    const revision = node ? revisionOf(nodeFor(node)) : null;
    if (node && (typeof revision !== "string" || !revision)) throw Error("节点版本缺失，请刷新后再试。");
    const payload = {node, action:mode === "inherit" ? "inherit" : "set"};
    if (mode === "inherit") {
      if (!node) throw Error("全局策略不能继承。");
    } else {
      payload.after_hours = mode === "disable" ? 0 : fields.after_hours.valueAsNumber;
      payload.bucket_minutes = Number(fields.bucket_minutes.value);
      if (!["disable","enable"].includes(mode) || !validDownsamplePolicy(payload) || (mode === "enable" && !payload.after_hours))
        throw Error("开始时间须为 1 至 335 的整数，汇总间隔须为 5、15 或 60 分钟。要停止汇总请选择关闭。");
    }
    // Keep the revision local to this preview. Only a node save sends it on the wire.
    return {payload, revision, versions:revisions()};
  }
  function checkDownsampleIntent(intent) {
    const now = downsampleIntent();
    if (intent.versions !== now.versions || intent.revision !== now.revision ||
        intent.payload.node !== now.payload.node || intent.payload.action !== now.payload.action || !samePolicy(intent.payload, now.payload))
      throw Error("降采样范围、策略或节点版本已变化，请重新预览。");
  }
  async function previewDownsample() {
    if (writing || downsampleLoading) return;
    invalidateDownsample("正在预览，尚未修改策略…");
    const current = ticket("downsamplePreview");
    try {
      const intent = downsampleIntent(), {payload} = intent;
      const result = await api("data/downsample/preview", payload);
      if (!current()) return;
      checkDownsampleIntent(intent);
      const value = validateDownsamplePreview(result, payload, downsample.global);
      const scope = payload.node ? `#${payload.node} · ${esc(nodeName(payload.node))} · ${payload.action === "inherit" ? "继承全局" : "节点覆盖"}` : "全局";
      const panel = $("#data-downsample-result");
      panel.hidden = false;
      panel.innerHTML = `<div class="data-preview-summary"><b>${scope}：${policyText(value)}</b>
        <dl class="data-counts"><div><dt>影响节点</dt><dd>${count(value.affected_nodes)}</dd></div>
          <div><dt>无实际效果的节点</dt><dd>${count(value.inactive_nodes)}</dd></div>
          <div><dt>候选原始行</dt><dd>${value.truncated ? "至少 " : ""}${count(value.eligible_rows)}</dd></div></dl>
        ${value.truncated ? "<p>候选行计数已达上限，显示的是下限，并非精确总数。</p>" : ""}
        ${value.inactive_nodes ? `<p class="warn">有 ${count(value.inactive_nodes)} 个节点的降采样阈值不早于历史保留期，实际不会汇总。</p>` : ""}
        <p>保存后由主控按周期执行。降采样不可逆，关闭不能恢复已汇总的明细。</p>
        ${getState()?.demo ? "<p>演示模式仅可预览，不能保存。</p>" : `<form id="data-downsample-save-form" class="data-form">
          <label>输入「${DOWNSAMPLE_CONFIRM}」二次确认<input name="confirm" required autocomplete="off" spellcheck="false" pattern="${DOWNSAMPLE_CONFIRM}"></label>
          <button type="submit" class="danger">确认保存降采样策略</button></form>`}</div>`;
      downsamplePreview = {intent, token:value.token, at:Date.now()};
      downsampleStatus("预览已就绪，尚未保存。请在 5 分钟内确认。");
    } catch (error) { if (current()) downsampleStatus(error.message, true); }
  }
  async function saveDownsample(form) {
    if (writing || downsampleLoading) return;
    const current = ticket("downsampleSave");
    let sent = false;
    try {
      requireAccess(null, true);
      if (!downsamplePreview || Date.now() - downsamplePreview.at >= 300000) throw Error("降采样预览已过期，请重新预览。");
      const {intent} = downsamplePreview;
      checkDownsampleIntent(intent);
      const confirm = form.elements.confirm.value;
      if (confirm !== DOWNSAMPLE_CONFIRM) { downsampleStatus(`请完整输入「${DOWNSAMPLE_CONFIRM}」。`, true); return; }
      const payload = {...intent.payload, confirm, token:downsamplePreview.token};
      if (payload.node) payload.node_revision = intent.revision;
      invalidateDownsample("正在保存降采样策略…");
      invalidatePreview("降采样策略可能变化，请重新预览清理范围。");
      setWriting(true); sent = true;
      const data = await api("data/downsample/save", payload);
      if (!current()) return;
      if (!downsample || intent.versions !== revisions()) throw Error("节点版本已变化。");
      setWriting(false);
      showDownsample(validateDownsampleListing(data));
      downsampleStatus("降采样策略已保存。可刷新状态查看后续运行情况。");
    } catch (error) {
      if (!current()) return;
      if (sent) resetDownsample(`${error.message} 请刷新策略并核实保存结果，不要重复提交旧预览。`);
      else { invalidateDownsample(); downsampleStatus(error.message, true); }
    } finally { if (current() && writing) setWriting(false); }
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
      else if (Object.hasOwn(control, "dataWasDisabled")) { control.disabled = control.dataWasDisabled; delete control.dataWasDisabled; }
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
      if (downsample) invalidateDownsample("清理可能改变候选行，请重新预览降采样影响。");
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
    let sent = false, reloading = false;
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
      if (downsample) invalidateDownsample("保留期可能变化，请重新预览降采样影响。");
      setWriting(true); sent = true;
      message("#data-policy-status", "正在保存保留策略…");
      await api("data/policy", payload);
      if (!current()) return;
      setWriting(false); reloading = true;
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
    } finally { if (!reloading && current() && writing) setWriting(false); }
  }
  const handlesForm = id => ["data-preview-form","data-clean-form","data-global-policy-form","data-node-policy-form",
    "data-downsample-form","data-downsample-save-form"].includes(id);
  async function handleSubmit(form, submitter) {
    if (!handlesForm(form.id) || !active() || !root.contains(form)) return;
    if (form.id === "data-preview-form") await loadPreview(form);
    else if (form.id === "data-clean-form") await clean(form);
    else if (form.id === "data-downsample-form") await previewDownsample();
    else if (form.id === "data-downsample-save-form") await saveDownsample(form);
    else await savePolicy(form, submitter);
  }
  async function handleAction(action, source) {
    if (!["dataRefresh","dataRetentionRefresh","dataNodeReload","dataDownsampleRefresh"].includes(action)) return false;
    requireAccess(null);
    if (!root.contains(source) || writing) return true;
    if (action === "dataRefresh") await loadInventory();
    else if (action === "dataDownsampleRefresh") await loadDownsample();
    else {
      if (downsample) invalidateDownsample("正在重新载入保留策略，请重新预览降采样影响。");
      await loadRetention();
    }
    return true;
  }
  function handleInput(event) {
    if (!active() || !root.contains(event.target)) return false;
    if (event.target.closest("#data-preview-form")) invalidatePreview();
    if (event.target.closest("#data-downsample-form")) invalidateDownsample("策略已变化，请重新预览。");
    return true;
  }
  function handleChange(event) {
    if (!active() || !root.contains(event.target)) return false;
    const form = event.target.closest("form");
    if (form?.id === "data-downsample-form" && !writing && !downsampleLoading) {
      invalidateDownsample("请预览当前策略的影响。");
      if (event.target.name === "node") fillDownsample(form);
      if (event.target.name === "mode") syncDownsampleMode(form);
    }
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
