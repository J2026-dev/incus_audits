// Read-only management views. API transport and shared presentation are injected
// so a replacement frontend can keep using the same JSON contracts.
export function createManagementViews({api, showDetail, hasPermission, getState,
  escapeHTML: esc, formatDate: date, formatBytes: bytes, renderBackupSummary}) {
  const $ = selector => document.querySelector(selector);
  const statuses = {pending:"待领取", claimed:"已领取 · 结果待确认", succeeded:"被控确认成功",
    failed:"失败", uncertain:"结果未确认", expired:"未领取已过期"};
  const healthLabels = {ok:"检查通过", warn:"需关注", unknown:"未确认", disabled:"未启用"};
  const safeTime = ts => Number.isSafeInteger(ts) && ts > 0 ? esc(date(ts)) : "—";
  const button = (text, action, id = "", disabled = false) =>
    `<button type="button" data-action="${action}" data-id="${esc(id)}" ${disabled ? "disabled" : ""}>${esc(text)}</button>`;
  const badge = (text, kind) => `<span class="badge ${kind === "warn" ? "warn" : kind === "ok" ? "" : "gray"}">${esc(text)}</span>`;
  const opts = (entries, selected) => entries.map(([key, label]) =>
    `<option value="${esc(key)}" ${String(selected ?? "") === String(key) ? "selected" : ""}>${esc(label)}</option>`).join("");
  let historyQuery = null;

  async function openHealth() {
    if (!hasPermission("superuser")) throw Error("需要全权管理员权限。");
    if (!$("#system-health-view")) showDetail("系统健康中心", "只读快照 · 不发起外部连接测试、不触发采集或维护操作。",
      `${button("刷新健康快照", "systemHealth")}<div id="system-health-view"></div>`, {readOnly:true});
    const panel = $("#system-health-view"), request = {};
    panel.request = request;
    const active = () => panel.isConnected && $("dialog").open && panel.request === request && hasPermission("superuser");
    panel.innerHTML = '<p role="status">正在读取系统健康快照…</p>';
    try {
      const data = await api("system/health", {});
      if (!active()) return;
      if (!Array.isArray(data?.checks) || !Array.isArray(data.nodes) || data.checks.length > 20 || data.nodes.length > 200)
        throw Error("主控未提供有效的健康快照，请确认已更新主控。");
      panel.innerHTML = `<small>查询于 ${safeTime(data.generated_at)}；不是实时持续检测。</small>
        <div class="management-health-grid">${data.checks.map(check => {
          const kind = Object.hasOwn(healthLabels, check.status) ? check.status : "unknown";
          return `<article class="management-health-card"><div class="row"><b>${esc(check.label)}</b><div class="spacer"></div>${badge(healthLabels[kind], kind)}</div>
            <p>${esc(check.summary)}</p>${(Array.isArray(check.details) ? check.details.slice(0, 30) : []).map(detail => `<small>${esc(detail)}</small>`).join("")}</article>`;
        }).join("")}</div>
        <h3>节点心跳与时钟</h3><small>登记 ${Number.isSafeInteger(data.nodes_total) ? data.nodes_total : "—"} 个；${data.nodes_truncated ? "仅显示前 200 个节点。" : "以下为当前查询快照。"} 时钟差为采样时间减接收时间，不是精确网络延迟。</small>
        <div class="scroll"><table class="management-health-nodes"><thead><tr><th>节点</th><th>状态</th><th>最近接收 / 采样</th><th>接收距今 / 时钟差</th></tr></thead><tbody>${data.nodes.map(n => `<tr><td>${esc(n.name)}<small>#${esc(n.id)} · 周期 ${esc(n.interval)} 秒</small></td>
          <td>${badge(n.status === "ok" ? "近期心跳" : n.online ? "时间需核查" : "离线或未上报", n.status)}</td><td>${safeTime(n.seen)}<small>${safeTime(n.sampled)}</small></td>
          <td>${Number.isFinite(n.heartbeat_age) ? esc(n.heartbeat_age) + " 秒" : "—"}<small>采样 − 接收：${Number.isFinite(n.clock_skew) ? esc(n.clock_skew) + " 秒" : "—"}</small></td></tr>`).join("") || '<tr><td colspan="4">暂无节点</td></tr>'}</tbody></table></div>
        <p class="note">集成配置就绪不等于已经连通；队列为空不证明通知已送达。归档上传确认不等于已验证恢复。无数据或无法确认的项目不会当作正常。</p>`;
    } catch (error) {
      if (active()) panel.innerHTML = `<p class="error" role="alert">${esc(error.message)}</p><small>旧快照已移除，请重试；没有执行修复或外部探测。</small>`;
    }
  }

  async function openHistory(scope = {node:null, target:null, uuid:null}, preserve = false) {
    if (!hasPermission("backup")) throw Error("需要主控与容器备份权限。");
    historyQuery = preserve && historyQuery ? {...historyQuery, before:null} :
      {node:scope.node, target:scope.target, uuid:scope.uuid, status:"", hours:720, before:null, limit:25};
    const nodes = getState()?.nodes || [];
    showDetail("容器备份任务历史", "仅远程业务备份请求；不含本机手动备份或审计数据库归档。",
      `<div class="management-filters"><label>节点<select id="backup-history-node">${opts([["", "全部当前节点"], ...nodes.map(n => [n.id, n.name])], historyQuery.node)}</select></label>
        <label>状态<select id="backup-history-status">${opts([["", "全部状态"], ...Object.entries(statuses)], historyQuery.status)}</select></label>
        <label>创建时间范围<select id="backup-history-hours">${opts([[24,"最近 24 小时"],[168,"最近 7 天"],[720,"最近 30 天"]], historyQuery.hours)}</select></label></div>
      <div id="backup-history-scope"></div><div class="row management-actions">${button("刷新 / 返回第一页", "backupHistoryRefresh")}</div>
      <div id="backup-history-view"></div>
      <small>历史按任务创建时间筛选，完成记录最多约保留 30 天，节点重绑/撤销会清除该节点任务；没有记录不等于从未备份。本页不会停机、重试备份、下载或恢复。</small>`, {readOnly:true});
    await loadHistory();
  }

  async function loadHistory() {
    const panel = $("#backup-history-view");
    if (!panel || !hasPermission("backup")) return;
    const query = {...historyQuery}, request = {};
    panel.request = request;
    const active = () => panel.isConnected && $("dialog").open && panel.request === request && hasPermission("backup");
    $("#backup-history-scope").innerHTML = query.target ?
      `<p class="note">仅此实例：${esc(query.target)}<small>UUID ${esc(query.uuid)}</small>${button("清除实例筛选", "backupHistoryClear")}</p>` : "";
    panel.innerHTML = '<p role="status">正在读取备份任务历史…</p>';
    try {
      const data = await api("backup/history", query);
      if (!active()) return;
      if (!Array.isArray(data?.rows) || data.rows.length > query.limit ||
          (data.next_before !== null && (!Number.isSafeInteger(data.next_before) || data.next_before < 1)))
        throw Error("主控未提供有效的备份任务历史，请确认已更新主控。");
      panel.rows = data.rows;
      panel.snapshotAt = data.generated_at;
      panel.innerHTML = `<small>查询于 ${safeTime(data.generated_at)} · 每页最多 ${query.limit} 条 · ${query.before ? "后续页" : "第一页"}</small>
        <div class="management-history-list">${data.rows.map((row, index) => `<article class="management-history-card"><div class="row"><b>${esc(row.node_name)} · ${esc(row.target)}</b><div class="spacer"></div>
          ${badge(statuses[row.status] || "状态未知", ["failed","uncertain","expired"].includes(row.status) ? "warn" : row.status === "succeeded" ? "ok" : "unknown")}</div>
          <small>UUID ${esc(row.uuid)}</small><small>创建 ${safeTime(row.created)} · 领取 ${safeTime(row.claimed)} · 结束 ${safeTime(row.finished)}</small>
          <small>${row.allow_stop === true ? "此请求曾明确授权停机" : "此请求未授权停机"}</small><div class="row management-actions">${button("查看回执与归档信息", "backupHistoryDetail", index)}${button("只看此实例", "backupHistoryOnly", index)}</div></article>`).join("") || '<p class="empty">所选条件下暂无保留任务。</p>'}</div>
        <div class="row management-actions">${button("返回第一页", "backupHistoryRefresh", "", !query.before)}${button("更早任务", "backupHistoryNext", data.next_before ?? "", data.next_before === null)}</div>`;
    } catch (error) {
      if (active()) panel.innerHTML = `<p class="error" role="alert">${esc(error.message)}</p>${button("重试当前查询", "backupHistoryRetry")}`;
    }
  }

  async function handleAction(action, id) {
    if (action === "systemHealth") { await openHealth(); return true; }
    if (!action.startsWith("backupHistory") && action !== "instanceBackupHistory") return false;
    if (!hasPermission("backup")) throw Error("需要主控与容器备份权限。");
    if (action === "backupHistory") {
      const node = id ? getState().nodes.find(n => String(n.id) === id) : null;
      if (id && !node) throw Error("节点已变更，请刷新后重试。");
      await openHistory({node:node?.id ?? null, target:null, uuid:null});
    } else if (action === "backupHistoryBack") await openHistory(undefined, true);
    else if (action === "backupHistoryRefresh" || action === "backupHistoryRetry") {
      if (action === "backupHistoryRefresh") historyQuery.before = null;
      await loadHistory();
    } else if (action === "backupHistoryNext") {
      const before = Number(id);
      if (!Number.isSafeInteger(before) || before < 1) return true;
      historyQuery.before = before;
      await loadHistory();
    } else if (action === "backupHistoryClear") {
      Object.assign(historyQuery, {target:null, uuid:null, before:null});
      await loadHistory();
    } else if (action === "backupHistoryDetail" || action === "backupHistoryOnly") {
      const row = $("#backup-history-view")?.rows?.[Number(id)];
      if (!row) return true;
      if (action === "backupHistoryOnly") await openHistory({node:row.node, target:row.target, uuid:row.uuid});
      else showDetail("备份任务回执", `${row.node_name} · ${row.target}`,
        `${button("返回任务历史", "backupHistoryBack")}<p>实例 UUID：${esc(row.uuid)}</p><p>领取时间：${safeTime(row.claimed)}</p>${renderBackupSummary(row, {snapshotAt:$("#backup-history-view").snapshotAt})}
        <p class="note">已领取不代表正在停机或上传；最近阶段观测仅为查询快照，窗口保留旧数据不保证实时连接。阶段时间线是可选的最终回执元数据，可能晚于任务终态送达。归档信息与阶段确认由被控报告，并非远端对象或可恢复性的独立验证。网页恢复尚未开放。</p>`, {readOnly:true});
    } else if (action === "instanceBackupHistory") return false; // The owning page resolves the live instance identity.
    else return false;
    return true;
  }

  function handleChange(event) {
    if (!event.target.id.startsWith("backup-history-")) return false;
    if (!$("#backup-history-view") || !historyQuery || !hasPermission("backup")) return true;
    const {id, value} = event.target;
    if (id === "backup-history-node") {
      const node = value ? getState().nodes.find(n => String(n.id) === value) : null;
      if (value && !node) return true;
      Object.assign(historyQuery, {node:node?.id ?? null, target:null, uuid:null});
    } else if (id === "backup-history-status" && (value === "" || Object.hasOwn(statuses, value))) historyQuery.status = value;
    else if (id === "backup-history-hours" && [24,168,720].includes(Number(value))) historyQuery.hours = Number(value);
    else return false;
    historyQuery.before = null;
    loadHistory();
    return true;
  }
  return {openHealth, openHistory, handleAction, handleChange};
}
