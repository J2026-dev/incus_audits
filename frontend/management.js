// Management views. API transport and shared presentation are injected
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
  let restoreHistoryQuery = null;
  let planNode = null;
  let batchWriting = false;
  const uuidPattern = /^[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}$/i;
  const localName = value => typeof value === "string" && /^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$/.test(value) && !value.includes("..");
  const instanceName = value => typeof value === "string" && /^[A-Za-z](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?$/.test(value);
  const validUUID = value => typeof value === "string" && uuidPattern.test(value);
  const validTarget = value => typeof value === "string" && value.split("/").length === 2 && value.split("/").every(localName);
  const revisionOf = node => node?.management_revision ?? node?.revision;
  const nodeFor = id => getState()?.nodes?.find(node => node.id === id);
  const connected = panel => panel?.isConnected && $("dialog")?.open;
  const canRead = panel => connected(panel) && hasPermission("backup");
  const restorable = row => row?.status === "succeeded" && validUUID(row.id) &&
    Number.isSafeInteger(row.node) && row.node > 0 && validTarget(row.target) && validUUID(row.uuid) &&
    typeof row.artifact?.object_name === "string" && /^ia-backup-[0-9a-f]{64}\.tar\.gz$/.test(row.artifact.object_name) &&
    Number.isSafeInteger(row.artifact.size_bytes) && row.artifact.size_bytes > 0 &&
    typeof row.artifact.sha256 === "string" && /^[0-9a-f]{64}$/.test(row.artifact.sha256);
  const restoreStatuses = {...statuses, succeeded:"被控报告导入完成 · 待核查业务"};
  const weekdays = ["周一","周二","周三","周四","周五","周六","周日"];
  const boundedInt = (value, min, max) => Number.isSafeInteger(value) && value >= min && value <= max;
  const utcTime = value => boundedInt(value, 1, 253402300799) ? esc(new Date(value * 1000).toISOString().replace(".000Z", "Z")) : "未安排 / 未确认";
  const planReasons = {disabled:"管理员已停用", owner_revoked:"所有者账号或备份权限已撤销", node_removed:"节点已删除",
    node_cleared:"节点已撤销或重新绑定", node_rebound:"节点已重新绑定", rebind_pending:"节点等待重新绑定",
    identity_changed:"实例身份已变化", node_offline:"节点离线或采样过期", instance_ineligible:"实例当前不可备份或未授权停机",
    worker_unready:"宿主备份 Worker 未就绪", node_busy:"节点有互斥任务", window_missed:"已错过领取窗口",
    window_closed:"领取窗口已关闭", clock_rollback:"主控时钟回退", preflight_rejected:"备份前置检查拒绝",
    not_enqueued:"未能确认入队", plan_deleted:"计划已删除", plan_updated:"计划已修改"};
  const reasonText = reason => reason == null ? "无" : Object.hasOwn(planReasons, reason) ? planReasons[reason] : `未知原因（${String(reason)}）`;
  const validPlan = plan => plan && typeof plan === "object" && validUUID(plan.id) &&
    boundedInt(plan.node, 1, Number.MAX_SAFE_INTEGER) && validTarget(plan.target) && validUUID(plan.uuid) &&
    typeof plan.enabled === "boolean" && typeof plan.allow_stop === "boolean" &&
    ["daily","weekly"].includes(plan.cadence) && (plan.cadence === "daily" ? plan.weekday === null : boundedInt(plan.weekday, 0, 6)) &&
    boundedInt(plan.hour, 0, 23) && boundedInt(plan.minute, 0, 59) && boundedInt(plan.window_minutes, 1, 60);
  const periodText = plan => `${plan.cadence === "weekly" ? `每${weekdays[plan.weekday]}` : "每天"} ${String(plan.hour).padStart(2,"0")}:${String(plan.minute).padStart(2,"0")} UTC`;
  const instanceTarget = row => typeof row?.project === "string" && typeof row?.name === "string" ? `${row.project}/${row.name}` : "";

  const planWindowNote = "计划窗口只限制下发/领取：从计划时刻起，到窗口结束为止。已领取任务不会被中断。手动备份请求的领取窗口仍为 5 分钟。";
  const refreshPlan = "节点或计划状态不一致，请刷新仪表板和计划列表后重新确认。";
  const planNotes = {blocked:refreshPlan, orphan:"原节点已移除，此遗留计划仅可删除。", changed:"原绑定已变更，此遗留计划仅可删除。"};
  const planNodeLabel = (plan, access) => access === "normal" ? nodeFor(plan.node).name : `原节点 #${plan.node}`;

  function planAccess(plan) {
    const nodes = getState()?.nodes;
    if (!Array.isArray(nodes) || nodes.some(n => !Number.isSafeInteger(n?.id))) return "blocked";
    const marked = Object.hasOwn(plan, "orphan_revision");
    if (nodeFor(plan.node)) {
      if (marked) return "blocked";
      return plan.binding_changed === true || plan.disabled_reason === "node_removed" ? "changed" : "normal";
    }
    return marked && plan.enabled === false && typeof plan.orphan_revision === "string" && /^[0-9a-f]{64}$/.test(plan.orphan_revision)
      ? "orphan" : "blocked";
  }

  function planActions(access, plan, index) {
    const demo = getState()?.demo;
    if (access !== "normal") return `<small>${planNotes[access]}</small>
      ${button("删除…", "backupPlanDelete", index, demo || access === "blocked")}`;
    return button("编辑", "backupPlanEdit", index, demo) + button("停用…", "backupPlanDisable", index, !plan.enabled || demo) +
      button("删除…", "backupPlanDelete", index, demo) + button("查看此实例备份历史", "backupPlanHistory", index);
  }

  function configNodeReason(node) {
    if (!node || node.online !== true) return "节点离线或尚未上报";
    if (typeof revisionOf(node) !== "string" || !revisionOf(node)) return "节点管理版本缺失";
    const now = getState()?.ts;
    if (!Number.isFinite(now) || !Number.isFinite(node.sampled) || node.sampled <= 0 ||
        !Number.isFinite(node.interval) || Math.abs(now - node.sampled) > Math.max(60, 2 * node.interval + 15))
      return "节点采样过期或未确认";
    return "";
  }

  function planChoices(node) {
    if (configNodeReason(node) || !Array.isArray(node.instances)) return [];
    const rows = node.instances;
    return rows.filter(row => validTarget(instanceTarget(row)) && validUUID(row.uuid) && row.ban === false &&
      row.ban_capable !== true && ["Stopped","Running"].includes(row.status) &&
      rows.filter(other => instanceTarget(other) === instanceTarget(row)).length === 1 &&
      rows.filter(other => validUUID(other?.uuid) && other.uuid.toLowerCase() === row.uuid.toLowerCase()).length === 1)
      .map(row => ({target:instanceTarget(row), uuid:row.uuid, status:row.status}));
  }

  function latestSlot(plan) {
    const latest = plan.latest;
    if (!latest || typeof latest !== "object") return '<small>最近时段：尚无保留观测；不代表从未执行。</small>';
    const outcomes = {queued:"已排队，不代表备份成功", skipped:"已跳过，不补跑", cancelled:"未领取任务已取消"};
    const outcome = Object.hasOwn(outcomes, latest.outcome) ? outcomes[latest.outcome] : "时段结果未知";
    const job = latest.job;
    return `<div class="management-plan-slot"><small>最近时段 ${utcTime(latest.slot)} · 观测 ${utcTime(latest.observed)}</small>
      <small>${esc(outcome)} · 原因：${esc(reasonText(latest.reason))}</small>
      ${job && typeof job === "object" ? `<small>备份任务 ${esc(job.id)} · ${esc(Object.hasOwn(statuses, job.status) ? statuses[job.status] : job.status === "unavailable" ? "任务记录已不保留" : "任务状态未知")}</small>` : ""}</div>`;
  }

  async function openPlans(node = null) {
    if (!hasPermission("backup")) throw Error("需要主控与容器备份权限。");
    planNode = node;
    showDetail("容器计划备份", "UTC 调度 · 与审计数据库备份独立 · 全局最多 100 个计划。",
      `<div class="management-filters"><label>节点<select id="backup-plan-node">${opts([["","全部节点（含遗留计划）"], ...(getState()?.nodes || []).map(n => [n.id,n.name])], node)}</select></label></div>
      <div class="row management-actions">${button("刷新计划", "backupPlanRefresh")}${button("返回备份历史", "backupHistoryBack")}</div>
      <p class="note">新建默认关闭；只绑定指定节点和实例 UUID。${planWindowNote}每个 UTC 时段最多尝试一次，错过、离线或忙碌均跳过，不补跑。保存计划不代表已完成备份，也不授予宿主 Worker 权限。</p>
      <div id="backup-plan-view"></div>`, {readOnly:true});
    await loadPlans();
  }

  async function readPlans(node) {
    const data = await api("backup/schedules", {node});
    if (!Array.isArray(data?.rows) || data.rows.length > 100 || data.timezone !== "UTC" ||
        data.rows.some(row => !validPlan(row) || (node !== null && row.node !== node)) ||
        new Set(data.rows.map(row => row.id)).size !== data.rows.length)
      throw Error("主控未提供有效的 UTC 备份计划列表，请确认已更新主控。");
    return data;
  }

  async function loadPlans() {
    const panel = $("#backup-plan-view");
    if (!canRead(panel)) return;
    const request = {}, node = planNode;
    panel.request = request;
    panel.rows = [];
    const active = () => canRead(panel) && panel.request === request;
    panel.innerHTML = '<p role="status">正在读取计划备份…</p>';
    try {
      const data = await readPlans(node);
      if (!active()) return;
      const cannotCreate = getState()?.demo || data.rows.length >= 100;
      panel.rows = data.rows.map(plan => ({plan, access:planAccess(plan), revision:revisionOf(nodeFor(plan.node))}));
      panel.innerHTML = `<div class="row management-actions"><small>查询于 ${safeTime(data.generated_at)} · 当前范围 ${data.rows.length} 个 / 全局最多 100 个</small><div class="spacer"></div>${button("新建计划", "backupPlanCreate", "", cannotCreate)}${button("批量新建", "backupPlanBatch", "", cannotCreate)}</div>
        <div class="management-history-list">${panel.rows.map(({plan,access},index) => `<article class="management-history-card management-plan-card"><div class="row"><b>${esc(planNodeLabel(plan,access))} · ${esc(plan.target)}</b><div class="spacer"></div>${badge(plan.enabled ? "已启用" : "已停用", plan.enabled ? "ok" : "unknown")}</div>
          <small>实例 UUID ${esc(plan.uuid)} · 所有者 ${esc(plan.owner ?? "账号已移除 / 未确认")}</small><small>${esc(periodText(plan))} · 领取窗口 ${plan.window_minutes} 分钟 · ${plan.allow_stop ? "已授权计划备份停机" : "未授权停机，仅备份 Stopped 实例"}</small>
          <small>下次 UTC：${plan.enabled ? utcTime(plan.next_at) : "已停用，无调度"}${plan.disabled_reason ? ` · ${esc(reasonText(plan.disabled_reason))}` : ""}</small>
          ${latestSlot(plan)}<div class="row management-actions">${planActions(access,plan,index)}</div></article>`).join("") || '<p class="empty">当前范围暂无计划；可新建后保持关闭，确认后再启用。</p>'}</div>
        <small>编辑会完整替换配置，并将所有者改为当前账号。账号权限撤销、节点重绑或实例身份变化会停用计划，不会自动迁移授权。停用/删除可阻止后续调度及未领取任务，不能撤回已领取的任务。</small>`;
    } catch (error) {
      if (active()) panel.innerHTML = `<p class="error" role="alert">${esc(error.message)}</p>${button("重试读取计划", "backupPlanRefresh")}`;
    }
  }

  function planFields(plan, batch = false) {
    return `<div class="management-plan-fields"><label>UTC 周期<select name="cadence">${opts([["daily","每天"],["weekly","每周"]], plan?.cadence || "daily")}</select></label>
          <label id="backup-plan-weekday">UTC 星期<select name="weekday">${opts(weekdays.map((d,i) => [i,d]), plan?.weekday ?? 0)}</select></label>
          <label>UTC 小时<input name="hour" type="number" min="0" max="23" step="1" value="${plan?.hour ?? 3}" required></label>
          <label>UTC 分钟<input name="minute" type="number" min="0" max="59" step="1" value="${plan?.minute ?? 0}" required></label>
          <label>领取窗口（分钟）<input name="window_minutes" type="number" min="1" max="60" step="1" value="${plan?.window_minutes ?? 30}" required></label>
          ${batch ? '<label>错开间隔（分钟）<input name="spacing_minutes" type="number" min="1" max="1440" step="1" value="30" required></label>' : ""}</div>`;
  }

  function checkBatchAccess(owner) {
    if (!hasPermission("backup")) throw Error("当前账号已无备份权限。");
    if (getState()?.demo) throw Error("演示模式不保存备份计划。");
    if (getState()?.administrator?.username !== owner) throw Error("当前账号已变化，请重新打开计划列表。");
  }

  // Old bindings can reuse the numeric node ID. Within the current binding,
  // either a matching name or a matching UUID conflicts, even if disabled.
  function hasBatchConflict(rows, node, choice) {
    return rows.some(plan => plan.node === node &&
      (plan.target === choice.target || plan.uuid.toLowerCase() === choice.uuid.toLowerCase()) && planAccess(plan) !== "changed");
  }

  function batchSchedule(fields, count) {
    const cadence = fields.cadence.value, weekday = cadence === "daily" ? null : Number(fields.weekday.value);
    const hour = fields.hour.valueAsNumber, minute = fields.minute.valueAsNumber;
    const window_minutes = fields.window_minutes.valueAsNumber, spacing_minutes = fields.spacing_minutes.valueAsNumber;
    if (!["daily","weekly"].includes(cadence) || (cadence === "weekly" && (!fields.weekday.value || !boundedInt(weekday,0,6))) ||
        !boundedInt(hour,0,23) || !boundedInt(minute,0,59) || !boundedInt(window_minutes,1,60))
      throw Error("请检查 UTC 周期、小时（0–23）、分钟（0–59）和领取窗口（1–60 分钟），数值须为整数。");
    if (!boundedInt(spacing_minutes,1,1440) || spacing_minutes < window_minutes)
      throw Error("错开间隔须为 1–1440 的整数，且不能小于领取窗口。");
    const span = (count - 1) * spacing_minutes;
    if (hour * 60 + minute + span >= 1440) throw Error("最后一个开始时间不能跨 UTC 日，请提前开始或缩短间隔。");
    if (cadence === "daily" && span + window_minutes > 1440) throw Error("最后一个窗口与次日首个窗口重叠，请缩短窗口或间隔。");
    return {cadence,weekday,hour,minute,window_minutes,spacing_minutes};
  }

  function batchSlot(schedule, index) {
    const start = schedule.hour * 60 + schedule.minute + index * schedule.spacing_minutes;
    return {hour:Math.floor(start / 60), minute:start % 60};
  }

  function checkBatchTargets(payload, rows) {
    const node = nodeFor(payload.node), reason = configNodeReason(node);
    if (reason || !boundedInt(payload.node, 1, Number.MAX_SAFE_INTEGER) || revisionOf(node) !== payload.node_revision) throw Error(reason || "节点管理版本或绑定已变化。");
    if (rows.length + payload.targets.length > 100) throw Error(`全局最多 100 个计划，当前仅剩 ${100 - rows.length} 个名额。`);
    const choices = planChoices(node);
    for (const item of payload.targets) {
      const choice = choices.find(row => row.target === item.target && row.uuid === item.uuid);
      if (!choice || choice.status !== (item.allow_stop ? "Running" : "Stopped"))
        throw Error(`${item.target} 的身份、运行状态或备份资格已变化。`);
      if (hasBatchConflict(rows, node.id, item)) throw Error(`${item.target} 已有备份计划（含停用计划）。`);
    }
  }

  function checkBatchReceipt(result, payload, existing) {
    const plans = result?.plans, ids = new Set(existing.map(plan => plan.id.toLowerCase()));
    if (result?.ok !== true || !Array.isArray(plans) || plans.length !== payload.targets.length ||
        plans.some((plan, i) => {
          if (!validPlan(plan) || ids.has(plan.id.toLowerCase())) return true;
          ids.add(plan.id.toLowerCase());
          const expected = {...payload, ...payload.targets[i], ...batchSlot(payload, i)};
          return ["node","target","uuid","allow_stop","cadence","weekday","hour","minute","window_minutes","enabled"]
            .some(key => plan[key] !== expected[key]);
        })) throw Error("主控回执缺失、重复或与下发预览不一致，无法确认整批结果。");
  }

  async function openBatchForm() {
    const owner = getState()?.administrator?.username;
    checkBatchAccess(owner);
    if (batchWriting) throw Error("上一批计划仍在提交，请等待后刷新核对。");
    const nodes = getState().nodes.map(node => ({id:node.id,name:node.name,revision:revisionOf(node),reason:configNodeReason(node)}));
    const preferred = nodes.find(n => n.id === planNode) || nodes.find(n => !n.reason);
    const back = button("返回计划列表", "backupPlanBack");
    showDetail("批量新建备份计划", "一次选择一个节点的 1–20 个容器。整批创建或全部回滚，不会立即执行备份。",
      `<div id="backup-batch-loading"><p role="status">正在核对全部节点的计划…</p>${back}</div>`);
    const loading = $("#backup-batch-loading");
    let rows;
    try {
      ({rows} = await readPlans(null));
      if (!connected(loading)) return;
      checkBatchAccess(owner);
      if (rows.length >= 100) throw Error("全局已达到 100 个计划上限。");
    } catch (error) {
      if (connected(loading)) loading.innerHTML = `<p class="error" role="alert">${esc(error.message)} 请返回列表刷新核对。</p>${back}`;
      return;
    }
    const limit = Math.min(20, 100 - rows.length);
    loading.outerHTML = `<form id="backup-batch-form" class="management-restore-form" autocomplete="off" novalidate>
      <label>节点<select name="node">${opts(nodes.map(n => [n.id,`${n.name} #${n.id}${n.reason ? " · " + n.reason : ""}`]), preferred?.id)}</select></label>
      <section aria-labelledby="backup-batch-heading"><h3 id="backup-batch-heading">选择容器</h3>
        <small>按勾选顺序错开，取消再选可移到末尾。本批最多 ${limit} 个，已有计划的容器不可选。</small>
        <div id="backup-batch-choices" class="management-history-list"></div></section>
      ${planFields(null, true)}
      <small>间隔不能小于领取窗口，最后一个开始时间不能跨 UTC 日。错开下发不保证上个备份已完成，节点忙时会跳过。</small>
      <label class="remote-backup-consent"><input name="enabled" type="checkbox"><span>启用本批计划（默认关闭）。错过时段不补跑。</span></label>
      <section aria-labelledby="backup-batch-count"><h3 id="backup-batch-count" aria-live="polite"></h3>
        <small>Running 需逐项授权临时停机，可能中断业务且不保证恢复运行。更换节点、容器或时间后需重新确认。</small>
        <div id="backup-batch-preview" class="management-history-list"></div></section>
      <label><span id="backup-batch-confirm"></span><input name="confirm" required spellcheck="false"></label>
      <p class="error" role="alert" hidden></p><p class="note" role="status" hidden></p>
      <div class="row management-actions"><button class="primary" type="submit">确认批量新建</button>${back}</div>
    </form>`;
    const form = $("#backup-batch-form"), fields = form.elements, submit = form.querySelector('[type="submit"]');
    const list = $("#backup-batch-choices"), preview = $("#backup-batch-preview"), alert = form.querySelector('[role="alert"]');
    const selected = new Set();
    let snapshot, locked = false;
    const confirmation = () => `创建 ${selected.size} 个计划`;
    function previewBatch() {
      fields.confirm.value = "";
      alert.hidden = true;
      const weekly = fields.cadence.value === "weekly";
      $("#backup-plan-weekday").hidden = fields.weekday.disabled = !weekly;
      $("#backup-batch-count").textContent = `下发预览 · 已选 ${selected.size} / ${limit}`;
      $("#backup-batch-confirm").textContent = selected.size ? `请准确输入「${confirmation()}」确认` : "请先选择容器";
      submit.disabled = fields.confirm.disabled = !selected.size;
      for (const input of list.querySelectorAll('input[name="instance"]:not(:checked)')) input.disabled = selected.size >= limit;
      preview.replaceChildren();
      if (!selected.size) return;
      try {
        const schedule = batchSchedule(fields, selected.size);
        preview.innerHTML = [...selected].map((choice,i) => `<article class="management-history-card">
          <b>${i + 1}. ${esc(choice.target)} · ${esc(periodText({...schedule,...batchSlot(schedule,i)}))}</b>
          <small>${choice.status} · UUID ${esc(choice.uuid)}</small>
          ${choice.status === "Running" ? `<label class="remote-backup-consent"><input name="allow_stop" type="checkbox" value="${i}" required><span>我授权此计划为备份临时停止 ${esc(choice.target)}</span></label>` : "<small>不授权停机，仅备份已停止的实例。</small>"}</article>`).join("");
      } catch (error) {
        preview.textContent = error.message;
        submit.disabled = true;
      }
    }
    function selectNode() {
      selected.clear();
      fields.enabled.checked = false;
      snapshot = nodes.find(n => n.id === Number(fields.node.value));
      const node = nodeFor(snapshot?.id), reason = configNodeReason(node);
      list.replaceChildren();
      if (reason || revisionOf(node) !== snapshot?.revision) list.textContent = reason || refreshPlan;
      else for (const choice of planChoices(node)) {
        const conflict = hasBatchConflict(rows, node.id, choice);
        const label = document.createElement("label");
        label.className = "remote-backup-consent";
        label.innerHTML = `<input type="checkbox" value="${esc(choice.target)}" ${conflict ? "disabled" : 'name="instance"'}>
          <span>${esc(choice.target)} · ${choice.status}${conflict ? " · 已有计划" : ""}<small>UUID ${esc(choice.uuid)}</small></span>`;
        const input = label.querySelector("input");
        if (!conflict) input.addEventListener("change", () => {
          if (locked) return;
          if (input.checked && selected.size < limit) selected.add(choice);
          else { selected.delete(choice); input.checked = false; }
          previewBatch();
        });
        list.append(label);
      }
      if (!list.hasChildNodes()) list.textContent = "该节点没有身份唯一、未受管封禁且处于 Stopped/Running 的当前实例。";
      previewBatch();
    }
    fields.node.addEventListener("change", () => { if (!locked) selectNode(); });
    form.querySelector(".management-plan-fields").addEventListener("input", () => { if (!locked) previewBatch(); });
    selectNode();

    form.addEventListener("submit", async event => {
      event.preventDefault(); event.stopPropagation();
      if (locked || !connected(form)) return;
      const status = form.querySelector('[role="status"]');
      let sent = false;
      alert.hidden = true;
      try {
        if (!boundedInt(selected.size, 1, limit)) throw Error(`请选择 1–${limit} 个容器。`);
        const schedule = batchSchedule(fields, selected.size);
        const targets = [...selected].map(({target,uuid,status}, i) => {
          const allow_stop = status === "Running" && preview.querySelector(`[name="allow_stop"][value="${i}"]`)?.checked === true;
          if (status === "Running" && !allow_stop)
            throw Error(`请单独勾选 ${target} 的停机授权，或取消选择该容器。`);
          return {target,uuid,allow_stop};
        });
        if (fields.confirm.value !== confirmation()) throw Error(`确认文字不匹配，请准确输入「${confirmation()}」。`);
        const payload = {node:snapshot.id,node_revision:snapshot.revision,targets,...schedule,enabled:fields.enabled.checked,confirm:fields.confirm.value};
        locked = true;
        for (const field of form.querySelectorAll("input,select,button[type=submit]")) field.disabled = true;
        status.hidden = false;
        status.textContent = "正在复查计划和实例身份…";
        checkBatchAccess(owner);
        if (Number(fields.node.value) !== payload.node) throw Error(refreshPlan);
        checkBatchTargets(payload, rows);
        const latest = await readPlans(null);
        if (!connected(form)) return;
        checkBatchAccess(owner);
        checkBatchTargets(payload, latest.rows);
        status.textContent = "正在整批提交，返回列表不会撤回请求。请勿重复提交。";
        sent = true;
        batchWriting = true;
        const result = await api("backup/schedules/batch", payload);
        if (!connected(form)) return;
        checkBatchAccess(owner);
        checkBatchTargets(payload, latest.rows);
        checkBatchReceipt(result, payload, latest.rows);
        planNode = payload.node;
        showDetail(`已创建 ${targets.length} 个计划`, "仅保存计划，未立即执行备份。",
          `<p>${esc(snapshot.name)} · ${payload.enabled ? "已启用" : "未启用"}</p>
          <ol>${result.plans.map(plan => `<li class="management-plan-slot">${esc(plan.target)} · ${esc(periodText(plan))}</li>`).join("")}</ol>${back}`, {readOnly:true});
      } catch (error) {
        if (!connected(form)) return;
        if (locked) {
          fields.confirm.value = "";
          for (const consent of preview.querySelectorAll("input")) consent.checked = false;
          fields.enabled.checked = false;
        }
        status.hidden = true;
        const message = error.message === "Failed to fetch" ? "网络连接中断。" : error.message;
        alert.textContent = (sent ? "未能确认整批结果：" : "本次未提交：") + message +
          (locked ? " 不会自动重试，请返回计划列表刷新核对。" : "");
        alert.hidden = false;
        alert.scrollIntoView({block:"nearest"});
      } finally {
        if (sent) batchWriting = false;
      }
    });
  }

  function openPlanForm(plan = null, mode = "create", access = "normal") {
    if (!hasPermission("backup")) throw Error("需要主控与容器备份权限。");
    if (getState()?.demo) throw Error("演示模式不保存备份计划。");
    const reducing = mode === "delete" || mode === "disable";
    if (plan && !validPlan(plan)) throw Error("计划身份或配置不完整，请刷新列表。");
    const nodes = getState()?.nodes || [];
    const selectedNode = plan ? nodeFor(plan.node) : nodeFor(planNode) || nodes.find(n => !configNodeReason(n));
    if (plan && !selectedNode && access !== "orphan") throw Error(refreshPlan);
    if (plan && !reducing && configNodeReason(selectedNode)) throw Error(`${configNodeReason(selectedNode)}，无法新增授权或修改计划；仍可使用停用/删除入口。`);
    if (selectedNode && (typeof revisionOf(selectedNode) !== "string" || !revisionOf(selectedNode)))
      throw Error("节点管理版本缺失，请刷新后重试。");
    const title = mode === "delete" ? "确认删除备份计划" : mode === "disable" ? "确认停用备份计划" : plan ? "编辑备份计划" : "新建备份计划";
    showDetail(title, "修改需完整目标确认；不会立即执行备份。",
      `<form id="backup-plan-form" class="management-restore-form">
        ${plan ? `<div class="management-restore-summary"><b>${esc(planNodeLabel(plan,access))} · ${esc(plan.target)}</b><small>UUID ${esc(plan.uuid)} · 计划 ${esc(plan.id)}</small><small>当前所有者：${esc(plan.owner ?? "账号已移除 / 未确认")}。${planNotes[access] ?? "保存修改后由服务端绑定当前账号。"}</small></div>` : ""}
        ${reducing ? `<p class="note">${mode === "delete" ? "将删除计划及其时段观测，不删除已生成的归档或备份任务历史。统一操作记录独立保留 90 天，不随计划删除。" : "将停止后续计划调度，并取消尚未领取的计划任务。"}已经领取的任务不能撤回，可能仍在备份。不会停止正在运行的容器来执行本次设置。</p>` :
        `<label>节点<select name="node" ${plan ? "disabled" : ""}>${opts(nodes.filter(n => !plan || n.id === plan.node).map(n => [n.id,`${n.name}${configNodeReason(n) ? " · " + configNodeReason(n) : ""}`]), selectedNode?.id)}</select></label>
        <label>当前实例<select name="instance" required></select></label><small id="backup-plan-instance-note"></small>
        ${planFields(plan)}
        <small>全部时间按 UTC，不使用浏览器本地时区或夏令时。${planWindowNote}错过不补跑。</small>
        <label class="remote-backup-consent"><input name="allow_stop" type="checkbox"><span>我明确授权此计划为备份临时停止所选实例，可能中断业务且不保证恢复运行。Running 实例必须勾选。停机授权每次编辑默认清空，防止无意续授。</span></label>
        <label class="remote-backup-consent"><input name="enabled" type="checkbox" ${plan?.enabled ? "checked" : ""}><span>启用计划，允许后续 UTC 时段调度（新建默认关闭）。保存不是立即备份；宿主 Worker 未就绪时该时段会跳过。</span></label>`}
        <div class="management-restore-target">完整目标：<output id="backup-plan-full-target">${plan ? esc(plan.target) : "请选择当前实例"}</output></div>
        <label>完整输入 项目/实例 确认<input name="confirm" required autocomplete="off" spellcheck="false" maxlength="257"></label>
        <p class="error" role="alert" hidden></p><p class="note" role="status" hidden></p>
        <div class="row management-actions"><button type="submit" class="${reducing ? "danger" : "primary"}">${mode === "delete" ? "确认删除计划" : mode === "disable" ? "确认停用计划" : "确认保存完整配置"}</button>${button("取消并返回计划列表", "backupPlanBack")}</div>
      </form>`);
    const form = $("#backup-plan-form");
    form.planIntent = {mode, plan, access, node:plan?.node ?? selectedNode?.id ?? null,
      revision:access === "orphan" ? plan.orphan_revision : revisionOf(selectedNode)};
    form.addEventListener("submit", event => {
      event.preventDefault(); event.stopPropagation();
      void submitPlan(form);
    });
    if (!reducing) {
      const syncInstance = () => {
        const choice = form.elements.instance.value !== "" ? form.planChoices?.[Number(form.elements.instance.value)] : null;
        $("#backup-plan-full-target").textContent = choice?.target || "无可配置的当前实例";
        $("#backup-plan-instance-note").textContent = choice ? `UUID ${choice.uuid} · ${choice.status}；Worker 就绪不是配置条件，执行时会另行检查。` : "该节点没有身份唯一、未受管封禁且处于 Stopped/Running 的当前实例。";
        form.elements.allow_stop.checked = false;
        form.elements.allow_stop.required = choice?.status === "Running";
        form.elements.confirm.setCustomValidity("");
      };
      const syncNode = () => {
        const node = nodeFor(Number(form.elements.node.value));
        form.planIntent.node = node?.id ?? null;
        form.planIntent.revision = revisionOf(node);
        form.planChoices = planChoices(node);
        const preferred = plan ? form.planChoices.findIndex(choice => choice.target === plan.target && choice.uuid === plan.uuid) : 0;
        form.elements.instance.innerHTML = opts(form.planChoices.map((choice,index) => [index,`${choice.target} · ${choice.status}`]), preferred);
        if (preferred < 0) {
          const unavailable = document.createElement("option");
          unavailable.value = ""; unavailable.textContent = "原实例身份已变化，请重新选择当前实例或使用停用/删除";
          unavailable.selected = true; form.elements.instance.prepend(unavailable);
        }
        if (!form.planChoices.length) form.elements.instance.innerHTML = '<option value="">无可配置的当前实例</option>';
        syncInstance();
      };
      const syncCadence = () => {
        const weekly = form.elements.cadence.value === "weekly";
        $("#backup-plan-weekday").hidden = !weekly;
        form.elements.weekday.disabled = !weekly;
      };
      form.elements.node.addEventListener("change", syncNode);
      form.elements.instance.addEventListener("change", syncInstance);
      form.elements.cadence.addEventListener("change", syncCadence);
      syncNode(); syncCadence();
    }
    form.elements.confirm.addEventListener("input", () => form.elements.confirm.setCustomValidity(""));
  }

  async function submitPlan(form) {
    if (!connected(form) || form.submitted) return;
    const errorPanel = form.querySelector('[role="alert"]'), statusPanel = form.querySelector('[role="status"]');
    const intent = form.planIntent, node = nodeFor(intent.node), reducing = ["disable","delete"].includes(intent.mode);
    let sent = false;
    errorPanel.hidden = true;
    try {
      if (!hasPermission("backup")) throw Error("当前账号已无备份权限，本次未提交。");
      if (getState()?.demo) throw Error("演示模式不保存备份计划。");
      if (intent.plan && planAccess(intent.plan) !== intent.access) throw Error(refreshPlan);
      if (intent.access !== "normal" && intent.mode !== "delete") throw Error(refreshPlan);
      const revision = intent.access === "orphan" ? intent.plan.orphan_revision : revisionOf(node);
      if (typeof revision !== "string" || !revision || revision !== intent.revision)
        throw Error("节点管理版本或模式已变化，本次未提交；请刷新并重新确认。");
      let payload;
      if (reducing) {
        const plan = intent.plan;
        payload = intent.mode === "delete" ? {action:"delete",node:plan.node,id:plan.id,confirm:form.elements.confirm.value} :
          {action:"update",node:plan.node,id:plan.id,target:plan.target,uuid:plan.uuid,cadence:plan.cadence,weekday:plan.weekday,
            hour:plan.hour,minute:plan.minute,window_minutes:plan.window_minutes,allow_stop:plan.allow_stop,enabled:false,confirm:form.elements.confirm.value};
      } else {
        const reason = configNodeReason(node);
        if (reason) throw Error(`${reason}，本次未提交。`);
        const selected = form.elements.instance.value;
        const choice = selected !== "" ? form.planChoices?.[Number(selected)] : null;
        const current = choice && planChoices(node).find(row => row.target === choice.target && row.uuid === choice.uuid);
        if (!current) throw Error("当前实例身份缺失、已变化或不可备份，本次未提交。");
        if (current.status === "Running" && !form.elements.allow_stop.checked) throw Error("Running 实例必须明确勾选停机授权，本次未提交。");
        payload = {action:intent.mode,node:node.id,target:choice.target,uuid:choice.uuid,cadence:form.elements.cadence.value,
          weekday:form.elements.cadence.value === "daily" ? null : Number(form.elements.weekday.value),
          hour:Number(form.elements.hour.value),minute:Number(form.elements.minute.value),window_minutes:Number(form.elements.window_minutes.value),
          allow_stop:form.elements.allow_stop.checked,enabled:form.elements.enabled.checked,confirm:form.elements.confirm.value,
          ...(intent.plan ? {id:intent.plan.id} : {})};
        if (!["daily","weekly"].includes(payload.cadence) || (payload.cadence === "weekly" && !boundedInt(payload.weekday,0,6)) ||
            !boundedInt(payload.hour,0,23) || !boundedInt(payload.minute,0,59) || !boundedInt(payload.window_minutes,1,60))
          throw Error("UTC 周期、时间或领取窗口超出允许范围。");
      }
      const target = reducing ? intent.plan.target : payload.target;
      if (payload.confirm !== target) {
        form.elements.confirm.setCustomValidity("请精确输入完整的 项目/实例。");
        form.reportValidity(); throw Error("完整目标确认不匹配，本次未提交。");
      }
      if (!form.reportValidity()) return;
      form.submitted = true;
      for (const field of form.querySelectorAll("input,select,button[type=submit]")) field.disabled = true;
      form.querySelector('[data-action="backupPlanBack"]').textContent = "返回计划列表（不会撤回已提交设置）";
      statusPanel.textContent = "正在提交一次计划设置…不会自动重试。"; statusPanel.hidden = false;
      sent = true;
      payload[intent.access === "orphan" ? "orphan_revision" : "node_revision"] = revision;
      const result = await api("backup/schedule", payload);
      if (!canRead(form)) return;
      if (result?.ok !== true || (intent.mode === "delete" ? result.id !== intent.plan.id :
          !validPlan(result.plan) || (intent.plan && result.plan.id !== intent.plan.id) ||
          ["node","target","uuid","cadence","weekday","hour","minute","window_minutes","allow_stop","enabled"].some(key => result.plan[key] !== payload[key])))
        throw Error("主控没有返回与提交配置一致的有效回执，结果尚未确认。");
      showDetail(intent.mode === "delete" ? "计划已删除" : intent.mode === "disable" ? "计划已停用" : "计划配置已保存", "仅确认计划设置；没有执行备份，也不代表归档已生成。",
        `<p>目标 ${esc(target)}</p>${intent.mode !== "delete" ? `<p>${badge(result.plan.enabled ? "已启用" : "已停用", result.plan.enabled ? "ok" : "unknown")} · ${esc(periodText(result.plan))}</p><p>下次 UTC：${result.plan.enabled ? utcTime(result.plan.next_at) : "已停用，无调度"}</p>` : ""}
        <p class="note">${intent.access !== "normal" ? "仅删除遗留计划及其时段观测，已生成的归档和备份任务历史不受影响。" : "维护窗口只限制下发/领取，错过不补跑。停用、删除或修改不能撤回已领取任务；请查看实例备份历史核对执行结果。"}</p>${button("返回计划列表", "backupPlanBack")}`, {readOnly:true});
    } catch (error) {
      if (!connected(form)) return;
      statusPanel.hidden = true;
      errorPanel.textContent = error.message + (sent ? " 本次不会自动重试，请返回计划列表刷新核对后再操作。" : "");
      errorPanel.hidden = false;
    }
  }

  function openReceipt(row, snapshotAt) {
    showDetail("备份任务回执", `${row.node_name} · ${row.target}`,
      `<div id="backup-receipt-view">${button("返回任务历史", "backupHistoryBack")}<p>实例 UUID：${esc(row.uuid)}</p><p>领取时间：${safeTime(row.claimed)}</p>${renderBackupSummary(row, {snapshotAt})}
      <p class="note">已领取不代表正在停机或上传；最近阶段观测仅为查询快照，不保证实时连接。阶段时间线可能晚于终态送达。归档信息由被控报告，并非远端对象或可恢复性的独立验证。</p>
      ${restorable(row) ? `${button("恢复到新实例…", "restoreOpen")}<small>仅使用本节点近 30 天内保留的成功备份回执；需要宿主机独立授权。不覆盖原实例，默认不启动；提交前还需确认。</small>` : '<small>本回执没有完整的成功归档信息，不提供恢复入口。</small>'}</div>`, {readOnly:true});
    const panel = $("#backup-receipt-view");
    panel.receipt = row;
    panel.snapshotAt = snapshotAt;
  }

  async function openRestore(row) {
    if (!hasPermission("backup")) throw Error("需要主控与容器备份权限。");
    if (!restorable(row)) throw Error("只能从本节点保留的成功备份回执发起恢复。");
    const node = nodeFor(row.node), revision = revisionOf(node);
    if (!node || typeof revision !== "string" || !revision || revision.length > 256)
      throw Error("节点身份或管理版本缺失，请刷新主控后重试。");
    if (getState()?.demo) throw Error("演示模式不提交恢复。");
    showDetail("恢复到新实例", `${node.name} · 来源 ${row.target}`,
      `<div id="restore-options-view"><p role="status">正在读取被控独立恢复授权…</p></div>`, {readOnly:true});
    const panel = $("#restore-options-view"), request = {};
    panel.request = request;
    const active = () => canRead(panel) && panel.request === request;
    try {
      const options = await api("restore/options", {id:row.node});
      if (!active()) return;
      if (revisionOf(nodeFor(row.node)) !== revision || getState()?.demo)
        throw Error("节点身份或管理状态已变更，请刷新并重新打开恢复确认。");
      if (!options || typeof options.ready !== "boolean" || typeof options.busy !== "boolean" ||
          (options.ready && (!localName(options.project) || !localName(options.pool))))
        throw Error("主控未提供有效的恢复授权信息，请确认主控与被控已更新。");
      if (!options.ready || options.busy || nodeFor(row.node)?.online !== true) {
        panel.innerHTML = `<p class="note">${options.busy ? "节点正在执行互斥维护任务，暂不能恢复。" : !options.ready ? "被控尚未报告独立恢复授权就绪。请在宿主机由 root 配置授权的项目及存储池。" : "节点离线或尚未上报，暂不能恢复。"}</p>
          <small>项目与存储池只接受宿主机 root 预授权；网页不能放宽授权，也不接收任意 URL、WebDAV 凭据或本地路径。</small>${button("返回备份历史", "backupHistoryBack")}`;
        return;
      }
      showDetail("确认恢复到新实例", `${node.name} · 来源 ${row.target}`,
        `<form id="restore-request-form" class="management-restore-form">
          <div class="management-restore-summary"><b>仅同节点恢复</b><small>来源备份任务：${esc(row.id)}</small><small>来源实例：${esc(row.target)} · UUID ${esc(row.uuid)}</small>
          <small>宿主机授权项目：${esc(options.project)} · 存储池：${esc(options.pool)}（网页不可更改）</small></div>
          <label>新实例名称<input name="new_name" autocomplete="off" maxlength="63" pattern="[A-Za-z]([A-Za-z0-9\\-]{0,61}[A-Za-z0-9])?" placeholder="例如 restored-instance" required></label>
          <small>以英文字母开头，仅字母、数字和连字符，最长 63 位且不能以连字符结尾。</small>
          <div class="management-restore-target">完整恢复目标：<output id="restore-full-target">${esc(options.project)}/（请输入新名称）</output></div>
          <label>完整输入上方 项目/新名称 确认<input name="confirm" autocomplete="off" spellcheck="false" required maxlength="192"></label>
          <label class="remote-backup-consent"><input name="consent" type="checkbox" required><span>我确认：恢复到新实例、不覆盖任何已有实例，默认不启动。被控必须已取得独立宿主授权；导入完成不代表业务可用，需管理员另行核验。</span></label>
          <p class="note">主控只下达回执引用，不接收任意下载 URL 或凭据。没有执行结果时不得重复提交；请先查看恢复历史。无法确认新身份或 Stopped 状态的结果需要人工核查。</p>
          <p class="error" role="alert" hidden></p><p class="note" role="status" hidden></p>
          <div class="row management-actions"><button type="submit" class="danger">确认排队恢复</button>${button("取消并返回备份历史", "backupHistoryBack")}</div>
        </form>`);
      const form = $("#restore-request-form");
      form.restoreIntent = {node:row.node, source:row.id, project:options.project, revision, sourceTarget:row.target};
      form.elements.new_name.addEventListener("input", () => {
        $("#restore-full-target").textContent = `${options.project}/${form.elements.new_name.value || "（请输入新名称）"}`;
        form.elements.confirm.setCustomValidity("");
      });
      form.elements.confirm.addEventListener("input", () => form.elements.confirm.setCustomValidity(""));
      // Own this submit so the generic app handler cannot close the dialog or
      // display a generic success before the restore contract is validated.
      form.addEventListener("submit", event => {
        event.preventDefault(); event.stopPropagation();
        void submitRestore(form);
      });
    } catch (error) {
      if (active()) panel.innerHTML = `<p class="error" role="alert">${esc(error.message)}</p>${button("返回备份历史", "backupHistoryBack")}`;
    }
  }

  async function submitRestore(form) {
    if (!connected(form) || form.submitted) return;
    const errorPanel = form.querySelector('[role="alert"]');
    const statusPanel = form.querySelector('[role="status"]');
    const intent = form.restoreIntent;
    const submit = form.querySelector('[type="submit"]');
    let sent = false;
    errorPanel.hidden = true;
    try {
      if (!hasPermission("backup")) throw Error("当前账号已无备份权限，本次未提交。");
      const node = nodeFor(intent.node);
      if (getState()?.demo || !node || node.online !== true || revisionOf(node) !== intent.revision)
        throw Error("节点身份、在线状态或管理版本已变更，本次未提交。请刷新后重新打开确认。");
      const name = form.elements.new_name.value;
      const target = `${intent.project}/${name}`;
      if (!instanceName(name)) throw Error("请填写有效的新实例名称。");
      if (form.elements.confirm.value !== target) {
        form.elements.confirm.setCustomValidity("请精确输入完整的 项目/新实例名称。");
        form.reportValidity();
        throw Error("完整目标确认不匹配，本次未提交。");
      }
      if (!form.elements.consent.checked || !form.reportValidity())
        throw Error("请确认不覆盖、不自动启动和独立宿主授权后再提交。");
      if (target === intent.sourceTarget || node.instances?.some(row => `${row.project || "default"}/${row.name}` === target))
        throw Error("目标名称与现有实例或来源实例相同；请选择新的名称，不会覆盖原实例。");
      form.submitted = true;
      submit.disabled = true;
      for (const field of form.querySelectorAll("input")) field.disabled = true;
      form.querySelector('[data-action="backupHistoryBack"]').textContent = "返回备份历史（不会取消已提交请求）";
      statusPanel.textContent = "正在提交一次恢复请求…请勿重复操作。";
      statusPanel.hidden = false;
      sent = true;
      const result = await api("restore/request", {id:intent.node, source_job:intent.source,
        new_name:name, confirm:target, node_revision:intent.revision});
      if (!canRead(form)) return;
      if (!result || !validUUID(result.id) || !["pending", "claimed"].includes(result.status))
        throw Error("主控未返回有效的排队回执，不能确认请求结果。");
      showDetail("恢复请求已登记", "仅表示主控已登记，不代表被控导入完成或业务可用。",
        `<p>目标：${esc(target)}</p><p>任务：${esc(result.id)}</p><p>状态：${esc(restoreStatuses[result.status])}</p>
        <p class="note">请在恢复历史查看被控结果。只有被控确认导入后 Stopped 状态及新的实例身份，才可视为导入确认；不会覆盖或自动启动。无结果时不要重复下发。</p>
        ${button("查看恢复历史", "restoreHistory", intent.node)}`, {readOnly:true});
    } catch (error) {
      if (!connected(form)) return;
      statusPanel.hidden = true;
      errorPanel.textContent = error.message + (sent ? " 本次请求不会自动重试。请先查看恢复历史核对是否已登记，再决定下一步。" : "");
      errorPanel.hidden = false;
      if (sent && hasPermission("backup")) {
        const history = document.createElement("button");
        history.type = "button"; history.dataset.action = "restoreHistory";
        history.dataset.id = String(intent.node); history.textContent = "查看恢复历史核对结果";
        errorPanel.after(history);
      }
    }
  }

  async function openRestoreHistory(node = historyQuery?.node ?? null) {
    if (!hasPermission("backup")) throw Error("需要主控与容器备份权限。");
    restoreHistoryQuery = {node, before:null, limit:25};
    showDetail("容器恢复任务历史", "独立恢复记录 · 不自动重试，不自动启动新实例。",
      `<div class="management-filters"><label>节点<select id="restore-history-node">${opts([["","全部当前节点"], ...(getState()?.nodes || []).map(n => [n.id,n.name])], node)}</select></label></div>
      <div class="row management-actions">${button("返回备份历史", "backupHistoryBack")}${button("刷新 / 返回第一页", "restoreHistoryRefresh")}</div>
      <div id="restore-history-view"></div><small>仅查询同节点恢复任务；来源为保留约 30 天的成功备份回执。记录不存在不证明没有执行。被控报告导入成功也不等于业务可用；结果不确定时先人工核查。</small>`, {readOnly:true});
    await loadRestoreHistory();
  }

  async function loadRestoreHistory() {
    const panel = $("#restore-history-view");
    if (!canRead(panel) || !restoreHistoryQuery) return;
    const query = {...restoreHistoryQuery}, request = {};
    panel.request = request;
    const active = () => canRead(panel) && panel.request === request;
    panel.innerHTML = '<p role="status">正在读取恢复任务历史…</p>';
    try {
      const data = await api("restore/history", query);
      if (!active()) return;
      if (!Array.isArray(data?.rows) || data.rows.length > query.limit ||
          (data.next_before !== null && (!Number.isSafeInteger(data.next_before) || data.next_before < 1 ||
            (query.before !== null && data.next_before >= query.before))))
        throw Error("主控未提供有效的恢复历史，请确认已更新主控。");
      panel.innerHTML = `<small>查询于 ${safeTime(data.generated_at)} · 每页最多 25 条 · ${query.before ? "后续页" : "第一页"}</small>
        <div class="management-history-list">${data.rows.map(row => {
          if (!row || typeof row !== "object" || !validUUID(row.id) || !Number.isSafeInteger(row.seq) || row.seq < 1 ||
              !Number.isSafeInteger(row.node) || row.node < 1 || (query.node !== null && row.node !== query.node) ||
              !validUUID(row.source_job) || !validTarget(row.target) || !validUUID(row.source_uuid))
            throw Error("恢复历史中存在身份不完整或范围不匹配的记录，不能安全展示为成功。");
          const identityConfirmed = row.status === "succeeded" && validUUID(row.uuid) &&
            row.uuid.toLowerCase() !== row.source_uuid.toLowerCase() && Number.isSafeInteger(row.created) && row.created > 0 &&
            Number.isSafeInteger(row.claimed) && row.claimed >= row.created && Number.isSafeInteger(row.finished) && row.finished >= row.claimed;
          const label = row.status === "succeeded" ? identityConfirmed ? "被控确认导入 · Stopped 新身份" : "结果需核查 · 新身份未确认" : Object.hasOwn(restoreStatuses, row.status) ? restoreStatuses[row.status] : "状态未知";
          const review = row.status !== "uncertain" ? "" : boundedInt(row.reviewed, 1, 253402300799) ?
            `<p class="note">root已记录人工核实，不等于导入成功。<small>记录时间 ${utcTime(row.reviewed)}（UTC）；本记录仍是结果未确认，不会自动重试。</small></p>` :
            '<p class="note">待本机root核查，节点业务写已暂停。<small>请由被控宿主机 root 检查实际实例与导入任务状态后，执行 <code>sudo iaudit remote-restore-review</code> 记录人工核实。网页不能解除此暂停。</small></p>';
          return `<article class="management-history-card"><div class="row"><b>${esc(row.node_name)} · ${esc(row.target)}</b><div class="spacer"></div>${badge(label, identityConfirmed ? "ok" : ["pending","claimed"].includes(row.status) ? "unknown" : "warn")}</div>
            <small>恢复任务 ${esc(row.id)} · 来源备份 ${esc(row.source_job)}</small><small>来源 UUID ${esc(row.source_uuid)}</small>
            <small>新实例 UUID：${validUUID(row.uuid) ? esc(row.uuid) : "尚未确认"}</small>
            <small>创建 ${safeTime(row.created)} · 领取 ${safeTime(row.claimed)} · 结束 ${safeTime(row.finished)}</small>
            ${row.error ? `<p class="error">${esc(row.error)}</p>` : ""}
            ${review}
            <small>${identityConfirmed ? "仅被控确认已导入为 Stopped 新实例；未验证应用、数据完整性或业务可用性。" : "排队、领取和未知状态均不代表导入成功；不会自动启动或自动重试。"}</small></article>`;
        }).join("") || '<p class="empty">所选节点暂无保留恢复任务。</p>'}</div>
        <div class="row management-actions">${button("返回第一页", "restoreHistoryRefresh", "", !query.before)}${button("更早任务", "restoreHistoryNext", data.next_before ?? "", data.next_before === null)}</div>`;
    } catch (error) {
      if (active()) panel.innerHTML = `<p class="error" role="alert">${esc(error.message)}</p>${button("重试当前查询", "restoreHistoryRetry")}`;
    }
  }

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
      <div id="backup-history-scope"></div><div class="row management-actions">${button("刷新 / 返回第一页", "backupHistoryRefresh")}${button("恢复任务历史", "restoreHistory")}${button("计划备份", "backupPlans")}</div>
      <div id="backup-history-view"></div>
      <small>历史按任务创建时间筛选，完成记录最多约保留 30 天，节点重绑/撤销会清除该节点任务；没有记录不等于从未备份。查询不执行备份或恢复；仅成功回执详情可进入独立恢复确认。</small>`, {readOnly:true});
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
    if (action.startsWith("backupPlan")) {
      if (!hasPermission("backup")) throw Error("需要主控与容器备份权限。");
      if (action === "backupPlans") {
        const node = id ? nodeFor(Number(id)) : null;
        if (id && !node) throw Error("节点已变更，请刷新后重试。");
        await openPlans(node?.id ?? ($("#backup-history-view") ? historyQuery?.node : null) ?? null);
      } else if (action === "backupPlanRefresh") await loadPlans();
      else if (action === "backupPlanBack") await openPlans(planNode);
      else if (action === "backupPlanCreate") {
        if (canRead($("#backup-plan-view"))) openPlanForm();
      } else if (action === "backupPlanBatch") {
        const panel = $("#backup-plan-view");
        if (canRead(panel) && panel.querySelector('[data-action="backupPlanBatch"]')) await openBatchForm();
      } else if (["backupPlanEdit","backupPlanDisable","backupPlanDelete","backupPlanHistory"].includes(action)) {
        const panel = $("#backup-plan-view"), index = Number(id);
        if (!canRead(panel) || !Number.isSafeInteger(index) || index < 0) return true;
        const row = panel.rows?.[index];
        if (!row) return true;
        const {plan,access} = row;
        if (access === "blocked" || access !== planAccess(plan) || row.revision !== revisionOf(nodeFor(plan.node)))
          throw Error(refreshPlan);
        if (access !== "normal" && action !== "backupPlanDelete") throw Error(planNotes[access]);
        if (action === "backupPlanHistory") await openHistory({node:plan.node,target:plan.target,uuid:plan.uuid});
        else openPlanForm(plan, action === "backupPlanDisable" ? "disable" : action === "backupPlanDelete" ? "delete" : "update", access);
      } else return false;
      return true;
    }
    if (action.startsWith("restore") && action !== "restoreGuide") {
      if (!hasPermission("backup")) throw Error("需要主控与容器备份权限。");
      if (action === "restoreOpen") {
        const panel = $("#backup-receipt-view");
        if (canRead(panel)) await openRestore(panel.receipt);
      } else if (action === "restoreHistory") {
        const node = id ? nodeFor(Number(id)) : null;
        if (id && !node) throw Error("节点已变更，请刷新后重试。");
        await openRestoreHistory(node?.id ?? historyQuery?.node ?? null);
      } else if (action === "restoreHistoryRefresh" || action === "restoreHistoryRetry") {
        if (!restoreHistoryQuery || !$("#restore-history-view")) return true;
        if (action === "restoreHistoryRefresh") restoreHistoryQuery.before = null;
        await loadRestoreHistory();
      } else if (action === "restoreHistoryNext") {
        const before = Number(id);
        if (!restoreHistoryQuery || !Number.isSafeInteger(before) || before < 1) return true;
        restoreHistoryQuery.before = before;
        await loadRestoreHistory();
      } else return false;
      return true;
    }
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
      else openReceipt(row, $("#backup-history-view").snapshotAt);
    } else if (action === "instanceBackupHistory") return false; // The owning page resolves the live instance identity.
    else return false;
    return true;
  }

  function handleChange(event) {
    if (event.target.id === "backup-plan-node") {
      if (!canRead($("#backup-plan-view"))) return true;
      const value = event.target.value, node = value ? nodeFor(Number(value)) : null;
      if (value && !node) return true;
      planNode = node?.id ?? null;
      void loadPlans();
      return true;
    }
    if (event.target.id === "restore-history-node") {
      if (!$("#restore-history-view") || !restoreHistoryQuery || !hasPermission("backup")) return true;
      const node = event.target.value ? nodeFor(Number(event.target.value)) : null;
      if (event.target.value && !node) return true;
      Object.assign(restoreHistoryQuery, {node:node?.id ?? null, before:null});
      void loadRestoreHistory();
      return true;
    }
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
  return {openHealth, openHistory, openRestore, handleAction, handleChange};
}
