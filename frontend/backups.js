// Controller snapshots are read on entry, node selection and explicit refresh only.
const statuses = {pending:"待领取", claimed:"已领取", succeeded:"已完成", failed:"失败", expired:"已过期"};
const results = {listed:"已读取目录", verified:"字节一致", missing:"对象缺失", mismatch:"字节不一致", failed:"操作失败"};
const confirmations = {list:"读取归档目录", verify:"回读校验"};
const integer = n => Number.isSafeInteger(n) && n >= 0;
const uuid = s => typeof s === "string" && /^[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}$/i.test(s) &&
  s !== "00000000-0000-0000-0000-000000000000";
const revision = n => n.management_revision ?? n.revision;
const running = job => ["pending", "claimed"].includes(job?.status);
const instanceKey = receipt => receipt ? `${receipt.target}@${receipt.uuid}` : "unmatched";

// Same receipt identity and artifact format as the management restore dialog. Never
// infer a target from an object name or substitute a currently running namesake.
function matchedReceipt(node, object) {
  const r = object.receipt, a = r?.artifact;
  if (r?.node !== node || r.status !== "succeeded" || !uuid(r.id) || !uuid(r.uuid) ||
      typeof r.target !== "string" || !/^[a-z0-9][a-z0-9_.-]{0,127}\/[a-z0-9][a-z0-9_.-]{0,127}$/i.test(r.target) ||
      r.target.includes("..") || a?.object_name !== object.object_name ||
      !/^ia-backup-[0-9a-f]{64}\.tar\.gz$/.test(object.object_name) ||
      !integer(a.size_bytes) || !a.size_bytes || typeof a.sha256 !== "string" || !/^[0-9a-f]{64}$/.test(a.sha256)) return null;
  return r;
}

function readSnapshot(data, selected, nodes) {
  const rows = new Map(), invalid = Error("归档快照不完整或节点版本已变化，请刷新主控快照。");
  if (!integer(data?.ts) || !Array.isArray(data.nodes)) throw invalid;
  for (const row of data.nodes) {
    const n = nodes.get(row?.node);
    if (!n || !integer(n.id) || n.id === 0 || rows.has(n.id) || (selected !== null && n.id !== selected) ||
        typeof row.node_revision !== "string" || !row.node_revision || row.node_revision !== revision(n) ||
        ![row.ready, row.busy, row.restore_ready, row.restore_busy].every(v => typeof v === "boolean")) throw invalid;
    const {latest, catalog} = row;
    if (latest !== null && (!uuid(latest?.id) || !Object.hasOwn(confirmations, latest.action) ||
        !Object.hasOwn(statuses, latest.status) || (latest.result !== null && !Object.hasOwn(results, latest.result)) ||
        !integer(latest.created) || !(latest.finished === null || integer(latest.finished)) ||
        !(latest.source_job === null || uuid(latest.source_job)))) throw invalid;
    const entries = [];
    if (catalog !== null) {
      if (!integer(catalog?.observed) || typeof catalog.truncated !== "boolean" ||
          ![catalog.quota_used, catalog.quota_available].every(v => v === null || integer(v))) throw invalid;
      if (selected === null) {
        if (!integer(catalog.count)) throw invalid;
      } else {
        if (!Array.isArray(catalog.objects) || catalog.objects.length > 256) throw invalid;
        const names = new Set(), jobs = new Set();
        for (const obj of catalog.objects) {
          if (typeof obj?.object_name !== "string" || !obj.object_name || names.has(obj.object_name) ||
              !(obj.size_bytes === null || integer(obj.size_bytes)) || !(obj.modified === null || integer(obj.modified))) throw invalid;
          names.add(obj.object_name);
          const receipt = matchedReceipt(n.id, obj);
          if (receipt && jobs.has(receipt.id)) throw invalid;
          if (receipt) jobs.add(receipt.id);
          const conflict = !!receipt && obj.size_bytes !== null && obj.size_bytes !== receipt.artifact.size_bytes;
          const v = obj.verification;
          if (v != null && (!["verified", "missing", "mismatch", "failed"].includes(v.result) ||
              !integer(v.observed) || v.observed > data.ts)) throw invalid;
          const restoreBlock = conflict ? "目录与回执长度不同，请核实后重新读取目录。" :
            v && v.result !== "verified" ? "最近回读未通过，请先重新回读校验。" : "";
          entries.push({obj, receipt, conflict, restoreBlock});
        }
      }
    }
    rows.set(n.id, {...row, entries});
  }
  if (selected !== null && !rows.has(selected)) throw invalid;
  return rows;
}

export function createBackupViews({api, hasPermission, getState, isActive, escapeHTML:esc,
  formatDate:date, formatBytes:bytes, showDetail, openHistory, openRestore}) {
  let page = null;
  const nodes = () => getState()?.nodes || [];
  const context = () => {
    const {administrator:a, demo} = getState() || {};
    return JSON.stringify([a?.id, a?.username, a?.superuser, [...(a?.permissions || [])].sort(), demo,
      nodes().map(n => [n.id, n.management_revision, n.revision]).sort((a,b) => a[0] - b[0])]);
  };
  const active = p => !!p && p === page && p.main.isConnected && isActive() && hasPermission("backup") && p.context === context();
  const time = ts => integer(ts) && ts > 0 ? esc(date(ts)) : "未知";
  const size = value => integer(value) ? esc(bytes(value)) : "未知";
  const badge = (text, tone = "") => `<span class="badge ${tone}">${esc(text)}</span>`;
  const button = (label, action, id, disabled = false, css = "") =>
    `<button type="button" class="${css}" data-action="${action}" data-id="${esc(id)}"${disabled ? " disabled" : ""}>${esc(label)}</button>`;
  const option = (value, label, selected) => `<option value="${esc(value ?? "")}"${value === selected ? " selected" : ""}>${esc(label)}</option>`;
  const access = (name, ready, busy) => badge(`${name} · ${ready === true ? "已就绪" : ready === false ? "未就绪" : "未知"}${busy ? " · 忙碌" : ""}`,
    busy ? "warn" : ready === true ? "" : "gray");

  function closeConfirmation(p) {
    const dialog = p.form?.closest("dialog");
    if (p.form?.isConnected && dialog?.open) dialog.close();
    p.form = null;
  }
  function dispose() {
    const p = page;
    page = null;
    if (!p) return;
    closeConfirmation(p);
    if (p.main.querySelector("#backups-page")) p.main.replaceChildren();
  }
  function mount(main) {
    if (!isActive() || !hasPermission("backup")) { dispose(); return; }
    if (page?.main === main && active(page)) {
      // Only redraw for dashboard fields that are actually shown. Keep focus and filters on ordinary polls.
      if (page.display !== displayKey() || !main.querySelector("#backups-page")) render(page);
      return;
    }
    dispose();
    page = {main, context:context(), node:null, instance:"", rows:new Map(), waiting:new Map()};
    return refresh(page, null);
  }
  const displayKey = () => JSON.stringify(nodes().map(n => [n.id, n.name, n.online, n.remote_backup_ready, n.remote_backup_busy]));

  async function refresh(p, node) {
    if (!active(p) || p.writing) return;
    closeConfirmation(p);
    const ticket = {};
    p.loading = ticket;
    if (node !== p.node) p.instance = "";
    p.node = node;
    p.rows.clear();
    p.error = "";
    p.ts = null;
    render(p);
    try {
      const data = await api("backup/archives", {node});
      if (!active(p) || p.loading !== ticket) return;
      p.rows = readSnapshot(data, node, new Map(nodes().map(n => [n.id,n])));
      p.ts = data.ts;
      for (const row of p.rows.values()) {
        const queued = p.waiting.get(row.node);
        if (queued && (!queued.id || row.latest?.id === queued.id ||
            (row.latest && row.latest.id !== queued.previous))) p.waiting.delete(row.node);
      }
    } catch (error) {
      if (!active(p) || p.loading !== ticket) return;
      p.error = error?.message || "读取主控快照失败。";
    }
    p.loading = null;
    render(p);
  }

  function blocked(p, n, row, restore = false) {
    if (getState().demo) return "演示模式只读。";
    if (n?.online !== true) return "节点离线或尚未上报。";
    if (p.loading || !row || row.node_revision !== revision(n)) return "请先读取当前节点的主控快照。";
    if (p.writing || p.waiting.has(n.id)) return "请刷新主控快照确认任务状态。";
    if (n.remote_backup_busy !== false || row.busy || row.restore_busy || running(row.latest))
      return "节点忙碌或空闲状态未知，请稍后刷新主控快照。";
    if (restore ? !row.restore_ready : !row.ready) return restore ? "独立恢复授权未就绪。" : "独立归档授权未就绪。";
    return "";
  }

  function latestTask(job) {
    if (!job) return "<small>暂无归档任务记录</small>";
    return `<small>最近任务：${confirmations[job.action]} · ${statuses[job.status]}${job.result ? ` · ${results[job.result]}` : ""}
      · 创建 ${time(job.created)}${job.finished ? ` · 结束 ${time(job.finished)}` : ""}</small>
      <small>任务 ${esc(job.id)}${job.source_job ? ` · 来源 ${esc(job.source_job)}` : ""}</small>`;
  }
  function nodeCard(p, n) {
    const row = p.rows.get(n.id), c = row?.catalog, queued = p.waiting.get(n.id);
    const selected = p.node !== null, reason = blocked(p, n, row);
    const summary = c ? `<small>目录观测 ${time(c.observed)} · ${c.truncated ? "已截断，仅显示" : "共"} ${selected ? row.entries.length : c.count} 个对象</small>
      <small>配额已用 ${size(c.quota_used)} · 可用 ${size(c.quota_available)}</small>` :
      `<small>${row ? "目录未知 · 尚无目录快照，不代表远端为空。" : "尚无此节点的主控快照。"}</small>`;
    return `<article class="management-health-card archive-node">
      <div class="row management-actions"><b>${esc(n.name)} · #${esc(n.id)}</b>${badge(n.online === true ? "在线" : "离线", n.online === true ? "" : "gray")}
        <div class="spacer"></div>${selected ? button("读取归档目录", "archiveList", n.id, !!reason) : button("查看归档", "archiveNode", n.id)}</div>
      <div class="row management-actions">${access("备份", n.remote_backup_ready, n.remote_backup_busy)}${access("恢复", row?.restore_ready, row?.restore_busy)}${access("归档", row?.ready, row?.busy || running(row?.latest))}</div>
      ${summary}${row ? latestTask(row.latest) : ""}
      ${queued ? `<p class="note" role="status">${esc(queued.text)}</p>` : ""}
      ${selected && reason && !p.loading && !queued ? `<small>${esc(reason)}</small>` : ""}
      <div class="row management-actions">${button("计划与批量", "backupPlans", n.id)}${button("备份历史", "backupHistory", n.id)}${button("恢复历史", "restoreHistory", n.id)}</div>
    </article>`;
  }
  function objectCard(p, n, row, {obj, receipt:r, conflict, restoreBlock}) {
    const v = obj.verification;
    const verification = ["verified", "missing", "mismatch", "failed"].includes(v?.result) && integer(v.observed) ?
      `${badge(`回读 · ${results[v.result]}`, v.result === "verified" ? "" : "warn")}<small>上次回读 ${time(v.observed)} · 仅代表当时状态</small>` : badge("回读结果未知", "gray");
    return `<article class="management-history-card archive-object">
      <div class="row management-actions"><b>${r ? esc(r.target) : "未匹配"}</b><div class="spacer"></div>
        ${!r ? badge("无匹配成功回执", "gray") : conflict ? badge("长度冲突", "warn") : badge("已匹配成功回执")}${verification}</div>
      <small>对象 ${esc(obj.object_name)}</small><small>目录长度 ${size(obj.size_bytes)} · 修改于 ${time(obj.modified)}</small>
      ${r ? `<small>实例 UUID ${esc(r.uuid)} · 回执 ${esc(r.id)} · 回执长度 ${size(r.artifact.size_bytes)}</small>
        <small>回执 SHA-256 ${esc(r.artifact.sha256)}</small>
        <div class="row management-actions">${button("查看实例历史", "archiveHistory", r.id)}
          ${button("回读校验", "archiveVerify", r.id, !!blocked(p,n,row))}
          ${restoreBlock ? `<small>${esc(restoreBlock)}</small>` : button("恢复到新实例", "archiveRestore", r.id, !!blocked(p,n,row,true))}</div>` :
        "<small>无法关联本节点保留的成功回执，不推断来源实例，也不提供校验或恢复入口。</small>"}
    </article>`;
  }
  function directory(p, n, row) {
    const {entries, catalog} = row;
    const shown = entries.filter(e => !p.instance || instanceKey(e.receipt) === p.instance);
    const matched = entries.filter(e => e.receipt).length;
    return `<section class="card archive-directory"><div class="row management-actions"><h2>归档对象</h2>
      <small>当前显示 ${shown.length} · 已匹配 ${matched} · 未匹配 ${entries.length - matched}</small></div>
      ${catalog.truncated ? '<p class="note">目录已截断，最多展示 256 个对象。未列出不代表对象不存在。</p>' : ""}
      <p>独立回读只验证对象字节与回执是否一致，不是可恢复证明。校验结果是历史观测，不代表当前状态。</p>
      <div class="management-history-list">${shown.map(e => objectCard(p,n,row,e)).join("") ||
        `<p class="empty">${entries.length ? "当前筛选没有匹配对象。" : catalog.truncated ? "本次截断结果未列出对象。" : "本次目录快照为空。"}</p>`}</div></section>`;
  }

  function render(p) {
    if (!active(p)) return;
    p.display = displayKey();
    const all = nodes(), n = all.find(n => n.id === p.node), row = p.rows.get(p.node);
    const instances = new Map();
    for (const {receipt:r} of row?.entries || [])
      instances.set(instanceKey(r), r ? `${r.target} · ${r.uuid}` : "未匹配对象");
    if (row && !instances.has(p.instance)) p.instance = "";
    p.main.innerHTML = `<section class="card data-form" id="backups-page">
      <div class="row management-actions"><h2>备份与恢复</h2><div class="spacer"></div>
        ${button("刷新主控快照", "archiveRefresh", p.node ?? "", !!p.loading || p.writing, "primary")}</div>
      <div class="data-fields"><label>节点<select id="archive-node"${p.writing ? " disabled" : ""}>${option(null,"全部节点",p.node)}${all.map(n => option(n.id, `${n.name} · #${n.id}`, p.node)).join("")}</select></label>
        <label>实例<select id="archive-instance"${!instances.size || p.writing ? " disabled" : ""}>${option("",n ? "全部实例与对象" : "请先选择节点",p.instance)}${[...instances].map(([key,label]) => option(key,label,p.instance)).join("")}</select></label></div>
      ${p.error ? `<p class="error" role="alert">${esc(p.error)}</p>` : ""}
      <small role="status">${p.loading ? "正在读取主控快照…" : p.writing ? "正在提交归档请求…" : p.ts ? `主控快照 ${time(p.ts)}` : "暂无快照"} · 刷新仅查询主控，不访问远端存储。</small>
    </section>
    <section class="card"><div class="row management-actions"><h2>${n ? "节点授权与任务" : "节点概览"}</h2>${badge("授权只读", "gray")}</div>
      <div class="${n ? "management-history-list" : "management-health-grid"}">${(n ? [n] : all).map(node => nodeCard(p,node)).join("") || '<p class="empty">暂无节点</p>'}</div>
      <div class="management-restore-summary"><small>请在被控宿主机配置，网页不能修改授权。</small>
        <small>备份配置 <code>sudo iaudit container-backup-config</code> · 远程备份 <code>sudo iaudit remote-backup-enable</code></small>
        <small>独立恢复 <code>sudo iaudit remote-restore-enable</code> · 独立归档 <code>sudo iaudit remote-archive-enable</code></small></div>
    </section>${row?.catalog ? directory(p,n,row) : ""}`;
    const selector = p.main.querySelector("#archive-node"), filter = p.main.querySelector("#archive-instance");
    selector.onchange = () => {
      if (!selector.isConnected || !active(p)) return;
      const id = selector.value === "" ? null : Number(selector.value);
      if (id !== p.node && (id === null || nodes().some(n => n.id === id))) return refresh(p,id);
    };
    filter.onchange = () => {
      if (!filter.isConnected || !active(p) || p.writing || (filter.value && !instances.has(filter.value))) return;
      p.instance = filter.value;
      render(p);
      p.main.querySelector("#archive-instance").focus({preventScroll:true});
    };
  }
  function confirmRequest(p, n, row, entry) {
    const action = entry ? "verify" : "list", phrase = confirmations[action], r = entry?.receipt;
    const payload = {node:n.id, node_revision:row.node_revision, action, ...(r ? {source_job:r.id} : {})};
    showDetail(`确认${phrase}`, `${n.name} · #${n.id}`, `<form id="archive-confirm" class="management-restore-form">
      ${r ? `<div class="management-restore-summary"><b>${esc(r.target)}</b><small>实例 UUID ${esc(r.uuid)}</small>
        <small>来源回执 ${esc(r.id)}</small><small>${esc(r.artifact.object_name)} · ${size(r.artifact.size_bytes)}</small></div>
        <p>被控将从远端回读对象，可能产生流量费用。只验证字节，不是可恢复证明，不会导入实例。</p>` :
        "<p>被控将访问已授权的远端存储，读取归档目录与配额。此操作不会备份、恢复或删除对象。</p>"}
      <label>输入「${phrase}」确认<input name="confirm" required autocomplete="off"></label>
      <p class="error" role="alert" hidden></p><button type="submit" class="primary">确认${phrase}</button>
    </form>`);
    const form = p.main.ownerDocument.querySelector("#archive-confirm");
    p.form = form;
    form.addEventListener("submit", async event => {
      event.preventDefault();
      event.stopPropagation();
      if (form !== p.form || !form.isConnected || !form.closest("dialog")?.open) return;
      const current = nodes().find(node => node.id === n.id);
      const reason = !active(p) || p.node !== n.id || p.rows.get(n.id) !== row ? "页面、权限或节点已变化，请重新打开。" :
        blocked(p,current,row) || (form.elements.confirm.value !== phrase ? `请准确输入「${phrase}」。` : "");
      if (reason) {
        const alert = form.querySelector('[role="alert"]');
        alert.textContent = reason;
        alert.hidden = false;
        return;
      }
      p.writing = true;
      closeConfirmation(p);
      render(p);
      try {
        const job = await api("backup/archive/request", {...payload, confirm:phrase});
        if (!active(p)) return;
        if (!uuid(job?.id) || job.status !== "pending") throw Error("未收到有效的排队回执。");
        p.waiting.set(n.id, {id:job.id, previous:row.latest?.id,
          text:`${phrase}已排队 · ${job.id}。请手动刷新主控快照查看进度。`});
      } catch (error) {
        if (!active(p)) return;
        // A transport error does not establish whether the controller enqueued the job.
        p.waiting.set(n.id, {text:`${error?.message || "提交结果未知。"} 请先刷新主控快照核对任务，避免重复提交。`});
      }
      p.writing = false;
      render(p);
    });
  }

  async function handleAction(action, b) {
    if (!["archiveRefresh", "archiveNode", "archiveList", "archiveHistory", "archiveVerify", "archiveRestore"].includes(action)) return false;
    const p = page;
    if (!active(p) || !p.main.contains(b) || b.disabled || b.dataset.action !== action || p.writing) return true;
    const id = b.dataset.id;
    if (action === "archiveRefresh") {
      if (!p.loading) await refresh(p,p.node);
    } else if (action === "archiveNode") {
      if (nodes().some(n => n.id === Number(id))) await refresh(p,Number(id));
    } else {
      const n = nodes().find(n => n.id === p.node), row = p.rows.get(p.node);
      if (!row || !n || revision(n) !== row.node_revision) return true;
      if (action === "archiveList") {
        if (id === String(n.id) && !blocked(p,n,row)) confirmRequest(p,n,row);
        return true;
      }
      const entry = row.entries.find(e => e.receipt?.id === id);
      if (!entry?.receipt || (p.instance && instanceKey(entry.receipt) !== p.instance)) return true;
      const {node, target, uuid} = entry.receipt;
      if (action === "archiveHistory") await openHistory({node,target,uuid});
      if (action === "archiveVerify" && !blocked(p,n,row)) confirmRequest(p,n,row,entry);
      if (action === "archiveRestore" && !entry.restoreBlock && !blocked(p,n,row,true)) await openRestore(entry.receipt);
    }
    return true;
  }
  return {mount, dispose, handleAction};
}
