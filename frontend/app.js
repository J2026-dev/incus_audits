import { api, onUnauthorized } from "./api.js";

onUnauthorized(() => {
  state = null;
  modal.close();
  $("#shell").hidden = true;
  $("#login").hidden = false;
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
  settings: "M4 7h4M12 7h8M4 17h8M16 17h4M8 4h4v6H8zM12 14h4v6h-4z",
  traffic: "M7 21V3L2 8M7 3l5 5M17 3v18l5-5M17 21l-5-5",
  plus: "M4 12h16M12 4v16",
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
  settings: "系统设置",
};
const mobile = {
  overview: "总览",
  nodes: "实例",
  events: "风险",
  agents: "节点",
  audit: "审计",
  settings: "设置",
};
const levels = { snapshot: "快照审计", hour: "1 小时趋势", day: "24 小时复核" };
const fields = {
  quota_pct: "套餐占用率 (%)",
  cpu: "CPU 单核使用率 (%)",
  memory_pct: "内存使用率 (%)",
  processes: "进程数 (个)",
  disk: "系统盘使用率 (%)",
  tcp: "已建立 TCP 连接 (个)",
  mbps: "上下行合计 (Mbps)",
  raw_hours: "明细保留 (1–336 小时)",
  trend_days: "趋势保留 (7–365 天)",
  event_days: "事件与报告 (1–365 天)",
  backup_hours: "自动备份 (小时，0 关闭)",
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
const btn = (label, action, id = "", css = "") =>
  `<button class="${css}" data-action="${action}" data-id="${esc(id)}">${label}</button>`;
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
  page = Object.hasOwn(pages, location.hash.slice(1))
    ? location.hash.slice(1)
    : "overview";
let selected,
  period = 24,
  query = "",
  filter = "",
  sort = "rx_rate",
  severity = "",
  phase = "",
  timer,
  seq = 0;
const node = () => state.nodes.find((n) => n.id === selected) || state.nodes[0];
const modal = $("dialog");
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
function show(content) {
  $("#modal").innerHTML = content + '<p class="error" role="alert" hidden></p>';
  if (!modal.open) modal.showModal();
}
function failure(e) {
  if (modal.open) {
    $("#modal .error").textContent = e.message;
    $("#modal .error").hidden = false;
  } else toast(e.message);
}
async function refresh() {
  const id = ++seq;
  const oldPage = page;
  try {
    const next = await api("dashboard");
    if (id !== seq || modal.open || (state && oldPage !== page)) return;
    state = next;
    $("#login").hidden = true;
    $("#shell").hidden = false;
    render();
  } catch (e) {
    if (state) {
      $("#health").textContent = "主控连接中断";
      $("#stamp").textContent = "数据已过期";
    } else if ($("#login").hidden) {
      $("#login").hidden = false;
      $("#error").textContent = e.message;
    }
  }
}
function render() {
  $("#title").textContent = pages[page];
  $("nav").innerHTML = Object.entries(pages)
    .map(([k, v]) =>
      btn(
        icon(k, 21) +
          `<span>${v}</span><span class="mobile">${mobile[k]}</span>` +
          (k === "events" && state.active ? `<em>${state.active}</em>` : ""),
        "page",
        k,
        page === k ? "active" : "",
      ),
    )
    .join("");
  $("#stamp").textContent =
    (state.demo ? "模拟数据 · " : "") +
    "更新于 " +
    date(state.ts).split(" ").pop();
  $("#health").innerHTML = '<span class="dot">审计服务正常</span>';
  $("#policy").textContent =
    `原始 ${state.settings.raw_hours}h · 趋势 ${state.settings.trend_days}d · v${state.version}`;
  $("main").innerHTML = { overview, nodes, events, agents, audit, settings }[
    page
  ]();
}
function go(key) {
  if (!Object.hasOwn(pages, key)) return;
  page = key;
  location.hash = key;
  render();
  if (localStorage.pause === "yes") refresh();
  window.scrollTo(0, 0);
}
window.onhashchange = () => {
  if (state && page !== location.hash.slice(1))
    go(location.hash.slice(1) || "overview");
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
  const start = new Date(state.ts * 1000);
  start.setMinutes(0, 0, 0);
  if (days) start.setHours(0);
  const bins = Array.from({ length: n }, (_, i) => {
    let d = new Date(start);
    if (days) d.setDate(d.getDate() + i - n + 1);
    else d.setTime(d.valueOf() + (i - n + 1) * 3600000);
    return {
      ts: +d / 1000,
      label: days
        ? `${d.getMonth() + 1}/${d.getDate()}`
        : `${String(d.getHours()).padStart(2, "0")}:00`,
      peak: null,
      total: null,
    };
  });
  for (const r of state.trend) {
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
  const sum = (k) =>
    running.some((r) => r[k] != null)
      ? running.reduce((s, r) => s + (r[k] || 0), 0) / 125000
      : null;
  const rx = sum("rx_rate"),
    tx = sum("tx_rate");
  return `<div class="cards">${stat("nodes", "已接入节点", all, `${count} 在线 · ${all - count} 离线或等待`)}${stat("box", "在线节点实例", rows.length, `${running.length} 运行中 · ${rows.length - running.length} 其他`)}${stat("traffic", "当前总速率", `${rx == null || tx == null ? "—" : unit(rx + tx)} <span>Mbps</span>`, `↓ ${unit(rx)} · ↑ ${unit(tx)} Mbps`)}${stat("alert", "未恢复风险", state.active, `高风险 ${state.events.filter((e) => !e.ended && e.severity === "高风险").length} · ${state.events.filter((e) => e.ack && !e.ended).length} 已确认`)}</div>
  <div class="grid"><section class="card"><div class="row">${head("连接峰值与时段流量")}<div class="spacer"></div><div class="segments">${[24, 7].map((i) => btn(i === 24 ? "24 小时" : "7 天", "period", i, i === period ? "active" : "")).join("")}</div></div>${chart()}<small>各节点小时峰值之和 · 流量按有效采样累计，缺失期间可能低估。</small></section>
  <section class="card">${head("节点健康度")}<div class="donut"><svg viewBox="0 0 120 120" fill="none" stroke-width="8"><circle stroke="var(--soft)" cx="60" cy="60" r="52"/><circle stroke="#3482ff" cx="60" cy="60" r="52" pathLength="100" stroke-dasharray="${ratio || 0} 100"/></svg><div><strong>${unit(ratio, "%")}</strong><small>在线率</small></div></div><div class="line row muted"><span class="dot">在线节点</span><div class="spacer"></div>${count}</div><div class="line row muted"><span class="dot off">离线或等待</span><div class="spacer"></div>${all - count}</div></section></div>
  <section class="card"><div class="row">${head("最近接入节点")}<div class="spacer"></div>${btn("查看全部 " + icon("arrow", 15), "page", "nodes", "link")}</div><div class="list">${
    state.nodes
      .slice(0, 5)
      .map(
        (n) =>
          `<div class="row line"><span class="node-icon">${icon("nodes")}</span><div><b>${esc(n.name)}</b><small>${n.instances.length} 个实例 · ${esc(n.arch || "未知架构")}</small></div><div class="spacer"></div><small>${date(n.seen)}</small>${status(n)}${btn('<span aria-label="节点详情">' + icon("arrow") + "</span>", "select", n.id, "link")}</div>`,
      )
      .join("") ||
    empty("尚未接入节点", btn("添加第一个节点", "pair", "", "primary"))
  }</div></section>`;
}
function nodes() {
  const n = node();
  if (!n)
    return `<section class="card">${empty("暂无节点", btn("添加节点", "pair", "", "primary"))}</section>`;
  return (
    title(
      "按项目与实例 ID 区分容器，单击实例查看配额和镜像。",
      tag(localStorage.pause === "yes" ? "已暂停刷新" : "每 5 秒刷新"),
    ) +
    `<div class="split"><div class="card nodes">${state.nodes.map((a) => btn(`<span class="node-icon">${icon("nodes")}</span><div>${esc(a.name)}<small class="dot ${a.online ? "" : "off"}">#${a.id} · ${a.instances.length} 实例</small></div>`, "select", a.id, n.id === a.id ? "active" : "")).join("")}</div>
  <section class="card"><div class="row">${head(esc(n.name))}<div class="spacer"></div>${status(n)}</div><p>${n.online ? "最近上报" : "以下为历史快照"} · ${date(n.seen)}</p>
  <div class="toolbar"><input id="search" aria-label="搜索实例" placeholder="搜索实例、项目或 IP" value="${esc(query)}"><select aria-label="运行状态" id="filter">${options({ "": "全部状态", Running: "运行中", Stopped: "已停止" }, filter)}</select><select id="sort" aria-label="降序排列">${options({ rx_rate: "下行 ↓", tx_rate: "上行 ↓", cpu: "CPU ↓", memory: "内存 ↓", disk: "磁盘 ↓", tcp: "连接数 ↓" }, sort)}</select></div><div class="scroll" id="instances">${instances()}</div></section></div>`
  );
}
function instances() {
  const rows = node()
    .instances.map((r, i) => ({ ...r, i }))
    .filter(
      (r) =>
        (!filter || r.status === filter) &&
        (target(r) + " " + r.ips.join(" "))
          .toLowerCase()
          .includes(query.toLowerCase()),
    )
    .sort((a, b) => (b[sort] ?? -1) - (a[sort] ?? -1));
  return rows.length
    ? `<table><thead><tr><th>容器 / 项目</th><th>CPU / 内存</th><th>系统盘</th><th>实时速率</th><th>连接</th><th>累计收发</th></tr></thead><tbody>${rows.map((r) => `<tr><td>${btn(esc(r.name), "detail", r.i, "link")}<small class="dot ${r.status === "Running" ? "" : "off"}">${esc(r.project)} · ${esc(r.ips[0] || r.status)}</small></td><td>${unit(r.cpu, "%")}<small>${bytes(r.memory)}</small></td><td>${bytes(r.disk)}<small>/ ${bytes(r.disk_total)}</small></td><td>↓ ${bytes(r.rx_rate)}/s<small>↑ ${bytes(r.tx_rate)}/s</small></td><td>TCP ${unit(r.tcp)}<small>UDP ${unit(r.udp)}</small></td><td>↓ ${bytes(r.rx)}<small>↑ ${bytes(r.tx)}</small></td></tr>`).join("")}</tbody></table>`
    : empty("没有匹配的容器");
}
function historyTable(result) {
  if (!result.rows.length) return empty("所选时段还没有采样");
  const span = (b, k) => `${unit(b[k + "_min"])} / ${unit(b[k])}`;
  const rows = result.rows.map((b) => `<tr>
    <td>${new Date(b.ts * 1000).toLocaleString("zh-CN", {month:"2-digit", day:"2-digit", hour:"2-digit", minute:"2-digit", hour12:false})}</td>
    <td>${bytes(b.traffic)}${b.deltas < b.samples ? " *" : ""}<small>${bytes(b.speed)}/s</small></td>
    <td>CPU ${unit(b.cpu, "%")} · ${unit(b.processes)} 进程<small>内存 ${bytes(b.memory)} · 磁盘 ${bytes(b.disk)}</small></td>
    <td>${span(b, "tcp")}<small>UDP 峰值 ${unit(b.udp)}</small></td>
    <td>来源 ${span(b, "src_count")}<small>去向 ${span(b, "dst_count")}</small></td>
    <td>${b.samples}</td></tr>`).join("");
  return `<div class="scroll history"><table><thead><tr><th>时间</th><th>区间流量 / 峰速</th><th>资源峰值</th><th>TCP 低 / 峰</th><th>IP 低 / 峰</th><th>样本</th></tr></thead><tbody>${rows}</tbody></table></div>`;
}
function historySection() {
  return `<div class="row"><b>网络历史与峰值</b><div class="spacer"></div>
      <select id="history-range" aria-label="网络历史范围"><option value="1">最近 60 分钟</option><option value="24">最近 24 小时</option><option value="168">最近 7 天</option><option value="336">最近 14 天</option></select></div>
      <div id="network"></div>`;
}
function eventHistory(id) {
  const event = state.events.find((item) => item.id === id);
  const n = state.nodes.find((item) => item.id === event.node);
  if (!n) return toast("节点已撤销");
  const [project, name] = event.target.split("/");
  show(head(esc(event.target)) + `<small>事件 #${id} · ${date(event.first)} · ${esc(event.detail)}</small>${historySection()}`);
  $("#history-range").value = "24";
  profile(n, {project, name}, true);
}
function profile(n, r, archived = false) {
  const panel = $("#network");
  const range = $("#history-range");
  const speed = r.rx_rate == null || r.tx_rate == null ? null : r.rx_rate + r.tx_rate;
  const metrics = {"当前总速率":bytes(speed)+"/s", "下行 / 上行":`${bytes(r.rx_rate)}/s · ${bytes(r.tx_rate)}/s`,
    "累计接收":bytes(r.rx), "累计发送":bytes(r.tx), "CPU":unit(r.cpu,"%"), 内存:bytes(r.memory), 磁盘:bytes(r.disk), 进程:unit(r.processes),
    "TCP 非监听":unit(r.tcp_total), "UDP 套接字":unit(r.udp), ESTABLISHED:unit(r.tcp),
    "TIME_WAIT / SYN":`${unit(r.time_wait)} / ${unit(r.syn)}`, "来源 IP":unit(r.src_count), "去向 IP":unit(r.dst_count)};
  if (!archived) $("#net-metrics").innerHTML = Object.entries(metrics).map(([k,v]) => `<div><small>${k}</small><b>${v}</b></div>`).join("");
  let sequence = 0;
  async function load() {
    const request = ++sequence;
    panel.innerHTML = "<small>正在读取采样…</small>";
    try {
      const data = await api("network", { id:n.id, target:target(r), hours:+range.value });
      if (request !== sequence || !panel.isConnected) return;
      panel.innerHTML = `<small>每 ${data.step / 60} 分钟一行 · 明细保留 ${data.retention} 小时 · * 部分采样缺少流量增量</small>
        ${historyTable(data)}
        <div class="row"><b>连接分布</b><div class="spacer"></div><select aria-label="统计窗口" id="peer-range"><option value="now">当前快照</option><option value="period">所选历史时段</option></select></div>
        <div class="row"><select aria-label="连接方向" id="peer-side"><option value="src">来源 IP</option><option value="dst">去向 IP</option></select><input id="peer-filter" aria-label="筛选对端" placeholder="筛选 IPv4 / IPv6"></div>
        <div id="peer-list"></div><small>按本地 TCP 监听端口推断方向，可能受 NAT、端口复用影响。历史显示各地址同时在线峰值，不累计重复采样。</small>
        <div><b>TCP 监听端口 · ${unit(r.listen_count)}</b><p>${r.listen?.map((p)=>tag(p)).join(" ") || (r.listen ? "无" : "未采集")}${r.listen_count > 128 ? "（仅前 128 个）" : ""}</p></div>`;
      if (archived) {
        $("#peer-range").value = "period";
        $("#peer-range").disabled = true;
      }
      function peers() {
        const k = $("#peer-side").value, current = $("#peer-range").value === "now";
        const list = current ? r[k] : data.peers?.[k];
        const out = $("#peer-list");
        if (!list) {
          out.innerHTML = "<small>此时段无对端明细。被控默认只记录地址数量，需在配对时开启 IP 明细。</small>";
          return;
        }
        const q = $("#peer-filter").value.trim().toLowerCase();
        const entries = Object.entries(list).filter(([ip]) => ip.includes(q)).sort((a,b)=>b[1]-a[1]);
        const limited = current ? r[k+"_count"] > Object.keys(list).length : data.limited;
        out.innerHTML = `<small>匹配 ${entries.length} 个地址${limited ? " · 仅列出部分地址" : ""}</small><div class="scroll peers">${entries.map(([ip,c])=>`<div class="row line"><b>${esc(ip)}</b><div class="spacer"></div>${current ? "当前" : "峰值"} ${unit(c)} 条</div>`).join("")}</div>`;
      }
      $("#peer-side").onchange = $("#peer-range").onchange = $("#peer-filter").oninput = peers;
      peers();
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

function detail(i) {
  const n = node(),
    r = n.instances[i],
    a = r.info;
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
  show(
    head(esc(r.name)) +
      `<small>${esc(r.project)} · ${esc(n.name)} · ${esc(r.status)} · 上报于 ${date(n.seen)}${n.online ? "" : " · 离线快照"}</small>
      <div id="net-metrics"></div>${historySection()}<details><summary>实例配置与套餐</summary><div class="details">${Object.entries(values)
        .map(([k, v]) => `<span>${k}</span><b>${esc(v || "—")}</b>`)
        .join(
          "",
        )}</div></details><p>累计收发是当前网卡计数，不是套餐月流量。— 表示数据不可用。</p>` +
      (n.online && r.status === "Running"
        ? btn("选择审计级别", "review", i, "primary")
        : ""),
  );
  profile(n, r);
}
function agents() {
  return (
    title(
      "配对码 10 分钟内仅可用一次。独立令牌可随时撤销。",
      btn(icon("plus") + "添加节点", "pair", "", "primary"),
    ) +
    `<section class="card">${head("节点版本与采集策略")}<div class="list">${state.nodes.map((n) => `<div class="line row"><div class="node-icon">${icon("agents")}</div><div><b>${esc(n.name)}</b> ${status(n)}<small>#${n.id} · ${esc(n.arch || "—")} · ${date(n.seen)} · ${n.interval}s</small></div><div class="spacer"></div>${n.seen && Math.abs(n.sampled - n.seen) > 90 ? tag("时钟偏差", "warn") : ""}${tag(n.version ? "v" + n.version : "未上报", n.version === state.version ? "" : "warn")}${btn("采集周期", "interval", n.id)}${btn("撤销", "revoke", n.id, "danger")}</div>`).join("") || empty("请添加节点并安装 Agent")}</div></section><section class="card">${head("被控接入")}<p>在被控宿主机以 root 执行，向导将检查依赖。建议先安装至配对提示，再生成配对码。</p><code>${agentCommand()}</code><small>主控版本 v${state.version} · 被控主动上报，无需开放端口。</small></section>`
  );
}
function events() {
  const rows = state.events.filter(
    (e) =>
      (!severity || e.severity === severity) &&
      (!phase || phase === (e.ended ? "closed" : e.ack ? "acked" : "active")),
  );
  return (
    title("显示最近 500 条，未恢复事件优先。确认事件不会关闭监控。") +
    `<section class="card"><div class="toolbar"><select id="severity" aria-label="风险等级">${options({ "": "全部等级", 中风险: "中风险", 高风险: "高风险" }, severity)}</select><select id="phase" aria-label="处理状态">${options({ "": "全部状态", active: "待处理", acked: "已确认", closed: "已恢复" }, phase)}</select><div class="spacer"></div><small>${rows.length} 条事件</small></div>${rows.map((e) => `<div class="row line">${tag(e.severity, e.severity === "高风险" ? "red" : "warn")}<div><b>${esc(e.detail)}</b><p>#${e.id} · ${esc(e.host)} · ${esc(e.target || "宿主机")}</p><small>${date(e.first)} · 累计 ${e.hits} 次${e.ended ? " · 恢复于 " + date(e.ended) : ""}</small></div><div class="spacer"></div>${e.target ? btn("网络历史", "history", e.id) : ""}${e.ended ? tag("已恢复", "gray") : e.ack ? tag("已确认") : btn("确认事件", "ack", e.id)}</div>`).join("") || empty("没有符合条件的风险事件")}</section>`
  );
}
function targets() {
  return state.nodes.flatMap((n) =>
    n.online
      ? n.instances
          .filter((r) => r.status === "Running")
          .map((r) => ({
            id: n.id,
            target: target(r),
            label: n.name + " · " + target(r),
          }))
      : [],
  );
}
function review(i) {
  const list = targets();
  if (!list.length) {
    modal.close();
    toast("暂无正在运行的在线容器");
    return;
  }
  const pre =
    i === ""
      ? 0
      : list.findIndex(
          (t) => t.id === node().id && t.target === target(node().instances[i]),
        );
  show(
    head("新建审计") +
      `<form id="review"><label>审计对象<select name="index">${options(
        list.map((x) => x.label),
        String(pre),
      )}</select></label><label>分析范围<select name="level">${options(levels, "snapshot")}</select></label><p>仅向已配置的模型发送数值指标与统计摘要，不发送名称、IP、文件或命令。报告仅作参考，不自动处置。可能产生 API 费用。</p>${state.services.ai ? '<button class="primary">生成报告</button>' : '<div class="note">请先在主控配置 AI_BASE_URL、AI_MODEL 和 AI_API_KEY。</div>'}</form>`,
  );
}
function audit() {
  return (
    title(
      "复用现有采样，不向容器注入命令。",
      btn(icon("plus") + "新建审计", "review", "", "primary"),
    ) +
    `<div class="fields">${Object.entries(levels)
      .map(
        ([k, v], i) =>
          `<section class="card">${head(v)}<p>${["最近一次可用指标", "按 5 分钟汇总，关注突增", "按小时汇总，关注持续性与周期"][i]}</p></section>`,
      )
      .join(
        "",
      )}</div><section class="card"><div class="row">${head("最近 30 份报告")}<div class="spacer"></div>${tag(state.services.ai ? "模型已配置" : "模型未配置", state.services.ai ? "" : "warn")}</div><div class="list">${state.reports.map((r) => `<details><summary>${esc(r.host)} · ${esc(r.target)} · ${levels[r.level]} · ${date(r.ts)}</summary><pre>${esc(r.body)}</pre></details>`).join("") || empty("还没有审计报告")}</div></section>`
  );
}
function settings() {
  const c = state.settings;
  return (
    title("在主控执行 sudo iaudit config 配置密钥，不进入浏览器或数据库备份。") +
    `<section class="card preferences"><label class="row"><b>深色模式</b><input type="checkbox" role="switch" id="night" ${document.documentElement.dataset.theme === "dark" ? "checked" : ""}></label><label class="row"><div><b>自动刷新</b><small>每 5 秒更新页面，不改变节点采样周期</small></div><input type="checkbox" role="switch" id="auto" ${localStorage.pause === "yes" ? "" : "checked"}></label></section><section class="card">${head("告警阈值与保留策略")}<form id="config"><div class="fields">${Object.entries(
      fields,
    )
      .map(
        ([k, v]) =>
          `<label>${v}<input type="number" required name="${k}" value="${c[k]}" min="${k === "backup_hours" ? 0 : 1}"></label>`,
      )
      .join(
        "",
      )}</div><div class="row line"><p>套餐占用取可识别的 CPU、单网卡上下行配额占用中的最大值。</p><div class="spacer"></div><button class="primary">保存设置</button></div></form></section>
  <section class="card">${head("外部服务")}<div class="list">${[
    ["ai", "兼容 OpenAI 的模型", "AI_BASE_URL · AI_MODEL · AI_API_KEY"],
    ["tg", "Telegram Bot", "TG_TOKEN · TG_USER_ID · 私聊 /help 获取命令"],
    ["dav", "WebDAV 备份", "DAV_URL · DAV_USER · DAV_PASSWORD"],
  ]
    .map(
      ([k, v, d]) =>
        `<div class="line row"><div><b>${v}</b><small>${d}</small></div><div class="spacer"></div>${tag(state.services[k] ? "已配置" : "未配置", state.services[k] ? "" : "gray")}</div>`,
    )
    .join("")}</div></section>
  <section class="card">${head("数据管理")}<div class="row line"><div><b>上传一致性快照</b><small>上次成功：${c.backup_ts ? date(c.backup_ts) : "暂无记录"}</small></div><div class="spacer"></div>${btn("立即备份", "backup")}</div><div class="row line"><div><b>清除历史数据</b><small>保留节点、最新快照、活动事件、操作日志和配置。</small></div><div class="spacer"></div>${btn("清除历史", "purge", "", "danger")}</div></section>
  <section class="card">${head("最近操作")}${state.logs.map((r) => `<div class="line row"><small>${date(r.ts)}</small>${esc(r.action)}</div>`).join("") || empty("暂无操作记录")}</section>`
  );
}
function form(name, title, body, submit) {
  show(
    `<h2>${title}</h2><form id="${name}">${body}<button class="primary">${submit}</button></form>`,
  );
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
modal.onclose = () => $("#modal").replaceChildren();
document.addEventListener("click", async (e) => {
  const b = e.target.closest("[data-action]");
  if (!b) return;
  const { action, id } = b.dataset;
  if (!state) return;
  const n = state.nodes.find((n) => n.id === +id);
  try {
    switch (action) {
      case "logout":
        await api("logout", {});
        location.reload();
        return;
      case "page":
        go(id);
        return;
      case "period":
        period = +id;
        render();
        return;
      case "select":
        selected = +id;
        query = filter = "";
        go("nodes");
        return;
      case "history":
        eventHistory(+id);
        return;
      case "detail":
        detail(+id);
        return;
      case "review":
        review(id);
        return;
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
          "保存",
        );
        return;
      case "revoke":
        form(
          "revoke",
          "撤销节点",
          `<input type="hidden" name="id" value="${n.id}"><label>令牌立即失效。请输入 ${esc(n.name)} 确认<input name="confirm" required></label>`,
          "确认撤销",
        );
        return;
      case "purge":
        form(
          "purge",
          "清除历史数据",
          '<p>将永久删除主控中的历史采样、趋势、已恢复事件、审计报告及待发通知。不会清除远端备份。</p><label>输入「清除历史」确认<input name="confirm" required></label>',
          "永久清除",
        );
        return;
      case "ack":
        await api("ack", { id: +id });
        toast("已确认事件");
        break;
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
  const f = e.target,
    d = Object.fromEntries(new FormData(f)),
    b = f.querySelector("button"),
    old = b.textContent;
  b.disabled = true;
  b.textContent = "处理中…";
  try {
    switch (f.id) {
      case "sign":
        await api("login", d);
        f.reset();
        $("#error").textContent = "";
        break;
      case "pair": {
        const res = await api("pair", d);
        show(
          "<h2>配对码已生成</h2><p>10 分钟内有效，仅显示一次。在被控端以 root 执行：</p><code>" +
            agentCommand() +
            "</code><p>将下方配对码粘贴到终端提示中：</p><code>" +
            esc(res.code) +
            "</code>",
        );
        return;
      }
      case "config":
        await api(
          "settings",
          Object.fromEntries(Object.entries(d).map(([k, v]) => [k, +v])),
        );
        break;
      case "interval":
        await api("node", { id: +d.id, interval: +d.interval });
        break;
      case "revoke":
        await api("node", { id: +d.id, confirm: d.confirm });
        break;
      case "purge":
        await api("purge", d);
        break;
      case "review": {
        const t = targets()[+d.index];
        await api("audit", { id: t.id, target: t.target, level: d.level });
        go("audit");
        break;
      }
    }
    modal.close();
    await refresh();
    if (f.id !== "sign") toast("操作完成");
  } catch (err) {
    if (f.id === "sign") $("#error").textContent = err.message;
    else failure(err);
  } finally {
    b.disabled = false;
    b.textContent = old;
  }
});
document.addEventListener("input", (e) => {
  if (e.target.id === "search") {
    query = e.target.value;
    $("#instances").innerHTML = instances();
  }
});
document.addEventListener("change", (e) => {
  const { id, value } = e.target;
  if (id === "night") {
    $("#theme").click();
    return;
  }
  if (id === "auto") {
    localStorage.pause = e.target.checked ? "no" : "yes";
    return;
  }
  if (id === "sort") sort = value;
  else if (id === "filter") filter = value;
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
    refresh();
}, 5000);
