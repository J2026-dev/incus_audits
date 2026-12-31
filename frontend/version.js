// Release discovery is independent of business UI. Never auto-reload or save a
// form: even a read-only tab can have an unsubmitted action/dialog in progress.
const current = document.querySelector('meta[name="ia-frontend-build"]')?.content;
const valid = value => /^[a-f0-9]{64}$/.test(value || "");

if (valid(current)) {
  const interval = 60000;
  let checking = false, lastCheck = 0, notice = null, dismissed = null;

  function announce(version) {
    if (notice || version === dismissed) return;
    notice = document.createElement("section");
    notice.id = "frontend-version-notice";
    notice.setAttribute("role", "status");
    notice.setAttribute("aria-live", "polite");
    // No dependency on business styles, theme or modal lifecycle. No focus grab.
    Object.assign(notice.style, {position:"fixed", bottom:"16px", right:"16px",
      left:"16px", maxWidth:"600px", marginLeft:"auto", zIndex:"500",
      padding:"16px", border:"1px solid #888", borderRadius:"8px",
      background:"Canvas", color:"CanvasText", boxShadow:"0 4px 18px #0003"});
    const text = document.createElement("p");
    text.textContent = "网页有新版本。当前操作不会中断；请先保存未提交内容，再刷新。";
    const refresh = document.createElement("button");
    refresh.type = "button";
    refresh.textContent = "保存完成后刷新";
    refresh.addEventListener("click", () => {
      if (window.confirm("刷新会丢弃尚未提交的表单和弹窗内容。确认已保存并刷新？")) {
        window.location.reload();
      }
    });
    const later = document.createElement("button");
    later.type = "button";
    later.textContent = "稍后";
    later.addEventListener("click", () => {
      dismissed = version;
      notice.remove();
      notice = null;
    });
    notice.append(text, refresh, later);
    document.body.append(notice);
  }

  async function check() {
    if (checking || document.visibilityState !== "visible" || Date.now() - lastCheck < interval) return;
    checking = true;
    lastCheck = Date.now();
    const controller = new AbortController();
    const timeout = setTimeout(() => controller.abort(), 8000);
    try {
      // Same atomic release pointer used by navigation. Cache-Control plus an
      // explicit fetch policy; no random query strings, credentials or API calls.
      // A CDN custom override can still serve stale HTML: configure its bypass.
      const response = await fetch("/index.html", {cache:"no-store", credentials:"omit",
        redirect:"error", signal:controller.signal, headers:{Accept:"text/html"}});
      if (!response.ok || !/^text\/html(?:;|$)/i.test(response.headers.get("content-type") || "")) return;
      if (!response.body) return;
      const reader = response.body.getReader();
      const chunks = [];
      let length = 0;
      try {
        while (true) {
          const {done, value} = await reader.read();
          if (done) break;
          length += value.byteLength;
          if (length > 262144) { await reader.cancel(); return; }
          chunks.push(value);
        }
      } finally { reader.releaseLock(); }
      const bytes = new Uint8Array(length);
      let offset = 0;
      for (const chunk of chunks) { bytes.set(chunk, offset); offset += chunk.byteLength; }
      // A detached template stays inert, including images and frame resources.
      const html = document.createElement("template");
      html.innerHTML = new TextDecoder().decode(bytes);
      const metas = html.content.querySelectorAll('meta[name="ia-frontend-build"]');
      if (metas.length !== 1) return;
      const version = metas[0].content;
      if (valid(version) && version !== current) announce(version);
    } catch {
      // Offline, old origin, WAF challenge and invalid HTML are not app errors.
    } finally {
      clearTimeout(timeout);
      checking = false;
    }
  }

  setInterval(check, interval);
  window.addEventListener("focus", check);
  window.addEventListener("pageshow", check);
  document.addEventListener("visibilitychange", check);
  check();
}
