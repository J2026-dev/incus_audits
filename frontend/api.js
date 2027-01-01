// The only transport dependency of the web UI. Same-origin deployment via reverse proxy.
const base = "/api/v1/";
let unauthorized = () => {};
let session = 0;
export function onUnauthorized(fn) {
  unauthorized = fn;
}
export async function api(name, data, {signal} = {}) {
  const requestSession = session;
  const init =
    data === undefined
      ? {}
      : {
          method: "POST",
          headers: { "X-Audit": "1", "Content-Type": "application/json" },
          body: JSON.stringify(data),
        };
  if (signal) init.signal = signal;
  const response = await fetch(base + name, init);
  if (signal?.aborted) throw signal.reason;
  if (response.status === 401 && name !== "login" && requestSession === session) {
    ++session;
    unauthorized();
  }
  const isJSON = response.headers.get("Content-Type")?.includes("application/json");
  if (!response.ok) {
    const json = isJSON ? await response.json().catch(() => null) : null;
    const fallback = response.status === 403 ? "当前账号没有此操作的权限。" :
      response.status === 401 ? (name === "login" ? "用户名或密码错误。" : "会话已失效，请重新登录。") :
      response.status === 409 ? "请求发生冲突。" :
      isJSON ? "操作失败" : "主控 API 不可用，请检查反向代理";
    throw Object.assign(Error(json?.error || fallback), {status: response.status});
  }
  if (!isJSON) throw Error("主控 API 不可用，请检查反向代理");
  const json = await response.json();
  if (signal?.aborted) throw signal.reason;
  if (name === "login" || name === "logout") ++session;
  else if (requestSession !== session) throw Error("此请求所属的会话已结束。");
  return json;
}
