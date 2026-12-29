// The only transport dependency of the web UI. Same-origin deployment via reverse proxy.
const base = "/api/v1/";
let unauthorized = () => {};
export function onUnauthorized(fn) {
  unauthorized = fn;
}
export async function api(name, data) {
  const init =
    data === undefined
      ? {}
      : {
          method: "POST",
          headers: { "X-Audit": "1", "Content-Type": "application/json" },
          body: JSON.stringify(data),
        };
  const response = await fetch(base + name, init);
  if (response.status === 401) unauthorized();
  if (!response.headers.get("Content-Type")?.includes("application/json")) {
    throw Error("主控 API 不可用，请检查反向代理");
  }
  const json = await response.json();
  if (!response.ok) throw Error(json.error || "操作失败");
  return json;
}
