# HTTP 协议 v1

所有业务接口以 `/api/v1` 开头，使用 UTF-8 JSON；时间戳为 Unix 秒，容量和流量为字节，速率为 B/s。成功为 200，空结果为 `{}`。400 参数错误、401 认证失败或过期、404 路径不存在、502 外部服务或存储错误。常规错误返回 `{"error":"说明"}`。心跳检查为 `GET /healthz`，不带业务前缀，仅内部访问。后端不提供 HTML。

## Web 客户端

通过同源反代访问。所有 POST 包括登录都带 `Content-Type: application/json` 与 `X-Audit: 1`，请求体不超过 8192 字节。登录后使用浏览器自动维护的 `ia` HttpOnly、SameSite=Strict Cookie，12 小时到期；外部 HTTPS 代理需覆盖 `X-Forwarded-Proto` 为 `https` 以启用 Secure。不要把会话或管理员密码存入 localStorage。接口不会返回第三方密钥。

| 方法和路径 | 请求 / 结果 |
|---|---|
| POST `/login` | `{"password":"..."}` → 设置 Cookie；每分钟全局至多 20 次失败 |
| POST `/logout` | `{}` → 立即注销 |
| GET `/dashboard` | 只读一致性快照，结构见下文 |
| POST `/network` | `{"id":1,"target":"default/ct-01","hours":1}` 查询单实例，窗口 1/24/168/336 小时，返回 `rows,step,retention,peers,limited`。按时间倒序聚合，`step` 单位秒，`retention` 单位小时，`traffic` 为有效样本双向增量之和，`speed` 为同次双向合计峰值，`deltas` 表示完整流量样本数。`peers` 是各对端并发峰值或 null；`current`、`counts`、`limited_by_side`、`peer_stats` 按 `src/dst` 区分当前明细、当前不同地址数、历史是否截断、历史观察信息（地址 → `observations,first,last`）。`locations` 为已记录地址的本地查询结果（`code,country,region,city,asn,org` 或 `special:true`）；`databases` 含 `city/asn` 的 `edition,checked`。使用数据的页面须标注 [IP Geolocation by DB-IP](https://db-ip.com/)（CC BY 4.0）。 |
| POST `/pair` | `{"name":"node-01"}` → `{"code":"..."}`，10 分钟，一次性；重发作废同名未用配对码 |
| POST `/rebind` | `{"id":1,"confirm":"node-01"}` → 10 分钟内有效的单次 `code`。兑换时旧令牌失效、当前快照清空，保留 ID 与历史 |
| POST `/pair/cancel` | `{"name":"node-01","expires":1700000600}` 取消对应的待用配对码 |
| GET `/integrations` | 分组返回 `ai,tg,dav` 非密钥字段和 `has_secret` 布尔值，仅管理员 |
| POST `/integrations` | `{"service":"ai","action":"save","fields":{"AI_BASE_URL":"https://example.com/v1","AI_MODEL":"example","AI_API_KEY":"..."}}`；`tg` 用 `TG_USER_ID,TG_TOKEN`，`dav` 用 `DAV_URL,DAV_USER,DAV_PASSWORD`。字段均为字符串。密钥留空保留，换地址或账户须重填。`test` 只测试草稿，`disable` 需加 `confirm` 等于服务标识。 |
| POST `/node` | `{"id":1,"interval":15}` 修改采集周期（5–300），`{"id":1,"name":"new-name"}` 重命名，或 `{"id":1,"confirm":"node-01"}` 撤销 |
| POST `/ack` | `{"id":7}` 确认未恢复且尚未确认的事件 |
| POST `/audit` | `{"id":1,"target":"default/ct-01","level":"snapshot"}`，级别为 `snapshot`、`hour` 或 `day`。同步返回，成功后刷新 reports |
| POST `/settings` | 如 `{"tcp":1500,"raw_hours":24}`，只更新传入的整数项。`alert_` 后拼 `cpu,memory_pct,disk,processes,tcp,mbps,quota_pct,offline,src_count,dst_count,rate_limit` 中的类型；值为 `0` 关闭告警、`1` 仅站内、`2` 站内及 Telegram。`alert_memory_pct,alert_src_count,alert_dst_count,alert_rate_limit` 默认 0，其他默认 2。支持的字段与范围以 `audit/store.py` 的 RULES 为准 |
| POST `/backup` | `{}` → `{"name":"incus-audits-....dump"}`，同步上传 |
| POST `/storage` | `{"node":1,"start":0,"end":null}` → 只读预览。节点 0 为全部，时间为 `[start,end)`，null 结束时间由服务端填充。返回数据库总字节 `size`、实际 `end`、首尾时间 `first,last` 和 `counts:{samples,hourly,events,reports}`。只选完整小时、结束时间匹配的事件；无编号的旧报告仅参与全部节点清理。 |
| POST `/purge` | 传入预览的 `node,start,end`（均为整数）、`counts` 和 `confirm:"清除历史"`。事务内删除记录并核对各类数量，不匹配则回滚。保留当前快照、活动告警、操作日志、通知队列、配置和备份。 |

`dashboard` 顶层键：

- `ts`、`version`、`demo`：服务器时间、主控版本、是否演示；`services: {ai,dav,tg}` 仅表示本机配置是否齐全。
- `pending[]`：待用配对码的 `name,expires`，不含明文或摘要。
- `nodes[]`：`id,name,online,seen,sampled,interval,version,arch,instances,host`。`seen` 为接收时间，`sampled` 为采样时间，未上报可为 null。离线节点保留最后一次快照，不应加入当前实时总速率。
- `trend[]`：最近 168 个 UTC 小时中有数据的桶 `hour,peak,rx,tx`。缺桶不要补零。`active` 为未恢复事件总数，`unacked` 为全库未恢复且尚未确认的数量（导航红点）。
- `events[]`：活动优先、最多 500 条，字段 `id,node,host,target,kind,severity,detail,first,last,hits,ack,ended`。`ack`、`ended` 为时间或 null。`end_reason` 为 `disabled` 表示因策略停用而结束，不代表指标恢复。
- `reports[]`：最近 30 条 `id,ts,node,host,target,level,body`，模型响应不可信，作为纯文本渲染。`logs[]` 为最近 30 条 `{ts,action}`。
- `settings` 包含阈值与保留期；`backup_ts`、`mute` 等运行状态只读。客户端忽略未知字段。

## 被控协议

只允许 HTTPS（回环开发除外）。POST 使用 `Content-Type: application/json` 和 `Authorization: Bearer <配对码或令牌>`；不使用管理端 Cookie。节点 ID 从令牌推导，不接受请求体指定其他节点。

1. `/enroll`：配对码 + `{}` → `{"token":"..."}`，令牌只返回一次。
2. `/report`：节点令牌 + 该主机的完整容器快照 → `{"interval":15}`。单请求不超过 8 MiB、5000 个实例。每次报告计入趋势增量，不能重复补发。空数组表示该主机确实没有容器，采集失败时不要发送空数组。

```json
{
  "sampled": 1700000000, "version": "0.1.0", "arch": "x86_64",
  "instances": [{
    "project": "default", "name": "ct-01", "status": "Running", "ips": ["192.0.2.12"],
    "info": {"pool":"default", "cpu_limit":"1", "cpu_allowance":"15%", "quota":"512MiB"},
    "cpu": 3.0, "memory": 33554432, "memory_total": 128000000,
    "disk": 67108864, "disk_total": 536870912, "tcp": 2, "udp": 1,
    "rx": 90000, "tx": 40000, "rx_rate": 1000, "tx_rate": 500,
    "rx_bytes": 15000, "tx_bytes": 7500
  }]
}
```

上报可附带 `host`（缺省 `{}`）：`mode` 为 `native` 或 `docker`，`record_peers` 为布尔值，数值字段有 `cpu`（整机 0–100）、`cores,uptime,load1,load5,load15,memory,memory_total,swap,swap_total,disk,disk_total,rx_rate,tx_rate,tcp`。仅保留最新整机快照，不叠加至实例流量。常驻 Agent 采集或上报失败后等待 30 秒再采集和上报一次，成功后按主控周期执行；不持久化积压数据。

`project,name,status` 必填；未知数值可省略或为 null，禁止用 0 代替未知。`rx/tx` 为网卡累计，`*_bytes` 为本周期增量。`info` 只允许镜像、存储池、配额、CPU、内存和网卡展示字段。主控可补充 `cpu_pct`、`rx_pct`、`tx_pct` 作为套餐占用率。`processes` 为进程数，`tcp` 为 ESTABLISHED，`tcp_total` 不含监听，`syn` 为握手状态合计，`time_wait` 为等待关闭计时的数量。`listen` 为最多 128 个 TCP 监听端口，`listen_count` 是实际端口数。`src_count`、`dst_count` 为估计来源/去向的不同 IP 数量。仅在被控显式开启时提交 `src`、`dst`（各最多 16 个 IP 到并发数的映射），不提交原始连接表、载荷、密码或完整配置。
