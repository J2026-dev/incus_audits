# HTTP 协议 v1

1.0 新增数据盘点、签名清理预览和保留策略接口；隔离恢复、UTC 计划备份及事件绑定审计见各自章节。网页写入受会话权限和 CSRF 头约束；操作节点配置或业务任务时按各端点要求校验节点版本。

所有业务接口以 `/api/v1` 开头，使用 UTF-8 JSON；时间戳为 Unix 秒，容量和流量为字节，速率为 B/s。成功为 200，空结果为 `{}`。400 参数错误、401 认证失败或过期、403 已登录但缺少权限、404 路径不存在、409 节点配置或绑定已变化、502 外部服务或存储错误。常规错误返回 `{"error":"说明"}`。心跳检查为 `GET /healthz`，不带业务前缀，仅内部访问。后端不提供 HTML。

## Web 客户端

通过同源反代访问。所有 POST 包括登录都带 `Content-Type: application/json` 与 `X-Audit: 1`，请求体不超过 8192 字节（`POST /integrations` 为 32768 字节，Agent `/report` 为 8 MiB）。登录后使用浏览器自动维护的 `ia` HttpOnly、SameSite=Strict Cookie，12 小时到期；外部 HTTPS 代理需覆盖 `X-Forwarded-Proto` 为 `https` 以启用 Secure。不要把会话或管理员密码存入 localStorage。接口不会返回第三方密钥。

| 方法和路径 | 请求 / 结果 |
|---|---|
| POST `/login` | `{"username":"incus","password":"..."}` → 设置 Cookie；每分钟全局至多 20 次失败 |
| POST `/logout` | `{}` → 立即注销 |
| GET `/administrators` | 仅全权账号。返回 `{administrators:[{username,superuser,permissions}],permissions:[{id,label}]}`，不返回密码哈希或会话信息。 |
| POST `/administrators` | 仅全权账号。`{action:"create",username,password,superuser,permissions}` 新增；`update` 可省略 `password` 保持原密码；`delete` 只传 `action,username`。返回同 GET。禁止删除或降权最后一个全权账号；账号删除、密码或权限变更后，对应已有 Cookie 失效。 |
| GET `/dashboard` | 只读一致性快照，结构见下文 |
| POST `/network` | `{"id":1,"target":"default/ct-01","hours":1}` 查询单实例，窗口 1/24/168/336 小时，返回 `rows,step,retention,peers,limited`。按时间倒序聚合，`step` 单位秒，`retention` 单位小时，`traffic` 为有效样本双向增量之和，`speed` 为同次双向合计峰值，`deltas` 表示完整流量样本数。`peers` 是各对端并发峰值或 null；`current`、`counts`、`limited_by_side`、`peer_stats` 按 `src/dst` 区分当前明细、当前不同地址数、历史是否截断、历史观察信息（地址 → `observations,first,last`）。`locations` 为已记录地址的本地查询结果（`code,country,region,city,asn,org` 或 `special:true`）；`instance_ips` 为当前上报的网卡地址；Geo `locations` 同时覆盖这些地址。`locations[ip].ip2region` 可为独立 `{code,country,region,city,isp}` 参考；CDN 匹配可含 `cdn,cdn_source,cdn_confidence`（`cloudflare/fastly/cloudfront`、`official_prefix`、`confirmed`；或 `akamai`、`asn`、`possible`）。`databases` 含 `city/asn` 的 `edition,checked`，`ip2region.ipv4/ipv6` 的 `ready,checked,updated`，以及 `cdn:{checked,providers}`（各提供商 `checked,prefixes`）。每桶可含 `subnet_scan,subnet_scan_samples`，为最强真实分组及有效采样数，而非窗口求和。使用数据的页面须标注 [IP Geolocation by DB-IP](https://db-ip.com/)（CC BY 4.0）。 |
| POST `/host-history` | `{"node":1,"hours":24}`：整机有效样本平均及逐字段覆盖，见节点历史章节。 |
| POST `/pair` | `{"name":"node-01"}` → `{"code":"..."}`，10 分钟，一次性；重发作废同名未用配对码 |
| POST `/rebind` | `{"id":1,"confirm":"node-01"}` → 10 分钟内有效的单次 `code`。兑换时旧令牌失效、当前快照清空，保留 ID 与历史 |
| POST `/pair/cancel` | `{"name":"node-01","expires":1700000600}` 取消对应的待用配对码 |
| GET `/integrations` | 分组返回 `ai,tg,dav` 非密钥字段和 `has_secret` 布尔值，仅管理员；AI 另含 `AI_ENABLED`、`AI_STREAM`（布尔）、`AI_SYSTEM_PROMPT`（字符串）和 `AI_TIMEOUT_SECONDS`（整数） |
| POST `/integrations` | `{"service":"ai","action":"save","fields":{"AI_ENABLED":true,"AI_BASE_URL":"https://example.com/v1","AI_MODEL":"example","AI_API_KEY":"...","AI_SYSTEM_PROMPT":""}}`；`tg` 用 `TG_USER_ID,TG_TOKEN,TG_TONE`，`dav` 用 `DAV_URL,DAV_USER,DAV_PASSWORD`。除 `AI_ENABLED`、可选 `AI_STREAM` 为布尔值及可选 `AI_TIMEOUT_SECONDS` 为整数外，其余配置字段为字符串。支持 `save,test,disable`，AI 额外支持 `models`，WebDAV 额外支持 `verify`，详见下文。 |
| POST `/node` | `{"id":1,"interval":15}` 修改采集周期（5–300），`{"id":1,"name":"new-name"}` 重命名，或 `{"id":1,"confirm":"node-01"}` 撤销 |
| POST `/node/order` | `{"order":[2,1],"revision":"<node_order_revision>"}`：原子替换全局节点顺序。需要节点管理权限并提交每个现存节点 ID 恰好一次（最多 2000）；列表、顺序、绑定或写入版本已变化时返回 409，不触碰单节点的处置版本。 |
| POST `/telegram/schedule` | 全权账号设置 `{"tg_digest_daily":480,"tg_digest_weekly":-1}`，UTC 分钟 0–1439；`-1` 为关闭。周报每周一，错过 15 分钟窗口或静音时不补发。返回保存的两个配置值。 |
| POST `/telegram/notifications` | 仅全权账号。完整设置 `{"pool_threshold":85,"backup_results":true,"quiet_start":1380,"quiet_end":420,"timezone":"Asia/Shanghai"}`；阈值为 0–100（0 关闭）；本地日内分钟 0–1439（可跨午夜，起止不能相同；均为 `-1` 则关闭）。返回保存内容；全权账号也可从 `/dashboard.telegram_notifications` 读取。 |
| POST `/ack` | `{"id":7}` 确认未恢复且尚未确认的事件 |
| POST `/control` | `{"id":1,"target":"default/ct-01","uuid":"12345678-1234-4123-8123-123456789abc","action":"ban","confirm":"default/ct-01"}` → `{id,action,status,error,expires}`；`action` 仅 `ban` / `unban`，异步任务，详见下文。 |
| POST `/abuse/policy` | 管理员保存独立节点自动滥用策略：`{"id":1,"policy":{...},"confirm":"node-01"}` → `{policy}`，启用必须输入完整节点名称。见下文。 |
| POST `/abuse/coverage` | 管理员在实例详情按需读取连续采样覆盖：`{"id":1,"target":"default/ct-01","uuid":"12345678-1234-4123-8123-123456789abc"}`。见下文。 |
| POST `/audit` | 指标快照/趋势 `{"id":1,"target":"default/ct-01","level":"snapshot"}`（`snapshot`、`hour` 或 `day`）；进程快照须传 `level:"process",inspection:"任务 UUID"`；可选 `preset` 为固定预设 ID，默认 `comprehensive`。可选 `background:true`，见下节。 |
| POST `/audit/status` | `{"id":"后台任务编号"}`，只读查询，不触发重试；编号与 Agent 取证任务、报告 ID、上游请求号不同。 |
| POST `/audit/history` | `{}` → `{retention_hours:24,limit:30,items:[…]}`。仅当前账号版本的手动后台审计，按提交顺序倒排。 |
| POST `/audit/report` | `{"id":"后台任务编号"}` → 终态回执及 `report,evidence`，只读查询原始关联报告；不能用报告编号或请求号替代。 |
| POST `/inspection` | 管理员创建按需进程取证任务：`{"id":1,"target":"default/ct-01","uuid":"实例 UUID"}` → `{id,status,expires,error}`。 |
| POST `/inspection/status` | `{"id":"取证任务 UUID"}` → 任务摘要；状态 `pending/sent/succeeded/failed/expired`。 |
| POST `/audit/evidence` | `{"id":1}`（报告 ID） → `{"evidence":{...}}`，指标报告的 evidence 为 null。 |
| POST `/settings` | 如 `{"tcp":1500,"raw_hours":24}`，只更新传入的整数项。`alert_` 后拼 `cpu,memory_pct,disk,processes,tcp,mbps,quota_pct,offline,src_count,dst_count,rate_limit,subnet_scan` 中的类型；值为 `0` 关闭告警、`1` 仅站内、`2` 站内及 Telegram。`alert_memory_pct,alert_src_count,alert_dst_count,alert_rate_limit` 默认 0，`alert_subnet_scan` 默认 1，其他默认 2。支持的字段与范围以 `audit/store.py` 的 RULES 为准 |
| POST `/backup` | `{}` → `{"name":"incus-audits-....dump"}`，同步上传 |
| POST `/backup/history` | `backup` 权限；七字段筛选请求 → 远程容器备份保留任务、回执及游标，见备份历史章节。只读，不发起备份或恢复。 |
| POST `/system/health` | 仅全权账号；`{}` → 系统健康只读快照，见下文。不发起外部探测或维护。 |
| POST `/storage` | `{"node":1,"start":0,"end":null}` → 只读预览。节点 0 为全部，时间为 `[start,end)`，null 结束时间由服务端填充。返回数据库总字节 `size`、实际 `end`、首尾时间 `first,last` 和 `counts:{samples,host_samples,pool_samples,hourly,events,reports,abuse_cases}`。只选完整小时、结束时间匹配的事件；无编号的旧报告仅参与全部节点清理。 |
| POST `/purge` | 传入预览的 `node,start,end`（均为整数）、`counts` 和 `confirm:"清除历史"`。事务内删除记录并核对各类数量，不匹配则回滚。保留当前快照、活动告警、操作日志、配置和备份；这是旧兼容端点：删除重叠的临时取证任务，重置自动观察窗口、取消未下发自动任务并阻止重发，不撤回已下发工作或删除 Incus 快照。新客户端见下文 `/data/clean`。 |

账号权限在服务端校验。所有已登录账号可查看监控、网络、节点和存储池趋势，以及封禁窗口覆盖诊断。不具备 `audit` 的账号不会收到审计报告或进程证据；不具备 `nodes` 的账号不返回待配对记录。可授予权限：

| ID | 可操作接口（除特别标注均为 POST） |
|---|---|
| `nodes` | `/pair`、`/rebind`、`/pair/cancel`、`/node`、`/node/order`、`/maintenance`、`/instance-meta` |
| `alerts` | `/ack` |
| `audit` | `/audit`、`/audit/status`、`/audit/history`、`/audit/report`、`/inspection`、`/inspection/status`、`/audit/evidence` |
| `control` | `/control`、`/abuse/policy` |
| `backup` | `/backup`、`/backup/request`、`/backup/history`、`/backup/archives`、`/backup/archive/request`、`/backup/archive/preview`（只读） |
| `data` | `/data/inventory`、`/data/preview`、`/data/clean`、`/data/retention`、`/data/policy`、`/data/downsample` 及其预览和保存接口，以及兼容 `/storage`、`/purge`；日志模式和全局策略写入另需全权 |
| `settings` | `/settings`（含兼容的全局 `raw_hours`、`trend_days`、`event_days`、告警及数据库备份调度，不接受 `logs_days`、`operations_days`、`cleanup_minute`） |
| 仅全权账号 | GET/POST `/administrators`、GET/POST `/integrations`、POST `/system/health`、POST `/telegram/schedule`、POST `/telegram/notifications` |

`dashboard.administrator` 为 `{username,superuser,permissions}`，其中 `permissions` 是有效权限 ID；全权管理员包含表中所有可授予权限及专属能力。登录名不区分 ASCII 大小写。Agent 接口继续使用独立的配对/令牌认证。

自 v0.12，`rebind`、`node`、`maintenance`、`instance-meta`、`abuse/policy`、`control`、`backup/request`、`inspection` 请求必须附上确认时使用的 `node_revision`（取自 `dashboard.nodes[].revision`）。节点设置写入、重新绑定准备及实际绑定会更换该版本；普通心跳不更换。服务端在执行写事务内比较，不一致、缺失或节点已撤销返回 `409`，不下发请求；应刷新并重新人工确认，不能取新版本后自动重试。Agent 令牌协议不变。后续各接口的原字段说明省略了这一通用字段。

`GET /operations` 仅全权账号可读，返回最近 100 条、默认保留 90 天（可改 `operations_days`）的 `{operations:[{id,ts,actor,action,node,node_name,target,job,outcome,finished,status}]}`。其中 `outcome` 是请求或任务登记层的 `applied` / `queued` / `rejected` / `failed`；Agent 回执另以 `status` 和 `finished` 表示，`sent`、`claimed`、`expired`、`uncertain`、`unknown` 不代表执行成功或一定没有执行。记录不含密码、配对码、令牌、请求正文、备注、异常文本或 WebDAV 路径。当前覆盖网页写操作、Agent 作业回执、root 密码重置及计划备份下发（附 schedule 来源）。自动封禁任务记为 `system`，Bot 的已阅/静音/恢复记为 `telegram`；自动抑制仍在处置历史查看，其他宿主机命令保留原有记录。未回填旧日志。操作记录随审计数据库归档保存，不作为作业恢复或重放依据。

**WebDAV 权限验证**：全权账号向 `POST /integrations` 提交 `{"service":"dav","action":"verify","confirm":"verify-dav","fields":{"DAV_URL":"https://dav.example.com/backups/","DAV_USER":"example","DAV_PASSWORD":""}}`。只接受上述顶层字段；目录、账户与原配置一致时才可留空复用密码。演示模式不访问外部，同进程一次仅运行一项验证。普通 `action:"test"` 仍仅检查目录 `PROPFIND Depth: 0`，两项均不保存配置。

- 先检查目录，再用 `If-None-Match: *` 新建 4096 字节随机文件。仅 `201` 后回读比对；不跟随重定向，不重试写入。只向原对象发送带单个强 ETag 的 `DELETE If-Match`。若 GET 仅返回一个弱标签，可用该文件的深度 0 属性查询获取强标签，并通过同版本条件 GET 再次比对，不把弱标签直接当成强标签。
- 完成请求返回 `{verified,cleanup,object,message}`。`verified` 仅表示初次回读一致；`cleanup` 为 `removed`（收到删除确认）、`not_needed`（未写入或明确拒绝）或 `pending`（对象状态或清理未确认）。只有 `pending` 返回随机文件名 `object`，其余为 `null`。不能仅根据 HTTP 200 判断成功。操作记录只在回读一致且清理获确认时标为 `applied`，不写 URL、用户名、密码、文件名或外部响应。

`dashboard` 顶层键：

- `ts`、`version`、`demo`：服务器时间、主控版本、是否演示；`services: {ai,dav,tg}` 表示本机服务是否已启用且配置齐全（AI 还要求开关为真），不证明实网可用。
- `pending[]`：待用配对码的 `name,expires`，不含明文或摘要。
- `node_order_revision`：主控排序的并发校验值；节点成员、顺序或相应配置版本变化后重取，日常心跳不改变该值。
- `nodes[]`：`id,name,online,seen,sampled,interval,version,arch,instances,host`，按主控保存的全局顺序返回，默认沿用节点 ID 倒序。`seen` 为最近有效样本的接收时间，`sampled` 为采样时间，未上报可为 null。重复、倒序或超出时钟容差的上报只返回采样间隔，不累加指标、不更新在线时间，也不下发任务；主控和被控应启用时间同步。离线节点保留最后一次快照，不应加入当前实时总速率。实例可含 `uuid,ban,ban_capable,inspect_capable,auto_ban_capable,new_tcp,sample_span`（见被控协议）及最近同节点/目标/UUID 的 `control` 任务摘要。每个节点另含 `abuse_policy`、只读提示 `abuse_policy_capacity`（见下文）和最新 10 条 `abuse_cases`。
- `trend[]`：最近 168 个 UTC 小时中有数据的桶 `hour,peak,rx,tx`。缺桶不要补零。`active` 为未恢复事件总数，`unacked` 为全库未恢复且尚未确认的数量（导航红点）。
- `events[]`：活动优先、最多 500 条，字段 `id,node,host,target,kind,severity,detail,first,last,hits,ack,ended,uuid,node_revision`（后两者历史可为 null）。`ack`、`ended` 为时间或 null。`end_reason` 为 `disabled` 表示因策略停用而结束，不代表指标恢复。
- `reports[]`：最近 30 条 `id,ts,node,host,target,level,body,has_evidence`，模型响应不可信，前端仅安全转义和有限 Markdown 渲染；大证据对象由独立接口按需读取。`logs[]` 为最近 30 条 `{ts,action}`。
- `settings` 包含阈值与保留期；`backup_ts`、`mute` 等运行状态只读。客户端忽略未知字段。

## 数据与清理（v1.0）

均为同源 `POST /api/v1/data/...`，使用管理端 Cookie、`Content-Type: application/json` 和 `X-Audit: 1`；不是 Agent Bearer 协议。需要 `data` 权限，本节另注明的操作仅全权账号。演示模式可读，不执行 `clean`、`policy` 或降采样策略写入。

| 路径 | 请求与响应 |
| --- | --- |
| `/data/inventory` | `{}` → `{generated_at,engine,physical_bytes,logical_bytes,tables,nodes,unassigned,estimate_note}`。`engine` 为 `postgresql` 或 `sqlite`；表项 `{table,rows,logical_bytes}`，节点项 `{node,name,rows,logical_bytes,tables}`，`unassigned:{rows,logical_bytes}`。整库物理大小与白名单逻辑估算不可相加，缺失统计/受影响合计为 `null`。`logs`、`operations` 归主控，不按操作目标节点分配。 |
| `/data/preview` | `{mode,node,before}`，可带 `start`。返回 `{mode,node,start,before,counts,first,last,skipped,token}`；只读，不返回候选原文。`counts` 按表名返回非负整数；无匹配时 `first,last` 为 `null`；`skipped` 是 `{node,reason}` 数组。`logs` 仅全权账号。 |
| `/data/clean` | `{mode,node,start,before,counts,token,confirm:"清除历史"}` → `{deleted}`（同样按表计数）。传回预览的有效范围及完整计数和凭证，不传 `first,last,skipped`；仅当预览的 `start=0` 才可省略 `start`。`before` 不接受 `null`。`logs` 仅全权账号。 |
| `/data/retention` | `{}` → `{global,nodes,cadence_seconds}`。`global` 包含五项保留期及 `cleanup_minute`；`nodes` 仅列现存节点的覆盖项 `{node,raw_hours,trend_days,event_days,cleanup_minute}`；`cadence_seconds` 是维护循环检查间隔 30 秒，不是执行时限。 |
| `/data/policy` | `action:"global"`（仅全权）提交五项全局保留期；`action:"node"` 提交 `node,node_revision,raw_hours,trend_days,event_days`；两者均可选整数 `cleanup_minute`。`action:"inherit"` 只提交 `node,node_revision` 和通用字段以删除该节点覆盖。三者均需 `confirm:"保存清理策略"`，成功返回与 `/data/retention` 同结构。节点写入核对并更新节点版本，缺失、过时或已撤销返回 409。 |
| `/data/downsample` | `{}` → `{global,nodes,runs,cadence_seconds}`。策略字段为 `after_hours`（0 关闭，1–335 小时）和 `bucket_minutes`（5、15、60）；`nodes` 只含有单独配置的节点，另带 `node`。`runs` 含 `node,updated,status,through_ts,raw_rows,rollup_rows,saved_bytes`，分别为节点、最近执行秒、`idle/running/error`、已检查的时间边界（可空）、累计替换行、累计汇总行及累计节省的指标 JSON 字节。 |
| `/data/downsample/preview` | `{node:0,action:"set",after_hours:6,bucket_minutes:15}` 或 `{node:1,action:"inherit"}`。`node=0` 仅限设置全局；正整数设置节点或继承。返回 `node,after_hours,bucket_minutes,affected_nodes,inactive_nodes,eligible_rows,truncated,token`。全局范围不含已覆盖的节点；`inactive_nodes` 为阈值不低于总保留期的节点数。候选数不是实际会替换的行数，`truncated=true` 表示只显示下限。 |
| `/data/downsample/save` | 原预览请求加 `token`、`confirm:"保存降采样策略"`；节点写入还须传当前 `node_revision`。仅全权账号可写全局。返回值同 `/data/downsample`。预览 300 秒有效，绑定请求、节点代际、版本、策略和有效保留范围，不锁定持续变化的采样数；失效后重新预览。 |

`/network`、`/host-history` 同时返回 `rollup_samples,rollup_step,partial_rollup`，分别表示汇总覆盖的有效范围内原始报告数、最大汇总间隔秒数（无汇总为 0）和是否跳过跨窗口起点的汇总。图表使用响应中的 `step`。旧对端仅为受限摘要，不能把观测次数当连接总数。[统计口径和恢复边界](DATA_MANAGEMENT.md#自动历史降采样)。

### 时间范围与确认

- `mode` 为 `history`、`orphans` 或 `logs`；`node=0` 表示全部，正整数指定节点，`logs` 只接受 `0`。`start` 是非负 UTC Unix 整数秒，省略为 `0`（显式 `null` 无效）。`before` 必须传入；预览可用 `null` 让主控固定当前秒，否则为正整数。有效范围满足 `start < before <= 主控当前秒 + 1`。
- `history` 匹配 `[start,before)`：`samples/host_samples/pool_samples` 的 `ts`、`history_rollups` 的完整区间（`first_ts >= start` 且 `last_ts < before`）、`hourly.hour` 的完整 UTC 小时桶（整个桶在范围内）、`events.ended`、`reports.ts`、`abuse_cases.finished`；活动事件不匹配。自动处置记录必须为可清理的终态，创建和结束均不能在最近 24 小时预算保护内，仍关联待确认命令、迟到确认宽限或待处理/运行 AI 复核的记录保留。全部历史可含已撤销节点。
- `orphans` 也接受 `start`，逐节点以 `[start,min(before,该节点被接受的完整盘点采样秒))` 匹配 `samples.ts`、完整落入该区间的实例 `history_rollups`、`events.ended`、`reports.ts`。返回的 `before` 保持请求截止（`null` 则返回预览确定的当前秒），不替换为最早盘点时间。只处理绑定到当前宿主代际且不在视图中的非空 `project/name`；重绑前和没有可信代际的旧记录保留（可用 `history` 按时间清理）；同名旧 UUID 保留，采样和事件还保留已改名但明确 UUID 仍在视图中的记录；报告没有通用 UUID，只按 target 匹配。跳过无法核实的节点；视图中缺席不证明宿主永久删除。盘点最多 200 节点、候选快照合计至多 16 Mi 字符。
- `logs` 也接受 `start`，按 `[start,before)` 匹配主控 `logs.ts` 与 `operations.ts`。
- 确认事务重新核验账号、签名、计数及候选内容，结果变化或超限不提交。`token` 有效 300 秒、进程重启失效；8 秒是内部工作预算，不是 HTTP 响应时限。超时或失败后先核实状态，再重新预览，不自动重试。新 `clean` 不重置观察、取消待下发任务、移除取证队列或触发宿主操作；旧 `/purge` 保留其原有副作用。成功写入清理日志和统一操作记录。

示例：`POST /api/v1/data/preview` 请求 `{"mode":"history","node":0,"start":1798588800,"before":1798675200}`。客户端确认时从响应读出 `mode,node,start,before,counts,token`，再加 `confirm`；不自行换算或复用上次响应。

### 保留策略与 UTC 执行

`raw_hours` 默认 24（1–336），`trend_days` 默认 7（7–365），`event_days` 默认 30（1–365），`logs_days` 和 `operations_days` 各默认 90（1–3650）。全局策略适用于没有覆盖的节点、无现存节点归属的历史和主控日志/操作记录；节点覆盖有独立的时刻，仅控制该节点历史。`cleanup_minute:-1`（默认）每轮检查；`0..1439` 为 UTC 日内分钟，在该时刻及之后检查，当日首次成功提交后不重复。遗漏该字段时保留已有值，新建节点覆盖默认 `-1`。恢复继承使用全局时刻；同一范围的每日完成标记不会因修改设置而重置。

普通停机/重启后当天到点可补执行，不跨日补跑；按范围持久化的已完成 UTC 日也防止时钟回退时再次执行旧日每日任务。1.0 审计归档保留全局/节点策略和历史，排除日执行标记及临时完整盘点。旧归档没有 `public.node_retention` 的 `TABLE DATA` 条目时，恢复清除目的端遗留覆盖，避免节点串用。恢复数据库不是普通重启。数据表、保护和操作流程见 [数据管理](DATA_MANAGEMENT.md)。

## 后台审计与中转核对

- 主控在 `/dashboard` 声明 `audit_background:true`。浏览器仅在此时向原 `/audit` 请求增加 `background:true`。目标、风险事件身份、权限、取证授权和证据有效性仍在同一次提交中检查，通过后返回 HTTP 202 及 `{id,status:"running",stage,elapsed_ms,request_id,...}`。不排队；手动和自动复核共享单一模型审计锁，忙时拒绝新提交。
- 调用模型前主控必须先提交初始回执。`id` 为随机 32 位小写十六进制任务号。浏览器在提交窗口约每 2 秒 `POST /audit/status`，执行中返回平铺的追踪字段；完成后返回 `{id,status,ai_trace,...}`。`status` 为 `succeeded` 或 `failed`，仅在可确认时附 `ai_status`、`report_id`。模型失败时进程证据仍可随报告保存；指标失败无报告，返回 `error,ai_error`。报告与终态回执在同一事务提交。
- 实时阶段只保存在单个主控进程中。若数据库仅有初始回执且没有对应执行线程，返回 `status:"interrupted"`，`ai_trace` 仅含 `request_id,started_at,stream`。这不是未发送、未计费或模型失败的证明。关窗不会取消请求，重启、断线或查询都不会自动重放。请按请求号和时间核对中转记录及最近报告。
- `/dashboard` 的 `audit_history:true` 启用「我的审计任务」。`/audit/history` 只接受空对象，用户手动刷新，客户端按请求号、状态筛选。各项含 `id,level,created,finished,status,ai_trace`，时间为 Unix 秒，未确认结束时 `finished:null`；按结果可附 `ai_status,ai_error,error`。仅关联报告仍有效时附 `report_id,host,target`。报告已清理或绑定不符时返回 `report_unavailable:true`，不会据数字编号关联替代报告。
- `/audit/report` 以任务号读取同一数据库快照中的 `report:{id,ts,host,target,node,level,body,has_evidence}` 和 `evidence`（无证据时为 `null`），不受仪表盘最近 30 份的限制。无有效关联时拒绝读取。前端同时核对响应任务号及 `report.id` 与列表记录。
- 上述三项查询均要求提交时的管理员 ID、相同账号版本及当前 `audit` 权限；改密、改权限或删除重建账号后不能继承旧回执。仅记录升级后的手动后台任务，按创建时间保留 24 小时（恰好满 24 小时即不可查），每账号最多 30 条，全局最多 1,024 条。回执不复制提示词、正文、证据或原始异常；数据库备份不含回执数据，恢复时清空。正式报告仍按原有权限与历史保留策略处理。
- `background` 省略或为 `false` 仍同步返回；已落库时 HTTP 200 包含 `status,ai_status,report_id,ai_trace`。旧版空响应仍兼容。同步审计、模型连接测试和自动复核不生成此类回执。
- `ai_trace` 仅包含本机随机 `request_id`（另发 `X-Client-Request-Id`，不同于任务号）、`stream`、`started_at`（Unix 秒）、`stage`、`elapsed_ms` 和可选 `sent_ms,headers_ms,response_status,prompt_tokens,completion_tokens`。两个阶段时间均为距请求开始的毫秒数，非每段时长。仅在收到有效用量时显示，不计算费用，不记录原始响应头或模型推理内容。进程与自动复核将追踪摘要存入 `evidence.ai_trace`；纯指标报告的 evidence 仍为 null。
- `preparing` 准备请求；`connect` 建立连接（含解析与 TLS）；`send` 正在写入；`headers` 本机发送完成、等待响应头；`body` 已收到响应头，正在处理响应状态或读取正文；`decode` 解析校验；`complete` 取得可用正文。任何阶段都不代表已计费。中转不一定保存或转发客户端请求号，历史无记录时不推断是否送达。

## AI 配置（v0.5.0）

- `GET /integrations` 的 `ai.AI_TIMEOUT_SECONDS` 与 `save`、`test` 的可选同名字段为 15–300 的 JSON 整数（秒）。旧配置默认 90，省略沿用当前值，草稿测试不保存。仅适用于测试、主动审计与自动复核的 Chat Completions 连接/读写等待，不是请求总时限。读取模型列表、TG、WebDAV 不受影响。
- `AI_STREAM` 默认 `false`。`save`、`test` 只接受 JSON 布尔值，省略保留已有模式，`models` 不发送此项。开启后发 `stream:true`，只接受 `text/event-stream`，累积单个 choice 的 `delta.content`，忽略推理。要求 `finish_reason=stop` 及完整 `[DONE]`，不返回半份报告、不自动回退。限制流总量 16,000,000 字节、正文 2,000,000 字节及 100,000 个数据事件，在分块读取与解析时检查 600 秒预算（不能抢占已阻塞的网络 I/O）。普通模式仍读取单个 JSON，最多 2,000,000 字节。保存的报告正文上限 16,000 字符，超出时明确标注本地裁剪。
- 同步连接测试和无进程证据的同步指标分析在模型请求失败时返回 502（主控网络等待超时为 504），包含 `error`、`ai_trace` 与 `ai_error:{code,http_status,timeout_seconds,elapsed_ms}`。上游 HTTP 401/403 不会作为主控会话错误透传。同步进程审计已保存取证时仍返回 200，可从报告正文及 `/audit/evidence` 的 `evidence.ai_status=failed`、可选 `evidence.ai_error` 查看原因。模型未完成时操作记录为 `failed`；自动复核同样保存模型失败诊断，不影响原处置状态。
- `code` 为 `timeout/dns/tls/disconnected/network/http/invalid_json/stream_format/too_large/invalid_format/provider_error/empty/refused/truncated/unknown` 之一。`http_status` 仅在上游返回非成功 HTTP 状态时提供数字，否则为 null。耗时由主控单调时钟测量，不含被控采集时间；不保存异常原文、服务商错误正文或凭据，不自动重试。旧报告不补造原因。
- 管理页读取成功后自动展开「选择已读取模型」完整候选，独立搜索不受当前模型名称过滤；选择仅回填 `AI_MODEL`，不自动保存或测试。搜索与选择控件不进入请求字段，也不新增接口；保留手动输入，空结果、读取失败或凭据变化会清除旧候选。
- `save` 持久化配置并返回 `{"enabled":true}`（实际为当前可用配置状态）；省略 `AI_ENABLED` 时保存默认开启，开启须具备 HTTPS 地址、模型 ID、API Key。关闭可保存未配置完整的草稿。仅保存开关时保留已有非密钥字段；空密钥仅在规范化后的 Base URL 相同（包括路径）时复用，模型变化不必重填。更换地址且开启或测试时须重新提供密钥。无开关的旧完整配置视为启用。
- `disable` 传 `{"service":"ai","action":"disable","confirm":"ai"}`，设置开关为 false 而保留 AI 地址、模型、密钥、提示词；TG/DAV 则清除对应配置。TG/DAV 密钥留空仅用于未更改其他配置字段的服务。
- `models` 示例：`{"service":"ai","action":"models","fields":{"AI_BASE_URL":"https://example.com/v1","AI_API_KEY":"..."}}`。服务端使用 Bearer 密钥向 `<Base URL>/models` 发 GET，返回 `{"models":["example"]}`（有效 ID 去重排序、最多 1000 个，无 provider 原始响应）；不要求模型字段。`test` 要求模型 ID、地址、密钥，POST `<Base URL>/chat/completions` 发送固定测试提示并返回 `{message,ai_trace}`。二者均不修改已保存配置，不发送审计指标，也不受已保存 AI 开关限制；仅 HTTPS，无带账户、查询参数或锚点的地址，不跟随重定向。演示模式拒绝配置和外网调用。
- `AI_SYSTEM_PROMPT` 可空，最多 2000 字符，可含换行/制表符；保存时去首尾空白。正常 `/audit` 中追加在内置安全系统提示之后，不能替换内置要求；不影响模型列表与测试。管理员不得填写敏感数据。`/audit` 仅在启用且配置齐全时针对在线节点的运行容器执行，指标快照/趋势发送匿名数值与分桶统计；进程快照另发送本次脱敏进程字段、端口及网络统计（见下文）。不发送节点/实例名称、UUID、原始 IP、业务文件或原始命令行；报告无自动执行权限。

## 进程与网络取证（v0.6.0）

所有管理员接口要求会话 Cookie 和 `X-Audit: 1`。取证独立于控制授权：只有本地显式启用 `allow_inspection:true` 后，受支持的运行中容器才上报 `inspect_capable:true`，并具有唯一 `uuid`。请求绑定节点、项目/名称与实例 UUID，在线和身份需匹配；每节点最多一个待执行取证任务。控制任务优先下发，取证只随认证上报响应中的 `inspection` 下发，最多三次投递，过期不继续采集。

```json
{"interval":15,"inspection":{"id":"取证任务UUID","project":"default","name":"ct-01","uuid":"实例UUID","expires":1800000300}}
```

Agent 只执行只读、范围验证的取证；`POST /inspection/result` 要求同一节点 Bearer 令牌，体为 `{id,ok:true,evidence}` 或 `{id,ok:false,error}`。不接受未知字段、原始参数、任意路径或对端 IP；错误只能是固定码。结果有大小和数量限制。`evidence` V1：

- `sampled,duration_ms,process_count,scanned,truncated,limitations,unattributed,network_coverage`，缺失/受限不等于零。
- `processes[]`：`pid,ppid,comm,exe,flags,tcp_in,tcp_out,tcp_syn,udp,peers,public_peers,remote_ports,remote_ports_sample,listen`；进程名称和执行对象仅为脱敏 basename/标签，禁止上传路径、原始 argv、环境、流量内容。未知数值为 null。v0.7.1 可额外提供 `tcp_syn_peers,tcp_syn_remote_ports,tcp_out_peers,tcp_out_remote_ports`（分别是 SYN_SENT 或估计出向的已建立 TCP 套接字的独立目的 IP/端口数量）；旧 Agent 缺少方向统计时，不用混合对端数替代。v0.8.0 可额外提供 `tcp_syn_ipv4_24_port_clues`，匿名 IPv4 /24 同目的端口组列表 `{port,destinations,syn_sockets}`，每进程最多 8 组、每端口一组，非 Web 端口且至少 16 个不同地址和 20 个 SYN_SENT 套接字，空列表表示未命中、缺失或 null 表示不可用。安全匹配的短数字内核工作线程名称可保留斜杠，其他路径仍脱敏。监听记录 `{proto,port,scope}`（绑定范围 loopback/wildcard/private/public/link/other）。
- `flags` 为固定的代理/隧道/扫描工具及参数模式、名称不符、可执行文件删除/内存对象/不可读取等线索，并非违规判定。

完成后管理员使用 `level:"process"` 与相同节点、实例、任务 ID 调用 `/audit`。主控重新核对身份、在线状态与证据有效期，得出固定规则线索并将必要的进程和统计字段送往模型。报告保留原始脱敏证据和本地 `signals`、`signals_total`、`signals_truncated`、`ai_status`；模型失败也可保留已采集证据及失败说明。`/audit/evidence` 按报告读取，不在仪表盘全量下发。临时取证结果约 30 分钟有效；重新绑定、撤销、范围数据清理、身份变化会使任务失效。备份排除 `inspection_jobs` 数据，恢复与控制任务表一同清除；已保存报告证据随历史及归档保存。

## 人工控制任务（v0.5.0）

`POST /control` 使用管理员 Cookie 和 `X-Audit: 1`；请求必须恰含 `id,target,uuid,action,confirm`，`confirm` 等于完整 `project/name`。节点须在线，当前快照中的目标、唯一 UUID、`ban_capable:true` 与布尔 `ban` 匹配，目标状态不得与动作重复。同节点相同目标或 UUID 同时仅允许一个未结束任务。返回的 `id` 是任务 UUID，`expires` 为创建时间 + `max(300, interval + 30)` 秒。

任务摘要 `status` 为 `pending`（待下发）、`sent`（已下发）、`succeeded`、`failed`、`expired`；内部身份/能力/状态变化取消的任务对外显示 `failed`。`error` 为空或受限错误码。完成以 Agent 结果为准，不从快照推断，后续快照负责更新 `ban`。超期停止下发，已下发任务允许在 `expires + 300` 秒之前接收迟到结果；已结束任务仅允许相同结果重复确认，取消不能复活。节点重新绑定流程或撤销会清除该节点任务，但不能撤回已到达 Agent 的操作；未被清除的已结束任务保留 30 天。

手动任务只来自管理员显式操作，不来自告警、AI、TG；自动任务另受独立策略约束。主控数据库本地/WebDAV 备份排除 `commands` 数据，恢复成功后删除历史任务表并由 API 启动时重建；仅恢复和删除均成功才启动 API。停 API 后备份、恢复或任务清除失败均保持 API 停止，不在 EXIT 时自动重启，防止旧归档包含或目标库残留的任务被重放。保留历史日志/快照不等于恢复可执行任务。既有 Incus 封禁状态不由数据库恢复回滚。

## 自动滥用处置（v0.7.0）

`policy` 为完整对象，所有开关为布尔；规则窗口整数 1–1440 分钟，流量阈值 1–1000000 GB，其余数值阈值 1–10000000、观察次数阈值 1–10000。默认值：

```json
{"enabled":false,"auto_ai":false,"telegram":true,"telegram_details":true,"rules":{
  "traffic":{"enabled":true,"window_minutes":60,"threshold_gb":50},
  "new_tcp":{"enabled":true,"window_minutes":30,"threshold":500,"observations":15},
  "tcp":{"enabled":true,"window_minutes":30,"threshold":800,"observations":15},
  "src":{"enabled":true,"window_minutes":30,"threshold":100,"observations":30},
  "dst":{"enabled":true,"window_minutes":30,"threshold":100,"observations":30}}}
```

仅接受新鲜、身份唯一、正在运行且 `auto_ban_capable:true` 的样本。同一节点采样时间严格推进且观察去重；流量和 `new_tcp` 仅纳入完整落在窗口内的 `sample_span`，其他计数用窗口内瞬时观测。流量阈值为 |Σrx−Σtx| 严格超过十进制 GB；`new_tcp` ≥ 阈值，其余连接/IP > 阈值；命中次数严格 > `observations`，最新有效样本仍须命中。旧 Agent/缺测不触发。策略保存重置观察，单节点仅一个待执行控制任务触发自动处置，每实例决策冷却 30 分钟。`/control` 不接受客户端直接请求 `auto_ban`。

自动任务由认证上报下发 `action:"auto_ban",inspect:true|false`（其他字段同手动命令，TTL 至少 600 秒）。Agent 需本机 `allow_control` 及 `allow_auto_ban`；创建并验证 `iaudit-auto-<任务 UUID>` 非有状态快照、无到期时间，之后尝试停止。`/control/result` 自动任务可另含 `snapshot`（确切名称）、`evidence`（可选封禁前合法取证 schema）、`inspection_error`（固定错误码）；成功必须确认快照名称。结果请求上限 1 MiB + 4096 字节；手动结果字段保持不变。已下发的任务无法撤回，停用策略将阻止重发，但保留期限内回执通道。没有成功确认时不得声称已封禁。

`abuse_cases[]` 字段 `id,target,created,finished,status,error,snapshot,reasons,ai_status,ai_report,inspection_error`。状态另支持 `cancelled`；每条原因含 `rule,window_minutes,threshold,observations,hits,value,first,last`，流量原因另含 `rx_bytes,tx_bytes`，`value` 为差值 GB，其他为命中峰值；`hits` 为成功采样次数或命中次数。`ai_status` 为 `disabled,pending,running,succeeded,failed,unavailable`。可选自动 AI 报告 `level:"auto_abuse"`，可 via `/audit/evidence` 读取已保存 `review_scope,abuse_context,inspection_error,ai_status` 和可用的实测进程证据；无合法进程证据则明确仅指标复核。AI 不参与封禁决策。

归档排除 `abuse_observations` 数据，保留策略/案例历史，官方恢复流程关闭自动策略、清空临时观察与任务表；历史队列及 AI 请求不重放。节点撤销、重新绑定、历史清理和策略变化均关联观察或任务清理。演示模式不能启动自动封禁。

### 策略采样容量提示

`GET /dashboard` 的 `nodes[].abuse_policy_capacity` 按节点当前采集周期和已保存的 `abuse_policy` 计算，结构为 `{interval_seconds,rules}`。`rules` 固定包含 `traffic`、`new_tcp`、`tcp`、`src`、`dst`，每项均为 `{required,nominal_max,status}`；即使策略或单条规则停用也照常计算。`interval_seconds` 为节点的配置周期（秒）。仅当周期异常、不是 5–300 范围内的整数时（例如遗留无效配置），整个字段为 `null`，表示提示不可用，不表示容量为零或不足。

| 规则 | `required`（所需观测数） | `nominal_max`（名义最大观测数） |
|---|---|---|
| `traffic` | 2（至少两个有效双向增量区间） | `floor(window_minutes * 60 / interval_seconds)` |
| `new_tcp` | `observations + 1` | `floor(window_minutes * 60 / interval_seconds)` |
| `tcp`、`src`、`dst` | `observations + 1` | `ceil(window_minutes * 60 / interval_seconds)` |

增量规则只按完整落在窗口内的区间计算；`tcp`、`src`、`dst` 按窗口内的瞬时观测点计算。`nominal_max` 小于、等于或大于 `required` 时，`status` 分别为 `insufficient`（不足）、`tight`（刚好达到）、`room`（有余量）。

策略编辑器用相同口径随未保存草稿重新计算，即使主开关关闭也能预览勾选的规则，提示可调整规则窗口或节点采样周期。提示只使用配置值，不读取实际采样或历史数据，不提供覆盖率百分比或新增数据访问。名义估算不保证在实际采样抖动下能达到所需观测数，也不保证实际覆盖。这是只读提示，不改变存储、`/abuse/policy` 配置结构、规则判定或任务下发。

## 被控协议

只允许 HTTPS（回环开发除外）。POST 使用 `Content-Type: application/json` 和 `Authorization: Bearer <配对码或令牌>`；不使用管理端 Cookie。节点 ID 从令牌推导，不接受请求体指定其他节点。

1. `/enroll`：配对码 + `{}` → `{"token":"..."}`，令牌只返回一次。
2. `/report`：节点令牌 + 该主机的完整容器快照 → `{"interval":15}` 或附带单条 `command`（见下文）。单请求不超过 8 MiB、5000 个实例。每次报告计入趋势增量，不能重复补发。空数组表示该主机确实没有容器，采集失败时不要发送空数组。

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

上报可附带 `host`（缺省 `{}`）：`mode` 为 `native` 或 `docker`，`record_peers` 为布尔值，数值字段有 `cpu`（整机 0–100）、`cores,uptime,load1,load5,load15,memory,memory_total,swap,swap_total,disk,disk_total,rx_rate,tx_rate,tcp`。可选 `disk_inodes_used`、`disk_inodes_total` 是同一宿主采样文件系统的 inode 计数，不可取得时为 `null`；不代表存储池或全主机总量。保留最新整机快照，并在主控保存一份限时的数值型整机趋势记录，不叠加至实例流量。常驻 Agent 采集或上报失败后等待 30 秒再采集和上报一次，成功后按主控周期执行；不持久化积压数据。

`project,name,status` 必填；未知数值可省略或为 null，禁止用 0 代替未知。`rx/tx` 为网卡累计，`*_bytes` 为本周期增量。`info` 只允许镜像、存储池、配额、CPU、内存和网卡展示字段。主控可补充 `cpu_pct`、`rx_pct`、`tx_pct` 作为套餐占用率。`processes` 为进程数，`tcp` 为 ESTABLISHED，`new_tcp` 是连续有效采样中新增可观察的 ESTABLISHED 套接字数（不是全部真实短连接）；`sample_span` 为本次增量跨度秒数（向上取整，1–600），`tcp_total` 不含监听，`syn` 为握手状态合计，`time_wait` 为等待关闭计时的数量。`listen` 为最多 128 个 TCP 监听端口，`listen_count` 是实际端口数。`src_count`、`dst_count` 为估计来源/去向的不同 IP 数量。仅在被控显式开启时提交 `src`、`dst`（各最多 16 个 IP 到并发数的映射），不提交原始连接表、载荷、密码或完整配置。

1.0 `/report` 可选 `inventory_complete`（JSON 布尔值，省略视为 `false`）。Agent 仅在可信单宿主（非集群）Incus 返回的完整本地容器清单与本次报告一致时声明 `true`；集群不声明完整，避免成员迁移被误认为已删除。主控只随被接受的采样记录该标记，不刷新被拒绝上报的盘点。它供孤立历史清理判断，不是持久删除证明，不授予任何处置或宿主操作权限。旧 Agent 仍可上报。

### 被控控制能力与结果

实例可上报 `uuid`（本地非零 `volatile.uuid`）、`ban`（布尔，是否有本系统受管标记，非一般 Incus 启动保护）、`ban_capable`（布尔）。旧上报仍有效；缺少 UUID/显式封禁状态或能力时主控不可控制。只有本机配置 `allow_control:true`、Incus 可信且支持 `instance_protection_start`、实例非临时且本地、处于 Running/Stopped 并满足保护归属等条件，Agent 才报告可控制。默认/未授权为只读；主控不能远程修改该开关。

每次认证 `/report` 成功后，主控可按队列下发至多一条任务并根据本次上报重新验证身份和能力。示例响应：

```json
{"interval":15,"command":{"id":"87654321-4321-4321-8321-cba987654321","project":"default","name":"ct-01","uuid":"12345678-1234-4123-8123-123456789abc","action":"ban","expires":1700000300}}
```

旧 Agent 可忽略未知响应字段；未确认时重发同一任务 ID，未下发即已达目标状态、实例变动或不支持会取消。Agent 仅处理认证成功的上报返回的任务，执行前及写入前验证有效期，重新读取本地实例检查身份、项目、成员、状态及 ETag。只允许固定启动保护 `security.protection.start`、本系统标记 `user.incus-audits.ban` 与必要的非强制 stop/start（20 秒状态操作超时参数，35 秒等待参数）；配置写入用 If-Match，Incus 状态 PUT 不强制执行实例 If-Match，操作期间不可并发变更目标。保留外部保护，不接受任意命令、配置键或路径。解封仅恢复受管保护原值，只有确认由本系统停机且状态仍安全时才尝试一次启动。操作失败可能留下保护，解封释放成功后启动失败也可能不会恢复业务；需核查实际状态。

3. `/control/result`：当前节点令牌 + `{"id":"87654321-4321-4321-8321-cba987654321","ok":true}` 或 `{"id":"...","ok":false,"error":"control_disabled"}` → `{"ok":true}`。只接受已下发给此节点的任务，未知/其他节点任务返回认证失败；失败原因限定为安全错误码（未知值归为 `agent_error`），不回传 Incus 原始错误。重复相同确认安全，结果不一致、取消或超出接收期限拒绝。此接口不使用管理员 Cookie。

### v0.8.0 持续网络风险观察

Agent 的实例快照可含 `subnet_scan:{window_seconds:120,port,destinations,syn_sent,established,syn_only}`，表示一个匿名 IPv4 `/24`、同一目的 TCP 端口的被动滑动窗口分组，各计数单位为不同目的 IP，`destinations = established + syn_only`、`syn_only <= syn_sent <= destinations`。空组 `port:null`、计数均为 0；缺失表示不可用。控制面 `subnet_scan` 阈值默认为 16（包含边界，范围 1–256），Web 端口 80/443/8080/8443 用 `syn_only`、其余用 `destinations`。仅普通风险提醒，不执行封禁，不改变原自动处置规则。AI 可收到当前及历史最强匿名分组、当前已记录的部分去向地址 CDN 匹配数量，不收到对端 IP、实际网段、运营商或 CDN 组织名。


## v0.9.0 审计预设、通知与附加取证

- `/dashboard` 新增 `audit_presets`（固定 `{id,label,description,prompt}` 数组），Web 端可预览并在 `/audit` 传 `preset`。接受 `comprehensive` 综合（默认）、`proxy_tunnel` 公共代理与隧道、`scan_bruteforce` 扫描与爆破、`network_attack` 攻击与异常外联、`process_identity` 进程伪装、`resource` 资源与流量、`false_positive` 误判复核。未知 ID 返回 400；不传时兼容旧客户端。选项仅附加模型关注重点，不提升采集权限、不改变处置策略；报告记录选用名称，进程报告证据另存 `audit_preset`。
- 容量提醒依据已接受的池容量越线，不由预测触发。网页业务备份通知依据 Worker 的可信终态回执或任务超时，重复回执不再次通知；不包含备份对象、凭据或错误原文。夜间静默通过 Telegram 的 `disable_notification` 无声投递普通消息；自动封禁终态、备份失败及无法确认的备份结果不套用夜间无声，手动静音优先。
- `TG_TONE` 为 `cat`（默认）或 `plain`；仅更新话术不清空 TG 队列或轮询 offset。`/dashboard` 的 `tg_queue` 是 `{pending,oldest}`，`oldest` 为最早待发 Unix 秒或 null；`settings.tg_expired_count` 为累计过期数量。普通通知保留 15 分钟，自动处置终态最长保留 24 小时，晚送保留原始时间；关闭、切换账号或静音按策略清理消息，不能保证外部送达。
- 进程条目可含 `tcp_activity`：`in_public_peers,out_public_peers,syn_public_peers,in_loopback_sockets,out_loopback_sockets,syn_retransmit_sockets,smtp25_out_public_sockets,smtp25_out_public_peers,smtp25_syn_public_sockets,smtp25_syn_public_peers`，为匿名即时不同地址数或 socket 数（不是客户端/请求/实际邮件数）；`process_resources`：`age_s`、`cpu_avg_millicores`（生命周期平均 CPU，1000=单核 100%）、`rss_kib`。新增标记 `miner_tool,kernel_name_user_exe,ssh_transport_proxy_args`，均是需要复查的线索；缺失的旧 Agent 字段不可当零。
- 容器行可含 `incarnation`（匿名 64 位十六进制字符串），用于区分启动/命名空间身份。变化使旧观察失效，历史按可用实例 UUID 过滤；采样时间用于历史和小时归属，增量区间超过 600 秒、基线重置或明确重叠时不累计。跨整点增量按终点归属，不是按秒精确拆分；缺测不等于零，统计不是全量网络日志。事件 `end_reason=identity_changed` 指监测对象变化而不是恢复。
- Docker 主控安装/升级向导生成并私密保存 `IA_PROXY_TOKEN` 到 `compose.env`；API 只信任配置网络内代理并校验 Caddy 覆盖后的 `X-IA-Proxy-Token`，禁止从浏览器直接传该凭据。不要将其写入日志、仓库或外部客户端。开发回环模式可无该配置。管理员设置的 AI/WebDAV 私有 HTTPS 地址仍在信任边界之内，尚未提供完整出站目标隔离。


## v0.10.0 被控空间统计

`host.storage` 可选：`incus_version`（可缺失）、`measured_at`、`host_measured_at`、`logs_measured_at`（最后可缺失；Unix 秒），`status`、`pools_status`、`containers_status`、`logs_status`（`ok/partial/unavailable`），`host_status`（`ok/unavailable`），`host_total,host_used`、`pools:[{name,driver,scope,status,total,used}]`、`container_count,containers_measured,containers_bytes,logs_measured,logs_bytes,logs_fs_total,logs_fs_used`（日志文件系统容量可能缺失）、`limitations` 固定枚举数组。字节值为非负整数或 null；`scope` 为 `local/shared/unknown`，根文件系统、各池、根盘、日志为独立口径。覆盖不完整时显示已测部分；没有可用值不得填零。最多每 5 分钟刷新 Incus 资源，宿主文件系统独立上报。主控验证并保留允许字段，不保存任意宿主机路径、池配置、日志内容或临时身份签名。历史版本不传 `storage` 时不影响既有报表。Docker 日志空间由宿主只读元数据任务最近一次聚合结果支持，不挂载日志文件。

v0.10.0 的本机独立业务备份由宿主机手动运行；后续版本提供独立授权的远程任务接口及只读任务历史（见文末），不将备份执行加入普通心跳采集流程。业务配置/凭据仍不属于 `/integrations`、数据库备份或 Agent token 文件。


## 节点历史资源

管理员认证 `POST /api/v1/host-history`（同源、`X-Audit: 1`）请求 `{"node":1,"hours":24}`；`hours` 只接受 1、6、24、72、168、336。返回 `node,hours,start,end,step,retention,interval,expected,samples,rows`，时间为 UTC Unix 秒，范围 `[start,end)`，依据该节点有效的 `raw_hours` 截断。每个 `rows[]` 元素含 `ts`（UTC 桶起点）、`samples`（有效上报条数）、`coverage`（逐字段有效值计数）及 `cpu,memory_pct,disk_pct,rx_rate,tx_rate,running,instances`。桶边界对齐 UTC，首尾桶可能部分覆盖。各值为对应字段有效样本的算术平均，不是时间加权平均、峰值或累计量；缺测为 `null`，有测量的 0 保留为 0。`expected` 仅为按当前节点 `interval` 估算的样本数，不能直接作为精确在线率；配置周期调整、启动或保留范围会改变预期覆盖。

CPU 为整机百分比；内存和磁盘由单次有效用量/总量求百分比，零分母或超总量视为未知；磁盘仅宿主采样锚点文件系统，不代表所有 Incus 存储池。网络速率为所选默认路由接口 B/s（不是所有接口的合计，不叠加实例流量）。`running` / `instances` 为上报的本地容器运行/总数，不代表所有集群成员或虚拟机；旧版缺少整机数值时仍可显示已上报的容器数量。

仅主控增加 `host_samples` 历史表；同一已接受采样只写一条聚合数值记录，拒绝重复/过期上报，查询不返回尚在未来的样本。新配对/重绑分隔历史代际，防止相同节点名/编号的不同宿主机数据混合；历史旧代仍受保留期和管理员清理约束，不显示在新代趋势。`POST /storage` 预览以及 `/purge` 确认计数新增 `host_samples`，沿用半开区间、节点范围、事务回滚和 `raw_hours` 自动保留；不修改当前快照。PostgreSQL 审计数据库备份包含整机历史，旧归档缺失历史时不补算，升级后首次新上报开始记录。普通 Agent 不保存历史，无新增权限。


跨节点预算按自动任务 ID 去重，滚动 5 分钟、24 小时、7 天分别最多 3、12、40 个预约。任务首次下发须扣除自身再复核。每次主控启动都从已有自动命令及非抑制案例补记最近 7 天内影响判定的记录，保留最大额度之外的一个候选，避免排除自身时少算。旧版回退期间已彻底删除、且没有独立账本的历史无法重建。此保护只限制影响范围，不推断异常根因。

自动处置附加安全预算：`/dashboard.nodes[].abuse_cases[]` 可含 `status:"suppressed"`；无处置命令、无取证或 AI 动作。尚未交付即被安全门槛取消的旧预约为 `cancelled`。`safety` 可含 `causes`、`qualified_instances`、`outstanding`、`recent`、`daily`、固定预算参数和可选阶段；表示风险命中当时的安全抑制，并非容器当前状态或违规结论。保留原有 `reasons`。`shared_anomaly` 为同批多个不同实例命中，`auto_action_unresolved` 为未结自动请求，`node_action_spacing` 为 30 分钟最小间隔，`node_daily_budget` 为滚动 24 小时最多 3 个预约；包括未送达或结果失败的预约，历史删除/旧数据迁移后预算仅以仍存在的相关记录为准。保留既有已送达 ID 的回执关联。

Telegram `/health [页码]` 是已授权私聊中的只读命令，分页输出节点心跳、容量时间与覆盖、各池独立容量记录、TG 队列；不发起额外采集、不暴露凭据、不执行容器操作。历史/缺测不表示实时状态或零用量。


## 逐池容量、维护和实例注记

- `POST /pool-history` 需管理员会话，正文 `{node,pool,hours}`；`hours` 接受 1/6/24/72/168/336，受 `raw_hours` 截断。UTC 对齐的 `rows` 每桶只取最近测量（不是平均和峰值），`measured_at` 是观测时刻；`missing` 与 `unavailable` 分列、无效用量为 `null`。`samples` 是去重观测次数，`observed_buckets` 是有观测的桶数，`latest` 是查询窗口内最近原始观测；`series_started_at`、`interval` 标记代际起点和名义缓存周期。各池独立，换口径/确认移除会分代，不承诺识别未观测的同名重建。`pressure` 只反映在线节点新鲜且仍匹配最新心跳的池用量：`normal` / `warning`（≥80%） / `critical`（≥90%），否则 `unknown`；这不是告警，不触发处置或推送。`/storage` 与 `/purge` 的历史计数包含 `pool_samples`，不清理当前节点/池投影或防重放水位。
- 新 Agent 可在每条 `host.storage.pools[]` 中上报 `breakdown:{roots,custom,snapshots,logs}`，分类的形状为 `{bytes,measured,count,status}`。`count:null` 为清单不完整/未知，`bytes:null` 为未测；`partial` 为已测子集，`ok` 且 `count:0` 才表示经盘点的空集合。只保留分类聚合，不回传卷名、配置、路径或日志内容。分类不代表可相加的物理占用。
- `/pool-history.forecast` 为 `null` 或 `{bytes_per_day,samples,span_seconds,days_to_90,days_to_full}`。以最新同代际同总量的连续观测计算，排除不可用观测与超过 6 小时的间断；在保留期及最多过去 7 天内，每小时取末次，至少 6 个点、跨度 ≥18 小时，并验证持续上升。预测不受图表时段限制，不触发通知或处置。天数 `0` 表示已达到目标，`null` 表示超过 30 天预测范围。
- `POST /maintenance` 管理请求 `{node,target,uuid,minutes,reason}`。节点级 `target`/`uuid` 均为 `null`；实例级两者必填且必须指向最新接受清单的唯一身份。`minutes` 为 1–1440 时暂停，`0` 仅清除管理员暂停；原因最多 256 个可打印字符，新增必须非空。主控只暂停自动封禁、清空暂停范围的规则证据并停止尚未首次送达的自动预约；已送达结果仍接受且不再重发。普通告警、取证及手动操作不受暂停影响。一次成功的手动解封另设 30 分钟保护，重复回执不顺延；部署未新增 Agent 权限。`/dashboard` 节点与实例 `maintenance` 为 `null` 或 `{until,reason,source,admin_until,unban_until}`，`until` 显示该范围最晚保护结束；`admin_until` 只表示可单独移除的管理员暂停，`unban_until` 是解封保护的独立期限。普通日志与外部通知不含自由文本理由。
- `POST /instance-meta` 管理请求 `{node,target,uuid,tags,note}`，最多 8 个非空标签（每个 32 字符）、备注最多 512 个可打印字符；空数组及空字符串清除。返回 `{meta:null}` 或 `{meta:{tags,note,updated}}`，相同字段也出现在对应 `/dashboard` 实例。配对代际、目标名、UUID 都必须匹配。重新绑定、过期身份不沿用；离线与消失不同。注记不进入 Agent、TG、AI、普通日志或实例取证输入；数据库备份可能包含注记，请不要填凭据。
- Agent 心跳可带 `host.backup_status` v1，仅单份选定回执：`version,outcome,started_at,finished_at,published_at,phases,size_bytes,sha256,manual_reconcile`。不存在或无效时，下一次被接受的新心跳移除可见投影；重放不会覆盖。仅 `/dashboard` 对应节点可见；不进入历史、通用快照、数据库归档或外部通知。上传确认不代表已验证可恢复，离线期间撤回不会马上在主控生效。
- TG `/digest [1|7]` 是已授权私聊的手动只读摘要，不是定时推送。窗口为 UTC 滚动半开区间；当前活动/待阅风险、节点在线、队列是即时快照。摘要仅返回计数，不发送目标、地址、自由文本、通知正文或回执内容。成功回执、失败、未下发取消/过期和结果不确定分开显示。


## 自动封禁的连续采样门槛

保持现有 `/abuse/policy` 结构、阈值和窗口；覆盖门槛固定，仅能减少自动处置，不影响普通风险告警、历史统计、手动操作或已下发任务的回执。单节点的名义周期为 `interval` 秒，有效相邻报告最大间隔为 `interval + max(3, min(30, floor(interval/3)))` 秒（15 秒周期对应 20 秒）。这不是整个窗口的在线率，不按零值或平均值补齐缺口。

- 每条规则从最新一次接受的报告向前找同一实例仍有效的连续段；跨丢失报告、规则缺测、实例消失/失去许可、超最大间隔、观察窗口外或周期修改时切段。真实低值及 0 计入覆盖，不算超阈命中。只有最新点仍命中过线才能用连接/IP 规则处置。
- `new_tcp` 和流量还要求整个计数区间在窗口和当前周期内、跨度不超过上述间隔，多个区间必须连续（允许一秒取整误差）。流量至少两个有效双向区间，并且包含被排除的已知平衡流量时原有口径也须过线；过滤旧数据不能制造一个新的流量差值。旧口径命中而覆盖不足的其他实例只可阻止同批单点处置，不会获得资格。
- 案例 `reasons[].coverage`（可缺省，尤其旧案例）含 `max_gap_seconds,max_span_seconds,first,last,samples`。`first/last` 为连续段首末样本秒；`samples` 包含正常值，和原有 `hits` 不同。`max_span_seconds` 仅适用于增量规则。安全抑制可附 `safety.coverage_potential`（只用于抑制的同批实例数）。覆盖通过不等于违规，也不等于已下发。
- 首发时同一目标必须有本次事务确认的规则证据；旧预约的原规则没有当前覆盖时可以 `cancelled` / `observation_coverage` 结束，不发命令、不触发 AI、摘要计为未下发。若还命中更高优先级的共享异常或预算门槛，主原因为对应门槛。已标记下发的原 ID 结果通道不变，不在此要求重新积累封禁证据。

### 实例连续覆盖诊断

`POST /api/v1/abuse/coverage` 仅供已认证的管理员从同源实例详情按需调用（会话 Cookie、`Content-Type: application/json`、`X-Audit: 1`）。JSON 对象必须且只能含 `{id,target,uuid}`，分别为节点 ID、`项目/实例名` 和实例 UUID。服务端在同一读取快照中核对当前实例身份；身份错误、失效或不再匹配时返回 400 并提示刷新页面，不回退到同名实例或旧身份。

响应形状：`{status,sampled,interval_seconds,max_gap_seconds,rules:{key:{window_minutes,required,samples,first,last,limited,interruption}}}`。`sampled` 是最近一次接受的报告的采样时间（Unix 秒，无记录时为 `null`）；诊断只以该报告为终点，不回退到较早的有效报告。`interval_seconds` 是当前采样周期，`max_gap_seconds` 是上述允许的最大间隔；周期不可用时两者为 `null`。 若节点已离线、最新采样距主控当前时间超过该间隔，或采样时间明显在将来，则诊断为已过期；这不等同于判断为网络断联。

- `status` 为 `available` 时，`rules` 只列当前策略已启用的规则。其他状态为 `policy_disabled`、`maintenance`、`instance_ineligible`、`cadence_unavailable`、`no_report`、`stale_report` 或 `policy_sample_unavailable`，此时 `rules` 为 `{}`，不代表测得零样本。
- 每条规则使用与自动覆盖门槛相同的连续后缀。`window_minutes` 是规则窗口，`required` 是该规则所需的最少样本数（`traffic` 为 2，其余为策略的 `observations + 1`），`samples` 是后缀内有效样本数；`first`、`last` 是其首末样本的 Unix 秒，无有效样本时为 `null`。真实低值与零均为有效样本；样本数达到要求不是违规证据。
- `interruption` 可为 `no_current_observation`（最新报告没有该实例的策略观测）、`measurement_missing`（规则测量缺失）、`delta_span_unusable`（增量跨度不可用）、`prior_sample_missing`（找不到连续段所需的前一采样）、`gap_too_long`（间隔超过上限）、`cadence_mismatch`（采样周期不匹配）、`delta_discontinuous`（增量区间不连续）或 `null`（未报告中断原因）。这些仅说明采样证据为何中断，不判定网络故障或其他具体根因。
- 查询仅在单一实例身份及相关时间范围内读取至多 `4096 + 1` 条观测（最多 4096 条用于诊断，另 1 条用于探测截断）。`limited: true` 表示实际连续样本数至少为 `samples`；即使返回计数低于 `required`，也不能据此断定样本不足。

PostgreSQL 使用只读、可重复读快照；不新增存储或迁移，不写入策略、证据或任务。该接口不用于列表或批量查询，不返回原始遥测、超阈命中数、处置资格或触发预测，也不计算全窗口覆盖百分比。


## 管理员发起的远程业务备份

- `POST /backup/request`：管理员会话及同源 `X-Audit: 1`。请求恰含 `{id,target,uuid,confirm,allow_stop}`；`id` 为节点 ID，`confirm` 等于完整 `project/name`，`uuid` 来自当前实例，`allow_stop` 为显式布尔。拒绝演示模式、无近期上报/未就绪节点、身份变更、封禁或允许封禁的实例及同节点冲突作业。请求 300 秒未领取即过期。
- `POST /backup/claim`：被控 Bearer，`{ready:true}` 更新就绪并一次性领取匹配当前实例的任务，`{ready:false}` 清除就绪。不取消已领取任务。响应为 `{job:null}` 或 `{job:{id,target,uuid,allow_stop}}`；此处 `id` 为任务 UUID。超过 100 秒未报告就绪即失效。回包丢失不会再次投递同一任务。
- `POST /backup/result`：同一被控 Bearer，`{id,status,error}`；`status:"succeeded"` 要求 `error:null` 并附 `artifact:{object_name,size_bytes,sha256}`。`failed` 仅接受 `preflight` 或 `backup_failed`，`uncertain` 仅接受 `needs_review`。仅允许已领取任务提交，重传必须与已记录结果一致。不存在的任务或其他节点任务不会披露信息；未收到有效回执的任务超时记不确定。
- `POST /backup/progress`：仅被控 Bearer 的可选阶段观测，正文恰为 `{id,progress}`，只接受同节点仍在活动领取窗口内的任务；网页 Cookie 或 `backup` 权限不能写入。详见下节。
- `POST /backup/timeline`：同一被控 Bearer 的可选最终阶段元数据，正文恰为 `{id,timeline}`，仅在旧协议 `/backup/result` 已成功确认后单独发送，见下节。普通网页账号不能写入此端点。
- `GET /dashboard` 的节点含布尔 `remote_backup_ready` 与 `remote_backup_busy`，实例可含最新 `remote_backup:{id,status,created,finished,error,artifact}`，以及活动任务可选的 `progress,progress_at`、终态可选的 `timeline`。不提供归档下载地址或业务 WebDAV 配置；作业表和就绪表不随审计数据库恢复重放。

### 活动任务阶段观测（非百分比、非心跳）

完整路径为 `POST /api/v1/backup/progress`，使用当前配对节点的 `Authorization: Bearer ...` 和 JSON 正文。示例：

```json
{"id":"11111111-1111-4111-8111-111111111111","progress":{"version":1,"seq":4,"phase":"export","status":"running","elapsed_ms":12500}}
```

`id` 是既有远程备份任务 UUID；`progress` 必须且只能含以下五个字段，不接收自由文本、路径、URL、凭据、业务内容或百分比：

| 字段 | 类型与边界 |
|---|---|
| `version` | 整数，固定为 `1`。 |
| `seq` | 整数 `1..64`，同一任务的观测序号；不是阶段编号或完成比例。 |
| `phase` | `preflight/stop/snapshot/export/recovery/upload/cleanup`，按此顺序比较。 |
| `status` | `running/confirmed/skipped/failed/uncertain`；`skipped` 仅限 `stop/recovery/cleanup`。 |
| `elapsed_ms` | 整数 `0..187200000`，被控单调时钟测得的自本次备份开始起的累计相对毫秒数；不是本阶段耗时或墙钟时间戳。 |

布尔值不视为整数。接收时必须同时满足任务属于当前认证节点、数据库状态仍为 `claimed`、`finished` 为空，以及服务端时间 `0 <= claimed <= now < claimed + 52*3600`。这 **52 小时是任务接收窗口**，不是观测在页面上的新鲜度保证；终态或超窗后即使尚有在途请求也不再接收。进度端点不创建、领取、重试或完成任务，不刷新 Worker 就绪、节点心跳或领取期限，不改变最终结果。

每任务只保存最新一份规范化 `progress` JSON（最多 **1024 UTF-8 字节**）及主控接收时间 `progress_at`（Unix 秒），没有事件流水。顺序处理如下：

- 较小的 `seq` 返回 `{ok:true}` 并忽略；不覆盖记录，也不刷新 `progress_at`。
- 相同 `seq` 仅在五字段完全一致时幂等返回 `{ok:true}`；内容不同则拒绝，不刷新接收时间。
- 较大 `seq` 允许跳号，但阶段顺序和 `elapsed_ms` 都不得倒退；倒退或其他字段非法则拒绝。通过后原子替换最新观测及接收时间。

仪表板和历史查询仅在同一活动领取窗口内、元数据合法且 `claimed <= progress_at <= 查询时间` 时投影 `progress,progress_at`；缺失、旧版或坏数据均省略，不能由 `claimed` 推断阶段。网页展示查询快照中的“最近阶段观测”，用主控查询时间与接收时间比较，超过 120 秒标为过期；不使用浏览器时钟累加耗时，不自动推进阶段。尚未过期也只代表最近收到报告，不证明 Worker 存活、任务持续推进或容器的真实当前状态；过期同样不证明任务失败。阶段确认不等于备份成功，上传确认不等于归档已验证可恢复。

Worker 使用独立可丢弃发送线程，至多一份在途请求及一份待发最新观测，连接/套接字超时为 2 秒（不是 DNS 或整个请求的总时长保证）；阶段/安全回调只非阻塞入队。首个失败、不支持端点或非严格 `{ok:true}` 确认即停用本次观测发送，不重试、不重放业务操作，也不等待线程结束。结束时丢弃待发观测；最终结果仍由 `/backup/result` 独立确认，随后才可补发 `/backup/timeline`。旧主控或旧 Worker 缺少此能力时保持原有 claim/result 语义。

### 最终阶段时间线（非实时进度）

`timeline` 恰含 `{version:1,duration_ms,stages}`。`duration_ms` 为整数 `0..187200000`（52 小时），取自被控单调时钟的相对耗时，不是服务器时间戳。`stages` 恰有七行，顺序固定为 `preflight,stop,snapshot,export,recovery,upload,cleanup`，分别表示前检、停机、快照、导出、恢复原运行状态、上传和临时文件清理。每行恰含 `{phase,status,started_ms,finished_ms}`；`status` 为 `not_attempted/skipped/confirmed/failed/uncertain`，不接受活动中状态或任意错误文本。

`not_attempted` 的两个偏移均为 `null`，且不能用于前检/清理；其他状态必须是 `0 <= started_ms <= finished_ms <= duration_ms` 的整数，按阶段顺序不得重叠或回退。`skipped` 只允许停机、原状态恢复或清理；前检只能为确认、失败或不确定。初始已停止实例的停机和原状态恢复通常都跳过；不是操作失败。作业成功时前检、快照、导出、上传和清理须确认，停机/恢复须同为跳过或同为确认；作业失败时不能附上已执行备份阶段。阶段状态只是被控观察，不能据此断定归档可恢复或实例当前仍在运行。

接收要求该任务属于当前认证节点，已经领取且已记录 `succeeded/failed/uncertain` 终态。首份元数据只在服务端终态时间后 **300 秒内**接收；写入后不可替换，同值规范化重传在任务仍保留时幂等。端点不创建、领取、重试任务，不改结果、终态时间、就绪状态或操作记录；单份规范化 JSON 限 4096 字符，无路径、名称、URL、凭据、错误原文或业务内容。

Worker 先发送原有终态，仅收到严格的 `{ok:true}` JSON 对象确认后才尽力补发一次时间线；结果未确认时不补发，也不重试备份或结果。时间线确认同样要求严格的 `{ok:true}`；该补发未确认只记录固定提示，不重新运行备份或改变总体退出结果。新 Worker 对旧主控不支持端点的情况仅记录固定的元数据未确认提示；旧 Worker 不发送此字段仍可使用现有协议。元数据缺失、丢失、时间过窗或格式异常均不从总体结果或活动 `progress` 补造阶段；历史/仪表板仅在字段有效时投影，否则省略。新增 `remote_backup_jobs.timeline` 可空列由启动迁移补齐；随该任务清除，继续随任务表一起排除数据库归档/恢复重放。最终时间线与活动观测独立，其本身不提供阶段百分比；网页恢复使用文末独立确认入口，不由时间线驱动。

### 容器备份任务历史

`POST /api/v1/backup/history` 需要已登录账号的 `backup` 权限、同源 `X-Audit: 1` 和 JSON 对象。请求必须且只能有以下七个字段（不过滤时也须显式传 `null` 或空字符串）：

```json
{"node":null,"target":null,"uuid":null,"status":"","hours":720,"before":null,"limit":25}
```

| 字段 | 约束与含义 |
|---|---|
| `node` | `null` 为全部当前节点，或已存在节点的正整数 ID；节点离线、当前实例已消失不妨碍读取保留记录。 |
| `target`、`uuid` | 均为 `null`，或在指定 `node` 后同时提供 `project/name` 与非零、标准连字符 UUID。按这三个字段匹配任务身份，不混合同名重建实例。 |
| `status` | 空字符串为全部，或 `pending/claimed/succeeded/failed/uncertain/expired`；按下述有效状态筛选。 |
| `hours` | 整数 `24/168/720`；按任务创建时间筛选闭区间 `[generated_at - hours * 3600, generated_at]`，排除未来创建记录。 |
| `before` | 首次为 `null`，后续使用 `next_before` 正整数游标；只返回 `seq < before`。 |
| `limit` | 整数 `1–100`，网页使用 25；按任务 `seq` 倒序，不按创建时间排序。 |

返回 `{generated_at,retention_days:30,rows,next_before}`。每行包含固定字段 `seq,id,node,node_name,target,uuid,allow_stop,status,created,claimed,finished,error,artifact`，可另含活动任务的 `progress,progress_at` 或上述有效的最终 `timeline`：`id` 为任务 UUID，`node_name` 为当前节点名称；`allow_stop` 是当时请求的布尔停机授权，领取和结束时间可为 `null`。行级 `seq` 是任务分页序号，与 `progress.seq` 的任务内观测序号独立。没有下一页时 `next_before:null`；翻页保持筛选条件，刷新从第一页开始，每页有各自的查询时间。

`pending` 到达领取期限时只读投影为 `expired`，`finished` 为领取截止时间、`error:"not_claimed"`；`claimed` 达到领取后 52 小时仍无有效结果时投影为 `uncertain`，`finished` 为该超时边界、`error:"needs_review"`。筛选、翻页使用同一投影语义，查询不更新任务表、不触发过期维护或删除。`claimed` 不表示正在停机、快照或上传；`succeeded` 是被控确认的完成回执，仍不证明归档可恢复。其他错误仅投影 `preflight/backup_failed/needs_review/not_claimed` 或 `null`，不返回原始异常。

`artifact` 为 `null` 或白名单 `{object_name,size_bytes,sha256}`：对象名须为 `ia-backup-<64 位小写十六进制>.tar.gz`，大小为 `1..2**40` 字节整数，摘要为 64 位小写十六进制；格式不合格或带额外字段的归档信息不投影。它们是被控上报值，不是远端文件存在性或完整性的独立证明。接口不读取业务 WebDAV 配置、远端对象列表或业务内容，不提供下载链接。

仅查询当前节点仍保留的远程请求，实例筛选不要求该实例仍在当前快照中。已结束任务由既有维护按结束时间约保留 30 天，查询窗口另按创建时间限制；节点重绑/撤销会清除该节点任务和就绪记录，数据库归档排除这些表数据。因此历史不是永久备份目录，也不包含本机手动回执或审计数据库归档。接口不需要 `node_revision`，不发起备份、重试或恢复。

## Agent 本机自动更新（非 HTTP 接口）

自动更新只由被控宿主机 root 管理，不是主控下发的 Agent 作业，也不开放网页、AI 或 TG 启用入口。维护命令为 `sudo iaudit agent-update-status|agent-update-enable|agent-update-disable`，对应本机 `python3 -B agent_update.py status|enable|disable`；定时服务调用 `run`。默认关闭，升级保留原选择，不自动开启。启用需交互输入 **`ENABLE AGENT AUTO UPDATE`**，明确接受固定官方仓库 `https://github.com/J2026-dev/incus_audits.git` 的 `main` 分支未来代码以 root 执行；没有独立发布签名，40 位 Git 提交 ID 不等于签名或可信发布证明。

配置为 `/etc/incus-audits/agent-auto-update.json`，root 所有目录 `0700`、文件 `0600`。`status` 返回 JSON；状态记录仅含版本、固定状态枚举、UTC Unix 秒 `checked_at` 和可空的 40 位小写十六进制 `from_revision/to_revision`，不保存原始异常或日志。update service 为 root oneshot，20 分钟超时，标准输出/错误均为 `null`；timer 为 `OnBootSec=15min`、`OnUnitActiveSec=6h`、`RandomizedDelaySec=30min`、`Persistent=false`，安装 units 不代表启用。

Worker 与备份、授权维护共用 `/etc/incus-audits/backup-maintenance.lock`。整个准备、安装、检查和回退过程持锁；调用不可变提交解包目录的 `deploy/install.sh --upgrade native|docker --maintenance-lock-fd 9 --unattended-update` 时继承同一 FD 9，不重新打开独立锁描述。锁须与路径为同一 inode、root 所有、`0600`、普通文件且单硬链接。wrapper 的 enable/disable 同样持锁传 FD 9；status 不需要继承锁。`--authorized-install` 只供首次安装已完成上述确认后调用 enable，且必须有有效继承 FD 9，不能作为普通维护命令绕过确认。

候选仅来自受保护、干净且位于 `main` 的固定官方源码目录；要求已安装提交和当前源码 HEAD 都是候选祖先，并核对候选 `agent.py` 的版本。只接受启用时记录的相同 major.minor 系列且版本不降级，不自动跨系列。服务停止或未启用时跳过；存在本机手动/自动封禁控制授权时跳过且不代为撤销；备份或其他维护占锁时直接退出，不干扰持锁者或写其状态。无人值守安装只升级已有完整 Agent，保留配对、DNS、本机权限及定时器选择，不安装 APT/Docker 等前置环境、不重新配对或启动未启用服务。解包源码没有 `.git` 时安装器不伪造或覆盖旧 `installed-revision`，由 Worker 在成功后写入已验证的候选提交。

安装前保存本机安装快照与配置摘要，首次修改前记录 `in_progress`；安装/配置核对/本机 probe 失败后尝试回退。`update_failed`、`rollback_failed`、`needs_review` 均熔断后续自动执行；遗留 `in_progress` 下次运行转为 `needs_review`。root 必须核验文件、配置、服务状态和所需回退，再交互 enable 重新授权；定时器继续触发不会自动清除熔断。服务/控制/版本条件不满足的 defer 和获取源码失败与上述安装后熔断区分。`iaudit probe` 成功只是被控本机检查，**不证明主控已经收到更新后的心跳，也不等于部署端到端验收**。

## 系统健康只读快照

`POST /api/v1/system/health` 仅全权账号可读，遵循 Web 会话、同源及 `X-Audit: 1` 要求，正文必须为 `{}`。在调用方现有数据库连接中读取快照，不新增表或迁移，不写操作记录或其他数据，不启动线程、GeoDB 刷新、队列过期清理、采集或外网请求。

返回 `{generated_at,checks,nodes,nodes_total,nodes_truncated}`。`generated_at` 为查询时 Unix 秒；`checks[]` 每项为 `{id,label,status,summary,details:[字符串...]}`，中文文案仅使用固定文本和规范化数字，`status` 为 `ok/warn/unknown/disabled`。`ok` 的含义限于下列各项实际读取的证据，不是端到端服务健康证明：

| 固定检查 ID | 读取范围与状态边界 |
|---|---|
| `controller` | 本进程运行时间、配置锁及本次返回节点的心跳/采样状态；清单截断时，其余节点状态未知。 |
| `database` | 只读 `SELECT 1`；PostgreSQL 使用 `pg_database_size(current_database())`，SQLite 使用 `page_count/page_size/freelist_count` 只读 PRAGMA。容量不是宿主磁盘剩余空间，不返回数据库名、路径或版本明细。 |
| `notifications` | 现有 outbox 的条数和最早入队时间、store `mute`（静音截止）、`tg_expired_count`，以及通知配置布尔值和本进程锁。队列大于 0 为 `warn`，不删除过期消息；累计数缺失为未记录，不伪造 0。未配置不宣称送达，空队列也不证明已送达。 |
| `geodb` | 仅调用 `geo.lookup(set())`，读取城市/ASN 库 `checked/edition`、固定 CDN 提供商 `checked/prefixes`、ip2region 双地址族 `ready/checked/updated`。忽略额外元信息，不查询 IP。时效与文件时间规则见下段。 |
| `integrations` | `services.enabled` 的配置就绪布尔值及本进程锁；不返回环境变量、服务地址、凭据或连接测试结果。 |
| `backup` | 仅主控数据库归档的 `backup_ts`（上传完成）、`attempt`（调度尝试）、`backup_hours` 与 `services.backup_lock`。没有恢复验证时间，明确为未知，上传不等于可恢复；不读取业务 WebDAV 配置或业务对象名。 |

地理库的 `checked` 是最近检查时间：缺失、未来或距今**超过** 48 小时会提示；ip2region 的 `updated` 是文件更新时间，仅缺失或未来会提示，不套用 48 小时时效。上游返回未修改（304）会刷新检查时间而不改文件时间，因此 30 天前的文件若刚检查且其余元信息就绪，不因文件年龄判错。库缺失或未就绪显示未知，不伪装正常；DB-IP 版本月份不是更新时间，也不因新月份版本尚未发布而报错。所有锁只表示本进程忙/空闲，不验证 Worker 存活。

`nodes[]` 按 ID 升序最多 200 条，仅投影 `{id,name,online,seen,sampled,interval,heartbeat_age,clock_skew,status}`。`online` 沿用 `store.online`：存在 `seen` 且 `generated_at - seen <= max(60, interval * 3 + 15)`；未来心跳可能仍满足这个布尔规则，必须同时看 `status`。`heartbeat_age = generated_at - seen`、`clock_skew = sampled - seen`，均为有符号秒数，不是精确网络延迟。零或缺失时间戳归一化为 `null`，相应年龄/偏差也为 `null`；离线、未来接收/采样或绝对偏差大于 90 秒为 `warn`，在线但缺少采样为 `unknown`。节点状态只反映心跳与采样时间，不含主机资源容量检查。

`nodes_total` 通常为登记节点总数，`nodes_truncated` 表示清单不完整；总数读取失败时，整数总数字段仅退回本次已读条数，同时以详情明确实际总数未知并标记截断，不能当作精确登记数。读取失败使用固定未知/失败说明，不返回原始异常。此接口不需要 `node_revision`，与容器备份历史、本机备份回执、Telegram `/health` 分别保持各自的权限与数据范围。

## 实例列表显示偏好（仅前端）

排序和列显隐没有新增 HTTP 接口。前端以登录账号的规范化用户名为本浏览器 `localStorage` 分区，键为 `incus:instance-preferences:v1:<小写用户名>`，只保存 `{version:1,sort,descending,columns}`；账号键仅用于显示偏好隔离，不是权限边界，也不提供跨浏览器同步或服务端修改记录。

`sort` 白名单为 `speed/risk_count/connections/src_count/dst_count/rx/tx/rx_rate/tx_rate/tcp/cpu/memory/disk`，`descending` 为布尔值；默认当前速率降序。列白名单为 `identity/resources/disk/speed/connections/peers/traffic/control`，默认全部显示，`identity` 固定显示，列按既定顺序呈现。缺失排序值置后，有效同值按目标名及 UUID 排序；排序不改采集、告警或访问权限。

读取限长 4096 字符；损坏 JSON、不支持版本或无法读取时使用默认偏好，未知字段不持久化。保存失败仍在本次页面生效并提示；恢复默认只删除当前账号的这份键。不会保存会话、密码、搜索词或实例数据，不将偏好写入主控数据库或发送给 Agent/外部服务。


## 业务归档只读盘点与校验

均为 `/api/v1` 下的 POST。网页需 `backup` 权限、会话及同源请求头。管理请求不接受对象名、路径、凭据、摘要或目标 URL。独立授权见 [运维说明](ARCHIVE_VERIFY.md)。

- `backup/archives`：恰 `{node:null或正整数}`，返回 `{ts,nodes}`。节点含 `node,node_revision,ready,restore_ready,restore_busy,busy,latest,catalog`。`latest` 为 null 或 `{id,action,status,result,created,finished,source_job}`；`catalog` 为 null 或 `{observed,quota_used,quota_available,truncated,count}`。单节点时以 `objects` 替代 `count`，条目含 `object_name,size_bytes,modified,receipt,verification`。`receipt` 为同节点按对象名唯一匹配的近 30 天成功回执（`id,node,target,uuid,status,artifact`）；`verification` 仅为最近已接收的 `{observed,result}`，没有则为 null。缺失或无法精确展示的数字为 null。查询不触发 DAV 请求。
- `backup/archive/request`：恰 `{node,node_revision,action:'list',confirm:'读取归档目录'}` 或 `{node,node_revision,action:'verify',source_job,confirm:'回读校验'}`。非演示环境，当前节点版本、授权、在线采样有效；回读只接受目录中唯一匹配的成功回执 ID。返回 `{id,status:'pending'}`。同节点单任务，5 分钟内领取，同范围同动作同来源至少间隔 30 秒。领取复核管理员和节点版本；操作记录不含目录或摘要。
- `backup/archive/claim` 仅被控 Bearer：恰 `{ready:false}` 或 `{ready:true,scope}`，`scope` 是本机授权的 64 位小写十六进制随机标识。返回 `{job:null}` 或 `{job:{id,scope,action}}`，仅 `verify` 另含 `artifact`。不重复领取。撤回或换范围使旧任务和目录失效。
- `backup/archive/result` 仅被控 Bearer：上限 65536 字节，恰 `{id,scope,result}`；目录 `listed` 另含 `catalog:{quota_used,quota_available,truncated,objects:[{object_name,size_bytes,modified}]}`，至多 256 项；目录失败 `failed`。回读结果为 `verified|missing|mismatch|failed`。目录/回读的接收窗口分别为领取后 180 秒/25 小时，已接收的同值回执幂等 `{ok:true}`，不能替换。到期不是缺失证明。旧授权的回执不覆盖新目录。

网页恢复请求同时核对当前授权范围仍保留的负面观测：目录长度冲突或最近回读未通过的来源需要先处理。未授权核验或没有观测时仍由独立恢复 Worker 严格检查内容。

### 只读保留预览

`POST /api/v1/backup/archive/preview`：需要 `backup` 权限、有效的 `ia` 会话 Cookie、同源请求、`Content-Type: application/json` 和 `X-Audit: 1`。这是网页查询，不是 Agent Bearer 接口。演示模式也可查询，不要求节点在线或 Worker 就绪。主控在同一读事务内复核权限和节点版本，使用当前授权范围的单节点详情快照计算，不接收浏览器提供的目录或筛选结果。

请求恰含以下四项。先用 `POST /api/v1/backup/archives` 和 `{"node":1}` 取得该节点的 `node_revision`，示例中的版本须换成实际值：

```json
{"node":1,"node_revision":"m1","keep_days":7,"keep_last":2}
```

- `node`：单个节点 ID，整数 1–9007199254740991，不能用 `null` 预览全部节点。`node_revision`：该节点当前管理版本，不是目录时间戳，也不锁定之前读取的目录。
- `keep_days`：整数 1–3650；`keep_last`：整数 1–100，按实例独立计算。7 天和 2 份是网页初值，不是接口缺省值。整数不接受布尔值、字符串或浮点数。
- 缺字段、多字段（包括 `objects`、`scope`、`action`、`confirm`）、数值类型或范围错误返回 `400`。认证或同源校验失败 `401`，权限不足 `403`。已提交版本但节点不存在、当前版本不可用或不匹配返回 `409`；重新读取单节点详情并核对，不能直接套用旧结果。

**200 响应**为单个对象，不是任务回执。没有目录也可返回 `200`，先检查 `catalog_issue`。

| 字段 | 含义 |
| --- | --- |
| `node,node_revision,keep_days,keep_last` | 回显本次核对的节点、版本和试算参数。 |
| `ts,snapshot_ts,observed,cutoff` | Unix 秒，依次为主控评估时间、所用详情快照时间（当前实现与 `ts` 相同）、最近成功目录观测时间（可为 `null`）、保留起点 `ts - keep_days × 86400`。不是按日历日取整。 |
| `catalog_issue` | `null` 表示目录通过整体检查；否则使用下列目录原因码，所有可见项均为 `review`，逐项 `reason` 与该码相同。 |
| `summary` | `total`、`keep`、`review`、`candidate` 各为 `{count,size_bytes}`。只统计返回项的目录字节数；空组合计为 0，组内任一大小未知或总和超过 `2^53-1` 时该组合计为 `null`，不返回部分和。不是配额或可释放空间。 |
| `items` | 最多 256 项，保持目录顺序，不按分类或时间重排。每项 `{object_name,modified,size_bytes,target,uuid,decision,reason}`。无效对象名、无法安全表示的数值可为 `null`；`modified` 为 DAV 修改时间。未唯一匹配时 `target,uuid` 均为 `null`。不返回完整回执、SHA-256、令牌或授权范围标识。 |
| `notes` | 说明统计范围、时间口径和限制的字符串数组。程序应按 `decision` 和 `reason` 判断，不解析提示文字。 |

**目录保护。** `catalog_missing` 表示无可见目录（`items:[]`），不同于完整空目录（`catalog_issue:null`、`items:[]`）。`catalog_truncated` 表示截断，`catalog_invalid` 表示目录标志或观测时间异常（如 `observed` 晚于 `snapshot_ts`），`catalog_stale` 表示 `ts - observed > 86400`（恰好 24 小时不因此失效）。`catalog_unconfirmed` 表示当前范围最新 `list` 任务缺失、结果不是 `listed` 或结束时间与 `observed` 不符。即使概览最新任务是成功的 `verify`，也不能掩盖未确认的目录刷新。

**逐项判断。** 成功备份回执按同一节点和精确对象名唯一匹配，目录、回执和回读记录的可见窗口为近 30 天，长保留参数不延长历史。目录通过整体检查后，按下表判断：

| `decision` | `reason` 与条件 |
| --- | --- |
| `review` | `unmatched` 无唯一有效匹配回执；`ambiguous` 主控详情中对象名或匹配的回执 ID 重复。`modified_invalid` 修改时间缺失、非正或晚于目录观测；`size_unknown` 目录长度未知；`size_mismatch` 与回执长度冲突。这些项不参与最近份数排序。 |
| `review` | `verification_missing` 无可用回读；`verification_failed` 未得到 `verified`；`verification_invalid` 校验时间无效、晚于快照或超过 30 天；`modified_after_verification` 修改时间晚于校验。当前范围内同一来源最新一次回读未确认或结束时间晚于快照时，按缺少回读处理，不回退到旧成功记录。 |
| `keep` | 依次取首个适用原因：`keep_last` 最近指定份数内；`keep_verified` 组内修改时间最新的有效已验证副本；`within_days` 修改时间大于或等于 `cutoff`。 |
| `candidate` | `outside_policy`：自身有效且通过校验，严格早于 `cutoff` 和最近份数边界，另有修改时间更晚的有效已验证副本。 |

分组键为 `(node, target, uuid)`，`target` 是区分大小写的完整 `项目/实例名`，UUID 规范化后比较。组内按 `modified` 降序计算最近份数，**不是**按备份或校验完成时间。元数据匹配但回读不合格的项占最近份数位置，仍为 `review`，不能替代最新已验证副本。最近份数边界及最新已验证时间同秒的合格副本全部保留。

客户端应核对四个回显字段、`snapshot_ts ≤ ts`、`cutoff`、分类与原因的对应关系及按明细重算的汇总；不显示不完整、与请求不符或已失效的响应。预览不发 DAV 请求、不入队、不写策略、结果或操作记录，不返回删除凭证，也不触发清理、恢复或通知。它与审计数据的 `/data/preview`、`/data/clean` 和 `/data/policy` 无关。网页操作和失效处理见 [归档运维说明](ARCHIVE_VERIFY.md#只读保留预览)。

## 网页隔离恢复

网页接口均需 `backup` 权限、Cookie 及常规请求头。字段严格白名单，未知字段拒绝；只读查询不推进任务。`restore/request` 另要求当前 `node_revision`，由 controller 校验后剥离；不接受 URL、宿主路径、凭据、任意池或命令。demo 禁止写。

| POST 路径（相对 `/api/v1/`） | 请求与结果 |
|---|---|
| `restore/options` | `{id:节点ID}` → `{ready,project,pool,busy}`。只返回近期 Worker 授权的固定项目/池，未就绪时为 null；就绪不是恢复能力证明。 |
| `restore/request` | `{id,source_job,new_name,confirm,node_revision}` → 任务摘要。`source_job` 必须为当前节点近 30 天仍保留的成功业务备份回执，含有效对象名/大小/SHA-256；`confirm` 恰为授权项目加 `/` 加新名。不覆盖已有实例或历史恢复目标名。 |
| `restore/history` | `{node:null或正整数,before:null或序号,limit:1..100}` → `{generated_at,rows,next_before}`，倒序游标翻页。 |

摘要为 `{seq,id,node,source_job,source_uuid,target,status,created,claimed,finished,error,uuid,reviewed}`，历史行另有 `node_name`。`pending/claimed/succeeded/failed/uncertain/expired`；超时摘要可只读投影为 uncertain。成功只表示被控确认受限离线导入和新身份验证，不证明业务可运行。`reviewed` 为本机 root 人工核查时间，不等于成功；未核实 uncertain 及过期 claimed 持续阻止节点业务写入，不因 30 天维护自动解除。

Agent-only 接口使用当前节点 Bearer 令牌，不接受网页 Cookie 代替授权：

- `restore/claim`：恰 `{ready:bool,project,pool}`；false 时后二项为 null。返回 `{job:null}` 或 `{job:{id,source_job,source_uuid,artifact,target}}`。`artifact` 恰沿用成功备份的 `{object_name,size_bytes,sha256}`，没有 URL/凭据。领取一次，丢响应不重发。
- `restore/result`：恰 `{id,status,error,uuid}`。成功 `status:'succeeded',error:null,uuid:新UUID`；失败 `status:'failed',error:'preflight'|'restore_failed',uuid:null`；不确定 `status:'uncertain',error:'needs_review',uuid:null`。同值幂等，拒绝跨节点、未领取及冲突结果；不以迟到成功覆盖已不确定结果。
- `restore/reconcile`：恰 `{confirm:'RECONCILE RESTORE'}` → `{ok:true}`。仅供本机 root 持维护锁和真实 TTY 核查无 Incus 后台操作后调用；将 claimed/uncertain 标记人工核查并保留 uncertain，取消 pending，不释放已用目标名。Worker 收到精确确认后撤销独立恢复授权再清本机熔断。令牌本身不是可信硬件证明，不提供网页通用清熔断按钮。

恢复任务/就绪数据不进入数据库归档。实际限制、预算及主机准备见 [RESTORE](RESTORE.md)。不能将旧数据库还原当作撤销已发生的 Incus 导入。

## UTC 容器计划备份

网页 `backup` 权限；只读 `POST backup/schedules` 接受 `{}` 或 `{node:null或正整数}`，返回 `{generated_at,timezone:'UTC',max_plans:100,rows}`。

写入 `POST backup/schedule` 需当前 `node_revision`（controller 剥离，下述已撤销节点的遗留计划删除除外）：

- 新建：`{action:'create',node,target,uuid,cadence,weekday,hour,minute,window_minutes,allow_stop,confirm,enabled?}`。
- 更新：同新建另加 `id`、`action:'update'`，完整替换而非 PATCH；未传 enabled 默认关闭。
- 普通删除：除 `node_revision` 外恰 `{action:'delete',node,id,confirm}`。若原编号已由另一配对代际使用，列表额外返回 `binding_changed:true`，旧计划不可转移或重新启用；刷新后仍需当前节点版本进行删除。
- 原节点不存在、计划已实际停用且没有关联的 `pending/claimed` 作业时，列表额外返回 `orphan_revision`（64 位小写十六进制）。删除请求恰为 `{action:'delete',node,id,confirm,orphan_revision}`，不与 `node_revision` 混用。版本仅用于该计划删除时的并发校验，不是授权；仍须 `backup` 权限及完整目标确认。在同一写事务复核节点缺席、计划版本和活动任务；节点重现、计划变化或已移除时返回 409，需刷新重选。

`cadence` 为 daily/weekly；daily 的 weekday 必须 null，weekly 为 0..6（周一..周日）；小时 0..23、分钟 0..59、窗口 1..60 分钟，enabled/allow_stop 必须布尔，confirm 为完整 target。uuid 绑定当前实例；运行实例必须允许停机。操作者来自认证会话，客户端不能指定 owner。删除返回 `{ok:true,id}`，保存返回 `{ok:true,plan}`。

批量创建 `POST backup/schedules/batch`：恰 `{node,node_revision,targets:[{target,uuid,allow_stop}],cadence,weekday,hour,minute,window_minutes,spacing_minutes,enabled,confirm}`。`targets` 为同节点 1–20 个实例，确认文字严格为 `创建 N 个计划`（N 替换为数量），不能指定已有计划或所有者。`spacing_minutes` 为 1–1440 的整数，不得小于领取窗口。按数组顺序依次错开，最后一个开始时刻不能跨 UTC 日，最后一个窗口不能与下一周期首个重叠。名称和 UUID 分别去重，与同一配对代际内的现有计划（包括停用）冲突也拒绝。返回 `{ok:true,plans:[...]}`，顺序与请求一致。仅 `backup` 权限、非演示模式；版本变更返回 409，任一项失败整批回滚。成功每实例一条 `backup/schedule` 操作记录，不立即创建备份任务。

计划行含 `id,node,target,uuid,owner,enabled,disabled_reason,cadence,weekday,hour,minute,window_minutes,allow_stop,created,updated,next_at,next_utc,latest`。停用时 next_at/next_utc 为 null。`latest` 为 null 或 `{slot,observed,outcome,reason,job}`；job 为保留任务摘要、null 或 `{id,status:'unavailable'}`。结果不是远端归档目录。详见 [计划备份](BACKUP_SCHEDULES.md)。

启用/更新只安排未来，UTC 周期最多一次尝试，错过/离线/忙不补跑；计划任务的待领取截止为 `slot + window_minutes * 60`（不包含该秒），不是手动请求的 300 秒，也不从实际入队时刻重新计时。窗口不限制已领取作业时长。领取前同事务复核，撤权/重绑/身份变化停用且不自动复活。计划/时隙表数据从数据库归档排除，恢复旧库清除，防任务重放。

自动排队另写统一操作记录 `action:'backup/scheduled'`，含 `schedule:{plan,uuid,slot}`；其保留由全局 `operations_days` 控制，默认 90 天，不依赖计划是否被删除。网页恢复 `restore/request` 记录后端确认的完整目标名。不记录业务凭据或归档内容。

## 风险中心快捷审计身份绑定

新容器事件附 `uuid` 和 `node_revision`；旧历史缺失不回填猜测值。身份变化终结旧事件为 `end_reason:'identity_changed'`。风险中心按钮复用审计深度与提示词；权限不足、离线、无 AI、非运行容器、宿主事件或缺少可靠身份时禁用。

- 快捷 `POST audit` 在原 `{id,target,level,preset?,inspection?}` 上追加 **全部** `{event,uuid,node_revision}`；普通审计不强制有事件，但不能只传部分事件字段。
- 快捷进程取证 `POST inspection` 在原实例 UUID/节点版本约束上追加 `event`；不增加任意命令能力。
- 后端在读取本次证据/入队的同一事务校验事件节点、目标、UUID、版本、当前唯一且 Running 实例、近期上报及无待重绑；拒绝后不降级为按名称审计。新配置版本或同名重建须刷新并重新确认；历史未知身份不能套用到新容器。

## 前端构建与缓存协议

后端仍只提供 JSON。前端构建生成内容指纹 JS/CSS 和 import 依赖；发布先写全部资产、最后原子替换 HTML，保留旧指纹依赖，防跨版本缺文件。仅存在的规范指纹资产可 `public,max-age=31536000,immutable`；HTML、API、错误及版本检查禁止缓存。每分钟及重新获得焦点匿名读取 `/index.html` 版本标记，发现变化只提示刷新，避免自动刷新丢弃草稿；不是强制远程更新或离线保证。

自定义 CDN 强制缓存可覆盖源站头，管理员应绕过 HTML/API，并在首次从旧无指纹版本升级时清理旧入口缓存；新源站不能主动驱逐已缓存的旧 HTML。详见 README 的前端升级/缓存说明。
