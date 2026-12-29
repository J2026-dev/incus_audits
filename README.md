# Incus Audits

独立于开通平台的 Incus 容器审计系统。主控采用 Docker Compose、PostgreSQL、Python API、Caddy 和独立的 Miuix 风格静态前端；每台被控可选择原生轻量 Agent 或 Docker Agent。容器内无需安装软件。

当前版本：**v0.5.0**。新增可开关的 AI 配置、模型列表、自定义审计提示词，以及经被控本地授权的人工封禁/解封。实网验收范围见 [验收记录](docs/VALIDATION.md)。

## 首次安装

支持使用 systemd 的 Debian 12/13 和 Ubuntu 22.04/24.04。用 root 执行下方命令（普通用户先 `sudo -i`），仅运行可信源码。在线入口会自动安装缺失的 Git 和 CA 证书，检出到 `/opt/incus-audits-src`。若系统连 curl 或 CA 都没有，先执行 `apt-get update && apt-get install -y --no-remove curl ca-certificates`。

```bash
setup=$(curl -fsSL https://raw.githubusercontent.com/J2026-dev/incus_audits/main/install.sh) && bash -c "$setup" --
```

向导按角色检测 Python 3.10+、SSL、CA 和 Docker 组件，列出缺项，经确认后用 APT 安装、启动并复查。新装 Docker 使用官方软件源。已有 `docker.io` 时仅尝试同发行版的插件，不替换引擎；源中缺少足够新的插件或包冲突时停止。原生 Agent 不装 Docker。已有 Incus 必须由开通平台管理，向导不会自动初始化它。

已有源码时，在仓库根目录运行 `sudo bash install.sh`。主控和被控分别安装，同一台机器只选择一个角色。安装器不会删除已有 Incus、代理或数据库。

### 主控

1. 准备专用域名，A/AAAA 正确解析，且公网可访问 TCP 80 和 443。若端口已占用先规划独立主控，不要覆盖原有站点。
2. 选择 `1` 主控。自动检查 Docker Engine、Buildx 及支持 `docker compose up --wait-timeout` 的 Compose 插件。
3. 输入域名（不带协议和路径）。首次设置管理员密码时，**直接回车自动生成 16 位随机密码**，仅在交互终端显示一次，请保存后再按回车继续。也可手动输入 16–256 位密码并再次确认，输入过程隐藏。数据库密码自动生成。按需配置 WebDAV、AI 和 Telegram，不要把真实配置放入仓库。
4. 安装器启动 `incusaudits-poastgresql`（PostgreSQL 17）、`incusaudits-api` 和 `incusaudits-frontend`。仅 Caddy 发布公网端口，自动申请并续期 HTTPS，证书保存在独立卷。首次签发可能需要等待，执行 `sudo iaudit probe` 检查，失败时查看日志及 DNS、端口。生产环境建议另加访问控制、限流与监控。
5. 登录 `https://你的域名`，进入「Agent 管理 → 添加节点」获得 10 分钟内有效的一次性配对码。

### 被控

```bash
setup=$(curl -fsSL https://raw.githubusercontent.com/J2026-dev/incus_audits/main/install.sh) && bash -c "$setup" -- agent https://audit.example.com
```

若未传入地址，向导会询问。被控主动通过 HTTPS 上报，不需要对审计主控开放 Incus 8443。首次配对时在提示下输入配对码，不在命令行传入令牌。默认 15 秒上报，管理端可调 5–300 秒。

| 模式 | 如何读取宿主机 | 限制 |
|---|---|---|
| 1 原生（默认） | systemd 运行单文件 Python Agent，从本机 Incus socket 和 `/proc/<PID>/net` 读取 | 不安装 Docker，不新建网桥，优先用于已有业务的宿主机 |
| 2 Docker | 绑定探测到的宿主机 Incus 管理 socket，使用 `pid: host` 让 Incus 返回的宿主 PID 与容器看到的 `/proc` 对应 | 只读根文件系统、移除 capabilities、不用 privileged 或 host 网络，不挂载宿主根目录与 docker.sock |

安装器验证 `/run/incus/unix.socket`、`/var/lib/incus/unix.socket` 及 systemd `incus.socket` 的监听路径。自定义路径可在执行安装命令前 `export INCUS_SOCKET=/实际路径/unix.socket`，也支持 `INCUS_DIR`。显式指定的接口不会回退到其他实例。路径保存在 `/etc/incus-audits/agent-socket.env`，供原生服务、Docker 挂载和维护命令使用。找不到时用 `systemctl status incus.socket incus.service` 和 `incus list local:` 检查本地守护进程；仅有 CLI 或远端连接不够。安装器不初始化或重启 Incus。

安装前运行探测：从宿主机和 Docker Agent 分别读取跨项目的本地实例，对项目、名称、状态摘要进行比对，并检查全部运行实例的 TCP/UDP 可读性。只有确实存在运行中容器时才可验证连接可见性。安装后用 `sudo iaudit probe` 重测。若 AppArmor、hidepid、用户命名空间或权限策略阻止读取，请先用原生方式验证；不要直接授予 privileged。Incus 重启替换 socket 后，若出现连接错误，执行 `sudo iaudit restart` 重新挂载。安装 Docker 本身可能影响宿主转发规则，业务机请先评估。

**重要权限边界**：Incus 管理 socket 权限很高，`:ro` 仅约束挂载，不强制 API 只读。默认仅使用 GET；只有本地明确授权后，才允许下文限定的人工封禁/解封写操作。不进入实例、不读容器文件或流量载荷、不执行模型建议。共享宿主 PID 空间会扩大可见范围，只在信任镜像时启用。Agent 不存历史数据库，不接收任意 shell、任意 API 请求或其他容器控制指令。采集使用有上限的套接字统计，CPU 默认限额为单核的 15%，内存上限 192 MiB，大规模节点请先压测。

## Agent 管理与整机状态

进入「Agent 管理」选择节点，可重命名、调整上报周期、验证最近一次认证上报、查看版本和运行模式、取消待用配对码。连接验证不是远程执行命令。被控本机可执行 `sudo iaudit probe` 深入检查。

- 同一宿主机重装：选择「重新绑定此节点」并输入名称确认。已安装时在被控执行 `sudo iaudit rebind`，新系统用完整安装命令，提示时输入配对码。在新码成功兑换前旧令牌仍有效。兑换后清空当前快照、轮换令牌，保留 ID、历史和采样周期。换机器请创建新节点。
- 下线：执行 `sudo iaudit uninstall-agent` 并输入 `REMOVE`，仅卸载本机采集服务、令牌和快捷命令，保留源码、镜像、Incus 和所有实例。再从网页解除绑定；若丢失被控访问权，可直接在网页解除绑定。
- 在「节点与实例」查看宿主机最新快照，CPU 以整机为 100%，内存为总量减可用量，负载为 1/5/15 分钟均值。上下行是宿主网络命名空间默认路由网卡的速率，并非多网卡汇总；TCP 不含容器独立命名空间。Docker 只读绑定 `/etc/debian_version` 用于取得所在文件系统容量，独立 `/etc` 分区时可能与根分区不同，`iaudit probe` 可核对。旧 Agent 未提供整机指标时请在被控执行 `sudo iaudit update`。

## 手动封禁与解封（v0.5.0）

封禁会影响业务，不是网络限流或防火墙封锁。默认只读；首次配对/安装时可选择明确授权，已有原生或 Docker 被控在本机执行 `sudo iaudit control-enable`（菜单 13，输入 `ENABLE` 确认）。授权写入本机 `/etc/incus-audits/sampler/agent.json` 的 `allow_control`，不能由主控远程开启；升级及重新绑定保留已有配置。`sudo iaudit control-disable`（菜单 14）会停止授权，两条维护命令均停止并重新启动/创建本机 Agent。**停用授权、卸载 Agent 或停止主控不会自动解封**，请先妥善处理已受管封禁。

- 主控「节点与实例」列表及实例详情中，管理员可在节点在线、实例具备控制能力且无未结束任务时操作，输入完整 `项目/实例名` 二次确认。旧 Agent、未授权、不支持的目标或离线节点不可下发。告警、AI 报告和 Telegram 均不会自动封禁或解封。
- 请求绑定节点、项目、实例名称和本地 `volatile.uuid`，经认证上报响应异步下发。有效期为 `max(300, 采样周期 + 30)` 秒；同一实例不允许并行任务，未确认时可能重发同一任务 ID。界面区分待下发、已下发、执行成功、执行失败和已过期；下发不等于成功，受管封禁状态来自后续快照。重绑或撤销清除节点任务，但不能撤回已到达 Agent 的操作。
- 仅支持可信 Incus 且提供 `instance_protection_start` 扩展的本地非临时容器（Running/Stopped）；排除 VM、集群其他成员、缺失或重复 UUID、不明确的配置和外部启动保护。执行前再次核对身份、状态、保护归属、有效期和 ETag；不得下发任意路径、配置键或命令。
- 封禁先写入 `security.protection.start=true` 与本系统标记 `user.incus-audits.ban`，再对运行中的目标尝试非强制停机（20 秒超时，等待操作完成并确认状态）。失败或结果不确定时可能保留启动保护，不能把失败等同于未产生变更。解封只移除本系统标记并恢复先前的本地启动保护值；仅对能确认由本系统停机、未改变启动代次且无状态冲突的容器，尝试一次恢复启动。原先停止的容器不会被启动；启动失败或归属不明须人工核查，不自动强停或反复启动。
- Incus 配置写入使用 ETag 条件更新；Incus 状态 PUT 接口不强制执行实例 If-Match，Agent 会在必要状态变更前重新读取，但不能消除全部竞态。操作期间不要由其他管理工具并发迁移、重命名、删除或变更目标。授权仅给可信主控管理员，先在隔离环境验收，真实封禁/解封仍待验证。

## 实例网络审计

实例搜索框下方可按总速率、连接数（已建立 TCP + UDP 套接字）、来源/去向 IP 数、累计流量入/出、上下行、TCP、CPU、内存或磁盘排序；再次点击切换升降序，缺失值置后。点击实例任意一列查看 TCP 非监听、已建立、握手中、TIME_WAIT、UDP 套接字、监听端口和资源峰值。按本地监听端口估计已建立连接的来源 / 去向；这是周期快照而不是逐包日志，短连接可能错过。默认仅计算不同地址数。经授权后可在被控配对时开启对端 IP 明细，每方向每次最多 16 个地址，历史按地址取并发峰值，最多展示 1024 个，绝不将地址或端口发送给模型。启用后数据库与备份含对端 IP，请限制访问与保留期。连接分布区分当前快照与历史时段，支持按地址、地区、ASN、组织筛选。每个地址每次采样最多计一次观察，历史各地址的并发峰值不相加；截断时标明仅代表已列出的地址。

主控使用 [IP Geolocation by DB-IP](https://db-ip.com/)（City Lite / ASN Lite，CC BY 4.0），首次启动下载至持久卷 `/scratch/geoip`，随后每 24 小时检查更新。免费库按月发布；检查日期与版本分开显示。下载或验证出错保留原库，一小时后重试。仅下载固定的公共库，不向第三方提交查询地址。内网和保留地址不做地理推断。定位只供参考，不代表用户真实位置。

Agent 采集或上报失败后等待 30 秒再尝试，成功后恢复主控下发周期。不会本地写入审计历史、离线缓存或重放过期快照。Docker Agent 使用 `none` 日志驱动，原生服务丢弃标准输出和错误；不删除宿主机既有日志。诊断用 `sudo iaudit probe` 和网页最近上报时间。

原始样本保留 1–336 小时（默认 24），历史查询不超过实际保留期。流量为上下行均可用的增量之和，缺测不补零。支持设置 CPU、内存百分比、进程数、TCP、磁盘、带宽及套餐阈值。安装 Docker 可能改变防火墙；在 Incus 宿主机首次安装且没有 Docker 配置时，向导设置 `ip-forward-no-drop`，不覆盖已有 daemon.json。

## 运维快捷命令

在安装后的主机使用 `sudo iaudit` 进入菜单，或直接执行以下命令：

| 命令 | 说明 |
|---|---|
| `iaudit status` / `logs` | 查看状态 / 主控最近日志（被控不保存 Agent 日志） |
| `iaudit start` / `stop` / `restart` | 启动、停止、重启本项目，不删除数据卷 |
| `iaudit probe` | 主控检查数据库、API 和 HTTPS；被控检查实例与套接字可见性 |
| `iaudit update` | 从上述 root 管理的源码目录快进更新并重建，主控先做本地备份。离线安装可用新版源码执行 `sudo bash install.sh --upgrade controller`（或 `native` / `docker`） |
| `iaudit passwd` | 在主控终端重置管理员密码。直接回车随机生成 16 位密码（只显示一次），或手动输入 16–256 位并确认。自动重建 API，旧会话失效。管理员密码只保存加盐的 PBKDF2-SHA256 摘要，旧版明文配置在升级时迁移 |
| `iaudit config` | 主控再次进入配置向导；空输入保留，`d` 禁用并删除所选集成配置（AI 的开关及提示词也移除，不同于网页停用保留配置）。重建 API 和前端时需重新登录 |
| `iaudit backup` / `iaudit dav` | 主控手动生成本地备份 / 上传 WebDAV |
| `iaudit control-enable` / `iaudit control-disable` | 仅被控本机：授权（输入 `ENABLE`）/ 停止人工封禁解封权限，重启 Agent；停止授权不自动解封 |
| `iaudit restore` 或 `iaudit restore /绝对路径/可信备份.dump` | 先校验归档、二次确认、停 API、备份现有库；仅单事务恢复及清除历史控制任务均成功后启动 API，失败保持停机 |

运行文件位于 `/opt/incus-audits`；密钥与域名位于受限的 `/etc/incus-audits`。`compose.env` 只供 Compose 读取，`config.json` 只读挂载给 API 用户，`sampler/agent.json` 保存本节点令牌、主控地址和本地隐私/处置授权选项。不要分享 `docker inspect`、展开后的 Compose 配置、环境文件、备份或真实部署截图。主控数据库角色为非超级用户 `auditor`。不要单独改动已初始化数据库的环境密码。

## 审计与外部服务

管理员进入「系统设置 → 外部服务」，点击对应项的「配置 / 编辑」。填写后可先测试再保存，测试不会保存草稿，保存和禁用无需重启。密钥不回显；已保存的 AI 密钥仅在 HTTPS Base URL 不变时可留空复用（更改模型无需重新输入），Telegram/WebDAV 更改地址或账户时需重填凭据。AI 测试发送简短提示，Telegram 测试向指定私聊发一条消息，WebDAV 测试用 `PROPFIND` 检查目录，写权限请用「立即备份」验证。网页禁用 AI 会保留配置；禁用 Telegram/WebDAV 则删除本机对应凭据，不会删除远端数据。

外部服务配置单独保存在 `/etc/incus-audits/integrations/settings.json`，仅专用目录允许 API 读写，升级自动迁移原配置。该文件含服务凭据，应单独安全保管，不进数据库备份。管理员密码配置仍只读挂载。开发部署可用 `INTEGRATIONS_FILE` 指定受限目录中的文件。

- **指标**：区分节点、项目与实例名，跳过 VM 和集群其他成员。CPU 以单核为 100%，首次采样、重启或计数回退时速率未知。磁盘来自根设备状态，不遍历目录；读不到就显示 `—`。实例详情展示镜像、存储池、CPU allowance、内存和网卡参数。单核百分比 allowance 和单网卡限速可用于估算套餐占用，不能代替账单。
- **网络**：上/下行为容器视角，排除回环；累计计数可能随网卡重建归零。TCP 只计已建立连接，UDP 计套接字；单表超过 50,000 行或无权限时显示未知。图表使用每节点小时峰值之和与有效采样增量，缺失时段可能低估。默认不采集远端地址明细。
- **告警与通知**：进入「系统设置 → 告警与通知」，为 CPU、内存、磁盘、进程数、TCP、总带宽、套餐占用、节点离线分别选择「关闭告警」「仅站内」或「站内 + Telegram」，点击「保存通知策略」。内存、来源 IP 数、去向 IP 数、限速配置提醒默认关闭告警，仍采集指标；IP 按不同地址数达到阈值触发（默认各 100 个），限速提醒仅指单网卡未报告双向限速，不能据此断定违规。风险中心支持按等级、事件类型和状态组合筛选。其余默认站内告警并在已配置 Telegram 时推送触发和恢复消息。关闭告警会将当前事件归档为已停用，不冒充恢复；取消推送会清理该类型的待发通知。风险中心红点只计未确认且未恢复的事件，确认不停止监测，恢复后再次越限会生成新事件。离线阈值为 `max(60, 3 × 采样秒数 + 15)`，后台每 30 秒检查。离线不影响实例运行。
- **AI**：在外部服务配置兼容 OpenAI Chat Completions 的 HTTPS Base URL（如 `https://example.com/v1`）、模型 ID 和 API Key。支持启用/停用（`AI_ENABLED`）；新装无配置默认停用，旧版完整配置在没有开关时视为启用。网页停用后可重新启用原配置。「获取模型」用当前草稿请求 `GET <Base URL>/models`，不要求预先填写模型；接口不兼容时可手动输入 ID。测试请求 `POST <Base URL>/chat/completions`，仅发送固定简短提示，不发送审计数据。获取模型和测试均不保存配置，也可在停用状态测试。仅接受 HTTPS，不跟随重定向；更换 Base URL 须重填密钥才能调用新服务。
- **AI 审计**：可选自定义系统提示词（`AI_SYSTEM_PROMPT`，最多 2000 字符），追加到内置安全提示之后，不替换其要求。不要在提示词写入秘密或业务标识（会原文发送给模型）。仅启用且配置齐全时可由管理员为在线运行中的容器手动选择快照、1 小时或 24 小时审计；发送匿名数值与分桶统计，不含名称、UUID、IP、端口明细或日志；明细不足时使用现有样本，调用可能产生费用。报告仅作为不可信纯文本保存和展示，不自动处置。
- **Telegram**：提供独立 Bot Token 和用户数字 ID，先私聊机器人。只接受来自获准账号的私聊，使用长轮询，不能同时设置 webhook 或使用第二个轮询器。支持 `/help`、`/status`、`/nodes`、`/alerts`、`/ack 编号`、`/mute 分钟数`、`/unmute`。异常与恢复消息会包含节点名、实例名和数值，静音期间不补发。
- **WebDAV**：提供已存在的 HTTPS 目录、用户名和应用密码，要求支持 Basic 和 PUT。后台「系统设置」可手动备份或设置每 1–720 小时自动上传（0 关闭）；失败后至少间隔 15 分钟重试。外部服务默认关闭，界面「已配置」不保证实网可用。

## 数据与换机

生产仅使用 PostgreSQL。默认明细 24h、趋势 7 天、已恢复事件与报告 30 天、操作日志 90 天。「系统设置 → 数据管理 → 查看与清理」显示数据库总占用。选择节点与本地时间段（含起点、不含终点），可预览采样、完整小时趋势、已结束事件和报告的记录数。起止留空表示全部历史至预览时刻；不含尚未结束的小时。事件按结束时间筛选，旧版无节点编号的报告仅参与全部节点清理。清理需输入确认文字，若行数变化则整笔回滚；保留节点、最新快照、未恢复告警、通知队列与操作日志，不删除远端快照。数据库按保留期逻辑清理，不保证立即返还磁盘空间。

`pg_dump -Fc` 在线备份，本地和 WebDAV 备份均排除一次性配对码、待发消息和全部控制任务（`commands` 表数据），归档执行 `pg_restore --list` 校验。导出使用独立临时卷，需预留足够空间。本地备份在 `/var/backups/incus-audits`。归档未加密，含节点、IP、令牌摘要与审计记录，只能存入可信的私有目录；密钥配置需另行保管，远端保留策略单独管理。

### 如何恢复数据库

网页「系统设置 → 数据管理 → 恢复指引」提供操作步骤。恢复会中断 API 并覆盖数据库，须在主控终端执行：

1. 从私有 WebDAV 下载可信 `.dump` 至主控受限目录，或使用本地备份。确认来源、版本、时间和磁盘余量；归档目录可读取不等于文件可信。
2. `sudo iaudit restore`（维护菜单 12）输入文件绝对路径，核对后输入 `RESTORE`。系统先停 API、备份当前数据库，再以单事务恢复。若备份失败不会覆盖现库，恢复事务失败将回滚。恢复完成后删除 `commands` 表（防止旧归档自带任务或目标库残留任务），启动时重建空表。**只有恢复及任务清除都成功，才会启动 API；停 API 后若备份、恢复或任务清除失败，保持 API 停止，不自动重启。** 任务清除失败时恢复事务可能已经提交，不能认为现库已回滚。记录恢复前的备份路径，排查故障后重新执行可信归档恢复；必要时使用恢复前的备份。不要通过 `iaudit start` / `restart` 绕过任务清除。
3. `sudo iaudit probe`，再登录后台验证历史、节点上报、通知和备份配置。管理员密码、域名及外部集成凭据不在数据库备份内；恢复到更早时间点会回退节点令牌状态，检查撤销记录并重新绑定有变动的节点。数据库恢复不会撤销 Incus 已实际发生的封禁/解封，也不恢复被控本地授权；等待新上报并核对宿主机实际状态，不依据旧快照重新下发任务。

换机时先完成旧主控最后一次备份，再停旧主控。新机安装同版主控，配置同一域名和外部集成，下载可信 `.dump` 并用 `sudo iaudit restore /绝对路径/备份.dump` 恢复。不要恢复来源不明的文件。切换 DNS，检查证书、节点心跳和告警。备份后的节点撤销或新增需要重新核对。两个主控不要同时轮询同一机器人。

## 独立前端与本地开发

`frontend/` 为独立静态站点，只有 `api.js` 接触 HTTP。`controller.py` 和 `audit/` 只提供 JSON，不读前端源码。可独立重构前端并保持 [v1 接口](docs/API.md)。

```bash
python3 tools/preview.py --demo          # http://127.0.0.1:8080，演示密码 demo
python3 -m unittest discover -s tests -v
python3 -m tools.smoke                   # 有权限读取 Incus 的 Linux 测试宿主机
```

离线演示和单元测试使用独立临时 SQLite，不是生产数据源；演示不加载真实密钥，不应公网发布。开发连接真实 PostgreSQL 时安装 psycopg 3 及匹配版本的 pg_dump / pg_restore，配置 `PGHOST`、`PGDATABASE`、`PGUSER`、`PGPASSWORD` 和 `ADMIN_PASSWORD`，分别运行 `python3 controller.py`、`python3 tools/preview.py`。额外 PostgreSQL 测试要求专用空库 `ia_test` 和 `ia_restore` 并设置 `PGDATABASE=ia_test`。

[功能清单](docs/PLAN.md) · [接口协议](docs/API.md) · [验收方法](docs/VALIDATION.md)
