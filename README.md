# Incus Audits

独立于开通平台的 Incus 容器审计系统。主控采用 Docker Compose、PostgreSQL、Python API、Caddy 和独立的 Miuix 风格静态前端；每台被控可选择原生轻量 Agent 或 Docker Agent。容器内无需安装软件。

## 首次安装

在 Linux 主机执行。推荐具备 systemd、Python 3.10+ 和 Git 的 Debian 12/13 或 Ubuntu 22.04/24.04。请选择可信、已审查的仓库版本。首次安装命令：

```bash
sudo git clone https://github.com/J2026-dev/incus_audits.git /opt/incus-audits-src && sudo bash /opt/incus-audits-src/install.sh
```

已有源码时，在仓库根目录运行 `sudo bash install.sh`。主控和被控分别安装，同一台机器只选择一个角色。安装器不会删除已有 Incus、代理或数据库。

### 主控

1. 准备专用域名，A/AAAA 正确解析，且公网可访问 TCP 80 和 443。若端口已占用先规划独立主控，不要覆盖原有站点。
2. 选择 `1` 主控。已有 Docker 时复用 Docker Engine 和 Compose v2；没有 Docker 时，会询问是否通过官方软件源安装。需要支持 `docker compose up --wait` 的现代 Compose 插件。
3. 输入域名（不带协议和路径）、管理员密码（至少 16 位），按需配置 WebDAV、AI 和 Telegram。密码在终端隐藏输入，数据库密码自动生成。不要把真实配置放入仓库。
4. 安装器启动 `incusaudits-poastgresql`（PostgreSQL 17）、`incusaudits-api` 和 `incusaudits-frontend`。仅 Caddy 发布公网端口，自动申请并续期 HTTPS，证书保存在独立卷。首次签发可能需要等待，执行 `sudo iaudit probe` 检查，失败时查看日志及 DNS、端口。生产环境建议另加访问控制、限流与监控。
5. 登录 `https://你的域名`，进入「Agent 管理 → 添加节点」获得 10 分钟内有效的一次性配对码。

### 被控

```bash
sudo bash install.sh agent https://audit.example.com
```

若未传入地址，向导会询问。被控主动通过 HTTPS 上报，不需要对审计主控开放 Incus 8443。首次配对时在提示下输入配对码，不在命令行传入令牌。默认 15 秒上报，管理端可调 5–300 秒。

| 模式 | 如何读取宿主机 | 限制 |
|---|---|---|
| 1 原生（默认） | systemd 运行单文件 Python Agent，从本机 Incus socket 和 `/proc/<PID>/net` 读取 | 不安装 Docker，不新建网桥，优先用于已有业务的宿主机 |
| 2 Docker | 绑定宿主机 `/var/lib/incus/unix.socket`，使用 `pid: host` 让 Incus 返回的宿主 PID 与容器看到的 `/proc` 对应 | 只读根文件系统、移除 capabilities、不用 privileged 或 host 网络，不挂载宿主根目录与 docker.sock |

安装前运行探测：从宿主机和 Docker Agent 分别读取跨项目的本地实例，对项目、名称、状态摘要进行比对，并检查全部运行实例的 TCP/UDP 可读性。只有确实存在运行中容器时才可验证连接可见性。安装后用 `sudo iaudit probe` 重测。若 AppArmor、hidepid、用户命名空间或权限策略阻止读取，请先用原生方式验证；不要直接授予 privileged。Incus 重启替换 socket 后，若出现连接错误，执行 `sudo iaudit restart` 重新挂载。安装 Docker 本身可能影响宿主转发规则，业务机请先评估。

**重要权限边界**：Incus 管理 socket 权限很高，`:ro` 仅约束挂载，不强制 API 只读。代码只发送 GET，不进入实例、不读容器文件或流量载荷、不执行模型建议。共享宿主 PID 空间会扩大可见范围，只在信任镜像时启用。Agent 不存历史数据库，不接收 shell 或控制容器的指令。采集使用有上限的套接字统计，CPU 默认限额为单核的 15%，内存上限 192 MiB，大规模节点请先压测。

## 运维快捷命令

在安装后的主机使用 `sudo iaudit` 进入菜单，或直接执行以下命令：

| 命令 | 说明 |
|---|---|
| `iaudit status` / `logs` | 查看状态 / 最近日志 |
| `iaudit start` / `stop` / `restart` | 启动、停止、重启本项目，不删除数据卷 |
| `iaudit probe` | 主控检查数据库、API 和 HTTPS；被控检查实例与套接字可见性 |
| `iaudit update` | 从上述 root 管理的源码目录快进更新并重建，主控先做本地备份。离线安装可用新版源码执行 `sudo bash install.sh --upgrade controller`（或 `native` / `docker`） |
| `iaudit config` | 主控再次进入配置向导；空输入保留，`d` 禁用某项集成。重建 API 和前端时需重新登录 |
| `iaudit backup` / `iaudit dav` | 主控手动生成本地备份 / 上传 WebDAV |
| `iaudit restore /绝对路径/可信备份.dump` | 先校验目录、二次确认、停 API、备份现有库，再以单事务恢复，重启 API |

运行文件位于 `/opt/incus-audits`；密钥与域名位于受限的 `/etc/incus-audits`。`compose.env` 只供 Compose 读取，`config.json` 只读挂载给 API 用户，`sampler/agent.json` 只保留本节点令牌及主控地址。不要分享 `docker inspect`、展开后的 Compose 配置、环境文件、备份或真实部署截图。主控数据库角色为非超级用户 `auditor`。不要单独改动已初始化数据库的环境密码。

## 审计与外部服务

- **指标**：区分节点、项目与实例名，跳过 VM 和集群其他成员。CPU 以单核为 100%，首次采样、重启或计数回退时速率未知。磁盘来自根设备状态，不遍历目录；读不到就显示 `—`。实例详情展示镜像、存储池、CPU allowance、内存和网卡参数。单核百分比 allowance 和单网卡限速可用于估算套餐占用，不能代替账单。
- **网络**：上/下行为容器视角，排除回环；累计计数可能随网卡重建归零。TCP 只计已建立连接，UDP 计套接字；单表超过 50,000 行或无权限时显示未知。图表使用每节点小时峰值之和与有效采样增量，缺失时段可能低估。不采集远端地址明细。
- **告警**：CPU、磁盘、TCP、总带宽、套餐占用和节点离线。重复合并，可人工确认，恢复另行记录。离线阈值为 `max(60, 3 × 采样秒数 + 15)`，后台每 30 秒检查。离线不影响实例运行。
- **AI**：向导配置兼容 OpenAI Chat Completions 的 HTTPS Base URL（含 `/v1`）、模型和密钥。手动选择快照、1 小时或 24 小时，发送匿名数值和分桶统计，不含名称、IP 或日志；明细不足时使用现有样本，可能产生费用。报告只显示文本，不自动处置。
- **Telegram**：提供独立 Bot Token 和用户数字 ID，先私聊机器人。只接受来自获准账号的私聊，使用长轮询，不能同时设置 webhook 或使用第二个轮询器。支持 `/help`、`/status`、`/nodes`、`/alerts`、`/ack 编号`、`/mute 分钟数`、`/unmute`。异常与恢复消息会包含节点名、实例名和数值，静音期间不补发。
- **WebDAV**：提供已存在的 HTTPS 目录、用户名和应用密码，要求支持 Basic 和 PUT。后台「系统设置」可手动备份或设置每 1–720 小时自动上传（0 关闭）；失败后至少间隔 15 分钟重试。外部服务默认关闭，界面「已配置」不保证实网可用。

## 数据与换机

生产仅使用 PostgreSQL。默认明细 24h、趋势 7 天、已恢复事件与报告 30 天、操作日志 90 天。手动清除历史需输入确认文字，保留节点、最新快照、未恢复告警与操作日志，不删除远端快照。数据库按保留期逻辑清理，不保证立即返还磁盘空间。

`pg_dump -Fc` 在线备份，排除一次性配对码和待发消息，上传前执行 `pg_restore --list`。导出使用独立临时卷，需预留足够空间。本地备份在 `/var/backups/incus-audits`。归档未加密，含节点、IP、令牌摘要与审计记录，只能存入可信的私有目录；密钥配置需另行保管，远端保留策略单独管理。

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
