# 宿主独立隔离恢复（V1）

这是**隔离恢复副本**，不是原样完整恢复、自动故障切换或业务上线。
宿主 Worker 与采样 Agent 分离，不向 Agent 容器添加 Docker socket、WebDAV 凭据或业务目录权限。

## 支持范围与安全边界

- 目前仅接受已核对源码的 **Incus 客户端/服务端 7.8.x**、本机可信 Unix socket、非集群服务。
  官方 v7.8.0 tag 实际输出 `7.8`，该标准格式同样接受。
  不猜测兼容旧版、未来主次版本、开发版或带自定义版本后缀的发行包；不满足即拒绝。
- 只接受主控引用的**当前绑定、同节点成功备份系统对象**。主控负责验证来源；宿主只使用本机业务备份 WebDAV，
  不接受任务里的任意 URL、文件路径、存储池或凭据。SHA256 是完整性校验，不是独立的来源认证。
- 仅完整、非优化的 gzip 容器归档：一个根磁盘，可含数量受本机备份配置限制的快照。
  VM、有状态容器、外接宿主磁盘、额外卷、设备透传、代理设备、raw 低层配置等直接拒绝。
- 下载后再校验长度和 SHA256；从不将 tar 解压到宿主目录。按成员扫描，在另一个私有 tar 中重建配置。
  只保留根文件系统及经过重建的实例/快照元数据；**移除网络设备、profile 引用、模板、原实例业务配置**。
  重要业务的网卡、限制、环境配置、profile、cloud-init 等必须人工重新配置。
- 目标只能是本机预授权的独立、空、restricted、非 default 项目，以及固定存储池。
  一次只容纳一个恢复副本；后续需管理员处理已有副本，Worker 不会自动移动或删除它。
- 导入使用 `--copy`，要求新 UUID，设置 `boot.autostart=false` 和 `security.protection.start=true`。
  不调用 start、stop、delete，不覆盖实例，不删除导入部分结果，不自动重试导入。
- 实例及**每份快照**都重建隔离配置。不能依赖 `incus import --config` 来覆盖快照配置。

### 文件和 YAML 兼容限制

支持普通文件/目录、根文件系统内的符号链接，以及指向**同一文件系统内已出现普通文件**的硬链接。
符号链接可以是来宾使用的绝对链接，例如 `/etc/mtab -> /proc/mounts`；但归档不能再通过其写入子路径。
不支持前向硬链接、跨实例/快照硬链接、设备节点、FIFO、socket、sparse 文件及异常 tar 扩展。
这些可能是合法业务内容；遇到它们会拒绝，而不是静默声称完整恢复。

仅解析有界 JSON 或官方默认输出样式的保守 block YAML 子集。支持映射、嵌套序列、带引号标量、时间字符串。
不支持 YAML anchor/alias/tag/merge、一般 flow YAML、multiline block、注释和有歧义的标量；也不引入 pip YAML 依赖。
含这些元数据的合法归档可能拒绝，需管理员改用受控的人工恢复流程。不要为了通过检查放宽项目限制。
文件数、路径总量、PAX 长度、元数据长度、解压字节和处理时间均有上限。

## 本机准备（管理员执行，不会由网页自动创建）

以下是为**新建空隔离项目**准备的 Incus 7.8 CLI 命令，不要套用于已有业务项目。
先确认测试环境有可用于项目隔离的 OVN 支持（Incus 7.8 创建 `features.networks=true` 项目时会检查），并准备一个容量足够、支持根卷配额的独立本机存储池。不要为通过验证改用共享网络。Worker 接受 `zfs`、`btrfs`、`dir`；
`dir` 的底层文件系统必须具有可用的项目配额支持，否则导入可能被 Incus 拒绝。
此处不提供自动格式化磁盘或创建宿主挂载的命令。

```bash
set -eu
PROJECT=restore-quarantine
POOL=restore-pool             # 管理员事先准备的本机池
DISK_BYTES=21474836480        # 示例 20 GiB，须与授权 max_unpacked_bytes 一致

sudo incus --force-local --version
sudo incus --force-local storage show "$POOL"
sudo incus --force-local project create "$PROJECT" \
  -c features.profiles=true -c features.networks=true -c features.storage.volumes=true

# 新项目的 default profile 必须是空配置、空设备；不能继承生产 profile。
printf '%s\n' '{"config":{},"devices":{},"description":"Empty quarantine profile"}' | \
  sudo incus --force-local profile edit default --project "$PROJECT"

sudo incus --force-local project set "$PROJECT" \
  restricted=true \
  restricted.containers.lowlevel=block \
  restricted.containers.nesting=block \
  restricted.containers.interception=block \
  restricted.containers.privilege=unprivileged \
  restricted.devices.disk=block \
  restricted.devices.nic=block \
  restricted.devices.unix-char=block \
  restricted.devices.unix-block=block \
  restricted.devices.unix-hotplug=block \
  restricted.devices.infiniband=block \
  restricted.devices.gpu=block \
  restricted.devices.usb=block \
  restricted.devices.pci=block \
  restricted.devices.proxy=block \
  restricted.storage-pools.access="$POOL" \
  restricted.snapshots=allow \
  limits.instances=1 limits.containers=1 limits.virtual-machines=0 \
  limits.disk="$DISK_BYTES" \
  user.incus-audits.restore=quarantine-v1

sudo incus --force-local project show "$PROJECT"
sudo incus --force-local list --project "$PROJECT"
sudo incus --force-local profile show default --project "$PROJECT"
```

说明：restricted 的根磁盘例外仍允许引用授权池；其余磁盘与全部网卡被禁止。
`restricted.snapshots=allow` 用于本次恢复所需的快照，不能取代逐份快照检查。
Worker 还会检查项目网络列表及目标项目在授权池中的卷列表为空。
不要在隔离项目中预先创建网络、额外 profile、镜像卷或业务卷。

## 独立交互授权与预算

先按现有流程在宿主机配置并启用 `container-backup.json`，使用**业务归档** WebDAV，而非审计数据库 WebDAV。
确保 Agent 的控制与自动封禁能力均在本机关闭。安装不默认授权恢复。

```bash
sudo iaudit remote-restore-enable
# 也可在宿主安装目录使用相同维护锁机制的直接入口：
# sudo python3 -B /opt/incus-audits/remote_restore_worker.py --authorize
```

须在真实 root 交互终端输入：

1. 已准备的项目名和固定池名；项目不能是 default。
2. 下载上限（字节），不得超过本机业务备份 `max_bytes`。
3. 解压/重写上限（字节），必须与项目 `limits.disk` 相等；示例为 `21474836480`。
4. 剩余空间保留量（字节），示例 `1073741824`（1 GiB）。
5. 完整确认语 `AUTHORIZE QUARANTINE RESTORE`。

空白预算输入使用命令显示的默认值，**不是自动授权**。例如下载 10 GiB、解压 20 GiB、保留 1 GiB：
私有暂存至少需下载对象实际大小 + 20 GiB + 1 GiB；目标池需至少 21 GiB 可用。
根卷大小使用授权解压上限，不沿用源实例的任意 size。

这些是有界输入/配额与空闲量观测，不是磁盘空间预留。Incus 自己还会在 daemon 的备份工作目录暂存上传的 tar；
其容量、快照文件系统开销、同盘其他写入、配额和崩溃残留必须由宿主管理员另外规划。
应使用独立、配额受限的 staging 与目标池。共享维护锁不阻止其他 root 管理员、外部自动化或 Incus 自带定时任务；
维护期必须在外部暂停这些写入，不得将该锁宣传为 daemon 原子事务。

授权保存到 root/0600 `/etc/incus-audits/remote-restore.json`，绑定当前 pairing fingerprint、项目、池和预算。
WebDAV URL/用户/密码不复制到该文件，也不发送给主控、AI 或 TG。
服务使用安装器选择的 `IA_INCUS_SOCKET`，不回退到另一个 daemon。

```bash
sudo iaudit remote-restore-disable
```

撤销授权不会删除恢复副本、存储、历史记录或 fuse。

## 不确定结果、fuse 与 root 审核

每次 claim **之前**持久化 root/0600 `/etc/incus-audits/remote-restore-pending.json`。
失去 claim 回包、进程中断、导入超时、核实失败、结果确认回包丢失时保留 fuse，不自动重放。
客户端被杀不代表 daemon 导入操作已停止，不能据此开始下一次备份、控制或更新。
确认没有任务时可清除本次无副作用 claim 标记；成功/确定失败须收到主控严格确认后才能清除。

安装维护流程应保留 fuse，包括 stop、重绑定、卸载。全局 fuse 门禁由主维护命令/备份/更新/控制集成实现。
不要手动 `rm`、利用重新授权或重新安装绕过 fuse。

必须由管理员先检查所有 daemon operations、目标实例/快照和池中部分结果，然后：

```bash
sudo iaudit remote-restore-review
# 等价宿主入口：
# sudo python3 -B /opt/incus-audits/remote_restore_worker.py --review
```

审核要求已有 fuse、真实 root TTY、完整输入 `RECONCILE RESTORE`。
程序只读核对 `/1.0/operations?all-projects=true`，保守拒绝**任意残留 operation，包括刚完成的 operation**。
没有 fuse 时本命令拒绝，不会把主控未决记录直接当作安全。等待已完成操作从 daemon 列表消失后再审核。

使用当前 pair token 提交 `/api/v1/restore/reconcile`，严格收到 `{"ok":true}` 后再次核对配对/配置与 operations，
撤销恢复授权，最后清除本机 fuse。失败不自动清理，主控可仍将该结果记为 uncertain/reviewed；
审核不是恢复成功证明，也不释放保留的目标名称。后续恢复必须重新走授权流程。
审核不执行 start、stop、cancel、delete，不替管理员清理任何实例或卷。

## 测试证据与尚未验收内容

本轮有 Windows 合成测试和本机 Linux 隔离网络命名空间测试，包括真实 fork 下载硬截止、root 文件权限、
block YAML/快照元数据、归档链接与特殊文件边界、协议防重放、fuse 与审核失效路径。
传输专项仅使用真实回环 HTTPS 替身及临时证书，验证 TLS 失败前不发认证、摘要/长度错误、禁止重定向及真实 DNS 阻塞后的硬截止/回收；不访问真实 VPS、外部 WebDAV 或 Incus daemon。

block YAML fixture 按 v7.8.0 的真实 API/YAML 字段与 `WithV2Defaults` 默认布局构造，**不是从实际运行的
Incus 7.8 容器导出的 fixture**；固定版本仓库中未找到可直接复用的官方归档 fixture，本机也未安装 Incus。
因此还需未来在用户指定的独立测试环境取得标准导出归档，执行真实导入、快照 UUID、配额和项目隔离验收。
不要将本轮测试写成“完整恢复已通过真实验收”。

## 官方来源

获取/核对日期：**2026-12-31**。以下均固定到官方 `lxc/incus` 的 `v7.8.0`，不是第三方教程。

- [导入入口与早期限制检查](https://github.com/lxc/incus/blob/v7.8.0/cmd/incusd/instances_post.go)
- [实例与快照导入、copy UUID、覆盖参数范围](https://github.com/lxc/incus/blob/v7.8.0/cmd/incusd/api_internal.go)
- [受限项目、根磁盘例外、快照导入检查](https://github.com/lxc/incus/blob/v7.8.0/internal/server/project/permissions.go)
- [归档索引读取与结构](https://github.com/lxc/incus/blob/v7.8.0/internal/server/backup/backup_info.go)
- [归档配置结构](https://github.com/lxc/incus/blob/v7.8.0/internal/server/backup/config/backup_config.go)
- [导入时 backup.yaml 更新](https://github.com/lxc/incus/blob/v7.8.0/internal/server/backup/backup_config_utils.go)
- [容器与快照 YAML 字段](https://github.com/lxc/incus/blob/v7.8.0/shared/api/instance.go)
- [快照字段](https://github.com/lxc/incus/blob/v7.8.0/shared/api/instance_snapshot.go)
- [非优化归档存储布局](https://github.com/lxc/incus/blob/v7.8.0/internal/server/storage/drivers/utils.go)
- [导入客户端扩展和请求参数](https://github.com/lxc/incus/blob/v7.8.0/client/incus_instances.go)
- [所有项目 operations 接口](https://github.com/lxc/incus/blob/v7.8.0/cmd/incusd/operations.go)
- [受限导入剥离 UUID 后的 CreateInternal 身份生成](https://github.com/lxc/incus/blob/v7.8.0/internal/server/instance/instance_utils.go)
- [官方 7.8 版本标识](https://github.com/lxc/incus/blob/v7.8.0/internal/version/flex.go)
