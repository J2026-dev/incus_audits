# Linux 原生 / Docker：独立容器备份回执离线验收

## 验收边界

以下第 1–3 节验证的是**本机回执 → 手动发布 → sampler 心跳字段**，不是备份任务。只用合成回执和 `.invalid` 配对数据，不安装、不拉镜像、不连主控或 WebDAV，不碰 Incus、生产配置、systemd 或现有 Compose 项目。不要在本流程运行 `deploy/install.sh`、`iaudit rebind`、`iaudit container-backup` 或 `docker compose up`。

| 项目 | 当前部署契约 |
| --- | --- |
| 本机原始回执 | `/etc/incus-audits/container-backup-last-run.json`，不在 sampler 目录。独立备份配置、凭据与归档也不属于这个桥。Docker 模式下发布操作仍在**宿主机**上执行。 |
| 原生 sampler | `deploy/incus-audits-agent.service` 以 `/etc/incus-audits/sampler/agent.json` 启动，`ProtectSystem=strict`。Agent 从配对文件的同目录读取 `container-backup-publication.json`。 |
| Docker sampler | `compose.agent.yaml` 仅把 `${IA_CONF:-/etc/incus-audits}/sampler` 挂到容器 `/etc/incus-audits:ro` 作为 Agent 配置目录；容器默认配对路径为 `/etc/incus-audits/agent.json`。挂的是**目录**，宿主原子替换或删除发布文件后，不需要重挂载就能读到变化。 |
| 权限和字段 | 私有目录 root 所有、`0700`、路径不可经符号链接；配对和发布文件是 root 所有、`0600`、单链接的普通文件。发布文件上限 4 KiB，仅 `{pairing_fingerprint, status}`；心跳只取 `status` 放入 `host.backup_status`，不发送指纹、对象名、路径、凭据、原始错误或内容。无可用发布时省略键，不是 `null` 或发送 `missing` / `unavailable`。 |

正式环境维护入口是 `sudo iaudit container-backup-publish-status`（真实 TTY 输入 `PUBLISH`）和 `sudo iaudit container-backup-unpublish-status`。下方改用同一个 Python CLI，只重定向测试路径，不调用已安装的 `iaudit`，因此不触碰正式维护锁。

## 1. 前置检查和回归测试

在**独立 Linux 测试机或已有的 Linux VM/WSL 发行版**内，从受信任的仓库根目录打开真实终端。使用 Linux 文件系统的 `/tmp`，不要将测试目录放在 `/mnt/c` 等不能保证 POSIX 元数据的挂载上。需已有 Bash、Python 3.11+（测试用 `TestCase.enterContext`）、GNU coreutils、`unshare` 与可创建网络命名空间的 root；缺项记为 `SKIP`，不要装前置，也不要去掉隔离参数。Docker 可选，须已有**本地** Linux daemon 和已缓存、可信的 `python:3.12-slim-bookworm`（与 `deploy/agent.Dockerfile` 同基础镜像）。缺失时只跑原生，不拉取。

在该终端从仓库根目录执行 `sudo -- bash --noprofile --norc`（已经是 root 可不另开）；确认目录没变。以下命令不写 Python 字节码：

```bash
uname -s
python3 -B --version
unshare --net -- true
unshare --net -- python3 -E -B -m unittest discover -s tests -p test_backup_status.py -v
unshare --net -- python3 -E -B -m unittest discover -s tests -p test_backup_projection.py -v
```

前两项分别应为 Linux 和 Python ≥ 3.11，`unshare` 必须成功才继续。两组测试预期退出 `0`、末尾 `OK`。第一组检查契约、权限、同进程每次心跳重读、同意期间回执/配对变化及不泄露；第二组用临时 SQLite 验证主控投影、重绑清除，以及旧样本不能撤回新值。不需要启动 PostgreSQL/Caddy。**请以 Linux root 的结果为准**：第一组在 Windows 或非 root 会替换部分文件权限检查，不能据此声明真实 `0700`/`0600` 验收通过。

## 2. 运行隔离验收

整块复制，先只定义 Bash 函数。它在专用 `/tmp` 目录准备文件，仅拦截真实采样和 HTTP `post`（原生再用独立网络命名空间；容器用 `--network none`）。CLI 的 root 和文件权限检查、TTY 检查、原子文件写入、Agent 的心跳组装都正常执行。Docker 使用与 Dockerfile 相同的四个 Agent 源文件，不复制宿主备份 CLI 或原始回执；不启动生产镜像或项目，也不挂宿主 PID、Incus socket 或 Docker socket。

```bash
backup_acceptance() (
  set -Eeuo pipefail
  local variant=${1:-native} repo lab name image='' platform='' pub
  [[ $(uname -s) == Linux && $EUID == 0 && -t 0 ]]
  [[ $variant == native || $variant == docker ]]
  repo=$(pwd -P)
  [[ -f "$repo/compose.agent.yaml" && -f "$repo/tests/test_backup_status.py" ]]
  unshare --net -- true
  umask 077
  lab=$(mktemp -d /tmp/ia-linux-acceptance.XXXXXXXX)
  name="ia-backup-${lab##*.}"
  d() { env -u DOCKER_HOST -u DOCKER_CONTEXT docker --config "$lab/docker-cli" \
          --host unix:///var/run/docker.sock "$@"; }
  cleanup() {
    local label
    if [[ -n $image ]]; then
      label=$(d container inspect --format '{{index .Config.Labels "ia.acceptance"}}' "$name" 2>/dev/null) || label=''
      if [[ $label == "$lab" ]]; then d container rm -f "$name" >/dev/null || return 1; fi
    fi
    if [[ $lab =~ ^/tmp/ia-linux-acceptance\.[[:alnum:]]{8}$ && ! -L $lab && $(realpath -- "$lab") == "$lab" ]]; then
      rm -rf --one-file-system -- "$lab"
    fi
  }
  trap cleanup EXIT
  trap 'exit 130' INT
  trap 'exit 143' TERM
  printf '测试目录：%s；测试容器名（仅 Docker）：%s\n' "$lab" "$name"
  install -d -m 700 "$lab/sampler" "$lab/docker-cli"
  install -d -m 755 "$lab/app"
  install -m 644 "$repo"/{agent.py,agent_inspection.py,agent_storage.py,backup_status.py} "$lab/app/"
  if [[ $variant == docker ]]; then
    if ! command -v docker >/dev/null || [[ ! -S /var/run/docker.sock ]] ||
       ! read -r image platform < <(d image inspect --format '{{.Id}} {{.Os}}' python:3.12-slim-bookworm 2>/dev/null) ||
       [[ $platform != linux || $image != sha256:* ]]; then
      echo 'SKIP Docker：无可访问的本地 Linux daemon / 缓存镜像；未拉取。'
      exit 77
    fi
  fi
  pub="$lab/sampler/container-backup-publication.json"

  cat > "$lab/app/check.py" <<'PY'
import io
import json
import os
import sys
from contextlib import redirect_stdout
from datetime import datetime, timezone
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

import agent

if not __debug__:
    raise SystemExit('assertions must be enabled')

action, root, *args = sys.argv[1:]
root = Path(root)
pair = (root if action == 'probe-docker' else root / 'sampler') / 'agent.json'
receipt = root / 'container-backup-last-run.json'
original = dict(url='https://synthetic-controller.invalid', token='synthetic-a')

def save(path, data):
    temp = path.with_suffix('.fixture-tmp')
    temp.write_text(json.dumps(data), encoding='utf-8')
    temp.chmod(0o600)
    temp.replace(path)

if action == 'cli':
    import agent_backup_cli as cli
    cli.PAIR, cli.RECEIPT = pair, receipt
    cli.CONFIG = root / 'container-backup.json'
    cli.STAGE = root / 'stage'
    with patch.object(cli, 'run_backup', side_effect=AssertionError('backup must not run')):
        assert len(args) == 1 and args[0] in ('status', 'publish-status', 'unpublish-status')
        sys.exit(cli.main(args))

if action in ('seed', 'new-receipt', 'rotate-token'):
    if action in ('seed', 'rotate-token'):
        save(pair, original if action == 'seed' else dict(original, token='synthetic-b'))
    if action != 'rotate-token':
        done = action == 'seed'
        stamp = lambda offset: datetime.fromtimestamp(int(agent.time.time()) - offset, timezone.utc).isoformat(timespec='seconds')
        save(receipt, dict(version=1, outcome='confirmed' if done else 'uncertain',
                           started_at=stamp(9), finished_at=stamp(1) if done else None,
                           phases=dict(stop='not_attempted', snapshot='confirmed', export='confirmed',
                                       upload='confirmed', recovery='not_needed') if done else None,
                           size_bytes=123 if done else None, sha256='a'*64 if done else None,
                           manual_reconcile=not done))
    sys.exit(0)

assert action in ('probe-native', 'probe-docker')
expected, *flags = args
mode = action.removeprefix('probe-')
os.environ['IA_AGENT_MODE'] = mode
assert os.geteuid() == 0
if mode == 'docker':
    assert all(not p.exists() for p in (receipt, root / 'container-backup.json',
                                       Path('/var/backups/incus-audits-containers')))
    assert os.statvfs(root).f_flag & os.ST_RDONLY, 'sampler mount must be read-only'
collector = SimpleNamespace(collect=lambda: [], sock='/no-incus', proc_root=Path('/no-proc'), record_peers=False)
host = SimpleNamespace(collect=lambda: {'cores': 2})
with patch.object(agent, 'post', return_value={'interval': 10}) as post, redirect_stdout(io.StringIO()):
    if flags == ['old-process']:
        agent.run(collector, host, original, once=True, config_path=pair)
    else:
        assert not flags
        with patch.object(sys, 'argv', ['agent.py', '--config', str(pair), '--once']), \
             patch.object(agent, 'Sampler', return_value=collector), \
             patch.object(agent, 'HostSampler', return_value=host):
            agent.main()
post.assert_called_once()
_, endpoint, _, payload = post.call_args.args
assert endpoint == '/api/v1/report' and payload['instances'] == []
metrics = payload['host']
assert metrics['mode'] == mode and metrics['cores'] == 2
if expected == 'absent':
    assert 'backup_status' not in metrics
else:
    envelope = json.loads(pair.with_name(agent.BACKUP_PUBLICATION_NAME).read_text())
    assert set(envelope) == {'status', 'pairing_fingerprint'}
    status = metrics['backup_status']
    assert set(status) == {'version', 'published_at', 'outcome', 'started_at', 'finished_at',
                           'phases', 'size_bytes', 'sha256', 'manual_reconcile'}
    assert status == envelope['status'] and status['outcome'] == expected
    assert status['version'] == 1
    if expected == 'confirmed':
        assert status['phases'] == dict(stop='not_attempted', snapshot='confirmed', export='confirmed',
                                        upload='confirmed', recovery='not_needed')
        assert (status['size_bytes'], status['sha256'], status['manual_reconcile']) == (123, 'a'*64, False)
    else:
        assert expected == 'uncertain' and status['manual_reconcile'] is True
        assert all(status[k] is None for k in ('finished_at', 'phases', 'size_bytes', 'sha256'))
print(f'{mode}: {expected} ({"old process" if flags else "current config"})')
PY
  chmod 644 "$lab/app/check.py"

  if [[ $variant == docker ]]; then
    # Keep one mount for the whole run: no remount between publish and withdrawal.
    d run -d --rm --name "$name" --label "ia.acceptance=$lab" --pull=never \
      --network none --log-driver=none --read-only --cap-drop ALL --security-opt no-new-privileges:true \
      --user 0:0 --entrypoint python \
      --mount "type=bind,src=$lab/app,dst=/app,readonly" \
      --mount "type=bind,src=$lab/sampler,dst=/etc/incus-audits,readonly" \
      "$image" -B -s -c 'import time; time.sleep(3600)' >/dev/null
  fi
  hp() { PYTHONPATH="$repo" unshare --net -- python3 -B -s "$lab/app/check.py" "$1" "$lab" "${@:2}"; }
  probe() {
    hp probe-native "$@"
    if [[ $variant == docker ]]; then
      d exec "$name" python -B -s /app/check.py probe-docker /etc/incus-audits "$@"
    fi
  }
  expect_one() {
    local rc=0
    "$@" || rc=$?
    if [[ $rc != 1 ]]; then printf '预期退出 1，实际 %s\n' "$rc" >&2; return 1; fi
  }

  hp cli status                         # last_run.outcome=missing
  hp seed
  hp cli status                         # last_run.outcome=confirmed；不是上传证明
  probe absent                          # 已有本机回执，默认不发布
  expect_one hp cli publish-status </dev/null  # interactive_terminal_required
  printf '\n第 1 个提示：输入 NO（取消）。\n'
  expect_one hp cli publish-status </dev/tty
  [[ ! -e $pub ]]
  probe absent
  printf '\n第 2 个提示：输入 PUBLISH（发布合成 confirmed）。\n'
  hp cli publish-status </dev/tty
  [[ $(stat -c '%a:%u' "$lab/sampler") == 700:0 ]]
  [[ $(stat -c '%a:%u:%h' "$lab/sampler/agent.json") == 600:0:1 ]]
  [[ -f $pub && ! -L $pub && $(stat -c '%a:%u:%h' "$pub") == 600:0:1 ]]
  probe confirmed
  cp -- "$pub" "$lab/original-publication"
  hp new-receipt
  hp cli status                         # last_run.outcome=uncertain
  cmp -- "$pub" "$lab/original-publication"
  probe confirmed                       # 仍为之前同意的那份
  chmod 640 "$pub"
  probe absent                          # 权限错误，心跳仍组装
  chmod 600 "$pub"
  probe confirmed

  hp rotate-token                       # 仅原子替换合成 agent.json，不注册或重启
  cmp -- "$pub" "$lab/original-publication" # 旧发布即使还在磁盘也不能发送
  probe absent old-process              # 旧进程内存中的旧 token
  probe absent                          # 重启后读到新 token 的等效检查
  printf '\n第 3 个提示：输入 PUBLISH（为新绑定发布合成 uncertain）。\n'
  hp cli publish-status </dev/tty
  probe uncertain
  probe absent old-process
  cp -- "$lab/container-backup-last-run.json" "$lab/local-before-withdrawal"
  hp cli unpublish-status
  hp cli unpublish-status               # 幂等，均退出 0
  [[ ! -e $pub && ! -e "$lab/sampler/.container-backup-publication.json.tmp" ]]
  cmp -- "$lab/container-backup-last-run.json" "$lab/local-before-withdrawal"
  probe absent
  printf 'PASS %s：离线回执、权限、重新绑定和撤回检查通过。\n' "$variant"
)
```

逐条运行（**不要连同回答一起粘贴**，待看到提示再键入）：

```bash
backup_acceptance native
# 可选：另开独立临时目录，把同样的检查同时跑在原生和容器中。
backup_acceptance docker
```

三次提示依次输入 `NO`、`PUBLISH`、`PUBLISH`，每次回车。预期最终 `PASS`、退出 `0`；Docker 前置缺失为 `SKIP`、退出 `77`，不算通过。Docker 成功时，每个 `native:` 结果旁应有同值的 `docker:`；所有容器探针通过 `docker exec` 在同一容器和目录挂载内执行，不靠重建或重挂载看到新文件。如果用户命名空间重映射、SELinux 或绑定挂载导致容器看不见 root 私有文件，不用放宽权限、加特权或改 daemon；记录该环境未通过/未验收。

## 3. 如何解读结果、回滚和限制

- `absent` 表示 `host.backup_status` **键不存在**，同时仍组装 `/api/v1/report`。`confirmed` 样例的上传阶段为 `confirmed`，但没有真实上传；`uncertain` 样例表示未完成且 `manual_reconcile=true`，不是缺测、失败或可盲目重试。更多非法字段、时钟、同意期间并发改动由 `test_backup_status.py` 断言；正式主控可能拒收未来时间戳，要检查时钟同步。
- 撤回只删除本机发布副本，不删本机回执，更不删快照、归档或其他副本。已接受的新心跳省略该字段后，当前版本主控清除最新投影；离线、失败、重复或乱序心跳不保证页面立即更新。撤回不承诺抹掉以前保存或已被复制的数据。重绑时当前磁盘配置、运行配置及发布指纹必须一致；测试模拟轮换 token，URL 变化由单测覆盖。旧发布文件不一定被删；不能用恢复旧凭据来代替撤回。
- **上传确认 ≠ 恢复已验证。** 回执的 `recovery` 指备份流程中源容器运行状态的恢复，不是还原归档；大小和 SHA-256 也不证明对象仍存在、可读或业务可用。生产恢复验收须另开任务：用授权凭据取回指定对象，独立校验大小/哈希，在隔离的 Incus 环境以不同实例名导入并验证启动及业务数据，不覆盖源容器。本流程不取回、不导入，也不做数据库一致性承诺。
- 正常结束、断言失败或 Ctrl-C 时，函数回收专用临时目录；测试容器用 `--rm`，退出钩子只清理名称和标签匹配的测试容器。不改原生服务、现有容器、镜像或部署文件。进程被强杀或 daemon 不可达时，按打印的绝对路径和容器名找残留：先用 `env -u DOCKER_HOST -u DOCKER_CONTEXT docker --host unix:///var/run/docker.sock container inspect --format '{{index .Config.Labels "ia.acceptance"}}' <测试容器名>` 核对标签等于打印的测试目录，再仅移除该容器；确认临时目录真实路径与打印值相同、非符号链接且在 `/tmp/ia-linux-acceptance.*` 下，再删该目录。不要用 `docker system prune` 或 `compose down`。完成后可退出为测试打开的 root shell。
- 本流程只验收回执桥与主控投影测试，不验收真实 systemd 安装、完整 Compose 运行、TLS/主控联网、真实重绑注册/重启、Incus 权限与停机、真实归档/WebDAV 或恢复。记录仓库提交、原生/Docker `PASS` 或 `SKIP` 及原因即可；不要附生产配对文件或真实回执。


## 远程容器备份端到端验收

仅在授权的独立 Incus 测试主机执行。要求一个 `dir` 存储池、支持 `direct_backup` 的本地 Incus、已缓存的基础发行版容器镜像，以及充足的暂存和池空间（至少 5 GiB）。Docker 场景还需本地 Docker 和已缓存的 Linux Python 镜像，脚本不会安装软件或拉取镜像。若默认临时分区不足，可先把 `TMPDIR` 指向容量充足的受信任目录。

```bash
sudo python3 -B tools/remote_backup_e2e.py --confirm RUN-REAL-INCUS-E2E
sudo python3 -B tools/remote_backup_docker_e2e.py --confirm RUN-REAL-INCUS-E2E
sudo python3 -B tools/scheduled_backup_e2e.py --confirm RUN-REAL-INCUS-E2E
sudo python3 -B tools/archive_backup_e2e.py --confirm RUN-REAL-INCUS-E2E
```

以上测试都使用无网卡、无额外磁盘的临时容器、回环主控（SQLite）和独立 HTTPS WebDAV PUT 测试接收端，不更改现有 Agent 的配对、授权或信任库。仅停机操作的权限测试、显式授权后的快照与重启、归档 SHA-256、以新 UUID 原生导入及临时实例清理均须通过；Docker 场景由临时只读采样容器上报实际 UUID/状态，业务备份仍在宿主机执行。用 `--docker-image` 可指定一个已缓存镜像；无额外参数也不会使用已配置的正式 WebDAV。

归档场景在计划任务 PUT 后，仅给临时配对单独授权。按顺序检查真实只读 Worker 对同一回环 HTTPS 端点的一次 PROPFIND、同一成功回执匹配和一次完整 GET 校验，撤权后继续原生导入。它不授权真实业务目录，也不代表真实外部服务兼容。

计划场景只在新建的独立 SQLite 测试库把下一时隙调整到当前 UTC 分钟，不修改系统时钟、不跳过权限或 Worker 就绪检查。核对多次调度只入队一次、领取窗口、运行中进度、七阶段时间线和终态历史。最后使用本地留存的 PUT 文件做导入验证，**不是**通过正式网页恢复 Worker 从外部 WebDAV 下载，也不代表已等待一个完整日/周周期。

## 正式网页恢复 Worker：隔离验收（独立入口）

上面四个入口最后都用 **`default` 项目中的普通原生导入**：直接读取测试接收端留存的 PUT 文件，执行 `incus import --copy`。即使归档 Worker 已经 GET 校验，也不能证明恢复 Worker 领取、下载或隔离导入成功。

本节单独运行 [`tools/restore_worker_e2e.py`](../tools/restore_worker_e2e.py)。它自行生成计划备份并验证归档，再调用网页使用的主控恢复 API 和正式宿主 Worker；**隔离副本核验并清理后**才继续上述普通导入对照。不必先跑其他脚本，也不要在上一节的单池环境直接运行。本节会真实创建、启停、快照和删除临时容器，不属于第 1–3 节的离线回执测试。

### 本入口固定验收 Incus 7.8 二次计额配置

Incus 7.8.0 实机上，导入后按创建实例复查额度时，单名额项目被拒绝。`createFromBackup` 对导入结果及各快照再次调用 `project.AllowInstanceCreation`，详见 [RESTORE.md 的二次计额说明与建项配置](RESTORE.md)。下述通过记录仅适用于另建的二次计额项目。

**已验收范围**：`79caacc` 在独立 Incus 7.8、两个 `dir` 池、临时 SQLite 主控和无网卡合成 BusyBox 容器上完整通过两次（一次额外诊断、一次原始脚本）。测试环境仅启用回环网络，内部 OVN/OVSDB 使用临时 UNIX socket，不给容器接网。详见[验收记录](VALIDATION.md#未发布incus-78-隔离恢复-worker-实机验收)。

宿主 `--authorize` 的默认值仍是严格单额度：管理员输入预留空间后、最终授权前直接按回车即保持严格模式。本工具固定模拟另一条授权路径：在该提示处输入 `INCUS 7.8 RECHECK`，再单独确认 `AUTHORIZE QUARANTINE RESTORE`，核对临时独立授权 `incus_recheck=true`。运行前确认工具和 Worker 均支持此流程；若不支持，停止并记录未验收，不手改授权、不自动切换模式。

**只在全新、独占的隔离环境按下表建项。** 二次计额项目确实可能容纳两个实例，不能共享或允许其他写入者。若已有同名严格项目，另备独立测试环境，禁止修改原项目。Worker 的业务上限仍是一份，不因项目有两个名额而增加。

### 运行前：缺一项即停止，记录未验收原因

- 仅用已授权、可销毁、全程独占的 Linux 测试 daemon，禁止指向生产。需 root、Python 3（建议 3.11+）、OpenSSL、受信任的本地非集群 Incus 客户端和服务端 **7.8.x**（含标准 `7.8`），支持 `direct_backup` 和复制导入。暂停其他写入者及自动任务；所有项目的 operations 必须为空，刚完成的记录也须等其消失。
- 由管理员预建下表资源，工具不创建、修改或删除项目和池。**Incus 7.8.x 实机创建 `features.networks=true` 的隔离项目要求已具备 OVN 支持。** 未具备或创建失败即停止；保留全部限制，隔离项目内仍须零网络。按 [RESTORE.md 的「本机准备」](RESTORE.md) 核对完整限制，使用下表的名称和预算，不要照抄示例的默认连接、名称或容量。

| 资源 | 本工具要求的初始状态 |
| --- | --- |
| 项目（仅两个） | `default` 和新建的 `iaudit-e2e-quarantine`；全项目零实例。隔离项目须 `restricted=true`，`features.profiles`、`features.networks`、`features.storage.volumes` 均为 `true`；仅一个本地 `default` profile，配置和设备均为空。`restricted.storage-pools.access=iaudit-e2e-restore`、`restricted.snapshots=allow`，其余隔离限制不变。 |
| 隔离项目计额 | `user.incus-audits.restore=quarantine-78-recheck`、`limits.instances=2`、`limits.containers=2`、`limits.virtual-machines=0`、`limits.disk=4294967296`（4 GiB，恰好为 `max_unpacked_bytes` 的两倍）。 |
| 池（仅两个） | `iaudit-e2e-source` 为 `dir`；独立的 `iaudit-e2e-restore` 为支持根卷配额的 `dir`、`btrfs` 或 `zfs`（`dir` 须有可用的项目配额）。两池均为 `Created`，全项目零卷。 |
| 镜像 | `default` 只预载一个可信、架构匹配、≤ 400 MiB 的容器镜像；`properties.os` 转小写后须为 `alpine`、`debian` 或 `ubuntu`。须能无网卡启动，适用单根盘、无特殊文件的可移植备份。 |
| 恢复授权 | 下载上限 1 GiB；`max_unpacked_bytes=2147483648`，解压/重写上限及实例、每份快照的根卷各为 2 GiB，均不翻倍；`reserve_bytes=2147483648`（2 GiB）。 |
| 预检空闲空间 | 暂存区和源池各至少 5 GiB；**恢复池至少 6 GiB**（4 GiB 项目额度 + 2 GiB 预留）。另留 daemon 上传和快照空间。 |

### 指定专用 socket 并运行

在受信任的仓库根目录执行。将示例路径替换为已核实的专用 daemon 的 **root 所有、无符号链接的 Unix socket 绝对路径**。必须显式传 `IA_INCUS_SOCKET`，不能是 `/run/incus/unix.socket`、`/var/lib/incus/unix.socket` 或指向同一文件的别名。运行中不得重启 daemon 或更换 socket。工具使用临时配对、证书、授权和 SQLite 库，模拟授权终端输入；无需操作已安装的 `iaudit` 或提供业务凭据。

```bash
sudo IA_INCUS_SOCKET=/run/iaudit-e2e/unix.socket python3 -B tools/restore_worker_e2e.py --confirm RUN-REAL-INCUS-E2E
```

### 复验时逐项核对

1. **备份与归档**：脚本只在临时 SQLite 库中把唯一日计划的 `next_at` 调到当前 UTC 分钟，前两次 tick 仅入队一次。确认停机、快照、导出、重启源容器（PID 已变）、HTTPS PUT 和七阶段回执；完成后再 tick 不重复入队。归档 Worker 一次 PROPFIND 匹配同一成功回执，一次完整 HTTPS GET 流式校验 SHA-256，随后撤销归档授权。
2. **恢复请求**：历史初始为空；恢复 Worker 首次领取时没有任务，不应下载。随后 `restore/options` 应由未就绪变为就绪、空闲，项目和池正确。`restore/request` 对未登录、旧节点版本、未确认完整 `项目/新名称` 分别返回 401、409、400。合法请求绑定同一节点、来源任务与源 UUID，进入 `pending`，节点忙碌。
3. **独立下载与回执**：恢复 Worker 必须再做一次完整 HTTPS GET，单独计数并校验长度与 SHA-256，不能复用归档校验。重建实例和快照的隔离元数据，执行 `incus import --copy`。`restore/history` 仅一条对应的 `succeeded`，创建、领取、完成时间有序，目标 UUID 不同于源 UUID，节点恢复空闲，临时 fuse 无残留。
4. **实物核验**：导入前隔离项目无实例、恢复池中该项目无卷；导入后确认隔离项目中只有该新副本，状态 `Stopped`，`boot.autostart=false`、`security.protection.start=true`。唯一快照须与源快照同名。实例和快照均须无网卡、仅有恢复池的 2 GiB 根盘，不继承源所有权标签、CPU 或内存限制。不开机拉取 `/tmp/iaudit-e2e-marker` 与备份前随机标记逐字节比较；恢复期间源仍运行，PID 和快照集合不变。

### 清理与判定

- 正式 Worker 不启动、停止或删除副本。**仅验收工具**在核对随机目标名、项目、池、标记和源状态后，再次核实实例与快照 UUID、停止状态及隔离限制，才按确切目标删除，复查隔离项目无实例、无残卷，并撤销临时恢复授权。`default` 下源容器和普通导入副本由原生流程另行核对 `user.iaudit-e2e` 和已知 UUID 后清理。
- 中断、超时、`WARNING`、`FAIL` 或清理不确定时，保持独占，**不重跑、不强删、不按前缀批量清理**。客户端退出不表示 daemon 的导入操作已结束；临时数据库、凭据和 fuse 可能已随临时目录消失。只在确认仍是同一专用 daemon 后，用 `sudo INCUS_SOCKET=/run/iaudit-e2e/unix.socket incus --force-local query --raw 'local:/1.0/operations?all-projects=true'` 只读检查（替换为同一实路径，CLI 使用 `INCUS_SOCKET`）。待操作消失，再逐项核对两个项目的实例、快照和两池全部卷，身份或归属不明的部分结果留给管理员处理。不要借用生产授权或清除生产 fuse。

**判定依据**：同一次运行须依次出现以下关键输出（省略耗时等中间行），退出码为 `0` 且清理无疑义，才能记录本项 `PASS`。仅有普通原生导入或最后一行不算。

```text
one scheduled job pending after two UTC ticks
running job stopped, backed up, restarted and verified via HTTPS PUT
archive PROPFIND matched the scheduled receipt; no GET yet
archive verified: one authenticated HTTPS GET, streaming SHA-256 matched
restore Worker verified: one HTTPS download, new stopped protected copy, snapshot, marker and cleanup
stopped copy verified: new UUID, snapshot and marker
PASS: remote backup acceptance (native report); scratch instances cleaned
```

脚本成功退出后，在撤除测试环境前，用同一专用 socket 只读复查全项目实例列表。`--raw` 返回的成功响应中，`metadata` 应为 `[]`。这里是 Incus CLI 的 `INCUS_SOCKET`，不是脚本入口的 `IA_INCUS_SOCKET`。脚本不负责拆除外部搭建的 daemon、OVN、项目或池。

```bash
sudo INCUS_SOCKET=/run/iaudit-e2e/unix.socket incus --force-local query --raw 'local:/1.0/instances?all-projects=true'
```

记录仓库版本、Incus 双端版本、池驱动及脱敏结果。未执行记 `未验收`，缺前置记 `SKIP` 并说明原因，执行失败记 `FAIL`。

本项只覆盖回环主控、HTTPS WebDAV 测试端和真实本地 Incus 的隔离恢复链路。它直接调用网页对应的 API，不操作浏览器。核对根盘配置不等于实际写满验证；`dir` 结果不能外推到 `btrfs` 或 `zfs`。未验证生产部署、定时器连续日/周周期、外部 WebDAV 兼容性或异常后持久化审核，也不证明副本能启动、业务数据一致或可以切换上线。
