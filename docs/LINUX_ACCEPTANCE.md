# Linux 原生 / Docker：独立容器备份回执离线验收

## 验收边界

这里验证的是**本机回执 → 手动发布 → sampler 心跳字段**，不是备份任务。只用合成回执和 `.invalid` 配对数据，不安装、不拉镜像、不连主控或 WebDAV，不碰 Incus、生产配置、systemd 或现有 Compose 项目。不要在本流程运行 `deploy/install.sh`、`iaudit rebind`、`iaudit container-backup` 或 `docker compose up`。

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

以上测试都使用无网卡、无额外磁盘的临时容器、回环主控（SQLite）和独立 HTTPS WebDAV PUT 测试接收端，不更改现有 Agent 的配对、授权或信任库。仅停机操作的权限测试、显式授权后的快照与重启、归档 SHA-256、以新 UUID 恢复及临时实例清理均须通过；Docker 场景由临时只读采样容器上报实际 UUID/状态，业务备份仍在宿主机执行。用 `--docker-image` 可指定一个已缓存镜像；无额外参数也不会使用已配置的正式 WebDAV。

归档场景在计划任务 PUT 后，仅给临时配对单独授权。按顺序检查真实只读 Worker 对同一回环 HTTPS 端点的一次 PROPFIND、同一成功回执匹配和一次完整 GET 校验，撤权后继续原生导入。它不授权真实业务目录，也不代表真实外部服务兼容。

计划场景只在新建的独立 SQLite 测试库把下一时隙调整到当前 UTC 分钟，不修改系统时钟、不跳过权限或 Worker 就绪检查。核对多次调度只入队一次、领取窗口、运行中进度、七阶段时间线和终态历史。最后使用本地留存的 PUT 文件做导入验证，**不是**通过正式网页恢复 Worker 从外部 WebDAV 下载，也不代表已等待一个完整日/周周期。
