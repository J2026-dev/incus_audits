#!/usr/bin/env bash
set -euo pipefail
umask 077
[[ $EUID == 0 ]] || { echo '请使用 sudo 执行安装。' >&2; exit 1; }
base=/opt/incus-audits
conf=/etc/incus-audits
update_helper=/usr/local/lib/incus-audits/agent-update.py
export IA_CONF="$conf"
src=$(cd -- "$(dirname -- "$0")/.." && pwd -P)
cd "$src"
upgrade=no
unattended=no
inherited_lock=no
offer_remote_backup=no
role=${1:-}
if [[ $role == --upgrade ]]; then
    [[ $# == 2 || ( $# == 5 && ${3:-} == --maintenance-lock-fd && ${4:-} == 9 && ${5:-} == --unattended-update ) ]] || {
        echo '无效的升级参数。' >&2; exit 1;
    }
    case ${2:-} in native|docker|controller) ;; *) echo '无效的升级模式。' >&2; exit 1;; esac
    if [[ $# == 5 ]]; then
        [[ $2 == native || $2 == docker ]] || { echo '无人值守升级仅限 Agent。' >&2; exit 1; }
        unattended=yes
        inherited_lock=yes
    fi
    installed=$(cat "$conf/mode")
    [[ $installed == "${2:-}" ]] || { echo '升级模式与现有安装不符'; exit 1; }
    upgrade=yes
    if [[ $installed == controller ]]; then role=controller; else role=agent; fi
elif [[ $# -gt 0 ]]; then
    case $role in
        agent|2) [[ $# -le 2 && ${2:-} != --* ]] || { echo '无效的安装参数。' >&2; exit 1; };;
        controller|1) [[ $# == 1 ]] || { echo '无效的安装参数。' >&2; exit 1; };;
        *) echo '无效的安装参数。' >&2; exit 1;;
    esac
fi
if [[ -z $role ]]; then
    echo 'Incus Audits · 首次安装向导'
    read -rp '安装角色：1 主控 (Docker + HTTPS + PostgreSQL) / 2 被控 (Agent) [1] ' role
fi
case $role in
    1|controller|'') role=controller ;;
    2|agent) role=agent ;;
    *) echo '用法：sudo bash install.sh [controller | agent [https://主控域名]]'; exit 1 ;;
esac
mode=controller
if [[ $role == agent ]]; then
    if [[ $upgrade == yes ]]; then
        if [[ $installed == native ]]; then choice=1; else choice=2; fi
    else
        read -rp '被控模式：1 原生轻量 systemd（推荐） / 2 Docker [1] ' choice
    fi
    case $choice in
        1|'') mode=native ;;
        2) mode=docker ;;
        *) exit 1 ;;
    esac
    echo '权限提示：Incus 管理 socket 具备宿主机管理权限，默认只读；可在本机明确授权封禁/解封。请仅运行可信代码。'
    if [[ $mode == docker && $upgrade == no ]]; then
        echo 'Docker 模式共享宿主机 PID 命名空间读取 /proc/<PID>/net，socket 的 :ro 不限制 API 方法。'
        read -rp '确认授予上述可见性？[y/N] ' accept; [[ $accept == y ]] || exit 1
    fi
fi
if [[ -f $conf/mode && $(cat "$conf/mode") != "$mode" ]]; then
    echo '检测到其他已安装角色或模式，已中止以避免干扰现有服务。' >&2; exit 1
fi
if [[ ! -f $conf/mode && -e /usr/local/bin/iaudit ]]; then
    echo '快捷命令 iaudit 已被占用，未覆盖。'; exit 1
fi
source deploy/prerequisites.sh
[[ -d /run/systemd/system ]] && command -v systemctl >/dev/null || {
    echo '需要运行 systemd 的 Linux 宿主机。' >&2; exit 1;
}
agent_locked=no
lock_agent_install() {
    # FD 9 stays locked through prerequisites, pairing and installer authorization.
    local lock=$conf/backup-maintenance.lock
    command -v flock >/dev/null || { echo '需要 util-linux 中的 flock，未修改现有安装。' >&2; exit 1; }
    if [[ -L $conf || ! -d $conf || $(stat -c '%u:%a' -- "$conf") != 0:700 ||
          -L $lock || ( -e $lock && ( ! -f $lock || $(stat -c '%u:%a:%h' -- "$lock") != 0:600:1 ) ) ]]; then
        echo '维护锁路径不安全。' >&2; exit 1
    fi
    if [[ $inherited_lock == yes ]]; then
        [[ -f $lock && /proc/$$/fd/9 -ef $lock &&
           $(stat -Lc '%u:%a:%h' -- /proc/$$/fd/9) == 0:600:1 ]] || {
            echo '未继承有效的安装器维护锁。' >&2; exit 1;
        }
    else
        exec 9>>"$lock"
    fi
    flock -n 9 || { echo '已有容器备份或授权维护任务，请等待完成后重试安装。' >&2; exit 1; }
    [[ /proc/$$/fd/9 -ef $lock ]] || { echo '维护锁路径已变化。' >&2; exit 1; }
    agent_locked=yes
    if [[ -e $conf/remote-restore-pending.json || -L $conf/remote-restore-pending.json ]]; then
        echo '存在未核实的容器恢复；请先执行 sudo iaudit remote-restore-review，未执行安装或升级。' >&2
        exit 1
    fi
}
unattended_failure() { echo '无人值守升级检查失败，未修改前置环境；请在本机检查现有 Agent 安装。' >&2; exit 1; }
check_unattended_environment() {
    # Read-only preflight: never bootstrap packages, discover a replacement
    # socket, pair, change local grants, or revive a stopped/disabled service.
    python_ready && ca_ready && flock_ready || unattended_failure
    local file socket
    [[ ! -L $conf/sampler && -d $conf/sampler &&
       $(stat -c '%u:%a' -- "$conf/sampler") == 0:700 ]] || unattended_failure
    for file in "$conf/mode" "$conf/sampler/agent.json" "$conf/agent-socket.env"; do
        [[ ! -L $file && -f $file && $(stat -c '%u:%a:%h' -- "$file") == 0:600:1 ]] || unattended_failure
    done
    for file in "$base" "$base/deploy"; do
        [[ ! -L $file && -d $file && $(stat -c '%u' -- "$file") == 0 &&
           $(stat -c '%a' -- "$file") =~ ^[0-7]?[0-7][0145][0145]$ ]] || unattended_failure
    done
    for file in agent.py agent_inspection.py agent_storage.py agent_storage_meta.py agent_backup.py agent_backup_cli.py remote_backup_worker.py backup_status.py deploy/iaudit; do
        [[ -f $base/$file && ! -L $base/$file && $(stat -c '%u:%h' -- "$base/$file") == 0:1 &&
           $(stat -c '%a' -- "$base/$file") =~ ^[0-7]?[0-7][0145][0145]$ ]] || unattended_failure
    done
    # Use the installed reader and modules, not newly copied files.
    (cd "$base" && python3 -B - "$conf/sampler/agent.json" <<'PY'
import sys
from pathlib import Path
import agent
try:
    pair = agent.read_private_sampler_json(Path(sys.argv[1]), agent.PAIR_CONFIG_LIMIT)
    agent.pairing_fingerprint(pair)
    if not isinstance(pair.get('url'), str) or not pair['url'] or not isinstance(pair.get('token'), str) or not pair['token']:
        raise ValueError()
except Exception:
    raise SystemExit(1)
PY
    ) || unattended_failure
    socket=$(sed -n 's/^IA_INCUS_SOCKET=//p' "$conf/agent-socket.env")
    [[ $socket == /* && -S $socket && $(wc -l < "$conf/agent-socket.env") == 1 ]] || unattended_failure
    IA_INCUS_SOCKET=$socket
    export IA_INCUS_SOCKET
    if [[ $mode == native ]]; then
        [[ -f /etc/systemd/system/incus-audits-agent.service ]] &&
            systemctl is-enabled --quiet incus-audits-agent.service &&
            systemctl is-active --quiet incus-audits-agent.service || unattended_failure
    else
        docker info >/dev/null 2>&1 && compose_ready && docker buildx version >/dev/null 2>&1 || unattended_failure
        [[ -f $base/compose.agent.yaml && -f $base/deploy/agent.Dockerfile ]] || unattended_failure
        # Checking a running container does not start the Docker daemon.
        [[ $(docker inspect --format '{{.State.Running}} {{.HostConfig.RestartPolicy.Name}}' incusaudits-agent 2>/dev/null) == 'true unless-stopped' ]] || unattended_failure
    fi
}
if [[ $role == agent ]]; then
    # Existing installations must lock before APT or Docker can change the host.
    if [[ -e $conf || -L $conf ]]; then lock_agent_install; fi
    if [[ $unattended == yes ]]; then
        [[ $agent_locked == yes ]] || unattended_failure
        check_unattended_environment
    else
        python_ready || prepare_environment native
        if [[ -f $update_helper ]]; then
            python3 -IB "$update_helper" check-manual-install --maintenance-lock-fd 9 || {
                echo '请先执行 sudo iaudit agent-update-recover，完成中断的文件回退。' >&2; exit 1;
            }
        fi
        detect_incus_socket "$conf"
    fi
fi
if [[ $unattended == no ]]; then
    prepare_environment "$mode"
else
    # Do not mark rejected read-only preflight as a mutation. The stable
    # updater writes the phase durably under the inherited maintenance lock.
    python3 -IB "$update_helper" begin-install --maintenance-lock-fd 9
fi
install -d -m 700 "$conf"
# Only a fresh install can bootstrap flock in prepare_environment before locking.
if [[ $role == agent && $agent_locked == no ]]; then lock_agent_install; fi
if [[ $mode == controller ]]; then
    install -d -m 700 -o 10001 -g 10001 "$conf/integrations"
    if [[ $upgrade == no ]]; then
        python3 -B -m deploy.wizard "$conf"
    else
        python3 -B -m deploy.wizard "$conf" migrate
    fi
fi
replace_file() {
    local temporary
    temporary=$(mktemp "${2%/*}/.ia-install.XXXXXXXX")
    install -m "$3" -- "$1" "$temporary"
    sync "$temporary"
    mv -fT -- "$temporary" "$2"
    sync "${2%/*}"
}
write_revision() {
    local revision_tmp
    revision_tmp=$(mktemp "$conf/.installed-revision.XXXXXXXX")
    printf '%s\n' "$1" > "$revision_tmp"
    sync "$revision_tmp"
    mv -fT -- "$revision_tmp" "$conf/installed-revision"
    sync "$conf"
}
installed_revision=''
if [[ $role == agent && $unattended == no ]]; then
    # Invalidate even a known old revision before a manual install changes
    # runtime bytes. Only a confirmed official checkout can replace unknown.
    write_revision unknown
    install -d -m 755 "${update_helper%/*}"
    replace_file agent_update.py "$update_helper" 644
    sync "${update_helper%/*}/.."
fi
# The worker owns the revision marker for unattended packages.
if [[ $unattended == no && $src == /opt/incus-audits-src && ! -L $src && -d $src/.git && ! -L $src/.git &&
      $(stat -c %u "$src") == 0 && $(stat -c %u "$src/.git") == 0 ]] &&
   ! find "$src" "$src/.git" -maxdepth 0 -perm /022 | grep -q . &&
   [[ $(git -C "$src" remote get-url origin 2>/dev/null) == https://github.com/J2026-dev/incus_audits.git &&
      $(git -C "$src" branch --show-current 2>/dev/null) == main ]] &&
   source_status=$(git -C "$src" status --porcelain 2>/dev/null) && [[ -z $source_status ]]; then
    printf '%s\n' "$src" > "$conf/source"
    revision=$(git -C "$src" rev-parse HEAD 2>/dev/null) || revision=''
    if [[ $revision =~ ^[0-9a-f]{40}$ ]]; then installed_revision=$revision; fi
fi
if [[ $src != "$base" ]]; then
    install -d -m 755 "$base" "$base/deploy"
    install -m 755 install.sh "$base/"
    install -m 755 deploy/{install.sh,prerequisites.sh,iaudit} "$base/deploy/"
    install -m 644 deploy/{wizard.py,network.py,Dockerfile,agent.Dockerfile} "$base/deploy/"
    install -m 644 .dockerignore backup_status.py compose*.yaml "$base/"
    if [[ $mode == controller ]]; then
        install -d -m 755 "$base/audit" "$base/frontend" "$base/frontend-source" "$base/tools"
        install -m 644 controller.py "$base/"
        install -m 644 audit/*.py "$base/audit/"
        # Sources are not the served tree: do not mutate the old release during
        # migration or copying. Build before replacing the deployed Caddy config.
        install -m 644 frontend/{index.html,style.css,app.js,api.js,management.js,data.js,backups.js,preferences.js,version.js} "$base/frontend-source/"
        install -m 644 tools/build_frontend.py "$base/tools/"
        python3 -B tools/build_frontend.py --source "$base/frontend-source" --output "$base/frontend/.local/public"
        install -m 644 deploy/{Caddyfile,Caddyfile.cloudflare,init-db.sh} "$base/deploy/"
    else
        install -m 644 agent.py agent_inspection.py agent_storage.py agent_storage_meta.py agent_backup.py agent_backup_cli.py remote_backup_worker.py agent_restore.py remote_restore_worker.py agent_update.py "$base/"
        install -m 644 agent_archive.py remote_archive_worker.py "$base/"
        install -m 644 deploy/incus-audits-agent.service deploy/incus-audits-{storage-meta,remote-backup,remote-restore,agent-update,remote-archive}.{service,timer} "$base/deploy/"
    fi
fi
# In-place installs still build first; raw sources are never served by Caddy.
if [[ $mode == controller && $src == "$base" ]]; then
    python3 -B tools/build_frontend.py --source "$src/frontend" --output "$base/frontend/.local/public"
fi
cd "$base"
if [[ $mode != controller ]]; then
    install -d -m 700 "$conf/sampler"
    if [[ $unattended == no ]]; then printf 'IA_INCUS_SOCKET=%s\n' "$IA_INCUS_SOCKET" > "$conf/agent-socket.env"; fi
    # Both sampler modes use the same host worker. Installing units does not arm it.
    install -m 644 deploy/incus-audits-remote-backup.{service,timer} /etc/systemd/system/
    # Restores require a separate host grant; installing never authorizes them.
    install -m 644 deploy/incus-audits-remote-restore.{service,timer} /etc/systemd/system/
    # Both new installs and upgrades refresh the host units without changing consent or timer state.
    install -m 644 deploy/incus-audits-remote-archive.{service,timer} /etc/systemd/system/
    # Consent and timer enablement belong to agent_update.py, never to upgrade.
    for suffix in service timer; do
        unit_file=incus-audits-agent-update.$suffix
        replace_file "deploy/$unit_file" "/etc/systemd/system/$unit_file" 644
    done
    if [[ $mode == native ]]; then
        install -m 644 deploy/incus-audits-agent.service /etc/systemd/system/
        systemctl daemon-reload
    else
        # Docker sees only one aggregate metadata file in its existing read-only config mount.
        # A bounded host one-shot never mounts or reads raw log contents from the Agent.
        install -d -m 700 "$conf/sampler/storage-meta"
        install -m 644 deploy/incus-audits-storage-meta.{service,timer} /etc/systemd/system/
        systemctl daemon-reload
        if [[ $unattended == no && ! -e $conf/storage-meta-disabled ]]; then
            if ! systemctl enable --now incus-audits-storage-meta.timer; then
                echo '日志容量元数据定时器未启动，Agent 仍可运行。' >&2
            elif ! systemctl start incus-audits-storage-meta.service; then
                echo '首次日志容量统计未完成，Agent 将显示缺测并等待下一次采样。' >&2
            fi
        fi
        docker compose -f compose.agent.yaml build agent
    fi
    if [[ $unattended == no ]]; then bash deploy/iaudit probe-install "$mode"; fi
    if [[ ! -f $conf/sampler/agent.json ]]; then
        [[ $unattended == no ]] || unattended_failure
        if [[ $upgrade == no && ! -e $conf/mode ]]; then offer_remote_backup=yes; fi
        url=${2:-}
        [[ -n $url ]] || read -rp '主控地址（https://域名）: ' url
        privacy=()
        read -rp '记录已建立 TCP 对端 IP？每方向最多 16 个，进入明细和备份，默认只统计数量。[y/N] ' peers
        if [[ $peers == y || $peers == Y ]]; then privacy+=(--record-peers); fi
        if [[ $mode == docker ]]; then
            # Enroll through the same DNS and TLS environment as the service.
            dc=(docker compose -f compose.agent.yaml)
            if [[ -f $conf/agent-dns.yaml ]]; then dc+=(-f "$conf/agent-dns.yaml"); fi
            "${dc[@]}" run --rm --no-deps -v "$conf/sampler:/pair:rw" agent --config /pair/agent.json --pair "$url" "${privacy[@]}"
        else
            python3 -B agent.py --config "$conf/sampler/agent.json" --pair "$url" "${privacy[@]}"
        fi
        read -rp '允许主控管理员手动封禁/解封本机容器？使用 Incus 启动保护并尝试安全停机，默认只读。[y/N] ' allow_control
        if [[ $allow_control == y || $allow_control == Y ]]; then
            python3 -B agent.py --config "$conf/sampler/agent.json" --enable-control
            read -rp '另行允许主控按滥用策略自动封禁本机容器（无需逐次确认，可能导致停机）？默认关闭，输入 ENABLE 开启：' allow_auto_ban
            if [[ $allow_auto_ban == ENABLE ]]; then
                python3 -B agent.py --config "$conf/sampler/agent.json" --enable-auto-ban
            fi
        fi
        read -rp '允许主控按需读取本机容器进程及聚合连接取证（不上传原始参数、路径、环境变量或对端 IP）？默认关闭。[y/N] ' allow_inspection
        if [[ $allow_inspection == y || $allow_inspection == Y ]]; then
            if [[ $mode == docker ]]; then echo '启用取证将额外授予 Agent SYS_PTRACE；系统限制可能仍导致部分取证不可用。'; fi
            python3 -B agent.py --config "$conf/sampler/agent.json" --enable-inspection
        fi
    else
        echo '保留已配对的主控地址、令牌和本机授权。可用 sudo iaudit control-enable 或 inspection-enable 按需授权。自动封禁默认关闭，需在手动授权后另行执行 sudo iaudit auto-ban-enable。'
    fi
fi
if [[ $unattended == no ]]; then printf '%s\n' "$mode" > "$conf/mode"; fi
if [[ $role == agent ]]; then
    # Preserve a usable wrapper even if a write is interrupted.
    replace_file deploy/iaudit /usr/local/bin/iaudit 755
else
    install -m 755 deploy/iaudit /usr/local/bin/iaudit
fi
if [[ $mode == native ]]; then
    if [[ $unattended == no ]]; then systemctl enable incus-audits-agent.service; fi
    systemctl restart incus-audits-agent.service
elif [[ $mode == docker ]]; then
    # Reuse FD 9 in iaudit; a second open/flock would contend with this installer.
    /usr/local/bin/iaudit up --maintenance-lock-fd 9
else
    /usr/local/bin/iaudit up
fi
/usr/local/bin/iaudit status
if [[ $offer_remote_backup == yes && -t 0 && -t 1 ]]; then
    echo '远程容器备份默认关闭。授权后，当前主控可请求快照、导出及上传至本机配置的专用 WebDAV，并可能停机，无需逐次在本机确认。'
    echo '执行备份仍需配置本机独立容器备份，并关闭 Agent 封禁控制授权。'
    if read -rp '接受以上影响时，输入 AUTHORIZE REMOTE BACKUP 授权（回车跳过）：' confirm && [[ $confirm == 'AUTHORIZE REMOTE BACKUP' ]]; then
        if ! python3 -B remote_backup_worker.py --authorize-install --maintenance-lock-fd 9; then
            echo '未能保存远程容器备份授权。Agent 仍可运行；可用 sudo iaudit remote-backup-enable 重试。' >&2
        elif ! systemctl enable --now incus-audits-remote-backup.timer; then
            echo '已保存授权，但未能启动远程容器备份定时器。Agent 仍可运行；可用 sudo iaudit remote-backup-enable 重试。' >&2
        fi
    fi
fi
if [[ $mode == controller ]]; then
    python3 -B -m deploy.network summary "$conf"
elif [[ $unattended == no ]]; then
    echo 'WebDAV 归档只读查询和校验默认关闭；需单独执行 sudo iaudit remote-archive-enable 授权。'
    echo '网页恢复默认关闭，需独立隔离项目和存储池；请阅读 README 并执行 sudo iaudit remote-restore-enable。'
fi
if [[ -n $installed_revision ]]; then
    write_revision "$installed_revision"
fi
if [[ $role == agent && $upgrade == no && -t 0 && -t 1 ]]; then
    echo 'Agent 自动更新默认关闭。启用即信任官方 GitHub J2026-dev/incus_audits main 分支的未来代码以 root 自动执行。'
    if read -rp '接受以上信任时输入 ENABLE AGENT AUTO UPDATE（回车保持关闭）：' confirm && [[ $confirm == 'ENABLE AGENT AUTO UPDATE' ]]; then
        if ! python3 -IB "$update_helper" enable --authorized-install --maintenance-lock-fd 9; then
            echo '自动更新未启用，请在本机执行 sudo iaudit agent-update-enable 重试。' >&2
        fi
    fi
fi
echo '安装完成。输入 sudo iaudit 查看维护菜单。'
