#!/usr/bin/env bash
set -euo pipefail
umask 077
[[ $EUID == 0 ]] || { echo '请使用 sudo 执行安装。' >&2; exit 1; }
base=/opt/incus-audits
conf=/etc/incus-audits
export IA_CONF="$conf"
src=$(cd -- "$(dirname -- "$0")/.." && pwd -P)
cd "$src"
upgrade=no
offer_remote_backup=no
role=${1:-}
if [[ $role == --upgrade ]]; then
    installed=$(cat "$conf/mode")
    [[ $installed == "${2:-}" ]] || { echo '升级模式与现有安装不符'; exit 1; }
    upgrade=yes
    if [[ $installed == controller ]]; then role=controller; else role=agent; fi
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
    exec 9>>"$lock"
    flock -n 9 || { echo '已有容器备份或授权维护任务，请等待完成后重试安装。' >&2; exit 1; }
    agent_locked=yes
}
if [[ $role == agent ]]; then
    # Existing installations must lock before APT or Docker can change the host.
    if [[ -e $conf || -L $conf ]]; then lock_agent_install; fi
    python_ready || prepare_environment native
    detect_incus_socket "$conf"
fi
prepare_environment "$mode"
install -d -m 700 "$conf"
# Only a fresh install can bootstrap flock in prepare_environment before locking.
if [[ $role == agent && $agent_locked == no ]]; then lock_agent_install; fi
if [[ $mode == controller ]]; then
    if [[ ! -e $conf/mode ]]; then
        python3 - <<'PY'
import socket
for port in (80,443):
    with socket.socket() as sock:
        try: sock.bind(('0.0.0.0',port))
        except OSError: raise SystemExit(f'TCP {port} 已占用，未修改当前 Web 服务。')
PY
    fi
    install -d -m 700 -o 10001 -g 10001 "$conf/integrations"
    if [[ $upgrade == no ]]; then
        python3 -B -m deploy.wizard "$conf"
    else
        python3 -B -m deploy.wizard "$conf" migrate
    fi
fi
if [[ $src == /opt/incus-audits-src && -d $src/.git && $(stat -c %u "$src") == 0 && $(stat -c %u "$src/.git") == 0 ]] && ! find "$src" -maxdepth 0 -perm /022 | grep -q .; then
    printf '%s\n' "$src" > "$conf/source"
fi
if [[ $src != "$base" ]]; then
    install -d -m 755 "$base" "$base/deploy"
    install -m 755 install.sh "$base/"
    install -m 755 deploy/{install.sh,prerequisites.sh,iaudit} "$base/deploy/"
    install -m 644 deploy/{wizard.py,Dockerfile,agent.Dockerfile} "$base/deploy/"
    install -m 644 .dockerignore backup_status.py compose*.yaml "$base/"
    if [[ $mode == controller ]]; then
        install -d -m 755 "$base/audit" "$base/frontend"
        install -m 644 controller.py "$base/"
        install -m 644 audit/*.py "$base/audit/"
        install -m 644 frontend/{index.html,style.css,app.js,api.js} "$base/frontend/"
        install -m 644 deploy/{Caddyfile,init-db.sh} "$base/deploy/"
    else
        install -m 644 agent.py agent_inspection.py agent_storage.py agent_storage_meta.py agent_backup.py agent_backup_cli.py remote_backup_worker.py "$base/"
        install -m 644 deploy/incus-audits-agent.service deploy/incus-audits-{storage-meta,remote-backup}.{service,timer} "$base/deploy/"
    fi
fi
cd "$base"
if [[ $mode != controller ]]; then
    install -d -m 700 "$conf/sampler"
    printf 'IA_INCUS_SOCKET=%s\n' "$IA_INCUS_SOCKET" > "$conf/agent-socket.env"
    # Both sampler modes use the same host worker. Installing units does not arm it.
    install -m 644 deploy/incus-audits-remote-backup.{service,timer} /etc/systemd/system/
    if [[ $mode == native ]]; then
        install -m 644 deploy/incus-audits-agent.service /etc/systemd/system/
        systemctl daemon-reload
    else
        # Docker sees only one aggregate metadata file in its existing read-only config mount.
        # A bounded host one-shot never mounts or reads raw log contents from the Agent.
        install -d -m 700 "$conf/sampler/storage-meta"
        install -m 644 deploy/incus-audits-storage-meta.{service,timer} /etc/systemd/system/
        systemctl daemon-reload
        if [[ ! -e $conf/storage-meta-disabled ]]; then
            if ! systemctl enable --now incus-audits-storage-meta.timer; then
                echo '日志容量元数据定时器未启动，Agent 仍可运行。' >&2
            elif ! systemctl start incus-audits-storage-meta.service; then
                echo '首次日志容量统计未完成，Agent 将显示缺测并等待下一次采样。' >&2
            fi
        fi
        docker compose -f compose.agent.yaml build agent
    fi
    bash deploy/iaudit probe-install "$mode"
    if [[ ! -f $conf/sampler/agent.json ]]; then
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
printf '%s\n' "$mode" > "$conf/mode"
install -m 755 deploy/iaudit /usr/local/bin/iaudit
if [[ $mode == native ]]; then
    systemctl enable incus-audits-agent.service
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
    echo "访问 https://$(sed -n 's/^AUDIT_DOMAIN=//p' "$conf/compose.env") · 首次签发需要 DNS 和公网端口正常。"
fi
echo '安装完成。输入 sudo iaudit 查看维护菜单。'
