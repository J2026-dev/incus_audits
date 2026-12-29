#!/usr/bin/env bash
set -euo pipefail
umask 077
[[ $EUID == 0 ]] || { echo '请使用 sudo 执行安装。' >&2; exit 1; }
base=/opt/incus-audits
conf=/etc/incus-audits
src=$(cd -- "$(dirname -- "$0")/.." && pwd -P)
cd "$src"
upgrade=no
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
    [[ -S /var/lib/incus/unix.socket ]] || { echo '缺少本地 Incus socket，请确认在宿主机执行'; exit 1; }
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
    echo '权限提示：Incus 管理 socket 具备宿主机管理权限，程序只使用 GET。请仅运行可信代码。'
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
need_docker() {
    if ! command -v docker >/dev/null; then
        echo '安装 Docker 可能改变网络转发规则，请勿在未评估影响的业务机上继续。'
        read -rp '安装 Docker Engine、Buildx、Compose 插件并启动服务？[y/N] ' accept
        [[ $accept == y ]] || exit 1
        source /etc/os-release
        case $ID in ubuntu|debian) ;; *) echo '请先安装 Docker Engine 和 Compose v2'; exit 1;; esac
        apt-get update
        apt-get install -y ca-certificates curl
        install -d -m 0755 /etc/apt/keyrings
        curl -fsSL "https://download.docker.com/linux/$ID/gpg" -o /etc/apt/keyrings/incusaudits-docker.asc
        chmod 0644 /etc/apt/keyrings/incusaudits-docker.asc
        printf 'deb [arch=%s signed-by=/etc/apt/keyrings/incusaudits-docker.asc] https://download.docker.com/linux/%s %s stable\n' "$(dpkg --print-architecture)" "$ID" "${UBUNTU_CODENAME:-$VERSION_CODENAME}" >/etc/apt/sources.list.d/incusaudits-docker.list
        chmod 644 /etc/apt/sources.list.d/incusaudits-docker.list
        apt-get update
        apt-get install -y --no-remove docker-ce docker-ce-cli containerd.io docker-buildx-plugin docker-compose-plugin
        systemctl enable --now docker
    fi
    docker info >/dev/null
    docker compose version >/dev/null || { echo '缺少 Docker Compose v2 插件。'; exit 1; }
}
if ! command -v python3 >/dev/null; then
    read -rp '安装向导需要 Python 3，是否通过 apt 安装？[y/N] ' accept
    [[ $accept == y ]] || exit 1
    apt-get update && apt-get install -y python3 ca-certificates
fi
python3 -c 'import sys;assert sys.version_info >= (3,10), "Python >= 3.10 required"'
[[ $mode == native ]] || need_docker
install -d -m 700 "$conf"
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
    if [[ $upgrade == no ]]; then python3 -B deploy/wizard.py "$conf"; fi
fi
if [[ $src == /opt/incus-audits-src && -d $src/.git && $(stat -c %u "$src") == 0 && $(stat -c %u "$src/.git") == 0 ]] && ! find "$src" -maxdepth 0 -perm /022 | grep -q .; then
    printf '%s\n' "$src" > "$conf/source"
fi
if [[ $src != "$base" ]]; then
    install -d -m 755 "$base" "$base/deploy"
    install -m 755 install.sh "$base/"
    install -m 755 deploy/{install.sh,iaudit} "$base/deploy/"
    install -m 644 deploy/{wizard.py,Dockerfile,agent.Dockerfile} "$base/deploy/"
    install -m 644 .dockerignore compose*.yaml "$base/"
    if [[ $mode == controller ]]; then
        install -d -m 755 "$base/audit" "$base/frontend"
        install -m 644 controller.py "$base/"
        install -m 644 audit/*.py "$base/audit/"
        install -m 644 frontend/{index.html,style.css,app.js,api.js} "$base/frontend/"
        install -m 644 deploy/{Caddyfile,init-db.sh} "$base/deploy/"
    else
        install -m 644 agent.py "$base/"
        install -m 644 deploy/incus-audits-agent.service "$base/deploy/"
    fi
fi
cd "$base"
if [[ $mode != controller ]]; then
    install -d -m 700 "$conf/sampler"
    if [[ $mode == native ]]; then
        install -m 644 deploy/incus-audits-agent.service /etc/systemd/system/
        systemctl daemon-reload
    else
        docker compose -f compose.agent.yaml build agent
    fi
    bash deploy/iaudit probe-install "$mode"
    if [[ ! -f $conf/sampler/agent.json ]]; then
        url=${2:-}
        [[ -n $url ]] || read -rp '主控地址（https://域名）: ' url
        python3 -B agent.py --config "$conf/sampler/agent.json" --pair "$url"
    else
        echo '保留已配对的主控地址及令牌。'
    fi
fi
printf '%s\n' "$mode" > "$conf/mode"
install -m 755 deploy/iaudit /usr/local/bin/iaudit
if [[ $mode == native ]]; then
    systemctl enable incus-audits-agent.service
    systemctl restart incus-audits-agent.service
else
    /usr/local/bin/iaudit up
fi
/usr/local/bin/iaudit status
if [[ $mode == controller ]]; then
    echo "访问 https://$(sed -n 's/^AUDIT_DOMAIN=//p' "$conf/compose.env") · 首次签发需要 DNS 和公网端口正常。"
fi
echo '安装完成。输入 sudo iaudit 查看维护菜单。'
