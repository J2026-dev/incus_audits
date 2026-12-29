#!/usr/bin/env bash
# Sourced by deploy/install.sh after selecting and validating the installation mode.
python_ready() {
    python3 -c 'import ssl, sys; sys.exit(sys.version_info < (3, 10))' 2>/dev/null
}

compose_ready() {
    docker compose version >/dev/null 2>&1 &&
        docker compose up --help 2>/dev/null | grep -E -- '--wait-timeout([ =]|$)' >/dev/null
}

apt_refresh() {
    if [[ $apt_ready == no ]]; then
        apt-get update
        apt_ready=yes
    fi
}

apt_install() {
    apt_refresh
    DEBIAN_FRONTEND=noninteractive apt-get install -y --no-remove --no-install-recommends "$@" </dev/null
}

docker_repo() {
    local url="https://download.docker.com/linux/$ID" key=/etc/apt/keyrings/incusaudits-docker.asc
    local list=/etc/apt/sources.list.d/incusaudits-docker.list codename=${UBUNTU_CODENAME:-${VERSION_CODENAME:-}}
    # Reuse an existing CE repository, including a configured mirror.
    apt_refresh
    if [[ -n $(apt-cache madison docker-ce) ]]; then return; fi
    [[ -n $codename && ! -e $list ]] || { echo '请检查 Docker 软件源和发行版代号。' >&2; exit 1; }
    if [[ ! -d /etc/apt/keyrings ]]; then install -d -m 0755 /etc/apt/keyrings; fi
    curl -fsSL --retry 3 "$url/gpg" -o "$key.tmp"
    chmod 0644 "$key.tmp"
    mv -f "$key.tmp" "$key"
    printf 'deb [arch=%s signed-by=%s] %s %s stable\n' "$(dpkg --print-architecture)" "$key" "$url" "$codename" > "$list"
    chmod 0644 "$list"
    apt_ready=no
}

ca_ready() { [[ -s /etc/ssl/certs/ca-certificates.crt ]]; }
flock_ready() { command -v flock >/dev/null 2>&1; }
load_os() { source /etc/os-release; }
new_incus_host() { [[ ! -e /etc/docker/daemon.json && ( -S ${IA_INCUS_SOCKET:-/run/incus/unix.socket} || -S /var/lib/incus/unix.socket ) ]]; }

detect_incus_socket() {
    local conf=$1 saved='' path
    local -a candidates=()
    if [[ -s $conf/agent-socket.env ]]; then
        saved=$(sed -n 's/^IA_INCUS_SOCKET=//p' "$conf/agent-socket.env")
    fi
    if [[ -n ${INCUS_SOCKET:-} ]]; then
        candidates+=("$INCUS_SOCKET")
    elif [[ -n ${INCUS_DIR:-} ]]; then
        candidates+=("${INCUS_DIR%/}/unix.socket")
    elif [[ -n $saved && $saved != /run/incus/unix.socket && $saved != /var/lib/incus/unix.socket ]]; then
        candidates+=("$saved")
    else
        if [[ -n $saved ]]; then candidates+=("$saved"); fi
        candidates+=(/run/incus/unix.socket /var/lib/incus/unix.socket)
        while read -r path; do
            [[ -n $path ]] && candidates+=("$path")
        done < <(systemctl show incus.socket --property=Listen --value 2>/dev/null | sed -n 's/ (Stream)$//p')
    fi
    IA_INCUS_SOCKET=$(python3 -B agent.py --detect-socket "${candidates[@]}") || return 1
    export IA_INCUS_SOCKET
    echo "已验证本机 Incus 管理接口：$IA_INCUS_SOCKET"
}

protect_forwarding() {
    # Docker's post-install hook can start the daemon before apt returns.
    if [[ ! -d /etc/docker ]]; then install -d -m 0755 /etc/docker; fi
    (set -C; echo '{"ip-forward-no-drop":true}' > /etc/docker/daemon.json)
}

prepare_environment() {
    local mode=$1 apt_ready=no accept start=no engine=no protect=no ce=no
    local -a packages=() docker_packages=()
    echo "环境检查 · $mode"
    python_ready || packages+=(python3)
    ca_ready || packages+=(ca-certificates)
    if [[ $mode != controller ]]; then flock_ready || packages+=(util-linux); fi
    if [[ $mode != native ]]; then
        if ! docker info >/dev/null 2>&1; then
            start=yes
            if ! command -v docker >/dev/null || ! systemctl cat docker.service >/dev/null 2>&1; then
                engine=yes
                new_incus_host && protect=yes
            fi
        fi
        if dpkg-query -W -f='${Status}' docker.io 2>/dev/null | grep -qx 'install ok installed'; then
            # Never switch an existing distro engine to CE just to add a plugin.
            if [[ $engine == yes ]]; then docker_packages+=(docker.io); fi
            if ! compose_ready; then
                load_os
                if [[ $ID == ubuntu ]]; then docker_packages+=(docker-compose-v2); else docker_packages+=(docker-compose); fi
            fi
            docker buildx version >/dev/null 2>&1 || docker_packages+=(docker-buildx)
        else
            ce=yes
            if [[ $engine == yes ]]; then docker_packages+=(docker-ce docker-ce-cli containerd.io); fi
            compose_ready || docker_packages+=(docker-compose-plugin)
            docker buildx version >/dev/null 2>&1 || docker_packages+=(docker-buildx-plugin)
            if (( ${#docker_packages[@]} )); then command -v curl >/dev/null || packages+=(curl); fi
        fi
    fi
    if (( ${#packages[@]} + ${#docker_packages[@]} )); then
        load_os
        case $ID in debian|ubuntu) ;; *) echo '自动安装依赖仅支持 Debian / Ubuntu，请先手动补齐。' >&2; exit 1;; esac
        echo "将通过 APT 补齐所需软件，不卸载冲突包：${packages[*]} ${docker_packages[*]}"
    fi
    if [[ $start == yes ]]; then
        echo '将启动 Docker 并设置开机自启，可能影响宿主机网络转发。'
        if [[ $protect == yes ]]; then
            echo '检测到 Incus，首次安装将设置 Docker ip-forward-no-drop，保留原有转发策略。'
        fi
    fi
    if (( ${#packages[@]} + ${#docker_packages[@]} )) || [[ $start == yes ]]; then
        read -rp '继续准备以上环境？[Y/n] ' accept
        case $accept in ''|y|Y|yes|YES) ;; *) echo '已取消环境准备。'; exit 1;; esac
    fi
    if (( ${#packages[@]} )); then apt_install "${packages[@]}"; fi
    python_ready || { echo '需要 Python 3.10+ 及 SSL 支持，请检查系统版本与 PATH。' >&2; exit 1; }
    ca_ready || { echo '系统 CA 证书不可用。' >&2; exit 1; }
    if [[ $mode != controller ]]; then flock_ready || { echo '需要 util-linux 中的 flock。' >&2; exit 1; }; fi
    if [[ $mode == native ]]; then echo '原生环境就绪，不需要 Docker。'; return; fi
    if (( ${#docker_packages[@]} )); then
        if [[ $ce == yes ]]; then docker_repo; fi
        if [[ $protect == yes ]]; then protect_forwarding; fi
        apt_install "${docker_packages[@]}"
    fi
    if [[ $start == yes ]]; then systemctl enable --now docker; fi
    docker info >/dev/null || { echo 'Docker 服务不可用，请检查 systemctl status docker。' >&2; exit 1; }
    compose_ready || { echo '需要支持 up --wait-timeout 的 Docker Compose 插件，请检查软件源或旧插件。' >&2; exit 1; }
    docker buildx version
    docker compose version
    echo 'Docker 环境就绪。'
}
