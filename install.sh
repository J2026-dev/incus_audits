#!/usr/bin/env bash
set -euo pipefail

# A local checkout works offline. The single-file entry point also works via bash -c.
if [[ -n ${BASH_SOURCE[0]:-} ]]; then
    cd -- "$(dirname -- "${BASH_SOURCE[0]}")"
    exec bash deploy/install.sh "$@"
fi

[[ $EUID == 0 ]] || { echo '请以 root 身份启动安装向导。' >&2; exit 1; }
repo=https://github.com/J2026-dev/incus_audits.git
src=/opt/incus-audits-src
echo 'Incus Audits · 准备安装源'
deps=()
command -v git >/dev/null || deps+=(git)
[[ -s /etc/ssl/certs/ca-certificates.crt ]] || deps+=(ca-certificates)
if (( ${#deps[@]} )); then
    echo "正在安装：${deps[*]}"
    apt-get update
    DEBIAN_FRONTEND=noninteractive apt-get install -y --no-remove --no-install-recommends "${deps[@]}" </dev/null
fi
umask 022
if [[ ! -e $src ]]; then
    git clone -- "$repo" "$src"
elif [[ ! -d $src/.git || -L $src || -L $src/.git ]] ||
     [[ $(stat -c %u "$src") != 0 || $(stat -c %u "$src/.git") != 0 ]] ||
     find "$src" "$src/.git" -maxdepth 0 -perm /022 | grep -q . ||
     [[ $(git -C "$src" remote get-url origin) != "$repo" ]]; then
    echo "源码路径已占用或不可信，未覆盖：$src" >&2; exit 1
elif [[ ! -e /etc/incus-audits/mode ]]; then
    echo '重试安装，正在更新未完成安装的源码。'
    [[ -z $(git -C "$src" status --porcelain) && $(git -C "$src" branch --show-current) == main ]] || {
        echo '源码有本地修改或不在 main 分支，请手动检查。' >&2; exit 1;
    }
    git -C "$src" pull --ff-only origin main
else
    echo '复用现有项目源码。安装完成后可用 iaudit update 更新。'
fi
exec bash "$src/deploy/install.sh" "$@"
