#!/usr/bin/env bash
# No actual package, network or service operations. Run from the checkout root.
set -euo pipefail
source deploy/prerequisites.sh
load_os() { ID=debian; }
python_ready() { [[ $python == yes ]]; }
ca_ready() { [[ $ca == yes ]]; }
flock_ready() { [[ $flock == yes ]]; }
new_incus_host() { return 0; }
protect_forwarding() { changes+=protect; }
docker_repo() { changes+=repo; }
dpkg-query() { echo "$distro"; }
curl() { exit 9; }
systemctl() {
    if [[ $1 == cat ]]; then [[ $engine_present == yes ]]; return; fi
    [[ $* == 'enable --now docker' ]]
    running=yes; changes+=start
}
docker() {
    case $* in
        info) [[ $running == yes ]];;
        'compose version') [[ $plugin == yes ]];;
        'compose up --help') echo '  --wait-timeout int';;
        'buildx version') [[ $builder == yes ]];;
        *) exit 9;;
    esac
}
apt-get() {
    if [[ $1 == update ]]; then changes+=refresh; return; fi
    [[ $* == 'install -y --no-remove --no-install-recommends '* ]]
    shift 4
    for pkg in "$@"; do
        changes+="/$pkg"
        case $pkg in
            python3) python=yes;; ca-certificates) ca=yes;; util-linux) flock=yes;;
            docker-compose*) plugin=yes;; docker-buildx*) builder=yes;;
            docker-ce) engine_present=yes;;
        esac
    done
}
check() {
    changes=''
    prepare_environment "$1" <<<'y'
    [[ $changes == "$2" ]] || { echo "Expected $2, got $changes"; exit 1; }
}
python=no ca=no flock=no running=no engine_present=no plugin=no builder=no distro=no
check native 'refresh/python3/ca-certificates/util-linux'
check controller 'repoprotectrefresh/docker-ce/docker-ce-cli/containerd.io/docker-compose-plugin/docker-buildx-pluginstart'
check docker ''
running=no
check controller 'start'
plugin=no
check docker 'reporefresh/docker-compose-plugin'
distro='install ok installed' builder=no plugin=no
check controller 'refresh/docker-compose/docker-buildx'
check native ''
echo 'Installer checks passed'
