#!/usr/bin/env bash
# 内部入口。缺少独立用户、进程或网络空间，或看到已有网卡时立即退出。
set -euo pipefail
if [[ $$ != 1 || $EUID != 0 || $# != 5 || ! $1 =~ ^net:\[[0-9]+\]$ ||
      ! $2 =~ ^pid:\[[0-9]+\]$ || $(readlink /proc/self/ns/net) == "$1" ||
      $(readlink /proc/self/ns/pid) == "$2" || $(ip -o link | wc -l) != 1 ]]; then
    echo '独立命名空间检查失败' >&2
    exit 77
fi
awk '$1==0 && $2>0 && $3==1 {ok=1} END {exit !(ok && NR==1)}' /proc/self/uid_map
mount -t sysfs -o ro sysfs /sys
[[ $(ls /sys/class/net) == lo ]]
out=$3
native=$4
suite=$5
version=$(sed -n 's/^version=//p' module.prop)
code=$(sed -n 's/^versionCode=//p' module.prop)
[[ $version =~ ^v[0-9a-z.-]+$ && $code =~ ^[0-9]+$ ]]
export GOPROXY=off GOTOOLCHAIN=local GOTELEMETRY=off
build_go() {
    go build -trimpath -mod=readonly -buildvcs=false -ldflags="-X main.$1=$version -X main.versionCode=$code" \
        -o "$native/$2" "$3"
}
(cd daemon/hnc_httpd && build_go version hnc_httpd .)
(cd src/dpid && build_go moduleVersion hnc_dpid ./cmd/dpid &&
    build_go moduleVersion hnc_watchdog ./cmd/hnc_watchdog)
HNC_HOST_OUT="$native" sh ./src/launcher/build.sh host
cflags=(-O2 -std=c11 -Wall -Wextra -Wsign-compare -Wcast-align -Werror -D_GNU_SOURCE
        -D_FILE_OFFSET_BITS=64 -fPIE -pie "-DHNC_VERSION=\"$version\"")
gcc "${cflags[@]}" -o "$native/hnc_tc_ingress" daemon/tc_netlink/hnc_tc_ingress.c
(cd daemon/hotspotd
 gcc "${cflags[@]}" -o "$native/hnc_ipc" tools/hnc_ipc.c
 # 使用真实的无硬件卸载适配器，Linux veth 无手机 IPA。
 gcc "${cflags[@]}" -Wno-unused-parameter -pthread -o "$native/hotspotd" \
    hotspotd.c hnc_helpers.c platform.c scheduler.c upstream.c \
    offload/{adapter,adapter_null,adapter_bpf,quota_journal}.c)
(cd "$native" && sha256sum -- *) > "$out/native.sha256"
extra=()
if [[ -n ${HNC_LAB_USR:-} ]]; then
    extra+=(--ro-bind "$HNC_LAB_USR" /deps
            --setenv LD_LIBRARY_PATH "/deps/lib/$(gcc -print-multiarch)")
fi
if [[ $suite == layout || $suite == ui || $suite == steady || $suite == full ]]; then
    extra+=(--ro-bind "$(realpath "$(command -v node)")" /tool/node
            --ro-bind "${NODE_PATH:?需要指向含 playwright 的 node_modules 目录}" /tool/node_modules
            --ro-bind "${PLAYWRIGHT_BROWSERS_PATH:?需要本地 Chromium 缓存}" /browsers
            --setenv NODE_PATH /tool/node_modules --setenv PLAYWRIGHT_BROWSERS_PATH /browsers
            --setenv FONTCONFIG_FILE /lab/fonts.conf)
fi
exec bwrap --die-with-parent --cap-add CAP_NET_ADMIN --cap-add CAP_NET_RAW --cap-add CAP_SYS_ADMIN \
    --ro-bind /usr /usr --ro-bind /etc/alternatives /etc/alternatives \
    --ro-bind /etc/fonts /etc/fonts --ro-bind /etc/ssl/openssl.cnf /etc/ssl/openssl.cnf \
    --symlink usr/bin /bin --symlink usr/sbin /sbin --symlink usr/lib /lib --symlink usr/lib64 /lib64 \
    --dev /dev --bind /proc /proc --ro-bind /sys /sys --dir /run --dir /var --symlink /run /var/run \
    --tmpfs /data --tmpfs /tmp --symlink /usr/bin /system/bin --symlink /usr/sbin /system/xbin \
    --ro-bind "$PWD/bin" /src/bin --ro-bind "$PWD/module.prop" /src/module.prop \
    --ro-bind "$PWD/data" /src/data --ro-bind "$PWD/webroot" /src/webroot \
    --ro-bind "$native" /native --ro-bind "$PWD/tools/netns" /lab --bind "$out" /out \
    --clearenv --setenv PATH /tool:/usr/sbin:/usr/bin:/bin:/sbin:/deps/bin \
    --setenv HOME /tmp --setenv LANG C.UTF-8 --setenv HNC_DIR /data/local/hnc \
    --setenv HNC_PROBE_IFACE wlan2 --setenv OUTER_NET "$1" --setenv OUTER_PID "$2" \
    "${extra[@]}" -- /usr/bin/python3 -u -B /lab/run.py "$suite"
