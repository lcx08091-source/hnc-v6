#!/bin/sh
# 仅用于独占的 QEMU initramfs，无外接网卡、宿主盘和已有 HNC 数据。
# /idle-mode 由来宾镜像提供。六小时模式不跳时钟，不代替 Android 实机功耗测试。
set -eu
root=/data/local/hnc
if ! grep -qw 'rdinit=/init' /proc/cmdline || ! grep -qw 'hnc_idle_lab=1' /proc/cmdline ||
    [ ! -x /wd.test ] || [ ! -f /idle-mode ] || [ -L "$root" ] ||
    [ ! -d "$root" ] || [ ! -r "$root" ] || [ ! -x "$root" ]; then
    echo 'SKIP: requires a fresh, isolated HNC watchdog initramfs' >&2
    exit 77
fi
# 空目录的通配符会保留原文。单独检查断链和隐藏文件，避免把已有数据当成空目录。
for entry in "$root"/* "$root"/.[!.]* "$root"/..?*; do
    if [ -e "$entry" ] || [ -L "$entry" ]; then
        echo 'SKIP: requires an empty HNC directory' >&2
        exit 77
    fi
done
mode=$(cat /idle-mode)
case "$mode" in
    pilot) timeout=5m ;;
    six) timeout=385m ;;
    *) echo 'Expected pilot or six' >&2; exit 64 ;;
esac

listed=$(/wd.test -test.list '^TestIdleMaintenance620$')
printf '%s\n' "$listed" | grep -Fx TestIdleMaintenance620
ip netns add idle620
trap 'ip netns del idle620' EXIT
ip netns exec idle620 ip link set lo up
ip netns exec idle620 ip -br link show
HNC_IDLE_LAB="$mode" ip netns exec idle620 /wd.test \
    -test.run '^TestIdleMaintenance620$' -test.v -test.timeout="$timeout" -test.count=1
echo "WATCHDOG_CLOCK_OK $mode"
