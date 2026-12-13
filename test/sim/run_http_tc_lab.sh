#!/bin/bash
# HNC 的无网卡 QEMU 来宾专用。真实内核和 HTTP 服务，隔离的 veth 对端。
# 禁止在手机、宿主或共享主机上执行。需要在 initramfs 启动参数中显式选择。
set -euo pipefail
if ! grep -qw 'rdinit=/init' /proc/cmdline || ! grep -qw 'hnc_tc_lab=1' /proc/cmdline ||
   [[ ! -x /lab.test || ! -d /src/bin ]]; then
    echo 'SKIP: requires the HNC tc_lab QEMU initramfs' >&2
    exit 77
fi
if [[ "$#" == 0 ]]; then
    exec unshare -mn --fork /bin/bash "$0" guest
fi
[[ "$1" == guest && "$(readlink /proc/self/ns/net)" != "$(readlink /proc/1/ns/net)" ]]
mount --make-rprivate /
# sysfs 也必须绑定新建的网络命名空间，避免在旧命名空间读取接口代次。
mount -t sysfs sysfs /sys
export HNC_DIR=/data/local/hnc
mount -t tmpfs -o mode=0700,size=64m tmpfs "$HNC_DIR"
mkdir -p "$HNC_DIR"/{bin,data,run,logs}
cp /src/bin/*.sh /src/bin/hnc_json "$HNC_DIR/bin/"
chmod 0755 "$HNC_DIR"/bin/*
echo ACTIVE:wlan2 > "$HNC_DIR/run/hnc_state"
echo wlan2 > "$HNC_DIR/run/iface.cache"
echo wlan2 > "$HNC_DIR/run/active_iface"
echo '{"ifb_supported":true,"tc_htb":true,"tc_netem":true,"uplink_supported":true,"uplink_mode":"ifb_htb","tc_fq_codel_supported":true,"tc_cake_supported":true}' > "$HNC_DIR/run/capabilities.json"
echo '{"auth_required":true,"remote_enabled":false,"devices":{"02:5a:00:00:00:05":{"mark_id":5,"ip":"192.168.43.5"}},"blacklist":[]}' > "$HNC_DIR/data/rules.json"
echo '{"02:5a:00:00:00:05":{"mac":"02:5a:00:00:00:05","ip":"192.168.43.5","iface":"wlan2","online":true}}' > "$HNC_DIR/data/devices.json"
ip link set lo up
ip netns add peer
ip link add wlan2 type veth peer name eth0 netns peer
ip netns exec peer ip link set eth0 address 02:5a:00:00:00:05
ip netns exec peer ip addr add 192.168.43.5/24 dev eth0
ip netns exec peer ip link set lo up
ip netns exec peer ip link set eth0 up
ip addr add 192.168.43.1/24 dev wlan2
ip link set wlan2 up
ping -q -c 1 192.168.43.5
dump_on_exit() {
    rc=$?
    set +e
    if [[ $rc != 0 ]]; then
        for dev in wlan2 ifb0; do
            tc -s class show dev "$dev"
            tc filter show dev "$dev" parent 1:
            tc -s qdisc show dev "$dev"
        done
        tc filter show dev wlan2 ingress
        ls -l "$HNC_DIR/run"
        cat "$HNC_DIR/data/rules.json"
        for log in "$HNC_DIR"/logs/*.log; do echo "$log"; tail -18 "$log"; done
    fi
    ip netns del peer
    exit "$rc"
}
trap dump_on_exit EXIT
sh "$HNC_DIR/bin/tc_manager.sh" init wlan2
sh "$HNC_DIR/bin/iptables_manager.sh" init wlan2
export HNC_HTTP_LAB=1
/lab.test -test.v -test.run '^TestHTTPTCKernel$' -test.timeout 5m
sh "$HNC_DIR/bin/tc_manager.sh" cleanup wlan2
sh "$HNC_DIR/bin/tc_manager.sh" cleanup wlan2
if tc qdisc show dev wlan2 | grep -q 'htb 1:'; then echo 'HTB root survived cleanup'; exit 1; fi
if ip link show dev ifb0 >/dev/null 2>&1; then echo 'owned IFB survived cleanup'; exit 1; fi
echo 'HTTP_TC_LAB_OK=1'
