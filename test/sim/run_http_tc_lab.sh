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
# 只有能力列表为夹具，必须绑定本次启动时刻与当前接口。队列和生效结果仍实测。
printf '{"schema":2,"probe_complete":true,"qdisc_probe":"complete","generated_at":%s,"probe_iface":"wlan2","probe_ifindex":%s,"ifb_supported":true,"tc_htb":true,"tc_netem":true,"uplink_supported":true,"uplink_mode":"ifb_htb","tc_fq_codel_supported":true,"tc_cake_supported":true}\n' \
    "$(date +%s)" "$(cat /sys/class/net/wlan2/ifindex)" > "$HNC_DIR/run/capabilities.json"
ping -q -c 1 192.168.43.5
if [[ ${HNC_EXPRESS_LAB:-} == clients ]]; then
    # 第二个 MAC 通过同一对 veth 抵达 wlan2，地址和 TCP 协议栈各自独立。
    modprobe macvlan
    ip netns add peer2
    ip -n peer link add link eth0 name eth1 address 02:5a:00:00:00:06 type macvlan mode bridge
    ip -n peer link set eth1 netns peer2
    ip -n peer2 link set lo up
    ip -n peer2 addr add 192.168.43.6/24 dev eth1
    ip -n peer2 link set eth1 up
    ip -n peer2 route add 198.51.100.0/24 via 192.168.43.1
    ping -q -c 1 192.168.43.6
    echo '{"auth_required":true,"remote_enabled":false,"devices":{"02:5a:00:00:00:05":{"mark_id":5,"ip":"192.168.43.5"},"02:5a:00:00:00:06":{"mark_id":6,"ip":"192.168.43.6"}},"blacklist":[]}' > "$HNC_DIR/data/rules.json"
    echo '{"02:5a:00:00:00:05":{"mac":"02:5a:00:00:00:05","ip":"192.168.43.5","iface":"wlan2","online":true},"02:5a:00:00:00:06":{"mac":"02:5a:00:00:00:06","ip":"192.168.43.6","iface":"wlan2","online":true}}' > "$HNC_DIR/data/devices.json"
fi
# 第二个网络空间代替上游。由测试拓扑开启路由，允许检查 init/cleanup 不越权改全局开关。
ip netns add upstream
ip link add cell0 type veth peer name remote0 netns upstream
ip addr add 198.51.100.1/24 dev cell0
ip link set cell0 up
ip netns exec upstream ip link set lo up
ip netns exec upstream ip link set remote0 up
ip netns exec upstream ip addr add 198.51.100.2/24 dev remote0
ip netns exec upstream ip route add 192.168.43.0/24 via 198.51.100.1
ip netns exec peer ip route add 198.51.100.0/24 via 192.168.43.1
ip -6 addr add 2001:db8:1::1/64 dev wlan2 nodad
ip -6 addr add 2001:db8:2::1/64 dev cell0 nodad
ip netns exec peer ip -6 addr add 2001:db8:1::5/64 dev eth0 nodad
ip netns exec upstream ip -6 addr add 2001:db8:2::2/64 dev remote0 nodad
ip netns exec upstream ip -6 route add 2001:db8:1::/64 via 2001:db8:2::1
ip netns exec peer ip -6 route add 2001:db8:2::/64 via 2001:db8:1::1
echo 1 > /proc/sys/net/ipv4/ip_forward
echo 1 > /proc/sys/net/ipv6/conf/all/forwarding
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
        ip -6 neigh
        for cmd in iptables ip6tables; do "$cmd" -t mangle -S; "$cmd" -S; done
        ls -l "$HNC_DIR/run"
        cat "$HNC_DIR/data/rules.json"
        for log in "$HNC_DIR"/logs/*.log; do echo "$log"; tail -18 "$log"; done
    fi
    if [[ ${HNC_EXPRESS_LAB:-} == clients ]]; then ip netns del peer2; fi
    ip netns del peer
    ip netns del upstream
    exit "$rc"
}
trap dump_on_exit EXIT
sh "$HNC_DIR/bin/tc_manager.sh" init wlan2
for _ in 1 2; do
    sh "$HNC_DIR/bin/iptables_manager.sh" init wlan2
done
# 重复初始化不会产生重复入口，外部同前缀链绝不能被一起清掉。
for cmd in iptables ip6tables; do
    [[ $("$cmd" -t mangle -S | grep -Fxc -- '-A FORWARD -j HNC_MARK') == 1 ]]
    [[ $("$cmd" -S | grep -Fxc -- '-A FORWARD -j HNC_CTRL') == 1 ]]
    "$cmd" -N HNC_CTRL_FOREIGN
    "$cmd" -A FORWARD -j HNC_CTRL_FOREIGN
done
export HNC_HTTP_LAB=1
case "${HNC_EXPRESS_LAB:-}" in
    '') /lab.test -test.v -test.run '^TestHTTPTCKernel$' -test.timeout 7m ;;
    clients)
        /lab.test -test.v -test.run '^TestHTTPTCKernel$' -test.parallel=2 -test.timeout 7m | tee /tmp/clients.log
        grep -q '^--- PASS: TestHTTPTCKernel (' /tmp/clients.log
        grep -q 'CLIENTS_OK' /tmp/clients.log
        ;;
    sustained)
        /lab.test -test.v -test.run '^TestHTTPTCKernel$' -test.timeout 7m | tee /tmp/sustained.log
        grep -q '^--- PASS: TestHTTPTCKernel (' /tmp/sustained.log
        grep -q 'SUSTAINED_OK' /tmp/sustained.log
        ;;
    modes)
        /lab.test -test.v -test.run '^TestNetemCapabilityChange620$' -test.timeout 4m | tee /tmp/modes.log
        grep -q '^--- PASS: TestNetemCapabilityChange620 (' /tmp/modes.log
        sh "$HNC_DIR/bin/iptables_manager.sh" cleanup wlan2
        sh "$HNC_DIR/bin/iptables_manager.sh" cleanup wlan2
        ;;
    distribution)
        /lab.test -test.v -test.run '^TestHTTPTCKernel$' -test.timeout 7m | tee /tmp/distribution.log
        grep -q '^--- PASS: TestHTTPTCKernel (' /tmp/distribution.log
        grep -q 'loss down=' /tmp/distribution.log
        sh "$HNC_DIR/bin/iptables_manager.sh" cleanup wlan2
        sh "$HNC_DIR/bin/iptables_manager.sh" cleanup wlan2
        ;;
    ipv6)
        # 仅修改本次来宾 tmpfs 的副本。首次异步补装与独立写者争用，不能依赖它完成上行。
        ip -6 neigh replace 2001:db8:1::5 lladdr 02:5a:00:00:00:05 nud permanent dev wlan2
        mv "$HNC_DIR/bin/v6_sync.sh" "$HNC_DIR/bin/v6_sync.real"
        cat >"$HNC_DIR/bin/v6_sync.sh" <<'BUSY'
#!/bin/sh
real=$HNC_DIR/bin/v6_sync.real
if [ "$1" = sync_macs ] && [ "$2" = 02:5a:00:00:00:05 ] && mkdir "$HNC_DIR/run/ipv6_busy" 2>/dev/null; then
    . "$HNC_DIR/bin/tc_ownership.sh"
    tc_lock_enter ipv6_lab || exit 81
    trap 'tc_lock_release' EXIT
    ( unset HNC_TC_LOCK_HELD; exec sh "$real" "$@" )
    rc=$?
    tc_lock_verify && tc_lock_release || exit 82
    trap - EXIT
    echo "$rc" >"$HNC_DIR/run/ipv6_busy/rc"
    exit "$rc"
fi
exec sh "$real" "$@"
BUSY
        chmod 0755 "$HNC_DIR/bin/v6_sync.sh"
        /lab.test -test.v -test.run '^TestLimitIPv6Upload620$' -test.timeout 4m | tee /tmp/ipv6-lab.log
        grep -q '^--- PASS: TestLimitIPv6Upload620 (' /tmp/ipv6-lab.log
        if [[ -d $HNC_DIR/run/ipv6_busy ]]; then
            grep -qx 12 "$HNC_DIR/run/ipv6_busy/rc"
            echo 'IPV6_ASYNC_CONTENTION=12'
        fi
        sh "$HNC_DIR/bin/iptables_manager.sh" cleanup wlan2
        sh "$HNC_DIR/bin/iptables_manager.sh" cleanup wlan2
        ;;
    voice)
        # 使用单独的干净来宾，等待真实采样窗口与完整的 60 秒冷却。
        /lab.test -test.v -test.run '^TestExpressAutoKernel620$' -test.timeout 3m | tee /tmp/express-lab.log
        grep -q '^--- PASS: TestExpressAutoKernel620 (' /tmp/express-lab.log
        # 护航结束只撤回自己的打标。和完整 HTTP 场景不同，此处未调用 cleanup_rules。
        # 验证基础转发规则仍在，再由它们原来的所有者清理。
        for cmd in iptables ip6tables; do
            [[ $("$cmd" -t mangle -S | grep -Fxc -- '-A FORWARD -j HNC_MARK') == 1 ]]
            [[ $("$cmd" -S | grep -Fxc -- '-A FORWARD -j HNC_CTRL') == 1 ]]
        done
        sh "$HNC_DIR/bin/iptables_manager.sh" cleanup wlan2
        sh "$HNC_DIR/bin/iptables_manager.sh" cleanup wlan2
        ;;
    *) echo 'Unknown HNC_EXPRESS_LAB mode' >&2; exit 64 ;;
esac
sh "$HNC_DIR/bin/tc_manager.sh" cleanup wlan2
sh "$HNC_DIR/bin/tc_manager.sh" cleanup wlan2
if tc qdisc show dev wlan2 | grep -q 'htb 1:'; then echo 'HTB root survived cleanup'; exit 1; fi
if ip link show dev ifb0 >/dev/null 2>&1; then echo 'owned IFB survived cleanup'; exit 1; fi
for cmd in iptables ip6tables; do
    "$cmd" -S | grep -Fx -- '-A FORWARD -j HNC_CTRL_FOREIGN'
    if "$cmd" -S | grep -Fx -- '-A FORWARD -j HNC_CTRL'; then exit 1; fi
    if "$cmd" -t mangle -S | grep -Fx -- '-A FORWARD -j HNC_MARK'; then exit 1; fi
done
[[ $(cat /proc/sys/net/ipv4/ip_forward) == 1 && $(cat /proc/sys/net/ipv6/conf/all/forwarding) == 1 ]]
echo 'HTTP_TC_LAB_OK=1'
