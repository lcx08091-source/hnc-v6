#!/bin/bash
# 仅用于无外接网卡的 HNC QEMU 来宾。用 hnc_kernel_vm 构建 /lab.test，
# 在来宾内执行 HNC_CONNTRACK_LAB=udp bash /src/test/sim/run_conntrack_lab.sh。
set -euo pipefail
refuse_guest() {
    echo '拒绝执行：需要专用的 HNC QEMU 来宾和独立网络命名空间' >&2
    exit 77
}
[[ ${HNC_CONNTRACK_LAB:-} == udp && -x /lab.test && -f /init && $EUID == 0 ]] || refuse_guest
boot=" $(cat /proc/cmdline) "
[[ $boot == *' rdinit=/init '* && $boot == *' hnc_tc_lab=1 '* ]] || refuse_guest
for link in /sys/class/net/*; do
    [[ ! -e "$link/device" ]] || refuse_guest
done
if (( $# == 0 )); then
    exec /bin/unshare -n /bin/bash "$0" isolated
fi
outer=$(readlink /proc/1/ns/net) || refuse_guest
inner=$(readlink /proc/self/ns/net) || refuse_guest
[[ $# == 1 && $1 == isolated && -n $outer && -n $inner && $outer != "$inner" ]] || refuse_guest

# 仅启用新命名空间的回环。不同的本地源、目的地址可检出方向反转。
ip link set lo up
ip addr add 192.0.2.11/32 dev lo
ip addr add 192.0.2.22/32 dev lo
ip -6 addr add 2001:db8:620::11/128 dev lo nodad
ip -6 addr add 2001:db8:620::22/128 dev lo nodad
# 部分内核按需注册连接跟踪。无目标的匹配规则仅记数，命名空间退出后一起销毁。
for tool in iptables ip6tables; do
    "$tool" -A OUTPUT -o lo -p udp -m conntrack --ctstate NEW,ESTABLISHED
done
for setting in nf_conntrack_udp_timeout nf_conntrack_udp_timeout_stream; do
    path=/proc/sys/net/netfilter/$setting
    echo 8 > "$path"
    [[ $(cat "$path") == 8 ]]
done
echo "CT_VM_KERNEL=$(uname -r) netns=$inner"
if ! result=$(/lab.test -test.v -test.run '^TestConntrackKernel620$' -test.timeout 90s 2>&1); then
    printf '%s\n' "$result" >&2
    exit 1
fi
printf '%s\n' "$result"
[[ $result == *'--- PASS: TestConntrackKernel620 ('* ]]
echo 'CONNTRACK_LAB_OK=1'
