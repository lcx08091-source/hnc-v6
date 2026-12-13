#!/bin/bash
# Linux 开发机专用。自动建临时网络命名空间，退出销毁，不修改宿主规则。
# 用法见 ./daemon/tc_netlink/README.md。来宾可传入本地预编译的测试程序。
set -euo pipefail
for cmd in unshare ip tc; do command -v "$cmd" >/dev/null || { echo "缺少 $cmd"; exit 77; }; done
if command -v getprop >/dev/null; then echo "禁止在手机上运行"; exit 77; fi
bin=${1:-}
if [ -z "$bin" ]; then
    tmp=$(mktemp -d)
    trap 'rm -rf "$tmp"' EXIT
    bin=$tmp/hnc_tc_ingress
    "${CC:-cc}" -std=c11 -O2 -Wall -Wextra -Werror -o "$bin" "$(dirname "$0")/../../daemon/tc_netlink/hnc_tc_ingress.c"
fi
test -x "$bin"
# 必须实际完成 unshare 才执行包含网络命令的子脚本。
unshare -n bash -euo pipefail -s -- "$bin" <<'NETNS'
bin=$1
ip link add dev hnc_s0 type dummy
ip link add dev ifb0 type ifb
ip link add dev ifb1 type ifb
for d in hnc_s0 ifb0 ifb1; do ip link set dev "$d" up; done
tc qdisc add dev hnc_s0 clsact
list() { tc filter show dev hnc_s0 ingress; }
expect() {
    local want=$1 rc=0
    shift
    "$bin" "$@" || rc=$?
    if [ "$rc" != "$want" ]; then
        echo "退出码 $rc，预期 $want，命令 $*"
        list
        exit 1
    fi
}
tc filter add dev hnc_s0 ingress pref 2 protocol all matchall action mirred egress redirect dev ifb1
tc filter add dev hnc_s0 ingress pref 301 protocol ipv6 matchall action pass
tc filter add dev hnc_s0 ingress pref 404 protocol ip u32 match ip src 192.168.43.99/32 action pass
initial=$(list)
expect 3 hnc_s0 ifb0 2
expect 3 del hnc_s0 2
expect 3 police hnc_s0 3mbit 404 ip 192.168.43.5
expect 3 police-del hnc_s0 404 ip
expect 0 hnc_s0 ifb0 3
expect 0 hnc_s0 ifb0 3
expect 3 hnc_s0 ifb1 3
expect 3 police-del hnc_s0 3 all
list | grep 'ifb0'
expect 0 del hnc_s0 3
expect 0 del hnc_s0 3
expect 3 police hnc_s0 2mbit 300 dual
if list | grep -qw '300'; then echo "残留 IPv4 限制";exit 1;fi
expect 3 police-del hnc_s0 301 ipv6
# 若首条 IPv4 规则已经存在，第二条失败后仍需保留原规则。
expect 0 police hnc_s0 2mbit 300 ip
expect 3 police hnc_s0 2mbit 300 dual
list | grep 'pref 300 .* handle '
expect 0 police-del hnc_s0 300 ip
expect 0 police hnc_s0 64kbit 400 ip 192.168.43.5
expect 0 police hnc_s0 64kbit 400 ip 192.168.43.5
expect 3 police hnc_s0 64kbit 400 ip 192.168.43.6
expect 3 police hnc_s0 99kbit 400 ip 192.168.43.5
[ "$(list | grep -c 'police .*rate')" = 1 ]
expect 0 police-del hnc_s0 400 ip
expect 0 police hnc_s0 3mbit 405 ipv6 2001:db8::5
expect 0 police-del hnc_s0 405 ipv6
expect 0 police hnc_s0 2mbit 500 dual
expect 0 police-del hnc_s0 500 dual
expect 4 police hnc_s0 3mbit 65535 dual
expect 4 police hnc_s0 18446744074gbit 555 ip
expect 4 police hnc_s0 63kbit 555 ip
expect 4 police hnc_s0 1mbit 555 ip 2001:db8::5
# u32 可留下空哈希表和无动作的协议头，其他有效规则及外部条目必须一致。
final=$(list | grep -Ev 'pref (400|405) u32 chain 0 (fh [a-f0-9]+: ht divisor 1 )?$')
if [ "$initial" != "$final" ]; then
    printf '初始规则\n%s\n最终规则\n%s\n' "$initial" "$final"
    exit 1
fi
echo 'PASS ingress ownership, dual rollback, duplicate requests and boundary values'
NETNS
