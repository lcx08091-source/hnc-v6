#!/bin/sh
# Linux 开发机运行。仅创建匿名 netns，不接受宿主网卡、命名空间或脚本路径。
# 真实 HNC 识别和共享脚本，前后均要求客户端经过 NAT 到达独立上游。
set -eu
[ "$#" -eq 0 ] || exit 64
if command -v getprop >/dev/null 2>&1; then echo "禁止在手机上运行" >&2; exit 77; fi
for cmd in unshare nsenter mount readlink ip iptables iptables-save ping; do
    command -v "$cmd" >/dev/null || { echo "缺少 $cmd" >&2; exit 77; }
done
cd "$(dirname "$0")/../.."
outer=$(readlink /proc/self/ns/net)
set -- sh -se -- "$outer"
if [ "$(id -u)" -ne 0 ]; then set -- --user --map-root-user "$@"; fi
exec unshare --mount --net --pid --fork --kill-child --mount-proc --propagation private "$@" <<'LAB'
set -eu
export LC_ALL=C
base=$(readlink /proc/self/ns/net)
[ -n "$1" ] && [ -n "$base" ] && [ "$base" != "$1" ] &&
    [ "$(ip -o link | wc -l)" -eq 1 ] && [ -z "$(ip route show default)" ] ||
    { echo "隔离网关检查失败" >&2; exit 77; }
mount -t sysfs -o ro sysfs /sys
ip link set lo up

HNC_DIR=$(mktemp -d "$PWD/.verify-handoff.XXXXXXXX")
export HNC_DIR HNC="$HNC_DIR" HNC_SKIP_PATH_HARDENING=1
unset HNC_TEST_MODE HNC_PROC_ROOT HNC_SYS_NET HNC_HOTSPOT_FORWARD MOCK_LOG HNC_IPT HNC_IP6T
finish() {
    if [ "$?" != 0 ]; then
        cat "$HNC_DIR"/logs/*.log 2>/dev/null || true
        iptables-save -c >&2 || true
    fi
    rm -rf "$HNC_DIR"
}
trap finish EXIT
mkdir -p "$HNC_DIR/data" "$HNC_DIR/run" "$HNC_DIR/logs"
cp -a bin "$HNC_DIR/bin"
echo '{"version":1,"hotspot_iface":"ap0"}' > "$HNC_DIR/data/rules.json"

# 私有 PID 命名空间结束时连同两个短时子进程一起销毁。不要建立全局名称。
unshare --net sleep 60 & cli=$!
unshare --net sleep 60 & srv=$!
for peer in "$cli" "$srv"; do
    n=0
    while [ "$(readlink "/proc/$peer/ns/net")" = "$base" ] && [ "$n" -lt 100 ]; do
        sleep 0.01; n=$((n+1))
    done
    ns=$(readlink "/proc/$peer/ns/net")
    [ -n "$ns" ] && [ "$ns" != "$base" ] && [ "$ns" != "$1" ] || exit 77
done
client=$(readlink "/proc/$cli/ns/net")
server=$(readlink "/proc/$srv/ns/net")
[ "$client" != "$server" ] || exit 77
echo "gateway $base, client $client, upstream $server"
ip link add ap0 type veth peer name down0
ip link add rmnet0 type veth peer name up0
ip link set down0 netns "$cli"
ip link set up0 netns "$srv"
ip addr add 192.168.47.1/24 dev ap0
ip addr add 10.211.6.2/24 dev rmnet0
ip link set ap0 up
ip link set rmnet0 up
nsenter -t "$cli" -n ip addr add 192.168.47.2/24 dev down0
nsenter -t "$cli" -n ip link set down0 up
nsenter -t "$srv" -n ip addr add 10.211.6.1/24 dev up0
nsenter -t "$srv" -n ip link set up0 up
nsenter -t "$cli" -n ip route add 10.211.6.0/24 via 192.168.47.1
ip route add default via 10.211.6.1 dev rmnet0
echo 1 > /proc/sys/net/ipv4/ip_forward
sh "$HNC_DIR/bin/hnc_iface.sh" detect
cat "$HNC_DIR/run/iface_detect.json"
test "$(cat "$HNC_DIR/run/hotspot_iface")" = ap0
hs() { sh "$HNC_DIR/bin/hnc_hotspot_nat.sh" "$@"; }
verify_link() {
    result=$(nsenter -t "$cli" -n ping -n -q -c 5 -W 1 -i 0.15 10.211.6.1)
    printf '%s\n' "$result"
    printf '%s\n' "$result" | grep -q '5 packets transmitted, 5 received, 0% packet loss'
}
count_rules() {
    dump=$(iptables-save) || return 1
    printf '%s\n' "$dump" | awk '/hnc-hs-/ {n++} END{print 0+n}'
}
[ "$(count_rules)" = 0 ]
hs apply ap0 rmnet0
[ "$(count_rules)" = 3 ]
verify_link
owner=$(cat "$HNC_DIR/run/hotspot_nat.owner")
before=$(iptables-save | grep 'hnc-hs-')
hs handoff
[ "$owner" = "$(cat "$HNC_DIR/run/hotspot_nat.owner")" ]
[ "$before" = "$(iptables-save | grep 'hnc-hs-')" ]
verify_link
counts=$(iptables-save -c | grep 'hnc-hs-')
printf '%s\n' "$counts"
printf '%s\n' "$counts" | awk -F '[][]|:' '
    /-A FORWARD / && $2>=10 {f++}
    /-A POSTROUTING / && $2>=1 {nat++}
    END{if(f!=2 || nat!=1)exit 1}'
hs cleanup
[ "$(count_rules)" = 0 ]
[ ! -e "$HNC_DIR/run/hotspot_nat.owner" ]

# 同名同地址但 ifindex 改变的接口必须撤销旧共享，不能自动接管新接口。
hs apply ap0 rmnet0
[ "$(count_rules)" = 3 ]
old_index=$(cat /sys/class/net/ap0/ifindex)
ip link del ap0
ip link add ap0 type veth peer name newer0
ip addr add 192.168.47.1/24 dev ap0
ip link set newer0 up
ip link set ap0 up
[ "$old_index" != "$(cat /sys/class/net/ap0/ifindex)" ]
hs handoff
[ "$(count_rules)" = 0 ]
[ ! -e "$HNC_DIR/run/hotspot_nat.owner" ]
echo "PASS hotspot handoff and cleanup"
LAB
