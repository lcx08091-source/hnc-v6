#!/bin/sh
# 实际 Linux HTB 读回与同锁补偿。只在新建的用户、挂载、PID、网络命名空间运行。
set -eu
cd "$(dirname "$0")/../../.."
if [ "$#" = 0 ] && [ -n "${HNC_HOST_NET:-}" ] && [ "$(readlink /proc/self/ns/net)" != "$HNC_HOST_NET" ]; then
    set -- "$HNC_HOST_NET"
elif [ "$#" = 0 ]; then
    exec unshare --user --map-root-user --mount --net --pid --fork --kill-child --mount-proc --propagation private \
        sh -ec 'mount -t sysfs -o ro sysfs /sys && exec sh test/sim/app_budget650/run.sh "$1"' -- "$(readlink /proc/self/ns/net)"
fi
[ "$#" = 1 ] && [ "$(readlink /proc/self/ns/net)" != "$1" ] &&
    [ "$(ip -o link | wc -l)" = 1 ] && ip link show lo >/dev/null || exit 2
[ "$(ls /sys/class/net)" = lo ] || exit 2
HNC_DIR=$(mktemp -d); export HNC_DIR
IFB_IFACE=ifb0
trap 'rm -rf -- "$HNC_DIR"' 0
mkdir -p "$HNC_DIR/run"
. bin/tc_ownership.sh
. bin/app_tree_ownership.sh
ip link add dev wlan5 type dummy
ip link set wlan5 up
idx=$(tc_ifindex wlan5)
echo "$idx" > "$HNC_DIR/run/tc_ifindex_wlan5"
echo wlan5 > "$HNC_DIR/run/tc_root_owned_wlan5"
echo 5 > "$HNC_DIR/run/tc_class_owned_wlan5.$idx.5"
tc qdisc add dev wlan5 root handle 1: htb default 9999
tc class add dev wlan5 parent 1: classid 1:1 htb rate 10Mbit ceil 10Mbit
tc class add dev wlan5 parent 1:1 classid 1:5 htb rate 512bit ceil 20Mbit burst 1600b cburst 50k quantum 60000
tc class add dev wlan5 parent 1:1 classid 1:9999 htb rate 512bit ceil 1Gbit burst 1600b cburst 200k quantum 60000
tc class add dev wlan5 parent 1:5 classid 1:9001 htb rate 4Mbit ceil 4Mbit burst 16k cburst 16k quantum 30000
tc class add dev wlan5 parent 1:5 classid 1:9e05 htb rate 16Mbit ceil 20Mbit burst 50k cburst 50k quantum 15000 prio 2
tc qdisc add dev wlan5 parent 1:9001 handle 9001: fq_codel
tc qdisc add dev wlan5 parent 1:9e05 handle 9e05: fq_codel
tc filter add dev wlan5 parent 1:5 protocol all pref 1 handle 0x04000000/0xfc000000 fw flowid 1:9001
tc filter add dev wlan5 parent 1:5 protocol all pref 9 u32 match u32 0 0 flowid 1:9e05
tc_lock_enter budget
tc_app_tree_owned wlan5 5
tc -d class show dev wlan5 > "$HNC_DIR/old"
tc_sync_app_budget wlan5 "$idx" "$(tc class show dev wlan5)" 1
tc class show dev wlan5
test "$(tc_app_available wlan5 5)" = "20Mbit 512bit 256bit 176bit 80bit"
tc -d class show dev wlan5 | grep '1:9001 .*quantum 30000 rate 128bit ceil 4Mbit .*burst 1600b'
tc -d class show dev wlan5 | grep '1:9e05 .*quantum 15000 rate 512bit ceil 20Mbit .*burst 1600b'
tc_restore_app_budget "$GS_APP_ROLLBACK"
tc -d class show dev wlan5 > "$HNC_DIR/new"
diff -u "$HNC_DIR/old" "$HNC_DIR/new"
tc_lock_release
