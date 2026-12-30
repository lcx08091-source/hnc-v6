#!/bin/sh
# 在一个全新 netns 里运行 HNC 两个应用脚本。另建接收端 netns，
# 真实下发 HTB、fw、u32 与 iptables，使用 iperf3 接收端 JSON。
set -eu
cd "$(dirname "$0")/../../.."
if [ -z "${HNC_HOST_NET:-}" ]; then
    HNC_HOST_NET=$(readlink /proc/self/ns/net); export HNC_HOST_NET
    exec unshare --user --map-root-user --mount --net --pid --fork --kill-child --mount-proc --propagation private \
        sh -ec 'mount -t sysfs -o ro sysfs /sys && ip link set lo up && exec sh test/sim/app_budget650/traffic.sh'
fi
[ -n "$HNC_HOST_NET" ] && [ "$(readlink /proc/self/ns/net)" != "$HNC_HOST_NET" ] &&
    [ "$(ip -o link | wc -l)" = 1 ] && [ "$(ls /sys/class/net)" = lo ] || exit 2
dst=$(mktemp -d)
export HNC_DIR="$dst" HNC_SKIP_PATH_HARDENING=1
umask 077
mkdir -p "$dst"/bin "$dst"/data "$dst"/run "$dst"/logs
cp bin/*.sh "$dst/bin/"
cleanup() {
    rc=$?
    trap - EXIT
    if [ "$rc" != 0 ]; then
        tail -n 20 "$dst/logs/"*.log || true
        tc class show dev wlan5 || true
    fi
    if [ -n "${sinkpid:-}" ]; then kill "$sinkpid" 2>/dev/null || true; fi
    rm -rf -- "$dst"
    exit "$rc"
}
trap cleanup EXIT
ip link add wlan5 type veth peer name sink
ip addr add 192.168.43.1/24 dev wlan5
ip addr add 203.0.113.10/32 dev wlan5
ip addr add 203.0.113.11/32 dev wlan5
ip link set wlan5 up
unshare --net sleep 100 &
sinkpid=$!
for i in 1 2 3 4 5 6 7 8 9 10; do
    [ "$(readlink /proc/$sinkpid/ns/net)" != "$(readlink /proc/self/ns/net)" ] && break
    sleep 0.05
done
[ "$(readlink /proc/$sinkpid/ns/net)" != "$(readlink /proc/self/ns/net)" ]
ip link set sink netns "$sinkpid"
in_sink() { nsenter -t "$sinkpid" -n "$@"; }
in_sink ip link set lo up
in_sink ip link set sink address 02:11:22:33:44:05
in_sink ip addr add 192.168.43.55/24 dev sink
in_sink ip link set sink up
in_sink ip route add 203.0.113.0/24 via 192.168.43.1
idx=$(cat /sys/class/net/wlan5/ifindex)
echo "$idx" >"$dst/run/tc_ifindex_wlan5"
echo wlan5 >"$dst/run/tc_root_owned_wlan5"
tc qdisc add dev wlan5 root handle 1: htb default 9999
tc class add dev wlan5 parent 1: classid 1:1 htb rate 10Mbit ceil 10Mbit burst 25k cburst 25k
tc class add dev wlan5 parent 1:1 classid 1:9999 htb rate 512bit ceil 1Gbit burst 1600b cburst 200k quantum 60000
echo 'ACTIVE:wlan5' >"$dst/run/hnc_state"
echo wlan5 >"$dst/run/active_iface"
echo '{"02:11:22:33:44:05":{"ip":"192.168.43.55","online":true,"iface":"wlan5"}}' >"$dst/data/devices.json"
echo '{"version":1,"global_shaper_enabled":true,"global_shaper_down":10,"devices":{"02:11:22:33:44:05":{"ip":"192.168.43.55","mark_id":5}}}' >"$dst/data/rules.json"
printf '02:11:22:33:44:05 unknown 1\n02:11:22:33:44:05 douyin 4\n02:11:22:33:44:05 bilibili 9\n' > "$dst/data/app_limits.flat"
printf '203.0.113.10 douyin 02:11:22:33:44:05\n203.0.113.11 bilibili 02:11:22:33:44:05\n' > "$dst/run/ip_app_map.flat"
sh "$dst/bin/apply_app_limits.sh"
check_class() {
    tc class show dev wlan5 | awk -v c="1:$1" -v p="1:$2" -v r="$3" -v hi="$4" '
        $3==c && $5==p {
            for(i=6;i<NF;i++){
                if($i=="rate")rate=$(i+1)
                if($i=="ceil")ceil=$(i+1)
            }
            n++
        }
        END{exit !(n==1 && r==rate && hi==ceil)}'
}
check_class 5 1 512bit 1Gbit
check_class 9001 5 128bit 4Mbit
check_class 9002 5 128bit 9Mbit
check_class 9e05 5 512bit 1Gbit
grep -Fx "wlan5 $idx 5 02:11:22:33:44:05 douyin 1 4000" "$dst/run/app_limits.slots.sig"
grep -Fx "wlan5 $idx 5 02:11:22:33:44:05 bilibili 2 9000" "$dst/run/app_limits.slots.sig"

receiver() {
    in_sink timeout 20 iperf3 -s -1 -p "$1" -J > "$dst/$2.json"
}
sender() {
    timeout 18 iperf3 -c 192.168.43.55 -p "$1" -B "$2" -P 2 -t 10 -O 1 -J > "$dst/client-$1.json"
}
receiver 5201 one &
p1=$!
sleep .2
sender 5201 203.0.113.10
wait "$p1"
receiver 5201 both1 &
p1=$!
receiver 5202 both2 &
p2=$!
sleep .2
sender 5201 203.0.113.10 &
p3=$!
sender 5202 203.0.113.11 &
p4=$!
wait "$p1"; wait "$p2"; wait "$p3"; wait "$p4"
python3 - "$dst" <<'PYTHON'
import json
import pathlib
import sys

def received(name):
    with (pathlib.Path(sys.argv[1]) / f"{name}.json").open() as f:
        data = json.load(f)
    if "error" in data:
        raise RuntimeError(data["error"])
    return data["end"]["sum_received"]["bits_per_second"] / 1e6

a, b, c = map(received, ("one", "both1", "both2"))
print(json.dumps({"single_mbps": a, "both_mbps": [b, c], "aggregate_mbps": b + c}))
if abs(a - 4) > 0.6 or abs(b + c - 10) > 1.5 or not (0 < b <= 4.6 and 0 < c <= 10.35):
    raise SystemExit("server received rates outside expected range")
PYTHON
# 手动开关总限速，确认设备父类没有继承过期的 10 Mbps，应用上限不变。
transition() {
    sh "$dst/bin/tc_manager.sh" global_shaper wlan5 off
    check_class 5 1 1Gbit 1Gbit
    check_class 9001 5 4Mbit 4Mbit
    check_class 9002 5 9Mbit 9Mbit
    if [ "$1" = default ]; then
        check_class 9e05 5 987Mbit 1Gbit
    else
        check_class a015 5 493500Kbit 1Gbit
        check_class a016 5 345450Kbit 1Gbit
        check_class a017 5 148050Kbit 1Gbit
    fi
    sh "$dst/bin/tc_manager.sh" global_shaper wlan5 on 10mbit 0
    check_class 5 1 512bit 1Gbit
    check_class 9001 5 128bit 4Mbit
    check_class 9002 5 128bit 9Mbit
}
transition default
check_class 9e05 5 512bit 1Gbit
sed -i 's/"mark_id":5/"mark_id":5,"app_qos":true/' "$dst/data/rules.json"
cat >"$dst/run/app_qos.plan" <<'QOS'
iface wlan5
dev 5 02:11:22:33:44:05 192.168.43.55
ip 1 203.0.113.12
ip 3 203.0.113.13
QOS
sh "$dst/bin/apply_app_qos.sh"
transition qos
check_class 9001 5 128bit 4Mbit
check_class 9002 5 128bit 9Mbit
check_class a015 5 256bit 1Gbit
check_class a016 5 176bit 1Gbit
check_class a017 5 80bit 1Gbit
tc class show dev wlan5 | awk '$3=="1:9e05"{exit 1}'
sed -i 's/"app_qos":true/"app_qos":false/' "$dst/data/rules.json"
: > "$dst/run/app_qos.plan"
sh "$dst/bin/apply_app_qos.sh"
check_class 9e05 5 512bit 1Gbit
tc class show dev wlan5 | awk '$3~/^1:a01[567]$/{exit 1}'
: > "$dst/data/app_limits.flat"
sh "$dst/bin/apply_app_limits.sh"
check_class 5 1 512bit 1Gbit
tc class show dev wlan5 | awk '$5=="1:5"{exit 1}'
tc qdisc show dev wlan5 | grep "1005: parent 1:5"
[ ! -e "$dst/run/app_limits.slots.sig" ]
