#!/bin/sh
# 隔离 tc 状态与命令日志。测试内从不调用系统 tc。
set -eu
base=${HNC_REPO_ROOT:-$(CDPATH= cd -- "$(dirname "$0")/../.." && pwd)}
. "$base/bin/tc_ownership.sh"
. "$base/bin/app_tree_ownership.sh"
state=$(mktemp -d)
trap 'rm -rf "$state"' EXIT
bad(){ echo "FAIL $*" >&2; exit 1; }
tc_ifindex(){ cat "$state/idx"; }
HNC_DIR=$state
mkdir "$state/run"
log_error(){ echo "$*" >&2; }
tc(){
    case "$1 $2" in
        "class show"|"filter show"|"qdisc show") [ ! -e "$state/read-error" ] && cat "$state/$1";;
        "filter del")
            echo "$*" >> "$state/writes"
            [ ! -e "$state/noop" ] || return 0
            case "$*" in
                *"pref 1 handle 0x4000000/0xfc000000 fw") sed -i '/classid 1:9001/d' "$state/filter";;
                *"pref 9 handle 802::800 u32") sed -i '/flowid 1:9e05/d;/match 00000000/d' "$state/filter";;
                *) bad "unexpected filter deletion: $*";;
            esac;;
        "filter add")
            echo "$*" >> "$state/writes"
            case "$*" in
                *"protocol all pref 1 handle 0x4000000/0xfc000000 fw flowid 1:9001")
                    echo 'filter protocol all pref 1 fw chain 0 handle 0x4000000/0xfc000000 classid 1:9001' >> "$state/filter" ;;
                *"protocol all pref 9 handle 802::800 u32 match u32 0 0 flowid 1:9e05")
                    echo 'filter protocol all pref 9 u32 chain 0 fh 802::800 order 2048 key ht 802 bkt 0 flowid 1:9e05 not_in_hw' >> "$state/filter"
                    echo '  match 00000000/00000000 at 0' >> "$state/filter" ;;
                *) bad "unexpected rollback: $*";;
            esac;;
        "class del")
            echo "$*" >> "$state/writes"
            [ ! -e "$state/reject" ] || return 2
            case "$*" in
                *"classid 1:9001") sed -i '/class htb 1:9001 /d' "$state/class";;
                *"classid 1:9e05") sed -i '/class htb 1:9e05 /d' "$state/class";;
                *) bad "unexpected class deletion: $*";;
            esac;;
        *) bad "unexpected tc call: $*";;
    esac
}
reset_tree(){
    rm -f "$state/read-error" "$state/noop" "$state/writes"
    echo 5 > "$state/run/tc_class_owned_wlan2.99.5"
    echo 99 >"$state/idx"
    cat > "$state/class" <<'CLASSES'
class htb 1:5 parent 1:1 rate 10Mbit ceil 10Mbit
class htb 1:9001 parent 1:5 leaf 9001: prio 1 rate 2Mbit ceil 2Mbit
class htb 1:9e05 parent 1:5 leaf 9e05: prio 2 rate 8Mbit ceil 10Mbit
CLASSES
    cat > "$state/qdisc" <<'LEAVES'
qdisc htb 1: root
qdisc fq_codel 9001: parent 1:9001
qdisc pfifo ce05: parent 1:9e05
LEAVES
    cat > "$state/filter" <<'FILTERS'
filter protocol all pref 1 fw chain 0
filter protocol all pref 1 fw chain 0 handle 0x4000000/0xfc000000 classid 1:9001
filter protocol all pref 9 u32 chain 0
filter protocol all pref 9 u32 chain 0 fh 802: ht divisor 1
filter protocol all pref 9 u32 chain 0 fh 802::800 order 2048 key ht 802 bkt 0 flowid 1:9e05 not_in_hw
  match 00000000/00000000 at 0
FILTERS
}
reset_tree
tc_app_tree_owned wlan2 5 || bad 'valid parent'
tc_app_child_owned wlan2 5 9001 || bad 'valid child'
tc_remove_inner_child wlan2 5 9001 || bad 'clear app'
tc_app_child_owned wlan2 5 9e05 || bad 'default child lost'
tc_remove_inner_child wlan2 5 9e05 || bad 'clear default'
tc_remove_inner_child wlan2 5 9e05 || bad 'idempotent clear'
[ "$(wc -l <"$state/writes")" = 4 ] || bad 'wildcard delete'
for fail in foreign read-error wrong-mask wrong-flowid wrong-protocol wrong-class wrong-leaf with-action wrong-match missing-filter nested;do
    reset_tree
    case "$fail" in
        foreign) echo 6 > "$state/run/tc_class_owned_wlan2.99.5";;
        read-error) touch "$state/$fail";;
        wrong-mask) sed -i 's/0xfc000000/0xfc000001/' "$state/filter";;
        wrong-flowid) sed -i 's/flowid 1:9e05/flowid 1:9e06/' "$state/filter";;
        wrong-protocol) sed -i 's/protocol all pref 1/protocol ipv6 pref 1/' "$state/filter";;
        wrong-class) sed -i 's/1:9001 parent 1:5/1:9001 parent 1:6/' "$state/class";;
        wrong-leaf) sed -i 's/pfifo ce05/netem ce05/' "$state/qdisc";;
        with-action) echo "action order 1: mirred" >>"$state/filter";;
        wrong-match) sed -i 's/00000000 at 0/ffffffff at 0/' "$state/filter";;
        missing-filter) sed -i '/classid 1:9001/d' "$state/filter";;
        nested) echo 'class htb 1:9009 parent 1:9001' >> "$state/class";;
    esac
    if tc_remove_inner_child wlan2 5 9001; then bad "$fail was accepted";fi
    [ ! -e "$state/writes" ] || bad "$fail modified kernel"
done
reset_tree
touch "$state/noop"
if tc_remove_inner_child wlan2 5 9001; then bad 'no-op ACK counted';fi
grep -q '^class htb 1:9001 ' "$state/class" || bad 'deleted still-referenced class'
for candidate in 9001 9e05;do
    reset_tree
    touch "$state/reject"
    if tc_remove_inner_child wlan2 5 "$candidate"; then bad 'class reject counted';fi
    tc_app_child_owned wlan2 5 "$candidate" || bad 'lost binding after rejected class deletion'
    rm "$state/reject"
    tc_remove_inner_child wlan2 5 "$candidate" || bad 'cleanup not retryable after compensation'
done
reset_tree
cat >>"$state/class" <<'QOS'
class htb 1:a015 parent 1:5
class htb 1:a016 parent 1:5
class htb 1:a017 parent 1:5
QOS
sed -i '/class htb 1:9e05 /d' "$state/class"
sed -i '/pref 9/d;/match 00000000/d' "$state/filter"
cat >>"$state/filter" <<'QOS'
filter protocol all pref 2 fw handle 0x1000000/0x3000000 classid 1:a015
filter protocol all pref 2 fw handle 0x3000000/0x3000000 classid 1:a017
filter protocol ip pref 9 matchall handle 0x1 flowid 1:a016
filter protocol ipv6 pref 10 matchall handle 0x1 flowid 1:a016
QOS
tc_app_tree_owned wlan2 5 || bad 'app + qos shared parent'
echo 'PASS app tree ownership'
exit 0
