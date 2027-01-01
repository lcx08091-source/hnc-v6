#!/system/bin/sh
# 测试中的网络和无线设备命令都由临时脚本模拟。
hn_mock() {
    HNC_DIR="$HNC_TEST_DIR"; HNC="$HNC_DIR"; HNC_TEST_MODE=1
    HNC_SYS_NET="$HNC_DIR/net"; HNC_HOTSPOT_FORWARD="$HNC_DIR/ip_forward"
    export HNC HNC_DIR HNC_TEST_MODE HNC_SYS_NET HNC_HOTSPOT_FORWARD
    mkdir -p "$HNC_SYS_NET/ap0" "$HNC_SYS_NET/ap1" "$HNC_SYS_NET/rmnet0" "$HNC_DIR/stub"
    echo 1 > "$HNC_HOTSPOT_FORWARD"; echo 7 > "$HNC_SYS_NET/ap0/ifindex"
    echo 8 > "$HNC_SYS_NET/rmnet0/ifindex"; echo 9 > "$HNC_SYS_NET/ap1/ifindex"
    echo '{"hotspot_auto":true,"hotspot_delay":0}' > "$HNC_DIR/data/rules.json"
    echo ap0 > "$HNC_DIR/active"
    cat > "$HNC_DIR/bin/hnc_iface.sh" <<'STUB'
case "$1" in get|detect) cat "$HNC_DIR/active";; esac
STUB
    for item in ip iptables cmd svc; do
        printf '#!%s\n' "${HNC_TEST_SH:-/system/bin/sh}" > "$HNC_DIR/stub/$item"
    done
    cat >> "$HNC_DIR/stub/ip" <<'STUB'
case "$*" in
 "route get "*) echo "1.1.1.1 dev rmnet0 src 10.0.0.2";;
 "-4 -o addr show dev "*) echo "7: ap0 inet 192.168.43.159/25 brd 192.168.43.255 scope global ap0";;
 *) exit 1 ;;
esac
STUB
    cat >> "$HNC_DIR/stub/iptables" <<'STUB'
echo "$*" >> "$HNC_DIR/ipt.calls"
exit 0
STUB
    for item in cmd svc; do
        cat >> "$HNC_DIR/stub/$item" <<'STUB'
[ ! -f "$HNC_DIR/stop.fail" ]
STUB
    done
    chmod +x "$HNC_DIR"/stub/*
}
hn_stop() { PATH="$HNC_DIR/stub:$PATH" sh "$HNC_DIR/bin/hotspot_autostart.sh" stop >/dev/null 2>&1; }
test_start "hotspot NAT: stop never deletes matching system/legacy rules with no owner"
hn_mock
hn_stop; rc=$?
assert_eq 0 "$rc" && assert_eq "" "$(cat "$HNC_DIR/ipt.calls" 2>/dev/null)" "foreign rules untouched" && test_pass

test_start "hotspot NAT: stop command failure cannot be masked by successful detector invalidation"
hn_mock
touch "$HNC_DIR/stop.fail"
hn_stop; rc=$?
assert_ne 0 "$rc" && test_pass

hn_rules() {
    hn_mock
    cat > "$HNC_DIR/bin/hnc_iface.sh" <<'STUB'
[ ! -f "$HNC_DIR/unknown" ] || exit 75
ap=$(cat "$HNC_DIR/active")
[ -n "$ap" ] || exit 1
vpn=false; [ ! -f "$HNC_DIR/vpn" ] || vpn=true
upstream=rmnet0
[ ! -e "$HNC_DIR/blank-route" ] || upstream=""
[ ! -e "$HNC_DIR/changed-route" ] || upstream=rmnet1
echo "{\"iface\":\"$ap\",\"local_upstream\":\"$upstream\",\"vpn_active\":$vpn,\"wifi_tether\":[],\"default_route_ifaces\":[\"rmnet0\"],\"method\":\"wifi_softap\",\"authoritative\":true}" > "$HNC_DIR/run/iface_detect.json"
echo "$ap"
STUB
    {
        printf '#!%s\n' "${HNC_TEST_SH:-/system/bin/sh}"
        cat <<'STUB'
echo "$*" >> "$HNC_DIR/ipt.calls"
[ "$1" = -w ] && [ "$3" = -t ] || exit 2
shift 4
op=$1; shift; chain=$1
db=$HNC_DIR/rules.$chain
touch "$db"
case "$op" in
    -S)
        [ ! -e "$HNC_DIR/list-denied" ] || exit 1
        [ ! -e "$HNC_DIR/list-empty" ] || exit 0
        echo "-P $chain ACCEPT"
        [ ! -e "$HNC_DIR/header-only" ] || exit 0
        sed 's/^/-A /' "$db" ;;
    -C)
        [ ! -e "$HNC_DIR/no-check" ] || exit 2
        [ ! -e "$HNC_DIR/deny-check" ] || { echo "Permission denied" >&2; exit 1; }
        case "$*" in *"-m conntrack "*) [ ! -e "$HNC_DIR/no-ct-check" ] || exit 2 ;; esac
        grep -Fxq -- "$*" "$db" && exit 0
        if [ -e "$HNC_DIR/legacy-check" ]; then echo "iptables: No chain/target/match by that name." >&2; fi
        exit 1 ;;
    -D)
        [ ! -e "$HNC_DIR/del-fail" ] || exit 1
        [ ! -e "$HNC_DIR/del-noop" ] || exit 0
        grep -Fxq -- "$*" "$db" || exit 1
        grep -Fxv -- "$*" "$db" > "$db.tmp"
        mv "$db.tmp" "$db" ;;
    -A)
        case "$*" in
            *"-m conntrack "*) [ ! -e "$HNC_DIR/no-ct" ] || exit 2 ;;
            *"-out -j ACCEPT"*)
                [ ! -e "$HNC_DIR/add-noop" ] || exit 0
                [ ! -e "$HNC_DIR/add-fail" ] || exit 1
                [ ! -e "$HNC_DIR/swap" ] || echo 24 > "$HNC_SYS_NET/ap0/ifindex"
                ;;
        esac
        echo "$*" >> "$db" ;;
    *) exit 2 ;;
esac
STUB
    } > "$HNC_DIR/stub/iptables"
    echo "POSTROUTING -o rmnet0 -j MASQUERADE" > "$HNC_DIR/rules.POSTROUTING"
    echo "FORWARD -i ap0 -o rmnet0 -j ACCEPT" > "$HNC_DIR/rules.FORWARD"
    hn_owner="$HNC_DIR/run/hotspot_nat.owner"
}
hn_own() { cat "$HNC_DIR"/rules.* | grep -c 'hnc-hs-'; }
hn_nat() {
    IP_BIN="$HNC_DIR/stub/ip" PATH="$HNC_DIR/stub:$PATH" sh "$HNC_DIR/bin/hnc_hotspot_nat.sh" "$@"
}
hn_count() { grep -c " $1 " "$HNC_DIR/ipt.calls" 2>/dev/null; }

test_start "热点转发核对地址时绑定已选 ip，不用其他工具的网段撤销同代规则"
hn_rules
hn_nat apply ap0 rmnet0; initial=$?
printf '#!%s\nexit 1\n' "$HNC_TEST_SH" > "$HNC_DIR/ip-unavailable"
chmod +x "$HNC_DIR/ip-unavailable"
sed -i 's,43.159/25,44.159/25,' "$HNC_DIR/stub/ip"
IP_BIN="$HNC_DIR/ip-unavailable" PATH="$HNC_DIR/stub:$PATH" sh "$HNC_DIR/bin/hnc_hotspot_nat.sh" check ap0 7; unreadable=$?
assert_eq "0 75 3" "$initial $unreadable $(hn_own)" && assert_file_exists "$hn_owner" && test_pass

test_start "hotspot NAT: source prefix, repeated apply, migration and foreign rule preservation"
hn_rules
before=$(cat "$HNC_DIR"/rules.*)
hn_nat apply ap0 rmnet0; initial=$?
hn_nat apply ap0 rmnet0; repeated=$?
added=$(hn_count -A)
snapshot=$(cat "$HNC_DIR"/rules.*)
echo ap1 > "$HNC_DIR/active"
hn_nat apply ap1 rmnet0; changed=$?
hn_nat cleanup ap0; retired=$?
stayed=$(hn_own)
hn_nat cleanup; cleared=$?
hn_nat cleanup; again=$?
assert_eq "0 0 3 0 0 3 0 0" "$initial $repeated $added $changed $retired $stayed $cleared $again" &&
    assert_contains "$snapshot" "POSTROUTING -s 192.168.43.128/25 -o rmnet0" &&
    assert_contains "$snapshot" "FORWARD -d 192.168.43.128/25 -i rmnet0 -o ap0" &&
    assert_eq "$before" "$(cat "$HNC_DIR"/rules.*)" && test_pass

for mode in add-fail add-noop swap; do
    test_start "hotspot NAT: $mode rolls back the observed subset"
    hn_rules
    touch "$HNC_DIR/$mode"
    hn_nat apply ap0 rmnet0; rc=$?
    assert_ne 0 "$rc" && assert_eq 0 "$(hn_own)" && assert_eq "" "$(cat "$hn_owner" 2>/dev/null)" && test_pass
done

test_start "hotspot NAT: incomplete rollback keeps intent, then retries exact removals on recovered readback"
hn_rules
touch "$HNC_DIR/add-fail" "$HNC_DIR/del-noop"
hn_nat apply ap0 rmnet0; rc=$?
left=$(hn_own); saved=$(cat "$hn_owner" 2>/dev/null)
rm -f "$HNC_DIR/del-noop"
touch "$HNC_DIR/list-empty"
hn_nat cleanup; empty=$?
touch "$HNC_DIR/list-denied"
hn_nat cleanup; denied=$?
after=$(cat "$hn_owner" 2>/dev/null)
rm -f "$HNC_DIR/list-empty" "$HNC_DIR/list-denied"
hn_nat cleanup; restored=$?
assert_ne 0 "$rc" && assert_eq 2 "$left" && assert_contains "$saved" pending &&
    assert_ne 0 "$empty" && assert_ne 0 "$denied" && assert_eq "$saved" "$after" &&
    assert_eq "0 0" "$restored $(hn_own)" && test_pass

test_start "hotspot NAT: legacy state fallback, same-name new index and retained system rules"
hn_rules
touch "$HNC_DIR/no-ct"
hn_nat apply ap0 rmnet0; rc=$?
rules=$(cat "$HNC_DIR/rules.FORWARD")
echo 18 > "$HNC_SYS_NET/ap0/ifindex"
hn_nat check ap0 18; rc2=$?
assert_eq "0 0 0" "$rc $rc2 $(hn_own)" &&
    assert_contains "$rules" "-m state --state RELATED,ESTABLISHED" &&
    assert_eq "FORWARD -i ap0 -o rmnet0 -j ACCEPT" "$(cat "$HNC_DIR/rules.FORWARD")" && test_pass

test_start "hotspot NAT: do not override forwarding, private network scope, active AP or VPN"
hn_rules
echo 0 > "$HNC_HOTSPOT_FORWARD"
hn_nat apply ap0 rmnet0; off=$?
readback=$(cat "$HNC_HOTSPOT_FORWARD")
echo 1 > "$HNC_HOTSPOT_FORWARD"
touch "$HNC_DIR/vpn"
hn_nat apply ap0 rmnet0; vpn=$?
rm "$HNC_DIR/vpn"
hn_nat apply ap1 rmnet0; stale=$?
sed 's,43.159/25,43.159/8,' "$HNC_DIR/stub/ip" > "$HNC_DIR/stub/ip.tmp"
cat "$HNC_DIR/stub/ip.tmp" > "$HNC_DIR/stub/ip"
hn_nat apply ap0 rmnet0; wide=$?
assert_ne 0 "$off" && assert_ne 0 "$vpn" && assert_ne 0 "$stale" && assert_ne 0 "$wide" &&
    assert_eq "0 0" "$readback $(hn_own)" && test_pass

test_start "hotspot NAT: linked or corrupt ownership and live lock deny changes"
hn_rules
echo outside > "$HNC_DIR/foreign"
ln -s "$HNC_DIR/foreign" "$hn_owner"
hn_nat apply ap0 rmnet0; linked=$?
rm "$hn_owner"
echo broken > "$hn_owner"
hn_nat cleanup; bad=$?
rm "$hn_owner"
mkdir "$HNC_DIR/run/hotspot_nat.lock"
echo "$$ hotspot 1" > "$HNC_DIR/run/hotspot_nat.lock/owner"
hn_nat apply ap0 rmnet0; busy=$?
assert_ne 0 "$linked" && assert_ne 0 "$bad" && assert_eq 75 "$busy" &&
    assert_eq outside "$(cat "$HNC_DIR/foreign")" && assert_eq 0 "$(hn_own)" && test_pass

test_start "hotspot NAT: changed rule with same tag remains foreign and blocks successful cleanup"
hn_rules
hn_nat apply ap0 rmnet0; rc=$?
sed 's,-o rmnet0,-o rmnet9,' "$HNC_DIR/rules.POSTROUTING" > "$HNC_DIR/override"
cat "$HNC_DIR/override" > "$HNC_DIR/rules.POSTROUTING"
hn_nat cleanup; altered=$?
assert_eq 0 "$rc" && assert_ne 0 "$altered" && assert_file_exists "$hn_owner" &&
    assert_eq "$(cat "$HNC_DIR/override")" "$(cat "$HNC_DIR/rules.POSTROUTING")" && test_pass

test_start "hotspot NAT: listing that drops rows while -C still matches cannot erase owner"
hn_rules
hn_nat apply ap0 rmnet0; rc=$?
touch "$HNC_DIR/header-only"
hn_nat cleanup; empty=$?
assert_eq 0 "$rc" && assert_ne 0 "$empty" && assert_eq 3 "$(hn_own)" && assert_file_exists "$hn_owner" && test_pass

test_start "hotspot NAT: a broken marker cannot be mistaken for a prior boot"
hn_rules
hn_nat apply ap0 rmnet0; rc=$?
sed 's/^1 [^ ]*/1 ------------------------------------/' "$hn_owner" > "$hn_owner.new"
mv "$hn_owner.new" "$hn_owner"
hn_nat cleanup; bad=$?
assert_eq 0 "$rc" && assert_ne 0 "$bad" && assert_eq 3 "$(hn_own)" && assert_file_exists "$hn_owner" && test_pass

test_start "hotspot NAT: active interface refresh retires a changed uplink even with stable indices"
hn_rules
hn_nat apply ap0 rmnet0; rc=$?
touch "$HNC_DIR/vpn"
hn_nat check ap0 7; refreshed=$?
assert_eq "0 0 0" "$rc $refreshed $(hn_own)" && test_pass

test_start "hotspot NAT: watcher retirement keeps retry signal until reads recover"
hn_rules
hn_nat apply ap0 rmnet0; rc=$?
echo PENDING > "$HNC_DIR/run/hnc_state"
echo 'echo "$*" >> "$HNC_DIR/retired"' > "$HNC_DIR/bin/tc_manager.sh"
touch "$HNC_DIR/list-denied"
PATH="$HNC_DIR/stub:$PATH" sh "$HNC_DIR/bin/watchdog.sh" action retire_iface ap0; denied=$?
left=$(hn_own)
rm "$HNC_DIR/list-denied"
PATH="$HNC_DIR/stub:$PATH" sh "$HNC_DIR/bin/watchdog.sh" action retire_iface ap0; second=$?
assert_eq 0 "$rc" && assert_ne 0 "$denied" && assert_eq "3 0 0" "$left $second $(hn_own)" &&
    assert_eq "cleanup ap0" "$(cat "$HNC_DIR/retired")" && test_pass

test_start "hotspot NAT: temporary detector and read failures preserve same-generation sharing"
hn_rules
hn_nat apply ap0 rmnet0; rc=$?
before=$(cat "$HNC_DIR"/rules.*)
touch "$HNC_DIR/unknown"
hn_nat check ap0 7; unavailable=$?
rm "$HNC_DIR/unknown"
touch "$HNC_DIR/list-denied"
hn_nat apply ap0 rmnet0; denied=$?
assert_eq "0 75 75" "$rc $unavailable $denied" &&
    assert_eq "$before" "$(cat "$HNC_DIR"/rules.*)" && assert_file_exists "$hn_owner" && test_pass

for failure in no-check deny-check; do
    test_start "hotspot NAT: readable -S but $failure for -C cannot leave a partial installation"
    hn_rules
    touch "$HNC_DIR/$failure"
    hn_nat apply ap0 rmnet0; rc=$?
    assert_ne 0 "$rc" && assert_eq 0 "$(hn_count -A)" && assert_eq 0 "$(hn_own)" &&
        assert_eq "" "$(cat "$hn_owner" 2>/dev/null)" && test_pass
done

test_start "hotspot NAT: unsupported conntrack checker falls back before adding a return rule"
hn_rules
touch "$HNC_DIR/no-ct-check"
hn_nat apply ap0 rmnet0; rc=$?
rules=$(cat "$HNC_DIR/rules.FORWARD")
hn_nat cleanup; cleared=$?
assert_eq "0 0 0" "$rc $cleared $(hn_own)" &&
    assert_contains "$rules" "-m state --state RELATED,ESTABLISHED" && test_pass

test_start "hotspot NAT: legacy iptables 1.8.11 missing selector requires valid chain and exact check after add"
hn_rules
touch "$HNC_DIR/legacy-check"
hn_nat apply ap0 rmnet0; rc=$?
count=$(hn_own)
hn_nat cleanup; cleared=$?
assert_eq "0 3 0 0" "$rc $count $cleared $(hn_own)" && test_pass

test_start "hotspot NAT: restart keeps verified sharing, never installs rules or retains retired links"
hn_rules
hn_nat apply ap0 rmnet0; rc=$?
before=$(cat "$HNC_DIR"/rules.*)
saved=$(cat "$hn_owner")
hn_nat handoff; warm=$?
still=$(cat "$HNC_DIR"/rules.*)
after=$(cat "$hn_owner")
echo 13 > "$HNC_SYS_NET/ap0/ifindex"
hn_nat handoff; retired=$?
hn_nat handoff; gone=$?
assert_eq "0 0 0 0" "$rc $warm $retired $gone" && assert_eq "$before" "$still" &&
    assert_eq "$saved" "$after" && assert_eq 3 "$(hn_count -A)" && assert_eq 0 "$(hn_own)" &&
    assert_eq "" "$(cat "$hn_owner" 2>/dev/null)" && test_pass

test_start "hotspot NAT: restart defers uncertain reads, full cleanup still removes shared path"
hn_rules
hn_nat apply ap0 rmnet0; rc=$?
before=$(cat "$HNC_DIR"/rules.*)
touch "$HNC_DIR/unknown"
hn_nat handoff; deferred=$?
after=$(cat "$HNC_DIR"/rules.*)
rm "$HNC_DIR/unknown"
hn_nat cleanup; cleared=$?
assert_eq "0 0 0" "$rc $deferred $cleared" && assert_eq "$before" "$after" &&
    assert_eq 0 "$(hn_own)" && assert_contains "$(cat "$HNC_DIR/logs/hotspot.log")" "handoff deferred" && test_pass
test_start "手工共享出口为空时拒绝新装，保留已登记绑定供恢复或交接重试"
hn_rules
touch "$HNC_DIR/blank-route"
hn_nat apply ap0 rmnet0; initial=$?
empty=$(hn_own)
rm "$HNC_DIR/blank-route"
hn_nat apply ap0 rmnet0; added=$?
saved=$(cat "$hn_owner")
touch "$HNC_DIR/blank-route"
hn_nat check ap0 7; deferred=$?
hn_nat handoff; warm=$?
held=$(cat "$hn_owner")
left=$(hn_own)
rm "$HNC_DIR/blank-route"
hn_nat check ap0 7; recovered=$?
restored=$(hn_own)
touch "$HNC_DIR/changed-route"
hn_nat check ap0 7; changed=$?
assert_ne 0 "$initial" && assert_eq 0 "$empty" &&
    assert_eq "0 75 0 3" "$added $deferred $warm $left" && assert_eq "$saved" "$held" &&
    assert_eq "0 3 0 0" "$recovered $restored $changed $(hn_own)" &&
    assert_eq 3 "$(hn_count -A)" && test_pass

test_start "出口不可读且接口已经换代时清理旧手工绑定"
hn_rules
hn_nat apply ap0 rmnet0; added=$?
touch "$HNC_DIR/blank-route"
echo 20 > "$HNC_SYS_NET/rmnet0/ifindex"
hn_nat handoff; cleaned=$?
assert_eq "0 0 0" "$added $cleaned $(hn_own)" && test_pass
