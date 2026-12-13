#!/system/bin/sh
# 真实时钟校验、规则解析和落盘。所有网络命令均在测试目录替换。
. "$HNC_REPO_ROOT/test/helpers/iptables_mock.sh"
ttl_mac=cc:cc:cc:cc:cc:07
ttl_start() {
    test_start "$1"
    mock_setup
    install_iptables_mock "$MOCK_BIN_DIR"
    ttl_dir="$HNC_TEST_DIR"
    mkdir -p "$ttl_dir/net/wlan2"
    echo 5 > "$ttl_dir/net/wlan2/ifindex"
    ttl_work="$ttl_dir/run/tc_restore_pending.working"
    ttl_pending="$ttl_dir/run/tc_restore_pending"
    ttl_rules="$ttl_dir/data/rules.json"
    ttl_live="$ttl_dir/data/devices.json"
    echo '{}' > "$ttl_live"
    echo ACTIVE:wlan2 > "$ttl_dir/run/hnc_state"
    ttl_now=$(date +%s)
    ttl_wall=
    ttl_old=$((ttl_now - 40 * 86400))
    { echo "#!$HNC_TEST_SH"; cat <<'DATE'
if [ "$*" = +%s ]; then echo "$TTL_NOW"; else echo now; fi
DATE
    } > "$MOCK_BIN_DIR/date"
    chmod +x "$MOCK_BIN_DIR/date"
    cat > "$ttl_dir/bin/tc_manager.sh" <<'TC'
[ "$HNC_LIMIT_TXN" = 1 ] && [ "$HNC_CLIENT_MAC" = cc:cc:cc:cc:cc:07 ] &&
    [ "$HNC_LIMIT_IFINDEX" = 5 ] && [ "$HNC_LIMIT_STATE" = ACTIVE:wlan2 ] &&
    [ -n "$HNC_TC_LOCK_HELD" ] && [ "$HNC_GATE_HELD" = "$HNC_TC_LOCK_HELD" ] || exit 71
echo "$*" >> "$HNC_DIR/attempt"
case "$TTL_ACTION" in
    busy) exit 12 ;;
    refuse) exit 14 ;;
    empty) exit 0 ;;
    bare) echo ok; exit 0 ;;
    shared) echo LIMIT_PARENT=shared ;;
    moved) echo 6 > "$HNC_DIR/net/wlan2/ifindex" ;;
    notify) echo new > "$HNC_DIR/run/tc_restore_pending" ;;
    online) printf '{"%s":{"online":true}}\n' "$HNC_CLIENT_MAC" > "$HNC_DIR/data/new"
        mv "$HNC_DIR/data/new" "$HNC_DIR/data/devices.json" ;;
esac
echo LIMIT_VERIFY=verified
TC
    cat > "$ttl_dir/bin/iptables_manager.sh" <<'IPT'
[ "$1" = unmark ] && [ "$3" = cc:cc:cc:cc:cc:07 ] && [ "$4" = 7 ] || exit 12
echo "$*" > "$HNC_DIR/unmark"
[ "$TTL_ACTION" != ipt ]
IPT
}
ttl_seed() {
    local ttl= seen=
    [ "$1" = - ] || ttl="\"stale_rule_ttl_days\":$1,"
    [ "$2" = - ] || seen=",\"last_seen_persist\":$2"
    printf '{%s"devices":{"%s":{"mark_id":7,"limit_enabled":true,"down_mbps":5%s%s}},"blacklist":["cc:cc:cc:cc:cc:08"],"whitelist":[],"device_names":{"%s":"保留"}}\n' \
        "$ttl" "$ttl_mac" "$seen" "${3:-}" "$ttl_mac" > "$ttl_rules"
    cp "$ttl_rules" "$ttl_dir/seed"
}
ttl_run() {
    ttl_rc=0
    HNC_DIR="$ttl_dir" HNC="$ttl_dir" HNC_SYS_NET="$ttl_dir/net" HNC_CLOCK_NOW="${ttl_wall:-$ttl_now}" TTL_NOW="$ttl_now" TTL_ACTION="${1:-}" \
        timeout 7 sh "$ttl_dir/bin/cleanup_stale_rules.sh" > "$ttl_dir/out" 2>&1 || ttl_rc=$?
}
ttl_preserved() {
    local result=changed
    if cmp -s "$ttl_rules" "$ttl_dir/seed" && [ ! -e "$ttl_dir/attempt" ] && [ ! -e "$ttl_dir/run/lock/gate" ]; then result=safe; fi
    assert_eq "$1 safe" "$ttl_rc $result" "应保留规则和编号且不得进入网络清理 $(tail -1 "$ttl_dir/logs/cleanup_stale.log")"
}
