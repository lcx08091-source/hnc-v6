#!/system/bin/sh
# 看门狗 restore_rules 只调用 tc_manager restore，不先行清理防火墙。
. "$HNC_REPO_ROOT/test/helpers/iptables_mock.sh"
. "$HNC_REPO_ROOT/test/fixtures/tc_env.sh"

lease_init() {
    mock_setup
    tc_state_bind "$HNC_TEST_DIR" keep_helpers
    install_iptables_mock "$MOCK_BIN_DIR"
    echo 'exit 0' > "$HNC_DIR/bin/v6_sync.sh"
    echo ACTIVE:wlan2 > "$HNC_DIR/run/hnc_state"
    export HNC_IPT_IFACE=wlan2
    lease_a=aa:bb:cc:dd:ee:05
    lease_b=aa:bb:cc:dd:ee:06
    lease_ip=192.168.43.5
    lease_clients="$HNC_DIR/data/devices.json"
    lease_rules="$HNC_DIR/data/rules.json"
    lease4="$HNC_DIR/run/iptables.filter"
    lease6="$HNC_DIR/run/ip6tables.filter"
    lease_dst="-A HNC_CTRL -d $lease_ip -j DROP"
    lease_pair="-A HNC_CTRL -s $lease_ip -m mac --mac-source $lease_a -j DROP"
    lease_mac="-A HNC_CTRL -m mac --mac-source $lease_a -j DROP"
    for db in "$lease4" "$lease6"; do
        printf '%s\n' '-P FORWARD ACCEPT' '-N HNC_CTRL' '-A FORWARD -j HNC_CTRL' > "$db"
        printf '%s\n' '-P FORWARD ACCEPT' '-N HNC_MARK' '-N HNC_STATS' '-A FORWARD -j HNC_MARK' > "${db%.filter}.mangle"
    done
    printf '{"devices":{"%s":{"mark_id":5,"limit_enabled":true,"down_mbps":3,"blocked_ip":"%s"}},"blacklist":["%s"]}\n' "$lease_a" "$lease_ip" "$lease_a" > "$lease_rules"
    printf '{"%s":{"ip":"%s","iface":"wlan2","online":true}}\n' "$lease_a" "$lease_ip" > "$lease_clients"
    sh "$HNC_DIR/bin/iptables_manager.sh" blacklist_add "$lease_ip" "$lease_a" > "$HNC_DIR/start.log" 2>&1 &&
        grep -Fqx -- "$lease_dst" "$lease4" && grep -Fqx -- "$lease_pair" "$lease4" &&
        cp "$lease4" "$lease4.before"
}
lease_restore() {
    touch "$HNC_DIR/run/tc_restore_pending"
    tc_state_run restore wlan2 >> "$HNC_DIR/restore.log" 2>&1
}
lease_move() {
    printf '{"%s":{"ip":"%s","iface":"wlan2","online":false},"%s":{"ip":"%s","iface":"wlan2","online":true}}\n' "$lease_a" "$lease_ip" "$lease_b" "$lease_ip" > "$lease_clients"
}
lease_verified() {
    grep -Fqx -- "$lease_mac" "$lease4" && grep -Fqx -- "$lease_mac" "$lease6" &&
        ! grep -Fqx -- "$lease_pair" "$lease4" && ! grep -Fqx -- "$lease_dst" "$lease4"
}

test_start "封禁重放：限速设备离线，旧地址唯一换主，保留双栈 MAC 封禁并释放旧地址"
if lease_init && lease_move && lease_restore && lease_verified; then test_pass
else test_fail "地址换主后规则不正确 $(cat "$HNC_DIR/start.log" "$HNC_DIR/restore.log" "$lease4" 2>/dev/null)"; fi
mock_teardown

test_start "封禁重放：原地址仍由被封设备持有时保留完整配对"
if lease_init && lease_restore && cmp -s "$lease4.before" "$lease4"; then test_pass
else test_fail "同一租约被误清 $(cat "$HNC_DIR/restore.log" 2>/dev/null)"; fi
mock_teardown

test_start "封禁对照：显式 MAC 更新按实时设备表移除过期地址配对"
if lease_init && lease_move &&
    sh "$HNC_DIR/bin/iptables_manager.sh" blacklist_add - "$lease_a" > "$HNC_DIR/control.log" 2>&1 &&
    lease_verified; then test_pass
else test_fail "交互更新未清除过期配对"; fi
mock_teardown

lease_replay() {
    sh "$HNC_DIR/bin/iptables_manager.sh" blacklist_add "" "${1:-$lease_a}" >> "$HNC_DIR/replay.log" 2>&1
}

for mode in missing expired ambiguous other_iface; do
    test_start "封禁重放：$mode 不足以证明地址换主，保持现有配对"
    if lease_init && lease_move; then
        case "$mode" in
            missing) rm "$lease_clients" ;;
            expired) sed -i 's/"online":true/"online":true,"last_seen":1/' "$lease_clients" ;;
            ambiguous) sed -i 's/"online":false/"online":true/' "$lease_clients" ;;
            other_iface) sed -i 's/wlan2/wlan3/g' "$lease_clients" ;;
        esac
        lease_replay && cmp -s "$lease4.before" "$lease4" && test_pass || test_fail "误删原地址"
    else test_fail "无法准备封禁"; fi
    mock_teardown
done

lease_second_denied() {
    printf '{"devices":{"%s":{"mark_id":5,"limit_enabled":true,"down_mbps":3,"blocked_ip":"%s"}},"blacklist":["%s","%s"]}\n' \
        "$lease_a" "$lease_ip" "$lease_a" "$lease_b" > "$lease_rules"
}

test_start "封禁重放：A 的旧地址先交给纯 MAC 封禁的 B，再交给未封禁的 C"
if lease_init && lease_move && lease_second_denied && lease_replay &&
    grep -Fqx -- "$lease_dst" "$lease4" && lease_replay "$lease_b" &&
    grep -Fqx -- "$lease_pair" "$lease4" && grep -Fqx -- "$lease_dst" "$lease4" &&
    printf '{"aa:bb:cc:dd:ee:07":{"ip":"%s","iface":"wlan2","online":true}}\n' "$lease_ip" > "$lease_clients" &&
    lease_replay && lease_replay "$lease_b" && lease_verified &&
    grep -Fqx -- "-A HNC_CTRL -m mac --mac-source $lease_b -j DROP" "$lease4"; then test_pass
else test_fail "连续换主时误删封禁或留下孤立的目的地址"; fi
mock_teardown

test_start "封禁重放：接手者有自己的配对时只撤旧配对"
if lease_init && lease_move && lease_second_denied &&
    sh "$HNC_DIR/bin/iptables_manager.sh" blacklist_add "$lease_ip" "$lease_b" > "$HNC_DIR/second.log" 2>&1 &&
    lease_replay && grep -Fqx -- "$lease_dst" "$lease4" &&
    ! grep -Fqx -- "$lease_pair" "$lease4" &&
    grep -Fqx -- "-A HNC_CTRL -s $lease_ip -m mac --mac-source $lease_b -j DROP" "$lease4"; then test_pass
else test_fail "未保留接手者的完整封禁"; fi
mock_teardown

test_start "封禁重放：没有源地址与 MAC 的完整配对，不得按历史 blocked_ip 清除单独目的地址"
if lease_init && lease_move && sed -i '/^-A HNC_CTRL -s /d' "$lease4" &&
    lease_replay && grep -Fqx -- "$lease_dst" "$lease4"; then test_pass
else test_fail "误删无归属证明的下行封禁"; fi
mock_teardown

test_start "封禁重放：地址假删除必须留下配对与待办，重试后再确认"
if lease_init && lease_move &&
    echo "drop iptables filter -D HNC_CTRL -d $lease_ip" > "$HNC_DIR/ipt.fault" &&
    ! lease_restore && [ -f "$HNC_DIR/run/tc_restore_pending" ] &&
    grep -Fqx -- "$lease_pair" "$lease4" && grep -Fqx -- "$lease_dst" "$lease4" &&
    rm "$HNC_DIR/ipt.fault" && lease_restore && lease_verified &&
    [ ! -e "$HNC_DIR/run/tc_restore_pending" ]; then test_pass
else test_fail "未发现假删除或无法重试"; fi
mock_teardown
