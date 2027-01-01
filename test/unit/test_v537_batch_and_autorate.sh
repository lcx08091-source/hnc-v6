#!/system/bin/sh
# test/unit/test_v537_batch_and_autorate.sh — 验证 --noflush 原子批处理、自动回退、客户端互访隔离与 global_shaper_tune 热调速

v537_make_env() {
    mock_setup
    export HNC_DIR="$HNC_TEST_DIR"
    echo "ACTIVE:wlan2" > "$HNC_DIR/run/hnc_state"
    echo "wlan2" > "$HNC_DIR/run/active_iface"
    cat > "$HNC_DIR/data/devices.json" <<'EOF'
{"aa:bb:cc:dd:ee:01":{"ip":"192.168.43.10","online":true}}
EOF
    cat > "$HNC_DIR/data/rules.json" <<'EOF'
{"devices":{}}
EOF
}

. "$HNC_REPO_ROOT/test/fixtures/tc_app_env.sh"
test_start "v5.37: apply_app_limits uses single iptables-restore/ip6tables-restore --noflush batch"
v537_make_env
tc_app_bind "$HNC_TEST_DIR"
{
    printf '#!%s\n' "${HNC_TEST_SH:-/system/bin/sh}"
    cat <<'EOF'
echo "iptables-restore|$*" >> "$MOCK_LOG"
cat >> "$MOCK_LOG.v4batch"
sh "$HNC_DIR/app_restore_mock" iptables < "$MOCK_LOG.v4batch"
EOF
} > "$MOCK_BIN_DIR/iptables-restore"
{
    printf '#!%s\n' "${HNC_TEST_SH:-/system/bin/sh}"
    cat <<'EOF'
echo "ip6tables-restore|$*" >> "$MOCK_LOG"
cat >> "$MOCK_LOG.v6batch"
sh "$HNC_DIR/app_restore_mock" ip6tables < "$MOCK_LOG.v6batch"
EOF
} > "$MOCK_BIN_DIR/ip6tables-restore"
chmod +x "$MOCK_BIN_DIR/iptables-restore" "$MOCK_BIN_DIR/ip6tables-restore"
echo "aa:bb:cc:dd:ee:01 bilibili 8" > "$HNC_DIR/data/app_limits.flat"
cat > "$HNC_DIR/run/ip_app_map.flat" <<'EOF'
203.0.113.10 bilibili aa:bb:cc:dd:ee:01
203.0.113.11 bilibili aa:bb:cc:dd:ee:01
2408:8000::10 bilibili aa:bb:cc:dd:ee:01
EOF
# 远端应用地址和客户端的 IPv6 邻居是两份独立证据。另一台设备不能进入目标子链。
mock_set_stdout ip '2001:db8:43::10 dev wlan2 lladdr aa:bb:cc:dd:ee:01 REACHABLE
2001:db8:43::11 dev wlan2 lladdr aa:bb:cc:dd:ee:02 REACHABLE'
sh "$HNC_DIR/bin/apply_app_limits.sh"
assert_exit_zero "$?" "双栈限速批次读回成功" &&
assert_mock_called "ip|-6 neigh show dev wlan2" "核对热点接口的 IPv6 邻居" &&
assert_eq "1" "$(grep -c '^iptables-restore|.*--noflush' "$MOCK_LOG")" "single v4 --noflush commit" &&
assert_eq "1" "$(grep -c '^ip6tables-restore|.*--noflush' "$MOCK_LOG")" "single v6 --noflush commit" &&
assert_contains "$(cat "$MOCK_LOG.v4batch")" "-A HNC_AL_C1 -s 203.0.113.10 -j MARK --set-xmark 0x04000000/0xfc000000" "v4 rule in batch" &&
assert_contains "$(cat "$MOCK_LOG.v6batch")" "-A HNC_APP_LIMIT_DOWN -d 2001:db8:43::10 -g HNC_AL_C1" "客户端 IPv6 进入对应子链" &&
assert_not_contains "$(cat "$MOCK_LOG.v6batch")" "2001:db8:43::11" "不得匹配其他设备的 IPv6" &&
assert_contains "$(cat "$MOCK_LOG.v6batch")" "-A HNC_AL_C1 -s 2408:8000::10 -j MARK --set-xmark 0x04000000/0xfc000000" "v6 rule in batch" &&
test_pass
mock_teardown

test_start "v5.37: apply_app_limits falls back cleanly when iptables-restore --noflush fails"
v537_make_env
tc_app_bind "$HNC_TEST_DIR"
{
    printf '#!%s\n' "${HNC_TEST_SH:-/system/bin/sh}"
    cat <<'EOF'
exit 1
EOF
} > "$MOCK_BIN_DIR/iptables-restore"
chmod +x "$MOCK_BIN_DIR/iptables-restore"
echo "aa:bb:cc:dd:ee:01 bilibili 5" > "$HNC_DIR/data/app_limits.flat"
echo "198.51.100.7 bilibili aa:bb:cc:dd:ee:01" > "$HNC_DIR/run/ip_app_map.flat"
sh "$HNC_DIR/bin/apply_app_limits.sh"
assert_contains "$(cat "$MOCK_LOG")" "-A HNC_AL_C1 -s 198.51.100.7 -j MARK --set-xmark 0x04000000/0xfc000000" "per-rule fallback executed" &&
test_pass
mock_teardown

test_start "v5.37: apply_app_qos commits HNC_APP_QOS_IP via single --noflush batch"
v537_make_env
. "$HNC_REPO_ROOT/test/fixtures/tc_app_env.sh"
tc_app_bind "$HNC_TEST_DIR" 5 20Mbit
echo '{"devices":{"aa:bb:cc:dd:ee:01":{"mark_id":5,"app_qos":true}}}' > "$HNC_DIR/data/rules.json"
{
    printf '#!%s\n' "${HNC_TEST_SH:-/system/bin/sh}"
    cat <<'EOF'
echo "iptables-restore|$*" >> "$MOCK_LOG"
cat > "$MOCK_LOG.qos_v4"
sh "$HNC_DIR/app_restore_mock" iptables < "$MOCK_LOG.qos_v4"
EOF
} > "$MOCK_BIN_DIR/iptables-restore"
chmod +x "$MOCK_BIN_DIR/iptables-restore"
cat > "$HNC_DIR/run/app_qos.plan" <<'EOF'
iface wlan2
dev 5 aa:bb:cc:dd:ee:01 192.168.43.10
ip 1 203.0.113.88
ip 3 203.0.113.99
EOF
sh "$HNC_DIR/bin/apply_app_qos.sh"
assert_exit_zero "$?" "双栈批次读回成功" &&
assert_eq "1" "$(grep -c '^iptables-restore|.*--noflush' "$MOCK_LOG")" "single qos --noflush commit" &&
assert_contains "$(cat "$MOCK_LOG.qos_v4")" "-A HNC_APP_QOS_IP -s 203.0.113.88 -m mark --mark 0x0/0xfc000000 -j MARK --set-xmark 0x01000000/0x03000000" "RT rule in batch" &&
test_pass
mock_teardown

test_start "v5.37: tc_manager global_shaper_tune hot-updates 1:1 ceil without resetting 1:9999 leaf"
. "$HNC_REPO_ROOT/test/fixtures/shaper_env.sh"
shaper_test_env
sh "$HNC_DIR/bin/tc_manager.sh" global_shaper_tune wlan2 68mbit 18mbit &&
assert_eq "68mbit" "$(cat "$HNC_DIR/tc-wlan2.main")" "downlink readback" &&
assert_eq "18mbit" "$(cat "$HNC_DIR/tc-ifb0.main")" "uplink readback" &&
assert_contains "$(cat "$MOCK_LOG")" "class change dev wlan2 parent 1: classid 1:1 htb rate 68mbit ceil 68mbit" "downlink hot-tuned" &&
assert_contains "$(cat "$MOCK_LOG")" "class change dev ifb0 parent 1: classid 1:1 htb rate 18mbit ceil 18mbit" "uplink hot-tuned" &&
assert_eq "0" "$(grep -c 'parent 1:9999' "$MOCK_LOG")" "1:9999 AQM leaf untouched" &&
test_pass
mock_teardown

test_start "v5.37: iptables_manager set_isolation installs dual-stack HNC_ISOLATE drop chain"
v537_make_env
. "$HNC_REPO_ROOT/test/helpers/iptables_mock.sh"
install_iptables_mock "$MOCK_BIN_DIR"
sh "$HNC_DIR/bin/iptables_manager.sh" set_isolation wlan2 on &&
assert_eq 1 "$(grep -cxF -- '-A FORWARD -j HNC_ISOLATE' "$HNC_DIR/run/ip6tables.filter")" &&
assert_contains "$(cat "$MOCK_LOG")" "-A HNC_ISOLATE -i wlan2 -o wlan2 -j DROP" "L3 client isolation DROP installed" &&
test_pass
mock_teardown
