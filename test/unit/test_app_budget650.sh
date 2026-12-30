#!/system/bin/sh
# 使用项目已有脚本回读夹具检查参数及错误路径。真实流量另见 test/sim/app_budget650。
. "$HNC_REPO_ROOT/test/fixtures/tc_app_env.sh"

ab_init() {
    mock_setup
    tc_app_bind "$HNC_TEST_DIR"
    ab_mac=02:11:22:33:44:05
    ab_classes="$HNC_DIR/app-tc.classes"
    ab_slots="$HNC_DIR/run/app_limits.slots.sig"
    ab_flat="$HNC_DIR/data/app_limits.flat"
    ab_map="$HNC_DIR/run/ip_app_map.flat"
    echo 'ACTIVE:wlan2' >"$HNC_DIR/run/hnc_state"
    echo '{"devices":{"02:11:22:33:44:05":{"mark_id":5}},"global_shaper_enabled":true,"global_shaper_down":10}' >"$HNC_DIR/data/rules.json"
    echo '{"02:11:22:33:44:05":{"ip":"192.168.43.55","online":true}}' >"$HNC_DIR/data/devices.json"
    printf '%s no_target 1\n%s douyin 4\n%s bilibili 9\n' "$ab_mac" "$ab_mac" "$ab_mac" > "$ab_flat"
    printf '203.0.113.10 douyin %s\n203.0.113.11 bilibili %s\n' "$ab_mac" "$ab_mac" > "$ab_map"
}
ab_apply() {
    sh "$HNC_DIR/bin/apply_app_limits.sh" >"$HNC_DIR/logs/app_budget.out" 2>&1
    ab_rc=$?
    if [ "$ab_rc" != "$1" ]; then tail -n 5 "$HNC_DIR/logs/app_budget.out" "$HNC_DIR/logs/app_limits.log"; fi
    assert_eq "$1" "$ab_rc"
}
ab_shared() {
    sed -i '/htb 1:1 root/s/1000Mbit/10Mbit/g; /htb 1:9999 /s/rate 1000Mbit/rate 512bit/' "$ab_classes"
}
test_start "应用新建设备不继承旧总速率，只有实际下发的地址占用槽位。支持精确读回 128/512 bit"
ab_init
ab_shared && ab_apply 0 &&
assert_contains "$(cat "$ab_classes")" '1:5 parent 1:1 prio 0 rate 512bit ceil 1000000kbit burst 1600b cburst 200k' &&
assert_contains "$(cat "$ab_classes")" '1:9001 parent 1:5 prio 0 rate 128bit ceil 4000kbit burst 1600b' &&
assert_contains "$(cat "$ab_classes")" '1:9002 parent 1:5 prio 0 rate 128bit ceil 9000kbit burst 1600b' &&
assert_contains "$(cat "$ab_classes")" '1:9e05 parent 1:5 prio 2 rate 512bit ceil 1000000kbit burst 1600b cburst 200k' &&
assert_eq "$(printf 'wlan2 5\nwlan2 5 5 %s douyin 1 4000\nwlan2 5 5 %s bilibili 2 9000' "$ab_mac" "$ab_mac")" "$(cat "$ab_slots")" &&
: >"$MOCK_LOG" && ab_apply 0 &&
assert_eq '' "$(grep -E '^tc\|(class|qdisc|filter) (add|del|change|replace) ' "$MOCK_LOG")" &&
echo 'wlan2 7' > "$ab_slots" &&
ab_apply 0 && assert_contains "$(cat "$ab_slots")" "wlan2 5 5 $ab_mac douyin 1 4000" &&
sed -i '/htb 1:9001 /s/rate 128bit/rate 136bit/' "$ab_classes" &&
ab_apply 0 && assert_contains "$(cat "$ab_classes")" '1:9001 parent 1:5 prio 0 rate 128bit' &&
: > "$ab_flat" && ab_apply 0 && assert_file_not_exists "$ab_slots" &&
assert_not_contains "$(cat "$ab_classes")" 'parent 1:5 ' && test_pass
mock_teardown

test_start "无目标时仅登记当前代次，再次上线从第一个活动槽开始"
ab_init
: > "$ab_map" && ab_apply 0 && assert_eq "wlan2 5" "$(cat "$ab_slots")" &&
echo "203.0.113.11 bilibili $ab_mac" >"$ab_map" && ab_apply 0 &&
assert_eq "$(printf 'wlan2 5\nwlan2 5 5 %s bilibili 1 9000' "$ab_mac")" "$(cat "$ab_slots")" &&
assert_contains "$(cat "$ab_classes")" '1:9001 parent 1:5 prio 0 rate 9000kbit ceil 9000kbit' &&
test_pass
mock_teardown

test_start "激活后祖先总预算不足，拒绝把写入回执误报为限速生效"
ab_init
ab_shared
tc_app_parent "$HNC_DIR" 5 20Mbit
sed -i '/htb 1:5 /s/rate 20Mbit/rate 512bit/' "$ab_classes"
echo 'class htb 1:7777 parent 1:1 prio 2 rate 9998848bit ceil 10Mbit' >> "$ab_classes"
ab_apply 14 && assert_file_exists "$HNC_DIR/run/app_limit.dirty" &&
assert_file_not_exists "$ab_slots" &&
assert_contains "$(cat "$ab_classes")" '1:7777 parent 1:1 prio 2 rate 9998848bit ceil 10Mbit' &&
test_pass
mock_teardown

test_start "极低设备上限不足以分配应用保底时，拒绝成功回执并保留待办"
ab_init
tc_app_parent "$HNC_DIR" 5 1kbit
: > "$ab_flat"; : > "$ab_map"
for i in 1 2 3 4 5 6 7; do
    echo "$ab_mac app$i 1" >> "$ab_flat"
    echo "203.0.113.$i app$i $ab_mac" >> "$ab_map"
done
ab_apply 14 && assert_file_exists "$HNC_DIR/run/app_limit.dirty" &&
assert_file_not_exists "$ab_slots" &&
assert_not_contains "$(cat "$ab_classes")" 'parent 1:5 ' &&
assert_contains "$(cat "$HNC_DIR/app-tc.leaves")" '1005: parent 1:5' &&
test_pass
mock_teardown
