#!/system/bin/sh
# 只在 mock_setup 的临时 HNC 目录和有状态 tc/xtables 替身上重放。
. "$HNC_REPO_ROOT/test/fixtures/tc_app_env.sh"

app_idle_seed() {
    mock_setup
    tc_app_bind "$HNC_TEST_DIR" 5 5Mbit
    echo 'ACTIVE:wlan2' > "$HNC_DIR/run/hnc_state"
    echo '{"devices":{"aa:bb:cc:dd:ee:05":{"mark_id":5,"limit_enabled":true,"down_mbps":5}}}' > "$HNC_DIR/data/rules.json"
    echo '{"aa:bb:cc:dd:ee:05":{"ip":"192.168.43.55","online":true}}' > "$HNC_DIR/data/devices.json"
    echo 'aa:bb:cc:dd:ee:05 douyin 2' > "$HNC_DIR/data/app_limits.flat"
    echo '203.0.113.5 douyin aa:bb:cc:dd:ee:05' > "$HNC_DIR/run/ip_app_map.flat"
    app_sig="$HNC_DIR/run/app_limits.applied.sig"
    sh "$HNC_DIR/bin/apply_app_limits.sh" >/dev/null 2>&1
    app_boot=$?
    app_first=$(cat "$app_sig" 2>/dev/null)
    : > "$HNC_DIR/data/app_limits.flat"
}

test_start "最后一条应用限速撤销成功后释放签名，保留设备父类"
app_idle_seed
sh "$HNC_DIR/bin/apply_app_limits.sh" >/dev/null 2>&1
app_rc=$?
assert_eq 0 "$app_boot" &&
assert_contains "$app_first" '5/9001=2000:2000,' &&
assert_eq 0 "$app_rc" &&
assert_not_contains "$(cat "$HNC_DIR/app-tc.classes")" 'class htb 1:9001 ' &&
assert_contains "$(cat "$HNC_DIR/app-tc.classes")" 'class htb 1:5 parent 1:1 ' &&
assert_file_not_exists "$app_sig" &&
assert_file_not_exists "$HNC_DIR/run/app_limits.full_state.sig" &&
assert_file_not_exists "$HNC_DIR/run/app_limit.dirty" &&
test_pass
mock_teardown

test_start "历史空行签名在确认空树后被移除"
app_idle_seed
printf '\n' > "$app_sig"
sh "$HNC_DIR/bin/apply_app_limits.sh" >/dev/null 2>&1
app_rc=$?
assert_eq 0 "$app_boot" && assert_eq 0 "$app_rc" &&
assert_file_not_exists "$app_sig" &&
test_pass
mock_teardown

test_start "撤销未完成要保留重试信号，补清成功才释放签名"
app_idle_seed
echo '^filter del .*parent 1:5 ' > "$HNC_DIR/app-tc.reject"
sh "$HNC_DIR/bin/apply_app_limits.sh" >/dev/null 2>&1
app_rc=$?
assert_eq 0 "$app_boot" && assert_eq 14 "$app_rc" &&
assert_file_exists "$HNC_DIR/run/app_limit.dirty" &&
assert_eq "$app_first" "$(cat "$app_sig")" &&
rm -f "$HNC_DIR/app-tc.reject" &&
sh "$HNC_DIR/bin/apply_app_limits.sh" >/dev/null 2>&1 &&
assert_file_not_exists "$HNC_DIR/run/app_limit.dirty" &&
assert_file_not_exists "$app_sig" &&
test_pass
mock_teardown

test_start "恢复中断后重读限速目标，空配置收尾释放 processing"
app_idle_seed
: > "$HNC_DIR/run/app_limit.dirty.processing"
sh "$HNC_DIR/bin/apply_app_limits.sh" >/dev/null 2>&1
app_rc=$?
assert_eq 0 "$app_boot" && assert_eq 0 "$app_rc" &&
assert_file_not_exists "$app_sig" &&
assert_file_not_exists "$HNC_DIR/run/app_limit.dirty.processing" &&
test_pass
mock_teardown
