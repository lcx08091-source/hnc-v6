#!/system/bin/sh
. "$HNC_REPO_ROOT/test/fixtures/shaper_env.sh"

shaper_650_env() {
    shaper_test_env
    echo '{"tc_qos_mode":"precise","tc_qos_scale":50}' > "$HNC_DIR/data/rules.json"
    echo compat > "$HNC_DIR/run/tc_qos_mode"
    echo 'root_htb wlan2 5' > "$HNC_DIR/run/tc_qos_fallback"
    for dev in wlan2 ifb0; do
        echo 10Mbit > "$HNC_DIR/tc-$dev.main"
        echo '25Kb 25600b' > "$HNC_DIR/tc-$dev.buckets"
    done
}

test_start "全局同速切精确档，双向同时改桶且不套用设备比例"
shaper_650_env
tc_state_run global_shaper_tune wlan2 10mbit 10000kbit; rc=$?
tc_state_run global_shaper_tune wlan2 10mbit 10000kbit; again=$?
assert_eq 0 "$rc" "切档" &&
assert_eq 0 "$again" "同档重放" &&
assert_eq 2 "$(grep -c 'class change' "$MOCK_LOG")" "每方向仅一次" &&
assert_contains "$(cat "$MOCK_LOG")" "rate 10mbit ceil 10mbit burst 10k cburst 10k" "下行档位" &&
assert_contains "$(cat "$MOCK_LOG")" "rate 10000kbit ceil 10000kbit burst 10k cburst 10k" "上行档位" && test_pass
mock_teardown

test_start "同速换档时上行拒绝改桶，回滚原下行的两个桶"
shaper_650_env
echo '25Kb 24Kb' > "$HNC_DIR/tc-wlan2.buckets"
touch "$HNC_DIR/tc-ifb0.ignore"
result=$(tc_state_run global_shaper_tune wlan2 10mbit 10mbit); rc=$?
assert_ne 0 "$rc" "同速旧桶不得核验成功" &&
assert_contains "$result" "GLOBAL_SHAPER=failed_restored" "应完整恢复" &&
assert_eq '25600b 24576b' "$(cat "$HNC_DIR/tc-wlan2.buckets")" "两个桶独立还原" &&
assert_eq '25Kb 25600b' "$(cat "$HNC_DIR/tc-ifb0.buckets")" "保留原上传" && test_pass
mock_teardown

test_start "全局切档只修复有差异的桶，允许 tc 换算精度"
shaper_650_env
echo '10239b 10Kb' > "$HNC_DIR/tc-wlan2.buckets"
echo '10240b 25Kb' > "$HNC_DIR/tc-ifb0.buckets"
tc_state_run global_shaper_tune wlan2 10mbit 10mbit; rc=$?
assert_eq 0 "$rc" "修复后读回" &&
assert_eq 1 "$(grep -c 'class change' "$MOCK_LOG")" "只改一次" &&
assert_eq '10k 10k' "$(cat "$HNC_DIR/tc-ifb0.buckets")" "修复上行 cburst" && test_pass
mock_teardown

test_start "全局复位仍使用 1000 Mbit/s 和 200 KiB，缺少桶信息时拒绝预检"
shaper_650_env
echo '10Kb' > "$HNC_DIR/tc-ifb0.buckets"
tc_state_run global_shaper_tune wlan2 10mbit 10mbit; failed=$?
writes=$(grep -c 'class change' "$MOCK_LOG")
echo '10Kb 10Kb' > "$HNC_DIR/tc-ifb0.buckets"
tc_state_run global_shaper wlan2 off; rc=$?
assert_ne 0 "$failed" "缺少 cburst" &&
assert_eq 0 "$writes" "不得部分下发" &&
assert_eq 0 "$rc" "复位" &&
assert_eq 2 "$(grep -c 'rate 1000mbit ceil 1000mbit burst 200k cburst 200k' "$MOCK_LOG")" "双向复位" && test_pass
mock_teardown
