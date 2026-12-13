#!/system/bin/sh
. "$HNC_REPO_ROOT/test/fixtures/shaper_env.sh"

test_start "全局控制只允许操作当前代的 HNC 根"
shaper_test_env
echo 66 > "$HNC_SYS_NET/wlan2/ifindex"
tc_state_run global_shaper_tune wlan2 80mbit 4mbit; rc=$?
assert_ne "0" "$rc" "新接口不能继承旧归属" &&
assert_eq 0 "$(grep -Ec 'class (add|change|replace)' "$MOCK_LOG")" "接口改代后不得改任一根" && test_pass
mock_teardown

test_start "只上传缺少真实重定向时不先清空原下载"
shaper_test_env
touch "$HNC_DIR/tc-wlan2.no-redirect"
echo '{"uplink_supported":false}' > "$HNC_DIR/run/capabilities.json"
tc_state_run global_shaper wlan2 on 0 4mbit; rc=$?
assert_ne "0" "$rc" "仅上行不可用应失败" &&
assert_eq "100Mbit" "$(cat "$HNC_DIR/tc-wlan2.main")" "下载保持" &&
assert_eq 0 "$(grep -Ec 'class (add|change|replace)' "$MOCK_LOG")" "不应修改" && test_pass
mock_teardown

test_start "双向缺少上传路径仅报告下行"
shaper_test_env
touch "$HNC_DIR/tc-wlan2.no-redirect"
result=$(tc_state_run global_shaper_tune wlan2 99kbit 4mbit); rc=$?
assert_eq "8" "$rc" "部分状态不可伪装为成功" &&
assert_contains "$result" "GLOBAL_SHAPER=down_only" "标记" &&
assert_eq "99kbit" "$(cat "$HNC_DIR/tc-wlan2.main")" "保留下行精度" &&
assert_eq "50Mbit" "$(cat "$HNC_DIR/tc-ifb0.main")" "离线的上传树不应改变" && test_pass
mock_teardown

for shaper_fault in reject ignore; do
    test_start "全局调速上行 $shaper_fault 后恢复两方向"
    shaper_test_env
    touch "$HNC_DIR/tc-ifb0.$shaper_fault"
    tc_state_run global_shaper_tune wlan2 75mbit 5mbit; rc=$?
    assert_ne "0" "$rc" "未生效应失败" &&
    assert_eq "100Mbit" "$(cat "$HNC_DIR/tc-wlan2.main")" "回滚原下载" &&
    assert_eq "50Mbit" "$(cat "$HNC_DIR/tc-ifb0.main")" "保留原上传" && test_pass
    mock_teardown
done

test_start "全局关闭需核实清零，读取不确定时不先改下载"
shaper_test_env
touch "$HNC_DIR/tc-ifb0.class-unreadable"
tc_state_run global_shaper wlan2 off; rc=$?
assert_ne "0" "$rc" "读取失败" &&
assert_eq "100Mbit" "$(cat "$HNC_DIR/tc-wlan2.main")" "不改下载" &&
assert_eq "50Mbit" "$(cat "$HNC_DIR/tc-ifb0.main")" "不改上传" && test_pass
mock_teardown

test_start "全局整形热变更严格检查参数"
shaper_test_env
tc_state_run global_shaper_tune wlan2 100mbit 12000000kbit; rc=$?
tc_state_run global_shaper_tune wlan2 bad 1mbit; rc2=$?
assert_ne "0" "$rc" "超界" && assert_ne "0" "$rc2" "错误单位" &&
assert_eq 0 "$(grep -Ec 'class (add|change|replace)' "$MOCK_LOG")" "无写入" && test_pass
mock_teardown
