#!/system/bin/sh
. "$HNC_REPO_ROOT/test/fixtures/tc_env.sh"

sqm_zero_leaves() {
    for dev in wlan2 ifb0; do
        echo 'netem delay 0ms limit 100' > "$HNC_DIR/tc-$dev.leaf"
    done
    echo off > "$HNC_DIR/run/tc_leaf_aqm"
}
for kind in cake fq_codel fq sfq; do
    test_start "Linux TC：普通占位队列 → $kind → netem → $kind → 恢复占位队列"
    tc_state_env
    sqm_zero_leaves
    printf '{"chosen":"%s"}\n' "$kind" > "$HNC_DIR/run/qdisc_caps.json"
    if tc_state_run set_sqm wlan2 5 on 192.168.43.5 > "$HNC_DIR/sqm.out" &&
        grep -qx "SQM_QDISC=$kind" "$HNC_DIR/sqm.out" &&
        grep -qx "SQM_QDISC_UP=$kind" "$HNC_DIR/sqm.out" &&
        grep -q "^$kind" "$HNC_DIR/tc-wlan2.leaf" && grep -q "^$kind" "$HNC_DIR/tc-ifb0.leaf" &&
        tc_state_run set_delay wlan2 5 80 3 0 192.168.43.5 strict >/dev/null &&
        grep -q '^netem delay 40ms 3ms' "$HNC_DIR/tc-ifb0.leaf" &&
        tc_state_run set_delay wlan2 5 0 0 0 192.168.43.5 strict >/dev/null &&
        tc_state_run set_sqm wlan2 5 on 192.168.43.5 >/dev/null &&
        tc_state_run set_sqm wlan2 5 off 192.168.43.5 >/dev/null &&
        grep -q '^netem delay 0ms' "$HNC_DIR/tc-wlan2.leaf" && grep -q '^netem delay 0ms' "$HNC_DIR/tc-ifb0.leaf" &&
        ! grep -q 'qdisc del .*parent 1:5' "$MOCK_LOG"; then test_pass
    else test_fail "队列类型切换失败、读回不符或使用破坏性删除"; fi
    mock_teardown
done

test_start "SQM：上行无法装载 CAKE 时，分别报告下行 CAKE 和上行 fq_codel"
tc_state_env
sqm_zero_leaves
echo '{"chosen":"cake"}' > "$HNC_DIR/run/qdisc_caps.json"
touch "$HNC_DIR/tc-ifb0.reject-cake"
if tc_state_run set_sqm wlan2 5 on 192.168.43.5 > "$HNC_DIR/sqm.out" &&
    grep -qx SQM_APPLY_MODE=on "$HNC_DIR/sqm.out" &&
    grep -qx SQM_QDISC=cake "$HNC_DIR/sqm.out" && grep -q '^cake' "$HNC_DIR/tc-wlan2.leaf" &&
    grep -qx SQM_QDISC_UP=fq_codel "$HNC_DIR/sqm.out" && grep -q '^fq_codel' "$HNC_DIR/tc-ifb0.leaf"; then test_pass
else test_fail "上行独立降级后的回执与实际队列不符"; fi
mock_teardown

test_start "SQM：下行写入返回 0 但读回没有改变时不能算启用"
tc_state_env
sqm_zero_leaves
touch "$HNC_DIR/tc-wlan2.qdisc-ignore"
if ! tc_state_run set_sqm wlan2 5 on 192.168.43.5 >/dev/null &&
    grep -q '^netem' "$HNC_DIR/tc-ifb0.leaf"; then test_pass
else test_fail "误报 SQM 成功或提前改写了上行"; fi
mock_teardown

test_start "SQM：独立设备上行不生效要返回部分状态"
tc_state_env
sqm_zero_leaves
touch "$HNC_DIR/tc-ifb0.qdisc-ignore"
if tc_state_run set_sqm wlan2 5 on 192.168.43.5 > "$HNC_DIR/sqm.out" &&
    grep -qx SQM_APPLY_MODE=egress_only "$HNC_DIR/sqm.out"; then test_pass
else test_fail "上行无效却未返回部分成功"; fi
mock_teardown

for mode in active child; do
    test_start "SQM：拒绝覆盖占用的设备叶 $mode，允许关闭且不改变弱网/子类"
    tc_state_env
    if [ "$mode" = child ]; then sqm_zero_leaves; echo 'wlan2 5' > "$HNC_DIR/run/app_qos.state"; fi
    before=$(cat "$HNC_DIR/tc-wlan2.leaf" "$HNC_DIR/tc-ifb0.leaf")
    rc=0
    tc_state_run set_sqm wlan2 5 on 192.168.43.5 >/dev/null || rc=$?
    if [ "$rc" = 13 ] && tc_state_run set_sqm wlan2 5 off 192.168.43.5 >/dev/null &&
        [ "$before" = "$(cat "$HNC_DIR/tc-wlan2.leaf" "$HNC_DIR/tc-ifb0.leaf")" ]; then test_pass
    else test_fail "冲突未拒绝或关闭覆盖其他持有者"; fi
    mock_teardown
done
