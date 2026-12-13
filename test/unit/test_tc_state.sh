#!/system/bin/sh
# 核验每次操作后的可见状态，宿主不运行真实网络命令。
. "$HNC_REPO_ROOT/test/fixtures/tc_env.sh"

tc_state_limit_preserves() {
    local request="$1" pair="$2" before after
    # shellcheck disable=SC2086
    tc_state_run set_delay wlan2 5 $request 192.168.43.5 strict > "$HNC_DIR/set.out" || return 1
    grep -qx DELAY_APPLY_MODE=full "$HNC_DIR/set.out" || return 1
    before=$(cat "$HNC_DIR/tc-wlan2.leaf" "$HNC_DIR/tc-ifb0.leaf")
    echo "$before" | grep -Eq 'delay [1-9]| [1-9][0-9]*ms 25%|loss 1.5%' || return 1
    # shellcheck disable=SC2086
    tc_state_run set_limit wlan2 5 $pair 192.168.43.5 >/dev/null || return 1
    after=$(cat "$HNC_DIR/tc-wlan2.leaf" "$HNC_DIR/tc-ifb0.leaf")
    [ "$before" = "$after" ] && ! grep -q 'qdisc show dev .* parent ' "$MOCK_LOG"
}
for request in '101 10 1.5' '100 0 0' '0 0 1.5' '0 12 0'; do
    for pair in '3 0' '0 0' '3 3'; do
        test_start "AOSP tc：重设设备带宽 $pair 保留原弱网 $request"
        tc_state_env
        if tc_state_limit_preserves "$request" "$pair"; then test_pass
        else test_fail "操作未成功、下发参数不完整或后续限速覆盖了弱网"; fi
        mock_teardown
    done
done

test_start "AOSP tc：精确匹配设备叶子，邻居 1:50 有延迟，当前 1:5 的普通占位队列仍应按 60Mbps 调整"
tc_state_env
touch "$HNC_DIR/tc-wlan2.sibling"
echo 'netem delay 0ms limit 100' > "$HNC_DIR/tc-wlan2.leaf"
if tc_state_run set_limit wlan2 5 60 0 192.168.43.5 >/dev/null &&
   grep -q 'limit 251$' "$HNC_DIR/tc-wlan2.leaf" && ! grep -q 'qdisc show dev .* parent' "$MOCK_LOG"; then test_pass
else test_fail "占位队列载包数没有随速率更新"; fi
mock_teardown
