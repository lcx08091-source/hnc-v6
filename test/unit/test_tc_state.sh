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

for mode in ifb_down no_redirect wrong_target unsupported only_ip; do
    test_start "弱网：IFB 链路不足（$mode）时全部 RTT 放在下行，并清掉旧上行延迟"
    tc_state_env
    case "$mode" in
        ifb_down) touch "$HNC_DIR/tc-ifb0.down" ;;
        no_redirect) touch "$HNC_DIR/tc-wlan2.no-redirect" ;;
        wrong_target) printf 'filter protocol all pref 2 matchall\n mirred redirect dev ifb01\n' > "$HNC_DIR/tc-wlan2.ingress" ;;
        only_ip) printf 'filter protocol ip pref 2 matchall\n mirred redirect dev ifb0\n' > "$HNC_DIR/tc-wlan2.ingress" ;;
        unsupported) echo '{"uplink_supported":false}' > "$HNC_DIR/run/capabilities.json" ;;
    esac
    if tc_state_run set_delay wlan2 5 101 0 0 192.168.43.5 strict > "$HNC_DIR/set.out" &&
        grep -qx 'DELAY_APPLY_MODE=egress_only' "$HNC_DIR/set.out" &&
        grep -q 'delay 101ms' "$HNC_DIR/tc-wlan2.leaf" &&
        ! grep -Eq 'delay [1-9]|loss [1-9]' "$HNC_DIR/tc-ifb0.leaf"; then test_pass
    else test_fail "IFB 检查失效，或旧的 10ms/1% 仍留在上行"; fi
    mock_teardown
done

test_start "弱网：只有同接口同类的上行既有规则才能降级清理，拒绝写上行时不覆盖旧下行"
tc_state_env
touch "$HNC_DIR/tc-ifb0.qdisc-reject"
if ! tc_state_run set_delay wlan2 5 101 7 1.5 192.168.43.5 strict > "$HNC_DIR/set.out" &&
    grep -q 'delay 10ms loss 1%' "$HNC_DIR/tc-wlan2.leaf" &&
    grep -q 'delay 10ms loss 1%' "$HNC_DIR/tc-ifb0.leaf"; then test_pass
else test_fail "上行旧规则仍存在，却误报下行降级成功"; fi
mock_teardown

test_start "弱网：上行空占位队列拒绝写入时可安全降级，下行 RTT 仍为 101ms"
tc_state_env
echo 'netem delay 0ms limit 100' > "$HNC_DIR/tc-ifb0.leaf"
touch "$HNC_DIR/tc-ifb0.qdisc-reject"
if tc_state_run set_delay wlan2 5 101 7 1.5 192.168.43.5 strict > "$HNC_DIR/set.out" &&
    grep -qx DELAY_APPLY_MODE=egress_only "$HNC_DIR/set.out" &&
    grep -q 'delay 101ms 7ms .*loss 1.5%' "$HNC_DIR/tc-wlan2.leaf"; then test_pass
else test_fail "应该可以在无旧上行弱网时降级"; fi
mock_teardown

for fault in qdisc-reject qdisc-ignore qdisc-unreadable class-unreadable; do
    test_start "弱网：$fault 不可误判为清除成功"
    tc_state_env
    touch "$HNC_DIR/tc-wlan2.$fault"
    if ! tc_state_run set_delay wlan2 5 0 0 0 192.168.43.5 > "$HNC_DIR/set.out" &&
        grep -q 'delay 10ms loss 1%' "$HNC_DIR/tc-wlan2.leaf" &&
        grep -q 'delay 10ms loss 1%' "$HNC_DIR/tc-ifb0.leaf"; then test_pass
    else test_fail "清除误报成功或破坏了另一方向"; fi
    mock_teardown
done

test_start "弱网：命令成功但下行参数未改变时拒绝报告成功，并还原上行"
tc_state_env
touch "$HNC_DIR/tc-wlan2.qdisc-ignore"
if ! tc_state_run set_delay wlan2 5 101 7 1.5 192.168.43.5 strict > "$HNC_DIR/set.out" &&
    grep -q 'delay 10ms loss 1%' "$HNC_DIR/tc-wlan2.leaf" &&
    grep -q 'delay 10ms loss 1%' "$HNC_DIR/tc-ifb0.leaf"; then test_pass
else test_fail "下行参数未变时仍报告成功或上行规则残留"; fi
mock_teardown

test_start "弱网：下行成功但上行清除失败时不得误报，恢复原下行"
tc_state_env
touch "$HNC_DIR/tc-ifb0.qdisc-reject"
if ! tc_state_run set_delay wlan2 5 0 0 0 192.168.43.5 > "$HNC_DIR/set.out" &&
    grep -q 'delay 10ms loss 1%' "$HNC_DIR/tc-wlan2.leaf" &&
    grep -q 'delay 10ms loss 1%' "$HNC_DIR/tc-ifb0.leaf"; then test_pass
else test_fail "只清了一半，需回到原有规则"; fi
mock_teardown

test_start "弱网：受限机型无 IFB 设备允许明确仅下行，拒绝访问 IFB 则不能断言已清理"
tc_state_env
echo '{"uplink_supported":false}' > "$HNC_DIR/run/capabilities.json"
touch "$HNC_DIR/tc-ifb0.absent"
if tc_state_run set_delay wlan2 5 101 0 0 192.168.43.5 strict > "$HNC_DIR/set.out" &&
    grep -qx DELAY_APPLY_MODE=egress_only "$HNC_DIR/set.out"; then
    rm -f "$HNC_DIR/tc-ifb0.absent"
    touch "$HNC_DIR/tc-ifb0.deny"
    if ! tc_state_run set_delay wlan2 5 0 0 0 192.168.43.5 >/dev/null; then test_pass
    else test_fail "权限失败被当成没有 IFB"; fi
else test_fail "没有 IFB 的设备无法使用下行"; fi
mock_teardown

test_start "弱网：上行能力恢复后完整 RTT 可再次平分"
tc_state_env
touch "$HNC_DIR/tc-wlan2.no-redirect"
tc_state_run set_delay wlan2 5 101 0 0 192.168.43.5 strict > "$HNC_DIR/set1.out"
rm -f "$HNC_DIR/tc-wlan2.no-redirect"
if tc_state_run set_delay wlan2 5 101 0 0 192.168.43.5 strict > "$HNC_DIR/set2.out" &&
    grep -qx DELAY_APPLY_MODE=egress_only "$HNC_DIR/set1.out" &&
    grep -qx DELAY_APPLY_MODE=full "$HNC_DIR/set2.out" &&
    grep -q 'delay 51ms' "$HNC_DIR/tc-wlan2.leaf" &&
    grep -q 'delay 50ms' "$HNC_DIR/tc-ifb0.leaf"; then test_pass
else test_fail "上行恢复后仍保持错误的下行状态"; fi
mock_teardown
