#!/system/bin/sh
# 完整调用应用限速脚本。tc、iptables 及 sysfs 都只能访问 mock_setup 的临时状态。
. "$HNC_REPO_ROOT/test/fixtures/tc_app_env.sh"

app_batch_seed() {
    mock_setup
    tc_app_bind "$HNC_TEST_DIR" 5 5Mbit
    tc_app_parent "$HNC_TEST_DIR" 6 6Mbit
    if [ "$drift" = u32 ]; then echo 'filter add .* matchall ' > "$HNC_DIR/app-tc.reject"; fi
    echo ACTIVE:wlan2 > "$HNC_DIR/run/hnc_state"
    echo '{"devices":{"aa:bb:cc:dd:ee:05":{"mark_id":5,"limit_enabled":true,"down_mbps":5},"aa:bb:cc:dd:ee:06":{"mark_id":6,"limit_enabled":true,"down_mbps":6}}}' > "$HNC_DIR/data/rules.json"
    echo '{"aa:bb:cc:dd:ee:05":{"ip":"192.168.43.55","online":true},"aa:bb:cc:dd:ee:06":{"ip":"192.168.43.66","online":true}}' > "$HNC_DIR/data/devices.json"
    printf '%s\n' 'aa:bb:cc:dd:ee:05 a 2' 'aa:bb:cc:dd:ee:06 b 3' > "$HNC_DIR/data/app_limits.flat"
    printf '203.0.113.5\ta\taa:bb:cc:dd:ee:05\n203.0.113.6\tb\taa:bb:cc:dd:ee:06\n' > "$HNC_DIR/run/ip_app_map.flat"
    sh "$HNC_DIR/bin/apply_app_limits.sh" >/dev/null 2>&1 && [ -s "$HNC_DIR/run/app_limits.full_state.sig" ] &&
        grep -q '^class htb 1:9001 parent 1:5 ' "$HNC_DIR/app-tc.classes" &&
        grep -q '^class htb 1:9002 parent 1:6 ' "$HNC_DIR/app-tc.classes"
}

for drift in none rate leaf fw matchall u32 generation; do
    test_start "应用限速双设备同一轮回读：$drift"
    if ! app_batch_seed; then test_fail "预置失败"; mock_teardown; continue; fi
    case "$drift" in
        rate) sed -i '/^class htb 1:9002 /s/ceil 3000kbit/ceil 1234kbit/' "$HNC_DIR/app-tc.classes" ;;
        leaf) sed -i '/ parent 1:9e06$/d' "$HNC_DIR/app-tc.leaves" ;;
        fw) sed -i 's/0xfc000000/0x0f000000/' "$HNC_DIR/app-tc.filters.1:6" ;;
        matchall) sed -i 's/flowid 1:9e06/flowid 1:9e05/' "$HNC_DIR/app-tc.filters.1:6" ;;
        u32) sed -i 's@00000000/00000000@00000001/ffffffff@' "$HNC_DIR/app-tc.filters.1:6" ;;
        generation)
            mv "$MOCK_BIN_DIR/tc" "$HNC_DIR/tc-original"
            { echo "#!$HNC_TEST_SH"; cat <<'MOCK'
if [ "$*" = 'filter show dev wlan2 parent 1:5' ]; then
    echo 8 > "$HNC_SYS_NET/wlan2/ifindex"
fi
exec "$HNC_DIR/tc-original" "$@"
MOCK
            } > "$MOCK_BIN_DIR/tc"
            chmod +x "$MOCK_BIN_DIR/tc"
            ;;
    esac
    : > "$MOCK_LOG"
    batch_rc=0
    sh "$HNC_DIR/bin/apply_app_limits.sh" >/dev/null 2>&1 || batch_rc=$?
    case "$drift" in
        none)
            assert_eq 0 "$batch_rc" &&
            assert_eq 1 "$(grep -c '^tc|class show ' "$MOCK_LOG")" "一轮只需一次 class dump" &&
            assert_eq 1 "$(grep -c '^tc|qdisc show ' "$MOCK_LOG")" "一轮只需一次 qdisc dump" &&
            assert_eq 1 "$(grep -c '^tc|filter show dev wlan2 parent 1:5$' "$MOCK_LOG")" &&
            assert_eq 1 "$(grep -c '^tc|filter show dev wlan2 parent 1:6$' "$MOCK_LOG")" &&
            assert_eq 0 "$(grep -Ec '^tc\|(class|filter|qdisc) (del|change|add|replace)' "$MOCK_LOG")" "无变化不应写入" &&
            test_pass ;;
        rate|leaf)
            if [ "$batch_rc" = 0 ] &&
                grep -q '^class htb 1:9002 parent 1:6 .*ceil 3000kbit' "$HNC_DIR/app-tc.classes" &&
                grep -q ' parent 1:9e06$' "$HNC_DIR/app-tc.leaves" &&
                grep -q '^tc|class add .*classid 1:9002 ' "$MOCK_LOG"; then test_pass
            else test_fail "未检测出第二个设备受损的速率、叶子或未修复"; fi ;;
        fw|matchall|u32)
            assert_ne 0 "$batch_rc" &&
            assert_file_not_exists "$HNC_DIR/run/app_limits.full_state.sig" &&
            assert_mock_not_called 'filter del dev wlan2 parent 1:6 ' &&
            assert_mock_not_called 'class del dev wlan2 parent 1:6 ' &&
            test_pass ;;
        generation)
            if [ "$batch_rc" != 0 ] && [ ! -f "$HNC_DIR/run/app_limits.full_state.sig" ] &&
                [ -e "$HNC_DIR/run/app_limit.dirty" ] &&
                ! grep -Eq '^tc\|(class|filter|qdisc) (del|change|add|replace)|^ip6?tables\|.* -[AFIDX] ' "$MOCK_LOG"; then
                test_pass
            else test_fail "批量校验中途接口换代应停止所有写入并留待重试"; fi ;;
    esac
    mock_teardown
done
