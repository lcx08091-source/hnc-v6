#!/system/bin/sh
. "$HNC_REPO_ROOT/test/fixtures/shaper_env.sh"

commit_env() {
    shaper_test_env
    tc_state_caps true ifb_htb
    for nic in wlan2 ifb0; do
        echo 'rate 1Gbit ceil 1Gbit burst 200Kb cburst 200Kb quantum 200000 prio 0' > "$HNC_DIR/tc-$nic.background"
    done
    mv "$MOCK_BIN_DIR/tc" "$MOCK_BIN_DIR/tc.shaper"
    {
        echo "#!$HNC_TEST_SH"
        cat <<'TC'
real=${0%/*}/tc.shaper
case "$*" in
    'qdisc replace dev wlan2 parent 1:9999 '*)
        echo attempt >> "$HNC_DIR/aqm"
        if [ -f "$HNC_DIR/rotate-aqm" ]; then
            echo 73 > "$HNC_SYS_NET/wlan2/ifindex"
            exit 2
        fi ;;
    'class change dev ifb0 parent 1:1 classid 1:9999 htb rate 512bit '*)
        "$real" "$@" || exit 2
        if [ -f "$HNC_DIR/retune" ]; then
            sed -i 's/prio 3/prio 7/' "$HNC_DIR/tc-wlan2.background"
        fi
        exit 0 ;;
esac
exec "$real" "$@"
TC
    } > "$MOCK_BIN_DIR/tc"
    chmod +x "$MOCK_BIN_DIR/tc"
}

for fault in none rotate-aqm retune; do
    test_start "全局显式设置的叶子升级和跨方向补偿不覆盖后续更新 $fault"
    commit_env
    touch "$HNC_DIR/$fault"
    rc=0
    tc_state_run global_shaper wlan2 on 10mbit 4mbit > "$HNC_DIR/result" || rc=$?
    if [ "$fault" = none ]; then
        if [ "$rc" = 0 ] && grep -qx 'GLOBAL_SHAPER=on down=10mbit up=4mbit' "$HNC_DIR/result" &&
            grep -qx attempt "$HNC_DIR/aqm" && [ -s "$HNC_DIR/tc-ifb0.default-leaf" ]; then test_pass
        else test_fail "默认叶升级未完整应用"; fi
    elif [ "$rc" != 0 ] && grep -qx GLOBAL_SHAPER=rollback_failed "$HNC_DIR/result" &&
        grep -q 'rate 1Gbit ceil 1Gbit .*prio 0' "$HNC_DIR/tc-ifb0.background" &&
        (case "$fault" in
            rotate-aqm) [ "$(wc -l < "$HNC_DIR/aqm")" = 1 ] && [ ! -e "$HNC_DIR/tc-ifb0.default-leaf" ] ;;
            retune) grep -q 'rate 512bit .*prio 7' "$HNC_DIR/tc-wlan2.background" && [ ! -e "$HNC_DIR/aqm" ] ;;
        esac); then test_pass
    else test_fail "换代后继续重试、覆盖了后来的优先级或误报成功"; fi
    mock_teardown
done
