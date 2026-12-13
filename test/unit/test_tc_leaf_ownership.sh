#!/system/bin/sh
. "$HNC_REPO_ROOT/test/fixtures/tc_env.sh"
leaf_refused() {
    ! grep -Eq "^tc\\|(class|qdisc) (add|change|replace|del) dev $1 .*(classid 1:5|parent 1:5|root)" "$MOCK_LOG"
}
for action in delay sqm limit remove cleanup; do
    test_start "设备叶子：$action 前保护已确认父类上的外部 handle"
    tc_state_env
    echo 7005 > "$HNC_DIR/tc-wlan2.handle"
    echo 'fq_codel limit 100' > "$HNC_DIR/tc-wlan2.leaf"
    case "$action" in
        delay) set -- set_delay wlan2 5 50 0 0 192.168.43.5 ;;
        sqm) echo 'fq_codel limit 100' > "$HNC_DIR/tc-ifb0.leaf"; set -- set_sqm wlan2 5 on 192.168.43.5 ;;
        limit) set -- set_limit wlan2 5 6 0 192.168.43.5 ;;
        remove) set -- remove wlan2 5 ;;
        cleanup) set -- cleanup wlan2 ;;
    esac
    if ! tc_state_run "$@" > "$HNC_DIR/out" && leaf_refused wlan2 &&
        grep -qx 7005 "$HNC_DIR/tc-wlan2.handle" && [ -f "$HNC_DIR/tc-wlan2.rate" ]; then test_pass
    else test_fail "未知设备叶子被采用、覆盖或清理"; fi
    mock_teardown
done

for fault in wrong_kind wrong_direction unknown_default; do
    test_start "设备叶子：$fault 阻断整根释放"
    tc_state_env
    case "$fault" in
        wrong_kind) echo 'tbf rate 1mbit latency 50ms' > "$HNC_DIR/tc-wlan2.leaf" ;;
        wrong_direction) echo 2005 > "$HNC_DIR/tc-wlan2.handle" ;;
        unknown_default)
            touch "$HNC_DIR/tc-wlan2.default"
            echo 'qdisc fq_codel b999: parent 1:9999' > "$HNC_DIR/tc-wlan2.default-leaf" ;;
    esac
    if ! tc_state_run cleanup wlan2 > "$HNC_DIR/out" && leaf_refused wlan2 &&
        ! grep -q 'qdisc del dev wlan2 root' "$MOCK_LOG" && [ -f "$HNC_DIR/run/tc_ifindex_wlan2" ]; then test_pass
    else test_fail "删除了含外部叶子的 HTB 根"; fi
    mock_teardown
done

for handle in 0 1005 3005; do
    test_start "设备叶子：保留内核默认或已知主/备 handle=$handle 兼容"
    tc_state_env
    echo "$handle" > "$HNC_DIR/tc-wlan2.handle"
    echo 'fq_codel limit 100' > "$HNC_DIR/tc-wlan2.leaf"
    if tc_state_run set_delay wlan2 5 20 0 0 192.168.43.5 > "$HNC_DIR/out" &&
        grep -q 'delay 10ms' "$HNC_DIR/tc-wlan2.leaf" &&
        tc_state_run cleanup wlan2 > "$HNC_DIR/out"; then test_pass
    else test_fail "合法主备句柄或自动叶子被误拦截"; fi
    mock_teardown
done

for scenario in unknown_slot no_filter wrong_mask wrong_mark foreign_action; do
    test_start "设备子树：$scenario 不能仅按类号认领或删除"
    tc_state_env
    echo 'class htb 1:9001 parent 1:5 rate 1Mbit' > "$HNC_DIR/tc-wlan2.classes"
    echo 'filter protocol all pref 1 fw chain 0 handle 0x04000000/0xfc000000 classid 1:9001' > "$HNC_DIR/tc-wlan2.childfilters"
    case "$scenario" in
        unknown_slot) echo 'class htb 1:9040 parent 1:5 rate 1Mbit' >> "$HNC_DIR/tc-wlan2.classes" ;;
        no_filter) : > "$HNC_DIR/tc-wlan2.childfilters" ;;
        wrong_mask) sed -i 's/fc000000/fd000000/' "$HNC_DIR/tc-wlan2.childfilters" ;;
        wrong_mark) sed -i 's/04000000/08000000/' "$HNC_DIR/tc-wlan2.childfilters" ;;
        foreign_action) echo ' action order 1: mirred (Egress Redirect to device ifb1)' >> "$HNC_DIR/tc-wlan2.childfilters" ;;
    esac
    if ! tc_state_run remove wlan2 5 > "$HNC_DIR/out" &&
        ! tc_state_run cleanup wlan2 > "$HNC_DIR/out" &&
        ! grep -Eq 'tc\|(filter del dev wlan2 parent 1:|class del dev wlan2|qdisc del dev wlan2 root)' "$MOCK_LOG" &&
        [ -s "$HNC_DIR/tc-wlan2.classes" ]; then test_pass
    else test_fail "错误认领或移除了不满足签名的对象"; fi
    mock_teardown
done

test_start "限速预检：下行已有外部叶子时上行仍保留原 3Mbit"
tc_state_env
echo 7005 > "$HNC_DIR/tc-wlan2.handle"
if ! tc_state_run set_limit wlan2 5 10 2 192.168.43.5 > "$HNC_DIR/out" &&
    grep -qx 3Mbit "$HNC_DIR/tc-ifb0.rate" &&
    ! grep -Eq 'tc\|(class|qdisc|filter) (add|change|replace|del) dev ifb0' "$MOCK_LOG"; then test_pass
else test_fail "先写了上行，随后才发现下行不可写"; fi
mock_teardown

for invalid in 'set_limit wlan2 5 8 0 ::BAD:xyz' 'set_delay wlan2 5 20 1 1 10.1.1.1/8' 'set_sqm wlan2 5 on 10.256.0.1' 'ensure_class wlan2 5 1.2.3' 'set_delay ifb0 5 10 0 0 -'; do
    test_start "设备参数预检：$invalid 无副作用"
    tc_state_env
    set -- $invalid
    if ! tc_state_run "$@" > "$HNC_DIR/out" &&
        ! grep -Eq 'tc\|(class|qdisc|filter) (add|change|replace|del)' "$MOCK_LOG"; then test_pass
    else test_fail "非法接口或 IP 参数触发了写入"; fi
    mock_teardown
done
