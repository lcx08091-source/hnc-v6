#!/system/bin/sh
. "$HNC_REPO_ROOT/test/fixtures/tc_env.sh"

ifb_ready() {
    tc_state_run ensure_ingress wlan2 > "$HNC_DIR/out" &&
        grep -qx TC_IFB_PATH=verified "$HNC_DIR/out"
}
for mode in existing down missing empty_root missing_main missing_redirect no_matchall; do
    test_start "IFB 链路 $mode：检查 UP、主类、双栈导流，重复确认不改现有队列"
    tc_state_env
    case "$mode" in
        down) touch "$HNC_DIR/tc-ifb0.down" ;;
        missing)
            rm -f "$HNC_DIR/tc-ifb0.rate" "$HNC_DIR/tc-ifb0.leaf"
            rm -f "$HNC_DIR/net/ifb0/ifindex" "$HNC_DIR/run/tc_ifb_root_ifb0"
            touch "$HNC_DIR/tc-ifb0.absent" ;;
        empty_root)
            rm -f "$HNC_DIR/tc-ifb0.rate" "$HNC_DIR/tc-ifb0.leaf"
            echo 'qdisc noqueue 0: root' > "$HNC_DIR/tc-ifb0.root"
            touch "$HNC_DIR/tc-ifb0.no-main" ;;
        missing_main) touch "$HNC_DIR/tc-ifb0.no-main" ;;
        missing_redirect) touch "$HNC_DIR/tc-wlan2.no-redirect" ;;
        no_matchall) touch "$HNC_DIR/tc-wlan2.no-redirect" "$HNC_DIR/tc-wlan2.no-matchall" ;;
    esac
    if ifb_ready && [ ! -f "$HNC_DIR/tc-ifb0.down" ] &&
        [ ! -f "$HNC_DIR/tc-ifb0.absent" ] && [ ! -f "$HNC_DIR/tc-ifb0.no-main" ] &&
        { [ "$mode" != no_matchall ] || grep -q 'protocol ipv6 pref 3 u32' "$HNC_DIR/tc-wlan2.ingress"; } &&
        : > "$MOCK_LOG" && ifb_ready &&
        ! grep -Eq 'tc\|(filter|class|qdisc) (add|del|change|replace)' "$MOCK_LOG"; then test_pass
    else test_fail "链路未完整恢复或重复设置破坏已有规则"; fi
    mock_teardown
done

for mode in denied invalid_root blocked_up proposed_only mixed_priority missing_ipv6 disabled sfq_owner; do
    test_start "IFB 链路不可用 $mode：拒绝假成功，保留原有 filter 和外部 qdisc"
    tc_state_env
    case "$mode" in
        denied) touch "$HNC_DIR/tc-wlan2.filter-unreadable" ;;
        invalid_root) echo 'qdisc htb 10: root default 4' > "$HNC_DIR/tc-ifb0.root" ;;
        blocked_up) touch "$HNC_DIR/tc-ifb0.down" "$HNC_DIR/tc-ifb0.reject-up" ;;
        proposed_only) touch "$HNC_DIR/tc-wlan2.no-redirect" "$HNC_DIR/tc-wlan2.filter-ignore" ;;
        mixed_priority)
            printf 'filter protocol all pref 2 bpf chain 0 handle 0x1 external\n' > "$HNC_DIR/tc-wlan2.ingress" ;;
        missing_ipv6) touch "$HNC_DIR/tc-wlan2.no-redirect" "$HNC_DIR/tc-wlan2.no-matchall" "$HNC_DIR/tc-wlan2.no-ipv6" ;;
        disabled) echo '{"uplink_supported":false}' > "$HNC_DIR/run/capabilities.json" ;;
        sfq_owner) echo 'qdisc sfq 17: root' > "$HNC_DIR/tc-ifb0.root" ;;
    esac
    if ! tc_state_run ensure_ingress wlan2 > "$HNC_DIR/out" &&
        ! grep -q TC_IFB_PATH=verified "$HNC_DIR/out" &&
        ! grep -q 'qdisc del dev ifb0 root' "$MOCK_LOG" &&
        { [ "$mode" != mixed_priority ] || grep -q 'external' "$HNC_DIR/tc-wlan2.ingress"; } &&
        { [ "$mode" != missing_ipv6 ] || ! grep -q 'redirect' "$HNC_DIR/tc-wlan2.ingress"; }; then test_pass
    else test_fail "错误被吞、仅单栈生效或外部策略遭删除"; fi
    mock_teardown
done

for root in 'qdisc cake 345: root' 'qdisc htb 2: root' 'qdisc mq 0: root\nqdisc fq_codel a: parent :1'; do
    test_start "init：保留外部根或多队列子树 $root"
    tc_state_env
    printf '%b\n' "$root" > "$HNC_DIR/tc-wlan2.root"
    rm -f "$HNC_DIR/run/tc_root_owned_wlan2"
    if ! tc_state_run init wlan2 > "$HNC_DIR/out" &&
        ! grep -Eq 'tc\|(filter|class|qdisc) (add|del|replace|change)' "$MOCK_LOG"; then test_pass
    else test_fail "不应删除或覆盖非 HNC 队列"; fi
    mock_teardown
done

test_start "init：qdisc 返回 0 未生效时拒绝假完成"
tc_state_env
rm -f "$HNC_DIR/tc-wlan2.rate" "$HNC_DIR/tc-wlan2.leaf"
echo 'qdisc noqueue 0: root' > "$HNC_DIR/tc-wlan2.root"
touch "$HNC_DIR/tc-wlan2.qdisc-ignore"
if ! tc_state_run init wlan2 > "$HNC_DIR/out"; then test_pass
else test_fail "HTB 根未建立却报告已完成"; fi
mock_teardown

test_start "init：同名接口新代次不得继承旧的 root 降速校准"
tc_state_env
echo "root_htb wlan2 3" > "$HNC_DIR/run/tc_qos_fallback"
echo 75 > "$HNC_DIR/run/tc_qos_scale"
if tc_state_run set_limit wlan2 5 10 0 192.168.43.5 > "$HNC_DIR/out" &&
   grep -qi '^10000kbit$' "$HNC_DIR/tc-wlan2.rate"; then test_pass
else test_fail "陈旧校准作用到了新接口"; fi
mock_teardown
