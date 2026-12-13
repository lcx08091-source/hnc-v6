#!/system/bin/sh
. "$HNC_REPO_ROOT/test/fixtures/tc_env.sh"
cleanup_ready() {
    tc_state_env
    echo 5 > "$HNC_DIR/run/tc_class_owned_wlan2.5.5"
    echo 5 > "$HNC_DIR/run/tc_class_owned_ifb0.6.5"
    echo clsact > "$HNC_DIR/run/tc_ingress_wlan2.5"
}
for scenario in ordinary gone stale paused shared shared_ifb; do
    test_start "TC 回收 $scenario：真实缺失可重入，其他代次、共享类和外部规则必须保留"
    cleanup_ready
    case "$scenario" in
        gone) rm -f "$HNC_DIR/net/wlan2/ifindex"; touch "$HNC_DIR/tc-wlan2.absent" ;;
        stale) echo 12 > "$HNC_DIR/net/wlan2/ifindex" ;;
        paused) touch "$HNC_DIR/data/hnc.paused" ;;
        shared)
            rm -f "$HNC_DIR/run/tc_root_owned_wlan2"
            echo '1:7' > "$HNC_DIR/run/tc_class_before_wlan2.5"
            echo 'class htb 1:7 parent 1:1' > "$HNC_DIR/tc-wlan2.classes"
            echo 'filter protocol ip pref 105 u32 fh 801::801 flowid 1:7' > "$HNC_DIR/tc-wlan2.filters"
            printf 'filter protocol all pref 1 bpf handle 0x1 external\nfilter protocol all pref 2 matchall\n action order 1: mirred (Egress Redirect to device ifb0) stolen\n' > "$HNC_DIR/tc-wlan2.ingress" ;;
        shared_ifb)
            echo 6 > "$HNC_DIR/run/tc_ifb_user_ap0.8"
            mkdir -p "$HNC_DIR/net/ap0"; echo 8 > "$HNC_DIR/net/ap0/ifindex" ;;
    esac
    rc=0
    tc_state_run cleanup wlan2 > "$HNC_DIR/out" || rc=$?
    case "$scenario" in
        gone|stale)
            if grep -Eq 'tc\|[^ ]+ (del|change|replace) dev wlan2' "$MOCK_LOG"; then rc=1; fi ;;
        shared)
            if [ -f "$HNC_DIR/tc-wlan2.rate" ] || ! grep -q external "$HNC_DIR/tc-wlan2.ingress" ||
                grep -Eq 'qdisc del dev wlan2|class del .*1:7|filter del .*pref 1 |filter del .*pref 105' "$MOCK_LOG"; then rc=1; fi ;;
        shared_ifb) [ -f "$HNC_DIR/tc-ifb0.rate" ] || rc=1 ;;
        *) [ ! -f "$HNC_DIR/tc-wlan2.rate" ] && [ ! -f "$HNC_DIR/tc-ifb0.rate" ] && [ ! -f "$HNC_DIR/tc-wlan2.clsact" ] || rc=1 ;;
    esac
    if [ "$rc" = 0 ] && [ ! -f "$HNC_DIR/run/tc_ifindex_wlan2" ] &&
        : > "$MOCK_LOG" && tc_state_run cleanup wlan2 >/dev/null &&
        ! grep -Eq 'tc\|[^ ]+ (del|change|replace)' "$MOCK_LOG"; then test_pass
    else test_fail "错误修改了其他资源、未清理或重复调用不安全"; fi
    mock_teardown
done

for scenario in permission ignored stale_redirect foreign_root class_busy police_shared; do
    test_start "TC 回收失败 $scenario：保留重试凭据，禁止假成功"
    cleanup_ready
    case "$scenario" in
        permission) touch "$HNC_DIR/tc-wlan2.deny" ;;
        ignored) touch "$HNC_DIR/tc-wlan2.qdisc-ignore" ;;
        stale_redirect)
            printf 'filter protocol all pref 2 matchall\n action order 1: mirred (Egress Redirect to device ifb2) stolen\n' > "$HNC_DIR/tc-wlan2.ingress" ;;
        foreign_root) echo 'class htb 1:1234 parent 1:1' > "$HNC_DIR/tc-wlan2.classes" ;;
        class_busy)
            rm -f "$HNC_DIR/run/tc_root_owned_wlan2"; touch "$HNC_DIR/tc-wlan2.class-ignore" ;;
        police_shared)
            echo '305 ip u32' > "$HNC_DIR/run/tc_police_wlan2.5.5"
            echo 'filter protocol ip pref 305 u32 fh 800::800 flowid 1:7' > "$HNC_DIR/tc-wlan2.ingress" ;;
    esac
    if ! tc_state_run cleanup wlan2 keep_ifb >/dev/null &&
        [ -f "$HNC_DIR/run/tc_ifindex_wlan2" ] && [ -f "$HNC_DIR/tc-ifb0.rate" ] &&
        ! grep -Eq 'filter del .*prio 305|filter del .*pref 1 |class del .*1:1234' "$MOCK_LOG" &&
        { [ "$scenario" != foreign_root ] || ! grep -q 'qdisc del dev wlan2 root' "$MOCK_LOG"; }; then test_pass
    else test_fail "失败漏报或删除归属不明的规则"; fi
    mock_teardown
done

test_start "TC 回收：仅删除有归属证据的 police，保留同接口外部分类器"
cleanup_ready
echo '305 ip u32' > "$HNC_DIR/run/tc_police_wlan2.5.5"
cat > "$HNC_DIR/tc-wlan2.ingress" <<'EOF'
filter protocol ip pref 305 u32 chain 0
filter protocol ip pref 305 u32 chain 0 fh 800: ht divisor 1
filter protocol ip pref 305 u32 chain 0 fh 800::800 order 2048 key ht 800 bkt 0 terminal flowid not_in_hw
  match c0a82b05/ffffffff at 12
 police 0x1 rate 1999Kbit burst 64Kb mtu 64Kb action drop overhead 0b
filter protocol ip pref 306 u32 chain 0 fh 801::800 order 2048 key ht 801 bkt 0 flowid 1:7
filter protocol all pref 2 matchall
    action order 1: mirred (Egress Redirect to device ifb0) stolen
EOF
if tc_state_run cleanup wlan2 keep_ifb >/dev/null &&
    ! grep -Eq 'pref 305|mirred' "$HNC_DIR/tc-wlan2.ingress" &&
    grep -q 'pref 306' "$HNC_DIR/tc-wlan2.ingress" &&
    [ -f "$HNC_DIR/tc-ifb0.rate" ] && tc_state_run cleanup ifb0 >/dev/null &&
    [ ! -f "$HNC_DIR/tc-ifb0.rate" ]; then test_pass
else test_fail "清理遗漏或干扰了其他策略"; fi
mock_teardown

for mode in historical reused duplicate; do
    test_start "TC 回收：历史导流归属 $mode"
    cleanup_ready
    rm -f "$HNC_DIR/run/tc_mirred_wlan2.5"
    printf 'filter protocol all pref 2 matchall\n action order 1: mirred (Egress Redirect to device ifb0) stolen\n' > "$HNC_DIR/tc-wlan2.ingress"
    case "$mode" in
        reused) echo 6 > "$HNC_DIR/run/tc_ifb_user_wlan2.5" ;;
        duplicate) printf 'filter protocol all pref 4 matchall\n action order 1: mirred (Egress Redirect to device ifb1) stolen\n' >> "$HNC_DIR/tc-wlan2.ingress" ;;
    esac
    rc=0
    tc_state_run cleanup wlan2 keep_ifb >/dev/null || rc=$?
    if [ "$mode" = historical ] && [ "$rc" = 0 ] && ! grep -q 'mirred' "$HNC_DIR/tc-wlan2.ingress"; then test_pass
    elif [ "$mode" != historical ] && grep -q 'mirred' "$HNC_DIR/tc-wlan2.ingress" && ! grep -q 'filter del' "$MOCK_LOG" &&
        { [ "$mode" != duplicate ] || [ "$rc" != 0 ]; }; then test_pass
    else test_fail "旧版认领条件不完整或删除了未知导流"; fi
    mock_teardown
done

for tuple in '1 100 a005 a006 a007' '5 5 a015 a016 a017' '99 99 a18d a18e a18f'; do
    set -- $tuple
    test_start "TC 回收：mark=$1 映射至 1:$2，正确识别 0xa000 + 4*mid 的三档"
    cleanup_ready
    echo "$2" > "$HNC_DIR/tc-cid"
    echo "$2" > "$HNC_DIR/run/tc_class_owned_wlan2.5.$2"
    echo "$2" > "$HNC_DIR/run/tc_class_owned_ifb0.6.$2"
    for child in "$3" "$4" "$5"; do echo "class htb 1:$child parent 1:$2 rate 1Mbit"; done > "$HNC_DIR/tc-wlan2.classes"
    tc_state_qos_filters "$3" "$4" "$5"
    if tc_state_run remove wlan2 "$1" >/dev/null &&
        [ ! -s "$HNC_DIR/tc-wlan2.classes" ] && [ ! -f "$HNC_DIR/tc-wlan2.rate" ] &&
        [ "$(grep -c "class del dev wlan2 parent 1:$2 classid 1:a" "$MOCK_LOG")" = 3 ]; then test_pass
    else test_fail "层级归属误判"; fi
    mock_teardown
done

for scenario in wrong_direction short_mask other_child; do
    test_start "TC 回收：拒绝删除 $scenario 的同类号外部对象"
    cleanup_ready
    case "$scenario" in
        wrong_direction) printf 'filter protocol ip pref 105 u32 fh 800::800 flowid 1:5\n  match c0a82b05/ffffffff at 12\n' > "$HNC_DIR/tc-wlan2.filters" ;;
        short_mask) printf 'filter protocol ip pref 105 u32 fh 800::800 flowid 1:5\n  match c0a82b05/ffffff00 at 16\n' > "$HNC_DIR/tc-wlan2.filters" ;;
        other_child) echo 'class htb 1:a018 parent 1:5 rate 1Mbit' > "$HNC_DIR/tc-wlan2.classes" ;;
    esac
    if ! tc_state_run remove wlan2 5 >/dev/null &&
        ! grep -Eq 'tc\|(filter|class) del dev wlan2 parent 1:|tc\|class del' "$MOCK_LOG" &&
        [ -f "$HNC_DIR/tc-wlan2.rate" ]; then test_pass
    else test_fail "删除了无法确认归属的目标"; fi
    mock_teardown
done

test_start "IFB 回收：旧热点同名换代后，旧代引用不能永久阻止回收"
cleanup_ready
echo 6 > "$HNC_DIR/run/tc_ifb_user_wlan2.3"
if tc_state_run cleanup ifb0 >/dev/null &&
    [ ! -f "$HNC_DIR/run/tc_ifb_user_wlan2.3" ] && [ ! -f "$HNC_DIR/tc-ifb0.rate" ]; then test_pass
else test_fail "残留上代引用或 IFB 类"; fi
mock_teardown
