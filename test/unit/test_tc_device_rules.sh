#!/system/bin/sh
. "$HNC_REPO_ROOT/test/fixtures/tc_env.sh"
test_rate() { tc_state_run set_limit wlan2 5 "$1" "$2" 192.168.43.5 > "$HNC_DIR/out"; }
police_env() {
    tc_state_env
    tc_state_caps false police
    echo '{"aa:bb:cc:00:00:05":{"ip":"192.168.43.5","online":true}}' > "$HNC_DIR/data/devices.json"
    echo "2408:8000::55 dev wlan2 lladdr aa:bb:cc:00:00:05 REACHABLE" > "$HNC_DIR/tc-neigh6"
    touch "$HNC_DIR/tc-wlan2.no-redirect"
}

test_start "速率重设必须同时读回双向类与实际分类器，重复设置不重复 filter"
tc_state_env
if test_rate 10 2 && test_rate 10 2 &&
    grep -qx LIMIT_VERIFY=verified "$HNC_DIR/out" &&
    grep -qx 10000kbit "$HNC_DIR/tc-wlan2.rate" &&
    grep -qx 2000kbit "$HNC_DIR/tc-ifb0.rate" &&
    [ "$(grep -c 'match c0a82b05/ffffffff at 16' "$HNC_DIR/tc-wlan2.filters")" = 1 ] &&
    [ "$(grep -c 'match c0a82b05/ffffffff at 12' "$HNC_DIR/tc-ifb0.filters")" = 1 ] &&
    ! grep -q 'filter del' "$MOCK_LOG"; then test_pass
else test_fail "未验证方向、速率或重复删除重建"; fi
mock_teardown

for failure in refuse ignored unreadable wrong_owner; do
    test_start "上行重置 $failure：不能把 10/2 → 10/0 的旧上行限速当作已清除"
    tc_state_env
    case "$failure" in
        refuse) touch "$HNC_DIR/tc-ifb0.reject-default" ;;
        ignored) touch "$HNC_DIR/tc-ifb0.class-ignore" ;;
        unreadable) touch "$HNC_DIR/tc-ifb0.class-unreadable" ;;
        wrong_owner) rm -f "$HNC_DIR/run/tc_class_owned_ifb0.6.5" "$HNC_DIR/run/tc_ifb_root_ifb0" ;;
    esac
    echo 2Mbit > "$HNC_DIR/tc-ifb0.rate"
    if ! test_rate 10 0 && ! grep -qx LIMIT_VERIFY=verified "$HNC_DIR/out" && grep -qx 2Mbit "$HNC_DIR/tc-ifb0.rate"; then test_pass
    else test_fail "报告成功或修改外部类"; fi
    mock_teardown
done

for failure in class filter direction denied; do
    test_start "上传独立设置 $failure：失败时保留旧下载限制"
    tc_state_env
    case "$failure" in
        class) touch "$HNC_DIR/tc-ifb0.class-ignore" ;;
        filter) touch "$HNC_DIR/tc-ifb0.no-add-u32" ;;
        direction) touch "$HNC_DIR/tc-ifb0.wrong-offset" ;;
        denied) touch "$HNC_DIR/tc-ifb0.deny" ;;
    esac
    if ! test_rate 0 2 && ! grep -q LIMIT_VERIFY=verified "$HNC_DIR/out" &&
        grep -qx 3Mbit "$HNC_DIR/tc-wlan2.rate"; then test_pass
    else test_fail "上传未核实或下载遭到错误复位"; fi
    mock_teardown
done

test_start "下行设置拒绝清除同优先级的外部 u32"
tc_state_env
echo "filter protocol ip pref 105 u32 fh 800::999 flowid 1:7" > "$HNC_DIR/tc-wlan2.filters"
test_rate 10 0 || :
if grep -q 'flowid 1:7' "$HNC_DIR/tc-wlan2.filters" && ! grep -q 'filter del .*prio 105$' "$MOCK_LOG"; then test_pass
else test_fail "清除了其他设备/模块的 u32"; fi
mock_teardown

test_start "remove 只清除本设备目标，重复移除成功无写入"
tc_state_env
if test_rate 10 2 && tc_state_run remove wlan2 5 > "$HNC_DIR/remove" &&
    grep -qx LIMIT_VERIFY=verified "$HNC_DIR/remove" &&
    [ ! -f "$HNC_DIR/tc-ifb0.rate" ] && [ ! -f "$HNC_DIR/tc-wlan2.rate" ] &&
    ! grep -qh '1:5' "$HNC_DIR"/tc-*.filters &&
    : > "$MOCK_LOG" && tc_state_run remove wlan2 5 >/dev/null &&
    ! grep -Eq 'tc\|[^ ]+ (del|change|replace)' "$MOCK_LOG"; then test_pass
else test_fail "撤销未验证或重复删除"; fi
mock_teardown

for failure in permission stale foreign; do
    test_start "remove $failure：不可核实或来源不明时应保留旧持有记录"
    tc_state_env
    case "$failure" in
        permission) touch "$HNC_DIR/tc-wlan2.deny" ;;
        stale) touch "$HNC_DIR/tc-wlan2.class-ignore" ;;
        foreign) rm -f "$HNC_DIR/run/tc_class_owned_wlan2.5.5" "$HNC_DIR/run/tc_root_owned_wlan2" ;;
    esac
    if ! tc_state_run remove wlan2 5 > "$HNC_DIR/remove" && [ -f "$HNC_DIR/tc-wlan2.rate" ] &&
        ! grep -q LIMIT_VERIFY=verified "$HNC_DIR/remove"; then test_pass
    else test_fail "错误吞掉失败或删除外部类"; fi
    mock_teardown
done

test_start "police 降级：按 IPv4 和 IPv6 源地址核验；升级到 IFB 后移除旧 police"
police_env
if test_rate 10 2 &&
    grep -qx LIMIT_APPLY_MODE=full_police "$HNC_DIR/out" &&
    grep -qx LIMIT_VERIFY=verified "$HNC_DIR/out" &&
    grep -qx '305 ip u32' "$HNC_DIR/run/tc_police_wlan2.5.5" &&
    grep -qx '5305 ipv6 u32' "$HNC_DIR/run/tc_police_wlan2.5.5" &&
    tc_state_caps true ifb_htb &&
    test_rate 10 1 && grep -qx 1000kbit "$HNC_DIR/tc-ifb0.rate" &&
    ! grep -q police "$HNC_DIR/tc-wlan2.ingress" &&
    [ ! -f "$HNC_DIR/run/tc_police_wlan2.5.5" ]; then test_pass
else test_fail "只挂一族、读回失败或残留双重限速"; fi
mock_teardown

for family in v4 v6 invalid6 qdisc; do
    test_start "police 外层 set_limit：$family 读取异常保留双向旧策略，重试成功后再更新"
    police_env
    ingress="$HNC_DIR/tc-wlan2.ingress"
    marker="$HNC_DIR/run/tc_police_wlan2.5.5"
    if test_rate 10 2 && grep -qx LIMIT_APPLY_MODE=full_police "$HNC_DIR/out" &&
        grep -q 'pref 5305 ' "$ingress" && cp "$ingress" "$ingress.old" &&
        cp "$marker" "$marker.old" && cp "$HNC_DIR/tc-ifb0.rate" "$HNC_DIR/before-ifb"; then
        # 无 MAC 提示时先读 IPv4，已知 MAC 时直接读 IPv6。
        case "$family" in
            v4) echo '{}' > "$HNC_DIR/data/devices.json"; touch "$HNC_DIR/tc-neigh-denied" ;;
            v6) touch "$HNC_DIR/tc-neigh-denied" ;;
            invalid6) echo '2408:::55 dev wlan2 lladdr aa:bb:cc:00:00:05 REACHABLE' > "$HNC_DIR/tc-neigh6" ;;
            qdisc)
                # 邻居核对完才注入一次失败，第二次即可读。不能让错误路径又走主动清理。
                mv "$MOCK_BIN_DIR/tc" "$MOCK_BIN_DIR/tc.original"
                { echo "#!$HNC_TEST_SH"; cat <<'TC_FIRST'
if [ "$*" = 'qdisc show dev wlan2' ] && [ ! -e "$HNC_DIR/failed-read" ] &&
    grep -q '^ip|-6 neigh show dev wlan2' "$MOCK_LOG"; then
    touch "$HNC_DIR/failed-read"
    exit 2
fi
exec "${0%/*}/tc.original" "$@"
TC_FIRST
                } > "$MOCK_BIN_DIR/tc"
                chmod +x "$MOCK_BIN_DIR/tc" ;;
        esac
        : > "$MOCK_LOG"
        rc=0
        test_rate 11 3 || rc=$?
        if [ "$rc" != 14 ] || { [ "$family" = qdisc ] && [ ! -e "$HNC_DIR/failed-read" ]; } ||
            grep -Eq '^LIMIT_(VERIFY|APPLY_MODE)=' "$HNC_DIR/out" ||
            grep -Eq '^tc\|(filter|class|qdisc) (del|add|change|replace) ' "$MOCK_LOG" ||
            ! cmp -s "$ingress.old" "$ingress" || ! cmp -s "$marker.old" "$marker" ||
            ! cmp -s "$HNC_DIR/before-ifb" "$HNC_DIR/tc-ifb0.rate" ||
            ! grep -qx 10000kbit "$HNC_DIR/tc-wlan2.rate"; then
            test_fail "查询失败后降级或改写规则 rc=$rc $(cat "$HNC_DIR/out")"
        else
            rm -f "$HNC_DIR/tc-neigh-denied"
            echo "2408:8000::55 dev wlan2 lladdr aa:bb:cc:00:00:05 REACHABLE" > "$HNC_DIR/tc-neigh6"
            if HNC_CLIENT_MAC=aa:bb:cc:00:00:05 test_rate 11 3 &&
                grep -qx LIMIT_APPLY_MODE=full_police "$HNC_DIR/out" &&
                grep -qx LIMIT_VERIFY=verified "$HNC_DIR/out" &&
                grep -qx 11000kbit "$HNC_DIR/tc-wlan2.rate" &&
                grep -q 'rate 3000kbit' "$ingress" && grep -q 'pref 5305 ' "$ingress"; then test_pass
            else test_fail "邻居读取恢复后未完成双向更新"; fi
        fi
    else test_fail "双向初始策略未建立"; fi
    mock_teardown
done

for failure in mismatch ipv6 u32; do
    test_start "police $failure：不能用仅 fw 或缺一族宣称上传成功"
    police_env
    case "$failure" in
        mismatch) touch "$HNC_DIR/tc-wlan2.wrong-rate" ;;
        ipv6) touch "$HNC_DIR/tc-wlan2.no-add-ipv6" ;;
        u32) touch "$HNC_DIR/tc-wlan2.no-add-u32" ;;
    esac
    rc=0
    test_rate 10 2 || rc=$?
    if [ "$rc" = 8 ] && grep -qx LIMIT_APPLY_MODE=down_only "$HNC_DIR/out" &&
        grep -qx 10000kbit "$HNC_DIR/tc-wlan2.rate" && ! grep -q police "$HNC_DIR/tc-wlan2.ingress" 2>/dev/null; then test_pass
    else test_fail "上行失效未如实降级或未补偿部分安装"; fi
    mock_teardown
done
