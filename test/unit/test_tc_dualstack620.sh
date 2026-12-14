#!/system/bin/sh
# 真实 tc_manager + v6_sync，共用隔离的 tc/ip/iptables 替身，不依赖后台巡检。
. "$HNC_REPO_ROOT/test/fixtures/v6_env.sh"
dual_env() {
    local dev
    mock_setup
    v6_state_bind
    unset HNC_SKIP_INNER_V6_SYNC
    tc_state_caps true ifb_htb
    mac=aa:bb:cc:00:00:05
    snap="$HNC_DIR/run/v6/$mac"
    mock_set_stdout iptables "MARK all -- 0.0.0.0/0 0.0.0.0/0 MAC $mac MARK xset 0x00850000/0x00ff0000"
    echo "2408:1::5 dev wlan2 lladdr $mac REACHABLE" > "$HNC_DIR/tc-neigh6"
    echo off > "$HNC_DIR/run/tc_leaf_aqm"
    for dev in wlan2 ifb0; do
        echo 3Mbit > "$HNC_DIR/tc-$dev.rate"
        echo 'netem delay 0ms limit 100' > "$HNC_DIR/tc-$dev.leaf"
    done
}
dual_run() {
    local ip=192.168.43.5
    case "$1" in
        delay) set -- set_delay wlan2 5 40 0 0 "$ip" strict ;;
        stop_delay) set -- set_delay wlan2 5 0 0 0 "$ip" strict ;;
        sqm) set -- set_sqm wlan2 5 on "$ip" ;;
        stop_sqm) set -- set_sqm wlan2 5 off "$ip" ;;
    esac
    dual_rc=0
    HNC_CLIENT_MAC="$mac" tc_state_run "$@" > "$HNC_DIR/out" || dual_rc=$?
    [ "$dual_rc" = 0 ]
}
dual_ready() {
    grep -Eq '^(DELAY_APPLY_MODE=full|SQM_APPLY_MODE=on)$' "$HNC_DIR/out" &&
    grep -q 'match c0a82b05/ffffffff at 12$' "$HNC_DIR/tc-ifb0.filters" &&
    grep -q 'match 24080001/ffffffff at 8$' "$HNC_DIR/tc-ifb0.filters" &&
    grep -q 'match 24080001/ffffffff at 24$' "$HNC_DIR/tc-wlan2.filters" &&
    [ "$(grep -c 'match 00000005/ffffffff at 20$' "$HNC_DIR/tc-ifb0.filters")" = 1 ] &&
    [ "$(grep -c 'match 00000005/ffffffff at 36$' "$HNC_DIR/tc-wlan2.filters")" = 1 ] &&
    grep -q 'iface=wlan2 mark=5 ing=1 ifindex=5 ifbindex=6' "$snap"
}
dual_unchanged() {
    local dev
    for dev in wlan2 ifb0; do
        grep -qx 3Mbit "$HNC_DIR/tc-$dev.rate" &&
            grep -q '^netem delay 0ms' "$HNC_DIR/tc-$dev.leaf" || return 1
    done
}

for action in delay sqm; do
    test_start "双栈 $action 首次即核实上传/下载 IPv6，重复下发无重复，关闭保留共享限速及分类器"
    dual_env
    if dual_run "$action" && dual_ready && dual_run "$action" && dual_ready &&
        dual_run "stop_$action" && dual_unchanged &&
        grep -q 'match 00000005/ffffffff at 20$' "$HNC_DIR/tc-ifb0.filters" &&
        grep -q 'match 00000005/ffffffff at 36$' "$HNC_DIR/tc-wlan2.filters"; then test_pass
    else test_fail "回执或过滤器与共享状态不符，rc=$dual_rc，$(cat "$HNC_DIR/out")"; fi
    mock_teardown

    test_start "仅 IPv4 $action 可双向生效，无须捏造 IPv6 地址"
    dual_env
    echo '2408:1::6 dev wlan2 lladdr aa:bb:cc:00:00:06 REACHABLE' > "$HNC_DIR/tc-neigh6"
    mock_set_exit iptables 4
    mkdir "$HNC_DIR/run/v6_sync.lock"
    echo "$$" > "$HNC_DIR/run/v6_sync.lock/pid"
    if dual_run "$action" && grep -Eq '^(DELAY_APPLY_MODE=full|SQM_APPLY_MODE=on)$' "$HNC_DIR/out" &&
        grep -q 'match c0a82b05/ffffffff at 12$' "$HNC_DIR/tc-ifb0.filters" &&
        grep -qx "$$" "$HNC_DIR/run/v6_sync.lock/pid" &&
        ! grep -Eq 'match ip6 |^iptables[|]' "$MOCK_LOG"; then test_pass
    else test_fail "仅 IPv4 路径误降级，rc=$dual_rc"; fi
    mock_teardown

    test_start "双栈 $action 无上传路径保留下行，不能创建 IFB 设备类"
    dual_env
    touch "$HNC_DIR/tc-wlan2.no-redirect"
    rm -f "$HNC_DIR/tc-ifb0.rate" "$HNC_DIR/tc-ifb0.leaf"
    if dual_run "$action" && grep -Eq '^(DELAY|SQM)_APPLY_MODE=egress_only$' "$HNC_DIR/out" &&
        [ ! -f "$HNC_DIR/tc-ifb0.rate" ] && ! grep -q 'match ip6 src' "$MOCK_LOG"; then test_pass
    else test_fail "无法降级或越界创建上传，rc=$dual_rc"; fi
    mock_teardown

    test_start "双栈 $action 冷启动上传失效须撤销已启用的叶子，重试可恢复"
    dual_env
    rm -f "$HNC_DIR"/tc-*.rate "$HNC_DIR"/tc-*.leaf "$HNC_DIR"/run/tc_class_owned_*
    touch "$HNC_DIR/tc-ifb0.no-add-ipv6"
    if ! dual_run "$action" && [ "$dual_rc" = 14 ] && [ -f "$HNC_DIR/run/tc_restore_pending" ] &&
        ! grep -Eq '^tc[|]qdisc (add|change|replace) dev (wlan2|ifb0) parent 1:5 ' "$MOCK_LOG" &&
        [ ! -e "$HNC_DIR/tc-wlan2.leaf" ] && [ ! -e "$HNC_DIR/tc-ifb0.leaf" ] &&
        rm "$HNC_DIR/tc-ifb0.no-add-ipv6" && dual_run "$action" && dual_ready; then test_pass
    else test_fail "失败仍有活动叶子或无法重试，rc=$dual_rc，$(cat "$HNC_DIR"/tc-*.leaf 2>/dev/null)"; fi
    mock_teardown

    for fault in no-add-ipv6 wrong-ip neigh-denied missing-class busy; do
        test_start "双栈 $action 遇 $fault 不报成功，保留外部规则，恢复后补齐双向"
        dual_env
        echo 'filter protocol ipv6 pref 205 u32 chain 0 fh 800::909 flowid 1:9' > "$HNC_DIR/tc-ifb0.filters"
        case "$fault" in
            missing-class)
                # 模拟同步期间暂时读不到 IFB 的设备类，不能把单向同步当作双向。
                mv "$MOCK_BIN_DIR/tc" "$MOCK_BIN_DIR/tc.real"
                { echo "#!$HNC_TEST_SH"; cat <<'WRAP'
if [ "$*" = 'class show dev ifb0' ] && [ ! -e "$HNC_DIR/hidden" ] &&
    grep -q '^ip|-6 neigh show dev wlan2' "$MOCK_LOG"; then
    touch "$HNC_DIR/hidden"
    "${0%/*}/tc.real" "$@" | grep -v '^class htb 1:5 '
    exit $?
fi
exec "${0%/*}/tc.real" "$@"
WRAP
                } > "$MOCK_BIN_DIR/tc"
                chmod +x "$MOCK_BIN_DIR/tc" ;;
            busy)
                mkdir "$HNC_DIR/run/v6_sync.lock"
                echo "$$" > "$HNC_DIR/run/v6_sync.lock/pid"
                # 模拟退避，实际仍须耗尽重试次数，不能夺走存活锁。
                printf '#!%s\nexit 0\n' "$HNC_TEST_SH" > "$MOCK_BIN_DIR/usleep"
                chmod +x "$MOCK_BIN_DIR/usleep" ;;
            neigh-denied) touch "$HNC_DIR/tc-neigh-denied" ;;
            *) touch "$HNC_DIR/tc-ifb0.$fault" ;;
        esac
        if ! dual_run "$action" && [ "$dual_rc" = 14 ] && dual_unchanged &&
            [ -f "$HNC_DIR/run/tc_restore_pending" ] && [ ! -e "$snap" ] &&
            ! grep -Eq 'APPLY_MODE=|VERIFY=verified' "$HNC_DIR/out" &&
            grep -q '800::909 flowid 1:9' "$HNC_DIR/tc-ifb0.filters" &&
            { [ "$fault" != busy ] || grep -qx "$$" "$HNC_DIR/run/v6_sync.lock/pid"; }; then
            rm -rf "$HNC_DIR/run/v6_sync.lock"
            rm -f "$HNC_DIR/tc-neigh-denied" "$HNC_DIR/tc-ifb0.$fault"
            if dual_run "$action" && dual_ready && grep -q '800::909 flowid 1:9' "$HNC_DIR/tc-ifb0.filters"; then test_pass
            else test_fail "恢复后未补齐，rc=$dual_rc"; fi
        else test_fail "失败未传播或叶子未回滚，rc=$dual_rc，$(cat "$HNC_DIR/out")"; fi
        mock_teardown
    done
done

test_start "双栈：没有快照但仍有上传分类器时，地址已易主不能跳过清理"
dual_env
echo '2408:1::5 dev wlan2 lladdr aa:bb:cc:00:00:06 REACHABLE' > "$HNC_DIR/tc-neigh6"
v6_state_filter ifb0 805 5
if dual_run delay && grep -qx DELAY_APPLY_MODE=full "$HNC_DIR/out" &&
    ! grep -q '800::805' "$HNC_DIR/tc-ifb0.filters" &&
    grep -q 'pref 205 handle 800::805 u32' "$MOCK_LOG"; then test_pass
else test_fail "仅依据邻居表跳过了未提交快照的旧分类器，rc=$dual_rc"; fi
mock_teardown

test_start "双栈：ip -6 成功但为空时回退通用邻居表，按目标 MAC 补齐"
dual_env
mv "$MOCK_BIN_DIR/ip" "$MOCK_BIN_DIR/ip.real"
{ echo "#!$HNC_TEST_SH"; cat <<'WRAP'
case "$*" in
    '-6 neigh show dev wlan2') exit 0 ;;
    'neigh show dev wlan2')
        echo '192.168.43.5 dev wlan2 lladdr aa:bb:cc:00:00:05 REACHABLE'
        echo '2408:1::6 dev wlan2 lladdr aa:bb:cc:00:00:06 REACHABLE' ;;
esac
exec "${0%/*}/ip.real" "$@"
WRAP
} > "$MOCK_BIN_DIR/ip"
chmod +x "$MOCK_BIN_DIR/ip"
# 单独启用实际的空表回退逻辑，四个网络工具均仍固定为测试替身。
if HNC_TEST_MODE="" HNC_IPT="$MOCK_BIN_DIR/iptables" HNC_IP6T="$MOCK_BIN_DIR/ip6tables" dual_run delay &&
    dual_ready && ! grep -q 'match ip6 .*2408:1::6' "$MOCK_LOG"; then test_pass
else test_fail "未识别空表或误认其他设备地址，rc=$dual_rc"; fi
mock_teardown

test_start "双栈：弱网关闭后再开 SQM，在共享限速上撤销已易主 IPv6 并补齐本机新地址"
dual_env
if dual_run delay && dual_ready && dual_run stop_delay && dual_unchanged; then
    printf '%s\n' '2408:1::5 dev wlan2 lladdr aa:bb:cc:00:00:06 REACHABLE' \
        "2408:1::7 dev wlan2 lladdr $mac REACHABLE" > "$HNC_DIR/tc-neigh6"
    if dual_run sqm && grep -qx SQM_APPLY_MODE=on "$HNC_DIR/out" &&
        grep -q 'match 00000007/ffffffff at 20' "$HNC_DIR/tc-ifb0.filters" &&
        grep -q 'match 00000007/ffffffff at 36' "$HNC_DIR/tc-wlan2.filters" &&
        ! grep -q 'match 00000005/ffffffff' "$HNC_DIR"/tc-*.filters &&
        dual_run stop_sqm && dual_unchanged; then test_pass
    else test_fail "地址交接后仍命中旧设备或丢失共享速率，rc=$dual_rc"; fi
else test_fail "无法建立双栈弱网后关闭，rc=$dual_rc"; fi
mock_teardown

# 关闭时仍有共享限速。即使后续再也不调用弱网/SQM，也不能让换主的地址继续命中。
for action in delay sqm; do
    for fault in none failed-write; do
        test_start "双栈 $action 撤销时重新确认地址，保留共享限速（$fault）"
        dual_env
        if dual_run "$action" && dual_ready; then
            printf '%s\n' '2408:1::5 dev wlan2 lladdr aa:bb:cc:00:00:06 REACHABLE' \
                "2408:1::7 dev wlan2 lladdr $mac REACHABLE" > "$HNC_DIR/tc-neigh6"
            if [ "$fault" = failed-write ]; then
                touch "$HNC_DIR/tc-ifb0.no-add-ipv6"
                if dual_run "stop_$action" || [ "$dual_rc" != 14 ] || [ ! -e "$HNC_DIR/run/tc_restore_pending" ]; then
                    test_fail "换址失败却仍声称已关闭或未记录修复，rc=$dual_rc"
                    mock_teardown
                    continue
                fi
                rm -f "$HNC_DIR/tc-ifb0.no-add-ipv6"
            fi
            if dual_run "stop_$action" && dual_unchanged &&
                ! grep -Eq 'match 00000005/ffffffff at (20|36)$' "$HNC_DIR"/tc-*.filters &&
                grep -q 'match 00000007/ffffffff at 20$' "$HNC_DIR/tc-ifb0.filters" &&
                grep -q 'match 00000007/ffffffff at 36$' "$HNC_DIR/tc-wlan2.filters"; then test_pass
            else test_fail "关闭后旧地址仍命中、缺新地址或共享速率不符，rc=$dual_rc"; fi
        else test_fail "未建立双栈基线，rc=$dual_rc"; fi
        mock_teardown
    done
done
