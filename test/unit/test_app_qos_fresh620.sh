#!/system/bin/sh
# sh ./test/run_all.sh unit/test_app_qos_fresh620
# 只在独立临时目录模拟接口、tc 和双栈防火墙；下发前检查替身，防止触及宿主。
. "$HNC_REPO_ROOT/test/fixtures/tc_app_env.sh"

aq620_fixture() {
    local cmd
    unset HNC_IPT HNC_IP6T HNC_IPT_RESTORE HNC_IP6T_RESTORE
    mock_setup
    tc_app_bind "$HNC_TEST_DIR" 5 20Mbit
    [ "$HNC_DIR" = "$HNC_TEST_DIR" ] && [ "$HNC_SYS_NET" = "$HNC_DIR/net" ] &&
        [ "$HNC_TEST_MODE" = 1 ] && [ "$TC_BIN" = "$MOCK_BIN_DIR/tc" ] &&
        [ "$IP_BIN" = "$MOCK_BIN_DIR/ip" ] || return 1
    for cmd in tc ip iptables ip6tables; do
        [ "$(command -v "$cmd")" = "$MOCK_BIN_DIR/$cmd" ] || return 1
    done
    export MOCK_STDOUT_ip='2001:db8::5 dev wlan2 lladdr aa:bb:cc:dd:ee:05 STALE'
    aq620_plan="$HNC_DIR/run/app_qos.plan"
    aq620_rules="$HNC_DIR/data/rules.json"
    aq620_data="$HNC_DIR/data/devices.json"
    aq620_live="$HNC_DIR/run/hnc_state"
    aq620_v4="$HNC_DIR/app-xt.iptables.mangle"
    aq620_v6="$HNC_DIR/app-xt.ip6tables.mangle"
    echo ACTIVE:wlan2 > "$aq620_live"
    echo '{"devices":{"aa:bb:cc:dd:ee:05":{"app_qos":true,"mark_id":5}}}' > "$aq620_rules"
    echo '{"aa:bb:cc:dd:ee:05":{"ip":"192.168.43.5","online":true}}' > "$aq620_data"
    printf 'iface wlan2\ndev 5 aa:bb:cc:dd:ee:05\n' > "$aq620_plan"
}
aq620_apply() {
    sh "$HNC_DIR/bin/apply_app_qos.sh" > "$HNC_DIR/out" 2>&1
}
aq620_readonly() {
    ! grep -Eq '^tc\|[a-z]+ (add|del|change|replace) |tables\|.* -[AIFDXN] |tables-restore\|' "$MOCK_LOG"
}
aq620_lifecycle() {
    stage=初始化
    printf 'iface wlan2\ndev 5 aa:bb:cc:dd:ee:05 192.168.43.5\nip 1 1.1.1.1\nip 3 2001:db8::7\n' > "$aq620_plan"
    aq620_apply && grep -q '^-A HNC_APP_QOS -d 192.168.43.5 ' "$aq620_v4" &&
        grep -q '^-A HNC_APP_QOS -d 2001:db8::5 ' "$aq620_v6" &&
        grep -q '^-A HNC_APP_QOS_IP -s 1.1.1.1 ' "$aq620_v4" &&
        grep -q '^-A HNC_APP_QOS_IP -s 2001:db8::7 ' "$aq620_v6" &&
        [ "$(grep -c '^class htb 1:a01[567] parent 1:5 ' "$HNC_DIR/app-tc.classes")" = 3 ] &&
        cp "$HNC_DIR/app-tc.classes" "$HNC_DIR/classes.before" || return 1
    stage=撤回过期地址
    touch -t 202001010000 "$aq620_data" || return 1
    printf 'iface wlan2\ndev 5 aa:bb:cc:dd:ee:05\n' > "$aq620_plan"
    aq620_apply && cmp -s "$HNC_DIR/classes.before" "$HNC_DIR/app-tc.classes" &&
        grep -qx 'wlan2 5' "$HNC_DIR/run/app_qos.state" &&
        [ -s "$HNC_DIR/run/app_qos.sig" ] && [ ! -e "$HNC_DIR/run/app_qos.pending" ] || return 1
    for table in "$aq620_v4" "$aq620_v6"; do
        ! grep -Eq '^-A HNC_APP_QOS -d |^-A HNC_APP_QOS_IP -s ' "$table" &&
            grep -q '^-A HNC_APP_QOS_MARK -i wlan2 -m mac --mac-source aa:bb:cc:dd:ee:05 ' "$table" || return 1
    done
    stage=无表重复执行
    rm "$aq620_data" && : > "$MOCK_LOG" && aq620_apply && aq620_readonly || return 1
    stage=新用户接手旧地址
    echo '{"aa:bb:cc:dd:ee:05":{"ip":"192.168.43.6","online":true},"aa:bb:cc:dd:ee:07":{"ip":"192.168.43.5","online":true}}' > "$aq620_data"
    printf 'iface wlan2\ndev 5 aa:bb:cc:dd:ee:05 192.168.43.6\nip 1 1.1.1.1\n' > "$aq620_plan"
    aq620_apply && grep -q '^-A HNC_APP_QOS -d 192.168.43.6 ' "$aq620_v4" &&
        ! grep -q ' 192.168.43.5 ' "$aq620_v4" && grep -q '^-A HNC_APP_QOS_IP -s 1.1.1.1 ' "$aq620_v4" || return 1
    stage=显式关闭
    echo '{"devices":{}}' > "$aq620_rules"
    rm "$aq620_data" "$aq620_live" && : > "$aq620_plan" && aq620_apply &&
        [ ! -e "$HNC_DIR/run/app_qos.state" ] && [ ! -e "$HNC_DIR/run/app_qos.pending" ] &&
        ! grep -q '^class htb 1:a01' "$HNC_DIR/app-tc.classes" &&
        grep -q '^class htb 1:5 ' "$HNC_DIR/app-tc.classes"
}

test_start "调度旧表按槽位撤回地址、保留队列，新鲜表恢复和显式关闭"
stage=替身
if aq620_fixture && aq620_lifecycle; then test_pass
else test_fail "$stage 失败"; fi
mock_teardown

for fault in local_ip remote_ip mixed wrong_slot other_user delay sqm disabled bad_rules bad_live wrong_iface new_index partial changed; do
    test_start "调度纯槽位降级拒绝 $fault 且不下发"
    if ! aq620_fixture || ! touch -t 202001010000 "$aq620_data"; then
        test_fail "替身或过期时间无效"; mock_teardown; continue
    fi
    case "$fault" in
        local_ip) printf 'iface wlan2\ndev 5 aa:bb:cc:dd:ee:05 192.168.43.5\n' > "$aq620_plan" ;;
        remote_ip) echo 'ip 1 1.1.1.1' >> "$aq620_plan" ;;
        mixed) printf 'epoch 1800000000000000000\nip 3 2001:db8::7\n' >> "$aq620_plan" ;;
        wrong_slot) sed -i 's/mark_id":5/mark_id":6/' "$aq620_rules" ;;
        other_user) echo '{"devices":{"aa:bb:cc:dd:ee:05":{"app_qos":true,"mark_id":5},"aa:bb:cc:dd:ee:07":{"app_qos":true,"mark_id":7}}}' > "$aq620_rules" ;;
        delay) sed -i 's/mark_id":5/mark_id":5,"delay_ms":50/' "$aq620_rules" ;;
        sqm) sed -i 's/mark_id":5/mark_id":5,"sqm_enabled":true/' "$aq620_rules" ;;
        disabled) sed -i 's/true/false/' "$aq620_rules" ;;
        bad_rules) echo '{"devices":null}' > "$aq620_rules" ;;
        bad_live) echo 'broken' > "$aq620_data" && touch "$aq620_data" ;;
        wrong_iface) echo ACTIVE:wlan1 > "$aq620_live" ;;
        new_index) echo 6 > "$HNC_SYS_NET/wlan2/ifindex" ;;
        partial|changed)
            mv "$HNC_DIR/bin/tc_restore_plan.sh" "$HNC_DIR/bin/plan.sh"
            export AQ620_FAULT=$fault
            cat > "$HNC_DIR/bin/tc_restore_plan.sh" <<'END'
case "$AQ620_FAULT:$2" in
    partial:--clients) echo 'client aa:bb:cc:dd:ee:05 - 0 5 0 0 0 1 0'; exit 3 ;;
    changed:--slots) echo ACTIVE:wlan1 > "$HNC_DIR/run/hnc_state" ;;
esac
exec sh "$HNC_DIR/bin/plan.sh" "$@"
END
            ;;
    esac
    aq620_rc=0
    aq620_apply || aq620_rc=$?
    if [ "$aq620_rc" = 14 ] && aq620_readonly && [ ! -e "$HNC_DIR/run/app_qos.state" ] &&
        [ ! -e "$HNC_DIR/run/app_qos.pending" ] && [ ! -e "$HNC_DIR/run/app_qos.sig" ]; then test_pass
    else test_fail "未安全拒绝 $fault，返回 $aq620_rc"; fi
    unset AQ620_FAULT
    mock_teardown
done

aq620_interrupted() {
    stage=过期设备表
    touch -t 202001010000 "$aq620_data" || return 1
    stage=注入第二次槽位核验时替换同内容配置
    mv "$HNC_DIR/bin/tc_restore_plan.sh" "$HNC_DIR/bin/plan.sh" || return 1
    cat > "$HNC_DIR/bin/tc_restore_plan.sh" <<'END'
if [ "$2" = --slots ]; then
    if [ -f "$HNC_DIR/once" ]; then
        r="$HNC_DIR/data/rules.json"
        cp -p "$r" "$r.new" && mv -f "$r.new" "$r" && : > "$HNC_DIR/swapped" || exit 1
    else
        : > "$HNC_DIR/once"
    fi
fi
exec sh "$HNC_DIR/bin/plan.sh" "$@"
END
    aq620_rc=0
    aq620_apply || aq620_rc=$?
    [ "$aq620_rc" = 14 ] && [ -f "$HNC_DIR/swapped" ] &&
        grep -qx 'wlan2 5' "$HNC_DIR/run/app_qos.pending" &&
        [ ! -e "$HNC_DIR/run/app_qos.sig" ] && [ ! -e "$HNC_DIR/run/app_qos.state" ] &&
        [ "$(grep -c '^class htb 1:a01[567] parent 1:5 ' "$HNC_DIR/app-tc.classes")" = 3 ] &&
        ! grep -Eq 'tables\|.* -[AIFDXN] ' "$MOCK_LOG" || return 1
    stage=模拟写后读回不符
    mv "$HNC_DIR/bin/plan.sh" "$HNC_DIR/bin/tc_restore_plan.sh" || return 1
    echo '.*-A HNC_APP_QOS_MARK -i wlan2 ' > "$HNC_DIR/app-xt.noop"
    aq620_rc=0
    aq620_apply || aq620_rc=$?
    [ "$aq620_rc" = 14 ] && grep -q ' -A HNC_APP_QOS_MARK -i wlan2 ' "$MOCK_LOG" &&
        grep -qx 'wlan2 5' "$HNC_DIR/run/app_qos.pending" && [ ! -e "$HNC_DIR/run/app_qos.sig" ] || return 1
    stage=重试和幂等
    rm "$HNC_DIR/app-xt.noop" && aq620_apply &&
        grep -qx 'wlan2 5' "$HNC_DIR/run/app_qos.state" && [ -s "$HNC_DIR/run/app_qos.sig" ] &&
        [ ! -e "$HNC_DIR/run/app_qos.pending" ] && : > "$MOCK_LOG" && aq620_apply && aq620_readonly
}
test_start "调度槽位同步期间配置换代或写后读回不符，保留未完成记录并可重试"
stage=替身
if aq620_fixture && aq620_interrupted; then test_pass
else test_fail "$stage 失败"; fi
mock_teardown
