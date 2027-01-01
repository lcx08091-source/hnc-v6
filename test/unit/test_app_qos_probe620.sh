#!/system/bin/sh
# sh test/run_all.sh unit/test_app_qos_probe620
# 只在 mock_setup 的临时目录中运行。缺命令用绝对空路径模拟，不能回落到宿主。
. "$HNC_REPO_ROOT/test/fixtures/tc_app_env.sh"

aqp_setup() {
    local cmd
    unset HNC_IPT_RESTORE HNC_IP6T_RESTORE HNC_TC_LOCK_HELD AQP_FAULT
    mock_setup
    tc_app_bind "$HNC_TEST_DIR" 5 20Mbit || return 1
    [ "$HNC_DIR" = "$HNC_TEST_DIR" ] && [ "$HNC_SYS_NET" = "$HNC_DIR/net" ] &&
        [ "$HNC_TEST_MODE" = 1 ] && [ "$HNC_SKIP_PATH_HARDENING" = 1 ] &&
        [ "$TC_BIN" = "$MOCK_BIN_DIR/tc" ] && [ "$IP_BIN" = "$MOCK_BIN_DIR/ip" ] || return 1
    for cmd in tc ip iptables ip6tables; do
        [ "$(command -v "$cmd")" = "$MOCK_BIN_DIR/$cmd" ] || return 1
    done
    export HNC_IPT="$MOCK_BIN_DIR/iptables -w 2" HNC_IP6T="$MOCK_BIN_DIR/ip6tables -w 2"
    aqp_ip6=$HNC_IP6T
    aqp_run_dir="$HNC_DIR/run"
    aqp_plan="$aqp_run_dir/app_qos.plan"
    aqp_marker="$aqp_run_dir/app_qos.ip6"
    aqp_v4="$HNC_DIR/app-xt.iptables.mangle"
    aqp_v6="$HNC_DIR/app-xt.ip6tables.mangle"
    # 只注入 IPv6 探测和一次指定的撤销，其他命令经过原有有状态替身。
    {
        echo "#!$HNC_TEST_SH"
        cat <<'MOCK'
case "$*" in
    *" -t mangle -L -n"|*" -t mangle -L FORWARD -n")
        [ -s "$HNC_DIR/run/tc_action.lock/owner" ] && [ -s "$HNC_DIR/run/app_qos.lock/owner" ] || exit 2
        case "$AQP_FAULT" in
            unsupported|partial)
                echo "ip6tables|$*" >> "$MOCK_LOG"
                [ "$AQP_FAULT" != partial ] || echo 'Chain FORWARD'
                echo "ip6tables: can't initialize ip6tables table 'mangle': Table does not exist" >&2
                exit 3 ;;
            note) ln -s "$HNC_DIR/foreign" "$HNC_DIR/run/app_qos.ip6" || exit 2 ;;
        esac ;;
    *" -X HNC_APP_QOS")
        if [ "$AQP_FAULT" = noop ]; then echo "ip6tables|$*" >> "$MOCK_LOG"; exit 0; fi ;;
esac
MOCK
        cat "$HNC_REPO_ROOT/test/fixtures/tc_app_xt.sh"
    } > "$MOCK_BIN_DIR/ip6tables" || return 1
    mock_set_stdout ip '2001:db8::5 dev wlan2 lladdr aa:bb:cc:dd:ee:05 REACHABLE'
    echo ACTIVE:wlan2 > "$aqp_run_dir/hnc_state"
    echo '{"devices":{"aa:bb:cc:dd:ee:05":{"mark_id":5,"app_qos":true}}}' > "$HNC_DIR/data/rules.json"
    echo '{"aa:bb:cc:dd:ee:05":{"ip":"192.168.43.5","online":true}}' > "$HNC_DIR/data/devices.json"
    printf 'iface wlan2\ndev 5 aa:bb:cc:dd:ee:05 192.168.43.5\nip 1 203.0.113.5\nip 3 2001:db8::7\n' > "$aqp_plan"
}

aqp_run() {
    local expected=$1
    shift
    aqp_rc=0
    : > "$MOCK_LOG"
    timeout 6 sh "$HNC_DIR/bin/apply_app_qos.sh" "$@" > "$HNC_DIR/out" 2>&1 || aqp_rc=$?
    [ "$aqp_rc" = "$expected" ] && [ ! -e "$aqp_run_dir/app_qos.lock" ] &&
        [ ! -e "$aqp_run_dir/tc_action.lock" ] && ! test -d "$aqp_run_dir"/.al_input.??????
}

aqp_readonly() {
    ! grep -Eq '^tc\|[a-z]+ (add|del|change|replace) |tables\|.* -[AIFDXN] |tables-restore\|' "$MOCK_LOG"
}

aqp_dual() {
    aqp_run 0 && grep -q '^class htb 1:a015 parent 1:5 ' "$HNC_DIR/app-tc.classes" &&
        grep -qx 'wlan2 5' "$aqp_run_dir/app_qos.state" && [ -s "$aqp_run_dir/app_qos.sig" ] &&
        grep -q '^-A HNC_APP_QOS_IP -s 203.0.113.5 ' "$aqp_v4" &&
        grep -q '^-A HNC_APP_QOS_IP -s 2001:db8::7 ' "$aqp_v6"
}

aqp_unchanged() {
    local file
    aqp_readonly || return 1
    for file in $aqp_files; do
        cmp -s "$HNC_DIR/$file" "$HNC_DIR/$file.before" || return 1
    done
}

aqp_preserve() {
    local file
    aqp_step=建立双栈
    aqp_dual && : > "$aqp_plan" && cp "$aqp_run_dir/app_qos.state" "$aqp_run_dir/app_qos.pending" &&
        echo retry > "$aqp_run_dir/app_limit.dirty" || return 1
    aqp_files="app-tc.classes app-tc.leaves app-tc.filters.1: app-tc.filters.1:5
        app-xt.iptables.mangle app-xt.ip6tables.mangle run/app_qos.state run/app_qos.sig
        run/app_qos.pending run/app_qos.plan run/app_limit.dirty"
    for file in $aqp_files; do
        cp "$HNC_DIR/$file" "$HNC_DIR/$file.before" || return 1
    done
    aqp_step=锁忙时禁止先拆树或删签名
    mock_set_exit ip6tables 4
    aqp_run 14 && grep -Eq '^ip6tables\|.* -t mangle -L( FORWARD)? -n$' "$MOCK_LOG" && aqp_unchanged &&
        grep -qx 1 "$aqp_marker" && [ "$(stat -c '%a:%h:%s' "$aqp_marker")" = 600:1:2 ] || return 1
    mock_set_exit ip6tables 0
    aqp_step=有旧规则后工具消失或表不再可用
    HNC_IP6T="$MOCK_BIN_DIR/missing-ip6"
    aqp_run 14 && aqp_unchanged && aqp_run 14 teardown wlan2 5 && aqp_unchanged || return 1
    HNC_IP6T=$aqp_ip6
    export AQP_FAULT=unsupported
    aqp_run 14 && aqp_unchanged && grep -qx 1 "$aqp_marker" || return 1
    aqp_step=恢复后撤销最后一台
    unset AQP_FAULT
    aqp_run 0 teardown wlan2 5 && [ ! -e "$aqp_marker" ] &&
        [ ! -e "$aqp_run_dir/app_qos.state" ] && [ ! -e "$aqp_run_dir/app_qos.pending" ] &&
        [ ! -e "$aqp_run_dir/app_qos.sig" ] && ! grep -q '1:a01' "$HNC_DIR/app-tc.classes" &&
        grep -q '^class htb 1:5 ' "$HNC_DIR/app-tc.classes" && ! grep -q HNC_APP_QOS "$aqp_v4" "$aqp_v6"
}

aqp_fresh() {
    aqp_step=错误伴有部分输出
    export AQP_FAULT=partial
    aqp_run 14 && aqp_readonly && [ ! -e "$aqp_marker" ] &&
        [ ! -e "$aqp_run_dir/app_qos.pending" ] && [ ! -e "$aqp_run_dir/app_qos.sig" ] || return 1
    aqp_step=探测后凭据路径换成链接
    echo untouched > "$HNC_DIR/foreign"
    export AQP_FAULT=note
    aqp_run 14 && aqp_readonly && [ -L "$aqp_marker" ] && grep -qx untouched "$HNC_DIR/foreign" &&
        [ ! -e "$aqp_run_dir/app_qos.state" ] && [ ! -e "$aqp_run_dir/app_qos.pending" ] || return 1
    aqp_step=故障解除后重试
    unset AQP_FAULT
    rm "$aqp_marker" && aqp_dual && grep -qx 1 "$aqp_marker"
}

aqp_ipv4() {
    aqp_step=从未使用过IPv6
    case "$aqp_case" in
        missing) HNC_IP6T="$MOCK_BIN_DIR/missing-ip6" ;;
        unsupported) export AQP_FAULT=unsupported ;;
    esac
    aqp_run 0 && grep -q '^-A HNC_APP_QOS_IP -s 203.0.113.5 ' "$aqp_v4" &&
        grep -qx 'wlan2 5' "$aqp_run_dir/app_qos.state" && [ ! -e "$aqp_marker" ] &&
        ! grep -q '^ip6tables|.* -[AIFDXN] ' "$MOCK_LOG" || return 1
    aqp_step=仅IPv4撤销
    : > "$aqp_plan" && aqp_run 0 && ! grep -q HNC_APP_QOS "$aqp_v4" &&
        [ ! -e "$aqp_marker" ] && [ ! -e "$aqp_run_dir/app_qos.state" ]
}

aqp_residual() {
    aqp_step=只剩IPv6凭据
    aqp_dual && rm "$aqp_plan" "$aqp_run_dir/app_qos.state" "$aqp_run_dir/app_qos.sig" || return 1
    aqp_step=无关设备撤销不得触发全局清理
    mock_set_exit ip6tables 4
    aqp_run 0 teardown wlan2 6 && aqp_readonly && ! grep -q 'tables|' "$MOCK_LOG" &&
        aqp_run 1 && aqp_readonly && grep -qx 1 "$aqp_marker" || return 1
    mock_set_exit ip6tables 0
    aqp_step=有外部引用时拒绝清链
    : > "$aqp_plan"
    echo '-A OTHER -j HNC_APP_QOS' >> "$aqp_v6"
    aqp_run 14 && grep -qx 1 "$aqp_marker" && grep -qx -e '-A OTHER -j HNC_APP_QOS' "$aqp_v6" &&
        grep -q '^-A HNC_APP_QOS_IP -s 2001:db8::7 ' "$aqp_v6" || return 1
    aqp_step=撤销假成功须读回
    sed -i '/^-A OTHER -j HNC_APP_QOS$/d' "$aqp_v6" || return 1
    export AQP_FAULT=noop
    aqp_run 14 && grep -q '^ip6tables|.* -X HNC_APP_QOS$' "$MOCK_LOG" &&
        grep -qx -e '-N HNC_APP_QOS' "$aqp_v6" && grep -qx 1 "$aqp_marker" || return 1
    aqp_step=显式空计划复核后清凭据且不越权拆设备
    unset AQP_FAULT
    aqp_run 0 && [ ! -e "$aqp_marker" ] && ! grep -q HNC_APP_QOS "$aqp_v4" "$aqp_v6" &&
        grep -q '^class htb 1:a015 parent 1:5 ' "$HNC_DIR/app-tc.classes"
}

# 升级前的旧状态可能没有凭据。首次退役中断后仍须记住可能残留的 IPv6 规则。
aqp_legacy() {
    aqp_step=模拟升级前状态
    aqp_dual && rm "$aqp_marker" && : > "$aqp_plan" || return 1
    aqp_step=旧设备末次退役中断
    export AQP_FAULT=noop
    aqp_run 14 teardown wlan2 5 && grep -qx 1 "$aqp_marker" &&
        grep -qx -e '-N HNC_APP_QOS' "$aqp_v6" || return 1
    aqp_step=退役中断且工具消失
    unset AQP_FAULT
    HNC_IP6T="$MOCK_BIN_DIR/gone" aqp_run 14 && aqp_readonly && grep -qx 1 "$aqp_marker" || return 1
    aqp_step=恢复读回
    aqp_run 0 && [ ! -e "$aqp_marker" ] && ! grep -q HNC_APP_QOS "$aqp_v6"
}

aqp_batch() {
    aqp_step=双栈活动计划缺少一条分类和入口
    aqp_dual && sed -i '/^-A HNC_APP_QOS_IP /d; /^-A POSTROUTING -j HNC_APP_QOS$/d' "$aqp_v4" &&
        cp "$aqp_v4" "$aqp_v4.before" && cp "$aqp_v6" "$aqp_v6.before" &&
        cp "$aqp_run_dir/app_qos.sig" "$aqp_run_dir/sig.before" || return 1
    export AQP_FAULT=$aqp_case HNC_IPT_RESTORE="$MOCK_BIN_DIR/iptables-restore"
    {
        echo "#!$HNC_TEST_SH"
        cat <<'AQP_BATCH'
echo "restore|$*" >> "$MOCK_LOG"
cat > "$HNC_DIR/submitted" || exit 1
case "$AQP_FAULT:$*" in
    lost:*|applied:*)
        if [ "$AQP_FAULT" = applied ]; then
            sh "$HNC_DIR/app_restore_mock" iptables < "$HNC_DIR/submitted" || exit 1
        fi
        echo '1 foreign 1' > "$HNC_DIR/run/tc_action.lock/owner" || exit 1
        [ "$AQP_FAULT" = applied ] && exit 0 ;;
    stall:-w\ --noflush) exec sleep 15 ;;
    busy:-w\ --noflush) exit 4 ;;
    compat:--noflush) exec sh "$HNC_DIR/app_restore_mock" iptables < "$HNC_DIR/submitted" ;;
esac
exit 2
AQP_BATCH
    } > "$HNC_IPT_RESTORE" && chmod +x "$HNC_IPT_RESTORE" || return 1
    aqp_step=重建分类时核对每次批处理及入口写入
    case "$aqp_case" in
        stall)
            aqp_run 14 && grep -qx 'restore|-w --noflush' "$MOCK_LOG" &&
                [ "$(grep -c '^restore|' "$MOCK_LOG")" = 2 ] &&
                cmp -s "$aqp_v4.before" "$aqp_v4" && cmp -s "$aqp_v6.before" "$aqp_v6" &&
                ! grep -Eq 'tables\|.* -[AIFDXN] ' "$MOCK_LOG" &&
                [ ! -e "$aqp_run_dir/app_qos.sig" ] && grep -qx 1 "$aqp_marker" || return 1
            unset HNC_IPT_RESTORE AQP_FAULT
            rm "$MOCK_BIN_DIR/iptables-restore" && aqp_run 0 &&
                grep -q '^-A HNC_APP_QOS_IP -s 203.0.113.5 ' "$aqp_v4" ;;
        busy|compat)
            aqp_run 0 && grep -qx -e 'restore|-w 2 --noflush' "$MOCK_LOG" &&
                grep -qx -e 'restore|-w --noflush' "$MOCK_LOG" &&
                grep -q '^-A HNC_APP_QOS_IP -s 203.0.113.5 ' "$aqp_v4" &&
                grep -qx -e '-A POSTROUTING -j HNC_APP_QOS' "$aqp_v4" || return 1
            if [ "$aqp_case" = busy ]; then
                [ "$(grep -c '^restore|' "$MOCK_LOG")" = 2 ] && grep -q '^iptables|.* -F HNC_APP_QOS' "$MOCK_LOG"
            else
                [ "$(grep -c '^restore|' "$MOCK_LOG")" = 3 ] && grep -qx 'restore|--noflush' "$MOCK_LOG"
            fi ;;
        *)
            : > "$MOCK_LOG"
            aqp_rc=0
            timeout 6 sh "$HNC_DIR/bin/apply_app_qos.sh" > "$HNC_DIR/out" 2>&1 || aqp_rc=$?
            [ "$aqp_rc" = 14 ] && [ ! -e "$aqp_run_dir/app_qos.lock" ] &&
                grep -qx '1 foreign 1' "$aqp_run_dir/tc_action.lock/owner" &&
                grep -qx 'restore|-w 2 --noflush' "$MOCK_LOG" && [ "$(grep -c '^restore|' "$MOCK_LOG")" = 1 ] &&
                grep -q '^-A HNC_APP_QOS_IP -s 203.0.113.5 ' "$HNC_DIR/submitted" &&
                ! grep -Eq 'tables\|.* -[AIFDXN] |^tc\|[a-z]+ (add|del|change|replace) ' "$MOCK_LOG" &&
                cmp -s "$aqp_run_dir/sig.before" "$aqp_run_dir/app_qos.sig" &&
                cmp -s "$aqp_v6.before" "$aqp_v6" && grep -qx 1 "$aqp_marker" || return 1
            if [ "$aqp_case" = lost ]; then cmp -s "$aqp_v4.before" "$aqp_v4"
            else grep -q '^-A HNC_APP_QOS_IP -s 203.0.113.5 ' "$aqp_v4" && ! grep -q '^-A POSTROUTING ' "$aqp_v4"; fi ;;
    esac
}

for aqp_case in preserve fresh missing unsupported residual legacy lost applied busy compat stall; do
    test_start "应用调度 IPv6 持锁预检与恢复 ($aqp_case)"
    aqp_step=隔离替身
    aqp_rc=未运行
    if aqp_setup && {
        case "$aqp_case" in
            missing|unsupported) aqp_ipv4 ;;
            lost|applied|busy|compat|stall) aqp_batch ;;
            *) "aqp_$aqp_case" ;;
        esac
    }; then test_pass
    else test_fail "$aqp_step 失败，rc=$aqp_rc"; fi
    unset HNC_IPT HNC_IP6T HNC_IPT_RESTORE AQP_FAULT
    mock_teardown
done
