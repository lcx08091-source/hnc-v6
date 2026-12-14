#!/system/bin/sh
# 故障发生在撤销最后一条限速之前。只使用独立目录中的 tc 和 xtables 替身。
. "$HNC_REPO_ROOT/test/fixtures/tc_app_env.sh"

ap620_seed() {
    local cmd
    unset HNC_IPT HNC_IP6T HNC_IPT_RESTORE HNC_IP6T_RESTORE
    mock_setup
    tc_app_bind "$HNC_TEST_DIR" 5 5Mbit
    [ "$HNC_TEST_MODE" = 1 ] && [ "$HNC_DIR" = "$HNC_TEST_DIR" ] &&
        [ "$TC_BIN" = "$MOCK_BIN_DIR/tc" ] && [ "$IP_BIN" = "$MOCK_BIN_DIR/ip" ] || return 1
    for cmd in ip tc iptables ip6tables; do
        [ "$(command -v "$cmd")" = "$MOCK_BIN_DIR/$cmd" ] || return 1
    done
    ap_run="$HNC_DIR/run"
    ap4="$HNC_DIR/app-xt.iptables.mangle"
    ap6="$HNC_DIR/app-xt.ip6tables.mangle"
    echo ACTIVE:wlan2 > "$ap_run/hnc_state"
    echo '{}' > "$HNC_DIR/data/rules.json"
    echo 'previous' > "$ap_run/app_limits.full_state.sig"
    echo 'previous' > "$ap_run/app_limits.applied.sig"
    printf '%s\n' '-N OTHER' '-A FORWARD -j OTHER' > "$HNC_DIR/other"
    cat "$HNC_DIR/other" > "$ap4"
    printf '%s\n' '-N HNC_APP_LIMIT_UP' '-A FORWARD -j HNC_APP_LIMIT_UP' >> "$ap4"
    cp "$ap4" "$HNC_DIR/before"
    if [ "$1" = dual ]; then cp "$ap4" "$ap6"; fi
}

ap620_apply() {
    ap_rc=0
    timeout 6 sh "$HNC_DIR/bin/apply_app_limits.sh" > "$HNC_DIR/out" 2>&1 || ap_rc=$?
    [ "$ap_rc" = 0 ]
}

ap620_unlocked() {
    [ ! -e "$ap_run/app_limits.lock" ] && [ ! -e "$ap_run/tc_action.lock" ] &&
        [ ! -e "$ap_run/app_limit.dirty.processing" ]
}

ap620_preserved() {
    [ "$ap_rc" = 14 ] && [ -f "$ap_run/app_limit.dirty" ] && ap620_unlocked &&
        grep -qx previous "$ap_run/app_limits.full_state.sig" &&
        grep -qx previous "$ap_run/app_limits.applied.sig" &&
        cmp -s "$ap4" "$HNC_DIR/before" && cmp -s "$ap6" "$HNC_DIR/before" &&
        ! grep -Eq '^tc\|[a-z]+ (add|del|change|replace) |tables\|.* -[AIFDXN] |tables-restore\|' "$MOCK_LOG"
}

ap620_clean() {
    ap620_unlocked && [ ! -e "$ap_run/app_limit.dirty" ] &&
        [ ! -e "$ap_run/app_limits.full_state.sig" ] && [ ! -e "$ap_run/app_limits.applied.sig" ] &&
        cmp -s "$ap4" "$HNC_DIR/other"
}

ap620_probe() {
    ap_stage=初始化
    ap620_seed dual || return 1
    for ap_err in 4 1; do
        ap_stage="IPv6 探测失败 $ap_err"
        mock_set_exit ip6tables "$ap_err"
        : > "$MOCK_LOG"
        ! ap620_apply && grep -Eq '^ip6tables\|.* -t mangle -L( FORWARD)? -n$' "$MOCK_LOG" &&
            ap620_preserved || return 1
    done
    ap_stage=探测恢复后撤销
    mock_set_exit ip6tables 0
    ap620_apply && ap620_clean && cmp -s "$ap6" "$HNC_DIR/other"
}

test_start "单应用限速：IPv6 防火墙读失败保留两族，恢复后再撤销"
if ap620_probe; then test_pass
else test_fail "$ap_stage，rc=$ap_rc，v4=$(grep -c 'HNC_APP_LIMIT_UP' "$ap4")，v6=$(grep -c 'HNC_APP_LIMIT_UP' "$ap6")"; fi
mock_teardown

test_start "单应用限速：缺少 IPv6 命令时仍可撤销 IPv4 规则"
if ap620_seed v4 && HNC_IP6T="$HNC_DIR/no-ip6tables" ap620_apply && ap620_clean &&
    [ ! -e "$ap6" ] && ! grep -q '^ip6tables|' "$MOCK_LOG"; then test_pass
else test_fail "IPv4 降级清理失败，rc=$ap_rc"; fi
mock_teardown

# 模拟名单外仍留下的入口。按真实脚本建立双栈子树，丢失工具后禁止复用该槽。
ap620_reconnect() {
    ap_stage=建立限速
    ap620_seed dual || return 1
    echo '{"devices":{"aa:bb:cc:dd:ee:05":{"mark_id":5,"limit_enabled":true,"down_mbps":5}}}' > "$HNC_DIR/data/rules.json"
    echo '{"aa:bb:cc:dd:ee:05":{"ip":"192.168.43.55","online":true}}' > "$HNC_DIR/data/devices.json"
    echo 'aa:bb:cc:dd:ee:05 douyin 2' > "$HNC_DIR/data/app_limits.flat"
    echo '203.0.113.5 douyin aa:bb:cc:dd:ee:05' > "$ap_run/ip_app_map.flat"
    mock_set_stdout ip '2001:db8::55 dev wlan2 lladdr aa:bb:cc:dd:ee:05 REACHABLE'
    ap620_apply && grep -q '2001:db8::55' "$ap6" &&
        grep -qx 1 "$ap_run/app_limits.ip6" &&
        [ "$(stat -c '%a:%h:%s' "$ap_run/app_limits.ip6")" = 600:1:2 ] || return 1
    ap_stage=命令消失
    : > "$HNC_DIR/data/app_limits.flat"
    ap_files="app-tc.classes app-tc.leaves app-xt.iptables.mangle app-xt.ip6tables.mangle
        run/app_limits.devs run/app_limits.tree run/app_limits.applied.sig run/app_limits.full_state.sig
        run/app_limits.ip6"
    for ap_file in $ap_files; do cp "$HNC_DIR/$ap_file" "$HNC_DIR/$ap_file.old" || return 1; done
    : > "$MOCK_LOG"
    ! HNC_IP6T="$MOCK_BIN_DIR/missing" ap620_apply && [ "$ap_rc" = 14 ] &&
        [ -e "$ap_run/app_limit.dirty" ] && ap620_unlocked &&
        ! grep -Eq '^tc\|[a-z]+ (add|del|change|replace) |tables\|.* -[AIFDXN] |tables-restore\|' "$MOCK_LOG" || return 1
    for ap_file in $ap_files; do cmp -s "$HNC_DIR/$ap_file" "$HNC_DIR/$ap_file.old" || return 1; done
    ap_stage=恢复再撤销
    ap620_apply && ap620_clean && cmp -s "$ap6" "$HNC_DIR/other" &&
        [ ! -e "$ap_run/app_limits.ip6" ] &&
        ! grep -q '1:9001' "$HNC_DIR/app-tc.classes" || return 1
    ap_stage=已清除后可回退
    HNC_IP6T="$MOCK_BIN_DIR/missing" ap620_apply && ap620_clean
}
test_start "单应用限速：双栈生效后工具消失不清树，读回完整撤销后允许降级"
if ap620_reconnect; then test_pass
else test_fail "$ap_stage 未达预期，rc=$ap_rc"; fi
mock_teardown

ap620_fault() {
    ap620_seed v4 || return 1
    # 在原有写入替身前只拦截探测，模拟表未编入、部分输出和超时等。
    {
        echo "#!$HNC_TEST_SH"
        cat <<'AP_FAULT'
case "$*" in
    *" -L FORWARD -n"|*" -L -n")
        case "$AP_PROBE:$*" in
            note:*" -t mangle "*) exit 0 ;;
            note:*" -t filter "*) ln -s "$HNC_DIR/other" "$HNC_DIR/run/app_limits.ip6" || exit 4; exit 0 ;;
            filter:*" -t mangle "*) exit 0 ;;
            filter:*" -t filter "*) echo 'Permission denied' >&2; exit 1 ;;
            timeout:*) exit 124 ;;
            partial:*) echo 'Chain FORWARD' ;;
            conflict:*) echo 'Permission denied' >&2 ;;
        esac
        echo "ip6tables: Table does not exist" >&2
        exit 3 ;;
esac
AP_FAULT
        cat "$HNC_REPO_ROOT/test/fixtures/tc_app_xt.sh"
    } > "$MOCK_BIN_DIR/ip6tables" || return 1
    : > "$MOCK_LOG"
    for ap_stage in partial conflict timeout filter; do
        export AP_PROBE=$ap_stage
        ! ap620_apply && [ "$ap_rc" = 14 ] && ap620_unlocked &&
            [ -e "$ap_run/app_limit.dirty" ] && [ ! -e "$ap_run/app_limits.ip6" ] &&
            cmp -s "$ap4" "$HNC_DIR/before" && [ ! -e "$ap6" ] &&
            grep -qx previous "$ap_run/app_limits.applied.sig" || return 1
    done
    ap_stage=探测后记录路径变为链接
    export AP_PROBE=note
    : > "$MOCK_LOG"
    ! ap620_apply && [ "$ap_rc" = 14 ] && ap620_unlocked &&
        [ -L "$ap_run/app_limits.ip6" ] && [ -e "$ap_run/app_limit.dirty" ] &&
        grep -qx previous "$ap_run/app_limits.full_state.sig" &&
        grep -qx previous "$ap_run/app_limits.applied.sig" &&
        cmp -s "$ap4" "$HNC_DIR/before" && [ ! -e "$ap6" ] &&
        grep -qx -e '-N OTHER' "$HNC_DIR/other" && rm "$ap_run/app_limits.ip6" || return 1
    ap_stage=内核明确无表
    export AP_PROBE=unsupported
    ap620_apply && ap620_clean && [ ! -e "$ap6" ] && [ ! -e "$ap_run/app_limits.ip6" ]
}
test_start "单应用限速：部分输出、矛盾错误、超时和 filter 权限不足不能当作缺表"
if ap620_fault; then test_pass
else test_fail "$ap_stage 未达预期，rc=$ap_rc"; fi
unset AP_PROBE
mock_teardown

test_start "单应用限速：撤销假成功后保留 IPv6 凭据，下一轮必须完整读回"
if ap620_seed dual &&
    echo '^-w 2 -t mangle -X HNC_APP_LIMIT_UP$' > "$HNC_DIR/app-xt.noop" &&
    ! ap620_apply && [ "$ap_rc" = 14 ] && ap620_unlocked &&
    [ -f "$ap_run/app_limit.dirty" ] && grep -qx 1 "$ap_run/app_limits.ip6" &&
    grep -qx -e '-N HNC_APP_LIMIT_UP' "$ap6" &&
    rm "$HNC_DIR/app-xt.noop" && ap620_apply && ap620_clean &&
    cmp -s "$ap6" "$HNC_DIR/other" && [ ! -e "$ap_run/app_limits.ip6" ]; then test_pass
else test_fail "撤销读回或重试错误，rc=$ap_rc"; fi
mock_teardown

# 只允许处理本模块的精确入口。先读全需要处理的两族，遇到外部引用时不动另一族。
ap620_foreign() {
    ap620_seed dual || return 1
    ap_stage=外部引用
    echo '-A OTHER -j HNC_APP_LIMIT_UP' >> "$ap6"
    cp "$ap6" "$HNC_DIR/ext" || return 1
    : > "$MOCK_LOG"
    ! ap620_apply && [ "$ap_rc" = 14 ] && ap620_unlocked &&
        [ -e "$ap_run/app_limit.dirty" ] && cmp -s "$ap4" "$HNC_DIR/before" &&
        cmp -s "$ap6" "$HNC_DIR/ext" &&
        ! grep -Eq 'tables\|.* -[AIFDXN] |tables-restore\|' "$MOCK_LOG" || return 1
    ap_stage=重建不覆盖被引用链
    echo '{"devices":{"aa:bb:cc:dd:ee:05":{"mark_id":5,"limit_enabled":true,"down_mbps":5}}}' > "$HNC_DIR/data/rules.json"
    echo '{"aa:bb:cc:dd:ee:05":{"ip":"192.168.43.55","online":true}}' > "$HNC_DIR/data/devices.json"
    echo 'aa:bb:cc:dd:ee:05 douyin 2' > "$HNC_DIR/data/app_limits.flat"
    echo '203.0.113.5 douyin aa:bb:cc:dd:ee:05' > "$ap_run/ip_app_map.flat"
    ! ap620_apply && [ "$ap_rc" = 14 ] && ap620_unlocked &&
        cmp -s "$ap4" "$HNC_DIR/before" && cmp -s "$ap6" "$HNC_DIR/ext" &&
        ! grep -Eq 'tables\|.* -[AIFDXN] |tables-restore\|' "$MOCK_LOG" || return 1
    : > "$HNC_DIR/data/app_limits.flat"
    ap_stage=条件入口
    cp "$HNC_DIR/before" "$ap6"
    echo '-A FORWARD -i elsewhere -j HNC_APP_LIMIT_UP' >> "$ap4"
    cp "$ap4" "$HNC_DIR/ext" || return 1
    ! ap620_apply && [ "$ap_rc" = 14 ] && ap620_unlocked &&
        cmp -s "$ap6" "$HNC_DIR/before" && cmp -s "$ap4" "$HNC_DIR/ext" &&
        ! grep -Eq 'tables\|.* -[AIFDXN] |tables-restore\|' "$MOCK_LOG" || return 1
    ap_stage=旧入口与重复入口
    cp "$HNC_DIR/before" "$ap4"
    printf '%s\n' '-N HNC_APP_LIMIT' '-A POSTROUTING -j HNC_APP_LIMIT' '-A FORWARD -j HNC_APP_LIMIT_UP' >> "$ap4"
    ap620_apply && ap620_clean && cmp -s "$ap6" "$HNC_DIR/other" &&
        [ ! -e "$ap_run/app_limits.ip6" ] || return 1
    ap_stage=再次撤销无需删除空链
    : > "$MOCK_LOG"
    ap620_apply && ap620_clean && cmp -s "$ap6" "$HNC_DIR/other" &&
        ! grep -Eq 'tables\|.* -[AIFDXN] |tables-restore\|' "$MOCK_LOG"
}
test_start "单应用限速：外部引用和条件入口中止双栈清理，空表不发删除命令"
if ap620_foreign; then test_pass
else test_fail "$ap_stage 未达预期，rc=$ap_rc"; fi
mock_teardown

ap620_batch_seed() {
    ap620_seed dual || return 1
    # restore 返回失败且没有提交时允许兼容旧工具。部分提交时不能盲目补发。
    cat > "$MOCK_BIN_DIR/iptables-restore" <<'AP_RESTORE'
#!/system/bin/sh
echo "restore|$*" >> "$MOCK_LOG"
cat > "$HNC_DIR/submitted" || exit 1
case "$AP_BATCH" in
    failed) exit 1 ;;
    partial) sed -i '/^-A FORWARD -j HNC_APP_LIMIT_UP$/d' "$HNC_DIR/app-xt.iptables.mangle"; exit 1 ;;
    noop) exit 0 ;;
    lost) echo '1 foreign 1' > "$HNC_DIR/run/tc_action.lock/owner" || exit 1; exit 2 ;;
    *) exit 1 ;;
esac
AP_RESTORE
    sed -i "1c#!$HNC_TEST_SH" "$MOCK_BIN_DIR/iptables-restore" &&
        chmod +x "$MOCK_BIN_DIR/iptables-restore" || return 1
    : > "$MOCK_LOG"
}

ap620_batch() {
    ap620_batch_seed || return 1
    ap_stage=部分提交
    export AP_BATCH=partial
    ! ap620_apply && [ "$ap_rc" = 14 ] && ap620_unlocked && grep -qx 1 "$ap_run/app_limits.ip6" &&
        cmp -s "$ap6" "$HNC_DIR/before" && grep -qx -e '-N HNC_APP_LIMIT_UP' "$ap4" &&
        grep -qx -e '-D FORWARD -j HNC_APP_LIMIT_UP' "$HNC_DIR/submitted" &&
        ! grep -Eq 'tables\|.* -[AIFDXN] ' "$MOCK_LOG" || return 1
    ap_stage=批次假成功
    export AP_BATCH=noop
    ! ap620_apply && [ "$ap_rc" = 14 ] && [ -f "$ap_run/app_limit.dirty" ] &&
        grep -qx 1 "$ap_run/app_limits.ip6" && grep -qx -e '-N HNC_APP_LIMIT_UP' "$ap4" || return 1
    ap_stage=原计划不变允许逐项降级
    export AP_BATCH=failed
    ap620_apply && ap620_clean && cmp -s "$ap6" "$HNC_DIR/other" &&
        grep -q '^iptables|.* -X HNC_APP_LIMIT_UP$' "$MOCK_LOG" && [ ! -e "$ap_run/app_limits.ip6" ]
}
test_start "单应用限速：撤销批次部分提交保留待办，未提交时才可逐项降级"
if ap620_batch; then test_pass
else test_fail "$ap_stage 未达预期，rc=$ap_rc"; fi
unset AP_BATCH
mock_teardown

ap620_batch_lost() {
    ap620_batch_seed || return 1
    # 旧版 restore 拒绝带秒数的 -w。失锁后不可换参数重试，也不可逐条补发。
    export AP_BATCH=lost
    ! ap620_apply && [ "$ap_rc" = 14 ] && [ -e "$ap_run/app_limit.dirty" ] &&
        grep -qx '1 foreign 1' "$ap_run/tc_action.lock/owner" &&
        grep -qx 1 "$ap_run/app_limits.ip6" &&
        grep -qx 'restore|-w 2 --noflush' "$MOCK_LOG" && [ "$(grep -c '^restore|' "$MOCK_LOG")" = 1 ] &&
        grep -qx -e '-D FORWARD -j HNC_APP_LIMIT_UP' "$HNC_DIR/submitted" &&
        cmp -s "$ap4" "$HNC_DIR/before" && cmp -s "$ap6" "$HNC_DIR/before" &&
        ! grep -Eq '^tc\|[a-z]+ (add|del|change|replace) |tables\|.* -[AIFDXN] ' "$MOCK_LOG"
}
test_start "单应用限速：旧版 restore 返回 2 时已失锁，不再重发批次或逐项写入"
if ap620_batch_lost; then test_pass
else test_fail "失锁后仍重试或未保留现场，rc=$ap_rc"; fi
unset AP_BATCH
mock_teardown

ap620_filter_prefix() {
    local filter
    ap620_seed dual || return 1
    filter="$HNC_DIR/app-xt.ip6tables.filter"
    printf '%s\n' '-N HNC_QUIC_APPLIM' '-A FORWARD -j HNC_QUIC_APPLIM' > "$filter" &&
        cp "$filter" "$HNC_DIR/filter.before" && (umask 077; echo 1 > "$ap_run/app_limits.ip6") || return 1
    {
        echo "#!$HNC_TEST_SH"
        cat <<'AP_PREFIX'
case "$*" in
    *" -t filter -S")
        # 返回成功但在 OUTPUT 和用户链之前中断。复检故障只在真正删除链之后触发。
        if [ "$AP_PREFIX" = pre ] || { [ "$AP_PREFIX" = post ] && [ ! -s "$HNC_DIR/app-xt.ip6tables.filter" ]; }; then
            printf '%s\n' '-P INPUT ACCEPT' '-P FORWARD ACCEPT'
            echo "prefix|$AP_PREFIX" >> "$MOCK_LOG"
            exit 0
        fi ;;
esac
AP_PREFIX
        cat "$HNC_REPO_ROOT/test/fixtures/tc_app_xt.sh"
    } > "$MOCK_BIN_DIR/ip6tables" || return 1
    ap_stage=filter预检截断
    export AP_PREFIX=pre
    : > "$MOCK_LOG"
    ! ap620_apply && [ "$ap_rc" = 14 ] && ap620_unlocked && [ -e "$ap_run/app_limit.dirty" ] &&
        grep -qx 1 "$ap_run/app_limits.ip6" && grep -qx 'prefix|pre' "$MOCK_LOG" &&
        cmp -s "$filter" "$HNC_DIR/filter.before" &&
        cmp -s "$ap4" "$HNC_DIR/before" && cmp -s "$ap6" "$HNC_DIR/before" &&
        ! grep -Eq '^tc\|[a-z]+ (add|del|change|replace) |tables\|.* -[AIFDXN] |tables-restore\|' "$MOCK_LOG" || return 1
    ap_stage=filter收尾截断
    export AP_PREFIX=post
    : > "$MOCK_LOG"
    ! ap620_apply && [ "$ap_rc" = 14 ] && ap620_unlocked && [ -e "$ap_run/app_limit.dirty" ] &&
        grep -qx 1 "$ap_run/app_limits.ip6" && grep -qx 'prefix|post' "$MOCK_LOG" &&
        grep -q '^ip6tables|.* -X HNC_QUIC_APPLIM$' "$MOCK_LOG" && [ ! -s "$filter" ] || return 1
    ap_stage=filter完整读回
    export AP_PREFIX=full
    ap620_apply && ap620_clean && cmp -s "$ap6" "$HNC_DIR/other" && [ ! -e "$ap_run/app_limits.ip6" ]
}
test_start "单应用限速：filter 只读到 INPUT 和 FORWARD 时，预检不写、收尾保留待办"
if ap620_filter_prefix; then test_pass
else test_fail "$ap_stage 未达预期，rc=$ap_rc"; fi
unset AP_PREFIX
mock_teardown

ap620_incomplete() {
    ap620_seed dual || return 1
    {
        echo "#!$HNC_TEST_SH"
        cat <<'AP_IMAGE'
case "$AP_IMAGE:$*" in
    empty:*" -t mangle -S") exit 0 ;;
    partial:*" -t mangle -S") echo '-P FORWARD ACCEPT'; exit 0 ;;
    conflict:*" -t mangle -S") echo '-P FORWARD DROP' ;;
    exit4:*" -t filter -S") exit 4 ;;
    lock:*" -t mangle -D FORWARD -j HNC_APP_LIMIT_UP")
        echo '1 foreign 1' > "$HNC_DIR/run/tc_action.lock/owner" ;;
esac
AP_IMAGE
        cat "$HNC_REPO_ROOT/test/fixtures/tc_app_xt.sh"
    } > "$MOCK_BIN_DIR/ip6tables" || return 1
    for ap_stage in empty partial conflict exit4; do
        : > "$MOCK_LOG"
        export AP_IMAGE=$ap_stage
        ! ap620_apply && [ "$ap_rc" = 14 ] && [ -e "$ap_run/app_limit.dirty" ] && ap620_unlocked &&
            cmp -s "$ap4" "$HNC_DIR/before" && cmp -s "$ap6" "$HNC_DIR/before" &&
            ! grep -Eq 'tables\|.* -[AIFDXN] ' "$MOCK_LOG" || return 1
    done
    ap_stage=删除后失锁
    export AP_IMAGE=lock
    : > "$MOCK_LOG"
    ! ap620_apply && [ "$ap_rc" = 14 ] && [ -e "$ap_run/app_limit.dirty" ] &&
        grep -qx '1 foreign 1' "$ap_run/tc_action.lock/owner" &&
        grep -qx 1 "$ap_run/app_limits.ip6" && grep -qx -e '-N HNC_APP_LIMIT_UP' "$ap6" &&
        ! grep -Eq '^ip6tables\|.* -[FX] ' "$MOCK_LOG"
}
test_start "单应用限速：清理预检拒绝空表、缺策略、重复策略和读失败，失锁后不再写"
if ap620_incomplete; then test_pass
else test_fail "$ap_stage 未达预期，rc=$ap_rc"; fi
unset AP_IMAGE
mock_teardown
