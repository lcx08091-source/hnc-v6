#!/system/bin/sh
# 从旧版两处直接跳转迁移至活动应用策略。只使用有状态的 tc/xtables 替身。
. "$HNC_REPO_ROOT/test/fixtures/tc_app_env.sh"

legacy_seed() {
    local cmd table
    unset HNC_IPT HNC_IP6T HNC_IPT_RESTORE HNC_IP6T_RESTORE
    mock_setup
    tc_app_bind "$HNC_TEST_DIR" 5 5Mbit
    [ "$HNC_TEST_MODE" = 1 ] && [ "$HNC_DIR" = "$HNC_TEST_DIR" ] &&
        [ "$TC_BIN" = "$MOCK_BIN_DIR/tc" ] && [ "$IP_BIN" = "$MOCK_BIN_DIR/ip" ] || return 1
    for cmd in ip tc iptables ip6tables; do
        [ "$(command -v "$cmd")" = "$MOCK_BIN_DIR/$cmd" ] || return 1
    done
    echo ACTIVE:wlan2 > "$HNC_DIR/run/hnc_state"
    echo '{"devices":{"aa:bb:cc:dd:ee:05":{"mark_id":5,"limit_enabled":true,"down_mbps":5}}}' > "$HNC_DIR/data/rules.json"
    echo '{"aa:bb:cc:dd:ee:05":{"ip":"192.168.43.55","online":true}}' > "$HNC_DIR/data/devices.json"
    echo 'aa:bb:cc:dd:ee:05 douyin 2' > "$HNC_DIR/data/app_limits.flat"
    echo '203.0.113.5 douyin aa:bb:cc:dd:ee:05' > "$HNC_DIR/run/ip_app_map.flat"
    for table in iptables ip6tables; do
        printf '%s\n' '-N OTHER' '-A FORWARD -j OTHER' '-N HNC_APP_LIMIT' \
            '-A FORWARD -j HNC_APP_LIMIT' '-A POSTROUTING -j HNC_APP_LIMIT' \
            '-A POSTROUTING -j HNC_APP_LIMIT' '-A HNC_APP_LIMIT -j RETURN' \
            > "$HNC_DIR/app-xt.$table.mangle" || return 1
    done
}
legacy_apply() {
    legacy_rc=0
    sh "$HNC_DIR/bin/apply_app_limits.sh" > "$HNC_DIR/out" 2>&1 || legacy_rc=$?
    [ "$legacy_rc" = 0 ]
}
legacy_check() {
    local table file
    for table in iptables ip6tables; do
        file="$HNC_DIR/app-xt.$table.mangle"
        grep -qx -e '-N OTHER' "$file" && grep -qx -e '-A FORWARD -j OTHER' "$file" &&
            ! grep -Eq ' HNC_APP_LIMIT( |$)' "$file" &&
            [ "$(grep -cFx -e '-A FORWARD -j HNC_APP_LIMIT_UP' "$file")" = 1 ] &&
            [ "$(grep -cFx -e '-A POSTROUTING -j HNC_APP_LIMIT_DOWN' "$file")" = 1 ] || return 1
    done
    grep -q '5/9001=2000:2000,' "$HNC_DIR/run/app_limits.applied.sig" &&
        [ ! -e "$HNC_DIR/run/app_limit.dirty" ] && [ ! -e "$HNC_DIR/run/tc_action.lock" ]
}

test_start "单应用限速：双栈活动配置迁移旧版两个入口和重复跳转，保留其他规则"
if legacy_seed && legacy_apply && legacy_check; then test_pass
else test_fail "活动迁移失败 rc=$legacy_rc"; fi
mock_teardown

test_start "单应用限速：旧入口未断开不清空仍被引用的链，恢复后可重试"
if legacy_seed && echo '^-w 2 -t mangle -D POSTROUTING -j HNC_APP_LIMIT$' > "$HNC_DIR/app-xt.noop" &&
    ! legacy_apply && [ "$legacy_rc" = 14 ] && [ -e "$HNC_DIR/run/app_limit.dirty" ] &&
    grep -qx -e '-A HNC_APP_LIMIT -j RETURN' "$HNC_DIR/app-xt.iptables.mangle" &&
    ! grep -Eq 'tables\|.* -[FX] HNC_APP_LIMIT$|^tc\|[a-z]+ (add|del|change|replace) ' "$MOCK_LOG" &&
    rm "$HNC_DIR/app-xt.noop" && legacy_apply && legacy_check; then test_pass
else test_fail "旧入口保护或恢复失败 rc=$legacy_rc"; fi
mock_teardown

legacy_lost_restore() {
    legacy_seed || return 1
    {
        echo "#!$HNC_TEST_SH"
        cat <<'AL_RESTORE'
cat >/dev/null
echo "active-restore|$*" >> "$MOCK_LOG"
echo '1 foreign 1' > "$HNC_DIR/run/tc_action.lock/owner" || exit 1
exit "$AL_LOST_RC"
AL_RESTORE
    } > "$MOCK_BIN_DIR/iptables-restore" && chmod +x "$MOCK_BIN_DIR/iptables-restore" || return 1
    export AL_LOST_RC=$1
    ! legacy_apply && [ "$legacy_rc" = 14 ] && [ -e "$HNC_DIR/run/app_limit.dirty" ] &&
        grep -qx '1 foreign 1' "$HNC_DIR/run/tc_action.lock/owner" &&
        grep -qx 'active-restore|-w 2 --noflush' "$MOCK_LOG" &&
        awk '/^active-restore\|/ {n++}
            n && (/tables\|.* -[AIFDXN] / || /^tc\|[a-z]+ (add|del|change|replace) /) {bad=1}
            END {exit n!=1 || bad}' "$MOCK_LOG"
}
for legacy_status in 2 0; do
    test_start "单应用限速：重建批次返回 $legacy_status 但已失锁，禁止重放和挂接入口"
    if legacy_lost_restore "$legacy_status"; then test_pass
    else test_fail "重建失锁后仍写入或未保留现场 rc=$legacy_rc"; fi
    unset AL_LOST_RC
    mock_teardown
done

legacy_stale() {
    legacy_seed || return 1
    file="$HNC_DIR/app-xt.iptables.mangle"
    echo '-N HNC_AL_C99' >> "$file"
    case "$1" in
        noop) echo '^-w 2 -t mangle -X HNC_AL_C99$' > "$HNC_DIR/app-xt.noop" ;;
        lost)
            {
                echo "#!$HNC_TEST_SH"
                cat <<'AL_STALE'
case "$*" in
    *" -t mangle -S")
        if grep -qx -e '-A POSTROUTING -j HNC_APP_LIMIT_DOWN' "$HNC_DIR/app-xt.iptables.mangle"; then
            echo '1 foreign 1' > "$HNC_DIR/run/tc_action.lock/owner" || exit 1
        fi ;;
esac
AL_STALE
                cat "$HNC_REPO_ROOT/test/fixtures/tc_app_xt.sh"
            } > "$MOCK_BIN_DIR/iptables" || return 1 ;;
    esac
    ! legacy_apply && [ "$legacy_rc" = 14 ] && [ -e "$HNC_DIR/run/app_limit.dirty" ] &&
        grep -qx -e '-N HNC_AL_C99' "$file" && [ ! -s "$HNC_DIR/run/app_limits.full_state.sig" ] || return 1
    case "$1" in
        lost) grep -qx '1 foreign 1' "$HNC_DIR/run/tc_action.lock/owner" &&
            ! grep -Eq 'tables\|.* -[FX] HNC_AL_C99$' "$MOCK_LOG" ;;
        noop) grep -q 'iptables|.* -X HNC_AL_C99$' "$MOCK_LOG" &&
            rm "$HNC_DIR/app-xt.noop" && legacy_apply && legacy_check && ! grep -q ' HNC_AL_C99$' "$file" ;;
    esac
}
for legacy_case in lost noop; do
    test_start "单应用限速：回收闲置子链时失锁或删除假成功不可签收 ($legacy_case)"
    if legacy_stale "$legacy_case"; then test_pass
    else test_fail "闲置链回收结果错误 rc=$legacy_rc"; fi
    mock_teardown
done

test_start "单应用限速：IPv4 已迁移但 IPv6 旧链删除假成功，保留待办且不改 tc"
if legacy_seed && {
    echo "#!$HNC_TEST_SH"
    cat <<'AL_LEGACY6'
case "$*" in
    *" -t mangle -X HNC_APP_LIMIT") exit 0 ;;
esac
AL_LEGACY6
    cat "$HNC_REPO_ROOT/test/fixtures/tc_app_xt.sh"
} > "$MOCK_BIN_DIR/ip6tables" &&
    ! legacy_apply && [ "$legacy_rc" = 14 ] && [ -e "$HNC_DIR/run/app_limit.dirty" ] &&
    grep -qx 1 "$HNC_DIR/run/app_limits.ip6" &&
    ! grep -Eq ' HNC_APP_LIMIT( |$)' "$HNC_DIR/app-xt.iptables.mangle" &&
    grep -qx -e '-N HNC_APP_LIMIT' "$HNC_DIR/app-xt.ip6tables.mangle" &&
    ! grep -Eq '^tc\|[a-z]+ (add|del|change|replace) ' "$MOCK_LOG" &&
    cp "$MOCK_BIN_DIR/iptables" "$MOCK_BIN_DIR/ip6tables" &&
    legacy_apply && legacy_check; then test_pass
else test_fail "分族迁移后待办或恢复错误 rc=$legacy_rc"; fi
mock_teardown

legacy_restore_timeout() {
    legacy_seed || return 1
    {
        echo "#!$HNC_TEST_SH"
        cat <<'RESTORE'
echo "late-restore|$*" >> "$MOCK_LOG"
cat >/dev/null
case "$AL_WAIT_STEP:$*" in
    1:"-w 2 --noflush"|2:"-w --noflush"|3:"--noflush") exit 124 ;;
esac
exit 2
RESTORE
    } > "$MOCK_BIN_DIR/iptables-restore" && chmod +x "$MOCK_BIN_DIR/iptables-restore" || return 1
    export AL_WAIT_STEP=$1
    ! legacy_apply && [ "$legacy_rc" = 14 ] && [ -e "$HNC_DIR/run/app_limit.dirty" ] &&
        [ ! -e "$HNC_DIR/run/tc_action.lock" ] &&
        grep -qx 'late-restore|-w 2 --noflush' "$MOCK_LOG" &&
        { [ "$1" = 1 ] || grep -qx 'late-restore|-w --noflush' "$MOCK_LOG"; } &&
        { [ "$1" != 3 ] || grep -qx 'late-restore|--noflush' "$MOCK_LOG"; } &&
        awk -v expected="$1" '/^late-restore\|/ {n++}
            n && /tables\|.* -[AIFDXN] / {bad=1}
            END {exit n!=expected || bad}' "$MOCK_LOG" &&
        rm "$MOCK_BIN_DIR/iptables-restore" && legacy_apply && legacy_check
}
for legacy_step in 1 2 3; do
    test_start "单应用限速：第 $legacy_step 次 restore 超时后不再写入，保留待办并能恢复"
    if legacy_restore_timeout "$legacy_step"; then test_pass
    else test_fail "批次超时后的退出或恢复失败 rc=$legacy_rc"; fi
    unset AL_WAIT_STEP
    mock_teardown
done
