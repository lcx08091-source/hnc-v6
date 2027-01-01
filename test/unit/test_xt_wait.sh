#!/system/bin/sh
# 仅使用临时目录里的命令替身。模拟旧版仅接受不带秒数的 -w，且锁不释放。
. "$HNC_REPO_ROOT/test/helpers/iptables_mock.sh"

xt_wait_setup() {
    local cmd
    mock_setup
    export HNC_DIR="$HNC_TEST_DIR"
    unset HNC_IPT HNC_IP6T HNC_IPT_WAIT_OVERRIDE HNC_IPT_FORCE_PROBE HNC_TEST_MODE
    install_iptables_mock "$MOCK_BIN_DIR" || return 1
    for cmd in iptables ip6tables; do
        [ "$(command -v "$cmd")" = "$MOCK_BIN_DIR/$cmd" ] || return 1
        echo '-P PREROUTING ACCEPT' > "$HNC_DIR/run/$cmd.nat" || return 1
        {
            echo "#!$HNC_TEST_SH"
            cat <<'STUB'
if [ "$1" = -w ]; then
    echo "${0##*/}|$*" >> "$HNC_DIR/mock.log"
    [ "$2" = 2 ] && exit "${XT_WAIT_RC:-2}"
    exec sleep 15
fi
case "$*" in
    "-t filter -D OUTPUT "*|"-t filter -F HNC_SELF_"*|"-t filter -X HNC_SELF_"*)
        echo "No chain/target/match by that name." >&2
        exit 1 ;;
    "-n -L OUTPUT"|"-t mangle -L HNC_MARK -n"|"-L INPUT -n")
        echo "${0##*/}|$*" >> "$HNC_DIR/mock.log"
        exit "${XT_READ_RC:-0}" ;;
esac
STUB
            cat "$MOCK_BIN_DIR/$cmd"
        } > "$HNC_DIR/stub" && cat "$HNC_DIR/stub" > "$MOCK_BIN_DIR/$cmd" || return 1
    done
    echo 'ACTIVE:wlan2' > "$HNC_DIR/run/hnc_state"
    echo '{"quic_block":false}' > "$HNC_DIR/data/rules.json"
    echo '{"policy":"off"}' > "$HNC_DIR/data/encdns.json"
}

xt_wait_args() {
    timeout 3 sh -c '. "$HNC_DIR/bin/hnc_env.sh"; hnc_ipt_wait_args "$1"' sh "$1"
}

test_start "旧版锁探测拒绝秒数时不等裸 -w，双栈独立缓存，锁忙不缓存"
if xt_wait_setup &&
    args=$(HNC_IPT_FORCE_PROBE=1 xt_wait_args iptables) && [ -z "$args" ] &&
    grep -qx none "$HNC_DIR/run/ipt_wait.args" &&
    args=$(XT_WAIT_RC=4 HNC_IPT_FORCE_PROBE=1 xt_wait_args ip6tables) && [ "$args" = '-w 2' ] &&
    [ ! -e "$HNC_DIR/run/ip6t_wait.args" ] && [ "$(grep -c '^ip6tables|' "$MOCK_LOG")" = 1 ] &&
    ! grep -q '|-w -' "$MOCK_LOG"; then test_pass
else test_fail "$(cat "$MOCK_LOG")"; fi
mock_teardown

test_start "升级后不把旧缓存里的裸 -w 交给调用方"
if xt_wait_setup && echo '-w' > "$HNC_DIR/run/ipt_wait.args" &&
    args=$(MOCK_LOG= xt_wait_args iptables) && [ -z "$args" ] &&
    grep -qx none "$HNC_DIR/run/ipt_wait.args" && : > "$MOCK_LOG" &&
    args=$(MOCK_LOG= XT_WAIT_RC=0 xt_wait_args iptables) && [ -z "$args" ] && [ ! -s "$MOCK_LOG" ] &&
    args=$(HNC_IPT_FORCE_PROBE=1 XT_WAIT_RC=0 xt_wait_args iptables) && [ "$args" = '-w 2' ] &&
    grep -qx -e '-w 2' "$HNC_DIR/run/ipt_wait.args"; then test_pass
else test_fail "旧缓存返回 <$args>"; fi
mock_teardown

test_start "不等待的旧写法也读回失败时不能发布 none 缓存"
if xt_wait_setup &&
    args=$(HNC_IPT_FORCE_PROBE=1 XT_READ_RC=4 xt_wait_args iptables) && [ "$args" = '-w 2' ] &&
    [ ! -e "$HNC_DIR/run/ipt_wait.args" ] && [ "$(wc -l < "$MOCK_LOG")" = 2 ]; then test_pass
else test_fail "$(cat "$MOCK_LOG")"; fi
mock_teardown

test_start "TC 独立部署时旧命令不等裸 -w，锁忙保留两秒等待"
if xt_wait_setup && timeout 3 sh -c '
    . "$HNC_DIR/bin/tc_ownership.sh"
    [ "$(tc_probe_ipt_wait iptables)" = iptables ] &&
    [ "$(XT_WAIT_RC=4 tc_probe_ipt_wait ip6tables)" = "ip6tables -w 2" ]
' && [ "$(wc -l < "$MOCK_LOG")" = 2 ]; then test_pass
else test_fail "$(cat "$MOCK_LOG")"; fi
mock_teardown

for xt_script in quic_block_sync connblock_sync encdns_sync webui_guard; do
    test_start "$xt_script 独立旧版双栈探测不用裸 -w"
    set --
    [ "$xt_script" != webui_guard ] || set -- status
    if xt_wait_setup && rm "$HNC_DIR/bin/hnc_env.sh" &&
        timeout 3 sh "$HNC_DIR/bin/$xt_script.sh" "$@" > "$HNC_DIR/out" 2>&1 &&
        grep -q '^iptables|-w 2 -t filter -L' "$MOCK_LOG" &&
        grep -q '^ip6tables|-w 2 -t filter -L' "$MOCK_LOG" &&
        ! grep -q '|-w -' "$MOCK_LOG"; then test_pass
    else test_fail "$(tail -4 "$MOCK_LOG") $(cat "$HNC_DIR/out")"; fi
    mock_teardown
done

test_start "IPv6 同步兼容旧版 MARK 只读，锁忙不换参数重读"
if xt_wait_setup && echo 'echo wlan2' > "$HNC_DIR/bin/device_detect.sh" &&
    cp "$HNC_REPO_ROOT/module.prop" "$HNC_DIR/module.prop" &&
    timeout 3 sh "$HNC_DIR/bin/v6_sync.sh" status > "$HNC_DIR/out" 2>&1 &&
    grep -q 'no marked devices' "$HNC_DIR/out" &&
    grep -qx 'iptables|-t mangle -L HNC_MARK -n' "$MOCK_LOG" &&
    ! grep -q '|-w -' "$MOCK_LOG" && : > "$MOCK_LOG" &&
    ! XT_WAIT_RC=4 timeout 3 sh "$HNC_DIR/bin/v6_sync.sh" status > "$HNC_DIR/out" 2>&1 &&
    grep -q 'HNC_MARK unreadable' "$HNC_DIR/out" && [ "$(wc -l < "$MOCK_LOG")" = 1 ]; then test_pass
else test_fail "$(tail -4 "$MOCK_LOG") $(cat "$HNC_DIR/out")"; fi
mock_teardown

test_start "本机策略独立撤销兼容旧版命令，锁不残留"
if xt_wait_setup && rm "$HNC_DIR/bin/hnc_env.sh" &&
    timeout 3 sh "$HNC_DIR/bin/self_firewall_sync.sh" flush > "$HNC_DIR/out" 2>&1 &&
    [ ! -e "$HNC_DIR/run/self_firewall.lock" ] && ! grep -q '|-w -' "$MOCK_LOG"; then test_pass
else test_fail "$(tail -4 "$MOCK_LOG") $(cat "$HNC_DIR/out")"; fi
mock_teardown

test_start "DNS 独立入口仅在参数和锁通过后探测一次双栈，清理复用结果"
if xt_wait_setup && rm "$HNC_DIR/bin/hnc_env.sh" &&
    ! timeout 3 sh "$HNC_DIR/bin/dns_takeover.sh" apply > "$HNC_DIR/out" 2>&1 &&
    grep -q 'bad_args' "$HNC_DIR/out" && [ ! -s "$MOCK_LOG" ] &&
    mkdir "$HNC_DIR/run/dns_takeover.lock" "$HNC_DIR/run/dns_takeover.lock.d" &&
    ! timeout 3 sh "$HNC_DIR/bin/dns_takeover.sh" remove > "$HNC_DIR/out" 2>&1 &&
    grep -q 'lock_busy' "$HNC_DIR/out" && [ ! -s "$MOCK_LOG" ] &&
    rmdir "$HNC_DIR/run/dns_takeover.lock" "$HNC_DIR/run/dns_takeover.lock.d" &&
    timeout 3 sh "$HNC_DIR/bin/dns_takeover.sh" remove > "$HNC_DIR/out" 2>&1 &&
    grep -qx 'DNSTK=off' "$HNC_DIR/out" &&
    [ "$(grep -c '|-w 2 -t filter -L -n' "$MOCK_LOG")" = 2 ] &&
    ! grep -q '|-w -' "$MOCK_LOG"; then test_pass
else test_fail "$(tail -5 "$MOCK_LOG") $(cat "$HNC_DIR/out")"; fi
mock_teardown

test_start "独立隔离入口只能插在双栈前驱链之后，保留其他跳转"
if xt_wait_setup && rm "$HNC_DIR/bin/hnc_env.sh" &&
    printf '%s\n' '-P FORWARD ACCEPT' '-A FORWARD -j OTHER' '-A FORWARD -g HNC_SCALPEL' \
        '-A FORWARD -j HNC_CTRL' > "$HNC_DIR/run/iptables.filter" &&
    cp "$HNC_DIR/run/iptables.filter" "$HNC_DIR/run/ip6tables.filter" &&
    timeout 3 sh "$HNC_DIR/bin/iptables_manager.sh" set_isolation wlan2 on > "$HNC_DIR/out" 2>&1 &&
    grep -qx 'iptables|-t filter -I FORWARD 3 -j HNC_ISOLATE' "$MOCK_LOG" &&
    grep -qx 'ip6tables|-t filter -I FORWARD 3 -j HNC_ISOLATE' "$MOCK_LOG" &&
    [ "$(grep -c '|-w 2 -t filter -L -n' "$MOCK_LOG")" = 2 ]; then test_pass
else test_fail "$(tail -8 "$MOCK_LOG") $(cat "$HNC_DIR/out")"; fi
mock_teardown

xt_no_timeout() (
    HNC_DIR=$HNC_TEST_DIR
    . "$HNC_DIR/bin/app_tree_ownership.sh" || return 1
    # BusyBox 独立模式即使 PATH 为空也可能有内置 timeout。
    command() {
        [ "$1:$2" != '-v:timeout' ] || return 1
        (unset -f command; command "$@")
    }
    check_owner() { echo check >> "$HNC_DIR/log"; }
    old_restore() {
        echo "$*" >> "$HNC_DIR/log"
        [ "$*" = '--noflush' ] || return 2
        read -r line && [ "$line" = COMMIT ]
    }
    echo COMMIT > "$HNC_DIR/batch" &&
        tc_app_restore old_restore "$HNC_DIR/batch" check_owner &&
        [ "$(cat "$HNC_DIR/log")" = 'check
-w 2 --noflush
check
--noflush' ]
)
test_start "系统没有 timeout 时略过裸 -w，兼容重试仍先核对归属"
if xt_no_timeout; then test_pass
else test_fail "旧版 restore 未按预期降级"; fi

xt_restore_selection() (
    . "$HNC_TEST_DIR/bin/app_tree_ownership.sh" || return 1
    stub="$HNC_TEST_DIR/restore"
    echo "#!$HNC_TEST_SH" > "$stub" && chmod 600 "$stub" &&
        ! tc_app_restore_bin iptables iptables-restore "$stub iptables" "" >/dev/null &&
        chmod 700 "$stub" &&
        [ "$(tc_app_restore_bin iptables iptables-restore "$stub iptables" "")" = "$stub iptables" ]
)
test_start "明确指定的批处理工具必须可执行，可执行时保留命令参数"
if xt_restore_selection; then test_pass
else test_fail "不可执行的 restore 被误选或参数丢失"; fi
