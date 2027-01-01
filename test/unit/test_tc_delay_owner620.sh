#!/system/bin/sh
# 模拟 httpd 借锁给弱网脚本后退出。使用两次真实 set_delay，只有设备与
# tc 是夹具。父锁时间预置为超过 25 秒宽限期，避免每轮等待。
. "$HNC_REPO_ROOT/test/fixtures/tc_env.sh"

delay_owner_wait620() {
    local count=0
    until [ -s "$1" ]; do
        count=$((count+1))
        [ "$count" -le 200 ] || return 1
        sleep 0.05
    done
}

delay_owner_case620() (
    . "$HNC_DIR/bin/tc_ownership.sh"
    local parent worker rc=0 lock="$HNC_DIR/run/tc_action.lock"
    DELAY_MV=$(command -v mv)
    export DELAY_MV
    { echo "#!$HNC_TEST_SH"; cat <<'WRAP'
if [ "$3" = "$HNC_DIR/run/tc_netem_ifb0.5" ] && [ ! -e "$HNC_DIR/paused" ] &&
   grep -qx '6 pending' "$2"; then
    "$DELAY_MV" "$@" || exit 1
    echo ready > "$HNC_DIR/paused"
    count=0
    until [ -s "$HNC_DIR/resume" ]; do
        count=$((count+1))
        [ "$count" -le 200 ] || exit 1
        sleep 0.05
    done
    exit 0
fi
exec "$DELAY_MV" "$@"
WRAP
    } > "$MOCK_BIN_DIR/mv"
    chmod +x "$MOCK_BIN_DIR/mv"
    sh -c '
        . "$HNC_DIR/bin/tc_ownership.sh"
        mkdir "$1" && tc_lock_publish "$1" owner "$$ set_delay $(($(date +%s)-26))" || exit 1
        count=0
        until [ -s "$HNC_DIR/paused" ]; do
            count=$((count+1))
            [ "$count" -le 200 ] || exit 1
            sleep 0.05
        done
    ' sh "$lock" &
    parent=$!
    delay_owner_wait620 "$lock/owner" || { wait "$parent"; exit 1; }
    HNC_TC_LOCK_HELD=$parent sh "$HNC_DIR/bin/tc_manager.sh" set_delay wlan2 5 0 15 0 192.168.43.5 strict > "$HNC_DIR/old" &
    worker=$!
    if wait "$parent" && tc_lock_enter replacement &&
        tc_state_run set_delay wlan2 5 0 93 0 192.168.43.5 strict > "$HNC_DIR/new"; then
        echo resume > "$HNC_DIR/resume"
    else
        echo stop > "$HNC_DIR/resume"
        wait "$worker"
        exit 1
    fi
    wait "$worker" || rc=$?
    [ "$rc" = 14 ] && tc_lock_verify && ! grep -Eq '^DELAY_(APPLY_MODE|ROLLBACK)=' "$HNC_DIR/old" &&
        grep -qx DELAY_APPLY_MODE=full "$HNC_DIR/new" &&
        grep -qx 'wlan2 5 0 93 0 full ifb0:6' "$HNC_DIR/run/tc_delay_5" &&
        grep -qx '5 0 93 0' "$HNC_DIR/run/tc_netem_wlan2.5" &&
        grep -qx '6 0 93 0' "$HNC_DIR/run/tc_netem_ifb0.5" &&
        grep -q 'delay 0ms 93ms' "$HNC_DIR/tc-ifb0.leaf" &&
        grep -q 'delay 0ms 93ms' "$HNC_DIR/tc-wlan2.leaf" &&
        [ ! -e "$HNC_DIR/run/tc_restore_pending" ] && tc_lock_release
)

test_start "弱网：父进程退出被新写者接管，旧脚本不能降级、补偿或覆盖新回执"
tc_state_env
tc_state_caps true ifb_htb
if delay_owner_case620; then test_pass
else
    cat "$HNC_DIR/old" "$HNC_DIR/new" "$HNC_DIR/tc-ifb0.leaf" "$HNC_DIR/tc-wlan2.leaf"
    test_fail "失锁后仍写入，或接管测试未到达目标"
fi
mock_teardown
