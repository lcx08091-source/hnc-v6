#!/system/bin/sh
# 验证完整下发与 IPC 顺序。只在单个用例的临时目录使用状态化 tc、xtables 和假 IPC。
. "$HNC_REPO_ROOT/test/fixtures/tc_app_env.sh"

an_seed() {
    mock_setup
    tc_app_bind "$HNC_TEST_DIR" 5 5Mbit
    tc_app_parent "$HNC_TEST_DIR" 6 6Mbit
    an_run="$HNC_DIR/run"
    an_data="$HNC_DIR/data"
    an_log="$HNC_DIR/logs/app_limits.log"
    an_ipc="$HNC_DIR/bin/hnc_ipc"
    echo 'ACTIVE:wlan2' > "$an_run/hnc_state"
    echo '{"devices":{"aa:bb:cc:dd:ee:05":{"mark_id":5},"aa:bb:cc:dd:ee:06":{"mark_id":6}}}' > "$an_data/rules.json"
    echo '{"aa:bb:cc:dd:ee:05":{"ip":"192.168.43.55","online":true},"aa:bb:cc:dd:ee:06":{"ip":"192.168.43.66","online":true}}' > "$an_data/devices.json"
    # 第一个配置离线，不能凭它通知。第二、第三项确实要安装，共用一次通知。
    printf '%s\n' 'aa:bb:cc:dd:ee:04 c 1' 'aa:bb:cc:dd:ee:05 a 2' 'aa:bb:cc:dd:ee:06 b 3' > "$an_data/app_limits.flat"
    echo '{"version":1,"items":[{"mac":"aa:bb:cc:dd:ee:04","app_id":"c","down_mbps":1},{"mac":"aa:bb:cc:dd:ee:05","app_id":"a","down_mbps":2},{"mac":"aa:bb:cc:dd:ee:06","app_id":"b","down_mbps":3}]}' > "$an_data/app_limits.json"
    printf '%s\n' '203.0.113.5 a aa:bb:cc:dd:ee:05' '203.0.113.6 b aa:bb:cc:dd:ee:06' > "$an_run/ip_app_map.flat"
    : > "$an_run/app_limit.dirty"
    : > "$an_run/events"
    # guard 通知还需要验证实际的程序参数与返回码。子进程不访问系统 TC 或真实 IPC。
    mv "$HNC_DIR/bin/tc_manager.sh" "$HNC_DIR/bin/tc_mocked.sh" || return 1
    echo 'export HNC_TEST_MODE=1; exec sh "$HNC_DIR/bin/tc_mocked.sh" "$@"' > "$HNC_DIR/bin/tc_manager.sh"
    cat > "$HNC_DIR/bin/tc_state_snapshot.sh" <<'SNAP'
r="$HNC_DIR/run"
echo snapshot >> "$r/events"
case "$(cat "$r/fault")" in
    generation) echo 71 > "$HNC_SYS_NET/wlan2/ifindex" ;;
    replaced) echo '{"version":1,"items":[]}' > "$HNC_DIR/data/next" && mv "$HNC_DIR/data/next" "$HNC_DIR/data/app_limits.json" ;;
    owner) echo 99999999 > "$r/app_limits.lock/pid" ;;
    tc_owner) echo "99999999 other 100" > "$r/tc_action.lock/owner" ;;
    owner_link) mv "$r/app_limits.lock/pid" "$r/pid.saved" && ln -s "$r/pid.saved" "$r/app_limits.lock/pid" ;;
    owner_fifo) mv "$r/app_limits.lock/pid" "$r/pid.saved" && mkfifo "$r/app_limits.lock/pid" ;;
    pending) echo new > "$r/app_limit.dirty" ;;
    paused) : > "$HNC_DIR/data/hnc.paused" ;;
esac
SNAP
    {
        printf '#!%s\n' "$HNC_TEST_SH"
        cat <<'IPC'
r="$HNC_DIR/run"
state=committed
if [ -e "$r/tc_action.lock" ] || [ -e "$r/app_limits.lock" ] || [ -e "$r/app_limit.dirty.processing" ] ||
   [ ! -s "$r/app_limits.applied.sig" ] || [ ! -s "$r/app_limits.full_state.sig" ] ||
   [ ! -s "$r/app_limits_ipstats.flat" ] || [ ! -s "$r/app_limits.tree" ]; then state=early; fi
echo "$state $*" >> "$r/events"
case "$(cat "$r/fault")" in
    denied) echo ERR:unavailable ;;
    exit) echo OK; exit 2 ;;
    timeout) echo "$$" > "$r/ipc.pid"; read -r ignored < "$r/ipc-wait" ;;
    *) echo OK ;;
esac
IPC
    } > "$an_ipc"
    chmod +x "$an_ipc" "$HNC_DIR/bin/tc_state_snapshot.sh"
    echo "$1" > "$an_run/fault"
}
an_apply() {
    # 仅父脚本启用线上 IPC 分支，所有命令先核实绝对路径指向夹具。
    [ -f "$HNC_DIR/bin/tc_mocked.sh" ] && [ -s "$an_run/fault" ] &&
        [ "$(command -v tc)" = "$MOCK_BIN_DIR/tc" ] &&
        [ "$HNC_DIR" = "$HNC_TEST_DIR" ] && [ "$MOCK_BIN_DIR" = "$HNC_DIR/mock_bin" ] &&
        [ "$TC_BIN" = "$MOCK_BIN_DIR/tc" ] && [ "$IP_BIN" = "$MOCK_BIN_DIR/ip" ] &&
        [ "$(command -v ip)" = "$MOCK_BIN_DIR/ip" ] && [ "$HNC_SYS_NET" = "$HNC_DIR/net" ] &&
        [ -x "$MOCK_BIN_DIR/iptables" ] && [ -x "$MOCK_BIN_DIR/ip6tables" ] || return 77
    HNC_TEST_MODE='' HNC_SKIP_PATH_HARDENING=1 HNC_IPT="$MOCK_BIN_DIR/iptables -w 2" HNC_IP6T="$MOCK_BIN_DIR/ip6tables -w 2" \
        HNC_IPT_RESTORE='' HNC_IP6T_RESTORE='' timeout 10 sh "$HNC_DIR/bin/apply_app_limits.sh" > "$HNC_DIR/app.out" 2>&1
}
an_committed() {
    [ -s "$an_run/app_limits.applied.sig" ] && [ -s "$an_run/app_limits.full_state.sig" ] &&
        [ ! -e "$an_run/app_limit.dirty.processing" ] &&
        grep -q '^class htb 1:9001 parent 1:5 ' "$HNC_DIR/app-tc.classes" &&
        grep -q '^class htb 1:9002 parent 1:6 ' "$HNC_DIR/app-tc.classes"
}
an_events() { tr '\n' '|' < "$an_run/events" 2>/dev/null; }
an_expected='snapshot|committed OFFLOAD_NOTIFY_LIMIT aa:bb:cc:dd:ee:05 1|'

test_start "应用通知：两台已核实的设备只通知一次，跳过离线项、旧签名和清空路径"
an_seed normal
if an_apply && an_committed && [ "$(an_events)" = "$an_expected" ] &&
    an_apply && [ "$(an_events)" = "$an_expected" ] &&
    echo '{"version":1,"items":[]}' > "$an_data/app_limits.json" && : > "$an_data/app_limits.flat" &&
    an_apply && [ "$(an_events)" = "${an_expected}snapshot|" ] && [ ! -e "$an_run/app_limits.applied.sig" ]; then
    test_pass
else
    test_fail "通知顺序或清除错误 $(an_events)"
fi
mock_teardown

for an_fault in generation replaced tc_owner owner owner_link owner_fifo; do
    test_start "应用通知：最后提交点失效不得发送 IPC ($an_fault)"
    an_seed "$an_fault"
    an_rc=0
    an_apply || an_rc=$?
    [ "$an_rc" = 14 ] && [ "$(an_events)" = 'snapshot|' ] &&
        { [ "$an_fault" != tc_owner ] || [ "$(cat "$an_run/tc_action.lock/owner")" = "99999999 other 100" ]; } &&
        { [ "$an_fault" != owner_link ] || [ -L "$an_run/app_limits.lock/pid" ]; } &&
        { [ "$an_fault" != owner_fifo ] || [ -p "$an_run/app_limits.lock/pid" ]; } &&
        test_pass || test_fail "rc=$an_rc events=$(an_events)"
    mock_teardown
done

test_start "应用通知：下游表返回成功但第二个槽的 MARK 缺失，不得通知或发布成功"
an_seed no_mark
echo ' -A HNC_AL_C2 -s ' > "$HNC_DIR/app-xt.noop"
an_rc=0
an_apply || an_rc=$?
if [ "$an_rc" = 14 ] && [ ! -s "$an_run/events" ] && [ ! -e "$an_run/app_limits.applied.sig" ] &&
    [ -e "$an_run/app_limit.dirty" ] && grep -Fq 'iptables readback mismatch' "$an_log"; then
    test_pass
else
    test_fail "rc=$an_rc events=$(an_events) $(tail -2 "$an_log")"
fi
mock_teardown

test_start "应用通知：只有持久配置，没有命中流量时不发送通知"
an_seed no_traffic
: > "$an_run/ip_app_map.flat"
an_apply && [ ! -s "$an_run/events" ] && [ ! -e "$an_run/app_limits.applied.sig" ] && test_pass ||
    test_fail "events=$(an_events) $(tail -2 "$an_log")"
mock_teardown

for an_fault in missing symlink denied exit timeout pending parent paused; do
    test_start "应用通知：IPC 不可用或已有并发操作仍保留已提交限速 ($an_fault)"
    an_seed "$an_fault"
    an_expect=$an_expected
    case "$an_fault" in
        missing|symlink)
            mv "$an_ipc" "$an_ipc.orig"
            if [ "$an_fault" = symlink ]; then ln -s "$an_ipc.orig" "$an_ipc"; fi
            an_reason=unavailable
            an_expect='snapshot|'
            ;;
        denied) an_reason=bad_reply ;;
        exit) an_reason=exit_2 ;;
        timeout) mkfifo "$an_run/ipc-wait"; an_reason=timeout ;;
        paused) an_reason=stale; an_expect='snapshot|' ;;
        pending|parent)
            an_reason=busy
            an_expect='snapshot|'
            ;;
    esac
    an_rc=0
    if [ "$an_fault" = parent ]; then
        mkdir "$an_run/tc_action.lock"
        echo "$$ outer 100" > "$an_run/tc_action.lock/owner"
        ( export HNC_TC_LOCK_HELD=$$; an_apply ) || an_rc=$?
    else
        an_apply || an_rc=$?
    fi
    if [ "$an_rc" = 0 ] && an_committed && [ "$(an_events)" = "$an_expect" ] &&
        grep -Fq "OFFLOAD_NOTIFY_LIMIT 未确认送达 ($an_reason)" "$an_log" &&
        { [ "$an_fault" != pending ] || [ "$(cat "$an_run/app_limit.dirty")" = new ]; } &&
        { [ "$an_fault" != parent ] || [ "$(cat "$an_run/tc_action.lock/owner")" = "$$ outer 100" ]; } &&
        { [ "$an_fault" != timeout ] || { [ -s "$an_run/ipc.pid" ] && ! kill -0 "$(cat "$an_run/ipc.pid")" 2>/dev/null; }; }; then
        test_pass
    else
        test_fail "rc=$an_rc events=$(an_events) $(tail -2 "$an_log")"
    fi
    mock_teardown
done
