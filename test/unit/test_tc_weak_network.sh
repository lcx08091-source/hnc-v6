#!/system/bin/sh
# 验证锁竞争与弱网参数组合。仅模拟 tc 和设备状态，不操作宿主网卡。
weak_env() {
    mock_setup
    export HNC_DIR="$HNC_TEST_DIR" HNC_SKIP_TC_SNAPSHOT=1
    echo 'exit 0' > "$HNC_DIR/bin/v6_sync.sh"
    { echo "#!$HNC_TEST_SH"; cat <<'EOF'
echo "tc|$*" >> "$MOCK_LOG"
case "$*" in
    'qdisc show dev '*)
        echo 'qdisc htb 1: root refcnt 2 default 0x9999'
        if [ -f "$HNC_DIR/only_jitter" ]; then
            echo 'qdisc netem 1005: parent 1:5 limit 100 delay 0ms 12ms 25%'
        else
            echo 'qdisc netem 1005: parent 1:5 limit 100 delay 10ms loss 1%'
        fi ;;
    'class show dev '*' classid 1:5')
        # 某些 Android tc 仅支持列出全部 class，不支持 classid 过滤。
        exit 1 ;;
    'class show dev '*)
        echo 'class htb 1:1 root rate 1000Mbit ceil 1000Mbit'
        echo 'class htb 1:5 parent 1:1 rate 3Mbit ceil 3Mbit' ;;
    *'distribution normal'*)
        [ ! -f "$HNC_DIR/no_dist" ] || { echo 'No such file or directory: normal.dist' >&2; exit 1; } ;;
    *' netem '*) [ ! -f "$HNC_DIR/fail_netem" ] || exit 1 ;;
esac
exit 0
EOF
    } > "$MOCK_BIN_DIR/tc"
    lock="$HNC_DIR/run/tc_action.lock"
}
weak_tc() { sh "$HNC_DIR/bin/tc_manager.sh" "$@"; }

test_start "弱网：短暂锁竞争后限速和丢包可顺序生效，成功不携带忙标记"
weak_env
for op in set_limit set_delay; do
    mkdir -p "$lock"
    echo "$$ native_dp $(date +%s)" > "$lock/owner"
    (sleep 0.4; rm -rf "$lock") &
    worker=$!
    if [ "$op" = set_limit ]; then
        weak_tc set_limit wlan2 5 3 0 192.168.43.5 > "$HNC_DIR/$op.out"
    else
        weak_tc set_delay wlan2 5 0 0 2 192.168.43.5 strict > "$HNC_DIR/$op.out"
    fi
    echo "$?" > "$HNC_DIR/$op.rc"
    wait "$worker"
done
if [ "$(cat "$HNC_DIR/set_limit.rc")" = 0 ] && [ "$(cat "$HNC_DIR/set_delay.rc")" = 0 ] &&
    ! grep -q TC_ACTION_BUSY "$HNC_DIR"/*.out &&
    grep -q 'classid 1:5 htb rate 3000kbit' "$MOCK_LOG" && grep -q 'netem delay 0ms loss 2%' "$MOCK_LOG"; then
    test_pass
else
    test_fail "短锁竞争导致操作直接失败或成功输出包含 busy"
fi
mock_teardown

test_start "弱网：持续竞争只报告一次 busy，不覆盖别人的锁或下发 tc"
weak_env
mkdir "$lock"
echo "$$ native_dp $(date +%s)" > "$lock/owner"
out=$(weak_tc set_delay wlan2 5 0 0 3 192.168.43.5 strict)
rc=$?
if [ "$rc" = 12 ] && [ "$out" = TC_ACTION_BUSY=1 ] && [ -f "$lock/owner" ] && [ ! -s "$MOCK_LOG" ]; then
    test_pass
else
    test_fail "锁被抢占、重复输出或退出码错误"
fi
mock_teardown

test_start "弱网：新锁来不及写 owner 时不会被当成陈旧锁"
weak_env
mkdir "$lock"
(sleep 0.3; echo paused > "$HNC_DIR/data/hnc.paused") &
worker=$!
weak_tc set_delay wlan2 5 0 0 3 192.168.43.5 strict >/dev/null 2>&1
rc=$?
wait "$worker"
if [ "$rc" != 0 ] && [ -d "$lock" ] && [ ! -s "$MOCK_LOG" ]; then
    test_pass
else
    test_fail "新锁失效或暂停后继续操作网络"
fi
mock_teardown

test_start "弱网：没有固定延迟也必须下发抖动并保留 HTB 原速率"
weak_env
if weak_tc set_delay wlan2 5 0 12 0 192.168.43.5 strict >/dev/null 2>&1 &&
    grep -q 'netem delay 0ms 12ms' "$MOCK_LOG" && ! grep -q 'class change' "$MOCK_LOG"; then
    test_pass
else
    test_fail "只配置抖动被当作关闭，或修改了已有限速"
fi
mock_teardown

test_start "弱网：缺少 normal.dist 时重试内置分布，保留 RTT、抖动和丢包"
weak_env
touch "$HNC_DIR/no_dist"
if weak_tc set_delay wlan2 5 101 10 1.5 192.168.43.5 strict >/dev/null 2>&1 &&
    grep -q 'netem delay 51ms 10ms 25% loss 1.5%' "$MOCK_LOG" &&
    grep -q 'netem delay 50ms 10ms 25% loss 1.5%' "$MOCK_LOG" &&
    ! grep -q 'qdisc del' "$MOCK_LOG"; then
    test_pass
else
    test_fail "普通 Android 缺少分布表时丢失弱网配置"
fi
mock_teardown

test_start "弱网：严格模式在锁内复核叶子归属，遇应用策略不写任一方向"
weak_env
echo "wlan2 5" > "$HNC_DIR/run/app_limits.devs"
out=$(weak_tc set_delay wlan2 5 100 12 5 192.168.43.5 strict)
rc=$?
if [ "$rc" = 13 ] && [ "$out" = DELAY_APPLY_MODE=conflict ] && [ ! -s "$MOCK_LOG" ] && [ ! -d "$lock" ]; then
    test_pass
else
    test_fail "应用子树冲突误报成功或部分下发"
fi
mock_teardown
test_start "弱网：重新限速不覆盖现有纯抖动叶子"
weak_env
touch "$HNC_DIR/only_jitter"
if weak_tc set_limit wlan2 5 6 0 192.168.43.5 >/dev/null 2>&1 &&
    grep -q 'classid 1:5 htb rate 6000kbit' "$MOCK_LOG" &&
    ! grep -Eq 'qdisc (change|replace|del) dev wlan2 parent 1:5' "$MOCK_LOG"; then
    test_pass
else
    test_fail "重新限速覆盖了抖动"
fi
mock_teardown

test_start "弱网：内核拒绝新弱网参数时保留旧规则并返回失败"
weak_env
touch "$HNC_DIR/fail_netem"
if ! weak_tc set_delay wlan2 5 100 0 2 192.168.43.5 strict >/dev/null 2>&1 &&
    ! grep -q 'qdisc del' "$MOCK_LOG" && [ ! -d "$lock" ]; then
    test_pass
else
    test_fail "无效的新设置覆盖了已有弱网规则"
fi
mock_teardown
unset HNC_SKIP_TC_SNAPSHOT
