#!/system/bin/sh
# 只对临时目录和替身运行。故障时保留下一次清理所需的归属和锁记录。
clean_fixture() {
    mock_setup
    export HNC_DIR="$HNC_TEST_DIR" HNC_SYS_NET="$HNC_TEST_DIR/net" HNC_PROC_ROOT="$HNC_TEST_DIR/proc"
    mkdir -p "$HNC_SYS_NET/wlan2" "$HNC_PROC_ROOT"
    echo 41 > "$HNC_SYS_NET/wlan2/ifindex"
    for f in dns_takeover webui_guard tc_state_snapshot; do echo "exit 0" > "$HNC_DIR/bin/$f.sh"; done
    echo "echo wlan2" > "$HNC_DIR/bin/device_detect.sh"
    for tool in iptables ip6tables; do
        { echo "#!$HNC_TEST_SH"; cat <<'EOF'
tool=${0##*/}
echo "$tool|$*" >> "$MOCK_LOG"
case "$*" in
    *"-t filter -S")
        if [ -f "$HNC_DIR/deny" ]; then echo "Permission denied" >&2; exit 4; fi
        echo "-P FORWARD ACCEPT"
        if [ -f "$HNC_DIR/leak" ]; then
            echo "-N HNC_CTRL"
            echo "-A FORWARD -j HNC_CTRL"
        fi
        echo "-N HNC_CTRL_BACKUP"
        echo "-A FORWARD -j HNC_CTRL_BACKUP"
        echo "-N HNC_SELF_UID"
        echo "-A OUTPUT -j HNC_SELF_UID"
        echo "-A INPUT -p tcp -m tcp --dport 8444 -j HNC_WEBUI" ;;
    *"-S") echo "-P PREROUTING ACCEPT" ;;
    *"-D "*" -j HNC_CTRL") exit 0 ;;
    *"-D "*) exit 1 ;;
esac
EOF
        } > "$MOCK_BIN_DIR/$tool"
    done
}
run_cleanup() { sh "$HNC_DIR/bin/cleanup.sh" rules > "$HNC_DIR/answer" 2>&1; }

test_start "清除规则拒绝把权限不足和删除后仍存在的跳转当成成功"
clean_fixture
touch "$HNC_DIR/deny"
if ! run_cleanup && ! grep -q 'HNC_CLEANUP=verified' "$HNC_DIR/answer" &&
    rm "$HNC_DIR/deny" && touch "$HNC_DIR/leak" && ! run_cleanup &&
    grep -q 'remaining HNC jump in iptables filter' "$HNC_DIR/logs/service.log" &&
    rm "$HNC_DIR/leak" && run_cleanup && grep -Fxq HNC_CLEANUP=verified "$HNC_DIR/answer" &&
    ! grep -Eq '(-D|-X|-F) .*(HNC_CTRL_BACKUP|HNC_SELF_UID|HNC_WEBUI)' "$MOCK_LOG"; then
    test_pass
else
    test_fail "未区分失败、持久链与成功"
fi
mock_teardown

test_start "清除规则不删除存活写者锁，不跟随抑制标记的旧链接"
clean_fixture
echo persistent > "$HNC_DIR/data/unchanged"
ln -s "$HNC_DIR/data/unchanged" "$HNC_DIR/run/cleanup_rules.marker"
for nm in app_limits app_qos v6_sync stats_v6 connblock self_firewall; do
    mkdir "$HNC_DIR/run/$nm.lock"
    echo "$$ 100" > "$HNC_DIR/run/$nm.lock/owner"
done
if run_cleanup && [ "$(cat "$HNC_DIR/data/unchanged")" = persistent ] &&
    [ ! -L "$HNC_DIR/run/cleanup_rules.marker" ] && grep -Eq '^[0-9]+$' "$HNC_DIR/run/cleanup_rules.marker" &&
    [ "$(find "$HNC_DIR/run" -name owner | wc -l)" -eq 6 ]; then
    test_pass
else
    test_fail "误删锁或覆盖非预期目标"
fi
mock_teardown

test_start "清除规则仅删除本代可归属的入口过滤器，重试保留凭据"
clean_fixture
echo 41 > "$HNC_DIR/run/tc_ifindex_wlan2"
{ echo "#!$HNC_TEST_SH"; cat <<'EOF'
echo "tc|$*" >> "$MOCK_LOG"
case "$*" in
    "qdisc show dev wlan2") [ ! -f "$HNC_DIR/busy" ] || exit 1; echo 'qdisc noqueue 0: root'; echo 'qdisc clsact ffff: parent ffff:fff1' ;;
    "filter show dev wlan2 ingress"|"filter show dev wlan2 parent ffff:")
        echo 'filter protocol all pref 2 matchall chain 0 handle 0x1'
        echo ' action order 1: mirred (Egress Redirect to device ifb0) stolen' ;;
esac
EOF
} > "$MOCK_BIN_DIR/tc"
touch "$HNC_DIR/busy"
if ! run_cleanup && [ -e "$HNC_DIR/run/tc_ifindex_wlan2" ] &&
    rm "$HNC_DIR/busy" && run_cleanup && ! grep -Eq 'tc\|.*(filter del|qdisc del)' "$MOCK_LOG"; then
    test_pass
else
    test_fail "未保留重试凭据或误删旧规则"
fi
mock_teardown

test_start "清理等待在途同步完成后再统一清除并恢复锁，不能提前拆防火墙"
clean_fixture
mkdir "$HNC_DIR/run/tc_action.lock"
echo "$$ v6_sync 100" > "$HNC_DIR/run/tc_action.lock/owner"
echo 41 > "$HNC_DIR/run/tc_ifindex_wlan2"
cat > "$HNC_DIR/bin/tc_manager.sh" <<'EOF'
[ "$1" = cleanup ] && [ "$2" = wlan2 ] && [ "$3" = keep_ifb ] || exit 1
[ -f "$HNC_DIR/unlocked" ] && [ -n "$HNC_TC_LOCK_HELD" ] || exit 12
grep -q "^$HNC_TC_LOCK_HELD cleanup_all " "$HNC_DIR/run/tc_action.lock/owner" || exit 12
rm "$HNC_DIR/run/tc_ifindex_wlan2"
EOF
(
    sleep 0.5
    [ ! -s "$MOCK_LOG" ] && [ ! -e "$HNC_DIR/run/cleanup_rules.marker" ] &&
      grep -q "^$$ v6_sync 100" "$HNC_DIR/run/tc_action.lock/owner" && touch "$HNC_DIR/unlocked"
    rm "$HNC_DIR/run/tc_action.lock/owner"
    rmdir "$HNC_DIR/run/tc_action.lock"
) &
holder=$!
rc=0
run_cleanup || rc=$?
wait "$holder"
if [ "$rc" = 0 ] && [ -f "$HNC_DIR/unlocked" ] && [ ! -d "$HNC_DIR/run/tc_action.lock" ] &&
   [ ! -e "$HNC_DIR/run/tc_ifindex_wlan2" ] && grep -Fxq HNC_CLEANUP=verified "$HNC_DIR/answer"; then test_pass
else test_fail "未等到写者完成，发生交错清除"; fi
mock_teardown

test_start "清理等待超过上限后保留原锁和恢复状态，不先拆另一半"
clean_fixture
mkdir "$HNC_DIR/run/tc_action.lock"
echo "$$ v6_sync 100" > "$HNC_DIR/run/tc_action.lock/owner"
printf '#!%s\nexit 0\n' "$HNC_TEST_SH" > "$MOCK_BIN_DIR/sleep"
chmod +x "$MOCK_BIN_DIR/sleep"
rc=0
run_cleanup || rc=$?
if [ "$rc" = 12 ] && [ "$(cat "$HNC_DIR/run/tc_action.lock/owner")" = "$$ v6_sync 100" ] &&
   [ ! -e "$HNC_DIR/run/cleanup_rules.marker" ] && [ ! -s "$MOCK_LOG" ]; then test_pass
else test_fail "清理破坏活跃写者状态"; fi
mock_teardown
