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

test_start "清除规则：仅在双栈读回成功后撤下应用 IPv6 凭据"
clean_fixture
cl6="$HNC_DIR/run/app_limits.ip6"
cq6="$HNC_DIR/run/app_qos.ip6"
if (umask 077; echo 1 > "$cl6" && echo 1 > "$cq6") &&
    touch "$HNC_DIR/deny" && ! run_cleanup &&
    grep -qx 1 "$cl6" && grep -qx 1 "$cq6" &&
    rm "$HNC_DIR/deny" && run_cleanup && grep -Fxq HNC_CLEANUP=verified "$HNC_DIR/answer" &&
    [ ! -e "$cl6" ] && [ ! -e "$cq6" ]; then test_pass
else test_fail "未完整读回前丢失凭据或完整清场后未退役"; fi
mock_teardown

test_start "清除规则：异常的应用 IPv6 凭据不能导致另一份凭据被提前丢弃"
clean_fixture
cl6="$HNC_DIR/run/app_limits.ip6"
cq6="$HNC_DIR/run/app_qos.ip6"
if (umask 077; echo 1 > "$cl6") && ln -s "$cl6" "$cq6" &&
    ! run_cleanup && [ -L "$cq6" ] && grep -qx 1 "$cl6" &&
    ! grep -q HNC_CLEANUP=verified "$HNC_DIR/answer"; then test_pass
else test_fail "异常凭据被接受或清理误报"; fi
mock_teardown

test_start "清除规则拒绝把权限不足和删除后仍存在的跳转当成成功"
clean_fixture
touch "$HNC_DIR/deny" "$HNC_DIR/run/tc_limit_repair_1" "$HNC_DIR/run/tc_limit_repair_99" "$HNC_DIR/run/tc_limit_repair_02" "$HNC_DIR/run/tc_restore_pending.working"
if ! run_cleanup && ! grep -q 'HNC_CLEANUP=verified' "$HNC_DIR/answer" &&
    [ -e "$HNC_DIR/run/tc_restore_pending.working" ] && [ -e "$HNC_DIR/run/tc_limit_repair_1" ] && [ -e "$HNC_DIR/run/tc_limit_repair_99" ] &&
    rm "$HNC_DIR/deny" && touch "$HNC_DIR/leak" && ! run_cleanup &&
    grep -q 'remaining HNC jump in iptables filter' "$HNC_DIR/logs/service.log" &&
    [ -e "$HNC_DIR/run/tc_restore_pending.working" ] && [ -e "$HNC_DIR/run/tc_limit_repair_1" ] && [ -e "$HNC_DIR/run/tc_limit_repair_99" ] &&
    rm "$HNC_DIR/leak" && run_cleanup && grep -Fxq HNC_CLEANUP=verified "$HNC_DIR/answer" &&
    [ ! -e "$HNC_DIR/run/tc_restore_pending.working" ] && [ ! -e "$HNC_DIR/run/tc_limit_repair_1" ] && [ ! -e "$HNC_DIR/run/tc_limit_repair_99" ] && [ -e "$HNC_DIR/run/tc_limit_repair_02" ] &&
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

# 仅在临时根停机，/proc、网络命令和 hotspotd 的 IPC 均已替换。
clean_stop_fixture() {
    clean_fixture
    . "$HNC_REPO_ROOT/test/helpers/iptables_mock.sh"
    install_iptables_mock "$MOCK_BIN_DIR"
    for f in hnc_offload_guard hotspot_autostart tc_manager; do
        echo "exit 0" > "$HNC_DIR/bin/$f.sh"
    done
    for f in app_limit.dirty app_limit.dirty.processing app_limits.tree app_limits.targets app_limits.devs; do
        echo "wlan2 41 active" > "$HNC_DIR/run/$f"
    done
    echo 93842 > "$HNC_DIR/run/dpid_guard.pid"
    echo 93843 > "$HNC_DIR/run/unmanaged.pid"
    echo 90003844 > "$HNC_DIR/run/hotspotd.pid"
}
stop_run() {
    HNC_ALLOW_FULL_STOP=1 sh "$HNC_DIR/bin/cleanup.sh" all >"$HNC_DIR/stop-answer" 2>&1
}
test_start "全停保留两个 C 进程的单实例锁和非托管 PID，只有全部核验成功才清多口元数据"
clean_stop_fixture
if run_cleanup && [ -f "$HNC_DIR/run/app_limits.targets" ] &&
   echo 41 > "$HNC_DIR/run/tc_ifindex_wlan2" && ! stop_run &&
   [ -e "$HNC_DIR/run/app_limits.tree" ] && [ -e "$HNC_DIR/run/app_limit.dirty.processing" ] &&
   rm "$HNC_DIR/run/tc_ifindex_wlan2" && stop_run &&
   [ ! -e "$HNC_DIR/run/app_limits.tree" ] && [ ! -e "$HNC_DIR/run/app_limits.targets" ] &&
   [ ! -e "$HNC_DIR/run/app_limits.devs" ] && [ ! -e "$HNC_DIR/run/app_limit.dirty" ] &&
   [ ! -e "$HNC_DIR/run/app_limit.dirty.processing" ] &&
   [ "$(cat "$HNC_DIR/run/dpid_guard.pid")" = 93842 ] &&
   [ "$(cat "$HNC_DIR/run/hotspotd.pid")" = 90003844 ] &&
   [ "$(cat "$HNC_DIR/run/unmanaged.pid")" = 93843 ]; then test_pass
else test_fail "归属核验和回收不完整 $(cat "$HNC_DIR/stop-answer" 2>/dev/null)"; fi
mock_teardown

test_start "全停元数据路径异常时保留恢复信息且不报告成功"
clean_stop_fixture
rm "$HNC_DIR/run/app_limits.targets"; mkdir "$HNC_DIR/run/app_limits.targets"
if ! stop_run && [ -d "$HNC_DIR/run/app_limits.targets" ] &&
    [ -f "$HNC_DIR/run/app_limit.dirty" ] && [ -f "$HNC_DIR/run/app_limits.tree" ]; then test_pass
else test_fail "清理异常未保留重试标志 $(cat "$HNC_DIR/stop-answer" 2>/dev/null)"; fi
mock_teardown

# 模拟升级观察期已有三次进程重启。主动停机后即使清理失败，手动恢复时
# HTTPD 和 watchdog 的新 PID 也不能给崩溃计数各加一次而触发回滚。
restart_fixture() {
    clean_fixture
    echo 100 > "$HNC_DIR/data/rollback.observing"
    echo 3 > "$HNC_DIR/data/rollback.restarts"
    echo 9000001 > "$HNC_DIR/data/rollback.lastpid_httpd"
    echo 9000002 > "$HNC_DIR/data/rollback.lastpid_watchdog"
    for f in hnc_offload_guard hotspot_autostart; do
        echo "exit 0" > "$HNC_DIR/bin/$f.sh"
    done
    # 只在测试副本中将所有安装位置指向临时目录。
    sed 's|/data/adb/|$HNC_DIR/install/|g' "$HNC_DIR/bin/cleanup.sh" > "$HNC_DIR/bin/cleanup.test.sh"
    mv "$HNC_DIR/bin/cleanup.test.sh" "$HNC_DIR/bin/cleanup.sh"
    mkdir -p "$HNC_DIR/install/modules/hotspot_net_ctl"
    echo 'echo started >> "$HNC_DIR/restarts"' > "$HNC_DIR/install/modules/hotspot_net_ctl/service.sh"
    printf '#!%s\n"$@"\n' "$HNC_TEST_SH" > "$MOCK_BIN_DIR/nohup"
    chmod +x "$MOCK_BIN_DIR/nohup"
}

observe_manual_recovery() {
    # 只替换进程和端口探测，计数与回滚判断走真实 observe。
    cat > "$HNC_DIR/healthy.sh" <<'EOF'
pidfile_pid_matches() { [ -s "$1" ]; }
rb_port_listening() { return 0; }
EOF
    echo 9000011 > "$HNC_DIR/run/httpd.pid"
    echo 9000012 > "$HNC_DIR/run/watchdog.pid"
    HNC_RB_NOW_OVERRIDE=101 HNC_RB_STUB="$HNC_DIR/healthy.sh" \
        sh "$HNC_DIR/bin/hnc_rollback.sh" observe "$HNC_DIR" &&
        [ "$(cat "$HNC_DIR/data/rollback.restarts")" = 3 ] &&
        [ "$(cat "$HNC_DIR/data/rollback.lastpid_httpd")" = 9000011 ] &&
        [ "$(cat "$HNC_DIR/data/rollback.lastpid_watchdog")" = 9000012 ] &&
        [ ! -e "$HNC_DIR/data/rollback.json" ]
}

for mode in restart safe_release; do
    test_start "$mode：防火墙读回失败不重启，手动恢复不计崩溃，重试成功仅启动一次"
    restart_fixture
    for tool in iptables ip6tables; do
        cat > "$MOCK_BIN_DIR/$tool" <<EOF
#!$HNC_TEST_SH
[ ! -f "\$HNC_DIR/deny" ] || exit 4
printf '%s\n' '-P FORWARD ACCEPT'
EOF
        chmod +x "$MOCK_BIN_DIR/$tool"
    done
    touch "$HNC_DIR/deny"
    if ! sh "$HNC_DIR/bin/cleanup.sh" "$mode" > "$HNC_DIR/answer" 2>&1 &&
        grep -q 'cannot inspect iptables filter' "$HNC_DIR/answer" &&
        [ ! -e "$HNC_DIR/restarts" ] &&
        ! grep -q "restart: respawning" "$HNC_DIR/logs/service.log" &&
        observe_manual_recovery &&
        rm -f "$HNC_DIR/deny" &&
        sh "$HNC_DIR/bin/cleanup.sh" "$mode" > "$HNC_DIR/answer" 2>&1; then
        n=0
        while [ ! -s "$HNC_DIR/restarts" ] && [ "$n" -lt 20 ]; do
            sleep 0.1
            n=$((n+1))
        done
        if [ "$(cat "$HNC_DIR/restarts" 2>/dev/null)" = started ]; then test_pass
        else test_fail "核验成功后服务没有重启一次"; fi
    else
        test_fail "清理失败时错误重启、恢复误计崩溃或重试未成功"
    fi
    mock_teardown

    test_start "$mode：IPC 归还失败提前退出时保留热点服务，手动恢复不计崩溃"
    restart_fixture
    echo 'exit 1' > "$HNC_DIR/bin/hnc_offload_guard.sh"
    touch "$HNC_DIR/run/offload_guard.ipc" "$HNC_DIR/run/hotspotd.sock"
    if ! sh "$HNC_DIR/bin/cleanup.sh" "$mode" > "$HNC_DIR/answer" 2>&1 &&
        [ -e "$HNC_DIR/run/hotspotd.sock" ] && [ -e "$HNC_DIR/run/offload_guard.ipc" ] &&
        grep -q 'keep hotspotd for IPC retry' "$HNC_DIR/logs/service.log" &&
        ! grep -q 'restart: respawning' "$HNC_DIR/logs/service.log" &&
        observe_manual_recovery; then
        test_pass
    else
        test_fail "IPC 重试入口丢失、错误重启或恢复误计崩溃"
    fi
    mock_teardown
done

test_start "热重启只从已启用的当前模块启动，不能使用待刷入、旧版和未登记目录"
restart_fixture
current="$HNC_DIR/install/modules/hotspot_net_ctl"
staged="$HNC_DIR/install/modules_update/hotspot_net_ctl"
for path in "$staged" "$HNC_DIR/install/hnc" "$HNC_DIR/install/modules/hotspot_network_control"; do
    mkdir -p "$path"
    echo 'echo wrong >> "$HNC_DIR/restarts"' > "$path/service.sh"
done
echo "$staged" > "$HNC_DIR/run/service.path"
echo 'echo "${HNC_RESUME:-0}" >> "$HNC_DIR/restarts"' > "$current/service.sh"
echo 'echo "$1" >> "$HNC_DIR/nat.calls"' > "$HNC_DIR/bin/hnc_hotspot_nat.sh"
touch "$HNC_DIR/run/hotspot_nat.owner"
for tool in iptables ip6tables; do
    printf '#!%s\necho "-P FORWARD ACCEPT"\n' "$HNC_TEST_SH" > "$MOCK_BIN_DIR/$tool"
done
restart_run() { sh "$HNC_DIR/bin/cleanup.sh" restart > "$HNC_DIR/answer" 2>&1; }
if touch "$current/disable" && ! restart_run &&
    mv "$current/disable" "$current/remove" && ! restart_run &&
    rm "$current/remove" && mv "$current" "$current.off" && ! restart_run &&
    ln -s "$staged" "$current" && ! restart_run &&
    rm "$current" && mv "$current.off" "$current" &&
    touch "$HNC_DIR/data/hnc.paused" && ! restart_run &&
    ! grep -q 'restart scheduled' "$HNC_DIR/answer" && rm "$HNC_DIR/data/hnc.paused" &&
    [ "$(grep -c '^cleanup$' "$HNC_DIR/nat.calls")" = 5 ] &&
    [ ! -e "$HNC_DIR/restarts" ] && ! grep -q 'restart: respawning' "$HNC_DIR/logs/service.log" &&
    restart_run; then
    n=0
    while [ ! -s "$HNC_DIR/restarts" ] && [ "$n" -lt 20 ]; do
        sleep 0.1
        n=$((n+1))
    done
    if [ "$(cat "$HNC_DIR/restarts" 2>/dev/null)" = 1 ] && [ "$(tail -n 1 "$HNC_DIR/nat.calls")" = handoff ]; then
        test_pass
    else test_fail "没有按手动恢复启动或没有交接现有共享"; fi
else
    test_fail "禁用、移除或待安装副本被当成当前模块"
fi
mock_teardown
