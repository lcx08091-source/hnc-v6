#!/system/bin/sh
# Watchdog action 实际执行，依赖脚本可按阶段返回错误、切换接口或写入新一轮通知。
repair_setup() {
    mock_setup
    export HNC_DIR="$HNC_TEST_DIR" HNC_SYS_NET="$HNC_TEST_DIR/net"
    mkdir -p "$HNC_SYS_NET/wlan2" "$HNC_SYS_NET/ap0"
    echo 5 > "$HNC_SYS_NET/wlan2/ifindex"
    echo 9 > "$HNC_SYS_NET/ap0/ifindex"
    echo ACTIVE:wlan2 > "$HNC_DIR/run/hnc_state"
    echo '{"devices":{},"client_isolation_enabled":true}' > "$HNC_DIR/data/rules.json"
    echo '{"tc_htb":true,"uplink_supported":true}' > "$HNC_DIR/run/capabilities.json"
    echo 'echo wlan2' > "$HNC_DIR/bin/device_detect.sh"
    cat > "$HNC_DIR/bin/hnc_iface.sh" <<'STUB'
case "$1" in
    targets) echo 'wlan2 5'; echo 'ap0 9' ;;
    *) echo wlan2 ;;
esac
STUB
    : > "$HNC_DIR/run/actions"
    for f in iptables_manager tc_manager capability_probe whitelist_sync quic_block_sync connblock_sync \
            encdns_sync webui_guard hnc_offload_guard apply_app_limits apply_app_qos; do
        cat > "$HNC_DIR/bin/$f.sh" <<'MOCK'
r="$HNC_DIR/run"
name=${0##*/}; name=${name%.sh}
case "$name" in iptables_manager|tc_manager) name="$name.$1" ;; esac
printf '%s %s %s\n' "$name" "$*" "${HNC_WL_IFACE:-}" >> "$r/actions"
rc=0
[ ! -f "$r/$name.rc" ] || read -r rc < "$r/$name.rc"
case "$name" in
    iptables_manager.init)
        [ -f "$r/watchdog_restore_pending" ] && cp "$r/watchdog_restore_pending" "$r/core_seen" ;;
    tc_manager.restore)
        if [ "$rc" = 0 ] || [ "$rc" = 8 ]; then rm -f "$r/tc_restore_pending"; fi ;;
    apply_app_limits) rm -f "$r/app_limit.dirty" ;;
esac
if [ -f "$r/$name.drift" ]; then echo 15 > "$HNC_SYS_NET/wlan2/ifindex"; fi
if [ -f "$r/$name.pause" ]; then touch "$HNC_DIR/data/hnc.paused"; fi
if [ -f "$r/$name.overwrite" ]; then echo 'ap0 9 security' > "$r/watchdog_restore_pending"; fi
exit "$rc"
MOCK
    done
    rr="$HNC_DIR/run"
    rpc="$rr/watchdog_restore_pending"
    repair_go=1
}
repair_action() {
    repair_rc=0
    repair_out=$(HNC_WATCHDOG_GO="$repair_go" sh "$HNC_DIR/bin/watchdog.sh" action "$@" 2>> "$HNC_DIR/logs/repair.err") || repair_rc=$?
}
repair_stage() { cat "$rpc" 2>/dev/null; }

for phase in full_init full_restore; do
    test_start "watchdog $phase：写入核心恢复标记后才启动，防火墙拒绝不可上报成功"
    repair_setup
    echo 11 > "$rr/iptables_manager.init.rc"
    if [ "$phase" = full_init ]; then echo PENDING > "$rr/hnc_state"; repair_action full_init wlan2 192.168.43.1
    else repair_action full_restore audit wlan2 5; fi
    assert_eq 11 "$repair_rc" &&
    assert_eq 'wlan2 5 core' "$(cat "$rr/core_seen" 2>/dev/null)" &&
    assert_eq 'wlan2 5 core' "$(repair_stage)" &&
    assert_file_exists "$rr/tc_restore_pending" &&
    assert_not_contains "$(cat "$rr/actions")" 'tc_manager.init' && test_pass
    mock_teardown
done

for fail in whitelist_sync quic_block_sync connblock_sync encdns_sync webui_guard iptables_manager.set_isolation; do
    test_start "watchdog 恢复：$fail 失败只补辅助步骤，不重复 TC 和主防火墙"
    repair_setup
    expect=security
    [ "$fail" != iptables_manager.set_isolation ] || expect=isolation
    echo 1 > "$rr/$fail.rc"
    echo 8 > "$rr/tc_manager.restore.rc"
    repair_action full_restore audit wlan2 5
    ok=1
    [ "$repair_rc" != 0 ] && [ "$repair_rc" != 8 ] && [ "$(repair_stage)" = "wlan2 5 $expect" ] &&
        [ ! -f "$rr/tc_restore_pending" ] && grep -q '^connblock_sync .*wlan2$' "$rr/actions" || ok=0
    : > "$rr/actions"
    rm "$rr/$fail.rc"
    repair_action restore_aux wlan2 5
    if [ "$ok" = 1 ] && [ "$repair_rc" = 0 ] && [ ! -e "$rpc" ] &&
        ! grep -Eq '^(tc_manager|iptables_manager.init|apply_app_)' "$rr/actions" &&
        grep -q "^$fail " "$rr/actions"; then test_pass
    else test_fail "辅助恢复失败、错误触发完整重放或未按当前热点口处理"; fi
    mock_teardown
done

test_start "watchdog：首次初始化 TC 失败不被后续部分成功覆盖，保持物理状态与待恢复步骤"
repair_setup
echo PENDING > "$rr/hnc_state"
echo 14 > "$rr/tc_manager.init.rc"
echo 8 > "$rr/tc_manager.restore.rc"
repair_action full_init wlan2 192.168.43.1
assert_eq 14 "$repair_rc" &&
assert_eq ACTIVE:wlan2 "$repair_out" &&
assert_eq ACTIVE:wlan2 "$(cat "$rr/hnc_state")" &&
assert_eq 'wlan2 5 tc_init' "$(repair_stage)" && test_pass
mock_teardown

test_start "watchdog：同轮安全与隔离失败合并，补完一项后缩小重试范围"
repair_setup
echo 1 > "$rr/connblock_sync.rc"
echo 14 > "$rr/iptables_manager.set_isolation.rc"
repair_action full_restore audit wlan2 5
first="$(repair_stage)"
rm "$rr/connblock_sync.rc"
repair_action restore_aux wlan2 5
second="$(repair_stage)"
rm "$rr/iptables_manager.set_isolation.rc"
repair_action restore_aux wlan2 5
assert_eq 'wlan2 5 aux' "$first" &&
assert_eq 'wlan2 5 isolation' "$second" &&
assert_eq 0 "$repair_rc" && assert_file_not_exists "$rpc" && test_pass
mock_teardown

for entry in full_restore restore_rules migrate; do
    test_start "watchdog $entry：应用有效时只交给 Go 重新生成，不运行旧计划"
    repair_setup
    echo 'aa:bb:cc:dd:ee:05 a 1' > "$HNC_DIR/data/app_limits.flat"
    echo 'iface wlan2' > "$rr/app_qos.plan"
    echo 8 > "$rr/tc_manager.restore.rc"
    case "$entry" in
        full_restore) repair_action full_restore audit wlan2 5 ;;
        restore_rules) repair_action restore_rules wlan2 5 ;;
        migrate) repair_action migrate wlan2 ap0 192.168.43.1 ;;
    esac
    assert_eq 8 "$repair_rc" &&
    assert_file_not_exists "$rpc" &&
    assert_file_exists "$rr/app_limit.dirty" &&
    assert_not_contains "$(cat "$rr/actions")" "apply_app_" &&
    assert_eq 'iface wlan2' "$(cat "$rr/app_qos.plan")" && test_pass
    mock_teardown
done

test_start "watchdog：无应用配置与残留时不强制重复下发，明确降级不触发完整重放"
repair_setup
echo 8 > "$rr/encdns_sync.rc"
repair_action full_restore audit wlan2 5
assert_eq 8 "$repair_rc" &&
assert_file_not_exists "$rpc" &&
assert_file_not_exists "$rr/app_limit.dirty" &&
assert_not_contains "$(cat "$rr/actions")" "apply_app_" && test_pass
mock_teardown

test_start "watchdog：兼容调用方中 QoS 失败保留应用通知，复查不重复初始化"
repair_setup
repair_go=0
echo '{"devices":{"aa:bb:cc:dd:ee:05":{"app_qos":true}}}' > "$HNC_DIR/data/rules.json"
echo 'iface wlan2' > "$rr/app_qos.plan"
echo 12 > "$rr/apply_app_qos.rc"
repair_action full_restore audit wlan2 5
ok=1
[ "$repair_rc" = 12 ] && [ "$(repair_stage)" = 'wlan2 5 app' ] && [ -f "$rr/app_limit.dirty" ] || ok=0
rm "$rr/apply_app_qos.rc"
: > "$rr/actions"
repair_action restore_aux wlan2 5
assert_eq 1 "$ok" &&
assert_eq 0 "$repair_rc" &&
assert_file_not_exists "$rpc" &&
assert_contains "$(cat "$rr/actions")" "apply_app_qos" &&
assert_not_contains "$(cat "$rr/actions")" "tc_manager" && test_pass
mock_teardown

for fault in drift pause overwrite; do
    test_start "watchdog：$fault 期间禁止越代补挂、清除新一轮标记或误报成功"
    repair_setup
    touch "$rr/tc_manager.restore.$fault"
    echo 'aa:bb:cc:dd:ee:05 a 1' > "$HNC_DIR/data/app_limits.flat"
    repair_action full_restore audit wlan2 5
    ok=1
    if [ "$fault" = overwrite ]; then [ "$(repair_stage)" = 'ap0 9 security' ] || ok=0; fi
    assert_eq 1 "$ok" &&
    assert_ne 0 "$repair_rc" &&
    assert_file_exists "$rpc" &&
    assert_file_not_exists "$rr/app_limit.dirty" && test_pass
    mock_teardown
done

test_start "watchdog：无有效 index 的新口不能先清理旧口，错代补偿不写任何规则"
repair_setup
rm "$HNC_SYS_NET/ap0/ifindex"
repair_action migrate wlan2 ap0 192.168.43.1
migration=$repair_rc
echo 'wlan2 8 isolation' > "$rpc"
repair_action restore_aux wlan2 5
assert_eq 75 "$migration" &&
assert_eq 75 "$repair_rc" &&
assert_eq '' "$(cat "$rr/actions")" &&
assert_eq 'wlan2 8 isolation' "$(repair_stage)" && test_pass
mock_teardown

test_start "watchdog：恶意符号链接不截断目标，恢复锁忙不抢占正在运行的持有者"
repair_setup
echo original > "$rr/target"
ln -s "$rr/target" "$rpc"
repair_action full_restore audit wlan2 5
prior=$repair_rc
rm "$rpc"
mkdir "$rr/watchdog_restore.lock"
echo "$$ recover 1" > "$rr/watchdog_restore.lock/owner"
repair_action full_restore audit wlan2 5
assert_ne 0 "$prior" &&
assert_eq original "$(cat "$rr/target")" &&
assert_eq 12 "$repair_rc" &&
assert_eq '' "$(cat "$rr/actions")" &&
assert_file_exists "$rr/watchdog_restore.lock/owner" && test_pass
mock_teardown

test_start "watchdog：手工激活后 offload 失败只重试 offload，不重复初始化"
repair_setup
repair_go=0
echo PENDING > "$rr/hnc_state"
echo 12 > "$rr/hnc_offload_guard.rc"
repair_action full_init wlan2 192.168.43.1
ok=1
[ "$repair_rc" = 12 ] && [ "$(repair_stage)" = 'wlan2 5 offload' ] &&
    [ "$repair_out" = ACTIVE:wlan2 ] || ok=0
: > "$rr/actions"
rm "$rr/hnc_offload_guard.rc"
repair_action restore_aux wlan2 5
assert_eq 1 "$ok" &&
assert_eq 0 "$repair_rc" &&
assert_file_not_exists "$rpc" &&
assert_eq 'hnc_offload_guard apply wlan2 wlan2' "$(cat "$rr/actions")" && test_pass
mock_teardown

test_start "watchdog：DHCP 补挂成功仍保留待完成的安全步骤，不覆盖核心待办"
repair_setup
echo 'wlan2 5 security' > "$rpc"
repair_action restore_rules wlan2 5
ok=1
[ "$repair_rc" = 0 ] && [ "$(repair_stage)" = 'wlan2 5 security' ] &&
    grep -q '^tc_manager.restore ' "$rr/actions" || ok=0
: > "$rr/actions"
echo 'wlan2 5 tc_init' > "$rpc"
repair_action restore_rules wlan2 5
assert_eq 1 "$ok" &&
assert_eq 75 "$repair_rc" &&
assert_eq 'wlan2 5 tc_init' "$(repair_stage)" &&
assert_eq '' "$(cat "$rr/actions")" && test_pass
mock_teardown

test_start "watchdog：不支持 HTB 的环境保留黑名单与隔离，不创建反复下发的应用通知"
repair_setup
printf '{"schema":2,"probe_complete":true,"generated_at":%s,"probe_iface":"wlan2","probe_ifindex":5,"tc_htb":false,"uplink_supported":false}\n' "$(date +%s)" > "$rr/capabilities.json"
echo 'a' > "$HNC_DIR/data/app_limits.flat"
repair_action full_restore audit wlan2 5
assert_eq 8 "$repair_rc" &&
assert_file_not_exists "$rpc" &&
assert_file_not_exists "$rr/app_limit.dirty" &&
assert_not_contains "$(cat "$rr/actions")" 'tc_manager.init' &&
assert_contains "$(cat "$rr/actions")" 'tc_manager.restore' &&
assert_contains "$(cat "$rr/actions")" 'set_isolation wlan2 on' && test_pass
mock_teardown

test_start "watchdog：HTB 缺失且一次性日志为管道时继续补黑名单和隔离"
repair_setup
printf '{"schema":2,"probe_complete":true,"generated_at":%s,"probe_iface":"wlan2","probe_ifindex":5,"tc_htb":false,"uplink_supported":false}\n' "$(date +%s)" > "$rr/capabilities.json"
echo 'aa:bb:cc:dd:ee:05 chat 2' > "$HNC_DIR/data/app_limits.flat"
mkfifo "$rr/tc_htb_unsupported_logged"
repair_rc=0
HNC_WATCHDOG_GO=1 timeout 7 sh "$HNC_DIR/bin/watchdog.sh" action full_restore audit wlan2 5 >"$rr/out" 2>&1 || repair_rc=$?
if [ "$repair_rc" = 8 ] && [ -p "$rr/tc_htb_unsupported_logged" ] &&
    [ ! -e "$rpc" ] && [ ! -d "$rr/watchdog_restore.lock" ] && [ ! -e "$rr/app_limit.dirty" ] &&
    ! grep -q '^tc_manager.init ' "$rr/actions" &&
    grep -q '^tc_manager.restore restore wlan2 ' "$rr/actions" &&
    grep -q 'set_isolation wlan2 on' "$rr/actions"; then test_pass
else test_fail "诊断记录阻塞降级恢复，rc=$repair_rc"; fi
mock_teardown

test_start "watchdog：初始化与迁移在动作派发后接口换代，禁止清旧口或重放新口"
repair_setup
repair_action full_init wlan2 192.168.43.1 4
init=$repair_rc
repair_action migrate wlan2 ap0 192.168.43.1 8
assert_eq 75 "$init" && assert_eq 75 "$repair_rc" &&
assert_eq '' "$(cat "$rr/actions")" &&
assert_eq ACTIVE:wlan2 "$(cat "$rr/hnc_state")" && test_pass
mock_teardown

test_start "watchdog：异代 HTB 不可用不能关闭当前新接口的恢复"
repair_setup
printf '{"schema":2,"probe_complete":true,"generated_at":%s,"probe_iface":"wlan2","probe_ifindex":4,"tc_htb":false,"uplink_supported":false}\n' "$(date +%s)" > "$rr/capabilities.json"
repair_action full_restore audit wlan2 5
assert_eq 0 "$repair_rc" && assert_contains "$(cat "$rr/actions")" 'tc_manager.init' && test_pass
mock_teardown
for worker in 0 1; do
  for stub in app_limit.dirty.processing app_limits.targets; do
    test_start "watchdog 恢复：Go=$worker 仅剩 $stub 时继续核实应用子树"
    repair_setup
    repair_go=$worker
    echo 'wlan2 5 active' > "$rr/$stub"
    repair_action full_restore audit wlan2 5
    if [ "$worker" = 1 ]; then
        assert_eq 0 "$repair_rc" &&
        assert_file_exists "$rr/app_limit.dirty" &&
        assert_not_contains "$(cat "$rr/actions")" "apply_app_" && test_pass
    else
        assert_eq 0 "$repair_rc" &&
        assert_contains "$(cat "$rr/actions")" "apply_app_limits " &&
        assert_contains "$(cat "$rr/actions")" "apply_app_qos " && test_pass
    fi
    mock_teardown
  done
done

test_start "watchdog：兼容入口迁移仅保留设备配置，不能把旧热点动态分类带到新接口"
repair_setup
repair_go=0
echo '{"devices":{"aa:bb:cc:dd:ee:05":{"app_qos":true,"mark_id":5}}}' > "$HNC_DIR/data/rules.json"
printf '%s\n' 'iface wlan2' 'dev 5 aa:bb:cc:dd:ee:05 192.168.43.5' 'epoch 1797218550000000000' 'ip 1 1.1.1.1' > "$rr/app_qos.plan"
repair_action migrate wlan2 ap0 192.168.43.1 9
assert_eq 0 "$repair_rc" &&
assert_contains "$(cat "$rr/actions")" 'apply_app_qos' &&
assert_eq 'iface ap0
dev 5 aa:bb:cc:dd:ee:05' "$(cat "$rr/app_qos.plan")" && test_pass
mock_teardown

test_start "watchdog：绑定后角色变为上游时，拒绝初始化，不修改防火墙或根队列"
repair_setup
echo PENDING > "$rr/hnc_state"
echo "exit 1" > "$HNC_DIR/bin/hnc_iface.sh"
repair_action full_init wlan2 192.168.43.1 5
assert_eq 75 "$repair_rc" &&
assert_eq '' "$(cat "$rr/actions")" &&
assert_eq PENDING "$(cat "$rr/hnc_state")" && test_pass
mock_teardown

for phase in restore_aux restore_rules tc_uplink_healthy; do
    test_start "watchdog $phase：旧活动口已转为上游，保留待办且不再补挂"
    repair_setup
    echo 'wlan2 5 security' > "$rpc"
    echo 'echo "ap0 9"' > "$HNC_DIR/bin/hnc_iface.sh"
    repair_action "$phase" wlan2 5
    assert_eq 75 "$repair_rc" "$(cat "$rr/actions")" &&
    assert_eq '' "$(cat "$rr/actions")" &&
    assert_eq 'wlan2 5 security' "$(repair_stage)" &&
    assert_file_not_exists "$rr/ensure_tc_uplink.last_retry" &&
    assert_file_not_exists "$rr/tc_restore_pending" && test_pass
    mock_teardown
done

test_start "watchdog：能力探测后旧口已转为上游，不得下发防火墙和 TC 规则"
repair_setup
echo PENDING > "$rr/hnc_state"
echo 'echo "exit 1" > "$HNC_DIR/bin/hnc_iface.sh"' > "$HNC_DIR/bin/capability_probe.sh"
repair_action full_init wlan2 192.168.43.1 5
assert_eq 75 "$repair_rc" &&
assert_eq '' "$(cat "$rr/actions")" &&
assert_eq PENDING "$(cat "$rr/hnc_state")" && test_pass
mock_teardown

for supported in true false; do
    test_start "watchdog 上行能力 $supported：读取期间接口同名重建，不继承旧代修复或降级"
    repair_setup
    cat > "$HNC_DIR/bin/hnc_capability_read.sh" <<STUB
hnc_cap_read() {
    echo 15 > "$HNC_SYS_NET/wlan2/ifindex"
    echo "$supported"
}
STUB
    echo "echo 'wlan2 15'" > "$HNC_DIR/bin/hnc_iface.sh"
    repair_action tc_uplink_healthy wlan2 5
    assert_eq 75 "$repair_rc" "$(cat "$rr/actions")" &&
    assert_eq '' "$(cat "$rr/actions")" &&
    assert_file_not_exists "$rr/ensure_tc_uplink.last_retry" &&
    assert_file_not_exists "$rr/uplink_unsupported" && test_pass
    mock_teardown
done
