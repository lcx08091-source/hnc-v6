#!/system/bin/sh
# 提取真实冷启动片段，不执行挂载、模块迁移、系统服务或宿主机进程扫描。
test_boot_block() {
    export HNC_DIR="$HNC_TEST_DIR"
    awk '/^# rc3.1.30 Bug A /{p=1} /^# 运行目录里从没用过/{p=0} p' "$HNC_REPO_ROOT/post-fs-data.sh" |
        sed 's|/proc/sys/kernel/random/boot_id|"$HNC_DIR/boot_id"|g' > "$HNC_DIR/step.sh"
    [ -s "$HNC_DIR/step.sh" ] && sh "$HNC_DIR/step.sh"
}
test_start "冷启清除旧代的 TC、恢复和观测证据，保留配置、暂停、flock 及未知锁"
export HNC_DIR="$HNC_TEST_DIR"
echo 2f94567d-329d-4293-ab5b-000000000002 > "$HNC_DIR/boot_id"
echo 2f94567d-329d-4293-ab5b-000000000001 > "$HNC_DIR/data/hnc.boot_id"
touch "$HNC_DIR/data/hnc.paused" "$HNC_DIR/run/tc_qos_scale" "$HNC_DIR/run/httpd.lock" "$HNC_DIR/run/other.lock"
touch "$HNC_DIR/run/tc_limit_repair_01" "$HNC_DIR/run/tc_limit_repair_100"
touch "$HNC_DIR/data/rule_seen.v1" "$HNC_DIR/run/rule_seen.pending"
stale="rule_seen.clock tc_restore_pending.working tc_limit_repair_1 tc_limit_repair_99 app_limits.targets app_limits.tree app_limits.applied.sig app_limits.full_state.sig vector_express_state.json tc_ifindex_wlan2 tc_shaper_active_wlan2 tc_shaper_active_ifb0 tc_mirred_wlan2.5 tc_ifb_user_wlan2.5 tc_ifb_up_ifb0 tc_netem_wlan2.13 tc_police_wlan2.5.13 tc_ingress_wlan2.5 tc_delay_13 tc_u32_wlan2.5.13 tc_restore_done tc_restore_done.working tc_restore_partial tc_cleanup_pending offload_quota.state offload_quota.state.tmp tc_class_owned_wlan2.5.13"
for entry in $stale; do touch "$HNC_DIR/run/$entry"; done
mkdir -p "$HNC_DIR/run/json.lock" "$HNC_DIR/run/tc_action.lock"
if test_boot_block && cmp "$HNC_DIR/data/hnc.boot_id" "$HNC_DIR/boot_id" &&
    [ -f "$HNC_DIR/data/rule_seen.v1" ] && [ -f "$HNC_DIR/run/rule_seen.pending" ] &&
    [ -f "$HNC_DIR/data/hnc.paused" ] && [ -f "$HNC_DIR/run/tc_qos_scale" ] &&
    [ -f "$HNC_DIR/run/httpd.lock" ] && [ -f "$HNC_DIR/run/other.lock" ] &&
    [ ! -d "$HNC_DIR/run/json.lock" ] && [ ! -d "$HNC_DIR/run/tc_action.lock" ] &&
    [ -f "$HNC_DIR/run/tc_limit_repair_01" ] && [ -f "$HNC_DIR/run/tc_limit_repair_100" ] &&
    (for entry in $stale; do [ ! -e "$HNC_DIR/run/$entry" ] || exit 1; done); then test_pass
else test_fail "混淆持久状态和旧代临时证据"; fi

test_start "同一代重复调用不得覆盖正在使用的锁和活动归属"
export HNC_DIR="$HNC_TEST_DIR"
echo 2f94567d-329d-4293-ab5b-000000000003 > "$HNC_DIR/boot_id"
cp "$HNC_DIR/boot_id" "$HNC_DIR/data/hnc.boot_id"
mkdir "$HNC_DIR/run/json.lock" "$HNC_DIR/run/tc_action.lock"
touch "$HNC_DIR/run/rule_seen.clock" "$HNC_DIR/run/tc_restore_pending.working" "$HNC_DIR/run/tc_limit_repair_1" "$HNC_DIR/run/app_limits.targets" "$HNC_DIR/run/vector_express_state.json" "$HNC_DIR/run/httpd.lock" "$HNC_DIR/run/tc_ifindex_wlan2" "$HNC_DIR/run/offload_guard.ipc"
if test_boot_block && [ -f "$HNC_DIR/run/rule_seen.clock" ] && [ -f "$HNC_DIR/run/tc_restore_pending.working" ] && [ -f "$HNC_DIR/run/tc_limit_repair_1" ] && [ -f "$HNC_DIR/run/app_limits.targets" ] && [ -f "$HNC_DIR/run/vector_express_state.json" ] && [ -d "$HNC_DIR/run/json.lock" ] && [ -d "$HNC_DIR/run/tc_action.lock" ] &&
    [ -e "$HNC_DIR/run/httpd.lock" ] && [ -e "$HNC_DIR/run/tc_ifindex_wlan2" ] && [ -e "$HNC_DIR/run/offload_guard.ipc" ]; then
    test_pass
else test_fail "热启动误删归属或写者锁"; fi

test_start "挂载失败回落普通目录时，保留锁和待恢复的硬件状态"
export HNC_DIR="$HNC_TEST_DIR" RUN="$HNC_TEST_DIR/run" RUN_DIR="$HNC_TEST_DIR/run" HNC_TEST_TMPFS_FALLBACK=1
mkdir "$RUN/json.lock" "$RUN/tc_action.lock"
touch "$RUN/httpd.lock" "$RUN/clsact.state"
awk '/^# v6.0.0 Vector: 将 .*tmpfs/{p=1} /^# 紧跟 mount -t tmpfs/{p=0} p' "$HNC_REPO_ROOT/service.sh" > "$HNC_DIR/fallback.sh"
if ( _hnc_rescue_run_tmpfs() { :; }; . "$HNC_DIR/fallback.sh" ) &&
   [ -e "$RUN/tmpfs_unavailable" ] && [ -e "$RUN/httpd.lock" ] && [ -d "$RUN/json.lock" ] &&
   [ -d "$RUN/tc_action.lock" ] && [ -e "$RUN/clsact.state" ]; then test_pass
else test_fail "普通目录回落误删状态"; fi
unset HNC_TEST_TMPFS_FALLBACK
