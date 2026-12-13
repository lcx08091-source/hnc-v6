#!/system/bin/sh

# v3.5.0 alpha-0: PATH 健壮性,见 service.sh
# rc13: 追加 /data/local/hnc/bin —— SukiSU 运行期卸 /system/bin 时,裸命令
# (sleep/sh/...) 会 fallthrough 到 service.sh 在 /data 预置的 applet 副本,不再 ENOENT 崩。
[ -z "$HNC_SKIP_PATH_HARDENING" ] && [ -z "$HNC_TEST_MODE" ] && export PATH=/system/bin:/system/xbin:/vendor/bin:/data/local/hnc/bin:$PATH
# watchdog.sh — 规则完整性守护
#
# 【v3.4.1 核心修复】
#  v3.4.0 用 `ip monitor link route` 监听 netlink 事件，每次有
#  网络事件就触发 full_restore（拆掉整个 tc 树重建）。但 ip monitor
#  对 ARP 状态变化（REACHABLE/STALE/DELAY）、v6 RA、移动数据路由更新、
#  VPN 状态变化都会触发，结果在真机上每 10 秒就 full_restore 一次，
#  每次重建有 100-500ms 的"无限速"窗口，TCP 在窗口里被打断。
#  真机日志显示一次会话产生 158 次 RESTORE。
#
#  v3.4.1 修复：
#   1. 完全删除 ip monitor 事件触发，只靠 60s 周期 health check
#   2. iface 检测加 5 分钟缓存，避免 wlan0/wlan2 跳变误触发 restore
#   3. INTERVAL_RECOVERY 从 10s 改为 30s，避免连续重建
#   4. full_restore 前先确认 iface 有效，避免在错误接口上跑 init_tc
#
# v5.33: 「判断」(热点探测 / 规则健康 / 上行链路检查)只在 Go 看门狗里一份
# (src/dpid/cmd/hnc_watchdog/native.go); 本脚本只剩「动手」的 action。

HNC_DIR=${HNC_DIR:-/data/local/hnc}
if [ -f "$HNC_DIR/bin/hnc_constants.sh" ]; then
    . "$HNC_DIR/bin/hnc_constants.sh"
fi
# v5.33: prune_duplicate_hotspotd(action prune_dup_hotspotd)与 service.sh 共用 bin/hnc_proc.sh
if [ -f "$HNC_DIR/bin/hnc_proc.sh" ]; then
    . "$HNC_DIR/bin/hnc_proc.sh"
elif [ -f "${0%/*}/hnc_proc.sh" ]; then
    . "${0%/*}/hnc_proc.sh"
fi
LOG=$HNC_DIR/logs/watchdog.log
RUN=$HNC_DIR/run

log() {
    [ -d "$(dirname "$LOG")" ] || mkdir -p "$(dirname "$LOG")" 2>/dev/null
    echo "[$(TZ=Asia/Shanghai date '+%H:%M:%S')] [WDG] $1" >> "$LOG" 2>/dev/null || true
}

log_error() {
    [ -d "$(dirname "$LOG")" ] || mkdir -p "$(dirname "$LOG")" 2>/dev/null
    echo "[$(TZ=Asia/Shanghai date '+%H:%M:%S')] [WDG] [ERROR] $1" >> "$LOG" 2>/dev/null || true
}

# capability-aware uplink gate. If capability_probe already proved
# IFB/mirred is unavailable, watchdog must not keep repairing ifb0/ingress.
watchdog_cap_bool_value() {
    local key=$1 cap="$RUN/capabilities.json"
    [ -f "$cap" ] || return 1
    if grep -Eq "\"${key}\"[[:space:]]*:[[:space:]]*true" "$cap" 2>/dev/null; then
        echo true
        return 0
    fi
    if grep -Eq "\"${key}\"[[:space:]]*:[[:space:]]*false" "$cap" 2>/dev/null; then
        echo false
        return 0
    fi
    return 1
}

watchdog_cap_uplink_value() {
    watchdog_cap_bool_value uplink_supported
}

watchdog_cap_false() {
    [ "$(watchdog_cap_bool_value "$1" 2>/dev/null || echo unknown)" = "false" ]
}

watchdog_tc_core_supported() {
    # Current HNC limit/netem restore path is HTB-root based. If tc_htb=false,
    # watchdog must not keep trying init/restore loops. Unknown keeps legacy behavior.
    ! watchdog_cap_false tc_htb
}

watchdog_mark_tc_unsupported_once() {
    local kind=${1:-tc}
    local once="$RUN/${kind}_unsupported_logged"
    if [ ! -f "$once" ]; then
        log "$kind unsupported by capabilities; skip tc init/restore health repair"
        echo 1 > "$once" 2>/dev/null || true
    fi
}

watchdog_mark_uplink_unsupported_once() {
    local now marker once
    now=$(date +%s 2>/dev/null || echo 0)
    marker="$RUN/uplink_unsupported"
    once="$RUN/uplink_unsupported_logged"
    [ -f "$marker" ] || printf '%s\n' "{\"ifb_unsupported\":true,\"since\":$now,\"reason\":\"capability_probe uplink_supported=false\"}" > "$marker" 2>/dev/null || true
    if [ ! -f "$once" ]; then
        log "ensure_tc_uplink: uplink_supported=false; skip IFB/mirred repair"
        echo 1 > "$once" 2>/dev/null || true
    fi
}

# 记录同名网卡的代次，避免切换热点频段后继承旧降级状态。
wd_valid_iface() {
    case "$1" in ''|lo|ifb0|-*|.|..|*[!a-zA-Z0-9_.:-]*|????????????????*) return 1 ;; esac
    return 0
}
wd_ifindex() {
    local idx
    { read -r idx < "${HNC_SYS_NET:-/sys/class/net}/$1/ifindex"; } 2>/dev/null || idx=
    case "$idx" in ''|0*|*[!0-9]*) echo 0 ;; *) echo "$idx" ;; esac
}

# 成功缓存 6h，暂时失败单独退避。保留一、二字段旧格式的本次开机兼容。
CAP_PROBE_MIN_INTERVAL=21600
run_capability_probe_active() {
    local iface="$1" idx now last last_if last_idx up boot_at file window rc
    wd_valid_iface "$iface" || return 64
    [ -f "$HNC_DIR/bin/capability_probe.sh" ] || return 127
    ip link show "$iface" >/dev/null 2>&1 || return 75
    idx=$(wd_ifindex "$iface")
    now=$(date +%s 2>/dev/null || echo 0)
    up=$(cut -d. -f1 /proc/uptime 2>/dev/null)
    case "$up" in ''|*[!0-9]*) boot_at=0 ;; *) boot_at=$((now - up)) ;; esac
    for file in capability_probe_retry capability_probe_last; do
        [ -s "$RUN/$file" ] || continue
        read -r last last_if last_idx < "$RUN/$file" || continue
        case "$last" in ''|0*|*[!0-9]*|????????????*) continue ;; esac
        [ -z "$last_if" ] || [ "$last_if" = "$iface" ] || continue
        [ -z "$last_idx" ] || [ "$last_idx" = "$idx" ] || continue
        window=$CAP_PROBE_MIN_INTERVAL
        [ "$file" = capability_probe_retry ] && window=60
        if [ "$last" -ge "$boot_at" ] && [ "$now" -ge "$last" ] && [ $((now-last)) -lt "$window" ]; then
            [ "$file" != capability_probe_retry ] || return 75
            watchdog_cap_false probe_complete || return 0
        fi
    done

    log "capability_probe: running for active iface=$iface index=$idx"
    # watchdog 整个 action 有 30s 上限，给回写结果与清理临时口留余量。
    HNC="$HNC_DIR" HNC_PROBE_IFACE="$iface" CAP_QDISC_TIMEOUT=8 \
        sh "$HNC_DIR/bin/capability_probe.sh" >> "$HNC_DIR/logs/capabilities.log" 2>&1
    rc=$?
    if [ "$rc" = 0 ] && [ "$idx" = "$(wd_ifindex "$iface")" ] && ! watchdog_cap_false probe_complete; then
        echo "$now $iface $idx" > "$RUN/capability_probe_last.$$" &&
            mv -f "$RUN/capability_probe_last.$$" "$RUN/capability_probe_last" || return 1
        rm -f "$RUN/capability_probe_retry"
        return 0
    fi
    log "capability_probe: incomplete iface=$iface index=$idx rc=$rc"
    echo "$now $iface $idx" > "$RUN/capability_probe_retry.$$" &&
        mv -f "$RUN/capability_probe_retry.$$" "$RUN/capability_probe_retry" || return 1
    return 75
}

# TC repair circuit breaker.
TC_REPAIR_OPEN_UNTIL="$RUN/tc_repair_open_until"
TC_REPAIR_FAIL_COUNT="$RUN/tc_repair_fail_count"
TC_REPAIR_FUSE_THRESHOLD=3
TC_REPAIR_FUSE_SEC=300

tc_repair_allowed() {
    local now until left
    now=$(date +%s 2>/dev/null || echo 0)
    until=$(cat "$TC_REPAIR_OPEN_UNTIL" 2>/dev/null || echo 0)
    if [ -n "$until" ] && [ "$until" -gt "$now" ] 2>/dev/null; then
        left=$((until - now))
        log "tc repair circuit open, skip auto restore for ${left}s"
        return 1
    fi
    return 0
}

tc_repair_record() {
    local ok=${1:-0} cnt now until
    if [ "$ok" = "1" ]; then
        rm -f "$TC_REPAIR_FAIL_COUNT" "$TC_REPAIR_OPEN_UNTIL" 2>/dev/null || true
        return 0
    fi
    cnt=$(cat "$TC_REPAIR_FAIL_COUNT" 2>/dev/null || echo 0)
    cnt=$((cnt + 1))
    echo "$cnt" > "$TC_REPAIR_FAIL_COUNT" 2>/dev/null || true
    if [ "$cnt" -ge "$TC_REPAIR_FUSE_THRESHOLD" ]; then
        now=$(date +%s 2>/dev/null || echo 0)
        until=$((now + TC_REPAIR_FUSE_SEC))
        echo "$until" > "$TC_REPAIR_OPEN_UNTIL" 2>/dev/null || true
        echo 0 > "$TC_REPAIR_FAIL_COUNT" 2>/dev/null || true
        log_error "tc repair failed ${cnt} times; circuit open for ${TC_REPAIR_FUSE_SEC}s"
    fi
}

# action 模式每次是独立短进程, 节流时间戳必须持久化在 $RUN/(tmpfs)而非进程内死变量!
LOG_ROTATE_INTERVAL=300
LAST_LOG_ROTATE_FILE="$RUN/wdg_last_log_rotate"
LAST_STALE_CLEANUP_FILE="$RUN/wdg_last_stale_cleanup_day"
STATE_FILE="$RUN/hnc_state"

rotate_logs_periodic() {
    local now last
    now=$(date +%s 2>/dev/null || echo 0)
    last=$(cat "$LAST_LOG_ROTATE_FILE" 2>/dev/null | tr -dc '0-9')
    [ -n "$last" ] || last=0
    if [ "$now" -lt "$last" ] || [ $((now - last)) -ge "$LOG_ROTATE_INTERVAL" ]; then
        sh "$HNC_DIR/bin/log_rotate.sh" check 2>/dev/null || true
        mkdir -p "$RUN" 2>/dev/null || true
        echo "$now" > "$LAST_LOG_ROTATE_FILE" 2>/dev/null || true
    fi
}

cleanup_stale_rules_daily() {
    local day last_day
    day=$(date +%Y%m%d 2>/dev/null) || day=unknown
    case "$(cat "$STATE_FILE" 2>/dev/null || echo PENDING)" in
        ACTIVE:*) ;;
        *) return 0 ;;
    esac
    last_day=$(cat "$LAST_STALE_CLEANUP_FILE" 2>/dev/null | tr -d ' \t\r\n')
    [ "$day" = "$last_day" ] && return 0
    [ -x "$HNC_DIR/bin/cleanup_stale_rules.sh" ] || return 0
    mkdir -p "$RUN" 2>/dev/null || true
    echo "$day" > "$LAST_STALE_CLEANUP_FILE" 2>/dev/null || true
    sh "$HNC_DIR/bin/cleanup_stale_rules.sh" >> "$HNC_DIR/logs/cleanup_stale.log" 2>&1 </dev/null >/dev/null &
    log "stale rules cleanup scheduled for day=$day"
}

# 信号中止必须返回非零退出码(143/130), 绝不能伪 exit 0 误导 Go 看门狗以为 action 成功!
WDG_CLEAN_EXIT=0
trap 'WDG_CLEAN_EXIT=1; log "received SIGTERM, aborting action"; exit 143' TERM
trap 'WDG_CLEAN_EXIT=1; log "received SIGINT, aborting action"; exit 130' INT
trap '[ "$WDG_CLEAN_EXIT" = "1" ] || log_error "watchdog EXITED unexpectedly (last_state=$(cat $STATE_FILE 2>/dev/null || echo ?))"' EXIT

get_iface() {
    sh "$HNC_DIR/bin/device_detect.sh" iface 2>/dev/null
}

# C084: 统一核验 run/cleanup_rules.marker (600s 抑制窗口, 过期或脏时间戳自动回收)
_CLEANUP_MARKER_AGE=0
cleanup_rules_marker_active() {
    local marker="$HNC_DIR/run/cleanup_rules.marker" mts now _age
    [ -f "$marker" ] || return 1
    mts=$(tr -d ' \t\r\n' < "$marker" 2>/dev/null)
    now=$(date +%s 2>/dev/null) || now=0
    case "$mts:$now" in
        *[!0-9:]*|:*)
            rm -f "$marker" 2>/dev/null
            return 1
            ;;
    esac
    if [ "$mts" -gt 0 ] && [ "$now" -gt 0 ]; then
        _age=$((now - mts))
        if [ "$_age" -ge -5 ] && [ "$_age" -lt 600 ]; then
            _CLEANUP_MARKER_AGE="$_age"
            return 0
        fi
    fi
    rm -f "$marker" 2>/dev/null
    return 1
}

# ── 完整恢复 ─────────────────────────────────────────────────
full_restore() {
    local reason=$1
    log "RESTORE triggered: $reason"
    local _frc="$HNC_DIR/run/watchdog_full_restore.count" _frn
    _frn=$(cat "$_frc" 2>/dev/null); case "$_frn" in *[!0-9]*|'') _frn=0 ;; esac
    echo $((_frn + 1)) > "$_frc" 2>/dev/null || true
    if cleanup_rules_marker_active; then
        log "RESTORE skipped: cleanup_rules marker active (${_CLEANUP_MARKER_AGE}s ago, suppress 600s)"
        return 0
    fi
    local iface="$2"
    if [ -n "$iface" ]; then
        wd_active "$iface" "$3" || return $?
    else
        iface=$(get_iface)
    fi
    if ! wd_valid_iface "$iface"; then
        log "RESTORE skipped: no valid iface"
        return 1
    fi

    if ! tc_repair_allowed; then
        return 75
    fi

    # 在第一次写入前记录未完成恢复，防火墙探测或挂链失败也必须由下一轮接续。
    : > "$RUN/tc_restore_pending" || return 1
    HNC_IPT_IFACE="$iface" sh "$HNC_DIR/bin/iptables_manager.sh" init >> "$LOG" 2>&1 || return $?
    sh "$HNC_DIR/bin/whitelist_sync.sh" >> "$LOG" 2>&1 || true
    sh "$HNC_DIR/bin/quic_block_sync.sh" >> "$LOG" 2>&1 || true
    sh "$HNC_DIR/bin/connblock_sync.sh" >> "$LOG" 2>&1 || true
    sh "$HNC_DIR/bin/encdns_sync.sh" >> "$LOG" 2>&1 || true
    sh "$HNC_DIR/bin/webui_guard.sh" apply >> "$LOG" 2>&1 || true
    # Go 主循环已按接口代次执行能力探测，不能在恢复时绕过退避再跑一遍。
    if ! watchdog_tc_core_supported; then
        watchdog_mark_tc_unsupported_once tc_htb
        HNC_IPT_IFACE="$iface" sh "$HNC_DIR/bin/tc_manager.sh" restore "$iface" >> "$LOG" 2>&1 || return $?
        log "RESTORE tc skipped: tc_htb=false; iptables + blacklist restored only"
        return 0
    fi
    sh "$HNC_DIR/bin/tc_manager.sh" init "$iface" >> "$LOG" 2>&1
    local tc_init_rc=$?
    if [ $tc_init_rc -ne 0 ]; then
        log "full_restore: tc init rc=$tc_init_rc, continuing to restore anyway"
    fi
    # tc_manager.sh restore 内部末尾已执行 v6_sync.sh sync, 外层无需再重复跑第二遍
    HNC_IPT_IFACE="$iface" sh "$HNC_DIR/bin/tc_manager.sh" restore "$iface" >> "$LOG" 2>&1
    local tc_restore_rc=$?
    if [ "$tc_restore_rc" -eq 0 ] || [ "$tc_restore_rc" -eq 8 ]; then
        rm -f "$RUN/app_limits.full_state.sig" "$RUN/app_qos.sig" 2>/dev/null
        touch "$RUN/app_limit.dirty" 2>/dev/null || true
        [ -f "$HNC_DIR/bin/apply_app_limits.sh" ] && sh "$HNC_DIR/bin/apply_app_limits.sh" >> "$LOG" 2>&1 || true
        [ -f "$HNC_DIR/bin/apply_app_qos.sh" ] && sh "$HNC_DIR/bin/apply_app_qos.sh" >> "$LOG" 2>&1 || true
        if tr -d '\n' < "$HNC_DIR/data/rules.json" 2>/dev/null | grep -Eq '"client_isolation_enabled"[[:space:]]*:[[:space:]]*(true|"true")'; then
            sh "$HNC_DIR/bin/iptables_manager.sh" set_isolation "$iface" on >> "$LOG" 2>&1 || true
        fi
    fi
    if [ $tc_restore_rc -eq 12 ] || [ $tc_restore_rc -eq 11 ]; then
        log "full_restore: tc restore busy/lock lost (rc=$tc_restore_rc), not counted as repair failure"
    elif [ "$tc_restore_rc" -eq 8 ] || { [ "$tc_init_rc" -eq 0 ] && [ "$tc_restore_rc" -eq 0 ]; }; then
        tc_repair_record 1
    else
        tc_repair_record 0
    fi
    log "RESTORE complete init_rc=$tc_init_rc restore_rc=$tc_restore_rc"
    if [ "$tc_restore_rc" -ne 0 ]; then
        return "$tc_restore_rc"
    fi
    return "$tc_init_rc"
}

# 状态文件只记录热点口。用户配置的 hotspot_iface=auto 不能由自动探测改写。
wd_set_state() {
    [ ! -e "$HNC_DIR/data/hnc.paused" ] || return 75
    [ ! -d "$STATE_FILE" ] && echo "$1" > "$STATE_FILE.$$" &&
        mv -f "$STATE_FILE.$$" "$STATE_FILE" || { rm -f "$STATE_FILE.$$"; return 1; }
}
wd_active() {
    wd_valid_iface "$1" || return 64
    [ ! -e "$HNC_DIR/data/hnc.paused" ] && [ "$(cat "$STATE_FILE" 2>/dev/null)" = "ACTIVE:$1" ] || return 75
    [ -z "$2" ] || [ "$2" = "$(wd_ifindex "$1")" ] || return 75
    cleanup_rules_marker_active && return 75
    return 0
}

wd_restore_rules() {
    wd_active "$1" "$2" || return $?
    # 即便获取 tc 动作锁时失败，下一轮也会继续恢复。tc_manager 在成功或部分
    # 降级时负责清除 pending，部分降级的详细信息另记在 tc_restore_partial。
    : > "$RUN/tc_restore_pending" || return 1
    HNC_IPT_IFACE="$1" sh "$HNC_DIR/bin/tc_manager.sh" restore "$1" >> "$LOG" 2>&1
}

do_full_init() {
    local iface=$1 ip=$2 idx tc_init_rc=0 tc_restore_rc=0 rc=0
    wd_valid_iface "$iface" || return 64
    cleanup_rules_marker_active && return 75
    idx=$(wd_ifindex "$iface")
    log "STATE PENDING -> ACTIVE:$iface (ip=$ip index=$idx), running init"
    # 允许初始化先走已知可用的路径，暂时失败由下一轮能力检查接续。
    run_capability_probe_active "$iface" || log "init: capability unavailable, retry deferred"
    [ "$idx" = "$(wd_ifindex "$iface")" ] && [ ! -e "$HNC_DIR/data/hnc.paused" ] || return 75
    HNC_IPT_IFACE="$iface" sh "$HNC_DIR/bin/iptables_manager.sh" init >> "$LOG" 2>&1 || return $?
    HNC_WL_IFACE="$iface" sh "$HNC_DIR/bin/whitelist_sync.sh" >> "$LOG" 2>&1 || true
    HNC_WL_IFACE="$iface" sh "$HNC_DIR/bin/quic_block_sync.sh" >> "$LOG" 2>&1 || true
    sh "$HNC_DIR/bin/connblock_sync.sh" >> "$LOG" 2>&1 || true
    HNC_WL_IFACE="$iface" sh "$HNC_DIR/bin/encdns_sync.sh" >> "$LOG" 2>&1 || true
    sh "$HNC_DIR/bin/webui_guard.sh" apply >> "$LOG" 2>&1 || true
    : > "$RUN/tc_restore_pending" || return 1
    if watchdog_tc_core_supported; then
        sh "$HNC_DIR/bin/tc_manager.sh" init "$iface" >> "$LOG" 2>&1 || tc_init_rc=$?
    else
        watchdog_mark_tc_unsupported_once tc_htb
    fi
    # HTB 不支持时仍恢复黑名单。区分物理热点已激活与部分规则未恢复。
    HNC_IPT_IFACE="$iface" sh "$HNC_DIR/bin/tc_manager.sh" restore "$iface" >> "$LOG" 2>&1 || tc_restore_rc=$?
    [ "$idx" = "$(wd_ifindex "$iface")" ] || return 75
    wd_set_state "ACTIVE:$iface" || return $?
    rc=$tc_init_rc
    [ "$tc_restore_rc" -eq 0 ] || rc=$tc_restore_rc
    log "STATE entered ACTIVE:$iface init_rc=$tc_init_rc restore_rc=$tc_restore_rc"
    [ -f "$HNC_DIR/bin/hnc_offload_guard.sh" ] && sh "$HNC_DIR/bin/hnc_offload_guard.sh" apply >> "$LOG" 2>&1 || true

    rm -f "$RUN/app_limits.full_state.sig" "$RUN/app_qos.sig" 2>/dev/null
    touch "$RUN/app_limit.dirty" 2>/dev/null || true
    if watchdog_tc_core_supported && { [ "$rc" -eq 0 ] || [ "$rc" -eq 8 ]; }; then
        [ -f "$HNC_DIR/bin/apply_app_limits.sh" ] && sh "$HNC_DIR/bin/apply_app_limits.sh" >> "$LOG" 2>&1 || true
        [ -f "$HNC_DIR/bin/apply_app_qos.sh" ] && sh "$HNC_DIR/bin/apply_app_qos.sh" >> "$LOG" 2>&1 || true
    fi
    if tr -d '\n' < "$HNC_DIR/data/rules.json" 2>/dev/null | grep -Eq '"client_isolation_enabled"[[:space:]]*:[[:space:]]*(true|"true")'; then
        sh "$HNC_DIR/bin/iptables_manager.sh" set_isolation "$iface" on >> "$LOG" 2>&1 || rc=$?
    fi
    # Go 端依次核对物理状态与退出码；延迟刷新由同一状态机调度，无游离 sleep。
    printf 'ACTIVE:%s\n' "$iface"
    return "$rc"
}

do_migrate() {
    local old=$1 new=$2 new_ip=$3
    wd_active "$old" || return $?
    wd_valid_iface "$new" && [ "$new" != "$old" ] || return 64
    log "STATE ACTIVE:$old -> ACTIVE:$new (ip=$new_ip), migrating"
    # 必须先解除旧口的 HNC 资源，否则旧口可能依然把流量导到共享 IFB。
    sh "$HNC_DIR/bin/tc_manager.sh" cleanup "$old" >> "$LOG" 2>&1 || return $?
    wd_set_state PENDING || return $?
    if [ -f "$RUN/app_qos.plan" ]; then
        sed "s/^iface .*/iface $new/" "$RUN/app_qos.plan" > "$RUN/app_qos.plan.mig.$$" &&
            mv -f "$RUN/app_qos.plan.mig.$$" "$RUN/app_qos.plan" || return 1
    fi
    do_full_init "$new" "$new_ip"
}

# 上行修复只能经过 tc_manager 的锁、所有权判断和内核读回。
ensure_tc_uplink_healthy() {
    local iface="$1" idx now last dev prev rc out cnt
    local retry="$RUN/ensure_tc_uplink.last_retry" fails="$RUN/uplink_fail_count" marker="$RUN/uplink_unsupported"
    [ -n "$iface" ] || iface=$(get_iface)
    wd_active "$iface" "$2" || return $?
    if watchdog_cap_false uplink_supported; then
        watchdog_mark_uplink_unsupported_once
        return 8
    fi
    now=$(date +%s) || return 1
    idx=$(wd_ifindex "$iface")
    cnt=0
    if [ -s "$retry" ] && read -r last dev prev < "$retry" && [ "$iface" = "$dev" ] && [ "$idx" = "$prev" ]; then
        [ ! -s "$fails" ] || read -r cnt < "$fails"
        case "$cnt" in ''|*[!0-9]*|????*) cnt=0 ;; esac
        case "$last" in ''|0*|*[!0-9]*|????????????*) last=0 ;; esac
        if [ "$now" -ge "$last" ]; then
            if [ "$cnt" -ge 3 ] && [ $((now-last)) -lt 1800 ]; then return 75; fi
            if [ $((now-last)) -lt 60 ]; then return 75; fi
        fi
    fi
    # 旧代的运行期故障不能阻塞新代。能力门禁已在上面单独检查。
    rm -f "$marker" "$RUN/uplink_unsupported_logged"
    echo "$now $iface $idx" > "$retry" || return 1
    out=$(sh "$HNC_DIR/bin/tc_manager.sh" ensure_ingress "$iface" 2>> "$LOG")
    rc=$?
    if [ "$rc" -eq 0 ] && printf '%s\n' "$out" | grep -qx 'TC_IFB_PATH=verified'; then
        log "ensure_tc_uplink: $iface IFB path verified, restoring rules"
        rm -f "$retry" "$fails"
        wd_restore_rules "$iface" "$idx"
        return $?
    fi
    case "$rc" in 0) rc=1 ;; 11|12) return "$rc" ;; esac
    cnt=$((cnt + 1))
    echo "$cnt" > "$fails" || return 1
    if [ "$cnt" -ge 3 ]; then
        printf '{"ifb_unsupported":true,"since":%s,"iface":"%s","ifindex":%s,"reason":"IFB path verification failed"}\n' \
            "$now" "$iface" "$idx" > "$marker" || return 1
    fi
    log_error "ensure_tc_uplink: $iface IFB verification failed rc=$rc attempts=$cnt"
    return "$rc"
}

# ═══════════════════════════════════════════════════════════════════════════
# action mode — invoked by the Go hnc_watchdog binary to execute
# individual business actions WITHOUT entering any main loop.
#
# Contract:
#   sh watchdog.sh action <name> [args...]
#   exit code = action's return code (0 = ok, non-zero = failure; unknown = 64)
# ═══════════════════════════════════════════════════════════════════════════
if [ "${1:-}" = "action" ]; then
    WDG_CLEAN_EXIT=1
    # Go 检查后到脚本启动之间若已进入暂停，禁止重放规则。
    [ -e "$HNC_DIR/data/hnc.paused" ] && exit 1
    shift
    _action="${1:-}"
    shift 2>/dev/null || true
    case "$_action" in
        full_restore)         full_restore "${1:-go_request}" "$2" "$3"; exit $? ;;
        restore_rules)        wd_restore_rules "$1" "$2"; exit $? ;;
        retire_iface)
            wd_valid_iface "$1" || exit 64
            [ "$(cat "$STATE_FILE" 2>/dev/null)" = PENDING ] || exit 75
            sh "$HNC_DIR/bin/tc_manager.sh" cleanup "$1" >> "$LOG" 2>&1; exit $? ;;
        full_init)            do_full_init "$1" "$2"           ; exit $? ;;
        migrate)              do_migrate "$1" "$2" "$3"        ; exit $? ;;
        cleanup_stale_rules)  cleanup_stale_rules_daily        ; exit $? ;;
        rotate_logs)          rotate_logs_periodic             ; exit $? ;;
        capability_probe)     run_capability_probe_active "$1" ; exit $? ;;
        tc_uplink_healthy)    ensure_tc_uplink_healthy "$1" "$2"; exit $? ;;
        prune_dup_hotspotd)   prune_duplicate_hotspotd         ; exit $? ;;
        *) echo "watchdog.sh action: unknown command '$_action'" >&2; exit 64 ;;
    esac
fi

WDG_CLEAN_EXIT=1
log "主循环已由 bin/hnc_watchdog 承担, watchdog.sh 只提供 action (invoked without action, exit 2)"
exit 2
