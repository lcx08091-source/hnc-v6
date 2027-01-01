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

if [ -r "$HNC_DIR/bin/hnc_capability_read.sh" ]; then
    . "$HNC_DIR/bin/hnc_capability_read.sh" || exit 1
else
    log_error "missing hnc_capability_read.sh"
    exit 1
fi

watchdog_cap_bool_value() {
    hnc_cap_read "${2:-$WD_IF}" "${3:-$WD_IDX}" 0 "$1"
}

watchdog_cap_false() {
    [ "$(watchdog_cap_bool_value "$@" 2>/dev/null || echo unknown)" = "false" ]
}

watchdog_tc_core_supported() {
    # Current HNC limit/netem restore path is HTB-root based. If tc_htb=false,
    # watchdog must not keep trying init/restore loops. Unknown keeps legacy behavior.
    ! watchdog_cap_false tc_htb
}

watchdog_mark_tc_unsupported_once() {
    local kind=${1:-tc}
    local once="$RUN/${kind}_unsupported_logged"
    if [ ! -e "$once" ] && [ ! -L "$once" ]; then
        log "$kind unsupported by capabilities; skip tc init/restore health repair"
        tc_save_marker "$once" 1 || log_error "cannot record $kind warning"
    fi
}

watchdog_mark_uplink_unsupported_once() {
    local now marker once
    now=$(date +%s 2>/dev/null || echo 0)
    marker="$RUN/uplink_unsupported"
    once="$RUN/uplink_unsupported_logged"
    if [ ! -e "$marker" ] && [ ! -L "$marker" ]; then
        tc_save_marker "$marker" "{\"ifb_unsupported\":true,\"since\":$now,\"reason\":\"capability_probe uplink_supported=false\"}" ||
            log_error "cannot record uplink capability"
    fi
    if [ ! -e "$once" ] && [ ! -L "$once" ]; then
        log "ensure_tc_uplink: uplink_supported=false; skip IFB/mirred repair"
        tc_save_marker "$once" 1 || log_error "cannot record uplink warning"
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
    local iface="$1" idx now last last_if last_idx up boot_at file window rc line before after
    wd_valid_iface "$iface" || return 64
    [ -f "$HNC_DIR/bin/capability_probe.sh" ] && [ -r "$HNC_DIR/bin/tc_ownership.sh" ] || return 127
    . "$HNC_DIR/bin/tc_ownership.sh" || return 127
    # 调用系统 iproute2 或测试提供的绝对路径，避免 BusyBox standalone
    # 对同名内置 applet 的优先解析吞掉来自测试或打包版本的结果。
    local ip_cmd=ip
    if [ "${HNC_TEST_MODE:-}" = 1 ] && [ "${IP_BIN:-}" = "$HNC_DIR/mock_bin/ip" ]; then ip_cmd=$IP_BIN
    elif [ -x /system/bin/ip ]; then ip_cmd=/system/bin/ip; fi
    "$ip_cmd" link show "$iface" >/dev/null 2>&1 || return 75
    idx=$(wd_ifindex "$iface")
    [ "$idx" != 0 ] || return 75
    now=$(date +%s 2>/dev/null) || return 75
    up=$(cut -d. -f1 /proc/uptime 2>/dev/null)
    case "$up" in ''|*[!0-9]*) return 75 ;; *) boot_at=$((now - up - 1)) ;; esac
    for file in capability_probe_retry capability_probe_last; do
        line=$(tc_marker_value "$RUN/$file") || continue
        read -r last last_if last_idx <<EOF_MARKER
$line
EOF_MARKER
        case "$last" in ''|0*|*[!0-9]*|????????????*) continue ;; esac
        [ -z "$last_if" ] || [ "$last_if" = "$iface" ] || continue
        [ -z "$last_idx" ] || [ "$last_idx" = "$idx" ] || continue
        window=$CAP_PROBE_MIN_INTERVAL
        [ "$file" = capability_probe_retry ] && window=60
        if [ "$last" -ge "$boot_at" ] && [ "$now" -ge "$last" ] && [ $((now-last)) -lt "$window" ]; then
            [ "$file" != capability_probe_retry ] || return 75
            hnc_cap_read "$iface" "$idx" "$last" probe_complete >/dev/null && return 0
        fi
    done

    log "capability_probe: running for active iface=$iface index=$idx"
    # watchdog 整个 action 有 30s 上限，给回写结果与清理临时口留余量。
    before=$(stat -c "%i:%y" "$RUN/capabilities.json" 2>/dev/null)
    HNC="$HNC_DIR" HNC_PROBE_IFACE="$iface" CAP_QDISC_TIMEOUT=8 \
        sh "$HNC_DIR/bin/capability_probe.sh" >> "$HNC_DIR/logs/capabilities.log" 2>&1
    rc=$?
    after=$(stat -c "%i:%y" "$RUN/capabilities.json" 2>/dev/null)
    if [ "$rc" = 0 ] && [ -n "$after" ] && [ "$before" != "$after" ] &&
            hnc_cap_read "$iface" "$idx" "$now" probe_complete >/dev/null; then
        tc_regular_or_missing "$RUN/capability_probe_last" &&
            tc_save_marker "$RUN/capability_probe_last" "$now $iface $idx" || return 1
        tc_regular_or_missing "$RUN/capability_probe_retry" &&
            rm -f "$RUN/capability_probe_retry" || return 1
        return 0
    fi
    log "capability_probe: incomplete iface=$iface index=$idx rc=$rc"
    tc_regular_or_missing "$RUN/capability_probe_retry" &&
        tc_save_marker "$RUN/capability_probe_retry" "$now $iface $idx" || return 1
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

# 由 Go 看门狗在可取消的独立工作任务内调用。只有实际清理返回成功，
# 且归属未变化、完成标记可读回时，才确认本日已处理。
cleanup_stale_rules_daily() {
    local day last_day state script="$HNC_DIR/bin/cleanup_stale_rules.sh" marker="$LAST_STALE_CLEANUP_FILE"
    [ -d "$RUN" ] && [ ! -L "$RUN" ] || return 14
    [ -f "$HNC_DIR/bin/tc_ownership.sh" ] && [ ! -L "$HNC_DIR/bin/tc_ownership.sh" ] || return 8
    . "$HNC_DIR/bin/tc_ownership.sh" || return 8
    day=$(date +%Y%m%d 2>/dev/null) || return 14
    case "$day" in ????????) case "$day" in *[!0-9]*) return 14 ;; esac ;; *) return 14 ;; esac
    state=$(tc_marker_value "$STATE_FILE") || return 14
    case "$state" in ACTIVE:*) wd_valid_iface "${state#ACTIVE:}" || return 14 ;; *) return 14 ;; esac
    tc_regular_or_missing "$marker" || return 14
    if [ -f "$marker" ]; then
        [ "$(stat -c %h "$marker" 2>/dev/null)" = 1 ] || return 14
        last_day=$(tc_marker_value "$marker") || return 14
        [ "$day" != "$last_day" ] || return 0
    fi
    [ -f "$script" ] && [ ! -L "$script" ] && [ -r "$script" ] || return 8
    sh "$script" </dev/null >/dev/null || return $?
    [ ! -e "$HNC_DIR/data/hnc.paused" ] && [ "$(tc_marker_value "$STATE_FILE")" = "$state" ] &&
        tc_regular_or_missing "$marker" && tc_save_marker "$marker" "$day" &&
        [ "$(tc_marker_value "$marker")" = "$day" ] || return 14
    return 0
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

# Go 只读 watchdog_restore_pending。TC 内部的 tc_restore_pending 仍由 tc_manager
# 管理，辅助规则失败不能触发重建整棵 HTB。恢复锁只串行本脚本，不持有 TC/gate 锁。
WD_LOCK="$RUN/watchdog_restore.lock"
WD_PENDING="$RUN/watchdog_restore_pending"
wd_lock() {
    local now
    [ -r "$HNC_DIR/bin/tc_ownership.sh" ] || return 1
    . "$HNC_DIR/bin/tc_ownership.sh" || return 1
    now=$(date +%s) || return 1
    if ! mkdir "$WD_LOCK" 2>/dev/null; then
        [ -d "$WD_LOCK" ] && [ ! -L "$WD_LOCK" ] && tc_regular_or_missing "$WD_LOCK/owner" &&
            tc_lock_reclaim "$WD_LOCK" "$now" && mkdir "$WD_LOCK" 2>/dev/null || return 12
    fi
    WD_OWNER="$$ restore $now"
    tc_lock_publish "$WD_LOCK" owner "$WD_OWNER" || return 1
    trap 'wd_unlock' EXIT
}
wd_owned() {
    local owner
    [ -d "$WD_LOCK" ] && [ ! -L "$WD_LOCK" ] &&
        [ -f "$WD_LOCK/owner" ] && [ ! -L "$WD_LOCK/owner" ] &&
        IFS= read -r owner < "$WD_LOCK/owner" && [ "$owner" = "$WD_OWNER" ]
}
wd_unlock() {
    wd_owned && rm -f "$WD_LOCK/owner" && rmdir "$WD_LOCK" 2>/dev/null
}
wd_state() {
    local state=""
    if [ -e "$STATE_FILE" ] || [ -L "$STATE_FILE" ]; then
        [ -f "$STATE_FILE" ] && [ ! -L "$STATE_FILE" ] || return 1
        IFS= read -r state < "$STATE_FILE" || [ -n "$state" ] || return 1
    fi
    printf '%s\n' "$state"
}
wd_current() {
    local state
    wd_owned && [ ! -e "$HNC_DIR/data/hnc.paused" ] &&
        [ "$WD_IDX" = "$(wd_ifindex "$WD_IF")" ] &&
        state=$(wd_state) && [ "$state" = "$WD_STATE" ] || return 75
    cleanup_rules_marker_active && return 75
    if [ -n "$WD_STAMP" ]; then
        [ "$(tc_marker_value "$WD_PENDING")" = "$WD_STAMP" ] || return 75
    fi
    return 0
}
wd_bind() {
    wd_valid_iface "$1" && tc_valid_iface "$1" || return 64
    WD_IF=$1
    WD_IDX=$(wd_ifindex "$1")
    [ "$WD_IDX" != 0 ] && { [ -z "$2" ] || [ "$2" = "$WD_IDX" ]; } || return 75
    WD_STATE=$(wd_state) || return 75
    WD_STAMP="" WD_RC=0 WD_RETRY=""
    wd_current
}
wd_mark() {
    local stamp="$WD_IF $WD_IDX $1"
    wd_current || return $?
    tc_regular_or_missing "$WD_PENDING" && tc_save_marker "$WD_PENDING" "$stamp" &&
        [ "$(tc_marker_value "$WD_PENDING")" = "$stamp" ] || return 14
    WD_STAMP=$stamp
}
wd_finish() {
    wd_current || return $?
    if [ -n "$WD_RETRY" ]; then
        wd_mark "$WD_RETRY" || return $?
    else
        rm -f "$WD_PENDING" && [ ! -e "$WD_PENDING" ] || return 14
    fi
    log "restore result iface=$WD_IF index=$WD_IDX rc=$WD_RC retry=${WD_RETRY:-none}"
    return "$WD_RC"
}

# 运行状态是物理热点口，不用自动探测值改写用户偏好。
wd_set_state() {
    [ ! -e "$HNC_DIR/data/hnc.paused" ] || return 75
    tc_regular_or_missing "$STATE_FILE" && tc_save_marker "$STATE_FILE" "$1" &&
        [ "$(wd_state)" = "$1" ] || return 1
    WD_STATE=$1
}
wd_active() {
    wd_valid_iface "$1" || return 64
    [ ! -e "$HNC_DIR/data/hnc.paused" ] && [ "$(wd_state)" = "ACTIVE:$1" ] || return 75
    [ -z "$2" ] || [ "$2" = "$(wd_ifindex "$1")" ] || return 75
    cleanup_rules_marker_active && return 75
    return 0
}

# 8 表示功能降级且本阶段无需重试。瞬态错误保留首次错误码和需要补偿的阶段。
wd_note() {
    local stage=$1 rc=$2
    [ "$rc" != 0 ] || return 0
    log "restore step=$stage iface=$WD_IF index=$WD_IDX rc=$rc"
    case "$WD_RC" in 0|8) WD_RC=$rc ;; esac
    [ "$rc" != 8 ] || return 0
    case "$WD_RETRY" in
        "") WD_RETRY=$stage ;;
        "$stage"|core|tc_init) ;;
        *) WD_RETRY=aux ;;
    esac
    return 0
}
wd_run() {
    local phase=$1 script=$2 rc=0
    shift 2
    wd_current || return $?
    # 首次激活和迁移时 hnc_state 仍可能为 PENDING。全部子脚本显式指向本轮接口。
    HNC_WL_IFACE="$WD_IF" HNC_IPT_IFACE="$WD_IF" HNC_CONNBLK_IFACE="$WD_IF" \
        HNC_ENCDNS_IFACE="$WD_IF" HNC_WEBUI_AP_IFACE="$WD_IF" \
        sh "$HNC_DIR/bin/$script" "$@" >> "$LOG" 2>&1 || rc=$?
    [ "$rc" = 0 ] || log "restore script=$script rc=$rc"
    wd_note "$phase" "$rc"
}
wd_security() {
    local script
    for script in whitelist_sync.sh quic_block_sync.sh connblock_sync.sh encdns_sync.sh; do
        wd_run security "$script" || return $?
    done
    wd_run security webui_guard.sh apply
}
wd_isolation() {
    local rules="$HNC_DIR/data/rules.json" value rc=0
    if [ ! -f "$rules" ] || [ -L "$rules" ]; then wd_note isolation 14; return; fi
    value=$(sh "$HNC_DIR/bin/hnc_json" get-top "$rules" client_isolation_enabled 2>> "$LOG") || rc=$?
    case "$rc:$value" in
        0:true|0:'"true"'|0:1) wd_run isolation iptables_manager.sh set_isolation "$WD_IF" on ;;
        3:|0:false|0:'"false"'|0:0) wd_run isolation iptables_manager.sh set_isolation "$WD_IF" off ;;
        *) wd_note isolation 14 ;;
    esac
}

wd_has_apps() {
    local item
    [ -s "$HNC_DIR/data/app_limits.flat" ] && return 0
    for item in app_limit.dirty app_limit.dirty.processing app_limit.dirty.applying app_limits.devs app_limits.tree app_limits.targets \
            app_limits.applied.sig app_limits.full_state.sig app_limits_inactive.marker app_limits.ip6 \
            app_qos.state app_qos.pending app_qos.bindings app_qos.sig app_qos.ip6; do
        [ ! -e "$RUN/$item" ] || return 0
    done
    [ -f "$HNC_DIR/data/rules.json" ] && [ ! -L "$HNC_DIR/data/rules.json" ] &&
        tr -d '\r\n' < "$HNC_DIR/data/rules.json" |
        grep -Eiq '"app_qos"[[:space:]]*:[[:space:]]*(true|1|"[[:space:]]*(true|1|on|yes)[[:space:]]*")'
}
wd_apps() {
    local dirty="$RUN/app_limit.dirty" rc=0 first=0 script
    wd_current || return $?
    wd_has_apps || return 0
    watchdog_tc_core_supported || { wd_note app 8; return; }
    if [ "${HNC_WATCHDOG_GO:-}" = 1 ]; then
        # Go 同一轮领取通知、生成基于当前地址的 QoS 计划，两个组件分别核验。
        # 不删除已有签名，哈希相同时脚本仍会检查实际子树和防火墙。
        tc_regular_or_missing "$dirty" && tc_save_marker "$dirty" "" || wd_note app 14
        return
    fi
    for script in apply_app_limits.sh apply_app_qos.sh; do
        wd_current || return $?
        rc=0
        sh "$HNC_DIR/bin/$script" >> "$LOG" 2>&1 || rc=$?
        wd_note app "$rc"
        case "$rc" in 0|8) ;; *) first=$rc ;; esac
    done
    if [ "$first" != 0 ]; then
        tc_regular_or_missing "$dirty" && tc_save_marker "$dirty" "" || wd_note app 14
    fi
    return 0
}
wd_offload() {
    # Go 激活后主动唤醒独立的 offload 调度。手工入口保留即时处理。
    [ "${HNC_WATCHDOG_GO:-}" = 1 ] || wd_run offload hnc_offload_guard.sh apply "$WD_IF"
}

wd_resume() {
    wd_bind "$1" "$2" || return $?
    [ "$WD_STATE" = "ACTIVE:$1" ] || return 75
    wd_confirm_ap
}

wd_restore_aux() {
    local stage
    wd_resume "$1" "$2" || return $?
    WD_STAMP=$(tc_marker_value "$WD_PENDING") || return 75
    stage=${WD_STAMP##* }
    [ "$WD_STAMP" = "$WD_IF $WD_IDX $stage" ] || return 75
    case "$stage" in security|isolation|offload|app|aux) ;; *) return 75 ;; esac
    case "$stage" in security|aux) wd_security || return $? ;; esac
    case "$stage" in isolation|aux) wd_isolation || return $? ;; esac
    case "$stage" in offload|aux) wd_offload || return $? ;; esac
    case "$stage" in app|aux) wd_apps || return $? ;; esac
    wd_finish
}

wd_tc_pending() {
    local path="$RUN/tc_restore_pending"
    # 领取/完成由持有 tc_action.lock 的 tc_manager 独占。看门狗只追加请求，
    # 既不覆盖已到达的请求，也不删除中断后留在 .working 的上一代。
    tc_regular_or_missing "$path" && tc_regular_or_missing "$path.working" || return 14
    [ -f "$path" ] && return 0
    (umask 077; set -C; : > "$path") 2>/dev/null ||
        { [ -f "$path" ] && [ ! -L "$path" ]; } || return 14
}

wd_restore_tc() {
    local init=$1 init_rc=0 restore_rc=0
    wd_current || return $?
    if [ "$init" = 1 ]; then
        if watchdog_tc_core_supported; then
            sh "$HNC_DIR/bin/tc_manager.sh" init "$WD_IF" >> "$LOG" 2>&1 || init_rc=$?
        else
            watchdog_mark_tc_unsupported_once tc_htb
        fi
    fi
    # 即使 HTB 不支持也要恢复黑名单。TC 自行保留暂时失败的 tc_restore_pending。
    wd_current || return $?
    HNC_IPT_IFACE="$WD_IF" sh "$HNC_DIR/bin/tc_manager.sh" restore "$WD_IF" >> "$LOG" 2>&1 || restore_rc=$?
    wd_current || return $?
    log "TC restore iface=$WD_IF index=$WD_IDX init_rc=$init_rc restore_rc=$restore_rc"
    case "$restore_rc" in
        0|8) case "$init_rc" in
            0|8) wd_note core "$init_rc"; wd_note core "$restore_rc" ;;
            *) WD_RETRY=tc_init WD_RC=$init_rc ;;
        esac ;;
        *) WD_RETRY=core WD_RC=$restore_rc ;;
    esac
    if [ "$init" = 1 ]; then
        case "$WD_RETRY:$WD_RC" in
            *:11|*:12|*:75) ;;
            core:*|tc_init:*) tc_repair_record 0 ;;
            *) tc_repair_record 1 ;;
        esac
    fi
    return 0
}

wd_restore_rules() {
    local prior
    wd_resume "$1" "$2" || return $?
    # DHCP 刷新或上行修复不得提前消费此前未完成的全量或辅助恢复。
    prior=$(tc_marker_value "$WD_PENDING" 2>/dev/null)
    case "$prior" in
        "$WD_IF $WD_IDX "*)
            WD_RETRY=${prior##* }
            case "$WD_RETRY" in security|isolation|app|offload|aux) ;; *) return 75 ;; esac
            [ "$prior" = "$WD_IF $WD_IDX $WD_RETRY" ] || return 75
            ;;
    esac
    wd_mark core && wd_tc_pending && wd_restore_tc 0 || return $?
    case "$WD_RETRY" in core|tc_init) ;; *) wd_apps || return $? ;; esac
    wd_finish
}

# 仅已有手工共享凭据时调用。迁移或离线绝不猜测系统规则的归属。
wd_hotspot_nat() {
    [ -e "$RUN/hotspot_nat.owner" ] || [ -L "$RUN/hotspot_nat.owner" ] || return 0
    HNC_DIR="$HNC_DIR" sh "$HNC_DIR/bin/hnc_hotspot_nat.sh" "$@" >> "$LOG" 2>&1 ||
        { log_error "manual hotspot sharing $1 incomplete"; return 1; }
}

# 仅凭旧提示或 ifindex 不能区分同址重用的 AP 和 STA。
wd_confirm_ap() {
    local targets
    targets=$(HNC_IFACE_LIB=0 sh "$HNC_DIR/bin/hnc_iface.sh" targets 2>> "$LOG") &&
        printf '%s\n' "$targets" | grep -Fxq -- "$WD_IF $WD_IDX" && wd_current || return 75
}

wd_full() {
    local activate=$1 rc=0
    wd_confirm_ap || return 75
    wd_mark core && wd_tc_pending || return $?
    wd_current && wd_hotspot_nat check "$WD_IF" "$WD_IDX" || return $?
    if [ "$activate" = 1 ]; then
        run_capability_probe_active "$WD_IF" || log "init: capability unavailable, retry deferred"
        wd_confirm_ap || return 75
    fi
    wd_current || return $?
    HNC_IPT_IFACE="$WD_IF" sh "$HNC_DIR/bin/iptables_manager.sh" init >> "$LOG" 2>&1 || rc=$?
    if [ "$rc" != 0 ]; then
        log_error "restore core firewall failed rc=$rc"
        [ "$rc" != 8 ] || rc=14
        return "$rc"
    fi
    wd_security && wd_isolation && wd_restore_tc 1 || return $?
    if [ "$activate" = 1 ]; then
        wd_confirm_ap && wd_set_state "ACTIVE:$WD_IF" && wd_offload || return $?
    fi
    case "$WD_RETRY" in core|tc_init) ;; *) wd_apps || return $? ;; esac
    wd_finish
    rc=$?
    if [ "$activate" = 1 ] && [ "$WD_IDX" = "$(wd_ifindex "$WD_IF")" ] &&
        [ "$(wd_state)" = "ACTIVE:$WD_IF" ] && [ ! -e "$HNC_DIR/data/hnc.paused" ]; then
        printf 'ACTIVE:%s\n' "$WD_IF"
    fi
    return "$rc"
}

full_restore() {
    local reason=$1 iface=$2 count=0 file="$RUN/watchdog_full_restore.count"
    if [ -n "$iface" ]; then wd_active "$iface" "$3" || return $?
    else iface=$(get_iface); fi
    wd_bind "$iface" "$3" || return $?
    case "$WD_STATE" in ACTIVE:*) [ "$WD_STATE" = "ACTIVE:$iface" ] || return 75 ;; esac
    tc_repair_allowed || return 75
    if [ -f "$file" ] && [ ! -L "$file" ]; then read -r count < "$file"; fi
    case "$count" in ''|*[!0-9]*|??????????*) count=0 ;; esac
    tc_regular_or_missing "$file" && tc_save_marker "$file" "$((count+1))" || log_error "cannot update restore counter"
    log "RESTORE triggered: $reason iface=$WD_IF index=$WD_IDX"
    wd_full 0
}

do_full_init() {
    wd_bind "$1" "$3" || return $?
    case "$WD_STATE" in ACTIVE:*) [ "$WD_STATE" = "ACTIVE:$1" ] || return 75 ;; esac
    log "STATE PENDING -> ACTIVE:$1 (ip=$2 index=$WD_IDX), running init"
    wd_full 1
}

do_migrate() {
    local old=$1 new=$2 new_ip=$3 plan="$RUN/app_qos.plan" tmp
    wd_active "$old" || return $?
    wd_valid_iface "$new" && [ "$new" != "$old" ] || return 64
    wd_bind "$new" "$4" || return $?
    [ "$WD_STATE" = "ACTIVE:$old" ] || return 75
    wd_confirm_ap || return 75
    log "STATE ACTIVE:$old -> ACTIVE:$new (ip=$new_ip index=$WD_IDX), migrating"
    wd_mark core && wd_hotspot_nat cleanup "$old" || return $?
    sh "$HNC_DIR/bin/tc_manager.sh" cleanup "$old" >> "$LOG" 2>&1 || return $?
    wd_current && wd_set_state PENDING || return $?
    # Go 会重新生成当前接口的计划。仅手工兼容入口迁移旧的、明确属于旧口的计划。
    if [ "${HNC_WATCHDOG_GO:-}" != 1 ] && [ -s "$plan" ]; then
        tc_regular_or_missing "$plan" && tmp=$(tc_marker_temp "$plan") || return 1
        # 换口时只迁移设备槽位和 MAC；远端分类与旧租约都不能带到新接口。
        awk -v old="$old" -v new="$new" '
            $1=="iface" && $2==old {move=1; $2=new}
            move && ($1=="ip" || $1=="epoch") {next}
            move && $1=="dev" && NF==4 {print $1,$2,$3; next}
            {print}' "$plan" > "$tmp" &&
            mv -f "$tmp" "$plan" || { rm -f "$tmp"; return 1; }
    fi
    wd_current || return $?
    wd_full 1
}

# 上行修复只能经过 tc_manager 的锁、所有权判断和内核读回。
ensure_tc_uplink_healthy() {
    local iface="$1" idx now last dev prev rc out cnt
    local retry="$RUN/ensure_tc_uplink.last_retry" fails="$RUN/uplink_fail_count" marker="$RUN/uplink_unsupported"
    [ -n "$iface" ] || iface=$(get_iface)
    wd_active "$iface" "$2" || return $?
    idx=${2:-$(wd_ifindex "$iface")}
    [ "$idx" != 0 ] || return 75
    if watchdog_cap_false uplink_supported "$iface" "$idx"; then
        wd_active "$iface" "$idx" || return $?
        watchdog_mark_uplink_unsupported_once
        return 8
    fi
    now=$(date +%s) || return 1
    cnt=0
    local line up rest
    tc_regular_or_missing "$retry" && tc_regular_or_missing "$fails" && tc_regular_or_missing "$marker" || return 1
    if line=$(tc_marker_value "$retry"); then
        read -r last dev prev <<EOF_RETRY
$line
EOF_RETRY
        case "$last" in ''|0*|*[!0-9]*|????????????*) last=0 ;; esac
        { IFS=. read -r up rest < /proc/uptime; } 2>/dev/null || up=0
        case "$up" in ''|*[!0-9]*) up=0 ;; esac
        if [ "$iface" = "$dev" ] && [ "$idx" = "$prev" ] && [ "$now" -ge "$last" ] && [ $((now-last)) -le $((up+1)) ]; then
            cnt=$(tc_marker_value "$fails") || cnt=0
            case "$cnt" in ''|*[!0-9]*|????*) cnt=0 ;; esac
            if [ "$cnt" -ge 3 ] && [ $((now-last)) -lt 1800 ]; then return 75; fi
            if [ $((now-last)) -lt 60 ]; then return 75; fi
        fi
    fi
    wd_resume "$iface" "$idx" || return $?
    # 旧代的运行期故障不能阻塞新代。能力门禁已在上面单独检查。
    rm -f "$marker" "$RUN/uplink_unsupported_logged"
    tc_save_marker "$retry" "$now $iface $idx" || return 1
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
    tc_save_marker "$fails" "$cnt" || return 1
    if [ "$cnt" -ge 3 ]; then
        line=$(printf '{"ifb_unsupported":true,"since":%s,"iface":"%s","ifindex":%s,"reason":"IFB path verification failed"}' \
            "$now" "$iface" "$idx") || return 1
        tc_save_marker "$marker" "$line" || return 1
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
        full_restore|restore_rules|restore_aux|full_init|migrate|tc_uplink_healthy) wd_lock || exit $? ;;
    esac
    case "$_action" in
        restore_aux)          wd_restore_aux "$1" "$2"; exit $? ;;
        full_restore)         full_restore "${1:-go_request}" "$2" "$3"; exit $? ;;
        restore_rules)        wd_restore_rules "$1" "$2"; exit $? ;;
        retire_iface)
            wd_valid_iface "$1" || exit 64
            [ "$(cat "$STATE_FILE" 2>/dev/null)" = PENDING ] || exit 75
            wd_hotspot_nat cleanup "$1" || exit $?
            sh "$HNC_DIR/bin/tc_manager.sh" cleanup "$1" >> "$LOG" 2>&1; exit $? ;;
        full_init)            do_full_init "$1" "$2" "$3"      ; exit $? ;;
        migrate)              do_migrate "$1" "$2" "$3" "$4"   ; exit $? ;;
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
