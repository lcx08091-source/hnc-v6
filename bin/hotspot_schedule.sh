#!/system/bin/sh
# hotspot_schedule.sh — 定时开关热点 / 只在充电时开热点(v5.12)
#
# 背景: rules.json 里一直有 hotspot_time_enable / hotspot_time_start /
# hotspot_time_end / hotspot_charging_only 四个字段, hotspot_autostart.sh
# 的注释也写着支持, 但从来没有任何代码读取它们。本脚本把它们落地。
#
# 语义(边沿触发, 只在"应该开/应该关"发生变化的那一刻动作):
#   - 期望状态 want = 在时段内(未启用定时则恒真) 且 在充电(未启用则恒真)
#   - want 由关变开 → 热点没开就开; want 由开变关 → 热点开着就关
#   - 两次切换之间不干预: 用户在时段外手动开的热点不会被反复关掉
#   - 两项都没启用 → 清掉状态文件, 什么都不做
# 时段: HH:MM, 左闭右开; 开始 > 结束 表示跨午夜(如 22:00-07:00)。
#
# 调用方: Go 看门狗 bin/hnc_watchdog(power.go hotspotScheduler: 时段边界唤醒 / 充电模式每 60s)。
#         hotspot_autostart.sh 开机自启前用 --check 询问是否允许。
# 用法: hotspot_schedule.sh [--check] [--dry-run]
#   --check    只判断当前是否允许开热点: 允许 exit 0, 不允许 exit 1(不动作)
#   --dry-run  打印判断过程与将执行的动作, 不真的开关热点
# 测试钩子: HNC_SCHED_NOW=HH:MM 覆盖当前时间; HNC_SCHED_CHARGING=1|0 覆盖充电状态;
#           HNC_POWER_SUPPLY_DIR 覆盖 /sys/class/power_supply。

[ -z "$HNC_SKIP_PATH_HARDENING" ] && [ -z "$HNC_TEST_MODE" ] && export PATH=/system/bin:/system/xbin:/vendor/bin:$PATH:/data/local/hnc/bin
HNC_DIR=${HNC_DIR:-/data/local/hnc}
RULES="$HNC_DIR/data/rules.json"
RUN="$HNC_DIR/run"
LAST="$RUN/hotspot_schedule.last"
LOG="$HNC_DIR/logs/hotspot.log"
PS_DIR=${HNC_POWER_SUPPLY_DIR:-/sys/class/power_supply}
MODE=run
expected=""
case "${1:-}" in
    --check) MODE=check ;;
    --dry-run) MODE=dry ;;
    --edge) expected=${2:-}; [ -n "$expected" ] || exit 2 ;;
    '') ;;
    *) exit 2 ;;
esac
log() { { echo "$(date '+%Y-%m-%d %H:%M:%S') [schedule] $*" >> "$LOG"; } 2>/dev/null; }
log_error() { log "$*"; }
say() { [ "$MODE" = "dry" ] && echo "$*"; }
umask 077
export HNC_DIR
[ ! -L "$HNC_DIR/data" ] && [ -f "$RULES" ] && [ ! -L "$RULES" ] || exit 2
[ ! -L "$RUN" ] && [ -d "$RUN" ] || exit 2
[ -f "$HNC_DIR/bin/tc_ownership.sh" ] && [ ! -L "$HNC_DIR/bin/tc_ownership.sh" ] || exit 2
. "$HNC_DIR/bin/tc_ownership.sh"
if [ "$MODE" = run ]; then
    [ -f "$HNC_DIR/bin/hnc_compat.sh" ] && [ ! -L "$HNC_DIR/bin/hnc_compat.sh" ] || exit 2
    HNC_COMPAT_LIB=1 . "$HNC_DIR/bin/hnc_compat.sh"
    hnc_hotspot_lock schedule || exit 75
fi

# Use only validated top-level keys from a single atomic replacement.
get_top() {
    local value
    value=$(sh "$HNC_DIR/bin/hnc_json" get-top "$RULES" "$1" 2>/dev/null)
    case $? in 0) printf '%s\n' "$value" ;; 3) printf '%s\n' "$2" ;; *) return 2 ;; esac
}
get_bool() {
    local value
    value=$(get_top "$1" false) || return 2
    case "$value" in true|'"true"') echo true ;; false|'"false"') echo false ;; *) return 2 ;; esac
}
get_time() {
    local value
    value=$(get_top "$1" '""') || return 2
    case "$value" in \"*\") value=${value#\"}; printf '%s\n' "${value%\"}" ;; *) return 2 ;; esac
}
rules_generation() { stat -c '%d:%i:%s:%Y' "$RULES" 2>/dev/null; }
source_id=$(rules_generation) || exit 2
T_ON=$(get_bool hotspot_time_enable) && C_ON=$(get_bool hotspot_charging_only) || exit 2
if [ "$T_ON" = true ]; then
    start=$(get_time hotspot_time_start) && end=$(get_time hotspot_time_end) || exit 2
fi
[ "$source_id" = "$(rules_generation)" ] || exit 75
if [ "$T_ON" != true ] && [ "$C_ON" != true ]; then
    if [ "$MODE" = run ]; then tc_regular_or_missing "$LAST" && rm -f "$LAST" || exit 1; fi
    say "schedule disabled"
    exit 0
fi

# HH:MM → 当天分钟数; 非法返回空
to_min() {
    case "$1" in
        [0-9]:[0-5][0-9]|[01][0-9]:[0-5][0-9]|2[0-3]:[0-5][0-9]) ;;
        *) return 1 ;;
    esac
    _h=${1%%:*}; _m=${1##*:}
    _h=${_h#0}; _h=${_h:-0}; _m=${_m#0}; _m=${_m:-0}
    echo $(( _h * 60 + _m ))
}

in_window=1
if [ "$T_ON" = "true" ]; then
    s=$(to_min "$start") || s=""
    e=$(to_min "$end") || e=""
    now=$(to_min "${HNC_SCHED_NOW:-$(date +%H:%M)}") || now=""
    if [ -z "$s" ] || [ -z "$e" ] || [ -z "$now" ]; then
        # 老版 --check 对非法时段按不限时处理，自动调度不得把坏配置当成整天开启。
        [ "$MODE" != run ] || { log "invalid time window, no action"; exit 2; }
        in_window=1
    elif [ "$s" -eq "$e" ]; then
        in_window=1                                   # 开始=结束: 视为全天
    elif [ "$s" -lt "$e" ]; then
        [ "$now" -ge "$s" ] && [ "$now" -lt "$e" ] && in_window=1 || in_window=0
    else
        [ "$now" -ge "$s" ] || [ "$now" -lt "$e" ] && in_window=1 || in_window=0   # 跨午夜
    fi
fi

# 充电判断: 电池状态 Charging/Full, 或任一 usb/ac/wireless 供电 online=1
# 无法读取电源状态不能作为断电证据。
is_charging() {
    local b p known=0
    case "$HNC_SCHED_CHARGING" in 1) return 0 ;; 0) return 1 ;; '') ;; *) return 75 ;; esac
    for b in "$PS_DIR"/battery "$PS_DIR"/bms; do
        [ -r "$b/status" ] || continue
        case "$(cat "$b/status" 2>/dev/null)" in
            Charging|Full) return 0 ;;
            Discharging|"Not charging") known=1 ;;
        esac
    done
    for p in "$PS_DIR"/*; do
        [ -r "$p/online" ] || continue
        case "$(cat "$p/type" 2>/dev/null)" in Battery|BMS) continue ;; esac
        case "$(cat "$p/online" 2>/dev/null)" in 1) return 0 ;; 0) known=1 ;; esac
    done
    [ "$known" = 1 ] || return 75
    return 1
}
charging_ok=1
if [ "$C_ON" = true ] && [ "$in_window" = 1 ]; then
    is_charging
    case $? in 0) ;; 1) charging_ok=0 ;; *) exit 75 ;; esac
fi

want=off
[ "$in_window" = 1 ] && [ "$charging_ok" = 1 ] && want=on
say "time_enable=$T_ON in_window=$in_window charging_only=$C_ON charging_ok=$charging_ok want=$want"
[ "$MODE" = check ] && { [ "$want" = on ]; exit $?; }

# 一条边沿最多尝试两次。last 的 pending/failed/cancelled 只表示处理状态。
# 手动停止会让先前的重试过期。API 重设策略会删除 last，旧任务不得把它写回来。
read_edge() {
    tc_regular_or_missing "$LAST" || return 1
    [ -e "$LAST" ] || return 0
    tc_marker_value "$LAST"
}
save_edge() {
    local current
    current=$(read_edge) && [ "$current" = "$edge" ] || return 1
    tc_save_marker "$LAST" "$1" && [ "$(tc_marker_value "$LAST")" = "$1" ] || return 1
    edge=$1
}
edge=$(read_edge) || exit 2
read -r last state attempt previous extra <<EOF
$edge
EOF
case "$last" in
    '') say "first run: record only"
        if [ "$MODE" = run ]; then save_edge "$want" || exit 1; fi
        exit 0 ;;
    on|off) ;;
    *) exit 2 ;;
esac
case "$state" in
    ''|failed|cancelled) [ "$edge" = "$last${state:+ $state}" ] || exit 2 ;;
    pending) case "$attempt" in 1|2) ;; *) exit 2 ;; esac
        [ -n "$previous" ] && [ -z "$extra" ] || exit 2 ;;
    *) exit 2 ;;
esac
if [ "$last" = "$want" ] && [ "$state" != pending ]; then
    say "no transition (last=$last)"
    exit 0
fi
if [ "$MODE" = dry ]; then
    active=0
    case "$(tc_marker_value "$RUN/hnc_state")" in ACTIVE:*) active=1 ;; esac
    case "$want:$active" in on:0) say "ACTION: start hotspot" ;; off:1) say "ACTION: stop hotspot" ;; esac
    exit 0
fi
AUTO="$HNC_DIR/bin/hotspot_autostart.sh"
[ -f "$AUTO" ] && [ ! -L "$AUTO" ] || exit 2
generation=$(sh "$AUTO" generation) && [ -n "$generation" ] || exit 75
if [ -n "$expected" ] && [ "$expected" != "$generation" ] ||
    { [ "$last" = "$want" ] && [ "$state" = pending ] && [ "$previous" != "$generation" ]; }; then
    save_edge "$want cancelled" || exit 75
    log "cancelled stale transition to $want"
    exit 0
fi
if [ "$last" != "$want" ]; then attempt=0; fi
[ "$attempt" -lt 2 ] || { save_edge "$want failed" || exit 1; exit 1; }
attempt=$((attempt+1))
[ "$source_id" = "$(rules_generation)" ] || exit 75
save_edge "$want pending $attempt $generation" || exit 75

observe() {
    local value
    value=$(sh "$AUTO" status --fresh 2>/dev/null) || return 75
    case "$value" in 0) echo off ;; 1) echo on ;; *) return 75 ;; esac
}
retry_or_fail() {
    # 停止命令会主动换代且已经尝试可用的方法链。不能误关之后手工重开的热点。
    if [ "$attempt" = 2 ] || [ "${stop_sent:-0}" = 1 ]; then save_edge "$want failed" || exit 75; fi
    log "unverified $want attempt $attempt"
    exit 75
}
stop_sent=0
observed=$(observe) || retry_or_fail
if [ "$observed" = "$want" ]; then save_edge "$want" || exit 75; exit 0; fi
[ "$source_id" = "$(rules_generation)" ] && [ "$edge" = "$(read_edge)" ] &&
    [ ! -e "$HNC_DIR/data/hnc.paused" ] && [ ! -L "$HNC_DIR/data/hnc.paused" ] || exit 75
log "transition $last -> $want (attempt=$attempt)"
if [ "$want" = on ]; then
    sh "$AUTO" start-now "" "" "$generation" scheduled >/dev/null 2>&1
else
    stop_sent=1
    sh "$AUTO" stop >/dev/null 2>&1
fi
rc=$?
if [ "$rc" = 0 ] || { [ "$rc" = 8 ] && [ "$want" = on ]; }; then
    observed=$(observe) || retry_or_fail
    if [ "$observed" = "$want" ]; then
        save_edge "$want" || exit 75
        [ "$rc" != 8 ] || log "AP enabled, sharing unverified"
        exit 0
    fi
fi
retry_or_fail
