#!/system/bin/sh
# hnc_offload_guard.sh — v5.40.0 Android 13–16 T+0 零延迟 offload 慢路径压制与 clsact 协同守卫
#
# 核心增强 (v5.40.0 T2 第 4 & 6 项):
#   1. T+0 主动慢路径压制: auto 模式下只要检测到激活策略(limit_enabled / app_qos / blacklist /
#      global_shaper_enabled 或 data/app_limits.flat 非空), 即使 check_offload 当前处于 CAPABLE
#      (新连接尚无流量窗口), 也立即触发 OFFLOAD_DISABLE_GLOBAL, 消除前数秒千兆旁路泄漏!
#   2. Settings.Global.tether_offload_disabled 三态(null/0/1)无损备份至 run/orig_tether_offload_disabled
#      并在撤销时精确还原(原值 1 保持 1、0 写回 0、null 执行 settings delete), 绝不误改用户原配置!
#   3. 严守硬件安全边界: 仅联动 bin/hnc_mtk_hwnat.sh, 零触碰高危 FOE 节点与厂商守护进程。
#   4. prio 解耦识别: 仅当 mirred 仍霸占旧版 pref 1 时才跳过 clsact; prio 2 mirred 与 pref 1 clsact 完美共存!

[ -z "$HNC_SKIP_PATH_HARDENING" ] && [ -z "$HNC_TEST_MODE" ] && export PATH=/system/bin:/system/xbin:/vendor/bin:$PATH:/data/local/hnc/bin

HNC_DIR="${HNC_DIR:-/data/local/hnc}"
if [ -f "$HNC_DIR/bin/hnc_env.sh" ]; then
    . "$HNC_DIR/bin/hnc_env.sh"
elif [ -f "${0%/*}/hnc_env.sh" ]; then
    . "${0%/*}/hnc_env.sh"
fi
RUN="$HNC_DIR/run"
DATA_DIR="$HNC_DIR/data"
RULES="$DATA_DIR/rules.json"
APP_LIMITS_FLAT="$DATA_DIR/app_limits.flat"
LOG_FILE="$HNC_DIR/logs/offload_guard.log"
STATUS="$RUN/offload_guard.json"
STATE="$RUN/offload_guard.state"
CLSACT_FLAG="$RUN/offload_guard.clsact"
CLSACT_RETRY="$CLSACT_FLAG.retry"
IPC_FLAG="$RUN/offload_guard.ipc"
QUOTA_STATE="$RUN/offload_quota.state"
ORIG_TETHER_DATA="$DATA_DIR/orig_tether_offload_disabled"
SUPPRESSED_FLAG_DATA="$DATA_DIR/offload_suppressed_by_hnc"
ORIG_TETHER_FILE="$RUN/orig_tether_offload_disabled"
IPC="$HNC_DIR/bin/hnc_ipc"
CTL="$HNC_DIR/bin/hnc_clsact_ctl"
CHECK_CMD="${HNC_GUARD_CHECK_CMD:-}"
SYS_NET="${HNC_SYS_NET:-/sys/class/net}"
SETTINGS_BIN="${HNC_SETTINGS_BIN:-settings}"
INTERVAL="${HNC_GUARD_INTERVAL:-60}"
RESTORE_AFTER="${HNC_GUARD_RESTORE_AFTER:-3}"
IDLE_INTERVAL="${HNC_GUARD_IDLE_INTERVAL:-300}"
IFB_IFACE="${IFB_IFACE:-ifb0}"

[ "${1:-}" = clsact_verify ] || mkdir -p "$RUN" "$DATA_DIR" "$HNC_DIR/logs" 2>/dev/null
log() { echo "$(date '+%Y-%m-%d %H:%M:%S') [offload-guard] $*" >> "$LOG_FILE" 2>/dev/null; }
now_s() { date +%s 2>/dev/null || echo 0; }
strip_ws() { tr -d ' \t\r\n'; }

if [ -f "$HNC_DIR/bin/hnc_activity.sh" ]; then
    . "$HNC_DIR/bin/hnc_activity.sh"
elif [ -f "${0%/*}/hnc_activity.sh" ]; then
    . "${0%/*}/hnc_activity.sh"
fi
command -v hnc_act_load >/dev/null 2>&1 || {
    hnc_act_load() { ACT_OK=0; return 1; }
}
GUARD_LAST_MODE=""
GUARD_LAST_FB=0
GUARD_LAST_STATE=""
TETHER_VALUE=""
TETHER_ERROR=0
SAMPLE_AVAILABLE=false
SAMPLE_REASON=not_sampled
HOTSPOT_IFACE=""
HOTSPOT_IFINDEX=0
SYS_NET_ERR=""
umask 077

guard_soc() {
    if [ -n "${HNC_SOC:-}" ]; then
        echo "$HNC_SOC"
        return 0
    fi
    [ "${HNC_TEST_MODE:-0}" = "1" ] && { echo unknown; return 0; }
    if [ -f "$HNC_DIR/bin/hnc_compat.sh" ]; then
        ( HNC_COMPAT_LIB=1 . "$HNC_DIR/bin/hnc_compat.sh" && hnc_soc_vendor ) 2>/dev/null && return 0
    elif [ -f "${0%/*}/hnc_compat.sh" ]; then
        ( HNC_COMPAT_LIB=1 . "${0%/*}/hnc_compat.sh" && hnc_soc_vendor ) 2>/dev/null && return 0
    fi
    local _hw
    _hw=$(getprop ro.hardware 2>/dev/null; getprop ro.board.platform 2>/dev/null; getprop ro.soc.manufacturer 2>/dev/null)
    case "$(printf '%s' "$_hw" | tr 'A-Z' 'a-z')" in
        *mt[0-9]*|*mediatek*|*dimensity*|*helio*) echo mtk ;;
        *) echo unknown ;;
    esac
}

is_mtk_platform() {
    case "$(guard_soc)" in mtk|mediatek) return 0 ;; unknown|"") ;; *) return 1 ;; esac
    local _r="${HNC_HWNAT_ROOT:-}"
    if [ "${HNC_TEST_MODE:-0}" = "1" ] && [ -z "$_r" ]; then
        return 1
    fi
    [ -e "$_r/dev/mddp" ] || [ -e "$_r/proc/mddp" ] || [ -e "$_r/sys/kernel/mddp" ] ||
        [ -e "$_r/sys/kernel/debug/hnat" ] || [ -e "$_r/proc/hnat" ] || [ -e "$_r/proc/sys/net/nf_conntrack_hnat_offload" ]
}

# 读取与 TC 恢复共用的快照解析结果。mode 是用户选择，security、qos、apps
# 仅说明存在对应策略，不表示已写入配额或流量已经过受控路径。
guard_policy_stamp() {
    local path
    set -- "$RULES"
    for path in "$DATA_DIR/app_limits.json" "$APP_LIMITS_FLAT" "$DATA_DIR/encdns.json" \
                "$DATA_DIR/conn_blocks.json" "$RUN/conn_blocks.flat" "$RUN/conn_blocks.dns"; do
        [ ! -L "$path" ] || return 1
        [ -e "$path" ] || continue
        [ -f "$path" ] && [ -r "$path" ] || return 1
        set -- "$@" "$path"
    done
    [ ! -L "$RULES" ] && [ -f "$RULES" ] && [ -r "$RULES" ] || return 1
    stat -c '%d:%i:%s:%y:%z' "$@" 2>/dev/null
}

guard_policy_current() {
    local current
    [ ! -e "$DATA_DIR/hnc.paused" ] && [ ! -e "$DATA_DIR/.hnc-restore-v1/pending" ] &&
        current=$(guard_policy_stamp) && [ -n "$current" ] && [ "$current" = "$GUARD_POLICY_STAMP" ]
}

guard_load_policy() {
    local facts plan="$HNC_DIR/bin/tc_restore_plan.sh"
    GUARD_POLICY_STAMP=$(guard_policy_stamp) || return 1
    [ -f "$plan" ] && [ ! -L "$plan" ] || return 1
    facts=$(HNC_DIR="$HNC_DIR" sh "$plan" - --offload 2>/dev/null) || return 1
    case "$facts" in
        auto\ [01]\ [01]\ [01]|on\ [01]\ [01]\ [01]|off\ [01]\ [01]\ [01]) ;;
        *) return 1 ;;
    esac
    read -r GUARD_MODE GUARD_SECURITY GUARD_QOS GUARD_APPS <<POLICY
$facts
POLICY
    guard_policy_current
}

# mode 命令兼容老版本的缺省值，仅供读取。写入必须通过完整快照。
guard_mode() {
    local v size
    if [ ! -L "$RULES" ] && [ -f "$RULES" ] && [ -f "$HNC_DIR/bin/hnc_json" ] &&
       size=$(stat -c %s "$RULES" 2>/dev/null) && [ "$size" -le 4194304 ] 2>/dev/null &&
       v=$(sh "$HNC_DIR/bin/hnc_json" get-top "$RULES" clsact_bpf_mode 2>/dev/null); then
        case "$v" in '"off"') echo off; return ;; '"on"') echo on; return ;; esac
    fi
    echo auto
}

# 检测当前是否存在任何激活的数据面管控策略 (用于 T+0 主动慢路径压制)
has_active_policy() {
    QOS_ONLY=0
    [ "$GUARD_APPS" = 1 ] && return 0
    if [ -s "$RUN/conn_blocks.flat" ] && grep -v '^[[:space:]]*#' "$RUN/conn_blocks.flat" 2>/dev/null | grep -q '[^[:space:]]'; then
        return 0
    fi
    if [ -s "$RUN/conn_blocks.dns" ] && grep -v '^[[:space:]]*#' "$RUN/conn_blocks.dns" 2>/dev/null | grep -q '[^[:space:]]'; then
        return 0
    fi
    if [ -s "$DATA_DIR/conn_blocks.json" ]; then
        local _cbf
        _cbf=$(tr -d '\r\n' < "$DATA_DIR/conn_blocks.json" 2>/dev/null)
        printf '%s' "$_cbf" | grep -qE '"items"[[:space:]]*:[[:space:]]*\[[[:space:]]*\{' && return 0
        printf '%s' "$_cbf" | grep -qE '"mac"[[:space:]]*:[[:space:]]*"([0-9a-fA-F]{2}:){5}[0-9a-fA-F]{2}"' && return 0
    fi
    if [ -s "$DATA_DIR/encdns.json" ]; then
        local _edf
        _edf=$(tr -d '\r\n' < "$DATA_DIR/encdns.json" 2>/dev/null)
        printf '%s' "$_edf" | grep -qE ':[[:space:]]*"(dot|strict)"' && return 0
    fi
    [ "$GUARD_SECURITY" = 1 ] && return 0
    [ "$GUARD_QOS" = 1 ] || return 1
    # 记录旧压制仅由普通 QoS 触发，避免 hotspotd 重启时按全局安全规则重放。
    [ "$GUARD_MODE" = auto ] && QOS_ONLY=1
    # 仅在同接口新鲜快照明确显示零客户端时，允许普通设备 QoS 等待首次接入。
    # 看门狗首台设备事件早于 activity.json 更新，必须直接接管。
    if [ "${HNC_FIRST_CLIENT:-0}" != 1 ] && [ ! -s "$RUN/devices.flat" ] && [ -n "$1" ] && [ "$2" != ACTIVE ] &&
       hnc_act_load "$(now_s)" && [ "$ACT_OK" = 1 ] && [ "$ACT_LEVEL" = no_clients ] &&
       [ "$ACT_HOTSPOT" = 1 ] && [ "$ACT_CLIENTS" = 0 ]; then
        case "$_act_l" in *'"hotspot_iface":"'"$1"'"'*) return 1 ;; esac
    fi
    return 0
}

SYS_NET_ERR=""
guard_valid_iface() {
    case "$1" in ''|.|..|lo|ifb0|-*|*[!a-zA-Z0-9_.:-]*|????????????????*) return 1 ;; esac
    return 0
}

guard_ifindex() {
    local idx
    { read -r idx < "$SYS_NET/$1/ifindex"; } 2>/dev/null || idx=""
    case "$idx" in ''|0*|*[!0-9]*|???????????*) echo 0 ;; *) echo "$idx" ;; esac
}

hotspot_iface() {
    local s=""
    HOTSPOT_IFACE=""
    HOTSPOT_IFINDEX=0
    SYS_NET_ERR=""
    if [ ! -e "$SYS_NET" ]; then
        SYS_NET_ERR="node_missing"
        return 1
    fi
    if [ ! -r "$SYS_NET" ] || [ ! -x "$SYS_NET" ]; then
        SYS_NET_ERR="permission_denied"
        return 1
    fi
    if [ -L "$RUN/hnc_state" ] || { [ -e "$RUN/hnc_state" ] && { [ ! -f "$RUN/hnc_state" ] || [ ! -r "$RUN/hnc_state" ]; }; }; then
        SYS_NET_ERR="permission_denied"
        return 1
    fi
    s=$(cat "$RUN/hnc_state" 2>/dev/null) || return 1
    case "$s" in ACTIVE:*) s=${s#ACTIVE:} ;; *) return 1 ;; esac
    guard_valid_iface "$s" || return 1
    if [ -e "$SYS_NET/$s" ]; then
        HOTSPOT_IFACE="$s"
        HOTSPOT_IFINDEX=$(guard_ifindex "$s")
        echo "$s"
        return 0
    fi
    return 1
}

is_sta_ap_same_iface() {
    local _ifc="$1" _idj _up _tup _lup
    [ -n "$_ifc" ] || return 1
    [ -r "$RUN/iface_detect.json" ] || return 1
    _idj=$(tr -d '\r\n' < "$RUN/iface_detect.json" 2>/dev/null) || return 1
    _up=$(printf '%s' "$_idj" | grep -oE '"upstream"[[:space:]]*:[[:space:]]*"[^"]*"' | head -1 | sed 's/.*"\([^"]*\)"$/\1/')
    _tup=$(printf '%s' "$_idj" | grep -oE '"tether_upstream"[[:space:]]*:[[:space:]]*"[^"]*"' | head -1 | sed 's/.*"\([^"]*\)"$/\1/')
    _lup=$(printf '%s' "$_idj" | grep -oE '"local_upstream"[[:space:]]*:[[:space:]]*"[^"]*"' | head -1 | sed 's/.*"\([^"]*\)"$/\1/')
    if [ "$_up" = "$_ifc" ] || [ "$_tup" = "$_ifc" ] || [ "$_lup" = "$_ifc" ]; then
        return 0
    fi
    if [ "$_ifc" = "wlan0" ] && printf '%s' "$_idj" | grep -qE '"wlan0_ap"[[:space:]]*:[[:space:]]*true'; then
        return 0
    fi
    return 1
}

st_get() { [ ! -L "$STATE" ] && [ -f "$STATE" ] && [ -r "$STATE" ] || return 0; sed -n "s/^$1=//p" "$STATE" 2>/dev/null | head -n1; }
st_save() {
    local _stmp="$STATE.tmp.$$"
    if { echo "fallback=$1"; echo "since=$2"; echo "calm=$3"; echo "qos_only=${QOS_ONLY:-0}"; } > "$_stmp" 2>/dev/null && [ -s "$_stmp" ]; then
        [ ! -d "$STATE" ] && mv -f "$_stmp" "$STATE" 2>/dev/null && return 0
    fi
    rm -f "$_stmp"
    return 1
}

json_str() { printf '%s' "$1" | sed 's/\\/\\\\/g; s/"/\\"/g' | tr -d '\r\n'; }

has_orig_tether_backup() {
    [ -f "$ORIG_TETHER_DATA" ] || [ -f "$ORIG_TETHER_FILE" ] || [ -f "$SUPPRESSED_FLAG_DATA" ]
}

_sync_orig_tether_mirror() {
    local _val="$1" _rtmp="${ORIG_TETHER_FILE}.tmp.$$"
    [ -n "$_val" ] || return 0
    mkdir -p "$RUN" 2>/dev/null || true
    if printf '%s\n' "$_val" > "$_rtmp" 2>/dev/null && [ -s "$_rtmp" ]; then
        mv -f "$_rtmp" "$ORIG_TETHER_FILE" 2>/dev/null || rm -f "$_rtmp" 2>/dev/null || true
    else
        rm -f "$_rtmp" 2>/dev/null || true
    fi
}

# 限定系统设置服务的等待时间，避免暂停时锁住整个清理流程。
tether_settings() {
    if command -v timeout >/dev/null 2>&1; then
        timeout 3 "$SETTINGS_BIN" "$@"
    else
        "$SETTINGS_BIN" "$@"
    fi
}

# 三态读取可复用本轮已核验的结果。权限错误、空输出和未知值不能伪装成开启。
read_tether_value() {
    local raw
    TETHER_VALUE=""
    raw=$(tether_settings get global tether_offload_disabled 2>/dev/null) || return 1
    case "$raw" in 0|1|null) TETHER_VALUE="$raw" ;; *) return 1 ;; esac
}

write_status() {
    local fb=false tod=false known=false _rc_code="${9:-ok}" _stmp="$STATUS.tmp.$$"
    local boot_id
    { read -r boot_id < /proc/sys/kernel/random/boot_id; } 2>/dev/null || boot_id=""
    case "$boot_id" in
        *[!0-9a-fA-F-]*) boot_id="" ;;
        ????????-????-????-????-????????????) ;;
        *) boot_id="" ;;
    esac
    [ "$3" = 1 ] && fb=true
    [ "$TETHER_VALUE" = 1 ] && tod=true
    [ -n "$TETHER_VALUE" ] && known=true
    if printf '{"mode":"%s","offload_state":"%s","fallback_active":%s,"tether_offload_disabled":%s,"since":%s,"reason_code":"%s","detail":"%s","last_check":%s,"slowpath":"%s","clsact":"%s","iface":"%s","hwnat":"%s","tether_setting_known":%s,"sample_available":%s,"sample_reason":"%s","ifindex":%s,"boot_id":"%s"}\n' \
        "$1" "$2" "$fb" "$tod" "${4:-0}" "$(json_str "$_rc_code")" "$(json_str "$5")" "$(now_s)" "$6" "$7" "$8" "${HWNAT_ST:-n/a}" "$known" "$SAMPLE_AVAILABLE" "$SAMPLE_REASON" "$HOTSPOT_IFINDEX" "$boot_id" > "$_stmp" 2>/dev/null && [ -s "$_stmp" ]; then
        [ ! -d "$STATUS" ] && mv -f "$_stmp" "$STATUS" 2>/dev/null && return 0
    fi
    rm -f "$_stmp"
    return 1
}

# Android Settings.Global.tether_offload_disabled 三态(null/0/1)持久化无损备份(data/ 主备 + run/ 镜像)与恢复
tether_hal_suppress() {
    if [ "${HNC_TEST_MODE:-0}" = 1 ] && [ -z "${HNC_SETTINGS_BIN:-}" ]; then
        TETHER_VALUE=1
        return 0
    fi
    local orig tmp="$ORIG_TETHER_DATA.tmp.$$"
    read_tether_value || return 1
    # 设置原本已处于要求的状态，HNC 没有需要归还的修改。
    if [ "$TETHER_VALUE" = 1 ] && ! has_orig_tether_backup; then return 0; fi
    # 旧版 run/ 备份优先于系统当前值，避免重启后误记已压制的 1。
    if [ -f "$ORIG_TETHER_DATA" ]; then
        orig=$(strip_ws < "$ORIG_TETHER_DATA")
    elif [ -f "$ORIG_TETHER_FILE" ]; then
        orig=$(strip_ws < "$ORIG_TETHER_FILE")
    elif [ -f "$SUPPRESSED_FLAG_DATA" ]; then
        return 1
    else
        orig="$TETHER_VALUE"
    fi
    case "$orig" in 0|1|null) ;; *) return 1 ;; esac
    if [ ! -f "$ORIG_TETHER_DATA" ]; then
        (umask 077; printf '%s\n' "$orig" > "$tmp") && mv -f "$tmp" "$ORIG_TETHER_DATA" ||
            { rm -f "$tmp"; return 1; }
    fi
    [ -f "$ORIG_TETHER_FILE" ] || _sync_orig_tether_mirror "$orig"
    [ -f "$SUPPRESSED_FLAG_DATA" ] || printf '1\n' > "$SUPPRESSED_FLAG_DATA" || return 1
    if [ "$TETHER_VALUE" != 1 ]; then
        tether_settings put global tether_offload_disabled 1 >/dev/null 2>&1 || return 1
        read_tether_value && [ "$TETHER_VALUE" = 1 ] || return 1
    fi
    return 0
}

tether_hal_restore() {
    has_orig_tether_backup || return 0
    local orig
    if [ -f "$ORIG_TETHER_DATA" ]; then
        orig=$(strip_ws < "$ORIG_TETHER_DATA")
    elif [ -f "$ORIG_TETHER_FILE" ]; then
        orig=$(strip_ws < "$ORIG_TETHER_FILE")
    else
        return 1
    fi
    case "$orig" in 0|1|null) ;; *) return 1 ;; esac
    if [ "${HNC_TEST_MODE:-0}" = 1 ] && [ -z "${HNC_SETTINGS_BIN:-}" ]; then
        TETHER_VALUE="$orig"
    else
        read_tether_value || return 1
        if [ "$TETHER_VALUE" != 1 ] && [ "$TETHER_VALUE" != "$orig" ]; then
            # 外部已经更新设置，不用旧的备份覆盖新值。
            log "系统共享加速开关已由外部调整为 $TETHER_VALUE"
            orig="$TETHER_VALUE"
        elif [ "$TETHER_VALUE" != "$orig" ]; then
            if [ "$orig" = null ]; then
                tether_settings delete global tether_offload_disabled >/dev/null 2>&1 || return 1
            else
                tether_settings put global tether_offload_disabled "$orig" >/dev/null 2>&1 || return 1
            fi
            read_tether_value && [ "$TETHER_VALUE" = "$orig" ] || return 1
        fi
    fi
    log "restored tether_offload_disabled=$orig"
    rm -f "$SUPPRESSED_FLAG_DATA" "$ORIG_TETHER_FILE" && rm -f "$ORIG_TETHER_DATA"
}

vendor_fastpath_probe() {
    [ "${HNC_TEST_MODE:-0}" = 1 ] && return 0
    local fp
    for fp in /sys/sfe_ipv4/debug_dev /sys/module/shortcut_fe/parameters /sys/module/fast_classifier /sys/devices/platform/dit /sys/module/dit; do
        if [ -e "$fp" ]; then
            log "detected vendor fastpath node: $fp"
        fi
    done
}

# C 配额日志也会创建此空标记。禁止重定向到既有路径，避免截断或阻塞。
ipc_marker_valid() {
    [ ! -L "$IPC_FLAG" ] && { [ ! -e "$IPC_FLAG" ] || [ -f "$IPC_FLAG" ]; }
}
ipc_mark() {
    ipc_marker_valid || return 1
    [ -f "$IPC_FLAG" ] || ( umask 077; set -C; : > "$IPC_FLAG" ) 2>/dev/null ||
        { [ ! -L "$IPC_FLAG" ] && [ -f "$IPC_FLAG" ]; }
}
slowpath_disable() {
    vendor_fastpath_probe
    [ -x "$IPC" ] || { echo unavailable; return; }
    local out rc
    out=$("$IPC" OFFLOAD_DISABLE_GLOBAL 2>/dev/null); rc=$?
    [ "$rc" = 0 ] || { echo unavailable; return; }
    case "$out" in
        OK:EMPTY) echo empty ;;
        OK:OK) echo ok ;;
        OK) echo accepted ;;
        ERR:ENOTSUP) echo unsupported ;;
        *) echo error ;;
    esac
}

slowpath_restore_ipc_only() {
    local out required=0
    # 没有热点进程或不支持 BPF 的机型，只有已确认压制过才要求 IPC 恢复成功。
    ipc_marker_valid || return 1
    if [ -f "$IPC_FLAG" ] || [ -e "$QUOTA_STATE" ] || { [ ! -L "$STATUS" ] && [ -f "$STATUS" ] && grep -qE '"slowpath":"(ok|empty|accepted)"' "$STATUS" 2>/dev/null; }; then
        required=1
        ipc_mark || return 1
    fi
    [ "$required" = 1 ] || return 0
    if [ ! -x "$IPC" ] || ! out=$("$IPC" OFFLOAD_RESTORE_GLOBAL 2>/dev/null); then
        [ "$required" = 0 ]
        return $?
    fi
    case "$out" in
        OK:OK|OK:EMPTY) ;;
        ERR:ENOTSUP) [ "$required" = 0 ]; return $? ;;
        *) return 1 ;;
    esac
    [ ! -e "$QUOTA_STATE" ] || return 1
    rm -f "$IPC_FLAG" || return 1
    # 归还操作结束于实际恢复，不根据历史配置重发在线状态未确认的旧限速。
    return 0
}

# v5.40.0 T2 第 4 项: ifb0 mirred 已迁至 prio 2 (pref 2)!
# 仅当旧版或无 pref 标记的 mirred 占在 pref 1 时才返回 0(阻塞 clsact); 若 mirred 明确在 pref 2+ 则返回 1(放行 clsact)!
pref1_held_by_mirred() {
    local ifc="$1" dump candidate tc_bin="${TC_BIN:-}"
    # BusyBox standalone ash may resolve its incomplete tc applet before
    # PATH. Use the same explicit binary selection as tc_manager.
    if [ -z "$tc_bin" ]; then
        for candidate in "$HNC_DIR/bin/hnc_tc" "$HNC_DIR/bin/tc" /system/bin/tc /vendor/bin/tc /system/xbin/tc; do
            [ -x "$candidate" ] && { tc_bin=$candidate; break; }
        done
    fi
    [ -n "$tc_bin" ] || tc_bin=$(command -v tc 2>/dev/null) || return 1
    dump=$("$tc_bin" filter show dev "$ifc" ingress 2>/dev/null)
    [ -z "$dump" ] && dump=$("$tc_bin" filter show dev "$ifc" parent ffff: 2>/dev/null)
    [ -n "$dump" ] || return 1
    printf '%s\n' "$dump" | awk -v ifb="$IFB_IFACE" '
        BEGIN { cur = 0; hit = 0; ifb_lc = tolower(ifb) }
        {
            ln = tolower($0)
            for (i = 1; i < NF; i++) {
                if (($i == "pref" || $i == "prio") && $(i+1) ~ /^[0-9]+$/) {
                    cur = $(i+1) + 0
                }
            }
            if (ln ~ ("mirred.*redirect.*" ifb_lc)) {
                # cur == 1 明确占了 pref 1; cur == 0 表示测试桩无 pref 头行, 按保守占 pref 1 处理
                if (cur == 1 || cur == 0) { hit = 1; exit 0 }
            }
        }
        END { exit(hit ? 0 : 1) }'
}

clsact_artifacts() { [ -f "$HNC_DIR/bin/hnc_clsact.o" ] && [ -x "$CTL" ]; }

# 过滤器仅在当前热点代际匹配、两侧均读回、映射同步成功时标记为已安装。
clsact_current() {
    guard_valid_iface "$1" && hotspot_iface >/dev/null &&
        [ "$1" = "$HOTSPOT_IFACE" ] && [ "$HOTSPOT_IFINDEX" != 0 ] &&
        { [ -z "${2:-}" ] || [ "$2" = "$HOTSPOT_IFINDEX" ]; }
}

clsact_read() {
    local snapshot
    CLSACT_CHECK=""
    [ -f "$CTL" ] && [ ! -L "$CTL" ] && [ -x "$CTL" ] || return 1
    if command -v timeout >/dev/null 2>&1; then
        snapshot=$(timeout 4 "$CTL" check "$1" --hooks 2>/dev/null) || return 1
    else
        snapshot=$("$CTL" check "$1" --hooks 2>/dev/null) || return 1
    fi
    # ctl 输出的扁平对象只有单行，接口名与状态码均不含转义符。
    # 拒绝重名字段、截断、跨接口/代际数据。输出不完整不能授权替换或清理。
    CLSACT_CHECK=$(printf '%s\n' "$snapshot" | awk -v iface="$1" -v idx="$2" '
        NR != 1 || length($0) > 4096 || !/^\{.*\}$/ { exit 1 }
        {
            n=split(substr($0,2,length($0)-2), f, ",")
            for(i=1;i<=n;i++){
                if(f[i] !~ /^"[a-z0-9_]+":(true|false|null|0|[1-9][0-9]*|"[A-Za-z0-9_.:-]*")$/) exit 1
                j=index(f[i],":")
                k=substr(f[i],2,j-3)
                if(k in val) exit 1
                val[k]=substr(f[i],j+1)
            }
            if(val["iface"]!="\"" iface "\"" || idx+0<=0 || val["ifindex"]!=idx ||
               val["check_available"]!="true") exit 1
            n=split("ok qdisc bpf_filter egress_filter map", keys, " ")
            for(i=1;i<=n;i++) if(val[keys[i]] !~ /^(true|false)$/) exit 1
            if(val["bpf_filter"]=="false" && val["egress_filter"]=="false") print "absent"
            else if(val["qdisc"]!="true" || val["bpf_filter"]!="true" || val["map"]!="true") print "partial"
            else if(val["ok"]=="true" && val["reason_code"]=="\"ok\"" &&
                    val["egress_filter"]=="true" && val["egress_expected"]=="true" &&
                    val["egress_degraded"]=="false" && val["mac_map"]=="true" &&
                    val["stats_map"]=="true" && val["downlink_stats_ok"]=="true" &&
                    val["map_binding_verified"]=="true" && val["bpf_map_readable"]=="true" &&
                    val["ip_entries"]~/^[0-9]+$/ && val["mac_entries"]~/^[0-9]+$/ &&
                    val["ip_entries"]+0<=256 && val["mac_entries"]+0<=256) print "complete"
            else print "ingress"
        }
    ') || return 1
    [ -n "$CLSACT_CHECK" ]
}

clsact_ingress() { [ "$CLSACT_CHECK" = complete ] || [ "$CLSACT_CHECK" = ingress ]; }
clsact_complete() { [ "$CLSACT_CHECK" = complete ]; }

# Vector 与诊断只读入口，不拿写锁，不触发自动修复、同步或记录创建。
clsact_verify() {
    local idx
    clsact_current "$1" || return 1
    idx=$HOTSPOT_IFINDEX
    clsact_read "$1" "$idx" && clsact_complete && clsact_current "$1" "$idx"
}

clsact_marker() {
    [ -f "$CLSACT_FLAG" ] && [ ! -L "$CLSACT_FLAG" ] || return 1
    {
        read -r CLSACT_SAVED || return 1
        read -r CLSACT_SAVED_IDX || CLSACT_SAVED_IDX=""
    } < "$CLSACT_FLAG"
    guard_valid_iface "$CLSACT_SAVED" || return 1
    # 兼容老版本只有第一行接口名的标记，ctl 仍对每个挂钩作完整归属检查。
    case "$CLSACT_SAVED_IDX" in '' ) ;; 0*|*[!0-9]*|???????????*) return 1 ;; esac
    return 0
}

clsact_claim() {
    local tmp="$CLSACT_FLAG.tmp.$$"
    if clsact_marker && [ "$CLSACT_SAVED" = "$1" ] && [ "$CLSACT_SAVED_IDX" = "$2" ]; then
        return 0
    fi
    printf '%s\n%s\n' "$1" "$2" > "$tmp" && mv -f "$tmp" "$CLSACT_FLAG" && return 0
    rm -f "$tmp"
    return 1
}

clsact_remove() {
    local old idx actual
    [ -e "$CLSACT_FLAG" ] || return 0
    clsact_marker && [ -x "$CTL" ] && [ -r "$SYS_NET" ] && [ -x "$SYS_NET" ] || return 1
    old=$CLSACT_SAVED
    idx=$CLSACT_SAVED_IDX
    actual=$(guard_ifindex "$old")
    [ ! -e "$SYS_NET/$old" ] || [ "$actual" != 0 ] || return 1
    [ -n "$idx" ] || idx=$actual
    if [ "$idx" != 0 ]; then
        "$CTL" uninstall "$old" --ifindex "$idx" >> "$LOG_FILE" 2>&1 || return 1
    else
        "$CTL" uninstall "$old" >> "$LOG_FILE" 2>&1 || return 1
    fi
    if [ -e "$SYS_NET/$old" ] && [ "$(guard_ifindex "$old")" = "$idx" ]; then
        clsact_read "$old" "$idx" || return 1
        [ "$CLSACT_CHECK" = absent ] || return 1
    fi
    rm -f "$CLSACT_FLAG" "$CLSACT_RETRY"
}

clsact_retry_due() {
    local prev old_idx at delay now
    CLSACT_DELAY=60
    [ -f "$CLSACT_RETRY" ] || return 0
    read -r prev old_idx at delay < "$CLSACT_RETRY" || return 0
    [ "$prev" = "$1" ] && [ "$old_idx" = "$2" ] || return 0
    case "$at" in ''|0*|*[!0-9]*|???????????*) return 0 ;; esac
    case "$delay" in 60|120|240|300) ;; *) return 0 ;; esac
    now=$(now_s)
    [ "$now" -lt "$at" ] && return 0
    [ $((now - at)) -ge "$delay" ] || return 1
    CLSACT_DELAY=$((delay * 2))
    [ "$CLSACT_DELAY" -le 300 ] || CLSACT_DELAY=300
    return 0
}

clsact_defer() {
    printf '%s %s %s %s\n' "$1" "$2" "$(now_s)" "$CLSACT_DELAY" > "$CLSACT_RETRY"
}

clsact_apply() {
    local ifc="$1" idx rc=0 before=0
    clsact_artifacts && clsact_current "$ifc" || { echo unavailable; return; }
    idx=$HOTSPOT_IFINDEX
    if [ -e "$CLSACT_FLAG" ]; then
        clsact_marker || { echo failed; return; }
        if [ "$CLSACT_SAVED" != "$ifc" ] ||
           { [ -n "$CLSACT_SAVED_IDX" ] && [ "$CLSACT_SAVED_IDX" != "$idx" ]; }; then
            clsact_remove "$CLSACT_SAVED" || { echo failed; return; }
        fi
    fi
    if pref1_held_by_mirred "$ifc"; then
        echo skipped_pref1_mirred; return
    fi
    clsact_read "$ifc" "$idx" || { echo failed; return; }
    if clsact_complete; then before=1; fi

    # 写前登记，进程中断或部分安装后仍保留可清理的接口与代际。
    clsact_current "$ifc" "$idx" && clsact_claim "$ifc" "$idx" || { echo failed; return; }
    if [ "$before" = 0 ] && clsact_retry_due "$ifc" "$idx"; then
        "$CTL" install "$ifc" "$HNC_DIR/bin/hnc_clsact.o" --ifindex "$idx" >> "$LOG_FILE" 2>&1 || rc=$?
        if ! clsact_current "$ifc" "$idx" || ! clsact_read "$ifc" "$idx"; then
            clsact_defer "$ifc" "$idx"
            echo failed; return
        fi
        if [ "$rc" != 0 ] && [ "$rc" != 8 ]; then
            clsact_defer "$ifc" "$idx"
            echo failed; return
        fi
        if ! clsact_complete; then
            clsact_defer "$ifc" "$idx"
        fi
    fi

    clsact_ingress || { echo failed; return; }
    if ! sh "$HNC_DIR/bin/hnc_clsact_sync.sh" "$ifc" >> "$LOG_FILE" 2>&1 ||
       ! clsact_current "$ifc" "$idx"; then
        echo failed; return
    fi
    if ! clsact_complete || [ "$rc" = 8 ]; then
        echo degraded; return
    fi
    rm -f "$CLSACT_RETRY"
    if [ "$before" = 1 ] && [ "${2:-}" = repair ]; then echo ok; else echo installed; fi
}

clsact_wanted() {
    local ifc="$1" m
    clsact_artifacts && clsact_current "$ifc" || return 1
    guard_load_policy || return 1
    m=$GUARD_MODE
    case "$m" in
        on) ;;
        auto)
            [ -f "$CLSACT_FLAG" ] || [ "$(st_get fallback)" = 1 ] || return 1
            has_active_policy "$ifc" UNKNOWN || return 1 ;;
        *) return 1 ;;
    esac
    [ -n "$ifc" ] && pref1_held_by_mirred "$ifc" && return 1
    return 0
}

HWNAT="$HNC_DIR/bin/hnc_mtk_hwnat.sh"
HWNAT_ST="n/a"
hwnat_disable() {
    [ -f "$HWNAT" ] || { echo n/a; return 0; }
    local action
    if ! action=$(HNC_DIR="$HNC_DIR" sh "$HWNAT" disable 2>/dev/null); then
        echo failed
        return
    fi
    case "$action" in
        disabled|already_disabled|none|skipped_qcom|skipped_not_mtk|detected_no_knob) echo "$action" ;;
        *) echo failed ;;
    esac
}
hwnat_pending() {
    [ -e "$RUN/mtk_hwnat.state" ] || grep -qE '"action":"(detected_no_knob|disabled|already_disabled|failed)"' "$RUN/mtk_hwnat.json" 2>/dev/null
}
hwnat_restore() {
    hwnat_pending || return 0
    [ -f "$HWNAT" ] && HNC_DIR="$HNC_DIR" sh "$HWNAT" restore >/dev/null 2>&1
}

needs_restore() {
    [ -f "$CLSACT_FLAG" ] || [ -e "$IPC_FLAG" ] || [ -L "$IPC_FLAG" ] || [ -e "$QUOTA_STATE" ] || has_orig_tether_backup || hwnat_pending
}

do_restore() {
    local failed=0
    # 各路径分别撤销。失败不影响其他路径，也不丢弃待恢复的标记。
    tether_hal_restore || failed=1
    slowpath_restore_ipc_only "${2:-restore}" || failed=1
    clsact_remove "$1" || failed=1
    hwnat_restore || failed=1
    [ "$failed" = 0 ] || log "offload 恢复未完成，保留原始记录等待重试"
    return "$failed"
}

# 状态与原因必须来自同一次采样，不能拼接上一次落盘结果。旧版探测器可返回纯状态词。
sample_offload() {
    local raw
    state=UNKNOWN
    SAMPLE_AVAILABLE=false
    SAMPLE_REASON=probe_failed
    if [ -n "$CHECK_CMD" ] && [ "${HNC_TEST_MODE:-0}" = 1 ]; then
        # shellcheck disable=SC2086
        raw=$($CHECK_CMD 2>/dev/null) || return 1
    else
        raw=$(HNC_DIR="$HNC_DIR" sh "$HNC_DIR/bin/check_offload.sh" --json 2>/dev/null) || return 1
    fi
    case "$raw" in
        NOMAP|IDLE|CAPABLE|ACTIVE)
            state=$raw; SAMPLE_REASON=legacy_sample
            case "$state" in ACTIVE|IDLE) SAMPLE_AVAILABLE=true ;; esac ;;
        '{"state":"'*)
            state=${raw#*'"state":"'}; state=${state%%'"'*}
            case "$state" in NOMAP|IDLE|CAPABLE|ACTIVE|UNKNOWN) ;; *) state=UNKNOWN; return 1 ;; esac
            case "$raw" in *'"available":true,'*) SAMPLE_AVAILABLE=true ;; esac
            SAMPLE_REASON=${raw#*'"reason_code":"'}; SAMPLE_REASON=${SAMPLE_REASON%%'"'*}
            case "$SAMPLE_REASON" in ''|*[!a-zA-Z0-9_]*) SAMPLE_REASON=probe_failed ;; esac
            if [ "$state" = ACTIVE ] && [ "$SAMPLE_AVAILABLE" != true ]; then state=UNKNOWN; fi ;;
        *) return 1 ;;
    esac
}

tick() {
    local mode ifc="${1:-}" state fb since calm sp="n/a" cl="off" detail policy_on=0 mtk_plat=0 rcode="ok" _co_rc="" _hw_rc=""
    local restore_failed=0 restore_kind=restore idx
    hotspot_iface >/dev/null || true
    if [ -n "$ifc" ]; then
        guard_valid_iface "$ifc" || return 64
        [ "$ifc" = "$HOTSPOT_IFACE" ] || return 75
    else
        ifc=$HOTSPOT_IFACE
    fi
    fb=$(st_get fallback); [ "$fb" = 1 ] || fb=0
    since=$(st_get since); case "$since" in ''|*[!0-9]*) since=0 ;; esac
    calm=$(st_get calm);   case "$calm" in ''|*[!0-9]*) calm=0 ;; esac

    if guard_load_policy; then
        mode=$GUARD_MODE
    elif [ "$(guard_mode)" = off ]; then
        # 即使应用配置不可读，用户明确关闭的指令仍优先归还旧值。
        mode=off
    elif [ -z "$ifc" ] && [ -f "$RUN/hnc_state" ] && [ ! -L "$RUN/hnc_state" ] && grep -qx PENDING "$RUN/hnc_state" 2>/dev/null; then
        # 关热点的归还操作不依赖设备策略可用。
        mode=auto; GUARD_APPS=0; GUARD_QOS=0; GUARD_SECURITY=0
    else
        write_status auto UNKNOWN 0 0 "当前策略不可核验，保留原始记录待重试" n/a off "$ifc" policy_unavailable || return 1
        return 75
    fi

    if [ "$mode" = off ]; then
        detail="已关闭: 不检测、不干预 offload"
        if [ "$fb" = 1 ] || needs_restore; then
            if ! do_restore "$ifc" restore_idle; then
                rcode=restore_failed
                detail="恢复未完成，保留原值待重试"
                restore_failed=1
            fi
        fi
        st_save 0 0 0 || return 1
        write_status off "SKIPPED" 0 0 "$detail" "n/a" "off" "$ifc" "$rcode" || return 1
        GUARD_LAST_MODE=off; GUARD_LAST_FB=$restore_failed
        return 0
    fi

    if [ -z "$ifc" ]; then
        state="NOHOTSPOT"
        restore_kind=restore_idle
    else
        idx=$HOTSPOT_IFINDEX
        sample_offload || true
        _co_rc=$SAMPLE_REASON
        # 采样可能等待数秒，期间关停、暂停或切到其它热点时不能继续对旧接口操作。
        [ ! -e "$DATA_DIR/hnc.paused" ] || return 75
        hotspot_iface >/dev/null || true
        [ "$ifc" = "$HOTSPOT_IFACE" ] && [ "$idx" = "$HOTSPOT_IFINDEX" ] || return 75
    fi

    if [ -n "$ifc" ]; then
        guard_policy_current || return 75
        has_active_policy "$ifc" "$state" && policy_on=1
        if [ "$mode" = auto ] && [ "$state" = UNKNOWN ] && [ "$policy_on" = 1 ]; then
            write_status "$mode" UNKNOWN 0 0 "探测不可用，保留当前状态待重试" n/a off "$ifc" probe_failed || return 1
            GUARD_LAST_FB=1
            return 0
        fi
    fi
    is_mtk_platform && mtk_plat=1
    local want=0 t0_preempt=0
    if [ "$mode" = on ]; then
        [ -n "$ifc" ] && want=1
    else
        if [ "$policy_on" = 1 ] && [ "$state" = ACTIVE ]; then
            want=1
            calm=0
        elif [ "$policy_on" = 1 ] && [ "$state" = CAPABLE ]; then
            # T+0 零延迟压制: 具备 offload 能力且存在激活限速/QoS/应用策略, 不等流量跑起来直接压制!
            want=1
            t0_preempt=1
            calm=0
        elif [ "$mtk_plat" = "1" ] && [ -n "$ifc" ] && [ "$policy_on" = 1 ]; then
            # 显式传入网卡名也必须遵从自动模式的策略判断。
            want=1
            t0_preempt=1
            calm=0
        elif [ "$policy_on" = 1 ] && [ "${HNC_TEST_MODE:-0}" != "1" ] && [ "$state" = IDLE ] && [ -d /sys/fs/bpf/tethering ]; then
            want=1
            t0_preempt=1
            calm=0
        elif [ "$policy_on" = 0 ] && [ -n "$ifc" ]; then
            # 明确没有生效策略时，无需等待探测成功或重新压制三轮，避免离线设备重新触发限速。
            restore_kind=restore_idle
            want=0
        elif [ "$state" = NOHOTSPOT ] && [ -f "$RUN/hnc_state" ] && [ ! -L "$RUN/hnc_state" ] && grep -q '^PENDING$' "$RUN/hnc_state" 2>/dev/null; then
            # 明确收到关热点事件后立即归还原值，接口迁移期间则沿用原有迟滞。
            want=0
        elif [ "$fb" = 1 ]; then
            case "$state" in
                NOHOTSPOT|NOMAP) calm=$((calm + 1)) ;;
                CAPABLE|IDLE|ACTIVE)
                    if [ "$policy_on" = 0 ]; then
                        calm=$((calm + 1))
                    else
                        calm=0
                    fi
                    ;;
                *) calm=0 ;;
            esac
            if [ "$calm" -ge "$RESTORE_AFTER" ]; then
                want=0
            else
                want=1
            fi
        fi
    fi

    if [ "$want" = 1 ] && [ "$state" = NOHOTSPOT ]; then
        st_save "$fb" "$since" "$calm" || return 1
        detail="热点接口暂时消失，等待确认后恢复"
    elif [ "$want" = 1 ]; then
        guard_policy_current && clsact_current "$ifc" "$idx" || return 75
        ipc_marker_valid || return 75
        tether_hal_suppress || TETHER_ERROR=1
        # Settings 可能被系统服务阻塞。之后不能按旧代次继续操作其他组件。
        guard_policy_current && clsact_current "$ifc" "$idx" || return 75
        sp=$(slowpath_disable)
        case "$sp" in ok|empty|accepted) ipc_mark || return 1 ;; esac
        guard_policy_current && clsact_current "$ifc" "$idx" || return 75
        cl=$(clsact_apply "$ifc")
        if [ "$mtk_plat" = 1 ]; then
            guard_policy_current && clsact_current "$ifc" "$idx" || return 75
            HWNAT_ST=$(hwnat_disable)
        else
            HWNAT_ST=skipped_not_mtk
        fi
        # clsact 打标和 Settings 写入不能证明数据已经经过慢路径。
        if [ "$sp" = ok ] || [ "$HWNAT_ST" = disabled ]; then
            if [ "$fb" != 1 ]; then
                since=$(now_s)
            fi
            fb=1
            st_save "$fb" "$since" "$calm" || return 1
            log "fallback ON (mode=$mode offload=$state t0=$t0_preempt iface=$ifc slowpath=$sp clsact=$cl)"
        else
            fb=0; since=0; calm=0
            st_save 0 0 0 || return 1
            log "fallback DEGRADED (mode=$mode offload=$state t0=$t0_preempt iface=$ifc slowpath=$sp clsact=$cl)"
        fi
        case "$sp" in
            ok)          detail="已核验 tether 配额为 0，实际限速需结合命中统计" ;;
            accepted)    detail="hotspotd 已接收请求，配额写入未核验" ;;
            empty)       detail="offload map 暂无条目, 下一轮重试" ;;
            unavailable) detail="hotspotd 未运行或无 hnc_ipc, 无法强制慢路径" ;;
            unsupported) detail="设备不支持 BPF 慢路径压制" ;;
            *)           detail="强制慢路径失败(见 hotspotd 日志)" ;;
        esac
        if [ "$mtk_plat" = "1" ] && [ "$state" = NOMAP ]; then
            if [ "$TETHER_VALUE" = 1 ]; then
                detail="联发科平台未观测到 tether 统计，已读回系统共享加速禁用设置"
            else
                detail="联发科平台未观测到 tether 统计，系统共享加速设置未核验"
            fi
        fi
        [ "$mode" = auto ] && [ "$state" = ACTIVE ] && detail="检测到 tether BPF 流量; $detail"
        [ "$mode" = auto ] && [ "$t0_preempt" = 1 ] && [ "$state" != NOMAP ] && detail="检测到已启用的控制策略; $detail"
        case "$cl" in
            skipped_pref1_mirred) detail="$detail，旧版 mirred 占用优先级 1，跳过 clsact 打标" ;;
            degraded) detail="$detail，仅核验了 clsact 入口，出口统计不可用" ;;
            failed) detail="$detail，clsact 挂钩或映射同步未核验" ;;
        esac
        case "$HWNAT_ST" in
            disabled) detail="$detail，已确认可见 MTK 开关关闭" ;;
            already_disabled) detail="$detail，可见 MTK 开关原本已关闭" ;;
            failed) detail="$detail; MTK 部分开关操作失败" ;;
            detected_no_knob) detail="$detail; 检测到 MTK HWNAT 但无运行期开关" ;;
        esac
    else
        if [ "$fb" = 1 ] || needs_restore; then
            if do_restore "$ifc" "$restore_kind"; then
                log "fallback OFF (offload=$state, calm=$calm)"
            else
                restore_failed=1
            fi
        fi
        fb=0; since=0; calm=0; sp="n/a"; cl="off"
        case "$state" in
            NOHOTSPOT) detail="热点未开启" ;;
            NOMAP)     detail="未观测到 tether 计数，无法确认硬件转发状态" ;;
            IDLE)      detail="offload 未在转发, 无需兜底" ;;
            CAPABLE)   detail="本机具备 offload, 当前无激活策略, 持续监测" ;;
            ACTIVE)    detail="观测到 tether BPF 流量，当前无激活策略" ;;
            *)         detail="状态未知, 持续监测" ;;
        esac
        st_save "$fb" "$since" "$calm" || return 1
    fi

    if [ -r "$RUN/mtk_hwnat.json" ]; then
        _hw_rc=$(grep -oE '"reason_code"[[:space:]]*:[[:space:]]*"[^"]*"' "$RUN/mtk_hwnat.json" 2>/dev/null | head -n1 | sed 's/.*"\([^"]*\)"$/\1/')
    fi
    if [ "$restore_failed" = 1 ]; then
        rcode=restore_failed
        detail="恢复未完成，保留原值待重试"
    elif [ "$TETHER_ERROR" = 1 ]; then
        rcode=tether_setting_failed
        detail="$detail; 系统共享加速开关读写或校验失败"
    elif [ "$state" = UNKNOWN ]; then
        rcode=probe_failed
    elif [ -n "$ifc" ] && is_sta_ap_same_iface "$ifc"; then
        rcode="sta_ap_same_iface"
    elif [ -z "$ifc" ] && [ -n "$SYS_NET_ERR" ]; then
        rcode="$SYS_NET_ERR"
    elif [ "$HWNAT_ST" = failed ]; then
        rcode=${_hw_rc:-hwnat_failed}
        [ "$rcode" != ok ] || rcode=hwnat_failed
    elif [ "$_co_rc" = "permission_denied" ] || { [ "$HWNAT_ST" = "detected_no_knob" ] && [ "$_hw_rc" = "permission_denied" ]; }; then
        rcode="permission_denied"
    elif [ "$HWNAT_ST" = detected_no_knob ]; then
        rcode=node_missing
    elif [ "$want" = 1 ] && [ "$fb" = 0 ] && [ "$sp" != "n/a" ]; then
        rcode="slowpath_$sp"
    elif [ "$state" = "ACTIVE" ] && [ "$want" = "1" ]; then
        rcode="tether_bpf_active"
    elif [ "$HWNAT_ST" = "skipped_not_mtk" ] && [ "$state" = "NOMAP" ]; then
        rcode="unsupported_soc"
    elif [ "$state" = "NOMAP" ] && [ "$mtk_plat" = "0" ] && [ "$want" = "0" ]; then
        rcode=node_missing
    else
        rcode="ok"
    fi

    # 探测后又可能发生接口切换，不能把旧结果标成新接口的状态。
    if [ -n "$ifc" ]; then
        hotspot_iface >/dev/null || return 75
        [ "$HOTSPOT_IFACE" = "$ifc" ] && [ "$HOTSPOT_IFINDEX" = "$idx" ] || return 75
    fi
    write_status "$mode" "$state" "$fb" "$since" "$detail" "$sp" "$cl" "$ifc" "$rcode" || return 1
    GUARD_LAST_MODE=$mode; GUARD_LAST_FB=$fb; GUARD_LAST_STATE=$state
    [ "$restore_failed" = 1 ] && GUARD_LAST_FB=1
    return 0
}

guard_plan_sleep() {
    GUARD_PLAN_TOTAL=$INTERVAL
    GUARD_PLAN_WAKE=""
    [ "$GUARD_LAST_FB" = 1 ] && return 0
    [ "${HNC_FIRST_CLIENT:-0}" = 1 ] && return 0
    [ "$GUARD_LAST_STATE" = ACTIVE ] && return 0
    hnc_act_load "$(now_s)" || return 0
    [ "$ACT_OK" = 1 ] || return 0
    case "$ACT_LEVEL" in
        hotspot_off|no_clients) ;;
        *) return 0 ;;
    esac
    [ "$IDLE_INTERVAL" -gt "$INTERVAL" ] 2>/dev/null || return 0
    GUARD_PLAN_TOTAL=$IDLE_INTERVAL
    if [ "$ACT_LEVEL" = hotspot_off ] && [ "$GUARD_LAST_MODE" = on ]; then
        GUARD_PLAN_WAKE=hotspot
    else
        GUARD_PLAN_WAKE=clients
    fi
}

clsact_repair() {
    local ifc="$1" r
    clsact_wanted "$ifc" || { echo not_wanted; return 3; }
    r=$(clsact_apply "$ifc" repair)
    echo "$r"
    case "$r" in
        ok) return 0 ;;
        installed) log "clsact repaired on $ifc"; return 0 ;;
        degraded) log "clsact egress degraded on $ifc"; return 8 ;;
        *) log "ERROR: clsact repair on $ifc: $r"; return 1 ;;
    esac
}

OG_LOCK="$RUN/offload_guard.lock"
_OG_LOCK_REENTRANT=0
og_lock() {
    if [ "${HNC_OFFLOAD_GUARD_LOCK_HELD:-}" = "$$" ] && [ "$(cat "$OG_LOCK/pid" 2>/dev/null)" = "$$" ]; then
        _OG_LOCK_REENTRANT=1
        return 0
    fi
    mkdir -p "$RUN" 2>/dev/null
    local _n=0 _max_ticks="${1:-150}" _lp _now _mtime _grave
    if [ "${HNC_TEST_MODE:-0}" = 1 ] && [ -n "$HNC_GUARD_LOCK_TICKS" ]; then _max_ticks=$HNC_GUARD_LOCK_TICKS; fi
    while ! mkdir "$OG_LOCK" 2>/dev/null; do
        _lp=$(cat "$OG_LOCK/pid" 2>/dev/null)
        case "$_lp" in ''|0*|*[!0-9]*|??????????*) _lp="" ;; esac
        _now=$(now_s)
        if [ -n "$_lp" ] && [ ! -d "/proc/$_lp" ] && ! kill -0 "$_lp" 2>/dev/null &&
           [ "$(cat "$OG_LOCK/pid" 2>/dev/null)" = "$_lp" ]; then
            _grave="${OG_LOCK}.stale.$$.$_now"
            if mv "$OG_LOCK" "$_grave" 2>/dev/null; then
                rm -rf "$_grave" 2>/dev/null
                continue
            fi
        elif [ -z "$_lp" ]; then
            _mtime=$(stat -c %Y "$OG_LOCK" 2>/dev/null) || _mtime=0
            if [ "$_mtime" -gt 0 ] && [ $((_now - _mtime)) -ge 5 ]; then
                _grave="${OG_LOCK}.stale.$$.$_now"
                if mv "$OG_LOCK" "$_grave" 2>/dev/null; then
                    rm -rf "$_grave" 2>/dev/null
                    continue
                fi
            fi
        fi
        # 活进程可能正在等待 ipc 或内核，不因锁年龄到期抢锁。
        if usleep 100000 2>/dev/null || sleep 0.1 2>/dev/null; then
            _n=$((_n + 1))
        else
            sleep 1
            _n=$((_n + 10))
        fi
        [ "$_n" -ge "$_max_ticks" ] && return 1
    done
    echo "$$" > "$OG_LOCK/pid" 2>/dev/null || { rmdir "$OG_LOCK" 2>/dev/null; return 1; }
    now_s > "$OG_LOCK/ts" 2>/dev/null
    export HNC_OFFLOAD_GUARD_LOCK_HELD="$$"
    return 0
}

og_unlock() {
    if [ "${_OG_LOCK_REENTRANT:-0}" = "1" ]; then
        _OG_LOCK_REENTRANT=0
        return 0
    fi
    if [ "$(cat "$OG_LOCK/pid" 2>/dev/null)" = "$$" ]; then
        rm -rf "$OG_LOCK" 2>/dev/null
        unset HNC_OFFLOAD_GUARD_LOCK_HELD
    fi
}

case "${1:-}" in
    restore_tether)
        # 卸载恰逢系统设置服务尚未就绪时，仅重试当时未归还的三态开关。
        # 旧任务不能覆盖重装后的新代策略，也不能在此操作 IPC、BPF 或接口。
        [ "$#" = 2 ] && [ -n "$2" ] || exit 2
        [ "${HNC_TEST_MODE:-}" != 1 ] || [ -n "${HNC_SETTINGS_BIN:-}" ] || exit 74
        [ ! -L "$OG_LOCK" ] && [ ! -L "$OG_LOCK/pid" ] &&
            { [ ! -e "$OG_LOCK/pid" ] || [ -f "$OG_LOCK/pid" ]; } || exit 74
        og_lock 20 || exit 75
        trap 'og_unlock' EXIT
        trap 'exit 1' HUP INT TERM
        [ ! -L "$DATA_DIR/hnc.paused" ] && [ -f "$DATA_DIR/hnc.paused" ] || exit 74
        for _rt_path in "$ORIG_TETHER_DATA" "$ORIG_TETHER_FILE" "$SUPPRESSED_FLAG_DATA"; do
            [ ! -L "$_rt_path" ] && { [ ! -e "$_rt_path" ] || [ -f "$_rt_path" ]; } || exit 74
        done
        for _rt_role in httpd watchdog service sentinel hotspotd dpid; do
            [ ! -e "$RUN/$_rt_role.pid" ] || exit 74
        done
        _rt_file="$ORIG_TETHER_DATA"
        [ -f "$_rt_file" ] || _rt_file="$ORIG_TETHER_FILE"
        [ -f "$_rt_file" ] && _rt_id=$(stat -c '%d:%i:%s:%Y:%Z' "$_rt_file" 2>/dev/null) &&
            _rt_value=$(strip_ws < "$_rt_file") && [ "$_rt_id:$_rt_value" = "$2" ] || exit 74
        tether_hal_restore || exit 1
        if has_orig_tether_backup; then exit 1; fi
        echo HNC_TETHER=verified
        ;;
    plan)
        if ! og_lock; then
            log "WARN: offload_guard.lock busy on plan"
            echo "$INTERVAL none"
            exit 0
        fi
        trap 'og_unlock' EXIT
        trap 'og_unlock; trap - EXIT; exit 143' TERM
        trap 'og_unlock; trap - EXIT; exit 130' INT
        [ -e "$DATA_DIR/hnc.paused" ] && { echo "$IDLE_INTERVAL none"; exit 0; }
        tick || { echo "$INTERVAL none"; exit 1; }
        guard_plan_sleep
        echo "$GUARD_PLAN_TOTAL ${GUARD_PLAN_WAKE:-none}"
        ;;
    apply)
        if ! og_lock; then
            log "WARN: offload_guard.lock busy on apply"
            exit 12
        fi
        trap 'og_unlock' EXIT
        trap 'og_unlock; trap - EXIT; exit 143' TERM
        trap 'og_unlock; trap - EXIT; exit 130' INT
        [ -e "$DATA_DIR/hnc.paused" ] && exit 1
        tick "${2:-}" || exit $?
        cat "$STATUS" 2>/dev/null
        ;;
    restore|restore_stop)
        if ! og_lock 200; then
            log "ERROR: offload_guard.lock busy on restore"
            exit 1
        fi
        trap 'og_unlock' EXIT
        trap 'og_unlock; trap - EXIT; exit 143' TERM
        trap 'og_unlock; trap - EXIT; exit 130' INT
        _rifc=$(hotspot_iface) || _rifc=""
        if ! do_restore "$_rifc" "$1"; then
            # 保存实际失败项，避免下一轮把部分失败误判成已全部恢复。
            write_status "$(guard_mode)" UNKNOWN 0 0 "恢复未完成，保留原值待重试" n/a off "$_rifc" restore_failed
            exit 1
        fi
        st_save 0 0 0 || exit 1
        rm -f "$STATUS" 2>/dev/null
        ;;
    mode)
        guard_mode
        ;;
    clsact_wanted)
        clsact_wanted "${2:-$(hotspot_iface)}"
        exit $?
        ;;
    clsact_verify)
        [ "$#" = 2 ] && clsact_verify "$2"
        exit $?
        ;;
    clsact_repair)
        if ! og_lock; then
            log "WARN: offload_guard.lock busy on clsact_repair"
            echo busy
            exit 1
        fi
        trap 'og_unlock' EXIT
        trap 'og_unlock; trap - EXIT; exit 143' TERM
        trap 'og_unlock; trap - EXIT; exit 130' INT
        [ -e "$DATA_DIR/hnc.paused" ] && exit 1
        clsact_repair "${2:-$(hotspot_iface)}"
        exit $?
        ;;
    *)
        echo "usage: $0 plan|apply|restore|restore_stop|mode|clsact_wanted [iface]|clsact_repair [iface]|clsact_verify iface" >&2
        exit 4
        ;;
esac
exit 0
