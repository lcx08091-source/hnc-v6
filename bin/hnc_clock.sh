#!/system/bin/sh
# hnc_clock.sh — v5.20 共享时钟健壮性 helper(shell 侧; Go 侧见 daemon/hnc_httpd/clock_guard.go)
#
# Android 可能在 NTP 同步前就跑起服务(时钟停在 1970/2000, 或 RTC 过期停在几天前),
# 运行中也可能被 NTP/用户改时间。按日期命名/按日期归档的写入器(stats_sample 的
# 采样 ts 与跨日 rollup、stats_rollup 的保留期清理与 .backup-YYYYMMDD、
# cleanup_stale_rules 的 TTL 判定、watchdog 的 online_hours 日字段、开机备份)
# 在时钟不可信时应跳过, 否则会写出 1970 的日期、或被跑到未来的时钟把历史/规则当过期删掉。
#
# 规则与 httpd 一致:
#   可信 = 时间戳在 MIN_TS 与 MAX_TS 之间（含端点），且不早于高水位减 600 秒
#   高水位 = 各写入器在时钟可信时记下的最晚时间(单行 unix 秒; Go/shell 共用)
#   跳变 = 相邻两次调用之间 墙钟间隔 与 /proc/uptime 间隔 相差 > 600s
#
# 用法(source 后调用函数, 或直接当命令):
#   . "$HNC_DIR/bin/hnc_clock.sh"
#   hnc_clock_sane [now]        → rc 0 可信 / 1 不可信
#   hnc_clock_note [now]        → 每 300 秒最多推进一次，1 表示不可信，2 表示写入或加锁失败
#   hnc_clock_jump <name> [now] → rc 0 = 刚发生跳变(stdout 输出偏差秒数) / 1 = 无跳变;
#                                  状态记在 run/clock.<name>，参数或读写错误返回 2
#   sh hnc_clock.sh sane|note|jump <name>|status
# 测试注入: HNC_CLOCK_NOW(墙钟秒)、HNC_CLOCK_UPTIME(单调秒)

HNC_CLOCK_MIN_TS=1735689600   # 2025-01-01T00:00:00Z
HNC_CLOCK_MAX_TS=2145916800   # 2038-01-01T00:00:00Z (上界防未来跳变毒化 clock_hwm)
HNC_CLOCK_TOLERANCE=600       # 允许落后高水位的秒数(小幅 NTP 回拨)
HNC_CLOCK_JUMP=600            # 跳变阈值
HNC_CLOCK_PERSIST_EVERY=300   # 高水位落盘节流

hnc_clock_now() {
    if [ -n "${HNC_CLOCK_NOW:-}" ]; then printf '%s\n' "$HNC_CLOCK_NOW"; return; fi
    date +%s 2>/dev/null
}

hnc_clock_uptime() {
    if [ -n "${HNC_CLOCK_UPTIME:-}" ]; then printf '%s\n' "$HNC_CLOCK_UPTIME"; return; fi
    local up _r
    read -r up _r < /proc/uptime 2>/dev/null && [ -n "$up" ] || return 1
    printf '%s\n' "${up%%.*}"
}

# mksh 的整数比较和算术都可能按 32 位回绕。先按十进制字符串筛选，
# 确认不超过 2145999999 后才能交给整数运算。拒绝八进制及表达式。
_hnc_clock_seconds() {
    case "$1" in
        ''|*[!0-9]*|0?*|???????????*) return 1 ;;
        ??????????) case "$1" in
            1*|20*|21[0-3]*|214[0-5]*) [ "$1" -le "$HNC_CLOCK_MAX_TS" ] ;;
            *) return 1 ;;
        esac ;;
        *) return 0 ;;
    esac
}
_hnc_clock_wall() {
    _hnc_clock_seconds "$1" && [ "$1" -ge "$HNC_CLOCK_MIN_TS" ]
}

_hnc_clock_dir_ok() {
    local path
    for path in "${HNC_DIR:-/data/local/hnc}" "$1"; do
        [ ! -L "$path" ] && { [ ! -e "$path" ] || { [ -d "$path" ] && [ -x "$path" ]; }; } || return 1
    done
}
_hnc_clock_regular() {
    [ ! -L "$1" ] && { [ ! -e "$1" ] || { [ -f "$1" ] && [ -r "$1" ]; }; }
}

# 只读已打开文件中的一行。按字节核对可选的末尾换行，拒绝多行或内嵌 NUL。
_hnc_clock_line() {
    local LC_ALL=C size line='' lf=0
    size=$(stat -Lc '%h:%s' /proc/self/fd/0 2>/dev/null) || return 1
    case "$size" in 1:0) return 3 ;; 1:[1-9]|1:[1-5][0-9]|1:6[0-4]) ;; *) return 1 ;; esac
    IFS= read -r line && lf=1
    [ "$((${#line} + lf))" -eq "${size#1:}" ] || return 3
    printf '%s\n' "$line"
}

hnc_clock_hwm() {
    local LC_ALL=C dir="${HNC_DIR:-/data/local/hnc}/data" f v
    f="$dir/clock_hwm"
    _hnc_clock_dir_ok "$dir" && _hnc_clock_regular "$f" || return 1
    if [ ! -e "$f" ]; then echo 0; return; fi
    v=$(_hnc_clock_line < "$f") || return 1
    v=${v#"${v%%[![:space:]]*}"}
    v=${v%"${v##*[![:space:]]}"}
    [ -n "$v" ] || return 1
    v=${v#"${v%%[!0]*}"}
    v=${v:-0}
    _hnc_clock_seconds "$v" && printf '%s\n' "$v"
}

hnc_clock_sane() {
    local now="${1:-}" hwm
    [ -n "$now" ] || now=$(hnc_clock_now) || return 1
    _hnc_clock_wall "$now" && hwm=$(hnc_clock_hwm) &&
        [ "$now" -ge "$((hwm - HNC_CLOCK_TOLERANCE))" ]
}

# 与 HTTP 服务在 data 目录上互斥。只在到达落盘间隔后尝试加锁，
# 加锁后重读，避免覆盖刚由其他写入器推进的高水位。
_hnc_clock_publish() {
    local hwm
    flock -n -x 9 9>&9 || return 2
    [ /proc/self/fd/9 -ef "$1" ] && hwm=$(hnc_clock_hwm) || return 2
    [ "$2" -ge "$((hwm - HNC_CLOCK_TOLERANCE))" ] || return 1
    [ "$2" -ge "$((hwm + HNC_CLOCK_PERSIST_EVERY))" ] || return 0
    mv -f "$3" "$1/clock_hwm" && [ ! -e "$3" ] &&
        hwm=$(hnc_clock_hwm) && [ "$hwm" = "$2" ] || return 2
}

hnc_clock_note() {
    local now="${1:-}" dir="${HNC_DIR:-/data/local/hnc}/data" hwm tmp rc=2
    [ -n "$now" ] || now=$(hnc_clock_now) || return 1
    _hnc_clock_wall "$now" && hwm=$(hnc_clock_hwm) || return 1
    [ "$now" -ge "$((hwm - HNC_CLOCK_TOLERANCE))" ] || return 1
    [ "$now" -ge "$((hwm + HNC_CLOCK_PERSIST_EVERY))" ] || return 0
    # 缺少 flock 时交给 HTTP 服务推进，不能无锁覆盖。
    command -v flock >/dev/null 2>&1 || return 2
    [ -d "$dir" ] || mkdir -p "$dir" || return 2
    tmp=$(mktemp "$dir/clock_hwm.tmp.XXXXXX") || return 2
    if printf '%s\n' "$now" > "$tmp"; then
        if _hnc_clock_publish "$dir" "$now" "$tmp" 9< "$dir"; then rc=0; else rc=$?; fi
    fi
    [ ! -e "$tmp" ] || rm -f "$tmp" || return 2
    return "$rc"
}

hnc_clock_jump() {
    local name="${1:-}" now="${2:-}" up dir="${HNC_DIR:-/data/local/hnc}/run" st tmp old='' pw pu d
    case "$name" in ''|*[!a-zA-Z0-9_.-]*) return 2 ;; esac
    [ "${#name}" -le 64 ] && _hnc_clock_dir_ok "$dir" || return 2
    [ -n "$now" ] || now=$(hnc_clock_now) || return 2
    _hnc_clock_wall "$now" && up=$(hnc_clock_uptime) &&
        _hnc_clock_seconds "$up" && [ "$up" -le "$now" ] || return 2
    st="$dir/clock.$name"
    _hnc_clock_regular "$st" || return 2
    if [ -e "$st" ]; then
        # 旧跳变基准为空或损坏时可以重建，高水位则只由 HTTP 服务修复。
        old=$(_hnc_clock_line < "$st") || { [ "$?" = 3 ] || return 2; old=''; }
    fi
    [ -d "$dir" ] || mkdir -p "$dir" || return 2
    tmp=$(mktemp "$st.tmp.XXXXXX") || return 2
    if ! { printf '%s %s\n' "$now" "$up" > "$tmp" && _hnc_clock_regular "$st" &&
        mv -f "$tmp" "$st" && [ ! -e "$tmp" ] && _hnc_clock_regular "$st" &&
        [ "$(_hnc_clock_line < "$st")" = "$now $up" ]; }; then
        rm -f "$tmp"
        return 2
    fi
    # 首次采样、旧基准非法或 uptime 回退时，只保留本次基准。
    pw=${old%% *}; pu=${old#* }
    [ "$old" = "$pw $pu" ] && _hnc_clock_wall "$pw" && _hnc_clock_seconds "$pu" &&
        [ "$pu" -le "$pw" ] && [ "$up" -ge "$pu" ] || return 1
    # 两个括号内的值均为 [0, MAX_TS]，做差时也不会越过有符号 32 位范围。
    d=$(((now - up) - (pw - pu)))
    if [ "$d" -gt "$HNC_CLOCK_JUMP" ] || [ "$d" -lt "$((0 - HNC_CLOCK_JUMP))" ]; then
        printf '%s\n' "$d" || return 2
        return 0
    fi
    return 1
}

# 直接执行时的 CLI(被 source 时 $0 不是本文件, 不触发)
case "${0##*/}" in
    hnc_clock.sh)
        case "${1:-}" in
            sane)   hnc_clock_sane "${2:-}"; exit $? ;;
            note)   hnc_clock_note "${2:-}"; exit $? ;;
            jump)   hnc_clock_jump "${2:-}" "${3:-}"; exit $? ;;
            status)
                now=$(hnc_clock_now) || exit 2
                hwm=$(hnc_clock_hwm) || hwm=invalid
                s=0
                if _hnc_clock_wall "$now" && [ "$hwm" != invalid ] &&
                    [ "$now" -ge "$((hwm - HNC_CLOCK_TOLERANCE))" ]; then s=1; fi
                echo "now=$now sane=$s high_water=$hwm min_ts=$HNC_CLOCK_MIN_TS"
                exit 0 ;;
            *) echo "Usage: $0 {sane [now]|note [now]|jump <name> [now]|status}" >&2; exit 2 ;;
        esac ;;
esac
