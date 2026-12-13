#!/system/bin/sh
# stats_sample.sh — HNC v3.9.1 周期采样器
#
# 每 5 min 从 iptables HNC_STATS 读累计字节,按 MAC 聚合后 append 到
# data/stats_raw.jsonl。Go 看门狗 bin/hnc_watchdog 按 duties.go statsSampleDue 节拍调用。
#
# 输出格式(单行 JSON,每行一条):
#   {"ts":<unix>,"mac":"aa:..","rx":<cum_bytes>,"tx":<cum_bytes>}
#
# 注意这里存的是**累计字节数**而非 delta,因为:
#   - 跨重启 / cleanup 归零导致的跳变,在 rollup 时用 max(0, cur-prev) 处理
#   - 累计值原子可读,delta 需要两次采样才有意义,进程崩溃后丢第一个样不易补
#
# rollup 时才把累计转成日聚合。见 stats_rollup.sh。

HNC_DIR=${HNC_DIR:-${HNC:-/data/local/hnc}}

_he_loaded=0
for _he in "${MODDIR:-}/bin/hnc_env.sh" "$HNC_DIR/bin/hnc_env.sh" "${0%/*}/hnc_env.sh"; do
    case "$_he" in /bin/hnc_env.sh) continue ;; esac
    if [ -f "$_he" ]; then . "$_he"; _he_loaded=1; break; fi
done
if [ "$_he_loaded" = "0" ] && [ -z "${HNC_SKIP_PATH_HARDENING:-}" ] && [ -z "${HNC_TEST_MODE:-}" ]; then
    export PATH="/system/bin:/system/xbin:/vendor/bin:/apex/com.android.runtime/bin:${PATH:-}:/data/adb/ksu/bin:/data/adb/ap/bin:/data/adb/magisk:/data/local/hnc/bin"
fi
unset _he _he_loaded

RAW_FILE="$HNC_DIR/data/stats_raw.jsonl"
DEVICES_FLAT="$HNC_DIR/run/devices.flat"
DEVICES_FILE="$HNC_DIR/data/devices.json"
LOG="$HNC_DIR/logs/stats.log"
IPT_MGR="$HNC_DIR/bin/iptables_manager.sh"

# 可通过环境变量覆盖用于测试（直接执行，不使用 eval）
STATS_ALL_CMD=${STATS_ALL_CMD:-""}

_run_stats_all() {
  if [ -n "$STATS_ALL_CMD" ]; then
    # shellcheck disable=SC2086
    $STATS_ALL_CMD
  else
    sh "$IPT_MGR" stats_all
  fi
}

log() {
    [ -d "$HNC_DIR/logs" ] && [ ! -L "$HNC_DIR/logs" ] && _stats_file "$LOG" || return 0
    echo "[$(date '+%Y-%m-%d %H:%M:%S')] [STATS] $*" >> "$LOG" 2>/dev/null || true
}

_stats_companion="${0%/*}/stats_rollup.sh"
[ -f "$_stats_companion" ] || _stats_companion="$HNC_DIR/bin/stats_rollup.sh"
[ -f "$_stats_companion" ] && [ ! -L "$_stats_companion" ] || exit 1
_stats_load_only=$$
. "$_stats_companion" || exit 1
unset _stats_load_only
_sr_dir=
_sr_fd=0
MARKER="$HNC_DIR/run/stats_last_date"
MAP_TMP=
MARKER_TMP=
_sample_cleanup() {
    [ -z "$MAP_TMP" ] || rm -f "$MAP_TMP"
    [ -z "$MARKER_TMP" ] || rm -f "$MARKER_TMP"
    _stats_unlock
}
trap _sample_cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' HUP TERM
_stats_prepare && _stats_file "$MARKER" 32 && _stats_file "$DEVICES_FLAT" 4194304 &&
    _stats_file "$HNC_DIR/run/clock.stats_sample" 64 &&
    _stats_file "$HNC_DIR/data/clock_hwm.tmp.$$" 32 || exit 1
_stats_lock || exit 11
_stats_history_ok || exit 1

# ═══════════════════════════════════════════════════════════════
# 0a. 时钟可信闸门前置(不可信时严禁写采样或写 stats_last_date, 保 test_hnc_clock.sh:67)
# ═══════════════════════════════════════════════════════════════
ts=""
CLOCK_JUMPED=""
if [ -f "$HNC_DIR/bin/hnc_clock.sh" ]; then
    . "$HNC_DIR/bin/hnc_clock.sh"
    ts=$(hnc_clock_now)
    [ -z "$ts" ] && { log "WARN: date +%s failed"; exit 1; }
    if ! hnc_clock_sane "$ts"; then
        log "WARN: clock not trustworthy (ts=$ts high_water=$(hnc_clock_hwm)), sample skipped"
        exit 0
    fi
    if _jd=$(hnc_clock_jump stats_sample "$ts"); then
        CLOCK_JUMPED=$_jd
        log "clock jumped ${_jd}s vs uptime since last sample"
    fi
    hnc_clock_note "$ts"
else
    ts=$(date +%s 2>/dev/null)
    [ -z "$ts" ] && { log "WARN: date +%s failed"; exit 1; }
fi

# 重启会清空 run 下的日期标记，但 data 内仍可能有昨日样本。
# 已经提交的日表不能用裁剪过的原始数据重新计算。
_previous_stats_day() {
    local end day start daily="$HNC_DIR/data/stats_daily.jsonl" rc
    end=$(date -d "$1 00:00:00" +%s 2>/dev/null) || end=$(ymd_to_start_epoch_posix "$1") || return 1
    day=$(date -d "@$((end-1))" +%Y-%m-%d 2>/dev/null) || day=$(epoch_to_ymd_posix "$((end-1))") || return 1
    if [ -s "$daily" ]; then
        rc=0
        grep -Eq "\"date\"[[:space:]]*:[[:space:]]*\"$day\"" "$daily" || rc=$?
        [ "$rc" != 0 ] || return 0
        [ "$rc" = 1 ] || return 1
    fi
    start=$(date -d "$day 00:00:00" +%s 2>/dev/null) || start=$(ymd_to_start_epoch_posix "$day") || return 1
    LC_ALL=C awk -v first="$start" -v end="$end" -v day="$day" '
        length($0)>=65536 { exit 1 }
        match($0, /"ts"[[:space:]]*:[[:space:]]*[0-9]+/) {
            t=substr($0,RSTART,RLENGTH); sub(/.*:[[:space:]]*/,"",t)
            if (t+0>=first && t+0<end) { print day; exit }
        }' "$RAW_FILE"
}

# 仅在可信的首次落盘或上一日归档成功后原子推进标记。
_stats_commit_date() {
    _stats_owned && _stats_file "$MARKER" 32 &&
        MARKER_TMP=$(mktemp "$MARKER.tmp.XXXXXX") &&
        printf '%s\n' "$1" > "$MARKER_TMP" &&
        mv -f "$MARKER_TMP" "$MARKER" || return 1
    MARKER_TMP=
}

_check_daily_rollup() {
    local today last_date="" current="" marker_value
    first_sample_date=
    today=$(date -d "@$ts" +%Y-%m-%d 2>/dev/null) || today=$(date +%Y-%m-%d) || return 1
    [ -n "$today" ] && _stats_owned && _stats_file "$MARKER" 32 || return 1
    if [ -f "$MARKER" ]; then last_date=$(cat "$MARKER") || return 1; fi
    marker_value=$last_date
    if [ -z "$last_date" ] && [ -s "$RAW_FILE" ]; then
        last_date=$(_previous_stats_day "$today") || return 1
    fi
    if [ -n "$last_date" ]; then
        [ "$today" != "$last_date" ] || return 0
        [ -z "$CLOCK_JUMPED" ] || log "date change coincides with a clock jump (${CLOCK_JUMPED}s)"
        log "date changed: $last_date -> $today, triggering rollup"
        # 归档器独立取锁。返回后复查上次日期，避免覆盖另一个成功发布的新标记。
        _stats_unlock || return 1
        if ! sh "$HNC_DIR/bin/stats_rollup.sh" "$last_date" >> "$LOG" 2>&1; then
            log "ERROR: rollup failed, keeping stats_last_date=$last_date for retry"
            return 1
        fi
        _stats_lock && _stats_file "$MARKER" 32 || return 1
        if [ -f "$MARKER" ]; then current=$(cat "$MARKER") || return 1; fi
        [ "$current" != "$today" ] || return 0
        [ "$current" = "$marker_value" ] || return 1
        _stats_commit_date "$today" || return 1
    else
        first_sample_date=$today
    fi
}

# ═══════════════════════════════════════════════════════════════
# 0b. 对齐 HNC_STATS 的 per-IP 计数规则(rc46)
# ═══════════════════════════════════════════════════════════════
if [ -z "$HNC_TEST_MODE" ] && [ -x "$IPT_MGR" ]; then
    # 外部工具可能启动独立的超时监视器，原始采样锁只由写入器持有。
    sh "$IPT_MGR" ensure_stats_online 8>&- >/dev/null 2>&1 || { log "ERROR: stats rules unavailable"; exit 1; }
fi

# ═══════════════════════════════════════════════════════════════
# 1. 从 iptables 拿当前累计 stats(IP -> rx,tx)
# ═══════════════════════════════════════════════════════════════
_stats_map_version() {
    local f
    for f in "$DEVICES_FILE" "$DEVICES_FLAT"; do
        _stats_file "$f" 4194304 || return 1
        if [ -f "$f" ]; then stat -c '%d:%i:%s:%Y' "$f" || return 1; else echo -; fi
    done
}
map_version=$(_stats_map_version) || exit 1
stats_out=$(exec 8>&-; _run_stats_all 2>/dev/null) || { log "ERROR: stats_all failed"; exit 1; }
if [ -z "$stats_out" ]; then
    _check_daily_rollup || exit 1
    exit 0
fi

# ═══════════════════════════════════════════════════════════════
# 2. 按同一批设备快照核对归属。JSON 已有时，旧 flat 不得重新启用离线设备
#    或把 IP 让给不同 MAC/接口。只有 flat 的旧版仍允许同一 MAC 使用多个地址。
MAP_TMP=$(mktemp "$HNC_DIR/run/.stats-map.XXXXXX") || exit 1
has_json=0
if [ -f "$DEVICES_FILE" ]; then
    _stats_devices map "$DEVICES_FILE" "" "$ts" > "$MAP_TMP" || exit 1
    has_json=1
fi
if [ -s "$DEVICES_FLAT" ]; then
    awk -F'[ \t|]+' '
        !/^[[:space:]]*(#|$)/ {
            mac = ""; ip = ""
            for (i = 1; i <= NF; i++) {
                tok = tolower($i)
                if (mac == "" && tok ~ /^([0-9a-f]{2}:){5}[0-9a-f]{2}$/) mac = tok
                else if (ip == "" && tok ~ /^([0-9]{1,3}\.){3}[0-9]{1,3}$/) ip = tok
            }
            if (ip == "" || mac == "") exit 1
            print "flat",ip,mac,(NF==3 && $3!="" ? $3 : "-")
        }
    ' "$DEVICES_FLAT" >> "$MAP_TMP" || exit 1
fi

# 3. 按 MAC 聚合(同一 MAC 多个 IP 的字节相加)。任一行残缺时拒绝整批，
#    真实的 0 计数仍按原格式记录。
aggregated=$(printf '%s\n' "$stats_out" | awk -v mapfile="$MAP_TMP" -v ts="$ts" -v has_json="$has_json" "$_stats_counts"'
BEGIN {
    while ((r = getline line < mapfile) > 0) {
        if (split(line, a, " ") != 4) exit 1
        ip=a[2]
        if (has_json && a[1]=="flat" && !(ip in ip2mac)) exit 1
        if (ip in ip2mac && ip2mac[ip]!=a[3]) exit 1
        if (a[4]!="-") {
            if (ip in on_iface && on_iface[ip]!=a[4]) exit 1
            on_iface[ip]=a[4]
        }
        ip2mac[ip]=a[3]
    }
    close(mapfile)
    if (r < 0) exit 1
}
!NF {next}
{
    if (NF != 3 || $2 !~ /^[0-9]+$/ || $3 !~ /^[0-9]+$/ || split($1, part, /[.]/)!=4) exit 1
    for (j=1;j<=4;j++) if (part[j] !~ /^[0-9]+$/ || part[j]+0>255) exit 1
    a_rx = count_text($2)
    a_tx = count_text($3)
    mac = ip2mac[$1]
    if (mac == "") next
    rx[mac] = count_calc(rx[mac], a_rx, 1)
    tx[mac] = count_calc(tx[mac], a_tx, 1)
}
END {
    for (mac in rx) {
        printf "{\"ts\":%.0f,\"mac\":\"%s\",\"rx\":%s,\"tx\":%s}\n", ts + 0, mac, rx[mac], tx[mac]
    }
}
') || { log "ERROR: incomplete counters or ambiguous client mapping"; exit 1; }

# 只在到期时归档。先提交旧日，失败则保留原件，下一轮继续；普通采样
# 无须扫描历史。归档中会临时释放写锁，追加前须再核对设备和文件。
_check_daily_rollup || exit 1
map_after=$(_stats_map_version) && [ "$map_version" = "$map_after" ] || {
    log "WARN: client snapshot changed during collection"
    exit 1
}
[ -n "$aggregated" ] || exit 0

# 保留中断写入的末行原文，并让下一条记录从独立行开始。取末字节时
# 复用映射暂存文件。采样行均为 ASCII，字符串长度就是写入字节数。
_stats_owned && _stats_file "$RAW_FILE" "$_stats_raw_limit" || exit 1
bytes=0
separator=
if [ -s "$RAW_FILE" ]; then
    bytes=$(stat -c %s "$RAW_FILE") || exit 1
    tail -c 1 "$RAW_FILE" > "$MAP_TMP" && [ -s "$MAP_TMP" ] || exit 1
    if ! IFS= read -r _last < "$MAP_TMP"; then
        separator='
'
    fi
fi
if [ "$((bytes + ${#separator} + ${#aggregated} + 1))" -gt "$_stats_raw_limit" ]; then
    log "ERROR: stats_raw.jsonl 追加后会超过 32 MiB，已保留原件。请备份并检查归档记录和保留期"
    exit 1
fi
if ! _stats_owned || ! _stats_file "$RAW_FILE" || ! printf '%s%s\n' "$separator" "$aggregated" >> "$RAW_FILE"; then
    log "ERROR: cannot append stats_raw.jsonl"
    exit 1
fi

# 设备数量(调试用,不常写日志避免 log 涨)
lines=$(echo "$aggregated" | wc -l)
# 每 12 轮(= 1 小时)写一次心跳日志
hour=$(( (ts / 300) % 12 ))
if [ "$hour" = "0" ]; then
    log "sampled $lines device(s) at $(date '+%H:%M')"
fi

if [ -n "$first_sample_date" ]; then _stats_commit_date "$first_sample_date" || exit 1; fi
exit 0
