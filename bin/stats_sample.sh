#!/system/bin/sh
# stats_sample.sh — HNC v3.9.1 周期采样器
#
# 每 5 min 从 iptables HNC_STATS 读累计字节,按 MAC 聚合后 append 到
# data/stats_raw.jsonl。Go 看门狗 bin/hnc_watchdog 按 duties.go statsSampleDue 节拍调用。
#
# 输出格式(单行 JSON,每行一条):
#   {"ts":<unix>,"counter_source":"IPv4@接口@代次","mac":"aa:..","rx":<cum_bytes>,"tx":<cum_bytes>}
# 可选 stats_families、stats_carry 四列依次为 IPv4 收发、IPv6 收发。
# 旧版多地址按字典序排列，以 ! 分隔；缺少接口或代次用 - 占位。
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
    sh "$IPT_MGR" stats_all families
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
_stats_prepare && _stats_file "$MARKER" 32 && _stats_file "$MARKER.start" 32 &&
    _stats_file "$DEVICES_FLAT" 4194304 &&
    _stats_file "$HNC_DIR/run/clock.stats_sample" 64 || exit 1
_stats_lock || exit 11
_stats_history_ok || exit 1

# ═══════════════════════════════════════════════════════════════
# 0a. 时钟可信闸门前置(不可信时严禁写采样或写 stats_last_date, 保 test_hnc_clock.sh:67)
# ═══════════════════════════════════════════════════════════════
_stats_load_clock || { log "ERROR: 请检查 bin/hnc_clock.sh，未采样或归档"; exit 1; }
ts=$(hnc_clock_now) && [ -n "$ts" ] || { log "WARN: date +%s failed"; exit 1; }
if ! hnc_clock_sane "$ts"; then
    [ -z "${_hc_forward_pending:-}" ] || log "clock jumped ${_hc_forward_pending}s vs uptime, waiting for date confirmation"
    log "WARN: clock not trustworthy (ts=$ts high_water=$(hnc_clock_hwm)), sample skipped"
    exit 0
fi
# 同日回拨可通过公共时钟校验。前调后时钟助手还可能保留更早的对时记录，
# 因此以已落盘样本为准。只读末尾一个行上限，兼容中断后没有换行的残行。
_stats_check_order() {
    previous_ts=
    [ -s "$RAW_FILE" ] || return 0
    tail -c 65536 "$RAW_FILE" > "$MAP_TMP" || return 1
    previous_ts=$(LC_ALL=C awk -F '[:,]' '
        length($2)==10 && /^[{]"ts":[0-9]+,"(counter_source|mac)":"/ && /[}]$/ && $2+0>last+0 { last=$2 }
        END { if (last) print last }' "$MAP_TMP") || return 1
    if _hnc_clock_wall "$previous_ts" && [ "$ts" -lt "$previous_ts" ]; then
        log "WARN: 采样时钟回拨，等待追上 $previous_ts 后续算"
        exit 0
    fi
}
MAP_TMP=$(mktemp "$HNC_DIR/run/.stats-map.XXXXXX") || exit 1
_stats_check_order || exit 1
CLOCK_JUMPED=""
# 无持久化时间对时，跳变记录是唯一的跨日凭据。不能用提前的墙钟覆盖它。
if [ -z "${_hc_keep_sample:-}" ] && _jd=$(hnc_clock_jump stats_sample "$ts"); then
    CLOCK_JUMPED=$_jd
    log "clock jumped ${_jd}s vs uptime since last sample"
fi
hnc_clock_note "$ts" || {
    case "$?" in
        2) log "WARN: clock_hwm 暂未写入，保留可信样本并等待下次同步" ;;
        *) log "ERROR: clock_hwm 再次校验失败，暂停本轮采样"; exit 1 ;;
    esac
}

# 重启会清空 run 标记。昨日可能没有采样，从保留期内最早的已结束日期
# 开始补齐，每个日期和设备是否已有日表由持锁的归档器重新核验。
_pending_stats_day() {
    local end first days=${DAILY_RETAIN_DAYS:-90}
    case "$days" in ''|*[!0-9]*) return 1 ;; esac
    end=$(_stats_day_edge "$1" start) || return 1
    first=$(LC_ALL=C awk -v end="$end" -v now="$ts" -v days="$days" "$_stats_rows"'
        BEGIN { min=now-(days+2)*86400 }
        {
            if (read_row(0) && ts+0<end && ts+0>=min && (!first || ts+0<first)) first=ts+0
        }
        END { if (first) printf "%.0f\n", first }' "$RAW_FILE") || return 1
    [ -z "$first" ] || _stats_local_date "$first"
}

_stats_write_marker() {
    _stats_owned && _stats_file "$1" 32 &&
        MARKER_TMP=$(mktemp "$1.tmp.XXXXXX") &&
        printf '%s\n' "$2" > "$MARKER_TMP" &&
        mv -f "$MARKER_TMP" "$1" || return 1
    MARKER_TMP=
}

# 旧版整文件读取日期。另存同一日期的日首秒，最后提交旧格式的日期标记。
_stats_commit_date() {
    local start
    start=$(_stats_day_edge "$1" start) &&
        _stats_write_marker "$MARKER.start" "$1 $start" &&
        _stats_write_marker "$MARKER" "$1"
}

_check_daily_rollup() {
    local today last_date="" current="" marker_value last_start saved="" shifted
    first_sample_date=
    today=$(_stats_local_date "$ts") || {
        log "ERROR: 无法确认本地采样日期，请检查 date 和时区设置"
        return 1
    }
    [ -n "$today" ] && _stats_owned && _stats_file "$MARKER" 32 || return 1
    if [ -f "$MARKER" ]; then last_date=$(cat "$MARKER") || return 1; fi
    marker_value=$last_date
    # 向西换区后，即使日期标签相同，原先凌晨的样本也可能属于新的前一天。
    # 从原日首现在对应的日期续算，已提交的区间由归档器核对末点并跳过。
    if [ -n "$last_date" ] && [ -f "$MARKER.start" ]; then
        _stats_file "$MARKER.start" 32 || return 1
        if read -r saved last_start < "$MARKER.start" && [ "$saved" = "$last_date" ] && _hnc_clock_wall "$last_start"; then
            shifted=$(_stats_local_date "$last_start") || return 1
            if [ "$shifted" \< "$last_date" ]; then last_date=$shifted; fi
        else
            saved=
        fi
    fi
    if [ -z "$last_date" ] && [ -s "$RAW_FILE" ]; then
        last_date=$(_pending_stats_day "$today") || {
            log "ERROR: 无法核实待归档记录和本地日界，保留原件和日期"
            return 1
        }
    fi
    if [ -n "$last_date" ]; then
        if [ "$today" = "$last_date" ]; then
            [ "$marker_value" = "$today" ] && [ "$saved" = "$today" ] || first_sample_date=$today
            return 0
        fi
        # 切换时区可使本地日期退回。保留绝对时间样本，在下一次过午夜时再归档。
        if [ "$today" \< "$last_date" ]; then
            last_start=$(_stats_day_edge "$last_date" start) && [ "$last_start" -gt "$ts" ] || return 1
            first_sample_date=$today
            return 0
        fi
        [ -z "$CLOCK_JUMPED" ] || log "date change coincides with a clock jump (${CLOCK_JUMPED}s)"
        log "date changed: $last_date -> $today, triggering rollup"
        # 归档器独立取锁。返回后复查上次日期，避免覆盖另一个成功发布的新标记。
        _stats_unlock || return 1
        if ! HNC_STATS_SAMPLE_TS="$ts" sh "$HNC_DIR/bin/stats_rollup.sh" "$last_date" >> "$LOG" 2>&1; then
            log "ERROR: rollup failed, keeping stats_last_date=$last_date for retry"
            return 1
        fi
        _stats_lock && _stats_file "$MARKER" 32 && _stats_file "$RAW_FILE" "$_stats_raw_limit" && _stats_check_order || return 1
        if [ -f "$MARKER" ]; then current=$(cat "$MARKER") || return 1; fi
        if [ "$current" != "$marker_value" ]; then
            [ "$current" = "$today" ] || return 1
            return 0
        fi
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
: > "$MAP_TMP" || exit 1
has_json=0
if [ -f "$DEVICES_FILE" ]; then
    # 看门狗五秒内可重发同一读数。跨本地日界或时间已落后于上轮时，
    # 使用本轮直接读取的计数，不能让当前结转量和旧时刻的字节错配。
    oldest=$((ts-5))
    if _hnc_clock_wall "$previous_ts" && [ "$previous_ts" -gt "$oldest" ]; then oldest=$previous_ts; fi
    first=$(_stats_date_key "$oldest") && last=$(_stats_date_key "$ts") &&
        [ "$first" = "$last" ] || oldest=$ts
    mtime=$(stat -c %Y "$DEVICES_FILE") || exit 1
    _stats_devices map "$DEVICES_FILE" "" "$ts" "$oldest" "$mtime" > "$MAP_TMP" || exit 1
    has_json=1
fi
if [ -s "$DEVICES_FLAT" ]; then
    LC_ALL=C awk -F'[ \t|]+' "$_stats_keys"'
        !/^[[:space:]]*(#|$)/ {
            mac = ""; ip = ""
            for (i = 1; i <= NF; i++) {
                tok = tolower($i)
                if (mac == "" && row_mac(tok)) mac = tok
                else if (ip == "" && row_ip(tok)) ip = tok
            }
            if (ip == "" || mac == "") exit 1
            print "flat",ip,mac,(NF==3 && $3!="" ? $3 : "-"),"-"
        }
    ' "$DEVICES_FLAT" >> "$MAP_TMP" || exit 1
fi

# 3. 按 MAC 聚合(同一 MAC 多个 IP 的字节相加)。任一行残缺时拒绝整批，
#    真实的 0 计数仍按原格式记录。
aggregated=$(printf '%s\n' "$stats_out" | awk -v mapfile="$MAP_TMP" -v ts="$ts" -v has_json="$has_json" "$_stats_counts"'
BEGIN {
    while ((r = getline line < mapfile) > 0) {
        size=split(line, a, " ")
        if ((size!=5 && size!=10) || a[4] !~ /^[a-zA-Z0-9_.:-]+$/) exit 1
        if (size==10) {
            observed[a[2]]=a[6]
            observed_rx[a[2]]=a[7]
            observed_tx[a[2]]=a[8]
            observed_family[a[2]]=a[9]
            observed_carry[a[2]]=a[10]
        }
        ip=a[2]
        if (has_json && a[1]=="flat" && !(ip in ip2mac)) exit 1
        if (ip in ip2mac && ip2mac[ip]!=a[3]) exit 1
        if (a[4]!="-") {
            if (ip in on_iface && on_iface[ip]!=a[4]) exit 1
            on_iface[ip]=a[4]
        }
        if (a[1]=="json") binding[ip]=a[5]
        ip2mac[ip]=a[3]
    }
    close(mapfile)
    if (r < 0) exit 1
}
!NF {next}
{
    if ((NF!=3 && NF!=9) || (width && width!=NF) || !row_ip($1)) exit 1
    width=NF
    a_rx = count_text($2)
    a_tx = count_text($3)
    if (width==9) {
        # 末两列是已含在 IPv6 中的退役量，不得再加一次。
        for (j=4;j<=9;j++) col[j]=count_text($j)
        if (("x" count_calc(col[4],col[6],1))!=("x" a_rx) ||
            ("x" count_calc(col[5],col[7],1))!=("x" a_tx) ||
            count_calc(col[6],col[8],-1)=="-1" || count_calc(col[7],col[9],-1)=="-1") exit 1
    }
    mac = ip2mac[$1]
    if (mac == "") next
    if (sampled[$1]++) exit 1
    # 只使用本轮真实出现的计数器。旧版一台设备多个地址时，输入顺序不影响归属。
    key=$1 "@" (($1 in on_iface) ? on_iface[$1] : "-") "@" (($1 in binding) ? binding[$1] : "-")
    n=++count[mac]
    only_ip[mac]=$1
    if (width==9) for (j=4;j<=7;j++) fam[mac,j]=count_calc(fam[mac,j],col[j],1)
    while (n>1 && keys[mac,n-1]>key) { keys[mac,n]=keys[mac,n-1]; n-- }
    keys[mac,n]=key
    rx[mac] = count_calc(rx[mac], a_rx, 1)
    tx[mac] = count_calc(tx[mac], a_tx, 1)
}
END {
    for (mac in rx) {
        source=keys[mac,1]
        for(j=2;j<=count[mac];j++) source=source "!" keys[mac,j]
        if (length(source)>32768) exit 1
        when=ts
        detail=""
        ip=only_ip[mac]
        if (count[mac]==1 && (ip in observed)) {
            when=observed[ip]
            rx[mac]=observed_rx[ip]
            tx[mac]=observed_tx[ip]
            detail=",\"stats_families\":[" observed_family[ip] "],\"stats_carry\":[" observed_carry[ip] "]"
        } else if (width==9) {
            detail=",\"stats_families\":[" fam[mac,4] "," fam[mac,5] "," fam[mac,6] "," fam[mac,7] "]"
        }
        printf "{\"ts\":%.0f,\"counter_source\":\"%s\"%s,\"mac\":\"%s\",\"rx\":%s,\"tx\":%s}\n", when + 0, source, detail, mac, rx[mac], tx[mac]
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
