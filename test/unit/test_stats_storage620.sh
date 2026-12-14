#!/system/bin/sh
# 真文件系统 + 隔离的统计读端。PATH 里没有 iptables 或 tc，不接触宿主网络。
stats620_seed() {
    st=$(mktemp -d "$HNC_TEST_DIR/stats.XXXXXX") || return 1
    mkdir "$st/bin" "$st/run" "$st/data" "$st/logs" "$st/tools" || return 1
    cp "$HNC_TEST_DIR/bin"/stats_sample.sh "$HNC_TEST_DIR/bin"/stats_rollup.sh \
        "$HNC_TEST_DIR/bin"/hnc_clock.sh "$st/bin/" || return 1
    for cmd in awk cat chmod cmp cp cut date dirname grep gzip head id ls mkdir mktemp mv printf rm rmdir sed sh sleep sort stat tail tar timeout tr wc; do
        path=$(command -v "$cmd") || return 1
        case "$path" in
            /*) ln -s "$path" "$st/tools/$cmd" || return 1 ;;
            gzip) ln -s "$HNC_TEST_SH" "$st/tools/gzip" || return 1 ;;
        esac
    done
    # standalone BusyBox ash 的同名内置 applet 优先于 PATH。以命令函数装入同一组
    # 测试替身；未注入的命令仍调用原 applet。本地脚本内容保持与生产源码一致。
    cat > "$st/hooks" <<'HOOKS'
sort() {
    if [ ! -s "$HNC_DIR/fail-sort" ]; then command sort "$@"; return; fi
    case "$TMPDIR" in "$HNC_DIR/data/"*) echo data > "$HNC_DIR/where-sort" ;; esac
    case "$(cat "$HNC_DIR/fail-sort")" in
        exit) head -n 1 "$@"; return 5 ;;
        short) head -n 1 "$@" ;;
        reversed) command sort -r "$@" ;;
    esac
}
awk() {
    if [ -f "$HNC_DIR/fail-awk" ]; then command sh "$HNC_DIR/fail-awk" "$@"
    else command awk "$@"; fi
}
mv() {
    if [ -f "$HNC_DIR/fail-mv" ]; then command sh "$HNC_DIR/fail-mv" "$@"
    else command mv "$@"; fi
}
sh() {
    case "$1" in
        */stats_rollup.sh) command sh -c '. "$HNC_DIR/hooks"; . "$0"' "$@" ;;
        *) command sh "$@" ;;
    esac
}
HOOKS
    # 刻意不暴露 flock，覆盖原生无此工具的调用环境。
    now=$(date +%s)
    mid=$(TZ=UTC0 date -d "@$((now - 86400))" +%Y-%m-%d)
    today=$(TZ=UTC0 date -d "@$now" +%Y-%m-%d)
    raw="$st/data/stats_raw.jsonl"
    daily="$st/data/stats_daily.jsonl"
    marker="$st/run/stats_last_date"
    echo '192.0.2.5 41 14' > "$st/in"
    echo 'aa:bb:cc:dd:ee:05 192.0.2.5 wlan2' > "$st/run/devices.flat"
    echo '{"aa:bb:cc:dd:ee:05":{"ip":"192.0.2.5","hostname":"phone"}}' > "$st/data/devices.json"
    echo '{}' > "$st/data/device_names.json"
    STATS620_CMD="cat $st/in"
    STATS620_RETAIN=48
    STATS620_DAYS=90
    STATS620_TZ=UTC0
    STATS620_AT=
}

stats620_raw() {
    local t=$((now - 86400))
    printf '{"ts":%s,"mac":"aa:bb:cc:dd:ee:05","rx":100,"tx":50}\n' "$((t-1))" > "$raw"
    printf '{"ts":%s,"mac":"aa:bb:cc:dd:ee:05","rx":600,"tx":90}\n' "$t" >> "$raw"
    echo '{"date":"2098-01-01","mac":"aa:bb:cc:dd:ee:05","rx":11,"tx":22}' > "$daily"
    cp "$raw" "$st/original-raw" && cp "$daily" "$st/original-daily"
}

stats620_call() {
    local which=$1
    shift
    PATH="$st/tools" TZ="$STATS620_TZ" HNC_CLOCK_NOW="$STATS620_AT" DAILY_RETAIN_DAYS="$STATS620_DAYS" \
        HNC_TEST_MODE=1 HNC_DIR="$st" STATS_ALL_CMD="$STATS620_CMD" \
        RAW_RETAIN_HOURS="$STATS620_RETAIN" BACKUP_RETAIN_DAYS="${STATS620_BACKUPS:-0}" \
        timeout -s KILL 3 "$HNC_TEST_SH" -c '. "$HNC_DIR/hooks"; . "$0"' "$st/bin/stats_$which.sh" "$@" > "$st/$which.out" 2>&1
}

stats620_rejected() {
    sr=0
    stats620_call "$@" || sr=$?
    [ "$sr" -ne 0 ] && [ "$sr" -lt 124 ]
}

stats620_wait() {
    local n=0
    while [ "$n" -lt 150 ]; do
        [ -s "$1" ] && return 0
        sleep 0.02 || return 1
        n=$((n+1))
    done
    return 1
}

for problem in exit partial format; do
    test_start "统计读端失败不得提交部分样本或推进跨日标志 ($problem)"
    stats620_seed
    case "$problem" in
        exit) STATS620_CMD='sh -c false' ;;
        partial) printf 'cat "$HNC_DIR/in"\nexit 4\n' > "$st/failed"; STATS620_CMD="sh $st/failed" ;;
        format) echo '192.0.2.9 -1 7' >> "$st/in" ;;
    esac
    if stats620_rejected sample && [ ! -s "$raw" ] && [ ! -e "$marker" ]; then
        STATS620_CMD="cat $st/in"
        printf '192.0.2.5 0 0\n' > "$st/in"
        if stats620_call sample && grep -q '"rx":0,"tx":0' "$raw" && grep -qx "$today" "$marker"; then
            test_pass
        else test_fail "故障解除后真实零值未正常采样"; fi
    else test_fail "返回码 $sr，读失败被视为有效采样"; fi
done

for item in sample:data/stats_raw.jsonl sample:run/stats_last_date sample:run/stats_raw.lock \
    sample:run/devices.flat sample:data/clock_hwm sample:run/clock.stats_sample sample:logs/stats.log \
    rollup:data/stats_raw.jsonl rollup:data/stats_daily.jsonl rollup:data/devices.json \
    rollup:data/device_names.json rollup:run/stats_raw.lock; do
    for problem in fifo link; do
        test_start "统计异常路径不能阻塞、覆盖或冒充缺失 ($item $problem)"
        stats620_seed
        kind=${item%%:*}
        [ "$kind" != rollup ] || stats620_raw
        path="$st/${item#*:}"
        echo 'original' > "$st/foreign"
        rm -f "$path"
        if [ "$problem" = fifo ]; then mkfifo "$path"; else ln -s "$st/foreign" "$path"; fi
        before=$(stat -c '%d:%i:%F' "$path")
        if stats620_rejected "$kind" "$mid" && [ "$before" = "$(stat -c '%d:%i:%F' "$path")" ] &&
            [ "$(cat "$st/foreign")" = original ] &&
            { [ "$path" = "$raw" ] || { [ "$kind" = sample ] && [ ! -e "$raw" ]; } || cmp -s "$st/original-raw" "$raw"; }; then
            test_pass
        else test_fail "返回码 $sr，异常对象未保护"; fi
    done
done

# 失败时保留第一处失败的步骤与底层退出码，特别区分拒绝异常时钟和恢复超时。
stats620_clock_step() {
    clock_step=$1
    shift
    "$@" && return 0
    clock_rc=$?
    if [ "$1" = stats620_rejected ]; then clock_rc=$sr; fi
    return 1
}

for issue in missing fifo symlink hardlink empty incomplete; do
    test_start "缺失或异常的时钟脚本不得绕过采样与归档闸门 ($issue)"
    stats620_seed
    stats620_raw
    echo "$mid" > "$marker"
    echo "$((now+1800))" > "$st/data/clock_hwm"
    clock="$st/bin/hnc_clock.sh"
    mv "$clock" "$st/original-clock"
    case "$issue" in
        fifo) mkfifo "$clock" ;;
        symlink)
            printf '%s\n' 'echo loaded > "$HNC_DIR/loaded-clock"' > "$st/other-clock"
            ln -s "$st/other-clock" "$clock"
            ;;
        hardlink) ln "$st/original-clock" "$clock" ;;
        empty) : > "$clock" ;;
        incomplete) echo 'hnc_clock_now() { date +%s; }' > "$clock" ;;
    esac
    if stats620_clock_step reject-sample stats620_rejected sample &&
        stats620_clock_step reject-rollup stats620_rejected rollup "$mid" &&
        stats620_clock_step no-load [ ! -e "$st/loaded-clock" ] &&
        stats620_clock_step keep-date grep -qx "$mid" "$marker" &&
        stats620_clock_step keep-raw cmp -s "$raw" "$st/original-raw" &&
        stats620_clock_step keep-daily cmp -s "$daily" "$st/original-daily" &&
        stats620_clock_step remove rm -f "$clock" "$st/data/clock_hwm" &&
        stats620_clock_step restore mv "$st/original-clock" "$clock" &&
        stats620_clock_step recover-sample stats620_call sample &&
        stats620_clock_step new-date grep -qx "$today" "$marker" &&
        stats620_clock_step new-daily grep -Fq '"rx":500,"tx":40' "$daily" &&
        stats620_clock_step new-raw grep -Fq '"rx":41,"tx":14' "$raw"; then test_pass
    else test_fail "时钟异常或恢复失败，步骤 $clock_step，退出码 $clock_rc"; fi
done

test_start "采样到跨日归档之间时钟变为不可信，保留原件和日期供恢复"
stats620_seed
stats620_raw
echo "$mid" > "$marker"
echo "$((now+1800))" > "$st/advance"
cat >> "$st/hooks" <<'CLOCK_CHANGE'
sh() {
    case "$1" in
        */stats_rollup.sh)
            if [ -s "$HNC_DIR/advance" ]; then
                cat "$HNC_DIR/advance" > "$HNC_DIR/data/clock_hwm" || return 1
            fi
            ;;
    esac
    command sh "$@"
}
CLOCK_CHANGE
if stats620_rejected sample && grep -qx "$mid" "$marker" &&
    cmp -s "$raw" "$st/original-raw" && cmp -s "$daily" "$st/original-daily" &&
    rm "$st/advance" "$st/data/clock_hwm" && stats620_call sample &&
    grep -qx "$today" "$marker" && grep -Fq '"rx":500,"tx":40' "$daily" &&
    grep -Fq '"rx":41,"tx":14' "$raw"; then test_pass
else test_fail "归档虽跳过仍推进了日期，或解除故障后未恢复"; fi

for change in advance deferred unexpected; do
    test_start "落盘前第二次读取时钟高水位的处理 ($change)"
    stats620_seed
    clock="$st/bin/hnc_clock.sh"
    case "$change" in
        advance)
            # 保留真实的首轮和第二轮校验，在两者之间模拟另一个进程推进高水位。
            cat >> "$clock" <<'ADVANCE'
hnc_clock_jump() {
    echo "$(($2+1800))" > "$HNC_DIR/data/clock_hwm"
    return 1
}
ADVANCE
            ;;
        deferred) echo 'hnc_clock_note() { return 2; }' >> "$clock" ;;
        unexpected) echo 'hnc_clock_note() { return 41; }' >> "$clock" ;;
    esac
    if [ "$change" = deferred ]; then
        if stats620_call sample && grep -Fq '"rx":41,"tx":14' "$raw" &&
            grep -qx "$today" "$marker" && grep -q 'clock_hwm' "$st/logs/stats.log"; then test_pass
        else test_fail "高水位待写时没有日志或误拒了可信样本"; fi
    elif stats620_rejected sample && [ ! -e "$marker" ] && [ ! -e "$raw" ] &&
        { [ "$change" != advance ] || [ "$(cat "$st/data/clock_hwm")" -gt "$now" ]; }; then test_pass
    else test_fail "第二次校验已失败却仍提交了日期或样本"; fi
done

test_start "旧 PID 临时文件不再参与时钟发布或阻塞采样"
stats620_seed
cat >> "$st/hooks" <<'OLD_FILE'
mkdir "$HNC_DIR/data/clock_hwm.tmp.$$" || exit 1
echo "$$" > "$HNC_DIR/old-pid"
OLD_FILE
if stats620_call sample && [ -d "$st/data/clock_hwm.tmp.$(cat "$st/old-pid")" ] &&
    grep -Fq '"rx":41,"tx":14' "$raw" && grep -qx "$today" "$marker"; then test_pass
else test_fail "废弃临时文件被接管或阻塞了新写入器"; fi

for change in clock hwm handoff; do
    test_start "归档期间时钟跳变，不能按新时钟裁剪或提前确认日期 ($change)"
    stats620_seed
    stats620_raw
    echo "$mid" > "$marker"
    echo "$change" > "$st/clock-change"
    cat >> "$st/hooks" <<'CLOCK_GUARD'
sh() {
    case "$1" in
        */stats_rollup.sh)
            if [ -f "$HNC_DIR/clock-change" ] && [ "$(cat "$HNC_DIR/clock-change")" = handoff ]; then
                HNC_CLOCK_NOW=2145916700 command sh -c '. "$HNC_DIR/hooks"; . "$0"' "$@"
                return
            fi
            command sh -c '. "$HNC_DIR/hooks"; . "$0"' "$@" ;;
        *) command sh "$@" ;;
    esac
}
sort() {
    command sort "$@" || return 1
    [ -f "$HNC_DIR/clock-change" ] || return 0
    case "$(cat "$HNC_DIR/clock-change")" in
        hwm) echo 2145916700 > "$HNC_DIR/data/clock_hwm" ;;
        clock) echo jump > "$HNC_DIR/jumped" ;;
    esac
}
date() {
    if [ "$1" = +%s ] && [ -s "$HNC_DIR/jumped" ]; then echo 2145916700
    else command date "$@"; fi
}
CLOCK_GUARD
    if stats620_rejected sample && grep -qx "$mid" "$marker" &&
        cmp -s "$raw" "$st/original-raw" && cmp -s "$daily" "$st/original-daily" &&
        rm -f "$st/clock-change" "$st/jumped" "$st/data/clock_hwm" &&
        stats620_call sample && grep -qx "$today" "$marker" &&
        grep -Fq '"rx":500,"tx":40' "$daily" && grep -Fq '"rx":41,"tx":14' "$raw"; then test_pass
    else test_fail "日表或原始记录已变动，或时钟恢复后无法继续"; fi
done

for len in 64 65; do
    test_start "采样和归档与时钟辅助共用 64 字节高水位上限 ($len)"
    stats620_seed
    stats620_raw
    printf "%$((len-1))s\n" "$now" > "$st/data/clock_hwm"
    echo "$mid" > "$marker"
    if [ "$len" = 64 ]; then
        if stats620_call sample && grep -qx "$today" "$marker" &&
            grep -Fq '"rx":500,"tx":40' "$daily" && grep -Fq '"rx":41,"tx":14' "$raw"; then test_pass
        else test_fail "合法的高水位因采样器或归档器的额外限制被误拒"; fi
    elif stats620_rejected sample && stats620_rejected rollup "$mid" &&
        cmp -s "$st/original-raw" "$raw" && cmp -s "$st/original-daily" "$daily" &&
        grep -qx "$mid" "$marker"; then test_pass
    else test_fail "高水位超限仍写入或推动日期"; fi
done

test_start "采样写失败后不可初始化跨日标志，修复后可重试"
stats620_seed
mkdir "$raw"
if stats620_rejected sample && [ ! -e "$marker" ] && rmdir "$raw" &&
    stats620_call sample && grep -q '"rx":41,"tx":14' "$raw" && grep -qx "$today" "$marker"; then test_pass
else test_fail "写失败被吞掉或没有恢复，rc=$sr"; fi

test_start "flock 可用但加锁失败时不能退回无锁操作"
stats620_seed
stats620_raw
printf '#!%s\nexit 1\n' "$HNC_TEST_SH" > "$st/tools/flock"
chmod +x "$st/tools/flock"
if stats620_rejected sample && stats620_rejected rollup "$mid" &&
    cmp -s "$raw" "$st/original-raw" && cmp -s "$daily" "$st/original-daily" &&
    rm "$st/tools/flock" && stats620_call sample && [ "$(wc -l < "$raw")" -eq 3 ]; then test_pass
else test_fail "获取锁失败后仍写入，rc=$sr"; fi

test_start "外部计数器及其超时监视器不得继承原始采样锁"
stats620_seed
printf '#!%s\nexit 0\n' "$HNC_TEST_SH" > "$st/tools/flock"
chmod +x "$st/tools/flock"
cat > "$st/reader" <<'READER'
[ ! -e "/proc/$$/fd/8" ] || exit 5
cat "$HNC_DIR/in"
READER
STATS620_CMD="sh $st/reader"
if stats620_call sample && [ -f "$st/run/stats_raw.lock" ] && stats620_call sample &&
    [ "$(wc -l < "$raw")" -eq 2 ]; then test_pass
else test_fail "计数器仍带着锁句柄或快速续采被阻塞"; fi

test_start "聚合器返回部分内容后失败时不得覆盖历史或裁剪原始计数"
stats620_seed
stats620_raw
STATS620_RETAIN=1
real_awk=$(command -v awk)
cat > "$st/fail-awk" <<AWK
#!$HNC_TEST_SH
for arg in "\$@"; do
    case "\$arg" in ds=*) echo '{"date":"$mid","rx":0}'; exit 7;; esac
done
exec "$real_awk" "\$@"
AWK
if stats620_rejected rollup "$mid" && cmp -s "$raw" "$st/original-raw" && cmp -s "$daily" "$st/original-daily"; then test_pass
else test_fail "不完整聚合被提交或已丢原始样本，rc=$sr"; fi

for name in stats_raw.jsonl stats_daily.jsonl; do
    test_start "跨日发布失败保留标志和原始样本，重试时每天只有一条 ($name)"
    stats620_seed
    stats620_raw
    STATS620_RETAIN=1
    echo "$mid" > "$marker"
    : > "$st/in"
    real_mv=$(command -v mv)
    cat > "$st/fail-mv" <<MV
#!$HNC_TEST_SH
for arg in "\$@"; do [ "\$arg" != "\$HNC_DIR/data/$name" ] || exit 5; done
exec "$real_mv" "\$@"
MV
    if stats620_rejected sample && grep -qx "$mid" "$marker" && cmp -s "$raw" "$st/original-raw" &&
        grep -q '2098-01-01' "$daily" && rm "$st/fail-mv" &&
        stats620_call sample && grep -qx "$today" "$marker" && [ ! -s "$raw" ] &&
        [ "$(grep -c "$mid" "$daily")" = 1 ] && grep -q '"rx":500,"tx":40' "$daily"; then test_pass
    else test_fail "失败未上报或恢复重复计数，rc=$sr"; fi
done

test_start "错误保留期不能转换为零并抹除历史"
stats620_seed
stats620_raw
STATS620_RETAIN=oops
if stats620_rejected rollup "$mid" && cmp -s "$raw" "$st/original-raw" && cmp -s "$daily" "$st/original-daily"; then test_pass
else test_fail "非法窗口被按 0 小时清理，rc=$sr"; fi

test_start "缺少 flock 时归档提交与采样追加互斥，重试后不遗失新增行"
stats620_seed
stats620_raw
real_mv=$(command -v mv)
cat > "$st/fail-mv" <<MV
#!$HNC_TEST_SH
for arg in "\$@"; do
    if [ "\$arg" = "\$HNC_DIR/data/stats_raw.jsonl" ]; then
        echo ready > "\$HNC_DIR/paused"
        while [ ! -f "\$HNC_DIR/release" ]; do sleep 0.02; done
    fi
done
exec "$real_mv" "\$@"
MV
stats620_call rollup "$mid" &
roll_pid=$!
sample_result=99
if stats620_wait "$st/paused"; then
    sample_result=0
    stats620_call sample || sample_result=$?
fi
: > "$st/release"
roll_result=0
wait "$roll_pid" || roll_result=$?
if [ "$roll_result" = 0 ] && { [ "$sample_result" = 0 ] || { [ "$sample_result" = 11 ] && stats620_call sample; }; } &&
    [ "$(wc -l < "$raw")" -eq 3 ] && [ "$(grep -c '"rx":41,"tx":14' "$raw")" = 1 ]; then test_pass
else test_fail "两端报告成功但新增样本被旧快照覆盖，rollup=$roll_result sample=$sample_result"; fi

test_start "活进程的旧锁不可抢占，持有者退出后可恢复"
stats620_seed
guard="$st/run/stats_raw.lock.d"
mkdir -p "$guard/$$"
touch -t 202101010000 "$guard"
if stats620_rejected sample && [ "$sr" = 11 ] && [ -d "$guard/$$" ] && [ ! -e "$raw" ] &&
    mv "$guard/$$" "$guard/99999999" && stats620_call sample &&
    [ ! -e "$guard" ] && grep -q '"rx":41,"tx":14' "$raw"; then test_pass
else test_fail "活锁被抢或死锁未回收，rc=$sr"; fi

for bad in alternate owner offline iface duplicate identical nested; do
    test_start "统计归属不允许旧地址表覆盖已确认的设备变更 ($bad)"
    stats620_seed
    case "$bad" in
        alternate) echo '{"aa:bb:cc:dd:ee:05":{"ip":"192.0.2.6"}}' > "$st/data/devices.json" ;;
        owner) echo '{"aa:bb:cc:dd:ee:06":{"ip":"192.0.2.5"}}' > "$st/data/devices.json" ;;
        offline) echo '{"aa:bb:cc:dd:ee:05":{"ip":"192.0.2.5","online":false}}' > "$st/data/devices.json" ;;
        iface) echo '{"aa:bb:cc:dd:ee:05":{"ip":"192.0.2.5","iface":"wlan3"}}' > "$st/data/devices.json" ;;
        duplicate) printf 'aa:bb:cc:dd:ee:06 192.0.2.5 wlan2\n' >> "$st/run/devices.flat" ;;
        identical) echo '{"aa:bb:cc:dd:ee:05":{"ip":"192.0.2.5","mac":"aa:bb:cc:dd:ee:06"}}' > "$st/data/devices.json" ;;
        nested) echo '{"aa:bb:cc:dd:ee:05":{"extra":{"ip":"192.0.2.5"},"ip":"192.0.2.6"}}' > "$st/data/devices.json" ;;
    esac
    if stats620_rejected sample && [ ! -s "$raw" ] && [ ! -e "$marker" ]; then test_pass
    else test_fail "冲突时仍采信了陈旧映射，rc=$sr"; fi
done

test_start "保留多接口计数、手工命名和旧版一 MAC 多地址累加"
stats620_seed
printf 'aa:bb:cc:dd:ee:06 192.0.2.6 wlan3\n' >> "$st/run/devices.flat"
printf '192.0.2.6 19 11\n' >> "$st/in"
echo '{"aa:bb:cc:dd:ee:05":{"ip":"192.0.2.5","iface":"wlan2","extra":{"online":false}},"aa:bb:cc:dd:ee:06":{"ip":"192.0.2.6","iface":"wlan3"}}' > "$st/data/devices.json"
if stats620_call sample && [ "$(wc -l < "$raw")" = 2 ] &&
    grep -q '"mac":"aa:bb:cc:dd:ee:06","rx":19,"tx":11' "$raw" &&
    rm "$st/data/devices.json" "$raw" && sed -i 's/ee:06/ee:05/' "$st/run/devices.flat" &&
    stats620_call sample && [ "$(wc -l < "$raw")" = 1 ] &&
    grep -q '"mac":"aa:bb:cc:dd:ee:05","rx":60,"tx":25' "$raw"; then test_pass
else test_fail "多口或历史格式被误拒"; fi

test_start "旧版空接口列仍可按已明确归属的地址读取"
stats620_seed
printf 'aa:bb:cc:dd:ee:05\t192.0.2.5\t\n' > "$st/run/devices.flat"
if stats620_call sample && grep -q '"rx":41,"tx":14' "$raw"; then test_pass
else test_fail "旧版空白接口列不能被误报为地址冲突"; fi

test_start "手工设备名中的反斜杠和引号写入可解析的单行 JSON"
stats620_seed
stats620_raw
printf '%s\n' '{"aa:bb:cc:dd:ee:05":"L\\q \"phone\" 流量"}' > "$st/data/device_names.json"
if stats620_call rollup "$mid" && grep -Fq '"name":"L\\q \"phone\" 流量"}' "$daily" &&
    grep -q '"rx":500,"tx":40' "$daily"; then test_pass
else test_fail "设备名破坏日表 JSON"; fi

test_start "累计字节超过双精度安全范围仍保持十进制整数"
stats620_seed
echo '192.0.2.5 9007199254740993 9223372036854775807' > "$st/in"
if stats620_call sample && grep -Fq '"rx":9007199254740993,"tx":9223372036854775807}' "$raw"; then test_pass
else test_fail "2^53+1 或 int64 最大值在采样后被舍入"; fi

test_start "多地址累计精确求和并按 int64 上限饱和"
stats620_seed
rm "$st/data/devices.json"
printf 'aa:bb:cc:dd:ee:05 192.0.2.6 wlan2\n' >> "$st/run/devices.flat"
printf '192.0.2.5 9007199254740992 9223372036854775806\n192.0.2.6 1 10\n' > "$st/in"
if stats620_call sample && grep -Fq '"rx":9007199254740993,"tx":9223372036854775807}' "$raw"; then test_pass
else test_fail "同 MAC 多地址求和越界或丢掉单字节"; fi

test_start "接受计数器 20 位输入，超长异常不推进标志并保留旧文件"
stats620_seed
stats620_raw
echo '192.0.2.5 123456789012345678901 1' > "$st/in"
if stats620_rejected sample && [ ! -e "$marker" ] && cmp -s "$raw" "$st/original-raw" &&
    echo '192.0.2.5 18446744073709551615 00000000000000000012' > "$st/in" &&
    stats620_call sample && tail -n 1 "$raw" | grep -Fq '"rx":9223372036854775807,"tx":12}'; then test_pass
else test_fail "超长计数器被写入，或旧格式计数器未正确处理"; fi

for ending in complete partial; do
    test_start "原始文件末行无换行时保留原文并独立追加新行 ($ending)"
    stats620_seed
    tail_row='{"ts":12345,"mac":"aa:bb:cc:dd:ee:05","rx":20,"tx":34'
    [ "$ending" != complete ] || tail_row="$tail_row}"
    printf '%s' "$tail_row" > "$raw"
    if stats620_call sample && [ "$(wc -l < "$raw")" = 2 ] &&
        [ "$(head -n 1 "$raw")" = "$tail_row" ] &&
        tail -n 1 "$raw" | grep -Eq '^\{"ts":[0-9]+,"mac":"aa:bb:cc:dd:ee:05","rx":41,"tx":14\}$'; then test_pass
    else test_fail "旧记录或新样本被拼接污染"; fi
done

stats620_add_row() {
    printf '{"ts":%s,"mac":"aa:bb:cc:dd:ee:05","rx":%s,"tx":%s}\n' "$1" "$2" "$3" >> "$raw"
}

test_start "归档只读顶层计数和时间戳，保留嵌套扩展与旧版空格"
stats620_seed
base=$((now - now % 86400 - 86400))
stats620_add_row "$base" 10 2
printf ' { "extra":[{"rx":9000000,"ts":2},null,{"ok":true}], "tx":3,"mac":"AA:BB:CC:DD:EE:05", "rx":120,"ts":%s }\n' "$((base+2))" >> "$raw"
echo '{"extra":{"date":"2000-01-01"},"date":"2098-01-01","mac":"aa:bb:cc:dd:ee:05","rx":1,"tx":2}' > "$daily"
if stats620_call rollup "$mid" && grep -Fq '"rx":110,"tx":1,' "$daily" &&
    grep -Fq '"date":"2098-01-01"' "$daily" && grep -Fq '"extra":[' "$raw"; then test_pass
else test_fail "嵌套字段冒充顶层或旧版有效行被误删"; fi

for problem in duplicate alias escaped syntax nested nesteddup nestedescape surrogate badtype overflow unseen daily daycount; do
    test_start "完整对象有歧义或损坏时保留两表和跨日日期，修复后再归档 ($problem)"
    stats620_seed
    stats620_raw
    echo "$mid" > "$marker"
    case "$problem" in
        duplicate) extra='"rx":9000000,' ;;
        alias) extra='"RX":9000000,' ;;
        escaped) extra='"r\u0078":9000000,' ;;
        syntax) extra='"bad":,' ;;
        nested) extra='"child":[1,{"x":1,}],' ;;
        nesteddup) extra='"child":{"tag":1,"tag":2},' ;;
        nestedescape) extra='"child":{"tag":1,"t\u0061g":2},' ;;
        surrogate) extra='"name":"\uD835",' ;;
        badtype) extra='"partial":"false",' ;;
        unseen) extra='"sampled":false,' ;;
        overflow) extra='' ;;
        daycount) echo '{"date":"2098-01-02","mac":"aa:bb:cc:dd:ee:05","rx":1,"tx":0,"sampled":false}' >> "$daily" ;;
        daily) echo '{"date":"2020-01-01","Date":"2097-01-01","mac":"aa:bb:cc:dd:ee:05","rx":1,"tx":2}' >> "$daily" ;;
    esac
    if [ "$problem" = overflow ]; then
        stats620_add_row "$((now-86400+2))" 9223372036854775808 0
    elif [ "$problem" != daily ] && [ "$problem" != daycount ]; then
        printf '{"ts":%s,"mac":"aa:bb:cc:dd:ee:05",%s"rx":700,"tx":150}\n' "$((now-86400+2))" "$extra" >> "$raw"
    fi
    cp "$raw" "$st/bad-raw"
    cp "$daily" "$st/bad-daily"
    STATS620_RETAIN=1
    if stats620_rejected sample && grep -qx "$mid" "$marker" &&
        cmp -s "$raw" "$st/bad-raw" && cmp -s "$daily" "$st/bad-daily" &&
        cp "$st/original-raw" "$raw" && cp "$st/original-daily" "$daily" &&
        stats620_call sample && grep -Fq '"rx":500,"tx":40' "$daily" && grep -qx "$today" "$marker"; then test_pass
    else test_fail "损坏行被计为可信差分或归档失败后原件丢失"; fi
done

test_start "原始计数有降级提示时，可信差分与提示一起归档"
stats620_seed
base=$((now - now % 86400 - 86400))
stats620_add_row "$base" 20 3
printf '{"ts":%s,"mac":"aa:bb:cc:dd:ee:05","rx":100,"tx":6,"partial":true}\n' "$((base+1))" >> "$raw"
stats620_add_row "$((base+2))" 120 9
if stats620_call rollup "$mid" && grep -Fq '"rx":100,"tx":6,' "$daily" && grep -Fq '"partial":true' "$daily"; then test_pass
else test_fail "丢失部分差分或不完整标记"; fi

test_start "日表和原始裁剪都成功但日期提交失败，重放不能按残缺基线少算"
stats620_seed
: > "$st/in"
base=$((now - now % 86400 - 86400))
STATS620_AT=$((base+86400+84600))
echo "$mid" > "$marker"
stats620_add_row "$((base-3600))" 100 3
stats620_add_row "$((base+3600))" 300 8
stats620_add_row "$((base+7200))" 400 9
cat > "$st/fail-mv" <<'HOOK'
for arg in "$@"; do case "$arg" in */stats_last_date) exit 5 ;; esac; done
exec mv "$@"
HOOK
if stats620_rejected sample && grep -qx "$mid" "$marker" &&
    [ "$(wc -l < "$raw")" = 2 ] && grep -Fq '"rx":300,"tx":6,' "$daily" &&
    cp "$daily" "$st/committed" && rm "$st/fail-mv" && STATS620_AT=$((STATS620_AT+300)) &&
    stats620_call sample && grep -qx "$today" "$marker" && cmp -s "$st/committed" "$daily"; then test_pass
else test_fail "日期失败后丢失已归档的基线差值"; fi

for scenario in lost retained; do
    test_start "跨日中断且昨日空窗，所有已结束日期按设备补齐，保留已归档同伴 ($scenario)"
    stats620_seed
    : > "$st/in"
    base=$((now - now % 86400 - 3*86400))
    STATS620_AT=$((base+3*86400+11400))
    day1=$(TZ=UTC0 date -d "@$base" +%Y-%m-%d)
    day2=$(TZ=UTC0 date -d "@$((base+86400))" +%Y-%m-%d)
    [ "$scenario" = lost ] || echo "$day1" > "$marker"
    stats620_add_row "$((base-3600))" 100 3
    stats620_add_row "$((base+3600))" 300 8
    stats620_add_row "$((base+7200))" 400 9
    stats620_add_row "$((base+90000))" 425 10
    stats620_add_row "$((base+90600))" 525 12
    printf '{"date":"%s","mac":"aa:bb:cc:dd:ee:06","rx":71,"tx":15}\n' "$day1" > "$daily"
    printf '{"ts":%s,"mac":"AA:BB:CC:DD:EE:06","rx":27,"tx":5}\n' "$((base+7200))" >> "$raw"
    if stats620_call sample && grep -qx "$today" "$marker" &&
        grep -Fq "\"date\":\"$day1\",\"mac\":\"aa:bb:cc:dd:ee:05\",\"rx\":300,\"tx\":6," "$daily" &&
        grep -Fq "\"date\":\"$day2\",\"mac\":\"aa:bb:cc:dd:ee:05\",\"rx\":125,\"tx\":3," "$daily" &&
        [ "$(grep -c "$day1" "$daily")" = 2 ] && grep -Fq '"rx":71,"tx":15}' "$daily" &&
        ! grep -Fq "$mid" "$daily" && cp "$daily" "$st/committed" &&
        rm "$marker" && stats620_call sample && cmp -s "$st/committed" "$daily"; then test_pass
    else test_fail "空窗前的记录丢失，或另一台设备的已提交日表被替换"; fi
done

for target in raw daily; do
    test_start "账本包含零字节时不能把截断前缀当作有效记录 ($target)"
    stats620_seed
    stats620_raw
    echo "$mid" > "$marker"
    if [ "$target" = raw ]; then
        printf '{"ts":%s,"mac":"aa:bb:cc:dd:ee:05","rx":800,"tx":140}\000bad\n' "$((now-86400+2))" >> "$raw"
    else
        printf '{"date":"2099-01-01","mac":"aa:bb:cc:dd:ee:05","rx":11,"tx":22}\000bad\n' >> "$daily"
    fi
    cp "$raw" "$st/bad-raw"
    cp "$daily" "$st/bad-daily"
    if stats620_rejected sample && grep -qx "$mid" "$marker" &&
        cmp -s "$raw" "$st/bad-raw" && cmp -s "$daily" "$st/bad-daily"; then test_pass
    else test_fail "NUL 截断导致数据损失或日期误推进"; fi
done

test_start "嵌套扩展各自独立，合法转义与多字节名称可重复归档"
stats620_seed
stats620_raw
echo "$mid" > "$marker"
printf '%s\n' '{"date":"2098-02-01","mac":"aa:bb:cc:dd:ee:05","rx":0,"tx":0,"sampled":false,"name":"测速\uD83D\uDE00","x":[{"a":1},{"a":2}]}' >> "$daily"
if stats620_call sample && grep -Fq '测速\uD83D\uDE00' "$daily" &&
    grep -Fq '"rx":500,"tx":40' "$daily"; then test_pass
else test_fail "不同对象的同名字段冲突或中文和转义被错误改动"; fi

test_start "一次补齐跨缺失午夜的多个本地日期，按真实边界承接前值"
stats620_seed
STATS620_TZ=America/Santiago
STATS620_AT=1788840000
STATS620_DAYS=1800
: > "$st/in"
echo '2026-09-05' > "$marker"
stats620_add_row 1788667100 110 2
stats620_add_row 1788667199 120 3
stats620_add_row 1788667200 150 4
stats620_add_row 1788749999 190 6
stats620_add_row 1788750000 260 9
stats620_add_row 1788836400 300 10
if stats620_call sample && grep -qx 2026-09-08 "$marker" && [ "$(wc -l < "$daily")" = 3 ] &&
    grep -Fq '"date":"2026-09-05","mac":"aa:bb:cc:dd:ee:05","rx":10,"tx":1,' "$daily" &&
    grep -Fq '"date":"2026-09-06","mac":"aa:bb:cc:dd:ee:05","rx":70,"tx":3,' "$daily" &&
    grep -Fq '"date":"2026-09-07","mac":"aa:bb:cc:dd:ee:05","rx":70,"tx":3,' "$daily"; then test_pass
else test_fail "跨日界的恢复重复或漏掉差值"; fi

test_start "跨午夜先取高位基线，精确计算仅相差单字节的日增量"
stats620_seed
base=$((now - now % 86400 - 86400))
stats620_add_row "$((base-1))" 9007199254740992 9223372036854775806
stats620_add_row "$base" 9007199254740993 9223372036854775807
if stats620_call rollup "$mid" && grep -Fq '"rx":1,"tx":1,' "$daily"; then test_pass
else test_fail "大基线的单字节增量丢失"; fi

test_start "日汇总越过 2^53、逆向回卷和重复累加饱和均按原口径计算"
stats620_seed
base=$((now - now % 86400 - 86400))
stats620_add_row "$base" 0 0
stats620_add_row "$((base+1))" 9007199254740992 9223372036854775806
stats620_add_row "$((base+2))" 5 2
stats620_add_row "$((base+3))" 6 9
if stats620_call rollup "$mid" && grep -Fq '"rx":9007199254740993,"tx":9223372036854775807,' "$daily"; then test_pass
else test_fail "回卷后日增量被舍入或超出 int64"; fi

test_start "原始计数器超长时拒绝日表发布和原始裁剪，修复后正常重试"
stats620_seed
stats620_raw
cp "$raw" "$st/valid"
stats620_add_row "$((now-86400+10))" 123456789012345678901 4
cp "$raw" "$st/oversized"
STATS620_RETAIN=1
if stats620_rejected rollup "$mid" && cmp -s "$raw" "$st/oversized" && cmp -s "$daily" "$st/original-daily" &&
    cp "$st/valid" "$raw" && stats620_call rollup "$mid" && grep -Fq '"rx":500,"tx":40,' "$daily"; then test_pass
else test_fail "无效计数导致日表被覆盖或原始样本丢失"; fi

test_start "不完整尾行不能单独补成一次增量，之后有效计数仍能正确聚合"
stats620_seed
stats620_raw
printf '{"ts":%s,"mac":"aa:bb:cc:dd:ee:05","rx":700,"tx":140' "$((now-86400+10))" >> "$raw"
if stats620_call sample && stats620_call rollup "$mid" && grep -Fq '"rx":500,"tx":40,' "$daily" &&
    tail -n 1 "$raw" | grep -Fq '"rx":41,"tx":14}'; then test_pass
else test_fail "损坏的尾行产生假增量或污染了下一轮"; fi

for scenario in single zero reset resetzero increase carry; do
    test_start "日汇总区分没有有效差分、实测零与回卷 ($scenario)"
    stats620_seed
    base=$((now - now % 86400 - 86400))
    expected='"rx":0,"tx":0,'
    extra=''
    case "$scenario" in
        carry) stats620_add_row "$((base-1))" 10 10 ;;
    esac
    stats620_add_row "$base" 10 10
    case "$scenario" in
        single) extra=',"sampled":false' ;;
        zero) stats620_add_row "$((base+1))" 10 10 ;;
        reset) stats620_add_row "$((base+1))" 0 0; extra=',"sampled":false,"partial":true' ;;
        resetzero) stats620_add_row "$((base+1))" 0 10; extra=',"sampled":false,"partial":true' ;;
        increase)
            stats620_add_row "$((base+1))" 0 11
            extra=',"partial":true'
            expected='"rx":0,"tx":1,'
            ;;
    esac
    if stats620_call rollup "$mid" && grep -Fq "$expected" "$daily" &&
        grep -Fq "\"name\":\"phone\"$extra}" "$daily"; then test_pass
    else test_fail "日表丢失有效区间、零值或回卷状态"; fi
done

for scenario in mirror conflict latest stale mixed scrambled large all-bad; do
    test_start "日表按设备合并时间顺序和同秒冲突 ($scenario)"
    stats620_seed
    base=$((now - now % 86400 - 86400))
    flags=''
    case "$scenario" in
        mirror)
            stats620_add_row "$base" 7 2
            stats620_add_row "$base" 7 2
            numbers='0,"tx":0'
            flags=',"sampled":false'
            ;;
        conflict)
            stats620_add_row "$((base-10))" 5 2
            stats620_add_row "$((base+2))" 100 10
            stats620_add_row "$((base+2))" 101 11
            stats620_add_row "$((base+3))" 150 12
            stats620_add_row "$((base+4))" 152 16
            numbers='2,"tx":4'
            flags=',"partial":true'
            ;;
        latest|stale)
            stats620_add_row "$((base-3))" 80 9
            stats620_add_row "$((base-3))" 90 7
            if [ "$scenario" = stale ]; then
                stats620_add_row "$((base-1))" 111 5
                numbers='39,"tx":7'
            else
                numbers='0,"tx":0'
                flags=',"sampled":false,"partial":true'
            fi
            stats620_add_row "$((base+3))" 150 12
            ;;
        mixed)
            stats620_add_row "$((base-1))" 117 12
            stats620_add_row "$((base+3))" 150 14
            stats620_add_row "$((base+5))" 160 19
            sed -i '2s/aa:bb:cc:dd:ee:05/AA:BB:CC:DD:EE:05/' "$raw"
            numbers='43,"tx":7'
            ;;
        scrambled)
            stats620_add_row "$((base+100))" 134 19
            stats620_add_row "$((base-2))" 100 1
            stats620_add_row "$((base+2))" 123 3
            stats620_add_row "$((base+20))" 125 10
            numbers='34,"tx":18'
            ;;
        large)
            stats620_add_row "$((base-1))" 9007199254740992 1
            stats620_add_row "$((base+1))" 9007199254740993 1
            stats620_add_row "$((base+1))" 9007199254740992 1
            stats620_add_row "$((base+60))" 9007199254740995 10
            stats620_add_row "$((base+70))" 9007199254740998 11
            numbers='3,"tx":1'
            flags=',"partial":true'
            ;;
        all-bad)
            stats620_add_row "$((base+2))" 2 3
            stats620_add_row "$((base+1))" 1 1
            stats620_add_row "$((base+2))" 2 2
            stats620_add_row "$((base+1))" 1 2
            numbers='0,"tx":0'
            flags=',"sampled":false,"partial":true'
            ;;
    esac
    if stats620_call rollup "$mid" && [ "$(wc -l < "$daily")" = 1 ] &&
        grep -Fq "\"mac\":\"aa:bb:cc:dd:ee:05\",\"rx\":$numbers,\"name\":\"phone\"$flags}" "$daily"; then test_pass
    else test_fail "同秒、乱序或跨日基线未按实际差分计算"; fi
done

# 核验实际日界。哈瓦那重复午夜用 2025 年，当地 2026 年是否回拨取决于时区库。
havana_end=1793595600
if [ "$(TZ=America/Havana date -d @1793595600 +%z)" = -0400 ]; then havana_end=1793592000; fi
# 第二轮故意不让 date 接受本地日期字符串，只保留按秒数查询当地日历的能力。
stats620_epoch_only() {
    cat >> "$st/hooks" <<'DATE_SHIM'
date() {
    case "$1" in
        -d) case "$2" in @*) ;; *) return 1 ;; esac ;;
        -D) return 1 ;;
    esac
    command date "$@"
}
DATE_SHIM
}

for parser in native epoch; do
    for edge in \
        America/Santiago:2026-09-06:1788667200:1788750000 \
        America/Havana:2026-03-08:1772946000:1773028800 \
        Africa/Cairo:2026-04-24:1776981600:1777064400 \
        America/Santiago:2026-04-04:1775271600:1775361600 \
        Australia/Lord_Howe:2026-10-04:1791034200:1791118800 \
        America/Havana:2025-11-02:1762056000:1762146000 \
        America/Havana:2026-11-01:1793505600:$havana_end \
        America/New_York:2026-11-01:1793505600:1793595600 \
        Asia/Shanghai:2026-04-24:1776960000:1777046400; do
        test_start "归档只统计本地自然日的两侧边界 ($parser $edge)"
        stats620_seed
        [ "$parser" = native ] || stats620_epoch_only
        STATS620_TZ=${edge%%:*}
        span=${edge#*:}
        day=${span%%:*}
        span=${span#*:}
        start=${span%:*}
        end=${span#*:}
        STATS620_AT=$((end+3600))
        STATS620_RETAIN=300000
        STATS620_DAYS=10950
        stats620_add_row "$((start-3601))" 100 1
        stats620_add_row "$((start-60))" 200 2
        stats620_add_row "$start" 250 3
        stats620_add_row "$((start+1800))" 350 4
        stats620_add_row "$((end-1))" 400 7
        stats620_add_row "$end" 600 8
        stats620_add_row "$((end+1800))" 850 9
        if stats620_call rollup "$day" && [ "$(wc -l < "$daily")" = 1 ] &&
            grep -Fq "\"date\":\"$day\"" "$daily" &&
            grep -Fq '"rx":200,"tx":5,"name":"phone"}' "$daily"; then test_pass
        else test_fail "相邻日期重复计费或跳过了本日首尾"; fi
    done
done

test_start "当地 00 点被跳过，重启后仍能找回上一日的最后半小时"
stats620_seed
stats620_epoch_only
STATS620_TZ=America/Santiago
STATS620_AT=1788669200
STATS620_RETAIN=300000
STATS620_DAYS=10950
stats620_add_row 1788665200 100 1
stats620_add_row 1788665400 500 5
: > "$st/in"
if stats620_call sample && grep -qx '2026-09-06' "$marker" &&
    grep -Fq '"date":"2026-09-05"' "$daily" && grep -Fq '"rx":400,"tx":4' "$daily"; then test_pass
else test_fail "午夜跳变后丢掉了上一日的统计"; fi

for failure in skipped invalid no-date wrong-epoch; do
    test_start "不存在或无法证明的当地日期不得归档和裁剪 ($failure)"
    stats620_seed
    stats620_raw
    STATS620_RETAIN=1
    STATS620_TZ=America/Santiago
    target=$mid
    case "$failure" in
        skipped) STATS620_TZ=Pacific/Apia; target=2011-12-30 ;;
        invalid) target=2026-02-29 ;;
        no-date|wrong-epoch)
            echo "$failure" > "$st/date-error"
            cat >> "$st/hooks" <<'DATE_SHIM'
date() {
    case "$1" in
        -d|-D)
            [ "$(cat "$HNC_DIR/date-error")" = wrong-epoch ] || return 1
            echo '20260906:1788660000'
            ;;
        *) command date "$@" ;;
    esac
}
DATE_SHIM
            ;;
    esac
    if stats620_rejected rollup "$target" &&
        { [ "$failure" = skipped ] || [ "$failure" = invalid ] || stats620_rejected sample; } &&
        cmp -s "$raw" "$st/original-raw" &&
        cmp -s "$daily" "$st/original-daily" && [ ! -e "$marker" ]; then test_pass
    else test_fail "未证实的日期被当作已归档，或裁剪了原始数据"; fi
done

test_start "明确指定 UTC 且无法按秒数查询时仍可按公历归档"
stats620_seed
stats620_raw
echo 'date() { case "$1" in -d|-D) return 1 ;; esac; command date "$@"; }' >> "$st/hooks"
if stats620_call rollup "$mid" && grep -Fq "\"date\":\"$mid\"" "$daily" &&
    grep -Fq '"rx":500,"tx":40' "$daily"; then test_pass
else test_fail "纯 UTC 日历回退不可用"; fi

for failure in exit short reversed; do
    test_start "归档排序出错或结果不完整时拒绝发布，解除故障后可恢复 ($failure)"
    stats620_seed
    stats620_raw
    echo "$failure" > "$st/fail-sort"
    if stats620_rejected rollup "$mid" && cmp -s "$raw" "$st/original-raw" && cmp -s "$daily" "$st/original-daily" &&
        [ "$(cat "$st/where-sort")" = data ] &&
        rm "$st/fail-sort" && stats620_call rollup "$mid" && grep -Fq '"rx":500,"tx":40,' "$daily"; then test_pass
    else test_fail "排序失败未拦截、临时目录错误或原始计数被破坏"; fi
done

for which in raw daily line dailyline; do
    test_start "统计读写预算超限保留原件与日期，原件修复后重试 ($which)"
    stats620_seed
    stats620_raw
    echo "$mid" > "$marker"
    case "$which" in
        raw) dd if=/dev/zero of="$raw" bs=1 count=1 seek=33554432 2>/dev/null ;;
        daily) dd if=/dev/zero of="$daily" bs=1 count=1 seek=16777216 2>/dev/null ;;
        line) head -c 65536 /dev/zero | tr '\000' x >> "$raw"; echo >> "$raw" ;;
        dailyline) head -c 65536 /dev/zero | tr '\000' x >> "$daily"; echo >> "$daily" ;;
    esac
    before=$(stat -c '%d:%i:%s' "$raw" "$daily")
    budget_step=rollup
    if stats620_rejected rollup "$mid" && [ "$before" = "$(stat -c '%d:%i:%s' "$raw" "$daily")" ] &&
        budget_step=sample && stats620_rejected sample && [ "$before" = "$(stat -c '%d:%i:%s' "$raw" "$daily")" ] &&
        grep -qx "$mid" "$marker" && cp "$st/original-daily" "$daily" && cp "$st/original-raw" "$raw" &&
        budget_step=retry && stats620_call sample && grep -qx "$today" "$marker" && grep -Fq '"rx":500,"tx":40,' "$daily"; then test_pass
    else test_fail "超过处理预算仍被使用，或原件修复后无法继续，step=$budget_step rc=$? rejected_rc=$sr"; fi
done

test_start "本次追加预计超过 32 MiB 时不得部分写入或推进日期"
stats620_seed
dd if=/dev/zero of="$raw" bs=1 count=1 seek=33554420 2>/dev/null
echo "$today" > "$marker"
if stats620_rejected sample && [ "$(stat -c %s "$raw")" = 33554421 ] &&
    grep -qx "$today" "$marker" && [ ! -e "$daily" ] && grep -q 'stats_raw.jsonl' "$st/logs/stats.log"; then test_pass
else test_fail "追加越过上限，或未给出诊断"; fi

for scenario in missing archived; do
    test_start "重启日期标记缺失时恢复未归档的上一日，已提交结果保留 ($scenario)"
    stats620_seed
    stats620_raw
    expected=500
    if [ "$scenario" = archived ]; then
        expected=700
        printf '{"date":"%s","mac":"aa:bb:cc:dd:ee:05","rx":700,"tx":40}\n' "$mid" >> "$daily"
    fi
    if stats620_call sample && grep -qx "$today" "$marker" && [ "$(grep -c "$mid" "$daily")" = 1 ] &&
        grep -Fq "\"rx\":$expected,\"tx\":40" "$daily" && grep -Fq '"rx":41,"tx":14' "$raw"; then test_pass
    else test_fail "丢失上次归档或按残缺历史覆盖了已提交的值"; fi
done

test_start "旧日期标记已丢且无新流量时，归档失败保留昨日，修复后可重试"
stats620_seed
stats620_raw
: > "$st/in"
echo short > "$st/fail-sort"
if stats620_rejected sample && [ ! -e "$marker" ] &&
    cmp -s "$st/original-raw" "$raw" && cmp -s "$st/original-daily" "$daily" &&
    rm "$st/fail-sort" && stats620_call sample && grep -qx "$today" "$marker" &&
    grep -Fq '"rx":500,"tx":40' "$daily"; then test_pass
else test_fail "丢失日期的失败归档不可恢复或误推进日期"; fi

STATS620_BACKUPS=1
stats620_log_done() {
    local n=0
    while [ "$n" -lt 100 ]; do
        grep -Eq 'logs backup created:|logs backup skipped' "$st/logs/stats.log" 2>/dev/null && return 0
        sleep 0.02 || return 1
        n=$((n+1))
    done
    return 1
}

for dialect in standard legacy; do
    test_start "归档限时不依赖瞬间退出的探测进程 ($dialect)"
    stats620_seed
    echo "$dialect" > "$st/dialect"
    cat >> "$st/hooks" <<'TIMEOUT_HOOK'
timeout() {
    case "$1" in
        --help)
            if grep -qx legacy ./dialect; then echo 'Usage: timeout [-t SECS] [-s SIG] PROG ARGS'; return 1; fi
            echo 'usage: timeout [-s SIGNAL] DURATION COMMAND...'
            return 0 ;;
        -t) grep -qx legacy ./dialect && [ "$2" = 25 ] || return 127; shift 2 ;;
        25) grep -qx standard ./dialect || return 127; shift ;;
        *) return 127 ;;
    esac
    echo bounded > ./bounded
    command timeout 25 "$@"
}
TIMEOUT_HOOK
    new="$st/data/.hnc-stats-logs/$(TZ=UTC0 date +%Y%m%d)/logs.tar.gz"
    if stats620_call rollup "$mid" && stats620_log_done && grep -qx bounded "$st/bounded" &&
        grep -q 'logs backup created:' "$st/logs/stats.log" && [ -s "$new" ] &&
        tar tzf "$new" | grep -qx 'logs/stats.log'; then test_pass
    else test_fail "限时工具被误判为缺失、未使用或未成功完成归档"; fi
done

for failure in late tar gzip corrupt; do
    test_start "归档必须等到压缩结束并验证结果，失败后可恢复 ($failure)"
    stats620_seed
    # 只替换压缩阶段的命令，兼容 standalone BusyBox 优先于 PATH 的内建命令。
    # 外层 stats620_call 的超时仍生效。故障标记放在隔离的工作目录内。
    : > "$st/$failure"
    cat >> "$st/hooks" <<'ARCHIVE_HOOK'
timeout() {
    case "$1" in
        25) shift ;;
        -t) if [ "$2" = 25 ]; then shift 2; else command timeout "$@"; return; fi ;;
        *) command timeout "$@"; return ;;
    esac
    case "$1" in
        tar) shift; tar "$@" ;;
        sh)
            [ "$2" = -c ] && printf '%s\n' "$3" > ./archive-command || return 1
            shift 3
            command sh -c '. ./hooks; . ./archive-command' "$@"
            ;;
        *) return 1 ;;
    esac
}
tar() {
    # 旧命令返回时压缩进程尚未写入，磁盘上只能读到空文件。
    if [ "$1" = czf ] && [ "$2" != - ] && [ -f ./late ]; then : > "$2"; return; fi
    command tar "$@" || return 1
    [ ! -f ./tar ] || return 5
}
gzip() {
    [ ! -f ./late ] || sleep 0.08
    if [ -f ./corrupt ]; then cat >/dev/null; echo corrupt; return 0; fi
    command gzip "$@" || return 1
    [ ! -f ./gzip ] || return 6
}
ARCHIVE_HOOK
    new="$st/data/.hnc-stats-logs/$(TZ=UTC0 date +%Y%m%d)/logs.tar.gz"
    ok=1
    if [ "$failure" != late ]; then
        if stats620_call rollup "$mid" && stats620_log_done && [ ! -e "$new" ] &&
            grep -q 'logs backup skipped' "$st/logs/stats.log" && rm "$st/$failure"; then
            : > "$st/logs/stats.log"
        else ok=0; fi
    fi
    if [ "$ok" = 1 ] && stats620_call rollup "$mid" && stats620_log_done &&
        grep -q 'logs backup created:' "$st/logs/stats.log" && [ -s "$new" ] &&
        tar tzf "$new" | grep -qx 'logs/stats.log'; then test_pass
    else test_fail "未完成的归档被发布，或完整归档未恢复"; fi
done

test_start "日志备份不得覆盖配置目录、删除历史备份或清掉未知同名文件"
stats620_seed
archive="$st/data/.hnc-stats-logs"
old="$st/data/.backup-20210101"
cfg="$st/data/.backup-$(TZ=UTC0 date +%Y%m%d)"
mkdir -m 700 "$archive" "$old" "$cfg" "$archive/20210101"
echo original > "$old/rules.json"
echo config > "$cfg/.hnc-daily-v1"
echo foreign > "$archive/20210101/logs.tar.gz"
new="$archive/$(TZ=UTC0 date +%Y%m%d)/logs.tar.gz"
if stats620_call rollup "$mid" && stats620_log_done &&
    grep -qx original "$old/rules.json" && grep -qx config "$cfg/.hnc-daily-v1" &&
    [ ! -e "$cfg/logs.tar.gz" ] && grep -qx foreign "$archive/20210101/logs.tar.gz" &&
    [ -s "$new" ] && [ "$(stat -c '%a' "$new")" = 600 ] &&
    tar tzf "$new" | grep -qx 'logs/stats.log'; then test_pass
else test_fail "日志轮转破坏配置备份或发布目标不私有"; fi

test_start "日志备份专属目录为软链接时不得越界写入"
stats620_seed
mkdir "$st/foreign"
ln -s "$st/foreign" "$st/data/.hnc-stats-logs"
if stats620_call rollup "$mid" && stats620_log_done &&
    grep -q 'logs backup skipped' "$st/logs/stats.log" &&
    [ -L "$st/data/.hnc-stats-logs" ] && [ -z "$(ls -A "$st/foreign")" ]; then test_pass
else test_fail "归档未拦截链接或未记录原因"; fi

test_start "日志归档轮转核对归属，保留同名但内容已替换的文件"
stats620_seed
archive="$st/data/.hnc-stats-logs"
mkdir -m 700 "$archive"
for name in 20210101 20210102; do
    dir="$archive/$name"
    mkdir -m 700 "$dir"
    echo saved > "$dir/logs.tar.gz"
    chmod 600 "$dir/logs.tar.gz"
    printf 'hnc-stats-v1 %s %s\n' "$name" "$(stat -c '%d:%i:%s:%a:%u' "$dir/logs.tar.gz")" > "$dir/.hnc-owner"
done
echo replaced > "$archive/20210102/other"
mv -f "$archive/20210102/other" "$archive/20210102/logs.tar.gz"
if stats620_call rollup "$mid" && stats620_log_done &&
    [ ! -e "$archive/20210101" ] && grep -qx replaced "$archive/20210102/logs.tar.gz" &&
    [ -s "$archive/$(TZ=UTC0 date +%Y%m%d)/logs.tar.gz" ]; then test_pass
else test_fail "归属不明文件被删或旧归档未轮转"; fi

test_start "日志源为外部链接时跳过异步归档，统计归档不受影响"
stats620_seed
stats620_raw
echo private > "$st/foreign"
ln -s "$st/foreign" "$st/logs/linked"
if stats620_call rollup "$mid" && stats620_log_done &&
    grep -q 'logs backup skipped' "$st/logs/stats.log" && grep -qx private "$st/foreign" &&
    [ ! -e "$st/data/.hnc-stats-logs/$(TZ=UTC0 date +%Y%m%d)" ] && grep -q '"rx":500,"tx":40' "$daily"; then test_pass
else test_fail "归档越过了日志源路径边界"; fi

test_start "日志源超过可读取上限时保留原件、不给出成功归档"
stats620_seed
dd if=/dev/zero of="$st/logs/oversize" bs=1 count=1 seek=33554432 2>/dev/null
if stats620_call rollup "$mid" && stats620_log_done &&
    grep -q 'logs backup skipped' "$st/logs/stats.log" &&
    [ "$(stat -c %s "$st/logs/oversize")" = 33554433 ] &&
    [ ! -e "$st/data/.hnc-stats-logs/$(TZ=UTC0 date +%Y%m%d)" ]; then test_pass
else test_fail "超大日志未得到保护"; fi
