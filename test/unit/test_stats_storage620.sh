#!/system/bin/sh
# 真文件系统 + 隔离的统计读端。PATH 里没有 iptables 或 tc，不接触宿主网络。
stats620_seed() {
    st=$(mktemp -d "$HNC_TEST_DIR/stats.XXXXXX") || return 1
    mkdir "$st/bin" "$st/run" "$st/data" "$st/logs" "$st/tools" || return 1
    cp "$HNC_TEST_DIR/bin"/stats_sample.sh "$HNC_TEST_DIR/bin"/stats_rollup.sh \
        "$HNC_TEST_DIR/bin"/hnc_clock.sh "$st/bin/" || return 1
    for cmd in awk cat chmod cmp cp cut date dirname grep head ls mkdir mktemp mv printf rm rmdir sed sh sleep sort stat tail timeout tr wc; do
        path=$(command -v "$cmd") || return 1
        case "$path" in /*) ln -s "$path" "$st/tools/$cmd" || return 1 ;; esac
    done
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
    # 快速、确定性的日志存档替身，避免测试退出时尚有压缩任务读取目录。
    { echo "#!$HNC_TEST_SH"; cat <<'TAR'
printf 'logs\n' > "$2" || exit 1
echo done > "$HNC_DIR/tar.called"
TAR
    } > "$st/tools/tar"
    chmod +x "$st/tools/tar"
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
    PATH="$st/tools" TZ=UTC0 HNC_TEST_MODE=1 HNC_DIR="$st" STATS_ALL_CMD="$STATS620_CMD" \
        RAW_RETAIN_HOURS="$STATS620_RETAIN" BACKUP_RETAIN_DAYS=1 \
        timeout -s KILL 3 sh "$st/bin/stats_$which.sh" "$@" > "$st/$which.out" 2>&1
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

test_start "聚合器返回部分内容后失败时不得覆盖历史或裁剪原始计数"
stats620_seed
stats620_raw
STATS620_RETAIN=1
real_awk=$(command -v awk)
rm "$st/tools/awk"
cat > "$st/tools/awk" <<AWK
#!$HNC_TEST_SH
for arg in "\$@"; do
    case "\$arg" in ds=*) echo '{"date":"$mid","rx":0}'; exit 7;; esac
done
exec "$real_awk" "\$@"
AWK
chmod +x "$st/tools/awk"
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
    rm "$st/tools/mv"
    cat > "$st/tools/mv" <<MV
#!$HNC_TEST_SH
for arg in "\$@"; do [ "\$arg" != "\$HNC_DIR/data/$name" ] || exit 5; done
exec "$real_mv" "\$@"
MV
    chmod +x "$st/tools/mv"
    if stats620_rejected sample && grep -qx "$mid" "$marker" && cmp -s "$raw" "$st/original-raw" &&
        grep -q '2098-01-01' "$daily" && rm "$st/tools/mv" && ln -s "$real_mv" "$st/tools/mv" &&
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
rm "$st/tools/mv"
cat > "$st/tools/mv" <<MV
#!$HNC_TEST_SH
for arg in "\$@"; do
    if [ "\$arg" = "\$HNC_DIR/data/stats_raw.jsonl" ]; then
        echo ready > "\$HNC_DIR/paused"
        while [ ! -f "\$HNC_DIR/release" ]; do sleep 0.02; done
    fi
done
exec "$real_mv" "\$@"
MV
chmod +x "$st/tools/mv"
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
