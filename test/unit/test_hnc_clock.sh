#!/system/bin/sh
# test/unit/test_hnc_clock.sh — v5.20 bin/hnc_clock.sh 时钟健壮性 helper + 各 shell 写入器的闸门

CLK="$HNC_REPO_ROOT/bin/hnc_clock.sh"
T2026=1790000000   # 2026-09-21

clk() {
    HNC_DIR="$HNC_TEST_DIR" sh "$CLK" "$@"
}

# ═══ sane ════════════════════════════════════════════════
test_start "hnc_clock sane: 1970 / 2000 / 2024 不可信, 2026 可信"
r1970=0; HNC_CLOCK_NOW=0 clk sane || r1970=1
r2000=0; HNC_CLOCK_NOW=946684800 clk sane || r2000=1
r2024=0; HNC_CLOCK_NOW=1735000000 clk sane || r2024=1
r2026=0; HNC_CLOCK_NOW=$T2026 clk sane || r2026=1
rbad=0; HNC_CLOCK_NOW=abc clk sane || rbad=1
assert_eq "1 1 1 0 1" "$r1970 $r2000 $r2024 $r2026 $rbad" "年份闸门" && test_pass

test_start "hnc_clock sane: 落后高水位 > 600s 不可信, 容忍 600s 内的回拨"
HNC_CLOCK_UPTIME=1000 clk note "$T2026"
a=0; HNC_CLOCK_NOW=$((T2026 - 1000)) clk sane || a=1
b=0; HNC_CLOCK_NOW=$((T2026 - 500)) clk sane || b=1
c=0; HNC_CLOCK_UPTIME=87400 HNC_CLOCK_NOW=$((T2026 + 86400)) clk sane || c=1
assert_eq "1 0 0" "$a $b $c" "高水位闸门" && test_pass

# ═══ note ════════════════════════════════════════════════
test_start "hnc_clock note: 推进高水位(节流 300s), 不可信时不写"
HNC_CLOCK_NOW=100 clk note
v0=$([ -f "$HNC_TEST_DIR/data/clock_hwm" ] && echo written || echo none)
HNC_CLOCK_NOW=$T2026 clk note
v1=$(cat "$HNC_TEST_DIR/data/clock_hwm" 2>/dev/null)
HNC_CLOCK_NOW=$((T2026 + 100)) clk note
v2=$(cat "$HNC_TEST_DIR/data/clock_hwm" 2>/dev/null)
HNC_CLOCK_NOW=$((T2026 + 400)) clk note
v3=$(cat "$HNC_TEST_DIR/data/clock_hwm" 2>/dev/null)
assert_eq "none $T2026 $T2026 $((T2026 + 400))" "$v0 $v1 $v2 $v3" "高水位推进(1970 不写)" && test_pass

# ═══ jump ════════════════════════════════════════════════
test_start "hnc_clock jump: 墙钟与 uptime 偏差 > 600s 判跳变(前跳/回跳), 重启不误判"
o1=$(HNC_CLOCK_NOW=$T2026 HNC_CLOCK_UPTIME=1000 clk jump t); r1=$?
o2=$(HNC_CLOCK_NOW=$((T2026 + 300)) HNC_CLOCK_UPTIME=1300 clk jump t); r2=$?
o3=$(HNC_CLOCK_NOW=$((T2026 + 7500)) HNC_CLOCK_UPTIME=1600 clk jump t); r3=$?
o4=$(HNC_CLOCK_NOW=$((T2026 + 3900)) HNC_CLOCK_UPTIME=1900 clk jump t); r4=$?
o5=$(HNC_CLOCK_NOW=$((T2026 + 9000)) HNC_CLOCK_UPTIME=50 clk jump t); r5=$?
assert_eq "1 1 0 0 1" "$r1 $r2 $r3 $r4 $r5" "跳变判定" && \
    assert_eq "6900" "$o3" "前跳偏差" && \
    assert_eq "-3900" "$o4" "回跳偏差" && test_pass

# ═══ stats_sample 闸门 ══════════════════════════════════════
seed_devices_clk() {
    cat > "$HNC_TEST_DIR/data/devices.json" <<EOF
{"aa:bb:cc:dd:ee:01":{"ip":"192.168.43.10","mac":"aa:bb:cc:dd:ee:01"}}
EOF
    printf '%s\n' "192.168.43.10 111 222" > "$HNC_TEST_DIR/stats_all.in"
}
ss_clk() {
    HNC_DIR="$HNC_TEST_DIR" HNC_TEST_MODE=1 STATS_ALL_CMD="cat $HNC_TEST_DIR/stats_all.in" \
        sh "$HNC_REPO_ROOT/bin/stats_sample.sh" >/dev/null 2>&1
}

test_start "stats_sample: 时钟落后高水位 → 不采样、不写 stats_last_date"
seed_devices_clk
echo 9999999999 > "$HNC_TEST_DIR/data/clock_hwm"
ss_clk
assert_file_not_exists "$HNC_TEST_DIR/data/stats_raw.jsonl" "不可信时不能写采样" && \
    assert_file_not_exists "$HNC_TEST_DIR/run/stats_last_date" "不可信时不能写跨日标记" && \
    assert_contains "$(cat "$HNC_TEST_DIR/logs/stats.log" 2>/dev/null)" "clock not trustworthy" && test_pass

test_start "stats_sample: 时钟可信 → 正常采样并推进高水位"
seed_devices_clk
ss_clk
assert_file_exists "$HNC_TEST_DIR/data/stats_raw.jsonl" && \
    assert_file_exists "$HNC_TEST_DIR/data/clock_hwm" "应记下高水位" && test_pass

# ═══ stats_rollup 闸门 ══════════════════════════════════════
test_start "stats_rollup: 时钟不可信 → 不清理 daily、不建 .backup"
echo 9999999999 > "$HNC_TEST_DIR/data/clock_hwm"
echo '{"date":"2026-01-01","mac":"aa:bb:cc:dd:ee:01","rx":1,"tx":1}' > "$HNC_TEST_DIR/data/stats_daily.jsonl"
echo '{"ts":1767225600,"mac":"aa:bb:cc:dd:ee:01","rx":1,"tx":1}' > "$HNC_TEST_DIR/data/stats_raw.jsonl"
HNC_DIR="$HNC_TEST_DIR" HNC_TEST_MODE=1 sh "$HNC_REPO_ROOT/bin/stats_rollup.sh" 2026-01-01 >/dev/null 2>&1
assert_contains "$(cat "$HNC_TEST_DIR/data/stats_daily.jsonl")" '"date":"2026-01-01"' "daily 不能被清" && \
    assert_contains "$(cat "$HNC_TEST_DIR/data/stats_raw.jsonl")" '"ts":1767225600' "raw 不能被清" && \
    assert_eq "" "$(ls -d "$HNC_TEST_DIR"/data/.backup-* 2>/dev/null)" "不能建备份目录" && test_pass

# ═══ cleanup_stale_rules 闸门 ═══════════════════════════════
test_start "cleanup_stale_rules: 时钟不可信 → 跳过 TTL 判定"
echo 9999999999 > "$HNC_TEST_DIR/data/clock_hwm"
cat > "$HNC_TEST_DIR/data/rules.json" <<'EOF'
{"version":1,"stale_rule_ttl_days":30,"devices":{"cc:cc:cc:cc:cc:07":{"mark_id":7,"down_mbps":5,"limit_enabled":true,"last_seen_persist":1000}},"blacklist":[],"whitelist":[]}
EOF
echo '{}' > "$HNC_TEST_DIR/data/devices.json"
HNC_DIR="$HNC_TEST_DIR" HNC="$HNC_TEST_DIR" HNC_TEST_MODE=1 sh "$HNC_REPO_ROOT/bin/cleanup_stale_rules.sh" >/dev/null 2>&1
assert_contains "$(cat "$HNC_TEST_DIR/logs/cleanup_stale.log" 2>/dev/null)" "clock not trustworthy" && \
    assert_contains "$(cat "$HNC_TEST_DIR/data/rules.json")" "cc:cc:cc:cc:cc:07" "规则不能被删" && test_pass

# 时钟运算在 Android mksh 上只有 32 位。超界测试值按字符串传递。
test_start "时间上下界和 600 秒回拨容差均包含端点"
hc_edges() {
    local f="$HNC_TEST_DIR/data/clock_hwm" bad
    clk sane 1735689600 && clk sane 2145916800 || return 1
    for bad in 1735689599 2145916801 2147483648 6084967296 9999999999 01790000000 '1790000000 +1'; do
        if clk sane "$bad"; then return 1; fi
    done
    printf '2145916800\n' > "$f"
    clk sane 2145916200 && ! clk sane 2145916199 && ! clk note 2145916199 &&
        clk note 2145916800 && [ "$(cat "$f")" = 2145916800 ]
}
if hc_edges; then test_pass; else test_fail "错误接受越界时间或错误拒绝边界"; fi

test_start "超界、损坏和多行高水位阻止写入，不能因回绕或提取数字而放行"
hc_corrupt() {
    local f="$HNC_TEST_DIR/data/clock_hwm" v
    for v in 2145916801 2147483648 4294967296 9999999999 18446744073709551617 '+123' '-123' '17x' '1 2' '' ' ' '0\n1' '0\n' '1\0002'; do
        printf '%b\n' "$v" > "$f"
        cp "$f" "$HNC_TEST_DIR/original" || return 1
        if clk sane "$T2026" || clk note "$T2026" || ! cmp -s "$f" "$HNC_TEST_DIR/original"; then
            printf '未保护的高水位 [%s]\n' "$v"
            return 1
        fi
    done
}
if hc_corrupt; then test_pass; else test_fail "无效高水位被当成可信值或被覆写"; fi

test_start "十进制高水位允许首尾空白、前导零或无末尾换行，按字节限制长度"
hc_decimal() {
    local f="$HNC_TEST_DIR/data/clock_hwm"
    printf ' \t\r\v\f0001790000000 \r\n' > "$f"
    clk sane 1789999400 && ! clk sane 1789999399 || return 1
    printf '%063d\n' 1790000000 > "$f"
    clk sane 1789999400 && ! clk sane 1789999399 || return 1
    printf '%064d\n' 1790000000 > "$f"
    ! clk sane 1790000000 || return 1
    printf '0' > "$f"
    clk sane 1790000000 && clk note 1790000000 || return 1
    printf '1790000000' > "$f"
    clk note 1790000299 && [ "$(cat "$f")" = 1790000000 ] &&
        clk note 1790000300 && [ "$(cat "$f")" = 1790000300 ]
}
if hc_decimal; then test_pass; else test_fail "十进制读取、64 字节上限或 300 秒节流有误"; fi

test_start "时钟锁忙或等待写入期间记录已被更新时，不得覆盖较新的高水位"
hc_lock() (
    HNC_DIR="$HNC_TEST_DIR"; export HNC_DIR
    . "$CLK"
    local f="$HNC_DIR/data/clock_hwm"
    echo 1790000000 > "$f"
    if command -v flock >/dev/null 2>&1; then
        (
            flock -n -x 7 7>&7 && ! hnc_clock_note 1790000900 && [ "$(cat "$f")" = 1790000000 ]
        ) 7< "$HNC_DIR/data" || return 1
    fi
    # 模拟获锁前另一个写入器已经发布了更晚的时间。
    flock() { echo 1790000950 > "$HNC_DIR/data/clock_hwm"; }
    hnc_clock_note 1790000900 && [ "$(cat "$f")" = 1790000950 ]
)
if hc_lock; then test_pass; else test_fail "目录互斥失败或发布前未复核高水位"; fi

test_start "原子改名失败需保留旧记录、报告错误，且不遗留临时文件"
hc_write_failed() (
    HNC_DIR="$HNC_TEST_DIR"; export HNC_DIR
    . "$CLK"
    echo 1790000000 > "$HNC_DIR/data/clock_hwm"
    echo '1790000000 1000' > "$HNC_DIR/run/clock.x"
    mv() { return 1; }
    if hnc_clock_note 1790000500; then return 1; fi
    local rc=0
    HNC_CLOCK_UPTIME=1001 hnc_clock_jump x 1790003000 >/dev/null || rc=$?
    [ "$rc" -gt 1 ] && [ "$(cat "$HNC_DIR/data/clock_hwm")" = 1790000000 ] &&
        [ "$(cat "$HNC_DIR/run/clock.x")" = '1790000000 1000' ] || return 1
    set -- "$HNC_DIR"/data/clock_hwm.tmp.* "$HNC_DIR"/run/clock.x.tmp.*
    [ ! -e "$1" ] && [ ! -e "$2" ]
)
if hc_write_failed; then test_pass; else test_fail "写入错误被隐藏，或历史记录被破坏"; fi

test_start "高水位和跳变记录拒绝链接与管道，不阻塞也不改写外部文件"
hc_special() {
    local initial="$HNC_TEST_DIR/original" f="$HNC_TEST_DIR/data/clock_hwm" s="$HNC_TEST_DIR/run/clock.x" kind rc
    echo 1790000000 > "$initial"
    for kind in symlink hardlink fifo; do
        case "$kind" in
            symlink) ln -s "$initial" "$f" && ln -s "$initial" "$s" || return 1 ;;
            hardlink) ln "$initial" "$f" && ln "$initial" "$s" || return 1 ;;
            fifo) mkfifo "$f" "$s" || return 1 ;;
        esac
        for op in 'sane 1790000500' 'note 1790000500' 'jump x 1790000500'; do
            rc=0
            HNC_DIR="$HNC_TEST_DIR" HNC_CLOCK_UPTIME=1000 timeout -s KILL 2 "$HNC_TEST_SH" "$CLK" $op >/dev/null 2>&1 || rc=$?
            [ "$rc" -gt 0 ] && [ "$rc" -lt 124 ] || return 1
        done
        [ "$(cat "$initial")" = 1790000000 ] && rm "$f" "$s" || return 1
    done
}
if hc_special; then test_pass; else test_fail "错误跟随链接、阻塞或覆盖异常对象"; fi

test_start "跳变只计算合法基准，正负 600 秒均不触发，拒绝非数字与跨目录名称"
hc_delta() {
    local st="$HNC_TEST_DIR/run/clock.t" v rc out
    echo '1790000000 1000' > "$st"
    HNC_CLOCK_UPTIME=1100 clk jump t 1790000700 >/dev/null; rc=$?
    [ "$rc" = 1 ] || return 1
    HNC_CLOCK_UPTIME=1200 clk jump t 1790000200 >/dev/null; rc=$?
    [ "$rc" = 1 ] || return 1
    out=$(HNC_CLOCK_UPTIME=1300 clk jump t 1790000901) && [ "$out" = 601 ] || return 1
    out=$(HNC_CLOCK_UPTIME=1400 clk jump t 1790000400) && [ "$out" = -601 ] || return 1
    for v in 9999999999 4294967297 09 '1+2'; do
        rc=0; HNC_CLOCK_UPTIME="$v" clk jump t 1790000500 >/dev/null 2>&1 || rc=$?
        [ "$rc" -gt 1 ] && [ "$(cat "$st")" = '1790000400 1400' ] || return 1
    done
    rc=0; HNC_CLOCK_UPTIME=1500 clk jump t 9999999999 >/dev/null || rc=$?
    [ "$rc" -gt 1 ] && [ "$(cat "$st")" = '1790000400 1400' ] || return 1
    mkdir "$HNC_TEST_DIR/run/clock.foo" || return 1
    rc=0; HNC_CLOCK_UPTIME=1500 clk jump foo/../other 1790000500 >/dev/null || rc=$?
    [ "$rc" -gt 1 ] && [ ! -e "$HNC_TEST_DIR/run/other" ] || return 1
    echo '9999999999 9999999999' > "$st"
    rc=0; out=$(HNC_CLOCK_UPTIME=1500 clk jump t 1790000500) || rc=$?
    [ "$rc" = 1 ] && [ -z "$out" ] && [ "$(cat "$st")" = '1790000500 1500' ]
}
if hc_delta; then test_pass; else test_fail "跳变边界、文件名或历史基准处理异常"; fi

test_start "时钟命令失败不能因残留输出或未生效的改名而报成功"
hc_failed_tool() (
    HNC_DIR="$HNC_TEST_DIR"; export HNC_DIR
    . "$CLK"
    unset HNC_CLOCK_NOW
    date() { echo 1790000500; return 1; }
    if hnc_clock_sane || hnc_clock_note; then return 1; fi
    echo 1790000000 > "$HNC_DIR/data/clock_hwm"
    mv() { rm -f "$2"; }
    if hnc_clock_note 1790000500; then return 1; fi
    [ "$(cat "$HNC_DIR/data/clock_hwm")" = 1790000000 ] || return 1
    # 回写跳变基准和推进高水位使用相同的读回要求。
    echo '1790000000 1000' > "$HNC_DIR/run/clock.x"
    local rc=0
    HNC_CLOCK_UPTIME=1001 hnc_clock_jump x 1790003000 >/dev/null || rc=$?
    [ "$rc" -gt 1 ]
)
if hc_failed_tool; then test_pass; else test_fail "工具退出码或实际写入结果未被核对"; fi

test_start "空跳变基准可重建，高水位空文件不能被当作首次启动"
hc_empty() {
    local rc=0
    : > "$HNC_TEST_DIR/data/clock_hwm"
    ! clk sane 1790000000 && ! clk note 1790000000 && [ ! -s "$HNC_TEST_DIR/data/clock_hwm" ] || return 1
    : > "$HNC_TEST_DIR/run/clock.x"
    HNC_CLOCK_UPTIME=1001 clk jump x 1790003000 || rc=$?
    [ "$rc" = 1 ] && [ "$(cat "$HNC_TEST_DIR/run/clock.x")" = '1790003000 1001' ]
}
if hc_empty; then test_pass; else test_fail "损坏基准未恢复或意外重置高水位"; fi
