#!/system/bin/sh
# 真实归档和采样入口，只读取临时目录中的固定计数。
test_start "跨日前跳不能推进时间、发布旧日、裁掉原始样本或删除日表"
clock_retention_history() (
    export HNC_DIR="$HNC_TEST_DIR" HNC_TEST_MODE=1 TZ=UTC0 BACKUP_RETAIN_DAYS=0
    export STATS_ALL_CMD="cat $HNC_DIR/counts"
    local base=1786147200 t day raw daily marker
    raw="$HNC_DIR/data/stats_raw.jsonl"
    daily="$HNC_DIR/data/stats_daily.jsonl"
    marker="$HNC_DIR/run/stats_last_date"
    printf '%s\n' '02:ab:00:00:00:01 192.0.2.11 wlan2' > "$HNC_DIR/run/devices.flat"
    printf '%s\n' '{"02:ab:00:00:00:01":{"ip":"192.0.2.11","iface":"wlan2"}}' > "$HNC_DIR/data/devices.json"
    for t in 0 300 86400 86700; do
        printf '192.0.2.11 %s 0\n' "$t" > "$HNC_DIR/counts"
        HNC_CLOCK_NOW=$((base+t)) HNC_CLOCK_UPTIME=$((3600+t)) sh "$HNC_DIR/bin/stats_sample.sh" || return 1
    done
    [ -s "$daily" ] && [ -s "$raw" ] && [ -s "$marker" ] || return 1
    for f in "$daily" "$raw" "$marker" "$HNC_DIR/data/clock_hwm"; do cp "$f" "$f.before" || return 1; done
    for day in 3 7 32 91 400; do
        export HNC_CLOCK_NOW=$((base+87000+day*86400)) HNC_CLOCK_UPTIME=90600
        sh "$HNC_DIR/bin/stats_sample.sh" || return 1
        if sh "$HNC_DIR/bin/stats_rollup.sh" 2026-08-08; then return 1; fi
        for f in "$daily" "$raw" "$marker" "$HNC_DIR/data/clock_hwm"; do cmp -s "$f" "$f.before" || return 1; done
    done
    HNC_CLOCK_NOW=$((base+87300)) HNC_CLOCK_UPTIME=90900 sh "$HNC_DIR/bin/stats_sample.sh" &&
        cmp -s "$daily" "$daily.before" && [ "$(wc -l < "$raw")" -eq 5 ]
)
if clock_retention_history; then test_pass; else test_fail "前跳破坏统计原件或校时后未恢复"; fi

test_start "23:55 起仅过 60 或 299 秒不可提前换日，真实午夜恢复，坏时间对不覆盖"
clock_retention_boundary() (
    export HNC_DIR="$HNC_TEST_DIR" TZ=UTC0
    local base=1786233300 clk="$HNC_DIR/bin/hnc_clock.sh" pair="$HNC_DIR/data/clock_anchor"
    HNC_CLOCK_UPTIME=3600 sh "$clk" note "$base" && [ -s "$pair" ] || return 1
    HNC_CLOCK_UPTIME=3660 sh "$clk" sane "$((base+299))" || return 1
    if HNC_CLOCK_UPTIME=3660 sh "$clk" note "$((base+300))"; then return 1; fi
    if HNC_CLOCK_UPTIME=3899 sh "$clk" sane "$((base+300))"; then return 1; fi
    [ "$(cat "$HNC_DIR/data/clock_hwm")" = "$base" ] || return 1
    HNC_CLOCK_UPTIME=3900 sh "$clk" note "$((base+300))" || return 1
    [ "$(cat "$HNC_DIR/data/clock_hwm")" = "$((base+300))" ] || return 1
    printf '%s\n' "broken" > "$pair"
    if HNC_CLOCK_UPTIME=4200 sh "$clk" note "$((base+600))"; then return 1; fi
    [ "$(cat "$pair")" = broken ]
)
if clock_retention_boundary; then test_pass; else test_fail "日期边界或坏时间对被错误接受"; fi

test_start "已归档的日期因向西换区重新出现，第二次午夜合并新增样本"
clock_retention_return_day() (
    export HNC_DIR="$HNC_TEST_DIR" HNC_TEST_MODE=1 TZ=Etc/GMT-1 BACKUP_RETAIN_DAYS=0
    export STATS_ALL_CMD="cat $HNC_DIR/counts"
    local base=1786147200 t daily="$HNC_DIR/data/stats_daily.jsonl"
    printf '%s\n' '{"02:ab:00:00:00:01":{"ip":"192.0.2.11","iface":"wlan2"}}' > "$HNC_DIR/data/devices.json"
    for t in 81900 82500 83100 83400 86100 86400 86700; do
        if [ "$t" = 83400 ]; then
            grep -q '"rx":600,"tx":0' "$daily" || return 1
            TZ=UTC0
        fi
        printf '192.0.2.11 %s 0\n' "$t" > "$HNC_DIR/counts"
        HNC_CLOCK_NOW=$((base+t)) HNC_CLOCK_UPTIME=$((3600+t)) sh "$HNC_DIR/bin/stats_sample.sh" || return 1
    done
    [ "$(wc -l < "$daily")" = 1 ] && grep -q '"rx":4200,"tx":0' "$daily" || return 1
    cp "$daily" "$daily.save" && rm "$HNC_DIR/run/stats_last_date" || return 1
    HNC_CLOCK_NOW=$((base+87000)) HNC_CLOCK_UPTIME=90600 sh "$HNC_DIR/bin/stats_sample.sh" &&
        cmp -s "$daily" "$daily.save"
)
if clock_retention_return_day; then test_pass; else test_fail "第二次午夜跳过了已提交日期的新样本"; fi

test_start "只有换行的时间对视作损坏，拒绝覆盖"
clock_retention_empty_anchor() (
    export HNC_DIR="$HNC_TEST_DIR" HNC_CLOCK_UPTIME=3600 TZ=UTC0
    local file="$HNC_DIR/data/clock_anchor"
    printf '\n' > "$file" && cp "$file" "$file.save" || return 1
    ! sh "$HNC_DIR/bin/hnc_clock.sh" sane 1786147200 &&
        ! sh "$HNC_DIR/bin/hnc_clock.sh" note 1786147200 &&
        cmp -s "$file" "$file.save"
)
if clock_retention_empty_anchor; then test_pass; else test_fail "时间对损坏未被识别"; fi

test_start "目录锁忙时，午夜前的小幅校时不能提前完成归档"
clock_retention_no_publish() (
    export HNC_DIR="$HNC_TEST_DIR" HNC_TEST_MODE=1 TZ=UTC0 BACKUP_RETAIN_DAYS=0
    export STATS_ALL_CMD="cat $HNC_DIR/counts"
    local base=1786233300 t elapsed=0 marker="$HNC_DIR/run/stats_last_date" raw="$HNC_DIR/data/stats_raw.jsonl"
    printf '%s\n' '{"02:ab:00:00:00:01":{"ip":"192.0.2.11","iface":"wlan2"}}' > "$HNC_DIR/data/devices.json"
    printf '192.0.2.11 55 0\n' > "$HNC_DIR/counts"
    exec 7< "$HNC_DIR/data"
    flock -n -x 7 7>&7 || return 1
    for t in 0 240 300; do
        HNC_CLOCK_NOW=$((base+t)) HNC_CLOCK_UPTIME=$((3600+elapsed)) sh "$HNC_DIR/bin/stats_sample.sh" || return 1
        elapsed=$((elapsed+60))
    done
    [ ! -s "$HNC_DIR/data/clock_hwm" ] && [ ! -s "$HNC_DIR/data/stats_daily.jsonl" ] &&
        grep -qx '2026-08-08' "$marker" && [ "$(wc -l < "$raw")" = 2 ] || return 1
    HNC_CLOCK_NOW=$((base+300)) HNC_CLOCK_UPTIME=3900 sh "$HNC_DIR/bin/stats_sample.sh" &&
        grep -qx '2026-08-09' "$marker" && [ "$(wc -l < "$raw")" = 3 ]
)
if clock_retention_no_publish; then test_pass; else test_fail "锁忙时提前跨日或实际午夜没有归档"; fi

clock_retention_rollback() (
    export HNC_DIR="$HNC_TEST_DIR" HNC_TEST_MODE=1 TZ=UTC0 BACKUP_RETAIN_DAYS=0
    export STATS_ALL_CMD="cat $HNC_DIR/counts"
    local base=1786233300 t marker="$HNC_DIR/run/stats_last_date" raw="$HNC_DIR/data/stats_raw.jsonl"
    printf '%s\n' '{"02:ab:00:00:00:01":{"ip":"192.0.2.11","iface":"wlan2"}}' > "$HNC_DIR/data/devices.json"
    for t in "$1" 240 300 360; do
        printf '192.0.2.11 %s 0\n' "$t" > "$HNC_DIR/counts"
        HNC_CLOCK_NOW=$((base+t)) HNC_CLOCK_UPTIME=$((3600+t)) sh "$HNC_DIR/bin/stats_sample.sh" || return 1
    done
    grep -qx '2026-08-09' "$marker" && cp "$raw" "$raw.before" || return 1
    printf '192.0.2.11 420 0\n' > "$HNC_DIR/counts"
    HNC_CLOCK_NOW=$((base+240)) HNC_CLOCK_UPTIME=4020 sh "$HNC_DIR/bin/stats_sample.sh" &&
        grep -qx '2026-08-09' "$marker" && cmp -s "$raw" "$raw.before" || return 1
    HNC_CLOCK_NOW=$((base+480)) HNC_CLOCK_UPTIME=4080 sh "$HNC_DIR/bin/stats_sample.sh" &&
        [ "$(wc -l < "$raw")" = 5 ] && tail -n 1 "$raw" | grep -q '"rx":420,"tx":0'
)
for first in 0 180; do
    test_start "凌晨跨日回拨不能把累积计数写回已结算的昨天（首拍距离午夜 $((300-first)) 秒）"
    if clock_retention_rollback "$first"; then test_pass; else test_fail "回拨重开旧日或恢复后没有采样"; fi
done

test_start "重启后同日可推进水位，未确认的新墙钟不能建立提前换日的时间对"
clock_retention_reboot() (
    export HNC_DIR="$HNC_TEST_DIR" TZ=UTC0
    local base=1786233240 boot clk="$HNC_DIR/bin/hnc_clock.sh" pair="$HNC_DIR/data/clock_anchor"
    printf '%s\n' "$base" > "$HNC_DIR/data/clock_hwm"
    printf '%s 60000 01234567-0123-0123-0123-0123456789ab\n' "$base" > "$pair" || return 1
    HNC_CLOCK_UPTIME=60 sh "$clk" note "$((base+300))" &&
        [ "$(cat "$HNC_DIR/data/clock_hwm")" = "$((base+300))" ] || return 1
    if HNC_CLOCK_UPTIME=120 sh "$clk" sane "$((base+360))"; then return 1; fi
    # HTTP 服务确认新时间对后才允许按本次开机的经过时间换日。
    IFS= read -r boot 2>/dev/null < /proc/sys/kernel/random/boot_id || boot=-
    printf '%s 60 %s\n' "$((base+300))" "$boot" > "$pair" &&
        HNC_CLOCK_UPTIME=120 sh "$clk" sane "$((base+360))"
)
if clock_retention_reboot; then test_pass; else test_fail "短重启后脚本把同日采样当作已确认的时间对"; fi
