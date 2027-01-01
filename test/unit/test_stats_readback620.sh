#!/system/bin/sh
# 真实 stats_all 脚本配独立命令替身。无论权限和超时都不读取宿主网络。
stats620_setup() {
    mock_setup
    export HNC_DIR="$HNC_TEST_DIR" HNC_IPT="$MOCK_BIN_DIR/iptables" HNC_IP6T="$MOCK_BIN_DIR/ip6tables"
    sr="$HNC_DIR/run"
    sm="aa:bb:cc:dd:ee:05"
    so="$HNC_DIR/stats.result"
    sq="$HNC_DIR/bin/iptables_manager.sh"
    printf '%s\t192.0.2.5\twlan2\n' "$sm" > "$sr/devices.flat"
    echo wlan2 > "$sr/iface.cache"
    echo ACTIVE:wlan2 > "$sr/hnc_state"
    for tool in iptables ip6tables; do
        { echo "#!$HNC_TEST_SH"; cat <<'MOCK'
family=4; case "$0" in */ip6tables) family=6 ;; esac
echo "$family $*" >> "$MOCK_LOG"
mode=ok
if [ -f "$HNC_DIR/mode$family" ]; then read -r mode < "$HNC_DIR/mode$family"; fi
if [ "$1" = -w ]; then
    case "$mode" in legacy) exit 2 ;; busy) exit 4 ;; esac
    shift 2
fi
case "$*" in
    "-t mangle -L HNC_STATS -nvx")
        case "$mode" in
            deny) echo 'Permission denied' >&2; exit 4 ;;
            timeout) exit 124 ;;
            hang) exec sleep 10 ;;
            unsupported) echo "can't initialize ip6tables table 'mangle': Table does not exist (do you need to insmod?)" >&2; exit 3 ;;
            absent|lost|ambiguous) echo 'No chain/target/match by that name.' >&2; exit 1 ;;
            empty) exit 0 ;;
            error_only) echo 'No chain/target/match by that name.' >&2; exit 4 ;;
            drop_lock) echo 99999999 > "$HNC_DIR/run/stats_v6.lock/pid" ;;
            huge) head -c 1048577 /dev/zero; exit 0 ;;
        esac
        if [ "$mode" != raw ]; then
            echo 'Chain HNC_STATS (1 references)'
            echo ' pkts bytes target prot opt in out source destination'
        fi
        case "$mode" in
            nocounters) exit 0 ;;
            malformed) echo '1 ? RETURN all -- * * 0.0.0.0/0 192.0.2.5'; exit 0 ;;
            badtail) echo '1 5 RETURN'; exit 0 ;;
            large) echo '1 9007199254740993 RETURN all -- * * 0.0.0.0/0 192.0.2.5/32'; exit 0 ;;
            max) echo '1 9223372036854775807 RETURN all -- * * 0.0.0.0/0 192.0.2.5'; exit 0 ;;
            zero) echo '0 0 RETURN all * * 192.0.2.5 0.0.0.0/0'; exit 0 ;;
        esac
        if [ "$family" = 4 ]; then
            echo '20 8192 RETURN all -- * * 0.0.0.0/0 192.0.2.5'
            echo '10 4096 RETURN all * * 192.0.2.5/32 0.0.0.0/0'
        else
            echo '5 1024 RETURN all * * ::/0 ::/0 MAC AA:BB:CC:DD:EE:05'
            [ -f "$HNC_DIR/removed" ] || echo '4 512 RETURN all -- * * ::/0 2001:DB8::5/128'
        fi
        [ "$mode" != partial ] || exit 1
        ;;
    "-t mangle -S")
        [ "$mode" != ambiguous ] || exit 0
        echo '-P FORWARD ACCEPT'
        [ "$mode" = absent ] || echo '-N HNC_STATS' ;;
    "-t mangle -L -n") [ "$mode" != deny ] || { echo 'Permission denied' >&2; exit 4; } ;;
    "-t mangle -L HNC_STATS -n") [ "$mode" != deny ] || exit 4 ;;
    "-t mangle -N HNC_STATS") [ "$mode" != deny ] || exit 4 ;;
    "-t mangle -S HNC_STATS") echo '-N HNC_STATS' ;;
    "-t mangle -D HNC_STATS -d 2001:db8::5/128 -j RETURN")
        [ ! -f "$HNC_DIR/removed" ] || exit 1
        : > "$HNC_DIR/removed" ;;
    *" -D "*) exit 1 ;;
esac
exit 0
MOCK
        } > "$MOCK_BIN_DIR/$tool"
        chmod +x "$MOCK_BIN_DIR/$tool"
    done
    printf '#!%s\nexit 0\n' "$HNC_TEST_SH" > "$MOCK_BIN_DIR/ip"
    chmod +x "$MOCK_BIN_DIR/ip"
}
stats620_done() {
    unset HNC_IPT HNC_IP6T HNC_DIR
    mock_teardown
}
# BusyBox 独立模式下 ip、mv 内置命令优先于 PATH。用同一份临时目录替身，
# 故障时只终止正在执行维护的测试子进程。
stats620_run() {
    timeout 5 sh -c '
        ip() { "$HNC_DIR/mock_bin/ip" "$@"; }
        mv() {
            case "$*" in
                */stats_v6_retired) [ ! -e "$HNC_DIR/fail-retired" ] || return 1 ;;
            esac
            command mv "$@" || return 1
            case "$*" in
                */stats_v6_map) [ ! -e "$HNC_DIR/kill-map" ] || kill -KILL "$$" ;;
                */stats_v6_retired) [ ! -e "$HNC_DIR/kill-retired" ] || kill -KILL "$$" ;;
            esac
        }
        . "$0"
    ' "$sq" "$@"
}
stats620_exec() {
    echo "$1" > "$HNC_DIR/mode4"
    echo "$2" > "$HNC_DIR/mode6"
    sc=0
    stats620_run "${3:-stats_all}" > "$so" 2>"$so.err" || sc=$?
    [ "$sc" != 124 ] && [ "$sc" != 137 ]
}
stats620_counters() {
    echo "2001:0db8:0:0:0:0:0:5 $sm" > "$sr/stats_v6_map"
    echo "$sm 8 17" > "$sr/stats_v6_retired"
}
stats620_fail() {
    test_fail "$1 rc=$sc output=$(head -c 100 "$so") err=$(head -c 150 "$so.err")"
}

test_start "双栈统计：legacy/nft、大小写 MAC、压缩 IPv6、退休流量和无头数据行"
stats620_setup
stats620_counters
if stats620_exec ok ok && [ "$sc" = 0 ] && [ "$(cat "$so")" = "192.0.2.5 8712 5137" ] &&
    timeout 5 sh "$sq" stats_all families > "$so" && [ "$(cat "$so")" = "192.0.2.5 8712 5137 8192 4096 520 1041 8 17" ] &&
    stats620_exec raw raw && [ "$sc" = 0 ] && [ "$(cat "$so")" = "192.0.2.5 8712 5137" ] &&
    [ ! -e "$sr/stats_v6.lock" ]; then test_pass
else stats620_fail "双栈合并或锁释放错误"; fi
stats620_done

test_start "双栈统计：旧 xtables 仅在不识别 -w 2 时兼容，锁超时不重试无等待模式"
stats620_setup
HNC_IPT="$HNC_IPT -w 2"; HNC_IP6T="$HNC_IP6T -w 2"
if stats620_exec legacy legacy && [ "$sc" = 0 ] && [ "$(cat "$so")" = '192.0.2.5 8192 5120' ] &&
    [ "$(grep -c '^[46] -w 2 -t mangle -L HNC_STATS -nvx$' "$MOCK_LOG")" = 2 ] &&
    : > "$MOCK_LOG" && stats620_exec ok busy && [ "$sc" != 0 ] &&
    [ ! -s "$so" ] && [ "$(grep -c '^6 ' "$MOCK_LOG")" = 1 ]; then test_pass
else stats620_fail "旧参数兼容被误拒绝或把锁超时降级"; fi
stats620_done

test_start "双栈统计：确认没有计数器可为空，已挂零流量应输出两个整数零"
stats620_setup
if stats620_exec nocounters nocounters && [ "$sc" = 0 ] && [ ! -s "$so" ] &&
    stats620_exec zero nocounters && [ "$sc" = 0 ] && [ "$(cat "$so")" = '192.0.2.5 0 0' ]; then test_pass
else stats620_fail "零与空链混淆"; fi
stats620_done

test_start "双栈统计：旧 JSON 兼容，损坏的清单与相同 IP 的冲突 MAC 不发布总量"
stats620_setup
rm "$sr/devices.flat"
printf '{\n"%s": {"mac":"%s", "ip": "192.0.2.5"}\n}\n' "$sm" "$sm" > "$HNC_DIR/data/devices.json"
if stats620_exec ok ok && [ "$sc" = 0 ] && [ "$(cat "$so")" = '192.0.2.5 8192 5120' ] &&
    echo '{"aa:bb:cc:dd:ee:05":{"ip":"192.0.2.5"}' > "$HNC_DIR/data/devices.json" &&
    stats620_exec ok ok && [ "$sc" != 0 ] && [ ! -s "$so" ] &&
    printf '%s 192.0.2.5\naa:bb:cc:dd:ee:07 192.0.2.5\n' "$sm" > "$sr/devices.flat" &&
    stats620_exec ok ok && [ "$sc" != 0 ] && [ ! -s "$so" ]; then test_pass
else stats620_fail "地址归属未正确核验"; fi
stats620_done

for fault in 'deny ok' 'ok deny' 'deny deny' 'timeout ok' 'ok timeout' 'partial ok' 'ok partial' \
    'ok error_only' 'ok lost' 'ok ambiguous' 'ok empty' 'empty ok' 'malformed ok' 'ok badtail' 'huge ok' 'ok hang'; do
    test_start "双栈统计：$fault 不发布另一族或截断的总量，故障解除可重读"
    stats620_setup
    if stats620_exec "${fault% *}" "${fault#* }" && [ "$sc" != 0 ] && [ ! -s "$so" ] &&
        [ ! -e "$sr/stats_v6.lock" ] && stats620_exec ok ok && [ "$sc" = 0 ] &&
        [ "$(cat "$so")" = '192.0.2.5 8192 5120' ]; then test_pass
    else stats620_fail "$fault 发出部分结果、遗留锁或未返回错误"; fi
    stats620_done
done

for reason in unsupported absent missing; do
    test_start "双栈统计：IPv6 $reason 无既有归属才按 v4 读取"
    stats620_setup
    if [ "$reason" = missing ]; then HNC_IP6T="$MOCK_BIN_DIR/missing-v6"; fi
    if stats620_exec ok "$reason" && [ "$sc" = 0 ] && [ "$(cat "$so")" = '192.0.2.5 8192 4096' ] &&
        : > "$sr/stats_v6_map" && stats620_exec ok "$reason" && [ "$sc" != 0 ] && [ ! -s "$so" ] &&
        stats620_counters && stats620_exec ok "$reason" && [ "$sc" != 0 ] && [ ! -s "$so" ]; then test_pass
    else stats620_fail "$reason 降级条件误判"; fi
    stats620_done
done

test_start "双栈统计：64 位整数不损失个位，超过 int64 饱和"
stats620_setup
echo "2001:db8::5 $sm" > "$sr/stats_v6_map"
if stats620_exec large ok && [ "$sc" = 0 ] && [ "$(cat "$so")" = '192.0.2.5 9007199254741505 1024' ] &&
    stats620_exec max ok && [ "$sc" = 0 ] && [ "$(cat "$so")" = '192.0.2.5 9223372036854775807 1024' ]; then test_pass
else stats620_fail "计数损失或溢出"; fi
stats620_done

test_start "双栈统计：锁被替换后不得误解锁或发布本轮数据"
stats620_setup
if stats620_exec ok drop_lock && [ "$sc" != 0 ] && [ ! -s "$so" ] &&
    [ "$(cat "$sr/stats_v6.lock/pid")" = 99999999 ] && stats620_exec ok ok && [ "$sc" = 0 ]; then test_pass
else stats620_fail "丢失锁后误发布或无法回收过期锁"; fi
stats620_done

test_start "双栈统计：拒绝锁/结转数据管道、软链接或损坏数值，不修改外部内容"
stats620_setup
echo untouched > "$sr/external"
mkdir "$sr/stats_v6.lock"
if mkfifo "$sr/stats_v6.lock/pid" && stats620_exec ok ok && [ "$sc" = 11 ] && [ ! -s "$so" ] &&
    [ -p "$sr/stats_v6.lock/pid" ] && rm "$sr/stats_v6.lock/pid" && rmdir "$sr/stats_v6.lock" &&
    ln -s "$sr/external" "$sr/stats_v6_retired" && stats620_exec ok ok && [ "$sc" != 0 ] && [ ! -s "$so" ] &&
    rm "$sr/stats_v6_retired" && mkfifo "$sr/stats_v6_map" &&
    stats620_exec ok ok && [ "$sc" != 0 ] && [ ! -s "$so" ] && rm "$sr/stats_v6_map" &&
    echo "$sm 10 -8" > "$sr/stats_v6_retired" && stats620_exec ok ok &&
    [ "$sc" != 0 ] && [ ! -s "$so" ] && [ "$(cat "$sr/external")" = untouched ]; then test_pass
else stats620_fail "文件检查未拒绝或超时"; fi
stats620_done

for fault in 'deny ok' 'ok deny' 'ok partial'; do
    test_start "统计维护：$fault 读失败保留原始归属和已结转字节，禁止删除旧 /128"
    stats620_setup
    stats620_counters
    cp "$sr/stats_v6_map" "$sr/map.orig"
    cp "$sr/stats_v6_retired" "$sr/ret.orig"
    if stats620_exec "${fault% *}" "${fault#* }" ensure_stats_online && [ "$sc" != 0 ] &&
        cmp -s "$sr/map.orig" "$sr/stats_v6_map" && cmp -s "$sr/ret.orig" "$sr/stats_v6_retired" &&
        [ ! -e "$sr/stats_v6.lock" ] && ! grep -q ' -D HNC_STATS -d .*:' "$MOCK_LOG"; then test_pass
    else stats620_fail "错误清除已有计数"; fi
    stats620_done
done

test_start "统计维护：过期 IPv6 下行量仅结转一次，设备累计值不变"
stats620_setup
stats620_counters
if stats620_exec ok ok ensure_stats_online && [ "$sc" = 0 ] && [ -f "$HNC_DIR/removed" ] &&
    [ ! -s "$sr/stats_v6_map" ] && [ "$(cat "$sr/stats_v6_retired")" = "$sm 520 17" ] &&
    stats620_exec ok ok ensure_stats_online && [ "$sc" = 0 ] &&
    stats620_exec ok ok && [ "$sc" = 0 ] && [ "$(cat "$so")" = '192.0.2.5 8712 5137' ]; then test_pass
else stats620_fail "重复结转或丢失旧地址字节"; fi
stats620_done

test_start "统计维护：结转第二份状态写入失败保留原地址归属，不删除内核旧规则"
stats620_setup
stats620_counters
cp "$sr/stats_v6_map" "$sr/map.orig"
cp "$sr/stats_v6_retired" "$sr/ret.orig"
: > "$HNC_DIR/fail-retired"
if stats620_exec ok ok ensure_stats_online && [ "$sc" != 0 ] &&
    cmp -s "$sr/map.orig" "$sr/stats_v6_map" && cmp -s "$sr/ret.orig" "$sr/stats_v6_retired" &&
    [ ! -f "$HNC_DIR/removed" ] && [ ! -d "$sr/stats_v6.lock" ] &&
    rm "$HNC_DIR/fail-retired" && stats620_exec ok ok ensure_stats_online && [ "$sc" = 0 ] &&
    [ "$(cat "$sr/stats_v6_retired")" = "$sm 520 17" ]; then test_pass
else stats620_fail "第二份提交失败丢失规则或恢复后重复计费"; fi
stats620_done

for killed_after in map retired; do
    test_start "统计维护：提交 $killed_after 后进程被杀，下次读取保留已计字节，重试只结转一次"
    stats620_setup
    stats620_counters
    : > "$HNC_DIR/kill-$killed_after"
    sc=0
    stats620_run ensure_stats_online > "$so" 2>"$so.err" || sc=$?
    if [ "$sc" = 137 ] && [ ! -s "$sr/stats_v6_map" ] && [ ! -e "$HNC_DIR/removed" ] &&
        rm "$HNC_DIR/kill-$killed_after" && stats620_exec ok ok && [ "$sc" = 0 ] &&
        [ "$(cat "$so")" = "192.0.2.5 8712 5137" ] &&
        stats620_exec ok ok ensure_stats_online && [ "$sc" = 0 ] &&
        [ "$(cat "$sr/stats_v6_retired")" = "$sm 520 17" ] &&
        stats620_exec ok ok && [ "$sc" = 0 ] && [ "$(cat "$so")" = "192.0.2.5 8712 5137" ]; then test_pass
    else stats620_fail "中断后丢失或重复结转"; fi
    stats620_done
done

test_start "实际采样入口按族读取，IPv6 地址退役后不把结转再计一次"
stats620_setup
stats620_counters
raw="$HNC_DIR/data/stats_raw.jsonl"
daily="$HNC_DIR/data/stats_daily.jsonl"
stats620_sample_at() {
    STATS_ALL_CMD='' BACKUP_RETAIN_DAYS=0 TZ=UTC0 HNC_CLOCK_NOW=$((1786147200+$1)) \
        HNC_CLOCK_UPTIME=$((3600+$1)) timeout 5 sh "$HNC_DIR/bin/stats_sample.sh"
}
if stats620_sample_at 60 && stats620_exec ok ok ensure_stats_online && [ "$sc" = 0 ] &&
    [ "$(cat "$sr/stats_v6_retired")" = "$sm 520 17" ] && stats620_sample_at 360 &&
    [ "$(grep -Fc '"stats_families":[8192,4096,520,1041]' "$raw")" = 2 ] &&
    [ "$(grep -Fc '"rx":8712,"tx":5137' "$raw")" = 2 ] && stats620_sample_at 86400 &&
    grep -Fq '"rx":0,"tx":0,' "$daily" && grep -q '"counter_unverified":true' "$daily" &&
    ! grep -Eq 'partial|sampled' "$daily"; then test_pass
else test_fail "实际采样未按族读取或重复累计 $(cat "$raw" "$daily" 2>/dev/null)"; fi
stats620_done
