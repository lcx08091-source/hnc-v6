#!/system/bin/sh
# v5.27: watchdog action capability_probe 节流 —— Go 看门狗每轮(60 秒)都调它,
# 旧的 30 秒节流等于每分钟跑一次完整能力探测(真机热点空转 watchdog ≈ 530 CPU 秒/小时)。

cap_snapshot() {
    printf '{"schema":2,"probe_complete":true,"probe_iface":"%s","probe_ifindex":%s,"generated_at":%s,"tc_htb":false,"uplink_supported":false}\n' \
        "$1" "$2" "$3" > "$HNC_TEST_DIR/run/capabilities.json"
}
cap_stub() {
    export HNC_SYS_NET="$HNC_TEST_DIR/sys/net"
    mkdir -p "$HNC_SYS_NET/wlan2" "$HNC_SYS_NET/wlan0" "$HNC_SYS_NET/ap0"
    echo 5 > "$HNC_SYS_NET/wlan2/ifindex"
    echo 6 > "$HNC_SYS_NET/wlan0/ifindex"
    echo 7 > "$HNC_SYS_NET/ap0/ifindex"
    printf '#!%s\necho x >> "%s/run/cap_calls"\n' "${HNC_TEST_SH:-/system/bin/sh}" "$HNC_TEST_DIR" > "$HNC_TEST_DIR/bin/capability_probe.sh"
    cat >> "$HNC_TEST_DIR/bin/capability_probe.sh" <<'PROBE'
[ ! -e "$HNC/run/no_result" ] || exit 0
idx=$(cat "$HNC_SYS_NET/$HNC_PROBE_IFACE/ifindex") || exit 75
printf '{"schema":2,"probe_complete":true,"probe_iface":"%s","probe_ifindex":%s,"generated_at":%s,"tc_htb":false,"uplink_supported":false}\n' \
    "$HNC_PROBE_IFACE" "$idx" "$(date +%s)" > "$HNC/run/capabilities.new" && mv "$HNC/run/capabilities.new" "$HNC/run/capabilities.json"
PROBE
    chmod +x "$HNC_TEST_DIR/bin/capability_probe.sh"
    rm -f "$HNC_TEST_DIR/run/cap_calls" "$HNC_TEST_DIR/run/capability_probe_last"
}
cap_calls() { [ -f "$HNC_TEST_DIR/run/cap_calls" ] && wc -l < "$HNC_TEST_DIR/run/cap_calls" | tr -d ' ' || echo 0; }
cap_run() { HNC_DIR="$HNC_TEST_DIR" sh "$HNC_TEST_DIR/bin/watchdog.sh" action capability_probe "$1" >/dev/null 2>&1; }

test_start "cap_probe: 暂停期间已派发的看门狗动作不能继续执行"
mock_setup; cap_stub
echo pausing > "$HNC_TEST_DIR/data/hnc.paused"
cap_run wlan2; rc=$?
assert_eq "1" "$rc" "暂停应打断动作" && assert_eq "0" "$(cap_calls)" "不能继续能力探测" && test_pass
mock_teardown

test_start "cap_probe: 明确指定 wlan0 供本次能力探测，不回填接口缓存"
mock_setup; cap_stub
echo 'echo "$HNC_PROBE_IFACE" > "$HNC/run/probe_iface"' >> "$HNC_TEST_DIR/bin/capability_probe.sh"
rm -f "$HNC_TEST_DIR/run/iface.cache"
cap_run wlan0
assert_eq "wlan0" "$(cat "$HNC_TEST_DIR/run/probe_iface" 2>/dev/null)" "本次仍探测 wlan0" \
    && assert_eq "" "$(cat "$HNC_TEST_DIR/run/iface.cache" 2>/dev/null)" "不持久化 wlan0" && test_pass
mock_teardown

test_start "cap_probe: 同一网卡 2 分钟前测过 → 不重测(旧版 30 秒节流会每分钟重测)"
mock_setup; cap_stub
cap_snapshot wlan2 5 "$(date +%s)"
echo "$(( $(date +%s) - 120 ))" > "$HNC_TEST_DIR/run/capability_probe_last"  # 旧格式, 新旧代码都能解析
cap_run wlan2; cap_run wlan2
assert_eq "0" "$(cap_calls)" "同网卡 6 小时内不应重测" && test_pass
mock_teardown

test_start "cap_probe: 网卡变了立即重测"
mock_setup; cap_stub
cap_run wlan2; cap_run ap0
assert_eq "2" "$(cap_calls)" "换网卡应重测" && test_pass
mock_teardown

test_start "cap_probe: 标记早于本次开机 → 重测"
mock_setup; cap_stub
echo "1000 wlan2" > "$HNC_TEST_DIR/run/capability_probe_last"
cap_run wlan2
assert_eq "1" "$(cap_calls)" "上次开机的标记不算数" && test_pass
mock_teardown

test_start "cap_probe: 超过 6 小时重测; 旧格式(只有秒数)按同网卡处理"
mock_setup; cap_stub
now=$(date +%s)
cap_snapshot wlan2 5 "$now"
echo "$now" > "$HNC_TEST_DIR/run/capability_probe_last"
cap_run wlan2
c1=$(cap_calls)
echo "$((now - 21700)) wlan2" > "$HNC_TEST_DIR/run/capability_probe_last"
cap_run wlan2
assert_eq "0" "$c1" "旧格式且刚测过不应重测" && assert_eq "1" "$(cap_calls)" "超过 6 小时应重测" && test_pass
mock_teardown

test_start "cap_probe: 失败不能算 6 小时成功，短退避后必须再探测"
mock_setup; cap_stub
echo '[ ! -e "$HNC/run/transient" ] || exit 75' >> "$HNC_TEST_DIR/bin/capability_probe.sh"
touch "$HNC_TEST_DIR/run/transient"
cap_run wlan2; rc=$?
cap_run wlan2; rc2=$?
c1=$(cap_calls)
last=$(cat "$HNC_TEST_DIR/run/capability_probe_last" 2>/dev/null)
rm -f "$HNC_TEST_DIR/run/transient"
echo "$(( $(date +%s) - 65 )) wlan2 5" > "$HNC_TEST_DIR/run/capability_probe_retry"
cap_run wlan2; rc3=$?
cap_run wlan2
assert_eq "75,75,0" "$rc,$rc2,$rc3" "暂时失败必须传回看门狗" && \
    assert_eq "1" "$c1" "失败后立即重入应限频" && \
    assert_eq "" "$last" "失败不能刷新成功时间戳" && \
    assert_eq "2" "$(cap_calls)" "超过短退避后重试一次，成功恢复六小时节流" && test_pass
mock_teardown

test_start "cap_probe: 同名接口重建按新 ifindex 立即重测"
mock_setup; cap_stub
export HNC_SYS_NET="$HNC_TEST_DIR/sys/net"
mkdir -p "$HNC_SYS_NET/wlan2"
echo 77 > "$HNC_SYS_NET/wlan2/ifindex"
cap_run wlan2; cap_run wlan2
echo 81 > "$HNC_SYS_NET/wlan2/ifindex"
cap_run wlan2; cap_run wlan2
assert_eq "2" "$(cap_calls)" "同名异 ifindex 立即重测且各只一次" && test_pass
unset HNC_SYS_NET
mock_teardown

test_start "cap_probe: 旧时间戳不代替同代完整结果，永久缺少 HTB/IFB 只测一次"
mock_setup; cap_stub
r="$HNC_TEST_DIR/run"
now=$(date +%s)
echo "$now wlan2 5" > "$r/capability_probe_last"
cap_run wlan2; cap_run wlan2
n=$(cap_calls)
cap_snapshot wlan2 12 "$now"
cap_run wlan2
cap_snapshot ap0 5 "$now"
cap_run wlan2
cap_snapshot wlan2 5 "$(( now + 900 ))"
cap_run wlan2
echo '{"probe_complete":true}' > "$r/capabilities.json"
cap_run wlan2
sed 's/"schema"/"schema":2,"schema"/' "$r/capabilities.json" > "$r/dup"
mv "$r/dup" "$r/capabilities.json"
cap_run wlan2
sed 's/{"schema"/{"qdisc_probe":"pending","schema"/' "$r/capabilities.json" > "$r/pending"
mv "$r/pending" "$r/capabilities.json"
cap_run wlan2; cap_run wlan2
assert_eq 1 "$n" "缺结果要补测，明确不支持不用追测" &&
assert_eq 7 "$(cap_calls)" "不可复用异代、异口、未来、旧版、重复键和中途快照" && test_pass
mock_teardown

test_start "cap_probe: 零退出但结果未更新只能短退避，不能跨代"
mock_setup; cap_stub
r="$HNC_TEST_DIR/run"
cap_snapshot wlan2 5 "$(( $(date +%s) - 15 ))"
touch "$r/no_result"
cap_run wlan2; a=$?
cap_run wlan2; b=$?
n=$(cap_calls)
last=$(cat "$r/capability_probe_last" 2>/dev/null)
rm -f "$r/no_result"
echo 99 > "$HNC_SYS_NET/wlan2/ifindex"
cap_run wlan2; c=$?
assert_eq 75,75,0 "$a,$b,$c" && assert_eq 1 "$n" &&
assert_eq "" "$last" && assert_eq 2 "$(cap_calls)" && test_pass
mock_teardown

test_start "cap_probe: ifindex 暂时不可读时不启动探测"
mock_setup; cap_stub
rm -f "$HNC_SYS_NET/wlan2/ifindex"
cap_run wlan2; a=$?
assert_eq 75 "$a" && assert_eq 0 "$(cap_calls)" && test_pass
unset HNC_SYS_NET
mock_teardown
