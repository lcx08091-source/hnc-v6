#!/system/bin/sh
# 真实时钟校验、规则解析和落盘。所有网络命令均在测试目录替换。
. "$HNC_REPO_ROOT/test/helpers/iptables_mock.sh"
ttl_mac=cc:cc:cc:cc:cc:07
ttl_start() {
    test_start "$1"
    mock_setup
    install_iptables_mock "$MOCK_BIN_DIR"
    ttl_dir="$HNC_TEST_DIR"
    mkdir -p "$ttl_dir/net/wlan2"
    echo 5 > "$ttl_dir/net/wlan2/ifindex"
    ttl_work="$ttl_dir/run/tc_restore_pending.working"
    ttl_pending="$ttl_dir/run/tc_restore_pending"
    ttl_rules="$ttl_dir/data/rules.json"
    ttl_live="$ttl_dir/data/devices.json"
    echo '{}' > "$ttl_live"
    echo ACTIVE:wlan2 > "$ttl_dir/run/hnc_state"
    ttl_now=$(date +%s)
    ttl_wall=
    ttl_old=$((ttl_now - 40 * 86400))
    { echo "#!$HNC_TEST_SH"; cat <<'DATE'
if [ "$*" = +%s ]; then echo "$TTL_NOW"; else echo now; fi
DATE
    } > "$MOCK_BIN_DIR/date"
    chmod +x "$MOCK_BIN_DIR/date"
    cat > "$ttl_dir/bin/tc_manager.sh" <<'TC'
[ "$HNC_LIMIT_TXN" = 1 ] && [ "$HNC_CLIENT_MAC" = cc:cc:cc:cc:cc:07 ] &&
    [ "$HNC_LIMIT_IFINDEX" = 5 ] && [ "$HNC_LIMIT_STATE" = ACTIVE:wlan2 ] &&
    [ -n "$HNC_TC_LOCK_HELD" ] && [ "$HNC_GATE_HELD" = "$HNC_TC_LOCK_HELD" ] || exit 71
echo "$*" >> "$HNC_DIR/attempt"
case "$TTL_ACTION" in
    busy) exit 12 ;;
    refuse) exit 14 ;;
    empty) exit 0 ;;
    bare) echo ok; exit 0 ;;
    shared) echo LIMIT_PARENT=shared ;;
    moved) echo 6 > "$HNC_DIR/net/wlan2/ifindex" ;;
    notify) echo new > "$HNC_DIR/run/tc_restore_pending" ;;
    online) printf '{"%s":{"online":true}}\n' "$HNC_CLIENT_MAC" > "$HNC_DIR/data/new"
        mv "$HNC_DIR/data/new" "$HNC_DIR/data/devices.json" ;;
esac
echo LIMIT_VERIFY=verified
TC
    cat > "$ttl_dir/bin/iptables_manager.sh" <<'IPT'
[ "$1" = unmark ] && [ "$3" = cc:cc:cc:cc:cc:07 ] && [ "$4" = 7 ] || exit 12
echo "$*" > "$HNC_DIR/unmark"
[ "$TTL_ACTION" != ipt ]
IPT
}
ttl_seed() {
    local ttl= seen=
    [ "$1" = - ] || ttl="\"stale_rule_ttl_days\":$1,"
    [ "$2" = - ] || seen=",\"last_seen_persist\":$2"
    printf '{%s"devices":{"%s":{"mark_id":7,"limit_enabled":true,"down_mbps":5%s%s}},"blacklist":["cc:cc:cc:cc:cc:08"],"whitelist":[],"device_names":{"%s":"保留"}}\n' \
        "$ttl" "$ttl_mac" "$seen" "${3:-}" "$ttl_mac" > "$ttl_rules"
    cp "$ttl_rules" "$ttl_dir/seed"
}
ttl_run() {
    ttl_rc=0
    HNC_DIR="$ttl_dir" HNC="$ttl_dir" HNC_SYS_NET="$ttl_dir/net" HNC_CLOCK_NOW="${ttl_wall:-$ttl_now}" TTL_NOW="$ttl_now" TTL_ACTION="${1:-}" \
        timeout 7 sh "$ttl_dir/bin/cleanup_stale_rules.sh" > "$ttl_dir/out" 2>&1 || ttl_rc=$?
}
ttl_preserved() {
    local result=changed
    if cmp -s "$ttl_rules" "$ttl_dir/seed" && [ ! -e "$ttl_dir/attempt" ] && [ ! -e "$ttl_dir/run/lock/gate" ]; then result=safe; fi
    assert_eq "$1 safe" "$ttl_rc $result" "应保留规则和编号且不得进入网络清理 $(tail -1 "$ttl_dir/logs/cleanup_stale.log")"
}

for ttl_value in 0 -30 '"030"' 3651 4294967297 '"1\n0"'; do
    ttl_start "过期清理拒绝禁用值、负值、非整数和越界天数 $ttl_value"
    ttl_seed "$ttl_value" "$ttl_old"
    ttl_run
    ttl_want=8
    [ "$ttl_value" = 0 ] && ttl_want=0
    ttl_preserved "$ttl_want" && test_pass
    mock_teardown
done
for ttl_seen in - 0 1 1000 -1000 '"01000"' 9999999999 2145916800 "$(( $(date +%s) + 86400 ))" exact; do
    ttl_start "缺失、异常、未来及恰在到期边界的设备时间不触发撤销 $ttl_seen"
    [ "$ttl_seen" != exact ] || ttl_seen=$((ttl_now - 30 * 86400))
    ttl_seed 30 "$ttl_seen"
    ttl_run
    ttl_preserved 0 && test_pass
    mock_teardown
done
for ttl_case in missing stale malformed fifo link partial mismatch; do
    ttl_start "设备表无法证明离线时保留规则 $ttl_case"
    ttl_seed 30 "$ttl_old"
    case "$ttl_case" in
        missing) rm "$ttl_live" ;;
        stale) touch -t 202001010000 "$ttl_live" ;;
        malformed) echo '{"cc:cc:cc:cc:cc:06":{' > "$ttl_live" ;;
        fifo) rm "$ttl_live"; mkfifo "$ttl_live" ;;
        link) mv "$ttl_live" "$ttl_live.old"; ln -s "$ttl_live.old" "$ttl_live" ;;
        partial) printf '%s\t192.168.43.7\twlan2\n' "$ttl_mac" > "$ttl_dir/run/devices.flat" ;;
        mismatch) printf '{"cc:cc:cc:cc:cc:06":{"mac":"%s"}}\n' "$ttl_mac" > "$ttl_live" ;;
    esac
    ttl_run
    ttl_preserved 14 && test_pass
    mock_teardown
done
for ttl_case in present ipv6 allow delay sqm app pending delay_pending delay_disabled; do
    ttl_start "在线记录、独立策略或未恢复的设备编号不可被过期回收 $ttl_case"
    ttl_ext=
    case "$ttl_case" in
        present) printf '{"%s":{"online":false}}\n' "$ttl_mac" > "$ttl_live" ;;
        ipv6) mock_set_stdout ip "2408:1::7 dev wlan2 lladdr $ttl_mac REACHABLE" ;;
        allow) ttl_ext=',"whitelist":true' ;;
        delay) ttl_ext=',"delay_enabled":true,"delay_ms":500' ;;
        sqm) ttl_ext=',"sqm_enabled":true' ;;
        app) printf '%s user:video 5\n' "$ttl_mac" > "$ttl_dir/data/app_limits.flat" ;;
        pending) ttl_ext=',"limit_pending_sync":true' ;;
        delay_pending) ttl_ext=',"delay_pending_sync":true,"delay_ms":0' ;;
        delay_disabled) ttl_ext=',"delay_pending_sync":true,"delay_enabled":false,"delay_ms":300' ;;
    esac
    ttl_seed 30 "$ttl_old" "$ttl_ext"
    ttl_run
    if [ "$ttl_case" != ipv6 ] || assert_mock_called "ip|neigh show"; then ttl_preserved 0 && test_pass; fi
    mock_teardown
done
for ttl_case in refuse bare empty shared moved online ipt; do
    ttl_start "撤销失败、回执不可信、状态未清或设备重新出现时保留编号 $ttl_case"
    ttl_seed 30 "$ttl_old"
    ttl_run "$ttl_case"
    assert_eq 14 "$ttl_rc" "撤销应留待复核 $(cat "$ttl_dir/logs/cleanup_stale.log")" &&
        assert_eq "$(cat "$ttl_dir/seed")" "$(cat "$ttl_rules")" "包括原速率在内都不能丢失" &&
        assert_file_exists "$ttl_work" &&
        assert_eq "remove wlan2 7" "$(cat "$ttl_dir/attempt")" "$(cat "$ttl_dir/logs/cleanup_stale.log")" && test_pass
    mock_teardown
done
for ttl_case in - 3650; do
    ttl_start "可信离线已到期时清理，保留其他名单与名称 $ttl_case"
    ttl_days="$ttl_case"
    [ "$ttl_days" != - ] || ttl_days=30
    # 模拟 2035 年的可信墙钟，确保 3650 天前也属于 2025 年后的有效记录。
    [ "$ttl_days" != 3650 ] || ttl_wall=2080000000
    ttl_at=${ttl_wall:-$ttl_now}
    ttl_seed "$ttl_case" "$((ttl_at - ttl_days * 86400 - 1))"
    ttl_run
    ttl_after=$(cat "$ttl_rules")
    assert_eq 0 "$ttl_rc" "$(cat "$ttl_dir/logs/cleanup_stale.log")" && assert_eq "remove wlan2 7" "$(cat "$ttl_dir/attempt")" &&
        assert_file_exists "$ttl_dir/unmark" && assert_file_not_exists "$ttl_work" &&
        assert_contains "$ttl_after" '"devices":{}' && assert_contains "$ttl_after" '"cc:cc:cc:cc:cc:08"' &&
        assert_contains "$ttl_after" '"保留"' && test_pass
    mock_teardown
done

# 在最后一次读回和获取 JSON 锁之间原子换为同字节数、同 mtime 的新配置。
ttl_start "最终提交前换代不得删除新配置，下次重放仍能找到新目标"
ttl_seed 30 "$ttl_old"
mv "$ttl_dir/bin/hnc_json" "$ttl_dir/bin/real_json"
cat > "$ttl_dir/bin/hnc_json" <<'RACE'
if [ "$1" = del-device ]; then
    sed 's/"down_mbps":5/"down_mbps":8/' "$2" > "$2.replaced" &&
        touch -r "$2" "$2.replaced" && mv "$2.replaced" "$2" || exit 1
fi
exec sh "$HNC_DIR/bin/real_json" "$@"
RACE
ttl_run
ttl_replay=$(HNC_DIR="$ttl_dir" TTL_NOW="$ttl_now" sh "$ttl_dir/bin/tc_restore_plan.sh" wlan2 --repairs-app)
assert_eq 14 "$ttl_rc" "$(cat "$ttl_dir/logs/cleanup_stale.log")" && assert_file_exists "$ttl_work" &&
    assert_contains "$ttl_replay" "repair $ttl_mac 7 - 8 0 0 1 0 0 0" && test_pass
mock_teardown

for ttl_case in busy prior notify; do
    ttl_start "清理锁忙或出现新通知时只回收本轮凭据 $ttl_case"
    ttl_seed 30 "$ttl_old"
    if [ "$ttl_case" = prior ]; then
        echo old > "$ttl_work"
        echo requested > "$ttl_pending"
    fi
    ttl_run "$ttl_case"
    case "$ttl_case" in
        prior) assert_eq 0 "$ttl_rc" && assert_eq old "$(cat "$ttl_work")" &&
            assert_eq requested "$(cat "$ttl_pending")" && test_pass ;;
        notify) assert_eq 0 "$ttl_rc" && assert_file_not_exists "$ttl_work" &&
            assert_eq new "$(cat "$ttl_pending")" && test_pass ;;
        busy) assert_eq 14 "$ttl_rc" && assert_file_not_exists "$ttl_work" &&
            assert_file_not_exists "$ttl_pending" && assert_file_not_exists "$ttl_dir/unmark" && test_pass ;;
    esac
    mock_teardown
done

# 读取真实 tc_manager，使用有状态的 tc / ip 替身。队列已撤销、MARK 尚未完成时
# 用户重新上线，下一轮 restore 必须读取原配置并把父类与 MARK 都挂回去。
ttl_start "撤销期间重新上线，下一轮真实 restore 按原速率重建并消费本轮凭据"
. "$HNC_REPO_ROOT/test/fixtures/tc_env.sh"
tc_state_bind "$ttl_dir"
cp "$HNC_REPO_ROOT/bin/tc_manager.sh" "$ttl_dir/bin/tc_manager.sh"
echo "{\"devices\":{\"$ttl_mac\":{\"mark_id\":5,\"limit_enabled\":true,\"down_mbps\":5,\"last_seen_persist\":$ttl_old}}}" > "$ttl_rules"
cp "$ttl_rules" "$ttl_dir/seed"
cat > "$ttl_dir/bin/iptables_manager.sh" <<'IPT'
echo "ipt|$*" >> "$MOCK_LOG"
if [ "$1" = unmark ]; then
    [ ! -e "$HNC_DIR/tc-wlan2.rate" ] || exit 1
    printf '{"%s":{"ip":"192.168.43.7","iface":"wlan2","online":true}}\n' "$3" > "$HNC_DIR/data/new"
    mv "$HNC_DIR/data/new" "$HNC_DIR/data/devices.json"
fi
IPT
ttl_run
if [ "$ttl_rc" = 14 ] && [ -e "$ttl_work" ] && [ ! -e "$ttl_dir/tc-wlan2.rate" ] &&
    cmp -s "$ttl_dir/seed" "$ttl_rules" &&
    TTL_NOW="$ttl_now" tc_state_run restore wlan2 > "$ttl_dir/replay" 2>&1 &&
    grep -qx 'RESTORE_VERIFY=verified iface=wlan2 ifindex=5' "$ttl_dir/replay" &&
    grep -qx 5000kbit "$ttl_dir/tc-wlan2.rate" &&
    grep -qx "ipt|mark 192.168.43.7 $ttl_mac 5" "$MOCK_LOG" &&
    [ ! -e "$ttl_work" ] && [ ! -e "$ttl_pending" ]; then
    test_pass
else
    test_fail "撤销或补挂没有完成 rc=$ttl_rc $(tail -n 8 "$ttl_dir/logs/cleanup_stale.log") $(tail -n 5 "$ttl_dir/logs/tc.log") $(tail -n 4 "$ttl_dir/replay")"
fi
mock_teardown

for ttl_case in external read_failed empty_read; do
    ttl_start "双栈 MARK 不可核实或被外部引用时两个方向均不撤销 $ttl_case"
    ttl_seed 30 "$ttl_old"
    case "$ttl_case" in
        external) printf '%s\n' '-P FORWARD ACCEPT' '-N HNC_MARK' '-A OTHER -j HNC_MARK' > "$ttl_dir/run/ip6tables.mangle" ;;
        read_failed) echo 'deny ip6tables mangle -S' > "$ttl_dir/ipt.fault" ;;
        empty_read) echo 'drop iptables mangle -S' > "$ttl_dir/ipt.fault" ;;
    esac
    ttl_run
    ttl_preserved 14 && assert_file_not_exists "$ttl_work" &&
        assert_mock_not_called 'mangle -D' && test_pass
    mock_teardown
done

ttl_start "同一槽换主只删旧 MAC，双栈孤儿按完整形状释放，保留外部规则及低位"
ttl_seed 30 "$ttl_now"
cat > "$ttl_dir/keep" <<'MANGLE'
-P FORWARD ACCEPT
-N HNC_MARK
-A FORWARD -j HNC_MARK
-A HNC_MARK -m mac --mac-source cc:cc:cc:cc:cc:07 -m mark --mark 0x0/0xff0000 -j MARK --set-xmark 0x870000/0xff0000
-A HNC_MARK -d 192.168.43.7/32 -j MARK --set-xmark 0x870000/0xff0000
-A HNC_MARK -d 192.168.43.8/32 -j MARK --set-xmark 0x00000001/0x0000ffff
-A HNC_MARK -d 192.168.43.8/32 -j MARK --set-xmark 0x00880001/0x00ff0000
-A HNC_MARK -d 192.168.43.8/32 -m comment --comment other -j MARK --set-xmark 0x880000/0xff0000
-A HNC_MARK -d 192.168.43.0/24 -j MARK --set-xmark 0x880000/0xff0000
MANGLE
cp "$ttl_dir/keep" "$ttl_dir/run/iptables.mangle"
cat >> "$ttl_dir/run/iptables.mangle" <<'MANGLE'
-A HNC_MARK -s 192.168.43.9/32 -m mac --mac-source cc:cc:cc:cc:cc:09 -j MARK --set-xmark 0x870000/0xff0000
-A HNC_MARK -d 192.168.43.8/32 -j MARK --set-xmark 0x880000/0xff0000
MANGLE
cat > "$ttl_dir/run/ip6tables.mangle" <<'MANGLE'
-P FORWARD ACCEPT
-N HNC_MARK
-A HNC_MARK -d 2408:1::8/128 -j MARK --set-xmark 0x880000/0xff0000
-A HNC_MARK -m mac --mac-source cc:cc:cc:cc:cc:08 -m mark --mark 0x0/0xff0000 -j MARK --set-xmark 0x880000/0xff0000
MANGLE
ttl_run
ttl_preserved 0 && assert_eq "$(cat "$ttl_dir/keep")" "$(cat "$ttl_dir/run/iptables.mangle")" &&
    assert_eq 2 "$(awk 'END{print NR}' "$ttl_dir/run/ip6tables.mangle")" &&
    assert_eq 4 "$(grep -c 'mangle -D' "$MOCK_LOG")" && test_pass
mock_teardown

ttl_start "孤儿 MARK 不能只凭成功回执，读回残留时延后补偿"
ttl_seed 30 "$ttl_now"
printf '%s\n' '-P FORWARD ACCEPT' '-N HNC_MARK' '-A HNC_MARK -d 192.168.43.8/32 -j MARK --set-xmark 0x880000/0xff0000' > "$ttl_dir/run/iptables.mangle"
echo 'drop iptables mangle -D' > "$ttl_dir/ipt.fault"
ttl_run
ttl_preserved 14 && assert_mock_called 'mangle -D' && test_pass
mock_teardown

ttl_start "JSON 锁内代次核验拒绝空参数及同 inode 同 mtime 等长的原地变化"
ttl_seed 30 "$ttl_old"
ttl_gen=$(stat -c '%d:%i:%s:%Y' "$ttl_rules")
ttl_snapshot=$(HNC="$ttl_dir" HNC_SYS_NET="$ttl_dir/net" sh "$ttl_dir/bin/hnc_json" device-generation "$ttl_rules" 7 wlan2)
cp -p "$ttl_rules" "$ttl_dir/old"
sed 's/"down_mbps":5/"down_mbps":8/' "$ttl_dir/old" > "$ttl_rules"
touch -r "$ttl_dir/old" "$ttl_rules"
if [ -n "$ttl_snapshot" ] && [ "$ttl_gen" = "$(stat -c '%d:%i:%s:%Y' "$ttl_rules")" ] &&
    ! HNC="$ttl_dir" HNC_SYS_NET="$ttl_dir/net" sh "$ttl_dir/bin/hnc_json" del-device "$ttl_rules" "$ttl_mac" "" >/dev/null 2>&1 &&
    ! HNC="$ttl_dir" HNC_SYS_NET="$ttl_dir/net" sh "$ttl_dir/bin/hnc_json" del-device "$ttl_rules" "$ttl_mac" "$ttl_snapshot" >/dev/null 2>&1 &&
    grep -q '"down_mbps":8' "$ttl_rules"; then test_pass
else test_fail "同一秒改动被覆盖"; fi
mock_teardown

ttl_start "旧版 xtables 拒绝 -w 2 语法时仍以有界命令读回，不能改为无限等待"
ttl_seed 30 "$ttl_old"
mkdir "$MOCK_BIN_DIR/old"
for ttl_cmd in iptables ip6tables; do
    mv "$MOCK_BIN_DIR/$ttl_cmd" "$MOCK_BIN_DIR/old/$ttl_cmd"
    { echo "#!$HNC_TEST_SH";cat <<'OLD'
if [ "$1" = -w ]; then
    echo "old|$*" >> "$MOCK_LOG"
    [ "$2" = 2 ] && exit 2
    exit 1
fi
exec "${0%/*}/old/${0##*/}" "$@"
OLD
    } > "$MOCK_BIN_DIR/$ttl_cmd"
    chmod +x "$MOCK_BIN_DIR/$ttl_cmd"
done
HNC_IPT_FORCE_PROBE=1 ttl_run
assert_eq 0 "$ttl_rc" "$(cat "$ttl_dir/logs/cleanup_stale.log")" && assert_mock_called 'old|-w 2' &&
    assert_mock_not_called 'old|-w -t' && assert_mock_called 'ip6tables|-t mangle -S' && test_pass
mock_teardown

ttl_start "旧大写 MAC 能按唯一匹配回收，不留下已撤销记录"
ttl_seed 30 "$ttl_old"
sed 's/cc:cc:cc:cc:cc:07/CC:CC:CC:CC:CC:07/g' "$ttl_dir/seed" > "$ttl_rules"
ttl_run
assert_eq 0 "$ttl_rc" "$(cat "$ttl_dir/logs/cleanup_stale.log")" && assert_contains "$(cat "$ttl_rules")" '"devices":{}' &&
    assert_file_not_exists "$ttl_work" && test_pass
mock_teardown

ttl_start "规则表缺失 devices 字段不能当作空名单回收所有 MARK"
ttl_seed 30 "$ttl_old"
echo '{"version":1}' > "$ttl_rules"
cp "$ttl_rules" "$ttl_dir/seed"
printf '%s\n' '-P FORWARD ACCEPT' '-N HNC_MARK' '-A HNC_MARK -d 192.168.43.7/32 -j MARK --set-xmark 0x870000/0xff0000' > "$ttl_dir/run/iptables.mangle"
ttl_run
ttl_preserved 8 && assert_mock_not_called 'mangle -D' && test_pass
mock_teardown

ttl_start "TC 锁已有活进程时延后，保留持有者和已有通知"
ttl_seed 30 "$ttl_old"
mkdir "$ttl_dir/run/tc_action.lock"
echo "$$ limit $ttl_now" > "$ttl_dir/run/tc_action.lock/owner"
echo old > "$ttl_work"
ttl_run
ttl_preserved 11 && assert_eq old "$(cat "$ttl_work")" &&
    assert_eq "$$ limit $ttl_now" "$(cat "$ttl_dir/run/tc_action.lock/owner")" && test_pass
mock_teardown

ttl_start "内核中另一设备持有同一设备位，保留类与规则等待重新核实"
ttl_seed 30 "$ttl_old"
cat > "$ttl_dir/run/ip6tables.mangle" <<'MANGLE'
-P FORWARD ACCEPT
-N HNC_MARK
-A HNC_MARK -m mac --mac-source cc:cc:cc:cc:cc:09 -m mark --mark 0x0/0xff0000 -j MARK --set-xmark 0x870000/0xff0000
MANGLE
ttl_run
ttl_preserved 14 && assert_file_not_exists "$ttl_work" && assert_mock_not_called 'mangle -D' && test_pass
mock_teardown

for ttl_case in recent floor corrupt pending dangling clock_jump; do
    ttl_start "近期开过热点、时钟跳跃或持久化未确认时不回收 $ttl_case"
    ttl_seed 30 "$ttl_old"
    ttl_expect=14
    ttl_file="$ttl_dir/data/rule_seen.v1"
    case "$ttl_case" in
        recent) ttl_expect=0
            printf 'v1\t%s\t%s\t1\n%s\t%s\n' "$ttl_old" "$ttl_now" "$ttl_mac" "$((ttl_now - 86400))" > "$ttl_file" ;;
        floor) ttl_expect=0
            printf 'v1\t%s\t%s\t0\n' "$((ttl_now - 86400))" "$ttl_now" > "$ttl_file" ;;
        corrupt) printf 'v1\t%s\t%s\t1\n' "$ttl_old" "$ttl_now" > "$ttl_file" ;;
        pending) echo pending > "$ttl_dir/run/rule_seen.pending" ;;
        dangling) ln -s "$ttl_file" "$ttl_dir/run/rule_seen.pending" ;;
        clock_jump) echo "$((ttl_now - 601))" > "$ttl_dir/data/clock_hwm" ;;
    esac
    ttl_run
    ttl_preserved "$ttl_expect" && assert_file_not_exists "$ttl_work" && test_pass
    mock_teardown
done

for ttl_case in live flat state pause app claim index seen; do
    ttl_start "最后一次提交时相关证据换代，保留原规则和恢复标记 $ttl_case"
    ttl_seed 30 "$ttl_old"
    mv "$ttl_dir/bin/hnc_json" "$ttl_dir/bin/real_json"
    cat > "$ttl_dir/bin/hnc_json" <<'RACE'
if [ "$1" = del-device ]; then
    case "$TTL_ACTION" in
        live) printf '{"%s":{"online":true}}\n' "$3" > "$HNC_DIR/data/devices.json" ;;
        flat) echo "$3 192.168.43.7 wlan2" > "$HNC_DIR/run/devices.flat" ;;
        app) echo "$3 user:video 5" > "$HNC_DIR/data/app_limits.flat" ;;
        claim) echo "$3 7" > "$HNC_DIR/run/tc_limit_repair_7" ;;
        index) echo 6 > "$HNC_DIR/net/wlan2/ifindex" ;;
        state) echo OFF > "$HNC_DIR/run/hnc_state" ;;
        pause) : > "$HNC_DIR/data/hnc.paused" ;;
        seen) : > "$HNC_DIR/run/rule_seen.pending" ;;
        *) exit 72 ;;
    esac
    echo "$TTL_ACTION" > "$HNC_DIR/raced"
fi
exec sh "$HNC_DIR/bin/real_json" "$@"
RACE
    ttl_run "$ttl_case"
    assert_eq "$ttl_case" "$(cat "$ttl_dir/raced")" &&
        assert_eq 14 "$ttl_rc" && assert_file_exists "$ttl_work" &&
        assert_eq "$(cat "$ttl_dir/seed")" "$(cat "$ttl_rules")" && test_pass
    mock_teardown
done

for ttl_case in qos pending devices tree malformed; do
    ttl_start "规则表临时无槽不能越过应用子树的父类凭据 $ttl_case"
    ttl_seed 30 "$ttl_now"
    case "$ttl_case" in
        qos) echo 'wlan2 8' > "$ttl_dir/run/app_qos.state" ;;
        pending) echo 'wlan2 8' > "$ttl_dir/run/app_qos.pending" ;;
        devices) echo 'wlan2 8' > "$ttl_dir/run/app_limits.devs" ;;
        tree) echo 'APP wlan2 1:8 1:9001' > "$ttl_dir/run/app_limits.tree" ;;
        malformed) echo 'wlan2 -100' > "$ttl_dir/run/app_qos.pending" ;;
    esac
    printf '%s\n' '-P FORWARD ACCEPT' '-N HNC_MARK' '-A HNC_MARK -d 192.168.43.8/32 -j MARK --set-xmark 0x880000/0xff0000' > "$ttl_dir/run/iptables.mangle"
    ttl_run
    ttl_preserved 14 && assert_mock_not_called 'mangle -D' && test_pass
    mock_teardown
done

ttl_start "旧设备清单契约保持十列，新增过期清单拒绝重复字段和非整数时间"
ttl_seed 30 "$ttl_old" ',"whitelist":true'
ttl_plan() { HNC_DIR="$ttl_dir" TTL_NOW="$ttl_now" sh "$ttl_dir/bin/tc_restore_plan.sh" wlan2 "$1"; }
ttl_row="client $ttl_mac - 0 7 5 1 0 0 0"
ttl_orig=$(ttl_plan --clients)
ttl_extra=$(ttl_plan --stale)
ttl_seed 30 "$ttl_old" ',"last_seen_persist":1'
ttl_cls=ok
if ttl_plan --stale > "$ttl_dir/dup" || [ -s "$ttl_dir/dup" ]; then ttl_cls=bad; fi
ttl_seed 30 "\"$ttl_old\""
assert_eq "$ttl_row" "$ttl_orig" && assert_eq "$ttl_row $ttl_old 1" "$ttl_extra" &&
    assert_eq ok "$ttl_cls" && assert_eq "$ttl_row - 0" "$(ttl_plan --stale)" && test_pass
mock_teardown

ttl_start "超过百条未到期记录只读取一次设备清单，不会逐个启动 JSON 命令"
awk -v now="$ttl_now" 'BEGIN {
    printf "{\"devices\":{"
    for(i=1;i<=128;i++) printf "%s\"ce:00:00:00:00:%02x\":{\"last_seen_persist\":%s}", (i>1 ? "," : ""),i,now
    print "}}"
}' > "$ttl_rules"
cp "$ttl_rules" "$ttl_dir/seed"
mv "$ttl_dir/bin/hnc_json" "$ttl_dir/bin/real_json"
cat > "$ttl_dir/bin/hnc_json" <<'COUNT'
[ "$1" != get-device ] || echo "$3" >> "$HNC_DIR/lookups"
exec sh "$HNC_DIR/bin/real_json" "$@"
COUNT
ttl_run
ttl_preserved 0 && assert_file_not_exists "$ttl_dir/lookups" &&
    assert_contains "$(cat "$ttl_dir/logs/cleanup_stale.log")" "scanned=128 removed=0" && test_pass
mock_teardown

ttl_start "多台同时到期在设备之间让出锁，后续可从余下规则继续"
awk -v then="$ttl_old" 'BEGIN {
    printf "{\"devices\":{"
    for(i=1;i<=5;i++) printf "%s\"ce:00:00:00:00:%02x\":{\"last_seen_persist\":%s}", (i>1 ? "," : ""),i,then
    print "}}"
}' > "$ttl_rules"
ttl_run
ttl_first="$ttl_rc"
ttl_left=$(HNC_DIR="$ttl_dir" TTL_NOW="$ttl_now" sh "$ttl_dir/bin/tc_restore_plan.sh" wlan2 --stale | wc -l)
ttl_batches=1
while [ "$ttl_rc" = 75 ] && [ "$ttl_batches" -lt 5 ] && [ ! -e "$ttl_dir/run/tc_action.lock" ]; do
    ttl_run
    ttl_batches=$((ttl_batches + 1))
done
assert_eq 75 "$ttl_first" && [ "$ttl_left" -gt 0 ] && [ "$ttl_left" -lt 5 ] &&
    assert_eq 0 "$ttl_rc" && assert_file_not_exists "$ttl_work" &&
    assert_contains "$(cat "$ttl_rules")" '"devices":{}' && test_pass
mock_teardown

# 首次校验设备清单时应允许其它配置操作进入。用同一秒、等长度的原地修改
# 复现单凭 inode/mtime 无法区分的旧配置，核验后必须保留最新用户选择。
for ttl_case in stable ttl down live app seen; do
    ttl_start "清理前置初筛不占门禁，上锁后复核各项证据 $ttl_case"
    ttl_seed 30 "$ttl_old"
    mv "$ttl_dir/bin/tc_restore_plan.sh" "$ttl_dir/bin/real_plan"
    cat > "$ttl_dir/bin/tc_restore_plan.sh" <<'PLAN'
sh "$HNC_DIR/bin/real_plan" "$@" || exit $?
[ "$2" = --stale ] && [ ! -e "$HNC_DIR/probed" ] || exit 0
if [ -d "$HNC_DIR/run/tc_action.lock" ] || [ -d "$HNC_DIR/run/lock/gate" ]; then
    echo busy > "$HNC_DIR/probed"
else
    echo idle > "$HNC_DIR/probed"
fi
file="$HNC_DIR/data/rules.json"
case "$TTL_ACTION" in
    ttl|down)
        cp -p "$file" "$HNC_DIR/orig" || exit 71
        change='s/"stale_rule_ttl_days":30/"stale_rule_ttl_days":90/'
        [ "$TTL_ACTION" != down ] || change='s/"down_mbps":5/"down_mbps":8/'
        sed "$change" "$HNC_DIR/orig" > "$file" && touch -r "$HNC_DIR/orig" "$file" &&
            cp "$file" "$HNC_DIR/seed" || exit 71 ;;
    live) echo '{"cc:cc:cc:cc:cc:08":{"online":true}}' > "$HNC_DIR/data/devices.json" ;;
    app) echo 'cc:cc:cc:cc:cc:07 user:video 8' > "$HNC_DIR/data/app_limits.flat" ;;
    seen) : > "$HNC_DIR/run/rule_seen.pending" ;;
esac
PLAN
    ttl_run "$ttl_case"
    if assert_eq idle "$(cat "$ttl_dir/probed")" && assert_file_not_exists "$ttl_work" &&
        assert_file_not_exists "$ttl_dir/run/tc_action.lock" && assert_file_not_exists "$ttl_dir/run/lock/gate" &&
        assert_eq "" "$(find "$ttl_dir/run" -name '.stale.*' -print)"; then
        case "$ttl_case" in
            stable|live) assert_eq 0 "$ttl_rc" && assert_contains "$(cat "$ttl_rules")" '"devices":{}' &&
                assert_eq "remove wlan2 7" "$(cat "$ttl_dir/attempt")" && test_pass ;;
            *) ttl_preserved 14 && test_pass ;;
        esac
    fi
    mock_teardown
done

ttl_start "分批过程中保留期调长，不按首轮快照继续删第二条"
printf '{"stale_rule_ttl_days":30,"devices":{"cc:cc:cc:cc:cc:07":{"last_seen_persist":%s},"cc:cc:cc:cc:cc:08":{"last_seen_persist":%s}}}\n' "$ttl_old" "$ttl_old" > "$ttl_rules"
mv "$ttl_dir/bin/hnc_json" "$ttl_dir/bin/real_json"
cat > "$ttl_dir/bin/hnc_json" <<'JSON'
sh "$HNC_DIR/bin/real_json" "$@" || exit $?
if [ "$1" = del-device ]; then
    echo "$3" >> "$HNC_DIR/deleted"
    sed 's/"stale_rule_ttl_days":30/"stale_rule_ttl_days":90/' "$2" > "$2.new" && mv "$2.new" "$2"
fi
JSON
HNC_CLOCK_UPTIME=10 ttl_run
assert_eq 14 "$ttl_rc" "$(cat "$ttl_dir/logs/cleanup_stale.log")" &&
    assert_eq 1 "$(awk 'END{print NR}' "$ttl_dir/deleted")" &&
    assert_contains "$(cat "$ttl_rules")" '"stale_rule_ttl_days":90' &&
    assert_contains "$(cat "$ttl_rules")" '"last_seen_persist":' && test_pass
mock_teardown
