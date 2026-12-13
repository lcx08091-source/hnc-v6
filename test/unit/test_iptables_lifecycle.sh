#!/system/bin/sh
. "$HNC_REPO_ROOT/test/helpers/iptables_mock.sh"
_life_start() {
    test_start "$1"
    mock_setup
    install_iptables_mock "$MOCK_BIN_DIR"
    _life_run="$HNC_TEST_DIR/run"
    _v4="$_life_run/iptables.mangle"
    _v6="$_life_run/ip6tables.mangle"
    _fault="$HNC_TEST_DIR/ipt.fault"
    echo ACTIVE:wlan2 > "$_life_run/hnc_state"
    echo '{"devices":{},"blacklist":[]}' > "$HNC_TEST_DIR/data/rules.json"
}
_life_do() {
    HNC_DIR="$HNC_TEST_DIR" HNC_TEST_MODE=1 sh "$HNC_TEST_DIR/bin/iptables_manager.sh" "$@" > "$HNC_TEST_DIR/result" 2>&1
}
_life_fail() {
    test_fail "$(cat "$HNC_TEST_DIR/result" "$HNC_TEST_DIR/logs/iptables.log" 2>/dev/null)"
}
_life_start "iptables 缺 connmark 扩展或规则只返成功时不发布半套挂钩"
echo 'missing iptables mangle -A HNC_SAVE ' > "$_fault"
_life_do init; _a=$?
grep -q 'HNC_' "$_v4"; _b=$?
echo 'drop ip6tables mangle -A HNC_RESTORE ' > "$_fault"
_life_do init; _c=$?
[ "$_a" != 0 ] && [ "$_b" != 0 ] && [ "$_c" != 0 ] &&
    ! grep -q 'HNC_' "$_v4" "$_v6" && test_pass || _life_fail
mock_teardown

_life_start "iptables 权限被拒、读取超时、空快照应在写入前失败，IPv6 缺 mangle 仍可用 filter"
_bad=0
for effect in deny timeout drop; do
    echo "$effect ip6tables mangle -S" > "$_fault"
    if _life_do init || grep -q 'HNC_' "$_v4"; then _bad=1; fi
done
echo 'absent ip6tables mangle -S' > "$_fault"
[ "$_bad" = 0 ] && _life_do init && grep -q '^-N HNC_CTRL$' "$_life_run/ip6tables.filter" &&
    grep -q '^-A FORWARD -j HNC_MARK$' "$_v4" && ! grep -q 'HNC_' "$_v6" && test_pass || _life_fail
mock_teardown

_life_start "iptables 重复初始化保留计数与生效配置，只删换绑 IP，修复重复入口"
_life_do init; _a=$?
echo '{"devices":{"aa:bb:cc:dd:ee:05":{"mark_id":5,"limit_enabled":true,"down_mbps":5}},"blacklist":["aa:bb:cc:dd:ee:05"]}' > "$HNC_TEST_DIR/data/rules.json"
printf 'aa:bb:cc:dd:ee:05\t192.0.2.5\twlan2\n' > "$_life_run/devices.flat"
cat >> "$_v4" <<'RULES'
-A FORWARD -j HNC_MARK
-A HNC_MARK -d 192.0.2.5/32 -j MARK --set-xmark 0x850000/0xff0000
-A HNC_STATS -d 192.0.2.5/32 -j RETURN
RULES
echo '-A HNC_CTRL -m mac --mac-source aa:bb:cc:dd:ee:05 -j DROP' >> "$_life_run/iptables.filter"
echo '-A HNC_CTRL -d 192.0.2.5 -j DROP' >> "$_life_run/iptables.filter"
_life_do init; _b=$?
grep -q '^-A HNC_MARK -d 192.0.2.5' "$_v4"; _c=$?
printf 'aa:bb:cc:dd:ee:06\t192.0.2.5\twlan2\n' > "$_life_run/devices.flat"
_life_do init; _d=$?
[ "$_a$_b$_c$_d" = 0000 ] && [ "$(grep -c '^-A FORWARD -j HNC_MARK$' "$_v4")" = 1 ] &&
    grep -q '^-A HNC_STATS -d 192.0.2.5' "$_v4" && ! grep -q '^-A HNC_MARK -d ' "$_v4" &&
    grep -q '^-A HNC_CTRL -m mac ' "$_life_run/iptables.filter" &&
    ! grep -q '^-A HNC_CTRL -d ' "$_life_run/iptables.filter" && test_pass || _life_fail
mock_teardown

_life_start "iptables cleanup 保留相似名称和外部引用，静默漏删可被读回并重试"
_life_do init; _a=$?
cat >> "$_life_run/iptables.filter" <<'RULES'
-N HNC_CTRL_BACKUP
-A FORWARD -j HNC_CTRL_BACKUP
-A HNC_CTRL_BACKUP -j HNC_CTRL
RULES
_life_do cleanup; _b=$?
grep -q 'HNC_CTRL_BACKUP -j HNC_CTRL$' "$_life_run/iptables.filter"; _c=$?
sed -i '/HNC_CTRL_BACKUP -j HNC_CTRL$/d' "$_life_run/iptables.filter"
echo 'drop iptables mangle -X HNC_RESTORE' > "$_fault"
_life_do cleanup; _d=$?
grep -q '^-N HNC_RESTORE$' "$_v4"; _e=$?
rm -f "$_fault"
[ "$_a$_c$_e" = 000 ] && [ "$_b" != 0 ] && [ "$_d" != 0 ] && _life_do cleanup && _life_do cleanup &&
    ! grep -q HNC_ "$_v4" "$_v6" && grep -q '^-A FORWARD -j HNC_CTRL_BACKUP$' "$_life_run/iptables.filter" &&
    test_pass || _life_fail
mock_teardown

_life_start "iptables 初始化发布阶段失效时，已移动的旧入口恢复原有相对位置，校验无残留"
_life_do init; _a=$?
cat >> "$_v4" <<'RULES'
-N EXTRA
-A FORWARD -j EXTRA
-A FORWARD -j HNC_MARK
RULES
grep '^-A FORWARD ' "$_v4" > "$_v4.before"
echo 'deny_once iptables mangle -I FORWARD 2 -j HNC_MARK' > "$_fault"
_life_do init; _b=$?
grep '^-A FORWARD ' "$_v4" > "$_v4.after"
[ "$_a" = 0 ] && [ "$_b" != 0 ] && cmp -s "$_v4.before" "$_v4.after" &&
    grep -q 'init rollback verified' "$HNC_TEST_DIR/logs/iptables.log" &&
    _life_do init && [ "$(grep -c '^-A FORWARD -j HNC_MARK$' "$_v4")" = 1 ] && test_pass || _life_fail
mock_teardown

_life_start "iptables 拒绝抢占仍存活但旧时间戳的统计锁，持有者退出后可以恢复"
mkdir -p "$_life_run/stats_v6.lock"
echo "$$" > "$_life_run/stats_v6.lock/pid"
echo 1 > "$_life_run/stats_v6.lock/ts"
_life_do stats_all; _a=$?
_lp=$(cat "$_life_run/stats_v6.lock/pid" 2>/dev/null)
echo 99999999 > "$_life_run/stats_v6.lock/pid"
[ "$_a" = 11 ] && [ "$_lp" = "$$" ] && _life_do init &&
    [ ! -d "$_life_run/stats_v6.lock" ] && test_pass || _life_fail
mock_teardown

_life_start "iptables mark/blacklist_add 不能把写入失败、假回执和 IPv6 读权限不足上报为已恢复"
_life_do init; _a=$?
printf 'aa:bb:cc:dd:ee:05\t192.0.2.5\twlan2\n' > "$_life_run/devices.flat"
echo 'deny iptables mangle -A HNC_MARK -s 192.0.2.5' > "$_fault"
_life_do mark 192.0.2.5 aa:bb:cc:dd:ee:05 5; _b=$?
echo 'drop ip6tables mangle -A HNC_MARK -m mac' > "$_fault"
_life_do mark 192.0.2.5 aa:bb:cc:dd:ee:05 5; _c=$?
echo 'deny ip6tables mangle -L' > "$_fault"
_life_do mark 192.0.2.5 aa:bb:cc:dd:ee:05 5; _d=$?
echo 'drop iptables filter -A HNC_CTRL -d 192.0.2.5' > "$_fault"
_life_do blacklist_add 192.0.2.5 aa:bb:cc:dd:ee:05; _e=$?
rm -f "$_fault"
[ "$_a" = 0 ] && [ "$_b" != 0 ] && [ "$_c" != 0 ] && [ "$_d" != 0 ] && [ "$_e" != 0 ] &&
    _life_do mark 192.0.2.5 aa:bb:cc:dd:ee:05 5 &&
    grep -q '^-A HNC_MARK -d 192.0.2.5 ' "$_v4" && grep -q '^-A HNC_MARK -m mac ' "$_v6" &&
    _life_do blacklist_add 192.0.2.5 aa:bb:cc:dd:ee:05 &&
    grep -q '^-A HNC_CTRL -d 192.0.2.5 ' "$_life_run/iptables.filter" && test_pass || _life_fail
mock_teardown

_life_start "iptables 过期恢复任务不应给已换绑的 IPv4 安装旧 MAC 的限速和黑名单"
_life_do init; _a=$?
printf 'aa:bb:cc:dd:ee:06\t192.0.2.5\twlan2\n' > "$_life_run/devices.flat"
_life_do mark 192.0.2.5 aa:bb:cc:dd:ee:05 5; _b=$?
_life_do blacklist_add 192.0.2.5 aa:bb:cc:dd:ee:05; _c=$?
[ "$_a" = 0 ] && [ "$_b" != 0 ] && [ "$_c" != 0 ] &&
    ! grep -q '^-A HNC_MARK -d 192.0.2.5 ' "$_v4" &&
    ! grep -q '^-A HNC_CTRL -d 192.0.2.5 ' "$_life_run/iptables.filter" &&
    _life_do mark - aa:bb:cc:dd:ee:05 5 &&
    _life_do blacklist_add "" aa:bb:cc:dd:ee:05 &&
    grep -q '^-A HNC_MARK -m mac ' "$_v6" && test_pass || _life_fail
mock_teardown

_life_start "iptables unmark/blacklist_remove 读回失败时不可报告删除成功，恢复后可重复执行"
_life_do init; _a=$?
_mac=aa:bb:cc:dd:ee:05
_life_do mark 192.0.2.5 "$_mac" 5; _b=$?
_life_do blacklist_add 192.0.2.5 "$_mac"; _c=$?
echo 'deny iptables mangle -S' > "$_fault"
_life_do unmark 192.0.2.5 "$_mac" 5; _d=$?
grep -q '^-A HNC_MARK -d 192.0.2.5 ' "$_v4"; _e=$?
echo 'drop iptables mangle -D HNC_MARK -d 192.0.2.5' > "$_fault"
_life_do unmark 192.0.2.5 "$_mac" 5; _f=$?
echo 'drop ip6tables filter -D HNC_CTRL -m mac' > "$_fault"
_life_do blacklist_remove 192.0.2.5 "$_mac"; _g=$?
rm -f "$_fault"
[ "$_a$_b$_c$_e" = 0000 ] && [ "$_d" != 0 ] && [ "$_f" != 0 ] && [ "$_g" != 0 ] &&
    _life_do unmark 192.0.2.5 "$_mac" 5 && _life_do unmark 192.0.2.5 "$_mac" 5 &&
    _life_do blacklist_remove 192.0.2.5 "$_mac" && _life_do blacklist_remove 192.0.2.5 "$_mac" &&
    ! grep -q '^-A HNC_MARK ' "$_v4" "$_v6" &&
    ! grep -q '^-A HNC_CTRL ' "$_life_run/iptables.filter" "$_life_run/ip6tables.filter" &&
    grep -q '^-A HNC_STATS -d 192.0.2.5 ' "$_v4" && test_pass || _life_fail
mock_teardown

_life_start "iptables 旧设备的清理不能触碰已复用的标记、地址和新 MAC 的黑名单"
_life_do init; _a=$?
_old=aa:bb:cc:dd:ee:05
_new=aa:bb:cc:dd:ee:06
printf '%s\t192.0.2.5\twlan2\n' "$_new" > "$_life_run/devices.flat"
_life_do mark 192.0.2.5 "$_new" 5; _b=$?
_life_do blacklist_add 192.0.2.5 "$_new"; _c=$?
echo "-A HNC_MARK -m mac --mac-source $_old -m mark --mark 0x0/0x00ff0000 -j MARK --set-xmark 0x00850000/0x00ff0000" >> "$_v4"
echo "-A HNC_CTRL -s 192.0.2.5 -m mac --mac-source $_old -j DROP" >> "$_life_run/iptables.filter"
_life_do unmark 192.0.2.5 "$_old" 5; _d=$?
_life_do blacklist_remove 192.0.2.5 "$_old"; _e=$?
[ "$_a$_b$_c$_d$_e" = 00000 ] && ! grep -q "$_old" "$_v4" "$_life_run/iptables.filter" &&
    grep -q "HNC_MARK -m mac --mac-source $_new " "$_v4" &&
    grep -q '^-A HNC_MARK -d 192.0.2.5 ' "$_v4" &&
    grep -q "HNC_CTRL -s 192.0.2.5 -m mac --mac-source $_new " "$_life_run/iptables.filter" &&
    grep -q '^-A HNC_CTRL -d 192.0.2.5 ' "$_life_run/iptables.filter" && test_pass || _life_fail
mock_teardown

_life_start "iptables 只给 MAC 的解封若下行漏删，必须保留归属线索供下一轮恢复"
_life_do init; _a=$?
_life_do blacklist_add 192.0.2.5 aa:bb:cc:dd:ee:05; _b=$?
echo 'drop iptables filter -D HNC_CTRL -d 192.0.2.5' > "$_fault"
_life_do blacklist_remove "" aa:bb:cc:dd:ee:05; _c=$?
rm -f "$_fault"
[ "$_a$_b" = 00 ] && [ "$_c" != 0 ] &&
    grep -q '^-A HNC_CTRL -s 192.0.2.5 -m mac --mac-source aa:bb:cc:dd:ee:05 ' "$_life_run/iptables.filter" &&
    _life_do blacklist_remove "" aa:bb:cc:dd:ee:05 &&
    ! grep -q '^-A HNC_CTRL ' "$_life_run/iptables.filter" && test_pass || _life_fail
mock_teardown

_life_start "iptables 封禁设备更换地址时保留接手旧地址的新黑名单设备"
_life_do init; _a=$?
printf 'aa:bb:cc:dd:ee:05\t192.0.2.5\twlan2\n' > "$_life_run/devices.flat"
_life_do blacklist_add 192.0.2.5 aa:bb:cc:dd:ee:05; _b=$?
printf 'aa:bb:cc:dd:ee:05\t192.0.2.7\twlan2\naa:bb:cc:dd:ee:06\t192.0.2.5\twlan2\n' > "$_life_run/devices.flat"
_life_do blacklist_add 192.0.2.5 aa:bb:cc:dd:ee:06; _c=$?
_life_do blacklist_add 192.0.2.7 aa:bb:cc:dd:ee:05; _d=$?
[ "$_a$_b$_c$_d" = 0000 ] &&
    grep -q '^-A HNC_CTRL -d 192.0.2.5 -j DROP' "$_life_run/iptables.filter" &&
    grep -q '^-A HNC_CTRL -d 192.0.2.7 -j DROP' "$_life_run/iptables.filter" &&
    ! grep -q '^-A HNC_CTRL -s 192.0.2.5 -m mac --mac-source aa:bb:cc:dd:ee:05 ' "$_life_run/iptables.filter" &&
    test_pass || _life_fail
mock_teardown

_life_start "iptables 已有动态策略时拒绝缺失、半段输出、重号或已损坏的恢复计划"
_life_do init; _a=$?
echo '{"devices":{"aa:bb:cc:dd:ee:05":{"mark_id":5,"limit_enabled":true,"down_mbps":5}}}' > "$HNC_TEST_DIR/data/rules.json"
printf 'aa:bb:cc:dd:ee:05\t192.0.2.5\twlan2\n' > "$_life_run/devices.flat"
_life_do mark 192.0.2.5 aa:bb:cc:dd:ee:05 5; _b=$?
cp "$_v4" "$_v4.before"
mv "$HNC_TEST_DIR/bin/tc_restore_plan.sh" "$HNC_TEST_DIR/bin/tc_restore_plan.sh.ok"
_life_do init; _c=$?
printf '%s\n' 'echo "mark aa:bb:cc:dd:ee:06 6"' 'exit 1' > "$HNC_TEST_DIR/bin/tc_restore_plan.sh"
_life_do init; _d=$?
mv "$HNC_TEST_DIR/bin/tc_restore_plan.sh.ok" "$HNC_TEST_DIR/bin/tc_restore_plan.sh"
echo '{"devices":{"aa:bb:cc:dd:ee:05":{"mark_id":5,"down_mbps":5},"aa:bb:cc:dd:ee:06":{"mark_id":5,"down_mbps":8}}}' > "$HNC_TEST_DIR/data/rules.json"
_life_do init; _e=$?
echo '{"devices":{}' > "$HNC_TEST_DIR/data/rules.json"
_life_do init; _f=$?
[ "$_a$_b" = 00 ] && [ "$_c" != 0 ] && [ "$_d" != 0 ] && [ "$_e" != 0 ] && [ "$_f" != 0 ] &&
    cmp -s "$_v4.before" "$_v4" && test_pass || _life_fail
mock_teardown

_life_start "iptables 依照统一计划保留包含嵌套元数据的有效策略，禁用后移除旧设备标记，保留统计"
_life_do init; _a=$?
printf 'aa:bb:cc:dd:ee:05\t192.0.2.5\twlan2\n' > "$_life_run/devices.flat"
echo '{"devices":{"aa:bb:cc:dd:ee:05":{"meta":{"mark_id":99},"mark_id":5,"down_mbps":5,"limit_enabled":true}}}' > "$HNC_TEST_DIR/data/rules.json"
_life_do mark 192.0.2.5 aa:bb:cc:dd:ee:05 5; _b=$?
_life_do init; _c=$?
grep -q '^-A HNC_MARK -d 192.0.2.5 ' "$_v4"; _d=$?
echo '{"devices":{"aa:bb:cc:dd:ee:05":{"meta":{"limit_enabled":true},"mark_id":5,"down_mbps":5,"limit_enabled":false}}}' > "$HNC_TEST_DIR/data/rules.json"
_life_do init; _e=$?
[ "$_a$_b$_c$_d$_e" = 00000 ] && ! grep -q '^-A HNC_MARK ' "$_v4" "$_v6" &&
    grep -q '^-A HNC_STATS -d 192.0.2.5 ' "$_v4" && test_pass || _life_fail
mock_teardown

_life_start "iptables 已有在线来源时禁止旧地址覆盖空表、过期设备、陈旧 flat 与不同接口"
_life_do init; _a=$?
_mac=aa:bb:cc:dd:ee:05
printf '%s\t192.0.2.5\twlan2\n' "$_mac" > "$_life_run/devices.flat"
echo '{}' > "$HNC_TEST_DIR/data/devices.json"
_life_do mark 192.0.2.5 "$_mac" 5; _b=$?
_life_do blacklist_add 192.0.2.5 "$_mac"; _c=$?
echo '{"aa:bb:cc:dd:ee:05":{"ip":"192.0.2.5","iface":"wlan2","online":true,"last_seen":1000}}' > "$HNC_TEST_DIR/data/devices.json"
_life_do mark 192.0.2.5 "$_mac" 5; _d=$?
echo '{"aa:bb:cc:dd:ee:05":{"ip":"192.0.2.5","iface":"wlan9","online":true}}' > "$HNC_TEST_DIR/data/devices.json"
_life_do mark 192.0.2.5 "$_mac" 5; _e=$?
rm -f "$HNC_TEST_DIR/data/devices.json"
touch -t 202001010000 "$_life_run/devices.flat"
_life_do mark 192.0.2.5 "$_mac" 5; _f=$?
[ "$_a" = 0 ] && [ "$_b" != 0 ] && [ "$_c" != 0 ] && [ "$_d" != 0 ] && [ "$_e" != 0 ] &&
    [ "$_f" != 0 ] && ! grep -q '^-A HNC_MARK ' "$_v4" &&
    ! grep -q '^-A HNC_CTRL ' "$_life_run/iptables.filter" && test_pass || _life_fail
mock_teardown

_life_start "iptables 对首次在线设备使用权威 JSON；失效后仅清地址，保留 MAC 与活跃 TC 锁"
_life_do init; _a=$?
_mac=aa:bb:cc:dd:ee:05
echo '{"aa:bb:cc:dd:ee:05":{"ip":"192.0.2.5","iface":"wlan2","online":true}}' > "$HNC_TEST_DIR/data/devices.json"
_life_do mark 192.0.2.5 "$_mac" 5; _b=$?
echo '{"devices":{"aa:bb:cc:dd:ee:05":{"mark_id":5,"limit_enabled":true,"down_mbps":5}}}' > "$HNC_TEST_DIR/data/rules.json"
mkdir -p "$_life_run/tc_action.lock"
echo "$$ restore $(date +%s)" > "$_life_run/tc_action.lock/owner"
_life_do init; _c=$?
grep -q '^-A HNC_MARK -d 192.0.2.5 ' "$_v4"; _d=$?
touch -t 202001010000 "$HNC_TEST_DIR/data/devices.json"
_life_do init; _e=$?
[ "$_a$_b$_c$_d$_e" = 00000 ] && ! grep -q '^-A HNC_MARK -d 192.0.2.5 ' "$_v4" &&
    grep -q '^-A HNC_MARK -m mac --mac-source aa:bb:cc:dd:ee:05 ' "$_v4" &&
    grep -q "^$$ restore " "$_life_run/tc_action.lock/owner" && test_pass || _life_fail
mock_teardown

_life_start "iptables 离线 MAC-only 恢复不能占用新设备仍持有的 mark_id"
_life_do init; _a=$?
_life_do mark 192.0.2.5 aa:bb:cc:dd:ee:06 5; _b=$?
_life_do mark - aa:bb:cc:dd:ee:05 5; _c=$?
[ "$_a$_b" = 00 ] && [ "$_c" != 0 ] &&
    grep -q '^-A HNC_MARK -d 192.0.2.5 ' "$_v4" &&
    ! grep -q 'aa:bb:cc:dd:ee:05' "$_v4" "$_v6" && test_pass || _life_fail
mock_teardown

_life_start "iptables 设备换地址时必须核验旧限速标记已消失，失败可以重试"
_life_do init; _a=$?
_mac=aa:bb:cc:dd:ee:05
printf '%s\t192.0.2.5\twlan2\n' "$_mac" > "$_life_run/devices.flat"
_life_do mark 192.0.2.5 "$_mac" 5; _b=$?
printf '%s\t192.0.2.9\twlan2\n' "$_mac" > "$_life_run/devices.flat"
echo 'deny iptables mangle -D HNC_MARK -d 192.0.2.5' > "$_fault"
_life_do mark 192.0.2.9 "$_mac" 5; _c=$?
rm -f "$_fault"
[ "$_a$_b" = 00 ] && [ "$_c" != 0 ] &&
    grep -q '^-A HNC_MARK -d 192.0.2.5 ' "$_v4" &&
    _life_do mark 192.0.2.9 "$_mac" 5 &&
    ! grep -q '^-A HNC_MARK -[sd] 192.0.2.5 ' "$_v4" &&
    grep -q '^-A HNC_MARK -d 192.0.2.9 ' "$_v4" &&
    grep -q '^-A HNC_STATS -d 192.0.2.5 ' "$_v4" && test_pass || _life_fail
mock_teardown

_life_start "iptables 不抢先清除 IPv6 轮换宽限内的旧地址，但同地址换 MAC 时立即清除"
_life_do init; _a=$?
_mac=aa:bb:cc:dd:ee:05
echo '{"devices":{"aa:bb:cc:dd:ee:05":{"mark_id":5,"limit_enabled":true,"down_mbps":5}}}' > "$HNC_TEST_DIR/data/rules.json"
printf '%s\t192.0.2.5\twlan2\n' "$_mac" > "$_life_run/devices.flat"
mock_set_stdout ip "2001:db8::1 dev wlan2 lladdr $_mac REACHABLE"
_life_do mark 192.0.2.5 "$_mac" 5; _b=$?
mock_set_stdout ip "2001:db8::2 dev wlan2 lladdr $_mac REACHABLE"
_life_do mark 192.0.2.5 "$_mac" 5; _c=$?
_life_do init; _d=$?
grep -q '^-A HNC_MARK -d 2001:db8::1/128 ' "$_v6"; _e=$?
mock_set_stdout ip "2001:db8::1 dev wlan2 lladdr aa:bb:cc:dd:ee:06 REACHABLE
2001:db8::2 dev wlan2 lladdr $_mac REACHABLE"
_life_do mark 192.0.2.5 "$_mac" 5; _f=$?
[ "$_a$_b$_c$_d$_e$_f" = 000000 ] &&
    ! grep -q '^-A HNC_MARK -d 2001:db8::1/128 ' "$_v6" &&
    grep -q '^-A HNC_MARK -d 2001:db8::2/128 ' "$_v6" && test_pass || _life_fail
mock_teardown

_life_start "iptables 空 IP 撤销依靠原 MAC 和精确设备掩码，保留同链其他设备"
_life_do init; _a=$?
_mac=aa:bb:cc:dd:ee:05
mock_set_stdout ip "2001:db8::5 dev wlan2 lladdr $_mac REACHABLE"
_life_do mark 192.0.2.5 "$_mac" 5; _b=$?
_life_do mark 192.0.2.6 aa:bb:cc:dd:ee:06 6; _c=$?
_life_do unmark "" "$_mac" 5; _d=$?
[ "$_a$_b$_c$_d" = 0000 ] && ! grep -q '^-A HNC_MARK .*0x00850000/' "$_v4" "$_v6" &&
    grep -q '^-A HNC_MARK -d 192.0.2.6 .*0x00860000/' "$_v4" &&
    grep -q '^-A HNC_MARK -m mac --mac-source aa:bb:cc:dd:ee:06 ' "$_v6" && test_pass || _life_fail
mock_teardown
