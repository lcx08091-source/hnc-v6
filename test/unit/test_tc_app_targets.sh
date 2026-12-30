#!/system/bin/sh
# 两套独立的有状态 HTB 模拟，共用 xtables 模拟，测试原生恢复与脚本交接。
. "$HNC_REPO_ROOT/test/fixtures/tc_app_env.sh"

targets_seed() {
    mock_setup
    tc_app_bind "$HNC_TEST_DIR" 5 8Mbit
    dir="$HNC_DIR/run"
    primary="$HNC_DIR/app-tc"
    peer="$HNC_DIR/app-tc.wlan3"
    targets="$dir/app_limits.targets"
    flat="$HNC_DIR/data/app_limits.flat"
    dirty="$dir/app_limit.dirty"
    devices="$HNC_DIR/data/devices.json"
    mkdir -p "$HNC_SYS_NET/wlan3"
    echo 6 > "$HNC_SYS_NET/wlan3/ifindex"
    echo 6 > "$dir/tc_ifindex_wlan3"
    echo wlan3 > "$dir/tc_root_owned_wlan3"
    echo 5 > "$dir/tc_class_owned_wlan3.6.5"
    for suffix in classes leaves filters.1:; do
        sed 's/8Mbit/3Mbit/g' "$primary.$suffix" > "$peer.$suffix"
    done
    echo 'ACTIVE:wlan2' > "$dir/hnc_state"
    echo '{"devices":{"aa:bb:cc:dd:ee:05":{"mark_id":5,"limit_enabled":true,"down_mbps":8}}}' > "$HNC_DIR/data/rules.json"
    echo '{"aa:bb:cc:dd:ee:05":{"ip":"192.168.43.55","iface":"wlan2","online":true}}' > "$devices"
    echo 'aa:bb:cc:dd:ee:05 douyin 4' > "$flat"
    echo '203.0.113.5 douyin aa:bb:cc:dd:ee:05' > "$dir/ip_app_map.flat"
    printf 'wlan2 5 active\nwlan3 6 active\n' > "$targets"
}
target_apply() {
    sh "$HNC_DIR/bin/apply_app_limits.sh" > "$dir/app.out" 2>&1
    target_rc=$?
    if [ "$target_rc" != "$1" ]; then
        tail -n 6 "$dir/app.out" "$HNC_DIR/logs/app_limits.log"
    fi
    assert_eq "$1" "$target_rc" "application exit status"
}
target_rate() {
    local budget rate=$2
    budget=$(awk '$3=="1:5" {for(i=6;i<NF;i++)if($i=="ceil")print 1000*$(i+1)}' "$1.classes")
    if [ "$rate" -gt "$((budget/2))" ]; then rate=$((budget/2)); fi
    assert_contains "$(awk '$3=="1:9001"' "$1.classes")" "parent 1:5 prio 0 rate ${rate}kbit ceil $2kbit" &&
    assert_eq "$budget" "$(awk '$5=="1:5" && $3~/^1:(9001|9e05|a01[567])$/ {for(i=6;i<NF;i++)if($i=="rate")s+=$(i+1)}END{print s}' "$1.classes")" "应用和兜底保底之和" &&
    assert_contains "$(cat "$1.filters.1:5")" 'handle 0x04000000/0xfc000000 classid 1:9001'
}
target_released() {
    assert_not_contains "$(cat "$1.classes" "$1.filters.1:5")" '1:9001' &&
    assert_not_contains "$(cat "$1.classes" "$1.filters.1:5")" '1:9e05' &&
    assert_contains "$(cat "$1.classes")" 'class htb 1:5 parent 1:1 ' &&
    assert_contains "$(cat "$1.leaves")" '1005: parent 1:5'
}
target_no_tc_writes() {
    assert_eq '' "$(grep -E '^tc\|(class|qdisc|filter) (add|del|change|replace) ' "$MOCK_LOG")" "unexpected tc mutation"
}
target_complete() {
    assert_file_not_exists "$targets" && assert_file_not_exists "$dir/app_limits.devs" &&
    assert_file_not_exists "$dir/app_limits.tree" && assert_file_not_exists "$dir/app_limits.applied.sig" &&
    assert_file_not_exists "$dir/app_limits.full_state.sig" && assert_file_not_exists "$dirty"
}

test_start "并管两口各受本地父类上限约束，按地址归属分流，同值无写入，调速及撤销全部读回"
targets_seed
target_apply 0 &&
target_rate "$primary" 4000 && target_rate "$peer" 3000 &&
assert_contains "$(cat "$HNC_DIR/app-xt.iptables.mangle")" '-o wlan2 -d 192.168.43.55 -g HNC_AL_C1' &&
assert_not_contains "$(cat "$HNC_DIR/app-xt.iptables.mangle")" '-o wlan3 -d 192.168.43.55' &&
assert_contains "$(cat "$HNC_DIR/app-xt.iptables.mangle")" '-i wlan3 -m mac' &&
assert_contains "$(cat "$HNC_DIR/app-xt.iptables.mangle")" '-i wlan2 -m mac' &&
assert_eq "$(printf 'wlan2 5\nwlan3 5')" "$(cat "$dir/app_limits.devs")" &&
: > "$MOCK_LOG" && target_apply 0 && target_no_tc_writes &&
echo 'aa:bb:cc:dd:ee:05 douyin 2' > "$flat" && target_apply 0 &&
target_rate "$primary" 2000 && target_rate "$peer" 2000 &&
: > "$flat" && target_apply 0 && target_released "$primary" && target_released "$peer" &&
target_complete && assert_not_contains "$(cat "$MOCK_LOG")" 'dev ifb0' &&
test_pass
mock_teardown

test_start "从并管退出的接口只回收已确认旧树，主接口正常调速"
targets_seed
target_apply 0 &&
printf 'wlan2 5 active\nwlan3 6 retire\n' > "$targets" &&
echo 'aa:bb:cc:dd:ee:05 douyin 2' > "$flat" &&
target_apply 0 && target_rate "$primary" 2000 && target_released "$peer" &&
assert_eq 'wlan2 5 active' "$(cat "$targets")" &&
assert_not_contains "$(cat "$HNC_DIR/app-xt.iptables.mangle")" 'wlan3' &&
test_pass
mock_teardown

test_start "第二口有未授权同号类时整个清理在写操作前失败，拒删后补偿，重试完成"
targets_seed
target_apply 0 && : > "$flat" && : > "$MOCK_LOG" &&
echo 'class htb 1:9012 parent 1:5 prio 1 rate 1Mbit ceil 1Mbit' >> "$peer.classes" &&
target_apply 14 && target_no_tc_writes &&
assert_eq '' "$(grep -E '^ip6?tables\|.* -(N|I|A|F|X|D) ' "$MOCK_LOG")" &&
assert_file_exists "$dirty" && assert_file_exists "$targets" &&
assert_contains "$(cat "$peer.classes")" "1:9012 parent 1:5 prio 1 rate 1Mbit ceil 1Mbit" &&
target_rate "$primary" 4000 && target_rate "$peer" 3000 &&
sed -i '/1:9012 /d' "$peer.classes" &&
echo 'class del .*classid 1:9001' > "$peer.reject" && target_apply 14 &&
assert_file_exists "$dirty" && assert_file_exists "$targets" && target_rate "$peer" 3000 &&
rm -f "$peer.reject" && target_apply 0 && target_released "$primary" && target_released "$peer" &&
target_complete && test_pass
mock_teardown

test_start "早期原生恢复无清单时按同代 HNC 根和精确过滤器回收旧子树"
targets_seed
target_apply 0 && : > "$flat" &&
rm -f "$targets" "$dir/app_limits.devs" "$dir/app_limits.tree" "$dir/app_limits.applied.sig" &&
target_apply 0 && target_released "$primary" && target_released "$peer" &&
target_complete && test_pass
mock_teardown

test_start "同名接口已重建时丢弃旧索引，不改新代内核状态"
targets_seed
target_apply 0 && : > "$flat" && : > "$MOCK_LOG" &&
echo 7 > "$HNC_SYS_NET/wlan3/ifindex" &&
target_apply 0 && target_released "$primary" && target_rate "$peer" 3000 &&
assert_not_contains "$(cat "$MOCK_LOG")" 'dev wlan3' && target_complete && test_pass
mock_teardown

test_start "ifindex 不可读须保留待办，内核明确无此设备方可回收索引"
targets_seed
: > "$flat"
rm -f "$HNC_SYS_NET/wlan3/ifindex"
mock_set_exit ip 1
mock_set_stdout ip 'Operation not permitted'
target_apply 14 && target_no_tc_writes &&
assert_file_exists "$dirty" && assert_file_exists "$targets" &&
mock_set_stdout ip 'Cannot find device "wlan3"' &&
target_apply 0 && target_complete && test_pass
mock_teardown

test_start "拒绝重复、换行残缺、伪造 IFB 或指向外部文件的目标清单"
targets_seed
: > "$flat"
printf 'wlan2 5 active\nwlan3 5 active\n' > "$targets"
target_apply 14 && printf 'wlan2 5 active' > "$targets" &&
target_apply 14 && printf 'ifb0 4 active\nwlan2 5 active\n' > "$targets" &&
target_apply 14 && mv "$targets" "$dir/other" && ln -s "$dir/other" "$targets" &&
target_apply 14 && target_no_tc_writes &&
assert_eq "$(printf 'ifb0 4 active\nwlan2 5 active')" "$(cat "$dir/other")" &&
assert_file_exists "$dirty" && test_pass
mock_teardown

test_start "仅次接口有三档 QoS 时主口保留默认子类，次口共享兜底，撤销应用限速不删三档"
targets_seed
sed -i '/1005: parent 1:5/d' "$peer.leaves"
for child in 015 016 017; do
    echo "class htb 1:a$child parent 1:5 prio 2 rate 1000kbit ceil 3Mbit burst 16k cburst 16k" >> "$peer.classes"
    echo "qdisc fq_codel b$child: parent 1:a$child" >> "$peer.leaves"
done
cat > "$peer.filters.1:5" <<'QOS'
filter protocol all pref 2 fw handle 0x1000000/0x3000000 classid 1:a015
filter protocol all pref 2 fw handle 0x3000000/0x3000000 classid 1:a017
filter protocol ip pref 9 matchall handle 0x1 flowid 1:a016
filter protocol ipv6 pref 10 matchall handle 0x1 flowid 1:a016
QOS
peer_before=$(cat "$peer.classes" "$peer.filters.1:5" "$peer.leaves")
target_apply 0 && target_rate "$primary" 4000 && target_rate "$peer" 3000 &&
assert_contains "$(cat "$primary.classes")" '1:9e05 parent 1:5 ' &&
assert_not_contains "$(cat "$peer.classes")" '1:9e05 ' &&
assert_eq 3 "$(grep -c '1:a01. parent 1:5 prio 2 rate 500kbit ceil 3Mbit burst 16k cburst 16k' "$peer.classes")" "保留三档比例并为应用预留 1500kbit" &&
sed -i '/htb 1:5 parent 1:1 /s/3Mbit/6Mbit/g' "$peer.classes" &&
target_apply 0 && target_rate "$peer" 4000 &&
sed -i '/htb 1:5 parent 1:1 /s/6Mbit/3Mbit/g' "$peer.classes" &&
: > "$flat" && target_apply 0 && target_released "$primary" &&
assert_eq "$peer_before" "$(cat "$peer.classes" "$peer.filters.1:5" "$peer.leaves")" &&
target_complete && test_pass
mock_teardown

test_start "次口已整体清理且内核确认 HTB 不在时，旧清单不会卡住当前设备"
targets_seed
target_apply 0 && : > "$flat" && : > "$MOCK_LOG" &&
rm -f "$dir/tc_ifindex_wlan3" "$dir/tc_root_owned_wlan3" "$dir/tc_class_owned_wlan3.6.5" &&
: > "$peer.classes" && echo 'qdisc noqueue 0: root' > "$peer.leaves" &&
target_apply 0 && target_released "$primary" && target_complete && test_pass
mock_teardown

test_start "次口退役且无旧树清单，删除子类后补叶子失败仍可定向重试"
targets_seed
target_apply 0 && : > "$flat" &&
printf 'wlan2 5 active\nwlan3 6 retire\n' > "$targets" &&
rm -f "$dir/app_limits.tree" "$dir/app_limits.devs" &&
echo '^qdisc .* dev wlan3 parent 1:5 ' > "$peer.reject" &&
target_apply 14 && assert_file_exists "$dirty" && assert_file_exists "$targets" &&
assert_not_contains "$(cat "$peer.classes")" '1:9001 ' &&
rm -f "$peer.reject" && target_apply 0 &&
target_released "$primary" && target_released "$peer" && target_complete && test_pass
mock_teardown

test_start "签名未变但次口出现其他父类下的无归属应用子类时不可跳过"
targets_seed
target_apply 0 && : > "$MOCK_LOG" &&
echo 'class htb 1:9012 parent 1:6 prio 1 rate 1Mbit ceil 1Mbit' >> "$peer.classes" &&
target_apply 14 && target_no_tc_writes && assert_file_exists "$dirty" &&
assert_contains "$(cat "$peer.classes")" '1:9012 parent 1:6' &&
sed -i '/1:9012 /d' "$peer.classes" &&
target_apply 0 && target_rate "$primary" 4000 && target_rate "$peer" 3000 && test_pass
mock_teardown

test_start "次口父类独立变速时，即使规则和配置签名未变也须下调并重新放宽子类"
targets_seed
target_apply 0 && target_rate "$peer" 3000 &&
sed -i '/htb 1:5 parent 1:1 /s/3Mbit/1Mbit/g' "$peer.classes" &&
target_apply 0 && target_rate "$peer" 1000 &&
sed -i '/htb 1:5 parent 1:1 /s/1Mbit/6Mbit/g' "$peer.classes" &&
target_apply 0 && target_rate "$peer" 4000 && target_rate "$primary" 4000 &&
test_pass
mock_teardown

test_start "旧设备表未标明接口时不猜测目标 IPv4，收到次口证据后才绑定"
targets_seed
echo '{"aa:bb:cc:dd:ee:05":{"ip":"192.168.43.55","online":true}}' > "$devices"
target_apply 0 && target_rate "$peer" 3000 &&
assert_not_contains "$(cat "$HNC_DIR/app-xt.iptables.mangle")" '-d 192.168.43.55' &&
assert_not_contains "$(cat "$MOCK_LOG")" 'match ip dst 192.168.43.55' &&
echo '{"aa:bb:cc:dd:ee:05":{"ip":"192.168.44.55","iface":"wlan3","online":true}}' > "$devices" &&
target_apply 0 &&
assert_contains "$(cat "$HNC_DIR/app-xt.iptables.mangle")" '-o wlan3 -d 192.168.44.55 -g HNC_AL_C1' &&
assert_not_contains "$(cat "$HNC_DIR/app-xt.iptables.mangle")" '-o wlan2 -d 192.168.44.55' &&
test_pass
mock_teardown

test_start "核验第二口时主热点切换，不向过时接口写 TC 或清除现有入口"
targets_seed
target_apply 0 &&
: > "$MOCK_LOG" && : > "$flat" &&
mv "$MOCK_BIN_DIR/tc" "$MOCK_BIN_DIR/tc_before_switch" &&
{
    echo "#!$HNC_TEST_SH"
    cat <<'TC_SWITCH'
case "$*" in
    'filter show dev wlan3 parent 1:5') echo 'ACTIVE:wlan3' > "$HNC_DIR/run/hnc_state" ;;
esac
exec "$HNC_DIR/mock_bin/tc_before_switch" "$@"
TC_SWITCH
} > "$MOCK_BIN_DIR/tc" &&
chmod +x "$MOCK_BIN_DIR/tc" &&
target_apply 14 &&
assert_eq 'ACTIVE:wlan3' "$(cat "$dir/hnc_state")" &&
target_no_tc_writes &&
assert_eq '' "$(grep -E '^ip6?tables\|.* -(N|I|A|F|X|D) ' "$MOCK_LOG")" &&
assert_file_exists "$dirty" && assert_file_exists "$targets" &&
target_rate "$primary" 4000 && target_rate "$peer" 3000 &&
test_pass
mock_teardown
