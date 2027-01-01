#!/system/bin/sh
# test/unit/test_v512_core_path.sh — v5.12 限速核心路径回归
# 覆盖: mark_id 分配 / 默认类保护 / v6 filter 同步 / 陈旧规则清理 / 接口缓存 等。
# 全部走 mock(test/lib.sh 的 PATH 拦截),不碰真实 tc/iptables。

ADR="$HNC_REPO_ROOT/bin/apply_device_rule.sh"

adr() {
    HNC_DIR="$HNC_TEST_DIR" HNC="$HNC_TEST_DIR" sh "$ADR" "$@"
}

# ═══ get_or_assign_mid: 只认本设备块内的 mark_id ═══════════════
test_start "alloc_mid: 设备条目无 mark_id 时不得借用下一台设备的 mid"
mock_setup
cat > "$HNC_TEST_DIR/data/rules.json" <<'EOF'
{"version":1,"devices":{"aa:aa:aa:aa:aa:01":{"whitelist":true},"bb:bb:bb:bb:bb:02":{"ip":"192.168.43.2","mark_id":5}},"blacklist":[],"whitelist":[]}
EOF
cat > "$HNC_TEST_DIR/data/devices.json" <<'EOF'
{"aa:aa:aa:aa:aa:01":{"ip":"192.168.43.9","status":"allowed"}}
EOF
out=$(adr alloc_mid aa:aa:aa:aa:aa:01 2>/dev/null | tail -1)
assert_ne "5" "$out" "不能复用 bb:02 的 mark_id=5" && \
    assert_contains "$(cat "$HNC_TEST_DIR/data/rules.json")" '"mark_id"' "应写入新 mark_id" && test_pass
mock_teardown

test_start "alloc_mid: 已有 mark_id 的设备复用自己的 mid"
mock_setup
cat > "$HNC_TEST_DIR/data/rules.json" <<'EOF'
{"version":1,"devices":{"aa:aa:aa:aa:aa:01":{"whitelist":true},"bb:bb:bb:bb:bb:02":{"ip":"192.168.43.2","mark_id":5}},"blacklist":[],"whitelist":[]}
EOF
cat > "$HNC_TEST_DIR/data/devices.json" <<'EOF'
{"bb:bb:bb:bb:bb:02":{"ip":"192.168.43.2","status":"allowed"}}
EOF
out=$(adr alloc_mid bb:bb:bb:bb:bb:02 2>/dev/null | tail -1)
assert_eq "5" "$out" "bb:02 应复用自己的 5" && test_pass
mock_teardown

test_start "alloc_mid --new-only: 编号与最近在线时间必须同批成功"
mock_setup
cat > "$HNC_TEST_DIR/data/rules.json" <<'EOF'
{"version":1,"devices":{"aa:aa:aa:aa:aa:01":{"whitelist":true}},"blacklist":[],"whitelist":[]}
EOF
cat > "$HNC_TEST_DIR/data/devices.json" <<'EOF'
{"aa:aa:aa:aa:aa:01":{"ip":"192.168.43.9","status":"allowed"}}
EOF
cp "$HNC_TEST_DIR/data/rules.json" "$HNC_TEST_DIR/run/before"
cat > "$HNC_TEST_DIR/bin/json_set_batch.sh" <<'EOF'
printf '%s\n' "$*" >> "$HNC_DIR/run/rejected"
exit 75
EOF
alloc_rc=0
out=$(adr alloc_mid aa:aa:aa:aa:aa:01 --new-only 2>/dev/null) || alloc_rc=$?
assert_ne "0" "$alloc_rc" "批量写入失败必须中止" && \
    assert_contains "$(cat "$HNC_TEST_DIR/run/rejected" 2>/dev/null)" "device aa:aa:aa:aa:aa:01 mark_id 2 last_seen_persist " "应在同一事务内提交两个字段" && \
    assert_eq "$(cat "$HNC_TEST_DIR/run/before")" "$(cat "$HNC_TEST_DIR/data/rules.json")" "不能单独留下编号" && test_pass
mock_teardown

test_start "alloc_mid --new-only: 首次成功分配后允许普通入口复用"
mock_setup
cat > "$HNC_TEST_DIR/data/rules.json" <<'EOF'
{"version":1,"devices":{"aa:aa:aa:aa:aa:01":{"whitelist":true},"bb:bb:bb:bb:bb:02":{"mark_id":5}},"blacklist":[],"whitelist":[]}
EOF
cat > "$HNC_TEST_DIR/data/devices.json" <<'EOF'
{"aa:aa:aa:aa:aa:01":{"ip":"192.168.43.9","status":"allowed"}}
EOF
alloc_rc=0
out=$(adr alloc_mid aa:aa:aa:aa:aa:01 --new-only 2>/dev/null) || alloc_rc=$?
assert_eq "0" "$alloc_rc" "应能新建标记" && \
    assert_eq "2" "$out" "应按 MAC 末段分配首个可用编号" && \
    assert_eq "$out" "$(adr alloc_mid aa:aa:aa:aa:aa:01 2>/dev/null)" "普通调用应复用编号" && test_pass
mock_teardown

test_start "alloc_mid --new-only: 拒绝探测期间由其他操作创建的设备标记"
mock_setup
cat > "$HNC_TEST_DIR/data/rules.json" <<'EOF'
{"version":1,"devices":{"bb:bb:bb:bb:bb:02":{"mark_id":5}},"blacklist":[],"whitelist":[]}
EOF
cat > "$HNC_TEST_DIR/data/devices.json" <<'EOF'
{"bb:bb:bb:bb:bb:02":{"ip":"192.168.43.2","status":"allowed"}}
EOF
rules_before=$(cat "$HNC_TEST_DIR/data/rules.json")
alloc_rc=0
adr alloc_mid bb:bb:bb:bb:bb:02 --new-only >/dev/null 2>&1 || alloc_rc=$?
assert_eq "14" "$alloc_rc" "不能把已有标记当作本次新建" && \
    assert_eq "$rules_before" "$(cat "$HNC_TEST_DIR/data/rules.json")" "不得改变规则或时间戳" && \
    { if [ -e "$HNC_TEST_DIR/run/lock/gate" ]; then test_fail "冲突后仍占用 gate"; else test_pass; fi; }
mock_teardown

# ═══ mark_id=1 不得落到 HTB 父类 1:1 ══════════════════════════
TCM="$HNC_REPO_ROOT/bin/tc_manager.sh"
tcm() {
    HNC_DIR="$HNC_TEST_DIR" sh "$TCM" "$@"
}
. "$HNC_REPO_ROOT/test/fixtures/tc_env.sh"

test_start "set_limit mark_id=1: 设备 class 用 1:100, 不碰父类 1:1"
tc_state_env
echo 100 > "$HNC_DIR/tc-cid"
rm -f "$HNC_DIR"/tc-*.rate "$HNC_DIR"/tc-*.leaf
tcm set_limit wlan2 1 10 0 192.168.43.5 >/dev/null 2>&1
assert_exit_zero "$?" && assert_mock_called "classid 1:100 htb" "mid=1 应映射到 class 1:100" && \
    assert_mock_not_called "classid 1:1 htb" "绝不能改写父类 1:1" && \
    assert_mock_called "handle 0x00810000/0x00ff0000 fw" "fwmark 使用正交掩码 0x00810000/0x00ff0000" && \
    assert_mock_called "prio 101 u32" "u32 优先级仍按 mark_id=1 → 101" && test_pass
mock_teardown

test_start "set_limit mark_id=1 清限速: 不得把父类 1:1 复位成 1000mbit"
tc_state_env
echo 100 > "$HNC_DIR/tc-cid"
echo 100 > "$HNC_DIR/run/tc_class_owned_wlan2.5.100"
echo 100 > "$HNC_DIR/run/tc_class_owned_ifb0.6.100"
tcm set_limit wlan2 1 0 0 192.168.43.5 >/dev/null 2>&1
assert_exit_zero "$?" && assert_mock_not_called "classid 1:1 htb" "清限速不能改父类 1:1" && test_pass
mock_teardown

# ═══ remove_device 不得误删 mark_id+1 设备的 u32 filter ═══════
test_start "remove mark_id=5: 只删 prio 105, 不碰 mark_id=6 的 prio 106"
tc_state_env
cat > "$HNC_DIR/tc-wlan2.filters" <<'EOF'
filter protocol ip pref 105 u32 fh 800::805 flowid 1:5
  match c0a82b05/ffffffff at 16
filter protocol ip pref 106 u32 fh 801::806 flowid 1:6
  match c0a82b06/ffffffff at 16
EOF
tcm remove wlan2 5 >/dev/null 2>&1
assert_exit_zero "$?" && \
    assert_mock_called "parent 1: protocol ip pref 105 handle 800::805 u32" "应按句柄删除自己的 pref 105" && \
    assert_mock_not_called "pref 106" "不能删相邻设备 pref 106" && \
    assert_contains "$(cat "$HNC_DIR/tc-wlan2.filters")" "801::806" "相邻设备仍在" && test_pass
mock_teardown

# ═══ apply_app_limits 不得删除默认类 1:9999(十六进制 0x9999)════
. "$HNC_REPO_ROOT/test/fixtures/tc_app_env.sh"
test_start "apply_app_limits: 清理应用段 class 时不碰默认类 1:9999"
mock_setup
tc_app_bind "$HNC_TEST_DIR" 5 10Mbit
echo "wlan2" > "$HNC_TEST_DIR/run/active_iface"
# 仅有 1:9001 的号段无法证明 HNC 归属。正向夹具包含实际设备父类、叶子和 fw 签名。
echo 'class htb 1:9001 parent 1:5 leaf 9001: prio 0 rate 5Mbit ceil 5Mbit' >> "$HNC_DIR/app-tc.classes"
sed -i '/parent 1:5$/d' "$HNC_DIR/app-tc.leaves"
echo 'qdisc fq_codel 9001: parent 1:9001' >> "$HNC_DIR/app-tc.leaves"
echo 'filter protocol all pref 1 fw chain 0 handle 0x04000000/0xfc000000 classid 1:9001' > "$HNC_DIR/app-tc.filters.1:5"
HNC_DIR="$HNC_TEST_DIR" sh "$HNC_REPO_ROOT/bin/apply_app_limits.sh" >/dev/null 2>&1
assert_exit_zero "$?" && \
    assert_mock_called "class del dev wlan2 parent 1:5 classid 1:9001" "应用段 class 应被清理" && \
    assert_mock_not_called "classid 1:9999" "默认类 1:9999 绝不能删" && \
    assert_mock_not_called "classid 1:5" "设备 class 不能删" && \
    assert_not_contains "$(cat "$HNC_DIR/app-tc.classes")" 'class htb 1:9001 ' && \
    assert_contains "$(cat "$HNC_DIR/app-tc.classes")" 'class htb 1:5 parent 1:1 ' && \
    assert_contains "$(cat "$HNC_DIR/app-tc.classes")" 'class htb 1:9999 parent 1:1 ' && test_pass
mock_teardown

test_start "apply_app_limits: 根下无签名的 OEM 1:9001 不属于应用子树"
mock_setup
tc_app_bind "$HNC_TEST_DIR" 5 10Mbit
echo "wlan2" > "$HNC_TEST_DIR/run/active_iface"
echo 'class htb 1:9001 parent 1:1 prio 0 rate 5Mbit' >> "$HNC_DIR/app-tc.classes"
al_before=$(cat "$HNC_DIR/app-tc.classes")
HNC_DIR="$HNC_TEST_DIR" sh "$HNC_REPO_ROOT/bin/apply_app_limits.sh" >/dev/null 2>&1
assert_exit_nonzero "$?" && \
    assert_mock_not_called "class del dev wlan2" && \
    assert_mock_not_called "filter del dev wlan2" && \
    assert_eq "$al_before" "$(cat "$HNC_DIR/app-tc.classes")" "外部类、设备类和默认类必须原样保留" && test_pass
mock_teardown

# ═══ v6_sync: 地址不变但 tc 上 filter 已丢 → 必须重建 ════════════
V6="$HNC_REPO_ROOT/bin/v6_sync.sh"
. "$HNC_REPO_ROOT/test/fixtures/v6_env.sh"
seed_v6_env() {
    v6_state_bind
    echo "2408:1::5 dev wlan2 lladdr aa:bb:cc:dd:ee:05 REACHABLE" > "$HNC_DIR/tc-neigh6"
}
IPT_MARKED="MARK       all  --  0.0.0.0/0            0.0.0.0/0            MAC aa:bb:cc:dd:ee:05 MARK xset 0x00850000/0x00ff0000"

test_start "v6_sync: 旧快照地址相同但 filter 不在 tc 上(热点重开/重启)→ 重建"
mock_setup
seed_v6_env
mock_set_stdout iptables "$IPT_MARKED"
echo "2408:1::5" > "$HNC_TEST_DIR/run/v6/aa:bb:cc:dd:ee:05"
HNC_DIR="$HNC_TEST_DIR" sh "$V6" sync >/dev/null 2>&1
assert_mock_called "filter add dev wlan2 parent 1: protocol ipv6 prio 205 u32 match ip6 dst 2408:1::5/128 flowid 1:5" \
    "v6 egress filter 必须重建" && test_pass
mock_teardown

test_start "v6_sync: 状态未变且 filter 仍在 → 不重复重建"
mock_setup
seed_v6_env
mock_set_stdout iptables "$IPT_MARKED"
v6_state_filter wlan2 805 5
printf '%s\n%s\n' "#hnc_v6 iface=wlan2 mark=5 ing=0" "2408:1::5" > "$HNC_TEST_DIR/run/v6/aa:bb:cc:dd:ee:05"
HNC_DIR="$HNC_TEST_DIR" sh "$V6" sync >/dev/null 2>&1
assert_mock_not_called "filter add" "稳态不应重建" && test_pass
mock_teardown

test_start "v6_sync: iptables 已无 mark 的孤儿快照 → 按快照里的 mark 删 filter"
mock_setup
seed_v6_env
echo 5Mbit > "$HNC_DIR/tc-ifb0.rate"
v6_state_filter wlan2 805 5
v6_state_filter ifb0 805 5
printf '%s\n%s\n' "#hnc_v6 iface=wlan2 mark=5 ing=1" "2408:1::5" > "$HNC_TEST_DIR/run/v6/aa:bb:cc:dd:ee:05"
HNC_DIR="$HNC_TEST_DIR" sh "$V6" sync >/dev/null 2>&1
assert_mock_called "filter del dev wlan2 parent 1: protocol ipv6 pref 205 handle 800::805 u32" "孤儿 v6 filter 必须删" && \
    assert_mock_called "filter del dev ifb0 parent 1: protocol ipv6 pref 205 handle 800::805 u32" "ifb0 上的也要删" && \
    assert_file_not_exists "$HNC_TEST_DIR/run/v6/aa:bb:cc:dd:ee:05" && test_pass
mock_teardown

# ═══ cleanup_stale_rules: 持 gate 时 unmark 不得自阻塞 + 离线设备也要 unmark ═══
test_start "cleanup_stale_rules: 陈旧离线设备的 MARK 规则被真正删除"
mock_setup
tc_state_bind "$HNC_TEST_DIR" keep_helpers
mock_set_exit iptables 1     # 让 ipt_del_all 一次即停(规则"已不存在")
mock_set_exit ip6tables 1
# 读取和删除分开打桩，保留 -D 返回非零，同时提供可核验的初始及最终快照。
. "$HNC_REPO_ROOT/test/helpers/iptables_mock.sh"
install_iptables_mock "$MOCK_BIN_DIR"
echo 'gone mangle -D' > "$HNC_TEST_DIR/ipt.fault"
cat > "$HNC_TEST_DIR/run/iptables.mangle" <<'RULES'
-P FORWARD ACCEPT
-N HNC_MARK
-A HNC_MARK -m mac --mac-source cc:cc:cc:cc:cc:07 -m mark --mark 0x0/0x00ff0000 -j MARK --set-xmark 0x00870000/0x00ff0000
RULES
echo "wlan2" > "$HNC_TEST_DIR/run/iface.cache"
mock_set_stdout ip "    inet 192.168.43.1/24 scope global wlan2"
# 1970 年的记录不再具备过期证据，改为当前时间减 40 天，保留原有删除断言。
cat > "$HNC_TEST_DIR/data/rules.json" <<EOF
{"version":1,"stale_rule_ttl_days":30,"devices":{"cc:cc:cc:cc:cc:07":{"mark_id":7,"down_mbps":5,"limit_enabled":true,"last_seen_persist":$(( $(date +%s) - 40*86400 ))}},"blacklist":[],"whitelist":[]}
EOF
echo '{}' > "$HNC_TEST_DIR/data/devices.json"
HNC_DIR="$HNC_TEST_DIR" HNC="$HNC_TEST_DIR" sh "$HNC_REPO_ROOT/bin/cleanup_stale_rules.sh" >/dev/null 2>&1
assert_mock_called "mangle -D HNC_MARK -m mac --mac-source cc:cc:cc:cc:cc:07 -m mark --mark 0x0/0x00ff0000 -j MARK --set-xmark 0x00870000/0x00ff0000" \
    "陈旧设备的 MAC-only MARK 规则必须删除" &&
    ! grep -q '^-A HNC_MARK ' "$HNC_TEST_DIR/run/iptables.mangle" && test_pass
mock_teardown

# ═══ ensure_ingress: 已有 mirred 时不得反复 del+重装 ════════════
test_start "ensure_ingress: 识别 iproute2 真实输出的 pref 2 mirred, 不重装"
. "$HNC_REPO_ROOT/test/fixtures/tc_env.sh"
tc_state_env
cat > "$HNC_DIR/tc-wlan2.ingress" <<'EOF'
filter parent ffff: protocol all pref 2 matchall chain 0
filter parent ffff: protocol all pref 2 matchall chain 0 handle 0x1
    action order 1: mirred (Egress Redirect to device ifb0) stolen
EOF
out=$(tcm ensure_ingress wlan2 2>&1)
assert_contains "$out" "TC_IFB_PATH=verified" && \
assert_mock_not_called "ingress pref 2" "mirred 已在 pref 2, 不应 del pref 2" && \
    assert_mock_not_called "filter add" "mirred 已在, 不应重装" && test_pass
mock_teardown

_wd_ipt_setup() {
    mock_setup
    install_iptables_mock "$MOCK_BIN_DIR"
    mkdir -p "$HNC_TEST_DIR/net/wlan2"
    echo 5 > "$HNC_TEST_DIR/net/wlan2/ifindex"
    echo 'case "$1" in targets) echo "wlan2 5" ;; *) echo wlan2 ;; esac' > "$HNC_TEST_DIR/bin/hnc_iface.sh"
    echo "wlan2" > "$HNC_TEST_DIR/run/iface.cache"
}

# ═══ watchdog action full_init: 延迟 re-restore 不得拖住调用方的 stdout 管道 ═══
test_start "watchdog action full_init: 被 \$(...) 捕获时不因后台 sleep 15 阻塞"
_wd_ipt_setup
mock_set_stdout ip "    inet 192.168.43.1/24 scope global wlan2"
echo '{"version":1,"devices":{},"blacklist":[],"whitelist":[]}' > "$HNC_TEST_DIR/data/rules.json"
t0=$(date +%s)
_out=$(HNC_SYS_NET="$HNC_TEST_DIR/net" HNC_DIR="$HNC_TEST_DIR" sh "$HNC_REPO_ROOT/bin/watchdog.sh" action full_init wlan2 192.168.43.1 2>&1)
init_rc=$?
t1=$(date +%s)
# ACTIVE 只代表已识别热点。无状态 tc 替身可能无法读回新建的根，此时必须登记补偿。
init_pending=$(cat "$HNC_TEST_DIR/run/watchdog_restore_pending" 2>/dev/null)
echo "PENDING" > "$HNC_TEST_DIR/run/hnc_state"
el=$((t1 - t0))
if [ "$el" -ge 12 ] || ! printf '%s\n' "$_out" | grep -q '^ACTIVE:wlan2$'; then
    test_fail "full_init 耗时 ${el}s，rc=$init_rc，补偿=$init_pending，输出=$_out"
elif [ "$init_rc" != 0 ] && [ "$init_rc" != 8 ] && [ "$init_pending" != "wlan2 5 tc_init" ]; then
    test_fail "full_init 未核验 TC 根却未登记初始化补偿，rc=$init_rc，补偿=$init_pending"
else
    test_pass
fi
mock_teardown

# v5.33: 「mq 子队列下的 HNC htb 视为健康」与「pending 时判不健康」两条规则健康
# 判据只在 Go 看门狗里一份(shell check_health 已删), 测试见
# src/dpid/cmd/hnc_watchdog/native_test.go 的 TestHealthNativeMqChildHTBOk /
# TestHealthNativeRestorePendingLost。

# ═══ watchdog full_restore: restore 因锁竞争失败 → 下轮仍判不健康 ═══
test_start "watchdog full_restore: restore rc=12 时落 pending(Go 规则健康检查见标记判不健康)"
_wd_ipt_setup
date +%s > "$HNC_TEST_DIR/run/capability_probe_last"
mock_set_stdout ip "    inet 192.168.43.1/24 scope global wlan2"
mock_set_stdout tc "qdisc htb 1: root refcnt 2 r2q 10 default 0x9999"
echo '{"version":1,"devices":{},"blacklist":["dd:dd:dd:dd:dd:08"],"whitelist":[]}' > "$HNC_TEST_DIR/data/rules.json"
# 模拟另一个活着的 tc 写者持有 tc_action_lock(租约内)
mkdir -p "$HNC_TEST_DIR/run/tc_action.lock"
echo "$$ set_limit $(date +%s)" > "$HNC_TEST_DIR/run/tc_action.lock/owner"
HNC_SYS_NET="$HNC_TEST_DIR/net" HNC_DIR="$HNC_TEST_DIR" sh "$HNC_REPO_ROOT/bin/watchdog.sh" action full_restore test >/dev/null 2>&1
rm -rf "$HNC_TEST_DIR/run/tc_action.lock"
assert_file_exists "$HNC_TEST_DIR/run/tc_restore_pending" "restore 被锁挡住应落 pending" && test_pass
mock_teardown

test_start "watchdog full_restore: tc_htb=false 时仍恢复黑名单"
_wd_ipt_setup
date +%s > "$HNC_TEST_DIR/run/capability_probe_last"
mock_set_stdout ip "    inet 192.168.43.1/24 scope global wlan2"
printf '{"schema":2,"probe_complete":true,"generated_at":%s,"probe_iface":"wlan2","probe_ifindex":5,"tc_htb":false,"tc_netem":false,"uplink_supported":false}\n' "$(date +%s)" > "$HNC_TEST_DIR/run/capabilities.json"
echo '{"version":1,"devices":{},"blacklist":["dd:dd:dd:dd:dd:08"],"whitelist":[]}' > "$HNC_TEST_DIR/data/rules.json"
HNC_SYS_NET="$HNC_TEST_DIR/net" HNC_DIR="$HNC_TEST_DIR" sh "$HNC_REPO_ROOT/bin/watchdog.sh" action full_restore test >/dev/null 2>&1
assert_mock_called "HNC_CTRL -m mac --mac-source dd:dd:dd:dd:dd:08 -j DROP" "黑名单 DROP 必须恢复" &&
    grep -q '^-A HNC_CTRL -m mac --mac-source dd:dd:dd:dd:dd:08 -j DROP$' "$HNC_TEST_DIR/run/iptables.filter" &&
    grep -q '^-A HNC_CTRL -m mac --mac-source dd:dd:dd:dd:dd:08 -j DROP$' "$HNC_TEST_DIR/run/ip6tables.filter" && test_pass
mock_teardown

test_start "watchdog full_restore: 防火墙恢复被拒仍需在下轮重试"
_wd_ipt_setup
mock_set_stdout ip "    inet 192.168.43.1/24 scope global wlan2"
echo 'deny iptables mangle -S' > "$HNC_TEST_DIR/ipt.fault"
HNC_SYS_NET="$HNC_TEST_DIR/net" HNC_DIR="$HNC_TEST_DIR" sh "$HNC_REPO_ROOT/bin/watchdog.sh" action full_restore test >/dev/null 2>&1
assert_exit_nonzero "$?" "未读到防火墙状态不能上报成功" &&
    assert_file_exists "$HNC_TEST_DIR/run/tc_restore_pending" "失败后须排队恢复" && test_pass
mock_teardown

# ═══ device_detect iface: 缓存的接口已消失 → 重新探测 ═══════════
test_start "device_detect iface: 缓存接口已无 IPv4 时不返回旧值"
mock_setup
echo "wlan9" > "$HNC_TEST_DIR/run/iface.cache"
mkdir -p "$HNC_TEST_DIR/net/wlan1"
echo 8 > "$HNC_TEST_DIR/net/wlan1/ifindex"
echo 0x1003 > "$HNC_TEST_DIR/net/wlan1/flags"
mock_set_stdout ip "9: wlan9: <BROADCAST,MULTICAST> mtu 1500 state DOWN
8: wlan1 inet 192.168.43.1/24 scope global wlan1"
mock_set_stdout iptables "   10   800 ACCEPT     all  --  wlan1  rmnet_data0  0.0.0.0/0            0.0.0.0/0"
out=$(HNC_SYS_NET="$HNC_TEST_DIR/net" HNC_DIR="$HNC_TEST_DIR" sh "$HNC_REPO_ROOT/bin/device_detect.sh" iface 2>/dev/null)
assert_eq "wlan1" "$out" "应重新探测到 wlan1 而不是缓存里已失效的 wlan9" && test_pass
mock_teardown
