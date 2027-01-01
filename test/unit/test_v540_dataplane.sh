#!/system/bin/sh
if ! command -v test_start >/dev/null 2>&1; then
    exec sh "$(cd "$(dirname "$0")/.." && pwd)/run_all.sh" "unit/$(basename "$0" .sh)"
fi
# test/unit/test_v540_dataplane.sh — HNC v5.40.0 T2 Android 13–16 真机数据面全场景核心单测
#
# 覆盖:
#   1. 32 位正交 skb->mark 位域编码/新旧双格式解码 + 低 16 位 netd [15:0] 零污染静态红线审计
#   2. iptables_manager.sh 双栈正交 xmark + CONNMARK 0xffff0000 + 陌生/随机 MAC 零误伤 + 幂等删除
#   3. apply_app_limits.sh 父子层级归位 parent 1:<cid> + ceil<=父ceil 钳制 + 1:9eXX 兜底不逃逸
#   4. 未开整机限速设备自动建 1:<cid> + 清空单应用限速后拆子类并自动补回设备默认叶子
#   5. 单应用限速 (prio 1, 0xfc000000) 与三档 fq_codel app_qos (prio 2/9, 0x03000000) 同设备共存与独立拆装
#   6. tc_manager.sh 对 app_limits/app_qos 内部节点的叶子保护 + remove 先拆子类再删父类
#   7. ifb0 mirred prio 2 解耦 + 旧 pref 1 mirred 平滑迁移 + hnc_clsact_sync.sh 双栈正交同步
#   8. 无 ifb0 时双栈 tc police (burst = max(rate_Bps/8, 65536) + mtu 65535 + fw 正交兜底)
#   9. 受限应用双栈 HNC_QUIC_APPLIM + 全局 HNC_QUIC (IPv4 icmp / IPv6 icmp6 REJECT)
#  10. hnc_offload_guard.sh T+0 主动慢路径压制 + orig_tether_offload_disabled (null/0/1) 三态无损备份还原

. "$HNC_REPO_ROOT/bin/hnc_constants.sh"

assert_mock_not_regex() {
    local regex="$1" msg="${2:-mock log should not match $regex}"
    if ! grep -qE -- "$regex" "$MOCK_LOG" 2>/dev/null; then
        return 0
    fi
    test_fail "$msg (matched: $regex)"
    return 1
}

# ═══ 1. hnc_constants.sh 32位正交位域与新旧双兼容解码 ═══════════════
test_start "v5.40 T2-1: hnc_constants 正交常量、hnc_dev_mark_hex 与 hnc_parse_mid_from_mark 新旧兼容"
assert_eq "0x00800000" "$HNC_MARK_BASE" "HNC_MARK_BASE" && \
assert_eq "0x00ff0000" "$HNC_MARK_MASK" "HNC_MARK_MASK" && \
assert_eq "16" "$HNC_MARK_SHIFT" "HNC_MARK_SHIFT" && \
assert_eq "0x03000000" "$HNC_QOS_MASK" "HNC_QOS_MASK" && \
assert_eq "0xfc000000" "$HNC_APPLIM_MASK" "HNC_APPLIM_MASK" && \
assert_eq "26" "$HNC_APPLIM_SHIFT" "HNC_APPLIM_SHIFT" && \
assert_eq "0xffff0000" "$HNC_CONNMARK_MASK" "HNC_CONNMARK_MASK" && \
assert_eq "0x00810000" "$(hnc_dev_mark_hex 1)" "mid=1 hex" && \
assert_eq "0x00850000" "$(hnc_dev_mark_hex 5)" "mid=5 hex" && \
assert_eq "0x00bb0000" "$(hnc_dev_mark_hex 59)" "mid=59 hex" && \
assert_eq "0x04000000" "$(hnc_applim_mark_hex 1)" "slot=1 hex" && \
assert_eq "0xfc000000" "$(hnc_applim_mark_hex 63)" "slot=63 hex" && \
assert_eq "1" "$(hnc_parse_mid_from_mark 0x00810000/0x00ff0000)" "decode new mid=1" && \
assert_eq "59" "$(hnc_parse_mid_from_mark 0xbb0000/0xff0000)" "decode short new mid=59" && \
assert_eq "5" "$(hnc_parse_mid_from_mark 0x05851234)" "decode composite mark preserving netd low16" && \
assert_eq "1" "$(hnc_parse_mid_from_mark 0x800001)" "decode legacy mid=1" && \
assert_eq "59" "$(hnc_parse_mid_from_mark 0x80003b/0xffffffff)" "decode legacy mid=59" && \
test_pass

test_start "v5.40 T2-1: 数据面核心脚本静态红线审计 (零无掩码 --set-mark、零污染低 16 位掩码、零高危节点)"
_bad=""
for _f in hnc_constants.sh iptables_manager.sh tc_manager.sh apply_device_rule.sh \
          v6_sync.sh hnc_clsact_sync.sh apply_app_limits.sh apply_app_qos.sh \
          hnc_offload_guard.sh quic_block_sync.sh cleanup_stale_rules.sh; do
    _fp="$HNC_REPO_ROOT/bin/$_f"
    if grep -v '^[[:space:]]*#' "$_fp" | grep -qE -- '--set-mark[[:space:]]+0x|--set-mark[[:space:]]+"?\$'; then
        _bad="$_bad $_f(--set-mark)"
    fi
    if grep -v '^[[:space:]]*#' "$_fp" | grep -qiE '/0xffffffff|/0xffffff([^0-9a-f]|$)|/0x9fffff|/0x600000'; then
        _bad="$_bad $_f(legacy_mask)"
    fi
    if grep -v '^[[:space:]]*#' "$_fp" | grep -qiE '/sys/kernel/debug/ppe|ipacm'; then
        _bad="$_bad $_f(unsafe_hw_node)"
    fi
done
assert_eq "" "$_bad" "发现违反正交掩码或硬件安全红线的脚本:$_bad" && test_pass

# ═══ 2. iptables_manager.sh 双栈 CONNMARK 0xffff0000 与陌生 MAC 保护 ══
test_start "v5.40 T2-1: iptables_manager init 使用 0xffff0000 掩码且陌生/随机 MAC 默认不限速不拉黑"
mock_setup
. "$HNC_REPO_ROOT/test/helpers/iptables_mock.sh"
install_iptables_mock "$MOCK_BIN_DIR"
HNC_DIR="$HNC_TEST_DIR" sh "$HNC_REPO_ROOT/bin/iptables_manager.sh" init >/dev/null 2>&1
assert_eq 0 "$?" "iptables 初始化应完整通过读回" && \
assert_mock_called "HNC_RESTORE -m connmark ! --mark 0x0/0xffff0000 -j CONNMARK --restore-mark --nfmask 0xffff0000 --ctmask 0xffff0000" && \
assert_mock_called "HNC_SAVE -m mark ! --mark 0x0/0xffff0000 -j CONNMARK --save-mark --nfmask 0xffff0000 --ctmask 0xffff0000" && \
assert_mock_not_called "mangle -A HNC_MARK" "初始化不得给未知/随机 MAC 默认打限速标" && \
assert_mock_not_called "filter -A HNC_CTRL" "初始化不得默认拉黑任何 MAC" && \
test_pass
mock_teardown

# ═══ 3. 单应用限速父子层级归位 + ceil 钳制 + 1:9eXX 兜底不逃逸 ═════════
. "$HNC_REPO_ROOT/test/fixtures/tc_env.sh"
. "$HNC_REPO_ROOT/test/fixtures/tc_app_env.sh"
v540_seed_al() {
    mkdir -p "$HNC_TEST_DIR/data" "$HNC_TEST_DIR/run" "$HNC_TEST_DIR/logs"
    echo "ACTIVE:wlan2" > "$HNC_TEST_DIR/run/hnc_state"
    echo "wlan2" > "$HNC_TEST_DIR/run/active_iface"
    cat > "$HNC_TEST_DIR/data/devices.json" <<'EOF'
{"aa:bb:cc:dd:ee:05":{"ip":"192.168.43.55","online":true}}
EOF
    mock_set_stdout ip "2408:8000::55 dev wlan2 lladdr aa:bb:cc:dd:ee:05 REACHABLE"
}

test_start "v5.40 T2-2/8: 单应用限速归属客户端 parent 1:5, 应用 ceil 钳制<=父 ceil, 自动建 1:9e05 兜底防逃逸"
mock_setup
v540_seed_al
cat > "$HNC_TEST_DIR/data/rules.json" <<'EOF'
{"version":1,"devices":{"aa:bb:cc:dd:ee:05":{"ip":"192.168.43.55","mark_id":5,"down_mbps":5,"limit_enabled":true}}}
EOF
tc_app_bind "$HNC_TEST_DIR" 5 5000kbit
printf 'aa:bb:cc:dd:ee:05 douyin 8\naa:bb:cc:dd:ee:05 bilibili 1\n' > "$HNC_TEST_DIR/data/app_limits.flat"
printf '203.0.113.10 douyin aa:bb:cc:dd:ee:05\n2408:8000::99 douyin aa:bb:cc:dd:ee:05\n198.51.100.20 bilibili aa:bb:cc:dd:ee:05\n' > "$HNC_TEST_DIR/run/ip_app_map.flat"
HNC_DIR="$HNC_TEST_DIR" sh "$HNC_REPO_ROOT/bin/apply_app_limits.sh" >/dev/null 2>&1

assert_mock_called "qdisc del dev wlan2 parent 1:5" "转为内部节点前先摘除 1:5 直接叶子" && \
assert_mock_called "class add dev wlan2 parent 1:5 classid 1:9001 htb rate 1666kbit ceil 5000kbit" "8Mbps 应用上限钳制到设备 5Mbps，三条保底各取至多一份" && \
assert_mock_called "class add dev wlan2 parent 1:5 classid 1:9002 htb rate 1000kbit ceil 1000kbit" "1Mbps 应用挂在 parent 1:5 下" && \
assert_mock_not_called "parent 1:1 classid 1:9001" "绝不能挂在根 1:1 下突破设备总限速" && \
assert_mock_called "filter add dev wlan2 parent 1:5 protocol all prio 1 handle 0x04000000/0xfc000000 fw flowid 1:9001" && \
assert_mock_called "filter add dev wlan2 parent 1:5 protocol all prio 1 handle 0x08000000/0xfc000000 fw flowid 1:9002" && \
assert_mock_called "parent 1:5 classid 1:9e05 htb rate 2334kbit ceil 5000kbit" "兜底子类分配剩余 2334kbit 且 ceil=5000kbit" && \
assert_eq 5000 "$(awk '$5=="1:5" {for(i=6;i<NF;i++)if($i=="rate")s+=$(i+1)}END{print s}' "$HNC_TEST_DIR/app-tc.classes")" "全部应用和兜底的保底之和等于设备上限" && \
assert_mock_called "qdisc replace dev wlan2 parent 1:9e05 handle 9e05: fq_codel" && \
assert_mock_called "filter add dev wlan2 parent 1:5 protocol all prio 1020 matchall flowid 1:9e05" "兜底 matchall 防逃逸至 1:9999" && \
assert_eq "wlan2 5" "$(cat "$HNC_TEST_DIR/run/app_limits.devs")" "记录活跃 app_limits 设备类" && \
test_pass
mock_teardown

# ═══ 4. 未开整机限速设备自动建 1:<cid> + 清空后补回默认叶子 ════════════
test_start "v5.40 T2-2: 未开整机限速设备自动建 1:<cid>(1000mbit), 清空单应用限速后自动补回默认叶子"
mock_setup
v540_seed_al
tc_app_bind "$HNC_TEST_DIR"
echo '{"version":1,"devices":{}}' > "$HNC_TEST_DIR/data/rules.json"
echo "aa:bb:cc:dd:ee:05 douyin 4" > "$HNC_TEST_DIR/data/app_limits.flat"
echo "203.0.113.10 douyin aa:bb:cc:dd:ee:05" > "$HNC_TEST_DIR/run/ip_app_map.flat"
# aa:bb:cc:dd:ee:05 -> 0x05 % 99 + 1 = 6 -> class 1:6, dev_mark 0x00860000
HNC_DIR="$HNC_TEST_DIR" sh "$HNC_REPO_ROOT/bin/apply_app_limits.sh" >/dev/null 2>&1
assert_mock_called "class add dev wlan2 parent 1:1 classid 1:6 htb rate 1000000kbit ceil 1000000kbit" "自动建 1000mbit 父类 1:6" && \
assert_mock_called "filter add dev wlan2 parent 1: protocol all pref 1 handle 0x00860000/0x00ff0000 fw flowid 1:6" && \
assert_mock_called "parent 1:6 classid 1:9001 htb rate 4000kbit ceil 4000kbit" && \
assert_mock_called "parent 1:6 classid 1:9e06 htb rate 996000kbit ceil 1000000kbit" || { mock_teardown; true; }

if [ -n "$MOCK_BIN_DIR" ]; then
    : > "$MOCK_LOG"
    : > "$HNC_TEST_DIR/data/app_limits.flat"
    HNC_DIR="$HNC_TEST_DIR" sh "$HNC_REPO_ROOT/bin/apply_app_limits.sh" >/dev/null 2>&1
    assert_mock_called "filter del dev wlan2 parent 1:6 protocol all pref 1 handle 0x04000000/0xfc000000 fw" && \
    assert_mock_called "class del dev wlan2 parent 1:6 classid 1:9001" && \
    assert_mock_called "class del dev wlan2 parent 1:6 classid 1:9e06" && \
    assert_mock_called "parent 1:6 handle 1006:" "清空后自动调用 tc_manager 为 1:6 补回默认叶子" && \
    assert_file_not_exists "$HNC_TEST_DIR/run/app_limits.devs" && \
    test_pass
    mock_teardown
fi

# ═══ 5. 单应用限速 + 三档 fq_codel app_qos 同设备完美共存 ═════════════
. "$HNC_REPO_ROOT/test/fixtures/tc_app_env.sh"
test_start "v5.40 T2-8: 同设备开启 app_limits + app_qos 正交共存, 关闭 app_qos 不误删 prio 1 并补回 1:9e05"
mock_setup
v540_seed_al
tc_app_bind "$HNC_TEST_DIR" 5 20Mbit
cat > "$HNC_TEST_DIR/data/rules.json" <<'EOF'
{"version":1,"devices":{"aa:bb:cc:dd:ee:05":{"ip":"192.168.43.55","mark_id":5,"down_mbps":20,"limit_enabled":true,"app_qos":true}}}
EOF
echo "aa:bb:cc:dd:ee:05 douyin 4" > "$HNC_TEST_DIR/data/app_limits.flat"
echo "203.0.113.10 douyin aa:bb:cc:dd:ee:05" > "$HNC_TEST_DIR/run/ip_app_map.flat"
HNC_DIR="$HNC_TEST_DIR" sh "$HNC_REPO_ROOT/bin/apply_app_limits.sh" >/dev/null 2>&1
_al_rc=$?
: > "$MOCK_LOG"
cat > "$HNC_TEST_DIR/run/app_qos.plan" <<'EOF'
iface wlan2
dev 5 aa:bb:cc:dd:ee:05 192.168.43.55
ip 1 1.1.1.1
ip 3 3.3.3.3
EOF
HNC_DIR="$HNC_TEST_DIR" sh "$HNC_REPO_ROOT/bin/apply_app_qos.sh" >/dev/null 2>&1
assert_exit_zero "$?" "安装三档队列" && assert_exit_zero "$_al_rc" "预置应用限速" && \
assert_mock_not_regex '^tc\|filter del dev wlan2 parent 1:5$' "不得盲删整个 parent 1:5 过滤器(保护 prio 1)" && \
assert_mock_not_called "parent 1:5 prio 1" "不得碰 prio 1 单应用限速过滤器" && \
assert_mock_called "class del dev wlan2 parent 1:5 classid 1:9e05" "开启 app_qos 后移除冗余 1:9e05, 改走 1:a015..a017" && \
assert_mock_called "parent 1:5 protocol all prio 5 handle 0x01000000/0x03000000 fw flowid 1:a015" && \
assert_mock_called "parent 1:5 protocol all prio 5 handle 0x03000000/0x03000000 fw flowid 1:a017" && \
assert_mock_called "parent 1:5 protocol all prio 1022 matchall flowid 1:a016" || { mock_teardown; true; }

if [ -n "$MOCK_BIN_DIR" ]; then
    : > "$MOCK_LOG"
    : > "$HNC_TEST_DIR/run/app_qos.plan"
    HNC_DIR="$HNC_TEST_DIR" sh "$HNC_REPO_ROOT/bin/apply_app_qos.sh" >/dev/null 2>&1
    assert_exit_zero "$?" "拆除三档队列" && \
    assert_mock_not_regex '^tc\|filter del dev wlan2 parent 1:5$' "关闭 app_qos 时不得盲删 prio 1" && \
    assert_mock_called "parent 1:5 protocol all pref 5 handle 0x01000000/0x03000000 fw" "精确拆除 prio 5 QoS 过滤器" && \
    assert_mock_called "class del dev wlan2 parent 1:5 classid 1:a015" && \
    grep -q "pref 1 fw .*classid 1:9001" "$HNC_TEST_DIR/app-tc.filters.1:5" && \
    assert_mock_called "parent 1:5 classid 1:9e05 htb" "仍有 app_limits 时自动补回 1:9e05 默认兜底子类" && \
    assert_mock_called "parent 1:5 protocol all prio 1020 matchall flowid 1:9e05" && \
    test_pass
    mock_teardown
fi

# ═══ 6. tc_manager 保护 app_limits 内部节点叶子 + remove 先拆子类再删父类 ══
test_start "v5.40 T2-2/8: tc_manager 对 app_limits 管理的 1:5 跳过下行叶子覆盖, remove 先拆子类再删 1:5"
tc_state_env
echo "wlan2 5" > "$HNC_TEST_DIR/run/app_limits.devs"
tc_state_app_filters 9e05
printf 'DEV wlan2 5 5 192.168.43.55\nAPP wlan2 1:5 1:9001\n' > "$HNC_TEST_DIR/run/app_limits.tree"
rm -f "$HNC_TEST_DIR/tc-wlan2.leaf"
echo 10Mbit > "$HNC_TEST_DIR/tc-wlan2.rate"
cat > "$HNC_TEST_DIR/tc-wlan2.classes" <<'EOF'
class htb 1:9001 parent 1:5 prio 0 rate 4000Kbit ceil 4000Kbit
class htb 1:9e05 parent 1:5 prio 2 rate 6000Kbit ceil 10000Kbit
EOF
HNC_DIR="$HNC_TEST_DIR" sh "$HNC_REPO_ROOT/bin/tc_manager.sh" set_delay wlan2 5 60 0 0 192.168.43.55 >/dev/null 2>&1
HNC_DIR="$HNC_TEST_DIR" sh "$HNC_REPO_ROOT/bin/tc_manager.sh" set_limit wlan2 5 12 0 192.168.43.55 >/dev/null 2>&1
assert_exit_zero "$?" && assert_mock_not_called "dev wlan2 parent 1:5 handle 1005:" "app_limits 内部节点 1:5 不得挂直接叶子" && \
assert_mock_called "classid 1:5 htb rate 12000kbit" "父设备自身 rate/ceil 正常更新" || { mock_teardown; true; }

if [ -n "$MOCK_BIN_DIR" ]; then
    : > "$MOCK_LOG"
    HNC_DIR="$HNC_TEST_DIR" sh "$HNC_REPO_ROOT/bin/tc_manager.sh" remove wlan2 5 >/dev/null 2>&1
    _rmrc=$?
    _l_sub=$(grep -n 'class del dev wlan2 parent 1:5 classid 1:9001' "$MOCK_LOG" | head -1 | cut -d: -f1)
    _l_def=$(grep -n 'class del dev wlan2 parent 1:5 classid 1:9e05' "$MOCK_LOG" | head -1 | cut -d: -f1)
    _l_par=$(grep -n 'class del dev wlan2 classid 1:5$' "$MOCK_LOG" | head -1 | cut -d: -f1)
    if [ "$_rmrc" = 0 ] && [ -f "$HNC_TEST_DIR/run/app_limit.dirty" ] && [ -n "$_l_sub" ] && [ -n "$_l_def" ] && [ -n "$_l_par" ] && [ "$_l_sub" -lt "$_l_par" ] && [ "$_l_def" -lt "$_l_par" ]; then
        test_pass
    else
        test_fail "删除顺序错: 9001=$_l_sub 9e05=$_l_def 1:5=$_l_par"
    fi
    mock_teardown
fi

# ═══ 7. ifb0 mirred prio 2 平滑迁移 + hnc_clsact_sync 双栈正交同步 ══════
test_start "v5.40 T2-4: ensure_ingress 将旧 pref 1 mirred 迁至 pref 2, hnc_clsact_sync 输出双栈正交 0x00850000"
tc_state_env
echo "ACTIVE:wlan2" > "$HNC_TEST_DIR/run/hnc_state"
cat > "$HNC_TEST_DIR/data/devices.json" <<'EOF'
{"aa:bb:cc:dd:ee:05":{"ip":"192.168.43.55","online":true}}
EOF
cat > "$HNC_TEST_DIR/data/rules.json" <<'EOF'
{"clsact_bpf_mode":"on","devices":{"aa:bb:cc:dd:ee:05":{"ip":"192.168.43.55","mark_id":5,"down_mbps":5,"limit_enabled":true}}}
EOF
: > "$HNC_TEST_DIR/bin/hnc_clsact.o"
{
    printf '#!%s\n' "${HNC_TEST_SH:-/system/bin/sh}"
    cat <<'EOF'
echo "ctl|$*" >> "$MOCK_LOG"
case "$1" in
    install) : > "$HNC_DIR/ctl.installed" ;;
    check)
        if [ -f "$HNC_DIR/ctl.installed" ]; then
            echo '{"iface":"wlan2","ifindex":5,"check_available":true,"ok":true,"reason_code":"ok","map_binding_verified":true,"bpf_map_readable":true,"ip_entries":1,"mac_entries":1,"downlink_stats_ok":true,"qdisc":true,"bpf_filter":true,"map":true,"mac_map":true,"stats_map":true,"egress_expected":true,"egress_filter":true,"egress_degraded":false}'
        else
            echo '{"iface":"wlan2","ifindex":5,"check_available":true,"ok":false,"qdisc":true,"bpf_filter":false,"map":false,"egress_filter":false}'
        fi ;;
    sync)  cat >> "$MOCK_LOG.clsact_sync" ;;
esac
exit 0
EOF
} > "$HNC_TEST_DIR/bin/hnc_clsact_ctl"
chmod +x "$HNC_TEST_DIR/bin/hnc_clsact_ctl"

# 先装优先级 2 再撤回历史导流，保留无归属的同优先级策略。
echo "1 all matchall" > "$HNC_TEST_DIR/run/tc_mirred_wlan2.5"
echo "filter parent ffff: protocol all pref 1 matchall chain 0 action order 1: mirred (Egress Redirect to device ifb0) stolen" > "$HNC_TEST_DIR/tc-wlan2.ingress"
echo "2408:8000::55 dev wlan2 lladdr aa:bb:cc:dd:ee:05 REACHABLE" > "$HNC_TEST_DIR/tc-neigh6"
out=$(tc_state_run ensure_ingress wlan2)
sync_entries=$(cat "$MOCK_LOG.clsact_sync" 2>/dev/null)
assert_contains "$out" "TC_IFB_PATH=verified" "已读回双栈导流和 IFB 就绪" && \
assert_mock_called "tc|filter del dev wlan2 ingress pref 1 protocol all matchall" "应删旧 pref 1 mirred" && \
assert_mock_called "tc|filter add dev wlan2 ingress prio 2 protocol all matchall action mirred egress redirect dev ifb0" "迁至 prio 2" && \
assert_mock_called "ctl|install wlan2" "安装 pref 1 clsact" && \
assert_eq 1 "$(grep -c '^ctl|install wlan2' "$MOCK_LOG")" "不重复安装" && \
assert_eq 1 "$(grep -c '^ctl|sync' "$MOCK_LOG")" "仅由 guard 同步一次" && \
assert_contains "$sync_entries" "aa:bb:cc:dd:ee:05 0x00850000" "MAC 正交编码" && \
assert_contains "$sync_entries" "192.168.43.55 0x00850000" "IPv4 正交编码" && \
assert_contains "$sync_entries" "2408:8000::55 0x00850000" "IPv6 邻居正交编码" && \
test_pass
mock_teardown

# ═══ 8. 无 ifb0 时双栈 tc police: burst >= 64KB (65536b) + mtu 65535 ═══
test_start "v5.40 T2-5: 无 ifb0 时 set_uplink_police 强制 burst>=65536b + mtu 65535 + IPv4/IPv6/fw 双栈全覆盖"
tc_state_env
v540_seed_al
echo "2408:8000::55 dev wlan2 lladdr aa:bb:cc:dd:ee:05 REACHABLE" > "$HNC_DIR/tc-neigh6"
touch "$HNC_DIR/tc-wlan2.no-redirect"
# 低速率 2000kbit (250000 B/s / 8 = 31250 < 65536 -> 必须提升至 65536b!)
# 速率、突发量和 MTU 属于动作，后三个选择器必须引用同一动作。
# 替身按 10、11 分配动作，读回按 tc 格式显示为 0xa、0xb。
HNC_DIR="$HNC_TEST_DIR" sh "$HNC_REPO_ROOT/bin/tc_manager.sh" set_uplink_police wlan2 5 192.168.43.55 2000kbit >/dev/null 2>&1
assert_exit_zero "$?" && assert_mock_called "protocol ip prio 305 u32 match ip src 192.168.43.55/32 police index 10" && \
assert_mock_called "protocol ipv6 prio 5305 u32 match ip6 src 2408:8000::55/128 police index 10" && \
assert_mock_called "protocol ip prio 6305 handle 0x00850000/0x00ff0000 fw police rate 2000kbit burst 65536b mtu 65535 drop" && \
assert_mock_called "protocol ipv6 prio 7305 handle 0x00850000/0x00ff0000 fw police index 10" && \
assert_eq 1 "$(grep -c ' police rate ' "$MOCK_LOG")" "禁止四条规则独立分配带宽" && \
assert_eq 4 "$(grep -c ' police 0xa rate 2000kbit ' "$HNC_DIR/tc-wlan2.ingress")" "四个匹配均绑定本次低速动作" || { mock_teardown; true; }

if [ -n "$MOCK_BIN_DIR" ]; then
    : > "$MOCK_LOG"
    # 高速率 80000kbit (10,000,000 B/s / 8 = 1250000b > 65536b)
    HNC_DIR="$HNC_TEST_DIR" sh "$HNC_REPO_ROOT/bin/tc_manager.sh" set_uplink_police wlan2 5 192.168.43.55 80000kbit >/dev/null 2>&1
    assert_exit_zero "$?" && assert_mock_called "police rate 80000kbit burst 1250000b mtu 65535 drop" && \
    assert_eq 1 "$(grep -c ' police rate ' "$MOCK_LOG")" "升速只创建一个新动作" && \
    assert_eq 4 "$(grep -c ' police 0xb rate 80000kbit ' "$HNC_DIR/tc-wlan2.ingress")" "升速后四项均切换动作" && \
    assert_eq 4 "$(grep -c ' police ' "$HNC_DIR/tc-wlan2.ingress")" "不遗留旧限额" && test_pass
    mock_teardown
fi

# ═══ 9. 受限应用双栈 QUIC 定向回落 TCP (HNC_QUIC_APPLIM) ════════════════
test_start "v5.40 T2-7: apply_app_limits 维护双栈 filter/HNC_QUIC_APPLIM (icmp-port-unreachable & icmp6-port-unreachable)"
mock_setup
v540_seed_al
tc_app_bind "$HNC_TEST_DIR"
# 有状态 iptables 替身在首次挂载前 -C 返回 1，挂载后可完整读回。
echo '{"version":1,"devices":{"aa:bb:cc:dd:ee:05":{"ip":"192.168.43.55","mark_id":5}}}' > "$HNC_TEST_DIR/data/rules.json"
echo "aa:bb:cc:dd:ee:05 douyin 3" > "$HNC_TEST_DIR/data/app_limits.flat"
printf '203.0.113.10 douyin aa:bb:cc:dd:ee:05\n2408:8000::99 douyin aa:bb:cc:dd:ee:05\n' > "$HNC_TEST_DIR/run/ip_app_map.flat"
HNC_DIR="$HNC_TEST_DIR" sh "$HNC_REPO_ROOT/bin/apply_app_limits.sh" >/dev/null 2>&1
assert_exit_zero "$?" && assert_mock_called "iptables|-w 2 -t filter -A HNC_QUIC_APPLIM -i wlan2 -m mac --mac-source aa:bb:cc:dd:ee:05 -d 203.0.113.10 -p udp --dport 443 -j REJECT --reject-with icmp-port-unreachable" && \
assert_mock_called "ip6tables|-w 2 -t filter -A HNC_QUIC_APPLIM -i wlan2 -m mac --mac-source aa:bb:cc:dd:ee:05 -d 2408:8000::99 -p udp --dport 443 -j REJECT --reject-with icmp6-port-unreachable" && \
assert_mock_called "iptables|-w 2 -t filter -I FORWARD 1 -j HNC_QUIC_APPLIM" && \
assert_mock_called "ip6tables|-w 2 -t filter -I FORWARD 1 -j HNC_QUIC_APPLIM" && \
test_pass
mock_teardown

# ═══ 10. hnc_offload_guard 三态 tether_offload_disabled 无损备份还原 ═════
test_start "v5.40 T2-6: hnc_offload_guard T+0 压制与 tether_offload_disabled (null/0/1) 三态无损备份还原"
mock_setup
mkdir -p "$HNC_TEST_DIR/sysnet/wlan2"
echo 7 > "$HNC_TEST_DIR/sysnet/wlan2/ifindex"
echo "ACTIVE:wlan2" > "$HNC_TEST_DIR/run/hnc_state"
echo "CAPABLE" > "$HNC_TEST_DIR/check_state"
echo "aa:bb:cc:dd:ee:05 douyin 3" > "$HNC_TEST_DIR/data/app_limits.flat"
echo '{"clsact_bpf_mode":"auto","devices":{}}' > "$HNC_TEST_DIR/data/rules.json"

{
    printf '#!%s\n' "${HNC_TEST_SH:-/system/bin/sh}"
    cat <<'EOF'
echo "ipc|$*" >> "$MOCK_LOG"
echo "OK:OK"
EOF
} > "$HNC_TEST_DIR/bin/hnc_ipc"
{
    printf '#!%s\n' "${HNC_TEST_SH:-/system/bin/sh}"
    cat <<'EOF'
echo "settings|$*" >> "$MOCK_LOG"
case "$1 $2 $3" in
    "get global tether_offload_disabled") cat "$HNC_DIR/mock_setting_val" ;;
    "put global tether_offload_disabled") echo "$4" > "$HNC_DIR/mock_setting_val" ;;
    "delete global tether_offload_disabled") echo "null" > "$HNC_DIR/mock_setting_val" ;;
esac
exit 0
EOF
} > "$MOCK_BIN_DIR/settings"
chmod +x "$HNC_TEST_DIR/bin/hnc_ipc" "$MOCK_BIN_DIR/settings"

run_og() {
    HNC_DIR="$HNC_TEST_DIR" HNC_SYS_NET="$HNC_TEST_DIR/sysnet" \
    HNC_SETTINGS_BIN="$MOCK_BIN_DIR/settings" \
    HNC_GUARD_CHECK_CMD="cat $HNC_TEST_DIR/check_state" \
        sh "$HNC_REPO_ROOT/bin/hnc_offload_guard.sh" "$@" >/dev/null 2>&1
}

# 状态 1: 初始为 null -> 压制设为 1, 恢复时必须执行 settings delete 还原为 null
echo "null" > "$HNC_TEST_DIR/mock_setting_val"
run_og apply
saved_null=$(tr -d ' \r\n' < "$HNC_TEST_DIR/run/orig_tether_offload_disabled" 2>/dev/null)
run_og restore
after_null=$(tr -d ' \r\n' < "$HNC_TEST_DIR/mock_setting_val")

# 状态 2: 初始为 0 -> 压制设为 1, 恢复时必须写回 0
echo "0" > "$HNC_TEST_DIR/mock_setting_val"
run_og apply
saved_zero=$(tr -d ' \r\n' < "$HNC_TEST_DIR/run/orig_tether_offload_disabled" 2>/dev/null)
run_og restore
after_zero=$(tr -d ' \r\n' < "$HNC_TEST_DIR/mock_setting_val")

# 状态 3: 用户原本就设为 1 -> 恢复时绝不能误改回 0, 必须保持 1!
: > "$MOCK_LOG"
echo "1" > "$HNC_TEST_DIR/mock_setting_val"
run_og apply
run_og restore
after_one=$(tr -d ' \r\n' < "$HNC_TEST_DIR/mock_setting_val")

assert_eq "null" "$saved_null" "备份 null" && \
assert_eq "null" "$after_null" "还原 null (delete)" && \
assert_eq "0" "$saved_zero" "备份 0" && \
assert_eq "0" "$after_zero" "还原 0" && \
assert_eq "1" "$after_one" "原值为 1 时保持 1 不变" && \
assert_mock_not_called "settings|put global tether_offload_disabled 0" "原值 1 时绝不能 put 0" && \
test_pass
mock_teardown

# ═══ 11. Wave 4 [BLOCKER-03]: Per-Protocol 回退 pref 3 / pref 51 一致性与 remove 清理 ═══
test_start "v5.40 W4-B03: apply_app_limits 回退路径 IPv6 fw 使用 pref 3，apply_app_qos 使用 pref 51，不盲删同优先级对象"
mock_setup
v540_seed_al
tc_app_bind "$HNC_TEST_DIR" 5 10000kbit
echo '{"devices":{"aa:bb:cc:dd:ee:05":{"ip":"192.168.43.55","mark_id":5,"down_mbps":10,"limit_enabled":true,"app_qos":true}}}' > "$HNC_TEST_DIR/data/rules.json"
: > "$HNC_TEST_DIR/app-tc.filters.1:"
echo 'filter add .*parent 1: protocol all ' > "$HNC_TEST_DIR/app-tc.reject"
echo "aa:bb:cc:dd:ee:05 douyin 3" > "$HNC_TEST_DIR/data/app_limits.flat"
echo "203.0.113.10 douyin aa:bb:cc:dd:ee:05" > "$HNC_TEST_DIR/run/ip_app_map.flat"
HNC_DIR="$HNC_TEST_DIR" sh "$HNC_REPO_ROOT/bin/apply_app_limits.sh" >/dev/null 2>&1
assert_exit_zero "$?" "预置应用限速" && \
assert_mock_not_called "tc|filter del dev wlan2 parent 1: protocol ipv6 pref 3" "空槽不得预先删规则" && \
assert_mock_called "tc|filter add dev wlan2 parent 1: protocol ip pref 1 handle 0x00850000/0x00ff0000 fw flowid 1:5" && \
assert_mock_called "tc|filter add dev wlan2 parent 1: protocol ipv6 pref 3 handle 0x00850000/0x00ff0000 fw flowid 1:5" && \
assert_mock_not_called "parent 1: protocol ipv6 pref 1" "IPv6 根 fw 过滤器不得再挂 pref 1" || { mock_teardown; true; }

if [ -n "$MOCK_BIN_DIR" ]; then
    : > "$MOCK_LOG"
    cat > "$HNC_TEST_DIR/run/app_qos.plan" <<'EOF'
iface wlan2
dev 5 aa:bb:cc:dd:ee:05 192.168.43.55
ip 1 1.1.1.1
EOF
    HNC_DIR="$HNC_TEST_DIR" sh "$HNC_REPO_ROOT/bin/apply_app_qos.sh" >/dev/null 2>&1
    assert_exit_zero "$?" "应用调度双栈分流" && \
    assert_mock_called "tc|filter add dev wlan2 parent 1: protocol ip pref 50 handle 0x00850000/0x00ff0000 fw flowid 1:5" && \
    assert_mock_not_called "tc|filter del dev wlan2 parent 1: protocol ipv6 pref 51" "空槽不得预先删规则" && \
    assert_mock_called "tc|filter add dev wlan2 parent 1: protocol ipv6 pref 51 handle 0x00850000/0x00ff0000 fw flowid 1:5" && \
    test_pass
    mock_teardown
fi

# ═══ 12. Wave 4 [BLOCKER-04]: 显式 teardown 补叶子 + 状态缺失内核扫描反推补叶子 + ensure_class 退避重试 ═══
test_start "v5.40 W4-B04: apply_app_qos teardown 补回设备叶子"
mock_setup
v540_seed_al
tc_app_bind "$HNC_TEST_DIR" 5 20Mbit
sed -i '/parent 1:5$/d' "$HNC_TEST_DIR/app-tc.leaves"
echo "wlan2 5" > "$HNC_TEST_DIR/run/app_qos.state"
HNC_DIR="$HNC_TEST_DIR" sh "$HNC_REPO_ROOT/bin/apply_app_qos.sh" teardown wlan2 5 >/dev/null 2>&1
assert_exit_zero "$?" "显式 teardown 已回读队列" && \
assert_mock_called "parent 1:5 handle 1005:" "显式 teardown 无 app_limits 时必须补回 1:5 默认叶子" && test_pass
mock_teardown

test_start "v5.40 W4-B04: 丢失应用状态文件后由内核签名精确恢复父类叶子"
mock_setup
v540_seed_al
tc_app_bind "$HNC_TEST_DIR" 5 20Mbit
sed -i '/parent 1:5$/d' "$HNC_DIR/app-tc.leaves"
cat >> "$HNC_DIR/app-tc.classes" <<'EOF'
class htb 1:9001 parent 1:5 prio 0 rate 4000Kbit ceil 4000Kbit
class htb 1:9e05 parent 1:5 prio 2 rate 16000Kbit ceil 20Mbit
EOF
cat > "$HNC_DIR/app-tc.filters.1:5" <<'EOF'
filter protocol all pref 1 fw chain 0 handle 0x04000000/0xfc000000 classid 1:9001
filter protocol all pref 9 u32 chain 0 fh 802::800 order 2048 key ht 802 bkt 0 flowid 1:9e05 not_in_hw
 match 00000000/00000000 at 0
EOF
: > "$HNC_TEST_DIR/data/app_limits.flat"
assert_file_not_exists "$HNC_DIR/run/app_limits.tree" && assert_file_not_exists "$HNC_DIR/run/app_limits.devs" &&
    HNC_DIR="$HNC_TEST_DIR" sh "$HNC_REPO_ROOT/bin/apply_app_limits.sh" >/dev/null 2>&1
assert_exit_zero "$?" &&
    assert_mock_called "class del dev wlan2 parent 1:5 classid 1:9001" &&
    assert_mock_called "class del dev wlan2 parent 1:5 classid 1:9e05" &&
    assert_mock_called "parent 1:5 protocol all pref 9 handle 802::800 u32" &&
    assert_mock_called "parent 1:5 handle 1005:" "状态文件缺失时必须从内核子类 parent 1:5 反推并补回默认叶子" &&
    assert_contains "$(cat "$HNC_DIR/app-tc.leaves")" "1005: parent 1:5" &&
    assert_not_contains "$(cat "$HNC_DIR/app-tc.classes")" "parent 1:5 " && test_pass
mock_teardown

test_start "v5.40 W4-B04: ensure_class 对短时 TC 锁竞争执行有界退避"
mock_setup
v540_seed_al
tc_app_bind "$HNC_TEST_DIR" 5 20Mbit
sed -i '/parent 1:5$/d' "$HNC_DIR/app-tc.leaves"
mkdir -p "$HNC_TEST_DIR/run/tc_action.lock"
echo "$$ set_limit $(date +%s)" > "$HNC_TEST_DIR/run/tc_action.lock/owner"
(
    usleep 300000 2>/dev/null || sleep 1
    rm -f "$HNC_TEST_DIR/run/tc_action.lock/owner"
    rmdir "$HNC_TEST_DIR/run/tc_action.lock"
) &
_ec_owner=$!
HNC_DIR="$HNC_TEST_DIR" sh "$HNC_REPO_ROOT/bin/tc_manager.sh" ensure_class wlan2 5 192.168.43.55 >/dev/null 2>&1
_ec_rc=$?
wait "$_ec_owner"
assert_eq "0" "$_ec_rc" "ensure_class 遇短暂锁竞争应重试成功而非 exit 12" &&
    assert_mock_called "parent 1:5 handle 1005:" &&
    assert_contains "$(cat "$HNC_DIR/app-tc.leaves")" "1005: parent 1:5" && test_pass
mock_teardown

# ═══ 13. Wave 4 [RISK-02/03/04]: offload_guard 死锁回收、cleanup_tc 5301..7400 清理与 gate_lock 重入安全 ═══
test_start "v5.40 W4-RISK: offload_guard.lock 死 PID 回收、cleanup_tc 清理 5301..7400 及 gate_lock 重入不误删父锁"
mock_setup
mkdir -p "$HNC_TEST_DIR/sysnet/wlan2" "$HNC_TEST_DIR/run/offload_guard.lock"
echo 7 > "$HNC_TEST_DIR/sysnet/wlan2/ifindex"
echo "99999999" > "$HNC_TEST_DIR/run/offload_guard.lock/pid"
echo "1000" > "$HNC_TEST_DIR/run/offload_guard.lock/ts"
echo "ACTIVE:wlan2" > "$HNC_TEST_DIR/run/hnc_state"
echo '{"clsact_bpf_mode":"off","devices":{}}' > "$HNC_TEST_DIR/data/rules.json"
HNC_DIR="$HNC_TEST_DIR" HNC_SYS_NET="$HNC_TEST_DIR/sysnet" sh "$HNC_REPO_ROOT/bin/hnc_offload_guard.sh" apply >/dev/null 2>&1
assert_file_not_exists "$HNC_TEST_DIR/run/offload_guard.lock" "offload_guard 应回收死锁并在退出时释放锁目录" || { mock_teardown; true; }

if [ -n "$MOCK_BIN_DIR" ]; then
    : > "$MOCK_LOG"
    tc_state_bind "$HNC_TEST_DIR"
    v540_seed_al
    echo "2408:8000::55 dev wlan2 lladdr aa:bb:cc:dd:ee:05 REACHABLE" > "$HNC_DIR/tc-neigh6"
    touch "$HNC_DIR/tc-wlan2.no-redirect"
    tc_state_run set_uplink_police wlan2 5 192.168.43.55 2000kbit
    mkdir -p "$HNC_TEST_DIR/run/tc_action.lock"
    echo "99999999 set_limit 1000" > "$HNC_TEST_DIR/run/tc_action.lock/owner"
    HNC_DIR="$HNC_TEST_DIR" sh "$HNC_REPO_ROOT/bin/tc_manager.sh" cleanup wlan2 >/dev/null 2>&1
    assert_exit_zero "$?" && \
    assert_mock_called "filter del dev wlan2 ingress protocol ipv6 prio 5305 u32" && \
    assert_mock_called "filter del dev wlan2 ingress protocol ip prio 6305 fw" && \
    assert_mock_called "filter del dev wlan2 ingress protocol ipv6 prio 7305 fw" || { mock_teardown; true; }
fi

if [ -n "$MOCK_BIN_DIR" ]; then
    # 验证 hnc_lock.sh gate_lock 同进程与子进程重入获取不死锁、内层 gate_unlock 不提前删父级锁
    _reent_res=$(
        export HNC_DIR="$HNC_TEST_DIR"
        export HNC_SKIP_PATH_HARDENING=1
        rm -rf "$HNC_TEST_DIR/run/lock"
        . "$HNC_REPO_ROOT/bin/hnc_lock.sh"
        gate_lock || { echo "outer_fail"; exit 1; }
        gate_lock || { echo "inner_same_proc_fail"; exit 1; }
        gate_unlock
        [ -d "$HNC_TEST_DIR/run/lock/gate" ] || { echo "inner_deleted_parent"; exit 1; }
        sh -c '. "$1"; gate_lock || exit 2; gate_unlock' _ "$HNC_REPO_ROOT/bin/hnc_lock.sh" || { echo "child_reent_fail"; exit 1; }
        [ -d "$HNC_TEST_DIR/run/lock/gate" ] || { echo "child_deleted_parent"; exit 1; }
        gate_unlock
        [ ! -d "$HNC_TEST_DIR/run/lock/gate" ] || { echo "outer_not_cleaned"; exit 1; }
        echo "reent_ok"
    )
    assert_eq "reent_ok" "$_reent_res" "gate_lock 同进程与跨子进程重入保护" && test_pass
    mock_teardown
fi

# ═══ 14. v5.40.1+ RMX5010 / VPN 共存护栏: HNC_PREROUTE_GUARD + HNC_TCPMSS + 多蜂窝/VPN HNC_EGRESS_FIX ═══
test_start "v5.40.1+ RMX5010/VPN: HNC_PREROUTE_GUARD 清 [31:16] 0xffff0000, HNC_TCPMSS 钳制 MSS, HNC_EGRESS_FIX 多蜂窝/VPN RETURN"
mock_setup
install_iptables_mock "$MOCK_BIN_DIR"
HNC_DIR="$HNC_TEST_DIR" sh "$HNC_REPO_ROOT/bin/iptables_manager.sh" init >/dev/null 2>&1
assert_eq 0 "$?" "iptables 初始化应完整通过读回" && \
assert_mock_called "HNC_PREROUTE_GUARD -m mark --mark 0x00800000/0x00800000 -j MARK --set-xmark 0x0/0xffff0000" && \
assert_mock_called "mangle -I FORWARD 1 -j HNC_RESTORE" && \
assert_mock_called "HNC_TCPMSS -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --clamp-mss-to-pmtu" && \
assert_mock_called "HNC_EGRESS_FIX -o ccmni+ -j RETURN" && \
assert_mock_called "HNC_EGRESS_FIX -o gti+ -j RETURN" && \
assert_mock_called "HNC_EGRESS_FIX -o tun+ -j RETURN" && \
assert_mock_called "HNC_EGRESS_FIX -o utun+ -j RETURN" && \
assert_mock_called "HNC_EGRESS_FIX ! -o rmnet+ -m connmark --mark 0x00800000/0x00800000 -j CONNMARK --restore-mark --nfmask 0xffff0000 --ctmask 0xffff0000" && \
assert_mock_called "mangle -A POSTROUTING -j HNC_EGRESS_FIX" && \
test_pass
mock_teardown

# ═══ 15. v6.1.0-rc.1 Vector Express 迁至 1:8010 / handle 8010: / prio 4 & 5 且不误伤 prio 2 ═══
test_start "v6.1.0-rc.1 Vector Express: tc_manager vector_express 使用 classid 1:8010、handle 8010:、prio 4 / prio 5 且不误伤 prio 2"
. "$HNC_REPO_ROOT/test/fixtures/tc_vector_env.sh"
tc_vector_env
tc_state_run vector_express wlan2 on > "$HNC_DIR/result"
assert_eq "0" "$?" "开启应读回双向挂载" && \
assert_mock_called "classid 1:8010" "开启应建 classid 1:8010" && \
assert_mock_called "handle 8010:" "开启应挂 handle 8010: 叶子队列" && \
assert_mock_called "prio 4" "IPv4 Express 过滤器应使用 prio 4" && \
assert_mock_called "prio 5" "IPv6 Express 过滤器应使用 prio 5" && \
assert_mock_not_called "classid 1:10" "不得再占用与第 16 号设备冲突的 1:10" && \
assert_mock_not_called "prio 2" "开启时不得触碰 prio 2" || { mock_teardown; true; }

if [ -n "$MOCK_BIN_DIR" ]; then
    : > "$MOCK_LOG"
    tc_state_run vector_express wlan2 off > "$HNC_DIR/result"
    assert_eq "0" "$?" "关闭应读回双向清除" && \
    assert_mock_called "classid 1:8010" "关闭应拆 classid 1:8010" && \
    assert_mock_called "prio 4" "关闭应精确拆 prio 4" && \
    assert_mock_called "prio 5" "关闭应精确拆 prio 5" && \
    assert_mock_not_called "prio 2" "关闭时绝不能误删 prio 2 过滤器" && \
    assert_mock_not_called "1:10" "关闭时不得误删 1:10 设备类" && \
    test_pass
    mock_teardown
fi

# ═══ 16. RC2: GKI 无 sch_netem 退回 FIFO 不中断 set_limit + >=2.5Gbit Vector Express 无 32位溢出 + 禁写 bridge-nf ═══
test_start "RC2 GKI/32bit: 无 sch_netem 内核 set_limit 平滑退回默认 FIFO; >=2.5Gbit _ve_root_kbps 零溢出; 禁强开 bridge-nf-call-iptables"
tc_vector_env
echo 2500Mbit > "$HNC_DIR/tc-wlan2.main-rate"
touch "$HNC_DIR/fail_netem"
rm -f "$HNC_DIR/tc-wlan2.leaf" "$HNC_DIR/tc-wlan2.rate"
HNC_DIR="$HNC_TEST_DIR" sh "$HNC_REPO_ROOT/bin/tc_manager.sh" set_limit wlan2 5 10 0 192.168.43.5 >/dev/null 2>&1
_rc_lim=$?
: > "$MOCK_LOG"
HNC_DIR="$HNC_TEST_DIR" sh "$HNC_REPO_ROOT/bin/tc_manager.sh" vector_express wlan2 on 85 >/dev/null 2>&1
_rc_ve=$?
! grep -v '^[[:space:]]*#' "$HNC_REPO_ROOT/bin/tc_manager.sh" | grep -q 'bridge-nf-call-iptables'
_rc_br=$?
assert_eq "0" "$_rc_lim" "无 sch_netem 时 set_limit 应平滑退回默认 FIFO 返回 0" && \
assert_eq "0" "$_rc_ve" "2.5Gbit vector_express 应返回 0" && \
assert_eq "0" "$_rc_br" "tc_manager.sh 不得强写 bridge-nf-call-iptables=1" && \
assert_mock_called "classid 1:8010 htb rate 250000kbit ceil 2500000kbit" "2.5Gbit 根类应算出 ceil 2500000kbit 无 32位溢出" && \
assert_mock_called "classid 1:9999 htb rate 2125000kbit ceil 2125000kbit" "2.5Gbit 85% 背景池应为 2125000kbit" && \
test_pass
mock_teardown

# ═══ 17. RC2: stats_all 与 whitelist_sync 优先读取 run/devices.flat 快路径 ═══
test_start "RC2 devices.flat: stats_all 在无 devices.json 时从 run/devices.flat 映射双栈(v4+v6)设备流量"
mock_setup
cat > "$MOCK_BIN_DIR/iptables" <<EOF
#!${HNC_TEST_SH:-/system/bin/sh}
case "\$*" in
    *"-t mangle -L HNC_STATS -nvx"*)
        echo "Chain HNC_STATS (1 references)"
        echo " pkts bytes target prot opt in out source destination"
        echo "   10  4096 RETURN all  --  *  *   192.168.43.55 0.0.0.0/0"
        echo "   20  8192 RETURN all  --  *  *   0.0.0.0/0     192.168.43.55"
        ;;
esac
exit 0
EOF
cat > "$MOCK_BIN_DIR/ip6tables" <<EOF
#!${HNC_TEST_SH:-/system/bin/sh}
case "\$*" in
    *"-t mangle -L HNC_STATS -nvx"*)
        echo "Chain HNC_STATS (1 references)"
        echo " pkts bytes target prot opt in out source destination"
        echo "    5  1024 RETURN all  *   *  ::/0 ::/0 MAC aa:bb:cc:dd:ee:55"
        ;;
esac
exit 0
EOF
chmod +x "$MOCK_BIN_DIR/iptables" "$MOCK_BIN_DIR/ip6tables"
printf 'aa:bb:cc:dd:ee:55 192.168.43.55\n' > "$HNC_TEST_DIR/run/devices.flat"
rm -f "$HNC_TEST_DIR/data/devices.json"
_st_out=$(HNC_DIR="$HNC_TEST_DIR" sh "$HNC_REPO_ROOT/bin/iptables_manager.sh" stats_all 2>/dev/null)
assert_contains "$_st_out" '192.168.43.55 8192 5120' "stats_all 应从 devices.flat 合并 v4(rx=8192,tx=4096)+v6(tx=1024)" && \
test_pass
mock_teardown

# ═══ 18. RC2: 天玑 HNC_SOC=mtk + NOMAP 主动禁用 Tether Offload HAL 与 MDDP/hnat 节点探测 ═══
test_start "RC2 MTK/MDDP: 天玑平台 NOMAP 状态主动压制 tether_offload_disabled=true 且 hnc_mtk_hwnat 输出 action/state 双字段"
mock_setup
mkdir -p "$HNC_TEST_DIR/fake_hw/dev" "$HNC_TEST_DIR/fake_hw/proc/sys/net" "$HNC_TEST_DIR/fake_hw/sys/module/ccci_md_mddp"
touch "$HNC_TEST_DIR/fake_hw/dev/mddp"
echo "1" > "$HNC_TEST_DIR/fake_hw/proc/sys/net/nf_conntrack_hnat_offload"
cat > "$HNC_TEST_DIR/bin/check_offload.sh" <<EOF
#!${HNC_TEST_SH:-/system/bin/sh}
echo "NOMAP"
EOF
chmod +x "$HNC_TEST_DIR/bin/check_offload.sh"
HNC_DIR="$HNC_TEST_DIR" HNC_SOC="mtk" HNC_HWNAT_ROOT="$HNC_TEST_DIR/fake_hw" sh "$HNC_REPO_ROOT/bin/hnc_mtk_hwnat.sh" disable >/dev/null 2>&1
_hw_json=$(cat "$HNC_TEST_DIR/run/mtk_hwnat.json" 2>/dev/null)
_hnat_val=$(cat "$HNC_TEST_DIR/fake_hw/proc/sys/net/nf_conntrack_hnat_offload" 2>/dev/null)
# 显式网卡名不是策略授权，构造当前真实活动口与启用的限速策略。
mkdir -p "$HNC_TEST_DIR/sysnet/wlan2"
echo 7 > "$HNC_TEST_DIR/sysnet/wlan2/ifindex"
echo ACTIVE:wlan2 > "$HNC_TEST_DIR/run/hnc_state"
echo '{"devices":{"aa:bb:cc:dd:ee:55":{"mark_id":1,"limit_enabled":true,"down_mbps":5}}}' > "$HNC_TEST_DIR/data/rules.json"
HNC_DIR="$HNC_TEST_DIR" HNC_SYS_NET="$HNC_TEST_DIR/sysnet" HNC_SOC="mtk" HNC_HWNAT_ROOT="$HNC_TEST_DIR/fake_hw" sh "$HNC_TEST_DIR/bin/hnc_offload_guard.sh" apply wlan2 >/dev/null 2>&1
_og_json=$(cat "$HNC_TEST_DIR/run/offload_guard.json" 2>/dev/null)
assert_eq "0" "$_hnat_val" "nf_conntrack_hnat_offload 应被置 0" && \
assert_contains "$_hw_json" '"/dev/mddp"' "应识别 /dev/mddp 硬件卸载特征" && \
assert_contains "$_hw_json" '"action":"disabled"' "mtk_hwnat.json 应含 action 字段" && \
assert_contains "$_hw_json" '"state":"disabled"' "mtk_hwnat.json 应含 state 兼容字段" && \
assert_contains "$_og_json" '"tether_offload_disabled":true' "天玑 NOMAP 时应主动压制 Tether Offload HAL 并落盘 tether_offload_disabled:true" && \
test_pass
mock_teardown

test_start "恢复多行规则：禁用设备的历史速率不再安装，旧格式限速仍可恢复"
tc_state_env
v540_seed_al
touch "$HNC_DIR/tc-wlan2.default"
echo 6 > "$HNC_DIR/tc-cid"
rm -f "$HNC_DIR"/tc-*.rate "$HNC_DIR"/tc-*.leaf
cat > "$HNC_TEST_DIR/data/rules.json" <<'RULES'
{
  "devices": {
    "aa:bb:cc:dd:ee:05": {
      "mark_id": 5,
      "ip": "192.168.43.55",
      "down_mbps": 27,
      "limit_enabled": false
    },
    "aa:bb:cc:dd:ee:06": {
      "mark_id": 6,
      "ip": "192.168.43.56",
      "down_mbps": 8
    }
  }
}
RULES
touch "$HNC_TEST_DIR/run/tc_restore_pending"
HNC_DIR="$HNC_TEST_DIR" sh "$HNC_REPO_ROOT/bin/tc_manager.sh" restore wlan2 > "$HNC_TEST_DIR/restore.log" 2>&1
_restore_rc=$?
if [ "$_restore_rc" -ne 0 ]; then
    cat "$HNC_TEST_DIR/restore.log" "$HNC_TEST_DIR/logs/tc.log" 2>/dev/null
fi
assert_eq "0" "$_restore_rc" "恢复成功" && \
assert_mock_not_called "classid 1:5" "不得恢复禁用限速的旧速率" && \
assert_mock_called "classid 1:6" "应恢复仍有效的旧格式规则" && \
assert_file_not_exists "$HNC_TEST_DIR/run/tc_restore_pending" "成功后应清除待恢复标记" && test_pass
mock_teardown

test_start "限速修改与关闭遇到 tc 动作锁时保留现有规则"
mock_setup
v540_seed_al
cat > "$HNC_TEST_DIR/data/rules.json" <<'RULES'
{"devices":{"aa:bb:cc:dd:ee:05":{"ip":"192.168.43.55","mark_id":5,"down_mbps":5,"limit_enabled":true}}}
RULES
cat > "$HNC_TEST_DIR/bin/device_detect.sh" <<'DETECT'
#!/system/bin/sh
echo wlan2
DETECT
cat > "$HNC_TEST_DIR/bin/iptables_manager.sh" <<'IPT'
#!/system/bin/sh
echo "iptables_manager|$*" >> "$MOCK_LOG"
IPT
mkdir -p "$HNC_TEST_DIR/run/tc_action.lock"
echo "$$ set_limit $(date +%s)" > "$HNC_TEST_DIR/run/tc_action.lock/owner"
HNC_DIR="$HNC_TEST_DIR" sh "$HNC_REPO_ROOT/bin/apply_device_rule.sh" limit aa:bb:cc:dd:ee:05 10 0 >/dev/null 2>&1
_limit_rc=$?
HNC_DIR="$HNC_TEST_DIR" sh "$HNC_REPO_ROOT/bin/apply_device_rule.sh" clear aa:bb:cc:dd:ee:05 >/dev/null 2>&1
_clear_rc=$?
assert_eq "1" "$_limit_rc" "锁竞争应通知修改失败" && \
assert_eq "1" "$_clear_rc" "锁竞争应通知清除失败" && \
assert_mock_not_called "iptables_manager|unmark" "旧限速仍需要设备标记" && \
assert_eq "5" "$(sh "$HNC_TEST_DIR/bin/hnc_json" get-device "$HNC_TEST_DIR/data/rules.json" aa:bb:cc:dd:ee:05 down_mbps)" "旧速率保持有效" && \
assert_file_not_exists "$HNC_TEST_DIR/run/tc_restore_pending" "锁竞争未修改队列，不安排重建" && test_pass
mock_teardown
