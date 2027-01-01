#!/system/bin/sh
# test/unit/test_v530_app_qos.sh — v5.30 T4: 应用感知 QoS(默认关, 逐台开)。
#
#  1. 关闭(默认)时核对 ./bin/tc_manager.sh 完整命令序列。Android 16 的 tc 不接受
#     qdisc show ... parent，因此 v6.2 改为完整读取后按设备匹配。保留原有写操作断言。
#     (init / set_limit / set_delay / set_sqm / remove …)的 tc / ip 调用记录, 与
#     test/golden/tc_manager_cmds*.txt 比对。保留显式 off 的 netem 路径，
#     并核对 auto 从同代受管默认类确认 fq_codel 后的切换与恢复。
#     清空单向弱网时额外核实 IFB 叶子。仍逐行比对所有命令，并要求每步成功。
#     v6.3 核对上下行接口代次与 ingress 去向，合并同一处重复的叶子读取。
#     两种模式的写命令、参数和顺序均保留，新增的接口回读也必须逐条匹配。
#     初始化先读取 Wi-Fi 热点地址、双栈路由和共享链，确认目标后才访问队列。
#     golden 只在 UPDATE_TESTDATA=1 时从工作树重新生成, 平时只读;
#     并有底线断言(必须含建 class / netem / filter 等关键命令), 防止把空输出锁进去。
#  2. apply_app_qos.sh: 关闭时零命令; 开启时 3 个子 class(rate 50/35/15、ceil =
#     父 ceil、prio 0/1/2)、内部过滤器、根 pref 50 掩码 fw、iptables 档位规则;
#     不改设备 class 本身(总限速不变); 计划没变且子 class 都在 → 不重下发;
#     关掉 → 拆干净并让 tc_manager 补回叶子。
#  3. tc_manager.sh 对 app QoS 管着的 class 跳过叶子操作(延迟 netem 等), 限速照改;
#     remove 先拆子 class。
# 「改动前会失败」: v5.29 没有 apply_app_qos.sh / ensure_class / 叶子保护(2、3 全失败)。

. "$HNC_REPO_ROOT/test/fixtures/tc_env.sh"
. "$HNC_REPO_ROOT/test/fixtures/tc_app_env.sh"
AQ_GOLDEN="$HNC_REPO_ROOT/test/golden/tc_manager_cmds.txt"
AQ_AUTO="$HNC_REPO_ROOT/test/golden/tc_manager_cmds_auto.txt"
AQ_TD="${HNC_TEST_DIR}-aq"

# mock 的 tc 输出: HNC 的 HTB 树已在(否则 set_limit 走自愈分支就返回了, 覆盖不到
# 设备 class / netem / SQM 这些路径)。设备 class 本身不在输出里 → 走新建。
AQ_TREE="$(printf 'qdisc htb 1: root refcnt 2 r2q 10 default 0x9999 direct_packets_stat 0\nclass htb 1:1 root rate 1000Mbit ceil 1000Mbit burst 200Kb cburst 200Kb')"

# 沿用测试框架的完整运行目录，包含初始化读取总控配置所需的无扩展名 hnc_json。
aq_env() {
    HNC_TEST_DIR="$AQ_TD" setup_test_env || return 1
    rm -f "$AQ_TD/bin/tc_state_snapshot.sh"   # 后台快照会让记录顺序不确定
}

# 场景: $1 = 要跑的 tc_manager.sh; 输出 mock 记录(tc / ip / iptables 调用)
aq_tc_scenario() {
    aq_env || return 1
    cp "$1" "$AQ_TD/bin/tc_manager.sh" || return 1
    # 使用有记忆的队列：启用弱网后要先关闭，才能让 SQM 接管叶子。
    tc_state_bind "$AQ_TD" || return 1
    # 固定无系统服务回执的回退场景，避免 Android 上读取实际热点状态。
    printf '#!%s\nexit 1\n' "$HNC_TEST_SH" > "$MOCK_BIN_DIR/dumpsys" || return 1
    chmod +x "$MOCK_BIN_DIR/dumpsys" || return 1
    if [ "$2" = off ]; then echo off > "$AQ_TD/run/tc_leaf_aqm"; fi
    rm -f "$AQ_TD"/tc-*.rate "$AQ_TD"/tc-*.leaf
    for _c in "init wlan2" "set_limit wlan2 5 10 2 192.168.43.5" "set_delay wlan2 5 50 10 1 192.168.43.5" \
              "set_delay wlan2 5 0 0 0 192.168.43.5" "set_sqm wlan2 5 on 192.168.43.5" "set_limit wlan2 1 3 0 192.168.43.6" \
              "set_delay wlan2 1 0 0 0 192.168.43.6" "remove wlan2 5"; do
        # shellcheck disable=SC2086
        HNC_PROC_NET_ARP=/dev/null HNC_DIR="$AQ_TD" sh "$AQ_TD/bin/tc_manager.sh" $_c >/dev/null 2>&1 || {
            printf 'tc_manager: rc=%s step=%s\n' "$?" "$_c" >&2
            return 1
        }
        # 独立观察两台设备，不能让 1:100 的设置改写 1:5 上已生效的 SQM。
        case "$_c" in
            "set_delay wlan2 1 "*)
                view=$(MOCK_LOG=/dev/null "$MOCK_BIN_DIR/tc" qdisc show dev wlan2) || return 1
                kind=fq_codel
                [ "$2" != off ] || kind=netem
                printf '%s\n' "$view" | grep -q "^qdisc $kind 1100: parent 1:100 " &&
                    printf '%s\n' "$view" | grep -q '^qdisc cake 3005: parent 1:5 ' ||
                    { echo "设备 1:100 / 1:5 叶子未同时生效 ($2)" >&2; return 1; }
                ;;
        esac
    done
    cat "$MOCK_LOG"
}

if [ "${UPDATE_TESTDATA:-0}" = "1" ]; then
    mock_setup
    aq_tc_scenario "$HNC_REPO_ROOT/bin/tc_manager.sh" off > "$AQ_GOLDEN" && echo "  [UPDATE_TESTDATA] regenerated $AQ_GOLDEN"
    mock_teardown
    mock_setup
    aq_tc_scenario "$HNC_REPO_ROOT/bin/tc_manager.sh" auto > "$AQ_AUTO" && echo "  [UPDATE_TESTDATA] regenerated $AQ_AUTO"
    mock_teardown
fi

# 仅设备类使用与 Go 一致的 prio 3。隔离 Linux 来宾验证初建和调速后
# 的实际优先级、速率与 quantum；防止默认值和较低的上行速率混用。
test_start "app_qos: golden(设备规则命令序列)不是空壳"
aq_check_sequence() {
    [ -f "$1" ] && [ "$(wc -l < "$1")" -ge 100 ] \
   && grep -qxF 'ip|-4 -o addr show' "$1" \
   && grep -qxF 'ip|-6 route show table all' "$1" \
   && grep -qxF 'iptables|-t filter -L tetherctrl_FORWARD -n -v' "$1" \
   && ! grep -q '^tc|qdisc show dev .* parent ' "$1" \
   && grep -q '^tc|class add dev wlan2 parent 1:1 classid 1:5 htb' "$1" \
   && grep -q '^tc|class change dev wlan2 parent 1:1 classid 1:5 htb rate 10000kbit' "$1" \
   && grep -q '^tc|class add dev ifb0 parent 1:1 classid 1:5 htb .* quantum 60000 prio 3$' "$1" \
   && grep -q '^tc|class change dev ifb0 parent 1:1 classid 1:5 htb rate 2000kbit .* quantum 25000 prio 3$' "$1" \
   && grep -q '^tc|class add dev wlan2 parent 1:1 classid 1:5 htb .* quantum 60000 prio 3$' "$1" \
   && grep -q '^tc|class change dev wlan2 parent 1:1 classid 1:5 htb rate 10000kbit .* quantum 60000 prio 3$' "$1" \
   && grep -q '^tc|class add dev wlan2 parent 1:1 classid 1:100 htb .* quantum 60000 prio 3$' "$1" \
   && grep -q '^tc|class change dev wlan2 parent 1:1 classid 1:100 htb rate 3000kbit .* quantum 37500 prio 3$' "$1" \
   && grep -q '^tc|qdisc replace dev wlan2 parent 1:5 handle 3005: cake' "$1" \
   && grep -q '^tc|qdisc replace dev ifb0 parent 1:5 handle 4005: cake' "$1" \
   && grep -q '^tc|filter add dev wlan2 parent 1: protocol all pref 1 handle 0x00850000/0x00ff0000 fw flowid 1:5' "$1" \
   && grep -q '^tc|class add dev wlan2 parent 1:1 classid 1:100 htb' "$1" \
   && grep -q '^tc|class del dev wlan2 classid 1:5' "$1"
}
if aq_check_sequence "$AQ_GOLDEN" && aq_check_sequence "$AQ_AUTO" \
   && grep -q '^tc|qdisc replace dev wlan2 parent 1:5 handle 1005: netem delay 25ms 10ms' "$AQ_GOLDEN" \
   && grep -q '^tc|qdisc replace dev ifb0 parent 1:5 handle 2005: netem delay 25ms 10ms' "$AQ_GOLDEN" \
   && grep -q '^tc|qdisc replace dev wlan2 parent 1:5 handle 3005: netem delay 25ms 10ms' "$AQ_AUTO" \
   && grep -q '^tc|qdisc replace dev ifb0 parent 1:5 handle 4005: netem delay 25ms 10ms' "$AQ_AUTO" \
   && [ "$(grep -c '^tc|qdisc replace dev wlan2 parent 1:5 handle 1005: fq_codel ' "$AQ_AUTO")" = 2 ] \
   && [ "$(grep -c '^tc|qdisc replace dev ifb0 parent 1:5 handle 2005: fq_codel ' "$AQ_AUTO")" = 2 ]; then
    test_pass
else
    test_fail "golden 缺少关键命令或队列未按预期切换"
fi

aq_compare_sequence() {
    mock_setup
    if ! aq_tc_scenario "$HNC_REPO_ROOT/bin/tc_manager.sh" "$1" > "$AQ_TD.now" 2> "$AQ_TD.err"; then
        test_fail "tc_manager 未完成场景 ($1) $(tail -1 "$AQ_TD.err")"
    elif diff "$2" "$AQ_TD.now" > "$AQ_TD.diff" 2>&1; then
        test_pass
    else
        test_fail "与已审核样本不一致 ($1):
$(head -60 "$AQ_TD.diff")"
    fi
    mock_teardown
    rm -f "$AQ_TD.now" "$AQ_TD.diff" "$AQ_TD.err"
}

test_start "app_qos: 关闭时 tc_manager 命令序列与已审核样本逐条一致"
aq_compare_sequence auto "$AQ_AUTO"
test_start "app_qos: 禁用默认 AQM 时保留 netem 兼容序列和另一设备的 SQM"
aq_compare_sequence off "$AQ_GOLDEN"

# ── apply_app_qos.sh ───────────────────────────────────────────────────
aq_apply() { HNC_DIR="$AQ_TD" sh "$AQ_TD/bin/apply_app_qos.sh" "$@" >/dev/null 2>&1; }
# 使用带状态的子类/过滤器及两族防火墙，成功断言必须经过写后读回。
aq_bind_parent() {
    local mid=$1 mac=$2 ip=$3
    tc_app_bind "$AQ_TD" "$mid" "$4"
    if [ "$mid" = 100 ]; then mid=1; fi
    echo "{\"devices\":{\"$mac\":{\"mark_id\":$mid,\"app_qos\":true}}}" > "$AQ_TD/data/rules.json"
    if [ -n "$ip" ]; then echo "{\"$mac\":{\"ip\":\"$ip\",\"online\":true}}" > "$AQ_TD/data/devices.json"
    else echo '{}' > "$AQ_TD/data/devices.json"; fi
}
AQ_PLAN='iface wlan2
dev 5 aa:bb:cc:00:00:05 192.168.43.5
ip 1 1.1.1.1
ip 3 3.3.3.3'

test_start "app_qos: 关闭(无计划 / 空计划, 无状态)→ 一条命令都不发"
aq_env; mock_setup
aq_apply
: > "$AQ_TD/run/app_qos.plan"
aq_apply
assert_eq "0" "$(wc -l < "$MOCK_LOG" | tr -d ' ')" "关闭时 mock 调用数" && test_pass
mock_teardown

test_start "app_qos: 开启 → 3 个子 class(50/35/15、ceil=父、prio 0/1/2)+ 过滤器 + iptables"
aq_env; mock_setup
aq_bind_parent 5 aa:bb:cc:00:00:05 192.168.43.5 20Mbit
printf '%s\n' "$AQ_PLAN" > "$AQ_TD/run/app_qos.plan"
aq_apply
assert_exit_zero "$?" "读回完整" && \
assert_mock_called "tc|class add dev wlan2 parent 1:5 classid 1:a015 htb rate 10000kbit ceil 20Mbit prio 0" && \
assert_mock_called "tc|class add dev wlan2 parent 1:5 classid 1:a016 htb rate 7000kbit ceil 20Mbit prio 1" && \
assert_mock_called "tc|class add dev wlan2 parent 1:5 classid 1:a017 htb rate 3000kbit ceil 20Mbit prio 2" && \
assert_mock_called "tc|qdisc replace dev wlan2 parent 1:a015 handle b015: fq_codel" && \
assert_mock_called "tc|filter add dev wlan2 parent 1:5 protocol all prio 5 handle 0x01000000/0x03000000 fw flowid 1:a015" && \
assert_mock_called "tc|filter add dev wlan2 parent 1:5 protocol all prio 5 handle 0x03000000/0x03000000 fw flowid 1:a017" && \
assert_mock_called "tc|filter add dev wlan2 parent 1:5 protocol all prio 1022 matchall flowid 1:a016" && \
assert_mock_called "tc|filter add dev wlan2 parent 1: protocol all pref 50 handle 0x00850000/0x00ff0000 fw flowid 1:5" && \
assert_mock_called "mangle -A HNC_APP_QOS -d 192.168.43.5 -m mark --mark 0x0/0xfc000000 -g HNC_APP_QOS_IP" && \
assert_mock_called "mangle -A HNC_APP_QOS_IP -s 1.1.1.1 -m mark --mark 0x0/0xfc000000 -j MARK --set-xmark 0x01000000/0x03000000" && \
assert_mock_called "mangle -A HNC_APP_QOS_IP -s 3.3.3.3 -m mark --mark 0x0/0xfc000000 -j MARK --set-xmark 0x03000000/0x03000000" && \
assert_mock_called "mangle -C POSTROUTING -j HNC_APP_QOS" && \
assert_mock_not_called "classid 1:5 " "设备 class 本身(总限速)不应被改" && \
assert_mock_not_called "MARK --set-mark" "只能用 set-xmark 改档位位, 不能整个覆盖 mark" && \
assert_eq "wlan2 5" "$(cat "$AQ_TD/run/app_qos.state")" "state" && test_pass
mock_teardown

test_start "app_qos: 子 class rate 之和 = 设备 rate(总限速不变)"
aq_env; mock_setup
aq_bind_parent 7 aa:bb:cc:00:00:07 "" 3Mbit
printf 'iface wlan2\ndev 7 aa:bb:cc:00:00:07\n' > "$AQ_TD/run/app_qos.plan"
aq_apply
_sum=$(grep -o 'classid 1:a01[def] htb rate [0-9]*kbit ceil 3Mbit' "$MOCK_LOG" | awk '{s += $5 + 0} END {print s}')
assert_eq "3000" "$_sum" "1500+1050+450" && assert_mock_not_called "HNC_APP_QOS -d" "不在线(没 IP)的设备不加 iptables 选择规则" && test_pass
mock_teardown

test_start "app_qos: mark_id=1 → 设备 class 1:100, 子 class 1:a005..a007"
aq_env; mock_setup
aq_bind_parent 100 aa:bb:cc:00:00:01 192.168.43.1 8Mbit
sed -i '/^class htb 1:100 /s/ceil 8Mbit/ceil 10Mbit/' "$AQ_TD/app-tc.classes"
printf 'iface wlan2\ndev 1 aa:bb:cc:00:00:01 192.168.43.1\n' > "$AQ_TD/run/app_qos.plan"
aq_apply
assert_mock_called "parent 1:100 classid 1:a005 htb rate 4000kbit ceil 10Mbit prio 0" && \
assert_mock_called "pref 50 handle 0x00810000/0x00ff0000 fw flowid 1:100" && \
assert_eq "wlan2 100" "$(cat "$AQ_TD/run/app_qos.state")" "state" && test_pass
mock_teardown

test_start "app_qos: 计划没变且子 class 对得上 → 不碰 tc 也不重建 iptables"
aq_env; mock_setup
aq_bind_parent 5 aa:bb:cc:00:00:05 192.168.43.5 20Mbit
printf '%s\n' "$AQ_PLAN" > "$AQ_TD/run/app_qos.plan"
aq_apply
: > "$MOCK_LOG"
aq_apply
assert_mock_not_called "class change" && assert_mock_not_called "filter add" && \
assert_mock_not_called "filter del" && assert_mock_not_called "qdisc replace" && \
assert_mock_called "filter show dev wlan2 parent 1:5" && \
assert_mock_not_called "mangle -A HNC_APP_QOS" && \
assert_mock_called "tc|class show dev wlan2" && assert_mock_called "mangle -C POSTROUTING -j HNC_APP_QOS" && assert_mock_not_called "mangle -F HNC_APP_QOS" && test_pass
mock_teardown

test_start "app_qos: 只有 IP 行变了 → 只重建 iptables, 不碰 tc(不删过滤器)"
aq_env; mock_setup
aq_bind_parent 5 aa:bb:cc:00:00:05 192.168.43.5 20Mbit
printf '%s\n' "$AQ_PLAN" > "$AQ_TD/run/app_qos.plan"
aq_apply
: > "$MOCK_LOG"
printf '%s\nip 1 9.9.9.9\n' "$AQ_PLAN" > "$AQ_TD/run/app_qos.plan"
aq_apply
assert_mock_not_called "class change" && assert_mock_not_called "filter del" && \
assert_mock_called "mangle -A HNC_APP_QOS_IP -s 9.9.9.9 -m mark --mark 0x0/0xfc000000 -j MARK --set-xmark 0x01000000/0x03000000" && test_pass
mock_teardown

test_start "app_qos: 设备限速改了(父 rate 20→40Mbit)→ 子 class 按新 rate 重分"
aq_env; mock_setup
aq_bind_parent 5 aa:bb:cc:00:00:05 192.168.43.5 20Mbit
printf '%s\n' "$AQ_PLAN" > "$AQ_TD/run/app_qos.plan"
aq_apply
: > "$MOCK_LOG"
sed -i '/^class htb 1:5 /s/20Mbit/40Mbit/g' "$AQ_TD/app-tc.classes"
aq_apply
assert_mock_called "classid 1:a015 htb rate 20000kbit ceil 40Mbit prio 0" && \
assert_mock_called "classid 1:a017 htb rate 6000kbit ceil 40Mbit prio 2" && test_pass
mock_teardown

test_start "app_qos: 关掉 → 拆子 class / 过滤器 / iptables, 再让 tc_manager 补叶子"
aq_env; mock_setup
aq_bind_parent 5 aa:bb:cc:00:00:05 192.168.43.5 20Mbit
printf '%s\n' "$AQ_PLAN" > "$AQ_TD/run/app_qos.plan"
aq_apply
: > "$MOCK_LOG"
: > "$AQ_TD/run/app_qos.plan"
aq_apply
assert_exit_zero "$?" "删除结果已读回" && \
assert_mock_called "tc|filter del dev wlan2 parent 1:5" && \
assert_mock_called "tc|class del dev wlan2 parent 1:5 classid 1:a015" && \
assert_mock_called "tc|class del dev wlan2 parent 1:5 classid 1:a017" && \
assert_mock_called "tc|filter del dev wlan2 parent 1: protocol all pref 50 handle 0x00850000/0x00ff0000 fw" && \
assert_mock_called "parent 1:5 handle 1005:" "tc_manager ensure_class 应补回设备叶子" && \
assert_mock_called "mangle -X HNC_APP_QOS" && \
assert_mock_not_called "class del dev wlan2 classid 1:5" "设备 class 本身保留" && \
[ ! -f "$AQ_TD/run/app_qos.state" ] && test_pass || test_fail "state 应删除"
mock_teardown

# ── tc_manager.sh 的叶子保护 ───────────────────────────────────────────
# v6.2：自动恢复和 API 对应用子树采用相同互斥条件，不能只写上行半程 RTT。
test_start "app_qos: 开着的设备拒绝两侧 set_delay，set_limit 照改 rate"
aq_env; mock_setup
tc_state_bind "$AQ_TD"
rm -f "$AQ_TD/tc-wlan2.leaf" "$AQ_TD/tc-ifb0.leaf"
echo "wlan2 5" > "$AQ_TD/run/app_qos.state"
HNC_DIR="$AQ_TD" sh "$AQ_TD/bin/tc_manager.sh" set_delay wlan2 5 50 0 0 192.168.43.5 > "$AQ_TD/result" 2>&1
_delay_rc=$?
HNC_DIR="$AQ_TD" sh "$AQ_TD/bin/tc_manager.sh" set_limit wlan2 5 10 0 192.168.43.5 >/dev/null 2>&1
assert_mock_not_called "dev wlan2 parent 1:5 handle 1005: netem" "app QoS 管着的下行 class 不应挂 netem" && \
assert_eq 13 "$_delay_rc" "应返回队列冲突" && \
assert_eq DELAY_APPLY_MODE=conflict "$(cat "$AQ_TD/result")" "脚本必须明确提示未生效" && \
assert_mock_not_called "dev ifb0 parent 1:5 handle 2005: netem" "不允许只设置上行一半延迟" && \
assert_mock_not_called "qdisc replace dev wlan2 parent 1:5 " && \
assert_mock_called "classid 1:5 htb rate 10000kbit" "限速仍然改设备 class" && test_pass
mock_teardown

test_start "app_qos: remove 先拆子 class 再删设备 class"
aq_env; mock_setup
tc_state_bind "$AQ_TD"
HNC_DIR="$AQ_TD" tc_state_qos_filters a015 a016 a017
for _c in a015 a016 a017; do echo "class htb 1:$_c parent 1:5 rate 1Mbit ceil 3Mbit"; done > "$AQ_TD/tc-wlan2.classes"
echo "wlan2 5" > "$AQ_TD/run/app_qos.state"
HNC_DIR="$AQ_TD" sh "$AQ_TD/bin/tc_manager.sh" remove wlan2 5 >/dev/null 2>&1
_l1=$(grep -n 'class del dev wlan2 parent 1:5 classid 1:a015' "$MOCK_LOG" | head -1 | cut -d: -f1)
_l2=$(grep -n 'class del dev wlan2 classid 1:5$' "$MOCK_LOG" | head -1 | cut -d: -f1)
if [ -n "$_l1" ] && [ -n "$_l2" ] && [ "$_l1" -lt "$_l2" ] && [ ! -f "$AQ_TD/run/app_qos.state" ]; then
    test_pass
else
    test_fail "子 class 行=$_l1 设备 class 行=$_l2 state=$(cat "$AQ_TD/run/app_qos.state" 2>/dev/null)"
fi
mock_teardown

rm -rf "$AQ_TD"
