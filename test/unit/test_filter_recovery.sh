#!/system/bin/sh
# 双栈有状态替身在 ACK、拒绝及权限错误之间切换，不修改宿主规则。
. "$HNC_REPO_ROOT/test/helpers/iptables_mock.sh"

policy_seed() {
    mock_setup
    export HNC_DIR="$HNC_TEST_DIR"
    install_iptables_mock "$MOCK_BIN_DIR"
    echo ACTIVE:wlan2 > "$HNC_DIR/run/hnc_state"
    echo '{"quic_block":true,"whitelist_mode":true,"devices":{"aa:bb:cc:dd:ee:05":{"whitelist":true}}}' > "$HNC_DIR/data/rules.json"
    for t in iptables ip6tables; do
        printf '%s\n' '-P FORWARD ACCEPT' '-P INPUT ACCEPT' '-N HNC_WHITELIST' \
            '-A FORWARD -j HNC_WHITELIST' '-A FORWARD -j HNC_OTHER' > "$HNC_DIR/run/$t.filter"
    done
}
policy_run() {
    policy_rc=0
    policy_out=$(sh "$HNC_DIR/bin/$1.sh" "$2" "$3" "$4" 2>/dev/null) || policy_rc=$?
}

for name in isolation quic whitelist; do
    for mode in lost_rule lost_link read_denied; do
        test_start "双栈安全链 $name：$mode 不可误报成功，依赖恢复后重试"
        policy_seed
        case "$name" in
            isolation) script=iptables_manager; chain=HNC_ISOLATE; rule="-A HNC_ISOLATE -i wlan2";;
            quic) script=quic_block_sync; chain=HNC_QUIC; rule="-A HNC_QUIC -i wlan2";;
            whitelist)
                script=whitelist_sync; chain=HNC_WHITELIST; rule="-I HNC_WHITELIST 1 -m mac"
                if [ "$mode" = lost_link ]; then sed -i '/-A FORWARD -j HNC_WHITELIST/d' "$HNC_DIR/run/ip6tables.filter"; fi ;;
        esac
        case "$mode" in
            lost_rule) echo "drop ip6tables filter $rule" > "$HNC_DIR/ipt.fault" ;;
            lost_link) echo 'drop ip6tables filter -I FORWARD' > "$HNC_DIR/ipt.fault" ;;
            read_denied) echo 'deny ip6tables filter -S' > "$HNC_DIR/ipt.fault" ;;
        esac
        policy_run "$script" set_isolation wlan2 on
        first=$policy_rc
        rm "$HNC_DIR/ipt.fault"
        policy_run "$script" set_isolation wlan2 on
        assert_ne 0 "$first" &&
        assert_eq 0 "$policy_rc" &&
        assert_eq 1 "$(grep -cxF -- "-A FORWARD -j $chain" "$HNC_DIR/run/ip6tables.filter")" &&
        assert_contains "$(cat "$HNC_DIR/run/iptables.filter")" '-A FORWARD -j HNC_OTHER' && test_pass
        mock_teardown
    done
done

test_start "客户端隔离：同代同配置不重写，关闭时核实入口和定义均已消失"
policy_seed
policy_run iptables_manager set_isolation wlan2 on
: > "$MOCK_LOG"
policy_run iptables_manager set_isolation wlan2 on
ok=1
[ "$policy_rc" = 0 ] && ! grep -Eq ' -[NAIFDX] ' "$MOCK_LOG" || ok=0
echo 'drop iptables filter -X HNC_ISOLATE' > "$HNC_DIR/ipt.fault"
policy_run iptables_manager set_isolation wlan2 off
[ "$policy_rc" != 0 ] || ok=0
rm "$HNC_DIR/ipt.fault"
policy_run iptables_manager set_isolation wlan2 off
assert_eq 1 "$ok" && assert_eq 0 "$policy_rc" &&
assert_not_contains "$(cat "$HNC_DIR"/run/*tables.filter)" HNC_ISOLATE && test_pass
mock_teardown

test_start "客户端隔离：拒绝失效参数和被外部条件跳转引用的链，不按名字盲目删除"
policy_seed
policy_run iptables_manager set_isolation '../wlan2' on
invalid=$policy_rc
policy_run iptables_manager set_isolation wlan2 on
echo '-A FORWARD -i guest0 -j HNC_ISOLATE' >> "$HNC_DIR/run/ip6tables.filter"
: > "$MOCK_LOG"
policy_run iptables_manager set_isolation wlan2 off
assert_ne 0 "$invalid" && assert_ne 0 "$policy_rc" &&
assert_mock_not_called ' -F HNC_ISOLATE' &&
assert_mock_not_called ' -D FORWARD -j HNC_ISOLATE' && test_pass
mock_teardown

test_start "QUIC：上游无 IPv6 表可明确降级，不能把临时权限错误当作无支持"
policy_seed
echo 'absent ip6tables filter -S' > "$HNC_DIR/ipt.fault"
policy_run quic_block_sync
partial=$policy_rc
: > "$MOCK_LOG"
echo 'deny ip6tables filter -S' > "$HNC_DIR/ipt.fault"
policy_run quic_block_sync
assert_eq 8 "$partial" && assert_ne 0 "$policy_rc" && assert_ne 8 "$policy_rc" &&
assert_mock_not_called ' -F HNC_QUIC' && test_pass
mock_teardown

test_start "QUIC 与白名单：只读顶层配置，损坏文件不能移除正在生效的策略"
policy_seed
policy_run quic_block_sync
policy_run whitelist_sync
: > "$MOCK_LOG"
echo '{"outer":{"quic_block":false,"whitelist_mode":false},"devices":[]' > "$HNC_DIR/data/rules.json"
policy_run quic_block_sync
first=$policy_rc
policy_run whitelist_sync
assert_ne 0 "$first" && assert_ne 0 "$policy_rc" &&
assert_mock_not_called ' -F HNC_QUIC' &&
assert_mock_not_called ' -F HNC_WHITELIST' && test_pass
mock_teardown

test_start "白名单：只读取当前设备对象自身的布尔值，不放行模拟设备、广播、全零和嵌套字段"
policy_seed
cat > "$HNC_DIR/data/rules.json" <<'RULES'
{"whitelist_mode":true,"devices":{
 "aa:bb:cc:dd:ee:05":{"other":{"whitelist":false},"whitelist":true},
 "aa:bb:cc:dd:ee:06":{"other":{"whitelist":true}},
 "aa:bb:cc:dd:ee:07":{"whitelist":"true"},
 "02:5e:00:01:02:03":{"whitelist":true},
 "00:00:00:00:00:00":{"whitelist":true},
 "ff:ff:ff:ff:ff:ff":{"whitelist":true}
}}
RULES
policy_run whitelist_sync
assert_eq 0 "$policy_rc" &&
assert_eq 'WHITELIST=on count=1' "$policy_out" &&
assert_eq 2 "$(grep -h -- '-m mac --mac-source aa:bb:cc:dd:ee:05' "$HNC_DIR"/run/*tables.filter | wc -l | tr -d ' ')" &&
assert_eq 2 "$(grep -h -- '-m mac --mac-source' "$HNC_DIR"/run/*tables.filter | wc -l | tr -d ' ')" && test_pass
mock_teardown

test_start "白名单：启用后名单为空或同一字段重复时拒绝覆盖现有放行表"
policy_seed
policy_run whitelist_sync
: > "$MOCK_LOG"
echo '{"whitelist_mode":true,"devices":{"aa:bb:cc:dd:ee:06":{"whitelist":"true"}}}' > "$HNC_DIR/data/rules.json"
policy_run whitelist_sync
empty=$policy_rc
echo '{"whitelist_mode":false,"whitelist_mode":true,"devices":{}}' > "$HNC_DIR/data/rules.json"
policy_run whitelist_sync
assert_ne 0 "$empty" && assert_ne 0 "$policy_rc" &&
assert_eq 0 "$(grep -Ec ' -[NIFADX] ' "$MOCK_LOG")" &&
assert_contains "$(cat "$HNC_DIR/run/ip6tables.filter")" '-m mac --mac-source aa:bb:cc:dd:ee:05 -j RETURN' && test_pass
mock_teardown

test_start "白名单：同名附条件跳转不归本策略，禁用也不得清理外部引用的链"
policy_seed
policy_run whitelist_sync
echo '-A FORWARD -i guest0 -j HNC_WHITELIST' >> "$HNC_DIR/run/ip6tables.filter"
echo '{"whitelist_mode":false,"devices":{}}' > "$HNC_DIR/data/rules.json"
: > "$MOCK_LOG"
policy_run whitelist_sync
assert_eq 13 "$policy_rc" &&
assert_eq 0 "$(grep -Ec ' -[NIFADX] ' "$MOCK_LOG")" &&
assert_contains "$(cat "$HNC_DIR/run/iptables.filter")" '-m mac --mac-source aa:bb:cc:dd:ee:05 -j RETURN' && test_pass
mock_teardown

test_start "白名单：非活动热点只保存意图；新接口恢复时只用 MAC，不读取离线 IP"
policy_seed
echo PASSIVE > "$HNC_DIR/run/hnc_state"
echo 'aa:bb:cc:dd:ee:05 192.0.2.250' > "$HNC_DIR/run/devices.flat"
policy_run whitelist_sync
first=$policy_out
writes=$(grep -Ec ' -[NIFADX] ' "$MOCK_LOG")
echo ACTIVE:ap2 > "$HNC_DIR/run/hnc_state"
policy_run whitelist_sync
assert_eq 'WHITELIST=pending' "$first" && assert_eq 0 "$writes" && assert_eq 0 "$policy_rc" &&
assert_contains "$(cat "$HNC_DIR/run/ip6tables.filter")" '-A HNC_WHITELIST -i ap2 -j DROP' &&
assert_not_contains "$(cat "$HNC_DIR/run/iptables.filter")" '192.0.2.250' && test_pass
mock_teardown

# 单独复制这三个入口及必需的库。先挂后继链，再挂前驱链，检查双栈最终顺序。
policy_without_env() (
    export HNC_DIR="$HNC_TEST_DIR/minimal"
    mkdir -p "$HNC_DIR/bin" && cp -R "$HNC_TEST_DIR/data" "$HNC_TEST_DIR/run" "$HNC_DIR/" || return 1
    for file in hnc_json hnc_filter_verify.sh connblock_sync.sh encdns_sync.sh quic_block_sync.sh; do
        cp "$HNC_TEST_DIR/bin/$file" "$HNC_DIR/bin/" || return 1
    done
    echo '{"policy":"dot"}' > "$HNC_DIR/data/encdns.json"
    echo 'aa:bb:cc:00:00:01 example.org' > "$HNC_DIR/run/conn_blocks.dns"
    printf 'aa:bb:cc:00:00:01 192.0.2.10\naa:bb:cc:00:00:01 2001:db8::10\n' > "$HNC_DIR/run/conn_blocks.flat"
    for script in connblock_sync encdns_sync quic_block_sync; do
        policy_run "$script"
        [ "$policy_rc" = 0 ] || return 1
    done
    for cmd in iptables ip6tables; do
        order=$(awk '$1=="-A" && $2=="FORWARD"{print $NF}' "$HNC_DIR/run/$cmd.filter") || return 1
        [ "$order" = 'HNC_WHITELIST
HNC_QUIC
HNC_ENCDNS
HNC_CONNBLK_DNS
HNC_CONNBLK
HNC_OTHER' ] || return 1
    done
)

test_start "缺少公共环境脚本时，连接封锁、加密 DNS 和 QUIC 仍按双栈链序挂接"
policy_seed
if policy_without_env; then test_pass
else test_fail "独立部署时同步失败或 FORWARD 顺序错误"; fi
mock_teardown
