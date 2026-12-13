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
