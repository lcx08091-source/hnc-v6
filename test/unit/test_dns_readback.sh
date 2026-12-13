#!/system/bin/sh
# DNS 策略故障注入，所有命令仅作用于 test_start 临时目录。
. "$HNC_REPO_ROOT/test/helpers/iptables_mock.sh"
dns_seed() {
    mock_setup
    export HNC_DIR="$HNC_TEST_DIR"
    install_iptables_mock "$MOCK_BIN_DIR"
    echo ACTIVE:wlan2 > "$HNC_DIR/run/hnc_state"
    echo '{"policy":"strict","devices":{"aa:bb:cc:00:00:01":"off"}}' > "$HNC_DIR/data/encdns.json"
    printf 'example.org\n1.1.1.1\n2606:4700:4700::1111\n' > "$HNC_DIR/data/list.txt"
    echo 'aa:bb:cc:00:00:01 example.org' > "$HNC_DIR/run/conn_blocks.dns"
    printf 'aa:bb:cc:00:00:01 192.0.2.10\naa:bb:cc:00:00:01 2001:db8::10\n' > "$HNC_DIR/run/conn_blocks.flat"
}
dns_call() {
    dns_rc=0
    dns_out=$(HNC_IPT="$MOCK_BIN_DIR/iptables" HNC_IP6T="$MOCK_BIN_DIR/ip6tables" \
        HNC_ENCDNS_LIST="$HNC_DIR/data/list.txt" sh "$HNC_DIR/bin/${1}_sync.sh" 2>/dev/null) || dns_rc=$?
}
for strategy in connblock encdns; do
    if [ "$strategy" = encdns ]; then
        chain=HNC_ENCDNS; leaf=HNC_ENCDNS_STRICT; probe=HNC_EDPROBE
    else
        chain=HNC_CONNBLK_DNS; leaf=$chain; probe=HNC_CBPROBE
    fi
    for fault in false_ack lost_input permission transient_probe; do
        test_start "$strategy 双栈规则：$fault 不得被判为成功或能力不足，恢复后必须读回"
        dns_seed
        case "$fault" in
            false_ack) echo "drop ip6tables filter -A $leaf" ;;
            lost_input) echo "drop ip6tables filter -I INPUT 1 -j $chain" ;;
            permission) echo "deny ip6tables filter -S" ;;
            transient_probe) echo "deny ip6tables filter -A $probe" ;;
        esac > "$HNC_DIR/ipt.fault"
        dns_call "$strategy"
        first=$dns_rc
        rm "$HNC_DIR/ipt.fault"
        dns_call "$strategy"
        assert_ne 0 "$first" && assert_ne 8 "$first" &&
        assert_eq 0 "$dns_rc" &&
        assert_contains "$(cat "$HNC_DIR/run/ip6tables.filter")" "-A INPUT -j $chain" &&
        assert_contains "$(cat "$HNC_DIR/run/ip6tables.filter")" "--dport 53" && test_pass
        mock_teardown
    done
    test_start "$strategy 双栈规则：xt_string 缺失如实报告降级，保留 IP 层"
    dns_seed
    echo 'missing -m string' > "$HNC_DIR/ipt.fault"
    dns_call "$strategy"
    assert_eq 8 "$dns_rc" &&
    assert_contains "$(cat "$HNC_DIR/run/iptables.filter")" ' -d ' &&
    assert_not_contains "$(cat "$HNC_DIR/run/ip6tables.filter")" '-m string' && test_pass
    mock_teardown

    test_start "$strategy 双栈规则：重复执行不清计数，篡改匹配内容后恢复，附条件入口不误删"
    dns_seed
    dns_call "$strategy"
    : > "$MOCK_LOG"
    dns_call "$strategy"
    before=$(grep -Ec ' -[NIFADX] ' "$MOCK_LOG")
    sed 's/aa:bb:cc:00:00:01/aa:bb:cc:00:00:09/g' "$HNC_DIR/run/ip6tables.filter" > "$HNC_DIR/moved"
    mv "$HNC_DIR/moved" "$HNC_DIR/run/ip6tables.filter"
    dns_call "$strategy"
    repair=$dns_rc
    echo "-A FORWARD -i test0 -j $chain" >> "$HNC_DIR/run/ip6tables.filter"
    : > "$MOCK_LOG"
    dns_call "$strategy"
    assert_eq 0 "$before" && assert_eq 0 "$repair" &&
    assert_not_contains "$(cat "$HNC_DIR/run/ip6tables.filter")" 'aa:bb:cc:00:00:09' &&
    assert_ne 0 "$dns_rc" && assert_eq 0 "$(grep -Ec ' -[NIFADX] ' "$MOCK_LOG")" &&
    assert_contains "$(cat "$HNC_DIR/run/ip6tables.filter")" "-A FORWARD -i test0 -j $chain" && test_pass
    mock_teardown

    test_start "$strategy 双栈规则：撤销假 ACK 留失败，重试后才删除"
    dns_seed
    dns_call "$strategy"
    echo '{"policy":"off","devices":{}}' > "$HNC_DIR/data/encdns.json"
    : > "$HNC_DIR/run/conn_blocks.flat"; : > "$HNC_DIR/run/conn_blocks.dns"
    echo "drop ip6tables filter -X $chain" > "$HNC_DIR/ipt.fault"
    dns_call "$strategy"
    first=$dns_rc
    rm "$HNC_DIR/ipt.fault"
    dns_call "$strategy"
    assert_ne 0 "$first" && assert_eq 0 "$dns_rc" &&
    assert_not_contains "$(cat "$HNC_DIR"/run/*tables.filter)" "$chain" && test_pass
    mock_teardown
done

test_start "连接封锁：缺失当前热点时全局规则明确等待，不影响有归属的 MAC 项"
dns_seed
echo '00:00:00:00:00:00 192.0.2.20' >> "$HNC_DIR/run/conn_blocks.flat"
echo '00:00:00:00:00:00 example.com' >> "$HNC_DIR/run/conn_blocks.dns"
echo PASSIVE > "$HNC_DIR/run/hnc_state"
dns_call connblock
assert_eq 0 "$dns_rc" &&
assert_eq 'CONN_BLOCK=on rules=2 dns=1 dns_layer=1 global=pending' "$dns_out" &&
assert_not_contains "$(cat "$HNC_DIR/run/iptables.filter")" '192.0.2.20' && test_pass
mock_teardown

test_start "加密 DNS：损坏配置不能覆盖现有生效规则"
dns_seed
dns_call encdns
echo '{"policy":"off"' > "$HNC_DIR/data/encdns.json"
: > "$MOCK_LOG"
dns_call encdns
assert_ne 0 "$dns_rc" && assert_eq 0 "$(grep -Ec ' -[NIFADX] ' "$MOCK_LOG")" &&
assert_contains "$(cat "$HNC_DIR/run/ip6tables.filter")" '-A INPUT -j HNC_ENCDNS' && test_pass
mock_teardown

# 批处理替身只转发到上方私有镜像。任一命令没有解析到 mock_bin 就禁止运行。
dns_batch_seed() {
    local t
    dns_seed
    for t in iptables ip6tables; do
        {
            echo "#!$HNC_TEST_SH"
            cat <<'BATCH'
cmd=${0%-restore}
echo "restore ${cmd##*/} $*" >> "$MOCK_LOG"
if [ -f "$HNC_DIR/drop_batch" ]; then cat >/dev/null; exit 0; fi
set -f
while read -r line; do
    case "$line" in
        :*) ch=${line%% *}; ch=${ch#:}; "$cmd" -t filter -N "$ch" || "$cmd" -t filter -F "$ch" || exit 3 ;;
        "-A "*) "$cmd" -t filter $line || exit 3 ;;
    esac
done
BATCH
        } > "$MOCK_BIN_DIR/$t-restore"
        chmod +x "$MOCK_BIN_DIR/$t-restore"
    done
}
dns_batch_call() {
    dns_rc=0
    dns_out=$(
        unset HNC_TEST_MODE HNC_IPT HNC_IP6T
        export HNC_SKIP_PATH_HARDENING=1
        for cmd in iptables ip6tables iptables-restore ip6tables-restore; do
            [ "$(command -v "$cmd")" = "$MOCK_BIN_DIR/$cmd" ] || exit 81
        done
        sh "$HNC_DIR/bin/connblock_sync.sh" 2>/dev/null
    ) || dns_rc=$?
}
test_start "批量封锁：IP 为空仍安装 DNS 双链，批命令只返回 ACK 无规则必须失败并能补挂"
dns_batch_seed
: > "$HNC_DIR/run/conn_blocks.flat"
: > "$HNC_DIR/drop_batch"
dns_batch_call
first=$dns_rc
rm "$HNC_DIR/drop_batch"
dns_batch_call
assert_eq 14 "$first" && assert_eq 0 "$dns_rc" &&
assert_eq "CONN_BLOCK=on rules=0 dns=1 dns_layer=1" "$dns_out" &&
assert_contains "$(cat "$MOCK_LOG")" 'restore iptables -w 2 --noflush' &&
assert_contains "$(cat "$MOCK_LOG")" 'restore ip6tables -w 2 --noflush' &&
assert_contains "$(cat "$HNC_DIR/run/iptables.filter")" '|07|example|03|org|00|' &&
assert_contains "$(cat "$HNC_DIR/run/ip6tables.filter")" '|07|example|03|org|00|' && test_pass
mock_teardown

test_start "批量封锁：明文 DNS 能力恢复后实际补挂，旧 false 缓存不能把权限制约永久化"
dns_batch_seed
echo 'missing -m string' > "$HNC_DIR/ipt.fault"
dns_batch_call
first=$dns_rc
rm "$HNC_DIR/ipt.fault"
HNC_CONNBLK_REPROBE=1 dns_batch_call
assert_eq 8 "$first" && assert_eq 0 "$dns_rc" &&
assert_eq "CONN_BLOCK=on rules=2 dns=1 dns_layer=1" "$dns_out" &&
assert_contains "$(cat "$HNC_DIR/run/iptables.filter")" '|07|example|03|org|00|' && test_pass
mock_teardown

test_start "连接封锁：非法 IP 不参与名称解析，超过现有上限时保护旧表并明确失败"
dns_seed
printf 'aa:bb:cc:00:00:02 deadbeef\naa:bb:cc:00:00:02 999.0.1.2\naa:bb:cc:00:00:02 fd00:::5\n' >> "$HNC_DIR/run/conn_blocks.flat"
dns_call connblock
first=$dns_out
sent=$(cat "$MOCK_LOG")
awk 'BEGIN {for(i=1;i<=2001;i++)print "aa:bb:cc:00:00:02 192.0." int(i/256) "." (i%256)}' > "$HNC_DIR/run/conn_blocks.flat"
: > "$MOCK_LOG"
dns_call connblock
assert_eq "CONN_BLOCK=on rules=2 dns=1 dns_layer=1" "$first" &&
assert_not_contains "$sent" 'deadbeef' && assert_not_contains "$sent" '999.0.1.2' &&
assert_not_contains "$sent" 'fd00:::5' &&
assert_ne 0 "$dns_rc" && assert_eq 0 "$(grep -Ec ' -[NIFADX] ' "$MOCK_LOG")" &&
assert_contains "$(cat "$HNC_DIR/run/iptables.filter")" '192.0.2.10' && test_pass
mock_teardown
