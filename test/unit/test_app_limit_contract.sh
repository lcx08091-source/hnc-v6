#!/system/bin/sh
# 隔离 TC 替身和 mock_setup 中的 iptables。用内核状态和调用记录检验，拒绝“返回 0 = 生效”。
. "$HNC_REPO_ROOT/test/fixtures/tc_app_env.sh"

app_contract_seed() {
    mock_setup
    tc_app_bind "$HNC_TEST_DIR" 5 5Mbit
    echo 'ACTIVE:wlan2' > "$HNC_DIR/run/hnc_state"
    echo '{"devices":{"aa:bb:cc:dd:ee:05":{"mark_id":5,"limit_enabled":true,"down_mbps":5}}}' > "$HNC_DIR/data/rules.json"
    echo '{"aa:bb:cc:dd:ee:05":{"ip":"192.168.43.55","online":true}}' > "$HNC_DIR/data/devices.json"
    echo 'aa:bb:cc:dd:ee:05 douyin 2' > "$HNC_DIR/data/app_limits.flat"
    printf '203.0.113.5\tdouyin\taa:bb:cc:dd:ee:05\n' > "$HNC_DIR/run/ip_app_map.flat"
}

app_contract_run() {
    sh "$HNC_DIR/bin/apply_app_limits.sh" >/dev/null 2>&1
    app_rc=$?
}

test_start "单应用限速只接纳本客户端的新鲜 IP 证据，旧两列、星号及 CIDR 不扩大匹配"
app_contract_seed
cat >> "$HNC_DIR/run/ip_app_map.flat" <<'MAP'
203.0.113.6 douyin aa:bb:cc:dd:ee:06
203.0.113.7 douyin
203.0.113.8 douyin *
0.0.0.0/0 douyin aa:bb:cc:dd:ee:05
MAP
app_contract_run
assert_eq 0 "$app_rc" &&
assert_mock_called 'HNC_AL_C1 -s 203.0.113.5 -j MARK' &&
assert_mock_not_called 'HNC_AL_C1 -s 203.0.113.6' &&
assert_mock_not_called 'HNC_AL_C1 -s 203.0.113.7' &&
assert_mock_not_called 'HNC_AL_C1 -s 203.0.113.8' &&
assert_mock_not_called 'HNC_AL_C1 -s 0.0.0.0/' &&
assert_contains "$(cat "$HNC_DIR/app-tc.classes")" 'class htb 1:9001 parent 1:5 ' &&
test_pass
mock_teardown

for app_transition in legacy expired future offline duplicate expired-inventory stale-last-seen nested-only; do
    test_start "应用映射失效后精确清除旧标记与子树并保留父类 ($app_transition)"
    app_contract_seed
    app_contract_run
    app_first="$(cat "$HNC_DIR/app-tc.classes")"
    : > "$MOCK_LOG"
    case "$app_transition" in
        offline|duplicate|expired-inventory|stale-last-seen|nested-only)
            mock_set_stdout ip "2408:8000::55 dev wlan2 lladdr aa:bb:cc:dd:ee:05 REACHABLE" ;;
    esac
    case "$app_transition" in
        expired-inventory) touch -t 202001010000 "$HNC_DIR/data/devices.json" ;;
        stale-last-seen) echo '{"aa:bb:cc:dd:ee:05":{"ip":"192.168.43.55","last_seen":1}}' > "$HNC_DIR/data/devices.json" ;;
        nested-only) echo '{"aa:bb:cc:dd:ee:05":{"metadata":{"ip":"192.168.43.55","online":true}}}' > "$HNC_DIR/data/devices.json" ;;
        legacy) echo '203.0.113.5 douyin' > "$HNC_DIR/run/ip_app_map.flat" ;;
        expired) touch -t 202001010000 "$HNC_DIR/run/ip_app_map.flat" ;;
        future) touch -t 203701010000 "$HNC_DIR/run/ip_app_map.flat" ;;
        offline) echo '{"aa:bb:cc:dd:ee:05":{"ip":"192.168.43.55","online":false}}' > "$HNC_DIR/data/devices.json" ;;
        duplicate) echo '{"aa:bb:cc:dd:ee:05":{"ip":"192.168.43.55","online":true},"aa:bb:cc:dd:ee:07":{"ip":"192.168.43.55","online":true}}' > "$HNC_DIR/data/devices.json" ;;
    esac
    app_contract_run
    assert_contains "$app_first" 'class htb 1:9001 parent 1:5 ' &&
    assert_eq 0 "$app_rc" &&
    assert_mock_called 'filter del dev wlan2 parent 1:5 protocol all pref 1 handle 0x04000000/0xfc000000 fw' &&
    assert_mock_called 'mangle -D POSTROUTING -j HNC_APP_LIMIT_DOWN' &&
    assert_mock_not_called 'HNC_AL_C1 -s 203.0.113.5' &&
    assert_not_contains "$(cat "$HNC_DIR/app-tc.classes")" 'class htb 1:9001 ' &&
    assert_contains "$(cat "$HNC_DIR/app-tc.classes")" 'class htb 1:5 parent 1:1 ' &&
    assert_file_not_exists "$HNC_DIR/run/app_limits.devs" &&
    test_pass
    mock_teardown
done

test_start "未命中前序规则不占用硬件槽位，修改后仍能精确回收"
app_contract_seed
printf 'aa:bb:cc:dd:ee:05 offline_app 1\naa:bb:cc:dd:ee:05 douyin 4\n' > "$HNC_DIR/data/app_limits.flat"
app_contract_run
assert_eq 0 "$app_rc" &&
assert_mock_called 'parent 1:5 protocol all prio 1 handle 0x04000000/0xfc000000 fw flowid 1:9001' &&
assert_mock_not_called 'classid 1:9002 ' &&
test_pass
mock_teardown

test_start "DOM 纠正需匹配客户端和有效期，端口规则不能升级为整 IP"
app_contract_seed
echo '{"rules":[{"kind":"ip","value":"203.0.113.6","app_id":"douyin","port":443},{"kind":"ip","value":"203.0.113.7","app_id":"douyin","port":0},{"kind":"domain","value":"example.org","app_id":"douyin"}]}' > "$HNC_DIR/data/dpi_user_rules.json"
echo '{"entries":{"203.0.113.8":{"name":"a.example.org","client":"aa:bb:cc:dd:ee:06"},"203.0.113.9":{"name":"b.example.org","client":"aa:bb:cc:dd:ee:05","exp":1000},"203.0.113.10":{"name":"c.example.org","client":"aa:bb:cc:dd:ee:05"},"203.0.113.11":{"name":"d.example.org","client":"aa:bb:cc:dd:ee:05","ambiguous":true}}}' > "$HNC_DIR/run/dpi_ipname.json"
app_contract_run
assert_eq 0 "$app_rc" &&
assert_mock_called 'HNC_AL_C1 -s 203.0.113.7 -j MARK' &&
assert_mock_called 'HNC_AL_C1 -s 203.0.113.10 -j MARK' &&
assert_mock_not_called 'HNC_AL_C1 -s 203.0.113.6 ' &&
assert_mock_not_called 'HNC_AL_C1 -s 203.0.113.8 ' &&
assert_mock_not_called 'HNC_AL_C1 -s 203.0.113.9 ' &&
assert_mock_not_called 'HNC_AL_C1 -s 203.0.113.11 ' &&
test_pass
mock_teardown

for app_fault in unsigned child leaf_noop fw_noop sqm delay stale_ip iptables class_add filter_del lost_root; do
    test_start "不接管外部资源且不得误报应用限速生效 ($app_fault)"
    app_contract_seed
    case "$app_fault" in
        unsigned) rm -f "$HNC_DIR/run/tc_class_owned_wlan2.5.5"; : > "$HNC_DIR/app-tc.filters.1:" ;;
        child) echo 'class htb 1:9001 parent 1:5 rate 1Mbit ceil 1Mbit' >> "$HNC_DIR/app-tc.classes" ;;
        leaf_noop) echo '^qdisc replace .*parent 1:9001 ' > "$HNC_DIR/app-tc.noop" ;;
        fw_noop) echo '^filter add .*parent 1:5 .* fw ' > "$HNC_DIR/app-tc.noop" ;;
        sqm) echo '{"devices":{"aa:bb:cc:dd:ee:05":{"mark_id":5,"sqm_enabled":true}}}' > "$HNC_DIR/data/rules.json" ;;
        delay) echo '{"devices":{"aa:bb:cc:dd:ee:05":{"mark_id":5,"jitter_ms":20}}}' > "$HNC_DIR/data/rules.json" ;;
        stale_ip) rm -f "$HNC_DIR/run/tc_root_owned_wlan2"; echo 6 > "$HNC_DIR/net/wlan2/ifindex" ;;
        iptables) mock_set_exit iptables 2 ;;
        class_add) echo '^class add .*classid 1:9001 ' > "$HNC_DIR/app-tc.reject" ;;
        filter_del)
            app_contract_run
            : > "$MOCK_LOG"
            : > "$HNC_DIR/data/app_limits.flat"
            echo '^filter del .*parent 1:5 ' > "$HNC_DIR/app-tc.noop" ;;
        lost_root) echo 'qdisc show ' > "$HNC_DIR/app-tc.reject" ;;
    esac
    app_contract_run
    app_untouched=1
    case "$app_fault" in
        unsigned|child|sqm|delay|stale_ip|lost_root)
            grep -Eq '^tc\|(qdisc|class|filter) (del|add|replace|change)' "$MOCK_LOG" && app_untouched=0 ;;
        class_add|filter_del)
            grep -Eq '^tc\|class del .*classid 1:9001' "$MOCK_LOG" && app_untouched=0 ;;
    esac
    assert_ne 0 "$app_rc" &&
    assert_eq 1 "$app_untouched" '不得改动无法证明归属的资源' &&
    assert_file_not_exists "$HNC_DIR/run/app_limits.full_state.sig" &&
    test_pass
    mock_teardown
done

test_start "应用规则确认成功但 MARK 未见于读回时不得发布成功签名，重试可恢复"
app_contract_seed
echo ' -A HNC_AL_C1 -s ' > "$HNC_DIR/app-xt.noop"
app_contract_run
app_first=$app_rc
app_state=0
[ ! -f "$HNC_DIR/run/app_limits.full_state.sig" ] && [ -f "$HNC_DIR/run/app_limit.dirty" ] &&
    ! grep -q '^.A POSTROUTING -j HNC_APP_LIMIT_DOWN' "$HNC_DIR/app-xt.iptables.mangle" && app_state=1
rm "$HNC_DIR/app-xt.noop"
app_contract_run
assert_ne 0 "$app_first" && assert_eq 1 "$app_state" &&
assert_eq 0 "$app_rc" &&
assert_file_exists "$HNC_DIR/run/app_limits.full_state.sig" &&
assert_contains "$(cat "$HNC_DIR/app-xt.iptables.mangle")" 'HNC_AL_C1 -s 203.0.113.5 -j MARK' &&
test_pass
mock_teardown

test_start "设备更新时间变化不应重建应用子树，内核 mark 丢失必须修复"
app_contract_seed
app_contract_run
app_first=$app_rc
: > "$MOCK_LOG"
printf '{"aa:bb:cc:dd:ee:05":{"ip":"192.168.43.55","online":true,"last_seen":%s}}\n' "$(date +%s)" > "$HNC_DIR/data/devices.json"
app_contract_run
app_no_churn=1
grep -Eq '^tc\|(class|filter|qdisc) (del|change|add|replace)' "$MOCK_LOG" && app_no_churn=0
sed -i '/HNC_AL_C1 -s 203.0.113.5 /d' "$HNC_DIR/app-xt.iptables.mangle"
app_contract_run
assert_eq 0 "$app_first" && assert_eq 1 "$app_no_churn" &&
assert_eq 0 "$app_rc" &&
assert_contains "$(cat "$HNC_DIR/app-xt.iptables.mangle")" 'HNC_AL_C1 -s 203.0.113.5 -j MARK' &&
test_pass
mock_teardown

test_start "仅有过时的 app_qos.state 不得跳过 1:9e05 兜底"
app_contract_seed
echo 'wlan2 5' > "$HNC_DIR/run/app_qos.state"
app_contract_run
assert_eq 0 "$app_rc" &&
assert_contains "$(cat "$HNC_DIR/app-tc.classes")" 'class htb 1:9e05 parent 1:5 ' &&
test_pass
mock_teardown
