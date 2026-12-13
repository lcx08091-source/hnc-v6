#!/system/bin/sh
# 只执行快照提取器，不调用任何网络工具。题设设备全部在测试目录内。
limit_clients_out() {
    HNC_DIR="$HNC_TEST_DIR" sh "$HNC_TEST_DIR/bin/tc_restore_plan.sh" wlan2 --clients "$@" > "$HNC_TEST_DIR/output" 2>/dev/null
}
limit_clients_expect_error() {
    _want=$1; shift
    _rc=0
    limit_clients_out "$@" || _rc=$?
    [ "$_rc" = "$_want" ] && [ ! -s "$HNC_TEST_DIR/output" ]
}
limit_clients_match() {
    grep -Fqx "client aa:bb:cc:dd:ee:$1" "$HNC_TEST_DIR/output"
}

test_start '限速快照：规则与在线设备取并集，区分缺失、离线、持有弱网叶和没有持久槽'
cat > "$HNC_TEST_DIR/data/rules.json" <<'RULES'
{"devices":{
    "AA:BB:CC:DD:EE:01":{"mark_id":1,"down_mbps":3.125,"delay_ms":50,"delay_enabled":false,"app_qos":true},
    "aa:bb:cc:dd:ee:02":{"mark_id":2,"ip":"192.168.1.7","down_mbps":"3","limit_enabled":false,"sqm_enabled":true},
    "aa:bb:cc:dd:ee:03":{"mark_id":"3","app_qos":true,"jitter_ms":12}
}}
RULES
cat > "$HNC_TEST_DIR/data/devices.json" <<'LIVE'
{"aa:bb:cc:dd:ee:01":{"online":true,"ip":"192.168.1.2","name":"a,\"ip\":\"192.168.2.9\"","nested":{"ip":"192.168.5.9"}},
"aa:bb:cc:dd:ee:02":{"online":false,"ip":"192.168.1.3"},
"AA:BB:CC:DD:EE:04":{"ip":"192.168.1.7","iface":"wlan2"},
"aa:bb:cc:dd:ee:05":{"ip":"fd65::5","online":true}}
LIVE
if limit_clients_out && [ "$(wc -l < "$HNC_TEST_DIR/output")" = 5 ] &&
    limit_clients_match '01 192.168.1.2 1 1 3.125 1 0 1 1' &&
    limit_clients_match '02 - 0 2 0 0 1 0 1' &&
    limit_clients_match '03 - 0 3 0 0 1 1 0' &&
    limit_clients_match '04 192.168.1.7 1 0 0 0 0 0 1' &&
    limit_clients_match '05 - 1 0 0 0 0 0 1'; then test_pass
else test_fail "丢失设备、历史地址被采纳或错误判断配置冲突"; fi

test_start '限速快照：同地址多 MAC、过期和未来时间、MAC 不符、接口变化均不可用于下发'
cat > "$HNC_TEST_DIR/data/devices.json" <<'LIVE'
{"aa:bb:cc:dd:ee:01":{"ip":"192.168.1.2"},
"aa:bb:cc:dd:ee:02":{"ip":"192.168.1.2","online":true},
"aa:bb:cc:dd:ee:03":{"ip":"192.168.1.3","last_seen":1},
"aa:bb:cc:dd:ee:04":{"ip":"192.168.1.4","last_seen":9999999999},
"aa:bb:cc:dd:ee:05":{"ip":"192.168.1.5","iface":"wlan9"},
"aa:bb:cc:dd:ee:06":{"ip":"192.168.1.6","mac":"aa:bb:cc:dd:ee:07"},
"aa:bb:cc:dd:ee:07":{"ip":"169.254.1.7","online":true}}
LIVE
echo 'aa:bb:cc:dd:ee:03 192.168.2.3 wlan2' > "$HNC_TEST_DIR/run/devices.flat"
if limit_clients_out && [ "$(grep -c ' - 0 0 0 0 0 0 1$' "$HNC_TEST_DIR/output")" = 7 ]; then test_pass
else test_fail "已冲突、过期或跨接口地址仍被采纳"; fi

test_start '限速快照：无表返回 3，旧版 flat 只在权威表不存在时使用，有效空表不回填'
if limit_clients_expect_error 3 &&
    printf 'aa:bb:cc:dd:ee:01\t192.168.1.1\twlan2\n' > "$HNC_TEST_DIR/run/devices.flat" &&
    limit_clients_out && limit_clients_match '01 192.168.1.1 1 0 0 0 0 0 1' &&
    echo '{}' > "$HNC_TEST_DIR/data/devices.json" &&
    limit_clients_out && [ ! -s "$HNC_TEST_DIR/output" ] &&
    touch -t 202001010000 "$HNC_TEST_DIR/data/devices.json" && limit_clients_expect_error 3; then test_pass
else test_fail "缺表、有效空表和过期表未区分"; fi

test_start '限速快照：指定私有目录，不混用主目录或越界取值'
_snap="$HNC_TEST_DIR/run/.iptables.1a9dk4"
mkdir "$_snap"
echo 'bad' > "$HNC_TEST_DIR/data/devices.json"
echo 'aa:bb:cc:dd:ee:01 192.168.1.1' > "$_snap/devices.flat"
ln -s "$_snap" "$HNC_TEST_DIR/run/.iptables.000000"
if limit_clients_out "$_snap" && limit_clients_match '01 192.168.1.1 1 0 0 0 0 0 1' &&
    limit_clients_expect_error 1 "$_snap/." && limit_clients_expect_error 1 "$_snap/../.iptables.1a9dk4" &&
    limit_clients_expect_error 1 "$HNC_TEST_DIR/run/.iptables.000000"; then test_pass
else test_fail "越界、混读、跟随快照目录链接"; fi

for _type in invalid duplicate oversized symlink fifo; do
    test_start "限速快照：$_type 不产生残缺计划"
    _live="$HNC_TEST_DIR/data/devices.json"
    _rules="$HNC_TEST_DIR/data/rules.json"
    echo '{"aa:bb:cc:dd:ee:02":{"ip":"192.168.1.2"}}' > "$_live"
    echo '{"devices":{"aa:bb:cc:dd:ee:02":{"mark_id":2}}}' > "$_rules"
    case $_type in
        invalid) echo '{{' > "$_rules" ;;
        duplicate) echo '{"devices":{"aa:bb:cc:dd:ee:02":{"mark_id":2},"aa:bb:cc:dd:ee:03":{"mark_id":"2"}}}' > "$_rules" ;;
        oversized) dd if=/dev/zero bs=1024 count=4097 of="$_live" 2>/dev/null ;;
        symlink) mv "$_live" "$_live.orig" && ln -s "$_live.orig" "$_live" ;;
        fifo) rm "$_rules"; mkfifo "$_rules" || { test_skip "当前文件系统不支持 FIFO"; continue; } ;;
    esac
    if limit_clients_expect_error 1; then test_pass
    else test_fail "不可信来源仍可用于下发"; fi
done
