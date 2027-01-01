#!/system/bin/sh
# 只使用内存替代的 ctl 及 mock ip，不需要 root。
_cs_root="$HNC_TEST_DIR"
_cs_rows="$_cs_root/rows"
_cs_data="$_cs_root/data"
_cs_run="$_cs_root/run"
_cs_begin() {
    rm -f "$_cs_rows" "$_cs_root/fail" "$_cs_root/deny" "$_cs_run/devices.flat"
    echo ACTIVE:wlan2 > "$_cs_run/hnc_state"
    echo '{"devices":{"aa:bb:cc:dd:ee:05":{"mark_id":5,"down_mbps":5}}}' > "$_cs_data/rules.json"
    echo '{"aa:bb:cc:dd:ee:05":{"ip":"192.0.2.5","online":true}}' > "$_cs_data/devices.json"
}
_cs_sync() {
    HNC_DIR="$_cs_root" sh "$_cs_root/bin/hnc_clsact_sync.sh" "$@" > "$_cs_root/sync.out" 2>&1
}
_cs_mock() {
mock_setup
{
    printf '#!%s\n' "${HNC_TEST_SH:-/system/bin/sh}"
    cat <<'CTL'
case "$1" in
    check)
        [ ! -f "$HNC_DIR/deny" ] || exit 5
        echo '{"iface":"wlan2","ok":true,"check_available":true,"bpf_filter":true,"qdisc":true,"map":true,"mac_map":true,"ip_entries":1,"mac_entries":1}'
        ;;
    sync)
        cat > "$HNC_DIR/rows"
        if [ -f "$HNC_DIR/change" ]; then
            case "$(cat "$HNC_DIR/change")" in
                json) echo '{}' > "$HNC_DIR/data/devices.json" ;;
                flat) : > "$HNC_DIR/run/devices.flat" ;;
                generation) echo changed > "$HNC_DIR/run/devices.flat.source" ;;
                ifindex) echo 6 > "$HNC_SYS_NET/wlan2/ifindex" ;;
                app_*) rm -f "$HNC_DIR/run/$(cat "$HNC_DIR/change")" ;;
            esac
        fi
        [ ! -f "$HNC_DIR/fail" ] || exit 5
        ;;
esac
CTL
} > "$_cs_root/bin/hnc_clsact_ctl"
chmod +x "$_cs_root/bin/hnc_clsact_ctl"
}
test_start "clsact sync 传播写入失败与检查失败，拒绝过期接口"
_cs_mock
_cs_begin
: > "$_cs_root/fail"; _cs_sync wlan2; _c1=$?
rm -f "$_cs_rows" "$_cs_root/fail"; : > "$_cs_root/deny"; _cs_sync wlan2; _c2=$?
rm -f "$_cs_root/deny"; _cs_sync ap0; _c3=$?
[ "$_c1" = 5 ] && [ "$_c2" != 0 ] && [ "$_c3" != 0 ] && [ ! -e "$_cs_rows" ] && test_pass || test_fail "$_c1 $_c2 $_c3"

mock_teardown
test_start "clsact sync 数据损坏时不把空快照写入内核"
_cs_mock
_cs_begin
echo '{"devices":{' > "$_cs_data/rules.json"
_cs_sync wlan2; _c1=$?
[ ! -e "$_cs_rows" ]; _c2=$?
_cs_begin
echo "bad entry" > "$_cs_run/devices.flat"
_cs_sync wlan2; _c3=$?
[ "$_c1" != 0 ] && [ "$_c2" = 0 ] && [ "$_c3" != 0 ] && [ ! -e "$_cs_rows" ] && test_pass || test_fail "$_c1 $_c2 $_c3"

mock_teardown
test_start "clsact sync 按在线接口与 MAC 归属，不向换绑的旧 IP 复用黑名单"
_cs_mock
_cs_begin
echo '{"blacklist":["00:11:22:33:44:55"],"devices":{"00:11:22:33:44:55":{"blocked_ip":"192.0.2.8"},"aa:bb:cc:dd:ee:05":{"mark_id":5,"down_mbps":5},"aa:bb:cc:dd:ee:06":{"mark_id":6,"down_mbps":5}}}' > "$_cs_data/rules.json"
printf 'aa:bb:cc:dd:ee:05\t192.0.2.5\twlan2\naa:bb:cc:dd:ee:06\t192.0.2.6\told0\n' > "$_cs_run/devices.flat"
_cs_sync wlan2 && grep -qx '00:11:22:33:44:55 0x00ff0000' "$_cs_rows" &&
    grep -qx '192.0.2.5 0x00850000' "$_cs_rows" &&
    ! grep -qE '192.0.2.(6|8)|ee:06' "$_cs_rows" && test_pass || test_fail "$(cat "$_cs_rows" "$_cs_root/sync.out")"

mock_teardown
test_start "clsact sync 空在线表优先于过期设备 JSON，保留空表清理语义"
_cs_mock
_cs_begin
: > "$_cs_run/devices.flat"
_cs_sync wlan2 && [ -f "$_cs_rows" ] && [ ! -s "$_cs_rows" ] && test_pass || test_fail "$(cat "$_cs_rows" "$_cs_root/sync.out")"

mock_teardown
test_start "clsact sync 设备规则有嵌套配置时仍可同步 MAC、IPv4 与 IPv6"
_cs_mock
_cs_begin
echo '{"devices":{"aa:bb:cc:dd:ee:05":{"nested":{"x":"hello"},"mark_id":5,"down_mbps":5}}}' > "$_cs_data/rules.json"
mock_set_stdout ip "2001:db8::5 dev wlan2 lladdr aa:bb:cc:dd:ee:05 REACHABLE"
_cs_sync wlan2 && grep -qx 'aa:bb:cc:dd:ee:05 0x00850000' "$_cs_rows" &&
    grep -qx '192.0.2.5 0x00850000' "$_cs_rows" &&
    grep -qx '2001:db8::5 0x00850000' "$_cs_rows" && test_pass || test_fail "$(cat "$_cs_rows" "$_cs_root/sync.out")"
mock_teardown

test_start "clsact sync 同一 IPv4 同时出现多个 MAC 时只写可归属的 MAC"
_cs_mock
_cs_begin
printf 'aa:bb:cc:dd:ee:05\t192.0.2.5\twlan2\naa:bb:cc:dd:ee:06\t192.0.2.5\twlan2\n' > "$_cs_run/devices.flat"
_cs_sync wlan2 && grep -qx 'aa:bb:cc:dd:ee:05 0x00850000' "$_cs_rows" &&
    ! grep -q '192.0.2.5' "$_cs_rows" && test_pass || test_fail "$(cat "$_cs_rows" "$_cs_root/sync.out")"
mock_teardown

test_start "clsact sync 主表已转租而派生表仍属旧代，只使用现有主表的地址"
_cs_mock
_cs_begin
echo 'aa:bb:cc:dd:ee:05 192.0.2.5 wlan2' > "$_cs_run/devices.flat"
echo 'v1 old-json old-flat' > "$_cs_run/devices.flat.source"
echo '{"aa:bb:cc:dd:ee:05":{"ip":"192.0.2.7"},"aa:bb:cc:dd:ee:06":{"ip":"192.0.2.5"}}' > "$_cs_data/devices.json"
_cs_sync wlan2 && grep -qx '192.0.2.7 0x00850000' "$_cs_rows" &&
    ! grep -q '192.0.2.5' "$_cs_rows" && test_pass || test_fail "$(cat "$_cs_rows" "$_cs_root/sync.out")"
mock_teardown

for _change in json flat generation; do
    test_start "clsact sync 同步中 $_change 换代，返回 12 请求补偿"
    _cs_mock
    _cs_begin
    echo 'aa:bb:cc:dd:ee:05 192.0.2.5 wlan2' > "$_cs_run/devices.flat"
    echo "$_change" > "$_cs_root/change"
    _cs_sync wlan2; _rc=$?
    [ "$_rc" = 12 ] && grep -qx '192.0.2.5 0x00850000' "$_cs_rows" &&
        test_pass || test_fail "未检测 $_change 变化，rc=$_rc"
    mock_teardown
done

test_start "clsact sync：IPv4 撤回后同口两条实时 IPv6 和 MAC 一并保留"
_cs_mock
_cs_begin
echo '{"aa:bb:cc:dd:ee:05":{"ip":"","iface":"wlan2"}}' > "$_cs_data/devices.json"
: > "$_cs_run/devices.flat"
mock_set_stdout ip "2001:db8::5 dev wlan2 lladdr aa:bb:cc:dd:ee:05 REACHABLE
fd98::5 lladdr aa:bb:cc:dd:ee:05 DELAY
fd98::6 dev old0 lladdr aa:bb:cc:dd:ee:05 REACHABLE
fd98::7 dev wlan2 lladdr aa:bb:cc:dd:ee:05 FAILED"
_cs_sync wlan2 && [ "$(wc -l < "$_cs_rows")" = 3 ] &&
    grep -qx 'aa:bb:cc:dd:ee:05 0x00850000' "$_cs_rows" &&
    grep -qx '2001:db8::5 0x00850000' "$_cs_rows" &&
    grep -qx 'fd98::5 0x00850000' "$_cs_rows" &&
    test_pass || test_fail "$(cat "$_cs_rows" "$_cs_root/sync.out")"
mock_teardown

for _reason in offline stale wrong_iface duplicate broken; do
    test_start "clsact sync：$_reason 不得由邻居将设备误判在线"
    _cs_mock
    _cs_begin
    _device='{"ip":""}'
    _ndp='fd98::5 dev wlan2 lladdr aa:bb:cc:dd:ee:05 REACHABLE'
    case "$_reason" in
        offline) _device='{"online":false}' ;;
        stale) _device='{"last_seen":1}' ;;
        wrong_iface) _device='{"iface":"wlan3"}' ;;
        duplicate) _ndp="$_ndp
fd98:0:0000:0:0:0:0:5 lladdr aa:bb:cc:dd:ee:06 STALE" ;;
        broken) _ndp='fd98::5::5 lladdr aa:bb:cc:dd:ee:05 REACHABLE
fe90::1 lladdr aa:bb:cc:dd:ee:05 STALE
::ffff:c000:201 lladdr aa:bb:cc:dd:ee:05 REACHABLE
ff02::1 lladdr aa:bb:cc:dd:ee:05 REACHABLE' ;;
    esac
    echo "{\"aa:bb:cc:dd:ee:05\":$_device}" > "$_cs_data/devices.json"
    mock_set_stdout ip "$_ndp"
    _cs_sync wlan2 && [ -f "$_cs_rows" ] && [ ! -s "$_cs_rows" ] &&
        test_pass || test_fail "$(cat "$_cs_rows" "$_cs_root/sync.out")"
    mock_teardown
done

for _state in changed denied; do
    test_start "clsact sync：邻居读取 $_state 不得使用部分输出覆盖现有表"
    _cs_mock
    _cs_begin
    export HNC_SYS_NET="$_cs_root/sys"
    mkdir -p "$HNC_SYS_NET/wlan2"
    echo 5 > "$HNC_SYS_NET/wlan2/ifindex"
    echo '{"aa:bb:cc:dd:ee:05":{"ip":"","iface":"wlan2"}}' > "$_cs_data/devices.json"
    {
        printf '#!%s\n' "${HNC_TEST_SH:-/system/bin/sh}"
        echo 'echo "fd98::5 dev wlan2 lladdr aa:bb:cc:dd:ee:05 REACHABLE"'
        case "$_state" in
            changed) echo 'echo 6 > "$HNC_SYS_NET/wlan2/ifindex"' ;;
            denied) echo 'exit 2' ;;
        esac
    } > "$MOCK_BIN_DIR/ip"
    chmod +x "$MOCK_BIN_DIR/ip"
    _cs_sync wlan2; _rc=$?
    [ "$_rc" != 0 ] && [ ! -e "$_cs_rows" ] && test_pass || test_fail "rc=$_rc 仍下发了未核实的旧邻居"
    unset HNC_SYS_NET
    mock_teardown
done

for _change in ifindex app_qos.state app_qos.pending app_limits.devs app_limits.tree; do
    test_start "clsact sync：下发中 $_change 变动，要求补偿且下次按当前归属同步"
    _cs_mock
    _cs_begin
    export HNC_SYS_NET="$_cs_root/sys"
    mkdir -p "$HNC_SYS_NET/wlan2"
    echo 5 > "$HNC_SYS_NET/wlan2/ifindex"
    echo '{"devices":{"aa:bb:cc:dd:ee:05":{"mark_id":5}}}' > "$_cs_data/rules.json"
    case "$_change" in
        ifindex) echo 'wlan2 5' > "$_cs_run/app_qos.state" ;;
        app_limits.tree) echo 'APP wlan2 1:5 1:9001' > "$_cs_run/$_change" ;;
        *) echo 'wlan2 5' > "$_cs_run/$_change" ;;
    esac
    echo "$_change" > "$_cs_root/change"
    _cs_sync wlan2; _rc=$?
    _first=$(cat "$_cs_rows")
    rm -f "$_cs_root/change" "$_cs_run/app_qos.state" "$_cs_rows"
    _cs_sync wlan2; _retry=$?
    assert_contains "$_first" '192.0.2.5 0x00850000' &&
        assert_eq 12 "$_rc" &&
        assert_eq 0 "$_retry" &&
        assert_file_exists "$_cs_rows" &&
        assert_eq '' "$(cat "$_cs_rows")" && test_pass
    unset HNC_SYS_NET
    mock_teardown
done
