#!/system/bin/sh
# 只使用内存替代的 ctl 及 mock ip，不需要 root。
_cs_root="$HNC_TEST_DIR"
_cs_rows="$_cs_root/rows"
_cs_data="$_cs_root/data"
_cs_run="$_cs_root/run"
_cs_begin() {
    rm -f "$_cs_rows" "$_cs_root/fail" "$_cs_root/deny" "$_cs_run/devices.flat"
    echo ACTIVE:wlan2 > "$_cs_run/hnc_state"
    echo '{"devices":{"aa:bb:cc:dd:ee:05":{"mark_id":5}}}' > "$_cs_data/rules.json"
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
echo '{"blacklist":["00:11:22:33:44:55"],"devices":{"00:11:22:33:44:55":{"blocked_ip":"192.0.2.8"},"aa:bb:cc:dd:ee:05":{"mark_id":5},"aa:bb:cc:dd:ee:06":{"mark_id":6}}}' > "$_cs_data/rules.json"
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
echo '{"devices":{"aa:bb:cc:dd:ee:05":{"nested":{"x":"hello"},"mark_id":5}}}' > "$_cs_data/rules.json"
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
