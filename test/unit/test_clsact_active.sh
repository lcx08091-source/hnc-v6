#!/system/bin/sh
# 稳定槽位允许复用。只有活动策略才应给 MAC 和双栈地址设置设备有效位。
test_start "clsact 有策略时保留双栈设备位，撤销最后策略时只保留配置里的槽号"
mock_setup
export HNC_DIR="$HNC_TEST_DIR"
echo ACTIVE:wlan2 > "$HNC_DIR/run/hnc_state"
echo '{"aa:bb:cc:dd:ee:09":{"ip":"192.0.2.9","online":true}}' > "$HNC_DIR/data/devices.json"
mock_set_stdout ip "2001:db8::9 dev wlan2 lladdr aa:bb:cc:dd:ee:09 REACHABLE"
{
    printf '#!%s\n' "${HNC_TEST_SH:-/system/bin/sh}"
    cat <<'CTL'
case "$1" in
    check) echo '{"check_available":true,"map":true}' ;;
    sync) cat > "$HNC_DIR/rows" ;;
    *) exit 1 ;;
esac
CTL
} > "$HNC_DIR/bin/hnc_clsact_ctl"
chmod +x "$HNC_DIR/bin/hnc_clsact_ctl"
clsact_active_check() {
    printf '{"devices":{"aa:bb:cc:dd:ee:09":{"mark_id":9%s}}}\n' "$1" > "$HNC_DIR/data/rules.json"
    rm -f "$HNC_DIR/rows"
    sh "$HNC_DIR/bin/hnc_clsact_sync.sh" wlan2 && [ -f "$HNC_DIR/rows" ] || return 1
    case "$2" in
        active) grep -qx 'aa:bb:cc:dd:ee:09 0x00890000' "$HNC_DIR/rows" &&
            grep -qx '192.0.2.9 0x00890000' "$HNC_DIR/rows" &&
            grep -qx '2001:db8::9 0x00890000' "$HNC_DIR/rows" ;;
        inactive) [ ! -s "$HNC_DIR/rows" ] && grep -q '"mark_id":9' "$HNC_DIR/data/rules.json" ;;
    esac
}
if clsact_active_check ',"limit_enabled":true,"down_mbps":5' active &&
    clsact_active_check ',"limit_enabled":false,"down_mbps":5' inactive &&
    clsact_active_check ',"limit_pending_sync":true,"up_mbps":5' inactive &&
    clsact_active_check ',"up_mbps":5' active &&
    clsact_active_check ',"delay_ms":1' active &&
    clsact_active_check ',"sqm_enabled":true' active &&
    clsact_active_check ',"app_qos":true' active &&
    clsact_active_check '' inactive &&
    echo 'wlan2 9' > "$HNC_DIR/run/app_qos.state" &&
    clsact_active_check '' active &&
    rm "$HNC_DIR/run/app_qos.state" &&
    echo 'aa:bb:cc:dd:ee:09 1 2' > "$HNC_DIR/data/app_limits.flat" &&
    clsact_active_check '' active &&
    rm "$HNC_DIR/data/app_limits.flat" &&
    clsact_active_check '' inactive; then test_pass
else test_fail "$(cat "$HNC_DIR/data/rules.json" "$HNC_DIR/rows" 2>/dev/null)"; fi
mock_teardown
