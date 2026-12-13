#!/system/bin/sh
# Dependencies are simulated. Exercise the real TC decision and readback.
. "$HNC_REPO_ROOT/test/fixtures/tc_env.sh"

for fault in old_index old_iface old_time incomplete duplicate pending legacy old_marker; do
    test_start "能力缓存 $fault：上代不支持不能压制新热点的限速和弱网"
    tc_state_env
    now=$(date +%s)
    idx=5 iface=wlan2 got=$now complete=true extra=''
    case "$fault" in
        old_index) idx=4 ;;
        old_iface) iface=ap0 ;;
        old_time) got=$((now-21601)) ;;
        incomplete) complete=false ;;
        duplicate) extra='"tc_htb":true,' ;;
        pending) extra='"qdisc_probe":"pending",' ;;
    esac
    printf '{%s"schema":2,"probe_complete":%s,"generated_at":%s,"probe_iface":"%s","probe_ifindex":%s,"tc_htb":false,"uplink_supported":false,"tc_netem":false}\n' \
        "$extra" "$complete" "$got" "$iface" "$idx" > "$HNC_DIR/run/capabilities.json"
    case "$fault" in
        old_marker)
            rm -f "$HNC_DIR/run/capabilities.json"
            printf '{"ifb_unsupported":true,"since":%s,"iface":"wlan2","ifindex":4,"reason":"IFB path verification failed"}\n' \
                "$now" > "$HNC_DIR/run/uplink_unsupported" ;;
        legacy) echo '{"tc_htb":false,"uplink_supported":false}' > "$HNC_DIR/run/capabilities.json" ;;
    esac
    if tc_state_run set_limit wlan2 5 10 2 192.168.43.5 > "$HNC_DIR/rate" &&
       grep -qx 'LIMIT_VERIFY=verified' "$HNC_DIR/rate" &&
       tc_state_run set_delay wlan2 5 101 0 0 192.168.43.5 strict > "$HNC_DIR/delay" &&
       grep -qx 'DELAY_APPLY_MODE=full' "$HNC_DIR/delay"; then test_pass
    else test_fail "错误沿用旧能力或冷却标记"; fi
    mock_teardown
done

test_start "同代 IFB 读回失败半小时退避，时间到后允许再验"
tc_state_env
now=$(date +%s)
cooldown() {
    printf '{"ifb_unsupported":true,"since":%s,"iface":"wlan2","ifindex":5,"reason":"IFB path verification failed"}\n' \
        "$1" > "$HNC_DIR/run/uplink_unsupported"
}
cooldown "$now"
if ! tc_state_run ensure_ingress wlan2 > "$HNC_DIR/retry" &&
   cooldown "$((now-1800))" && tc_state_run ensure_ingress wlan2 > "$HNC_DIR/renew" &&
   grep -qx 'TC_IFB_PATH=verified' "$HNC_DIR/renew"; then test_pass
else test_fail "不应提前也不应永久阻止重探"; fi
mock_teardown
