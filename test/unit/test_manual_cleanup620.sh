#!/system/bin/sh
# 手动清理和后台 TTL 共用撤销路径，手动模式的范围只限本次确认的一个 MAC。
. "$HNC_REPO_ROOT/test/helpers/cleanup620.sh"
manual_run() {
    ttl_rc=0
    HNC_DIR="$ttl_dir" HNC="$ttl_dir" HNC_SYS_NET="$ttl_dir/net" HNC_CLOCK_NOW="$ttl_now" TTL_NOW="$ttl_now" TTL_ACTION="$fault" \
        timeout 10 sh "$ttl_dir/bin/cleanup_offline_devices.sh" "$@" > "$ttl_dir/out" 2>&1 || ttl_rc=$?
}

for mode in no_args old_cli missing wrong_sha changed_name malformed_plan blocked allowed neighbor neighbor_error ok refused partial rejoined; do
    ttl_start "手动清理单设备 · $mode"
    ttl_seed 0 -
    # 与目标无关的规则必须保留，即使本来就超过了自动期限。
    sed 's/"devices":{/"devices":{"cc:cc:cc:cc:cc:09":{"last_seen_persist":1600000000},/' "$ttl_rules" > "$ttl_dir/seed"
    cp "$ttl_dir/seed" "$ttl_rules"
    printf '%s\n' 'echo legacy >> "$HNC_DIR/attempt"; exit 13' > "$ttl_dir/bin/apply_device_rule.sh"
    digest=$(sha256sum < "$ttl_rules")
    digest=$(printf '%.64s' "$digest")
    fault=
    case "$mode" in
        no_args|old_cli|allowed|blocked)
            state=allowed
            [ "$mode" != blocked ] || state=blocked
            printf '{"%s":{"ip":"192.0.2.8","status":"%s","last_seen":%s}}\n' "$ttl_mac" "$state" "$ttl_now" > "$ttl_live" ;;
        missing) rm -f "$ttl_live" ;;
        wrong_sha) digest=$(printf '%064d' 0) ;;
        changed_name) sed 's/保留/更名/' "$ttl_rules" > "$ttl_dir/seed"; cp "$ttl_dir/seed" "$ttl_rules" ;;
        malformed_plan) echo '{"broken":' > "$ttl_live" ;;
        neighbor) export MOCK_STDOUT_ip="192.0.2.8 dev wlan2 lladdr $ttl_mac REACHABLE" ;;
        neighbor_error) export MOCK_EXIT_ip=1 ;;
        refused) fault=refuse ;;
        partial) fault=ipt ;;
        rejoined) fault=online ;;
    esac
    case "$mode" in
        no_args) manual_run ;;
        old_cli) manual_run --include-with-rules ;;
        *) manual_run --confirmed-offline-v1 "$digest" "$ttl_mac" ;;
    esac
    case "$mode" in
        ok)
            assert_eq 0 "$ttl_rc" "$(cat "$ttl_dir/out")" &&
            assert_eq "HNC_OFFLINE_REMOVED=$ttl_mac" "$(cat "$ttl_dir/out")" &&
            assert_eq "remove wlan2 7" "$(cat "$ttl_dir/attempt")" &&
            assert_eq "unmark  $ttl_mac 7" "$(cat "$ttl_dir/unmark")" &&
            assert_contains "$(cat "$ttl_rules")" '"devices":{"cc:cc:cc:cc:cc:09":{"last_seen_persist":1600000000}}' &&
            assert_contains "$(cat "$ttl_rules")" '"blacklist":["cc:cc:cc:cc:cc:08"]' &&
            assert_contains "$(cat "$ttl_rules")" '"device_names":{"cc:cc:cc:cc:cc:07":"保留"}' &&
            assert_file_not_exists "$ttl_work" && test_pass ;;
        *)
            result=unsafe
            if [ "$ttl_rc" != 0 ] && [ "$ttl_rc" != 124 ] && cmp -s "$ttl_dir/seed" "$ttl_rules" &&
                ! grep -q HNC_OFFLINE_REMOVED "$ttl_dir/out"; then
                case "$mode" in
                    refused|partial|rejoined) [ -f "$ttl_work" ] && [ -s "$ttl_dir/attempt" ] && result=safe ;;
                    *) [ ! -e "$ttl_dir/attempt" ] && [ ! -e "$ttl_dir/unmark" ] && result=safe ;;
                esac
            fi
            assert_eq safe "$result" "rc=$ttl_rc $(cat "$ttl_dir/out")" && test_pass ;;
    esac
    mock_teardown
done

# 已撤销 HNC 的旧队列，在 JSON 锁里提交前独立配置换代。不得丢失原规则。
for mode in limit_policies app_controls conn_blocks tc_delay tc_again; do
    ttl_start "手动清理提交前新增独立控制时保留重放凭据 $mode"
    ttl_seed 30 "$ttl_old"
    mv "$ttl_dir/bin/hnc_json" "$ttl_dir/bin/real_json"
    echo "$mode" > "$ttl_dir/fixture"
    cat > "$ttl_dir/bin/hnc_json" <<'RACE'
if [ "$1" = del-device ]; then
    item=$(cat "$HNC_DIR/fixture")
    case "$item" in
        tc_delay) echo 'wlan2 - 100 0 0 pending' > "$HNC_DIR/run/tc_delay_7" ;;
        tc_again) echo 'wlan2 5 0 0 0 none' > "$HNC_DIR/run/tc_delay_7" ;;
        limit_policies) printf '{"devices":{"%s":{"quota":{"action":"block","daily_gb":1}}}}\n' "$3" > "$HNC_DIR/data/limit_policies.json" ;;
        app_controls) printf '{"category_blocks":[{"mac":"%s","category":"game"}]}\n' "$3" > "$HNC_DIR/data/app_controls.json" ;;
        conn_blocks) printf '{"items":[{"mac":"%s","kind":"ip","value":"192.0.2.9"}]}\n' "$3" > "$HNC_DIR/data/conn_blocks.json" ;;
    esac
fi
exec sh "$HNC_DIR/bin/real_json" "$@"
RACE
    fault=
    digest=$(sha256sum < "$ttl_rules")
    manual_run --confirmed-offline-v1 "$(printf '%.64s' "$digest")" "$ttl_mac"
    assert_eq 14 "$ttl_rc" "$(cat "$ttl_dir/logs/cleanup_stale.log")" &&
        assert_file_exists "$ttl_work" && assert_file_exists "$ttl_dir/unmark" &&
        assert_eq "$(cat "$ttl_dir/seed")" "$(cat "$ttl_rules")" && test_pass
    mock_teardown
done

# 真实 set_delay 清零会留下 <iface> <ifindex> 0 0 0 none。
# 仅同接口、同代、确认已撤销的记录可进入 remove，提交时必须已经消失。
for mode in manual ttl retained pending active wrong_index wrong_iface extra symlink; do
    ttl_start "弱网清零后撤销离线限速 · $mode"
    ttl_seed 30 "$ttl_old" ',"delay_apply_mode":"none","delay_enabled":false,"delay_ms":0,"jitter_ms":0,"loss_pct":0'
    marker="$ttl_dir/run/tc_delay_7"
    echo "wlan2 5 0 0 0 none" > "$marker"
    case "$mode" in
        pending) echo "wlan2 5 0 0 0 pending" > "$marker" ;;
        active) echo "wlan2 5 0 0 1 none" > "$marker" ;;
        wrong_index) echo "wlan2 6 0 0 0 none" > "$marker" ;;
        wrong_iface) echo "wlan3 5 0 0 0 none" > "$marker" ;;
        extra) printf '\000' >> "$marker" ;;
        symlink) mv "$marker" "$marker.dst"; ln -s "$marker.dst" "$marker" ;;
        retained) ;;
        *) echo 'rm -f "$HNC_DIR/run/tc_delay_7"' >> "$ttl_dir/bin/tc_manager.sh" ;;
    esac
    if [ "$mode" = ttl ]; then
        ttl_run
    else
        fault=
        digest=$(sha256sum < "$ttl_rules")
        manual_run --confirmed-offline-v1 "$(printf '%.64s' "$digest")" "$ttl_mac"
    fi
    case "$mode" in
        manual|ttl)
            assert_eq 0 "$ttl_rc" "$(cat "$ttl_dir/logs/cleanup_stale.log")" &&
                assert_file_not_exists "$marker" && assert_file_not_exists "$ttl_work" &&
                assert_eq "remove wlan2 7" "$(cat "$ttl_dir/attempt")" &&
                assert_eq "unmark  $ttl_mac 7" "$(cat "$ttl_dir/unmark")" &&
                assert_contains "$(cat "$ttl_rules")" '"devices":{}' && test_pass ;;
        retained)
            assert_eq 14 "$ttl_rc" && assert_file_exists "$ttl_work" && assert_file_exists "$marker" &&
                assert_eq "$(cat "$ttl_dir/seed")" "$(cat "$ttl_rules")" && test_pass ;;
        *) ttl_preserved 14 && assert_file_exists "$marker" && test_pass ;;
    esac
    mock_teardown
done
