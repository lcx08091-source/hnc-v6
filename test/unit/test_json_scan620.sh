#!/system/bin/sh
# 直接使用文件读取器、重放规划器和带写锁的删除入口，所有文件位于私有测试目录。
scan_begin() {
    test_start "$1"
    scan_file="$HNC_TEST_DIR/data/rules.json"
    scan_json="$HNC_TEST_DIR/bin/hnc_json"
    scan_plan="$HNC_TEST_DIR/bin/tc_restore_plan.sh"
    echo '{}' > "$HNC_TEST_DIR/data/devices.json"
}
scan_prefix() {
    awk -v end="$1" 'BEGIN {
        printf "{\"note\":\""
        for (i=9; i<end; i++) printf "a"
    }' > "$scan_file"
}
scan_get() { HNC="$HNC_TEST_DIR" sh "$scan_json" get-top "$scan_file" "$1"; }
scan_del() { HNC="$HNC_TEST_DIR" sh "$scan_json" del-device "$scan_file" ce:00:00:00:00:01; }
scan_clients() { HNC_DIR="$HNC_TEST_DIR" sh "$scan_plan" wlan2 --stale; }
for scan_at in 255 1023 1279 16383 16384 32767; do
    scan_begin "跨过第 $scan_at 个字符后仍能识别多字节文字、转义和嵌套字段"
    scan_prefix "$scan_at"
    cat >> "$scan_file" <<'JSON'
\u4e2d文、éع\"\\[]","nested":{"devices":{},"stale_rule_ttl_days":1},"stale_rule_ttl_days":30,
"devices":{"ce:00:00:00:00:01":{"mark_id":1,"down_mbps":8,"last_seen_persist":1796000000},
"ce:00:00:00:00:02":{"name":"保留\"此项","mark_id":2,"delay_ms":1,"last_seen_persist":1796000001}}}
JSON
    if scan_get note > "$HNC_TEST_DIR/note" &&
        grep -Fq '\u4e2d文、éع\"\\[]"' "$HNC_TEST_DIR/note" &&
        [ "$(scan_get stale_rule_ttl_days)" = 30 ] &&
        scan_clients > "$HNC_TEST_DIR/before" &&
        grep -qx 'client ce:00:00:00:00:01 - 0 1 8 1 0 0 0 1796000000 0' "$HNC_TEST_DIR/before" &&
        scan_del && scan_get note > "$HNC_TEST_DIR/readback" && cmp -s "$HNC_TEST_DIR/note" "$HNC_TEST_DIR/readback" &&
        ! grep -Fq 'ce:00:00:00:00:01' "$scan_file" && grep -Fq '"name":"保留\"此项"' "$scan_file" &&
        [ "$(scan_clients)" = 'client ce:00:00:00:00:02 - 0 2 0 0 1 0 0 1796000001 1' ]; then
        test_pass
    else
        test_fail "查询、规划或删除破坏了长字段和相邻记录"
    fi
done

for scan_type in good bad_literal bad_escape missing_comma; do
    scan_begin "长 JSON 布尔文字与非法内容的边界 $scan_type"
    scan_prefix 16377
    case "$scan_type" in
        good) scan_suffix='","b":true,"x":[null,-0.02e-4,{"k":false}],"devices":{}}' ;;
        bad_literal) scan_suffix='","b":trXe,"devices":{}}' ;;
        bad_escape) scan_suffix='aaaaa\u7Z12","devices":{}}' ;;
        missing_comma) scan_suffix='","b":true"devices":{}}' ;;
    esac
    printf '%s\n' "$scan_suffix" >> "$scan_file"
    cp "$scan_file" "$HNC_TEST_DIR/original"
    if [ "$scan_type" = good ]; then
        if [ "$(scan_get b)" = true ] && scan_clients > "$HNC_TEST_DIR/result" && [ ! -s "$HNC_TEST_DIR/result" ]; then
            test_pass
        else test_fail "合法保留字或指数无法解析"; fi
    elif ! scan_get b > "$HNC_TEST_DIR/top" 2>/dev/null &&
        ! scan_clients > "$HNC_TEST_DIR/result" 2>/dev/null &&
        ! scan_del >/dev/null 2>&1 && [ ! -s "$HNC_TEST_DIR/result" ] && [ ! -s "$HNC_TEST_DIR/top" ] &&
        cmp -s "$scan_file" "$HNC_TEST_DIR/original"; then
        test_pass
    else test_fail "非法 JSON 被接受、部分输出或修改"; fi
done

scan_begin "三份长文档连续解析时，每份都从自己的起点读取"
awk 'BEGIN {printf "{\"note\":\""; for(i=0;i<1500;i++) printf "c"}' > "$scan_file"
printf '%s\n' '","devices":{"ce:00:00:00:00:01":{"mark_id":1,"down_mbps":5,"last_seen_persist":1796000000}}}' >> "$scan_file"
awk 'BEGIN {printf "{\"note\":\""; for(i=0;i<1500;i++) printf "a"}' > "$HNC_TEST_DIR/data/app_limits.json"
printf '%s\n' '","items":[{"mac":"ce:00:00:00:00:01","app_id":"user:movie","down_mbps":2}]}' >> "$HNC_TEST_DIR/data/app_limits.json"
awk 'BEGIN {printf "{\"ce:00:00:00:00:01\":{\"name\":\""; for(i=0;i<1500;i++) printf "d"}' > "$HNC_TEST_DIR/data/devices.json"
printf '%s\n' '","online":true,"iface":"wlan2","ip":"192.168.43.8"}}' >> "$HNC_TEST_DIR/data/devices.json"
assert_eq 'client ce:00:00:00:00:01 192.168.43.8 1 1 5 1 0 0 1 1796000000 1' "$(scan_clients)" && test_pass
