#!/system/bin/sh
# 在计划已复制原件并校验 JSON 后，模拟看门狗原子发布第二份设备表。
# 两份都使用实际的 JSON 校验和计划入口，无须真机或修改主机时钟。
pc_start() {
    test_start "$1"
    pc_dir=$HNC_TEST_DIR
    pc_file=$pc_dir/data/devices.json
    pc_a=0a:40:44:bb:42:04
    pc_b=1a:63:2a:fe:fd:72
    printf '{"devices":{"%s":{"mark_id":1,"down_mbps":8},"%s":{"mark_id":2,"down_mbps":4,"up_mbps":2}}}' "$pc_a" "$pc_b" > "$pc_dir/data/rules.json"
    pc_stamp=$(stat -c %Y "$pc_dir/data/rules.json")
    printf '%s\n' "$pc_stamp" > "$pc_dir/now"
    pc_first="{\"$pc_a\":{\"ip\":\"192.168.43.5\",\"iface\":\"wlan2\",\"last_seen\":$pc_stamp,\"rx_bytes\":25722,\"tx_bytes\":7178,\"stats_families\":[25722,7178,0,0]}"
    pc_device="\"$pc_b\":{\"ip\":\"192.168.43.6\",\"mac\":\"$pc_b\",\"iface\":\"wlan2\",\"online\":true,\"status\":\"allowed\",\"last_seen\":$pc_stamp,\"ipv4_generation\":1,\"ipv4_ifindex\":2,\"ipv4_session\":\"1798801797370333779\",\"ipv4_confirmed\":$pc_stamp,\"stats_binding\":\"slot2\""
    pc_old='"rx_bytes":0,"tx_bytes":0,"stats_families":[0,0,0,0]'
    pc_new='"rx_bytes":51,"tx_bytes":0,"stats_families":[51,0,0,0]'
    printf '%s,%s,%s}}' "$pc_first" "$pc_device" "$pc_old" > "$pc_file"
    printf '%s,%s,%s}}' "$pc_first" "$pc_device" "$pc_new" > "$pc_dir/next"
    cat > "$pc_dir/read" <<'READ'
date() { cat "$HNC_DIR/now"; }
sh() {
    command sh "$@" || return 1
    case "$2" in
        */live)
            if [ -f "$HNC_DIR/next" ]; then
                mv "$HNC_DIR/next" "$HNC_DIR/data/devices.json" || return 1
                if [ -f "$HNC_DIR/intent" ]; then mv "$HNC_DIR/intent" "$HNC_DIR/data/rules.json" || return 1; fi
                if [ -f "$HNC_DIR/app" ]; then mv "$HNC_DIR/app" "$HNC_DIR/data/app_limits.flat" || return 1; fi
            fi ;;
        */rules) ;;
        *)
            if [ -f "$HNC_DIR/again" ]; then mv "$HNC_DIR/again" "$HNC_DIR/data/devices.json" || return 1; fi
            if [ -f "$HNC_DIR/late" ]; then mv "$HNC_DIR/late" "$HNC_DIR/now" || return 1; fi ;;
    esac
}
. "$HNC_DIR/bin/tc_restore_plan.sh"
READ
}
pc_run() {
    pc_rc=0
    HNC_DIR="$pc_dir" timeout 6 sh "$pc_dir/read" wlan2 "$@" > "$pc_dir/out" 2> "$pc_dir/err" || pc_rc=$?
}
pc_accept() {
    pc_run --repairs-app
    if [ "$pc_rc" = 0 ] && [ ! -e "$pc_dir/next" ] && [ "$(cat "$pc_dir/out")" = "repair $pc_a 1 192.168.43.5 8 0 0 1 0 0 0
repair $pc_b 2 192.168.43.6 4 2 0 1 0 0 0" ]; then test_pass
    else test_fail "rc=$pc_rc $(cat "$pc_dir/out" "$pc_dir/err")"; fi
}
pc_reject() {
    pc_run --repairs-app
    if [ "$pc_rc" = 1 ] && [ ! -e "$pc_dir/next" ] && [ ! -s "$pc_dir/out" ]; then test_pass
    else test_fail "rc=$pc_rc $(cat "$pc_dir/out" "$pc_dir/err")"; fi
}

pc_start '提交后第二台仅下行计数从 0 增至 51 字节，仍可核实两条完整修复记录'
pc_accept

pc_start '同大小换代也允许合法计数变化，包含双栈与结转字段'
printf '%s,%s,%s,"stats_carry":[0,0,0,0]}}' "$pc_first" "$pc_device" "$pc_old" > "$pc_file"
printf '%s,%s,"rx_bytes":1,"tx_bytes":5,"stats_families":[1,2,0,3],"stats_carry":[0,1,0,0]}}' "$pc_first" "$pc_device" > "$pc_dir/next"
pc_accept

pc_start '接收完整 int64 边界与计数回落，保留含转义字段名的中文昵称'
pc_more='"hostname":"中文 \"rx_bytes\":7"'
printf '%s,%s,%s,%s}}' "$pc_first" "$pc_device" "$pc_more" "$pc_new" > "$pc_file"
printf '%s,%s,%s,"rx_bytes":0,"tx_bytes":9223372036854775807,"stats_families":[0,0,0,9223372036854775807]}}' "$pc_first" "$pc_device" "$pc_more" > "$pc_dir/next"
pc_accept

pc_start '只出现计数刷新时仍返回完整的两台受管设备'
pc_run --clients
if [ "$pc_rc" = 0 ] && [ ! -e "$pc_dir/next" ] && [ "$(wc -l < "$pc_dir/out")" = 2 ] &&
    grep -Fxq "client $pc_a 192.168.43.5 1 1 8 1 0 0 1" "$pc_dir/out" &&
    grep -Fxq "client $pc_b 192.168.43.6 1 2 4 1 0 0 1" "$pc_dir/out"; then test_pass
else test_fail "rc=$pc_rc $(cat "$pc_dir/out" "$pc_dir/err")"; fi

for pc_change in owner other ip iface generation ifindex session binding confirmed last_seen online status withdrawn shadow duplicate negative overflow quoted partial nested stale again expired expired_row duplicate_id label malformed array_overflow old_bad decimal sample new_line nul intent app; do
    pc_start "计数刷新同时发生 $pc_change 时拒绝整个修复计划"
    case "$pc_change" in
        owner) pc_sub="s/$pc_b/1a:63:2a:fe:fd:74/g" ;;
        other) pc_sub='s/43.5/43.7/' ;;
        ip) pc_sub='s/43.6/43.8/' ;;
        iface) pc_sub='s/wlan2/wlan3/g' ;;
        generation) pc_sub='s/"ipv4_generation":1/"ipv4_generation":2/' ;;
        ifindex) pc_sub='s/"ipv4_ifindex":2/"ipv4_ifindex":3/' ;;
        session) pc_sub='s/1798801797370333779/1798801797370333778/' ;;
        binding) pc_sub='s/slot2/slot3/' ;;
        confirmed) pc_sub="s/\"ipv4_confirmed\":$pc_stamp/\"ipv4_confirmed\":$((pc_stamp-1))/" ;;
        last_seen) pc_sub="s/\"last_seen\":$pc_stamp/\"last_seen\":$((pc_stamp-1))/g" ;;
        online) pc_sub='s/"online":true/"online":false/' ;;
        status) pc_sub='s/allowed/blocked/' ;;
        withdrawn) pc_sub='s/"online":true/"online":true,"ipv4_withdrawn":true/' ;;
        shadow)
            printf '%s,%s,%s,"x":{"rx_bytes":0}}}' "$pc_first" "$pc_device" "$pc_old" > "$pc_file"
            printf '%s,%s,%s,"x":{"rx_bytes":1}}}' "$pc_first" "$pc_device" "$pc_new" > "$pc_dir/next"
            pc_reject; continue ;;
        duplicate) pc_sub='s/"rx_bytes":51/"rx_bytes":51,"rx_bytes":1/' ;;
        negative) pc_sub='s/"rx_bytes":51/"rx_bytes":-1/' ;;
        overflow) pc_sub='s/"rx_bytes":51/"rx_bytes":9223372036854775808/' ;;
        quoted) pc_sub='s/"rx_bytes":51/"rx_bytes":"51"/' ;;
        partial) pc_sub='s/\[51,0,0,0\]/[51,0,0]/' ;;
        nested) pc_sub='s/\[51,0,0,0\]/[51,0,0,{"ip":"x"}]/' ;;
        duplicate_id) pc_sub="s/\"$pc_b\":{/\"$pc_a\":{},\"$pc_b\":{/" ;;
        label)
            printf '%s,%s,%s,"hostname":"中文 \"rx_bytes\":0"}}' "$pc_first" "$pc_device" "$pc_old" > "$pc_file"
            printf '%s,%s,%s,"hostname":"中文 \"rx_bytes\":1"}}' "$pc_first" "$pc_device" "$pc_new" > "$pc_dir/next"
            pc_reject; continue ;;
        malformed) pc_sub='s/}}$/}/' ;;
        array_overflow) pc_sub='s/\[51,0,0,0\]/[51,0,0,9223372036854775808]/' ;;
        old_bad)
            printf '%s,%s,"rx_bytes":-9,"tx_bytes":0,"stats_families":[0,0,0,0]}}' "$pc_first" "$pc_device" > "$pc_file"
            pc_reject; continue ;;
        decimal) pc_sub='s/"rx_bytes":51/"rx_bytes":51.0/' ;;
        sample) pc_sub='s/"online":true/"online":true,"stats_cached":true/' ;;
        new_line) echo >> "$pc_dir/next"; pc_reject; continue ;;
        nul) printf '\000' >> "$pc_dir/next"; pc_reject; continue ;;
        intent) sed 's/"down_mbps":4/"down_mbps":6/' "$pc_dir/data/rules.json" > "$pc_dir/intent"; pc_reject; continue ;;
        app) printf '%s user:video 2\n' "$pc_b" > "$pc_dir/app"; pc_reject; continue ;;
        expired_row)
            pc_aged=$(printf '%s' "$pc_device" | sed "s/\"last_seen\":$pc_stamp/\"last_seen\":$((pc_stamp-90))/")
            printf '%s,%s,%s}}' "$pc_first" "$pc_aged" "$pc_old" > "$pc_file"
            printf '%s,%s,%s}}' "$pc_first" "$pc_aged" "$pc_new" > "$pc_dir/next"
            echo "$((pc_stamp+1))" > "$pc_dir/late"
            pc_reject; continue ;;
        stale) touch -t 202001010000 "$pc_dir/next"; pc_reject; continue ;;
        again) cp "$pc_file" "$pc_dir/again"; pc_reject; continue ;;
        expired) echo "$((pc_stamp+91))" > "$pc_dir/late"; pc_reject; continue ;;
    esac
    sed "$pc_sub" "$pc_dir/next" > "$pc_dir/changed" && mv "$pc_dir/changed" "$pc_dir/next"
    pc_reject
done
