#!/system/bin/sh
# 只在私有目录读快照，不执行实际清理。末两列为持久化时间和额外保护标志。
pr_start() {
    test_start "$1"
    pr_dir="$HNC_TEST_DIR/data"
    pr_mac=aa:bb:cc:dd:ee:07
    pr_other=aa:bb:cc:dd:ee:08
    pr_plan="$HNC_TEST_DIR/bin/tc_restore_plan.sh"
    pr_out="$HNC_TEST_DIR/plan"
    pr_time=1793281012
    echo '{}' > "$pr_dir/devices.json"
    pr_seed
}
pr_seed() {
    printf '{"devices":{"%s":{"mark_id":7,"last_seen_persist":%s%s}}%s}\n' \
        "$pr_mac" "$pr_time" "${1:-}" "${2:-}" > "$pr_dir/rules.json"
}
pr_read() { HNC_DIR="$HNC_TEST_DIR" timeout 5 sh "$pr_plan" wlan2 "${1:---stale}"; }
pr_want() {
    pr_read > "$pr_out" && awk -v m="$pr_mac" -v ts="$pr_time" -v flag="$1" '
        NF!=12 || $1!="client" || $2!=m || $5!=7 || $11!=ts || $12!=flag {bad=1}
        END {exit (bad || NR!=1)}' "$pr_out"
}
pr_reject() {
    pr_rc=0
    pr_read > "$pr_out" 2>/dev/null || pr_rc=$?
    [ "$pr_rc" = 1 ] && [ ! -s "$pr_out" ]
}

pr_start "过期计划保留用户扩展、历史嵌套和待恢复的策略，不依赖速率或上层名称"
pr_ok=1
for pr_key in '"name":"用户设备"' '"extension":false' '"extension":null' '"future":[]' \
    '"quota":{"daily_gb":2}' '"schedule":[{"days":[0],"down_mbps":3}]' \
    '"profile":{"devices":{},"mark_id":0}' '"Whitelist":true' '"new_pending":true' \
    '"whitelist":true' '"limit_pending_sync":true' '"delay_pending_sync":true' '"sqm_pending_sync":true' \
    '"limit_target_up_mbps":3' '"blocked_ip":"192.168.43.7"' '"ip":{"v4":"192.168.43.7"}' \
    '"delay_apply_mode":"unknown"'; do
    pr_seed ",$pr_key"
    if ! pr_want 1; then pr_ok=0; break; fi
done
if [ "$pr_ok" = 1 ]; then test_pass; else test_fail "未保留 $pr_key"; fi

pr_start "过期计划保留两种顶层名单，不从昵称或其它 MAC 借用保护"
pr_ok=1
for pr_key in blacklist whitelist; do
    pr_seed ',"down_mbps":7' ",\"$pr_key\":[\"AA:BB:CC:DD:EE:07\"]"
    if ! pr_want 1; then pr_ok=0; break; fi
    pr_seed ',"down_mbps":7' ",\"$pr_key\":[\"$pr_other\"],\"note\":{\"$pr_key\":[\"$pr_mac\"]}"
    if ! pr_want 0; then pr_ok=0; break; fi
done
if [ "$pr_ok" = 1 ]; then test_pass; else test_fail "名单识别错误 $pr_key"; fi

pr_start "过期计划正常保留自动回收普通限速的条件，兼容原生和脚本清零"
pr_seed ',"ip":"192.168.43.7","limit_enabled":true,"down_mbps":10,"up_mbps":2,"limit_target_up_mbps":0,"limit_pending_sync":false,"delay_apply_mode":"none","delay_enabled":false,"delay_pending_sync":false,"delay_ms":0,"jitter_ms":0,"loss_pct":0,"sqm_enabled":false,"app_qos":false,"whitelist":false,"blocked_ip":""'
pr_row="client $pr_mac - 0 7 10 1 0 0 0"
if [ "$(pr_read)" = "$pr_row $pr_time 0" ] && [ "$(pr_read --clients)" = "$pr_row" ] &&
    pr_seed ',"down_mbps":10' && [ "$(pr_read)" = "$pr_row $pr_time 0" ] &&
    pr_seed ',"limit_enabled":false,"down_mbps":0,"up_mbps":0' && pr_want 0; then test_pass
else test_fail "有效的旧版规则、空槽或十列读回已改变"; fi

pr_start "过期计划不得漏检显式开关遮住的异常上下行及弱网数据"
pr_ok=1
for pr_key in '"limit_enabled":true,"up_mbps":{}' '"limit_enabled":false,"down_mbps":[1]' \
    '"delay_enabled":false,"delay_ms":{"ms":9}' '"limit_enabled":false,"up_mbps":-1' \
    '"delay_enabled":false,"loss_pct":"120"'; do
    pr_seed ",$pr_key"
    if ! pr_reject; then pr_ok=0; break; fi
done
if [ "$pr_ok" = 1 ]; then test_pass; else test_fail "未拒绝 $pr_key"; fi

pr_start "过期计划按 MAC 合并配额、分时段、应用时长、类别与连接封锁，不把嵌套文字当归属"
pr_ok=1
for pr_key in quota schedule time_limits category_blocks items; do
    case "$pr_key" in
        quota) pr_file=limit_policies; pr_rule='{"version":1,"devices":{"@":{"quota":{"daily_gb":1,"action":"block"}}}}' ;;
        schedule) pr_file=limit_policies; pr_rule='{"devices":{"@":{"schedule":[{"days":[1],"start":"08:00","end":"10:00","down_mbps":2}]}}}' ;;
        time_limits) pr_file=app_controls; pr_rule='{"category_blocks":[],"time_limits":[{"app_id":"user:video","mac":"@","minutes":60}]}' ;;
        category_blocks) pr_file=app_controls; pr_rule='{"category_blocks":[{"category":"video","mac":"@"}]}' ;;
        items) pr_file=conn_blocks; pr_rule='{"items":[{"mac":"@","kind":"domain","value":"example.com","label":"aa:bb:cc:dd:ee:07","meta":{"mac":"aa:bb:cc:dd:ee:07"}}]}' ;;
    esac
    pr_path="$pr_dir/$pr_file.json"
    printf '%s\n' "$pr_rule" | sed 's/@/AA:BB:CC:DD:EE:07/' > "$pr_path"
    if ! pr_want 1; then pr_ok=0; break; fi
    printf '%s\n' "$pr_rule" | sed "s/@/$pr_other/" > "$pr_path"
    if ! pr_want 0; then pr_ok=0; break; fi
done
if [ "$pr_ok" = 1 ]; then test_pass; else test_fail "外部策略归属错误 $pr_key"; fi

pr_start "过期计划允许旧空列表，混合策略只保护对应设备且不改变普通重放"
echo '{"devices":{}}' > "$pr_dir/limit_policies.json"
echo '{"time_limits":null,"category_blocks":[]}' > "$pr_dir/app_controls.json"
echo '{"items":null}' > "$pr_dir/conn_blocks.json"
if pr_want 0; then
    cat > "$pr_dir/rules.json" <<'JSON'
{"devices":{"aa:bb:cc:dd:ee:07":{"mark_id":7},"aa:bb:cc:dd:ee:08":{"mark_id":8},
"aa:bb:cc:dd:ee:09":{"mark_id":9},"aa:bb:cc:dd:ee:10":{"mark_id":10},"aa:bb:cc:dd:ee:11":{"mark_id":11}}}
JSON
    echo '{"devices":{"aa:bb:cc:dd:ee:07":{}}}' > "$pr_dir/limit_policies.json"
    echo '{"time_limits":[{"mac":"aa:bb:cc:dd:ee:08","app_id":"video","minutes":2}]}' > "$pr_dir/app_controls.json"
    echo '{"items":[{"mac":"aa:bb:cc:dd:ee:09","kind":"ip","value":"8.8.8.8"}]}' > "$pr_dir/conn_blocks.json"
    echo 'aa:bb:cc:dd:ee:10 chat 0.5' > "$pr_dir/app_limits.flat"
    if pr_read > "$pr_out" && awk 'NF!=12 || $12!=($5!=11) || seen[$5]++ {bad=1} END {exit (bad||NR!=5)}' "$pr_out" &&
        pr_read --clients > "$pr_out" && awk 'NF!=10 {bad=1} END {exit (bad||NR!=5)}' "$pr_out"; then test_pass
    else test_fail "多份策略漏保、误保或污染了旧接口"; fi
else test_fail "无法读取旧空列表"; fi

pr_start "独立策略格式和归属损坏时拒绝输出部分计划"
pr_ok=1
for pr_file in limit_policies app_controls conn_blocks; do
    pr_path="$pr_dir/$pr_file.json"
    case "$pr_file" in
        limit_policies) pr_bad='{"devices":{"aa:bb:cc:dd:ee:08":{},"aa:bb:cc:dd:ee:07":null}}' ;;
        app_controls) pr_bad='{"time_limits":[{"mac":"aa:bb:cc:dd:ee:07"},{"meta":{"mac":"aa:bb:cc:dd:ee:08"}}]}' ;;
        conn_blocks) pr_bad='{"items":[{"mac":"aa:bb:cc:dd:ee:08","mac":"aa:bb:cc:dd:ee:07"}]}' ;;
    esac
    for pr_doc in '' '{"wrong":{}}' '{"partial":' "$pr_bad"; do
        printf '%s\n' "$pr_doc" > "$pr_path"
        if ! pr_reject || [ "$(pr_read --clients)" != "client $pr_mac - 0 7 0 0 0 0 0" ]; then pr_ok=0; break 2; fi
    done
    rm "$pr_path" || { pr_ok=0; break; }
done
if [ "$pr_ok" = 1 ]; then test_pass; else test_fail "未拒绝或影响普通清单 $pr_file $pr_doc"; fi

pr_start "独立策略拒绝 FIFO、链接和超限文件，损坏的名单不能解锁回收"
pr_ok=1
for pr_file in limit_policies app_controls conn_blocks; do
    pr_path="$pr_dir/$pr_file.json"
    if ! { mkfifo "$pr_path" && pr_reject && rm "$pr_path" &&
        ln -s "$pr_dir/devices.json" "$pr_path" && pr_reject && rm "$pr_path" &&
        head -c 1048577 /dev/zero > "$pr_path" && pr_reject && rm "$pr_path"; }; then pr_ok=0; break; fi
done
if [ "$pr_ok" = 1 ] && pr_seed '' ',"whitelist":{"invalid":true}' && pr_reject &&
    pr_seed '' ',"blacklist":["bad"]' && pr_reject; then test_pass
else test_fail "异常文件或名单未拒绝 $pr_file"; fi

pr_start "损坏文件中的空字节不得隐藏客户端、策略或应用标记"
if printf '{"items":[]}\000{"items":[{"mac":"%s"}]}\n' "$pr_mac" > "$pr_dir/conn_blocks.json" &&
    pr_reject && rm "$pr_dir/conn_blocks.json" &&
    printf '{}\000{"%s":{"online":true}}\n' "$pr_mac" > "$pr_dir/devices.json" &&
    pr_reject && echo '{}' > "$pr_dir/devices.json" &&
    printf '# comment\000%s video 2\n' "$pr_mac" > "$pr_dir/app_limits.flat" && pr_reject &&
    rm "$pr_dir/app_limits.flat" && pr_want 0; then test_pass
else test_fail "损坏输入被解释成有效前缀，或清除故障后未恢复"; fi

pr_start "损坏策略不可变成正常空表，也不得改变普通设备清单的旧入口"
pr_ok=1
for pr_doc in '{"version":2,"devices":{}}' '{"devices":{"AA:BB:CC:DD:EE:07":{},"aa:bb:cc:dd:ee:07":{}}}' \
    '{"devices":{"invalid":{}}}' '{"devices":{"aa:bb:cc:dd:ee:07":true}}'; do
    printf '%s\n' "$pr_doc" > "$pr_dir/limit_policies.json"
    if ! pr_reject; then pr_ok=0; break; fi
done
if [ "$pr_ok" = 1 ] && rm "$pr_dir/limit_policies.json" && pr_seed ',"limit_enabled":true' &&
    pr_want 1 && pr_seed '' ',"whitelist_mode":[]' && pr_reject && pr_seed ',"mark_id_alternate":7' &&
    pr_want 1 && echo '{"devices":{"aa:bb:cc:dd:ee:07":{"up_mbps":-1}}}' > "$pr_dir/rules.json" &&
    [ "$(pr_read --clients)" = "client $pr_mac - 0 0 0 0 0 0 0" ] && pr_reject; then test_pass
else test_fail "未拦截损坏的策略或使原有无槽清单失败 $pr_doc"; fi

pr_start "已禁用但仍保存的正目标不能作为空行自动回收"
pr_ok=1
for pr_key in '"limit_enabled":false,"down_mbps":2' '"limit_enabled":false,"up_mbps":1' \
    '"delay_enabled":false,"delay_ms":20' '"delay_enabled":false,"loss_pct":0.25'; do
    pr_seed ",$pr_key"
    pr_want 1 || { pr_ok=0; break; }
done
if [ "$pr_ok" = 1 ]; then test_pass; else test_fail "$pr_key $(cat "$pr_out")"; fi
