#!/system/bin/sh
. "$HNC_REPO_ROOT/test/fixtures/tc_env.sh"
mac=aa:bb:cc:dd:ee:05
restore_env() {
    tc_state_env
    rules="$HNC_DIR/data/rules.json"
    clients="$HNC_DIR/data/devices.json"
    pending="$HNC_DIR/run/tc_restore_pending"
    partial="$HNC_DIR/run/tc_restore_partial"
    touch "$pending"
    echo "{\"$mac\":{\"ip\":\"192.168.43.5\",\"iface\":\"wlan2\",\"online\":true}}" > "$clients"
    cat > "$HNC_DIR/bin/iptables_manager.sh" <<'IPT'
echo "ipt|$*" >> "$MOCK_LOG"
case "$1" in
    mark) [ ! -e "$HNC_DIR/mark-fail" ] ;;
    blacklist_add) [ ! -e "$HNC_DIR/blacklist-fail" ] ;;
esac
IPT
    cat > "$HNC_DIR/bin/v6_sync.sh" <<'IP6'
echo "v6|$*" >> "$MOCK_LOG"
[ ! -e "$HNC_DIR/v6-fail" ]
IP6
}
restore_call() {
    rc=0
    tc_state_run restore wlan2 > "$HNC_DIR/restore.log" 2>&1 || rc=$?
}
restore_no_writes() {
    ! grep -Eq 'tc\|[^ ]+ (add|change|replace|del)|ipt\|mark' "$MOCK_LOG"
}

test_start "恢复：字符串数字、转义昵称、嵌套对象、大小写 MAC 及多行黑名单"
restore_env
cat > "$rules" <<'JSON'
{
  "devices": {
    "AA:BB:CC:DD:EE:05": {
      "name": "home,\u007babc\u007d, \"mark_id\":88",
      "metadata": {"mark_id": 7, "other": [1, {"delay_ms":500}]},
      "mark_id":"5", "ip":"192.168.43.66",
      "down_mbps":"3.25", "up_mbps":"1.75",
      "delay_ms":"31", "jitter_ms":"2", "loss_pct":"1.25"
    }
  },
  "blacklist":[
     "AA:BB:CC:DD:EE:09",
     "aa:bb:cc:dd:ee:0a"
  ]
}
JSON
restore_call
if [ "$rc" = 0 ] && [ ! -f "$pending" ] && [ ! -f "$partial" ] &&
   [ "$(tail -n 1 "$HNC_DIR/restore.log")" = 'RESTORE_VERIFY=verified iface=wlan2 ifindex=5' ] &&
   grep -q 'ipt|mark 192.168.43.5 aa:bb:cc:dd:ee:05 5' "$MOCK_LOG" &&
   [ "$(grep -c '^ipt|blacklist_add .*aa:bb:cc:dd:ee:0' "$MOCK_LOG")" = 2 ] &&
   grep -qx 3250kbit "$HNC_DIR/tc-wlan2.rate" && grep -qx 1750kbit "$HNC_DIR/tc-ifb0.rate" &&
   grep -q 'delay 16ms 2ms .*loss 1.25%' "$HNC_DIR/tc-wlan2.leaf" &&
   grep -q 'delay 15ms 2ms .*loss 1.25%' "$HNC_DIR/tc-ifb0.leaf"; then test_pass
else test_fail "字段读取、双向恢复或黑名单不一致 rc=$rc"; fi
mock_teardown

test_start "恢复：显式关闭的历史数字以及禁用配置不应下发"
restore_env
echo "{\"devices\":{\"$mac\":{\"mark_id\":5,\"limit_enabled\":false,\"down_mbps\":9,\"delay_enabled\":false,\"jitter_ms\":30}}}" > "$rules"
restore_call
if [ "$rc" = 0 ] && [ ! -f "$pending" ] && restore_no_writes; then test_pass
else test_fail "重新启用了禁用设置"; fi
mock_teardown

test_start "恢复：离线限速预设只由上线同步器下发，保留配置与待办"
restore_env
echo "{\"devices\":{\"$mac\":{\"mark_id\":5,\"limit_enabled\":true,\"limit_pending_sync\":true,\"down_mbps\":9}}}" > "$rules"
cp "$rules" "$HNC_DIR/old"
restore_call
if [ "$rc" = 8 ] && [ ! -f "$pending" ] && grep -q 'pending_sync' "$partial" &&
    cmp -s "$rules" "$HNC_DIR/old" && restore_no_writes; then test_pass
else test_fail "预设被提前下发或状态丢失 rc=$rc"; fi
mock_teardown

for reason in bad_json duplicate mark range loss pending; do
    test_start "恢复：$reason 不得把非法输入当作零速率或命令参数"
    restore_env
    case "$reason" in
        bad_json) echo "{\"devices\":{\"$mac\":{\"mark_id\":5,\"down_mbps\":10}}" > "$rules" ;;
        duplicate) echo "{\"devices\":{\"$mac\":{\"mark_id\":5,\"down_mbps\":10},\"aa:bb:cc:00:00:06\":{\"mark_id\":5,\"down_mbps\":4}}}" > "$rules" ;;
        mark) echo "{\"devices\":{\"$mac\":{\"mark_id\":100,\"down_mbps\":10}}}" > "$rules" ;;
        range) echo "{\"devices\":{\"$mac\":{\"mark_id\":5,\"down_mbps\":-10,\"delay_ms\":40}}}" > "$rules" ;;
        loss) echo "{\"devices\":{\"$mac\":{\"mark_id\":5,\"loss_pct\":101,\"down_mbps\":4}}}" > "$rules" ;;
        pending) echo "{\"devices\":{\"$mac\":{\"mark_id\":5,\"down_mbps\":4,\"limit_pending_sync\":\"invalid\"}}}" > "$rules" ;;
    esac
    restore_call
    if [ "$rc" != 0 ] && [ "$rc" != 8 ] && [ -f "$pending" ] && restore_no_writes; then test_pass
    else test_fail "非法配置被执行或待恢复标记被吞 rc=$rc"; fi
    mock_teardown
done

for reason in disabled stale expired future different_iface duplicated; do
    test_start "恢复：$reason 不使用旧的设备地址，仅按 MAC 关联"
    restore_env
    echo "{\"devices\":{\"$mac\":{\"mark_id\":5,\"ip\":\"192.168.43.5\",\"down_mbps\":5}}}" > "$rules"
    case "$reason" in
        disabled) echo "{\"$mac\":{\"online\":false,\"ip\":\"192.168.43.5\"}}" > "$clients" ;;
        stale) echo '{"aa:bb:cc:dd:ee:06":{"ip":"192.168.43.5","online":true}}' > "$clients" ;;
        expired) echo "{\"$mac\":{\"last_seen\":1,\"ip\":\"192.168.43.5\"}}" > "$clients" ;;
        future) echo "{\"$mac\":{\"last_seen\":9999999999,\"ip\":\"192.168.43.5\"}}" > "$clients" ;;
        different_iface) echo "{\"$mac\":{\"iface\":\"wlan9\",\"ip\":\"192.168.43.5\"}}" > "$clients" ;;
        duplicated) echo "{\"$mac\":{\"ip\":\"192.168.43.5\"},\"aa:bb:cc:dd:ee:06\":{\"ip\":\"192.168.43.5\"}}" > "$clients" ;;
    esac
    restore_call
    if [ "$rc" = 0 ] && grep -q "ipt|mark - $mac 5" "$MOCK_LOG" &&
        ! grep -q '192.168.43.5' "$MOCK_LOG" && grep -qx 5000kbit "$HNC_DIR/tc-wlan2.rate"; then test_pass
    else test_fail "旧地址被沿用或 MAC 规则丢失 rc=$rc"; fi
    mock_teardown
done

for scenario in mark v6 blacklist; do
    test_start "恢复：$scenario 失败应保留待办，恢复后清除"
    restore_env
    echo "{\"devices\":{\"$mac\":{\"mark_id\":5,\"down_mbps\":5}},\"blacklist\":[\"aa:bb:cc:dd:ee:09\"]}" > "$rules"
    touch "$HNC_DIR/$scenario-fail"
    restore_call
    if [ "$rc" != 0 ] && [ "$rc" != 8 ] && [ -f "$pending" ] &&
        { [ "$scenario" != mark ] || ! grep -q 'class change dev wlan2' "$MOCK_LOG"; }; then
        rm -f "$HNC_DIR/$scenario-fail"
        restore_call
        if [ "$rc" = 0 ] && [ ! -f "$pending" ] && grep -qx 5000kbit "$HNC_DIR/tc-wlan2.rate"; then test_pass
        else test_fail "重试未完成 rc=$rc"; fi
    else test_fail "未正确报告错误或仍继续下发 rc=$rc"; fi
    mock_teardown
done

test_start "恢复：限速与弱网仅下行降级不形成失败循环，能力恢复再升回双向"
restore_env
tc_state_caps false none true true
echo "{\"devices\":{\"$mac\":{\"mark_id\":5,\"down_mbps\":10,\"up_mbps\":2,\"delay_ms\":31}}}" > "$rules"
restore_call
if [ "$rc" = 8 ] && [ ! -f "$pending" ] && [ -s "$partial" ] &&
    grep -q 'egress_only' "$partial" && grep -q 'down_only' "$partial" &&
    grep -q 'delay 31ms' "$HNC_DIR/tc-wlan2.leaf"; then
    tc_state_caps true ifb_htb true true
    restore_call
    if [ "$rc" = 0 ] && [ ! -e "$partial" ] && [ ! -e "$pending" ] &&
        grep -q 'delay 16ms' "$HNC_DIR/tc-wlan2.leaf" && grep -q 'delay 15ms' "$HNC_DIR/tc-ifb0.leaf" &&
        grep -qx 2000kbit "$HNC_DIR/tc-ifb0.rate"; then test_pass
    else test_fail "未能恢复双向 rc=$rc"; fi
else test_fail "降级未报告或形成待重试循环 rc=$rc"; fi
mock_teardown

test_start "恢复：弱网持有时不让预设 SQM 抢占，撤销弱网后再挂"
restore_env
echo "{\"devices\":{\"$mac\":{\"mark_id\":5,\"delay_ms\":20,\"sqm_enabled\":true}}}" > "$rules"
restore_call
if [ "$rc" = 0 ] && grep -q 'delay 10ms' "$HNC_DIR/tc-wlan2.leaf" && [ ! -f "$pending" ]; then
    echo "{\"devices\":{\"$mac\":{\"mark_id\":5,\"delay_enabled\":false,\"delay_ms\":20,\"sqm_enabled\":true}}}" > "$rules"
    restore_call
    if [ "$rc" = 0 ] && grep -Eq '^(cake|fq_codel|sfq|fq) ' "$HNC_DIR/tc-wlan2.leaf"; then test_pass
    else test_fail "撤销后未重新挂上低延迟队列 rc=$rc"; fi
else test_fail "已预设的 SQM 与弱网冲突 rc=$rc"; fi
mock_teardown

test_start "恢复：独立应用策略和弱网冲突时保留待办，无单侧安装"
restore_env
echo "{\"devices\":{\"$mac\":{\"mark_id\":5,\"app_qos\":true,\"delay_ms\":10}}}" > "$rules"
restore_call
if [ "$rc" != 0 ] && [ "$rc" != 8 ] && [ -f "$pending" ] && restore_no_writes; then test_pass
else test_fail "应用子树未被保护"; fi
mock_teardown

test_start "恢复：已知 IFB 可用但写入暂时失败，保留部分效果和重试要求"
restore_env
tc_state_caps true ifb_htb true true
echo "{\"devices\":{\"$mac\":{\"mark_id\":5,\"delay_ms\":31}}}" > "$rules"
echo 'netem limit 100' > "$HNC_DIR/tc-ifb0.leaf"
touch "$HNC_DIR/tc-ifb0.qdisc-reject"
restore_call
if [ "$rc" = 8 ] && [ -f "$pending" ] && grep -q 'egress_only' "$partial"; then
    rm -f "$HNC_DIR/tc-ifb0.qdisc-reject"
    restore_call
    if [ "$rc" = 0 ] && [ ! -f "$pending" ] && [ ! -e "$partial" ] && grep -q 'delay 15ms' "$HNC_DIR/tc-ifb0.leaf"; then test_pass
    else test_fail "重试未恢复双向 rc=$rc"; fi
else test_fail "暂时失败未留下重试信号 rc=$rc"; fi
mock_teardown

test_start "恢复：连续多台缺 HTB 仍恢复黑名单，不给无根接口发送动态重算通知"
restore_env
tc_state_caps false unsupported false false
echo 'qdisc noqueue 0: root' > "$HNC_DIR/tc-wlan2.root"
echo "{\"devices\":{
    \"$mac\":{\"mark_id\":5,\"down_mbps\":5},
    \"aa:bb:cc:dd:ee:06\":{\"mark_id\":6,\"down_mbps\":5},
    \"aa:bb:cc:dd:ee:07\":{\"mark_id\":7,\"delay_ms\":15}},
    \"blacklist\":[\"aa:bb:cc:dd:ee:09\"]}" > "$rules"
restore_call
if [ "$rc" = 8 ] && [ "$(grep -c 'unsupported' "$partial")" = 3 ] &&
    grep -q 'ipt|blacklist_add .*aa:bb:cc:dd:ee:09' "$MOCK_LOG" &&
    [ ! -f "$pending" ] && [ ! -f "$HNC_DIR/run/tc_restore_done" ] && restore_no_writes; then test_pass
else test_fail "错误中断循环或跳过了黑名单 rc=$rc"; fi
mock_teardown

test_start "恢复：运行记录写入失败不伪报成功、不跟随链接"
restore_env
echo '{}' > "$rules"
echo untouched > "$HNC_DIR/sensitive"
ln -s "$HNC_DIR/sensitive" "$HNC_DIR/run/tc_restore_done"
restore_call
if [ "$rc" != 0 ] && [ -f "$pending" ] && grep -qx untouched "$HNC_DIR/sensitive" && [ -L "$HNC_DIR/run/tc_restore_done" ]; then test_pass
else test_fail "错误写入完成通知或未保留待办 rc=$rc"; fi
mock_teardown

test_start "恢复：DHCP 换主后移除旧下行精确 IPv4 分类器"
restore_env
echo "{\"devices\":{\"$mac\":{\"mark_id\":5,\"ip\":\"192.168.43.5\",\"down_mbps\":8}}}" > "$rules"
restore_call
if [ "$rc" = 0 ] && grep -q 'match c0a82b05/ffffffff at 16' "$HNC_DIR/tc-wlan2.filters"; then
    echo '{"aa:bb:cc:dd:ee:06":{"ip":"192.168.43.5","online":true}}' > "$clients"
    restore_call
    if [ "$rc" = 0 ] && ! grep -q 'match c0a82b05/ffffffff' "$HNC_DIR/tc-wlan2.filters" &&
       grep -q 'filter del dev wlan2 parent 1: protocol ip pref .*handle .* u32' "$MOCK_LOG" &&
       grep -q 'fw .*classid 1:5' "$HNC_DIR/tc-wlan2.filters"; then test_pass
    else test_fail "地址换主后旧 u32 未移除或误删 fw rc=$rc"; fi
else test_fail "预置旧 u32 失败"; fi
mock_teardown

test_start "恢复：应用状态文件丢失时仍然识别内核子树"
restore_env
echo 'class htb 1:a015 parent 1:5 rate 1Mbit ceil 10Mbit' > "$HNC_DIR/tc-wlan2.classes"
echo "{\"devices\":{\"$mac\":{\"mark_id\":5,\"delay_ms\":80}}}" > "$rules"
restore_call
if [ "$rc" != 0 ] && [ "$rc" != 8 ] && [ -f "$pending" ] &&
    ! grep -Eq 'tc\|qdisc (del|add|replace).*parent 1:5' "$MOCK_LOG"; then test_pass
else test_fail "应用内核子树因记录丢失被改写 rc=$rc"; fi
mock_teardown

test_start "防火墙恢复：仅使用指定目录的规则和应用快照，排除失效目标和待上线设备"
restore_env
snap="$HNC_DIR/run/.iptables.Ae01ER"
mkdir -p "$snap"
echo 'invalid' > "$rules"
echo 'invalid' > "$clients"
cat > "$snap/rules.json" <<'SNAP'
{"devices":{
"AA:BB:CC:DD:EE:01":{"mark_id":1,"down_mbps":"10"},
"AA:BB:CC:DD:EE:02":{"mark_id":2,"delay_enabled":true,"loss_pct":"1.25"},
"AA:BB:CC:DD:EE:03":{"mark_id":3,"sqm_enabled":true},
"AA:BB:CC:DD:EE:04":{"mark_id":4,"app_qos":true},
"AA:BB:CC:DD:EE:05":{"mark_id":5},
"AA:BB:CC:DD:EE:06":{"mark_id":6,"limit_enabled":false,"down_mbps":2},
"AA:BB:CC:DD:EE:07":{"mark_id":7,"limit_pending_sync":true,"up_mbps":4},
"AA:BB:CC:DD:EE:08":{"mark_id":8,"delay_enabled":false,"delay_ms":200}},
"blacklist":["AA:BB:CC:DD:EE:09"]}
SNAP
echo "$mac douyin 2" > "$snap/app_limits.flat"
cp "$snap/rules.json" "$HNC_DIR/saved"
if sh "$HNC_DIR/bin/tc_restore_plan.sh" wlan2 --firewall "$snap" > "$HNC_DIR/result" &&
    grep -qx 'blacklist aa:bb:cc:dd:ee:09' "$HNC_DIR/result" &&
    [ "$(grep -c '^mark aa:bb:cc:dd:ee:0[1-5] [1-5]$' "$HNC_DIR/result")" = 5 ] &&
    [ "$(wc -l < "$HNC_DIR/result")" = 6 ] && cmp -s "$snap/rules.json" "$HNC_DIR/saved" &&
    restore_no_writes; then test_pass
else test_fail "规则归属或快照选择有误"; fi
mock_teardown

test_start "防火墙恢复：槽号冲突拒绝整个快照，不产生可被误消费的部分计划"
restore_env
echo "{\"devices\":{\"$mac\":{\"mark_id\":5,\"app_qos\":true},\"aa:bb:cc:dd:ee:06\":{\"mark_id\":5,\"down_mbps\":2}},\"blacklist\":[\"aa:bb:cc:dd:ee:09\"]}" > "$rules"
if ! sh "$HNC_DIR/bin/tc_restore_plan.sh" wlan2 --firewall > "$HNC_DIR/result" &&
    [ ! -s "$HNC_DIR/result" ] && restore_no_writes; then test_pass
else test_fail "复用 MARK 冲突未阻断"; fi
mock_teardown

test_start "恢复：仅上行 police 不能继续限制接手同一 IPv4 的另一设备"
restore_env
tc_state_caps false police
: > "$HNC_DIR/tc-wlan2.no-redirect"
: > "$HNC_DIR/tc-neigh6"
echo "{\"devices\":{\"$mac\":{\"mark_id\":5,\"limit_enabled\":true,\"up_mbps\":2}}}" > "$rules"
cp "$rules" "$rules.saved"
restore_call
if [ "$rc" = 0 ] && grep -q 'match c0a82b05/ffffffff at 12' "$HNC_DIR/tc-wlan2.ingress"; then
    echo '{"aa:bb:cc:dd:ee:06":{"ip":"192.168.43.5","iface":"wlan2","online":true}}' > "$clients"
    restore_call
    if [ "$rc" = 8 ] && ! grep -q 'police ' "$HNC_DIR/tc-wlan2.ingress" && cmp -s "$rules" "$rules.saved"; then
        echo "{\"$mac\":{\"ip\":\"192.168.43.9\",\"iface\":\"wlan2\",\"online\":true}}" > "$clients"
        restore_call
        if [ "$rc" = 0 ] && grep -q 'match c0a82b09/ffffffff at 12' "$HNC_DIR/tc-wlan2.ingress" &&
            ! grep -q 'match c0a82b05' "$HNC_DIR/tc-wlan2.ingress"; then test_pass
        else test_fail "重连后未指向新地址，rc=$rc"; fi
    else test_fail "换主后仍有限速或丢失用户配置，rc=$rc"; fi
else test_fail "预置仅上行 police 失败，rc=$rc"; fi
mock_teardown
