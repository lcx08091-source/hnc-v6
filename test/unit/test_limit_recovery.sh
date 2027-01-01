#!/system/bin/sh
# 真正执行限速事务、恢复和看门狗。tc 只在临时文件系统模拟，防火墙与无关服务为隔离替身。
. "$HNC_REPO_ROOT/test/fixtures/tc_env.sh"
lr_mac=aa:bb:cc:dd:ee:05
lr_env() {
    tc_state_env
    lr_file="$HNC_DIR/run/tc_limit_repair_5"
    lr_pending="$HNC_DIR/run/tc_restore_pending"
    lr_rules="$HNC_DIR/data/rules.json"
    lr_record
    echo '{"aa:bb:cc:dd:ee:05":{"ip":"192.168.43.5","iface":"wlan2","online":true}}' > "$HNC_DIR/data/devices.json"
    echo ACTIVE:wlan2 > "$HNC_DIR/run/hnc_state"
    for lr_dev in wlan2 ifb0; do
        rm -f "$HNC_DIR/tc-$lr_dev.rate" "$HNC_DIR/tc-$lr_dev.leaf" "$HNC_DIR/run/tc_class_owned_$lr_dev."*.5
        : > "$HNC_DIR/tc-$lr_dev.default"
    done
    for lr_stub in whitelist_sync.sh quic_block_sync.sh connblock_sync.sh encdns_sync.sh webui_guard.sh \
        hnc_tc_tuning.sh hnc_offload_guard.sh hnc_clsact_sync.sh v6_sync.sh; do
        echo 'exit 0' > "$HNC_DIR/bin/$lr_stub"
    done
    echo 'echo wlan2' > "$HNC_DIR/bin/device_detect.sh"
    cat > "$HNC_DIR/bin/iptables_manager.sh" <<'IPT'
echo "ipt|$*" >> "$MOCK_LOG"
case "$1" in
    mark) echo "$3 $4" > "$HNC_DIR/marked" ;;
    unmark) [ ! -f "$HNC_DIR/deny-unmark" ] || exit 1; rm -f "$HNC_DIR/marked" ;;
esac
IPT
    : > "$MOCK_LOG"
}
lr_record() {
    printf '{"devices":{"%s":{"mark_id":5%s}}}\n' "$lr_mac" "$1" > "$lr_rules"
}
lr_act() {
    lr_op=$1; shift
    lr_rc=0
    lr_out=$(sh "$HNC_DIR/bin/apply_device_rule.sh" "$lr_op" "$lr_mac" "$@" 2>&1) || lr_rc=$?
    [ "$lr_rc" = 0 ]
}
lr_store_failure() {
    echo 'echo "injected batch write failure"; exit 1' > "$HNC_DIR/bin/json_set_batch.sh"
}
lr_wd() {
    HNC_WATCHDOG_GO=1 sh "$HNC_DIR/bin/watchdog.sh" action full_restore recovery wlan2 5 > "$HNC_DIR/wd" 2>&1
}
lr_done() {
    [ ! -e "$lr_file" ] && [ ! -e "$lr_pending" ] && [ ! -d "$HNC_DIR/run/tc_action.lock" ]
}
lr_removed() {
    [ ! -s "$HNC_DIR/tc-wlan2.rate" ] && [ ! -s "$HNC_DIR/tc-ifb0.rate" ] &&
    [ ! -s "$HNC_DIR/tc-wlan2.filters" ] && [ ! -s "$HNC_DIR/tc-ifb0.filters" ] &&
    [ ! -f "$HNC_DIR/marked" ]
}
lr_rates() {
    [ "$(cat "$HNC_DIR/tc-wlan2.rate")" = "$1" ] && [ "$(cat "$HNC_DIR/tc-ifb0.rate")" = "$2" ]
}
lr_ticket() {
    echo "$lr_mac 5" > "$lr_file"
    : > "$lr_pending"
}

test_start "限速恢复：police 查询失败不可写成上行零，恢复后按原双向配置重放"
lr_env
tc_state_caps false police
echo "2408:8000::55 dev wlan2 lladdr $lr_mac REACHABLE" > "$HNC_DIR/tc-neigh6"
touch "$HNC_DIR/tc-wlan2.no-redirect"
lr_ing="$HNC_DIR/tc-wlan2.ingress"
if lr_act limit 10 2 && lr_done && grep -q 'pref 5305 ' "$lr_ing" &&
    cp "$lr_ing" "$lr_ing.saved" && cp "$lr_rules" "$lr_rules.saved" &&
    touch "$HNC_DIR/tc-neigh-denied" &&
    ! lr_act limit 11 3 && echo "$lr_out" | grep -q 'limit_repair_pending=1' &&
    cmp -s "$lr_rules" "$lr_rules.saved" && cmp -s "$lr_ing" "$lr_ing.saved" &&
    grep -qx 10000kbit "$HNC_DIR/tc-wlan2.rate" &&
    [ -f "$lr_pending" ] && [ -f "$lr_file" ] &&
    rm "$HNC_DIR/tc-neigh-denied" && lr_wd && lr_done &&
    grep -qx 10000kbit "$HNC_DIR/tc-wlan2.rate" &&
    grep -q 'pref 5305 ' "$lr_ing" && grep -q 'rate 2000kbit' "$lr_ing" &&
    cmp -s "$lr_rules" "$lr_rules.saved" &&
    lr_act limit 11 3 && lr_done && grep -qx 11000kbit "$HNC_DIR/tc-wlan2.rate" &&
    grep -q 'rate 3000kbit' "$lr_ing"; then test_pass
else test_fail "上行意图丢失，或未恢复已提交的双向限速 $lr_out"; fi
mock_teardown

test_start "限速恢复：首次保存失败就地清除未提交的双向队列与分类器"
lr_env
lr_store_failure
if ! lr_act limit 10 2 && echo "$lr_out" | grep -q 'limit_rollback=verified' &&
    lr_done && lr_removed && ! grep -q 'down_mbps' "$lr_rules"; then test_pass
else test_fail "临时限速未撤销，或补偿成功后仍请求全量重建 $lr_out"; fi
mock_teardown

test_start "限速恢复：已有 5/2 时改速或撤销都能回到旧值"
lr_env
if lr_act limit 5 2 && lr_done && lr_rates 5000kbit 2000kbit && lr_store_failure &&
    ! lr_act limit 10 0 && lr_done && lr_rates 5000kbit 2000kbit &&
    ! lr_act clear && lr_done && lr_rates 5000kbit 2000kbit &&
    [ "$(cat "$HNC_DIR/marked")" = "$lr_mac 5" ]; then test_pass
else test_fail "原有双向限速或防火墙标记缺失 $lr_out"; fi
mock_teardown

test_start "限速恢复：写失败且补偿遇阻，真实看门狗重放完成前不能消费待办"
lr_env
lr_store_failure
touch "$HNC_DIR/deny-unmark"
if ! lr_act limit 10 0 && echo "$lr_out" | grep -q 'limit_repair_pending=1' &&
    [ "$(cat "$lr_file")" = "$lr_mac 5" ] && [ -f "$lr_pending" ] &&
    ! lr_wd && [ -f "$lr_pending" ] && [ -f "$lr_file" ] &&
    rm -f "$HNC_DIR/deny-unmark" && lr_wd && lr_done && lr_removed; then test_pass
else test_fail "未确认防火墙清理就丢失待办，或无法恢复 $lr_out"; fi
mock_teardown

test_start "限速恢复：模拟 TC 已安装但批写前退出，不得仅凭队列重放成功报告清理完成"
lr_env
if tc_state_run set_limit wlan2 5 10 0 192.168.43.5 >/dev/null &&
    lr_ticket && lr_wd && lr_done && lr_removed &&
    grep -q 'RESTORE_VERIFY=verified' "$HNC_DIR/logs/watchdog.log"; then test_pass
else test_fail "首次设置超时后的设备限速仍在或待办未清"; fi
mock_teardown

test_start "限速恢复：保留弱网、SQM、应用队列和 MARK，仅复位设备速率"
lr_env
lr_store_failure
lr_ok=1
for lr_secondary in '"delay_enabled":true,"delay_ms":20' '"sqm_enabled":true' '"app_qos":true' app; do
    if [ "$lr_secondary" = app ]; then
        lr_record
        echo "$lr_mac app 1" > "$HNC_DIR/data/app_limits.flat"
    else
        lr_record ",$lr_secondary"
    fi
    echo 5 > "$HNC_DIR/run/tc_class_owned_wlan2.5.5"
    echo 5 > "$HNC_DIR/run/tc_class_owned_ifb0.6.5"
    for lr_dev in wlan2 ifb0; do
        echo 1000mbit > "$HNC_DIR/tc-$lr_dev.rate"
        case "$lr_secondary" in
            *delay*) echo 'netem delay 10ms limit 100' ;;
            *sqm*) echo 'cake bandwidth unlimited' ;;
            *) echo 'fq_codel limit 10240p' ;;
        esac > "$HNC_DIR/tc-$lr_dev.leaf"
    done
    lr_leaf=$(cat "$HNC_DIR/tc-wlan2.leaf")
    : > "$MOCK_LOG"
    if ! lr_act limit 8 1 && lr_done && lr_rates 1000mbit 1000mbit &&
        [ -f "$HNC_DIR/marked" ] && ! grep -Eq 'ipt\|unmark|tc\|class del ' "$MOCK_LOG" &&
        [ "$(cat "$HNC_DIR/tc-wlan2.leaf")" = "$lr_leaf" ] &&
        [ "$(cat "$HNC_DIR/tc-ifb0.leaf")" = "$lr_leaf" ]; then :
    else echo "$lr_secondary $lr_out"; lr_ok=0; fi
done
if [ "$lr_ok" = 1 ]; then test_pass; else test_fail "共享策略被撤销或错误地保持临时限速"; fi
mock_teardown

test_start "限速恢复：批写假 ACK 不可继续报成功，原值读回后才可退还"
lr_env
echo 'exit 0' > "$HNC_DIR/bin/json_set_batch.sh"
if ! lr_act limit 10 2 && echo "$lr_out" | grep -q 'limit_rollback=verified' &&
    lr_done && lr_removed && ! grep -q down_mbps "$lr_rules"; then test_pass
else test_fail "未保存的规则仍然生效 $lr_out"; fi
mock_teardown

test_start "限速恢复：原子替换后命令报错，保留最新双向设置并与已回滚区分"
lr_env
# json_set_batch 末尾可能 exec 或显式 exit，因此必须使用外层进程注入 ACK 丢失。
mv "$HNC_DIR/bin/json_set_batch.sh" "$HNC_DIR/bin/json_set_batch.real"
printf '%s\n' 'sh "$HNC_DIR/bin/json_set_batch.real" "$@"' 'exit 1' > "$HNC_DIR/bin/json_set_batch.sh"
if ! lr_act limit 6 1 && echo "$lr_out" | grep -q 'limit_reconciled=verified' &&
    lr_done && lr_rates 6000kbit 1000kbit && [ -f "$HNC_DIR/marked" ]; then test_pass
else test_fail "已持久化的新意图遭错误覆盖 $lr_out"; fi
mock_teardown

test_start "限速恢复：显式禁用与上线待同步的正目标均不可被当作当前限速重放"
lr_env
lr_ok=1
for lr_cfg in '"limit_enabled":false' '"limit_enabled":true,"limit_pending_sync":true'; do
    lr_record ",\"down_mbps\":9,\"up_mbps\":2,$lr_cfg"
    tc_state_run set_limit wlan2 5 4 1 192.168.43.5 >/dev/null || lr_ok=0
    lr_ticket
    lr_rc=0; tc_state_run restore wlan2 > "$HNC_DIR/status" || lr_rc=$?
    case "$lr_cfg:$lr_rc" in *false:0|*true:8) ;; *) lr_ok=0 ;; esac
    lr_done && lr_removed && grep -q '"down_mbps":9' "$lr_rules" || lr_ok=0
done
if [ "$lr_ok" = 1 ]; then test_pass; else test_fail "禁用目标复活或离线意图丢失"; fi
mock_teardown

test_start "限速恢复：新 MAC 只预约槽号时不得凭旧记录清理或报告完成"
lr_env
lr_ticket
echo '{"devices":{"aa:bb:cc:dd:ee:09":{"mark_id":5}}}' > "$lr_rules"
echo 7Mbit > "$HNC_DIR/tc-wlan2.rate"
echo 5 > "$HNC_DIR/run/tc_class_owned_wlan2.5.5"
if ! tc_state_run repair_limit wlan2 5 "$lr_mac" >/dev/null &&
    [ -f "$lr_file" ] && ! tc_state_run restore wlan2 >/dev/null && [ -f "$lr_file" ] && [ -f "$lr_pending" ] &&
    [ "$(cat "$HNC_DIR/tc-wlan2.rate")" = 7Mbit ] && ! grep -Eq 'ipt\|unmark|tc\|class del ' "$MOCK_LOG"; then test_pass
else test_fail "抢占槽未安全处理"; fi
mock_teardown

test_start "限速恢复：无主体、重复槽、损坏记录或外部叶子时保守失败且保留标记"
lr_env
lr_ok=1
for lr_bad in absent duplicate corrupt foreign; do
    lr_record
    lr_ticket
    echo 7Mbit > "$HNC_DIR/tc-wlan2.rate"
    echo 5 > "$HNC_DIR/run/tc_class_owned_wlan2.5.5"
    case "$lr_bad" in
        absent) echo '{"devices":{}}' > "$lr_rules" ;;
        duplicate) echo '{"devices":{"aa:bb:cc:dd:ee:09":{"mark_id":5},"aa:bb:cc:dd:ee:05":{"mark_id":5}}}' > "$lr_rules" ;;
        corrupt) echo extra >> "$lr_file" ;;
        foreign) echo 1234 > "$HNC_DIR/tc-wlan2.handle";echo 'fq_codel limit 10240p' > "$HNC_DIR/tc-wlan2.leaf" ;;
    esac
    : > "$MOCK_LOG"
    if ! tc_state_run restore wlan2 >/dev/null && [ -f "$lr_file" ] && [ -f "$lr_pending" ] &&
        [ "$(cat "$HNC_DIR/tc-wlan2.rate")" = 7Mbit ] &&
        ! grep -Eq 'ipt\|unmark|tc\|class (change|del)' "$MOCK_LOG"; then :
    else echo "$lr_bad";lr_ok=0; fi
done
if [ "$lr_ok" = 1 ]; then test_pass; else test_fail "缺少真实归属仍写入队列或已确认恢复"; fi
mock_teardown

lr_second() {
    mkdir -p "$HNC_SYS_NET/wlan3"
    echo 11 > "$HNC_SYS_NET/wlan3/ifindex"
    echo 11 > "$HNC_DIR/run/tc_ifindex_wlan3"
    echo 5 > "$HNC_DIR/run/tc_class_owned_wlan3.11.5"
    echo wlan3 > "$HNC_DIR/run/tc_root_owned_wlan3"
    echo 10Mbit > "$HNC_DIR/tc-wlan3.rate"
    echo 'fq_codel limit 10240p' > "$HNC_DIR/tc-wlan3.leaf"
    touch "$HNC_DIR/tc-wlan3.default"
}

test_start "限速恢复：本轮出口不代表其它在用下游，确认所有同代设备类才完成"
lr_env
lr_ticket
lr_second
touch "$HNC_DIR/tc-wlan3.class-ignore"
if ! tc_state_run restore wlan2 >/dev/null &&
    [ -f "$lr_file" ] && [ -f "$lr_pending" ] &&
    rm "$HNC_DIR/tc-wlan3.class-ignore" && tc_state_run restore wlan2 >/dev/null &&
    lr_done && lr_removed && [ ! -s "$HNC_DIR/tc-wlan3.rate" ] && [ ! -s "$HNC_DIR/tc-wlan3.leaf" ]; then test_pass
else test_fail "另一出口的旧限速未能完整核验"; fi
mock_teardown

test_start "限速恢复：另一出口已有旧版限速时恢复到旧值，ifindex 换代不得碰新类"
lr_env
lr_ticket
lr_second
lr_record ',"down_mbps":3.5'
if tc_state_run restore wlan2 >/dev/null && lr_done &&
    [ "$(cat "$HNC_DIR/tc-wlan3.rate")" = 3500kbit ] &&
    lr_record && lr_ticket && echo 12 > "$HNC_SYS_NET/wlan3/ifindex" &&
    echo 9Mbit > "$HNC_DIR/tc-wlan3.rate" && tc_state_run restore wlan2 >/dev/null &&
    lr_done && [ "$(cat "$HNC_DIR/tc-wlan3.rate")" = 9Mbit ]; then test_pass
else test_fail "恢复值或接口代次错误"; fi
mock_teardown

test_start "限速恢复：普通提交/撤销覆盖已登记的第二下游，不重建根"
lr_env
lr_second
if lr_act limit 4.5 0 && [ "$lr_out" = "ok limit_verified=1 limit_mid=5 limit_apply_mode=full limit_iface=wlan2 limit_ifindex=5 limit_ifb=6" ] && lr_done &&
    [ "$(cat "$HNC_DIR/tc-wlan3.rate")" = 4500kbit ] &&
    ! echo "$lr_out" | grep -q 'app_limits_pending' &&
    [ ! -e "$HNC_DIR/run/app_limit.dirty" ] &&
    lr_act clear && [ "$lr_out" = "ok limit_verified=1 limit_mid=5" ] &&
    lr_done && lr_removed && [ ! -f "$HNC_DIR/tc-wlan3.rate" ] &&
    ! grep -Eq 'tc\|qdisc (del|replace) .* root' "$MOCK_LOG"; then test_pass
else test_fail "普通提交/撤销未覆盖关联出口或错误安排了空应用刷新 $lr_out"; fi
mock_teardown

test_start "限速恢复：旧槽没有当前设备时不得分给新设备"
lr_env
lr_ticket
echo '{"devices":{}}' > "$lr_rules"
# 尾字节 04 原来首选 5，跳过后应分配 6。
echo '{"aa:bb:cc:dd:ee:04":{"ip":"192.168.43.4","iface":"wlan2","online":true}}' > "$HNC_DIR/data/devices.json"
lr_alloc=$(sh "$HNC_DIR/bin/apply_device_rule.sh" alloc_mid aa:bb:cc:dd:ee:04)
if [ "$lr_alloc" = 6 ] && [ "$(cat "$lr_file")" = "$lr_mac 5" ]; then test_pass
else test_fail "待核验槽被分配给了无关设备 $lr_alloc"; fi
mock_teardown

test_start "限速恢复：应用状态文件丢失时保留真实设备子类，仅返回子树待同步"
lr_env
lr_record ',"limit_enabled":true,"down_mbps":3'
echo 3Mbit > "$HNC_DIR/tc-wlan2.rate"
echo 5 > "$HNC_DIR/run/tc_class_owned_wlan2.5.5"
echo 'class htb 1:a015 parent 1:5 rate 1Mbit ceil 3Mbit' > "$HNC_DIR/tc-wlan2.classes"
echo "$lr_mac 5" > "$HNC_DIR/marked"
if lr_act clear && lr_done && echo "$lr_out" | grep -q 'app_limits_pending=1' &&
    [ -f "$HNC_DIR/run/app_limit.dirty" ] && [ -f "$HNC_DIR/marked" ] &&
    [ "$(cat "$HNC_DIR/tc-wlan2.rate")" = 1000mbit ] &&
    ! grep -Eq 'ipt\|unmark|tc\|(class|qdisc|filter) del ' "$MOCK_LOG"; then test_pass
else test_fail "已有应用子类被删除或错误报成全部完成 $lr_out"; fi
mock_teardown

test_start "限速恢复：应用唤醒失败不伪造待同步，恢复后需要真实通知"
lr_env
echo "$lr_mac app 1" > "$HNC_DIR/data/app_limits.flat"
echo unrelated > "$HNC_DIR/unrelated"
ln -s "$HNC_DIR/unrelated" "$HNC_DIR/run/app_limit.dirty"
if ! lr_act limit 5 0 && echo "$lr_out" | grep -q app_limits_notify=failed &&
    [ -f "$lr_file" ] && [ -f "$lr_pending" ] && [ "$(cat "$HNC_DIR/unrelated")" = unrelated ] &&
    rm "$HNC_DIR/run/app_limit.dirty" && tc_state_run restore wlan2 >/dev/null && lr_done &&
    [ -f "$HNC_DIR/run/app_limit.dirty" ] && [ "$(cat "$HNC_DIR/tc-wlan2.rate")" = 5000kbit ]; then test_pass
else test_fail "应用依赖通知错误被吞掉 $lr_out"; fi
mock_teardown

test_start "限速恢复：相同内容的新记录不能由旧事务代为确认"
lr_env
cat > "$HNC_DIR/bin/json_set_batch.sh" <<'BATCH'
p="$HNC_DIR/run/tc_limit_repair_5"
cp "$p" "$p.next" && mv "$p.next" "$p"
exit 1
BATCH
if ! lr_act limit 10 0 && [ -f "$lr_file" ] && [ -f "$lr_pending" ] &&
    [ "$(cat "$lr_file")" = "$lr_mac 5" ] && ! grep -q 'ipt|unmark' "$MOCK_LOG" &&
    tc_state_run restore wlan2 > /dev/null && lr_done && lr_removed; then test_pass
else test_fail "错误消费已换代的恢复记录 $lr_out"; fi
mock_teardown

test_start "限速恢复：换接口代次时旧命令不得向新口回写或消费记录"
lr_env
cat > "$HNC_DIR/bin/json_set_batch.sh" <<'BATCH'
echo 87 > "$HNC_SYS_NET/wlan2/ifindex"
echo 2Mbit > "$HNC_DIR/tc-wlan2.rate"
exit 1
BATCH
if ! lr_act limit 10 0 && [ -f "$lr_file" ] && [ -f "$lr_pending" ] &&
    [ "$(cat "$HNC_DIR/tc-wlan2.rate")" = 2Mbit ] && ! grep -q 'ipt|unmark' "$MOCK_LOG"; then test_pass
else test_fail "接口换代后继续旧事务 $lr_out"; fi
mock_teardown

test_start "限速恢复：上行能力缺失时保留真实下行并标明降级，不能把全量重建当作升回双向"
lr_env
tc_state_caps false none true true
if lr_act limit 6 1 && lr_done && [ "$lr_out" = "ok partial_tc_fail=uplink limit_verified=1 limit_mid=5 limit_apply_mode=down_only limit_iface=wlan2 limit_ifindex=5 limit_ifb=6" ] &&
    [ "$(cat "$HNC_DIR/tc-wlan2.rate")" = 6000kbit ] && [ ! -e "$HNC_DIR/tc-ifb0.rate" ] &&
    [ "$(sh "$HNC_DIR/bin/hnc_json" get-device "$lr_rules" "$lr_mac" limit_target_up_mbps)" = 1 ]; then
    lr_ticket
    lr_rc=0; tc_state_run restore wlan2 > /dev/null || lr_rc=$?
    if [ "$lr_rc" = 8 ] && lr_done && grep -q 'down_only' "$HNC_DIR/run/tc_restore_partial" &&
        ! lr_act limit 0 3 && echo "$lr_out" | grep -q 'limit_rollback=verified' &&
        lr_done && [ "$(cat "$HNC_DIR/tc-wlan2.rate")" = 6000kbit ] &&
        lr_act clear && lr_done && lr_removed; then test_pass
    else test_fail "双向降级回放、单上行拒绝或撤销状态异常 $lr_out"; fi
else test_fail "上行不支持时未明确保留下行及目标 $lr_out"; fi
mock_teardown

test_start "限速恢复：回滚子进程回执冲突即使已删票据也须再次核验"
lr_env
lr_store_failure
mv "$HNC_DIR/bin/tc_manager.sh" "$HNC_DIR/bin/tc_manager.real"
cat > "$HNC_DIR/bin/tc_manager.sh" <<'TC'
if [ "$1" = repair_limit ]; then echo LIMIT_ROLLBACK=failed; fi
exec sh "$HNC_DIR/bin/tc_manager.real" "$@"
TC
if ! lr_act limit 4 1 && echo "$lr_out" | grep -q limit_repair_pending=1 &&
    [ -f "$lr_file" ] && [ -f "$lr_pending" ] &&
    tc_state_run restore wlan2 > /dev/null && lr_done && lr_removed; then test_pass
else test_fail "矛盾回执擦除了未核实的待办 $lr_out"; fi
mock_teardown

test_start "限速恢复：离线、无有效编号和仅预设时只返回已分配的有效槽号"
lr_env
echo '{"devices":{}}' > "$lr_rules"
echo 'exit 0' > "$HNC_DIR/bin/device_detect.sh"
if lr_act clear && [ "$lr_out" = "ok" ] &&
    lr_act limit 1.5 2 && [ "$lr_out" = "ok limit_pending_sync=1 limit_mid=6" ] &&
    [ "$(sh "$HNC_DIR/bin/hnc_json" get-device "$lr_rules" "$lr_mac" mark_id)" = 6 ] &&
    lr_act clear && [ "$lr_out" = "ok limit_mid=6" ] &&
    ! grep -Eq '^tc\||^ipt\|' "$MOCK_LOG"; then test_pass
else test_fail "离线回执缺少对应槽位或冒充已核验 $lr_out"; fi
mock_teardown

test_start "限速恢复：新主确有新规则时各口都须确认其新值"
lr_env
lr_ticket
lr_second
echo '{"devices":{"aa:bb:cc:dd:ee:09":{"mark_id":5,"down_mbps":4.5}}}' > "$lr_rules"
echo '{"aa:bb:cc:dd:ee:09":{"ip":"192.168.43.9","iface":"wlan2","online":true}}' > "$HNC_DIR/data/devices.json"
if tc_state_run restore wlan2 > /dev/null && lr_done &&
    [ "$(cat "$HNC_DIR/tc-wlan2.rate")" = 4500kbit ] && [ "$(cat "$HNC_DIR/tc-wlan3.rate")" = 4500kbit ] &&
    ! grep -q "ipt|unmark.*$lr_mac" "$MOCK_LOG"; then test_pass
else test_fail "旧票据覆盖不了新主的其它下游，也不能按旧 MAC 移除"; fi
mock_teardown

test_start "限速恢复：批写时切换主热点，原口同代仍在也不能报成功"
lr_env
mv "$HNC_DIR/bin/json_set_batch.sh" "$HNC_DIR/bin/json_set_orig.sh"
cat > "$HNC_DIR/bin/json_set_batch.sh" <<'BATCH'
mkdir -p "$HNC_SYS_NET/wlan3"
echo 11 > "$HNC_SYS_NET/wlan3/ifindex"
echo ACTIVE:wlan3 > "$HNC_DIR/run/hnc_state"
echo '{"aa:bb:cc:dd:ee:05":{"ip":"192.168.43.5","iface":"wlan3","online":true}}' > "$HNC_DIR/data/devices.json"
exec sh "$HNC_DIR/bin/json_set_orig.sh" "$@"
BATCH
if ! lr_act limit 4.5 0 && [ -f "$lr_file" ] && [ -f "$lr_pending" ] &&
    ! grep -q 'ipt|unmark' "$MOCK_LOG" && [ "$(grep -c 'ipt|mark ' "$MOCK_LOG")" = 1 ]; then test_pass
else test_fail "对非活动口确认成功或按旧口补偿 $lr_out"; fi
mock_teardown

test_start "限速恢复：前一无主体记录不妨碍独立设备恢复，最终仍报未完成"
lr_env
lr_ticket
echo 'aa:bb:cc:dd:ee:01 1' > "$HNC_DIR/run/tc_limit_repair_1"
if tc_state_run set_limit wlan2 5 10 0 192.168.43.5 >/dev/null &&
    ! tc_state_run restore wlan2 >/dev/null && [ -f "$lr_pending" ] &&
    [ -f "$HNC_DIR/run/tc_limit_repair_1" ] && [ ! -f "$lr_file" ] && lr_removed; then test_pass
else test_fail "前一条无主记录导致后续正常设备未能恢复"; fi
mock_teardown

test_start "限速恢复：首次修改时其它下游拒绝改速、撤销，标记必须留到下次核验"
lr_env
lr_second
touch "$HNC_DIR/tc-wlan3.class-ignore"
if ! lr_act limit 20 5 && [ -f "$lr_file" ] && [ -f "$lr_pending" ] &&
    [ "$(cat "$HNC_DIR/tc-wlan3.rate")" = 10Mbit ] &&
    rm "$HNC_DIR/tc-wlan3.class-ignore" && tc_state_run restore wlan2 >/dev/null &&
    lr_done && lr_removed && [ ! -f "$HNC_DIR/tc-wlan3.rate" ]; then test_pass
else test_fail "首次动作绕过已有下游的读回 $lr_out"; fi
mock_teardown

# 旧的重放请求已经开始时，新写入者可能再次请求恢复。
lr_race() {
    cat > "$HNC_DIR/bin/v6_sync.sh" <<'HOOK'
[ "$1" = sync ] || exit 0
f="$HNC_DIR/run/tc_restore_pending"
[ -f "$f.working" ] || exit 14
echo limit > "$HNC_DIR/run/.new"
mv "$HNC_DIR/run/.new" "$f" || exit 14
stat -c '%d:%i' "$f" > "$HNC_DIR/new-ino"
HOOK
}

for lr_initial in pending missing working both; do
    test_start "恢复通知：新请求在重放中抵达，保留新 inode（初态 $lr_initial）"
    lr_env
    lr_record ',"limit_enabled":true,"down_mbps":4.5'
    case "$lr_initial" in both|working) echo old > "$lr_pending.working" ;; esac
    case "$lr_initial" in both|pending) echo old > "$lr_pending" ;; esac
    lr_race
    lr_rc=0; tc_state_run restore wlan2 > "$HNC_DIR/reply" || lr_rc=$?
    if [ "$lr_rc" = 8 ] && [ ! -e "$lr_pending.working" ] &&
        [ "$(stat -c '%d:%i' "$lr_pending")" = "$(cat "$HNC_DIR/new-ino")" ] &&
        [ "$(cat "$lr_pending")" = limit ] &&
        grep -Fxq 'RESTORE_PENDING=new_request' "$HNC_DIR/reply" &&
        ! grep -q 'RESTORE_VERIFY=verified' "$HNC_DIR/reply" &&
        echo 'exit 0' > "$HNC_DIR/bin/v6_sync.sh" &&
        tc_state_run restore wlan2 > "$HNC_DIR/retry" && lr_done &&
        [ ! -e "$lr_pending.working" ] && grep -q 'RESTORE_VERIFY=verified' "$HNC_DIR/retry"; then test_pass
    else test_fail "旧重放错误消费新请求/未能确认本轮结果 rc=$lr_rc"; fi
    mock_teardown
done

test_start "恢复通知：中断后仅剩 .working 时从看门狗重入，成功前仍保留新请求"
lr_env
lr_record ',"limit_enabled":true,"down_mbps":5'
echo old > "$lr_pending.working"
lr_race
lr_rc=0; lr_wd || lr_rc=$?
if [ "$lr_rc" = 8 ] && [ "$(cat "$lr_pending")" = limit ] &&
    [ ! -e "$lr_pending.working" ] && [ ! -e "$HNC_DIR/run/watchdog_restore_pending" ] &&
    [ "$(cat "$HNC_DIR/tc-wlan2.rate")" = 5000kbit ] &&
    echo 'exit 0' > "$HNC_DIR/bin/v6_sync.sh" && lr_wd && lr_done && [ ! -e "$lr_pending.working" ]; then test_pass
else test_fail "看门狗漏收遗留通知或二次移除新请求 rc=$lr_rc"; fi
mock_teardown

test_start "恢复通知：领取后被替换的 .working 与异常链接不能删除"
lr_env
lr_record ',"limit_enabled":true,"down_mbps":5'
echo untouched > "$HNC_DIR/target"
ln -s "$HNC_DIR/target" "$lr_pending.working"
if ! tc_state_run restore wlan2 > /dev/null && [ -L "$lr_pending.working" ] &&
    [ "$(cat "$HNC_DIR/target")" = untouched ]; then
    rm "$lr_pending.working"
    cat > "$HNC_DIR/bin/v6_sync.sh" <<'HOOK'
if [ "$1" = sync ]; then
    echo replaced > "$HNC_DIR/run/.new"
    mv "$HNC_DIR/run/.new" "$HNC_DIR/run/tc_restore_pending.working"
fi
HOOK
    if ! tc_state_run restore wlan2 > /dev/null && [ -f "$lr_pending" ] &&
        [ "$(cat "$lr_pending.working")" = replaced ]; then test_pass
    else test_fail "失去领取凭证后误删工作记录"; fi
else test_fail "危险工作路径未被拒绝"; fi
mock_teardown

for lr_mode in compat precise; do
    test_start "限速校准：$lr_mode 优先采用顶层数字比例，清空旧缓存后重放不改变上下行"
    lr_env
    printf '{"devices":{"%s":{"mark_id":5,"tc_qos_scale":"95"}},"tc_qos_mode":"%s","tc_qos_scale":75}\n' \
        "$lr_mac" "$lr_mode" > "$lr_rules"
    echo 'root_htb wlan2 5' > "$HNC_DIR/run/tc_qos_fallback"
    echo 65 > "$HNC_DIR/run/tc_qos_scale"
    if [ "$lr_mode" = compat ]; then echo precise; else echo compat; fi > "$HNC_DIR/run/tc_qos_mode"
    if lr_act limit 10 2 && lr_done && lr_rates 7500kbit 2000kbit &&
        tc_state_run calc_class_args 10 down | grep -q "scale=75 root_fallback=true qos_mode=$lr_mode" &&
        rm "$HNC_DIR/run/tc_qos_scale" "$HNC_DIR/run/tc_qos_mode" && lr_ticket &&
        tc_state_run restore wlan2 > "$HNC_DIR/reply" && lr_done && lr_rates 7500kbit 2000kbit &&
        grep -q 'RESTORE_VERIFY=verified' "$HNC_DIR/reply"; then test_pass
    else test_fail "持久化数字比例被运行缓存/嵌套字段覆盖，或恢复后改变了实际速率"; fi
    mock_teardown
done

test_start "限速校准：旧格式比例和 root_htb 仅匹配同代接口，旧缓存按字段回退"
lr_env
printf '{"devices":{"%s":{"mark_id":5}},"tc_qos_mode":"STRICT","tc_qos_scale":"75%%"}\n' "$lr_mac" > "$lr_rules"
echo root_htb > "$HNC_DIR/run/tc_qos_fallback"
echo 80 > "$HNC_DIR/run/tc_qos_scale"
if lr_act limit 10 2 && lr_done && lr_rates 7500kbit 2000kbit &&
    echo 'root_htb wlan2 8' > "$HNC_DIR/run/tc_qos_fallback" &&
    lr_act limit 10 2 && lr_done && lr_rates 10000kbit 2000kbit &&
    echo 'root_htb wlan2 5' > "$HNC_DIR/run/tc_qos_fallback" &&
    echo '{"tc_qos_mode":"strict","nested":{"tc_qos_scale":90}}' > "$lr_rules" &&
    tc_state_run calc_class_args 10 down | grep -q 'rate=8000kbit .*scale=80 root_fallback=true qos_mode=precise' &&
    rm "$HNC_DIR/run/tc_qos_scale" &&
    tc_state_run calc_class_args 10 down | grep -q 'rate=8500kbit .*scale=85 root_fallback=true qos_mode=precise'; then test_pass
else test_fail "旧规则或接口换代未按已保存策略生效"; fi
mock_teardown

test_start "限速校准：以六位 Mbps 作为舍入依据，半位进位、半位以下舍去、正值最低 1kbit"
lr_env
printf '{"devices":{"%s":{"mark_id":5}},"tc_qos_mode":"precise"}\n' "$lr_mac" > "$lr_rules"
echo 'root_htb wlan2 5' > "$HNC_DIR/run/tc_qos_fallback"
if lr_act limit 0.590 2 && lr_done && lr_rates 502kbit 2000kbit &&
    tc_state_run calc_class_args 0.589999 down | grep -q 'effective_mbps=0.501499 rate=501kbit ceil=501kbit ' &&
    tc_state_run calc_class_args 0.9995 up | grep -q 'effective_mbps=0.999500 rate=1000kbit ceil=1000kbit ' &&
    tc_state_run calc_class_args 0.0001 down | grep -q 'rate=1kbit ceil=1kbit '; then test_pass
else test_fail "kbit 舍入不一致"; fi
mock_teardown

test_start "限速校准：有效配置读取失败不能悄悄使用缓存、写入错误比例并返回成功"
lr_env
printf '{"devices":{"%s":{"mark_id":5}},"tc_qos_scale":75}\n' "$lr_mac" > "$lr_rules"
echo 'root_htb wlan2 5' > "$HNC_DIR/run/tc_qos_fallback"
echo 65 > "$HNC_DIR/run/tc_qos_scale"
echo 'exit 1' > "$HNC_DIR/bin/tc_restore_plan.sh"
if ! tc_state_run calc_class_args 10 down >/dev/null &&
    ! tc_state_run set_limit wlan2 5 10 2 192.168.43.5 > "$HNC_DIR/reply" &&
    ! grep -q 'LIMIT_VERIFY=verified' "$HNC_DIR/reply" && lr_done && lr_removed; then test_pass
else test_fail "无法读取有效校准时错误下发或留下单向变更"; fi
mock_teardown

test_start "应用归属：六份元数据为管道时，撤销、调速和直接删除均须在改内核前拒绝"
lr_env
unsafe_test() {
    lr_act limit 10 2 && lr_done && lr_rates 10000kbit 2000kbit || return 1
    : > "$MOCK_LOG"
    for f in run/app_limits.devs run/app_qos.state run/app_qos.pending run/app_limits.tree data/app_limits.json data/app_limits.flat; do
        path="$HNC_DIR/$f"
        rm -f "$path" && mkfifo "$path" || return 1
        for cmd in "clear $lr_mac" "limit $lr_mac 7 1"; do
            rc=0
            timeout 8 sh "$HNC_DIR/bin/apply_device_rule.sh" $cmd > "$HNC_DIR/out" 2>&1 || rc=$?
            [ "$rc" = 1 ] && grep -q 'unsafe application ownership state' "$HNC_DIR/out" && lr_done || return 1
        done
        rc=0
        timeout 8 sh "$HNC_DIR/bin/tc_manager.sh" remove wlan2 5 > "$HNC_DIR/out" 2>&1 || rc=$?
        [ "$rc" = 14 ] && [ -p "$path" ] && lr_done && lr_rates 10000kbit 2000kbit || return 1
        rm -f "$path" || return 1
    done
    ! grep -Eq 'tc\|class (del|change)|ipt\|unmark' "$MOCK_LOG"
}
if unsafe_test; then test_pass
else test_fail "异常状态文件导致阻塞或误改队列 $f"; fi
mock_teardown

for lr_source in json_only pending tree_app tree_def retired; do
    test_start "应用归属：$lr_source 条件下撤销整机限速不丢在用应用，空 DEV 可回收"
    lr_env
    case "$lr_source" in
        json_only) echo '{"items":[{"mac":"AA:BB:CC:DD:EE:05","app_id":"game","down_mbps":2}]}' > "$HNC_DIR/data/app_limits.json" ;;
        pending) echo 'wlan2 5' > "$HNC_DIR/run/app_qos.pending" ;;
        tree_app) echo 'APP wlan2 1:5 1:9001' > "$HNC_DIR/run/app_limits.tree" ;;
        tree_def) echo 'DEF wlan2 1:5 1:9e05' > "$HNC_DIR/run/app_limits.tree" ;;
        retired) echo 'DEV wlan2 5 5 192.168.43.5' > "$HNC_DIR/run/app_limits.tree" ;;
    esac
    if lr_act limit 10 2 && lr_done && lr_rates 10000kbit 2000kbit &&
        rm -f "$HNC_DIR/run/app_limit.dirty" && lr_act clear && lr_done; then
        if [ "$lr_source" = retired ]; then
            if lr_removed && ! echo "$lr_out" | grep -q 'app_limits_pending'; then test_pass
            else test_fail "空 DEV 行不应保留活动"; fi
        elif lr_rates 1000mbit 1000mbit && [ -f "$HNC_DIR/marked" ] &&
            [ -f "$HNC_DIR/run/app_limit.dirty" ] && echo "$lr_out" | grep -q 'app_limits_pending=1' &&
            ! grep -Eq 'tc\|class del .*classid 1:5|ipt\|unmark' "$MOCK_LOG"; then test_pass
        else test_fail "丢失共享父类、MARK 或下游通知 $lr_out"; fi
    else test_fail "调速或撤销失败 $lr_out"; fi
    mock_teardown
done

test_start "限速恢复：上传写后短暂不可读，真实事务保留 5/2 和双向配置"
lr_env
echo off > "$HNC_DIR/run/tc_leaf_aqm"
lr_fault_prepare() {
    mv "$MOCK_BIN_DIR/tc" "$MOCK_BIN_DIR/tc.real" || return 1
    { echo "#!$HNC_TEST_SH"; cat <<'FAULT'
real=${0%/*}/tc.real
case "$*" in
    'class change dev ifb0 '*' rate 8000kbit '*)
        "$real" "$@" || exit 2
        cp "$HNC_DIR/tc-ifb0.rate" "$HNC_DIR/changed"
        exit $? ;;
    'qdisc show dev ifb0')
        if [ -s "$HNC_DIR/changed" ] && [ ! -f "$HNC_DIR/missed" ]; then
            : > "$HNC_DIR/missed"
            exit 2
        fi ;;
esac
exec "$real" "$@"
FAULT
    } > "$MOCK_BIN_DIR/tc"
    chmod +x "$MOCK_BIN_DIR/tc"
}
if lr_act limit 5 2 && lr_done && lr_rates 5000kbit 2000kbit &&
    cp "$lr_rules" "$HNC_DIR/before.rules" && lr_fault_prepare &&
    ! lr_act limit 8 8 && [ -f "$HNC_DIR/missed" ] && grep -qx 8000kbit "$HNC_DIR/changed" &&
    printf '%s\n' "$lr_out" | grep -q 'limit_rollback=verified' &&
    lr_done && lr_rates 5000kbit 2000kbit && cmp -s "$HNC_DIR/before.rules" "$lr_rules" &&
    [ "$(cat "$HNC_DIR/marked")" = "$lr_mac 5" ]; then test_pass
else test_fail "短暂读取失败后没有核实旧速率、原配置和 MARK，$lr_out"; fi
mock_teardown

test_start "多口限速：附加口在线时在设备所在口与共享 IFB 下发，主口保持不变"
lr_env
lr_second
echo 0x1003 > "$HNC_SYS_NET/wlan3/flags"
echo '2 all matchall' > "$HNC_DIR/run/tc_mirred_wlan3.11"
touch "$HNC_DIR/tc-wlan3.clsact"
echo '{"aa:bb:cc:dd:ee:05":{"ip":"192.168.44.5","iface":"wlan3","online":true}}' > "$HNC_DIR/data/devices.json"
if lr_act limit 4.5 2 && lr_done &&
    [ "$lr_out" = "ok limit_verified=1 limit_mid=5 limit_apply_mode=full limit_iface=wlan3 limit_ifindex=11 limit_ifb=6" ] &&
    [ ! -s "$HNC_DIR/tc-wlan2.rate" ] && grep -qx 4500kbit "$HNC_DIR/tc-wlan3.rate" &&
    grep -qx 2000kbit "$HNC_DIR/tc-ifb0.rate" && grep -q "ipt|mark 192.168.44.5 $lr_mac 5" "$MOCK_LOG" &&
    grep -q 'c0a82c05/ffffffff at 12' "$HNC_DIR/tc-ifb0.filters" &&
    lr_act clear && lr_done && lr_removed && [ ! -s "$HNC_DIR/tc-wlan3.rate" ]; then test_pass
else test_fail "附加口地址或队列没有生效 $lr_out"; fi
mock_teardown

test_start "多口限速：拒绝跨口地址冲突、无归属和次口换代，保留预设"
lr_env
lr_second
echo 0x1003 > "$HNC_SYS_NET/wlan3/flags"
lr_ok=1
for lr_bad in duplicate missing-port expired offline new-link; do
    case "$lr_bad" in
        duplicate) lr_body='{"ip":"192.168.43.5","iface":"wlan2"},"aa:bb:cc:dd:ee:09":{"ip":"192.168.43.5","iface":"wlan3"}' ;;
        missing-port) lr_body='{"ip":"192.168.43.5","online":true}' ;;
        expired) lr_body='{"ip":"192.168.44.5","iface":"wlan3","last_seen":1}' ;;
        offline) lr_body='{"ip":"192.168.44.5","iface":"wlan3","online":false}' ;;
        new-link) lr_body='{"ip":"192.168.44.5","iface":"wlan3"}'; echo 12 > "$HNC_SYS_NET/wlan3/ifindex" ;;
    esac
    printf '{"%s":%s}\n' "$lr_mac" "$lr_body" > "$HNC_DIR/data/devices.json"
    : > "$MOCK_LOG"
    if lr_act limit 4.5 0 && lr_done && [ "$lr_out" = "ok limit_pending_sync=1 limit_mid=5" ] &&
        ! grep -Eq '^ipt\||^tc\|[^ ]+ (change|add|del|replace)' "$MOCK_LOG"; then :
    else echo "$lr_bad $lr_out"; lr_ok=0; fi
done
if [ "$lr_ok" = 1 ]; then test_pass; else test_fail "不确定的地址或代次进入了限速事务"; fi
mock_teardown

for lr_mode in address generation; do
    test_start "多口限速：分配槽位后复核副口和地址归属 $lr_mode"
    lr_env
    lr_second
    echo 0x1003 > "$HNC_SYS_NET/wlan3/flags"
    echo '{"aa:bb:cc:dd:ee:05":{"ip":"192.168.44.5","iface":"wlan3","online":true}}' > "$HNC_DIR/data/devices.json"
    echo "$lr_mode" > "$HNC_DIR/mode"
    cat > "$HNC_DIR/bin/json_set.sh" <<'RACE'
HNC_JSON="$HNC_DIR/bin/hnc_json" sh "$HNC_REPO_ROOT/bin/json_set.sh" "$@" || exit 1
if [ "$(cat "$HNC_DIR/mode")" = address ]; then
    echo '{"aa:bb:cc:dd:ee:05":{"ip":"192.168.44.5","iface":"wlan3","online":true},"aa:bb:cc:dd:ee:07":{"ip":"192.168.44.5","iface":"wlan2","online":true}}' > "$HNC_DIR/data/devices.json"
else
    echo 12 > "$HNC_SYS_NET/wlan3/ifindex"
    echo 12 > "$HNC_DIR/run/tc_ifindex_wlan3"
    echo 5 > "$HNC_DIR/run/tc_class_owned_wlan3.12.5"
fi
RACE
    if ! lr_act limit 4.5 0 && lr_done && grep -qx 10Mbit "$HNC_DIR/tc-wlan3.rate" &&
        ! grep -Eq '^ipt\||^tc\|[^ ]+ (change|add|del|replace)' "$MOCK_LOG"; then test_pass
    else test_fail "预检后的换代或地址转租仍进入写入路径 $lr_out"; fi
    mock_teardown
done

for lr_mode in unique duplicate same-mac; do
    test_start "多口限速：仅 IPv6 时从当前邻居核实唯一归属 $lr_mode"
    lr_env
    lr_second
    echo 0x1003 > "$HNC_SYS_NET/wlan3/flags"
    echo "2001:db8:2::55 dev wlan3 lladdr $lr_mac REACHABLE" > "$HNC_DIR/tc-neigh6"
    echo '{"aa:bb:cc:dd:ee:05":{"iface":"wlan3"}}' > "$HNC_DIR/data/devices.json"
    case "$lr_mode" in
        unique) echo '{}' > "$HNC_DIR/data/devices.json" ;;
        duplicate) echo '2001:db8:2:0:0:0:0:55 dev wlan2 lladdr aa:bb:cc:dd:ee:06 REACHABLE' >> "$HNC_DIR/tc-neigh6" ;;
        same-mac) echo "2001:db8:2::55 dev wlan2 lladdr $lr_mac REACHABLE" >> "$HNC_DIR/tc-neigh6" ;;
    esac
    if [ "$lr_mode" = unique ]; then
        if lr_act limit 4.5 0 && lr_done && grep -qx 4500kbit "$HNC_DIR/tc-wlan3.rate" &&
            [ ! -s "$HNC_DIR/tc-wlan2.rate" ]; then test_pass
        else test_fail "无 IPv4 时不能在附加口核实唯一邻居 $lr_out"; fi
    elif lr_act limit 4.5 0 && lr_done && [ "$lr_out" = "ok limit_pending_sync=1 limit_mid=5" ] &&
        ! grep -Eq '^ipt\||^tc\|[^ ]+ (change|add|del|replace)' "$MOCK_LOG"; then test_pass
    else test_fail "跨口邻居归属不明仍执行限速 $lr_out"; fi
    mock_teardown
done

. "$HNC_REPO_ROOT/test/helpers/iptables_mock.sh"
test_start "多口限速：双栈设备 IPv6 跨口冲突时保留原 IPv4，不写冲突 MARK 和新速率"
lr_env
lr_second
echo 0x1003 > "$HNC_SYS_NET/wlan3/flags"
echo '{"aa:bb:cc:dd:ee:05":{"ip":"192.168.44.5","iface":"wlan3","online":true}}' > "$HNC_DIR/data/devices.json"
install_iptables_mock "$MOCK_BIN_DIR"
cp "$HNC_REPO_ROOT/bin/iptables_manager.sh" "$HNC_DIR/bin/iptables_manager.sh"
lr_v4="$HNC_DIR/run/iptables.mangle"
lr_v6="$HNC_DIR/run/ip6tables.mangle"
echo "2001:db8:2::55 dev wlan3 lladdr $lr_mac REACHABLE" > "$HNC_DIR/tc-neigh6"
if sh "$HNC_DIR/bin/iptables_manager.sh" init >/dev/null 2>&1 && lr_act limit 4.5 0 && lr_done &&
    grep -Fq -- '-A HNC_MARK -d 192.168.44.5 ' "$lr_v4" && grep -Fq -- '-A HNC_MARK -d 2001:db8:2::55/128 ' "$lr_v6"; then
    echo "2001:db8:2::99 dev wlan3 lladdr $lr_mac REACHABLE" >> "$HNC_DIR/tc-neigh6"
    echo '2001:db8:2:0:0:0:0:99 dev wlan2 lladdr aa:bb:cc:dd:ee:06 REACHABLE' >> "$HNC_DIR/tc-neigh6"
    cp "$lr_rules" "$lr_rules.before"
    if ! lr_act limit 9 0 && lr_done && cmp -s "$lr_rules.before" "$lr_rules" &&
        grep -qx 4500kbit "$HNC_DIR/tc-wlan3.rate" && grep -Fq -- '-A HNC_MARK -d 192.168.44.5 ' "$lr_v4" &&
        ! grep -Fq -- '-A HNC_MARK -d 2001:db8:2::99/128 ' "$lr_v6"; then test_pass
    else grep -F -- '-A HNC_MARK -d' "$lr_v6"; test_fail "双栈绑定冲突时仍宣称成功或改写了旧配置 $lr_out"; fi
else cat "$HNC_DIR/logs/iptables.log" 2>/dev/null; test_fail "双栈基线未建立 $lr_out"; fi
mock_teardown

test_start "多口限速：ARP 已有 IPv4 时等待设备清单，发布后按源地址补装 IFB"
lr_env
lr_second
echo 0x1003 > "$HNC_SYS_NET/wlan3/flags"
echo '2 all matchall' > "$HNC_DIR/run/tc_mirred_wlan3.11"
touch "$HNC_DIR/tc-wlan3.clsact"
echo '{}' > "$HNC_DIR/data/devices.json"
echo "2408:1::6 dev wlan3 lladdr $lr_mac REACHABLE" > "$HNC_DIR/tc-neigh6"
cp "$MOCK_BIN_DIR/ip" "$HNC_DIR/original-ip"
{
    echo "#!$HNC_TEST_SH"
    cat <<'ADDR'
case "$*" in
    '-4 neigh show dev wlan3') echo '192.168.44.6 lladdr aa:bb:cc:dd:ee:05 DELAY' ;;
    *) exec sh "$HNC_DIR/original-ip" "$@" ;;
esac
ADDR
} > "$MOCK_BIN_DIR/ip"
if lr_act limit 4 4 && lr_done && [ "$lr_out" = "ok limit_pending_sync=1 limit_mid=5" ] &&
    ! grep -Eq '^ipt\||^tc\|[^ ]+ (change|add|del|replace)' "$MOCK_LOG" &&
    printf '{"%s":{"ip":"192.168.44.6","iface":"wlan3"}}\n' "$lr_mac" > "$HNC_DIR/data/devices.json" &&
    lr_act limit 4 4 && lr_done && grep -q 'c0a82c06/ffffffff at 12' "$HNC_DIR/tc-ifb0.filters"; then test_pass
else test_fail "双栈入口未等待设备清单或没有补装源地址 $lr_out"; fi
mock_teardown
