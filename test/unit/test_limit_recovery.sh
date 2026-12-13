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
