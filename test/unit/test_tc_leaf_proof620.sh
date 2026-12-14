#!/system/bin/sh
. "$HNC_REPO_ROOT/test/fixtures/tc_env.sh"

# 真实部署中首次限速可能先于 qdisc_caps 探测。原生 HTB 选中 fq_codel 后，
# 弱网/SQM 撤销不能因为缺少这份缓存就丢掉已经在本接口验证的 AQM。
for scenario in missing weak-probe explicit-off unproven independent foreign; do
    test_start "恢复默认叶子，能力缓存与受管证据：$scenario"
    tc_state_env
    for nic in wlan2 ifb0; do
        echo 'fq_codel limit 1024' > "$HNC_DIR/tc-$nic.leaf"
        echo 'qdisc fq_codel 9999: parent 1:9999 limit 1024' > "$HNC_DIR/tc-$nic.default-leaf"
    done
    down=netem; up=netem
    case "$scenario" in
        missing) down=fq_codel; up=fq_codel ;;
        weak-probe) echo '{"chosen":"sfq"}' > "$HNC_DIR/run/qdisc_caps.json" ;;
        explicit-off) echo off > "$HNC_DIR/run/tc_leaf_aqm" ;;
        unproven) rm -f "$HNC_DIR"/tc-*.default-leaf ;;
        independent) down=fq_codel; echo 'qdisc pfifo 9999: parent 1:9999' > "$HNC_DIR/tc-ifb0.default-leaf" ;;
        foreign)
            for nic in wlan2 ifb0; do echo 'qdisc fq_codel 88: parent 1:9999' > "$HNC_DIR/tc-$nic.default-leaf"; done ;;
    esac
    if tc_state_run set_delay wlan2 5 80 3 0 192.168.43.5 strict >/dev/null &&
        grep -q '^netem delay 40ms 3ms' "$HNC_DIR/tc-ifb0.leaf" &&
        tc_state_run set_delay wlan2 5 0 0 0 192.168.43.5 strict >/dev/null &&
        grep -q "^$down " "$HNC_DIR/tc-wlan2.leaf" && grep -q "^$up " "$HNC_DIR/tc-ifb0.leaf" &&
        tc_state_run set_sqm wlan2 5 on 192.168.43.5 >/dev/null &&
        tc_state_run set_sqm wlan2 5 off 192.168.43.5 >/dev/null &&
        grep -q "^$down " "$HNC_DIR/tc-wlan2.leaf" && grep -q "^$up " "$HNC_DIR/tc-ifb0.leaf" &&
        ! grep -E 'qdisc (add|replace|change|del).*parent 1:9999' "$MOCK_LOG"; then test_pass
    else
        cat "$HNC_DIR/tc-wlan2.leaf" "$HNC_DIR/tc-ifb0.leaf"
        test_fail "未按接口与能力证据恢复叶子 $down/$up"
    fi
    mock_teardown
done
