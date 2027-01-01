#!/system/bin/sh
. "$HNC_REPO_ROOT/test/fixtures/tc_app_handoff.sh"

limit_handoff_seed() {
    handoff_seed
    sed -i 's/"app_qos":true/"app_qos":false/' "$HNC_DIR/data/rules.json"
    printf '%s alpha 3\n%s beta 8\n' "$mac" "$mac" > "$limits"
    printf '203.0.113.17 alpha %s\n203.0.113.18 beta %s\n' "$mac" "$mac" > "$map"
}

limit_handoff_families() {
    # IPv6 工具在场，但设备暂时只有 IPv4。alpha 必须等待。
    printf '2001:db8:9::17 alpha %s\n203.0.113.18 beta %s\n' "$mac" "$mac" > "$map"
    handoff_apply limits &&
        [ "$(wc -l < "$slots")" = 2 ] && grep -q ' beta 1 8000$' "$slots" &&
        ! grep -q '2001:db8:9::17' "$xt6" || return 1
    mock_set_stdout ip "2001:db8:2::55 dev wlan2 lladdr $mac REACHABLE"
    handoff_apply limits &&
        grep -q ' alpha 1 3000$' "$slots" && grep -q ' beta 2 8000$' "$slots" &&
        grep -q '^-A HNC_AL_C1 -s 2001:db8:9::17 ' "$xt6" || return 1
    mock_set_stdout ip "fe80::55 dev wlan2 lladdr $mac REACHABLE"
    handoff_apply limits && [ "$(wc -l < "$slots")" = 2 ] && grep -q ' beta 1 8000$' "$slots" &&
        ! grep -q '2001:db8:9::17' "$xt6"
}

test_start '同族设备地址出现、退回链路本地地址时重新压紧应用槽'
limit_handoff_seed
if limit_handoff_families; then test_pass
else test_fail "地址族切换或槽位错误 $(cat "$slots")"; fi
mock_teardown

limit_handoff_swap() {
    handoff_apply limits && grep -q ' alpha 1 3000$' "$slots" && grep -q ' beta 2 8000$' "$slots" || return 1
    : > "$MOCK_LOG"
    echo "$mac beta 8" > "$limits"
    handoff_apply limits && grep -q ' beta 1 8000$' "$slots" &&
        grep -q '^class htb 1:9e05 parent 1:5 .*ceil 20000kbit' "$classes" &&
        ! grep -Eq '^tc\|(class del .*classid 1:9e05 |filter del .*pref 1020 )' "$MOCK_LOG" &&
        awk '$2=="HNC_AL_C1" && $NF=="0x0/0xfc000000"{reset=NR}
             $2=="HNC_AL_C1" && $4=="203.0.113.18"{mark=NR}
             END{exit !(reset && mark>reset)}' "$xt" || return 1
    # 重建后已无地址命中，保留父类直到恢复直连叶子。
    : > "$map"
    : > "$MOCK_LOG"
    handoff_apply limits &&
        awk '/class add .*classid 1:9f05 /{start=NR}
             /filter add .*flowid 1:9f05/{bound=NR}
             /filter del .*pref 1020 /{drop=NR}
             /class del .*classid 1:9e05/{leaf=NR}
             /class del .*classid 1:9f05/{end=NR}
             END{exit !(start && start<bound && bound<drop && drop<leaf && leaf<end)}' "$MOCK_LOG" &&
        ! grep -Eq '^class htb 1:9[0ef]' "$classes" &&
        [ ! -e "$HNC_DIR/run/tc_app_hold_wlan2.5.5" ]
}

test_start '删除第一槽复用应用位前清除旧标记，保留默认路径直到最后一个叶子恢复'
limit_handoff_seed
if limit_handoff_swap; then test_pass
else test_fail "重建或撤销期间默认路径未闭合 $(grep -E '^tc\|(class|filter) (del|add)' "$MOCK_LOG" | tail -6)"; fi
mock_teardown

limit_handoff_recover() {
    local guard="$HNC_DIR/run/tc_app_hold_wlan2.5.5"
    handoff_apply limits || return 1
    : > "$limits"
    echo 'class del .*classid 1:9f05' > "$HNC_DIR/app-tc.reject"
    if handoff_apply limits; then return 1; fi
    [ -f "$guard" ] && grep -q '^class htb 1:9f05 ' "$classes" || return 1
    rm -f "$HNC_DIR/app-tc.reject"
    handoff_apply limits && [ ! -f "$guard" ] && ! grep -Eq '^class htb 1:9[0ef]' "$classes" || return 1
    # 仅同号而无本轮凭据的根类必须保留。
    echo 'class htb 1:9f05 parent 1:1 prio 7 rate 20Mbit ceil 20Mbit' >> "$classes"
    echo "$mac alpha 3" > "$limits"
    if handoff_apply limits; then return 1; fi
    grep -q '^class htb 1:9f05 parent 1:1 prio 7 rate 20Mbit ceil 20Mbit$' "$classes"
}

test_start '临时叶子回收失败保留凭据，重试完成后不认领外来同号类'
limit_handoff_seed
if limit_handoff_recover; then test_pass
else test_fail "临时叶子回收或外来类保护失败 $(tail -2 "$HNC_DIR/logs/app_limits.log")"; fi
mock_teardown
