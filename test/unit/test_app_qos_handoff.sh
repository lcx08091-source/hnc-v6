#!/system/bin/sh
. "$HNC_REPO_ROOT/test/fixtures/tc_app_handoff.sh"

handoff_tiers() {
    awk '$3 ~ /^1:a01[567]$/{a[$3]=$9} END{print a["1:a015"],a["1:a016"],a["1:a017"]}' "$1"
}

handoff_rates() {
    local rates
    printf 'iface wlan2 5\nratios %s\n' "$1" > "$profile"
    printf 'iface wlan2 5\ndev 5 %s 192.168.43.55\nratios %s\n' "$mac" "$1" > "$plan"
    handoff_apply qos && [ "$(handoff_tiers "$classes")" = "$2" ] || return 1
    : > "$MOCK_LOG"
    handoff_apply qos && handoff_apply qos && [ "$(handoff_tiers "$classes")" = "$2" ] &&
        ! grep -Eq '^tc\|(class|filter|qdisc) (del|change|add|replace)' "$MOCK_LOG"
}

test_start '分流配比：原生常规、过渡、抗抖预算重放两次均不改队列'
handoff_seed
if handoff_rates '50 35 15' '10000kbit 7000kbit 3000kbit' &&
    handoff_rates '60 28 12' '12000kbit 5600kbit 2400kbit' &&
    handoff_rates '70 20 10' '14000kbit 4000kbit 2000kbit'; then test_pass
else test_fail "配比回读或二次重放失败 $(handoff_tiers "$classes")"; fi
mock_teardown

handoff_shaper_toggle() (
    . "$HNC_DIR/bin/tc_ownership.sh"
    . "$HNC_DIR/bin/app_tree_ownership.sh"
    tc_lock_enter global_shaper || exit 1
    trap 'tc_lock_release' EXIT
    sed -i '/^class htb 1:5 /s/rate 20Mbit/rate 512bit/' "$classes" &&
        tc_sync_app_budget wlan2 5 "$(cat "$classes")" 1 &&
        [ "$(handoff_tiers "$classes")" = '352bit 96bit 64bit' ] &&
        sed -i '/^class htb 1:5 /s/rate 512bit/rate 20Mbit/' "$classes" &&
        tc_sync_app_budget wlan2 5 "$(cat "$classes")" 0
)

test_start '关闭总限速后立即沿用同代三档配比，下一轮无需修正'
handoff_seed
if handoff_rates '70 20 10' '14000kbit 4000kbit 2000kbit' &&
    handoff_shaper_toggle && [ "$(handoff_tiers "$classes")" = '14000kbit 4000kbit 2000kbit' ] &&
    : > "$MOCK_LOG" && handoff_apply qos &&
    ! grep -Eq '^tc\|(class|filter|qdisc) (del|change|add|replace)' "$MOCK_LOG" &&
    sed -i 's/iface wlan2 5/iface wlan2 15/' "$profile" &&
    handoff_shaper_toggle && [ "$(handoff_tiers "$classes")" = '10000kbit 7000kbit 3000kbit' ]; then test_pass
else test_fail "总限速切换后三档配比错误 $(handoff_tiers "$classes")"; fi
mock_teardown

handoff_secondary() {
    local p
    sed -i 's/wlan2/wlan3/' "$HNC_DIR/data/devices.json"
    mkdir -p "$HNC_SYS_NET/wlan3"
    echo 6 > "$HNC_SYS_NET/wlan3/ifindex"
    echo 6 > "$HNC_DIR/run/tc_ifindex_wlan3"
    echo wlan3 > "$HNC_DIR/run/tc_root_owned_wlan3"
    echo 5 > "$HNC_DIR/run/tc_class_owned_wlan3.6.5"
    for p in classes leaves filters.1:; do cp "$HNC_DIR/app-tc.$p" "$HNC_DIR/app-tc.wlan3.$p"; done
    printf 'iface wlan2 5\niface wlan3 6\nratios 60 28 12\n' > "$profile"
    printf 'iface wlan2 5\ndev 5 %s\niface wlan3 6\ndev 5 %s 192.168.43.55\nratios 60 28 12\nip 1 203.0.113.17\n' "$mac" "$mac" > "$plan"
    handoff_apply qos &&
        [ "$(handoff_tiers "$classes")" = '12000kbit 5600kbit 2400kbit' ] &&
        [ "$(handoff_tiers "$HNC_DIR/app-tc.wlan3.classes")" = '12000kbit 5600kbit 2400kbit' ] &&
        grep -q '^-A HNC_APP_QOS -o wlan3 -d 192.168.43.55 ' "$xt" &&
        ! grep -q '^-A HNC_APP_QOS -o wlan2 -d ' "$xt" &&
        grep -q '^-A HNC_APP_QOS -o wlan2 -m mark ' "$xt6" &&
        grep -q '^-A HNC_APP_QOS -o wlan3 -m mark ' "$xt6" || return 1
    : > "$MOCK_LOG"
    echo 7 > "$HNC_SYS_NET/wlan3/ifindex"
    if handoff_apply qos || grep -Eq '^tc\|(class|filter|qdisc) (del|change|add|replace)' "$MOCK_LOG"; then return 1; fi
    echo 6 > "$HNC_SYS_NET/wlan3/ifindex"
    echo ACTIVE:wlan3 > "$HNC_DIR/run/hnc_state"
    printf 'iface wlan3 6\nratios 60 28 12\n' > "$profile"
    if handoff_apply qos; then return 1; fi
    sed -i '1,2d' "$plan"
    handoff_apply qos &&
        ! grep -q '^class htb 1:a' "$classes" &&
        ! grep -Eq '^tc\|(class|filter|qdisc) (del|change|add|replace) dev wlan3 ' "$MOCK_LOG" &&
        [ "$(cat "$HNC_DIR/run/app_qos.bindings")" = 'wlan3 5 6' ] &&
        [ "$(handoff_tiers "$HNC_DIR/app-tc.wlan3.classes")" = '12000kbit 5600kbit 2400kbit' ] || return 1
    # 旧代次已消失。不能凭旧 plan 退役同名新接口上的队列。
    echo 9 > "$HNC_SYS_NET/wlan3/ifindex"
    : > "$plan"
    handoff_apply qos && [ ! -e "$HNC_DIR/run/app_qos.bindings" ] &&
        ! grep -Eq '^tc\|(class|filter|qdisc) (del|change|add|replace) dev wlan3 ' "$MOCK_LOG"
}

test_start '双口分流：逐口核验设备及代次，切主只清理失效目标'
handoff_seed
if handoff_secondary; then test_pass
else test_fail "双口分流失败 $(tail -2 "$HNC_DIR/logs/app_qos.log")"; fi
mock_teardown

handoff_filters() {
    local mode=$1
    echo "$mac alpha 3" > "$limits"
    printf '203.0.113.17 alpha %s\n2001:db8:9::17 alpha %s\n' "$mac" "$mac" > "$map"
    mock_set_stdout ip "2001:db8:2::55 dev wlan2 lladdr $mac REACHABLE"
    if [ "$mode" != all ]; then
        echo "filter add .*parent 1:5 protocol all prio $mode .*fw" > "$HNC_DIR/app-tc.reject"
    fi
    handoff_apply qos && handoff_apply limits && handoff_apply qos || return 1
    for round in 1 2; do
        for family in ip ipv6; do
            awk -v p="$family" -v mode="$mode" '
             ($3==p || $3=="all") && $10~/^0x040/{app=$5; splitApp=($3==p)}
             ($3==p || $3=="all") && $10~/^0x010/{qos=$5; splitQoS=($3==p)}
             END{exit !(app>0 && qos>app && splitApp==(mode~/1/) && splitQoS==(mode~/5/))}' "$filters" || return 1
        done
        [ "$round" = 2 ] || { handoff_apply limits && handoff_apply qos || return 1; }
    done
}
test_start '按完整签名迁移旧分流优先级时不撤销应用过滤器'
handoff_seed
if handoff_filters all &&
    sed -i '/ fw .*handle 0x0[13]0/s/pref 5 /pref 2 /' "$filters" &&
    [ "$(grep -c 'pref 2 fw ' "$filters")" = 2 ] &&
    handoff_apply qos &&
    ! grep -q 'pref 2 fw ' "$filters" &&
    [ "$(grep -c 'pref 5 fw ' "$filters")" = 2 ] && grep -q 'pref 1 fw ' "$filters"; then test_pass
else test_fail "旧优先级未完成迁移 $(cat "$filters")"; fi
mock_teardown

for pref in all 1 5 '[15]'; do
    test_start "单应用与分流过滤器先后顺序：降级优先级 $pref（all 表示均未降级）"
    handoff_seed
    if handoff_filters "$pref"; then test_pass
    else test_fail "协议优先级不符 $(cat "$filters")"; fi
    mock_teardown
done

test_start '仅剩接口绑定时空计划必须清理记录，不能按绑定表拆除未登记的队列'
handoff_seed
handoff_last_binding() {
    local record="$HNC_DIR/run/app_qos.bindings"
    export HNC_IP6T="$MOCK_BIN_DIR/absent-ip6tables"
    handoff_apply qos && grep -qx 'wlan2 5 5' "$record" && [ ! -f "$HNC_DIR/run/app_qos.ip6" ] || return 1
    rm "$HNC_DIR/run/app_qos.state" "$HNC_DIR/run/app_qos.sig" && : > "$plan" && : > "$MOCK_LOG" || return 1
    handoff_apply qos && [ ! -e "$record" ] &&
        ! grep -q 'HNC_APP_QOS' "$xt" &&
        ! grep -Eq '^tc\|(class|filter|qdisc) (add|del|change|replace)' "$MOCK_LOG" &&
        grep -q '^class htb 1:a015 parent 1:5 ' "$classes"
}
if (handoff_last_binding); then test_pass
else test_fail "空计划未清理孤立绑定或越权删队列，绑定=$(cat "$HNC_DIR/run/app_qos.bindings")"; fi
mock_teardown

test_start '仅 IPv4 可用且分类器需拆协议时，应用分流可重放并在双栈恢复后补齐'
handoff_seed
handoff_ipv4_fallback() {
    local root="$HNC_DIR/app-tc.filters.1:"
    export HNC_IP6T="$MOCK_BIN_DIR/absent-ip6tables"
    echo 'filter add .*protocol (all|ipv6) ' > "$HNC_DIR/app-tc.reject"
    handoff_apply qos && [ "$(grep -c '^filter protocol ip ' "$filters")" = 3 ] &&
        grep -q '^filter protocol ip pref 50 ' "$root" && [ ! -e "$HNC_DIR/run/app_qos.ip6" ] || return 1
    : > "$MOCK_LOG"
    handoff_apply qos &&
        ! grep -Eq '^tc\|(class|filter|qdisc) (add|del|change|replace)' "$MOCK_LOG" || return 1
    unset HNC_IP6T
    echo 'filter add .*protocol all ' > "$HNC_DIR/app-tc.reject"
    handoff_apply qos && [ "$(grep -c '^filter protocol ipv6 ' "$filters")" = 3 ] &&
        grep -q '^filter protocol ipv6 pref 51 ' "$root" &&
        grep -q '^-A HNC_APP_QOS_IP -s 2001:db8:9::17 ' "$xt6"
}
if (handoff_ipv4_fallback); then test_pass
else test_fail "单栈降级、重放或双栈补齐失败 $(tail -2 "$HNC_DIR/logs/app_qos.log")"; fi
mock_teardown
