#!/system/bin/sh
# 联动真实 tc_manager 和隔离的有状态 tc 替身。只改临时目录中的队列及地址。
. "$HNC_REPO_ROOT/test/fixtures/tc_env.sh"

queue_env620() {
    local dev idx off mark=0x850000
    tc_state_env
    tc_state_caps true ifb_htb
    queue_mid=${1:-5}
    queue_cid=$queue_mid
    if [ "$queue_mid" = 1 ]; then queue_cid=100; mark=0x810000; fi
    queue_pref=$((100+queue_mid))
    echo "$queue_cid" > "$HNC_DIR/tc-cid"
    echo off > "$HNC_DIR/run/tc_leaf_aqm"
    echo '{"chosen":"fq_codel"}' > "$HNC_DIR/run/qdisc_caps.json"
    printf '{"devices":{"aa:bb:cc:00:00:05":{"mark_id":%s,"limit_enabled":true,"down_mbps":3,"up_mbps":3}}}\n' "$queue_mid" > "$HNC_DIR/data/rules.json"
    for dev in wlan2 ifb0; do
        if [ "$dev" = wlan2 ]; then idx=5; off=16; else idx=6; off=12; fi
        echo "$queue_cid" > "$HNC_DIR/run/tc_class_owned_$dev.$idx.$queue_cid"
        echo 900 > "$HNC_DIR/tc-$dev.seq"
        cat > "$HNC_DIR/keep-$dev" <<ROWS
filter protocol all pref 1 fw chain 0 handle $mark/0xff0000 classid 1:$queue_cid
filter protocol ip pref 107 u32 chain 0 fh 803::808 order 2056 flowid 1:7
  match c0a82b07/ffffffff at $off
filter protocol ipv6 pref 205 u32 chain 0 fh 804::990 order 2057 flowid 1:$queue_cid
  match 24080000/ffffffff at 24
filter protocol ip pref $queue_pref u32 chain 0
filter protocol ip pref $queue_pref u32 chain 0 fh 800: ht divisor 1
ROWS
        cp "$HNC_DIR/keep-$dev" "$HNC_DIR/tc-$dev.filters"
        cat >> "$HNC_DIR/tc-$dev.filters" <<ROWS
filter protocol ip pref $queue_pref u32 chain 0 fh 800::805 order 2053 flowid 1:$queue_cid
  match c0a82b05/ffffffff at $off
ROWS
    done
}

queue_run620() {
    queue_rc=0
    case "$1" in
        delay) set -- set_delay wlan2 "$queue_mid" 0 0 0 "$2" strict ;;
        sqm) set -- set_sqm wlan2 "$queue_mid" off "$2" ;;
        strict) set -- set_delay wlan2 "$queue_mid" 41 0 0 "$2" strict_egress ;;
        degrade) set -- set_delay wlan2 "$queue_mid" 41 0 0 "$2" strict ;;
        enable) set -- set_sqm wlan2 "$queue_mid" on "$2" ;;
    esac
    tc_state_run "$@" > "$HNC_DIR/out" || queue_rc=$?
}

queue_check_clear620() {
    local dev
    [ "$queue_rc" = 0 ] || return 1
    for dev in wlan2 ifb0; do
        [ "$(cat "$HNC_DIR/tc-$dev.rate")" = 3Mbit ] &&
            cmp -s "$HNC_DIR/keep-$dev" "$HNC_DIR/tc-$dev.filters" &&
            grep -qx "tc|filter del dev $dev parent 1: protocol ip pref $queue_pref handle 800::805 u32" "$MOCK_LOG" &&
            awk -v d="$dev" '$1=="tc|filter" && $4==d{if($2=="del")gone=1; if(gone && $2=="show" && $5=="parent" && $6=="1:")ok=1} END{exit !ok}' "$MOCK_LOG" || return 1
    done
    ! grep -E '^tc[|](class (del|change|add)|filter (add|replace))' "$MOCK_LOG"
}

for action in delay sqm; do
    for mid in 5 1; do
        test_start "地址易主：$action 关闭，编号 $mid 仅撤双向原 IPv4 并核验，保留共享限速、IPv6 及框架"
        queue_env620 "$mid"
        if [ "$action" = sqm ]; then
            for dev in wlan2 ifb0; do echo 'fq_codel limit 1024' > "$HNC_DIR/tc-$dev.leaf"; done
        fi
        queue_run620 "$action" -
        if queue_check_clear620 &&
            grep -Eq '^(DELAY_APPLY_MODE=none|SQM_APPLY_MODE=off)$' "$HNC_DIR/out" &&
            grep -q '^netem delay 0ms' "$HNC_DIR/tc-wlan2.leaf" && grep -q '^netem delay 0ms' "$HNC_DIR/tc-ifb0.leaf"; then test_pass
        else test_fail "撤销不完整、误碰其它规则、未读回或失去共享限速，rc=$queue_rc"; fi
        mock_teardown
    done

    test_start "地址未知：$action 关闭时空参数不额外读取或改动 IPv4 分类器"
    queue_env620
    HNC_CLIENT_MAC=aa:bb:cc:00:00:05 queue_run620 "$action" ""
    if [ "$queue_rc" = 0 ] && ! grep -q '^tc|filter ' "$MOCK_LOG" &&
        grep -q c0a82b05 "$HNC_DIR/tc-wlan2.filters" && grep -q c0a82b05 "$HNC_DIR/tc-ifb0.filters"; then test_pass
    else test_fail "把未知地址当成撤销，或增加无关探测"; fi
    mock_teardown
done

for action in strict degrade enable; do
    test_start "上行暂不可用：$action 仍撤销 IFB 遗留地址且保留下行生效"
    queue_env620
    if [ "$action" != strict ]; then touch "$HNC_DIR/tc-wlan2.no-redirect"; fi
    if [ "$action" = enable ]; then
        for dev in wlan2 ifb0; do echo 'netem delay 0ms limit 100' > "$HNC_DIR/tc-$dev.leaf"; done
    fi
    queue_run620 "$action" -
    if queue_check_clear620 && grep -Eq '^(DELAY|SQM)_APPLY_MODE=egress_only$' "$HNC_DIR/out"; then test_pass
    else test_fail "降级后仍有错绑或丢失下行结果，rc=$queue_rc"; fi
    mock_teardown
done

for fault in reject ignore unreadable direction other chain; do
    test_start "双向地址清除遇到 $fault，不可假成功、删除外部分类器或恢复失效地址"
    queue_env620
    case "$fault" in
        reject|ignore|unreadable) touch "$HNC_DIR/tc-ifb0.filter-$fault" ;;
        direction) sed -i '/c0a82b05/s/at 12/at 16/' "$HNC_DIR/tc-ifb0.filters" ;;
        other) sed -i '/fh 800::805/s/flowid 1:5/flowid 1:6/' "$HNC_DIR/tc-ifb0.filters" ;;
        chain) sed -i '/fh 800::805/s/chain 0/chain 3/' "$HNC_DIR/tc-ifb0.filters" ;;
    esac
    cp "$HNC_DIR/tc-ifb0.filters" "$HNC_DIR/before"
    queue_run620 delay -
    if [ "$queue_rc" = 14 ] && [ -e "$HNC_DIR/run/tc_restore_pending" ] &&
        cmp -s "$HNC_DIR/before" "$HNC_DIR/tc-ifb0.filters" &&
        ! grep -E '^tc[|]filter add |^tc[|]class (del|add|change) ' "$MOCK_LOG" &&
        ! grep -q '^DELAY_APPLY_MODE=' "$HNC_DIR/out"; then test_pass
    else test_fail "未按精确签名和真实结果保护上行，rc=$queue_rc"; fi
    mock_teardown
done

for action in delay sqm strict; do
    test_start "地址换新：$action 只更新有旧匹配的方向，不给旁路类添加规则"
    queue_env620
    if [ "$action" = strict ]; then
        :
    else
        cp "$HNC_DIR/keep-wlan2" "$HNC_DIR/tc-wlan2.filters"
    fi
    HNC_CLIENT_MAC=aa:bb:cc:00:00:05 queue_run620 "$action" 192.168.43.9
    if [ "$queue_rc" = 0 ] &&
        ! grep -q c0a82b05 "$HNC_DIR/tc-ifb0.filters" &&
        grep -q 'c0a82b09/ffffffff at 12' "$HNC_DIR/tc-ifb0.filters" &&
        { [ "$action" = strict ] || cmp -s "$HNC_DIR/keep-wlan2" "$HNC_DIR/tc-wlan2.filters"; } &&
        ! grep -q '^tc|class change' "$MOCK_LOG"; then test_pass
    else test_fail "有效的新 IP 未同步或错误给旁路添加地址，rc=$queue_rc"; fi
    mock_teardown
done
