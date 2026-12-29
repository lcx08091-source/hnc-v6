#!/system/bin/sh
# ./test/run_all.sh 只用临时目录里的双向分类器、邻居和会话夹具。
. "$HNC_REPO_ROOT/test/fixtures/v6_env.sh"

v6_review_case650() {
    local mac=aa:bb:cc:dd:ee:05 id=1797218550000000000 snap lock header rc=0
    snap="$HNC_DIR/run/v6/$mac"
    lock="$HNC_DIR/run/dpid.lock"
    header="#hnc_v6 iface=wlan2 mark=5 ing=1 ifindex=5 ifbindex=6"
    echo "HNC1 ready $id" > "$lock" || return 1
    exec 4< "$lock"
    flock -n -x 4 4>&4 || return 1
    mock_set_stdout iptables "MAC $mac MARK xset 0x00850000/0x00ff0000"
    echo 5Mbit > "$HNC_DIR/tc-ifb0.rate"
    : > "$HNC_DIR/tc-ip6tables"
    printf '2408:1::5 dev wlan2 lladdr %s REACHABLE\n2408:1::6 dev wlan2 lladdr %s STALE\n' "$mac" "$mac" > "$HNC_DIR/tc-neigh6"
    HNC_V6_NOW=1000 sh "$HNC_REPO_ROOT/bin/v6_sync.sh" sync_macs "$mac" || return 1
    grep -Fxq "$header" "$snap" && grep -Fxq '2408:1::6 1000' "$snap" || return 1
    cp "$snap" "$snap.old" || return 1
    : > "$MOCK_LOG"
    echo "2408:1::5 dev wlan2 lladdr $mac STALE" > "$HNC_DIR/tc-neigh6"
    case "$1" in
        到期) ;;
        重现) echo "2408:1::6 dev wlan2 lladdr $mac REACHABLE" >> "$HNC_DIR/tc-neigh6" ;;
        邻居读取失败) touch "$HNC_DIR/tc-neigh-denied" ;;
        会话已切换) echo 'HNC1 ready 1797218550000000001' > "$lock" ;;
        热点已停) echo PENDING > "$HNC_DIR/run/hnc_state" ;;
        标记已撤销) mock_set_stdout iptables "" ;;
        旧快照) header="#hnc_v6 iface=wlan2 mark=5 ing=1 ifindex=5 ifbindex=7" ;;
    esac
    HNC_V6_RECHECK_SESSION="$id" HNC_V6_RECHECK="$mac $header" HNC_V6_NOW=1300 \
        sh "$HNC_REPO_ROOT/bin/v6_sync.sh" sync_macs "$mac" || rc=$?
    case "$1" in
        到期)
            [ "$rc" = 0 ] && grep -Fxq '2408:1::5 1300' "$snap" &&
                ! grep -q '2408:1::6' "$snap" &&
                [ "$(grep -c 'filter del dev wlan2 parent 1: protocol ipv6 ' "$MOCK_LOG")" = 1 ] &&
                [ "$(grep -c 'filter del dev ifb0 parent 1: protocol ipv6 ' "$MOCK_LOG")" = 1 ] &&
                grep -q '2408:1::5/128' "$HNC_DIR/tc-ip6tables" &&
                ! grep -q '2408:1::6/128' "$HNC_DIR/tc-ip6tables" &&
                ! grep -q 'filter add' "$MOCK_LOG" ;;
        重现)
            [ "$rc" = 0 ] && grep -Fxq '2408:1::6 1300' "$snap" &&
                ! grep -Eq 'filter (del|add|replace) | -[AD] HNC_MARK ' "$MOCK_LOG" ;;
        *)
            [ "$rc" != 0 ] && cmp -s "$snap.old" "$snap" &&
                ! grep -Eq 'filter (del|add|replace) | -[AD] HNC_MARK ' "$MOCK_LOG" ;;
    esac
}

for review in 到期 重现 邻居读取失败 会话已切换 热点已停 标记已撤销 旧快照; do
    test_start "IPv6 宽限复核，$review"
    mock_setup
    v6_state_bind
    if (v6_review_case650 "$review"); then test_pass
    else test_fail "复核结果与当前会话、地址或分类器不符"; fi
    mock_teardown
done
