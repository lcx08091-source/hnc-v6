#!/system/bin/sh
# 仿真内核先已装好源地址，异步和周期同步都必须保留同代受管附加口。
. "$HNC_REPO_ROOT/test/fixtures/v6_env.sh"

v6_secondary_env() {
    mock_setup
    v6_state_bind
    ss_mac=aa:bb:cc:dd:ee:05
    ss_snap="$HNC_DIR/run/v6/$ss_mac"
    ss_up="$HNC_DIR/tc-ifb0.filters"
    ss_dn="$HNC_DIR/tc-wlan3.filters"
    echo 'echo wlan2' > "$HNC_DIR/bin/device_detect.sh"
    mock_set_stdout iptables "MARK all -- 0.0.0.0/0 0.0.0.0/0 MAC $ss_mac MARK xset 0x00850000/0x00ff0000"
    mkdir -p "$HNC_SYS_NET/wlan3"
    echo 11 > "$HNC_SYS_NET/wlan3/ifindex"
    echo 0x1003 > "$HNC_SYS_NET/wlan3/flags"
    echo 11 > "$HNC_DIR/run/tc_ifindex_wlan3"
    echo wlan3 > "$HNC_DIR/run/tc_root_owned_wlan3"
    echo 5 > "$HNC_DIR/run/tc_class_owned_wlan3.11.5"
    rm -f "$HNC_DIR/run/tc_class_owned_wlan2.5.5" "$HNC_DIR/tc-wlan2.rate" "$HNC_DIR/tc-wlan2.leaf"
    for ss_dev in wlan3 ifb0; do
        echo 4Mbit > "$HNC_DIR/tc-$ss_dev.rate"
        echo 'fq_codel limit 10240p' > "$HNC_DIR/tc-$ss_dev.leaf"
        v6_state_filter "$ss_dev" 806 6
    done
    echo '{"devices":{"aa:bb:cc:dd:ee:05":{"mark_id":5,"down_mbps":4,"up_mbps":4,"limit_enabled":true}}}' > "$HNC_DIR/data/rules.json"
    echo '{"aa:bb:cc:dd:ee:05":{"ip":"192.168.44.6","iface":"wlan3"}}' > "$HNC_DIR/data/devices.json"
    echo "2408:1::6 dev wlan3 lladdr $ss_mac REACHABLE" > "$HNC_DIR/neigh-wlan3"
    echo '2408:1::5 dev wlan2 lladdr aa:bb:cc:dd:ee:07 REACHABLE' > "$HNC_DIR/neigh-wlan2"
    cp "$MOCK_BIN_DIR/ip" "$HNC_DIR/original-ip"
    {
        echo "#!$HNC_TEST_SH"
        cat <<'IP'
case "$*" in
    *'neigh show dev wlan2') cat "$HNC_DIR/neigh-wlan2" ;;
    *'neigh show dev wlan3') cat "$HNC_DIR/neigh-wlan3" ;;
    *) exec sh "$HNC_DIR/original-ip" "$@" ;;
esac
IP
    } > "$MOCK_BIN_DIR/ip"
    : > "$HNC_DIR/tc-ip6tables"
    : > "$MOCK_LOG"
}
v6_secondary_run() { HNC_V6_NOW=1200 sh "$HNC_DIR/bin/v6_sync.sh" "$@"; }
for ss_case in native listed periodic upload-only; do
    test_start "IPv6 多口同步：$ss_case 保留次口上传源地址和快照"
    v6_secondary_env
    ss_header="#hnc_v6 iface=wlan3 mark=5 ing=1 ifindex=11 ifbindex=6"
    case "$ss_case" in
        native) echo '{}' > "$HNC_DIR/data/devices.json" ;;
        periodic) printf '%s\n2408:1::6 1190\n' "$ss_header" > "$ss_snap" ;;
        upload-only)
            rm -f "$HNC_DIR/tc-wlan3.rate" "$HNC_DIR/tc-wlan3.leaf" "$HNC_DIR/run/tc_class_owned_wlan3.11.5" "$ss_dn"
            ss_header="#hnc_v6 iface=wlan3 mark=5 ing=1 ifindex=0 ifbindex=6 apindex=11" ;;
    esac
    if v6_secondary_run sync_macs "$ss_mac" && v6_secondary_run sync &&
        grep -Fxq "$ss_header" "$ss_snap" && grep -Fxq '2408:1::6 1200' "$ss_snap" &&
        grep -q 'match 00000006/ffffffff at 20' "$ss_up" &&
        { [ "$ss_case" = upload-only ] || grep -q 'match 00000006/ffffffff at 36' "$ss_dn"; } &&
        ! grep -Eq '^tc\|filter (add|del|change|replace)' "$MOCK_LOG"; then test_pass
    else cat "$ss_snap" "$ss_up" 2>/dev/null; test_fail "按主口重置了次口的分类器或快照"; fi
    mock_teardown
done

for ss_case in unreadable replaced replaced-upload ambiguous; do
    test_start "IPv6 多口同步：$ss_case 证据异常不清除原有 IFB 规则"
    v6_secondary_env
    case "$ss_case" in
        unreadable) rm -f "$HNC_DIR/neigh-wlan3" ;;
        replaced) echo 12 > "$HNC_SYS_NET/wlan3/ifindex" ;;
        replaced-upload)
            rm -f "$HNC_DIR/tc-wlan3.rate" "$HNC_DIR/tc-wlan3.leaf" "$HNC_DIR/run/tc_class_owned_wlan3.11.5" "$ss_dn"
            echo 12 > "$HNC_SYS_NET/wlan3/ifindex" ;;
        ambiguous) echo "2408:1::7 dev wlan2 lladdr $ss_mac REACHABLE" >> "$HNC_DIR/neigh-wlan2" ;;
    esac
    if ! v6_secondary_run sync_macs "$ss_mac" && [ ! -e "$ss_snap" ] &&
        grep -q 'match 00000006/ffffffff at 20' "$ss_up" &&
        ! grep -Eq '^tc\|filter (add|del|replace|change)' "$MOCK_LOG"; then test_pass
    else test_fail "归属不明或读失败仍改写了上传筛选"; fi
    mock_teardown
done

test_start "IPv6 多口同步：次口隐私地址宽限只保留同代地址，地址转给主口后立即撤销"
v6_secondary_env
printf '#hnc_v6 iface=wlan3 mark=5 ing=1 ifindex=11 ifbindex=6\n2408:1::6 1100\n' > "$ss_snap"
: > "$HNC_DIR/neigh-wlan3"
if v6_secondary_run sync_macs "$ss_mac" && grep -Fxq '2408:1::6 1100' "$ss_snap" &&
    grep -q 'match 00000006/ffffffff at 20' "$ss_up" &&
    echo '2408:1::6 dev wlan2 lladdr aa:bb:cc:dd:ee:07 REACHABLE' > "$HNC_DIR/neigh-wlan2" &&
    v6_secondary_run sync && ! grep -q '2408:1::6' "$ss_snap" &&
    [ ! -s "$ss_up" ] && [ ! -s "$ss_dn" ]; then test_pass
else test_fail "跨口地址换主后宽限分类未撤销，或旧地址提前丢失"; fi
mock_teardown
