# 在 mock_setup 生成的隔离目录中使用，为应用子树提供有状态的 tc 替身。
tc_app_bind() {
    local dir=$1
    export HNC_DIR="$dir" HNC_SYS_NET="$dir/net"
    mkdir -p "$HNC_SYS_NET/wlan2"
    echo 5 > "$HNC_SYS_NET/wlan2/ifindex"
    echo 5 > "$dir/run/tc_ifindex_wlan2"
    echo wlan2 > "$dir/run/tc_root_owned_wlan2"
    echo 'class htb 1:1 root rate 1000Mbit ceil 1000Mbit' > "$dir/app-tc.classes"
    echo 'class htb 1:9999 parent 1:1 rate 1000Mbit ceil 1000Mbit' >> "$dir/app-tc.classes"
    echo 'qdisc htb 1: root refcnt 2 default 0x9999' > "$dir/app-tc.leaves"
    : > "$dir/app-tc.filters.1:"
    { echo "#!$HNC_TEST_SH"; cat "$HNC_REPO_ROOT/test/fixtures/tc_app_state.sh"; } > "$MOCK_BIN_DIR/tc"
    chmod +x "$MOCK_BIN_DIR/tc"
    { echo "#!$HNC_TEST_SH"; cat "$HNC_REPO_ROOT/test/fixtures/tc_app_xt.sh"; } > "$dir/app_restore_mock"
    cp "$dir/app_restore_mock" "$MOCK_BIN_DIR/iptables"
    cp "$dir/app_restore_mock" "$MOCK_BIN_DIR/ip6tables"
    chmod +x "$MOCK_BIN_DIR/iptables" "$MOCK_BIN_DIR/ip6tables"
    [ -z "${2:-}" ] || tc_app_parent "$dir" "$2" "${3:-1000Mbit}"
}
tc_app_parent() {
    local dir=$1 cid=$2 rate=$3 mid=$2
    [ "$cid" != 100 ] || mid=1
    echo "$cid" > "$dir/run/tc_class_owned_wlan2.5.$cid"
    echo "class htb 1:$cid parent 1:1 leaf $((1000+cid)): prio 0 rate $rate ceil $rate" >> "$dir/app-tc.classes"
    echo "qdisc fq_codel $((1000+cid)): parent 1:$cid" >> "$dir/app-tc.leaves"
    printf 'filter protocol all pref 1 fw chain 0 handle 0x%08x/0x00ff0000 classid 1:%s\n' \
        "$((0x800000 | mid << 16))" "$cid" >> "$dir/app-tc.filters.1:"
}
