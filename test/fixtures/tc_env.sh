# 仅用于 ./test/run_all.sh 所建的独立测试目录，退出时由 mock_teardown 还原 PATH。
tc_state_env() {
    mock_setup
    tc_state_bind "$HNC_TEST_DIR"
}
tc_state_bind() {
    export HNC_DIR="$1" HNC_SKIP_TC_SNAPSHOT=1 HNC_SKIP_INNER_V6_SYNC=1 HNC_SYS_NET="$1/net"
    mkdir -p "$HNC_SYS_NET/wlan2" "$HNC_SYS_NET/ifb0"
    echo 5 > "$HNC_SYS_NET/wlan2/ifindex"
    echo 0x1003 > "$HNC_SYS_NET/wlan2/flags"
    echo 6 > "$HNC_SYS_NET/ifb0/ifindex"
    echo 5 > "$HNC_DIR/run/tc_ifindex_wlan2"
    echo 6 > "$HNC_DIR/run/tc_ifb_root_ifb0"
    echo 5 > "$HNC_DIR/run/tc_class_owned_wlan2.5.5"
    echo 5 > "$HNC_DIR/run/tc_class_owned_ifb0.6.5"
    echo wlan2 > "$HNC_DIR/run/tc_root_owned_wlan2"
    echo '2 all matchall' > "$HNC_DIR/run/tc_mirred_wlan2.5"
    touch "$HNC_DIR/tc-wlan2.clsact"
    echo '{"devices":{"aa:bb:cc:00:00:05":{"mark_id":5,"ip":"192.168.43.5"}}}' > "$HNC_DIR/data/rules.json"
    for _nic in wlan2 ifb0; do
        echo 3Mbit > "$HNC_DIR/tc-$_nic.rate"
        echo 'netem delay 10ms loss 1% limit 100' > "$HNC_DIR/tc-$_nic.leaf"
    done
    if [ "${2:-}" != keep_helpers ]; then
        for _bin in v6_sync.sh iptables_manager.sh; do echo 'exit 0' > "$HNC_DIR/bin/$_bin"; done
    fi
    for _bin in ethtool modprobe insmod; do
        printf '#!%s\nexit 1\n' "$HNC_TEST_SH" > "$MOCK_BIN_DIR/$_bin"
        chmod +x "$MOCK_BIN_DIR/$_bin"
    done
    { echo "#!$HNC_TEST_SH"; cat "$HNC_REPO_ROOT/test/fixtures/tc_state.sh"; } > "$MOCK_BIN_DIR/tc"
    { echo "#!$HNC_TEST_SH"; cat <<'TC_IP'
echo "ip|$*" >> "$MOCK_LOG"
case "$*" in
    '-4 -o addr show') echo "5: wlan2 inet 192.168.43.1/24 scope global wlan2"
        [ ! -e "$HNC_SYS_NET/wlan3/ifindex" ] || printf '%s: wlan3 inet 192.168.44.1/24 scope global wlan3\n' "$(cat "$HNC_SYS_NET/wlan3/ifindex")" ;;
    *'addr show wlan2'*|*'addr show dev wlan2'*) echo '    inet 192.168.43.1/24 scope global wlan2' ;;
    *neigh*)
        [ ! -f "$HNC_DIR/tc-neigh-denied" ] || exit 2
        case "$*" in *'-4 '*neigh*) ;; *) [ ! -f "$HNC_DIR/tc-neigh6" ] || cat "$HNC_DIR/tc-neigh6" ;; esac ;;
    'link show dev ifb0'|'link show ifb0')
        if [ -f "$HNC_DIR/tc-ifb0.absent" ]; then echo 'Device "ifb0" does not exist.' >&2; exit 1; fi
        if [ -f "$HNC_DIR/tc-ifb0.down" ]; then
            echo "6: ifb0: <BROADCAST,NOARP> mtu 1500 qdisc htb state DOWN"
        else
            echo "6: ifb0: <BROADCAST,NOARP,UP> mtu 1500 qdisc htb state UNKNOWN"
        fi ;;
    'link set dev ifb0 up'|'link set ifb0 up')
        [ ! -f "$HNC_DIR/tc-ifb0.reject-up" ] || exit 2
        rm -f "$HNC_DIR/tc-ifb0.down" ;;
    'link set dev ifb0 down'|'link set ifb0 down') touch "$HNC_DIR/tc-ifb0.down" ;;
    'link add ifb0 type ifb')
        [ ! -f "$HNC_DIR/tc-ifb0.reject-add" ] || exit 2
        rm -f "$HNC_DIR/tc-ifb0.absent"
        echo 6 > "$HNC_DIR/net/ifb0/ifindex"
        echo 'qdisc noqueue 0: root' > "$HNC_DIR/tc-ifb0.root"
        touch "$HNC_DIR/tc-ifb0.down" "$HNC_DIR/tc-ifb0.no-main" ;;
    'link del ifb0'|'link del dev ifb0'|'link delete dev ifb0')
        [ ! -f "$HNC_DIR/tc-ifb0.reject-del" ] || exit 2
        rm -f "$HNC_DIR/net/ifb0/ifindex"
        touch "$HNC_DIR/tc-ifb0.absent" ;;
    'link show dev wlan2'|'link show wlan2')
        if [ -f "$HNC_DIR/tc-wlan2.absent" ]; then echo 'Device "wlan2" does not exist.' >&2; exit 1; fi
        echo "5: wlan2: <UP,BROADCAST> mtu 1500 qdisc htb state UP" ;;
esac
exit 0
TC_IP
    } > "$MOCK_BIN_DIR/ip"
}
tc_state_run() { sh "$HNC_DIR/bin/tc_manager.sh" "$@"; }

# 模拟实际内核的三档 fw 与兜底 u32。仅有子类号不足以证明属于 HNC。
tc_state_qos_filters() {
    cat > "$HNC_DIR/tc-wlan2.childfilters" <<EOF
filter protocol all pref 2 fw chain 0 handle 0x1000000/0x3000000 classid 1:$1
filter protocol all pref 2 fw chain 0 handle 0x3000000/0x3000000 classid 1:$3
filter protocol all pref 9 u32 chain 0 fh 800::800 order 2048 flowid 1:$2
  match 00000000/00000000 at 0
EOF
}
tc_state_app_filters() {
    cat > "$HNC_DIR/tc-wlan2.childfilters" <<EOF
filter protocol all pref 1 fw chain 0 handle 0x4000000/0xfc000000 classid 1:9001
filter protocol all pref 9 u32 chain 0 fh 800::800 order 2048 flowid 1:$1
  match 00000000/00000000 at 0
EOF
}

# 与 bin/capability_probe.sh 发布的当前代次、完整 schema 2 一致。
tc_state_caps() {
    printf '{"schema":2,"probe_complete":true,"probe_iface":"wlan2","probe_ifindex":5,"generated_at":%s,"tc_htb":%s,"tc_netem":%s,"uplink_supported":%s,"uplink_mode":"%s"}\n' \
        "$(date +%s)" "${3:-true}" "${4:-true}" "$1" "${2:-unsupported}" > "$HNC_DIR/run/capabilities.json"
}
