#!/system/bin/sh
# 复用 Linux 6.12.117 + iproute2 6.15 的原生 LAN dump 形状。
. "$HNC_REPO_ROOT/test/fixtures/tc_env.sh"
for lan_case in native split only_fw private_cgn no_fw missing_class duplicate wrong_mask same_pref wrong_parent \
    wrong_prio reduced_rate wrong_leaf kernel_leaf bad_offset public unaligned disjoint third_key action inherited; do
    test_start "LAN→Shell 清理 $lan_case：仅本代 HNC 的完整直通签名可随根删除"
    tc_state_env
    lan_root="$HNC_DIR/tc-wlan2"
    lan_filters="$lan_root.filters"
    echo 'class htb 1:fffe parent 1:1 leaf fffe: prio 0 rate 2500Mbit ceil 2500Mbit burst 524060b cburst 524060b' > "$lan_root.classes"
    echo 'qdisc fq_codel fffe: parent 1:fffe limit 1024p flows 1024' > "$lan_root.default-leaf"
    cat > "$lan_filters" <<'FILTERS'
filter protocol all pref 1 fw chain 0
filter protocol all pref 1 fw chain 0 handle 0x850000/0xff0000 classid 1:5
filter protocol all pref 1 fw chain 0 handle 0xfe0000/0xff0000 classid 1:fffe
filter protocol ip pref 2 u32 chain 0
filter protocol ip pref 2 u32 chain 0 fh 801: ht divisor 1
filter protocol ip pref 2 u32 chain 0 fh 801::800 order 2048 key ht 801 bkt 0 flowid 1:fffe not_in_hw
  match c0a82b00/ffffff00 at 12
  match c0a82b00/ffffff00 at 16
filter protocol ip pref 105 u32 chain 0
filter protocol ip pref 105 u32 chain 0 fh 800: ht divisor 1
filter protocol ip pref 105 u32 chain 0 fh 800::800 order 2048 key ht 800 bkt 0 flowid 1:5 not_in_hw
  match c0a82b05/ffffffff at 16
FILTERS
    case "$lan_case" in
        split) sed -i '/0xfe0000/s/all pref 1/ip pref 1/' "$lan_filters"
            echo 'filter protocol ipv6 pref 3 fw chain 0 handle 0x00fe0000/0x00ff0000 classid 1:fffe' >> "$lan_filters" ;;
        only_fw) sed -i '/pref 2 /d;/match .*ffffff00 /d' "$lan_filters" ;;
        private_cgn) sed -i 's,c0a82b00/ffffff00 at 12,64400000/ffc00000 at 12,;s,c0a82b00/ffffff00 at 16,ac100000/fff00000 at 16,' "$lan_filters" ;;
        no_fw) sed -i '/0xfe0000/d' "$lan_filters" ;;
        missing_class) rm "$lan_root.classes" ;;
        duplicate) echo 'filter protocol ip pref 1 fw chain 0 handle 0xfe0000/0xff0000 classid 1:fffe' >> "$lan_filters" ;;
        wrong_mask) sed -i '/0xfe0000/s/0xff0000/0xffff00/' "$lan_filters" ;;
        same_pref) sed -i 's/0xfe0000/0xfd0000/' "$lan_filters" ;;
        wrong_parent) sed -i 's/parent 1:1/parent 1:5/' "$lan_root.classes" ;;
        wrong_prio) sed -i 's/prio 0/prio 1/' "$lan_root.classes" ;;
        reduced_rate) sed -i 's/ceil 2500/ceil 2400/' "$lan_root.classes" ;;
        wrong_leaf) sed -i 's/fq_codel/netem/' "$lan_root.default-leaf" ;;
        kernel_leaf) sed -i 's/fq_codel fffe:/pfifo 0:/' "$lan_root.default-leaf" ;;
        bad_offset) sed -i 's/at 12/at 8/' "$lan_filters" ;;
        public) sed -i 's/c0a82b00/c0000200/g' "$lan_filters" ;;
        unaligned) sed -i 's/c0a82b00/c0a82b05/g' "$lan_filters" ;;
        disjoint) sed -i 's/ffffff00/ff00ff00/g' "$lan_filters" ;;
        third_key) sed -i '/match c0a82b00.* at 16/a\  match 00000000/ffffffff at 20' "$lan_filters" ;;
        action) sed -i '/match c0a82b00.* at 16/a\  action order 1: mirred (Egress Redirect to device ifb1) stolen' "$lan_filters" ;;
        inherited) echo 1:fffe > "$HNC_DIR/run/tc_class_before_wlan2.5" ;;
    esac
    lan_rc=0
    tc_state_run cleanup wlan2 keep_ifb > "$HNC_DIR/out" || lan_rc=$?
    case "$lan_case" in
        native|split|only_fw|private_cgn|kernel_leaf)
            [ "$lan_rc" = 0 ] && grep -q 'qdisc del dev wlan2 root' "$MOCK_LOG" &&
                [ ! -f "$HNC_DIR/run/tc_ifindex_wlan2" ] && test_pass || test_fail "未能回收合法 LAN 树" ;;
        *)
            [ "$lan_rc" != 0 ] && ! grep -q 'qdisc del dev wlan2 root' "$MOCK_LOG" &&
                [ -f "$HNC_DIR/run/tc_ifindex_wlan2" ] && test_pass || test_fail "未拒绝外部或不可信的选择器" ;;
    esac
    mock_teardown
done
