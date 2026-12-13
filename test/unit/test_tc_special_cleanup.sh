#!/system/bin/sh
. "$HNC_REPO_ROOT/test/fixtures/tc_env.sh"

for spec in "8010 4 5 0x01000000" "9990 6 7 0x03000000"; do
    set -- $spec
    sc_class=$1 sc_prio=$2 sc_v6=$3 sc_mark=$4
    for sc_case in prior current split mixed wrong_mask wrong_prio wrong_protocol wrong_leaf inherited action u32; do
        test_start "专属类 1:$sc_class：清理只接受本代新旧 FW 严格签名 $sc_case"
        tc_state_env
        root="$HNC_DIR/tc-wlan2"
        echo "class htb 1:$sc_class parent 1:1 leaf $sc_class: prio 7 rate 1500Kbit ceil 1500Kbit" > "$root.classes"
        echo "qdisc fq_codel $sc_class: parent 1:$sc_class" > "$root.default-leaf"
        mask=0x03800000
        [ "$sc_case" != prior ] || mask=0x03000000
        echo "filter protocol all pref $sc_prio fw chain 0 handle $sc_mark/$mask classid 1:$sc_class" >> "$root.filters"
        case "$sc_case" in
            split|mixed)
                sed -i "/1:$sc_class/s/protocol all/protocol ip/" "$root.filters"
                [ "$sc_case" != mixed ] || mask=0x03000000
                echo "filter protocol ipv6 pref $sc_v6 fw chain 0 handle $sc_mark/$mask classid 1:$sc_class" >> "$root.filters" ;;
            wrong_mask) sed -i "s/03800000/03810000/" "$root.filters" ;;
            wrong_prio) sed -i "/1:$sc_class/s/pref $sc_prio/pref 8/" "$root.filters" ;;
            wrong_protocol) sed -i "/1:$sc_class/s/protocol all/protocol ipv6/" "$root.filters" ;;
            wrong_leaf) sed -i 's/fq_codel/netem/' "$root.default-leaf" ;;
            inherited) echo "1:$sc_class" > "$HNC_DIR/run/tc_class_before_wlan2.5" ;;
            action) echo 'action order 1: mirred (Egress Redirect to device ifb0) stolen' >> "$root.filters" ;;
            u32) echo "filter protocol ip pref 2 u32 fh 801::800 flowid 1:$sc_class" >> "$root.filters" ;;
        esac
        rc=0
        tc_state_run cleanup wlan2 keep_ifb >"$HNC_DIR/out" || rc=$?
        case "$sc_case" in
            prior|current|split|mixed)
                [ "$rc" = 0 ] && grep -q 'qdisc del dev wlan2 root' "$MOCK_LOG" && test_pass || test_fail "合法新旧签名未能回收" ;;
            *)
                [ "$rc" != 0 ] && ! grep -q 'qdisc del dev wlan2 root' "$MOCK_LOG" && test_pass || test_fail "误清未核验的签名" ;;
        esac
        mock_teardown
    done
done
