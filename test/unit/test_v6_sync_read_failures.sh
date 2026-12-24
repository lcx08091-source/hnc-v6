#!/system/bin/sh
# Parser faults must not turn an active device or neighbor into an empty list.
. "$HNC_REPO_ROOT/test/fixtures/v6_env.sh"

v6_fault_run() {
    HNC_V6_NOW=1100 sh "$HNC_REPO_ROOT/bin/v6_sync.sh" sync_macs "$v6_fault_mac" > "$HNC_DIR/response" 2>&1
}

v6_fault_mac=aa:bb:cc:dd:ee:05
export V6_REAL_AWK="$(command -v awk)" V6_REAL_SORT="$(command -v sort)"
for v6_fault in mark_list mark_save mark6 mark_sort neighbors rank_sort; do
    test_start "IPv6 读取失败保留分类器、MARK 与已确认快照 ($v6_fault)"
    mock_setup
    v6_state_bind
    v6_mark="MAC $v6_fault_mac MARK xset 0x00850000/0x00ff0000"
    if [ "$v6_fault" = mark_save ] || [ "$v6_fault" = mark6 ]; then
        v6_mark="-A HNC_MARK -m mac --mac-source $v6_fault_mac -j MARK --set-xmark 0x00850000/0x00ff0000"
    fi
    if [ "$v6_fault" = mark6 ]; then
        mock_set_stdout iptables ""
        echo "$v6_mark" > "$HNC_DIR/tc-ip6tables"
    else
        mock_set_stdout iptables "$v6_mark"
        : > "$HNC_DIR/tc-ip6tables"
    fi
    echo "2408:1::5 dev wlan2 lladdr $v6_fault_mac REACHABLE" > "$HNC_DIR/tc-neigh6"
    v6_snap="$HNC_DIR/run/v6/$v6_fault_mac"
    if ! v6_fault_run || ! grep -q '2408:1::5' "$v6_snap" || ! grep -q '2408:1::5' "$HNC_DIR/tc-ip6tables" ||
       ! grep -q 'flowid 1:5' "$HNC_DIR/tc-wlan2.filters"; then
        test_fail "missing baseline"
        mock_teardown
        continue
    fi
    for v6_file in "$v6_snap" "$HNC_DIR/tc-wlan2.filters" "$HNC_DIR/tc-ip6tables"; do
        cp "$v6_file" "$HNC_DIR/$(basename "$v6_file").old"
    done
    {
        echo "#!$HNC_TEST_SH"
        cat <<'AWK'
case "$V6_PARSER_FAULT:$*" in
    mark6:*'/--mac-source/'*)
        input=$(cat)
        if [ -n "$input" ]; then
            echo hit > "$HNC_DIR/fault-hit"
            exit 2
        fi
        exit 0 ;;
    mark_list:*'/MAC/'*'/MARK/'*|mark_save:*'/--mac-source/'*|neighbors:*'split(prev,items,'*)
        echo hit > "$HNC_DIR/fault-hit"
        exit 2 ;;
esac
exec "$V6_REAL_AWK" "$@"
AWK
    } > "$MOCK_BIN_DIR/awk"
    {
        echo "#!$HNC_TEST_SH"
        cat <<'SORT'
if [ "$V6_PARSER_FAULT:$*" = mark_sort:-u ] || [ "$V6_PARSER_FAULT:$*" = "rank_sort:-k1,1nr -k2,2nr -k3,3" ]; then
    echo hit > "$HNC_DIR/fault-hit"
    exit 2
fi
exec "$V6_REAL_SORT" "$@"
SORT
    } > "$MOCK_BIN_DIR/sort"
    chmod +x "$MOCK_BIN_DIR/awk" "$MOCK_BIN_DIR/sort"
    : > "$MOCK_LOG"
    v6_rc=0
    V6_PARSER_FAULT=$v6_fault v6_fault_run || v6_rc=$?
    if [ "$v6_rc" != 0 ] && [ -s "$HNC_DIR/fault-hit" ] &&
       cmp -s "$v6_snap" "$HNC_DIR/$v6_fault_mac.old" &&
       cmp -s "$HNC_DIR/tc-wlan2.filters" "$HNC_DIR/tc-wlan2.filters.old" &&
       cmp -s "$HNC_DIR/tc-ip6tables" "$HNC_DIR/tc-ip6tables.old" &&
       ! grep -Eq 'filter (del|add|replace) | -[AD] HNC_MARK ' "$MOCK_LOG" &&
       v6_fault_run; then
        test_pass
    else
        test_fail "rc=$v6_rc parser=$(cat "$HNC_DIR/fault-hit" 2>/dev/null) deletes=$(grep -Ec 'filter del | -D HNC_MARK ' "$MOCK_LOG")"
    fi
    mock_teardown
done
unset V6_REAL_AWK V6_REAL_SORT
