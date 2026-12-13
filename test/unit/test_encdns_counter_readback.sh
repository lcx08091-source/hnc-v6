#!/system/bin/sh
# 真实 encdns_sync.sh；完全隔离的 -v -S / -nvxL 只读快照。
enc_count_seed() {
    test_start "$1"
    mock_setup
    export HNC_DIR="$HNC_TEST_DIR"
    # 依赖缺失时不得执行任何命令。预建审计日志，避免把 grep 读取错误当成没有写操作。
    : > "$HNC_DIR/counters.log" || return 1
    count4="$HNC_DIR/count4"
    count6="$HNC_DIR/count6"
    cat > "$HNC_DIR/counter.sh" <<'MOCK'
db="$HNC_DIR/count$1"; shift
echo "$*" >> "$HNC_DIR/counters.log"
case " $* " in
    *" -S "*) if [ -s "$db.error" ]; then cat "$db.error" >&2; exit 3; fi; cat "$db" ;;
    *" -nvxL "*) for ch in "$@"; do :; done; cat "$db.$ch" ;;
    *) exit 4 ;;
esac
MOCK
    cat > "$count4" <<'ROWS'
-P FORWARD ACCEPT -c 77 5000
-N HNC_ENCDNS
-N HNC_ENCDNS_DOT
-N HNC_ENCDNS_STRICT
-A INPUT -c 200 300 -j HNC_ENCDNS
-A FORWARD -c 100 200 -j HNC_ENCDNS
-A HNC_ENCDNS -i wlan2 -p tcp -m tcp --dport 853 -c 1 10 -j HNC_ENCDNS_DOT
-A HNC_ENCDNS -i wlan2 -p udp -m udp --dport 853 -c 2 20 -j HNC_ENCDNS_DOT
-A HNC_ENCDNS_DOT -p tcp -m tcp --dport 853 -c 3 3000000000 -j REJECT --reject-with tcp-reset
-A HNC_ENCDNS_DOT -p udp -m udp --dport 853 -c 7 500 -j DROP
-A HNC_ENCDNS_STRICT -c 2 200 -j HNC_ENCDNS_DOT
-A HNC_ENCDNS_FOREIGN -m tcp --dport 4430 -c 99 99 -j DROP
ROWS
    cp "$count4" "$count6"
}
enc_count_call() {
    count_rc=0
    count_out=$(HNC_IPT="sh $HNC_DIR/counter.sh 4" HNC_IP6T="sh $HNC_DIR/counter.sh 6" \
        sh "$HNC_DIR/bin/encdns_sync.sh" --counters 2>> "$HNC_DIR/err") || count_rc=$?
}
enc_count_seed "加密 DNS 计数：双栈逐规则读取，跳转计数和外部相似名称不重复相加"
enc_count_call
if [ "$count_rc" = 0 ] && printf '%s' "$count_out" | grep -q '"total_pkts":20,"total_bytes":6000001000,"v4_pkts":10,"v6_pkts":10' &&
    [ "$(wc -l < "$HNC_DIR/counters.log")" = 2 ]; then test_pass
else test_fail "rc=$count_rc out=$count_out"; fi
mock_teardown

for error in denied timeout empty unavailable missing_family missing_leaf invalid_counter external stale selector duplicate legacy_read dependency old_iface wrong_family partial unknown; do
    enc_count_seed "加密 DNS 计数：$error 不伪造 0 包，不修改配置"
    case "$error" in
        denied) echo 'Permission denied' > "$count6.error" ;;
        timeout) echo 'lock timeout' > "$count4.error" ;;
        empty) : > "$count6" ;;
        unavailable) rm "$count4" ;;
        missing_family) echo '-P FORWARD ACCEPT' > "$count6" ;;
        missing_leaf) sed -i '/^-N HNC_ENCDNS_DOT$/d' "$count6" ;;
        invalid_counter) sed -i 's/3 3000000000/3 NaN/' "$count4" ;;
        external) echo '-A FORWARD -i other0 -c 3 33 -j HNC_ENCDNS' >> "$count4" ;;
        stale) sed -i '/^-A HNC_ENCDNS_STRICT /d' "$count6" ;;
        selector) sed -i 's/dport 853 -c 3/dport 4430 -c 3/' "$count6" ;;
        duplicate) echo '-A INPUT -c 0 0 -j HNC_ENCDNS' >> "$count4" ;;
        dependency) rm "$HNC_DIR/bin/hnc_filter_verify.sh" ;;
        old_iface) echo ACTIVE:wlan8 > "$HNC_DIR/run/hnc_state" ;;
        wrong_family) sed -i 's/wlan2/wlan3/g' "$count6" ;;
        partial) sed -i '/dport 853 -c 2/d' "$count6" ;;
        unknown) sed -i '/-A HNC_ENCDNS_DOT.* -c 3/s/ -c 3 3000000000//' "$count4" ;;
        legacy_read) sed -i -E 's/ -c [0-9]+ [0-9]+//g' "$count4" ;;
    esac
    enc_count_call
    if [ "$count_rc" = 14 ] && printf '%s' "$count_out" | grep -Eq '^ENCDNS_COUNTERS=unavailable reason=[a-z_46]+$' &&
        awk -v dep="$error" '
            $0 != "-v -t filter -S" && $0 !~ /^-t filter -nvxL HNC_ENCDNS_(DOT|STRICT)$/ {bad=1}
            END {exit (bad || (dep=="dependency" ? NR!=0 : NR==0))}
        ' "$HNC_DIR/counters.log"; then test_pass
    else test_fail "rc=$count_rc out=$count_out"; fi
    mock_teardown
done

enc_count_seed "加密 DNS 计数：明确无 IPv6 filter 不影响 IPv4 真实零流量"
echo 'Table does not exist' > "$count6.error"
sed -i -E 's/ -c [0-9]+ [0-9]+/ -c 0 0/g' "$count4"
enc_count_call
assert_eq 0 "$count_rc" && assert_contains "$count_out" '"chain":true,"v6":false' &&
    assert_contains "$count_out" '"total_pkts":0,"total_bytes":0' && test_pass
mock_teardown

for inactive in empty returns; do
    enc_count_seed "加密 DNS 计数：全局待热点或仅设备关闭覆盖时不显示活跃链 $inactive"
    sed -i '/^-A HNC_ENCDNS /d;s/3 3000000000/0 0/;s/7 500/0 0/' "$count4"
    if [ "$inactive" = returns ]; then
        echo '-A HNC_ENCDNS -m mac --mac-source aa:bb:cc:dd:ee:01 -c 0 0 -j RETURN' >> "$count4"
    fi
    cp "$count4" "$count6"
    enc_count_call
    assert_eq 0 "$count_rc" && assert_contains "$count_out" '"chain":false,"v6":true' &&
        assert_contains "$count_out" '"total_pkts":0,"total_bytes":0' && test_pass
    mock_teardown
done
