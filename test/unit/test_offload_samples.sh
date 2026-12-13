#!/system/bin/sh
# BPFFS、网卡、tc 与 sleep 完全是当前临时目录下的替身。
co_seed() {
    mock_setup
    C="$HNC_TEST_DIR"
    M="$C/bpf"
    S="$M/map_offload_tether_stats_map"
    B="$M/map_offload_tether_limit_map"
    mkdir -p "$M" "$C/net/ap0"
    rm -f "$S" "$B" "$C/next" "$C/disappear"
    {
        printf '#!%s\n' "$HNC_TEST_SH"
        cat <<'STUB'
p="$HNC_BPF_TETHER_DIR/map_offload_tether_stats_map"
if [ -e "$HNC_DIR/disappear" ]; then rm -f "$p"; elif [ -f "$HNC_DIR/next" ]; then cat "$HNC_DIR/next" > "$p"; fi
exit 0
STUB
    } > "$MOCK_BIN_DIR/sleep"
    chmod +x "$MOCK_BIN_DIR/sleep"
}
co_run() {
    HNC_DIR="$C" HNC_TEST_MODE=1 HNC_SYS_NET="$C/net" HNC_BPF_TETHER_DIR="$M" \
        sh "$HNC_REPO_ROOT/bin/check_offload.sh" --json
}

test_start "BPF: 缺统计但配额或 tether 挂钩有效，不能据此解除兜底"
co_seed
echo '5: 100' > "$B"
r=$(co_run)
rm -f "$B"
mock_set_stdout tc 'filter protocol ip pref 3 bpf tether_downstream4_rawip'
r2=$(co_run)
assert_contains "$r" '"state":"CAPABLE","available":false,"reason_code":"node_missing"' && \
    assert_contains "$r2" '"state":"CAPABLE","available":false,"reason_code":"node_missing"' && test_pass
mock_teardown

test_start "BPF: 大计数器的实际增量与真实零值"
co_seed
echo "5: {0, 0, 0, 0, 0, 0}" > "$S"
z=$(co_run)
echo "5: {1, 4294967296, 0, 2, 4294967296, 0}" > "$S"
echo "5: {2, 4296015872, 0, 2, 4294967296, 0}" > "$C/next"
a=$(co_run)
assert_contains "$z" '"state":"CAPABLE","available":true,"reason_code":"ok"' && \
    assert_contains "$a" '"state":"ACTIVE","available":true,"reason_code":"tether_bpf_active"' && test_pass
mock_teardown

test_start "BPF: 非法样本、空表、次读消失不可解释为零流量"
co_seed
: > "$S"; z=$(co_run)
echo '5: bad bytes' > "$S"; p=$(co_run)
echo '5: {1, 4096, 0, 2, 1024, 0}' > "$S"
touch "$C/disappear"; d=$(co_run)
assert_contains "$z" '"available":false,"reason_code":"empty_map"' && \
    assert_contains "$p" '"available":false,"reason_code":"parse_error"' && \
    assert_contains "$d" '"available":false,"reason_code":"node_missing"' && test_pass
mock_teardown

test_start "BPF: 计数器回退和索引替换不能用差值证明活跃"
co_seed
echo '5: {1, 4096, 0, 2, 1024, 0}' > "$S"
echo '5: {2, 0, 0, 3, 2000000, 0}' > "$C/next"; d=$(co_run)
echo '7: {2, 10000000, 0, 3, 2000000, 0}' > "$C/next"; i=$(co_run)
assert_contains "$d" '"available":false,"reason_code":"counter_reset"' && \
    assert_contains "$i" '"available":false,"reason_code":"keys_changed"' && test_pass
mock_teardown

test_start "BPF: uint64 边界不因浮点舍入虚报达到活跃阈值"
co_seed
echo "5: {1, 18446744073707000000, 0, 1, 0, 0}" > "$S"
echo "5: {1, 18446744073708048575, 0, 1, 0, 0}" > "$C/next"
a=$(co_run)
echo "5: {1, 18446744073709551616, 0, 1, 0, 0}" > "$C/next"
b=$(co_run)
assert_contains "$a" '"state":"CAPABLE","available":true' && \
    assert_contains "$b" '"available":false,"reason_code":"parse_error"' && test_pass
mock_teardown
