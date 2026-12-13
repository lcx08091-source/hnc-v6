#!/system/bin/sh
# test/unit/test_iptables_tc.sh — iptables_manager.sh 和 tc_manager.sh 单元测试
# 这些测试使用 mock 命令(shell function),不调用真实 iptables/tc

IPT_MGR="$HNC_REPO_ROOT/bin/iptables_manager.sh"
TC_MGR="$HNC_REPO_ROOT/bin/tc_manager.sh"

# helper: 在隔离环境跑 iptables_manager
ipt() {
    HNC_DIR="$HNC_TEST_DIR" sh "$IPT_MGR" "$@"
}
tcm() {
    HNC_DIR="$HNC_TEST_DIR" sh "$TC_MGR" "$@"
}

. "$HNC_REPO_ROOT/test/helpers/iptables_mock.sh"
_ipt_mark_start() {
    mock_setup
    install_iptables_mock "$MOCK_BIN_DIR"
    for _ipt_cmd in iptables ip6tables; do
        printf '%s\n' '-P FORWARD ACCEPT' '-N HNC_MARK' '-N HNC_STATS' > "$HNC_TEST_DIR/run/$_ipt_cmd.mangle"
    done
}

# ═══ iptables_manager.sh: mark_device ════════════════════
test_start "mark_device with valid params calls iptables -A HNC_MARK"
_ipt_mark_start
ipt mark 192.168.43.5 aa:bb:cc:dd:ee:ff 1 >/dev/null 2>&1
assert_mock_called "iptables|" && \
    assert_mock_called "mangle -A HNC_MARK" &&
    grep -q '^-A HNC_MARK -d 192.168.43.5 ' "$HNC_TEST_DIR/run/iptables.mangle" && test_pass
mock_teardown

test_start "mark_device with empty IP returns error"
_ipt_mark_start
ipt mark "" aa:bb:cc:dd:ee:ff 1 >/dev/null 2>&1
rc=$?
assert_exit_nonzero "$rc" "should fail with empty ip" && test_pass
mock_teardown

test_start "mark_device generates orthogonal mark hex (mark_id=1 → 0x00810000/0x00ff0000)"
_ipt_mark_start
ipt mark 192.168.43.5 aa:bb:cc:dd:ee:ff 1 >/dev/null 2>&1
assert_mock_called "MARK --set-xmark 0x00810000/0x00ff0000" "should use 0x00810000/0x00ff0000 for mark_id=1" && \
    assert_mock_not_called "MARK --set-mark" "must never overwrite low 16 netd bits" && test_pass
mock_teardown

test_start "mark_device generates orthogonal mark hex (mark_id=59 → 0x00bb0000/0x00ff0000)"
_ipt_mark_start
ipt mark 192.168.43.5 aa:bb:cc:dd:ee:ff 59 >/dev/null 2>&1
assert_mock_called "MARK --set-xmark 0x00bb0000/0x00ff0000" "should use 0x00bb0000/0x00ff0000 for mark_id=59" && test_pass
mock_teardown

test_start "mark_device sets src+mac filter (precise)"
_ipt_mark_start
ipt mark 192.168.43.5 aa:bb:cc:dd:ee:ff 1 >/dev/null 2>&1
assert_mock_called "192.168.43.5" && \
    assert_mock_called "aa:bb:cc:dd:ee:ff" && test_pass
mock_teardown

test_start "mark_device sets HNC_STATS for traffic accounting"
_ipt_mark_start
ipt mark 192.168.43.5 aa:bb:cc:dd:ee:ff 1 >/dev/null 2>&1
assert_mock_called "HNC_STATS" && test_pass
mock_teardown

# ═══ v3.4.11 P1-4 GC stale IP rules ═════════════════════
test_start "mark_device gc strips old IPs for same MAC"
_ipt_mark_start
cat >> "$HNC_TEST_DIR/run/iptables.mangle" <<'RULES'
-A HNC_MARK -s 192.168.43.5/32 -m mac --mac-source aa:bb:cc:dd:ee:ff -j MARK --set-xmark 0x00810000/0x00ff0000
-A HNC_MARK -d 192.168.43.5/32 -j MARK --set-xmark 0x00810000/0x00ff0000
RULES
ipt mark 192.168.43.99 aa:bb:cc:dd:ee:ff 1 >/dev/null 2>&1
assert_exit_zero "$?" && assert_mock_called "192.168.43.5" "should reference old IP for cleanup" &&
    ! grep -q '^-A HNC_MARK -[sd] 192.168.43.5/' "$HNC_TEST_DIR/run/iptables.mangle" &&
    grep -q '^-A HNC_MARK -d 192.168.43.99 ' "$HNC_TEST_DIR/run/iptables.mangle" && test_pass
mock_teardown

# ═══ unmark_device ═══════════════════════════════════════
_ipt_prepare_old_mark() {
    install_iptables_mock "$MOCK_BIN_DIR"
    cat > "$HNC_TEST_DIR/run/iptables.mangle" <<'RULES'
-P FORWARD ACCEPT
-N HNC_MARK
-A HNC_MARK -d 192.168.43.5/32 -j MARK --set-xmark 0x810000/0xff0000
RULES
}
test_start "unmark_device deletes mark rules"
mock_setup
_ipt_prepare_old_mark
ipt unmark 192.168.43.5 aa:bb:cc:dd:ee:ff 1 >/dev/null 2>&1
assert_exit_zero "$?" && assert_mock_called "mangle -D HNC_MARK" &&
    ! grep -q '^-A HNC_MARK ' "$HNC_TEST_DIR/run/iptables.mangle" && test_pass
mock_teardown

# 模拟“读完快照之后规则被其他任务清理”的竞态。-D 返回非零，-S 可验证规则已经不存在。
test_start "unmark_device returns 0 even when all iptables -D fail (idempotent cleanup)"
mock_setup
_ipt_prepare_old_mark
echo 'gone mangle -D ' > "$HNC_TEST_DIR/ipt.fault"
ipt unmark 192.168.43.5 aa:bb:cc:dd:ee:ff 1 >/dev/null 2>&1
assert_exit_zero "$?" "unmark_device must return 0 when iptables fails (idempotent)" &&
    assert_mock_called "mangle -D HNC_MARK" && ! grep -q '^-A HNC_MARK ' "$HNC_TEST_DIR/run/iptables.mangle" && test_pass
mock_teardown

test_start "blacklist_remove returns 0 even when all iptables -D fail (idempotent cleanup)"
mock_setup
install_iptables_mock "$MOCK_BIN_DIR"
cat > "$HNC_TEST_DIR/run/iptables.filter" <<'RULES'
-P FORWARD ACCEPT
-N HNC_CTRL
-A HNC_CTRL -m mac --mac-source aa:bb:cc:dd:ee:ff -j DROP
RULES
echo 'gone filter -D ' > "$HNC_TEST_DIR/ipt.fault"
ipt blacklist_remove 192.168.43.5 aa:bb:cc:dd:ee:ff >/dev/null 2>&1
assert_exit_zero "$?" "blacklist_remove must return 0 when iptables fails (idempotent)" &&
    assert_mock_called "filter -D HNC_CTRL" && ! grep -q '^-A HNC_CTRL ' "$HNC_TEST_DIR/run/iptables.filter" && test_pass
mock_teardown

test_start "whitelist_remove returns 0 even when all iptables -D fail (idempotent cleanup)"
mock_setup
mock_set_exit iptables 1
mock_set_exit ip6tables 1
ipt whitelist_remove 192.168.43.5 aa:bb:cc:dd:ee:ff >/dev/null 2>&1
assert_exit_zero "$?" "whitelist_remove must return 0 when iptables fails (idempotent)" && test_pass
mock_teardown

# ═══ tc_manager.sh: set_limit ════════════════════════════
. "$HNC_REPO_ROOT/test/fixtures/tc_env.sh"
test_tc_single_device() {
    tc_state_env
    echo "$1" > "$HNC_DIR/tc-cid"
    rm -f "$HNC_DIR/tc-wlan2.rate" "$HNC_DIR/tc-ifb0.rate" "$HNC_DIR/tc-wlan2.leaf" "$HNC_DIR/tc-ifb0.leaf"
}
test_start "set_limit calls tc class for download direction"
test_tc_single_device 100
tcm set_limit wlan2 1 10 0 192.168.43.5 >/dev/null 2>&1
assert_exit_zero "$?" "下行限速失败" && assert_mock_called "class add dev wlan2 parent 1:1 classid 1:100" && test_pass
mock_teardown

test_start "set_limit calls tc class for upload direction (ifb0)"
test_tc_single_device 100
tcm set_limit wlan2 1 0 10 192.168.43.5 >/dev/null 2>&1
assert_exit_zero "$?" "上行限速失败" && assert_mock_called "class add dev ifb0 parent 1:1 classid 1:100" "upload should use ifb0" && test_pass
mock_teardown

test_start "set_limit with both dl and ul touches both interfaces"
test_tc_single_device 100
tcm set_limit wlan2 1 5 10 192.168.43.5 >/dev/null 2>&1
assert_mock_called "wlan2" && \
    assert_mock_called "ifb0" && test_pass
mock_teardown

test_start "set_limit with 0 dl 0 ul does not crash"
test_tc_single_device 100
tcm set_limit wlan2 1 0 0 192.168.43.5 >/dev/null 2>&1
rc=$?
assert_eq "0" "$rc" "should succeed with all-zero" && test_pass
mock_teardown

# ═══ set_delay ═══════════════════════════════════════════
test_start "set_delay with delay only generates netem"
test_tc_single_device 100
tcm set_delay wlan2 1 100 0 0 192.168.43.5 >/dev/null 2>&1
assert_exit_zero "$?" && assert_mock_called "netem" && test_pass
mock_teardown

# v3.4.11 P0-3 回归: loss-only 必须有效
test_start "set_delay with loss-only (delay=0 jitter=0 loss=5) still generates netem"
test_tc_single_device 100
tcm set_delay wlan2 1 0 0 5 192.168.43.5 >/dev/null 2>&1
# v3.4.11 P0-3 回归: 必须调用 tc qdisc 设 netem,且参数包含 loss
assert_exit_zero "$?" && assert_mock_called "netem" "loss-only must produce netem qdisc" && \
    assert_mock_called "loss" "must include loss param" && test_pass
mock_teardown

test_start "set_delay with all zero clears delay"
test_tc_single_device 100
tcm set_delay wlan2 1 0 0 0 192.168.43.5 >/dev/null 2>&1
rc=$?
assert_eq "0" "$rc" "should succeed" && test_pass
mock_teardown

# ═══ v3.4.12 clsact ingress filter parent ═══════════════
test_start "init_tc on clsact attaches the ingress filter with the ingress alias"
tc_state_env
touch "$HNC_DIR/tc-wlan2.no-redirect"
out=$(tcm init wlan2 2>&1)
# v5.11: 期望已变更 —— hotfix3 真机验证 ColorOS 的 tc 不认 parent ffff:fff2,
# 只认 ingress 简写(见 tc_manager.sh 注释), 代码早已改用 "filter add dev <if> ingress"。
output=$(cat "$MOCK_LOG" 2>/dev/null)
assert_contains "$out" "TC_IFB_PATH=verified" && \
assert_contains "$output" "filter add dev wlan2 ingress prio 2" "clsact: mirred filter must use ingress prio 2" && \
    assert_not_contains "$output" "parent ffff:fff2" "ColorOS tc rejects parent ffff:fff2" && test_pass
mock_teardown

test_start "init_tc on legacy ingress uses bare ffff:"
tc_state_env
rm -f "$HNC_DIR/tc-wlan2.clsact"
touch "$HNC_DIR/tc-wlan2.no-redirect" "$HNC_DIR/tc-wlan2.ingress-qdisc"
out=$(tcm init wlan2 2>&1)
assert_contains "$out" "TC_IFB_PATH=verified" && assert_mock_called "filter add dev wlan2 ingress prio 2" && test_pass
mock_teardown

# ═══ remove_device ═══════════════════════════════════════
test_start "remove_device deletes class on both interfaces"
tc_state_env
tcm remove wlan2 5 >/dev/null 2>&1
assert_exit_zero "$?" && \
    assert_mock_called "class del dev wlan2 classid 1:5" && \
    assert_mock_called "class del dev ifb0 classid 1:5" && test_pass
mock_teardown

# ═══ HTB rate calculation ═════════════════════════════════
test_start "set_limit with 24 Mbps generates correct rate string"
test_tc_single_device 59
tcm set_limit wlan2 59 0 24 192.168.43.5 >/dev/null 2>&1
# HNC 内部用 kbit 表示(24Mbps = 24000kbit)
# 同时验证 ifb0 上的 class 1:59 被建好
assert_exit_zero "$?" "24 Mbps 下发失败" && assert_mock_called "24000kbit" "rate should be 24000kbit (=24Mbps)" && \
    assert_mock_called "1:59" "should target class 1:59 (mark_id=59)" && test_pass
mock_teardown
