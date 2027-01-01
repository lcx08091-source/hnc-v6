#!/system/bin/sh
# 用独立的 tc_manager 替身验证看门狗的行为。内核读回由 tc_manager 专项测试验证。
wd_seed() {
    mock_setup
    WD="$HNC_TEST_DIR"
    export HNC_SYS_NET="$WD/net"
    mkdir -p "$HNC_SYS_NET/wlan2" "$HNC_SYS_NET/ap0"
    echo 5 > "$HNC_SYS_NET/wlan2/ifindex"
    echo 9 > "$HNC_SYS_NET/ap0/ifindex"
    echo ACTIVE:wlan2 > "$WD/run/hnc_state"
    echo wlan2 > "$WD/run/iface.cache"
    echo '{"hotspot_iface":"auto","devices":{}}' > "$WD/data/rules.json"
    echo '{"tc_htb":true,"uplink_supported":true}' > "$WD/run/capabilities.json"
    for f in iptables_manager whitelist_sync quic_block_sync connblock_sync encdns_sync webui_guard \
             hnc_offload_guard apply_app_limits apply_app_qos; do echo 'exit 0' > "$WD/bin/$f.sh"; done
    echo 'echo wlan2' > "$WD/bin/device_detect.sh"
    echo 'case "$1" in targets) printf "wlan2 5\nap0 9\n" ;; *) echo wlan2 ;; esac' > "$WD/bin/hnc_iface.sh"
    echo 'echo "json_set $*" >> "$HNC_DIR/run/order"' > "$WD/bin/json_set.sh"
    echo 'echo "probe $HNC_PROBE_IFACE" >> "$HNC_DIR/run/order"' > "$WD/bin/capability_probe.sh"
    chmod +x "$WD/bin/capability_probe.sh"
    cat > "$WD/bin/tc_manager.sh" <<'MOCK'
echo "$*" >> "$HNC_DIR/run/order"
case "$1" in
    ensure_ingress) [ -e "$HNC_DIR/run/partial" ] || echo TC_IFB_PATH=verified ;;
esac
if [ -f "$HNC_DIR/run/$1.rc" ]; then exit "$(cat "$HNC_DIR/run/$1.rc")"; fi
exit 0
MOCK
    : > "$WD/run/order"
}
wd_act() { HNC_DIR="$WD" sh "$HNC_REPO_ROOT/bin/watchdog.sh" action "$@" >/dev/null 2>&1; }
wd_calls() { tr '\n' '|' < "$WD/run/order"; }

test_start "watchdog: 上行修复不直改共享 IFB，完整验证后才恢复设备规则"
wd_seed
wd_act tc_uplink_healthy wlan2; rc=$?
assert_eq 0 "$rc" "已验证的路径应恢复" && \
    assert_eq "ensure_ingress wlan2|restore wlan2|" "$(wd_calls)" "由带锁的 tc_manager 验证及恢复" && \
    assert_mock_not_called "qdisc del dev ifb0" "不能删除共享 IFB 根" && test_pass
mock_teardown

test_start "watchdog: 命令成功却无验证标记，计入故障并限频"
wd_seed
touch "$WD/run/partial"
wd_act tc_uplink_healthy wlan2; rc=$?
wd_act tc_uplink_healthy wlan2; rc2=$?
assert_eq '1,75' "$rc,$rc2" "首轮失败、次轮退避" && \
    assert_eq "ensure_ingress wlan2|" "$(wd_calls)" "未读回不能恢复" && \
    assert_eq 1 "$(cat "$WD/run/uplink_fail_count")" "退避不能清空失败计数" && test_pass
mock_teardown

test_start "watchdog: 旧口清理失败不能迁移覆盖所属口"
wd_seed
echo 12 > "$WD/run/cleanup.rc"
wd_act migrate wlan2 ap0 192.168.43.1; rc=$?
assert_eq 12 "$rc" "锁冲突需下轮重试" && \
    assert_eq "cleanup wlan2|" "$(wd_calls)" "不能执行新接口命令" && \
    assert_eq "ACTIVE:wlan2" "$(cat "$WD/run/hnc_state")" "保留旧口供下轮续作" && test_pass
mock_teardown

test_start "watchdog: 迁移先清旧口再重测，不覆盖用户自动偏好，部分成功明示"
wd_seed
echo 8 > "$WD/run/restore.rc"
wd_act migrate wlan2 ap0 192.168.43.1; rc=$?
assert_eq 8 "$rc" "部分恢复必须传回退出码" && \
    assert_eq "cleanup wlan2|probe ap0|init ap0|restore ap0|" "$(wd_calls)" "旧口已清理且偏好未被改写" && \
    assert_eq "ACTIVE:ap0" "$(cat "$WD/run/hnc_state")" "真实活动口仍应更新" && test_pass
mock_teardown

test_start "watchdog: 过期重放和恶意接口名不能调用控制器"
wd_seed
wd_act restore_rules ap0; rc=$?
wd_act tc_uplink_healthy '../wlan2'; rc2=$?
assert_eq "75,64" "$rc,$rc2" "过期和非法动作返回具体错误" && \
    assert_eq "" "$(wd_calls)" "未获授权不触网" && test_pass
mock_teardown
