#!/system/bin/sh
# 现有设备双向类仍被限速占用。模拟部分 tc 隐去零延迟的抖动，独立核对
# 替身保存的实际参数和脚本回执。所有网卡、命令和运行记录均来自临时目录。
. "$HNC_REPO_ROOT/test/fixtures/tc_env.sh"

jitter_set620() {
    tc_state_run set_delay wlan2 5 0 "$1" "${2:-0}" 192.168.43.5 strict > "$HNC_DIR/out"
}

jitter_env620() {
    tc_state_env
    tc_state_caps true ifb_htb
    for jitter_side in wlan2 ifb0; do
        echo 'netem delay 0ms limit 100' > "$HNC_DIR/tc-$jitter_side.leaf"
        [ "$2" != visible ] || touch "$HNC_DIR/tc-$jitter_side.visible"
    done
    if [ "$3" != 0 ]; then jitter_set620 "$3" || return 1; fi
    echo "$1" > "$HNC_DIR/fault"
    mv "$MOCK_BIN_DIR/tc" "$MOCK_BIN_DIR/tc.real" || return 1
    { echo "#!$HNC_TEST_SH"; cat <<'WRAP'
real=${0%/*}/tc.real
read -r dev < "$HNC_DIR/fault"
case "$1 $2 $4" in
    "qdisc replace $dev")
        "$real" "$@" || exit $?
        touch "$HNC_DIR/armed"
        exit 0 ;;
    "qdisc show $dev")
        if [ -f "$HNC_DIR/armed" ] && [ ! -f "$HNC_DIR/fired" ]; then
            touch "$HNC_DIR/fired"
            if [ -f "$HNC_DIR/switch" ]; then
                echo 17 > "$HNC_SYS_NET/$dev/ifindex"
                echo '17 0 93 0' > "$HNC_DIR/run/tc_netem_$dev.5"
                echo 'netem delay 0ms 93ms 25% limit 100' > "$HNC_DIR/tc-$dev.leaf"
            fi
            exit 2
        fi ;;
esac
exec "$real" "$@"
WRAP
    } > "$MOCK_BIN_DIR/tc"
    chmod +x "$MOCK_BIN_DIR/tc"
}

jitter_zero620() {
    grep -qx 'netem delay 0ms limit 100' "$HNC_DIR/tc-$1.leaf" &&
        [ ! -e "$HNC_DIR/run/tc_netem_$1.5" ]
}

for dev in wlan2 ifb0; do
    for display in hidden visible; do
        test_start "纯抖动：$dev 写后首次读取失败 ($display)，回滚或单向降级必须清掉实际抖动"
        jitter_env620 "$dev" "$display" 0
        rc=0
        jitter_set620 15 || rc=$?
        if [ "$dev" = wlan2 ]; then
            [ "$rc" = 1 ] && grep -qx DELAY_ROLLBACK=ok "$HNC_DIR/out" && jitter_zero620 wlan2
        else
            [ "$rc" = 0 ] && grep -qx DELAY_APPLY_MODE=egress_only "$HNC_DIR/out" &&
                grep -q 'delay 0ms 15ms' "$HNC_DIR/tc-wlan2.leaf"
        fi
        if [ "$?" = 0 ] && [ -f "$HNC_DIR/fired" ] && jitter_zero620 ifb0 &&
            jitter_set620 0 && grep -qx DELAY_VERIFY=verified "$HNC_DIR/out" &&
            jitter_zero620 wlan2 && jitter_zero620 ifb0; then test_pass
        else test_fail "发出回执时仍残留抖动，或后续清理失败，rc=$rc"; fi
        mock_teardown
    done
done

for new in 15 0; do
    test_start "纯抖动：原值 5ms 改成 ${new}ms 后读取失败，无法核实的旧抖动不能报回滚完成"
    jitter_env620 wlan2 hidden 5
    rc=0
    jitter_set620 "$new" || rc=$?
    if [ "$rc" = 14 ] && [ -f "$HNC_DIR/fired" ] && [ -f "$HNC_DIR/run/tc_restore_pending" ] &&
        ! grep -q DELAY_ROLLBACK=ok "$HNC_DIR/out" &&
        grep -q 'delay 0ms 5ms' "$HNC_DIR/tc-wlan2.leaf" &&
        grep -q 'delay 0ms 5ms' "$HNC_DIR/tc-ifb0.leaf" &&
        jitter_set620 0 && jitter_zero620 wlan2 && jitter_zero620 ifb0; then test_pass
    else test_fail "未恢复原值、误报已核实或无法再次清除，rc=$rc"; fi
    mock_teardown
done

test_start "纯抖动：命令返回成功却未真正写入，不能保存假抖动记录"
jitter_env620 none hidden 0
touch "$HNC_DIR/tc-wlan2.qdisc-ignore"
if ! jitter_set620 15 && jitter_zero620 wlan2 && jitter_zero620 ifb0 &&
    [ ! -e "$HNC_DIR/run/tc_delay_5" ]; then test_pass
else test_fail "没有更换叶子时接受了不可见的抖动"; fi
mock_teardown

test_start "纯抖动：同值再次下发保持未核实，转纯丢包不得保留隐藏抖动"
jitter_env620 none hidden 15
if jitter_set620 15 && grep -qx DELAY_VERIFY=applied "$HNC_DIR/out" &&
    jitter_set620 0 1.25 && grep -qx DELAY_VERIFY=verified "$HNC_DIR/out" &&
    grep -qx 'netem delay 0ms loss 1.25% limit 100' "$HNC_DIR/tc-wlan2.leaf" &&
    grep -qx 'netem delay 0ms loss 1.25% limit 100' "$HNC_DIR/tc-ifb0.leaf"; then test_pass
else test_fail "同值回执或纯丢包切换错误"; fi
mock_teardown

test_start "纯抖动：无法保存抖动保护记录时不留下不可见的新参数"
jitter_env620 none hidden 0
mkdir "$HNC_DIR/run/tc_netem_wlan2.5"
if ! jitter_set620 15 && grep -qx 'netem delay 0ms limit 100' "$HNC_DIR/tc-wlan2.leaf" &&
    jitter_zero620 ifb0 && [ -d "$HNC_DIR/run/tc_netem_wlan2.5" ]; then test_pass
else test_fail "持久化失败后残留不可见的抖动或覆盖原目录"; fi
mock_teardown

test_start "纯抖动：写后热点换代，不改新一代队列或记录"
jitter_env620 wlan2 hidden 0
touch "$HNC_DIR/switch"
rc=0
jitter_set620 15 || rc=$?
if [ "$rc" = 14 ] && [ -f "$HNC_DIR/fired" ] && jitter_zero620 ifb0 &&
    grep -qx '17 0 93 0' "$HNC_DIR/run/tc_netem_wlan2.5" &&
    grep -q 'delay 0ms 93ms' "$HNC_DIR/tc-wlan2.leaf"; then test_pass
else test_fail "误改新接口或未清理原上行，rc=$rc"; fi
mock_teardown

test_start "纯抖动：脚本恢复时不可核验仅报部分完成，回显恢复后再升为已核实"
jitter_env620 none hidden 0
echo '{"devices":{"aa:bb:cc:00:00:05":{"mark_id":5,"delay_enabled":true,"jitter_ms":15}}}' > "$HNC_DIR/data/rules.json"
echo '{"aa:bb:cc:00:00:05":{"ip":"192.168.43.5","iface":"wlan2","online":true}}' > "$HNC_DIR/data/devices.json"
rc=0
tc_state_run restore wlan2 > "$HNC_DIR/report" || rc=$?
if [ "$rc" = 8 ] && grep -qx DELAY_VERIFY=applied "$HNC_DIR/report" &&
    grep -q '^RESTORE_VERIFY=partial ' "$HNC_DIR/report" &&
    grep -qx 'wlan2 5 netem_unconfirmed' "$HNC_DIR/run/tc_restore_partial" &&
    [ ! -e "$HNC_DIR/run/tc_restore_pending" ] &&
    touch "$HNC_DIR/tc-wlan2.visible" "$HNC_DIR/tc-ifb0.visible" &&
    tc_state_run restore wlan2 > "$HNC_DIR/report" &&
    grep -qx DELAY_VERIFY=verified "$HNC_DIR/report" &&
    grep -q '^RESTORE_VERIFY=verified ' "$HNC_DIR/report" &&
    [ ! -e "$HNC_DIR/run/tc_restore_partial" ]; then test_pass
else test_fail "脚本恢复丢失抖动核验状态、反复重试或未晋级，rc=$rc"; fi
mock_teardown

test_start "纯抖动：写入后无法保存数值记录，仍要撤销不可见的新参数"
jitter_env620 none hidden 0
JITTER_REAL_MV=$(command -v mv)
export JITTER_REAL_MV
{ echo "#!$HNC_TEST_SH"; cat <<'WRAP'
if [ "$3" = "$HNC_DIR/run/tc_netem_wlan2.5" ] && grep -qx '5 0 15 0' "$2"; then
    touch "$HNC_DIR/failed_save"
    exit 1
fi
exec "$JITTER_REAL_MV" "$@"
WRAP
} > "$MOCK_BIN_DIR/mv"
chmod +x "$MOCK_BIN_DIR/mv"
if ! jitter_set620 15 && [ -f "$HNC_DIR/failed_save" ] &&
    jitter_zero620 wlan2 && jitter_zero620 ifb0 && [ ! -e "$HNC_DIR/run/tc_delay_5" ]; then test_pass
else test_fail "写后持久化故障未触发或旧队列未恢复"; fi
unset JITTER_REAL_MV
mock_teardown

test_start "纯抖动：写后进程中断，调速不覆盖未核实的抖动，下次清除能恢复"
jitter_env620 none hidden 0
echo '5 pending' > "$HNC_DIR/run/tc_netem_wlan2.5"
echo 'netem delay 0ms 15ms 25% limit 100' > "$HNC_DIR/tc-wlan2.leaf"
if tc_state_run set_limit wlan2 5 3 3 192.168.43.5 > "$HNC_DIR/limit" &&
    grep -q 'delay 0ms 15ms' "$HNC_DIR/tc-wlan2.leaf" &&
    jitter_set620 0 && grep -qx DELAY_VERIFY=verified "$HNC_DIR/out" &&
    jitter_zero620 wlan2 && jitter_zero620 ifb0; then test_pass
else test_fail "中断后的保护丢失或无法再次清除"; fi
mock_teardown
