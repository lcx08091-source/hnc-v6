#!/system/bin/sh
# 只检查 Shell 组装的 HTB 参数、读回和补偿。流量与聚合上限须另在真实 netns 验收。
. "$HNC_REPO_ROOT/test/fixtures/tc_env.sh"

children_env() {
    tc_state_env
    tc_state_caps true ifb_htb
    for pair in wlan2.5 ifb0.6; do
        dev=${pair%.*}
        for cid in 9999 100 8; do echo "$cid" > "$HNC_DIR/run/tc_class_owned_$pair.$cid"; done
        cat > "$HNC_DIR/tc-$dev.tree" <<'CLASSES'
class htb 1:1 root rate 1Gbit ceil 1Gbit burst 200Kb cburst 200Kb
class htb 1:9999 parent 1:1 leaf 9999: prio 0 rate 1Gbit ceil 1Gbit burst 200Kb cburst 200Kb
class htb 1:5 parent 1:1 prio 3 rate 20Mbit ceil 20Mbit burst 50Kb cburst 50Kb
class htb 1:100 parent 1:1 prio 2 rate 25Mbit ceil 25Mbit burst 65536b cburst 65536b
class htb 1:8 parent 1:1 prio 3 rate 3Mbit ceil 8Mbit burst 12Kb cburst 16Kb
class htb 1:10 parent 1:1 prio 3 rate 11Mbit ceil 11Mbit burst 25Kb cburst 25Kb
class htb 1:9001 parent 1:8 prio 1 rate 2Mbit ceil 2Mbit burst 4Kb cburst 4Kb
CLASSES
    done
    mv "$MOCK_BIN_DIR/tc" "$MOCK_BIN_DIR/tc.base"
    {
        echo "#!$HNC_TEST_SH"
        cat <<'TC'
tree="$HNC_DIR/tc-$4.tree"
case "$1 $2" in
    "-d class") [ -f "$HNC_DIR/tc-$5.detail" ] || exit 2; cat "$HNC_DIR/tc-$5.detail" ;;
    "class show") echo "tc|$*" >> "$MOCK_LOG"; cat "$tree" ;;
    "class add"|"class change")
        echo "tc|$*" >> "$MOCK_LOG"
        [ "$5" = parent ] && [ "$7" = classid ] && [ "$9" = htb ] || exit 2
        dev=$4
        parent="parent $6"
        [ "$6" != 1: ] || parent=root
        id=$8
        [ ! -f "$tree.ignore-$id" ] || exit 0
        if [ "$2" = change ]; then grep -q "^class htb $id " "$tree" || exit 2; fi
        awk -v id="$id" '$3!=id' "$tree" > "$tree.tmp" || exit 2
        shift 9
        echo "class htb $id $parent $*" >> "$tree.tmp"
        mv "$tree.tmp" "$tree" || exit 2
        if [ -f "$tree.rotate-$id" ]; then echo 71 > "$HNC_SYS_NET/$dev/ifindex"; fi ;;
    *) exec "${0%/*}/tc.base" "$@" ;;
esac
TC
    } > "$MOCK_BIN_DIR/tc"
    chmod +x "$MOCK_BIN_DIR/tc"
    down="$HNC_DIR/tc-wlan2.tree"; up="$HNC_DIR/tc-ifb0.tree"
}
children_on() {
    tc_state_run global_shaper_tune wlan2 10mbit 4mbit > "$HNC_DIR/status"
}
children_check() {
    grep -q "^class htb 1:5 parent 1:1 rate 512bit ceil 20Mbit burst 1600b cburst 50Kb .*prio 3$" "$1" &&
        grep -q "^class htb 1:100 .*rate 512bit ceil 25Mbit burst 1600b cburst 65536b .*prio 2$" "$1" &&
        grep -q "^class htb 1:9999 .*rate 512bit ceil 1Gbit burst 1600b cburst 200Kb quantum 60000 prio 3$" "$1"
}

test_start "双向全局整形折减受管保证，保留设备上限、优先级和其他队列"
children_env
if children_on && children_check "$down" && children_check "$up" &&
    ! grep -Eq 'classid 1:(10|8|9001) ' "$MOCK_LOG" &&
    : > "$MOCK_LOG" && children_on && ! grep -q 'class change' "$MOCK_LOG"; then test_pass
else test_fail "子类读回、归属或重复写入不符"; fi
mock_teardown

test_start "同速率重设也修复后来恢复的等额类，单向和双向撤限保留原设备限速"
children_env
if children_on && sed 's/1:5 parent 1:1 rate 512bit/1:5 parent 1:1 rate 20Mbit/' "$down" > "$down.tmp" &&
    mv "$down.tmp" "$down" && : > "$MOCK_LOG" && children_on && children_check "$down" &&
    [ "$(grep -c 'class change' "$MOCK_LOG")" = 1 ] &&
    tc_state_run global_shaper_tune wlan2 10mbit 0 >/dev/null && children_check "$down" &&
    grep -q '^class htb 1:5 .*rate 20Mbit ceil 20Mbit burst 50Kb cburst 50Kb' "$up" &&
    tc_state_run global_shaper wlan2 off >/dev/null &&
    grep -q '^class htb 1:5 .*rate 20Mbit ceil 20Mbit burst 50Kb cburst 50Kb' "$down" &&
    grep -q '^class htb 1:9999 .*rate 1Gbit ceil 1Gbit burst 200Kb cburst 200Kb prio 0$' "$down"; then test_pass
else test_fail "未重放或撤限改变了原设备上限"; fi
mock_teardown

test_start "全局已生效时后设设备上下行，撤销设备上传不解除全局控制"
children_env
if children_on && tc_state_run set_limit wlan2 5 12 6 192.168.43.5 >/dev/null &&
    grep -q '^class htb 1:5 .*rate 512bit ceil 12000kbit burst 1600b ' "$down" &&
    grep -q '^class htb 1:5 .*rate 512bit ceil 6000kbit burst 1600b ' "$up" &&
    tc_state_run set_limit wlan2 5 12 0 192.168.43.5 >/dev/null &&
    grep -q '^class htb 1:5 .*rate 512bit ceil 1000mbit burst 1600b ' "$up" &&
    grep -q '^class htb 1:1 root rate 4mbit ceil 4mbit' "$up"; then test_pass
else test_fail "全局生效后重写设备保证或撤销设备上传不正确"; fi
mock_teardown

test_start "上行子类写入未生效，不能只凭根类速率报告成功"
children_env
touch "$up.ignore-1:5"
if ! children_on && grep -qx 'GLOBAL_SHAPER=failed_restored' "$HNC_DIR/status" &&
    grep -q '^class htb 1:1 root rate 1Gbit ceil 1Gbit' "$up" &&
    grep -q '^class htb 1:1 root rate 1Gbit ceil 1Gbit' "$down" &&
    ! grep -q 'rate 512bit' "$down" "$up"; then test_pass
else test_fail "回读错误后未恢复两方向"; fi
mock_teardown

test_start "受限时首次添加设备，建类和后续设速都使用低保底"
children_env
for t in "$up" "$down"; do
    grep -v '^class htb 1:5 ' "$t" > "$t.tmp" && mv "$t.tmp" "$t"
done
rm -f "$HNC_DIR"/tc-*.leaf "$HNC_DIR"/tc-*.rate "$HNC_DIR"/run/tc_class_owned_*.5
if children_on && tc_state_run set_limit wlan2 5 20 12 192.168.43.5 >/dev/null &&
    [ "$(grep -c 'class add .*classid 1:5 htb rate 512bit ceil 1000mbit burst 1600b' "$MOCK_LOG")" = 2 ] &&
    grep -q '^class htb 1:5 .*rate 512bit ceil 20000kbit ' "$down" &&
    grep -q '^class htb 1:5 .*rate 512bit ceil 12000kbit ' "$up" &&
    tc_state_run global_shaper wlan2 off >/dev/null &&
    grep -q '^class htb 1:5 .*rate 20000kbit ceil 20000kbit ' "$down" &&
    grep -q '^class htb 1:5 .*rate 12000kbit ceil 12000kbit ' "$up"; then test_pass
else test_fail "新建类或撤销全局后的上限错误"; fi
mock_teardown

test_start "全局控制下的弱网队列长度仍按设备上限核算"
children_env
if children_on && tc_state_run set_delay wlan2 5 160 0 0 192.168.43.5 strict >/dev/null &&
    grep -q 'delay 80ms .*limit 217' "$HNC_DIR/tc-wlan2.leaf" &&
    grep -q 'delay 80ms .*limit 217' "$HNC_DIR/tc-ifb0.leaf"; then test_pass
else test_fail "20Mbit、单向 80ms 时应有 217 个包的队列"; fi
mock_teardown

test_start "超过 1G 的全局目标仍需保底，默认类限制过大量子且保留较小量子"
children_env
cat > "$HNC_DIR/tc-wlan2.detail" <<'Q'
class htb 1:9999 parent 1:1 prio 0 quantum 200000 level 0
class htb 1:5 parent 1:1 prio 3 quantum 18000 level 0
Q
echo 'class htb 1:9999 parent 1:1 prio 0 quantum 36000 level 0' > "$HNC_DIR/tc-ifb0.detail"
if tc_state_run global_shaper_tune wlan2 2000mbit 2500mbit >/dev/null &&
    grep -q '^class htb 1:9999 .*rate 512bit .* quantum 60000 prio 3$' "$down" &&
    grep -q '^class htb 1:9999 .*rate 512bit .* quantum 36000 prio 3$' "$up" &&
    grep -q '^class htb 1:5 .*rate 512bit .* quantum 18000 prio 3$' "$down" &&
    tc_state_run global_shaper wlan2 off >/dev/null &&
    grep -q '^class htb 1:9999 .*cburst 200Kb prio 0$' "$down" &&
    grep -q '^class htb 1:9999 .*quantum 36000 prio 0$' "$up"; then test_pass
else test_fail "高带宽限制或已有量子未按预期处理"; fi
mock_teardown

test_start "默认类更新后接口换代，不向新一代写入其余设备计划"
children_env
touch "$down.rotate-1:9999"
if ! children_on && grep -qx GLOBAL_SHAPER=rollback_failed "$HNC_DIR/status" &&
    ! grep -q 'class change dev wlan2 .*classid 1:5 ' "$MOCK_LOG"; then test_pass
else test_fail "换代后仍写入子类或误报已恢复"; fi
mock_teardown

test_start "2.5 Gbit 根及独立的等额默认类不应让新设备误入全局共享"
children_env
sed 's/^class htb 1:1 root rate 1Gbit ceil 1Gbit/class htb 1:1 root rate 2500Mbit ceil 2500Mbit/' "$down" > "$down.next" && mv "$down.next" "$down"
if tc_state_run set_limit wlan2 5 12 6 192.168.43.5 >/dev/null &&
    grep -q '^class htb 1:5 .*rate 12000kbit ceil 12000kbit ' "$down" &&
    grep -q '^class htb 1:9999 .*rate 1Gbit ceil 1Gbit ' "$down" &&
    grep -q '^class htb 1:1 root rate 2500Mbit ceil 2500Mbit ' "$down" &&
    children_on && tc_state_run set_limit wlan2 5 9 4 192.168.43.5 >/dev/null &&
    grep -q '^class htb 1:5 .*rate 512bit ceil 9000kbit ' "$down"; then test_pass
else test_fail "需要按默认类的实际共享状态选择保底，不能只看根速率"; fi
mock_teardown
