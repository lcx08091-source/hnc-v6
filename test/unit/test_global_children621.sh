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
class htb 1:10 parent 1:1 prio 3 rate 512Kbit ceil 512Kbit burst 25Kb cburst 25Kb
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
    "filter show")
        if [ "$4" = wlan2 ] && [ "$5" = ingress ] && [ -f "$HNC_DIR/ifb-written" ]; then
            if [ -f "$HNC_DIR/rotate-ifb-final" ]; then echo 81 > "$HNC_SYS_NET/ifb0/ifindex"; fi
        fi
        exec "${0%/*}/tc.base" "$@" ;;
    "class del")
        echo "tc|$*" >> "$MOCK_LOG"
        [ "$8" = 1:9999 ] && grep -q "^class htb $8 " "$tree" || exit 2
        awk -v id="$8" '$3!=id' "$tree" > "$tree.tmp" && mv "$tree.tmp" "$tree" || exit 2 ;;
    "class add"|"class change")
        echo "tc|$*" >> "$MOCK_LOG"
        [ "$5" = parent ] && [ "$7" = classid ] && [ "$9" = htb ] || exit 2
        dev=$4
        parent="parent $6"
        [ "$6" != 1: ] || parent=root
        id=$8
        [ ! -f "$tree.ignore-$id" ] || exit 0
        if [ "$2" = add ] && [ -f "$tree.collision-$id" ]; then
            cat "$tree.collision-$id" >> "$tree"
            exit 2
        fi
        if [ "$2" = change ]; then grep -q "^class htb $id " "$tree" || exit 2; fi
        awk -v id="$id" '$3!=id' "$tree" > "$tree.tmp" || exit 2
        shift 9
        echo "class htb $id $parent $*" >> "$tree.tmp"
        mv "$tree.tmp" "$tree" || exit 2
        if [ "$dev:$id" = 'ifb0:1:5' ] && [ ! -f "$HNC_DIR/ifb-written" ]; then
            touch "$HNC_DIR/ifb-written"
            if [ -f "$HNC_DIR/rotate-ap" ]; then echo 71 > "$HNC_SYS_NET/wlan2/ifindex"; fi
            if [ -f "$HNC_DIR/replace-root" ]; then
                sed -i '/^class htb 1:1 /s/10mbit/77mbit/g' "$HNC_DIR/tc-wlan2.tree"
            fi
            if [ -f "$HNC_DIR/replace-child" ]; then
                sed -i '/^class htb 1:5 /s/ceil 20Mbit/ceil 19Mbit/' "$HNC_DIR/tc-wlan2.tree"
            fi
        fi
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

test_start "应用提交复用父锁核验下行整树，陈旧代次、非共享根和超预算子树拒绝通过"
children_env
if ! tc_state_run verify_budget wlan2 5 && children_on && (
    . "$HNC_REPO_ROOT/bin/tc_ownership.sh"
    tc_lock_enter app_limits || exit 1
    : > "$MOCK_LOG"
    tc_state_run verify_budget wlan2 5 && tc_lock_verify &&
        ! tc_state_run verify_budget ifb0 6 &&
        ! tc_state_run verify_budget wlan2 55 &&
        sed -i '/^class htb 1:9001 /s/2Mbit/12Mbit/g' "$down" &&
        ! tc_state_run verify_budget wlan2 5 && tc_lock_verify &&
        ! grep -Eq 'tc[|].* (add|del|replace|change) ' "$MOCK_LOG" && tc_lock_release
); then test_pass
else test_fail "未能在父锁内只读验证本方向的应用预算"; fi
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

test_start "新增设备的 512bit 也计入总额，预算不足时不留下半建类"
children_env
sed -i -e '/^class htb 1:5 /d' -e '/^class htb 1:100 /d' -e '/^class htb 1:8 /d' -e '/^class htb 1:9001 /d' \
    -e '/^class htb 1:10 /s/512Kbit/63200bit/g' "$down"
rm -f "$HNC_DIR/tc-wlan2.leaf" "$HNC_DIR/tc-wlan2.rate" "$HNC_DIR/run/tc_class_owned_wlan2.5.5"
if tc_state_run global_shaper_tune wlan2 64kbit 0 >/dev/null &&
    ! tc_state_run set_limit wlan2 5 20 0 192.168.43.5 > "$HNC_DIR/status" &&
    ! grep -Eq '^LIMIT_VERIFY=verified$' "$HNC_DIR/status" &&
    ! grep -q 'class add dev wlan2 .*classid 1:5 ' "$MOCK_LOG" &&
    ! grep -q '^class htb 1:5 ' "$down" && [ ! -e "$HNC_DIR/run/tc_class_owned_wlan2.5.5" ]; then test_pass
else test_fail "保底不足时仍创建了新设备类或错误报告成功"; fi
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

for fault in rotate-ap rotate-ifb-final replace-root replace-child; do
    test_start "双向提交末次复核识别另一方向的变化并保留接手者参数 $fault"
    children_env
    touch "$HNC_DIR/$fault"
    if ! children_on && grep -qx GLOBAL_SHAPER=rollback_failed "$HNC_DIR/status" &&
        (case "$fault" in
            rotate-ap) children_check "$down" && ! grep -q 'rate 512bit' "$up" ;;
            rotate-ifb-final) children_check "$up" && ! grep -q 'rate 512bit' "$down" ;;
            replace-root) grep -q '^class htb 1:1 .*rate 77mbit ceil 77mbit' "$down" && ! grep -q 'rate 512bit' "$up" ;;
            replace-child) grep -q '^class htb 1:5 .*ceil 19Mbit ' "$down" && ! grep -q 'rate 512bit' "$up" ;;
        esac); then test_pass
    else test_fail "跨方向更新后误报成功、覆盖了新参数或未补偿同代方向"; fi
    mock_teardown
done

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

test_start "显式 1000M 与关闭分开，设备重设和缺失默认类恢复仍沿用共享保底"
children_env
if tc_state_run global_shaper_tune wlan2 1000mbit 1000000kbit >/dev/null &&
    children_check "$down" && children_check "$up" &&
    sed -i '/^class htb 1:9999 /d' "$down" &&
    tc_state_run set_limit wlan2 5 15 12 192.168.43.5 >/dev/null &&
    grep -q '^class htb 1:9999 .*rate 512bit ceil 1000mbit ' "$down" &&
    grep -q '^class htb 1:5 .*rate 512bit ceil 15000kbit ' "$down" &&
    grep -q '^class htb 1:5 .*rate 512bit ceil 12000kbit ' "$up" &&
    tc_state_run global_shaper wlan2 off >/dev/null &&
    grep -q '^class htb 1:5 .*rate 15000kbit ceil 15000kbit ' "$down" &&
    ! grep -q 'rate 512bit ' "$down" "$up"; then test_pass
else test_fail "千兆目标与撤销混淆"; fi
mock_teardown

test_start "下行原为独立 2.5G 根，上行失败时逐项恢复既有保底、两个桶和量子"
children_env
sed -i -e '/^class htb 1:1 /s/1Gbit/2500Mbit/g' -e '/^class htb 1:5 /s/burst 50Kb/burst 17Kb/' "$down"
echo 'class htb 1:5 parent 1:1 prio 3 quantum 18000 rate 20Mbit ceil 20Mbit' > "$HNC_DIR/tc-wlan2.detail"
touch "$up.ignore-1:5"
if ! children_on && grep -qx 'GLOBAL_SHAPER=failed_restored' "$HNC_DIR/status" &&
    grep -q '^class htb 1:1 root rate 2500Mbit ceil 2500Mbit ' "$down" &&
    grep -q '^class htb 1:5 .*rate 20Mbit ceil 20Mbit burst 17Kb cburst 50Kb quantum 18000 prio 3' "$down" &&
    grep -q '^class htb 1:9999 .*rate 1Gbit ceil 1Gbit .*prio 0' "$down" &&
    ! grep -q 'rate 512bit ' "$down" "$up"; then test_pass
else test_fail "回退不能仅以原根速率推测子树是否共享"; fi
mock_teardown

for cause in external nested; do
    test_start "未纳入计划的高保底 $cause 使总额超限，拒绝成功并恢复两方向"
    children_env
    case "$cause" in
        external) sed -i '/^class htb 1:10 /s/512Kbit/11Mbit/g' "$down" ;;
        nested) sed -i '/^class htb 1:9001 /s/2Mbit/5Mbit/g' "$up" ;;
    esac
    if ! children_on && grep -qx 'GLOBAL_SHAPER=failed_restored' "$HNC_DIR/status" &&
        ! grep -Eq 'classid 1:(10|8|9001) ' "$MOCK_LOG" &&
        grep -q '^class htb 1:1 root rate 1Gbit ceil 1Gbit ' "$down" &&
        grep -q '^class htb 1:1 root rate 1Gbit ceil 1Gbit ' "$up" &&
        ! grep -q 'rate 512bit ' "$down" "$up"; then test_pass
    else test_fail "漏算未管理队列或子树"; fi
    mock_teardown
done

test_start "全局启用时补建缺失默认类，关闭后恢复独立"
children_env
sed -i '/^class htb 1:9999 /d' "$down"
if children_on && grep -q '^class htb 1:9999 .* rate 512bit ceil 1000mbit ' "$down" &&
    tc_state_run global_shaper wlan2 off >/dev/null &&
    grep -q '^class htb 1:9999 .* rate 1000mbit ceil 1000mbit ' "$down"; then test_pass
else test_fail "缺少未分类的保底队列"; fi
mock_teardown

for state in prior_marker no_marker collision; do
    test_start "上行失败时仅撤销本轮补建的默认类与创建记录 $state"
    children_env
    sed -i '/^class htb 1:9999 /d' "$down"
    marker="$HNC_DIR/run/tc_class_owned_wlan2.5.9999"
    [ "$state" = prior_marker ] || rm "$marker"
    if [ "$state" = collision ]; then
        echo 'class htb 1:9999 parent 1:1 rate 512bit ceil 1000mbit burst 1600b cburst 200k quantum 60000 prio 3' > "$down.collision-1:9999"
    fi
    touch "$up.ignore-1:5"
    if ! children_on && grep -qx GLOBAL_SHAPER=failed_restored "$HNC_DIR/status" &&
        { { [ "$state" = collision ] && grep -q '1:9999 ' "$down" && ! grep -q 'tc|class del' "$MOCK_LOG"; } ||
          { [ "$state" != collision ] && ! grep -q '1:9999 ' "$down" && grep -q 'tc|class del' "$MOCK_LOG"; }; } &&
        { { [ "$state" = prior_marker ] && grep -qx 9999 "$marker"; } ||
          { [ "$state" != prior_marker ] && [ ! -e "$marker" ]; }; }; then test_pass
    else test_fail "缺失类回滚或碰撞处理不符"; fi
    mock_teardown
done

test_start "默认类已有其他自定义保底时，保持原值且不能认领为共享总控"
children_env
sed -i '/^class htb 1:9999 /s/rate 1Gbit/rate 1Mbit/' "$down"
if ! children_on && grep -qx GLOBAL_SHAPER=failed_restored "$HNC_DIR/status" &&
    grep -q '^class htb 1:9999 .*rate 1Mbit ceil 1Gbit ' "$down" &&
    ! grep -q 'classid 1:9999 ' "$MOCK_LOG"; then test_pass
else test_fail "自定义保底被改写"; fi
mock_teardown

for ownership in valid split missing partial wrong_leaf unnumbered; do
    test_start "总控只豁免签名可信的 2.5G 局域网直通类 $ownership"
    children_env
    echo 'class htb 1:fffe parent 1:1 leaf fffe: prio 0 rate 2500Mbit ceil 2500Mbit burst 524060b cburst 524060b' >> "$down"
    echo 'qdisc fq_codel fffe: parent 1:fffe limit 1024p flows 1024' > "$HNC_DIR/tc-wlan2.default-leaf"
    echo 'filter protocol all pref 1 fw chain 0 handle 0xfe0000/0xff0000 classid 1:fffe' > "$HNC_DIR/tc-wlan2.filters"
    case "$ownership" in
        missing) rm "$HNC_DIR/tc-wlan2.filters" ;;
        split|partial)
            sed -i 's/protocol all/protocol ip/' "$HNC_DIR/tc-wlan2.filters"
            [ "$ownership" != split ] || echo 'filter protocol ipv6 pref 3 fw chain 0 handle 0xfe0000/0xff0000 classid 1:fffe' >> "$HNC_DIR/tc-wlan2.filters" ;;
        unnumbered) sed -i 's/fffe: /0: /' "$HNC_DIR/tc-wlan2.default-leaf" ;;
        wrong_leaf) sed -i 's/fq_codel/netem/' "$HNC_DIR/tc-wlan2.default-leaf" ;;
    esac
    rc=0
    children_on || rc=$?
    [ "$ownership" != split ] || ownership=valid
    if ! grep -q 'classid 1:fffe ' "$MOCK_LOG" &&
        { { [ "$ownership" = valid ] && [ "$rc" = 0 ] && children_check "$down"; } ||
          { [ "$ownership" != valid ] && [ "$rc" != 0 ] && grep -qx 'GLOBAL_SHAPER=failed_restored' "$HNC_DIR/status"; }; }; then test_pass
    else test_fail "直通队列豁免和归属不一致"; fi
    mock_teardown
done

test_start "即使 IFB 上出现完整 LAN 签名也不可从上行预算豁免"
children_env
echo 'class htb 1:fffe parent 1:1 leaf fffe: prio 0 rate 2500Mbit ceil 2500Mbit burst 512Kb cburst 512Kb' >> "$up"
echo 'qdisc fq_codel fffe: parent 1:fffe' > "$HNC_DIR/tc-ifb0.default-leaf"
echo 'filter protocol all pref 1 fw chain 0 handle 0xfe0000/0xff0000 classid 1:fffe' > "$HNC_DIR/tc-ifb0.filters"
if ! children_on && grep -qx GLOBAL_SHAPER=failed_restored "$HNC_DIR/status" &&
    ! grep -q 'classid 1:fffe ' "$MOCK_LOG" && ! grep -q 'rate 512bit' "$up" "$down"; then test_pass
else test_fail "上传方向不应拥有局域网直通豁免"; fi
mock_teardown

for ownership in valid all no_sig inner; do
    test_start "护航与更新细流共享限额，验证专用类签名 $ownership"
    children_env
    sed -i '/^class htb 1:9999 /s/prio 0 rate 1Gbit ceil 1Gbit/prio 7 rate 850Mbit ceil 850Mbit/' "$down"
    cat >> "$down" <<'SPECIAL'
class htb 1:8010 parent 1:1 leaf 8010: prio 0 rate 250Mbit ceil 1Gbit burst 64Kb cburst 200Kb
class htb 1:9990 parent 1:1 leaf 9990: prio 7 rate 1500Kbit ceil 1500Kbit burst 8Kb cburst 8Kb
SPECIAL
    cat > "$HNC_DIR/tc-wlan2.default-leaf" <<'LEAVES'
qdisc fq_codel 8010: parent 1:8010
qdisc fq_codel 9990: parent 1:9990
LEAVES
    cat > "$HNC_DIR/tc-wlan2.filters" <<'FILTERS'
filter protocol all pref 4 fw chain 0 handle 0x1000000/0x3800000 classid 1:8010
filter protocol ipv6 pref 5 fw chain 0 handle 0x1000000/0x3800000 classid 1:8010
filter protocol all pref 6 fw chain 0 handle 0x3000000/0x3800000 classid 1:9990
filter protocol ipv6 pref 7 fw chain 0 handle 0x3000000/0x3800000 classid 1:9990
FILTERS
    if [ "$ownership" = valid ] || [ "$ownership" = all ]; then
        [ "$ownership" != all ] || sed -i -e '/pref 5 /d' -e '/pref 7 /d' "$HNC_DIR/tc-wlan2.filters"
        if children_on &&
            grep -q '^class htb 1:9999 .* rate 512bit ceil 850Mbit .*prio 7' "$down" &&
            grep -q '^class htb 1:8010 .* rate 512bit ceil 1Gbit .*quantum 1514 prio 0' "$down" &&
            grep -q '^class htb 1:9990 .* rate 512bit ceil 1500Kbit .*prio 7' "$down" &&
            tc_state_run global_shaper wlan2 off >/dev/null &&
            grep -q '^class htb 1:9999 .* rate 850Mbit ceil 850Mbit .*prio 7' "$down" &&
            grep -q '^class htb 1:8010 .* rate 250000kbit ceil 1Gbit .*prio 0' "$down" &&
            grep -q '^class htb 1:9990 .* rate 1500Kbit ceil 1500Kbit burst 8k .*prio 7' "$down"; then test_pass
        else test_fail "专用类切换时上限、保底或优先级错误"; fi
    else
        if [ "$ownership" = inner ]; then
            echo 'filter protocol all pref 1 matchall' > "$HNC_DIR/tc-wlan2.childfilters"
        else
            sed -i -e '/pref 4 /s/protocol all/protocol ip/' -e '/pref 5 /d' "$HNC_DIR/tc-wlan2.filters"
        fi
        if ! children_on && ! grep -Eq 'classid 1:(8010|9990) ' "$MOCK_LOG" &&
            grep -qx 'GLOBAL_SHAPER=failed_restored' "$HNC_DIR/status"; then test_pass
        else test_fail "不得靠同号类改写非 HNC 内容"; fi
    fi
    mock_teardown
done
