#!/system/bin/sh
. "$HNC_REPO_ROOT/test/fixtures/tc_vector_env.sh"
ve_run() {
    ve_rc=0
    tc_state_run vector_express "$@" > "$HNC_DIR/result" || ve_rc=$?
}
ve_result() {
    [ "$ve_rc" = "$1" ] && grep -qx "VECTOR_APPLY_MODE=$2" "$HNC_DIR/result" &&
        grep -qx 'VECTOR_VERIFY=verified' "$HNC_DIR/result"
}
ve_no_write() {
    ! grep -Eq 'tc\|(class|qdisc|filter) (add|change|del|replace)' "$MOCK_LOG"
}
ve_check_off() {
    [ ! -s "$HNC_DIR/tc-$1.ve" ] && [ ! -s "$HNC_DIR/tc-$1.ve-leaf" ] &&
        ! grep -q 'classid 1:8010$' "$HNC_DIR/tc-$1.filters" 2>/dev/null &&
        grep -Eq 'rate (1Gbit|1000000kbit) ceil (1Gbit|1000000kbit)' "$HNC_DIR/tc-$1.bg"
}

test_start "Vector：上下行上限分开计算，重复请求不拆过滤器，不压无整形上传"
tc_vector_env
ve_run wlan2 on 85
if ve_result 0 full && grep -q 'rate 250000kbit ceil 1000000kbit' "$HNC_DIR/tc-wlan2.ve" &&
    grep -q 'rate 100000kbit ceil 1000000kbit' "$HNC_DIR/tc-ifb0.ve" &&
    grep -q 'rate 850000kbit ceil 850000kbit' "$HNC_DIR/tc-wlan2.bg" &&
    grep -q 'rate 1Gbit ceil 1Gbit' "$HNC_DIR/tc-ifb0.bg" &&
    grep -q '8110: parent 1:8010' "$HNC_DIR/tc-ifb0.ve-leaf" &&
    grep -qx 8010 "$HNC_DIR/run/tc_class_owned_ifb0.6.8010"; then
    : > "$MOCK_LOG"
    ve_run wlan2 on kbps 850000 0
    if ve_result 0 full && ve_no_write; then test_pass; else test_fail '重复调用发生重写或核验失败'; fi
else test_fail '双向结果/背景池/签名不正确'; fi
mock_teardown

test_start "Vector：精确关闭，恢复背景类，不删其他 pref 2 和设备 1:10"
tc_vector_env
echo 'filter protocol all pref 2 fw chain 0 handle 0x4000000/0xfc000000 classid 1:10' > "$HNC_DIR/tc-wlan2.filters"
echo 'class htb 1:10 parent 1:1 prio 0 rate 20Mbit ceil 20Mbit' > "$HNC_DIR/tc-wlan2.legacy"
echo 'qdisc fq_codel 1010: parent 1:10' > "$HNC_DIR/tc-wlan2.legacy-leaf"
ve_run wlan2 on
if ve_result 0 full; then
    ve_run wlan2 off 100
    if ve_result 0 off && ve_check_off wlan2 && ve_check_off ifb0 &&
        ! grep -Eq '(prio 2 |classid 1:10 |parent 1:10 )' "$MOCK_LOG" &&
        grep -q 'pref 2' "$HNC_DIR/tc-wlan2.filters" && [ -s "$HNC_DIR/tc-wlan2.legacy" ] &&
        [ ! -f "$HNC_DIR/run/tc_class_owned_wlan2.5.8010" ]; then test_pass
    else test_fail '关闭未精确拆除'; fi
else test_fail '无关过滤器阻止正常启用'; fi
mock_teardown

test_start "Vector：下行 1M、上行显式 1G，护航和撤销均保留两侧共享保底"
tc_vector_env
echo 1Mbit > "$HNC_DIR/tc-wlan2.main-rate"
for dev in wlan2 ifb0; do
    echo 'class htb 1:9999 parent 1:1 prio 3 rate 512bit ceil 1Gbit' > "$HNC_DIR/tc-$dev.bg"
done
ve_run wlan2 on 85
if ve_result 0 full && grep -q 'rate 512bit ceil 1000kbit' "$HNC_DIR/tc-wlan2.ve" &&
    grep -q 'rate 512bit ceil 1000000kbit' "$HNC_DIR/tc-ifb0.ve" &&
    grep -q 'prio 7 rate 512bit ceil 850kbit' "$HNC_DIR/tc-wlan2.bg" &&
    grep -q 'prio 7 rate 512bit ceil 850000kbit' "$HNC_DIR/tc-ifb0.bg"; then
    ve_run wlan2 off
    if ve_result 0 off && [ ! -s "$HNC_DIR/tc-wlan2.ve" ] && [ ! -s "$HNC_DIR/tc-ifb0.ve" ] &&
        grep -q 'prio 3 rate 512bit ceil 1000000kbit' "$HNC_DIR/tc-wlan2.bg" &&
        grep -q 'prio 3 rate 512bit ceil 1000000kbit' "$HNC_DIR/tc-ifb0.bg"; then test_pass
    else test_fail '撤销护航未归还共享背景上限'; fi
else test_fail '两侧共享保底或背景上限错误'; fi
mock_teardown

test_start "Vector：仅下行 10M，IFB 撤销失败后精确恢复两侧不同的保底"
tc_vector_env
echo 10Mbit > "$HNC_DIR/tc-wlan2.main-rate"
echo 'class htb 1:9999 parent 1:1 prio 3 rate 512bit ceil 1Gbit' > "$HNC_DIR/tc-wlan2.bg"
ve_run wlan2 on 85
if ve_result 0 full; then
    echo 'class del .*8010' > "$HNC_DIR/tc-ifb0.reject"
    ve_run wlan2 off
    if [ "$ve_rc" = 14 ] && grep -qx 'VECTOR_ROLLBACK=verified' "$HNC_DIR/result" &&
        grep -q 'rate 512bit ceil 10000kbit' "$HNC_DIR/tc-wlan2.ve" &&
        grep -q 'rate 512bit ceil 8500kbit' "$HNC_DIR/tc-wlan2.bg" &&
        grep -q 'rate 100000kbit ceil 1000000kbit' "$HNC_DIR/tc-ifb0.ve" &&
        grep -q 'rate 1Gbit ceil 1Gbit' "$HNC_DIR/tc-ifb0.bg"; then test_pass
    else test_fail '失败补偿错误改写共享或独立背景池'; fi
else test_fail '仅下行共享时无法启用护航'; fi
mock_teardown

for target in 'class add .*8010' 'qdisc replace .*8010' 'filter add .*prio 5' 'class change .*9999'; do
    test_start "Vector：IFB 虚假 ACK ($target)，回滚 AP 及 IFB"
    tc_vector_env
    echo 100Mbit > "$HNC_DIR/tc-ifb0.main-rate"
    echo "$target" > "$HNC_DIR/tc-ifb0.noop"
    ve_run wlan2 on 92
    if [ "$ve_rc" = 14 ] && ve_check_off wlan2 && ve_check_off ifb0 &&
        ! grep -q '^VECTOR_VERIFY=verified' "$HNC_DIR/result"; then test_pass
    else test_fail '未识别回读偏差或未清理部分应用'; fi
    mock_teardown
done

for conflict in wrong_leaf default_leaf default_split no_marker stale_cred bad_pref readback chain root; do
    test_start "Vector：$conflict 预检失败不写任一方向"
    tc_vector_env
    case "$conflict" in
        wrong_leaf|no_marker)
            echo 'class htb 1:8010 parent 1:1 prio 0 rate 100Mbit ceil 1Gbit' > "$HNC_DIR/tc-ifb0.ve"
            if [ "$conflict" = wrong_leaf ]; then
                echo 8010 > "$HNC_DIR/run/tc_class_owned_ifb0.6.8010"
                echo 'qdisc fq_codel 7005: parent 1:8010' > "$HNC_DIR/tc-ifb0.ve-leaf"
            fi ;;
        default_leaf) echo 'qdisc sfq 8000: parent 1:9999' > "$HNC_DIR/tc-ifb0.default-leaf" ;;
        default_split) echo 'class htb 1:9999 parent 1:1 prio 3 rate 5Mbit ceil 1Gbit' > "$HNC_DIR/tc-ifb0.bg" ;;
        stale_cred) echo 12 > "$HNC_SYS_NET/wlan2/ifindex" ;;
        bad_pref) echo 'filter protocol all pref 4 fw chain 0 handle 0x1000000/0x3000000 classid 1:11' > "$HNC_DIR/tc-wlan2.filters" ;;
        readback) touch "$HNC_DIR/tc-ifb0.filter-unreadable" ;;
        chain) echo 'filter protocol all pref 4 fw chain 2 handle 0x1000000/0x3000000 classid 1:8010' > "$HNC_DIR/tc-wlan2.filters" ;;
        root) echo 'qdisc htb 2: root' > "$HNC_DIR/tc-wlan2.root" ;;
    esac
    ve_run wlan2 on 85
    if [ "$ve_rc" = 14 ] && ve_no_write; then test_pass; else test_fail '覆盖外部对象或伪报成功'; fi
    mock_teardown
done

for invalid in 'wlan2 enable' 'ifb0 on' 'wlan2 on 99' 'wlan2 on 8x' 'wlan2 on kbps 1000001 0' 'wlan2 on kbps 850000 490000' 'wlan2 off kbps 0 1' 'wlan2 on kbps 1' 'wlan2 on 80 -1'; do
    test_start "Vector：拒绝非法参数 $invalid"
    tc_vector_env
    set -- $invalid; ve_run "$@"
    if [ "$ve_rc" != 0 ] && ve_no_write; then test_pass; else test_fail '参数错误仍然执行'; fi
    mock_teardown
done

test_start "Vector：无 IFB 导流只核验下行，恢复后双向，丢失导流仍能关闭"
tc_vector_env
touch "$HNC_DIR/tc-wlan2.no-redirect"
ve_run wlan2 on 85
if ve_result 8 down_only && [ -s "$HNC_DIR/tc-wlan2.ve" ] && ve_check_off ifb0; then
    rm -f "$HNC_DIR/tc-wlan2.no-redirect"
    ve_run wlan2 on 85
    if ve_result 0 full && [ -s "$HNC_DIR/tc-ifb0.ve" ]; then
        touch "$HNC_DIR/tc-ifb0.down"
        ve_run wlan2 off kbps 0 0
        if ve_result 0 off && ve_check_off wlan2 && ve_check_off ifb0; then test_pass; else test_fail 'IFB 失效时残留'; fi
    else test_fail '导流恢复仍降级'; fi
else test_fail '未区分单向'; fi
mock_teardown

test_start "Vector：tc class del 被拒绝，恢复精确过滤器与限额，随后可重试"
tc_vector_env
ve_run wlan2 on kbps 930000 0
echo 'class del .*8010' > "$HNC_DIR/tc-ifb0.reject"
ve_run wlan2 off
if [ "$ve_rc" = 14 ] && grep -q 'rate 930000kbit ceil 930000kbit' "$HNC_DIR/tc-wlan2.bg" &&
    [ "$(grep -c 'classid 1:8010' "$HNC_DIR/tc-ifb0.filters")" = 2 ] &&
    [ "$(grep -c 'classid 1:8010' "$HNC_DIR/tc-wlan2.filters")" = 2 ]; then
    rm -f "$HNC_DIR/tc-ifb0.reject"
    ve_run wlan2 off
    if ve_result 0 off && ve_check_off wlan2 && ve_check_off ifb0; then test_pass; else test_fail '重试未清净'; fi
else test_fail '错误吞掉或已启用设备未补偿'; fi
mock_teardown

test_start "Vector：低于 1Mbit 不能抬高根上限，fw all 失败时 IPv4 与 IPv6 分开挂载"
tc_vector_env
echo 64kbit > "$HNC_DIR/tc-wlan2.main-rate"
touch "$HNC_DIR/tc-wlan2.no-add-all"
ve_run wlan2 on 50
if ve_result 0 full && grep -q 'rate 64kbit ceil 64kbit' "$HNC_DIR/tc-wlan2.ve" &&
    grep -q 'rate 32kbit ceil 32kbit' "$HNC_DIR/tc-wlan2.bg" &&
    grep -q 'protocol ip pref 4' "$HNC_DIR/tc-wlan2.filters" &&
    grep -q 'protocol ipv6 pref 5' "$HNC_DIR/tc-wlan2.filters"; then test_pass
else test_fail '小根和双栈降级未生效'; fi
mock_teardown

for fault in no_premark late_redirect; do
    test_start "Vector：$fault 未确认 clsact 早期打标，禁止收窄 IFB 背景池"
    tc_vector_env
    echo 100Mbit > "$HNC_DIR/tc-ifb0.main-rate"
    if [ "$fault" = no_premark ]; then
        touch "$HNC_DIR/clsact-failed"
    else
        printf '%s\n' 'filter parent ffff: protocol all pref 1 matchall' \
            '    action order 1: mirred (Egress Redirect to device ifb0) stolen' > "$HNC_DIR/tc-wlan2.ingress"
    fi
    ve_run wlan2 on 85
    if ve_result 8 down_only && ve_check_off ifb0 && [ -s "$HNC_DIR/tc-wlan2.ve" ]; then test_pass
    else test_fail '没有 IFB 前置打标不应宣称双向命中'; fi
    mock_teardown
done

test_start "Vector：锁忙返回 12 保留仍在使用的锁"
tc_vector_env
mkdir "$HNC_DIR/run/tc_action.lock"
echo "$$ 1 active" > "$HNC_DIR/run/tc_action.lock/owner"
printf '#!%s\nexit 0\n' "$HNC_TEST_SH" > "$MOCK_BIN_DIR/sleep"
chmod +x "$MOCK_BIN_DIR/sleep"
ve_run wlan2 on 90
if [ "$ve_rc" = 12 ] && ve_no_write && grep -qx "$$ 1 active" "$HNC_DIR/run/tc_action.lock/owner"; then test_pass
else test_fail '锁被破坏或争用被吞掉'; fi
mock_teardown

for old in migrate allocated partial reject noop; do
    test_start "Vector：旧版 1:10 迁移 $old"
    tc_vector_env
    echo 'class htb 1:10 parent 1:1 prio 0 rate 250Mbit ceil 1Gbit' > "$HNC_DIR/tc-wlan2.legacy"
    echo 'qdisc fq_codel 1010: parent 1:10' > "$HNC_DIR/tc-wlan2.legacy-leaf"
    echo 'filter protocol all pref 2 fw chain 0 handle 0x01000000/0x03000000 classid 1:10' > "$HNC_DIR/tc-wlan2.filters"
    if [ "$old" != partial ]; then
        echo 'filter protocol ipv6 pref 4 fw chain 0 handle 0x01000000/0x03000000 classid 1:10' >> "$HNC_DIR/tc-wlan2.filters"
    fi
    if [ "$old" = allocated ]; then
        echo '{"devices":{"aa:bb:cc:00:00:05":{"mark_id":"10","limit_enabled":false}}}' > "$HNC_DIR/data/rules.json"
    fi
    case "$old" in reject|noop) echo 'class del .*classid 1:10$' > "$HNC_DIR/tc-wlan2.$old" ;; esac
    ve_run wlan2 on 85
    if [ "$old" = reject ] || [ "$old" = noop ]; then
        if [ "$ve_rc" = 14 ] && [ -s "$HNC_DIR/tc-wlan2.legacy" ] &&
            [ "$(grep -c 'classid 1:10$' "$HNC_DIR/tc-wlan2.filters")" = 2 ]; then test_pass
        else test_fail '旧版删除失败未恢复原过滤器'; fi
    elif [ "$old" = migrate ]; then
        if ve_result 0 full && [ ! -s "$HNC_DIR/tc-wlan2.legacy" ] && ! grep -q 'classid 1:10$' "$HNC_DIR/tc-wlan2.filters"; then test_pass
        else test_fail '完整签名的旧特快通道未迁移'; fi
    elif [ "$ve_rc" = 14 ] && ve_no_write && [ -s "$HNC_DIR/tc-wlan2.legacy" ]; then test_pass
    else test_fail '误删设备或残缺签名的同槽类'; fi
    mock_teardown
done
# 旧掩码忽略 0x00800000 设备有效位，导致已标记设备绕过后续 u32 限速。
ve_seed_old8010() {
    tc_vector_env
    ve_run wlan2 on 85
    for _vdev in wlan2 ifb0; do
        sed -i 's@0x01000000/0x03800000@0x01000000/0x03000000@g' "$HNC_DIR/tc-$_vdev.filters"
    done
    : > "$MOCK_LOG"
}
ve_count_sig() {
    [ "$(grep -c "handle 0x01000000/0x0$2 classid 1:8010$" "$HNC_DIR/tc-$1.filters")" = 2 ] &&
        [ "$(grep -c 'classid 1:8010$' "$HNC_DIR/tc-$1.filters")" = 2 ]
}
for family in both v4 v6; do
    test_start "Vector：$family 旧 1:8010 FW 仅迁移历史掩码，保留原类与其他设备"
    ve_seed_old8010
    if [ "$family" = v4 ]; then sed -i '/pref 5/s/03000000/03800000/' "$HNC_DIR/tc-wlan2.filters"; fi
    if [ "$family" = v6 ]; then sed -i '/pref 4/s/03000000/03800000/' "$HNC_DIR/tc-wlan2.filters"; fi
    echo 'filter protocol all pref 1 fw chain 0 handle 0x850000/0xff0000 classid 1:5' >> "$HNC_DIR/tc-wlan2.filters"
    ve_run wlan2 on 85
    if ve_result 0 full && ve_count_sig wlan2 3800000 && ve_count_sig ifb0 3800000 &&
        grep -q 'classid 1:5$' "$HNC_DIR/tc-wlan2.filters" &&
        ! grep -Eq 'tc\|(class|qdisc) (add|change|del|replace)' "$MOCK_LOG"; then
        : > "$MOCK_LOG"
        ve_run wlan2 on 85
        if ve_result 0 full && ve_no_write; then test_pass; else test_fail '迁移后仍反复重写'; fi
    else test_fail '旧掩码未精准替换'; fi
    mock_teardown
done

for fault in add_reject add_ignored del_ignored; do
    test_start "Vector：旧掩码迁移时 $fault，双向均恢复旧签名"
    ve_seed_old8010
    case "$fault" in
        add_reject) echo 'filter add .*prio 5 handle 0x01000000/0x03800000' > "$HNC_DIR/tc-ifb0.reject" ;;
        add_ignored) echo 'filter add .*prio 5 handle 0x01000000/0x03800000' > "$HNC_DIR/tc-ifb0.noop" ;;
        del_ignored) echo 'filter del .*prio 4 handle 0x01000000/0x03000000' > "$HNC_DIR/tc-ifb0.noop" ;;
    esac
    ve_run wlan2 on 85
    if [ "$ve_rc" = 14 ] && grep -qx 'VECTOR_ROLLBACK=verified' "$HNC_DIR/result" &&
        ve_count_sig wlan2 3000000 && ve_count_sig ifb0 3000000; then test_pass
    else test_fail '部分迁移后未回到原掩码或误报成功'; fi
    mock_teardown
done

test_start "Vector：精确撤销 1:8010 旧掩码，不能先升级再清理"
ve_seed_old8010
ve_run wlan2 off
if ve_result 0 off && ve_check_off wlan2 && ve_check_off ifb0 &&
    ! grep -Eq 'tc\|filter add ' "$MOCK_LOG"; then test_pass
else test_fail '撤销遗漏或误挂'; fi
mock_teardown

for fault in wrong_chain foreign_bpf another_first skip_sw no_redirect_action; do
    test_start "Vector：$fault 不能确认 clsact 第一优先级及后续 IFB 导流，按下行降级"
    tc_vector_env
    cat > "$HNC_DIR/tc-wlan2.ingress" <<'TC'
filter protocol all pref 1 bpf chain 0 handle 0x1 hnc_clsact direct-action not_in_hw id 1
filter protocol all pref 2 matchall chain 0 handle 0x1
   action order 1: mirred (Egress Redirect to device ifb0) stolen
TC
    case "$fault" in
        wrong_chain) sed -i '/pref 2/s/chain 0/chain 1/' "$HNC_DIR/tc-wlan2.ingress" ;;
        foreign_bpf) sed -i 's/hnc_clsact/not_hnc_clsact/' "$HNC_DIR/tc-wlan2.ingress" ;;
        another_first) sed -i '1a\filter protocol all pref 1 matchall chain 0 handle 0x2' "$HNC_DIR/tc-wlan2.ingress" ;;
        skip_sw) sed -i '/pref 2/s/$/ skip_sw/' "$HNC_DIR/tc-wlan2.ingress" ;;
        no_redirect_action) sed -i 's/action order 1:/action order 2:/' "$HNC_DIR/tc-wlan2.ingress" ;;
    esac
    ve_run wlan2 on 85
    if ve_result 8 down_only && ve_check_off ifb0; then test_pass
    else test_fail "入口冲突仍号称双向"; fi
    mock_teardown
done
