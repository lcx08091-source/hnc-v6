#!/system/bin/sh
# 用真实的限速事务、修复槽和重放脚本串联验证，ip/tc/iptables 只访问夹具。
. "$HNC_REPO_ROOT/test/fixtures/v6_env.sh"
capacity_neighbors() {
    awk -v m="$mac" -v n="$1" 'BEGIN {for(i=1;i<=n;i++)
        printf "2408:1::%x dev wlan2 lladdr %s REACHABLE\n", i,m}' > "$HNC_DIR/tc-neigh6"
}
capacity_env() {
    mock_setup
    v6_state_bind
    unset HNC_SKIP_INNER_V6_SYNC
    export HNC_V6_MAX_ADDRS=16
    tc_state_caps true ifb_htb
    mac=aa:bb:cc:00:00:05
    snap="$HNC_DIR/run/v6/$mac"
    pending="$HNC_DIR/run/tc_restore_pending"
    partial="$HNC_DIR/run/tc_restore_partial"
    ticket="$HNC_DIR/run/tc_limit_repair_5"
    out="$HNC_DIR/out"
    mock_set_stdout iptables "MARK all -- 0.0.0.0/0 0.0.0.0/0 MAC $mac MARK xset 0x00850000/0x00ff0000"
    echo 'echo wlan2' > "$HNC_DIR/bin/device_detect.sh"
    echo 'echo "ipt|$*" >> "$MOCK_LOG"' > "$HNC_DIR/bin/iptables_manager.sh"
    printf '{"devices":{"%s":{"mark_id":5,"limit_enabled":true,"down_mbps":0,"up_mbps":1}}}\n' "$mac" > "$HNC_DIR/data/rules.json"
    printf '{"%s":{"ip":"","iface":"wlan2","online":true}}\n' "$mac" > "$HNC_DIR/data/devices.json"
    echo 3Mbit > "$HNC_DIR/tc-ifb0.rate"
    echo 'netem delay 0ms limit 100' > "$HNC_DIR/tc-ifb0.leaf"
    rm -f "$HNC_DIR/tc-wlan2.rate" "$HNC_DIR/tc-wlan2.leaf"
    capacity_neighbors 17
}
capacity_sync() { sh "$HNC_DIR/bin/v6_sync.sh" "$@"; }
capacity_restore() {
    rc=0
    tc_state_run restore wlan2 > "$out" 2>&1 || rc=$?
}
capacity_applied() {
    [ "$rc" = 8 ] && [ "$(tail -n 1 "$out")" = 'RESTORE_VERIFY=partial iface=wlan2 ifindex=5' ] &&
    [ "$(cat "$partial")" = 'wlan2 0 ipv6_capacity' ] &&
    [ ! -e "$pending" ] && [ ! -e "$pending.working" ] && [ ! -e "$ticket" ] &&
    grep -qx 1000kbit "$HNC_DIR/tc-ifb0.rate" &&
    [ "$(grep -c '^filter protocol ipv6 .*flowid 1:5' "$HNC_DIR/tc-ifb0.filters")" = 16 ] &&
    [ "$(grep 'match .*/ffffffff at 20$' "$HNC_DIR/tc-ifb0.filters" | sort -u | wc -l)" -eq 16 ] &&
    [ "$(grep -c '^2408:1::' "$snap")" = 16 ] &&
    grep -q 'ing=1 ifindex=0 ifbindex=6 apindex=5$' "$snap"
}
capacity_detail() {
    echo "rc=$rc $(cat "$out") $(cat "$partial" 2>/dev/null) rate=$(cat "$HNC_DIR/tc-ifb0.rate")"
    [ ! -e "$pending" ] || echo "pending"
    [ ! -e "$ticket" ] || echo "ticket"
}
capacity_marker_guard() {
    # 模拟在最后一次检查热点身份时，另一任务追加了同端口的降级信息。
    capacity_neighbors 17
    cat > "$HNC_DIR/bin/device_detect.sh" <<'DETECT'
if [ -e "$HNC_DIR/detected" ]; then echo 'wlan2 6 egress_only' >> "$HNC_DIR/run/tc_restore_partial"; fi
touch "$HNC_DIR/detected"
echo wlan2
DETECT
    ! capacity_sync sync && grep -qx 'wlan2 6 egress_only' "$partial" || return 1
    echo 'echo wlan2' > "$HNC_DIR/bin/device_detect.sh"
    # 现有记录恰好 64 KiB，不能追加到 HTTPD 无法读取的大小。
    awk 'BEGIN{for(i=0;i<4096;i++)print "ap0 9 down_only"}' > "$partial"
    cp "$partial" "$HNC_DIR/full"
    [ "$(stat -c %s "$partial")" = 65536 ] && ! capacity_sync sync && cmp -s "$HNC_DIR/full" "$partial"
}

test_start "纯 IPv6：交互上传超限拒绝，原有策略按上限恢复，消费修复槽并保留部分状态"
capacity_env
edit=0
sh "$HNC_DIR/bin/apply_device_rule.sh" limit "$mac" 0 2 > "$out" 2>&1 || edit=$?
if [ "$edit" != 0 ] && ! grep -q 'limit_verified=1' "$out" &&
    grep -q '"up_mbps":1' "$HNC_DIR/data/rules.json" && [ -e "$ticket" ] && [ -e "$pending" ] &&
    [ ! -e "$snap" ] && ! grep -q 'match ip6 src' "$MOCK_LOG"; then
    capacity_restore
    if capacity_applied && capacity_restore && capacity_applied; then test_pass
    else test_fail "重放丢失上行、漏报部分状态或未消费修复槽，$(capacity_detail)"; fi
else test_fail "交互设置未严格拒绝或遗漏修复记录，rc=$edit $(cat "$out")"; fi
mock_teardown

test_start "纯 IPv6：未留修复槽的首次重放也应保持上行速率，恢复容量后可重新全量验证"
capacity_env
capacity_restore
if capacity_applied && capacity_neighbors 16 && capacity_restore && [ "$rc" = 0 ] &&
    [ "$(tail -n 1 "$out")" = 'RESTORE_VERIFY=verified iface=wlan2 ifindex=5' ] &&
    [ ! -e "$partial" ] && [ ! -e "$pending" ] && grep -qx 1000kbit "$HNC_DIR/tc-ifb0.rate"; then test_pass
else test_fail "无修复槽的重放回执或速率错误，$(capacity_detail)"; fi
mock_teardown

test_start "IPv6 容量：周期同步可发现超限，单设备刷新和失败不清告警，全量成功只移除本接口容量行"
capacity_env
printf '%s\n' 'wlan2 5 down_only' 'wlan3 0 ipv6_capacity' > "$HNC_DIR/others"
cp "$HNC_DIR/others" "$partial"
if capacity_sync sync && capacity_sync sync && [ "$(grep -cx 'wlan2 0 ipv6_capacity' "$partial")" = 1 ] &&
    capacity_neighbors 16 && capacity_sync sync_one "$mac" && grep -qx 'wlan2 0 ipv6_capacity' "$partial" &&
    touch "$HNC_DIR/tc-neigh-denied" && ! capacity_sync sync && grep -qx 'wlan2 0 ipv6_capacity' "$partial" &&
    rm "$HNC_DIR/tc-neigh-denied" && capacity_sync sync && cmp -s "$partial" "$HNC_DIR/others" &&
    capacity_marker_guard && [ ! -e "$pending" ]; then test_pass
else test_fail "周期同步未独立维护本接口容量行，$(head -n 4 "$partial" 2>/dev/null)"; fi
mock_teardown

test_start "IPv6 容量：只剩宽限地址超出上限时移除最后一条容量告警，不新增待办"
capacity_env
echo 'wlan2 0 ipv6_capacity' > "$partial"
printf '#hnc_v6 iface=wlan2 mark=5 ing=1 ifindex=0 ifbindex=6 apindex=5\n2408:1::a1 1000\n' > "$snap"
capacity_neighbors 16
if HNC_V6_NOW=1100 capacity_sync sync && [ ! -e "$partial" ] && [ ! -e "$pending" ] &&
    ! grep -q '2408:1::a1' "$snap" && [ "$(grep -c '^2408:1::' "$snap")" = 16 ]; then test_pass
else test_fail "宽限项误判为实时溢出或保留空告警文件"; fi
mock_teardown

test_start "纯 IPv6：恢复专用的容量处理不得用于交互或无恢复锁的调用"
capacity_env
rc=0
if ! capacity_sync sync_target "$mac" wlan2 5 restore_up; then
    HNC_CLIENT_MAC="$mac" HNC_SKIP_INNER_V6_SYNC=1 tc_state_run set_limit wlan2 5 0 2 - > "$out" || rc=$?
fi
if [ "$rc" = 8 ] && ! grep -q LIMIT_VERIFY=verified "$out" &&
    [ ! -e "$snap" ] && ! grep -q 'match ip6 src' "$MOCK_LOG" && grep -qx 3Mbit "$HNC_DIR/tc-ifb0.rate"; then test_pass
else test_fail "交互设置用裁剪后的部分地址确认了上行，rc=$rc"; fi
mock_teardown

for fault in denied wrong-ip; do
    test_start "纯 IPv6：17 个在线地址且 IFB $fault，真实故障不掩盖为容量降级"
    capacity_env
    if [ "$fault" = denied ]; then touch "$HNC_DIR/tc-ifb0.no-add-ipv6"
    else touch "$HNC_DIR/tc-ifb0.wrong-ip"; fi
    capacity_restore
    if [ "$rc" != 0 ] && [ "$rc" != 8 ] && [ -e "$pending" ] && [ ! -e "$snap" ] &&
        [ ! -e "$partial" ] && ! grep -q 'RESTORE_VERIFY=' "$out"; then test_pass
    else test_fail "真实 IFB 错误误报为容量不足，$(capacity_detail)"; fi
    mock_teardown
done

for fault in grace conflict; do
    test_start "纯 IPv6：只有 $fault 不能证明修复槽已恢复上行"
    capacity_env
    echo "$mac 5" > "$ticket"
    if [ "$fault" = grace ]; then
        : > "$HNC_DIR/tc-neigh6"
        printf '#hnc_v6 iface=wlan2 mark=5 ing=1 ifindex=0 ifbindex=6 apindex=5\n2408:1::a1 1000\n' > "$snap"
    else
        sed "s/$mac/aa:bb:cc:00:00:06/" "$HNC_DIR/tc-neigh6" > "$HNC_DIR/other"
        cat "$HNC_DIR/other" >> "$HNC_DIR/tc-neigh6"
    fi
    HNC_V6_NOW=1100 capacity_restore
    if [ "$rc" != 0 ] && [ "$rc" != 8 ] && [ -e "$pending" ] && [ -e "$ticket" ] &&
        ! grep -q 'RESTORE_VERIFY=' "$out" && ! grep -qx 1000kbit "$HNC_DIR/tc-ifb0.rate"; then test_pass
    else test_fail "没有唯一实时源仍确认旧上行已恢复，$(capacity_detail)"; fi
    mock_teardown
done

for fault in lost-source replaced-ifb changed-mark; do
    test_start "纯 IPv6：首次安装至最终复核之间发生 $fault，必须保留待办"
    capacity_env
    echo "$mac 5" > "$ticket"
    echo "$fault" > "$HNC_DIR/fault"
    mv "$HNC_DIR/bin/v6_sync.sh" "$HNC_DIR/bin/v6_sync.real"
    cat > "$HNC_DIR/bin/v6_sync.sh" <<'WRAP'
if [ "$1:$2" = sync:restore ]; then
    cp "$HNC_DIR/run/v6/aa:bb:cc:00:00:05" "$HNC_DIR/first" || exit 1
    case "$(cat "$HNC_DIR/fault")" in
        lost-source) : > "$HNC_DIR/tc-neigh6" ;;
        replaced-ifb)
            echo 16 > "$HNC_SYS_NET/ifb0/ifindex"
            echo 16 > "$HNC_DIR/run/tc_ifb_root_ifb0"
            echo 5 > "$HNC_DIR/run/tc_class_owned_ifb0.16.5" ;;
        changed-mark)
            export MOCK_STDOUT_iptables='MARK all -- 0.0.0.0/0 0.0.0.0/0 MAC aa:bb:cc:00:00:06 MARK xset 0x00850000/0x00ff0000' ;;
    esac
fi
exec sh "$HNC_DIR/bin/v6_sync.real" "$@"
WRAP
    capacity_restore
    if [ "$rc" != 0 ] && [ "$rc" != 8 ] && [ -e "$pending" ] && [ -e "$ticket" ] &&
        [ "$(grep -c '^2408:1::' "$HNC_DIR/first")" = 16 ] && cmp -s "$HNC_DIR/first" "$snap" &&
        ! grep -q 'RESTORE_VERIFY=' "$out"; then test_pass
    else test_fail "复核阶段换代仍给出成功回执或覆盖旧凭据，$(capacity_detail)"; fi
    mock_teardown
done

for mode in delay sqm; do
    test_start "纯 IPv6：限速与 $mode 共用设备类时，超限保留双向队列并报告容量不足"
    capacity_env
    if [ "$mode" = delay ]; then extra='"delay_ms":20'; leaf='delay 10ms'
    else extra='"sqm_enabled":true'; leaf='^(cake|fq_codel|sfq|fq) '; fi
    printf '{"devices":{"%s":{"mark_id":5,"limit_enabled":true,"down_mbps":2,"up_mbps":1,%s}}}\n' "$mac" "$extra" > "$HNC_DIR/data/rules.json"
    capacity_restore
    if [ "$rc" = 8 ] && [ "$(cat "$partial")" = 'wlan2 0 ipv6_capacity' ] &&
        [ ! -e "$pending" ] && grep -qx 1000kbit "$HNC_DIR/tc-ifb0.rate" && grep -qx 2000kbit "$HNC_DIR/tc-wlan2.rate" &&
        grep -Eq "$leaf" "$HNC_DIR/tc-wlan2.leaf" && grep -Eq "$leaf" "$HNC_DIR/tc-ifb0.leaf" &&
        [ "$(grep -c 'match .*/ffffffff at 20$' "$HNC_DIR/tc-ifb0.filters")" = 16 ] &&
        [ "$(grep -c 'match .*/ffffffff at 36$' "$HNC_DIR/tc-wlan2.filters")" = 16 ]; then test_pass
    else test_fail "共享队列或容量回执不完整，$(capacity_detail)"; fi
    mock_teardown
done

# 原生整树恢复已经按邻居确认时间选取了地址，顺序与 Shell 的字典序不同。
# 用手工构造的地址集合和 tc 回读模拟 Go 已完成的第一阶段，故意排除 ::1。
capacity_native_env() {
    local i=2 tail dev
    capacity_env
    echo 2Mbit > "$HNC_DIR/tc-wlan2.rate"
    echo 'netem delay 0ms limit 100' > "$HNC_DIR/tc-wlan2.leaf"
    echo '#hnc_v6 iface=wlan2 mark=5 ing=1 ifindex=5 ifbindex=6' > "$snap"
    while [ "$i" -le "$(($1+1))" ]; do
        tail=$(printf '%x' "$i")
        echo "2408:1::$tail 1000" >> "$snap"
        for dev in wlan2 ifb0; do v6_state_filter "$dev" "$((800+i))" "$tail"; done
        i=$((i+1))
    done
    cp "$snap" "$snap.before"
    mkdir "$HNC_DIR/run/tc_action.lock"
    echo "$$ restore_v6_leaf 1000" > "$HNC_DIR/run/tc_action.lock/owner"
}
capacity_native_run() {
    if [ "$1" = delay ]; then set -- set_delay wlan2 5 20 0 0 "$2" strict
    else set -- set_sqm wlan2 5 on "$2"; fi
    rc=0
    HNC_TC_LOCK_HELD=$$ HNC_CLIENT_MAC="$mac" HNC_V6_NOW=1100 tc_state_run "$@" > "$out" 2>&1 || rc=$?
}
capacity_native_ok() {
    [ "$rc" = 0 ] && grep -Eq '^(SQM_APPLY_MODE=on|DELAY_APPLY_MODE=full)$' "$out" &&
    [ ! -e "$pending" ] && cmp -s "$snap" "$snap.before" &&
    ! grep -Eq '^tc[|]filter (add|del) .*protocol ipv6' "$MOCK_LOG" &&
    grep -qx "$$ restore_v6_leaf 1000" "$HNC_DIR/run/tc_action.lock/owner"
}

for mode in delay sqm; do
    for state in dual pure missing-ap missing-ifb changed-owner old-generation strict; do
        test_start "原生恢复 $mode：$state 只接受当前代次、唯一归属且双向完整的已选子集"
        capacity_native_env 16
        ip=192.168.43.5
        case "$state" in
            pure) ip=- ;;
            missing-ap) rm "$HNC_DIR/tc-wlan2.filters" ;;
            missing-ifb) ip=-; rm "$HNC_DIR/tc-ifb0.filters" ;;
            changed-owner) echo '2408:1::2 dev wlan2 lladdr aa:bb:cc:00:00:06 REACHABLE' >> "$HNC_DIR/tc-neigh6" ;;
            old-generation) sed 's/ifbindex=6/ifbindex=16/' "$snap.before" > "$snap" ;;
            strict) echo "$$ set_$mode 1000" > "$HNC_DIR/run/tc_action.lock/owner" ;;
        esac
        capacity_native_run "$mode" "$ip"
        case "$state" in
            dual|pure)
                if capacity_native_ok && grep -q 'match 00000002/ffffffff at 20$' "$HNC_DIR/tc-ifb0.filters" &&
                    grep -q 'match 00000002/ffffffff at 36$' "$HNC_DIR/tc-wlan2.filters"; then test_pass
                else test_fail "未复用已核实的原生子集或另写了恢复请求，$(capacity_detail)"; fi ;;
            *)
                if [ "$rc" = 14 ] && [ -e "$pending" ] && ! grep -q 'APPLY_MODE=' "$out" &&
                    grep -q '^netem delay 0ms' "$HNC_DIR/tc-ifb0.leaf" && grep -q '^netem delay 0ms' "$HNC_DIR/tc-wlan2.leaf"; then test_pass
                else test_fail "读回错误或交互设置未被拒绝，$(capacity_detail)"; fi ;;
        esac
        mock_teardown
    done
done

test_start "原生恢复：自定义上限比默认值小，同样核实原生选出的地址"
capacity_native_env 1
HNC_V6_MAX_ADDRS=1 capacity_native_run delay 192.168.43.5
if capacity_native_ok && grep -q 'match 00000002/ffffffff at 20$' "$HNC_DIR/tc-ifb0.filters"; then test_pass
else test_fail "未遵守原生传入的容量上限，$(capacity_detail)"; fi
mock_teardown

test_start "原生恢复：只有进程号、未持有当前锁时不能开启专用复核"
capacity_native_env 16
rm "$HNC_DIR/run/tc_action.lock/owner" && rmdir "$HNC_DIR/run/tc_action.lock"
if ! HNC_TC_LOCK_HELD=$$ capacity_sync sync_target "$mac" wlan2 5 native_queue &&
    ! capacity_sync sync_target "$mac" wlan2 5 native_up &&
    cmp -s "$snap" "$snap.before" && ! grep -Eq '^tc[|]filter (add|del)' "$MOCK_LOG"; then test_pass
else test_fail "仅凭环境变量或命令参数绕过了容量限制"; fi
mock_teardown

test_start "原生恢复：IPv6 地址全部冲突时保留已核验的 IPv4，禁止把空集合认作纯 IPv6 上传"
capacity_native_env 0
printf '%s\n' "2408:1::5 dev wlan2 lladdr $mac REACHABLE" \
    '2408:1:0:0:0:0:0:5 dev wlan2 lladdr aa:bb:cc:00:00:06 REACHABLE' > "$HNC_DIR/tc-neigh6"
capacity_native_run delay 192.168.43.5
if capacity_native_ok && grep -q 'match c0a82b05/ffffffff at 12' "$HNC_DIR/tc-ifb0.filters" &&
    ! HNC_TC_LOCK_HELD=$$ capacity_sync sync_target "$mac" wlan2 5 native_up; then test_pass
else test_fail "地址冲突时误判双向生效依据，$(capacity_detail)"; fi
mock_teardown

test_start "原生恢复：分类器核验通过后，叶子写入失败仍要返回故障"
capacity_native_env 16
touch "$HNC_DIR/fail_netem"
capacity_native_run delay 192.168.43.5
if [ "$rc" != 0 ] && [ "$rc" != 8 ] && ! grep -q 'DELAY_APPLY_MODE=' "$out" &&
    grep -Eq '^tc[|]qdisc (add|change|replace) dev ifb0 .*netem ' "$MOCK_LOG" &&
    cmp -s "$snap" "$snap.before"; then test_pass
else test_fail "以容量降级掩盖了真实写入错误，$(capacity_detail)"; fi
mock_teardown
