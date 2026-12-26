#!/system/bin/sh
# 联动真实 tc_manager 和隔离的有状态 tc 替身。只改临时目录中的队列及地址。
. "$HNC_REPO_ROOT/test/fixtures/tc_env.sh"

queue_env620() {
    local dev idx off mark=0x850000
    tc_state_env
    tc_state_caps true ifb_htb
    queue_mid=${1:-5}
    queue_cid=$queue_mid
    if [ "$queue_mid" = 1 ]; then queue_cid=100; mark=0x810000; fi
    queue_pref=$((100+queue_mid))
    echo "$queue_cid" > "$HNC_DIR/tc-cid"
    echo off > "$HNC_DIR/run/tc_leaf_aqm"
    echo '{"chosen":"fq_codel"}' > "$HNC_DIR/run/qdisc_caps.json"
    printf '{"devices":{"aa:bb:cc:00:00:05":{"mark_id":%s,"limit_enabled":true,"down_mbps":3,"up_mbps":3}}}\n' "$queue_mid" > "$HNC_DIR/data/rules.json"
    for dev in wlan2 ifb0; do
        if [ "$dev" = wlan2 ]; then idx=5; off=16; else idx=6; off=12; fi
        echo "$queue_cid" > "$HNC_DIR/run/tc_class_owned_$dev.$idx.$queue_cid"
        echo 900 > "$HNC_DIR/tc-$dev.seq"
        cat > "$HNC_DIR/keep-$dev" <<ROWS
filter protocol all pref 1 fw chain 0 handle $mark/0xff0000 classid 1:$queue_cid
filter protocol ip pref 107 u32 chain 0 fh 803::808 order 2056 flowid 1:7
  match c0a82b07/ffffffff at $off
filter protocol ipv6 pref 205 u32 chain 0 fh 804::990 order 2057 flowid 1:$queue_cid
  match 24080000/ffffffff at 24
filter protocol ip pref $queue_pref u32 chain 0
filter protocol ip pref $queue_pref u32 chain 0 fh 800: ht divisor 1
ROWS
        cp "$HNC_DIR/keep-$dev" "$HNC_DIR/tc-$dev.filters"
        cat >> "$HNC_DIR/tc-$dev.filters" <<ROWS
filter protocol ip pref $queue_pref u32 chain 0 fh 800::805 order 2053 flowid 1:$queue_cid
  match c0a82b05/ffffffff at $off
ROWS
    done
}

queue_run620() {
    queue_rc=0
    case "$1" in
        delay) set -- set_delay wlan2 "$queue_mid" 0 0 0 "$2" strict ;;
        sqm) set -- set_sqm wlan2 "$queue_mid" off "$2" ;;
        strict) set -- set_delay wlan2 "$queue_mid" 41 0 0 "$2" strict_egress ;;
        degrade) set -- set_delay wlan2 "$queue_mid" 41 0 0 "$2" strict ;;
        enable) set -- set_sqm wlan2 "$queue_mid" on "$2" ;;
        rate) set -- set_limit wlan2 "$queue_mid" 3 3 "$2" ;;
    esac
    tc_state_run "$@" > "$HNC_DIR/out" || queue_rc=$?
}

queue_check_clear620() {
    local dev
    [ "$queue_rc" = 0 ] || return 1
    for dev in wlan2 ifb0; do
        [ "$(cat "$HNC_DIR/tc-$dev.rate")" = 3Mbit ] &&
            cmp -s "$HNC_DIR/keep-$dev" "$HNC_DIR/tc-$dev.filters" &&
            grep -qx "tc|filter del dev $dev parent 1: protocol ip pref $queue_pref handle 800::805 u32" "$MOCK_LOG" &&
            awk -v d="$dev" '$1=="tc|filter" && $4==d{if($2=="del")gone=1; if(gone && $2=="show" && $5=="parent" && $6=="1:")ok=1} END{exit !ok}' "$MOCK_LOG" || return 1
    done
    ! grep -E '^tc[|](class (del|change|add)|filter (add|replace))' "$MOCK_LOG"
}

for action in delay sqm; do
    for mid in 5 1; do
        test_start "地址易主：$action 关闭，编号 $mid 仅撤双向原 IPv4 并核验，保留共享限速、IPv6 及框架"
        queue_env620 "$mid"
        if [ "$action" = sqm ]; then
            for dev in wlan2 ifb0; do echo 'fq_codel limit 1024' > "$HNC_DIR/tc-$dev.leaf"; done
        fi
        queue_run620 "$action" -
        if queue_check_clear620 &&
            grep -Eq '^(DELAY_APPLY_MODE=none|SQM_APPLY_MODE=off)$' "$HNC_DIR/out" &&
            grep -q '^netem delay 0ms' "$HNC_DIR/tc-wlan2.leaf" && grep -q '^netem delay 0ms' "$HNC_DIR/tc-ifb0.leaf"; then test_pass
        else test_fail "撤销不完整、误碰其它规则、未读回或失去共享限速，rc=$queue_rc"; fi
        mock_teardown
    done

    test_start "地址未知：$action 关闭时空参数不额外读取或改动 IPv4 分类器"
    queue_env620
    HNC_CLIENT_MAC=aa:bb:cc:00:00:05 queue_run620 "$action" ""
    if [ "$queue_rc" = 0 ] && ! grep -q '^tc|filter ' "$MOCK_LOG" &&
        grep -q c0a82b05 "$HNC_DIR/tc-wlan2.filters" && grep -q c0a82b05 "$HNC_DIR/tc-ifb0.filters"; then test_pass
    else test_fail "把未知地址当成撤销，或增加无关探测"; fi
    mock_teardown
done

for action in strict degrade enable; do
    test_start "上行暂不可用：$action 仍撤销 IFB 遗留地址且保留下行生效"
    queue_env620
    if [ "$action" != strict ]; then touch "$HNC_DIR/tc-wlan2.no-redirect"; fi
    if [ "$action" = enable ]; then
        for dev in wlan2 ifb0; do echo 'netem delay 0ms limit 100' > "$HNC_DIR/tc-$dev.leaf"; done
    fi
    queue_run620 "$action" -
    if queue_check_clear620 && grep -Eq '^(DELAY|SQM)_APPLY_MODE=egress_only$' "$HNC_DIR/out"; then test_pass
    else test_fail "降级后仍有错绑或丢失下行结果，rc=$queue_rc"; fi
    mock_teardown
done

for fault in reject ignore unreadable direction other chain; do
    test_start "双向地址清除遇到 $fault，不可假成功、删除外部分类器或恢复失效地址"
    queue_env620
    case "$fault" in
        reject|ignore|unreadable) touch "$HNC_DIR/tc-ifb0.filter-$fault" ;;
        direction) sed -i '/c0a82b05/s/at 12/at 16/' "$HNC_DIR/tc-ifb0.filters" ;;
        other) sed -i '/fh 800::805/s/flowid 1:5/flowid 1:6/' "$HNC_DIR/tc-ifb0.filters" ;;
        chain) sed -i '/fh 800::805/s/chain 0/chain 3/' "$HNC_DIR/tc-ifb0.filters" ;;
    esac
    cp "$HNC_DIR/tc-ifb0.filters" "$HNC_DIR/before"
    queue_run620 delay -
    if [ "$queue_rc" = 14 ] && [ -e "$HNC_DIR/run/tc_restore_pending" ] &&
        cmp -s "$HNC_DIR/before" "$HNC_DIR/tc-ifb0.filters" &&
        ! grep -E '^tc[|]filter add |^tc[|]class (del|add|change) ' "$MOCK_LOG" &&
        ! grep -q '^DELAY_APPLY_MODE=' "$HNC_DIR/out"; then test_pass
    else test_fail "未按精确签名和真实结果保护上行，rc=$queue_rc"; fi
    mock_teardown
done

for action in delay sqm strict; do
    test_start "地址换新：$action 只更新有旧匹配的方向，不给旁路类添加规则"
    queue_env620
    if [ "$action" = strict ]; then
        :
    else
        cp "$HNC_DIR/keep-wlan2" "$HNC_DIR/tc-wlan2.filters"
    fi
    HNC_CLIENT_MAC=aa:bb:cc:00:00:05 queue_run620 "$action" 192.168.43.9
    if [ "$queue_rc" = 0 ] &&
        ! grep -q c0a82b05 "$HNC_DIR/tc-ifb0.filters" &&
        grep -q 'c0a82b09/ffffffff at 12' "$HNC_DIR/tc-ifb0.filters" &&
        { [ "$action" = strict ] || cmp -s "$HNC_DIR/keep-wlan2" "$HNC_DIR/tc-wlan2.filters"; } &&
        ! grep -q '^tc|class change' "$MOCK_LOG"; then test_pass
    else test_fail "有效的新 IP 未同步或错误给旁路添加地址，rc=$queue_rc"; fi
    mock_teardown
done

for action in delay sqm; do
    test_start "无设备类：$action 不可凭相同编号的旧过滤器认领并删除"
    queue_env620
    for dev in wlan2 ifb0; do rm "$HNC_DIR/tc-$dev.rate" "$HNC_DIR/tc-$dev.leaf"; done
    queue_run620 "$action" -
    if [ "$queue_rc" = 0 ] && ! grep -E '^tc[|]filter |^tc[|].* (add|replace|change|del) ' "$MOCK_LOG" &&
        grep -q c0a82b05 "$HNC_DIR/tc-wlan2.filters" && grep -q c0a82b05 "$HNC_DIR/tc-ifb0.filters"; then test_pass
    else test_fail "越过设备类归属清理或发生无关探测，rc=$queue_rc"; fi
    mock_teardown

    test_start "已有共享策略：$action 仅撤失效地址，不能因共享类暂不可改而保留误伤匹配"
    queue_env620
    if [ "$action" = delay ]; then
        for dev in wlan2 ifb0; do echo 'fq_codel limit 1024' > "$HNC_DIR/tc-$dev.leaf"; done
    fi
    queue_run620 "$action" -
    if queue_check_clear620 && ! grep -Eq '^tc[|]qdisc (del|replace|add|change)' "$MOCK_LOG"; then test_pass
    else test_fail "动了其它策略或漏删旧地址，rc=$queue_rc"; fi
    mock_teardown
done

queue_wrap620() {
    mv "$MOCK_BIN_DIR/tc" "$MOCK_BIN_DIR/tc.real" || return 1
    echo "$1" > "$HNC_DIR/fault"
    { echo "#!$HNC_TEST_SH"; cat <<'WRAP'
real=${0%/*}/tc.real
read -r fault < "$HNC_DIR/fault"
case "$1 $2 $4 $5 $6:$fault" in
    'filter show wlan2 parent 1::switch')
        "$real" "$@" || exit $?
        echo 15 > "$HNC_SYS_NET/wlan2/ifindex"
        echo 5 > "$HNC_DIR/run/tc_class_owned_wlan2.15.5"
        : > "$HNC_DIR/fired"
        exit 0 ;;
    'filter show wlan2 parent 1::owner')
        "$real" "$@" || exit $?
        echo 9 > "$HNC_DIR/run/tc_class_owned_wlan2.5.5"
        : > "$HNC_DIR/fired"
        exit 0 ;;
    'filter show ifb0 parent 1::swapped_ap')
        "$real" "$@" || exit $?
        if [ ! -e "$HNC_DIR/fired" ]; then
            : > "$HNC_DIR/fired"
            echo 15 > "$HNC_SYS_NET/wlan2/ifindex"
            echo 5 > "$HNC_DIR/run/tc_class_owned_wlan2.15.5"
            echo 'fq_codel limit 2048' > "$HNC_DIR/tc-wlan2.leaf"
        fi
        exit 0 ;;
    'filter add wlan2 parent 1::reused'|'filter add wlan2 parent 1::new_owner')
        "$real" "$@" || exit $?
        if [ "$fault" = reused ]; then
            sed -i '/c0a82b05/s/c0a82b05/c0a82b11/' "$HNC_DIR/tc-wlan2.filters"
        else
            echo 9 > "$HNC_DIR/run/tc_class_owned_wlan2.5.5"
        fi
        : > "$HNC_DIR/fired"
        exit 0 ;;
    'filter add wlan2 parent 1::changed')
        sed -i '/c0a82b05/s/c0a82b05/c0a82b11/' "$HNC_DIR/tc-wlan2.filters"
        : > "$HNC_DIR/fired"
        exit 2 ;;
    'filter add wlan2 parent 1::ack')
        : > "$HNC_DIR/fired"
        exit 0 ;;
esac
exec "$real" "$@"
WRAP
    } > "$MOCK_BIN_DIR/tc"
    chmod +x "$MOCK_BIN_DIR/tc"
}

for fault in switch owner changed; do
    test_start "地址操作时 $fault，换代、换主或新地址不能沿用旧凭据撤回"
    queue_env620
    queue_wrap620 "$fault"
    addr=-
    if [ "$fault" = changed ]; then addr=192.168.43.9; fi
    HNC_CLIENT_MAC=aa:bb:cc:00:00:05 queue_run620 delay "$addr"
    if [ "$queue_rc" = 14 ] && [ -e "$HNC_DIR/fired" ] && [ -e "$HNC_DIR/run/tc_restore_pending" ] &&
        ! grep -E '^tc[|]filter del dev wlan2' "$MOCK_LOG" &&
        grep -Eq 'c0a82b(05|11)/ffffffff' "$HNC_DIR/tc-wlan2.filters"; then test_pass
    else test_fail "操作了不再属于本次事务的资源，rc=$queue_rc"; fi
    mock_teardown
done

for action in delay strict degrade enable rate ack; do
    test_start "换址失败：$action 旧地址仍可确认时精确撤旧，保留重试，不以 fw 假报成功"
    queue_env620
    target=wlan2
    case "$action" in
        degrade|rate) target=ifb0 ;;
        enable) for dev in wlan2 ifb0; do echo 'netem delay 0ms limit 100' > "$HNC_DIR/tc-$dev.leaf"; done ;;
    esac
    if [ "$action" = ack ]; then
        queue_wrap620 ack
        HNC_CLIENT_MAC=aa:bb:cc:00:00:05 queue_run620 strict 192.168.43.9
    else
        touch "$HNC_DIR/tc-$target.no-add-u32"
        HNC_CLIENT_MAC=aa:bb:cc:00:00:05 queue_run620 "$action" 192.168.43.9
    fi
    if [ "$queue_rc" = 14 ] && [ -e "$HNC_DIR/run/tc_restore_pending" ] &&
        cmp -s "$HNC_DIR/keep-$target" "$HNC_DIR/tc-$target.filters" &&
        ! grep -E '^(DELAY|SQM|LIMIT)_APPLY_MODE=' "$HNC_DIR/out" &&
        grep -qx "tc|filter del dev $target parent 1: protocol ip pref 105 handle 800::805 u32" "$MOCK_LOG"; then test_pass
    else test_fail "旧匹配仍在、未保留修复记录或清理失败被吞掉，rc=$queue_rc"; fi
    mock_teardown
done

test_start "新增 IPv4 分类器受限且确无旧匹配时，下行仍可使用已核实的 fw"
queue_env620
cp "$HNC_DIR/keep-wlan2" "$HNC_DIR/tc-wlan2.filters"
touch "$HNC_DIR/tc-wlan2.no-add-u32"
HNC_CLIENT_MAC=aa:bb:cc:00:00:05 queue_run620 strict 192.168.43.9
if [ "$queue_rc" = 0 ] && grep -qx 'DELAY_APPLY_MODE=egress_only' "$HNC_DIR/out" &&
    cmp -s "$HNC_DIR/keep-wlan2" "$HNC_DIR/tc-wlan2.filters"; then test_pass
else test_fail "误拒绝了没有旧地址的兼容模式，rc=$queue_rc"; fi
mock_teardown

for fault in reused new_owner; do
    test_start "换址成功写入后遇到 $fault，不能继续删除已被接管的旧句柄"
    queue_env620
    queue_wrap620 "$fault"
    HNC_CLIENT_MAC=aa:bb:cc:00:00:05 queue_run620 delay 192.168.43.9
    if [ "$queue_rc" = 14 ] && [ -f "$HNC_DIR/fired" ] && [ -e "$HNC_DIR/run/tc_restore_pending" ] &&
        ! grep -E '^tc[|]filter del dev wlan2' "$MOCK_LOG" &&
        grep -q 'c0a82b09/ffffffff' "$HNC_DIR/tc-wlan2.filters" &&
        grep -Eq 'c0a82b(05|11)/ffffffff' "$HNC_DIR/tc-wlan2.filters"; then test_pass
    else test_fail "按换址前的归属删除或误报成功，rc=$queue_rc"; fi
    mock_teardown
done

test_start "关闭 SQM 同步旧上行时热点换代，不得修改后来的下行队列"
queue_env620
for dev in wlan2 ifb0; do echo 'fq_codel limit 1024' > "$HNC_DIR/tc-$dev.leaf"; done
queue_wrap620 swapped_ap
queue_run620 sqm -
if [ "$queue_rc" = 14 ] && [ -f "$HNC_DIR/fired" ] && [ -e "$HNC_DIR/run/tc_restore_pending" ] &&
    ! grep -q '^SQM_APPLY_MODE=' "$HNC_DIR/out" &&
    ! grep -E '^tc[|]qdisc (add|del|change|replace) dev wlan2' "$MOCK_LOG" &&
    grep -qx 'fq_codel limit 2048' "$HNC_DIR/tc-wlan2.leaf"; then test_pass
else test_fail "跨代修改新口叶子或误报 SQM 成功，rc=$queue_rc"; fi
mock_teardown

test_start "同一 /22 热点内换址：十六进制 644002e2 与 64400200 不可按科学计数法比较"
queue_env620
for dev in wlan2 ifb0; do sed -i 's/c0a82b05/644002e2/' "$HNC_DIR/tc-$dev.filters"; done
HNC_CLIENT_MAC=aa:bb:cc:00:00:05 queue_run620 delay 100.64.2.0
if [ "$queue_rc" = 0 ] &&
    grep -q '64400200/ffffffff at 16' "$HNC_DIR/tc-wlan2.filters" &&
    grep -q '64400200/ffffffff at 12' "$HNC_DIR/tc-ifb0.filters" &&
    ! grep -q '644002e2' "$HNC_DIR/tc-wlan2.filters" "$HNC_DIR/tc-ifb0.filters" &&
    ! grep -q '^tc|class change' "$MOCK_LOG"; then test_pass
else test_fail "原地址 100.64.2.226 与新地址 100.64.2.0 被判为同一值，rc=$queue_rc"; fi
mock_teardown

test_start "同一设备有多个原 IPv4 时，换址不得把多行记录作为 awk 的单个参数"
queue_env620
for dev in wlan2 ifb0; do
    if [ "$dev" = wlan2 ]; then off=16; else off=12; fi
    cat >> "$HNC_DIR/tc-$dev.filters" <<ROWS
filter protocol ip pref 105 u32 chain 0 fh 800::806 order 2054 flowid 1:5
  match c0a82b06/ffffffff at $off
ROWS
done
HNC_CLIENT_MAC=aa:bb:cc:00:00:05 queue_run620 delay 192.168.43.9
if [ "$queue_rc" = 0 ] &&
    grep -q 'c0a82b09/ffffffff at 16' "$HNC_DIR/tc-wlan2.filters" &&
    grep -q 'c0a82b09/ffffffff at 12' "$HNC_DIR/tc-ifb0.filters" &&
    ! grep -Eq 'c0a82b0[56]' "$HNC_DIR/tc-wlan2.filters" "$HNC_DIR/tc-ifb0.filters" &&
    [ "$(grep -c 'filter del .* protocol ip pref 105 handle 800::80[56] u32' "$MOCK_LOG")" = 4 ]; then test_pass
else test_fail "多行旧地址清理失败或越过分类器归属，rc=$queue_rc"; fi
mock_teardown

# police 读回的键带 ip/ 前缀，不能把相同数字表示的两个地址当作相同来源。
for sample in original other; do
    test_start "上行 police 的 IPv4 来源精确核对（$sample）"
    queue_env620
    tc_state_caps false police
    touch "$HNC_DIR/tc-wlan2.no-redirect"
    if [ "$sample" = other ]; then
        mv "$MOCK_BIN_DIR/tc" "$MOCK_BIN_DIR/tc.real"
        { echo "#!$HNC_TEST_SH"; cat <<'WRAP'
real=${0%/*}/tc.real
if [ "$1 $2 $4 $5" = 'filter show wlan2 ingress' ] && [ -s "$HNC_DIR/tc-wlan2.ingress" ]; then
    : > "$HNC_DIR/fired"
    "$real" "$@" | sed 's/64400200/644002e2/'
    exit $?
fi
exec "$real" "$@"
WRAP
        } > "$MOCK_BIN_DIR/tc"
        chmod +x "$MOCK_BIN_DIR/tc"
    fi
    rc=0
    tc_state_run set_uplink_police wlan2 5 100.64.2.0 2000kbit aa:bb:cc:00:00:05 > "$HNC_DIR/out" || rc=$?
    if [ "$sample" = original ] && [ "$rc" = 0 ] &&
        grep -q '64400200/ffffffff at 12' "$HNC_DIR/tc-wlan2.ingress"; then test_pass
    elif [ "$sample" = other ] && [ "$rc" != 0 ] && [ -e "$HNC_DIR/fired" ] &&
        ! grep -q '64400200/ffffffff at 12' "$HNC_DIR/tc-wlan2.ingress"; then test_pass
    else test_fail "上行来源地址验证与申请不一致，rc=$rc"; fi
    mock_teardown
done

for mode in multi edge all8 eof other space symlink huge fw_none fw_empty fw_blank fw_nul fw_mixed fw_bad fw_symlink fw_huge fw_dir fw_fifo; do
    test_start "上行 police 按完整三元组或配套 fw 核实，拒绝异常凭据（$mode）"
    queue_env620
    marker="$HNC_DIR/run/tc_police_wlan2.5.5"
    printf '6305 ip fw\n305 ip u32\n7305 ipv6 fw\n' > "$HNC_DIR/owned"
    case "$mode" in
        multi) cp "$HNC_DIR/owned" "$marker" ;;
        all8) printf '305 ip u32\n5305 ipv6 u32\n6305 ip fw\n7305 ipv6 fw\n20005 ip u32\n25005 ipv6 u32\n26005 ip fw\n27005 ipv6 fw\n' > "$marker" ;;
        eof) printf '%s' '305 ip u32' > "$marker" ;;
        fw_empty) : > "$marker" ;;
        fw_blank) printf '\n' > "$marker" ;;
        fw_nul) printf '305 ip u32\000bad\n' > "$marker" ;;
        fw_mixed) printf '305 ip u32\n306 ip u32\n' > "$marker" ;;
        fw_bad) printf '305 ip u32 \n' > "$marker" ;;
        edge|huge|fw_huge)
            n=4096; [ "$mode" = edge ] || n=4097
            # 11 和 14 字节的合法记录组成精确的 4096、4097 字节。
            awk -v n="$n" 'BEGIN{
                x=(n==4096 ? 366 : 361); y=(n==4096 ? 5 : 9)
                for(i=0;i<x;i++)print "305 ip u32"
                for(i=0;i<y;i++)print "5305 ipv6 u32"
            }' > "$marker" ;;
        other) echo '1305 ip u32' > "$marker" ;;
        fw_none) : ;;
        space) echo ' 305 ip u32' > "$marker" ;;
        symlink|fw_symlink) ln -s "$HNC_DIR/owned" "$marker" ;;
        fw_fifo) mkfifo "$marker" ;;
        fw_dir)
            mkdir "$HNC_DIR/real"
            ln -s "$HNC_DIR/real" "$HNC_DIR/linked"
            marker="$HNC_DIR/linked/tc_police_wlan2.5.5" ;;
    esac
    dump='filter protocol ip pref 305 u32 chain 0 fh 800::805 order 2053
  match 64400200/ffffffff at 12
  police 0x1 rate 2000kbit burst 64Kb mtu 64Kb action drop overhead 0b'
    case "$mode" in
        fw_*) dump="$dump
filter protocol ip pref 6305 fw chain 0 handle 0x850000/0xff0000
  police 0x2 rate 2000kbit burst 64Kb mtu 64Kb action drop overhead 0b" ;;
    esac
    rc=0
    rows=$(
        . "$HNC_DIR/bin/tc_ownership.sh"
        tc_police_rows 5 "$marker" "$dump"
    ) || rc=$?
    case "$mode" in
        multi|edge|all8|eof|fw_none|fw_empty)
            if [ "$rc" = 0 ] && printf '%s\n' "$rows" | grep -qx '305 ip u32 64400200 2000kbit 1'; then test_pass
            else test_fail "有效的完整凭据或 fw 兼容路径被拒，rc=$rc"; fi ;;
        *)
            if [ "$rc" != 0 ] && [ -z "$rows" ]; then test_pass
            else test_fail "不应授权，rc=$rc"; fi ;;
    esac
    mock_teardown
done

for cas in missing valid empty invalid symlink fifo directory run_link blocked switch gone disappear unreadable; do
    test_start "入口没有任何过滤器时核实并清理上行 police 凭据（$cas）"
    queue_env620
    marker="$HNC_DIR/run/tc_police_wlan2.5.5"
    case "$cas" in
        missing) : ;;
        valid|blocked|switch|gone|disappear|unreadable) echo '305 ip u32' > "$marker" ;;
        empty) : > "$marker" ;;
        invalid) echo '306 ip u32' > "$marker" ;;
        symlink) echo '305 ip u32' > "$HNC_DIR/foreign"; ln -s "$HNC_DIR/foreign" "$marker" ;;
        fifo) mkfifo "$marker" ;;
        directory) mkdir "$marker" ;;
        run_link)
            mv "$HNC_DIR/run" "$HNC_DIR/other-dir"
            ln -s "$HNC_DIR/other-dir" "$HNC_DIR/run"
            echo '305 ip u32' > "$marker" ;;
    esac
    case "$cas" in
        gone|unreadable) rm -f "$HNC_SYS_NET/wlan2/ifindex" ;;
        switch) echo '305 ip u32' > "$HNC_DIR/run/tc_police_wlan2.7.5" ;;
    esac
    case "$cas" in gone|disappear) : > "$HNC_DIR/tc-wlan2.absent" ;; esac
    rc=0
    (
        . "$HNC_DIR/bin/tc_ownership.sh"
        ip() { command "$MOCK_BIN_DIR/ip" "$@"; }
        tc_ingress_rules() {
            case "$cas" in
                disappear) rm -f "$HNC_SYS_NET/wlan2/ifindex" ;;
                switch) echo 7 > "$HNC_SYS_NET/wlan2/ifindex" ;;
            esac
            return 0
        }
        case "$cas" in
            missing) tc_police_rows() { return 1; } ;;
            blocked) rm() { return 1; } ;;
        esac
        clear_uplink_police wlan2 5
    ) || rc=$?
    case "$cas" in
        missing|valid|empty)
            if [ "$rc" = 0 ] && [ ! -e "$marker" ]; then test_pass
            else test_fail "无过滤器时未能清理有效凭据，rc=$rc"; fi ;;
        gone|disappear)
            if [ "$rc" = 0 ] && [ -f "$marker" ]; then test_pass
            else test_fail "接口确认消失后不应认领旧凭据，rc=$rc"; fi ;;
        switch)
            if [ "$rc" != 0 ] && [ -f "$marker" ] && [ -f "$HNC_DIR/run/tc_police_wlan2.7.5" ]; then test_pass
            else test_fail "接口代次变化时不应认领任一凭据，rc=$rc"; fi ;;
        *)
            if [ "$rc" != 0 ] && [ -e "$marker" ]; then test_pass
            else test_fail "误删或未上报异常凭据，rc=$rc"; fi ;;
    esac
    mock_teardown
done

test_start "撤销 police 第一条删除失败且接口已换代，不得再试新接口的另一种语法"
queue_env620
echo '305 ip u32' > "$HNC_DIR/run/tc_police_wlan2.5.5"
rc=0
(
    . "$HNC_DIR/bin/tc_ownership.sh"
    tc_ingress_rules() {
        printf '%s\n' 'filter protocol ip pref 305 u32 chain 0 fh 800::805 order 2053' \
            '  match 64400200/ffffffff at 12' '  police 0x1 rate 2000kbit burst 64Kb mtu 64Kb action drop overhead 0b'
    }
    tc() {
        echo "$*" >> "$HNC_DIR/deletions"
        echo 7 > "$HNC_SYS_NET/wlan2/ifindex"
        return 1
    }
    clear_uplink_police wlan2 5
) || rc=$?
if [ "$rc" != 0 ] && [ -f "$HNC_DIR/run/tc_police_wlan2.5.5" ] &&
    [ "$(wc -l < "$HNC_DIR/deletions")" -eq 1 ]; then test_pass
else test_fail "未阻止换代后继续删除，rc=$rc"; fi
mock_teardown
