#!/system/bin/sh
# 真实脚本与隔离的有状态 tc 替身联动，不读写宿主系统网卡。
. "$HNC_REPO_ROOT/test/fixtures/tc_env.sh"

netem_ready620() {
    tc_state_env
    tc_state_caps true ifb_htb
    local dev off
    for dev in wlan2 ifb0; do
        off=16
        [ "$dev" != ifb0 ] || off=12
        cat > "$HNC_DIR/tc-$dev.filters" <<ROWS
filter protocol all pref 1 fw chain 0 handle 0x850000/0xff0000 classid 1:5
filter protocol ip pref 105 u32 chain 0 fh 800::800 order 2048 flowid 1:5
  match c0a82b05/ffffffff at $off
ROWS
        echo 'netem delay 0ms limit 100' > "$HNC_DIR/tc-$dev.leaf"
    done
}

# 每个方向都必须只写一次，且有对应的写后核验。稳态下不改速率和过滤器。
netem_count620() {
    local maximum=$1 mode=$2
    shift 2
    : > "$MOCK_LOG"
    tc_state_run set_delay wlan2 5 "$@" 192.168.43.5 strict > "$HNC_DIR/out" || return 1
    grep -qx "DELAY_APPLY_MODE=$mode" "$HNC_DIR/out" && grep -qx 'DELAY_VERIFY=verified' "$HNC_DIR/out" || return 1
    awk -v limit="$maximum" '
        /^tc[|]/ {
            total++
            if ($2=="show") {
                if ($1=="tc|qdisc" && writes[$4]) checked[$4]++
            } else if ($1=="tc|qdisc" && $2=="replace" && $6=="1:5") writes[$4]++
            else bad=1
        }
        END {
            print "tc",total,"上限",limit
            exit (bad || total>limit || writes["wlan2"]!=1 || writes["ifb0"]!=1 || !checked["wlan2"] || !checked["ifb0"])
        }' "$MOCK_LOG"
}

test_start "弱网：双向更新不重复查询同一组队列，写后仍逐向核实参数"
netem_ready620
if netem_count620 30 full 40 0 0 &&
    grep -qx 'netem delay 20ms limit 100' "$HNC_DIR/tc-wlan2.leaf" &&
    grep -qx 'netem delay 20ms limit 100' "$HNC_DIR/tc-ifb0.leaf" &&
    netem_count620 30 full 101 15 2.5 &&
    grep -q 'delay 51ms 15ms .*loss 2.5%' "$HNC_DIR/tc-wlan2.leaf" &&
    grep -q 'delay 50ms 15ms .*loss 2.5%' "$HNC_DIR/tc-ifb0.leaf" &&
    netem_count620 12 none 0 0 0 &&
    grep -qx 'netem delay 0ms limit 100' "$HNC_DIR/tc-wlan2.leaf" &&
    grep -qx 'netem delay 0ms limit 100' "$HNC_DIR/tc-ifb0.leaf" &&
    grep -qx 'wlan2 5 0 0 0 none' "$HNC_DIR/run/tc_delay_5"; then test_pass
else test_fail "命令次数、双向写后读回、共享速率或弱网参数错误"; fi
mock_teardown

# 只在预期事件发生后改动替身。接口换代时也模拟同名同号的另一套队列，
# 防止误把第一轮归属或旧快照当成本次写入、失败补偿的依据。
netem_wrap620() {
    mv "$MOCK_BIN_DIR/tc" "$MOCK_BIN_DIR/tc.real" || return 1
    echo "$1" > "$HNC_DIR/fault"
    { echo "#!$HNC_TEST_SH"; cat <<'WRAP'
real=${0%/*}/tc.real
read -r fault < "$HNC_DIR/fault"
case "$1 $2 $4" in
    'class show wlan2')
        if [ "$fault" = class_cut ]; then
            : > "$HNC_DIR/fired"
            echo 'class htb 1:1 root rate 1Gbit ceil 1Gbit'
            exit 0
        fi ;;
    'class show ifb0'|'qdisc show ifb0')
        # 旧版在 class 缺失时不查询 qdisc。两版都在读取下行后观察上行缺失，
        # 待下一次核实下行根时才模拟 IFB 出现。
        if [ -e "$HNC_DIR/ap_read" ] && [ -f "$HNC_DIR/tc-ifb0.absent" ]; then : > "$HNC_DIR/absent"; fi ;;
    'qdisc replace ifb0')
        "$real" "$@" || exit $?
        if [ ! -e "$HNC_DIR/armed" ]; then
            : > "$HNC_DIR/armed"
            case "$fault" in
                switch)
                    echo 15 > "$HNC_SYS_NET/wlan2/ifindex"
                    echo 'wlan2 15 196 0 0 full' > "$HNC_DIR/run/tc_delay_5"
                    echo 5 > "$HNC_DIR/run/tc_class_owned_wlan2.15.5"
                    echo 'netem delay 98ms limit 100' > "$HNC_DIR/tc-wlan2.leaf" ;;
                cut)
                    echo 7005 > "$HNC_DIR/tc-wlan2.handle"
                    echo 'fq_codel limit 900' > "$HNC_DIR/tc-wlan2.leaf" ;;
            esac
        fi
        exit 0 ;;
    'qdisc replace wlan2')
        if [ "$fault" = retry ] && [ ! -e "$HNC_DIR/fired" ]; then
            : > "$HNC_DIR/fired"
            echo 7005 > "$HNC_DIR/tc-wlan2.handle"
            echo 'fq_codel limit 900' > "$HNC_DIR/tc-wlan2.leaf"
            exit 2
        fi
        "$real" "$@" || exit $?
        : > "$HNC_DIR/wrote"
        if [ "$fault" = switch_ifb ] && [ ! -f "$HNC_DIR/changed" ]; then
            echo 16 > "$HNC_SYS_NET/ifb0/ifindex"
            echo 5 > "$HNC_DIR/run/tc_class_owned_ifb0.16.5"
            echo 'netem delay 88ms limit 100' > "$HNC_DIR/tc-ifb0.leaf"
            : > "$HNC_DIR/changed"
        fi
        exit 0 ;;
    'qdisc show wlan2')
        : > "$HNC_DIR/ap_read"
        if [ "$fault" = parent_cut ]; then
            : > "$HNC_DIR/fired"
            printf '%s\n' 'qdisc htb 1: root default 9999' 'qdisc netem 1005: parent'
            exit 0
        fi
        if [ -e "$HNC_DIR/absent" ] && [ ! -e "$HNC_DIR/appeared" ] && [ "$fault" != missing_ifb ]; then
            : > "$HNC_DIR/appeared"
            rm -f "$HNC_DIR/tc-ifb0.absent"
            mkdir -p "$HNC_SYS_NET/ifb0"
            echo 16 > "$HNC_SYS_NET/ifb0/ifindex"
            if [ "$fault" != other_root ]; then echo 16 > "$HNC_DIR/run/tc_ifb_root_ifb0"; fi
            if [ "$fault" = taken ]; then
                echo 5 > "$HNC_DIR/run/tc_class_owned_ifb0.16.5"
                echo 3Mbit > "$HNC_DIR/tc-ifb0.rate"
                echo 'netem delay 88ms limit 100' > "$HNC_DIR/tc-ifb0.leaf"
            fi
        fi
        if [ -f "$HNC_DIR/armed" ] && [ "$fault" = cut ] && [ ! -e "$HNC_DIR/fired" ]; then
            : > "$HNC_DIR/fired"
            printf '%s\n' 'qdisc htb 1: root default 9999' 'qdisc fq_codel 7005: parent'
            exit 0
        fi
        if [ -f "$HNC_DIR/wrote" ] && [ ! -e "$HNC_DIR/fired" ]; then
            : > "$HNC_DIR/fired"
            case "$fault" in
                denied) "$real" "$@"; exit 2 ;;
                duplicate) "$real" "$@"; echo 'qdisc netem 7005: parent 1:5 delay 20ms limit 100'; exit 0 ;;
                missing) echo 'qdisc htb 1: root default 9999'; exit 0 ;;
                handle) "$real" "$@" | sed 's/netem 1005:/netem 7005:/'; exit 0 ;;
                value) "$real" "$@" | sed 's/delay 20ms/delay 19ms/'; exit 0 ;;
            esac
        fi ;;
esac
exec "$real" "$@"
WRAP
    } > "$MOCK_BIN_DIR/tc"
    chmod +x "$MOCK_BIN_DIR/tc"
}

for fault in switch cut; do
    test_start "弱网：上行写入后下行现场变化（$fault）不触碰新队列，单独恢复原上行"
    netem_ready620
    netem_wrap620 "$fault"
    rc=0
    tc_state_run set_delay wlan2 5 40 0 0 192.168.43.5 strict > "$HNC_DIR/out" || rc=$?
    if [ "$fault" = switch ]; then expected='netem delay 98ms limit 100'
    else expected='fq_codel limit 900'; fi
    if [ "$rc" = 14 ] && [ -f "$HNC_DIR/armed" ] && [ ! -e "$HNC_DIR/wrote" ] &&
        ! grep -Eq '^tc[|]qdisc (add|del|replace|change) dev wlan2' "$MOCK_LOG" &&
        grep -qx "$expected" "$HNC_DIR/tc-wlan2.leaf" &&
        { [ "$fault" != switch ] || grep -qx 'wlan2 15 196 0 0 full' "$HNC_DIR/run/tc_delay_5"; } &&
        grep -qx 'netem delay 0ms limit 100' "$HNC_DIR/tc-ifb0.leaf" &&
        [ -e "$HNC_DIR/run/tc_restore_pending" ] && [ ! -d "$HNC_DIR/run/tc_action.lock" ]; then test_pass
    else test_fail "外来下行队列被覆盖、错误回报成功或原上行未恢复，rc=$rc"; fi
    mock_teardown
done

for fault in denied missing handle value duplicate; do
    test_start "弱网：写后读回 $fault 时拒绝成功，重新取证并补偿两侧"
    netem_ready620
    netem_wrap620 "$fault"
    rc=0
    tc_state_run set_delay wlan2 5 40 0 0 192.168.43.5 strict > "$HNC_DIR/out" || rc=$?
    if [ "$rc" = 1 ] && [ -e "$HNC_DIR/fired" ] &&
        grep -qx DELAY_ROLLBACK=ok "$HNC_DIR/out" && ! grep -q DELAY_APPLY_MODE "$HNC_DIR/out" &&
        grep -qx 'netem delay 0ms limit 100' "$HNC_DIR/tc-wlan2.leaf" &&
        grep -qx 'netem delay 0ms limit 100' "$HNC_DIR/tc-ifb0.leaf" &&
        [ ! -e "$HNC_DIR/run/tc_delay_5" ] && [ ! -d "$HNC_DIR/run/tc_action.lock" ]; then test_pass
    else test_fail "写后校验失败时未正确补偿，rc=$rc"; fi
    mock_teardown
done

test_start "弱网：整数比较无需额外进程，空值、小数、后缀及符号与原 awk 行为相同"
if (
    sed -n '/^gt0() {$/,/^}$/p' "$HNC_TEST_DIR/bin/tc_manager.sh" > "$HNC_TEST_DIR/check.sh"
    . "$HNC_TEST_DIR/check.sh"
    awk() { : > "$HNC_TEST_DIR/used"; command awk "$@"; }
    for v in 0 00 000000000000000 0008 09 10 9999999999999999 '' 0.0 0.25 8mbit -2 +4 bad; do
        rm -f "$HNC_TEST_DIR/used"
        got=0; want=0
        gt0 "$v" || got=$?
        command awk -v v="${v:-0}" 'BEGIN{exit !(v+0 > 0)}' || want=$?
        [ "$got" = "$want" ] || exit 1
        case "$v" in
            '') ;;
            *[!0123456789]*) [ -f "$HNC_TEST_DIR/used" ] || exit 1 ;;
            *) [ ! -f "$HNC_TEST_DIR/used" ] || exit 1 ;;
        esac
    done
); then test_pass
else test_fail "比较结果改变，或数字分支仍然启动了 awk"; fi

test_start "弱网：下行更新期间 IFB 换代，原下行可以恢复，新上行队列不能回滚"
netem_ready620
netem_wrap620 switch_ifb
rc=0
tc_state_run set_delay wlan2 5 40 0 0 192.168.43.5 strict > "$HNC_DIR/out" || rc=$?
if [ "$rc" = 14 ] && [ -e "$HNC_DIR/changed" ] &&
    grep -qx 'netem delay 0ms limit 100' "$HNC_DIR/tc-wlan2.leaf" &&
    grep -qx 'netem delay 88ms limit 100' "$HNC_DIR/tc-ifb0.leaf" &&
    [ "$(grep -c '^tc[|]qdisc replace dev ifb0' "$MOCK_LOG")" = 1 ] &&
    [ -e "$HNC_DIR/run/tc_restore_pending" ]; then test_pass
else test_fail "越过代次回写上行，或没有恢复旧下行，rc=$rc"; fi
mock_teardown

for fault in class_cut parent_cut; do
    test_start "弱网：读回被截断（$fault）但实际仍有叶子，禁止把清除误报为已完成"
    netem_ready620
    netem_wrap620 "$fault"
    echo 'netem delay 37ms limit 100' > "$HNC_DIR/tc-wlan2.leaf"
    rc=0
    tc_state_run set_delay wlan2 5 0 0 0 192.168.43.5 strict > "$HNC_DIR/out" || rc=$?
    if [ "$rc" = 14 ] && [ -e "$HNC_DIR/fired" ] &&
        ! grep -Eq '^tc[|](class|qdisc|filter) (add|del|replace|change)' "$MOCK_LOG" &&
        grep -qx 'netem delay 37ms limit 100' "$HNC_DIR/tc-wlan2.leaf" &&
        [ ! -e "$HNC_DIR/run/tc_delay_5" ]; then test_pass
    else test_fail "读取不完整的输出 被当作不存在，rc=$rc"; fi
    mock_teardown
done

test_start "设备代次：单参保持输出，双参严格匹配且不输出，空值和非法值一律失败"
tc_state_env
if (
    . "$HNC_DIR/bin/tc_ownership.sh"
    [ "$(tc_ifindex wlan2)" = 5 ] || exit 1
    out=$(tc_ifindex wlan2 5) && [ -z "$out" ] || exit 1
    for idx in '' 0 05 6 5a -1 '5 6'; do
        if tc_ifindex wlan2 "$idx"; then exit 1; fi
    done
    if tc_ifindex '../wlan2' 5; then exit 1; fi
    echo 06 > "$HNC_SYS_NET/wlan2/ifindex"
    ! tc_ifindex wlan2 06
); then test_pass
else test_fail "接口比较接受了空值、错误代次或损坏的索引"; fi
mock_teardown

for fault in missing_ifb fresh_ifb taken other_root; do
    test_start "弱网：启动时无 IFB（$fault），仅接纳新建且目标槽空闲的 HNC 根"
    netem_ready620
    netem_wrap620 "$fault"
    rm -f "$HNC_SYS_NET/ifb0/ifindex" "$HNC_DIR/run/tc_ifb_root_ifb0" "$HNC_DIR/tc-ifb0.rate" "$HNC_DIR/tc-ifb0.leaf"
    rmdir "$HNC_SYS_NET/ifb0"
    : > "$HNC_DIR/tc-ifb0.absent"
    rc=0
    tc_state_run set_delay wlan2 5 40 0 0 192.168.43.5 strict > "$HNC_DIR/out" || rc=$?
    if [ -e "$HNC_DIR/absent" ] && (case "$fault" in
        missing_ifb)
            [ "$rc" = 0 ] && grep -qx DELAY_APPLY_MODE=egress_only "$HNC_DIR/out" &&
            grep -qx 'netem delay 40ms limit 100' "$HNC_DIR/tc-wlan2.leaf" &&
            ! grep -Eq '^tc[|].* (add|del|replace|change) dev ifb0' "$MOCK_LOG" ;;
        fresh_ifb)
            [ "$rc" = 0 ] && grep -qx DELAY_APPLY_MODE=full "$HNC_DIR/out" &&
            grep -qx 'netem delay 20ms limit 100' "$HNC_DIR/tc-wlan2.leaf" &&
            grep -q '^netem delay 20ms ' "$HNC_DIR/tc-ifb0.leaf" ;;
        *)
            [ "$rc" = 14 ] && [ -e "$HNC_DIR/appeared" ] &&
            ! grep -Eq '^tc[|].* (add|del|replace|change) dev ifb0' "$MOCK_LOG" &&
            { [ "$fault" != taken ] || grep -qx 'netem delay 88ms limit 100' "$HNC_DIR/tc-ifb0.leaf"; } &&
            [ -e "$HNC_DIR/run/tc_restore_pending" ] ;;
    esac); then test_pass
    else test_fail "没有按当前 IFB 归属处理或覆盖了外部队列，rc=$rc"; fi
    mock_teardown
done

test_start "弱网：normal.dist 重试前若叶子已换主，不再向该父类发起任何写入"
netem_ready620
netem_wrap620 retry
rc=0
tc_state_run set_delay wlan2 5 40 7 0 192.168.43.5 strict > "$HNC_DIR/out" || rc=$?
if [ "$rc" = 14 ] && [ -e "$HNC_DIR/fired" ] && [ ! -e "$HNC_DIR/wrote" ] &&
    ! grep -Eq '^tc[|]qdisc (add|del|replace|change) dev wlan2' "$MOCK_LOG" &&
    grep -qx 'fq_codel limit 900' "$HNC_DIR/tc-wlan2.leaf" &&
    grep -qx 'netem delay 0ms limit 100' "$HNC_DIR/tc-ifb0.leaf" &&
    [ -e "$HNC_DIR/run/tc_restore_pending" ]; then test_pass
else test_fail "重试复用了换主前的归属或没有补偿上行，rc=$rc"; fi
mock_teardown
