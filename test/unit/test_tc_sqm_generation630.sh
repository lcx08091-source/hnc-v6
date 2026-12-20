#!/system/bin/sh
# 真实 tc_manager 只操作测试目录里的有状态替身。按命令事件换代，
# 不依赖脚本初始化时重复读表的次数。
. "$HNC_REPO_ROOT/test/fixtures/tc_env.sh"

sqm_fault630() {
    tc_state_env
    tc_state_caps true ifb_htb
    echo off > "$HNC_DIR/run/tc_leaf_aqm"
    for nic in wlan2 ifb0; do
        echo 'netem delay 0ms limit 100' > "$HNC_DIR/tc-$nic.leaf"
    done
    case "$1" in
        rebound|taken|foreign|fresh|missing)
            rm -f "$HNC_DIR/tc-ifb0.rate" "$HNC_DIR/tc-ifb0.leaf" "$HNC_DIR/run/tc_class_owned_ifb0.6.5"
            if [ "$1" != rebound ]; then
                rm -f "$HNC_SYS_NET/ifb0/ifindex" "$HNC_DIR/run/tc_ifb_root_ifb0"
                rmdir "$HNC_SYS_NET/ifb0"
                : > "$HNC_DIR/tc-ifb0.absent"
            fi ;;
    esac
    echo "$1" > "$HNC_DIR/fault"
    mv "$MOCK_BIN_DIR/tc" "$MOCK_BIN_DIR/tc.real" || return 1
    { echo "#!$HNC_TEST_SH"; cat <<'INJECT'
real=${0%/*}/tc.real
read -r fault < "$HNC_DIR/fault"
if [ ! -e "$HNC_DIR/fired" ]; then
    case "$fault:$1 $2 $4" in
        *':qdisc show ifb0') : > "$HNC_DIR/read-ifb" ;;
        *':qdisc show wlan2')
            if [ -f "$HNC_DIR/read-ifb" ]; then
                case "$fault" in
                    rebound|taken|foreign|fresh)
                        mkdir -p "$HNC_SYS_NET/ifb0"
                        rm -f "$HNC_DIR/tc-ifb0.absent"
                        echo 16 > "$HNC_SYS_NET/ifb0/ifindex"
                        [ "$fault" = foreign ] || echo 16 > "$HNC_DIR/run/tc_ifb_root_ifb0"
                        if [ "$fault" = taken ] || [ "$fault" = rebound ]; then
                            echo 5 > "$HNC_DIR/run/tc_class_owned_ifb0.16.5"
                            echo 8Mbit > "$HNC_DIR/tc-ifb0.rate"
                            echo 'netem delay 88ms limit 100' > "$HNC_DIR/tc-ifb0.leaf"
                        fi
                        : > "$HNC_DIR/fired" ;;
                    duplicate)
                        if [ -f "$HNC_DIR/written" ]; then
                            "$real" "$@" || exit $?
                            echo 'qdisc netem 7005: parent 1:5 delay 15ms'
                            : > "$HNC_DIR/fired"
                            exit 0
                        fi ;;
                esac
            fi ;;
        'redirect:qdisc replace ifb0')
            "$real" "$@" || exit $?
            : > "$HNC_DIR/tc-wlan2.no-redirect"
            : > "$HNC_DIR/fired"
            exit 0 ;;
        'remove_ifb:class del wlan2'|'remove_lock:class del wlan2')
            "$real" "$@" || exit $?
            if [ "$fault" = remove_ifb ]; then
                echo 16 > "$HNC_SYS_NET/ifb0/ifindex"
                echo 16 > "$HNC_DIR/run/tc_ifb_root_ifb0"
                echo 5 > "$HNC_DIR/run/tc_class_owned_ifb0.16.5"
                echo '16 88 0 0' > "$HNC_DIR/run/tc_netem_ifb0.5"
                echo 'netem delay 88ms limit 100' > "$HNC_DIR/tc-ifb0.leaf"
            else
                echo "$PPID replacement $(date +%s)" > "$HNC_DIR/run/tc_action.lock/owner"
            fi
            : > "$HNC_DIR/fired"
            exit 0 ;;
        *':qdisc replace wlan2')
            "$real" "$@" || exit $?
            : > "$HNC_DIR/written"
            case "$fault" in
                lock)
                    echo "$PPID replacement $(date +%s)" > "$HNC_DIR/run/tc_action.lock/owner"
                    : > "$HNC_DIR/fired" ;;
                active)
                    echo 'netem delay 77ms limit 100' > "$HNC_DIR/tc-ifb0.leaf"
                    : > "$HNC_DIR/fired" ;;
            esac
            exit 0 ;;
    esac
fi
exec "$real" "$@"
INJECT
    } > "$MOCK_BIN_DIR/tc"
    chmod +x "$MOCK_BIN_DIR/tc"
}

for fault in fresh missing rebound taken foreign duplicate redirect active lock; do
    test_start "设备 SQM：IFB 代次、弱网占用和下发后读回（$fault）"
    sqm_fault630 "$fault"
    rc=0
    tc_state_run set_sqm wlan2 5 on 192.168.43.5 > "$HNC_DIR/out" || rc=$?
    if { [ "$fault" = missing ] || [ -e "$HNC_DIR/fired" ]; } && (case "$fault" in
        fresh)
            [ "$rc" = 0 ] && grep -qx SQM_APPLY_MODE=on "$HNC_DIR/out" &&
                grep -q '^cake ' "$HNC_DIR/tc-ifb0.leaf" && grep -q '^cake ' "$HNC_DIR/tc-wlan2.leaf" ;;
        missing)
            [ "$rc" = 0 ] && grep -qx SQM_APPLY_MODE=egress_only "$HNC_DIR/out" &&
                grep -q '^cake ' "$HNC_DIR/tc-wlan2.leaf" && ! grep -Eq '^tc[|].* (add|replace|change|del) dev ifb0' "$MOCK_LOG" ;;
        rebound|taken|foreign)
            [ "$rc" = 14 ] && [ -e "$HNC_DIR/run/tc_restore_pending" ] &&
                ! grep -Eq '^tc[|].* (add|replace|change|del) dev ifb0' "$MOCK_LOG" &&
                grep -qx 'netem delay 0ms limit 100' "$HNC_DIR/tc-wlan2.leaf" &&
                { [ "$fault" = foreign ] || grep -qx 'netem delay 88ms limit 100' "$HNC_DIR/tc-ifb0.leaf"; } ;;
        duplicate|redirect)
            [ "$rc" != 0 ] && ! grep -q '^SQM_APPLY_MODE=on' "$HNC_DIR/out" &&
                grep -qx 'netem delay 0ms limit 100' "$HNC_DIR/tc-wlan2.leaf" &&
                grep -qx 'netem delay 0ms limit 100' "$HNC_DIR/tc-ifb0.leaf" ;;
        active)
            [ "$rc" = 14 ] && [ -e "$HNC_DIR/run/tc_restore_pending" ] &&
                grep -qx 'netem delay 77ms limit 100' "$HNC_DIR/tc-ifb0.leaf" &&
                ! grep -Eq '^tc[|]qdisc (add|replace|change|del) dev ifb0' "$MOCK_LOG" &&
                grep -qx 'netem delay 0ms limit 100' "$HNC_DIR/tc-wlan2.leaf" ;;
        lock)
            [ "$rc" = 14 ] && ! grep -q '^SQM_' "$HNC_DIR/out" &&
                ! grep -Eq '^tc[|]qdisc (add|replace|change|del) dev ifb0' "$MOCK_LOG" &&
                grep -q ' replacement ' "$HNC_DIR/run/tc_action.lock/owner" &&
                [ ! -e "$HNC_DIR/run/tc_restore_pending" ] ;;
    esac); then test_pass
    else
        cat "$HNC_DIR/out" "$HNC_DIR/tc-wlan2.leaf" "$HNC_DIR/tc-ifb0.leaf" 2>/dev/null
        test_fail "意外覆盖已有队列、报告未核实的状态或未到达注入点，rc=$rc"
    fi
    mock_teardown
done

for fault in remove_ifb remove_lock; do
    test_start "撤销队列：删除下行期间 IFB 或锁换主，不触碰新上行（$fault）"
    sqm_fault630 "$fault"
    echo 'wlan2 5 20 0 0 full' > "$HNC_DIR/run/tc_delay_5"
    rc=0
    tc_state_run remove wlan2 5 > "$HNC_DIR/out" || rc=$?
    if [ "$rc" = 14 ] && [ -e "$HNC_DIR/fired" ] && [ -s "$HNC_DIR/run/tc_delay_5" ] &&
        [ -s "$HNC_DIR/tc-ifb0.rate" ] && ! grep -Eq '^tc[|].* (add|replace|change|del) dev ifb0' "$MOCK_LOG" &&
        { [ "$fault" = remove_lock ] || { grep -qx 5 "$HNC_DIR/run/tc_class_owned_ifb0.16.5" &&
            grep -qx '16 88 0 0' "$HNC_DIR/run/tc_netem_ifb0.5"; }; }; then test_pass
    else test_fail "换主后仍清理上行或释放回执，rc=$rc"; fi
    mock_teardown
done

test_start "撤销队列：新持锁者离开后，重新核实同代端口并清完中断的残留"
sqm_fault630 remove_lock
echo 'wlan2 5 20 0 0 full' > "$HNC_DIR/run/tc_delay_5"
rc=0
tc_state_run remove wlan2 5 > "$HNC_DIR/out" || rc=$?
if [ "$rc" = 14 ] && [ -f "$HNC_DIR/run/tc_class_owned_wlan2.5.5" ] && [ ! -s "$HNC_DIR/tc-wlan2.rate" ] &&
    rm "$HNC_DIR/run/tc_action.lock/owner" && rmdir "$HNC_DIR/run/tc_action.lock" &&
    HNC_QUEUE_IFINDEX=5 HNC_QUEUE_IFB_INDEX=6 tc_state_run remove wlan2 5 > "$HNC_DIR/out" &&
    grep -qx LIMIT_VERIFY=verified "$HNC_DIR/out" && [ ! -s "$HNC_DIR/tc-ifb0.rate" ] &&
    [ ! -e "$HNC_DIR/run/tc_class_owned_wlan2.5.5" ] && [ ! -e "$HNC_DIR/run/tc_class_owned_ifb0.6.5" ] &&
    [ ! -e "$HNC_DIR/run/tc_delay_5" ]; then test_pass
else test_fail "中断的同代清理未恢复"; fi
mock_teardown

# 模拟控制面已拿到热点和 IFB 代次后，脚本在运行前才发现同名接口已重建。
for op in set_delay set_sqm set_limit remove; do
    test_start "设备队列：$op 派发时拒绝与控制面不同代的接口"
    tc_state_env
    tc_state_caps true ifb_htb
    case "$op" in
        set_delay) set -- 30 0 0 192.168.43.5 strict ;;
        set_sqm) set -- off 192.168.43.5 ;;
        set_limit) set -- 0 0 192.168.43.5 ;;
        remove) set -- ;;
    esac
    rc=0
    HNC_QUEUE_IFINDEX=15 HNC_QUEUE_IFB_INDEX=6 tc_state_run "$op" wlan2 5 "$@" > "$HNC_DIR/ap" || rc=$?
    up_rc=0
    HNC_QUEUE_IFINDEX=5 HNC_QUEUE_IFB_INDEX=16 tc_state_run "$op" wlan2 5 "$@" > "$HNC_DIR/up" || up_rc=$?
    if [ "$rc" = 14 ] && [ "$up_rc" = 14 ] && [ ! -s "$MOCK_LOG" ] &&
        [ ! -s "$HNC_DIR/ap" ] && [ ! -s "$HNC_DIR/up" ] && [ ! -d "$HNC_DIR/run/tc_action.lock" ]; then test_pass
    else test_fail "过时代次仍执行队列操作，rc=$rc,$up_rc"; fi
    mock_teardown
done
