#!/system/bin/sh
# 首次写入失败后，兼容语法、下一种算法和 netem 兜底都必须使用当前归属。
. "$HNC_REPO_ROOT/test/fixtures/tc_env.sh"

leaf_change620() {
    mv "$MOCK_BIN_DIR/tc" "$MOCK_BIN_DIR/tc.real" || return 1
    printf '%s\n' "$1" > "$HNC_DIR/fault"
    { echo "#!$HNC_TEST_SH"; cat <<'LEAF'
real=${0%/*}/tc.real
read -r fault < "$HNC_DIR/fault"
case "$1 $2 $4 $6" in
    "qdisc replace wlan2 1:5"|"qdisc add wlan2 1:5"|"qdisc change wlan2 1:5")
        # 让整条 AQM 链失败，到最后一种算法才改变父类。
        if [ "$fault" = exhausted ] && [ ! -e "$HNC_DIR/fired" ]; then
            case "$9" in cake|fq_codel|fq) exit 2 ;; esac
        fi
        if [ -e "$HNC_DIR/fired" ]; then
            echo "$*" >> "$HNC_DIR/late"
            # 某些内核拒绝全部 AQM 写入，随后可能回落到 netem。
            case "$fault $9" in chain\ *) [ "$9" = netem ] || exit 2 ;; esac
        else
            case "$9" in cake|fq_codel|netem|sfq) ;; *) exit 3 ;; esac
            : > "$HNC_DIR/fired"
            case "$fault" in
                child|chain|exhausted) echo 'class htb 1:9001 parent 1:5 rate 1Mbit ceil 1Mbit' > "$HNC_DIR/tc-wlan2.classes" ;;
                parent) echo 'class htb 1:5 parent 1:9 rate 1Mbit ceil 1Mbit' > "$HNC_DIR/tc-wlan2.classes" ;;
                owner) echo 29 > "$HNC_DIR/run/tc_class_owned_wlan2.5.5" ;;
                port) echo 25 > "$HNC_SYS_NET/wlan2/ifindex" ;;
                unreadable) : > "$HNC_DIR/tc-wlan2.class-unreadable" ;;
                compatible) ;;
            esac
            exit 2
        fi ;;
esac
exec "$real" "$@"
LEAF
    } > "$MOCK_BIN_DIR/tc"
    chmod +x "$MOCK_BIN_DIR/tc"
}

for op in clear sqm off; do
    faults="child parent owner port unreadable compatible"
    [ "$op" = off ] || faults="$faults chain exhausted"
    for fault in $faults; do
        test_start "设备队列：$op 首次写失败，按当前归属决定是否重试 ($fault)"
        tc_state_env
        echo on > "$HNC_DIR/run/tc_leaf_aqm"
        expected='^(fq_codel|cake)( |$)'
        if [ "$op" = off ]; then
            echo off > "$HNC_DIR/run/tc_leaf_aqm"
            for nic in wlan2 ifb0; do echo 'cake besteffort' > "$HNC_DIR/tc-$nic.leaf"; done
            set -- set_sqm wlan2 5 off 192.168.43.5
            expected='^netem delay 0ms '
        elif [ "$op" = sqm ]; then
            for nic in wlan2 ifb0; do echo 'netem delay 0ms limit 100' > "$HNC_DIR/tc-$nic.leaf"; done
            set -- set_sqm wlan2 5 on 192.168.43.5
        else
            set -- set_delay wlan2 5 0 0 0 192.168.43.5 strict
        fi
        cp "$HNC_DIR/tc-wlan2.leaf" "$HNC_DIR/before"
        leaf_change620 "$fault"
        rc=0
        tc_state_run "$@" > "$HNC_DIR/out" 2>&1 || rc=$?
        if [ ! -e "$HNC_DIR/fired" ]; then
            test_fail "未触发首次失败，rc=$rc"
        elif [ "$fault" = compatible ]; then
            if [ "$rc" = 0 ] && [ -s "$HNC_DIR/late" ] && grep -Eq "$expected" "$HNC_DIR/tc-wlan2.leaf"; then
                test_pass
            else test_fail "归属未变却未完成兼容写入，rc=$rc"; fi
        elif [ "$rc" != 0 ] && [ ! -e "$HNC_DIR/late" ] &&
            ! grep -Eq '^(DELAY_VERIFY=verified|SQM_APPLY_MODE=(on|off|egress_only))$' "$HNC_DIR/out" &&
            cmp -s "$HNC_DIR/before" "$HNC_DIR/tc-wlan2.leaf"; then
            test_pass
        else
            test_fail "换主或读回失败后仍写队列或报告生效，rc=$rc，写入=$(head -1 "$HNC_DIR/late" 2>/dev/null)"
        fi
        mock_teardown
    done
done
