#!/system/bin/sh
# 调速后的占位队列优化不能覆盖已有弱网，或写入即刻换主的类。
. "$HNC_REPO_ROOT/test/fixtures/tc_env.sh"

tune_fault620() {
    mv "$MOCK_BIN_DIR/tc" "$MOCK_BIN_DIR/tc.real" || return 1
    echo "$1" > "$HNC_DIR/fault"
    { echo "#!$HNC_TEST_SH"; cat <<'MOCK'
real=${0%/*}/tc.real
read -r fault < "$HNC_DIR/fault"
case "$1 $2 $4" in
    "class change wlan2") : > "$HNC_DIR/armed" ;;
    "qdisc show wlan2")
        if [ -f "$HNC_DIR/armed" ] && [ ! -f "$HNC_DIR/fired" ]; then
            : > "$HNC_DIR/fired"
            case "$fault" in
                owner) echo 29 > "$HNC_DIR/run/tc_class_owned_wlan2.5.5" ;;
                port) echo 25 > "$HNC_SYS_NET/wlan2/ifindex" ;;
                active) echo 'netem delay 97ms limit 400' > "$HNC_DIR/tc-wlan2.leaf" ;;
                unavailable) : > "$HNC_DIR/tc-wlan2.qdisc-unreadable" ;;
            esac
        fi ;;
    "qdisc change wlan2") echo "$*" >> "$HNC_DIR/changed" ;;
esac
exec "$real" "$@"
MOCK
    } > "$MOCK_BIN_DIR/tc"
    chmod +x "$MOCK_BIN_DIR/tc"
}

for fault in owner port active unavailable normal; do
    test_start "设备队列：调速后仅允许本代受管占位队列调整长度 ($fault)"
    tc_state_env
    echo off > "$HNC_DIR/run/tc_leaf_aqm"
    echo 'netem delay 0ms limit 400' > "$HNC_DIR/tc-wlan2.leaf"
    tune_fault620 "$fault"
    rc=0
    tc_state_run set_limit wlan2 5 8 0 192.168.43.5 > "$HNC_DIR/result" 2>&1 || rc=$?
    if [ ! -e "$HNC_DIR/fired" ]; then
        test_fail "未进入调速后读回，rc=$rc"
    elif [ "$fault" = normal ]; then
        if [ "$rc" = 0 ] && grep -qx 'qdisc change dev wlan2 parent 1:5 handle 1005: netem delay 0ms limit 100' "$HNC_DIR/changed" &&
            grep -qx 'netem delay 0ms limit 100' "$HNC_DIR/tc-wlan2.leaf"; then test_pass
        else test_fail "正常调整未生效，rc=$rc"; fi
    elif [ -e "$HNC_DIR/changed" ]; then
        test_fail "误改队列 $(cat "$HNC_DIR/changed")"
    elif [ "$fault" = active ]; then
        if [ "$rc" = 0 ] && grep -qx 'netem delay 97ms limit 400' "$HNC_DIR/tc-wlan2.leaf"; then test_pass
        else test_fail "已有弱网消失或调速失败，rc=$rc"; fi
    elif [ "$rc" != 0 ] && grep -qx 'netem delay 0ms limit 400' "$HNC_DIR/tc-wlan2.leaf"; then
        test_pass
    else
        test_fail "归属失效后仍报告成功或队列改变，rc=$rc"
    fi
    mock_teardown
done
