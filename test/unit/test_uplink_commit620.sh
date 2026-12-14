#!/system/bin/sh
# 上传 HTB 已写入后出现的读回错误不能被当成缺少上行能力。
. "$HNC_REPO_ROOT/test/fixtures/tc_env.sh"

uplink_fault620() {
    mv "$MOCK_BIN_DIR/tc" "$MOCK_BIN_DIR/tc.real" || return 1
    echo "$1" > "$HNC_DIR/fault"
    { echo "#!$HNC_TEST_SH"; cat <<'ENDTC'
real=${0%/*}/tc.real
read -r fault < "$HNC_DIR/fault"
case "$1 $2 $4" in
    "class change ifb0")
        if [ ! -e "$HNC_DIR/committed" ]; then
            "$real" "$@" || exit 2
            cp "$HNC_DIR/tc-ifb0.rate" "$HNC_DIR/committed" || exit 2
            case "$fault" in
                readback) : > "$HNC_DIR/tc-ifb0.class-unreadable" ;;
                owner) echo 29 > "$HNC_DIR/run/tc_class_owned_ifb0.6.5" ;;
                port) echo 25 > "$HNC_SYS_NET/ifb0/ifindex" ;;
                qdisc) : > "$HNC_DIR/tc-ifb0.qdisc-unreadable" ;;
            esac
            exit 0
        fi ;;
    "qdisc show ifb0")
        if [ "$fault" = transient ] && [ -e "$HNC_DIR/committed" ] && [ ! -e "$HNC_DIR/lost" ]; then
            : > "$HNC_DIR/lost"
            exit 2
        fi ;;
    "qdisc change ifb0")
        if [ "$fault" = redirect ]; then
            : > "$HNC_DIR/tc-wlan2.no-redirect"
            : > "$HNC_DIR/lost"
        fi ;;
esac
exec "$real" "$@"
ENDTC
    } > "$MOCK_BIN_DIR/tc"
    chmod +x "$MOCK_BIN_DIR/tc"
}

for down in 0 8; do
    for fault in readback owner port qdisc redirect transient; do
        test_start "上传限速：已写入后 $fault 必须进入恢复，禁止降为仅下载 ($down/8)"
        tc_state_env
        echo off > "$HNC_DIR/run/tc_leaf_aqm"
        echo 'netem delay 0ms limit 400' > "$HNC_DIR/tc-ifb0.leaf"
        uplink_fault620 "$fault"
        rc=0
        tc_state_run set_limit wlan2 5 "$down" 8 192.168.43.5 > "$HNC_DIR/result" 2>&1 || rc=$?
        if ! grep -qx 8000kbit "$HNC_DIR/committed" ||
            { { [ "$fault" = redirect ] || [ "$fault" = transient ]; } && [ ! -e "$HNC_DIR/lost" ]; }; then
            test_fail "未触发上传写入后的故障，rc=$rc"
        elif [ "$rc" = 14 ] && ! grep -Eq '^LIMIT_(APPLY_MODE|VERIFY)=' "$HNC_DIR/result" &&
            cmp -s "$HNC_DIR/tc-ifb0.rate" "$HNC_DIR/committed" &&
            grep -qx 3Mbit "$HNC_DIR/tc-wlan2.rate"; then
            test_pass
        else
            test_fail "误降级或重置速率，rc=$rc，$(cat "$HNC_DIR/result")"
        fi
        mock_teardown
    done
done

for fifo in pfifo bfifo pfifo_fast; do
    test_start "设备队列：无 netem 内核保留受管 $fifo，核实双向速率"
    tc_state_env
    echo off > "$HNC_DIR/run/tc_leaf_aqm"
    touch "$HNC_DIR/fail_netem"
    for dev in wlan2 ifb0; do
        echo "$fifo limit 100" > "$HNC_DIR/tc-$dev.leaf"
        echo 0 > "$HNC_DIR/tc-$dev.handle"
    done
    if tc_state_run set_limit wlan2 5 8 2 192.168.43.5 > "$HNC_DIR/out" &&
        grep -qx LIMIT_VERIFY=verified "$HNC_DIR/out" && grep -qx LIMIT_APPLY_MODE=full "$HNC_DIR/out" &&
        grep -qx 8000kbit "$HNC_DIR/tc-wlan2.rate" && grep -qx 2000kbit "$HNC_DIR/tc-ifb0.rate" &&
        grep -qx "$fifo limit 100" "$HNC_DIR/tc-wlan2.leaf" && grep -qx "$fifo limit 100" "$HNC_DIR/tc-ifb0.leaf"; then
        test_pass
    else test_fail "无 netem 时不能保留内建队列和双向 HTB，$(cat "$HNC_DIR/out")"; fi
    mock_teardown
done
