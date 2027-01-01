#!/system/bin/sh
. "$HNC_REPO_ROOT/test/fixtures/tc_env.sh"

for fault in duplicate_delay duplicate_loss micro_wrong micro_quantized minimum_quantum normal; do
    test_start "弱网：只采信单一的参数和同一量级的丢包读数（$fault）"
    tc_state_env
    tc_state_caps true ifb_htb
    echo "$fault" > "$HNC_DIR/fault"
    mv "$MOCK_BIN_DIR/tc" "$MOCK_BIN_DIR/tc.real"
    { echo "#!$HNC_TEST_SH"; cat <<'INJECT'
real=${0%/*}/tc.real
if [ "$1 $2 $4" = 'qdisc replace wlan2' ]; then
    "$real" "$@" || exit $?
    : > "$HNC_DIR/written"
    exit 0
fi
if [ "$1 $2 $4" = 'qdisc show wlan2' ] && [ -f "$HNC_DIR/written" ] && [ ! -f "$HNC_DIR/fired" ]; then
    read -r fault < "$HNC_DIR/fault"
    : > "$HNC_DIR/fired"
    case "$fault" in
        duplicate_delay) sub='s/delay 20ms/delay 90ms delay 20ms/' ;;
        duplicate_loss) sub='s/loss 2.5%/loss 99% loss 2.5%/' ;;
        micro_wrong) sub='s/loss 0.00001%/loss 0.0005%/' ;;
        micro_quantized) sub='s/loss 0.00001%/loss 1.00117e-05%/' ;;
        minimum_quantum) sub='s/loss 0.00000002%/loss 2.32831e-08%/' ;;
        normal) sub='s/loss 2.5%/loss random 2.5%/' ;;
    esac
    "$real" "$@" | sed "$sub"
    exit $?
fi
exec "$real" "$@"
INJECT
    } > "$MOCK_BIN_DIR/tc"
    chmod +x "$MOCK_BIN_DIR/tc"
    case "$fault" in
        micro*) loss=0.00001 ;;
        minimum_quantum) loss=0.00000002 ;;
        *) loss=2.5 ;;
    esac
    rc=0
    tc_state_run set_delay wlan2 5 40 0 "$loss" 192.168.43.5 strict > "$HNC_DIR/out" || rc=$?
    if [ -f "$HNC_DIR/fired" ] && (case "$fault" in
        duplicate*|micro_wrong)
            [ "$rc" = 1 ] && grep -qx DELAY_ROLLBACK=ok "$HNC_DIR/out" && ! grep -q DELAY_VERIFY "$HNC_DIR/out" &&
                grep -q 'delay 10ms loss 1%' "$HNC_DIR/tc-wlan2.leaf" &&
                grep -q 'delay 10ms loss 1%' "$HNC_DIR/tc-ifb0.leaf" && [ ! -e "$HNC_DIR/run/tc_delay_5" ] ;;
        *)
            [ "$rc" = 0 ] && grep -qx DELAY_VERIFY=verified "$HNC_DIR/out" &&
                grep -Fxq "wlan2 5 40 0 $loss full ifb0:6" "$HNC_DIR/run/tc_delay_5" &&
                grep -Fq "delay 20ms loss $loss%" "$HNC_DIR/tc-wlan2.leaf" &&
                grep -Fq "delay 20ms loss $loss%" "$HNC_DIR/tc-ifb0.leaf" ;;
    esac); then test_pass
    else test_fail "错误确认或拒绝了读回结果，rc=$rc $(cat "$HNC_DIR/out")"; fi
    mock_teardown
done

test_start "弱网：下行写入失败，上行微小丢包快照以普通小数回滚"
tc_state_env
tc_state_caps true ifb_htb
for dev in wlan2 ifb0; do
    echo 'netem delay 10ms loss 9.98843e-06% limit 100' > "$HNC_DIR/tc-$dev.leaf"
done
touch "$HNC_DIR/tc-wlan2.qdisc-reject"
rc=0
tc_state_run set_delay wlan2 5 40 0 2.5 192.168.43.5 strict > "$HNC_DIR/out" || rc=$?
if [ "$rc" = 1 ] && grep -qx DELAY_ROLLBACK=ok "$HNC_DIR/out" &&
    grep -Fq 'qdisc replace dev ifb0 parent 1:5 handle 2005: netem delay 20ms loss 2.5%' "$MOCK_LOG" &&
    grep -Fxq 'netem delay 10ms loss 0.00000998843% limit 100' "$HNC_DIR/tc-ifb0.leaf" &&
    grep -Fxq '6 10 0 0.00000998843' "$HNC_DIR/run/tc_netem_ifb0.5" &&
    grep -Fxq 'netem delay 10ms loss 9.98843e-06% limit 100' "$HNC_DIR/tc-wlan2.leaf" &&
    [ ! -e "$HNC_DIR/run/tc_delay_5" ] && [ ! -e "$HNC_DIR/run/tc_restore_pending" ]; then test_pass
else test_fail "未恢复微小丢包快照，rc=$rc $(cat "$HNC_DIR/out")"; fi
mock_teardown

# Linux 6.12.117 的 22 组真实 tc 文本。内核 32 位概率和 tc 输出精度
# 均会引入舍入；仅检查配置读数能否对应，不推断实测丢包率。
test_start "弱网：Linux 丢包文本量化、六位有效数字及相邻越界反例"
tc_state_env
sed -n '/^tc_netem_values() {$/,/^}$/p; /^netem_verify() {$/,/^}$/p' "$HNC_DIR/bin/tc_manager.sh" > "$HNC_DIR/values.sh"
if (
    . "$HNC_DIR/values.sh"
    tc_leaf() { printf '%s\n' "qdisc netem 3005: parent 1:5 limit 1000 delay 23ms  7ms$part seed 4228188380410978226"; }
    count=0
    while read -r requested reported expected; do
        if [ "$reported" = - ]; then part=""; else part=" loss $reported%"; fi
        if netem_verify wlan2 5 23 7 "$requested"; then got=ok; else got=reject; fi
        [ "$got" = "$expected" ] || { echo "loss $requested% -> $reported%: $got"; exit 1; }
        count=$((count+1))
    done <<'SAMPLES'
0 - ok
0.000001 1.00117e-06 ok
0.00001 9.98843e-06 ok
0.00002 2.00002e-05 ok
0.0001 0.000100001 ok
0.00099 0.000989996 ok
0.001 0.00100001 ok
0.0011 0.00110001 ok
0.01 0.01 ok
0.02 0.02 ok
0.1 0.1 ok
0.3 0.3 ok
1 1 ok
2.5 2.5 ok
2.56789 2.56789 ok
33.3333 33.3333 ok
50 50 ok
52.12347 52.1235 ok
75 75 ok
98.9999 98.9999 ok
99.99999 100 ok
100 100 ok
0.00001 0.00001003 reject
52.12347 52.1234 reject
99.9999 100 reject
0 2.32831e-08 reject
0.00001 - reject
SAMPLES
    [ "$count" = 27 ]
); then test_pass
else test_fail "未按实际输出精度核对"; fi
mock_teardown
