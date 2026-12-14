#!/system/bin/sh
# 在同一把 TC 锁内复用只读结果。每次写入后的核验必须使用新的内核读数。
. "$HNC_REPO_ROOT/test/fixtures/v6_env.sh"

queue_env620() {
    mock_setup
    v6_state_bind
    unset HNC_SKIP_INNER_V6_SYNC HNC_IPT HNC_IP6T
    tc_state_caps true ifb_htb
    mac=aa:bb:cc:00:00:05
    snap="$HNC_DIR/run/v6/$mac"
    mock_set_stdout iptables "MARK all -- 0.0.0.0/0 0.0.0.0/0 MAC $mac MARK xset 0x00850000/0x00ff0000"
    echo "2408:1::5 dev wlan2 lladdr $mac REACHABLE" > "$HNC_DIR/tc-neigh6"
    : > "$HNC_DIR/tc-ip6tables"
    echo 'class htb 1:7 parent 1:1 rate 8Mbit ceil 8Mbit' > "$HNC_DIR/tc-wlan2.classes"
    echo off > "$HNC_DIR/run/tc_leaf_aqm"
    echo 3Mbit > "$HNC_DIR/tc-ifb0.rate"
    rc=0
}

queue_install620() {
    rm -f "$HNC_DIR"/tc-*.rate "$HNC_DIR"/tc-*.leaf "$HNC_DIR"/run/tc_class_owned_*
    HNC_CLIENT_MAC="$mac" tc_state_run set_delay wlan2 5 40 0 0 192.168.43.5 strict > "$HNC_DIR/out" || return 1
    grep -qx 'DELAY_APPLY_MODE=full' "$HNC_DIR/out" && grep -qx 'DELAY_VERIFY=verified' "$HNC_DIR/out" &&
        grep -q 'mark=5 ing=1 ifindex=5 ifbindex=6' "$snap" &&
        grep -qx '2408:1::5 [0-9]*' "$snap" &&
        grep -q 'match c0a82b05/ffffffff at 16$' "$HNC_DIR/tc-wlan2.filters" &&
        grep -q 'match c0a82b05/ffffffff at 12$' "$HNC_DIR/tc-ifb0.filters" &&
        grep -q 'match 00000005/ffffffff at 36$' "$HNC_DIR/tc-wlan2.filters" &&
        grep -q 'match 00000005/ffffffff at 20$' "$HNC_DIR/tc-ifb0.filters" &&
        grep -q '^netem delay 20ms ' "$HNC_DIR/tc-wlan2.leaf" &&
        grep -q '^netem delay 20ms ' "$HNC_DIR/tc-ifb0.leaf"
}

queue_reads620() {
    awk -v stage="$1" '
        /^ip[|]link show wlan2$/ {links++}
        /^tc[|]/ {
            dev=$4
            if($2=="show"){
                reads++
                if($1=="tc|class"){classes[dev]++; cr[dev]=NR}
                if($1=="tc|filter" && $6=="1:")fr[dev]=NR
                if($1=="tc|qdisc")qr[dev]=NR
            }else{
                if($1=="tc|class")cw[dev]=NR
                if($1=="tc|filter")fw[dev]=NR
                if($1=="tc|qdisc")qw[dev]=NR
            }
        }
        function checked(d){
            return cw[d] && cr[d]>cw[d] && fw[d] && fr[d]>fw[d] &&
                (stage=="remove" || (qw[d] && qr[d]>qw[d]))
        }
        END{
            print stage,"tc show",reads,"class wlan2",classes["wlan2"],"ifb0",classes["ifb0"],"ip link wlan2",links+0
            max=(stage=="remove"?4:8)
            exit (!checked("wlan2") || !checked("ifb0") || classes["wlan2"]>max || classes["ifb0"]>max ||
                (stage=="remove"?reads>18:reads>44 || links>2))
        }' "$MOCK_LOG"
}

test_start "首次双栈弱网建类限制重复读表，双向写入后读回类、过滤器及叶子"
queue_env620
if queue_install620 && queue_reads620 install; then test_pass
else test_fail "首次建类的规则、回读或读表次数不符，$(cat "$HNC_DIR/out")"; fi
mock_teardown

test_start "双向移除限制重复读表，复核类与过滤器均消失且保留无关类"
queue_env620
if queue_install620 && : > "$MOCK_LOG" && tc_state_run remove wlan2 5 > "$HNC_DIR/out" &&
    grep -qx 'LIMIT_VERIFY=verified' "$HNC_DIR/out" && [ ! -e "$HNC_DIR/run/tc_delay_5" ] &&
    [ ! -e "$HNC_DIR/tc-wlan2.rate" ] && [ ! -e "$HNC_DIR/tc-ifb0.rate" ] &&
    [ ! -s "$HNC_DIR/tc-wlan2.filters" ] && [ ! -s "$HNC_DIR/tc-ifb0.filters" ] &&
    grep -q '^class htb 1:7 ' "$HNC_DIR/tc-wlan2.classes" && queue_reads620 remove; then test_pass
else test_fail "双向移除的规则、回读或读表次数不符，$(cat "$HNC_DIR/out")"; fi
mock_teardown

# 按事件触发，避免将故障绑定到第几次读表。先让替身产生真实状态，再换代或令回读失败。
queue_fault620() {
    mv "$MOCK_BIN_DIR/tc" "$MOCK_BIN_DIR/tc.real" || return 1
    echo "$1" > "$HNC_DIR/fault"
    { echo "#!$HNC_TEST_SH"; cat <<'WRAP'
real=${0%/*}/tc.real
read -r fault < "$HNC_DIR/fault"
"$real" "$@" || exit $?
case "$fault:$*" in
    'v6-rebind:class show dev ifb0')
        echo 16 > "$HNC_SYS_NET/ifb0/ifindex"
        echo 5 > "$HNC_DIR/run/tc_class_owned_ifb0.16.5"
        : > "$HNC_DIR/fired" ;;
    'rebind:class del dev wlan2 classid 1:5')
        echo 15 > "$HNC_SYS_NET/wlan2/ifindex"
        echo 5 > "$HNC_DIR/run/tc_class_owned_wlan2.15.5"
        : > "$HNC_DIR/fired" ;;
    'denied:class del dev wlan2 classid 1:5')
        : > "$HNC_DIR/tc-wlan2.class-unreadable"
        : > "$HNC_DIR/fired" ;;
esac
exit 0
WRAP
    } > "$MOCK_BIN_DIR/tc"
    chmod +x "$MOCK_BIN_DIR/tc"
}

for fault in denied missing foreign v6-rebind; do
    test_start "双栈队列：IFB $fault 必须在写入两侧 IPv6 前拒绝"
    queue_env620
    case "$fault" in
        denied) : > "$HNC_DIR/tc-ifb0.class-unreadable" ;;
        missing) rm -f "$HNC_DIR/tc-ifb0.rate" ;;
        foreign) echo 7 > "$HNC_DIR/run/tc_class_owned_ifb0.6.5" ;;
        v6-rebind) queue_fault620 "$fault" ;;
    esac
    sh "$HNC_DIR/bin/v6_sync.sh" sync_target "$mac" wlan2 5 queue || rc=$?
    if [ "$rc" = 1 ] && [ ! -e "$snap" ] && grep -qx 'tc|class show dev ifb0' "$MOCK_LOG" &&
        { [ "$fault" != v6-rebind ] || [ -e "$HNC_DIR/fired" ]; } &&
        ! grep -Eq '^tc[|]filter (add|del)|^ip6tables[|].* -[AD] ' "$MOCK_LOG"; then test_pass
    else test_fail "IFB 归属或代次不符仍修改了双栈规则，rc=$rc"; fi
    mock_teardown
done

for fault in foreign ignored denied rebind; do
    test_start "移除设备：$fault 不可报告已清除，不改未知所有者或另一方向"
    queue_env620
    case "$fault" in
        foreign) echo 7 > "$HNC_DIR/run/tc_class_owned_ifb0.6.5" ;;
        ignored) : > "$HNC_DIR/tc-wlan2.class-ignore" ;;
        *) queue_fault620 "$fault" ;;
    esac
    tc_state_run remove wlan2 5 > "$HNC_DIR/out" || rc=$?
    if [ "$rc" = 14 ] && ! grep -q 'LIMIT_VERIFY=verified' "$HNC_DIR/out" &&
        grep -qx 3Mbit "$HNC_DIR/tc-ifb0.rate" && [ -s "$HNC_DIR/run/tc_class_owned_wlan2.5.5" ] && {
            case "$fault" in
                foreign) ! grep -Eq '^tc[|].* del ' "$MOCK_LOG" && grep -qx 3Mbit "$HNC_DIR/tc-wlan2.rate" ;;
                ignored) grep -qx 'tc|class del dev wlan2 classid 1:5' "$MOCK_LOG" && grep -qx 3Mbit "$HNC_DIR/tc-wlan2.rate" ;;
                denied) [ -e "$HNC_DIR/fired" ] && [ ! -e "$HNC_DIR/tc-wlan2.rate" ] ;;
                rebind) [ -e "$HNC_DIR/fired" ] && grep -qx 5 "$HNC_DIR/run/tc_class_owned_wlan2.15.5" ;;
            esac
        }; then test_pass
    else test_fail "读取或移除失败，回执或残余规则不符，rc=$rc"; fi
    mock_teardown
done

test_start "双栈写后回读：上传过滤器只返回成功，不更新快照，重试不重复下行"
queue_env620
: > "$HNC_DIR/tc-ifb0.filter-ignore"
sh "$HNC_DIR/bin/v6_sync.sh" sync_target AA:BB:CC:00:00:05 wlan2 5 queue || rc=$?
if [ "$rc" = 1 ] && [ ! -e "$snap" ] && [ ! -s "$HNC_DIR/tc-ifb0.filters" ] &&
    grep -q '^tc|filter add dev ifb0 .*match ip6 src ' "$MOCK_LOG" &&
    grep -q 'match 00000005/ffffffff at 36$' "$HNC_DIR/tc-wlan2.filters" &&
    rm "$HNC_DIR/tc-ifb0.filter-ignore" &&
    sh "$HNC_DIR/bin/v6_sync.sh" sync_target "$mac" wlan2 5 queue &&
    grep -q 'mark=5 ing=1 ifindex=5 ifbindex=6' "$snap" &&
    [ "$(grep -c 'match 00000005/ffffffff at 36$' "$HNC_DIR/tc-wlan2.filters")" = 1 ] &&
    [ "$(grep -c 'match 00000005/ffffffff at 20$' "$HNC_DIR/tc-ifb0.filters")" = 1 ]; then test_pass
else test_fail "IPv6 未核实上传、快照提前发布或重试重复添加，rc=$rc"; fi
mock_teardown

test_start "清理写后回读：类已消失但同一设备的 IPv6 过滤器未删，保留归属供重试"
queue_env620
v6_state_filter wlan2 805 5
: > "$HNC_DIR/tc-wlan2.filter-ignore"
tc_state_run remove wlan2 5 > "$HNC_DIR/out" || rc=$?
if [ "$rc" = 14 ] && ! grep -q 'LIMIT_VERIFY=verified' "$HNC_DIR/out" &&
    grep -q '^tc|filter del dev wlan2 .*handle 800::805 ' "$MOCK_LOG" &&
    grep -q 'fh 800::805 ' "$HNC_DIR/tc-wlan2.filters" && [ ! -e "$HNC_DIR/tc-wlan2.rate" ] &&
    [ -s "$HNC_DIR/run/tc_class_owned_wlan2.5.5" ] && grep -qx 3Mbit "$HNC_DIR/tc-ifb0.rate" &&
    rm "$HNC_DIR/tc-wlan2.filter-ignore" && tc_state_run remove wlan2 5 > "$HNC_DIR/out" &&
    grep -qx 'LIMIT_VERIFY=verified' "$HNC_DIR/out" && [ ! -s "$HNC_DIR/tc-wlan2.filters" ] &&
    [ ! -e "$HNC_DIR/run/tc_class_owned_wlan2.5.5" ] && [ ! -e "$HNC_DIR/tc-ifb0.rate" ]; then test_pass
else test_fail "清理漏报残留或无法重入，rc=$rc"; fi
mock_teardown

# 无 CAKE 时两侧可以分别回退。每次换写法或继续降级都必须再次核对
# 归属，读数预算只排除无写入的重复检查，不能靠省略写后确认通过。
for variant in both single neither; do
    test_start "双栈首次 SQM：CAKE 可用方向 $variant，核对实际叶子和读表次数"
    queue_env620
    rm -f "$HNC_DIR"/tc-*.rate "$HNC_DIR"/tc-*.leaf "$HNC_DIR"/run/tc_class_owned_*
    down=cake up=cake max=38
    case "$variant" in
        single) touch "$HNC_DIR/tc-ifb0.reject-cake"; up=fq_codel max=42 ;;
        neither) touch "$HNC_DIR/tc-ifb0.reject-cake" "$HNC_DIR/tc-wlan2.reject-cake"
            down=fq_codel up=fq_codel max=46 ;;
    esac
    HNC_CLIENT_MAC="$mac" tc_state_run set_sqm wlan2 5 on 192.168.43.5 > "$HNC_DIR/out" || rc=$?
    if [ "$rc" = 0 ] && grep -qx SQM_APPLY_MODE=on "$HNC_DIR/out" &&
        grep -qx "SQM_QDISC=$down" "$HNC_DIR/out" && grep -qx "SQM_QDISC_UP=$up" "$HNC_DIR/out" &&
        grep -q "^$down" "$HNC_DIR/tc-wlan2.leaf" && grep -q "^$up" "$HNC_DIR/tc-ifb0.leaf" &&
        grep -q 'mark=5 ing=1 ifindex=5 ifbindex=6' "$snap" &&
        grep -q 'match 00000005/ffffffff at 36$' "$HNC_DIR/tc-wlan2.filters" &&
        grep -q 'match 00000005/ffffffff at 20$' "$HNC_DIR/tc-ifb0.filters" &&
        awk -v max="$max" '
            /^tc[|]/ {
                key=$1"/"$4
                if($2=="show") {n++;readback[key]=NR} else {if(!(key in writes))changed++;writes[key]=NR}
            }
            END {
                print "sqm tc show", n, "max", max
                if(n>max || changed<6) exit 1
                for(key in writes) if(readback[key] <= writes[key]) exit 1
            }' "$MOCK_LOG"; then test_pass
    else test_fail "双栈 SQM 回执或写后核对不符，rc=$rc"; fi
    mock_teardown
done

# 从分类器同步完成开始注入。关闭 SQM 时已有 fq_codel 可能正是系统
# 默认叶子。只有读回原持有者的正确叶子才能无写入确认关闭。
for fault in normal foreign unreadable app_unknown; do
    test_start "SQM 还原默认叶子：同步后的状态 $fault"
    queue_env620
    rm -f "$HNC_DIR"/tc-*.rate "$HNC_DIR"/tc-*.leaf "$HNC_DIR"/run/tc_class_owned_*
    echo on > "$HNC_DIR/run/tc_leaf_aqm"
    echo '{"chosen":"fq_codel"}' > "$HNC_DIR/run/qdisc_caps.json"
    HNC_CLIENT_MAC="$mac" tc_state_run set_sqm wlan2 5 on 192.168.43.5 >"$HNC_DIR/out" || rc=$?
    mv "$MOCK_BIN_DIR/ip6tables" "$MOCK_BIN_DIR/ip6tables.real"
    echo "$fault" > "$HNC_DIR/fault"
    { echo "#!$HNC_TEST_SH"; cat <<'INJECT'
"${0%/*}/ip6tables.real" "$@" || exit $?
case "$*" in
    *" -S HNC_MARK")
        if [ ! -e "$HNC_DIR/fired" ]; then
            read -r fault < "$HNC_DIR/fault"
            case "$fault" in
                foreign) echo 7005 > "$HNC_DIR/tc-wlan2.handle" ;;
                unreadable) : > "$HNC_DIR/tc-wlan2.class-unreadable" ;;
                app_unknown) echo 'wlan2 ?' > "$HNC_DIR/run/app_qos.pending" ;;
            esac
            : > "$HNC_DIR/fired"
        fi ;;
esac
exit 0
INJECT
    } > "$MOCK_BIN_DIR/ip6tables"
    chmod +x "$MOCK_BIN_DIR/ip6tables"
    : > "$MOCK_LOG"
    off=0
    HNC_CLIENT_MAC="$mac" tc_state_run set_sqm wlan2 5 off 192.168.43.5 > "$HNC_DIR/off" || off=$?
    count=$(grep -c '^tc|qdisc show dev ' "$MOCK_LOG")
    if [ "$rc" != 0 ] || [ ! -e "$HNC_DIR/fired" ]; then
        test_fail "启动或故障注入没有完成"
    elif [ "$fault" = normal ]; then
        if [ "$off" = 0 ] && grep -qx 'SQM_APPLY_MODE=off' "$HNC_DIR/off" &&
            [ "$count" -le 6 ] && ! grep -Eq '^tc\|qdisc (replace|add|del)' "$MOCK_LOG"; then test_pass
        else test_fail "已存在的默认 AQM 重复读写或读回失败，qdisc show=$count"; fi
    elif [ "$off" != 0 ] && ! grep -qx 'SQM_APPLY_MODE=off' "$HNC_DIR/off" &&
        ! grep -Eq '^tc\|qdisc (replace|add|del).*dev wlan2' "$MOCK_LOG"; then test_pass
    else test_fail "未知或外部叶子不能确认关闭，rc=$off"; fi
    mock_teardown
done
