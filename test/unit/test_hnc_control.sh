#!/system/bin/sh
# 完整走本机免重启控制和清理路径。PID、网络命令、开关和健康接口全部隔离。
control_env() {
    mock_setup
    export HNC_DIR="$HNC_TEST_DIR"
    export HNC_PROC_ROOT="$HNC_DIR/proc" HNC_SYS_NET="$HNC_DIR/net"
    mkdir -p "$HNC_PROC_ROOT" "$HNC_SYS_NET/ifb0" "$HNC_SYS_NET/wlan2"
    echo 42 > "$HNC_SYS_NET/ifb0/ifindex"
    echo 43 > "$HNC_SYS_NET/wlan2/ifindex"
    echo '{"hotspot_auto":true}' > "$HNC_DIR/data/rules.json"
    # 停机核验必须真实区分查表失败、存在残留和空链。
    for c in iptables ip6tables; do
        { echo "#!$HNC_TEST_SH"; cat <<'EOF'
echo "${0##*/}|$*" >> "$MOCK_LOG"
case "$*" in
    *"-S")
        echo "-P FORWARD ACCEPT"
        [ -f "$HNC_DIR/leak" ] && echo "-A FORWARD -j HNC_CTRL"
        exit 0 ;;
    *) exit 1 ;;
esac
EOF
        } > "$MOCK_BIN_DIR/$c"
    done
    { echo "#!$HNC_TEST_SH"; cat <<'EOF'
echo "ip|$*" >> "$MOCK_LOG"
case "$*" in
    'link del dev ifb0') rm "$HNC_SYS_NET/ifb0/ifindex" ;;
    'link show dev ifb0') [ -e "$HNC_SYS_NET/ifb0/ifindex" ] || { echo 'Device ifb0 does not exist' >&2; exit 1; } ;;
esac
EOF
    } > "$MOCK_BIN_DIR/ip"
    { echo "#!$HNC_TEST_SH"; cat <<'EOF'
echo "tc|$*" >> "$MOCK_LOG"
case "$*" in 'qdisc show dev ifb0') echo 'qdisc noqueue 0: root' ;; esac
EOF
    } > "$MOCK_BIN_DIR/tc"
    for s in device_detect dns_takeover webui_guard tc_state_snapshot; do
        echo 'exit 0' > "$HNC_DIR/bin/$s.sh"
    done
    cat > "$HNC_DIR/bin/hnc_offload_guard.sh" <<'EOF'
echo "$1" >> "$HNC_DIR/offload"
[ "$1" = restore_stop ] && [ ! -f "$HNC_DIR/fail" ]
EOF
    cat > "$HNC_DIR/service.sh" <<'EOF'
[ ! -f "$HNC_DIR/data/hnc.paused" ] && [ "$HNC_RESUME" = 1 ] || exit 1
echo start >> "$HNC_DIR/starts"
for entry in '9000001 httpd hnc_httpd' '9000002 watchdog hnc_watchdog'; do
    set -- $entry
    mkdir -p "$HNC_PROC_ROOT/$1"
    printf '%s\000' "$3" > "$HNC_PROC_ROOT/$1/cmdline"
    echo "$1" > "$HNC_DIR/run/$2.pid"
done
EOF
    { echo "#!$HNC_TEST_SH"; echo 'echo "{\"status\":\"ok\"}"'; } > "$MOCK_BIN_DIR/curl"
    chmod +x "$MOCK_BIN_DIR/curl"
}
control() { sh "$HNC_DIR/bin/hnc_control.sh" "$@"; }

test_start "免重启控制：蜂窝记录未处理时显式暂停保留本机入口，核销后允许暂停"
control_env
mkdir -p "$HNC_PROC_ROOT/9000001"
printf 'hnc_httpd\000' > "$HNC_PROC_ROOT/9000001/cmdline"
echo 9000001 > "$HNC_DIR/run/httpd.pid"
echo private-fixture > "$HNC_DIR/data/radio_trial.pending"
echo 9000001 > "$HNC_DIR/data/rollback.lastpid_httpd"
cat > "$HNC_DIR/bin/cleanup.sh" <<'EOF'
echo called >> "$HNC_DIR/cleanup"
rm -f "$HNC_PROC_ROOT/9000001/cmdline" "$HNC_DIR/run/httpd.pid"
EOF
if ! control pause > "$HNC_DIR/result" && grep -q '"paused":false' "$HNC_DIR/result" &&
    grep -q '蜂窝网络' "$HNC_DIR/result" && ! grep -q private-fixture "$HNC_DIR/result" &&
    [ ! -e "$HNC_DIR/cleanup" ] && [ ! -e "$HNC_DIR/data/hnc.paused" ] &&
    [ -f "$HNC_DIR/data/rollback.lastpid_httpd" ] &&
    [ "$(cat "$HNC_DIR/data/radio_trial.pending")" = private-fixture ] &&
    rm "$HNC_DIR/data/radio_trial.pending" && control pause | grep -q '"state":"paused"' &&
    [ "$(cat "$HNC_DIR/cleanup")" = called ]; then
    test_pass
else
    test_fail "蜂窝核对入口被停用或核销后仍无法暂停"
fi
mock_teardown

test_start "免重启控制：有进程但本机接口不可用时仍进入离线清理"
control_env
mkdir -p "$HNC_PROC_ROOT/9000001"
printf 'hnc_httpd\000' > "$HNC_PROC_ROOT/9000001/cmdline"
echo 9000001 > "$HNC_DIR/run/httpd.pid"
echo private-fixture > "$HNC_DIR/data/radio_trial.pending"
{ echo "#!$HNC_TEST_SH"; echo 'exit 1'; } > "$MOCK_BIN_DIR/curl"
echo 'touch "$HNC_DIR/cleanup"; exit 1' > "$HNC_DIR/bin/cleanup.sh"
if ! control pause > "$HNC_DIR/result" && [ -f "$HNC_DIR/cleanup" ] &&
    [ "$(cat "$HNC_DIR/data/hnc.paused")" = pausing ] &&
    [ "$(cat "$HNC_DIR/data/radio_trial.pending")" = private-fixture ]; then
    test_pass
else
    test_fail "误将无响应进程视为可用的本机核对入口"
fi
mock_teardown

test_start "免重启控制：无本机服务时仍执行清理，恢复失败仍回到暂停流程"
control_env
echo private-fixture > "$HNC_DIR/data/radio_trial.pending"
echo 'exit 1' >> "$HNC_DIR/service.sh"
cat > "$HNC_DIR/bin/cleanup.sh" <<'EOF'
echo called >> "$HNC_DIR/cleanup"
exit 1
EOF
if ! control pause > "$HNC_DIR/result" && [ "$(cat "$HNC_DIR/data/hnc.paused")" = pausing ] &&
    ! control resume > "$HNC_DIR/result" && [ "$(cat "$HNC_DIR/data/hnc.paused")" = pausing ] &&
    [ "$(cat "$HNC_DIR/starts")" = start ] && [ "$(wc -l < "$HNC_DIR/cleanup")" -eq 2 ] &&
    [ "$(cat "$HNC_DIR/data/radio_trial.pending")" = private-fixture ]; then
    test_pass
else
    test_fail "显式暂停保护误拦截离线清理或恢复失败后的停服"
fi
mock_teardown

test_start "免重启控制：暂停幂等，不重启或重放限速，配置、共享 IFB、同名重建接口保留"
control_env
echo 41 > "$HNC_DIR/run/tc_ifb_owned_ifb0"
echo 40 > "$HNC_DIR/run/tc_ifindex_wlan2"
echo wlan2 > "$HNC_DIR/run/tc_root_owned_wlan2"
if control pause | grep -q '"state":"paused"' && control pause | grep -q '"paused":true' &&
    [ "$(cat "$HNC_DIR/offload")" = restore_stop ] &&
    [ "$(cat "$HNC_DIR/data/rules.json")" = '{"hotspot_auto":true}' ] &&
    ! grep -qE 'link del (dev )?ifb0|qdisc del dev wlan2' "$MOCK_LOG" &&
    sh "$HNC_REPO_ROOT/action.sh" | grep -q '暂停' && [ ! -e "$HNC_DIR/starts" ] &&
    ! sh "$HNC_DIR/bin/tc_manager.sh" restore wlan2; then
    test_pass
else
    test_fail "暂停未生效，或误修改系统状态"
fi
mock_teardown

test_start "免重启控制：失败保留禁自启标记，核验双栈残留，支持重试并仅恢复一次"
control_env
touch "$HNC_DIR/fail"
if control pause > "$HNC_DIR/result" || ! grep -q '"ok":false' "$HNC_DIR/result" ||
    ! grep -q 'restore_stop failed' "$HNC_DIR/logs/service.log" ||
    ! grep -q '^pausing' "$HNC_DIR/data/hnc.paused"; then
    test_fail "未识别硬件恢复失败"
else
    rm -f "$HNC_DIR/fail"
    touch "$HNC_DIR/leak"
    if control pause > "$HNC_DIR/result" || ! grep -q 'remaining HNC jump in ip6tables' "$HNC_DIR/logs/service.log"; then
        test_fail "未识别内核规则残留"
    else
        rm -f "$HNC_DIR/leak"
        echo 42 > "$HNC_DIR/run/tc_ifb_owned_ifb0"
        if control pause | grep -q '"state":"paused"' && grep -q 'link del dev ifb0' "$MOCK_LOG" &&
            control resume | grep -q '"state":"running"' && control resume | grep -q '"paused":false' &&
            control status | grep -q '"state":"running"' && [ "$(cat "$HNC_DIR/starts")" = start ]; then
            test_pass
        else
            test_fail "重试、恢复或健康检查失败"
        fi
    fi
fi
mock_teardown

test_start "免重启控制：并发恢复被拒绝，禁用模块保持暂停"
control_env
echo paused > "$HNC_DIR/data/hnc.paused"
mkdir "$HNC_DIR/data/hnc_control.lock"
echo "$$" > "$HNC_DIR/data/hnc_control.lock/pid"
echo pause > "$HNC_DIR/data/hnc_control.lock.action"
busy=$(control resume)
state=$(control status)
rm -rf "$HNC_DIR/data/hnc_control.lock"
touch "$HNC_DIR/disable"
if echo "$busy" | grep -q '"ok":false' && echo "$state" | grep -q '"state":"pausing"' &&
    ! control resume > "$HNC_DIR/result" && [ -f "$HNC_DIR/data/hnc.paused" ] && [ ! -f "$HNC_DIR/starts" ]; then
    test_pass
else
    test_fail "并发或禁用状态下启动了服务"
fi
mock_teardown

test_start "免重启控制：未登记的单个进程也阻止误报全停，识别历史 shell 看门狗"
control_env
mkdir -p "$HNC_PROC_ROOT/9000001" "$HNC_PROC_ROOT/9000002"
printf 'hnc_httpd\000' > "$HNC_PROC_ROOT/9000001/cmdline"
echo paused > "$HNC_DIR/data/hnc.paused"
orphan=$(control status)
retry=$(control pause)
rm -f "$HNC_DIR/data/hnc.paused"
printf 'sh\000%s/bin/watchdog.sh\000' "$HNC_DIR" > "$HNC_PROC_ROOT/9000002/cmdline"
echo 9000001 > "$HNC_DIR/run/httpd.pid"
echo 9000002 > "$HNC_DIR/run/watchdog.pid"
if echo "$orphan" | grep -q '"ok":false' && echo "$retry" | grep -q '"ok":false' &&
    control status | grep -q '"state":"running"' && control resume | grep -q '"state":"running"' &&
    [ ! -f "$HNC_DIR/starts" ]; then
    test_pass
else
    test_fail "误报暂停或误拉起服务"
fi
mock_teardown

test_start "免重启控制：IPC 恢复失败时保留服务端供重试"
control_env
touch "$HNC_DIR/fail" "$HNC_DIR/run/offload_guard.ipc" "$HNC_DIR/run/hotspotd.sock"
if ! control pause > "$HNC_DIR/result" && [ -f "$HNC_DIR/run/hotspotd.sock" ] &&
    grep -q 'keep hotspotd for IPC retry' "$HNC_DIR/logs/service.log"; then
    test_pass
else
    test_fail "IPC 重试入口丢失"
fi
mock_teardown

tuning_env() {
    control_env
    export HNC_TUNING_ROOT="$HNC_DIR/kernel"
    AP="$HNC_TUNING_ROOT/sys/class/net/wlan2"
    CT="$HNC_TUNING_ROOT/proc/sys/net/netfilter"
    BOOT="$HNC_TUNING_ROOT/proc/sys/kernel/random"
    mkdir -p "$AP/queues/rx-0" "$CT" "$BOOT"
    echo 7 > "$AP/ifindex"
    echo 9000 > "$AP/mtu"
    echo 000000ff > "$AP/queues/rx-0/rps_cpus"
    echo on > "$AP/gro"
    echo 1 > "$CT/nf_fastroute"
    echo 0 > "$CT/nf_conntrack_acct"
    echo abcd > "$BOOT/boot_id"
    { echo "#!$HNC_TEST_SH"; cat <<'EOF'
ap="$HNC_TUNING_ROOT/sys/class/net/$2"
case "$1" in
    -k)
        if [ -f "$HNC_DIR/swap_in_ethtool" ]; then echo 8 > "$ap/ifindex"; fi
        echo "generic-receive-offload: $(cat "$ap/gro")"
        echo "generic-segmentation-offload: off"
        echo "large-receive-offload: on [fixed]" ;;
    -K)
        [ "$#" = 4 ] && [ "$3" = gro ] && echo "$4" > "$ap/gro" ;;
esac
EOF
    } > "$MOCK_BIN_DIR/ethtool"
    { echo "#!$HNC_TEST_SH"; cat <<'EOF'
if [ "$1 $2 $3 $4 $5" = "link set dev wlan2 mtu" ]; then
    [ ! -f "$HNC_DIR/mtu_fail" ] && echo "$6" > "$HNC_TUNING_ROOT/sys/class/net/wlan2/mtu"
fi
EOF
    } > "$MOCK_BIN_DIR/ip"
    chmod +x "$MOCK_BIN_DIR/ethtool" "$MOCK_BIN_DIR/ip"
}
tuning() { sh "$HNC_DIR/bin/hnc_tc_tuning.sh" "$@" ; }

test_start "TC 调优：首次快照、拒绝覆盖用户变更、暂停恢复原值和失败可重试"
tuning_env
tuning apply wlan2
echo 0000000a > "$AP/queues/rx-0/rps_cpus"
touch "$HNC_DIR/mtu_fail"
if tuning apply wlan2 && [ "$(cat "$AP/gro")" = off ] && [ "$(cat "$AP/mtu")" = 1500 ] &&
    [ "$(cat "$CT/nf_fastroute")" = 0 ] && [ "$(cat "$CT/nf_conntrack_acct")" = 1 ] &&
    ! control pause > "$HNC_DIR/result" && grep -q 'cannot restore TC tuning' "$HNC_DIR/logs/service.log" &&
    rm -f "$HNC_DIR/mtu_fail" && control pause | grep -q '"state":"paused"' &&
    [ "$(cat "$AP/mtu")" = 9000 ] && [ "$(cat "$AP/gro")" = on ] &&
    [ "$(cat "$AP/queues/rx-0/rps_cpus")" = 0000000a ] &&
    [ "$(cat "$CT/nf_fastroute")" = 1 ] && [ "$(cat "$CT/nf_conntrack_acct")" = 0 ]; then
    test_pass
else
    test_fail "MTU、GRO、RPS 或全局节点恢复有误"
fi
mock_teardown

test_start "TC 调优：同名接口重建或内核重启时禁止恢复旧值"
tuning_env
tuning apply wlan2
records="$HNC_DIR/run/tc_tuning/abcd/if.wlan2.7"
echo 8 > "$AP/ifindex"
echo dcba > "$BOOT/boot_id"
if tuning restore && [ "$(cat "$CT/nf_fastroute")" = 0 ] &&
    [ -f "$records/mtu" ] && echo abcd > "$BOOT/boot_id" && tuning restore && [ "$(cat "$CT/nf_fastroute")" = 1 ] &&
    [ "$(cat "$AP/gro")" = off ] && [ "$(cat "$AP/mtu")" = 1500 ] &&
    [ ! -e "$records/mtu" ] && [ ! -e "$records/feature.gro" ] && [ ! -e "$records/rx-0" ]; then
    test_pass
else
    test_fail "旧快照未按网卡和启动实例隔离或回收"
fi
mock_teardown

test_start "TC 调优：读取网卡能力时发生同名重建，不能写入新接口"
tuning_env
touch "$HNC_DIR/swap_in_ethtool"
if ! tuning apply wlan2 && [ "$(cat "$AP/ifindex")" = 8 ] && [ "$(cat "$AP/gro")" = on ] &&
    [ "$(cat "$AP/mtu")" = 9000 ] && [ "$(cat "$AP/queues/rx-0/rps_cpus")" = 000000ff ] &&
    tuning restore && [ ! -e "$HNC_DIR/run/tc_tuning/abcd/if.wlan2.7/feature.gro" ]; then
    test_pass
else
    test_fail "调优操作跨越了接口实例"
fi
mock_teardown

test_start "TC 调优：接口暂时不可读或改名时保留，确认消失后只清理自身记录"
tuning_env
records="$HNC_DIR/run/tc_tuning/abcd/if.wlan2.7"
if tuning apply wlan2 && echo unknown > "$AP/ifindex" &&
    ! tuning restore && [ -f "$records/mtu" ] && [ -f "$records/rx-0" ] &&
    echo 7 > "$AP/ifindex" && mv "$AP" "$AP.renamed" &&
    ! tuning restore && [ -f "$records/feature.gro" ] &&
    mv "$AP.renamed" "$HNC_DIR/gone" &&
    echo other > "$records/rx-user" && echo other > "$records/feature.misc" &&
    tuning restore && [ ! -e "$records/mtu" ] && [ ! -e "$records/rx-0" ] &&
    [ ! -e "$records/feature.gro" ] &&
    [ "$(cat "$records/rx-user")" = other ] && [ "$(cat "$records/feature.misc")" = other ]; then
    test_pass
else
    test_fail "误删了仍需恢复或不属于 HNC 的记录，或已失效的记录残留"
fi
mock_teardown

test_start "TC 调优：单个队列消失时清理旧记录，保留正常队列的原值"
tuning_env
mkdir -p "$AP/queues/rx-1"
echo 00000003 > "$AP/queues/rx-1/rps_cpus"
if tuning apply wlan2 && mv "$AP/queues/rx-0" "$HNC_DIR/gone" &&
    tuning restore && [ "$(cat "$AP/queues/rx-1/rps_cpus")" = 00000003 ] &&
    [ ! -e "$HNC_DIR/run/tc_tuning/abcd/if.wlan2.7/rx-0" ]; then
    test_pass
else
    test_fail "队列消失后的恢复结果不准确"
fi
mock_teardown
unset HNC_TUNING_ROOT

test_start "免重启控制：恢复探活失败自动回退暂停，清除锁后允许再次恢复"
control_env
echo paused > "$HNC_DIR/data/hnc.paused"
cp "$MOCK_BIN_DIR/curl" "$HNC_DIR/curl.ok"
{ echo "#!$HNC_TEST_SH"; cat <<'EOF'
# 模拟服务启动后退出，曾成功绑定端口但没有健康响应。
rm -f "$HNC_PROC_ROOT/9000001/cmdline" "$HNC_PROC_ROOT/9000002/cmdline"
echo '{"status":"failed"}'
EOF
} > "$MOCK_BIN_DIR/curl"
if ! control resume > "$HNC_DIR/result" && grep -q '"ok":false' "$HNC_DIR/result" &&
    [ "$(cat "$HNC_DIR/data/hnc.paused")" = paused ] && [ ! -e "$HNC_DIR/data/hnc_control.lock" ] &&
    cp "$HNC_DIR/curl.ok" "$MOCK_BIN_DIR/curl" && control resume | grep -q '"state":"running"' &&
    [ ! -f "$HNC_DIR/data/hnc.paused" ] && [ ! -e "$HNC_DIR/data/hnc_control.lock" ]; then
    test_pass
else
    test_fail "恢复失败未回退或有残留锁"
fi
mock_teardown

test_start "TC 调优：无法读取启动 ID 时不改内核节点，仍可建立限速规则"
control_env
export HNC_TUNING_ROOT="$HNC_DIR/kernel"
mkdir -p "$HNC_TUNING_ROOT/proc/sys/net/netfilter"
echo 0 > "$HNC_TUNING_ROOT/proc/sys/net/netfilter/nf_conntrack_acct"
# 新的建树路径要求对 HTB 和 IFB 读回，模拟命令也必须反映创建后的状态。
. "$HNC_REPO_ROOT/test/fixtures/tc_env.sh"
tc_state_bind "$HNC_TEST_DIR"
rm -f "$HNC_DIR/tc-wlan2.rate" "$HNC_DIR/tc-wlan2.leaf" "$HNC_DIR/run/tc_root_owned_wlan2"
echo 'qdisc noqueue 0: root' > "$HNC_DIR/tc-wlan2.root"
touch "$HNC_DIR/tc-wlan2.no-main"
if sh "$HNC_DIR/bin/tc_manager.sh" init wlan2 >/dev/null 2>&1 &&
    grep -q 'qdisc replace dev wlan2 root handle 1: htb' "$MOCK_LOG" &&
    grep -q '^qdisc htb 1: root' "$HNC_DIR/tc-wlan2.root" &&
    [ "$(cat "$HNC_DIR/run/tc_root_owned_wlan2")" = wlan2 ] &&
    grep -q 'skipped unverifiable TC tuning' "$HNC_DIR/logs/tc.log" &&
    [ "$(cat "$HNC_TUNING_ROOT/proc/sys/net/netfilter/nf_conntrack_acct")" = 0 ]; then
    test_pass
else
    test_fail "调优异常中断了正常的 HTB 建树"
fi
mock_teardown
unset HNC_TUNING_ROOT

test_start "免重启控制：共享 HTB 保留 OEM 根、同优先级外部规则和其他父类下的子类"
control_env
echo 43 > "$HNC_DIR/run/tc_ifindex_wlan2"
echo 1:7 > "$HNC_DIR/run/tc_class_before_wlan2.43"
echo 5 > "$HNC_DIR/run/tc_class_owned_wlan2.43.5"
echo 7 > "$HNC_DIR/run/tc_class_owned_wlan2.41.7"
cat > "$HNC_DIR/classes" <<'EOF'
class htb 1:1 root
class htb 1:5 parent 1:1
class htb 1:6 parent 1:1
class htb 1:7 parent 1:1
class htb 1:9 parent 1:1
class htb 1:9005 parent 1:5
class htb 1:9007 parent 1:7
EOF
cat > "$HNC_DIR/filters" <<'EOF'
filter parent 1: protocol all pref 1 fw handle 0x850000/0xff0000 classid 1:5
filter parent 1: protocol all pref 1 fw handle 0x860000/0xff0000 classid 1:6
filter parent 1: protocol all pref 1 fw handle 0x870000/0xff0000 classid 1:7
filter parent 1: protocol all pref 1 fw handle 0x890000/0x0f0000 classid 1:9
filter parent 1: protocol ip pref 105 u32 fh 800::800 order 2048 key ht 800 bkt 0 flowid 1:5 not_in_hw
  match c0a82b05/ffffffff at 16
EOF
{ echo "#!$HNC_TEST_SH"; cat <<'EOF'
echo "tc|$*" >> "$MOCK_LOG"
case "$*" in
    'qdisc show dev wlan2') echo 'qdisc htb 1: root' ;;
    'class show dev wlan2') cat "$HNC_DIR/classes" ;;
    'filter show dev wlan2 parent 1:') cat "$HNC_DIR/filters" ;;
    'filter show dev wlan2 parent 1:5') cat "$HNC_DIR/inner" ;;
    'filter del dev wlan2 parent 1:5 protocol all pref 1 handle 0x14000000/0xfc000000 fw') : > "$HNC_DIR/inner" ;;
    'class del dev wlan2 parent 1:5 classid 1:9005')
        awk '$3!="1:9005"' "$HNC_DIR/classes" > "$HNC_DIR/classes.next" && mv "$HNC_DIR/classes.next" "$HNC_DIR/classes" ;;
    'class del dev wlan2 classid '*)
        awk -v id="$6" '$3!=id' "$HNC_DIR/classes" > "$HNC_DIR/classes.next" && mv "$HNC_DIR/classes.next" "$HNC_DIR/classes" ;;
    'filter del dev wlan2 parent 1: protocol '*)
        awk -v key="${12}" '/^filter /{drop=index($0,key)>0} !drop' "$HNC_DIR/filters" > "$HNC_DIR/filters.next" && mv "$HNC_DIR/filters.next" "$HNC_DIR/filters" ;;
esac
EOF
} > "$MOCK_BIN_DIR/tc"
# 同一个类名不足以证明归属。先故意缺少父类上的应用签名，确保没有执行部分删除。
: > "$HNC_DIR/inner"
protected=0
if ! control pause | grep -q '"state":"paused"' &&
    ! grep -Eq '^tc\|(class|filter|qdisc) del dev wlan2 ' "$MOCK_LOG" &&
    [ "$(cat "$HNC_DIR/data/hnc.paused")" = pausing ]; then
    protected=1
fi
echo 'filter parent 1:5 protocol all pref 1 fw chain 0 handle 0x14000000/0xfc000000 classid 1:9005' > "$HNC_DIR/inner"
if [ "$protected" = 1 ] && control pause | grep -q '"state":"paused"' &&
    grep -q 'pref 1 handle 0x850000/0xff0000 fw' "$MOCK_LOG" &&
    grep -q 'pref 105 handle 800::800 u32' "$MOCK_LOG" &&
    grep -q 'filter del dev wlan2 parent 1:5 protocol all pref 1 handle 0x14000000/0xfc000000 fw' "$MOCK_LOG" &&
    grep -q 'class del dev wlan2 parent 1:5 classid 1:9005' "$MOCK_LOG" &&
    ! grep -Eq '^class htb 1:(5|6|9005) ' "$HNC_DIR/classes" &&
    grep -q '^class htb 1:9007 parent 1:7' "$HNC_DIR/classes" &&
    grep -q 'class del dev wlan2 classid 1:5' "$MOCK_LOG" &&
    grep -q 'class del dev wlan2 classid 1:6' "$MOCK_LOG" &&
    grep -q 'pref 1 handle 0x860000/0xff0000 fw' "$MOCK_LOG" &&
    ! grep -Eq 'qdisc del dev wlan2 root|0x870000|0x890000|classid 1:9$|classid 1:7|classid 1:9007|parent 1: pref 1$' "$MOCK_LOG"; then
    test_pass
else
    test_fail "共享队列误删或漏删，缺少分类器时保护状态=$protected"
fi
mock_teardown

test_start "管理器唤醒只恢复已启用的服务，超时不打开未就绪面板"
control_env
current="$HNC_DIR/modules/hotspot_net_ctl"
staged="$HNC_DIR/modules_update/hotspot_net_ctl"
for entry in "$current" "$staged"; do
    mkdir -p "$entry"
    cp "$HNC_REPO_ROOT/action.sh" "$HNC_DIR/service.sh" "$entry/"
done
# 仅加快轮询等待。服务入口写出的 PID 不存在，必须始终判定尚未就绪。
printf '#!%s\nexit 0\n' "$HNC_TEST_SH" > "$MOCK_BIN_DIR/usleep"
printf '#!%s\necho opened >> "$HNC_DIR/opened"\n' "$HNC_TEST_SH" > "$MOCK_BIN_DIR/am"
chmod +x "$MOCK_BIN_DIR/usleep" "$MOCK_BIN_DIR/am"
echo 'echo opened >> "$HNC_DIR/opened"' > "$HNC_DIR/bin/pair_gen.sh"
if ! sh "$staged/action.sh" > "$HNC_DIR/result" && grep -q '待安装' "$HNC_DIR/result" &&
    touch "$current/disable" && ! sh "$current/action.sh" > "$HNC_DIR/result" &&
    grep -q '未启用' "$HNC_DIR/result" &&
    mv "$current/disable" "$current/remove" && ! sh "$current/action.sh" > "$HNC_DIR/result" &&
    grep -q '未启用' "$HNC_DIR/result" && [ ! -e "$HNC_DIR/starts" ] &&
    rm "$current/remove" && ! sh "$current/action.sh" > "$HNC_DIR/result" &&
    grep -q '尚未就绪' "$HNC_DIR/result" && [ ! -e "$HNC_DIR/opened" ]; then
    n=0
    while [ ! -s "$HNC_DIR/starts" ] && [ "$n" -lt 20 ]; do
        sleep 0.1
        n=$((n+1))
    done
    if [ "$(cat "$HNC_DIR/starts" 2>/dev/null)" = start ]; then test_pass
    else test_fail "管理器唤醒未使用手动恢复模式"; fi
else
    test_fail "未区分禁用、待安装或未就绪"
fi
mock_teardown

test_start "卸载两次恢复失败保留 IPC，故障解除后同一端点完成清理和备份"
control_env
cp "$HNC_REPO_ROOT/bin/hnc_offload_guard.sh" "$HNC_DIR/bin/"
printf '#!%s\nexit 0\n' "$HNC_TEST_SH" > "$MOCK_BIN_DIR/sleep"
chmod +x "$MOCK_BIN_DIR/sleep"
printf '#!%s\n' "$HNC_TEST_SH" > "$HNC_DIR/bin/hnc_ipc"
cat >> "$HNC_DIR/bin/hnc_ipc" <<'EOF_IPC'
[ "$1" = OFFLOAD_RESTORE_GLOBAL ] || exit 1
echo restore >> "$HNC_DIR/ipc.log"
[ -f "$HNC_DIR/run/hotspotd.sock" ] || exit 1
if [ -e "$HNC_DIR/fail" ]; then echo ERR:EPERM; else echo OK:OK; fi
EOF_IPC
chmod +x "$HNC_DIR/bin/hnc_ipc"
# 这个用例隔离 IPC 和进程。按正式卸载接口提供规则恢复助手，
# 只接受本轮的独立候选。真实二进制和损坏样本由 tools/test_uninstall.py 覆盖。
_ctl_helper="$HNC_DIR/daemon/hnc_httpd/hnc_httpd"
mkdir -p "${_ctl_helper%/*}"
printf '#!%s\n' "$HNC_TEST_SH" > "$_ctl_helper"
cat >> "$_ctl_helper" <<'EOF_RESTORE'
[ "$#" -eq 3 ] && [ "$1" = -hnc-dir ] && [ "$2" = "$HNC_DIR" ] && [ "$3" = -recover-backup ] || exit 2
[ ! -e "$2/data/rules.json" ] || exit 1
set -- "$2/data"/.json_backups/rules.json.*.bak
[ "$#" -eq 1 ] && [ "$(cat "$1")" = '{"hotspot_auto":true}' ] || exit 1
cp "$1" "$HNC_DIR/data/rules.json" && echo recovered >> "$MOCK_LOG"
EOF_RESTORE
chmod +x "$_ctl_helper"
# 正式包只允许清单记录的恢复助手。登记本用例实际执行的脚本。
(
    . "$HNC_DIR/bin/hnc_manifest.sh" &&
        _digest=$(hnc_manifest_sha256 < "$_ctl_helper") &&
        printf '%s %s daemon/hnc_httpd/hnc_httpd\n' "$(wc -c < "$_ctl_helper")" "${_digest%% *}" > "$HNC_DIR/bin/hnc_runtime.manifest"
) || exit 1
touch "$HNC_DIR/fail" "$HNC_DIR/run/offload_guard.ipc" "$HNC_DIR/run/hotspotd.sock"
echo '1 0 0:1 / / rw - ext4 /dev/fake rw' > "$HNC_DIR/mountinfo"
sed 's|/proc/self/mountinfo|"$HNC_DIR/mountinfo"|g;s|/proc/mounts|"$HNC_DIR/mountinfo"|g' \
    "$HNC_REPO_ROOT/uninstall.sh" > "$HNC_DIR/uninstall.sh"
ipc_uninstall() {
    HNC_BACKUP_DIR="$HNC_DIR/backup" HNC_TEST_MODE=1 sh "$HNC_DIR/uninstall.sh" > "$HNC_DIR/result" 2>&1
}
if ! ipc_uninstall && [ "$(wc -l < "$HNC_DIR/ipc.log")" -eq 2 ] &&
    [ -f "$HNC_DIR/run/hotspotd.sock" ] && [ -f "$HNC_DIR/run/offload_guard.ipc" ] &&
    [ -f "$HNC_DIR/data/hnc.paused" ] && [ ! -e "$HNC_DIR/backup/rules.json.last" ] &&
    ! grep -qx recovered "$MOCK_LOG" &&
    rm "$HNC_DIR/fail" && ipc_uninstall && [ "$(wc -l < "$HNC_DIR/ipc.log")" -eq 3 ] &&
    [ ! -e "$HNC_DIR/run/hotspotd.sock" ] && [ ! -e "$HNC_DIR/run/offload_guard.ipc" ] &&
    [ "$(grep -cx recovered "$MOCK_LOG")" = 1 ] &&
    [ ! -e "$HNC_DIR/data/hnc.paused" ] && cmp -s "$HNC_DIR/data/rules.json" "$HNC_DIR/backup/rules.json.last"; then
    test_pass
else
    cat "$HNC_DIR/result" "$HNC_DIR/logs/uninstall.log" "$HNC_DIR/logs/service.log" 2>/dev/null
    test_fail "IPC 未能原地重试或未完成卸载备份"
fi
mock_teardown
