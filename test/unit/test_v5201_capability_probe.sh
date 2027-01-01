#!/system/bin/sh
# test/unit/test_v5201_capability_probe.sh — v5.20.1
# 真机自检(RMX5010, 开机 3 分钟)报 "run/capabilities.json 不存在或损坏; 本次自检已重新探测"。
# 复现并锁定两个根因:
#   A. `dmesg | grep -c ... || echo 0`: 无匹配时输出 "0\n0" → JSON 数值位非法 → 整个文件解析失败
#      (自检重新探测后仍然 nil —— 与真机报告完全一致)。
#   B. v5.20 在写 capabilities.json 之前同步跑 qdisc_caps.sh probe(无总超时), 模块加载卡住
#      时基础能力文件迟迟不落盘。现在先写(qdisc_probe=pending), 再带总超时补写。

CAP="$HNC_REPO_ROOT/bin/capability_probe.sh"

cap_mock_setup() {
    CPM="$HNC_TEST_DIR/cpmock"
    mkdir -p "$CPM"
    # tc: 全部成功(find_bin 优先用 $HNC/bin/hnc_tc)
    {
        printf '#!%s\n' "${HNC_TEST_SH:-/system/bin/sh}"
        cat <<'EOF'
[ "$1" = "-V" ] && { echo "tc utility, iproute2-mock"; exit 0; }
exit 0
EOF
    } > "$HNC_TEST_DIR/bin/hnc_tc"
    {
        printf '#!%s\n' "${HNC_TEST_SH:-/system/bin/sh}"
        cat <<'EOF'
exit 0
EOF
    } > "$CPM/ip"
    # dmesg: 由 MOCK_DMESG_FILE 提供内容
    {
        printf '#!%s\n' "${HNC_TEST_SH:-/system/bin/sh}"
        cat <<'EOF'
cat "$MOCK_DMESG_FILE" 2>/dev/null
exit 0
EOF
    } > "$CPM/dmesg"
    chmod +x "$HNC_TEST_DIR/bin/hnc_tc" "$CPM/ip" "$CPM/dmesg"
    : > "$CPM/dmesg.txt"
    export MOCK_DMESG_FILE="$CPM/dmesg.txt"
}
cap_run() {
    HNC="$HNC_TEST_DIR" HNC_TEST_MODE=1 HNC_SKIP_PATH_HARDENING=1 PATH="$CPM:$PATH" \
        sh "$CAP" "$@" >/dev/null 2>&1
}
cap_json() { cat "$HNC_TEST_DIR/run/capabilities.json" 2>/dev/null; }
# 假 qdisc_caps.sh: probe 时按 MOCK_QC_MODE 行为; 记录收到的 QDISC_CAPS_NO_LOAD
cap_fake_qdisc() {
    {
        printf '#!%s\n' "${HNC_TEST_SH:-/system/bin/sh}"
        cat <<'EOF'
case "$1" in
    chosen) echo "${MOCK_QC_PREVIOUS:-}" ; exit 0 ;;
esac
echo "noload=$QDISC_CAPS_NO_LOAD" >> "$HNC_DIR/run/fake_qc.log"
case "$MOCK_QC_MODE" in
    hang) exec sleep 30 ;;
    cake) echo cake ;;
    none) echo none ;;
    *) echo sfq ;;
esac
exit 0
EOF
    } > "$HNC_TEST_DIR/bin/qdisc_caps.sh"
}

test_start "capability_probe: dmesg 无 AVC 匹配 → capabilities.json 仍是合法 JSON(旧版 0\\n0 损坏)"
cap_mock_setup
printf 'random kernel line\nanother line\n' > "$CPM/dmesg.txt"
cap_run
j=$(cap_json)
assert_json_valid "$HNC_TEST_DIR/run/capabilities.json" "无匹配时 JSON 必须可解析" && \
    assert_contains "$j" '"selinux_avc_denied_recent": 0,' && test_pass
unset MOCK_DMESG_FILE

test_start "capability_probe: dmesg 有 2 条 HNC AVC → 计数 2 且 JSON 合法"
cap_mock_setup
printf 'avc: denied { read } for comm="hnc_dpid"\nfoo\navc:  denied { write } for comm="hotspotd"\n' > "$CPM/dmesg.txt"
cap_run
assert_json_valid "$HNC_TEST_DIR/run/capabilities.json" && \
    assert_contains "$(cap_json)" '"selinux_avc_denied_recent": 2,' && test_pass
unset MOCK_DMESG_FILE

test_start "capability_probe: tc -V 带 TAB/控制字符 → 仍是合法 JSON"
cap_mock_setup
{
    printf '#!%s\n' "${HNC_TEST_SH:-/system/bin/sh}"
    cat <<'EOF'
[ "$1" = "-V" ] && { printf 'tc\tutility\001 "q" \\ x\n'; exit 0; }
exit 0
EOF
} > "$HNC_TEST_DIR/bin/hnc_tc"
chmod +x "$HNC_TEST_DIR/bin/hnc_tc"
cap_run
assert_json_valid "$HNC_TEST_DIR/run/capabilities.json" && test_pass
unset MOCK_DMESG_FILE

test_start "capability_probe: 桥接口与版本的连字符必须保留，输出去除 C0 控制字符"
cap_mock_setup
{
    printf '#!%s\n' "$HNC_TEST_SH"
    cat <<'EOF'
[ "$1" != "-V" ] || printf 'iproute2-\001\005\020\036ss171113\n'
exit 0
EOF
} > "$HNC_TEST_DIR/bin/hnc_tc"
chmod +x "$HNC_TEST_DIR/bin/hnc_tc"
HNC_PROBE_IFACE=ap-br0 cap_run
assert_json_valid "$HNC_TEST_DIR/run/capabilities.json" &&
    assert_contains "$(cap_json)" '"probe_iface": "ap-br0"' &&
    assert_contains "$(cap_json)" 'iproute2-ss171113' && test_pass
unset MOCK_DMESG_FILE

# 仅提供可读标记。探针一旦执行这个未知版本的程序，就会留下痕迹。
cap_dpid_version() {
    test_start "capability_probe: $1"
    cap_mock_setup
    printf '#!%s\n: > "$HNC/run/dpid_executed"\n# %s\n' "$HNC_TEST_SH" "$2" > "$HNC_TEST_DIR/bin/hnc_dpid"
    chmod +x "$HNC_TEST_DIR/bin/hnc_dpid"
    cap_run
    assert_eq no "$([ -e "$HNC_TEST_DIR/run/dpid_executed" ] && echo yes || echo no)" "不能执行待探测程序" &&
        assert_json_valid "$HNC_TEST_DIR/run/capabilities.json" &&
        assert_contains "$(cap_json)" "\"dpid_version\": \"$3\"" &&
        assert_contains "$(cap_json)" "\"dpid_has_iface_retry\": $4" && test_pass
    unset MOCK_DMESG_FILE
}
cap_dpid_version "Go 字符串池相邻文本不能充当版本后缀" "matchrune 0.5.4-config.jsonlopen: Sunday" "0.5.4" false
cap_dpid_version "空后缀只报告引擎版本" "0.5.4-" "0.5.4" false
cap_dpid_version "保留旧版完整标记和接口重试证据" "0.5.3-rc30.12.3-iface-retry" "0.5.3-rc30.12.3-iface-retry" true
cap_dpid_version "其他数字的子串不能证明版本" "10.5.4.7" unknown false
cap_dpid_version "不同引擎版本同时出现时保留未知" "0.5.1 0.5.4-" unknown false

test_start "capability_probe: qdisc_caps 卡住 → 先写基础能力(pending), 总超时后补写 timeout 并记标记"
cap_mock_setup
cap_fake_qdisc
export MOCK_QC_MODE=hang
t0=$(date +%s)
( CAP_QDISC_TIMEOUT=3 cap_run ) &
bgp=$!
# 探针卡在 qdisc 阶段时, capabilities.json 必须已经存在
seen_pending=0
i=0
while [ $i -lt 20 ]; do
    if grep -q '"qdisc_probe": "pending"' "$HNC_TEST_DIR/run/capabilities.json" 2>/dev/null; then
        seen_pending=1; break
    fi
    sleep 0.2 2>/dev/null || sleep 1
    i=$((i + 1))
done
wait $bgp
t1=$(date +%s)
el=$((t1 - t0))
j=$(cap_json)
assert_eq "1" "$seen_pending" "卡住期间应已写出 qdisc_probe=pending 的 capabilities.json" && \
    assert_json_valid "$HNC_TEST_DIR/run/capabilities.json" && \
    assert_contains "$j" '"qdisc_probe": "timeout"' && \
    assert_contains "$j" '"tc_htb": true' && \
    assert_eq "yes" "$([ "$el" -le 12 ] && echo yes || echo no)" "总超时应生效(耗时 ${el}s)" && \
    { [ ! -r /proc/sys/kernel/random/boot_id ] || assert_file_exists "$HNC_TEST_DIR/run/qdisc_caps_timeout" "超时标记"; } && \
    test_pass
unset MOCK_QC_MODE MOCK_DMESG_FILE

test_start "capability_probe: 本次开机已超时过 → 再跑时 QDISC_CAPS_NO_LOAD=1(不再碰模块)"
if [ ! -r /proc/sys/kernel/random/boot_id ]; then
    test_skip "no boot_id"
else
    cap_mock_setup
    cap_fake_qdisc
    export MOCK_QC_MODE=cake
    cat /proc/sys/kernel/random/boot_id > "$HNC_TEST_DIR/run/qdisc_caps_timeout"
    cap_run
    j=$(cap_json)
    assert_contains "$(cat "$HNC_TEST_DIR/run/fake_qc.log")" "noload=1" && \
        assert_contains "$j" '"qdisc_probe": "done"' && \
        assert_contains "$j" '"qdisc_lowlat_chosen": "cake"' && \
        assert_json_valid "$HNC_TEST_DIR/run/capabilities.json" && test_pass
    unset MOCK_QC_MODE MOCK_DMESG_FILE
fi

test_start "capability_probe: 正常路径 qdisc 探测完成 → qdisc_probe=done, 首次无标记时不传 NO_LOAD"
cap_mock_setup
cap_fake_qdisc
export MOCK_QC_MODE=sfq
cap_run
assert_contains "$(cat "$HNC_TEST_DIR/run/fake_qc.log")" "noload=" && \
    assert_not_contains "$(cat "$HNC_TEST_DIR/run/fake_qc.log")" "noload=1" && \
    assert_contains "$(cap_json)" '"qdisc_probe": "done"' && \
    assert_contains "$(cap_json)" '"qdisc_lowlat_chosen": "sfq"' && test_pass
unset MOCK_QC_MODE MOCK_DMESG_FILE

test_start "capability_probe: 本轮无可用队列时清空旧选择"
cap_mock_setup
cap_fake_qdisc
export MOCK_QC_PREVIOUS=cake MOCK_QC_MODE=none
cap_run
assert_contains "$(cap_json)" '"qdisc_probe": "done"' &&
    assert_contains "$(cap_json)" '"qdisc_lowlat_chosen": ""' && test_pass
unset MOCK_QC_PREVIOUS MOCK_QC_MODE MOCK_DMESG_FILE

test_start "capability_probe: 手工队列探测超时不沿用旧队列，也不关闭后续后台加载机会"
cap_mock_setup
cap_fake_qdisc
export MOCK_QC_PREVIOUS=cake MOCK_QC_MODE=hang HNC_SYS_NET="$HNC_TEST_DIR/sys/net"
mkdir -p "$HNC_SYS_NET/wlan0"
echo 49 > "$HNC_SYS_NET/wlan0/ifindex"
echo "ACTIVE:wlan0" > "$HNC_TEST_DIR/run/hnc_state"
echo "ap0" > "$HNC_TEST_DIR/run/iface.cache"
CAP_QDISC_TIMEOUT=1 cap_run --refresh wlan0 49 ABCDEF
j=$(cap_json)
assert_contains "$j" '"qdisc_probe": "timeout"' &&
    assert_contains "$j" '"qdisc_lowlat_chosen": ""' &&
    assert_contains "$j" '"probe_iface": "wlan0"' &&
    assert_contains "$j" '"probe_id": "ABCDEF"' &&
    assert_contains "$(cat "$HNC_TEST_DIR/run/fake_qc.log")" "noload=manual" &&
    assert_eq "0" "$([ -e "$HNC_TEST_DIR/run/qdisc_caps_timeout" ] && echo 1 || echo 0)" &&
    assert_eq "0" "$([ -e "$HNC_TEST_DIR/run/capability_probe.lock" ] && echo 1 || echo 0)" && test_pass
unset MOCK_QC_PREVIOUS MOCK_QC_MODE MOCK_DMESG_FILE HNC_SYS_NET

test_start "capability_probe: 临时设备名冲突保留未知能力，绝不删除非本次创建的设备"
cap_mock_setup
rm -f "$HNC_TEST_DIR/bin/qdisc_caps.sh"
{
    printf '#!%s\n' "${HNC_TEST_SH:-/system/bin/sh}"
    cat <<'MOCK'
echo "ip $*" >> "$HNC/run/cap-collision"
case "$*" in *"link add "*) echo 'RTNETLINK answers: File exists' >&2; exit 2 ;; esac
exit 0
MOCK
} > "$CPM/ip"
{
    printf '#!%s\n' "${HNC_TEST_SH:-/system/bin/sh}"
    cat <<'MOCK'
echo "tc $*" >> "$HNC/run/cap-collision"
exit 0
MOCK
} > "$HNC_TEST_DIR/bin/hnc_tc"
cap_run; rc=$?
calls=$(cat "$HNC_TEST_DIR/run/cap-collision")
j=$(cap_json)
assert_eq 75 "$rc" "临时设备忙需退避重试" && \
    assert_contains "$calls" 'tc qdisc show' "确认实际执行了替身 tc" && \
    assert_not_contains "$calls" 'link del' "不能删除冲突的网卡" && \
    assert_not_contains "$calls" 'qdisc del' "不能清除冲突网卡的队列" && \
    assert_contains "$j" '"probe_complete": false' "应标明探测未完成" && \
    assert_contains "$j" '"uplink_supported": null' "不能把未知判为不支持" && \
    assert_contains "$j" '"uplink_mode": "unknown"' "未探测不能判 unsupported" && test_pass

test_start "capability_probe: 老接口及同名旧代降级标记不可污染新接口"
cap_mock_setup
export HNC_PROBE_IFACE=ap0 HNC_SYS_NET="$HNC_TEST_DIR/sys/net"
mkdir -p "$HNC_SYS_NET/ap0"
echo 81 > "$HNC_SYS_NET/ap0/ifindex"
echo "root_htb wlan2 81" > "$HNC_TEST_DIR/run/tc_qos_fallback"
cap_run
j1=$(cap_json)
echo "root_htb ap0 77" > "$HNC_TEST_DIR/run/tc_qos_fallback"
cap_run
j2=$(cap_json)
echo "root_htb ap0 81" > "$HNC_TEST_DIR/run/tc_qos_fallback"
cap_run
j3=$(cap_json)
assert_contains "$j1" '"qos_fallback_required": false' "异口标记无效" && \
    assert_contains "$j2" '"downlink_mode": "htb"' "同名旧 ifindex 标记无效" && \
    assert_contains "$j3" '"downlink_mode": "root_htb"' "同代降级信息必须保留" && test_pass
unset HNC_PROBE_IFACE HNC_SYS_NET MOCK_DMESG_FILE

test_start "capability_probe: tc 读权限暂时不足不能记作永久缺少 HTB"
cap_mock_setup
{
    printf '#!%s\n' "${HNC_TEST_SH:-/system/bin/sh}"
    cat <<'MOCK'
case "$*" in *" htb "*) echo 'RTNETLINK answers: Operation not permitted' >&2; exit 2 ;; esac
exit 0
MOCK
} > "$HNC_TEST_DIR/bin/hnc_tc"
cap_run; rc=$?
j=$(cap_json)
assert_eq 75 "$rc" "权限错误需退出重试" && \
    assert_contains "$j" '"tc_htb": null' "权限失败不能判定内核能力" && \
    assert_contains "$j" '"probe_reason": "permissions"' "权限原因可诊断" && \
    assert_contains "$j" '"uplink_supported": null' "上行依赖 HTB" && test_pass
unset MOCK_DMESG_FILE

test_start "capability_probe: 同一活跃接口能力恢复时只通知一次规则重放"
cap_mock_setup
export HNC_PROBE_IFACE=ap0 HNC_SYS_NET="$HNC_TEST_DIR/sys/net"
mkdir -p "$HNC_SYS_NET/ap0"
echo 9 > "$HNC_SYS_NET/ap0/ifindex"
echo "ACTIVE:ap0" > "$HNC_TEST_DIR/run/hnc_state"
echo '{"tc_htb":true,"uplink_supported":null}' > "$HNC_TEST_DIR/run/capabilities.json"
rm -f "$HNC_TEST_DIR/run/tc_restore_pending"
cap_run
first=0; [ ! -f "$HNC_TEST_DIR/run/tc_restore_pending" ] || first=1
rm -f "$HNC_TEST_DIR/run/tc_restore_pending"
cap_run
second=0; [ ! -f "$HNC_TEST_DIR/run/tc_restore_pending" ] || second=1
assert_eq '1,0' "$first,$second" '普通成功重测不可重复触发重放' && test_pass
unset HNC_PROBE_IFACE HNC_SYS_NET MOCK_DMESG_FILE

test_start "capability_probe: 能力晋级原子替换旧请求，不能复用正在被确认的文件"
cap_mock_setup
export HNC_PROBE_IFACE=ap0 HNC_SYS_NET="$HNC_TEST_DIR/sys/net"
mkdir -p "$HNC_SYS_NET/ap0"
echo 9 > "$HNC_SYS_NET/ap0/ifindex"
echo "ACTIVE:ap0" > "$HNC_TEST_DIR/run/hnc_state"
echo '{"tc_htb":true,"uplink_supported":null}' > "$HNC_TEST_DIR/run/capabilities.json"
p="$HNC_TEST_DIR/run/tc_restore_pending"
echo old > "$p"
if ln "$p" "$p.old" && cap_run && [ -f "$p" ] &&
    [ "$(cat "$p.old")" = old ] && [ "$(cat "$p")" = capability ] &&
    [ "$(stat -c %i "$p")" != "$(stat -c %i "$p.old")" ];then
    test_pass
else test_fail "本轮领取不能删除晋级后的重放请求";fi
unset HNC_PROBE_IFACE HNC_SYS_NET MOCK_DMESG_FILE

# 探测、快照、清理必须与实际设备限速采用相同的代次和旧版归属规则。
cap_profile() {
    HNC="$HNC_TEST_DIR" HNC_DIR="$HNC_TEST_DIR" HNC_TEST_MODE=1 HNC_SKIP_PATH_HARDENING=1 PATH="$CPM:$PATH" \
        timeout 7 sh "$@" >/dev/null 2>&1
}
cap_profile_env() {
    cap_mock_setup
    cap_fake_qdisc
    export MOCK_QC_MODE=sfq HNC_PROBE_IFACE=ap0 HNC_SYS_NET="$HNC_TEST_DIR/sys/net"
    mkdir -p "$HNC_SYS_NET/ap0"
    echo 81 > "$HNC_SYS_NET/ap0/ifindex"
    p_run="$HNC_TEST_DIR/run"
    p_owner="$HNC_TEST_DIR/bin/tc_ownership.sh"
    p_snapshot="$HNC_TEST_DIR/bin/tc_state_snapshot.sh"
    p_fallback="$p_run/tc_qos_fallback"
    p_rules="$HNC_TEST_DIR/data/rules.json"
    echo '{"tc_qos_mode":"precise"}' > "$p_rules"
    echo 'root_htb ap0 81' > "$p_run/real"
    echo 81 > "$p_run/tc_ifindex_ap0"
}
for cm in native old correct_legacy unowned_legacy symlink multiline oversized; do
    test_start "QoS 代次：$cm 探测与运行快照不混用异口或伪造标记"
    cap_profile_env
    expected=false
    rm -f "$p_fallback" "$p_run/tc_root_owned_ap0" "$p_run/tc_state.json" "$p_run/capabilities.json"
    case "$cm" in
        native) cp "$p_run/real" "$p_fallback";expected=true ;;
        old) echo 'root_htb ap0 79' > "$p_fallback" ;;
        correct_legacy) echo root_htb > "$p_fallback";echo ap0 > "$p_run/tc_root_owned_ap0";expected=true ;;
        unowned_legacy) echo root_htb > "$p_fallback" ;;
        symlink) ln -s "$p_run/real" "$p_fallback" ;;
        multiline) printf 'root_htb ap0 81\nother\n' > "$p_fallback" ;;
        oversized) printf 'root_htb ap0 81%150s\n' '' > "$p_fallback" ;;
    esac
    if cap_profile "$CAP" && cap_profile "$p_snapshot" ap0 &&
        grep -Fq "\"qos_fallback_required\": $expected," "$p_run/capabilities.json" &&
        grep -Fq '"tc_qos_mode": "precise"' "$p_run/capabilities.json" &&
        grep -Fq "\"qos_fallback\": $expected," "$p_run/tc_state.json" &&
        grep -Fq '"qos_scale": "85"' "$p_run/tc_state.json"; then test_pass
    else test_fail "降级信息不同代或配置被错误覆盖"; fi
done

test_start "QoS 文件：读取器丢失时保留硬件探测，不能声称默认校准已生效"
cap_profile_env
rm "$HNC_TEST_DIR/bin/tc_restore_plan.sh"
if cap_profile "$CAP" && cap_profile "$p_snapshot" ap0 &&
    grep -Fq '"tc_qos_mode": "unknown"' "$p_run/capabilities.json" &&
    grep -Fq '"qos_mode": "unknown"' "$p_run/tc_state.json" &&
    grep -Fq '"ok": false' "$p_run/tc_state.json"; then test_pass
else test_fail "配置读取器丢失时未报告未知"; fi

test_start "QoS 文件：清理、探测和异步快照不能因 FIFO 阻塞"
cap_profile_env
p_list="tc_qos_fallback tc_qos_mode tc_qos_scale dpid_launcher.choice hnc_state qdisc_caps_timeout uplink_unsupported iface.cache"
echo '{}' > "$p_rules"
for name in $p_list; do rm -f "$p_run/$name";mkfifo "$p_run/$name";done
echo 'echo ap0' > "$HNC_TEST_DIR/bin/device_detect.sh"
if HNC_DIR="$HNC_TEST_DIR" timeout 5 sh -c '. "$1"; QOS_FALLBACK_MARKER="$HNC_DIR/run/tc_qos_fallback"; tc_forget_generation ap0 81' sh "$p_owner" &&
    cap_profile "$CAP" && cap_profile "$p_snapshot" &&
    [ -p "$p_fallback" ] && [ -p "$p_run/hnc_state" ] && [ -p "$p_run/tc_qos_mode" ] &&
    grep -Fq '"qos_fallback": false' "$p_run/tc_state.json"; then test_pass
else test_fail "异常运行标记阻塞读写或错误删除"; fi
unset HNC_PROBE_IFACE HNC_SYS_NET MOCK_DMESG_FILE MOCK_QC_MODE
