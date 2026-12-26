#!/system/bin/sh
# 真实共享限速事务和 IPv6 同步，只读写测试夹具的邻居表、设备类、过滤器。
. "$HNC_REPO_ROOT/test/fixtures/v6_env.sh"
vr_env() {
    mock_setup
    v6_state_bind
    unset HNC_SKIP_INNER_V6_SYNC
    tc_state_caps true ifb_htb
    mac=aa:bb:cc:00:00:05
    snap="$HNC_DIR/run/v6/$mac"
    mock_set_stdout iptables "MARK all -- 0.0.0.0/0 0.0.0.0/0 MAC $mac MARK xset 0x00850000/0x00ff0000"
    echo "2408:1::5 dev wlan2 lladdr $mac REACHABLE" > "$HNC_DIR/tc-neigh6"
    echo 3Mbit > "$HNC_DIR/tc-ifb0.rate"
    echo 'netem delay 10ms loss 1% limit 100' > "$HNC_DIR/tc-ifb0.leaf"
    echo 'echo wlan2' > "$HNC_DIR/bin/device_detect.sh"
    echo 'echo "ipt|$*" >> "$MOCK_LOG"' > "$HNC_DIR/bin/iptables_manager.sh"
}
vr_sync() { HNC_V6_NOW=1100 sh "$HNC_DIR/bin/v6_sync.sh" sync_target "$mac" wlan2 5 "$@"; }

for scenario in same mark ifb first_ifb upload_same upload_new upload_unknown; do
    test_start "IPv6 同步：$scenario 只向同代设备继承隐私地址宽限"
    vr_env
    mid=5; iface_id=5; ifb_id=6; ing=1; ap=""; keep=0
    case "$scenario" in
        same) keep=1 ;;
        mark) mid=6 ;;
        ifb) ifb_id=16 ;;
        first_ifb) ifb_id=0; ing=0; keep=1 ;;
        upload_*)
            iface_id=0
            rm -f "$HNC_DIR/tc-wlan2.rate" "$HNC_DIR/tc-wlan2.leaf"
            case "$scenario" in
                upload_same) ap=" apindex=5"; keep=1 ;;
                upload_new) ap=" apindex=15" ;;
            esac ;;
    esac
    printf '#hnc_v6 iface=wlan2 mark=%s ing=%s ifindex=%s ifbindex=%s%s\n2408:1::7 1000\n' \
        "$mid" "$ing" "$iface_id" "$ifb_id" "$ap" > "$snap"
    if vr_sync && grep -q 'match 00000005/ffffffff at 20' "$HNC_DIR/tc-ifb0.filters" &&
        [ "$(grep -c 'match 00000007/ffffffff at 20' "$HNC_DIR/tc-ifb0.filters")" = "$keep" ] &&
        [ "$(grep -c '^2408:1::7 1000$' "$snap")" = "$keep" ] &&
        { [ "$iface_id" != 0 ] || grep -q 'ifindex=0 ifbindex=6 apindex=5$' "$snap"; }; then test_pass
    else test_fail "历史地址跨代导入、同代丢失或快照缺少 AP 代次，$(cat "$snap")"; fi
    mock_teardown
done

test_start "IPv6 同步：超过上限的实时地址不能全部验证，历史宽限可按上限让位"
vr_env
echo "2408:1::7 dev wlan2 lladdr $mac STALE" >> "$HNC_DIR/tc-neigh6"
if ! HNC_V6_MAX_ADDRS=1 vr_sync && [ ! -e "$snap" ] && ! grep -q '^tc|filter add ' "$MOCK_LOG"; then
    echo "2408:1::5 dev wlan2 lladdr $mac REACHABLE" > "$HNC_DIR/tc-neigh6"
    printf '#hnc_v6 iface=wlan2 mark=5 ing=1 ifindex=5 ifbindex=6\n2408:1::7 1000\n' > "$snap"
    if HNC_V6_MAX_ADDRS=1 vr_sync && grep -qx '2408:1::5 1100' "$snap" &&
        ! grep -q '^2408:1::7' "$snap"; then test_pass
    else test_fail "宽限项挤掉了实时地址或误判为实时溢出"; fi
else test_fail "仅覆盖部分实时地址却确认成功，或写入半套过滤器"; fi
mock_teardown

test_start "IPv6 全量恢复：实时地址超限只报部分生效，不循环重放，容量恢复可重新验证"
vr_env
echo '{"devices":{"aa:bb:cc:00:00:05":{"mark_id":5,"delay_ms":20}}}' > "$HNC_DIR/data/rules.json"
echo '{"aa:bb:cc:00:00:05":{"ip":"192.168.43.5","iface":"wlan2","online":true}}' > "$HNC_DIR/data/devices.json"
echo "2408:1::7 dev wlan2 lladdr $mac STALE" >> "$HNC_DIR/tc-neigh6"
touch "$HNC_DIR/run/tc_restore_pending"
rc=0
HNC_V6_MAX_ADDRS=1 tc_state_run restore wlan2 > "$HNC_DIR/out" 2>&1 || rc=$?
if [ "$rc" = 8 ] && grep -q '^RESTORE_VERIFY=partial ' "$HNC_DIR/out" &&
    grep -qx 'wlan2 0 ipv6_capacity' "$HNC_DIR/run/tc_restore_partial" &&
    [ ! -e "$HNC_DIR/run/tc_restore_pending" ] && [ ! -e "$HNC_DIR/run/tc_restore_pending.working" ] &&
    [ "$(grep -c '^filter protocol ipv6 .*flowid 1:5' "$HNC_DIR/tc-ifb0.filters")" = 1 ] &&
    tc_state_run restore wlan2 > "$HNC_DIR/out" 2>&1 && grep -q '^RESTORE_VERIFY=verified ' "$HNC_DIR/out" &&
    [ ! -e "$HNC_DIR/run/tc_restore_partial" ] &&
    [ "$(grep -c '^filter protocol ipv6 .*flowid 1:5' "$HNC_DIR/tc-ifb0.filters")" = 2 ]; then test_pass
else test_fail "超限回执、重试标记或恢复状态错误，rc=$rc，$(cat "$HNC_DIR/out")"; fi
mock_teardown

test_start "IPv4 设备仅有 link-local、FAILED、INCOMPLETE 邻居，不应等待 IPv6 锁"
vr_env
printf '%s\n' "fe80::5 dev wlan2 lladdr $mac REACHABLE" "2408:1::5 dev wlan2 lladdr $mac FAILED" \
    "2408:1::7 dev wlan2 lladdr $mac INCOMPLETE" > "$HNC_DIR/tc-neigh6"
mkdir "$HNC_DIR/run/v6_sync.lock"
echo "$$" > "$HNC_DIR/run/v6_sync.lock/pid"
printf '#!%s\necho waited >> "$MOCK_LOG"\nexit 0\n' "$HNC_TEST_SH" > "$MOCK_BIN_DIR/usleep"
chmod +x "$MOCK_BIN_DIR/usleep"
if HNC_CLIENT_MAC="$mac" tc_state_run set_delay wlan2 5 20 0 0 192.168.43.5 strict > "$HNC_DIR/out" &&
    grep -qx DELAY_APPLY_MODE=full "$HNC_DIR/out" && ! grep -Eq '^waited|match ip6 ' "$MOCK_LOG" &&
    grep -qx "$$" "$HNC_DIR/run/v6_sync.lock/pid"; then test_pass
else test_fail "无可用 IPv6 地址仍触发锁等待或误降级"; fi
mock_teardown

for scenario in dual v6 legacy offline denied; do
    test_start "清除限速保留弱网：$scenario 只向已有类同步有效地址，失败保留旧配置"
    vr_env
    echo '{"devices":{"aa:bb:cc:00:00:05":{"mark_id":5,"limit_enabled":true,"down_mbps":3,"up_mbps":3,"delay_enabled":true,"delay_ms":20}}}' > "$HNC_DIR/data/rules.json"
    ip=192.168.43.9; online=true
    case "$scenario" in
        v6) ip="" ;;
        legacy)
            ip=""
            mv "$MOCK_BIN_DIR/ip" "$MOCK_BIN_DIR/ip.real"
            { echo "#!$HNC_TEST_SH"; cat <<'WRAP'
[ "$*" != '-6 neigh show dev wlan2' ] || exit 0
exec "${0%/*}/ip.real" "$@"
WRAP
            } > "$MOCK_BIN_DIR/ip"
            chmod +x "$MOCK_BIN_DIR/ip"
            # 打开空表回退逻辑，PATH 与显式 tc/ip 均仍固定在测试目录。
            export HNC_TEST_MODE="" ;;
        offline) online=false; touch "$HNC_DIR/tc-neigh-denied" ;;
        denied) touch "$HNC_DIR/tc-ifb0.no-add-ipv6" ;;
    esac
    printf '{"%s":{"ip":"%s","iface":"wlan2","online":%s}}\n' "$mac" "$ip" "$online" > "$HNC_DIR/data/devices.json"
    cat > "$HNC_DIR/tc-ifb0.filters" <<'ROWS'
filter protocol ip pref 105 u32 chain 0 fh 800::805 order 2048 flowid 1:5
  match c0a82b05/ffffffff at 12
filter protocol ipv6 pref 205 u32 chain 0 fh 800::909 flowid 1:9
ROWS
    rc=0
    sh "$HNC_DIR/bin/apply_device_rule.sh" clear "$mac" > "$HNC_DIR/out" 2>&1 || rc=$?
    if [ "$scenario" = denied ]; then
        if [ "$rc" != 0 ] && ! grep -q limit_verified=1 "$HNC_DIR/out" &&
            grep -q '"limit_enabled":true' "$HNC_DIR/data/rules.json"; then test_pass
        else test_fail "IPv6 失败仍确认取消限速，$(cat "$HNC_DIR/out")"; fi
    elif [ "$rc" = 0 ] && grep -q limit_verified=1 "$HNC_DIR/out" &&
        grep -qx 1000mbit "$HNC_DIR/tc-ifb0.rate" && grep -q '^netem delay 10ms' "$HNC_DIR/tc-ifb0.leaf" &&
        grep -q '800::909 flowid 1:9' "$HNC_DIR/tc-ifb0.filters"; then
        if [ "$scenario" = offline ]; then
            if ! grep -Eq 'match ip6 |match ip src' "$MOCK_LOG"; then test_pass
            else test_fail "离线撤销时新增地址"; fi
        elif grep -q 'match 00000005/ffffffff at 20' "$HNC_DIR/tc-ifb0.filters" &&
            ! grep -q c0a82b05 "$HNC_DIR/tc-ifb0.filters" &&
            { [ -z "$ip" ] || grep -q 'match c0a82b09/ffffffff at 12' "$HNC_DIR/tc-ifb0.filters"; }; then test_pass
        else test_fail "上传分类器缺失或指向旧地址，$(cat "$HNC_DIR/tc-ifb0.filters")"; fi
    else test_fail "限速撤销失败、共享弱网或外部规则受损，rc=$rc $(cat "$HNC_DIR/out")"; fi
    mock_teardown
done

test_start "IPv6 纯上行：读取邻居期间热点换代，旧邻居不得进入新代 IFB 或快照"
vr_env
rm -f "$HNC_DIR/tc-wlan2.rate" "$HNC_DIR/tc-wlan2.leaf"
mv "$MOCK_BIN_DIR/ip" "$MOCK_BIN_DIR/ip.real"
{ echo "#!$HNC_TEST_SH"; cat <<'WRAP'
"${0%/*}/ip.real" "$@" || exit $?
if [ "$*" = '-6 neigh show dev wlan2' ]; then echo 15 > "$HNC_SYS_NET/wlan2/ifindex"; fi
WRAP
} > "$MOCK_BIN_DIR/ip"
chmod +x "$MOCK_BIN_DIR/ip"
if ! vr_sync && [ ! -e "$snap" ] && ! grep -Eq '^tc[|]filter (add|del)' "$MOCK_LOG" &&
    grep -qx 15 "$HNC_SYS_NET/wlan2/ifindex"; then test_pass
else test_fail "热点换代前的 IPv6 地址被当成新代实时地址"; fi
mock_teardown

for ifindex in 6 16; do
    test_start "IPv6 仅下行：IFB 设备类消失，按真实接口代次 $ifindex 决定保留宽限"
    vr_env
    rm -f "$HNC_DIR/tc-ifb0.rate" "$HNC_DIR/tc-ifb0.leaf"
    echo "$ifindex" > "$HNC_SYS_NET/ifb0/ifindex"
    printf '#hnc_v6 iface=wlan2 mark=5 ing=1 ifindex=5 ifbindex=6\n2408:1::7 1000\n' > "$snap"
    keep=0; [ "$ifindex" != 6 ] || keep=1
    if vr_sync && [ "$(grep -c 'match 00000007/ffffffff at 36' "$HNC_DIR/tc-wlan2.filters")" = "$keep" ] &&
        grep -q 'ing=0 ifindex=5 ifbindex=0' "$snap" && [ ! -e "$HNC_DIR/tc-ifb0.filters" ]; then test_pass
    else test_fail "混淆设备类缺失与 IFB 换代，$(cat "$snap")"; fi
    mock_teardown
done

vr_police_env() {
    vr_env
    tc_state_caps false police
    : > "$HNC_DIR/tc-wlan2.no-redirect"
    rm -f "$HNC_SYS_NET/ifb0/ifindex" "$HNC_DIR/run/tc_ifb_root_ifb0" "$HNC_DIR/run/tc_class_owned_ifb0.6.5" "$HNC_DIR/run/tc_mirred_wlan2.5"
    : > "$HNC_DIR/tc-ifb0.absent"
    rmdir "$HNC_SYS_NET/ifb0"
    echo "{\"devices\":{\"$mac\":{\"mark_id\":5,\"limit_enabled\":true,\"down_mbps\":8,\"up_mbps\":2}}}" > "$HNC_DIR/data/rules.json"
    echo "{\"$mac\":{\"ip\":\"192.168.43.5\",\"iface\":\"wlan2\",\"online\":true}}" > "$HNC_DIR/data/devices.json"
    ingress="$HNC_DIR/tc-wlan2.ingress"
}

test_start "仅 IPv6 换主：同步入口 police，未变化不重建，邻居读取失败保留旧状态"
vr_police_env
if tc_state_run restore wlan2 > "$HNC_DIR/out" &&
    grep -q 'match 00000005/ffffffff at 20' "$ingress" &&
    cp "$ingress" "$ingress.saved"; then
    echo "2408:1::5 dev wlan2 lladdr aa:bb:cc:00:00:06 REACHABLE
2408:1::9 dev wlan2 lladdr $mac REACHABLE" > "$HNC_DIR/tc-neigh6"
    touch "$HNC_DIR/tc-neigh-denied"
    rc=0
    sh "$HNC_DIR/bin/v6_sync.sh" sync || rc=$?
    rm -f "$HNC_DIR/tc-neigh-denied"
    if [ "$rc" != 0 ] && cmp -s "$ingress" "$ingress.saved" &&
        sh "$HNC_DIR/bin/v6_sync.sh" sync_macs "$mac" &&
        grep -q 'match 00000009/ffffffff at 20' "$ingress" &&
        ! grep -q 'match 00000005/ffffffff at 20' "$ingress" &&
        grep -q 'match c0a82b05/ffffffff at 12' "$ingress" &&
        cp "$ingress" "$ingress.saved" &&
        sh "$HNC_DIR/bin/v6_sync.sh" sync && cmp -s "$ingress" "$ingress.saved"; then test_pass
    else test_fail "IPv6 与实时入口来源不同，或同步错误改写了策略"; fi
else test_fail "预置双栈规则失败 $(cat "$HNC_DIR/out")"; fi
mock_teardown

test_start "入口 police：下行地址达到容量时仍同步真实上行来源，离线后纯 IPv6 重连"
vr_police_env
echo '{}' > "$HNC_DIR/data/devices.json"
: > "$HNC_DIR/tc-neigh6"
rc=0
tc_state_run restore wlan2 > "$HNC_DIR/out" || rc=$?
if [ "$rc" = 8 ] && grep -qx 'wlan2 5 down_only' "$HNC_DIR/run/tc_restore_partial"; then
    echo "2408:1::7 dev wlan2 lladdr $mac REACHABLE" > "$HNC_DIR/tc-neigh6"
    sh "$HNC_DIR/bin/v6_sync.sh" sync && grep -q 'match 00000007/ffffffff at 20' "$ingress" || rc=1
    printf '2408:1::8 dev wlan2 lladdr %s REACHABLE\n2408:1::9 dev wlan2 lladdr %s REACHABLE\n' "$mac" "$mac" > "$HNC_DIR/tc-neigh6"
    HNC_V6_MAX_ADDRS=1 sh "$HNC_DIR/bin/v6_sync.sh" sync &&
        grep -q 'match 00000008/ffffffff at 20' "$ingress" &&
        grep -q 'match 00000009/ffffffff at 20' "$ingress" &&
        ! grep -q 'match 00000007/ffffffff at 20' "$ingress" || rc=1
    : > "$HNC_DIR/tc-neigh6"
    sh "$HNC_DIR/bin/v6_sync.sh" sync && ! grep -q 'police ' "$ingress" || rc=1
    echo "2408:1::a dev wlan2 lladdr $mac REACHABLE" > "$HNC_DIR/tc-neigh6"
    if [ "$rc" = 8 ] && sh "$HNC_DIR/bin/v6_sync.sh" sync_macs "$mac" &&
        grep -q 'match 0000000a/ffffffff at 20' "$ingress"; then test_pass
    else test_fail "地址晚到、上限变化或纯 IPv6 重连未恢复 police"; fi
else test_fail "无源地址时未正确报告仅下行，rc=$rc"; fi
mock_teardown
