#!/system/bin/sh
. "$HNC_REPO_ROOT/test/fixtures/v6_env.sh"
mac=aa:bb:cc:dd:ee:05
test_start "上行 police：邻居读取失败不清旧双栈规则，恢复后可修改"
tc_state_env
echo "2408:8000::55 dev wlan2 lladdr aa:bb:cc:dd:ee:05 REACHABLE" > "$HNC_DIR/tc-neigh6"
touch "$HNC_DIR/tc-wlan2.no-redirect"
if tc_state_run set_uplink_police wlan2 5 192.168.43.55 2000kbit aa:bb:cc:dd:ee:05 &&
    grep -q 'pref 5305 ' "$HNC_DIR/tc-wlan2.ingress" &&
    cp "$HNC_DIR/tc-wlan2.ingress" "$HNC_DIR/before"; then
    touch "$HNC_DIR/tc-neigh-denied"
    : > "$MOCK_LOG"
    if tc_state_run set_uplink_police wlan2 5 192.168.43.55 3000kbit aa:bb:cc:dd:ee:05 ||
        ! cmp -s "$HNC_DIR/before" "$HNC_DIR/tc-wlan2.ingress" ||
        grep -Eq '^tc\|filter (del|add|change|replace) ' "$MOCK_LOG"; then
        test_fail "双栈地址未知时替换了旧策略或误报成功"
    else
        rm "$HNC_DIR/tc-neigh-denied"
        if tc_state_run set_uplink_police wlan2 5 192.168.43.55 3000kbit aa:bb:cc:dd:ee:05 &&
            grep -q 'pref 5305 ' "$HNC_DIR/tc-wlan2.ingress" &&
            grep -q 'rate 3000kbit' "$HNC_DIR/tc-wlan2.ingress"; then test_pass
        else test_fail "地址恢复后策略未更新"; fi
    fi
else test_fail "未建立双栈 police"; fi
mock_teardown

test_start "上行 police：不支持 -4/-6 时仅采纳完整通用表中的本机地址"
tc_state_env
touch "$HNC_DIR/tc-wlan2.no-redirect"
{
    printf '#!%s\n' "$HNC_TEST_SH"
    cat <<'LEGACY_IP'
case "$*" in
    -4*|-6*) echo '2408:8000::99 dev wlan2 lladdr aa:bb:cc:dd:ee:05 REACHABLE'; exit 2 ;;
    'neigh show dev wlan2')
        echo '192.168.43.56 dev wlan2 lladdr aa:bb:cc:dd:ee:06 REACHABLE'
        echo '192.168.43.55 dev wlan2 lladdr aa:bb:cc:dd:ee:05 REACHABLE'
        echo '2408:8000::56 dev wlan2 lladdr aa:bb:cc:dd:ee:06 REACHABLE'
        echo '2408:8000::55 dev wlan2 lladdr aa:bb:cc:dd:ee:05 REACHABLE' ;;
    *) exit 2 ;;
esac
LEGACY_IP
} > "$HNC_DIR/ip-legacy"
chmod 0755 "$HNC_DIR/ip-legacy"
if IP_BIN="$HNC_DIR/ip-legacy" tc_state_run set_uplink_police wlan2 5 192.168.43.55 2000kbit &&
    grep -q 'match ip6 src 2408:8000::55/128' "$MOCK_LOG" &&
    ! grep -Eq 'match ip6 src 2408:8000::(99|56)/128' "$MOCK_LOG"; then test_pass
else test_fail "通用邻居表降级时误采失败输出、其它设备地址或丢失本机地址"; fi
mock_teardown

v6_case_begin() {
    mock_setup
    v6_state_bind
    snap="$HNC_DIR/run/v6/$mac"
    fw="$HNC_DIR/tc-ip6tables"
    mock_set_stdout iptables "MARK all -- 0.0.0.0/0 0.0.0.0/0 MAC $mac MARK xset 0x00850000/0x00ff0000"
    echo "2408:1::5 dev wlan2 lladdr $mac REACHABLE" > "$HNC_DIR/tc-neigh6"
}
sync_v6() { HNC_V6_NOW=1100 sh "$HNC_DIR/bin/v6_sync.sh" "$@"; }
seed_v6_snap() {
    printf '#hnc_v6 iface=wlan2 mark=5 ing=0 ifindex=5 ifbindex=0\n2408:1::5 1000\n' > "$snap"
    cp "$snap" "$snap.before"
}

test_start "IPv6：空 hash 表头不能代替完整目的与源地址过滤器"
v6_case_begin
seed_v6_snap
echo 2Mbit > "$HNC_DIR/tc-ifb0.rate"
for dev in ifb0 wlan2; do
    echo 'filter protocol ipv6 pref 205 u32 chain 0 fh 800: ht divisor 1' > "$HNC_DIR/tc-$dev.filters"
done
if sync_v6 sync_one "$mac" && grep -q 'match 00000005/ffffffff at 36' "$HNC_DIR/tc-wlan2.filters" &&
    grep -q 'match 00000005/ffffffff at 20' "$HNC_DIR/tc-ifb0.filters" &&
    grep -q 'ing=1 ifindex=5 ifbindex=6' "$snap"; then test_pass
else test_fail "缺少一个方向的精确过滤器"; fi
mock_teardown

for reason in denied stale match fail_ifb foreign_device denied_mark denied_ip; do
    test_start "IPv6：$reason 保留旧快照并向调用方报告部分失败"
    v6_case_begin
    seed_v6_snap
    case "$reason" in
        denied) touch "$HNC_DIR/tc-wlan2.filter-unreadable" ;;
        stale) touch "$HNC_DIR/tc-wlan2.filter-ignore" ;;
        match) touch "$HNC_DIR/tc-wlan2.wrong-offset" ;;
        fail_ifb) echo 2Mbit > "$HNC_DIR/tc-ifb0.rate"; touch "$HNC_DIR/tc-ifb0.no-add-ipv6" ;;
        foreign_device) rm -f "$HNC_DIR/run/tc_class_owned_wlan2.5.5" "$HNC_DIR/run/tc_root_owned_wlan2" ;;
        denied_mark) mock_set_exit iptables 2 ;;
        denied_ip) touch "$HNC_DIR/tc-neigh-denied" ;;
    esac
    if ! sync_v6 sync_one "$mac" && cmp -s "$snap" "$snap.before" &&
       ! grep -q 'filter del dev .* parent 1: prio 205 protocol ipv6' "$MOCK_LOG"; then test_pass
    else test_fail "过滤器或快照被错误更新"; fi
    mock_teardown
done

test_start "IPv6：清除只撤本设备地址，不误伤相同优先级外部规则"
v6_case_begin
seed_v6_snap
v6_state_filter wlan2 805 5
printf 'filter protocol ipv6 pref 205 u32 chain 0 fh 800::909 flowid 1:9\n  match 99999999/ffffffff at 8\n' >> "$HNC_DIR/tc-wlan2.filters"
if sync_v6 clear "$mac" && ! grep -q '800::805' "$HNC_DIR/tc-wlan2.filters" &&
   grep -q '800::909' "$HNC_DIR/tc-wlan2.filters" && [ ! -f "$snap" ] &&
   grep -q 'pref 205 handle 800::805 u32' "$MOCK_LOG"; then test_pass
else test_fail "优先级被整组删除或未清理已知句柄"; fi
mock_teardown

test_start "IPv6：清除失败保留快照，恢复后补清"
v6_case_begin
seed_v6_snap
v6_state_filter wlan2 805 5
touch "$HNC_DIR/tc-wlan2.filter-ignore"
if ! sync_v6 clear "$mac" && cmp -s "$snap" "$snap.before" &&
    rm -f "$HNC_DIR/tc-wlan2.filter-ignore" && sync_v6 clear "$mac" &&
    [ ! -f "$snap" ] && [ ! -s "$HNC_DIR/tc-wlan2.filters" ]; then test_pass
else test_fail "旧规则仍在却丢失重试状态"; fi
mock_teardown

for reason in new_index new_device; do
    test_start "IPv6：$reason 不删除换代接口或已复用 mark 的规则"
    v6_case_begin
    seed_v6_snap
    v6_state_filter wlan2 805 5
    case "$reason" in
        new_index) echo 10 > "$HNC_SYS_NET/wlan2/ifindex" ;;
        new_device) mock_set_stdout iptables 'MARK all -- 0.0.0.0/0 0.0.0.0/0 MAC aa:bb:cc:dd:ee:06 MARK xset 0x850000/0xff0000' ;;
    esac
    if sync_v6 clear "$mac" && [ ! -f "$snap" ] && grep -q '800::805' "$HNC_DIR/tc-wlan2.filters" &&
        ! grep -q 'filter del' "$MOCK_LOG"; then test_pass
    else test_fail "删除了新持有者的资源"; fi
    mock_teardown
done

test_start "IPv6：部分上行失败后重试，不重复留下下行对象"
v6_case_begin
echo 2Mbit > "$HNC_DIR/tc-ifb0.rate"
touch "$HNC_DIR/tc-ifb0.no-add-ipv6"
if ! sync_v6 sync && [ ! -f "$snap" ] &&
    rm -f "$HNC_DIR/tc-ifb0.no-add-ipv6" && sync_v6 sync &&
    [ "$(grep -c 'flowid 1:5' "$HNC_DIR/tc-wlan2.filters")" = 1 ] &&
    [ "$(grep -c 'flowid 1:5' "$HNC_DIR/tc-ifb0.filters")" = 1 ]; then test_pass
else test_fail "全量同步吞错、仓促提交或重复添加"; fi
mock_teardown

test_start "IPv6：同地址转给另一台后不在宽限期内继续归属旧设备"
v6_case_begin
seed_v6_snap
v6_state_filter wlan2 805 5
echo '2408:1::5 dev wlan2 lladdr aa:bb:cc:dd:ee:06 REACHABLE' > "$HNC_DIR/tc-neigh6"
if sync_v6 sync_macs "$mac" && ! grep -q '800::805' "$HNC_DIR/tc-wlan2.filters" &&
    ! grep -q '2408:1::5' "$snap"; then test_pass
else test_fail "其他设备继续命中旧设备限速"; fi
mock_teardown

test_start "IPv6：同前缀错误掩码的外部 MARK 不算命中，也不删除"
v6_case_begin
echo '-A HNC_MARK -d 2408:1::5/128 -j MARK --set-xmark 0x850000/0xffffffff' > "$fw"
if sync_v6 sync_one "$mac" && grep -q '0x00850000/0x00ff0000' "$fw" &&
    sync_v6 clear "$mac" && ! grep -q '0x00850000/0x00ff0000' "$fw" &&
    grep -q '0x850000/0xffffffff' "$fw"; then test_pass
else test_fail "MARK 签名判断错误"; fi
mock_teardown

for reason in deny ignore reject; do
    test_start "IPv6：辅助 MARK $reason 时保留快照并上报"
    v6_case_begin
    seed_v6_snap
    touch "$fw" "$fw.$reason"
    if [ "$reason" = reject ]; then
        echo '-A HNC_MARK -d 2408:1::7/128 -j MARK --set-xmark 0x00850000/0x00ff0000' > "$fw"
    fi
    if ! sync_v6 sync_macs "$mac" && cmp -s "$snap" "$snap.before"; then test_pass
    else test_fail "未读回即宣称 MARK 同步完成"; fi
    mock_teardown
done

test_start "IPv6：纯 IPv6 设备的 IFB 上行须按当前邻居核验，不能仅靠 fw"
v6_case_begin
unset HNC_SKIP_INNER_V6_SYNC
if HNC_CLIENT_MAC="$mac" tc_state_run set_limit wlan2 5 10 2 - > "$HNC_DIR/out" &&
    grep -qx LIMIT_VERIFY=verified "$HNC_DIR/out" &&
    grep -q 'match 00000005/ffffffff at 20' "$HNC_DIR/tc-ifb0.filters" &&
    grep -q 'match 00000005/ffffffff at 36' "$HNC_DIR/tc-wlan2.filters" &&
    grep -q 'ing=1 ifindex=5 ifbindex=6' "$snap"; then test_pass
else test_fail "纯 IPv6 双向验证失败"; fi
mock_teardown

test_start "IPv6：邻居丢失，仅有宽限快照不能宣称新设置上行成功"
v6_case_begin
unset HNC_SKIP_INNER_V6_SYNC
seed_v6_snap
: > "$HNC_DIR/tc-neigh6"
rc=0
HNC_CLIENT_MAC="$mac" tc_state_run set_limit wlan2 5 0 2 - > "$HNC_DIR/out" || rc=$?
if [ "$rc" = 8 ] && ! grep -q LIMIT_VERIFY=verified "$HNC_DIR/out" &&
    grep -qx 3Mbit "$HNC_DIR/tc-wlan2.rate"; then test_pass
else test_fail "上传仅宽限快照仍然成功或误清下行"; fi
mock_teardown
