#!/system/bin/sh
. "$HNC_REPO_ROOT/test/fixtures/tc_env.sh"

police_env630() {
    tc_state_env
    tc_state_caps false police
    : > "$HNC_DIR/tc-wlan2.no-redirect"
    mac=aa:bb:cc:00:00:05
    other=aa:bb:cc:00:00:06
    live="$HNC_DIR/tc-neigh6"
    ingress="$HNC_DIR/tc-wlan2.ingress"
    marker="$HNC_DIR/run/tc_police_wlan2.5.5"
}

for fault in dual v6 split conflict; do
    test_start "无 IFB 上传：每个设备的所有来源及辅助 fw 共用一个令牌桶（$fault）"
    police_env630
    echo "2408:8000::55 dev wlan2 lladdr $mac REACHABLE
2408:8000::56 dev wlan2 lladdr $mac STALE" > "$live"
    src=192.168.43.5; count=5
    if [ "$fault" = v6 ]; then src=-; count=4; fi
    if [ "$fault" = split ]; then : > "$HNC_DIR/tc-wlan2.split-actions"; fi
    rc=0
    tc_state_run set_uplink_police wlan2 5 "$src" 1500kbit "$mac" || rc=$?
    if (case "$fault" in
        split) [ "$rc" != 0 ] ;;
        conflict)
            [ "$rc" = 0 ] || exit 1
            echo "filter protocol ipv6 pref 5305 u32 chain 0 fh 800::899 order 2048
  match 24088000/ffffffff at 8
  match 00000000/ffffffff at 12
  match 00000000/ffffffff at 16
  match 00000077/ffffffff at 20
 police 0x2c rate 1500kbit burst 64Kb mtu 64Kb action drop overhead 0b" >> "$ingress"
            cp "$ingress" "$ingress.saved" &&
                ! tc_state_run remove wlan2 5 > "$HNC_DIR/out" && cmp -s "$ingress" "$ingress.saved" ;;
        *) [ "$rc" = 0 ] && [ "$(grep -c 'police 0xa rate 1500kbit ' "$ingress")" = "$count" ] &&
              [ "$(grep -c 'police ' "$ingress")" = "$count" ] &&
              tc_state_run remove wlan2 5 > "$HNC_DIR/out" && ! grep -q 'police ' "$ingress" ;;
    esac); then test_pass
    else test_fail "同设备存在多个额度、错误确认或误删外部规则 rc=$rc"; fi
    mock_teardown
done

# 历史地址、其它设备和其它热点流量都不能成为本设备的上行选择器。
for fault in stale missing collision prefix other_port fake_name fresh; do
    test_start "无 IFB 上传：只使用本接口当前唯一归属的源地址（$fault）"
    police_env630
    echo '{"aa:bb:cc:00:00:05":{"ip":"192.168.43.5","online":true,"ipv6":"2408:8000::55"}}' > "$HNC_DIR/data/devices.json"
    echo "2408:8000::55 dev wlan2 lladdr $mac REACHABLE" > "$live"
    case "$fault" in
        stale) echo "2408:8000::55 dev wlan2 lladdr $other REACHABLE" > "$live" ;;
        missing) : > "$live" ;;
        collision) echo "2408:8000:0:0:0:0:0:55 dev wlan2 lladdr $other STALE" >> "$live" ;;
        prefix) echo "2408:8000::55 dev wlan2 lladdr ${mac}:06 REACHABLE" > "$live" ;;
        other_port) echo "2408:8000::55 dev wlan3 lladdr $mac REACHABLE" > "$live" ;;
        fake_name)
            echo '{"aa:bb:cc:00:00:06":{"ip":"192.168.43.6","name":"192.168.43.5","online":true},"aa:bb:cc:00:00:05":{"ip":"192.168.43.5","online":true}}' > "$HNC_DIR/data/devices.json"
            echo "2408:8000::55 dev wlan2 lladdr $other REACHABLE" > "$live"
            echo "2408:8000::56 dev wlan2 lladdr $mac REACHABLE" >> "$live" ;;
        fresh)
            echo "2408:8000::55 dev wlan2 lladdr $other FAILED" > "$live"
            echo "2408:8000::56 dev wlan2 lladdr $mac REACHABLE" >> "$live"
            echo "2408:8000:0:0:0:0:0:56 dev wlan2 lladdr $mac STALE" >> "$live"
            echo "fe90::1 dev wlan2 lladdr $mac REACHABLE" >> "$live" ;;
    esac
    rc=0
    if [ "$fault" = fake_name ]; then
        tc_state_run set_limit wlan2 5 10 2 192.168.43.5 > "$HNC_DIR/out" || rc=$?
    else
        HNC_CLIENT_MAC="$mac" tc_state_run set_limit wlan2 5 10 2 192.168.43.5 > "$HNC_DIR/out" || rc=$?
    fi
    if [ "$rc" = 0 ] && grep -qx LIMIT_APPLY_MODE=full_police "$HNC_DIR/out" &&
        grep -qx LIMIT_VERIFY=verified "$HNC_DIR/out" && grep -q 'match c0a82b05/ffffffff at 12' "$ingress" &&
        ! grep -q 'match ip6 src 2408:8000::55/128' "$MOCK_LOG" &&
        (case "$fault" in
            fresh|fake_name) [ "$(grep -c 'pref 5305 ' "$ingress")" = 1 ] && grep -q 'match 00000056/ffffffff at 20' "$ingress" ;;
            *) ! grep -q 'pref 5305 ' "$ingress" ;;
        esac); then test_pass
    else test_fail "错误使用历史地址或未核验真实双栈，rc=$rc"; fi
    mock_teardown
done

for fault in direct history; do
    test_start "无 IFB 上传：不能只靠失效的纯 IPv6 地址承诺成功（$fault）"
    police_env630
    echo '{"aa:bb:cc:00:00:05":{"online":true,"ipv6":"2408:8000::55"}}' > "$HNC_DIR/data/devices.json"
    echo "2408:8000::55 dev wlan2 lladdr $other REACHABLE" > "$live"
    rc=0
    if [ "$fault" = direct ]; then
        want=1
        tc_state_run set_uplink_police wlan2 5 2408:8000::55 2000kbit "$mac" || rc=$?
    else
        want=8
        HNC_CLIENT_MAC="$mac" tc_state_run set_limit wlan2 5 0 2 - > "$HNC_DIR/out" || rc=$?
    fi
    if [ "$rc" = "$want" ] && ! grep -Eq '^tc[|].* (del|change|add|replace) ' "$MOCK_LOG" &&
        [ ! -e "$marker" ] && grep -qx 3Mbit "$HNC_DIR/tc-wlan2.rate"; then test_pass
    else test_fail "旧地址已换主，仍添加上传规则或修改下行，rc=$rc"; fi
    mock_teardown
done

# 在首条 police 返回、最后一条下发及读回之间分别切换现场。
for fault in switch lock earlier late malformed adjacent equivalent; do
    test_start "无 IFB 上传：逐次固定代次、核对导流及实际单位（$fault）"
    police_env630
    : > "$live"
    echo "$fault" > "$HNC_DIR/fault"
    mv "$MOCK_BIN_DIR/tc" "$MOCK_BIN_DIR/tc.real"
    { echo "#!$HNC_TEST_SH"; cat <<'INJECT'
real=${0%/*}/tc.real
read -r fault < "$HNC_DIR/fault"
if [ ! -e "$HNC_DIR/fired" ]; then
    case "$fault:$1 $2 $4" in
        'switch:filter add wlan2'|'lock:filter add wlan2')
            "$real" "$@" || exit $?
            if [ "$fault" = switch ]; then
                echo 16 > "$HNC_SYS_NET/wlan2/ifindex"
                echo '305 ip u32' > "$HNC_DIR/run/tc_police_wlan2.16.5"
            else
                echo "$PPID replacement $(date +%s)" > "$HNC_DIR/run/tc_action.lock/owner"
            fi
            : > "$HNC_DIR/fired"
            exit 0 ;;
        'late:filter show wlan2'|'malformed:filter show wlan2'|'adjacent:filter show wlan2'|'equivalent:filter show wlan2')
            if [ -s "$HNC_DIR/tc-wlan2.ingress" ]; then
                case "$fault" in
                    late)
                        printf 'filter parent ffff: protocol all pref 2 matchall\n    action order 1: mirred (Egress Redirect to device ifb0) stolen\n' >> "$HNC_DIR/tc-wlan2.ingress" ;;
                    malformed) sed -i 's/rate 2000kbit/rate 2.0.0Mbit/g' "$HNC_DIR/tc-wlan2.ingress" ;;
                    adjacent) sed -i 's/rate 2000kbit/rate 1999992bit/g' "$HNC_DIR/tc-wlan2.ingress" ;;
                    equivalent) sed -i 's/rate 2000kbit/rate 2.00Mbit/g' "$HNC_DIR/tc-wlan2.ingress" ;;
                esac
                : > "$HNC_DIR/fired"
            fi ;;
    esac
fi
exec "$real" "$@"
INJECT
    } > "$MOCK_BIN_DIR/tc"
    chmod +x "$MOCK_BIN_DIR/tc"
    if [ "$fault" = earlier ]; then
        rm "$HNC_DIR/tc-wlan2.no-redirect"
        : > "$HNC_DIR/fired"
    fi
    rc=0
    tc_state_run set_uplink_police wlan2 5 192.168.43.5 2000kbit "$mac" || rc=$?
    if [ -f "$HNC_DIR/fired" ] && (case "$fault" in
        switch|lock)
            [ "$rc" = 14 ] && [ "$(grep -Ec '^tc[|]filter (add|del) ' "$MOCK_LOG")" = 1 ] &&
                { [ "$fault" = lock ] || grep -qx '305 ip u32' "$HNC_DIR/run/tc_police_wlan2.16.5"; } ;;
        earlier) [ "$rc" != 0 ] && ! grep -Eq '^tc[|]filter (add|del) ' "$MOCK_LOG" ;;
        late) [ "$rc" != 0 ] && grep -q 'mirred ' "$ingress" ;;
        equivalent) [ "$rc" = 0 ] && grep -qx '305 ip u32' "$marker" ;;
        *) [ "$rc" != 0 ] && ! grep -q 'police ' "$ingress" ;;
    esac); then test_pass
    else test_fail "未核对接口、命中路径或单位，rc=$rc"; fi
    mock_teardown
done

# 不支持 fw 的内核，两族已写入共享动作，第二个 tc 调用尚未返回。
test_start "无 IFB 上传：第二族落内核后中断，能按动作回收，不能误认其他动作"
police_env630
echo "2408:8000::55 dev wlan2 lladdr $mac REACHABLE" > "$live"
: > "$HNC_DIR/tc-wlan2.no-add-fw"
cutbase="$HNC_DIR/tc-wlan2.cut"
: > "$cutbase"
if tc_state_run set_uplink_police wlan2 5 192.168.43.5 1500kbit "$mac" &&
   [ "$(grep -c 'police 0xa ' "$cutbase.ingress")" = 2 ] &&
   cp "$cutbase.marker" "$marker" &&
   awk '/police 0xa / && ++n==2 {sub("police 0xa ", "police 0xb ")} {print}' "$cutbase.ingress" > "$ingress" &&
   grep -q 'police 0xb ' "$ingress" &&
   cp "$ingress" "$ingress.saved" &&
   ! tc_state_run remove wlan2 5 > "$HNC_DIR/out" && cmp -s "$ingress" "$ingress.saved" &&
   cp "$cutbase.ingress" "$ingress" &&
   tc_state_run remove wlan2 5 > "$HNC_DIR/out" && ! grep -q 'police ' "$ingress"; then test_pass
else test_fail "双栈写入中断后无法按本次令牌桶安全回收"; fi
mock_teardown

test_start "无 IFB 上传：首条源地址进内核即中止，仍按同一动作安全恢复"
police_env630
: > "$live"
cutbase="$HNC_DIR/tc-wlan2.cut-first"
: > "$cutbase"
if tc_state_run set_uplink_police wlan2 5 192.168.43.5 1500kbit "$mac" &&
   grep -q 'pref 305 u32' "$cutbase.ingress" &&
   { if [ -f "$cutbase.marker" ]; then cp "$cutbase.marker" "$marker"; else rm "$marker"; fi; } &&
   awk '/^filter / {primary=($0 ~ /pref 305 u32/)} primary && /police 0xa / {sub("police 0xa ", "police 0xb ")} {print}' "$cutbase.ingress" > "$ingress" &&
   grep -q 'police 0xb ' "$ingress" &&
   cp "$ingress" "$ingress.saved" &&
   ! tc_state_run remove wlan2 5 > "$HNC_DIR/out" && cmp -s "$ingress" "$ingress.saved" &&
   cp "$cutbase.ingress" "$ingress" &&
   tc_state_run remove wlan2 5 > "$HNC_DIR/out" && ! grep -q 'police ' "$ingress"; then test_pass
else test_fail "首条源地址中断时无法按本次动作回收"; fi
mock_teardown
