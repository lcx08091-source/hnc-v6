#!/system/bin/sh
# 测试实际的 apply_device_rule/iptables_manager/hnc_json，外部命令只使用临时镜像。
. "$HNC_REPO_ROOT/test/helpers/iptables_mock.sh"
bl_seed() {
    test_start "$1"
    blbefore=$((TEST_PASS+TEST_FAIL))
    mock_setup
    export HNC_DIR="$HNC_TEST_DIR"
    install_iptables_mock "$MOCK_BIN_DIR"
    bl4="$HNC_DIR/run/iptables.filter"
    bl6="$HNC_DIR/run/ip6tables.filter"
    blmac=aa:bb:cc:dd:ee:05
    blother=aa:bb:cc:dd:ee:06
    blrules="$HNC_DIR/data/rules.json"
    bldevs="$HNC_DIR/data/devices.json"
    blfault="$HNC_DIR/ipt.fault"
    mkdir -p "$HNC_DIR/net/wlan2"
    echo 27 > "$HNC_DIR/net/wlan2/ifindex"
    echo 12:34:56:78:9a:bc > "$HNC_DIR/net/wlan2/address"
    echo ACTIVE:wlan2 > "$HNC_DIR/run/hnc_state"
    printf '{"devices":{},"blacklist":[]}\n' > "$blrules"
    printf '{"%s":{"iface":"wlan2","ip":"192.0.2.5","online":true}}\n' "$blmac" > "$bldevs"
    for db in "$bl4" "$bl6"; do
        printf '%s\n' '-P FORWARD ACCEPT' '-N HNC_CTRL' '-A FORWARD -j HNC_CTRL' \
            "-A HNC_CTRL -m mac --mac-source $blother -j DROP" > "$db"
    done
}
bl_done() {
    if [ "$((TEST_PASS+TEST_FAIL))" = "$blbefore" ]; then
        test_fail "rc=$blrc out=$blout. See $(cat "$blrules") $(tail -5 "$HNC_DIR/err")"
    fi
    mock_teardown
}
bl_call() {
    blrc=0
    blout=$(HNC="$HNC_DIR" HNC_TEST_MODE=1 HNC_SYS_NET="$HNC_DIR/net" \
        sh "$HNC_DIR/bin/apply_device_rule.sh" "$1" "${2:-$blmac}" 2>> "$HNC_DIR/err") || blrc=$?
}
bl_has() {
    grep -qF -- "$2" "$1"
}
bl_saved() {
    HNC="$HNC_DIR" sh "$HNC_DIR/bin/json_set.sh" top_get blacklist | grep -qF -- "$blmac"
}

bl_seed "封禁与解封：回执要求已挂接的双栈完整过滤、落盘目标和地址一致，保留其他设备"
bl_call bl_add AA:BB:CC:DD:EE:05
first=$blout
bad=0
[ "$blrc" = 0 ] && bl_saved && [ "$(sh "$HNC_DIR/bin/hnc_json" get-device "$blrules" "$blmac" blocked_ip)" = '"192.0.2.5"' ] &&
    bl_has "$bl4" "-A HNC_CTRL -d 192.0.2.5 -j DROP" &&
    bl_has "$bl6" "-A HNC_CTRL -m mac --mac-source $blmac -j DROP" || bad=1
bl_call bl_del
assert_eq 0 "$bad" && assert_eq 'BLOCKLIST=applied action=bl_add v6=1' "$first" &&
assert_eq 0 "$blrc" && assert_eq 'BLOCKLIST=applied action=bl_del v6=1' "$blout" &&
! bl_saved && ! bl_has "$blrules" '192.0.2.5' &&
! bl_has "$bl4" "$blmac" && ! bl_has "$bl6" "$blmac" &&
bl_has "$bl4" "$blother" && bl_has "$bl6" "$blother" && test_pass
bl_done

for fault in denied empty fake stale_mac; do
    bl_seed "封禁：$fault 未验证时不能写入成功状态"
    case "$fault" in
        denied) echo "deny ip6tables filter -S" > "$blfault" ;;
        empty) echo "drop ip6tables filter -S" > "$blfault" ;;
        fake) echo "drop iptables filter -C HNC_CTRL" > "$blfault" ;;
        stale_mac) echo "exit 0" > "$HNC_DIR/bin/iptables_manager.sh" ;;
    esac
    bl_call bl_add
    assert_ne 0 "$blrc" && ! bl_saved &&
    assert_not_contains "$blout" "BLOCKLIST=applied" && test_pass
    bl_done
done

for fault in link foreign; do
    bl_seed "封禁：$fault 错误入口不能被误认为本机双栈已挂接，写前拒绝"
    case "$fault" in
        link) sed -i '/^-A FORWARD -j HNC_CTRL$/d' "$bl6" ;;
        foreign) echo '-A FORWARD -i other0 -j HNC_CTRL' >> "$bl6" ;;
    esac
    cp "$bl6" "$bl6.prev"; cp "$bl4" "$bl4.prev"
    bl_call bl_add
    assert_ne 0 "$blrc" && ! bl_saved &&
    cmp -s "$bl4" "$bl4.prev" && cmp -s "$bl6" "$bl6.prev" && test_pass
    bl_done
done

bl_seed "解封：删除 v6 假成功，旧意图和原 IPv4 防护不得消失，重试可撤销"
bl_call bl_add
echo "drop ip6tables filter -D HNC_CTRL -m mac" > "$blfault"
bl_call bl_del
bad=0
[ "$blrc" != 0 ] && bl_saved && bl_has "$blrules" '192.0.2.5' &&
    bl_has "$bl4" "-A HNC_CTRL -m mac --mac-source $blmac -j DROP" || bad=1
rm "$blfault"
bl_call bl_del
assert_eq 0 "$bad" && assert_eq 0 "$blrc" &&
! bl_saved && ! bl_has "$bl4" "$blmac" && ! bl_has "$bl6" "$blmac" && test_pass
bl_done

bl_seed "解封：历史 IP 与 blocked_ip 不是现存下行 DROP 的所有权凭据"
printf '{"devices":{"%s":{"ip":"192.0.2.99","blocked_ip":"192.0.2.9"}},"blacklist":["%s"]}\n' "$blmac" "$blmac" > "$blrules"
printf '{"%s":{"ip":"192.0.2.9","online":true}}\n' "$blother" > "$bldevs"
printf '%s\n' '-A HNC_CTRL -d 192.0.2.9 -j DROP' '-A HNC_CTRL -d 192.0.2.99 -j DROP' \
    "-A HNC_CTRL -m mac --mac-source $blmac -j DROP" >> "$bl4"
sed -i "/$blother/d" "$bl4" "$bl6"
bl_call bl_del
assert_eq 0 "$blrc" && ! bl_saved &&
bl_has "$bl4" '-A HNC_CTRL -d 192.0.2.9 -j DROP' &&
bl_has "$bl4" '-A HNC_CTRL -d 192.0.2.99 -j DROP' &&
! bl_has "$bl4" "$blmac" && test_pass
bl_done

bl_seed "解封：原生 UDP 443、MAC 和已核实的 IPv6 回程项必须释放，其他端口及设备保留"
bl_call bl_add
export MOCK_STDOUT_ip="2001:db8::5 dev wlan2 lladdr $blmac REACHABLE
2001:db8::6 dev wlan2 lladdr $blother STALE"
for db in "$bl4" "$bl6"; do
    echo "-A HNC_CTRL -m mac --mac-source $blmac -p udp --dport 443 -j DROP" >> "$db"
    echo "-A HNC_CTRL -m mac --mac-source $blother -p udp --dport 444 -j DROP" >> "$db"
done
printf '%s\n' '-A HNC_CTRL -d 2001:db8::5/128 -j DROP' '-A HNC_CTRL -d 2001:db8::6/128 -j DROP' >> "$bl6"
bl_call bl_del
assert_eq 0 "$blrc" && ! bl_saved &&
! bl_has "$bl4" "$blmac" && ! bl_has "$bl6" "$blmac" &&
! bl_has "$bl6" '2001:db8::5' && bl_has "$bl6" '2001:db8::6' &&
bl_has "$bl4" '444 -j DROP' && bl_has "$bl6" '444 -j DROP' && test_pass
bl_done

bl_seed "封禁：过期或冲突时按 MAC 防护，旧 IP 不进入 DROP 或 blocked_ip"
echo '{"devices":{"aa:bb:cc:dd:ee:05":{"blocked_ip":"192.0.2.9"}},"blacklist":[]}' > "$blrules"
touch -t 202001010000 "$bldevs"
bl_call bl_add
assert_eq 0 "$blrc" && bl_saved &&
! bl_has "$blrules" '192.0.2.' && ! bl_has "$bl4" '192.0.2.' &&
bl_has "$bl4" "-m mac --mac-source $blmac -j DROP" && test_pass
bl_done

bl_seed "封禁：明确不支持 IPv6 filter 时仅核验 v4 并如实报告"
echo 'absent ip6tables filter' > "$blfault"
bl_call bl_add
assert_eq 0 "$blrc" && assert_eq "BLOCKLIST=applied action=bl_add v6=0" "$blout" &&
bl_saved && bl_has "$bl4" "-m mac --mac-source $blmac -j DROP" && test_pass
bl_done

bl_seed "封禁：配置写入声称成功但未落盘时恢复原规则，不能返回成功"
mv "$HNC_DIR/bin/json_set.sh" "$HNC_DIR/bin/json_set.real"
cat > "$HNC_DIR/bin/json_set.sh" <<'FIXTURE'
case "$1" in bl_add) exit 0 ;; esac
exec sh "$HNC_DIR/bin/json_set.real" "$@"
FIXTURE
bl_call bl_add
assert_ne 0 "$blrc" && ! bl_saved && ! bl_has "$bl4" "$blmac" &&
! bl_has "$bl6" "$blmac" && ! bl_has "$blrules" '192.0.2.5' &&
bl_has "$bl4" "$blother" && test_pass
bl_done

bl_seed "封禁安全边界：保护全零、广播、模拟与本机接口地址，不改变内核或配置"
bad=0
for mac in 00:00:00:00:00:00 ff:ff:ff:ff:ff:ff 02:5e:00:01:02:03 12:34:56:78:9a:bc; do
    bl_call bl_add "$mac"; [ "$blrc" != 0 ] || bad=1
done
assert_eq 0 "$bad" && assert_eq 0 "$(grep -Ec ' -[NIFADX] ' "$MOCK_LOG")" &&
assert_contains "$(cat "$blrules")" '"blacklist":[]' && test_pass
bl_done

bl_seed "解封：相同 MAC 的非 HNC 协议、网段、带条件的目标均不动"
bl_call bl_add
for db in "$bl4" "$bl6"; do
    echo "-A HNC_CTRL -m mac --mac-source $blmac -p udp --dport 444 -j DROP" >> "$db"
done
echo '-A HNC_CTRL -d 192.0.2.5 -p udp -j DROP' >> "$bl4"
echo '-A HNC_CTRL -d 192.0.2.0/24 -j DROP' >> "$bl4"
bl_call bl_del
assert_eq 0 "$blrc" && bl_has "$bl4" '444 -j DROP' && bl_has "$bl6" '444 -j DROP' &&
bl_has "$bl4" '192.0.2.0/24' && bl_has "$bl4" '192.0.2.5 -p udp' && test_pass
bl_done

bl_seed "封禁：重复调用核实状态但不重复写规则，不消费缓存中的旧 IP"
bl_call bl_add
: > "$MOCK_LOG"
bl_call bl_add
assert_eq 0 "$blrc" && assert_eq 0 "$(grep -Ec ' -[NIFADX] ' "$MOCK_LOG")" &&
bl_has "$MOCK_LOG" 'filter -S' && bl_saved && test_pass
bl_done

bl_seed "封禁：本轮热点接口换代须撤回本轮写入"
mv "$HNC_DIR/bin/iptables_manager.sh" "$HNC_DIR/bin/iptables_manager.real"
cat > "$HNC_DIR/bin/iptables_manager.sh" <<'FIXTURE'
sh "$HNC_DIR/bin/iptables_manager.real" "$@" || exit $?
[ "$1" != blacklist_add ] || echo 28 > "$HNC_DIR/net/wlan2/ifindex"
FIXTURE
bl_call bl_add
assert_eq 14 "$blrc" && assert_contains "$blout" "rollback_verified=1" &&
! bl_saved && ! bl_has "$bl4" "$blmac" && ! bl_has "$bl6" "$blmac" && test_pass
bl_done

bl_seed "解封：名单落盘后清除 blocked_ip 失败，双栈与原记录都补回"
bl_call bl_add
mv "$HNC_DIR/bin/json_set.sh" "$HNC_DIR/bin/json_set.real"
cat > "$HNC_DIR/bin/json_set.sh" <<'FIXTURE'
if [ "$1:$3:$4" = "device:blocked_ip:" ]; then exit 1; fi
exec sh "$HNC_DIR/bin/json_set.real" "$@"
FIXTURE
bl_call bl_del
assert_eq 14 "$blrc" && assert_contains "$blout" "rollback_verified=1" &&
bl_saved && bl_has "$bl4" "$blmac" && bl_has "$bl6" "$blmac" &&
bl_has "$blrules" "192.0.2.5" && test_pass
bl_done

bl_seed "封禁：本机地址与网关地址不得进入 DROP"
bad=0
for mock_ip in '3: wlan2 inet 192.0.2.5/24 scope global' 'default via 192.0.2.5 dev wlan2'; do
    export MOCK_STDOUT_ip="$mock_ip"
    bl_call bl_add
    [ "$blrc" = 14 ] || bad=1
done
assert_eq 0 "$bad" && ! bl_saved && ! bl_has "$bl4" "$blmac" && test_pass
bl_done

bl_seed "中断校正：封禁只写入双栈时按空名单移除目标规则，重复核验不再写"
cp "$blrules" "$blrules.before"
bl_call bl_add
bad=0
[ "$blrc" = 0 ] && bl_has "$bl4" "$blmac" && bl_has "$bl6" "$blmac" || bad=1
cp "$blrules.before" "$blrules"
bl_call bl_reconcile AA:BB:CC:DD:EE:05
[ "$blrc" = 0 ] && [ "$blout" = 'BLOCKLIST=applied action=bl_del v6=1' ] &&
    ! bl_has "$bl4" "$blmac" && ! bl_has "$bl6" "$blmac" && ! bl_has "$bl4" '192.0.2.5' || bad=1
: > "$MOCK_LOG"
bl_call bl_reconcile
assert_eq 0 "$bad" && assert_eq 0 "$blrc" && assert_eq 'BLOCKLIST=applied action=bl_del v6=1' "$blout" &&
assert_eq 0 "$(grep -Ec ' -[NIFADX] ' "$MOCK_LOG")" && bl_has "$MOCK_LOG" 'filter -S' &&
cmp -s "$blrules.before" "$blrules" && bl_has "$bl4" "$blother" && bl_has "$bl6" "$blother" && test_pass
bl_done

bl_seed "中断校正：以已经落盘的名单补回双栈及地址，保留其他设备，重复校正幂等"
printf '{"devices":{"%s":{"name":"keep"}},"blacklist":["%s","%s"]}\n' "$blother" "$blmac" "$blother" > "$blrules"
bl_call bl_reconcile
bad=0
[ "$blrc" = 0 ] && [ "$blout" = 'BLOCKLIST=applied action=bl_add v6=1' ] &&
    bl_has "$bl4" "$blmac" && bl_has "$bl6" "$blmac" && bl_has "$bl4" '-d 192.0.2.5 -j DROP' &&
    [ "$(sh "$HNC_DIR/bin/hnc_json" get-device "$blrules" "$blmac" blocked_ip)" = '"192.0.2.5"' ] || bad=1
: > "$MOCK_LOG"
bl_call bl_reconcile
assert_eq 0 "$bad" && assert_eq 0 "$blrc" && assert_eq 'BLOCKLIST=applied action=bl_add v6=1' "$blout" &&
assert_eq 0 "$(grep -Ec ' -[NIFADX] ' "$MOCK_LOG")" && bl_has "$MOCK_LOG" 'filter -S' &&
bl_has "$blrules" '"keep"' && bl_has "$blrules" "\"$blmac\",\"$blother\"" &&
bl_has "$bl4" "$blother" && bl_has "$bl6" "$blother" && test_pass
bl_done

bl_seed "中断校正：解封后清理旧 blocked_ip，保留换主后仍被封禁的地址"
bl_call bl_add
first=$blrc
printf '{"devices":{"%s":{"blocked_ip":"192.0.2.5"}},"blacklist":["%s"]}\n' "$blmac" "$blother" > "$blrules"
printf '{"%s":{"iface":"wlan2","ip":"192.0.2.5","online":true}}\n' "$blother" > "$bldevs"
bl_call bl_reconcile
assert_eq 0 "$first" && assert_eq 0 "$blrc" && assert_eq 'BLOCKLIST=applied action=bl_del v6=1' "$blout" &&
! bl_has "$blrules" '192.0.2.5' && bl_has "$blrules" "$blother" &&
! bl_has "$bl4" "$blmac" && ! bl_has "$bl6" "$blmac" &&
bl_has "$bl4" '-d 192.0.2.5 -j DROP' && bl_has "$bl4" "$blother" && bl_has "$bl6" "$blother" && test_pass
bl_done

for fault in missing invalid duplicate protected denied; do
    bl_seed "中断校正：$fault 无可信名单、目标或双栈读数时拒绝写入"
    printf '{"devices":{},"blacklist":["%s"]}\n' "$blmac" > "$blrules"
    case "$fault" in
        missing) echo '{"devices":{}}' > "$blrules" ;;
        invalid) echo '{"devices":{},"blacklist":["aa"]}' > "$blrules" ;;
        duplicate) printf '{"devices":{},"blacklist":["%s","%s"]}\n' "$blmac" "$blmac" > "$blrules" ;;
        protected) export MOCK_STDOUT_ip='default via 192.0.2.5 dev wlan2' ;;
        denied) echo "deny ip6tables filter -S" > "$blfault" ;;
    esac
    cp "$blrules" "$blrules.before"; cp "$bl4" "$bl4.prev"; cp "$bl6" "$bl6.prev"
    bl_call bl_reconcile
    assert_ne 0 "$blrc" && assert_not_contains "$blout" "BLOCKLIST=applied" &&
    cmp -s "$blrules.before" "$blrules" && cmp -s "$bl4.prev" "$bl4" && cmp -s "$bl6.prev" "$bl6" && test_pass
    bl_done
done

for fault in reassigned newer_intent lost_write; do
    bl_seed "中断校正：$fault 写后核验失败不得覆盖新设置或返回成功"
    printf '{"devices":{},"blacklist":["%s"]}\n' "$blmac" > "$blrules"
    cp "$blrules" "$blrules.expected"
    case "$fault" in
        lost_write) echo 'exit 0' > "$HNC_DIR/bin/json_set.sh" ;;
        reassigned|newer_intent)
            mv "$HNC_DIR/bin/iptables_manager.sh" "$HNC_DIR/bin/iptables_manager.real"
            echo 'sh "$HNC_DIR/bin/iptables_manager.real" "$@" || exit $?' > "$HNC_DIR/bin/iptables_manager.sh"
            if [ "$fault" = reassigned ]; then
                echo 'echo 28 > "$HNC_DIR/net/wlan2/ifindex"' >> "$HNC_DIR/bin/iptables_manager.sh"
            else
                printf '{"devices":{},"blacklist":["%s"]}\n' "$blother" > "$blrules.expected"
                echo 'cp "$HNC_DIR/data/rules.json.expected" "$HNC_DIR/data/rules.json"' >> "$HNC_DIR/bin/iptables_manager.sh"
            fi ;;
    esac
    bl_call bl_reconcile
    assert_ne 0 "$blrc" && assert_not_contains "$blout" "BLOCKLIST=applied" &&
    cmp -s "$blrules.expected" "$blrules" && bl_has "$bl4" "$blother" && bl_has "$bl6" "$blother" && test_pass
    bl_done
done
