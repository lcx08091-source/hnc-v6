#!/system/bin/sh
. "$HNC_REPO_ROOT/test/fixtures/shaper_env.sh"

for field in enabled down up; do
    test_start "总控恢复读 $field 失败时保留两向与待办，随后一次重试恢复"
    shaper_test_env
    export HNC_JSON="$HNC_DIR/reader" READ_FAULT="global_shaper_$field"
    cat > "$HNC_JSON" <<'READER'
if [ "$1" = get-top ] && [ "$3" = "$READ_FAULT" ] && [ ! -e "$HNC_DIR/fault" ]; then
    echo "$3" > "$HNC_DIR/fault"
    exit 75
fi
exec sh "$HNC_DIR/bin/hnc_json" "$@"
READER
    echo '{"global_shaper_enabled":true,"global_shaper_down":"17mbit","global_shaper_up":"3mbit","devices":{}}' > "$HNC_DIR/data/rules.json"
    echo '{}' > "$HNC_DIR/data/devices.json"
    echo ACTIVE:wlan2 > "$HNC_DIR/run/hnc_state"
    touch "$HNC_DIR/run/tc_restore_pending"
    out=$(tc_state_run restore wlan2); failed=$?
    existing="$(cat "$HNC_DIR/tc-wlan2.main")/$(cat "$HNC_DIR/tc-ifb0.main")"
    pending=0; [ ! -e "$HNC_DIR/run/tc_restore_pending" ] || pending=1
    changes=$(grep -Ec '^tc\|(class|filter|qdisc) (add|replace|change|del)' "$MOCK_LOG")
    again=$(tc_state_run restore wlan2); rc=$?
    unset HNC_JSON READ_FAULT
    assert_ne 0 "$failed" "读失败不得签发成功" &&
    assert_eq 0 "$(printf '%s\n' "$out" | grep -c RESTORE_VERIFY=verified)" "不得标为已核验" &&
    assert_eq '100Mbit/50Mbit' "$existing" "维持旧目标" &&
    assert_eq 0 "$changes" "失败前不得写入" &&
    assert_eq 1 "$pending" "应保留重试" &&
    assert_eq 0 "$rc" "应可重试" &&
    assert_contains "$again" RESTORE_VERIFY=verified "应完成核验" &&
    assert_eq 0 "$([ -e "$HNC_DIR/run/tc_restore_pending" ] && echo 1 || echo 0)" "应解除重试" &&
    assert_eq '17mbit/3mbit' "$(cat "$HNC_DIR/tc-wlan2.main")/$(cat "$HNC_DIR/tc-ifb0.main")" "恢复完整目标" && test_pass
    mock_teardown
done

test_start "恢复按同一快照读取总控和设备，允许未设置的方向"
shaper_test_env
echo '{"global_shaper_enabled":true,"global_shaper_down":"17mbit","devices":{}}' > "$HNC_DIR/data/rules.json"
echo '{}' > "$HNC_DIR/data/devices.json"
echo ACTIVE:wlan2 > "$HNC_DIR/run/hnc_state"
export HNC_JSON="$HNC_DIR/reader"
cat > "$HNC_JSON" <<'READER'
if [ "$1:$3" = get-top:global_shaper_enabled ]; then
    echo '{"global_shaper_enabled":true,"global_shaper_up":"5mbit","devices":{}}' > "$HNC_DIR/data/rules.json"
fi
exec sh "$HNC_DIR/bin/hnc_json" "$@"
READER
out=$(tc_state_run restore wlan2); rc=$?
unset HNC_JSON
assert_eq 0 "$rc" "合法缺键" &&
assert_eq '17mbit/1000mbit' "$(cat "$HNC_DIR/tc-wlan2.main")/$(cat "$HNC_DIR/tc-ifb0.main")" "不能混入新快照" && test_pass
mock_teardown

for phase in setup tune; do
    for external in wlan2 ifb0; do
        test_start "单向 $phase 跳过未参与的外部根 $external"
        shaper_test_env
        if [ "$external" = wlan2 ]; then
            rm "$HNC_DIR/run/tc_root_owned_wlan2" "$HNC_DIR/run/tc_ifindex_wlan2" "$HNC_DIR/run/tc_class_owned_wlan2.5.5"
            dn=0; up=3mbit; want='100Mbit/3mbit'
        else
            rm "$HNC_DIR/run/tc_ifb_root_ifb0" "$HNC_DIR/run/tc_class_owned_ifb0.6.5" "$HNC_DIR/run/tc_mirred_wlan2.5"
            touch "$HNC_DIR/tc-wlan2.no-redirect"
            dn=17mbit; up=0; want='17mbit/50Mbit'
        fi
        if [ "$phase" = setup ]; then
            tc_state_run global_shaper wlan2 on "$dn" "$up"; rc=$?
        else
            tc_state_run global_shaper_tune wlan2 "$dn" "$up"; rc=$?
        fi
        assert_eq 0 "$rc" "不应因无关方向退出" &&
        assert_eq "$want" "$(cat "$HNC_DIR/tc-wlan2.main")/$(cat "$HNC_DIR/tc-ifb0.main")" "外部根保持" &&
        assert_eq 0 "$(grep -Ec "^tc\\|(class|filter|qdisc) (add|replace|change|del) dev $external " "$MOCK_LOG")" "外部根零写入" && test_pass
        mock_teardown
    done
done

test_start "双向退单向必须验证上次已参与的同代 IFB 归属"
shaper_test_env
tc_state_run global_shaper wlan2 on 17mbit 3mbit; first=$?
rm "$HNC_DIR/run/tc_ifb_root_ifb0"
: > "$MOCK_LOG"
tc_state_run global_shaper_tune wlan2 10mbit 0; rc=$?
assert_eq 0 "$first" "双向设置" &&
assert_ne 0 "$rc" "不得略过待撤销方向" &&
assert_eq 0 "$(grep -Ec '^tc\|(class|filter|qdisc) (add|replace|change|del)' "$MOCK_LOG")" "预检不通过时维持两侧" && test_pass
mock_teardown

for v in 63kbit 64kbit 9999999kbit 10000000kbit 10000001kbit 10485759kbit 10485760kbit 10485761kbit 1mbit 10000mbit 10001mbit 10485mbit 10486mbit; do
    test_start "总控统一 kbit/s 范围 $v"
    shaper_test_env
    tc_state_run global_shaper_tune wlan2 "$v" 0; rc=$?
    case "$v" in
        63kbit|10485761kbit|10486mbit) want=1; rate=100Mbit ;;
        *) want=0; rate=$v ;;
    esac
    assert_eq "$want" "$rc" "校验范围" &&
    assert_eq "$rate" "$(cat "$HNC_DIR/tc-wlan2.main")" "下行根速率" && test_pass
    mock_teardown
done

shaper_redirect_dump() {
    case "$1" in
        all-u32)
            echo 'filter protocol all pref 2 u32 chain 0'
            echo ' match 00000000/00000000 at 0'
            echo ' action order 1: mirred (Egress Redirect to device ifb0) stolen'
            return ;;
        arp|pref1)
            if [ "$1" = arp ]; then echo 'filter protocol arp pref 2 matchall chain 0'
            else echo 'filter protocol all pref 1 matchall chain 0'; fi
            echo ' action order 1: mirred (Egress Redirect to device ifb0) stolen'
            return ;;
    esac
    for pair in 'ip 2' 'ipv6 3'; do
        proto=${pair% *}
        [ "$proto" != ipv6 ] || [ "$1" != missing6 ] || continue
        if [ "$1" = dual-matchall ]; then
            printf 'filter protocol %s pref %s matchall chain 0 handle 0x1\n' "$proto" "${pair#* }"
            echo ' action order 1: mirred (Egress Redirect to device ifb0) stolen'
            continue
        fi
        printf 'filter protocol %s pref %s u32 chain 0 fh 800::800 order 2048 key ht 800 bkt 0 terminal flowid not_in_hw\n' "$proto" "${pair#* }"
        case "$proto-$1" in
            ip-source4) echo ' match c0a82b05/ffffffff at 12' ;;
            ipv6-source6) echo ' match 20010db8/ffffffff at 8' ;;
            *) echo ' match 00000000/00000000 at 0' ;;
        esac
        case "$1" in
            wrong) echo ' action order 1: mirred (Egress Redirect to device ifb01) stolen' ;;
            pipe) echo ' action order 1: mirred (Egress Redirect to device ifb0) pipe' ;;
            *) echo ' action order 1: mirred (Egress Redirect to device ifb0) stolen' ;;
        esac
    done
}
for path in dual dual-matchall all-u32 missing6 source4 source6 wrong arp pipe pref1; do
    test_start "全局上行脚本核对完整协议和选择器 $path"
    shaper_test_env
    shaper_redirect_dump "$path" > "$HNC_DIR/tc-wlan2.ingress"
    result=$(tc_state_run global_shaper_tune wlan2 0 5mbit); rc=$?
    if [ "$path" = dual ] || [ "$path" = dual-matchall ] || [ "$path" = all-u32 ]; then
        assert_eq 0 "$rc" "$result" && assert_eq '5mbit' "$(cat "$HNC_DIR/tc-ifb0.main")" "双栈可达" && test_pass
    else
        assert_eq 66 "$rc" "$result" &&
        assert_eq '50Mbit' "$(cat "$HNC_DIR/tc-ifb0.main")" "不改 IFB" &&
        assert_eq '100Mbit' "$(cat "$HNC_DIR/tc-wlan2.main")" "不解除原下行" && test_pass
    fi
    mock_teardown
done

shaper_wifi_pair() {
    shaper_test_env
    mkdir -p "$HNC_SYS_NET/wlan3"
    echo 0x1003 > "$HNC_SYS_NET/wlan3/flags"
    echo 7 > "$HNC_SYS_NET/wlan3/ifindex"
    echo 7 > "$HNC_DIR/run/tc_ifindex_wlan3"
    echo wlan3 > "$HNC_DIR/run/tc_root_owned_wlan3"
    echo '2 all matchall' > "$HNC_DIR/run/tc_mirred_wlan3.7"
    for kind in main buckets background clsact; do cp "$HNC_DIR/tc-wlan2.$kind" "$HNC_DIR/tc-wlan3.$kind"; done
}

test_start "双 Wi-Fi 下行分配总预算、共用 IFB，换主后单口恢复全额"
shaper_wifi_pair
result=$(tc_state_run global_shaper wlan2 on 13001kbit 7mbit); rc=$?
first="$(cat "$HNC_DIR/tc-wlan2.main")/$(cat "$HNC_DIR/tc-wlan3.main")/$(cat "$HNC_DIR/tc-ifb0.main")"
tc_state_run global_shaper_tune wlan3 13001kbit 7mbit; moved=$?
second="$(cat "$HNC_DIR/tc-wlan2.main")/$(cat "$HNC_DIR/tc-wlan3.main")"
rm "$HNC_SYS_NET/wlan3/ifindex"
tc_state_run global_shaper_tune wlan2 13001kbit 7mbit; last=$?
assert_eq '0/0/0' "$rc/$moved/$last" "$result" &&
assert_eq '6501kbit/6500kbit/7mbit' "$first" "总预算" &&
assert_eq '6500kbit/6501kbit' "$second" "换主" &&
assert_eq '13001kbit' "$(cat "$HNC_DIR/tc-wlan2.main")" "单口恢复" && test_pass
mock_teardown

test_start "附加口外部根和导流缺口逐方向报告，不改外部根"
shaper_wifi_pair
rm "$HNC_DIR/run/tc_root_owned_wlan3" "$HNC_DIR/run/tc_mirred_wlan3.7"
touch "$HNC_DIR/tc-wlan3.no-redirect"
result=$(tc_state_run global_shaper_tune wlan2 13001kbit 7mbit); rc=$?
assert_eq 8 "$rc" "必须部分生效" &&
assert_contains "$result" 'GLOBAL_SHAPER_MISSING=down wlan3 7' "下行缺口" &&
assert_contains "$result" 'GLOBAL_SHAPER_MISSING=up wlan3 7' "上行缺口" &&
assert_contains "$result" 'GLOBAL_SHAPER=partial' "明确部分生效" &&
assert_eq '100Mbit' "$(cat "$HNC_DIR/tc-wlan3.main")" "外部根保持" && test_pass
mock_teardown

test_start "双热点主口遇到外部根时仍约束次口并明确报告主口缺失"
shaper_wifi_pair
rm "$HNC_DIR/run/tc_root_owned_wlan2"
result=$(tc_state_run global_shaper_tune wlan2 13001kbit 7mbit); rc=$?
assert_eq 8 "$rc" "主口缺失仍有其他可用路径" &&
assert_contains "$result" 'GLOBAL_SHAPER_MISSING=down wlan2 5' "主口下行缺口" &&
assert_eq '100Mbit/6500kbit/7mbit' "$(cat "$HNC_DIR/tc-wlan2.main")/$(cat "$HNC_DIR/tc-wlan3.main")/$(cat "$HNC_DIR/tc-ifb0.main")" "只写入可用根" && test_pass
mock_teardown

test_start "恢复上行完整而次口下行缺口时保留真实方向"
shaper_wifi_pair
rm "$HNC_DIR/run/tc_root_owned_wlan3"
echo '{"global_shaper_enabled":true,"global_shaper_down":"17mbit","global_shaper_up":"3mbit","devices":{}}' > "$HNC_DIR/data/rules.json"
echo '{}' > "$HNC_DIR/data/devices.json"
echo ACTIVE:wlan2 > "$HNC_DIR/run/hnc_state"
result=$(tc_state_run restore wlan2); rc=$?
assert_eq 8 "$rc" "$result" &&
assert_contains "$result" 'GLOBAL_SHAPER_MISSING=down wlan3 7' "下行缺口" &&
assert_eq 'wlan2 0 shaper_down_missing_wlan3' "$(cat "$HNC_DIR/run/tc_restore_partial")" "只缺次口下行" &&
assert_eq '3mbit' "$(cat "$HNC_DIR/tc-ifb0.main")" "上行生效" && test_pass
mock_teardown

test_start "IFB 写失败时回滚全部已修改的 Wi-Fi 根"
shaper_wifi_pair
touch "$HNC_DIR/tc-ifb0.reject"
result=$(tc_state_run global_shaper_tune wlan2 13001kbit 7mbit); rc=$?
assert_ne 0 "$rc" "应失败" &&
assert_contains "$result" 'GLOBAL_SHAPER=failed_restored' "应可回滚" &&
assert_eq '100Mbit/100Mbit/50Mbit' "$(cat "$HNC_DIR/tc-wlan2.main")/$(cat "$HNC_DIR/tc-wlan3.main")/$(cat "$HNC_DIR/tc-ifb0.main")" "两侧均还原" && test_pass
mock_teardown

for nic in rndis0 ncm0 bt-pan eth0; do
    test_start "init 拒绝非 Wi-Fi 偏好 $nic"
    shaper_test_env
    mkdir -p "$HNC_SYS_NET/$nic"
    echo 20 > "$HNC_SYS_NET/$nic/ifindex"
    echo 0x1003 > "$HNC_SYS_NET/$nic/flags"
    printf '{"hotspot_iface":"%s"}\n' "$nic" > "$HNC_DIR/data/rules.json"
    tc_state_run init "$nic"; rc=$?
    assert_ne 0 "$rc" "角色不符" &&
    assert_eq 0 "$(grep -Ec '^tc\|(class|filter|qdisc) (add|replace|change|del)' "$MOCK_LOG")" "禁止初始化写入" && test_pass
    mock_teardown
done

test_start "附加热点缺少下行时反复补挂，不重置其他接口已生效的默认叶子"
shaper_wifi_pair
rm "$HNC_DIR/run/tc_root_owned_wlan3"
result=$(tc_state_run global_shaper wlan2 on 13001kbit 7mbit); first=$?
installed=$(grep -Ec '^tc\|qdisc (add|replace) dev (wlan2|ifb0) parent 1:9999 ' "$MOCK_LOG")
: > "$MOCK_LOG"
again=$(tc_state_run global_shaper wlan2 on 13001kbit 7mbit); second=$?
writes=$(grep -Ec '^tc\|(class|filter|qdisc) (add|replace|change|del)' "$MOCK_LOG")
rm -f "$HNC_DIR/tc-wlan2.default-leaf"
: > "$MOCK_LOG"
tc_state_run global_shaper wlan2 on 13001kbit 7mbit; last=$?
assert_eq '8/8/8' "$first/$second/$last" "保留缺口" &&
assert_eq "$result" "$again" "继续重试" &&
assert_eq 2 "$installed" "两端先安装默认叶子" &&
assert_eq 0 "$writes" "叶子未变时不重复替换" &&
assert_eq 1 "$(grep -Ec '^tc\|qdisc (add|replace) dev wlan2 parent 1:9999 ' "$MOCK_LOG")" "缺失后再次安装" && test_pass
mock_teardown

for active in broken 06 2147483648 999999999999999999999 6 9; do
    test_start "撤销前核对失去归属的 IFB 活动代次 $active"
    shaper_test_env
    rm "$HNC_DIR/run/tc_ifb_root_ifb0"
    echo "$active" > "$HNC_DIR/run/tc_shaper_active_ifb0"
    result=$(tc_state_run global_shaper wlan2 off); rc=$?
    if [ "$active" = 9 ]; then
        assert_eq 0 "$rc" "可确认已换代时跳过外部根" &&
        assert_eq '1000mbit/50Mbit' "$(cat "$HNC_DIR/tc-wlan2.main")/$(cat "$HNC_DIR/tc-ifb0.main")" "仅复位本次根" && test_pass
    else
        assert_ne 0 "$rc" "同代或代次不明时不应发出已撤销回执 $result" &&
        assert_eq 0 "$(grep -Ec '^tc\|(class|filter|qdisc) (add|replace|change|del)' "$MOCK_LOG")" "未通过预检时不动两端" && test_pass
    fi
    mock_teardown
done

test_start "附加热点失去归属且活动代次损坏时拒绝部分提交"
shaper_wifi_pair
rm "$HNC_DIR/run/tc_root_owned_wlan3"
echo broken > "$HNC_DIR/run/tc_shaper_active_wlan3"
result=$(tc_state_run global_shaper_tune wlan2 13001kbit 7mbit); rc=$?
assert_eq 1 "$rc" "不能把未知代次当成未参与 $result" &&
assert_eq 0 "$(grep -Ec '^tc\|(class|filter|qdisc) (add|replace|change|del)' "$MOCK_LOG")" "预检失败不改其他口" && test_pass
mock_teardown

test_start "恢复时主口为外部根，次口已写静态总控仍通知 HTTPD 重算动态带宽"
shaper_wifi_pair
rm "$HNC_DIR/run/tc_root_owned_wlan2"
echo '{"global_shaper_enabled":true,"global_shaper_down":"12mbit","devices":{}}' > "$HNC_DIR/data/rules.json"
echo '{}' > "$HNC_DIR/data/devices.json"
echo ACTIVE:wlan2 > "$HNC_DIR/run/hnc_state"
result=$(tc_state_run restore wlan2); rc=$?
assert_eq 8 "$rc" "主口缺口" &&
assert_contains "$result" 'GLOBAL_SHAPER_MISSING=down wlan2 5' "应注明未生效的主口" &&
assert_eq '100Mbit/6000kbit' "$(cat "$HNC_DIR/tc-wlan2.main")/$(cat "$HNC_DIR/tc-wlan3.main")" "只写次口" &&
assert_contains "$(cat "$HNC_DIR/run/tc_restore_done" 2>/dev/null)" "iface=wlan2 ifindex=5 attempt=0" "应交给动态仲裁收尾" && test_pass
mock_teardown

for before in all ip ipv6 v6-split narrow v6-disabled other-chain arp mirror same later bpf; do
    test_start "全局上行按默认链和实际优先级识别先行导流 $before"
    shaper_test_env
    proto=all; pref=1; chain=0; target=ifb1; op=Redirect
    case "$before" in
        ip|ipv6|arp) proto=$before ;;
        v6-split|v6-disabled) proto=ipv6 ;;
        other-chain) chain=1 ;;
        mirror) op=Mirror ;;
        same) target=ifb0 ;;
        later) pref=4 ;;
    esac
    {
        if [ "$before" = bpf ]; then
            echo 'filter protocol all pref 1 bpf chain 0 handle 0x1'
        elif [ "$before" = narrow ]; then
            echo 'filter protocol ip pref 2 u32 chain 0 fh 800::801 terminal'
            echo ' match c0a82b05/ffffffff at 12'
            echo ' action order 1: mirred (Egress Redirect to device ifb1) stolen'
        else
            echo "filter protocol $proto pref $pref matchall chain $chain handle 0x1"
            echo " action order 1: mirred (Egress $op to device $target) stolen"
        fi
        if [ "$before" = v6-split ] || [ "$before" = narrow ]; then
            shaper_redirect_dump dual
        else
            echo 'filter protocol all pref 2 matchall chain 0 handle 0x2'
            echo ' action order 1: mirred (Egress Redirect to device ifb0) stolen'
        fi
    } > "$HNC_DIR/tc-wlan2.ingress"
    if [ "$before" = v6-disabled ]; then
        result=$(sh -c '
            cat() {
                if [ "$1" = /proc/sys/net/ipv6/conf/wlan2/disable_ipv6 ]; then echo 1; else command cat "$@"; fi
            }
            . "$0"
        ' "$HNC_DIR/bin/tc_manager.sh" global_shaper_tune wlan2 0 5mbit); rc=$?
    else
        result=$(tc_state_run global_shaper_tune wlan2 0 5mbit); rc=$?
    fi
    case "$before" in
        all|ip|ipv6|v6-split|narrow)
            assert_eq 66 "$rc" "不能确认完整上行 $result" &&
            assert_eq '100Mbit/50Mbit' "$(cat "$HNC_DIR/tc-wlan2.main")/$(cat "$HNC_DIR/tc-ifb0.main")" "未能覆盖时原速率不变" && test_pass ;;
        *)
            assert_eq 0 "$rc" "$result" && assert_eq '5mbit' "$(cat "$HNC_DIR/tc-ifb0.main")" "无关过滤器不影响上传" && test_pass ;;
    esac
    mock_teardown
done
