#!/system/bin/sh
# 同时检查真实维护脚本创建的规则、快照和 stats_all 汇总。内核命令均由临时目录提供。
. "$HNC_REPO_ROOT/test/fixtures/tc_env.sh"

secondary_stats_setup() {
    mock_setup
    tc_state_bind "$HNC_TEST_DIR" keep_helpers
    export HNC_IPT="$MOCK_BIN_DIR/iptables" HNC_IP6T="$MOCK_BIN_DIR/ip6tables"
    sr="$HNC_DIR/run"
    sm=aa:bb:cc:dd:ee:06
    sp=aa:bb:cc:dd:ee:05
    sn="$HNC_DIR/neigh.wlan3"
    sq="$HNC_DIR/bin/iptables_manager.sh"
    smap="$sr/stats_v6_map"
    sret="$sr/stats_v6_retired"
    mkdir -p "$HNC_SYS_NET/wlan3"
    echo 11 > "$HNC_SYS_NET/wlan3/ifindex"
    echo 0x1003 > "$HNC_SYS_NET/wlan3/flags"
    echo 11 > "$sr/tc_ifindex_wlan3"
    echo wlan3 > "$sr/tc_root_owned_wlan3"
    echo wlan2 > "$sr/iface.cache"
    echo ACTIVE:wlan2 > "$sr/hnc_state"
    printf '%s\t192.168.43.5\twlan2\n%s\t192.168.44.6\twlan3\n' "$sp" "$sm" > "$sr/devices.flat"
    echo "2001:db8:1::5 dev wlan2 lladdr $sp STALE" > "$HNC_DIR/neigh.wlan2"
    echo "2001:db8:3::6 lladdr $sm REACHABLE" > "$sn"
    : > "$HNC_DIR/entries"
    cp "$IP_BIN" "$HNC_DIR/default-ip"
    { echo "#!$HNC_TEST_SH"; cat <<'IP'
case "$*" in
    *'neigh show dev '*)
        echo "ip|$*" >> "$MOCK_LOG"
        for arg in "$@"; do dev=$arg; done
        if [ "$dev" = wlan3 ]; then
            [ ! -e "$HNC_DIR/replace" ] || echo 12 > "$HNC_SYS_NET/wlan3/ifindex"
            [ ! -e "$HNC_DIR/no6" ] || [ "$1" != -6 ] || exit 2
        fi
        cat "$HNC_DIR/neigh.$dev" ;;
    *) exec sh "$HNC_DIR/default-ip" "$@" ;;
esac
IP
    } > "$IP_BIN"
    for tool in "$HNC_IPT" "$HNC_IP6T"; do
        { echo "#!$HNC_TEST_SH"; cat <<'XT'
echo "${0##*/}|$*" >> "$MOCK_LOG"
rules="$HNC_DIR/entries"
case "$*" in
    '-t mangle -L HNC_STATS -nvx')
        echo 'Chain HNC_STATS (1 references)'
        echo ' pkts bytes target prot opt in out source destination'
        [ "${0##*/}" = ip6tables ] || exit 0
        [ ! -f "$HNC_DIR/late" ] || echo 12 > "$HNC_SYS_NET/wlan3/ifindex"
        while read -r line; do
            case "$line" in
                '-m mac --mac-source '*) set -- $line; echo "5 1024 RETURN all * * ::/0 ::/0 MAC $4" ;;
                '-d '*) set -- $line; echo "4 512 RETURN all -- * * ::/0 $2" ;;
            esac
        done < "$rules" ;;
    '-t mangle -S HNC_STATS')
        echo '-N HNC_STATS'
        [ "${0##*/}" != ip6tables ] || sed 's/^/-A HNC_STATS /' "$rules" ;;
    '-t mangle -'[CAD]' HNC_STATS '*)
        [ "${0##*/}" = ip6tables ] || exit 0
        op=$3; shift 4
        case "$op" in
            -C) if [ "$1" = -d ] && [ -f "$HNC_DIR/check-busy" ]; then exit 4; fi
                grep -Fxq -- "$*" "$rules" ;;
            -A) [ ! -e "$HNC_DIR/reject" ] || exit 4
                echo "$*" >> "$rules" ;;
            -D) [ ! -e "$HNC_DIR/keep-old" ] && grep -Fxq -- "$*" "$rules" || exit 1
                grep -Fxv -- "$*" "$rules" > "$rules.new"
                mv "$rules.new" "$rules" ;;
        esac ;;
    *) exit 0 ;;
esac
XT
        } > "$tool"
    done
    : > "$MOCK_LOG"
}
secondary_stats_finish() {
    unset HNC_IPT HNC_IP6T HNC_SYS_NET HNC_DIR HNC_SKIP_INNER_V6_SYNC HNC_SKIP_TC_SNAPSHOT
    mock_teardown
}
secondary_stats_ensure() { timeout 6 sh "$sq" ensure_stats_online "$@"; }
secondary_stats_rows() { timeout 6 sh "$sq" stats_all families; }
secondary_stats_fail() {
    cat "$smap" "$sret" "$HNC_DIR/entries" 2>/dev/null
    test_fail "$1"
}

for mode in flat json fallback; do
    test_start "次口统计 $mode 双口上下行独立归属，重复维护只保留一份"
    secondary_stats_setup
    case "$mode" in
        json)
            rm "$sr/devices.flat"
            printf '{"%s":{"ip":"192.168.43.5","iface":"wlan2"},"%s":{"ip":"192.168.44.6","iface":"wlan3","online":true}}\n' "$sp" "$sm" > "$HNC_DIR/data/devices.json" ;;
        fallback) touch "$HNC_DIR/no6" ;;
    esac
    echo "$sm 8 17" > "$sret"
    if secondary_stats_ensure && secondary_stats_ensure &&
        grep -Fxq "2001:db8:3:0:0:0:0:6 $sm" "$smap" &&
        [ "$(wc -l < "$HNC_DIR/entries")" = 4 ] &&
        secondary_stats_rows > "$sr/out" &&
        grep -Fxq '192.168.43.5 512 1024 0 0 512 1024 0 0' "$sr/out" &&
        grep -Fxq '192.168.44.6 520 1041 0 0 520 1041 8 17' "$sr/out"; then test_pass
    else secondary_stats_fail "缺少上传 MAC、下载 /128 或结转量"; fi
    secondary_stats_finish
done

for mode in same-ip same-mac wrong-port offline foreign; do
    test_start "次口统计 $mode 排除冲突或无效归属，保留主口独立地址"
    secondary_stats_setup
    case "$mode" in
        same-ip) echo "2001:0db8:3:0::6 lladdr aa:bb:cc:dd:ee:07 STALE" >> "$HNC_DIR/neigh.wlan2" ;;
        same-mac) echo "2001:db8:1::7 lladdr $sm REACHABLE" >> "$HNC_DIR/neigh.wlan2" ;;
        wrong-port) cat "$sn" >> "$HNC_DIR/neigh.wlan2"; : > "$sn" ;;
        offline)
            printf '{"%s":{"ip":"192.168.43.5","iface":"wlan2"},"%s":{"ip":"192.168.44.6","iface":"wlan3","online":false}}\n' "$sp" "$sm" > "$HNC_DIR/data/devices.json" ;;
        foreign)
            echo "2001:db8:3::8 dev rndis0 lladdr $sm REACHABLE" > "$sn"
            echo "fe80::4 lladdr $sm REACHABLE" >> "$sn"
            echo "2001:db8:3::9 lladdr $sm FAILED" >> "$sn" ;;
    esac
    if secondary_stats_ensure && [ "$(cat "$smap")" = "2001:db8:1:0:0:0:0:5 $sp" ] &&
        ! grep -Eq '^-d 2001:db8:(3:|1::7)' "$HNC_DIR/entries" &&
        { [ "$mode" != offline ] || ! grep -Fq "$sm" "$HNC_DIR/entries"; }; then test_pass
    else secondary_stats_fail "错误认领了无效邻居"; fi
    secondary_stats_finish
done

for mode in unreadable replaced stale late reject; do
    test_start "次口统计 $mode 保留旧归属和累计值，拒绝把读取失败当成地址退役"
    secondary_stats_setup
    echo "2001:db8:3:0:0:0:0:6 $sm" > "$smap"
    echo "$sm 8 17" > "$sret"
    echo '-d 2001:db8:3::6/128 -j RETURN' > "$HNC_DIR/entries"
    case "$mode" in
        unreadable) rm "$sn" ;;
        replaced) touch "$HNC_DIR/replace" ;;
        late|reject) touch "$HNC_DIR/$mode" ;;
        stale) echo 12 > "$HNC_SYS_NET/wlan3/ifindex" ;;
    esac
    rc=0; secondary_stats_ensure || rc=$?
    if [ "$rc" = 1 ] && [ "$(cat "$smap")" = "2001:db8:3:0:0:0:0:6 $sm" ] &&
        [ "$(cat "$sret")" = "$sm 8 17" ] && [ ! -d "$sr/stats_v6.lock" ] &&
        ! grep -q ' -D HNC_STATS -d .*:' "$MOCK_LOG"; then test_pass
    else secondary_stats_fail "失败路径仍更改计数器或映射，返回 $rc"; fi
    secondary_stats_finish
done

test_start "次口统计 旧地址仅结转一次，设备离线后移除上下行"
secondary_stats_setup
if secondary_stats_ensure && : > "$sn" && secondary_stats_ensure && secondary_stats_ensure &&
    [ "$(cat "$sret")" = "$sm 512 0" ] &&
    secondary_stats_rows | grep -Fxq '192.168.44.6 512 1024 0 0 512 1024 512 0' &&
    printf '%s\t192.168.43.5\twlan2\n' "$sp" > "$sr/devices.flat" &&
    secondary_stats_ensure && [ ! -s "$sret" ] && ! grep -Fq "$sm" "$HNC_DIR/entries"; then test_pass
else secondary_stats_fail "隐私地址重复结转或离线后残留"; fi
secondary_stats_finish

test_start "次口统计 撤销整形后旧记录不能越界，单口只读一次主口邻居"
secondary_stats_setup
rm "$sr/tc_ifindex_wlan3" "$sr/tc_root_owned_wlan3"
cat "$sn" >> "$HNC_DIR/neigh.wlan2"
if secondary_stats_ensure && [ "$(cat "$smap")" = "2001:db8:1:0:0:0:0:5 $sp" ] &&
    ! grep -Fq "$sm" "$HNC_DIR/entries" && [ "$(grep -c '^ip|' "$MOCK_LOG")" = 1 ] &&
    grep -Fxq 'ip|-6 neigh show dev wlan2' "$MOCK_LOG" && ! grep -q '^tc|' "$MOCK_LOG"; then test_pass
else secondary_stats_fail "无附加口标记仍探测次口或使用主口代计"; fi
secondary_stats_finish

test_start "次口统计 地址跨口换主时旧字节仍归原设备，重装后再计入新持有者"
secondary_stats_setup
if secondary_stats_ensure && : > "$sn" && : > "$MOCK_LOG" &&
    echo "2001:db8:3::6 lladdr $sp REACHABLE" >> "$HNC_DIR/neigh.wlan2" &&
    secondary_stats_ensure && [ "$(cat "$sret")" = "$sm 512 0" ] &&
    grep -Fxq "2001:db8:3:0:0:0:0:6 $sp" "$smap" &&
    grep -Fq ' -D HNC_STATS -d 2001:db8:3::6/128 ' "$MOCK_LOG" &&
    grep -Fq ' -A HNC_STATS -d 2001:db8:3::6/128 ' "$MOCK_LOG" &&
    secondary_stats_ensure && [ "$(cat "$sret")" = "$sm 512 0" ]; then test_pass
else secondary_stats_fail "新设备继承原设备的下行字节，或结转多次"; fi
secondary_stats_finish

for mode in new existing transfer; do
    test_start "次口统计 add_only $mode 只补新设备，保留旧设备规则与原始结转"
    secondary_stats_setup
    old=aa:bb:cc:dd:ee:07
    case "$mode" in
        new) ;;
        existing|transfer)
            echo "-m mac --mac-source $old -j RETURN" > "$HNC_DIR/entries"
            echo '-d 2001:db8:3::7/128 -j RETURN' >> "$HNC_DIR/entries"
            echo "2001:db8:3:0:0:0:0:7 $old" > "$smap"
            echo "$old 813" > "$sret"
            cp "$sret" "$sr/saved"
            [ "$mode" != transfer ] || echo "2001:db8:3::7 lladdr $sm REACHABLE" >> "$sn" ;;
    esac
    if secondary_stats_ensure add_only && secondary_stats_ensure add_only &&
        grep -Fxq "2001:db8:3:0:0:0:0:6 $sm" "$smap" &&
        [ -f "$sret" ] && ! grep -Eq ' -[DFRZ] ' "$MOCK_LOG" &&
        { [ "$mode" = new ] || { cmp -s "$sr/saved" "$sret" &&
            grep -Fxq "2001:db8:3:0:0:0:0:7 $old" "$smap" &&
            grep -Fq "$old" "$HNC_DIR/entries"; }; } &&
        secondary_stats_rows | grep -Fxq '192.168.44.6 512 1024 0 0 512 1024 0 0'; then test_pass
    else secondary_stats_fail "增补模式删除旧项、重计旧字节或未挂上新设备"; fi
    secondary_stats_finish
done

test_start "次口统计 地址换主删除失败后，增补不接管旧字节，完整重试只结转一次"
secondary_stats_setup
if secondary_stats_ensure && : > "$sn" && touch "$HNC_DIR/keep-old" &&
    echo "2001:db8:3::6 lladdr $sp REACHABLE" >> "$HNC_DIR/neigh.wlan2" &&
    ! secondary_stats_ensure && [ "$(cat "$sret")" = "$sm 512 0" ] &&
    ! grep -q '^2001:db8:3:' "$smap" && rm "$HNC_DIR/keep-old" &&
    secondary_stats_ensure add_only && ! grep -q '^2001:db8:3:' "$smap" &&
    : > "$MOCK_LOG" && secondary_stats_ensure &&
    grep -Fq ' -D HNC_STATS -d 2001:db8:3::6/128 ' "$MOCK_LOG" &&
    grep -Fq ' -A HNC_STATS -d 2001:db8:3::6/128 ' "$MOCK_LOG" &&
    grep -Fxq "2001:db8:3:0:0:0:0:6 $sp" "$smap" &&
    [ "$(cat "$sret")" = "$sm 512 0" ]; then test_pass
else secondary_stats_fail "重试接管旧内核字节，或旧主人被重复结转"; fi
secondary_stats_finish

for mode in transfer unowned legacy no-neighbors bad-map; do
    test_start "单口统计 $mode 避免旧地址串账并保留有效存量规则"
    secondary_stats_setup
    rm "$sr/tc_ifindex_wlan3" "$sr/tc_root_owned_wlan3"
    printf '%s\t192.168.43.5\twlan2\n%s\t192.168.43.6\twlan2\n' "$sp" "$sm" > "$sr/devices.flat"
    echo '-d 2001:db8:1::5/128 -j RETURN' > "$HNC_DIR/entries"
    echo "-m mac --mac-source $sp -j RETURN" >> "$HNC_DIR/entries"
    result=1
    case "$mode" in
        transfer)
            echo "2001:db8:1:0:0:0:0:5 $sm" > "$smap"
            secondary_stats_ensure && [ "$(cat "$sret")" = "$sm 512 0" ] &&
                grep -Fq ' -D HNC_STATS -d 2001:db8:1::5/128 ' "$MOCK_LOG" &&
                grep -Fq ' -A HNC_STATS -d 2001:db8:1::5/128 ' "$MOCK_LOG" &&
                [ "$(cat "$smap")" = "2001:db8:1:0:0:0:0:5 $sp" ] && result=0 ;;
        unowned|legacy)
            if [ "$mode" = legacy ] || { secondary_stats_ensure add_only && [ ! -s "$smap" ]; }; then
                secondary_stats_ensure && [ "$(cat "$smap")" = "2001:db8:1:0:0:0:0:5 $sp" ] &&
                    ! grep -Fq ' -D HNC_STATS -d ' "$MOCK_LOG" &&
                    secondary_stats_rows | grep -Fxq '192.168.43.5 512 1024 0 0 512 1024 0 0' && result=0
            fi ;;
        no-neighbors|bad-map)
            echo "2001:db8:1:0:0:0:0:5 $sp" > "$smap"
            echo "$sp 17 19" > "$sret"
            case "$mode" in
                no-neighbors) rm "$HNC_DIR/neigh.wlan2" ;;
                bad-map) echo 'corrupt mapping' >> "$smap" ;;
            esac
            cp "$smap" "$sr/saved"
            ! secondary_stats_ensure && cmp -s "$smap" "$sr/saved" &&
                [ "$(cat "$sret")" = "$sp 17 19" ] &&
                ! grep -Fq ' -D HNC_STATS -d ' "$MOCK_LOG" && result=0 ;;
    esac
    if [ "$result" = 0 ] && ! grep -q '^tc|' "$MOCK_LOG"; then test_pass
    else secondary_stats_fail "旧字节误归属、丢失或读取失败后误清理"; fi
    secondary_stats_finish
done

# 两台设备保持在线。模拟规则初值和重装后的增量各为 512，需分给两位持有者。
for mode in single multi blocked busy ambiguous; do
    test_start "快速增补 $mode 已知换主及时切分下行，只碰目标地址"
    secondary_stats_setup
    a6=2001:db8:1::5
    c6=2001:db8:1:0:0:0:0:5
    old=aa:bb:cc:dd:ee:07
    target="$HNC_DIR/neigh.wlan2"
    ip2=192.168.43.6
    if [ "$mode" = multi ]; then
        ip2=192.168.44.6
        target="$sn"
        : > "$target"
    else
        rm "$sr/tc_ifindex_wlan3" "$sr/tc_root_owned_wlan3"
        printf '%s\t192.168.43.5\twlan2\n%s\t%s\twlan2\n' "$sp" "$sm" "$ip2" > "$sr/devices.flat"
    fi
    result=1
    if secondary_stats_ensure && grep -Fxq "$c6 $sp" "$smap"; then
        echo "$old 813" >> "$sret"
        echo '-d 2001:db8:1::7/128 -j RETURN' >> "$HNC_DIR/entries"
        echo "2001:db8:1:0:0:0:0:7 $old" >> "$smap"
        : > "$HNC_DIR/neigh.wlan2"
        echo "$a6 lladdr $sm REACHABLE" > "$target"
        : > "$MOCK_LOG"
        case "$mode" in
            single|multi)
                secondary_stats_ensure add_only &&
                    grep -Fxq "$c6 $sm" "$smap" && grep -Fxq "$sp 512 0" "$sret" &&
                    grep -Fxq "$old 813" "$sret" && ! grep -Fq ' -D HNC_STATS -d 2001:db8:1::7/' "$MOCK_LOG" &&
                    grep -Fq " -D HNC_STATS -d $a6/128 " "$MOCK_LOG" &&
                    grep -Fq " -A HNC_STATS -d $a6/128 " "$MOCK_LOG" &&
                    secondary_stats_ensure add_only && secondary_stats_rows > "$sr/after" &&
                    grep -Fxq '192.168.43.5 512 1024 0 0 512 1024 512 0' "$sr/after" &&
                    grep -Fxq "$ip2 512 1024 0 0 512 1024 0 0" "$sr/after" &&
                    secondary_stats_ensure && secondary_stats_rows > "$sr/next" &&
                    cmp -s "$sr/after" "$sr/next" && result=0 ;;
            blocked)
                touch "$HNC_DIR/keep-old"
                ! secondary_stats_ensure add_only && grep -Fxq "$sp 512 0" "$sret" &&
                    ! grep -Fq "$c6 " "$smap" && rm "$HNC_DIR/keep-old" &&
                    secondary_stats_ensure add_only && ! grep -Fq "$c6 " "$smap" &&
                    secondary_stats_ensure && grep -Fxq "$c6 $sm" "$smap" &&
                    [ "$(cat "$sret")" = "$sp 512 0" ] && result=0 ;;
            busy)
                touch "$HNC_DIR/check-busy"
                ! secondary_stats_ensure add_only && grep -Fxq "$c6 $sp" "$smap" &&
                    [ "$(cat "$sret")" = "$old 813" ] &&
                    ! grep -Eq ' -[AD] HNC_STATS -d ' "$MOCK_LOG" &&
                    rm "$HNC_DIR/check-busy" && secondary_stats_ensure add_only &&
                    grep -Fxq "$c6 $sm" "$smap" && grep -Fxq "$sp 512 0" "$sret" && result=0 ;;
            ambiguous)
                echo "$c6 lladdr $sp REACHABLE" >> "$target"
                ! secondary_stats_ensure add_only && grep -Fxq "$c6 $sp" "$smap" &&
                    [ "$(cat "$sret")" = "$old 813" ] &&
                    ! grep -Fq ' -D HNC_STATS -d ' "$MOCK_LOG" && result=0 ;;
        esac
    fi
    if [ "$result" = 0 ]; then test_pass
    else secondary_stats_fail "换主结转时间、隔离或二次维护有误"; fi
    secondary_stats_finish
done
