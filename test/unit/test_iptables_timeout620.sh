#!/system/bin/sh
# 真实入口，命令只操作临时目录内的双栈文本表。
. "$HNC_REPO_ROOT/test/helpers/iptables_mock.sh"
_to_start() {
    test_start "$1"
    mock_setup
    install_iptables_mock "$MOCK_BIN_DIR"
    echo ACTIVE:wlan2 > "$HNC_TEST_DIR/run/hnc_state"
    echo '{"devices":{},"blacklist":[]}' > "$HNC_TEST_DIR/data/rules.json"
    for _name in iptables ip6tables; do
        HNC_DIR="$HNC_TEST_DIR" "$MOCK_BIN_DIR/$_name" -t mangle -N HNC_MARK
    done
    {
        echo "#!$HNC_TEST_SH"
        cat <<'MOCK'
if [ "$1" = --help ]; then
    echo probe >> "$HNC_DIR/probes"
    case "$TO_IMPL" in
        gnu) echo 'Usage: timeout [OPTION]... DURATION COMMAND'; echo '--foreground'; exit 0 ;;
    esac
    echo 'Toybox 0.8.9 multicall binary (see toybox --help)' >&2
    echo 'usage: timeout [-i] DURATION COMMAND...' >&2
    case "$TO_IMPL" in
        old) echo '--foreground-extra' >&2; exit 125 ;;
    esac
    echo '--foreground       Do not create a new process group' >&2
    case "$TO_IMPL" in ok) exit 0 ;; bad) exit 127 ;; *) exit 125 ;; esac
fi
mode=default
if [ "$1" = --foreground ]; then mode=foreground; shift; fi
echo "$mode $*" >> "$HNC_DIR/timeouts"
case "$1" in
    -k) [ "$2:$3" = 1:2 ] || exit 81; shift 3 ;;
    1|4|5|6) shift ;;
    *) exit 81 ;;
esac
case "$1" in
    "$HNC_DIR"/mock_bin/iptables|"$HNC_DIR"/mock_bin/ip6tables|"$HNC_DIR"/mock_bin/iptables-restore) ;;
    iptables) shift; set -- "$HNC_DIR/mock_bin/iptables" "$@" ;;
    sh) [ "$2" = "$HNC_DIR/mock_bin/iptables" ] || exit 82 ;;
    *) exit 82 ;;
esac
case "$TO_IMPL:$*" in missing:*" -j REJECT "*) exit 2 ;; esac
"$@" || exit $?
case "$TO_IMPL:$*" in
    ambiguous:*" -j REJECT "*|ambiguous:*" --noflush") exit 127 ;;
    late:*" -j REJECT "*) exit 124 ;;
    uncertain:*" -C "*" -j REJECT "*) exit 127 ;;
    reject_batch:*" --noflush") exit 1 ;;
esac
# 模拟默认进程组模式下，查询已执行但包装器返回 127。
case "$TO_IMPL:$mode:$*" in toy:default:*|ok:default:*) exit 127 ;; esac
# 模拟写入已经落地但包装器返回异常。调用者不能重试写入或上报成功。
case "$TO_IMPL:$*" in lost:*' -A HNC_MARK '*) exit 127 ;; esac
MOCK
    } > "$MOCK_BIN_DIR/timeout"
    chmod 700 "$MOCK_BIN_DIR/timeout"
}
_to_run() {
    local impl=$1 script=iptables_manager.sh
    shift
    case "$1" in *.sh) script=$1; shift ;; esac
    set -- "$HNC_TEST_DIR/bin/$script" "$@"
    # 独立模式的 BusyBox 会优先命中内建 timeout。仅在此模式把查找结果指向替身。
    if [ "$(command -v timeout)" = timeout ]; then
        set -- -c '
            command() {
                if [ "$1:$2" = -v:timeout ]; then echo "$HNC_DIR/mock_bin/timeout"
                else (unset -f command; command "$@"); fi
            }
            . "$0"
        ' "$@"
    fi
    HNC_DIR="$HNC_TEST_DIR" HNC_IPT="$MOCK_BIN_DIR/iptables -w 2" HNC_IP6T="$MOCK_BIN_DIR/ip6tables -w 2" \
        HNC_SYS_NET="$HNC_TEST_DIR/net" HNC_WEBUI_AP_IFACE=wlan2 HNC_ENCDNS_IFACE=wlan2 TO_IMPL="$impl" sh "$@" > "$HNC_TEST_DIR/result" 2>&1
}
_to_check() {
    [ -s "$HNC_TEST_DIR/timeouts" ] && ! grep -qv "^$1 5 " "$HNC_TEST_DIR/timeouts"
}
_to_failed() {
    test_fail "$(cat "$HNC_TEST_DIR/result" "$HNC_TEST_DIR/logs/iptables.log" 2>/dev/null) $(head -1 "$HNC_TEST_DIR/timeouts" 2>/dev/null)"
}

for _impl in toy ok gnu old bad; do
    _to_start "iptables 标记调用仅对明确支持前台模式的 Toybox 启用该选项 ($_impl)"
    case "$_impl" in toy|ok) _mode=foreground ;; *) _mode=default ;; esac
    _to_run "$_impl" mark - aa:bb:cc:dd:ee:05 5 &&
        grep -q '^-A HNC_MARK -m mac ' "$HNC_TEST_DIR/run/iptables.mangle" &&
        grep -q '^-A HNC_MARK -m mac ' "$HNC_TEST_DIR/run/ip6tables.mangle" &&
        _to_check "$_mode" && test_pass || _to_failed
    mock_teardown
done

_to_start "iptables 生命周期入口每轮只探测一次，清理双栈标记链保留限时"
_to_run toy cleanup && _to_check foreground &&
    [ "$(grep -c '^probe$' "$HNC_TEST_DIR/probes" 2>/dev/null)" = 1 ] &&
    ! grep -q HNC_MARK "$HNC_TEST_DIR/run/iptables.mangle" "$HNC_TEST_DIR/run/ip6tables.mangle" &&
    test_pass || _to_failed
mock_teardown

_to_start "iptables 写入后返回 127 时上报失败且不重试"
if _to_run lost mark - aa:bb:cc:dd:ee:05 5; then
    test_fail "写入结果不明时上报成功"
else
    [ "$(grep -c ' -A HNC_MARK ' "$HNC_TEST_DIR/timeouts")" = 1 ] &&
        [ "$(grep -c '^-A HNC_MARK ' "$HNC_TEST_DIR/run/iptables.mangle")" = 1 ] &&
        ! grep -q '^-A HNC_MARK ' "$HNC_TEST_DIR/run/ip6tables.mangle" &&
        test_pass || _to_failed
fi
mock_teardown

_to_once() {
    [ "$(grep -c '^probe$' "$HNC_TEST_DIR/probes" 2>/dev/null)" = 1 ] &&
        [ -s "$HNC_TEST_DIR/timeouts" ] && ! grep -qv '^foreground ' "$HNC_TEST_DIR/timeouts"
}
_to_start "统计双栈共用一次探测，保留两秒限时和一秒强制终止宽限"
printf 'aa:bb:cc:dd:ee:05\t192.0.2.5\twlan2\n' > "$HNC_TEST_DIR/run/devices.flat"
for _name in iptables ip6tables; do
    {
        echo "#!$HNC_TEST_SH"
        echo 'echo "Chain HNC_STATS (1 references)"'
        echo 'echo " pkts bytes target prot opt in out source destination"'
        if [ "$_name" = iptables ]; then echo 'echo "1 7 RETURN all -- * * 0.0.0.0/0 192.0.2.5"'; fi
    } > "$MOCK_BIN_DIR/$_name"
done
_to_run toy stats_all && [ "$(cat "$HNC_TEST_DIR/result")" = '192.0.2.5 7 0' ] &&
    _to_once && [ "$(grep -c '^foreground -k 1 2 ' "$HNC_TEST_DIR/timeouts")" = 2 ] &&
    test_pass || _to_failed
mock_teardown

_to_start "热点共享撤销只探测一次，保留四秒限时和精准缺失判定"
echo '-P POSTROUTING ACCEPT' > "$HNC_TEST_DIR/run/iptables.nat"
echo "1 $(cat /proc/sys/kernel/random/boot_id) 2ef6b3552f4e46188293cb055387d5ea ap0 7 rmnet0 8 192.168.43.128/25 conntrack active" \
    > "$HNC_TEST_DIR/run/hotspot_nat.owner"
_to_run toy hnc_hotspot_nat.sh cleanup && _to_once &&
    ! grep -qv '^foreground 4 iptables ' "$HNC_TEST_DIR/timeouts" &&
    [ ! -e "$HNC_TEST_DIR/run/hotspot_nat.owner" ] && test_pass || _to_failed
mock_teardown

_to_start "加密 DNS 读写共用探测，按原命令保留五秒和六秒限时"
echo '{"policy":"dot"}' > "$HNC_TEST_DIR/data/encdns.json"
_to_run toy encdns_sync.sh && _to_once &&
    grep -q '^foreground 5 .* -S$' "$HNC_TEST_DIR/timeouts" &&
    grep -q '^foreground 6 .* -A HNC_ENCDNS_DOT ' "$HNC_TEST_DIR/timeouts" &&
    grep -q '^ENCDNS=on global=dot ' "$HNC_TEST_DIR/result" && test_pass || _to_failed
mock_teardown

_to_start "旧内核加密 DNS 双栈计数回退，保留一秒限时"
for _name in iptables ip6tables; do
    {
        echo "#!$HNC_TEST_SH"
        cat <<'MOCK'
case "$*" in
    *" -S") echo '-P FORWARD ACCEPT
-N HNC_ENCDNS
-N HNC_ENCDNS_DOT
-N HNC_ENCDNS_STRICT
-A FORWARD -j HNC_ENCDNS
-A INPUT -j HNC_ENCDNS
-A HNC_ENCDNS -i wlan2 -p tcp --dport 853 -j HNC_ENCDNS_DOT
-A HNC_ENCDNS -i wlan2 -p udp --dport 853 -j HNC_ENCDNS_DOT
-A HNC_ENCDNS_DOT -p tcp --dport 853 -j REJECT --reject-with tcp-reset
-A HNC_ENCDNS_DOT -p udp --dport 853 -j DROP
-A HNC_ENCDNS_STRICT -j HNC_ENCDNS_DOT' ;;
    *" -nvxL HNC_ENCDNS_DOT") echo 'Chain HNC_ENCDNS_DOT (2 references)
pkts bytes target prot opt in out source destination
1 90 REJECT tcp -- * * 0.0.0.0/0 0.0.0.0/0 tcp dpt:853
2 80 DROP udp -- * * 0.0.0.0/0 0.0.0.0/0 udp dpt:853' ;;
    *" -nvxL HNC_ENCDNS_STRICT") echo 'Chain HNC_ENCDNS_STRICT (1 references)
pkts bytes target prot opt in out source destination
0 0 HNC_ENCDNS_DOT all -- * * 0.0.0.0/0 0.0.0.0/0' ;;
    *) exit 4 ;;
esac
MOCK
    } > "$MOCK_BIN_DIR/$_name"
done
_to_run toy encdns_sync.sh --counters && _to_once &&
    [ "$(grep -c '^foreground 1 .* -nvxL ' "$HNC_TEST_DIR/timeouts")" = 4 ] &&
    grep -q '"total_pkts":6,"total_bytes":340' "$HNC_TEST_DIR/result" && test_pass || _to_failed
mock_teardown

for _impl in ambiguous late missing uncertain; do
    for _act in guard dns block; do
        [ "$_impl" != uncertain ] || [ "$_act" = block ] || continue
        _to_start "REJECT 回执丢失或超时不重复写入，缺失模块仍可降级 ($_act/$_impl)"
        case "$_act" in
            guard)
                echo '{"mode":"local_only"}' > "$HNC_TEST_DIR/data/webui_access.json"
                set -- webui_guard.sh apply ;;
            dns)
                echo '{"policy":"dot"}' > "$HNC_TEST_DIR/data/encdns.json"
                set -- encdns_sync.sh ;;
            block)
                for _name in iptables ip6tables; do
                    printf '%s\n' '-P FORWARD ACCEPT' '-N HNC_CTRL' '-A FORWARD -j HNC_CTRL' \
                        > "$HNC_TEST_DIR/run/$_name.filter"
                done
                set -- blacklist_add - aa:bb:cc:dd:ee:05 ;;
        esac
        _rc=0
        _to_run "$_impl" "$@" || _rc=$?
        _db="$HNC_TEST_DIR/run/iptables.filter"
        if [ "$_impl" = missing ]; then
            [ "$_rc" = 0 ] && ! grep -q ' -j REJECT ' "$_db" &&
                grep -Eq ' -j DROP$' "$_db" && test_pass || _to_failed
        else
            # 封禁还有独立的整机 MAC DROP，只检查重复的 TCP 策略。
            [ "$_rc" != 0 ] && [ "$(grep -c ' -j REJECT ' "$_db")" = 1 ] &&
                ! grep -E ' -j DROP$' "$_db" | grep -Ev '^-A HNC_CTRL -m mac --mac-source [0-9a-f:]+ -j DROP$' &&
                _to_run nominal "$@" && test_pass || _to_failed
        fi
        mock_teardown
    done
done

_to_start "iptables-restore 已消费批次但返回 127 时不重复提交"
cat > "$HNC_TEST_DIR/bin/probe.sh" <<'MOCK'
. "$HNC_DIR/bin/hnc_filter_verify.sh"
HNCF_TMP="$HNC_DIR/run"
hncf_dns_batch "$HNC_DIR/mock_bin/iptables-restore" "$HNC_DIR/batch"
MOCK
printf '#!%s\ncat >> "$HNC_DIR/received"\n' "$HNC_TEST_SH" > "$MOCK_BIN_DIR/iptables-restore"
chmod 700 "$MOCK_BIN_DIR/iptables-restore"
echo '-A HNC_ENCDNS_DOT -p tcp -j REJECT --reject-with tcp-reset' > "$HNC_TEST_DIR/batch"
_rc=0
_to_run ambiguous probe.sh || _rc=$?
[ "$_rc" = 14 ] && cmp -s "$HNC_TEST_DIR/batch" "$HNC_TEST_DIR/received" &&
    [ "$(grep -c -- ' --noflush' "$HNC_TEST_DIR/timeouts")" = 1 ] &&
    # 计划中没有可降级的 REJECT，拒绝后也不能把原批次再发一次。
    {
        : > "$HNC_TEST_DIR/received"
        echo '-A HNC_ENCDNS_DOT -p tcp -j DROP' > "$HNC_TEST_DIR/batch"
        _rc=0
        _to_run reject_batch probe.sh || _rc=$?
        [ "$_rc" = 14 ] && cmp -s "$HNC_TEST_DIR/batch" "$HNC_TEST_DIR/received"
    } && test_pass || _to_failed
mock_teardown

_to_start "外层脚本保持原超时模式，单独复制缺少可选助手时仍可下发"
cat > "$HNC_TEST_DIR/bin/probe.sh" <<'MOCK'
. "$HNC_DIR/bin/hnc_filter_verify.sh"
hncf_dns_cmd sh "$HNC_DIR/mock_bin/iptables" -t mangle -S
MOCK
_to_run nominal probe.sh && grep -q '^default 6 sh ' "$HNC_TEST_DIR/timeouts" &&
    rm -f "$HNC_TEST_DIR/bin/hnc_xt_timeout.sh" &&
    _to_run nominal mark - aa:bb:cc:dd:ee:05 5 && grep -q '^default 5 ' "$HNC_TEST_DIR/timeouts" &&
    test_pass || _to_failed
mock_teardown
