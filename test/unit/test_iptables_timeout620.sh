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
[ "$1" = 5 ] || exit 81
shift
case "$1" in "$HNC_DIR"/mock_bin/iptables|"$HNC_DIR"/mock_bin/ip6tables) ;; *) exit 82 ;; esac
"$@" || exit $?
# 模拟默认进程组模式下，查询已执行但包装器返回 127。
case "$TO_IMPL:$mode:$*" in toy:default:*|ok:default:*) exit 127 ;; esac
# 模拟写入已经落地但包装器返回异常。调用者不能重试写入或上报成功。
case "$TO_IMPL:$*" in lost:*' -A HNC_MARK '*) exit 127 ;; esac
MOCK
    } > "$MOCK_BIN_DIR/timeout"
    chmod 700 "$MOCK_BIN_DIR/timeout"
}
_to_run() {
    local impl=$1
    shift
    set -- "$HNC_TEST_DIR/bin/iptables_manager.sh" "$@"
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
        TO_IMPL="$impl" sh "$@" > "$HNC_TEST_DIR/result" 2>&1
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
