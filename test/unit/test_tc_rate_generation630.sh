#!/system/bin/sh
. "$HNC_REPO_ROOT/test/fixtures/tc_env.sh"

rate_env630() {
    tc_state_env
    tc_state_caps true ifb_htb
    echo "$1" > "$HNC_DIR/fault"
    mv "$MOCK_BIN_DIR/tc" "$MOCK_BIN_DIR/tc.real"
    { echo "#!$HNC_TEST_SH"; cat <<'INJECT'
real=${0%/*}/tc.real
read -r fault < "$HNC_DIR/fault"
if [ ! -e "$HNC_DIR/fired" ]; then
    case "$fault:$1 $2 $4" in
        'ap:class change ifb0'|'lock:class change ifb0')
            "$real" "$@" || exit $?
            if [ "$fault" = ap ]; then
                echo 15 > "$HNC_SYS_NET/wlan2/ifindex"
                echo 15 > "$HNC_DIR/run/tc_ifindex_wlan2"
                echo 5 > "$HNC_DIR/run/tc_class_owned_wlan2.15.5"
                echo 88Mbit > "$HNC_DIR/tc-wlan2.rate"
            else
                echo "$PPID replacement $(date +%s)" > "$HNC_DIR/run/tc_action.lock/owner"
            fi
            : > "$HNC_DIR/fired"
            exit 0 ;;
        'before:class show wlan2'|'after:class change wlan2'|'clear:filter show wlan2')
            "$real" "$@" || exit $?
            echo 16 > "$HNC_SYS_NET/ifb0/ifindex"
            echo 16 > "$HNC_DIR/run/tc_ifb_root_ifb0"
            echo 5 > "$HNC_DIR/run/tc_class_owned_ifb0.16.5"
            echo 88Mbit > "$HNC_DIR/tc-ifb0.rate"
            : > "$HNC_DIR/fired"
            exit 0 ;;
        'redirect:class change wlan2'|'rate:class change wlan2'|'police_lost:class change wlan2'|'police_redirect:class change wlan2')
            "$real" "$@" || exit $?
            case "$fault" in
                rate) echo 88Mbit > "$HNC_DIR/tc-ifb0.rate" ;;
                redirect) : > "$HNC_DIR/tc-wlan2.no-redirect" ;;
                police_lost) : > "$HNC_DIR/tc-wlan2.ingress" ;;
                police_redirect)
                    printf 'filter parent ffff: protocol all pref 2 matchall\n action order 1: mirred (Egress Redirect to device ifb0) stolen\n' >> "$HNC_DIR/tc-wlan2.ingress" ;;
            esac
            : > "$HNC_DIR/fired"
            exit 0 ;;
    esac
fi
exec "$real" "$@"
INJECT
    } > "$MOCK_BIN_DIR/tc"
    chmod +x "$MOCK_BIN_DIR/tc"
}

for fault in ap lock before after clear redirect rate police_lost police_redirect fresh stable; do
    test_start "双向限速：同一笔操作不能跨热点、IFB 或锁写入（$fault）"
    rate_env630 "$fault"
    up=2
    case "$fault" in
        fresh)
            rm -f "$HNC_DIR/tc-ifb0.rate" "$HNC_DIR/tc-ifb0.leaf" "$HNC_DIR/net/ifb0/ifindex"                 "$HNC_DIR/run/tc_ifb_root_ifb0" "$HNC_DIR/run/tc_class_owned_ifb0.6.5"
            : > "$HNC_DIR/tc-ifb0.absent" ;;
        clear) up=0 ;;
        police_*) tc_state_caps false police; : > "$HNC_DIR/tc-wlan2.no-redirect" ;;
    esac
    rc=0
    tc_state_run set_limit wlan2 5 10 "$up" 192.168.43.5 > "$HNC_DIR/out" || rc=$?
    if [ "$fault" = stable ] || [ "$fault" = fresh ]; then
        if [ "$rc" = 0 ] && grep -qx LIMIT_APPLY_MODE=full "$HNC_DIR/out" &&
            grep -qx LIMIT_VERIFY=verified "$HNC_DIR/out" &&
            grep -qx 10000kbit "$HNC_DIR/tc-wlan2.rate" && grep -qx 2000kbit "$HNC_DIR/tc-ifb0.rate"; then test_pass
        else test_fail "同代或首次建 IFB 的正常设置失败，rc=$rc"; fi
    elif [ "$rc" = 14 ] && [ -f "$HNC_DIR/fired" ] && ! grep -Eq '^LIMIT_(VERIFY|APPLY_MODE)=' "$HNC_DIR/out" &&
        (case "$fault" in
            ap|lock)
                ! grep -Eq '^tc[|].* (change|add|del|replace) dev wlan2 ' "$MOCK_LOG" &&
                    { [ "$fault" = lock ] || grep -qx 88Mbit "$HNC_DIR/tc-wlan2.rate"; } ;;
            before|clear)
                ! grep -Eq '^tc[|].* (change|add|del|replace) dev ifb0 ' "$MOCK_LOG" &&
                    grep -qx 88Mbit "$HNC_DIR/tc-ifb0.rate" ;;
            after|rate) grep -qx 88Mbit "$HNC_DIR/tc-ifb0.rate" ;;
            redirect) [ -f "$HNC_DIR/tc-wlan2.no-redirect" ] ;;
            police_lost) [ ! -s "$HNC_DIR/tc-wlan2.ingress" ] ;;
            police_redirect) grep -q mirred "$HNC_DIR/tc-wlan2.ingress" ;;
        esac); then test_pass
    else test_fail "切换后继续写入或错误回执，rc=$rc $(cat "$HNC_DIR/out")"; fi
    mock_teardown
done
