#!/system/bin/sh
# 只通过 TC 夹具模拟同一槽在修复中被接管。真实 restore / repair_limit 走各自原有锁。
. "$HNC_REPO_ROOT/test/fixtures/tc_env.sh"

qr_start() {
    tc_state_env
    for cmd in tc ip iptables ip6tables; do
        [ "$(command -v "$cmd")" = "$MOCK_BIN_DIR/$cmd" ] || return 1
    done
    tc_state_caps true ifb
    qr_mac=aa:bb:cc:00:00:05
    qr_ticket="$HNC_DIR/run/tc_limit_repair_5"
    qr_pending="$HNC_DIR/run/tc_restore_pending"
    qr_apps="$HNC_DIR/run/app_qos.pending"
    qr_blocked='{"devices":{"aa:bb:cc:00:00:05":{"mark_id":5}},"blacklist":["AA:BB:CC:00:00:05"]}'
    echo ACTIVE:wlan2 > "$HNC_DIR/run/hnc_state"
    echo '{"aa:bb:cc:00:00:05":{"ip":"192.168.43.5","iface":"wlan2","online":true}}' > "$HNC_DIR/data/devices.json"
    echo '{"items":[]}' > "$HNC_DIR/data/app_limits.json"
    : > "$HNC_DIR/data/app_limits.flat"
    for dev in wlan2 ifb0; do
        rm -f "$HNC_DIR/tc-$dev.rate" "$HNC_DIR/tc-$dev.leaf" "$HNC_DIR/run/tc_class_owned_$dev."*.5
        : > "$HNC_DIR/tc-$dev.default"
    done
    for stub in hnc_tc_tuning hnc_offload_guard hnc_clsact_sync; do echo 'exit 0' > "$HNC_DIR/bin/$stub.sh"; done
    cat > "$HNC_DIR/bin/iptables_manager.sh" <<'IPT'
echo "ipt|$*" >> "$MOCK_LOG"
case "$1" in
    mark) : > "$HNC_DIR/marked" ;;
    unmark)
        rm -f "$HNC_DIR/marked"
        if [ "$QR_CASE" = after_unmark ]; then
            echo 'wlan2 5' > "$HNC_DIR/run/app_qos.pending"
            : > "$HNC_DIR/injected"
        fi ;;
esac
IPT
    sh "$HNC_DIR/bin/iptables_manager.sh" mark 192.168.43.5 "$qr_mac" 5 || return 1
    HNC_CLIENT_MAC="$qr_mac" tc_state_run set_delay wlan2 5 80 0 0 192.168.43.5 strict >/dev/null || return 1
    qr_intact || return 1
    : > "$qr_pending"
    [ "$QR_CASE" = no_ticket ] || echo "$qr_mac 5" > "$qr_ticket"
    case "$QR_CASE" in
        shared) echo 'wlan2 5' > "$qr_apps" ;;
        pre_cross) echo 'wlan3 5' > "$qr_apps" ;;
        police)
            echo '305 ip u32' > "$HNC_DIR/run/tc_police_wlan2.5.5"
            cat > "$HNC_DIR/tc-wlan2.ingress" <<'POLICE'
filter protocol ip pref 305 u32 chain 0
filter protocol ip pref 305 u32 chain 0 fh 800: ht divisor 1
filter protocol ip pref 305 u32 chain 0 fh 800::800 order 2048 key ht 800 bkt 0 terminal flowid not_in_hw
  match c0a82b05/ffffffff at 12
 police 0x1 rate 1999Kbit burst 64Kb mtu 64Kb action drop overhead 0b
POLICE
            ;;
        other_slot) echo 'wlan2 6' > "$qr_apps" ;;
        blocked) echo "$qr_blocked" > "$HNC_DIR/data/rules.json" ;;
        extra|extra_shared|extra_change)
            mkdir -p "$HNC_SYS_NET/wlan3"
            echo 11 > "$HNC_SYS_NET/wlan3/ifindex"
            echo 11 > "$HNC_DIR/run/tc_ifindex_wlan3"
            echo 5 > "$HNC_DIR/run/tc_class_owned_wlan3.11.5"
            echo wlan3 > "$HNC_DIR/run/tc_root_owned_wlan3"
            echo 10Mbit > "$HNC_DIR/tc-wlan3.rate"
            echo 'fq_codel limit 10240p' > "$HNC_DIR/tc-wlan3.leaf"
            : > "$HNC_DIR/tc-wlan3.default"
            [ "$QR_CASE" != extra_shared ] || echo 'wlan3 5' > "$qr_apps" ;;
    esac
    : > "$MOCK_LOG"
    mv "$MOCK_BIN_DIR/tc" "$MOCK_BIN_DIR/tc.real" || return 1
    { echo "#!$HNC_TEST_SH"; cat <<'INJECT'
real=${0%/*}/tc.real
[ ! -e "$HNC_DIR/injected" ] || exec "$real" "$@"
case "$QR_CASE:$*" in
    first_pending:'class show dev wlan2') ;;
    unreadable:'class show dev wlan2') : > "$HNC_DIR/injected"; exit 1 ;;
    police:'filter show dev wlan2 ingress') ;;
    extra:'filter show dev wlan3 parent 1:') ;;
    during_filter:'filter del dev wlan2 parent 1:'*) ;;
    before_unmark:'class del dev ifb0 classid 1:5'|late_block:'class del dev ifb0 classid 1:5') ;;
    *:'class show dev ifb0')
        case "$QR_CASE" in
            pending|tree|same_mac|owner|deny|extra_change|cross|ticket|uplink|hotspot|direct|bad_state|receipt|new_port|retry) ;;
            *) exec "$real" "$@" ;;
        esac ;;
    *) exec "$real" "$@" ;;
esac
[ -f "$HNC_DIR/run/tc_limit_repair_5" ] || exit 77
target=run/app_qos.pending
row='wlan2 5'
case "$QR_CASE" in
    tree) target=run/app_limits.tree; row='APP wlan2 1:5 1:9001' ;;
    same_mac) target=data/rules.json; row='{"devices":{"aa:bb:cc:00:00:05":{"mark_id":5,"app_qos":true}}}' ;;
    owner) target=data/rules.json; row='{"devices":{"aa:bb:cc:00:00:09":{"mark_id":5}}}' ;;
    deny|late_block) target=data/rules.json; row='{"devices":{"aa:bb:cc:00:00:05":{"mark_id":5}},"blacklist":["AA:BB:CC:00:00:05"]}' ;;
    ticket) target=run/tc_limit_repair_5; row='aa:bb:cc:00:00:05 5' ;;
    hotspot) target=run/hnc_state; row=ACTIVE:wlan9 ;;
    uplink) target=net/ifb0/ifindex; row=88 ;;
    receipt) target=run/tc_delay_5; row='wlan2 5 124 0 0 full' ;;
    new_port)
        mkdir -p "$HNC_SYS_NET/wlan4"
        echo 12 > "$HNC_SYS_NET/wlan4/ifindex"
        target=run/tc_class_owned_wlan4.12.5
        row=5 ;;
    bad_state) target=run/app_limits.devs; row='wlan2 stale' ;;
    extra|extra_change|cross) row='wlan3 5' ;;
esac
printf '%s\n' "$row" > "$HNC_DIR/$target.next" && mv "$HNC_DIR/$target.next" "$HNC_DIR/$target" || exit 78
echo "$*" > "$HNC_DIR/injected"
exec "$real" "$@"
INJECT
    } > "$MOCK_BIN_DIR/tc"
    chmod +x "$MOCK_BIN_DIR/tc"
}

qr_intact() {
    [ -f "$HNC_DIR/marked" ] || return 1
    for qr_dev in wlan2 ifb0; do
        grep -q '^netem delay 40ms ' "$HNC_DIR/tc-$qr_dev.leaf" &&
            [ -s "$HNC_DIR/tc-$qr_dev.filters" ] || return 1
    done
}
qr_check() {
    qr_rc=0
    if [ "$QR_CASE" = direct ]; then
        tc_state_run repair_limit wlan2 5 "$qr_mac" > "$HNC_DIR/out" 2>&1 || qr_rc=$?
    else
        tc_state_run restore wlan2 > "$HNC_DIR/out" 2>&1 || qr_rc=$?
    fi
    [ ! -d "$HNC_DIR/run/tc_action.lock" ] && [ ! -e "$qr_pending.working" ] || return 1
    case "$QR_CASE" in
        clean|other_slot|no_ticket|shared|extra_shared|pre_cross)
            [ "$qr_rc" = 0 ] && [ ! -e "$qr_ticket" ] && [ ! -e "$qr_pending" ] &&
                grep -q '^RESTORE_VERIFY=verified ' "$HNC_DIR/out" || return 1
            case "$QR_CASE" in
                no_ticket) qr_intact ;;
                shared|extra_shared|pre_cross)
                    qr_intact && [ -s "$qr_apps" ] && [ -f "$HNC_DIR/run/app_limit.dirty" ] &&
                        ! grep -Eq '^tc\|class del |^ipt\|unmark ' "$MOCK_LOG" ;;
                *)
                    [ "$QR_CASE" != other_slot ] || grep -qx 'wlan2 6' "$qr_apps" || return 1
                    [ "$(grep -c '^ipt|unmark ' "$MOCK_LOG")" = 1 ] && [ ! -f "$HNC_DIR/marked" ] &&
                        [ ! -s "$HNC_DIR/tc-wlan2.rate" ] && [ ! -s "$HNC_DIR/tc-ifb0.rate" ] &&
                        [ ! -s "$HNC_DIR/tc-wlan2.filters" ] && [ ! -s "$HNC_DIR/tc-ifb0.filters" ] ;;
            esac
            return $? ;;
    esac
    [ "$QR_CASE" = blocked ] || [ -f "$HNC_DIR/injected" ] || return 1
    [ "$qr_rc" != 0 ] && [ -f "$qr_pending" ] && grep -qx "$qr_mac 5" "$qr_ticket" &&
        ! grep -Eq 'RESTORE_VERIFY=verified|LIMIT_ROLLBACK=verified' "$HNC_DIR/out" || return 1
    # 命令已在执行时才发布的新请求不能被事后撤销，也不能据此签收。
    if [ "$QR_CASE" = after_unmark ]; then grep -qx 'wlan2 5' "$qr_apps"; return $?; fi
    [ -f "$HNC_DIR/marked" ] && ! grep -q '^ipt|unmark ' "$MOCK_LOG" || return 1
    case "$QR_CASE" in
        before_unmark) grep -qx 'wlan2 5' "$qr_apps"; return $? ;;
        late_block) grep -q blacklist "$HNC_DIR/data/rules.json"; return $? ;;
        during_filter) grep -qx 'wlan2 5' "$qr_apps" && ! grep -q '^tc|class del ' "$MOCK_LOG"; return $? ;;
        first_pending|pending|direct|retry) grep -qx 'wlan2 5' "$qr_apps" || return 1 ;;
        police) grep -qx 'wlan2 5' "$qr_apps" && grep -q 'pref 305 ' "$HNC_DIR/tc-wlan2.ingress" &&
            [ -f "$HNC_DIR/run/tc_police_wlan2.5.5" ] || return 1 ;;
        receipt) grep -qx 'wlan2 5 124 0 0 full' "$HNC_DIR/run/tc_delay_5" || return 1 ;;
        new_port) grep -qx 5 "$HNC_DIR/run/tc_class_owned_wlan4.12.5" || return 1 ;;
        tree) grep -qx 'APP wlan2 1:5 1:9001' "$HNC_DIR/run/app_limits.tree" || return 1 ;;
        extra) grep -qx 'wlan3 5' "$qr_apps" && grep -qx 10Mbit "$HNC_DIR/tc-wlan3.rate" || return 1 ;;
        extra_change|cross) grep -qx 'wlan3 5' "$qr_apps" || return 1 ;;
    esac
    qr_intact && ! grep -Eq '^tc\|(filter|class) del dev (wlan2|ifb0) ' "$MOCK_LOG" || return 1
    if [ "$QR_CASE" = retry ]; then
        # 仅移走夹具发布的接管请求，保留真实待办与票据，第二次由普通恢复负责清理。
        rm "$qr_apps" && tc_state_run restore wlan2 > "$HNC_DIR/retry" 2>&1 &&
            grep -q '^RESTORE_VERIFY=verified ' "$HNC_DIR/retry" && [ ! -e "$qr_ticket" ] &&
            [ ! -e "$qr_pending" ] && [ ! -e "$HNC_DIR/marked" ] && [ ! -e "$HNC_DIR/run/tc_delay_5" ] &&
            [ ! -s "$HNC_DIR/tc-wlan2.rate" ] && [ ! -s "$HNC_DIR/tc-ifb0.rate" ]
    fi
}

for QR_CASE in clean other_slot no_ticket shared extra_shared pending tree same_mac owner blocked deny late_block \
    ticket hotspot uplink bad_state cross extra extra_change during_filter before_unmark after_unmark direct \
    first_pending unreadable police pre_cross receipt new_port retry; do
    export QR_CASE
    test_start "限速修复：重新核验同号槽 $QR_CASE"
    if qr_start && qr_check; then test_pass
    else
        [ ! -f "$HNC_DIR/out" ] || cat "$HNC_DIR/out"
        grep -E '^tc\|(class|filter) del |^ipt\|' "$MOCK_LOG"
        test_fail "修复回执、剩余队列或接管归属不符"
    fi
    mock_teardown
done
unset QR_CASE
