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

# 交互撤限也复用同一修复票。先通过真实限速事务写入 10/2，再模拟应用接手。
qc_start() {
    tc_state_env
    for cmd in tc ip iptables ip6tables; do
        [ "$(command -v "$cmd")" = "$MOCK_BIN_DIR/$cmd" ] || return 1
    done
    qc_mac=aa:bb:cc:00:00:05
    qc_app="$HNC_DIR/run/app_qos.pending"
    qc_ticket="$HNC_DIR/run/tc_limit_repair_5"
    qc_pending="$HNC_DIR/run/tc_restore_pending"
    echo ACTIVE:wlan2 > "$HNC_DIR/run/hnc_state"
    echo '{"aa:bb:cc:00:00:05":{"ip":"192.168.43.5","iface":"wlan2","online":true}}' > "$HNC_DIR/data/devices.json"
    for dev in wlan2 ifb0; do
        rm -f "$HNC_DIR/tc-$dev.rate" "$HNC_DIR/tc-$dev.leaf" "$HNC_DIR/run/tc_class_owned_$dev."*.5
        : > "$HNC_DIR/tc-$dev.default"
    done
    echo 'echo wlan2' > "$HNC_DIR/bin/device_detect.sh"
    cat > "$HNC_DIR/bin/iptables_manager.sh" <<'IPT'
echo "ipt|$*" >> "$MOCK_LOG"
case "$1" in
    mark) : > "$HNC_DIR/marked" ;;
    unmark)
        rm -f "$HNC_DIR/marked"
        if [ "$QC_CASE" = unmark ]; then
            echo 'wlan3 5' > "$HNC_DIR/run/app_qos.pending"
            : > "$HNC_DIR/injected"
        fi ;;
esac
IPT
    sh "$HNC_DIR/bin/apply_device_rule.sh" limit "$qc_mac" 10 2 > "$HNC_DIR/limit" || return 1
    [ ! -e "$qc_ticket" ] && [ ! -e "$qc_pending" ] && [ -f "$HNC_DIR/marked" ] &&
        grep -qx 10000kbit "$HNC_DIR/tc-wlan2.rate" && grep -qx 2000kbit "$HNC_DIR/tc-ifb0.rate" || return 1
    cp "$HNC_DIR/data/rules.json" "$HNC_DIR/saved" || return 1
    : > "$MOCK_LOG"
    case "$QC_CASE" in
        ordinary|unmark) ;;
        other_slot) echo 'wlan2 6' > "$qc_app" ;;
        primary) echo 'wlan2 5' > "$qc_app" ;;
        secondary) echo 'wlan3 5' > "$qc_app" ;;
        secondary_live)
            mkdir "$HNC_SYS_NET/wlan3" && echo 15 > "$HNC_SYS_NET/wlan3/ifindex" || return 1
            echo 'wlan3 5' > "$qc_app" ;;
        secondary_tree) echo 'DEF wlan3 1:5 1:9e05' > "$HNC_DIR/run/app_limits.tree" ;;
        plan_owner)
            mv "$HNC_DIR/bin/tc_restore_plan.sh" "$HNC_DIR/bin/plan.real" || return 1
            cat > "$HNC_DIR/bin/tc_restore_plan.sh" <<'HOOK'
sh "$HNC_DIR/bin/plan.real" "$@" || exit $?
if [ "${2:-}" = --repairs-app ] && [ ! -e "$HNC_DIR/injected" ]; then
    echo '{"devices":{"aa:bb:cc:00:00:09":{"mark_id":5}}}' > "$HNC_DIR/data/rules.next"
    mv "$HNC_DIR/data/rules.next" "$HNC_DIR/data/rules.json" || exit 73
    : > "$HNC_DIR/injected"
fi
HOOK
            ;;
        committed)
            mv "$HNC_DIR/bin/json_set_batch.sh" "$HNC_DIR/bin/set.real" || return 1
            cat > "$HNC_DIR/bin/json_set_batch.sh" <<'HOOK'
sh "$HNC_DIR/bin/set.real" "$@" || exit $?
echo 'wlan3 5' > "$HNC_DIR/run/app_qos.pending"
: > "$HNC_DIR/injected"
HOOK
            ;;
        before_unmark)
            mv "$HNC_DIR/bin/tc_manager.sh" "$HNC_DIR/bin/tc.real" || return 1
            cat > "$HNC_DIR/bin/tc_manager.sh" <<'HOOK'
sh "$HNC_DIR/bin/tc.real" "$@" || exit $?
if [ "$1" = remove ]; then
    echo 'wlan3 5' > "$HNC_DIR/run/app_qos.pending"
    : > "$HNC_DIR/injected"
fi
HOOK
            ;;
        *)
            mv "$MOCK_BIN_DIR/tc" "$MOCK_BIN_DIR/tc.real" || return 1
            { echo "#!$HNC_TEST_SH"; cat <<'HOOK'
if [ "$*" = 'class show dev ifb0' ] && [ ! -e "$HNC_DIR/injected" ]; then
    target=run/app_qos.pending
    value='wlan2 5'
    case "$QC_CASE" in
        late_secondary) value='wlan3 5' ;;
        new_owner) target=data/rules.json; value='{"devices":{"aa:bb:cc:00:00:09":{"mark_id":5}}}' ;;
        new_ticket) target=run/tc_limit_repair_5; value='aa:bb:cc:00:00:05 5' ;;
        bad_tree) target=run/app_limits.tree; value=invalid ;;
    esac
    echo "$value" > "$HNC_DIR/$target.next" && mv "$HNC_DIR/$target.next" "$HNC_DIR/$target" || exit 73
    : > "$HNC_DIR/injected"
fi
exec "${0%/*}/tc.real" "$@"
HOOK
            } > "$MOCK_BIN_DIR/tc"
            chmod +x "$MOCK_BIN_DIR/tc" ;;
    esac
}

qc_check() {
    qc_rc=0
    sh "$HNC_DIR/bin/apply_device_rule.sh" clear "$qc_mac" > "$HNC_DIR/out" 2>&1 || qc_rc=$?
    [ ! -e "$HNC_DIR/run/tc_action.lock" ] || return 1
    case "$QC_CASE" in
        ordinary|other_slot|primary|secondary|secondary_live|secondary_tree)
            [ "$qc_rc" = 0 ] && grep -q '^ok .*limit_verified=1' "$HNC_DIR/out" &&
                [ ! -e "$qc_ticket" ] && [ ! -e "$qc_pending" ] || return 1
            case "$QC_CASE" in
                ordinary|other_slot)
                    [ "$QC_CASE" != other_slot ] || grep -qx 'wlan2 6' "$qc_app" || return 1
                    [ ! -f "$HNC_DIR/marked" ] && [ ! -s "$HNC_DIR/tc-wlan2.rate" ] &&
                        [ ! -s "$HNC_DIR/tc-ifb0.rate" ] && [ "$(grep -c '^ipt|unmark ' "$MOCK_LOG")" = 1 ] ;;
                *)
                    case "$QC_CASE" in
                        primary) grep -qx 'wlan2 5' "$qc_app" ;;
                        secondary_tree) grep -qx 'DEF wlan3 1:5 1:9e05' "$HNC_DIR/run/app_limits.tree" ;;
                        *) grep -qx 'wlan3 5' "$qc_app" ;;
                    esac || return 1
                    [ -f "$HNC_DIR/marked" ] && [ -f "$HNC_DIR/run/app_limit.dirty" ] &&
                        grep -qx 1000mbit "$HNC_DIR/tc-wlan2.rate" && grep -qx 1000mbit "$HNC_DIR/tc-ifb0.rate" &&
                        grep -q 'app_limits_pending=1' "$HNC_DIR/out" &&
                        ! grep -Eq '^ipt\|unmark |^tc\|class del ' "$MOCK_LOG" ;;
            esac
            return $? ;;
    esac
    [ -f "$HNC_DIR/injected" ] && [ "$qc_rc" != 0 ] && [ -f "$qc_pending" ] &&
        grep -qx "$qc_mac 5" "$qc_ticket" && grep -q 'limit_repair_pending=1' "$HNC_DIR/out" &&
        ! grep -Eq 'limit_verified=1|limit_(rollback|reconciled)=verified' "$HNC_DIR/out" || return 1
    if [ "$QC_CASE" = committed ]; then
        # 配置已持久化，但接手者需要看到未决状态，不能确认本轮已完成。
        grep -qx 'wlan3 5' "$qc_app" &&
            sh "$HNC_DIR/bin/tc_restore_plan.sh" wlan2 --repairs-app |
                awk -v mac="$qc_mac" '$2==mac && $3==5 && $5==0 && $6==0 && $8==0 {ok=1} END {exit !ok}'
        return $?
    fi
    if [ "$QC_CASE" != unmark ]; then
        [ -f "$HNC_DIR/marked" ] && ! grep -q '^ipt|unmark ' "$MOCK_LOG" || return 1
    fi
    if [ "$QC_CASE" = new_owner ] || [ "$QC_CASE" = plan_owner ]; then
        grep -q 'aa:bb:cc:00:00:09' "$HNC_DIR/data/rules.json" || return 1
    else
        cmp -s "$HNC_DIR/saved" "$HNC_DIR/data/rules.json" || return 1
    fi
    case "$QC_CASE" in
        unmark|before_unmark) grep -qx 'wlan3 5' "$qc_app"; return $? ;;
        during) grep -qx 'wlan2 5' "$qc_app" || return 1 ;;
        late_secondary) grep -qx 'wlan3 5' "$qc_app" || return 1 ;;
        bad_tree) grep -qx invalid "$HNC_DIR/run/app_limits.tree" || return 1 ;;
    esac
    grep -qx 10000kbit "$HNC_DIR/tc-wlan2.rate" && grep -qx 2000kbit "$HNC_DIR/tc-ifb0.rate" &&
        ! grep -Eq '^tc\|(filter|class) del ' "$MOCK_LOG"
}

for QC_CASE in ordinary other_slot primary secondary secondary_live secondary_tree during late_secondary \
    new_owner new_ticket bad_tree before_unmark unmark plan_owner committed; do
    export QC_CASE
    test_start "交互撤限：跨口持有与交接 $QC_CASE"
    if qc_start && qc_check; then test_pass
    else
        [ ! -f "$HNC_DIR/out" ] || cat "$HNC_DIR/out"
        grep -E '^tc\|(class|filter) del |^ipt\|' "$MOCK_LOG"
        test_fail "交互撤限的队列、票据或归属错误"
    fi
    mock_teardown
done
unset QC_CASE

# 不经过 limit_arm 的离线配置也不能在未完成裸槽修复时覆盖意图。
qo_check() {
    local mode=$1 ticket rules mac inode op=limit rc=0
    case "$mode" in
        active_*|legacy_*|foreign_active|ticket_replaced)
            QC_CASE=ordinary
            qc_start || return 1
            ticket=$qc_ticket
            mac=$qc_mac
            echo "$mac 5" > "$ticket"
            : > "$qc_pending" ;;
        *)
            QR_CASE=offline
            qr_start || return 1
            ticket=$qr_ticket
            mac=$qr_mac ;;
    esac
    rules="$HNC_DIR/data/rules.json"
    case "$mode" in
        device_offline)
            echo 'echo wlan2' > "$HNC_DIR/bin/device_detect.sh"
            printf '{"%s":{"ip":"192.168.43.5","iface":"wlan2","online":false}}\n' "$mac" > "$HNC_DIR/data/devices.json" ;;
        wlan0_*) echo 'echo wlan0' > "$HNC_DIR/bin/device_detect.sh" ;;
        *) echo 'exit 0' > "$HNC_DIR/bin/device_detect.sh" ;;
    esac
    case "$mode" in
        disabled) printf '{"devices":{"%s":{"mark_id":5,"limit_enabled":false,"down_mbps":10}}}\n' "$mac" > "$rules" ;;
        zero) printf '{"devices":{"%s":{"mark_id":5,"limit_enabled":true,"down_mbps":0}}}\n' "$mac" > "$rules" ;;
        preset) printf '{"devices":{"%s":{"mark_id":5,"limit_enabled":true,"up_mbps":2,"limit_pending_sync":true}}}\n' "$mac" > "$rules" ;;
        legacy_limit) printf '{"devices":{"%s":{"mark_id":5,"down_mbps":10,"up_mbps":2}}}\n' "$mac" > "$rules" ;;
        foreign_active) echo 'aa:bb:cc:00:00:09 5' > "$ticket" ;;
        unsafe) rm -f "$ticket" && ln -s "$rules" "$ticket" || return 1 ;;
        ticket_replaced)
            mv "$HNC_DIR/bin/tc_restore_plan.sh" "$HNC_DIR/bin/plan.real" || return 1
            cat > "$HNC_DIR/bin/tc_restore_plan.sh" <<'HOOK'
sh "$HNC_DIR/bin/plan.real" "$@" || exit $?
if [ "${2:-}" = --repairs-app ]; then
    p="$HNC_DIR/run/tc_limit_repair_5"
    cp "$p" "$p.new" && mv "$p.new" "$p" || exit 72
    : > "$HNC_DIR/injected"
fi
HOOK
            ;;
    esac
    inode=$(stat -c '%d:%i' "$ticket") && cp "$rules" "$HNC_DIR/before" || return 1
    : > "$MOCK_LOG"
    case "$mode" in *_clear) op=clear; set -- ;; *) set -- 9 3 ;; esac
    sh "$HNC_DIR/bin/apply_device_rule.sh" "$op" "$mac" "$@" > "$HNC_DIR/out" 2>&1 || rc=$?
    [ ! -e "$HNC_DIR/run/tc_action.lock" ] && [ ! -e "$HNC_DIR/run/lock/gate" ] &&
        [ -f "$HNC_DIR/run/tc_restore_pending" ] && ! grep -Eq '^tc\||^ipt\|' "$MOCK_LOG" || return 1
    if [ "$mode" = ticket_replaced ]; then
        [ -f "$HNC_DIR/injected" ] && [ "$inode" != "$(stat -c '%d:%i' "$ticket")" ] || return 1
    else
        [ "$inode" = "$(stat -c '%d:%i' "$ticket")" ] || return 1
    fi
    case "$mode" in
        active_limit|legacy_limit|active_clear)
            [ "$rc" = 0 ] && grep -qx "$mac 5" "$ticket" && [ -f "$HNC_DIR/marked" ] &&
                grep -qx 10000kbit "$HNC_DIR/tc-wlan2.rate" && grep -qx 2000kbit "$HNC_DIR/tc-ifb0.rate" || return 1
            if [ "$op" = clear ]; then
                grep -qx 'ok limit_mid=5' "$HNC_DIR/out" &&
                    [ "$(sh "$HNC_DIR/bin/hnc_json" get-device "$rules" "$mac" limit_enabled)" = false ]
            else
                grep -qx 'ok limit_pending_sync=1 limit_mid=5' "$HNC_DIR/out" &&
                    [ "$(sh "$HNC_DIR/bin/hnc_json" get-device "$rules" "$mac" down_mbps)" = 9 ] &&
                    [ "$(sh "$HNC_DIR/bin/hnc_json" get-device "$rules" "$mac" up_mbps)" = 3 ]
            fi
            return $? ;;
    esac
    [ "$rc" != 0 ] && grep -q '^error: TC_ACTION_BUSY=1' "$HNC_DIR/out" &&
        ! grep -Eq 'limit_repair_pending=|limit_verified=|limit_pending_sync=' "$HNC_DIR/out" &&
        cmp -s "$rules" "$HNC_DIR/before" || return 1
    case "$mode" in
        foreign_active) grep -qx 'aa:bb:cc:00:00:09 5' "$ticket" ;;
        ticket_replaced) grep -qx "$mac 5" "$ticket" ;;
        unsafe) [ -L "$ticket" ] && qr_intact ;;
        *)
            grep -qx "$mac 5" "$ticket" && qr_intact || return 1
            if [ "$mode" = device_offline ] || [ "$mode" = no_ap_clear ]; then
                # 退回普通重放时裸槽仍为原意图，双向残留才能被真实清理。
                tc_state_run restore wlan2 > "$HNC_DIR/restored" &&
                    grep -q '^RESTORE_VERIFY=verified' "$HNC_DIR/restored" && [ ! -e "$ticket" ] &&
                    [ ! -s "$HNC_DIR/tc-wlan2.leaf" ] && [ ! -s "$HNC_DIR/tc-ifb0.leaf" ] &&
                    [ ! -f "$HNC_DIR/marked" ] && [ ! -e "$HNC_DIR/run/tc_restore_pending" ]
            fi ;;
    esac
}

for qo_case in device_offline no_ap_limit no_ap_clear wlan0_limit wlan0_clear disabled zero preset unsafe \
    foreign_active ticket_replaced active_limit legacy_limit active_clear; do
    test_start "离线限速：已有待修复槽 $qo_case"
    if qo_check "$qo_case"; then test_pass
    else
        [ ! -f "$HNC_DIR/out" ] || cat "$HNC_DIR/out"
        test_fail "离线改写、同号重试或修复回执不符"
    fi
    mock_teardown
done
unset QR_CASE QC_CASE
