#!/system/bin/sh
# 实际 TC / 看门狗入口，独立 sysfs、命令记录和队列替身。
. "$HNC_REPO_ROOT/test/fixtures/tc_env.sh"

tc_note_case() {
    tc_state_env
    echo ACTIVE:wlan2 > "$HNC_DIR/run/hnc_state"
    for d in ifb0 wlan2; do
        echo 'netem delay 0ms limit 100' > "$HNC_DIR/tc-$d.leaf"
    done
    printf '{"schema":2,"probe_complete":true,"generated_at":%s,"probe_iface":"wlan2","probe_ifindex":5,"tc_htb":%s,"tc_netem":%s,"uplink_supported":%s}\n' \
        "$(date +%s)" "$1" "$2" "$3" > "$HNC_DIR/run/capabilities.json"
}
tc_note_exec() {
    local script=$1
    shift
    exec_rc=0
    timeout 6 sh "$HNC_DIR/bin/$script.sh" "$@" > "$HNC_DIR/output" 2>&1 || exec_rc=$?
    [ "$exec_rc" != 124 ] && [ ! -d "$HNC_DIR/run/tc_action.lock" ] && [ ! -d "$HNC_DIR/run/watchdog_restore.lock" ]
}

for key in sqm_mode tc_leaf_aqm; do
    test_start "TC 叶子：$key 是管道或链接时仍使用可信配置，不阻塞其它设备"
    tc_note_case true true true
    path="$HNC_DIR/run/$key"
    echo '{"sqm_mode":"off","tc_leaf_aqm":"off"}' > "$HNC_DIR/data/rules.json"
    echo '{"chosen":"cake"}' > "$HNC_DIR/run/qdisc_caps.json"
    if [ "$key" = sqm_mode ]; then echo cake > "$HNC_DIR/external"; else echo on > "$HNC_DIR/external"; fi
    if mkfifo "$path" &&
        tc_note_exec tc_manager set_limit wlan2 5 10 2 192.168.43.5 && [ "$exec_rc" = 0 ] &&
        [ -p "$path" ] && grep -qx LIMIT_VERIFY=verified "$HNC_DIR/output" &&
        rm "$path" && ln -s "$HNC_DIR/external" "$path" &&
        tc_note_exec tc_manager set_limit wlan2 5 15 2 192.168.43.5 && [ "$exec_rc" = 0 ] &&
        [ -L "$path" ] && grep -qx LIMIT_VERIFY=verified "$HNC_DIR/output" &&
        grep -q '^netem delay 0ms' "$HNC_DIR/tc-wlan2.leaf" && grep -q '^netem delay 0ms' "$HNC_DIR/tc-ifb0.leaf" &&
        ! grep -Eq '^tc\|qdisc (add|replace).* cake' "$MOCK_LOG"; then test_pass
    else test_fail "读取了非普通文件或错误覆盖正常叶子 $exec_rc"; fi
    mock_teardown
done

for key in tc_htb_unsupported_logged tc_netem_unsupported_logged uplink_unsupported uplink_unsupported_logged; do
    test_start "能力降级：$key 为管道时保留明确回执与非零码，不能因诊断日志挂住"
    case "$key" in
        tc_htb*) tc_note_case false true true ;;
        tc_netem*) tc_note_case true false true ;;
        *) tc_note_case true true false ;;
    esac
    path="$HNC_DIR/run/$key"
    ok=0
    if mkfifo "$path"; then
        case "$key" in
            tc_htb*) tc_note_exec tc_manager set_limit wlan2 5 10 2 192.168.43.5 &&
                [ "$exec_rc" = 66 ] && grep -qx LIMIT_APPLY_MODE=unsupported "$HNC_DIR/output" && ok=1 ;;
            tc_netem*) tc_note_exec tc_manager set_delay wlan2 5 10 1 0 192.168.43.5 strict &&
                [ "$exec_rc" = 66 ] && grep -qx DELAY_APPLY_MODE=unsupported "$HNC_DIR/output" && ok=1 ;;
            *) tc_note_exec watchdog action tc_uplink_healthy wlan2 5 &&
                [ "$exec_rc" = 8 ] && ok=1 ;;
        esac
    fi
    if [ "$ok" = 1 ] && [ -p "$path" ] && ! grep -Eq '^tc\|(class|qdisc|filter) (add|change|del|replace)' "$MOCK_LOG"; then test_pass
    else test_fail "错误降级、未释放锁或写坏文件 $exec_rc"; fi
    mock_teardown
done
