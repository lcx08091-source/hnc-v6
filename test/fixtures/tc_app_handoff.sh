# 两个出口分别保留各自的 HTB 根。所有命令只访问临时的 tc 和防火墙替身。
. "$HNC_REPO_ROOT/test/fixtures/tc_app_env.sh"

handoff_seed() {
    mock_setup
    tc_app_bind "$HNC_TEST_DIR" 5 20Mbit
    export HNC_IPT_RESTORE="$HNC_DIR/app_restore_mock iptables"
    export HNC_IP6T_RESTORE="$HNC_DIR/app_restore_mock ip6tables"
    mac=02:12:20:30:40:50
    echo ACTIVE:wlan2 > "$HNC_DIR/run/hnc_state"
    echo '{"devices":{"02:12:20:30:40:50":{"mark_id":5,"limit_enabled":true,"down_mbps":20,"app_qos":true}}}' > "$HNC_DIR/data/rules.json"
    echo '{"02:12:20:30:40:50":{"ip":"192.168.43.55","online":true,"iface":"wlan2"}}' > "$HNC_DIR/data/devices.json"
    plan="$HNC_DIR/run/app_qos.plan"
    profile="$HNC_DIR/run/app_qos.profile"
    limits="$HNC_DIR/data/app_limits.flat"
    map="$HNC_DIR/run/ip_app_map.flat"
    classes="$HNC_DIR/app-tc.classes"
    filters="$HNC_DIR/app-tc.filters.1:5"
    xt="$HNC_DIR/app-xt.iptables.mangle"
    xt6="$HNC_DIR/app-xt.ip6tables.mangle"
    slots="$HNC_DIR/run/app_limits.slots.sig"
    printf 'iface wlan2\ndev 5 %s 192.168.43.55\nip 1 203.0.113.17\nip 1 2001:db8:9::17\n' "$mac" > "$plan"
}

handoff_apply() {
    sh "$HNC_DIR/bin/apply_app_$1.sh" > "$HNC_DIR/out" 2>&1
}
