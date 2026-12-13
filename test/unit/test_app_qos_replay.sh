#!/system/bin/sh
. "$HNC_REPO_ROOT/test/fixtures/tc_app_env.sh"
aq_replay_env() {
    mock_setup
    tc_app_bind "$HNC_TEST_DIR" 5 20Mbit
    echo '{"devices":{"aa:bb:cc:dd:ee:05":{"mark_id":5,"app_qos":true}}}' > "$HNC_DIR/data/rules.json"
    echo '{"aa:bb:cc:dd:ee:05":{"online":true,"ip":"192.168.43.5"}}' > "$HNC_DIR/data/devices.json"
    plan="$HNC_DIR/run/app_qos.plan"
    state="$HNC_DIR/run/app_qos.state"
    sig="$HNC_DIR/run/app_qos.sig"
    base="$HNC_DIR/app-tc"
    classes="$base.classes"
    leaf="$base.leaves"
    root="$base.filters.1:"
    inner="$base.filters.1:5"
    cat > "$plan" <<'PLAN'
iface wlan2
dev 5 aa:bb:cc:dd:ee:05 192.168.43.5
ip 1 1.1.1.1
ip 3 8.8.4.4
ip 1 2408:8000::1
PLAN
}
aq_replay() {
    sh "$HNC_DIR/bin/apply_app_qos.sh" "$@" > "$HNC_DIR/out" 2>&1
}
aq_unchanged() {
    ! grep -Eq '^tc\|[a-z]+ (add|del|change|replace) |tables\|.* -[AIFDXN] ' "$MOCK_LOG"
}
aq_valid() {
    [ "$(grep -c '^class htb 1:a01[567] parent 1:5 ' "$classes")" = 3 ] &&
    [ "$(grep -c '^qdisc .* parent 1:a01[567]$' "$leaf")" = 3 ] &&
    [ "$(grep -c '1:a01[567]$\|1:a01[567] not_in_hw' "$inner")" = 3 ] &&
    grep -q 'pref 50 fw .*classid 1:5' "$root" && grep -qx 'wlan2 5' "$state" && [ -s "$sig" ] &&
    grep -q '^-A HNC_APP_QOS_IP -s 8.8.4.4 .*--set-xmark 0x03000000/' "$HNC_DIR/app-xt.iptables.mangle" &&
    grep -q '^-A HNC_APP_QOS_IP -s 2408:8000::1 .*--set-xmark 0x01000000/' "$HNC_DIR/app-xt.ip6tables.mangle"
}

for fault in missing_owner foreign_pref foreign_child active_delay hidden_jitter expired_policy expired_ip occupied; do
    test_start "应用调度：$fault 不得覆盖外部对象或已启用的弱网"
    aq_replay_env
    case "$fault" in
        expired_policy) echo '{"devices":{"aa:bb:cc:dd:ee:05":{"mark_id":5,"app_qos":false}}}' > "$HNC_DIR/data/rules.json" ;;
        expired_ip) echo '{"aa:bb:cc:dd:ee:07":{"online":true,"ip":"192.168.43.5"}}' > "$HNC_DIR/data/devices.json" ;;
        occupied) echo '{"devices":{"aa:bb:cc:dd:ee:05":{"mark_id":5,"app_qos":true,"sqm_enabled":true}}}' > "$HNC_DIR/data/rules.json" ;;
        missing_owner) rm -f "$HNC_DIR/run/tc_class_owned_wlan2.5.5" "$HNC_DIR/run/tc_root_owned_wlan2" ;;
        foreign_pref) echo 'filter protocol all pref 50 fw chain 0 handle 0x00850000/0x00ff0000 classid 1:77' >> "$root" ;;
        foreign_child) echo 'class htb 1:aeff parent 1:5 prio 0 rate 3Mbit ceil 4Mbit' >> "$classes" ;;
        active_delay) sed -i 's/fq_codel 1005: parent 1:5/netem 1005: parent 1:5 limit 1000 delay 80ms/' "$leaf" ;;
        hidden_jitter)
            sed -i 's/fq_codel 1005: parent 1:5/netem 1005: parent 1:5 limit 1000/' "$leaf"
            echo '5 0 20 0' > "$HNC_DIR/run/tc_netem_wlan2.5" ;;
    esac
    if ! aq_replay && aq_unchanged && [ ! -f "$sig" ]; then test_pass
    else test_fail "错误覆盖了不可变对象或推进了签名"; fi
    mock_teardown
done

for bad in 'dev 05 aa:bb:cc:dd:ee:06' 'dev 5 aa:bb:cc:dd:ee:06' 'dev 2 aa:bb:cc:dd:ee:05' 'ip 2 1.1.1.1' 'ip 1 10.1.1.1/8' 'ip 1 8.8.8.8 -j ACCEPT' 'ip 3 ::zzz' 'iface ../wlan2'; do
    test_start "应用调度：非法或歧义计划 [$bad] 无写入"
    aq_replay_env
    echo "$bad" >> "$plan"
    if ! aq_replay && aq_unchanged && [ ! -f "$state" ]; then test_pass
    else test_fail "非法计划进入了命令路径"; fi
    mock_teardown
done

for fault in class_ack leaf_ack filter_ack root_ack split_v6 xt_ack; do
    test_start "应用调度：$fault 不生成成功签名，依赖恢复后可重新建立"
    aq_replay_env
    case "$fault" in
        class_ack) echo 'class (add|change).*classid 1:a016' > "$base.noop" ;;
        leaf_ack) echo 'qdisc replace.*parent 1:a016 ' > "$base.noop" ;;
        filter_ack) echo 'filter add.*flowid 1:a017' > "$base.noop" ;;
        root_ack) echo 'filter add.*pref 50 ' > "$base.noop" ;;
        split_v6) echo 'filter add .*parent 1: protocol (all|ipv6) ' > "$base.reject" ;;
        xt_ack) echo '.*-A HNC_APP_QOS_IP -s 8.8.4.4' > "$HNC_DIR/app-xt.noop" ;;
    esac
    if ! aq_replay && [ ! -f "$sig" ]; then
        rm -f "$base.noop" "$base.reject" "$HNC_DIR/app-xt.noop"
        if aq_replay && aq_valid; then test_pass
        else test_fail "重试后未能恢复已验证的三档策略"; fi
    else test_fail "底层没有完成操作却报成功"; fi
    mock_teardown
done

test_start "应用调度：重放前检查真实链，即使计划签名不变也重建被移除的叶子和 IP 匹配"
aq_replay_env
if aq_replay && aq_valid; then
    sed -i '/parent 1:a016$/d' "$leaf"
    sed -i '/^-A HNC_APP_QOS_IP -s 8.8.4.4 /d' "$HNC_DIR/app-xt.iptables.mangle"
    if aq_replay && aq_valid; then
        : > "$MOCK_LOG"
        if aq_replay && aq_valid && aq_unchanged; then test_pass
        else test_fail "幂等重放仍有多余更新"; fi
    else test_fail "签名命中掩盖了内核和防火墙漂移"; fi
else test_fail "初始化未完成"; fi
mock_teardown

test_start "应用调度：部分删除失败有痕迹可重试，仅删除精确目标，保留同优先级其他设备"
aq_replay_env
foreign='filter protocol all pref 50 fw chain 0 handle 0x00870000/0x00ff0000 classid 1:7'
echo "$foreign" >> "$root"
if aq_replay && aq_valid && grep -qxF "$foreign" "$root"; then
    : > "$plan"
    echo 'class del .*classid 1:a015' > "$base.reject"
    if ! aq_replay && grep -q '1:a015' "$inner" && grep -qx 'wlan2 5' "$state"; then
        rm -f "$base.reject"
        if aq_replay && grep -qxF "$foreign" "$root" && ! grep -q '1:a01' "$classes" &&
            grep -q 'parent 1:5$' "$leaf" && [ ! -f "$state" ] && [ ! -f "$sig" ] &&
            ! grep -q HNC_APP_QOS "$HNC_DIR/app-xt.iptables.mangle"; then test_pass
        else test_fail "清理残留、误删其他设备或未补回默认叶子"; fi
    else test_fail "删除失败后丢失待清理状态或原分类器"; fi
else test_fail "预置数据被覆盖"; fi
mock_teardown

for hookcase in duplicate before_save false_ack; do
    test_start "应用调度：$hookcase 双栈入口按完整规则去重，保留有条件和相似跳转"
    aq_replay_env
    if ! aq_replay || ! aq_valid; then
        test_fail "初始应用失败"; mock_teardown; continue
    fi
    for t in iptables ip6tables; do
        table="$HNC_DIR/app-xt.$t.mangle"
        cat >> "$table" <<'RULES'
-A FORWARD -j HNC_APP_QOS_MARK
-A FORWARD -i guest0 -j HNC_APP_QOS_MARK
-A POSTROUTING -j HNC_APP_QOS_OTHER
-A POSTROUTING -o guest0 -j HNC_APP_QOS
RULES
        [ "$hookcase" != before_save ] || echo '-A POSTROUTING -j HNC_SAVE' >> "$table"
        echo '-A POSTROUTING -j HNC_APP_QOS' >> "$table"
    done
    : > "$MOCK_LOG"
    good=1
    if [ "$hookcase" = false_ack ]; then
        echo '.*-D FORWARD -j HNC_APP_QOS_MARK$' > "$HNC_DIR/app-xt.noop"
        if aq_replay; then good=0; fi
        rm -f "$HNC_DIR/app-xt.noop"
    fi
    aq_replay && aq_valid || good=0
    for t in iptables ip6tables; do
        table="$HNC_DIR/app-xt.$t.mangle"
        awk '
            $0=="-A FORWARD -j HNC_APP_QOS_MARK" {f++}
            $0=="-A POSTROUTING -j HNC_APP_QOS" {p++; if(save)bad=1}
            $0=="-A FORWARD -i guest0 -j HNC_APP_QOS_MARK" {otherF++}
            $0=="-A POSTROUTING -o guest0 -j HNC_APP_QOS" {otherP++}
            $0=="-A POSTROUTING -j HNC_APP_QOS_OTHER" {similar++}
            $0=="-A POSTROUTING -j HNC_SAVE"{save++}
            END{exit(bad||f!=1||p!=1||otherF!=1||otherP!=1||similar!=1)}' "$table" || good=0
    done
    if grep -Eq ' -[FX] HNC_APP_QOS| -D .*guest0| -D .*QOS_OTHER| -D (FORWARD|POSTROUTING) [0-9]' "$MOCK_LOG"; then good=0; fi
    : > "$MOCK_LOG"
    if [ "$good" = 1 ] && aq_replay && aq_unchanged; then test_pass
    else test_fail "入口数量或顺序不符，未发现写入无效或误碰其他规则"; fi
    mock_teardown
done

aq_no_dynamic() {
    grep -qx 'wlan2 5' "$state" && [ -s "$sig" ] &&
    [ "$(grep -c '^class htb 1:a01[567] parent 1:5 ' "$classes")" = 3 ] &&
    ! grep -q '^-A HNC_APP_QOS_IP -s ' "$HNC_DIR/app-xt.iptables.mangle" "$HNC_DIR/app-xt.ip6tables.mangle"
}

test_start "应用调度：旧档迁移、同代重放和换代撤销，保留设备子树和原计划"
aq_replay_env
marker="$HNC_DIR/run/dpid.lock"
aq_session_replay() {
    aq_replay && aq_valid || return 1
    echo 'HNC1 ready 1797218550000000000' > "$marker"
    exec 4< "$marker"
    flock -n -x 4 4>&4 || return 1
    aq_replay && aq_no_dynamic || return 1
    sed -i '2a\epoch 1797218550000000000' "$plan"
    aq_replay && aq_valid || return 1
    cp "$plan" "$plan.original"
    echo 'HNC1 ready 1797218550000000001' > "$marker"
    aq_replay && aq_no_dynamic && cmp -s "$plan" "$plan.original" || return 1
    sed -i 's/1797218550000000000/1797218550000000001/' "$plan"
    aq_replay && aq_valid || return 1
    echo 'HNC1 reset 1797218550000000002' > "$marker"
    aq_replay && aq_no_dynamic
}
if (aq_session_replay); then test_pass
else test_fail "会话变化后 IP 分类或设备子树不符合预期"; fi
mock_teardown

for bad in 'epoch 9223372036854775808' 'epoch 0000000000000000001' 'epoch 1797218550000000000 x' 'epoch 1' 'epoch abc' 'epoch +797218550000000000'; do
    test_start "应用调度：非法代次 [$bad] 不下发"
    aq_replay_env
    sed -i "2a\\$bad" "$plan"
    if ! aq_replay && aq_unchanged && [ ! -f "$state" ]; then test_pass
    else test_fail "非法代次进入了命令路径"; fi
    mock_teardown
done

test_start "应用调度：防火墙写入之间热点切换，当前轮撤销旧地址并保留设备"
aq_replay_env
{
    echo "#!$HNC_TEST_SH"
    cat <<'MOCK'
case "$*" in
    *"-A HNC_APP_QOS_IP -s 8.8.4.4 "*) echo 'HNC1 reset 1797218550000000001' > "$HNC_DIR/run/dpid.lock" ;;
esac
MOCK
    cat "$HNC_REPO_ROOT/test/fixtures/tc_app_xt.sh"
} > "$MOCK_BIN_DIR/iptables"
if aq_replay && [ "$(cat "$HNC_DIR/run/dpid.lock")" = 'HNC1 reset 1797218550000000001' ] && aq_no_dynamic; then
    test_pass
else test_fail "应用期间切换热点未撤销旧地址或损坏设备策略"; fi
mock_teardown

test_start "应用调度：旧计划与 DHCP 换主并发，撤销旧租约及双栈分类，不拆设备或外部链"
aq_replay_env
aq_lease_switch() {
    local marker="$HNC_DIR/run/dpid.lock" xt="$HNC_DIR/app-xt.iptables.mangle"
    echo 'HNC1 ready 1797218550000000000' > "$marker"
    exec 4< "$marker"
    flock -n -x 4 4>&4 || return 1
    sed -i '2a\epoch 1797218550000000000' "$plan"
    echo '-A HNC_APP_QOS_OTHER -s 1.1.1.1 -j ACCEPT' > "$xt"
    aq_replay && aq_valid && grep -q '^-A HNC_APP_QOS -d 192.168.43.5 ' "$xt" || return 1
    echo '{"aa:bb:cc:dd:ee:07":{"online":true,"ip":"192.168.43.5"},"aa:bb:cc:dd:ee:05":{"online":true,"ip":"192.168.43.8"}}' > "$HNC_DIR/data/devices.json"
    echo 'HNC1 reset 1797218550000000001' > "$marker"
    aq_replay && aq_no_dynamic && ! grep -q '^-A HNC_APP_QOS -d ' "$xt" &&
        grep -q '^-A HNC_APP_QOS_MARK .*--mac-source aa:bb:cc:dd:ee:05 ' "$xt" &&
        grep -qx -- '-A HNC_APP_QOS_OTHER -s 1.1.1.1 -j ACCEPT' "$xt" || return 1
    sed -i 's/192.168.43.5$/192.168.43.8/;s/1797218550000000000/1797218550000000001/' "$plan"
    echo 'HNC1 ready 1797218550000000001' > "$marker"
    aq_replay && aq_valid && grep -q '^-A HNC_APP_QOS -d 192.168.43.8 ' "$xt" &&
        ! grep -q '^-A HNC_APP_QOS -d 192.168.43.5 ' "$xt"
}
if (aq_lease_switch); then test_pass
else test_fail "换主后套用了旧地址、遗留旧分类或未恢复新一代"; fi
mock_teardown

for bad in duplicate late orphan; do
    test_start "应用调度：代次行必须唯一、位于首个 IP 之前且有对应 IP ($bad)"
    aq_replay_env
    case "$bad" in
        duplicate) sed -i '2a\epoch 1797218550000000000
                    2a\epoch 1797218550000000001' "$plan" ;;
        late) echo 'epoch 1797218550000000000' >> "$plan" ;;
        orphan) sed -i '/^ip /d' "$plan"; echo 'epoch 1797218550000000000' >> "$plan" ;;
    esac
    if ! aq_replay && aq_unchanged && [ ! -f "$state" ]; then test_pass
    else test_fail "非法结构进入了命令路径"; fi
    mock_teardown
done
