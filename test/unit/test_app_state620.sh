#!/system/bin/sh
# 仅在 mock_setup 的临时运行目录与有状态 tc / xtables 替身上操作。
. "$HNC_REPO_ROOT/test/fixtures/tc_app_env.sh"

app620_seed() {
    mock_setup
    tc_app_bind "$HNC_TEST_DIR" 5 5Mbit
    ar="$HNC_DIR/run"
    ad="$HNC_DIR/data"
    af="$ad/app_limits.flat"
    aj="$ad/app_limits.json"
    ac="$HNC_DIR/app-tc.classes"
    echo 'ACTIVE:wlan2' > "$ar/hnc_state"
    echo '{"devices":{"aa:bb:cc:dd:ee:05":{"mark_id":5,"limit_enabled":true,"down_mbps":5}}}' > "$ad/rules.json"
    echo '{"aa:bb:cc:dd:ee:05":{"ip":"192.168.43.55","online":true}}' > "$ad/devices.json"
    echo '203.0.113.5 douyin aa:bb:cc:dd:ee:05' > "$ar/ip_app_map.flat"
}

app620_rules() {
    echo 'aa:bb:cc:dd:ee:05 douyin 2' > "$af"
    echo '{"version":1,"items":[{"mac":"aa:bb:cc:dd:ee:05","app_id":"douyin","down_mbps":2}]}' > "$aj"
}

app620_run() {
    local cmd="$HNC_DIR/bin/apply_app_$1.sh"
    shift
    app620_rc=0
    timeout 6 sh "$cmd" "$@" > "$HNC_DIR/app620.out" 2>&1 || app620_rc=$?
    [ "$app620_rc" = 0 ]
}

app620_untouched() {
    [ "$app620_rc" = 14 ] &&
    [ ! -e "$ar/app_limits.lock" ] && [ ! -e "$ar/app_qos.lock" ] && [ ! -e "$ar/tc_action.lock" ] &&
    ! grep -Eq '^tc\|[a-z]+ (add|del|change|replace) |tables\|.* -[AIFDXN] |tes-restore\|' "$MOCK_LOG"
}

# 先建立一棵真正可见的替身树，保留原叶子与规则签名。错配时不得按空配置拆树。
for fault in missing empty rate app owner corrupt; do
    test_start "单应用限速：JSON 与伴生表异常时保留旧策略，补齐后可重试 ($fault)"
    app620_seed
    app620_rules
    if app620_run limits && grep -q 'class htb 1:9001 parent 1:5 ' "$ac"; then
        cp "$ac" "$HNC_DIR/before"
        : > "$MOCK_LOG"
        case "$fault" in
            missing) rm "$af" ;;
            empty) : > "$af" ;;
            rate) echo 'aa:bb:cc:dd:ee:05 douyin 1' > "$af" ;;
            app) echo 'aa:bb:cc:dd:ee:05 other 2' > "$af" ;;
            owner) echo 'aa:bb:cc:dd:ee:06 douyin 2' > "$af" ;;
            corrupt) echo '{"items":[' > "$aj"; : > "$af" ;;
        esac
        if ! app620_run limits && app620_untouched && cmp -s "$ac" "$HNC_DIR/before" &&
            [ -s "$ar/app_limits.applied.sig" ] && [ -s "$ar/app_limits.tree" ] &&
            [ -s "$ar/app_limits.devs" ] && [ -f "$ar/app_limit.dirty" ] &&
            app620_rules && app620_run limits && [ ! -e "$ar/app_limit.dirty" ] &&
            grep -q 'class htb 1:9001 parent 1:5 .*ceil 2000kbit' "$ac"; then test_pass
        else test_fail "未保护旧限速或修复后未生效，rc=$app620_rc"; fi
    else test_fail "未能建立初始单应用子树，rc=$app620_rc"; fi
    mock_teardown
done

app620_fault() {
    local f=$1 mode=$2
    rm -f "$f"
    case "$mode" in
        fifo) mkfifo "$f" ;;
        link) echo 'wlan2 5' > "$HNC_DIR/foreign"; ln -s "$HNC_DIR/foreign" "$f" ;;
        oversized) head -c 1048577 /dev/zero > "$f" ;;
        unreadable)
            # 以可见的普通文件模拟 open 后读失败，适用于以 root 执行测试的环境。
            echo 'wlan2 5' > "$f"
            export APP620_READ_FAULT="$f"
            for reader in head cat; do
                real=$(command -v "$reader")
                cat > "$MOCK_BIN_DIR/$reader" <<READER
#!$HNC_TEST_SH
for arg in "\$@"; do [ "\$arg" != "\$APP620_READ_FAULT" ] || exit 5; done
exec "$real" "\$@"
READER
                chmod +x "$MOCK_BIN_DIR/$reader"
            done ;;
    esac
}

for mode in fifo link oversized; do
    for name in data/app_limits.json data/app_limits.flat run/app_limits.devs run/app_limits.tree run/app_qos.state; do
        test_start "应用限速与三档调度共用异常保护 ($name $mode)"
        app620_seed
        echo 'wlan2 5' > "$ar/app_limits.devs"
        echo 'DEV wlan2 5 5 aa:bb:cc:dd:ee:05' > "$ar/app_limits.tree"
        echo 'wlan2 5' > "$ar/app_qos.state"
        : > "$ar/app_qos.plan"
        damaged="$HNC_DIR/$name"
        if app620_fault "$damaged" "$mode" && before=$(stat -c '%d:%i:%s:%F' "$damaged") &&
            ! app620_run qos && app620_untouched && [ "$before" = "$(stat -c '%d:%i:%s:%F' "$damaged")" ] &&
            ! app620_run limits && app620_untouched && [ -f "$ar/app_limit.dirty" ] &&
            [ "$before" = "$(stat -c '%d:%i:%s:%F' "$damaged")" ] &&
            { [ "$mode" != link ] || grep -qx 'wlan2 5' "$HNC_DIR/foreign"; }; then test_pass
        else test_fail "异常文件被视为空、向内核写入或阻塞，rc=$app620_rc"; fi
        mock_teardown
    done
done

for mode in fifo unreadable; do
    test_start "应用限速计算签名前核对三档运行状态 ($mode)"
    app620_seed
    app620_rules
    if app620_fault "$ar/app_qos.state" "$mode" &&
        ! app620_run limits && app620_untouched && [ -f "$ar/app_limit.dirty" ] &&
        [ ! -e "$ar/app_limits.applied.sig" ]; then test_pass
    else test_fail "读取失败仍触发安装或等待 FIFO，rc=$app620_rc"; fi
    unset APP620_READ_FAULT
    mock_teardown
done

test_start "三档调度：显式撤销前拒绝损坏的状态链接，恢复后可精确撤销"
app620_seed
echo '{"devices":{"aa:bb:cc:dd:ee:05":{"mark_id":5,"app_qos":true}}}' > "$ad/rules.json"
printf 'iface wlan2\ndev 5 aa:bb:cc:dd:ee:05 192.168.43.55\nip 1 203.0.113.5\n' > "$ar/app_qos.plan"
if app620_run qos && grep -q 'class htb 1:a015 parent 1:5 ' "$ac" &&
    app620_fault "$ar/app_qos.state" link; then
    : > "$MOCK_LOG"
    if ! app620_run qos teardown wlan2 5 && app620_untouched &&
        grep -q 'class htb 1:a015 parent 1:5 ' "$ac" && [ -L "$ar/app_qos.state" ] &&
        rm "$ar/app_qos.state" && cp "$HNC_DIR/foreign" "$ar/app_qos.state" &&
        app620_run qos teardown wlan2 5 && ! grep -q 'class htb 1:a015 ' "$ac"; then test_pass
    else test_fail "显式撤销未保护状态或无法恢复，rc=$app620_rc"; fi
else test_fail "未能建立三档调度，rc=$app620_rc"; fi
mock_teardown

test_start "兼容仅有 flat、数值等价且时间较早的伴生表、空 JSON 清除及全空启动"
app620_seed
app620_rules
rm "$aj"
if app620_run limits && grep -q 'class htb 1:9001 parent 1:5 ' "$ac" &&
    echo '{"items":[{"app_id":"douyin","down_mbps":2.0,"mac":"AA:BB:CC:DD:EE:05"}],"version":1}' > "$aj" &&
    touch -t 202001010000 "$af" && app620_run limits && grep -q 'class htb 1:9001 parent 1:5 ' "$ac" &&
    rm "$af" && echo '{"version":1,"items":[]}' > "$aj" && app620_run limits &&
    ! grep -q 'class htb 1:9001 ' "$ac" && rm "$aj" &&
    app620_run limits && app620_run qos; then test_pass
else test_fail "合法旧数据被拒绝或空配置未撤销，rc=$app620_rc"; fi
mock_teardown
