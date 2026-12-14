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
    # 子 shell 不能把变量传回调用方，退出状态也要保留原值。
    return "$app620_rc"
}

app620_limits_fail() {
    # 仅当命令按预期返回时才报告随后的状态核对失败。
    case "$app620_rc" in
        124) test_fail "$1，限速命令超时（6 秒，rc=124）" ;;
        "$2") test_fail "$1，限速命令 rc=$app620_rc，$3" ;;
        *) test_fail "$1，限速命令 rc=$app620_rc（预期 rc=$2）" ;;
    esac
}

app620_untouched() {
    [ "$app620_rc" = 14 ] &&
    [ ! -e "$ar/app_limits.lock" ] && [ ! -e "$ar/app_qos.lock" ] && [ ! -e "$ar/tc_action.lock" ] &&
    ! test -d "$ar"/.al_input.?????? &&
    ! grep -Eq '^tc\|[a-z]+ (add|del|change|replace) |tables\|.* -[AIFDXN] |tables-restore\|' "$MOCK_LOG"
}

test_start "单应用限速：邻居读取失败保留 IPv6 映射，成功空表才撤地址，恢复可补挂"
app620_seed
app620_rules
v6row="2408:8000::55 dev wlan2 lladdr aa:bb:cc:dd:ee:05 REACHABLE"
mock_set_stdout ip "$v6row"
v6chain="$HNC_DIR/app-xt.ip6tables.mangle"
if app620_run limits && grep -q '2408:8000::55' "$v6chain" && cp "$v6chain" "$HNC_DIR/old6" &&
    cp "$ac" "$HNC_DIR/oldtc" && cp "$ar/app_limits.full_state.sig" "$HNC_DIR/oldsig"; then
    # 两次失败均有部分输出，不能把它解释成新表，也不能偷偷改走 PATH。
    printf '#!%s\n' "$HNC_TEST_SH" > "$HNC_DIR/ip-denied"
    cat >> "$HNC_DIR/ip-denied" <<'DENIED_IP'
echo "$*" >> "$HNC_DIR/ip-denied.log"
echo '2408:8000::56 dev wlan2 lladdr aa:bb:cc:dd:ee:05 REACHABLE'
exit 72
DENIED_IP
    chmod 0755 "$HNC_DIR/ip-denied"
    : > "$MOCK_LOG"
    if ! IP_BIN="$HNC_DIR/ip-denied" app620_run limits && app620_untouched &&
        grep -qx -- '-6 neigh show dev wlan2' "$HNC_DIR/ip-denied.log" &&
        grep -qx 'neigh show dev wlan2' "$HNC_DIR/ip-denied.log" &&
        cmp -s "$v6chain" "$HNC_DIR/old6" && cmp -s "$ac" "$HNC_DIR/oldtc" &&
        cmp -s "$ar/app_limits.full_state.sig" "$HNC_DIR/oldsig" && [ -f "$ar/app_limit.dirty" ]; then
        mock_set_stdout ip ""
        if app620_run limits && ! grep -q '2408:8000::55' "$v6chain" &&
            grep -q 'class htb 1:9001 parent 1:5 ' "$ac" && [ ! -e "$ar/app_limit.dirty" ]; then
            mock_set_stdout ip "$v6row"
            if app620_run limits && grep -q '2408:8000::55' "$v6chain"; then test_pass
            else app620_limits_fail "双栈邻居恢复" 0 "未补回 IPv6 映射"; fi
        else app620_limits_fail "双栈邻居空表" 0 "IPv6 映射、IPv4 子树或待恢复标记不符合预期"; fi
    else
        app620_limits_fail "双栈邻居读取失败的拒绝阶段" 14 "邻居查询记录或原状态核对失败"
    fi
else app620_limits_fail "双栈初始建树" 0 "未找到 IPv6 映射或基线备份失败"; fi
mock_teardown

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
            [ -s "$ar/app_limits.devs" ] && [ -f "$ar/app_limit.dirty" ]; then
            if ! app620_rules; then
                test_fail "补齐测试输入失败，尚未执行恢复命令"
            elif app620_run limits && [ ! -e "$ar/app_limit.dirty" ] &&
                grep -q 'class htb 1:9001 parent 1:5 .*ceil 2000kbit' "$ac"; then test_pass
            else app620_limits_fail "补齐输入后恢复" 0 "仍有待恢复标记或未恢复 2000kbit 限速"; fi
        else app620_limits_fail "拒绝异常输入" 14 "旧策略或待恢复标记核对失败"; fi
    else app620_limits_fail "单应用初始建树" 0 "未找到 1:5 下的 1:9001 子类"; fi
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
            case "$f" in
                *.json) echo '{"items":[]}' > "$f" ;;
                *.flat) : > "$f" ;;
                *.tree) echo 'DEV wlan2 5 5 aa:bb:cc:dd:ee:05' > "$f" ;;
                *) echo 'wlan2 5' > "$f" ;;
            esac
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

for mode in fifo link oversized unreadable; do
    for name in data/app_limits.json data/app_limits.flat run/app_limits.devs run/app_limits.tree run/app_qos.state run/app_qos.pending; do
        test_start "应用限速与三档调度共用异常保护 ($name $mode)"
        app620_seed
        echo 'wlan2 5' > "$ar/app_limits.devs"
        echo 'DEV wlan2 5 5 aa:bb:cc:dd:ee:05' > "$ar/app_limits.tree"
        echo 'wlan2 5' > "$ar/app_qos.state"
        : > "$ar/app_qos.plan"
        damaged="$HNC_DIR/$name"
        app620_rc=setup
        if app620_fault "$damaged" "$mode" && before=$(stat -c '%d:%i:%s:%F' "$damaged") &&
            ! app620_run qos && app620_untouched && [ "$before" = "$(stat -c '%d:%i:%s:%F' "$damaged")" ] &&
            ! app620_run limits && app620_untouched && [ -f "$ar/app_limit.dirty" ] &&
            [ "$before" = "$(stat -c '%d:%i:%s:%F' "$damaged")" ] &&
            { [ "$mode" != link ] || grep -qx 'wlan2 5' "$HNC_DIR/foreign"; }; then test_pass
        else test_fail "异常文件被视为空、向内核写入或阻塞，rc=$app620_rc"; fi
        unset APP620_READ_FAULT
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

test_start "三档调度：pending 已有目标且正式状态为空时，重建后仍须发布已核验状态"
app620_seed
echo '{"devices":{"aa:bb:cc:dd:ee:05":{"mark_id":5,"app_qos":true}}}' > "$ad/rules.json"
printf 'iface wlan2\ndev 5 aa:bb:cc:dd:ee:05 192.168.43.55\n' > "$ar/app_qos.plan"
: > "$ar/app_qos.state"
echo 'wlan2 5' > "$ar/app_qos.pending"
if app620_run qos && [ ! -e "$ar/app_qos.pending" ] &&
    grep -qx 'wlan2 5' "$ar/app_qos.state" && grep -q 'class htb 1:a015 parent 1:5 ' "$ac"; then test_pass
else test_fail "清空 pending 后缺少正式状态，rc=$app620_rc"; fi
mock_teardown

test_start "三档调度：未确认的应用限速伴生表不得触发三档批量撤销"
app620_seed
app620_rules
rm "$af"
echo 'wlan2 5' > "$ar/app_qos.state"
: > "$ar/app_qos.plan"
if ! app620_run qos && app620_untouched && grep -qx 'wlan2 5' "$ar/app_qos.state" &&
    [ -f "$ar/app_limit.dirty" ]; then test_pass
else test_fail "输入失配时动了旧树或未通知恢复，rc=$app620_rc"; fi
mock_teardown

test_start "三档调度：撤销一台设备时保留其他设备的待恢复状态"
app620_seed
echo 'wlan2 5' > "$ar/app_qos.state"
printf 'wlan2 5\nwlan2 6\n' > "$ar/app_qos.pending"
if app620_run qos teardown wlan2 5 && [ ! -e "$ar/app_qos.state" ] &&
    [ "$(cat "$ar/app_qos.pending")" = 'wlan2 6' ] &&
    ! grep -Eq 'tables\|.* -[DFX] .*HNC_APP_QOS' "$MOCK_LOG"; then test_pass
else test_fail "误回收其他待恢复对象或未释放本设备，rc=$app620_rc"; fi
mock_teardown

for name in app_limits.applied.sig app_limits.full_state.sig app_limits_inactive.marker app_limit.dirty app_limit.dirty.processing app_qos.plan app_qos.sig; do
    test_start "异常签名、计划和通知文件不得按正常空数据处理 ($name)"
    app620_seed
    case "$name" in app_qos.*) script=qos ;; *) script=limits ;; esac
    if mkfifo "$ar/$name" && ! app620_run "$script" && app620_untouched && [ -p "$ar/$name" ]; then test_pass
    else test_fail "异常路径未拦截或阻塞，rc=$app620_rc"; fi
    mock_teardown
done

test_start "应用限速：解析后、首次内核写入前发生并发保存，应保留新目标等待重放"
app620_seed
app620_rules
mv "$HNC_DIR/bin/tc_restore_plan.sh" "$HNC_DIR/bin/original.sh"
cat > "$HNC_DIR/bin/tc_restore_plan.sh" <<'REPLACE'
sh "$HNC_DIR/bin/original.sh" "$@" || exit 1
if [ "$2" = --app-limits ]; then
    echo 'aa:bb:cc:dd:ee:05 douyin 3' > "$HNC_DIR/data/f.new"
    mv -f "$HNC_DIR/data/f.new" "$HNC_DIR/data/app_limits.flat"
fi
REPLACE
if ! app620_run limits && app620_untouched && [ -f "$ar/app_limit.dirty" ] &&
    grep -qx 'aa:bb:cc:dd:ee:05 douyin 3' "$af"; then test_pass
else test_fail "旧输入覆盖了新目标或改动了内核，rc=$app620_rc"; fi
mock_teardown

test_start "三档调度：合法空计划读取时被新计划替换，不得按旧空计划清理"
app620_seed
echo 'wlan2 5' > "$ar/app_qos.state"
: > "$ar/app_qos.plan"
real_head=$(command -v head)
cat > "$MOCK_BIN_DIR/head" <<REPLACE
#!$HNC_TEST_SH
"$real_head" "\$@" || exit 1
if [ "\$3" = "\$HNC_DIR/run/app_qos.plan" ]; then
    echo 'iface wlan2' > "\$HNC_DIR/run/q.new"
    mv -f "\$HNC_DIR/run/q.new" "\$HNC_DIR/run/app_qos.plan"
fi
REPLACE
chmod +x "$MOCK_BIN_DIR/head"
if ! app620_run qos && app620_untouched && grep -qx 'iface wlan2' "$ar/app_qos.plan" &&
    grep -qx 'wlan2 5' "$ar/app_qos.state"; then test_pass
else test_fail "并发保存的计划未被识别，rc=$app620_rc"; fi
mock_teardown

# 既有状态行也会被其它模块用于保护设备父类。不能只解析第一行后按已知项清空全表。
for name in app_limits.devs app_limits.tree app_qos.state app_qos.pending; do
    test_start "异常归属行不允许触发清场 ($name)"
    app620_seed
    echo 'wlan2 5' > "$ar/app_qos.state"
    : > "$ar/app_qos.plan"
    case "$name" in
        app_limits.tree) printf 'DEV wlan2 5 6 -\nAPP wlan2 1:5 1:9001\n' > "$ar/$name" ;;
        app_limits.devs) printf 'wlan2 5\nwlan2 1\n' > "$ar/$name" ;;
        app_qos.state) printf 'wlan2 5\nwlan2 0\n' > "$ar/$name" ;;
        app_qos.pending) printf 'wlan2 5\nwlan..2 5\n' > "$ar/$name" ;;
    esac
    cp "$ar/$name" "$HNC_DIR/old"
    if ! app620_run limits && app620_untouched && ! app620_run qos && app620_untouched &&
        cmp -s "$ar/$name" "$HNC_DIR/old"; then test_pass
    else test_fail "已知行掩盖无效记录或误删旧状态，rc=$app620_rc"; fi
    mock_teardown
done

test_start "应用限速：恰好 1 MiB 的历史表仍可读取，用户应用 ID 和科学记数法保持兼容"
app620_seed
echo '{"version":1,"items":[{"mac":"aa:bb:cc:dd:ee:05","app_id":"user:test","down_mbps":0.00001}]}' > "$aj"
echo 'aa:bb:cc:dd:ee:05 user:test 1e-05' > "$af"
n=$(stat -c %s "$af")
printf '#' >> "$af"
head -c "$((1048576 - n - 2))" /dev/zero | tr '\000' 'x' >> "$af"
printf '\n' >> "$af"
echo '203.0.113.5 user:test aa:bb:cc:dd:ee:05' > "$ar/ip_app_map.flat"
if [ "$(stat -c %s "$af")" != 1048576 ]; then
    test_fail "历史表大小不符，尚未执行限速命令"
elif app620_run limits &&
    grep -q 'class htb 1:9001 parent 1:5 .*ceil 1kbit' "$ac" &&
    [ ! -e "$ar/app_limit.dirty" ]; then test_pass
else app620_limits_fail "读取 1 MiB 历史表并建树" 0 "未找到 1kbit 子类或仍有待恢复标记"; fi
mock_teardown

test_start "应用状态发布不继承过宽的调用方文件权限"
app620_seed
app620_rules
app620_rc=0
(umask 000; app620_run limits) || app620_rc=$?
app620_mode_error=
if [ "$app620_rc" = 0 ]; then
    for app620_file in app_limits.devs app_limits.tree app_limits_ipstats.flat app_limits.applied.sig; do
        if app620_perm=$(stat -c '%a' "$ar/$app620_file" 2>/dev/null); then
            [ "$app620_perm" = 600 ] && continue
            app620_mode_error="$app620_file 权限为 $app620_perm，预期 600"
        else
            app620_mode_error="无法读取 $app620_file 的权限（stat rc=$?）"
        fi
        break
    done
fi
if [ "$app620_rc" = 0 ] && [ -z "$app620_mode_error" ]; then test_pass
else app620_limits_fail "umask 000 下发布应用状态" 0 "$app620_mode_error"; fi
mock_teardown

test_start "三档调度：计划读完前应用归属表被替换，不得按旧表撤销"
app620_seed
echo 'wlan2 5' > "$ar/app_qos.state"
: > "$ar/app_qos.plan"
real_head=$(command -v head)
cat > "$MOCK_BIN_DIR/head" <<REPLACE
#!$HNC_TEST_SH
"$real_head" "\$@" || exit 1
if [ "\$3" = "\$HNC_DIR/run/app_qos.plan" ]; then
    echo 'wlan2 5' > "\$HNC_DIR/run/new.devs"
    mv -f "\$HNC_DIR/run/new.devs" "\$HNC_DIR/run/app_limits.devs"
fi
REPLACE
chmod +x "$MOCK_BIN_DIR/head"
if ! app620_run qos && app620_untouched && grep -qx 'wlan2 5' "$ar/app_limits.devs" &&
    grep -qx 'wlan2 5' "$ar/app_qos.state"; then test_pass
else test_fail "未识别并发写入的持有者，rc=$app620_rc"; fi
mock_teardown

test_start "三档调度：旧状态含非热点对象时不先拆第一台正常设备"
app620_seed
printf 'wlan2 5\nlo 6\n' > "$ar/app_qos.state"
cp "$ar/app_qos.state" "$HNC_DIR/old"
: > "$ar/app_qos.plan"
if ! app620_run qos && app620_untouched && cmp -s "$ar/app_qos.state" "$HNC_DIR/old" &&
    [ ! -e "$ar/app_qos.pending" ] && ! app620_run qos teardown lo 6 && app620_untouched; then test_pass
else test_fail "回收对象越界或未处理完就清场，rc=$app620_rc"; fi
mock_teardown

# 旧版可能只有设备表，没有树明细。每次重试仍以当轮的内核类和精确过滤器证明归属。
for fault in unreadable foreign leaf; do
    test_start "单口应用撤销中断时保留旧设备表，恢复后补叶并清理 ($fault)"
    app620_seed
    app620_rules
    if ! app620_run limits || ! grep -q 'class htb 1:9001 parent 1:5 ' "$ac"; then
        app620_limits_fail "单口撤销前初始建树" 0 "未找到 1:5 下的 1:9001 子类"
        mock_teardown
        continue
    fi
    rm -f "$aj" "$af" "$ar/app_limits.tree"
    cp "$ar/app_limits.devs" "$HNC_DIR/old"
    : > "$MOCK_LOG"
    case "$fault" in
        unreadable) echo '^class show dev wlan2$' > "$HNC_DIR/app-tc.reject" ;;
        foreign) echo 'class htb 1:9012 parent 1:5 prio 1 rate 1Mbit ceil 1Mbit' >> "$ac" ;;
        leaf) echo '^qdisc .* dev wlan2 parent 1:5 ' > "$HNC_DIR/app-tc.reject" ;;
    esac
    if app620_run limits || [ "$app620_rc" != 14 ] || ! cmp -s "$ar/app_limits.devs" "$HNC_DIR/old" ||
        [ ! -f "$ar/app_limit.dirty" ] || [ -e "$ar/tc_action.lock" ]; then
        app620_limits_fail "单口撤销拒绝阶段" 14 "设备表、待恢复标记或操作锁核对失败"
        mock_teardown
        continue
    fi
    if [ "$fault" != leaf ] && ! app620_untouched; then
        app620_limits_fail "单口撤销拒绝阶段" 14 "内核写入记录、锁或临时目录核对失败"
        mock_teardown
        continue
    fi
    case "$fault" in
        unreadable)
            grep -qx 'tc|class show dev wlan2' "$MOCK_LOG" &&
            grep -q 'class htb 1:9001 parent 1:5 ' "$ac" ;;
        foreign)
            grep -q 'class htb 1:9012 parent 1:5 ' "$ac" &&
            ! grep -Eq '^tc\|(class|filter|qdisc) (del|add|replace|change) ' "$MOCK_LOG" &&
            sed -i '/1:9012 /d' "$ac" ;;
        leaf)
            ! grep -q 'class htb 1:9001 ' "$ac" && grep -qx 'DEV wlan2 5 5 -' "$ar/app_limits.tree" ;;
    esac && rm -f "$HNC_DIR/app-tc.reject" || {
        app620_limits_fail "单口撤销恢复前" 14 "未命中预设故障或未能解除故障"
        mock_teardown
        continue
    }
    app620_run limits &&
    ! grep -Eq 'class htb 1:(9001|9e05) ' "$ac" && grep -q ' parent 1:5$' "$HNC_DIR/app-tc.leaves" &&
    [ ! -e "$ar/app_limits.devs" ] && [ ! -e "$ar/app_limits.tree" ] &&
    [ ! -e "$ar/app_limit.dirty" ] && [ ! -e "$ar/app_limits.applied.sig" ] &&
    test_pass || app620_limits_fail "单口恢复后撤销" 0 "叶队列或应用状态清理结果不符合预期"
    mock_teardown
done
