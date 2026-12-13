#!/system/bin/sh
# 应用策略与设备限速共同持有 1:<cid>。仅读写独立测试目录，不触碰宿主网络。
app_input_setup() {
    export HNC_DIR="$HNC_TEST_DIR"
    ai="$HNC_DIR/data"
    ar="$HNC_DIR/run"
    ap="$HNC_DIR/bin/tc_restore_plan.sh"
    aj="$ai/app_limits.json"; af="$ai/app_limits.flat"
    am=aa:bb:cc:dd:ee:05
    echo '{"devices":{"aa:bb:cc:dd:ee:05":{"mark_id":5},"aa:bb:cc:dd:ee:06":{"mark_id":6}}}' > "$ai/rules.json"
    . "$HNC_DIR/bin/tc_ownership.sh"
}
app_private() {
    ad=$(mktemp -d "$ar/.al_input.XXXXXX") || return 1
    tc_app_prepare_inputs "$ad"
}

test_start "应用只读快照：JSON 顺序、user: 前缀、旧 MAC 格式、指数、数值等价以及零项跳过"
app_input_setup
echo '{"version":1,"items":[{"mac":"AA-BB-CC-DD-EE-05","app_id":"user:Video","down_mbps":1.3e-5},{"app_id":"chat","mac":"aa:bb:cc:dd:ee:05","down_mbps":4},{"mac":"aa:bb:cc:dd:ee:06","app_id":"other","down_mbps":0}]}' > "$aj"
printf '# ignored\n\n%s chat 4.0\n%s user:Video 0.000013\n' "$am" "$am" > "$af"
printf '%s user:Video 1.3e-5\n%s chat 4\n' "$am" "$am" > "$ar/want"
if app_private && cmp -s "$ad/limits" "$ar/want" && tc_app_snapshot_current "$af" "$ad/app_limits.flat" &&
    tc_app_snapshot_current "$ar/app_qos.pending" "$ad/app_qos.pending" &&
    ! tc_app_state_copy "$af" "$ad/limits" && cmp -s "$ad/limits" "$ar/want" &&
    echo "$am chat 1" > "$af" && ! tc_app_snapshot_current "$af" "$ad/app_limits.flat" &&
    ! app_private && ! sh "$ap" - --app-limits "$ar" >/dev/null; then test_pass
else test_fail "计划顺序、数值、原始快照或私有路径校验错误"; fi

test_start "应用只读快照：重建拒绝不一致，撤销保护两份来源，孤立 JSON 仍有归属"
app_input_setup
echo '{"items":[{"mac":"aa:bb:cc:dd:ee:05","app_id":"chat","down_mbps":4}]}' > "$aj"
echo 'aa:bb:cc:dd:ee:06 other 8' > "$af"
if ! app_private && sh "$ap" wlan2 --repairs > "$ar/list" &&
    [ "$(grep -c ' 0 0 1 0 0 0$' "$ar/list")" = 2 ] &&
    rm "$af" && ! app_private &&
    [ "$(sh "$ap" - --app-limits)" = "$am chat 4" ] &&
    sh "$ap" wlan2 --repairs | grep -q "repair $am 5 - 0 0 1 0 0 0" &&
    rm "$aj" && app_private && [ ! -s "$ad/limits" ] &&
    echo "$am chat 2" > "$af" && app_private && [ "$(cat "$ad/limits")" = "$am chat 2" ]; then test_pass
else test_fail "错误拒绝旧版，或计划卡住时把仍有应用目标的父类当成空"; fi

test_start "应用只读快照：非法文档、重复键和错误条目不产生部分输出"
app_input_setup
err=0
for doc in 'null' '{"version":2}' '{"version":"1"}' '{"items":{}}' '{"items":[null]}' \
    '[1,]' '{"items":[1,]}' '{"items":[],}' '{}{}' '{"version":1 "items":[]}' '{"items":[],"items":[]}' \
    '{"items":[{"mac":"aa:bb:cc:dd:ee:05","app_id":"x","down_mbps":2},]}' \
    '{"items":[{"mac":"aa:bb:cc:dd:ee:05","app_id":"x","down_mbps":0,"down_mbps":2}]}' \
    '{"items":[{"mac":"aa:bb:cc:dd:ee:05","app_id":"test","down_mbps":10001}]}' \
    '{"items":[{"mac":"aa:bb:cc:dd:ee:05","app_id":"user:","down_mbps":1}]}' \
    '{"items":[{"mac":"aa:bb:cc:dd:ee:05","app_id":"x","down_mbps":-1}]}' \
    '{"items":[{"mac":"aa:bb:cc:dd:ee:05","app_id":"x","down_mbps":"10"}]}' \
    '{"items":[{"mac":"aa:bb:cc:dd:ee:05","app_id":"x","down_mbps":2},{"mac":"AA-BB-CC-DD-EE-05","app_id":"x","down_mbps":3}]}' ; do
    echo "$doc" > "$aj"
    if sh "$ap" - --app-limits > "$ar/list" 2>/dev/null || [ -s "$ar/list" ]; then err=1; break; fi
done
if [ "$err" = 0 ] && echo '{"version":0,"items":[]}' > "$aj" && app_private && [ ! -s "$ad/limits" ] &&
    echo '{"items":null}' > "$aj" && app_private && [ ! -s "$ad/limits" ]; then test_pass
else test_fail "解析器允许了非法文档或拒绝历史空配置 $doc"; fi

test_start "应用只读快照：空文件可复制，拒绝链接、超界、FIFO，不覆盖已有目标"
app_input_setup
: > "$af"
echo untouched > "$ar/other"
if app_private && [ -f "$ad/app_limits.flat" ] && [ ! -s "$ad/app_limits.flat" ] &&
    ln -s "$ar/other" "$ar/app_qos.pending" && ! tc_app_states_safe "$HNC_DIR" && ! app_private &&
    [ "$(cat "$ar/other")" = untouched ] && rm "$ar/app_qos.pending" &&
    mkfifo "$ar/app_limits.tree" && ! tc_app_states_safe "$HNC_DIR" && ! app_private &&
    rm "$ar/app_limits.tree" && head -c 1048576 /dev/zero | tr '\000' ' ' > "$ar/app_limits.devs" &&
    tc_app_states_safe "$HNC_DIR" && printf a >> "$ar/app_limits.devs" && ! tc_app_states_safe "$HNC_DIR" &&
    ! app_private; then test_pass
else test_fail "文件类型、长度或复制错误"; fi

test_start "应用只读快照：损坏的行不可掩盖其它有效持有者，实时与私有检查一致"
app_input_setup
err=0
for line in 'wlan2' 'wlan2 05' 'wlan2 101' 'wlan2 1' 'wlan2 5 extra' ':ap 5' 'wlan..2 5' 'wlan2. 5'; do
    for f in app_limits.devs app_qos.state app_qos.pending; do
        printf 'wlan2 5\n%s\n' "$line" > "$ar/$f"
        st=0; tc_app_recorded_parent "$ar" wlan2 5 || st=$?
        if [ "$st" != 2 ] || tc_app_states_safe "$HNC_DIR" || app_private; then err=1; break 2; fi
        rm "$ar/$f"
    done
done
for line in 'DEV wlan2 5 1 -' 'APP wlan2 1:5' 'DEF wlan2 1:1 1:9e01' 'unknown wlan2 1:5 1:9001'; do
    echo "$line" > "$ar/app_limits.tree"
    st=0; tc_app_recorded_parent "$ar" wlan2 5 || st=$?
    if [ "$st" != 2 ] || tc_app_states_safe "$HNC_DIR" || app_private; then err=1; break; fi
done
printf 'DEV ap:1 100 1 -\nDEV wlan2 5 5 -\nAPP ap:1 1:100 1:9001\nDEF wlan2 1:6 1:9e06\n' > "$ar/app_limits.tree"
printf 'wlan3 99\r\n\n\t\n' > "$ar/app_qos.pending"
st=0; tc_app_recorded_parent "$ar" wlan2 5 || st=$?
if [ "$err" = 0 ] && [ "$st" = 1 ] && tc_app_states_safe "$HNC_DIR" && app_private &&
    tc_app_recorded_parent "$ad" ap:1 100 && tc_app_recorded_parent "$ad" wlan2 6 &&
    tc_app_recorded_parent "$ad" wlan3 99; then test_pass
else test_fail "错误接纳损坏的运行记录，或把退役 DEV 当成持有者"; fi
unset HNC_DIR
