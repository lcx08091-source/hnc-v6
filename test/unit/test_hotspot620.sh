#!/system/bin/sh
# 只测试服务调度和凭据读取，不调用无线设备、SELinux 或网络接口。
hs_fixture() {
    HNC_DIR="$HNC_TEST_DIR"; HNC="$HNC_DIR"; export HNC HNC_DIR
    RULES_JSON="$HNC_DIR/data/rules.json"; RUN="$HNC_DIR/run"
    sed -n '/^HNC_DIR=/,/^get_setting() {/p' "$HNC_REPO_ROOT/bin/hotspot_autostart.sh" | sed '$d' > "$RUN/reader"
    sed -n '/^# ─── 热点自动启动 /,/^# ─── hnc_dpid /p' "$HNC_REPO_ROOT/service.sh" > "$RUN/schedule"
    cat > "$HNC_DIR/bin/hotspot_autostart.sh" <<'WORKER'
[ "$1" != generation ] || { echo none; exit 0; }
echo "$1" >> "$HNC_DIR/run/worker"
exit 8
WORKER
}
hs_schedule() (
    _HNC_MANUAL_RESUME=${1:-0}
    log(){ echo "$*" >> "$RUN/service.log"; }
    check_pause(){ :; }
    sleep(){ :; }
    . "$RUN/schedule"
    wait
)
hs_field() ( . "$RUN/reader"; "$@"; )

test_start "hotspot: boot only honors validated top-level enable and logs incomplete sharing"
hs_fixture
echo '{"devices":{"dummy":{"hotspot_auto":true}}}' > "$RULES_JSON"
hs_schedule
echo '{"hotspot_auto":false,"hotspot_autostart":true}' > "$RULES_JSON"
hs_schedule
echo '{"hotspot_auto":true,"bad":}' > "$RULES_JSON"
hs_schedule
echo '{"hotspot_autostart":true}' > "$RULES_JSON"
hs_schedule 1
hs_schedule
assert_eq start "$(cat "$RUN/worker" 2>/dev/null)" "boot worker count" &&
    assert_contains "$(cat "$RUN/service.log")" "sharing unverified" && test_pass

test_start "hotspot: legacy startup flag and delay, explicit zero, missing and invalid delay"
hs_fixture
echo '{"hotspot_autostart":"true","hotspot_delay_sec":"45"}' > "$RULES_JSON"
hs_schedule
start=$(cat "$RUN/worker" 2>/dev/null)
old=$(hs_field hotspot_delay)
echo '{"nested":{"hotspot_delay":99},"hotspot_delay":0,"hotspot_delay_sec":59}' > "$RULES_JSON"
now=$(hs_field hotspot_delay)
echo '{}' > "$RULES_JSON"
default=$(hs_field hotspot_delay)
echo '{"hotspot_delay":3601}' > "$RULES_JSON"
hs_field hotspot_delay >/dev/null; rc=$?
assert_eq "start 45 0 60" "$start $old $now $default" && assert_ne 0 "$rc" && test_pass

test_start "hotspot: decode Go JSON without nested key injection, preserving escapes and non-BMP text"
hs_fixture
cat > "$RULES_JSON" <<'JSON'
{"nested":{"hotspot_ssid":"wrong","hotspot_pass":"wrong"},"hotspot_ssid":"我家 \u003c\u0026\u003e \ud840\udc00","hotspot_pass":"12345678\"\\\/"}
JSON
ssid=$(hs_field get_rule_str hotspot_ssid)
pass=$(hs_field get_rule_str hotspot_pass)
assert_eq '我家 <&> 𠀀' "$ssid" && assert_eq '12345678"\/' "$pass" && test_pass

test_start "hotspot: malformed or ambiguous credentials cannot fall back to system values"
hs_fixture
echo '{"hotspot_ssid":"bad\u0000","hotspot_pass":12345678}' > "$RULES_JSON"
hs_field get_rule_str hotspot_ssid >/dev/null; ssid=$?
hs_field get_rule_str hotspot_pass >/dev/null; pass=$?
echo '{"unclosed":' > "$RULES_JSON"
hs_field get_rule_str hotspot_pass >/dev/null; invalid=$?
assert_ne 0 "$ssid" && assert_ne 0 "$pass" && assert_ne 0 "$invalid" && test_pass

test_start "hotspot: start path may not inject live SELinux policy or override global routing"
worker="$HNC_REPO_ROOT/bin/hotspot_autostart.sh"
if grep -Eq 'magiskpolicy|sepolicy[[:space:]]+patch|setenforce|sysctl[[:space:]]+-w|>[[:space:]]*/proc/sys/' "$worker"; then
    test_fail "hotspot worker mutates system security or global routing"
else
    test_pass
fi

# 使用假进程表和未就绪的面板。管理器点击在调度之前到达，原启动继续安排一次热点工作。
hs_boot_action() (
    mock_setup
    export HNC_PROC_ROOT="$HNC_DIR/proc" HNC_TEST_MODE=1
    cp "$HNC_REPO_ROOT/action.sh" "$HNC_DIR/action.sh"
    echo 'exit 1' > "$HNC_DIR/service.sh"
    printf '#!%s\nexit 0\n' "$HNC_TEST_SH" > "$MOCK_BIN_DIR/usleep"
    printf '#!%s\nexit 0\n' "$HNC_TEST_SH" > "$MOCK_BIN_DIR/nohup"
    chmod +x "$MOCK_BIN_DIR/usleep" "$MOCK_BIN_DIR/nohup"
    echo '{"hotspot_auto":true}' > "$RULES_JSON"
    mkdir -p "$HNC_PROC_ROOT/9000001" "$HNC_PROC_ROOT/9000002"
    echo 9000001 > "$RUN/service.pid"
    for argv in direct sh "busybox sh" "busybox ash" "toybox sh"; do
        set -- $argv
        [ "$argv" != direct ] || set --
        printf '%s\000' "$@" "$HNC_DIR/service.sh" > "$HNC_PROC_ROOT/9000001/cmdline"
        echo "${1:-service.sh}" > "$HNC_PROC_ROOT/9000001/comm"
        sh "$HNC_DIR/action.sh" > "$RUN/result" && exit 1
        grep -q '正在启动中' "$RUN/result" || { echo "$argv"; exit 1; }
    done
    # 旧哨兵与新启动可短时共存。尚未写入 service.pid 也要找到启动进程。
    cp "$HNC_PROC_ROOT/9000001/cmdline" "$HNC_PROC_ROOT/9000002/cmdline"
    echo 9000002 > "$RUN/sentinel.pid"
    rm -f "$RUN/service.pid"
    sh "$HNC_DIR/action.sh" > "$RUN/result" && exit 1
    grep -q '正在启动中' "$RUN/result" || exit 1
    hs_schedule
    [ "$(cat "$RUN/worker")" = start ] || exit 1
    # 只剩哨兵时可以唤醒。命令文本中的脚本路径也不能阻拦唤醒。
    for argv in 'sh -c' 'busybox ash -c'; do
        printf '%s\000' $argv "$HNC_DIR/service.sh" > "$HNC_PROC_ROOT/9000001/cmdline"
        echo "${argv%% *}" > "$HNC_PROC_ROOT/9000001/comm"
        sh "$HNC_DIR/action.sh" > "$RUN/result" && exit 1
        grep -q '后台唤醒服务' "$RUN/result" || exit 1
    done
)
test_start "开机遇管理器操作时复用已有启动，区分哨兵及命令文本，热点只调度一次"
hs_fixture
if hs_boot_action; then test_pass; else test_fail "误判服务启动状态或错误调度热点"; fi
