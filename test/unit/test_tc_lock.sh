#!/system/bin/sh
# 复现长恢复超过旧 90 秒阈值时，第二个写入者抢走活进程锁。
. "$HNC_REPO_ROOT/test/fixtures/tc_env.sh"

test_start "活进程持有超过 90 秒仍禁止抢锁或下发命令"
tc_state_env
lock="$HNC_DIR/run/tc_action.lock"
mkdir "$lock"
echo "$$ restore 1" > "$lock/owner"
rc=0
tc_state_run ensure_ingress wlan2 > "$HNC_DIR/out" || rc=$?
if [ "$rc" = 12 ] && grep -qx "$$ restore 1" "$lock/owner" && [ ! -s "$MOCK_LOG" ]; then test_pass
else test_fail "锁被抢占或仍下发了命令，rc=$rc"; fi
mock_teardown

test_start "父脚本进入后子脚本可重入，但无法释放父锁"
tc_state_env
lock="$HNC_DIR/run/tc_action.lock"
mkdir "$lock"
echo "$$ device 123" > "$lock/owner"
if HNC_TC_LOCK_HELD=$$ tc_state_run ensure_ingress wlan2 > "$HNC_DIR/out" &&
    grep -qx 'TC_IFB_PATH=verified' "$HNC_DIR/out" && grep -qx "$$ device 123" "$lock/owner"; then test_pass
else test_fail "子脚本未重入或解除了父锁"; fi
mock_teardown

test_start "短暂缺少 owner 时不可抢占新锁"
tc_state_env
lock="$HNC_DIR/run/tc_action.lock"
mkdir "$lock"
rc=0
tc_state_run ensure_ingress wlan2 > "$HNC_DIR/out" || rc=$?
if [ "$rc" = 12 ] && [ -d "$lock" ] && [ ! -s "$MOCK_LOG" ]; then test_pass
else test_fail "在 mkdir / owner 写入之间并发进入"; fi
mock_teardown

test_start "已死持有者及退出中断的回收者可恢复"
tc_state_env
lock="$HNC_DIR/run/tc_action.lock"
mkdir -p "$lock/reclaim"
echo '99999999 dead 1' > "$lock/owner"
echo '99999999' > "$lock/reclaim/owner"
touch -t 200101010000 "$lock/reclaim"
if tc_state_run ensure_ingress wlan2 > "$HNC_DIR/out" &&
    grep -qx 'TC_IFB_PATH=verified' "$HNC_DIR/out" && [ ! -e "$lock" ]; then test_pass
else test_fail "旧代锁未释放"; fi
mock_teardown

test_start "原持有者不能续租或释放身份已变或不完整的锁"
tc_state_env
(
    . "$HNC_DIR/bin/tc_ownership.sh"
    lock="$HNC_DIR/run/tc_action.lock"
    tc_lock_enter restore || exit 1
    echo "$$ replaced 1" > "$lock/owner"
    if tc_lock_verify; then exit 1; fi
    tc_lock_release
    grep -qx "$$ replaced 1" "$lock/owner" || exit 1
    echo "$$ replaced 1" > "$lock/owner"
    : > "$lock/owner"
    tc_lock_release
    [ -d "$lock" ]
) && test_pass || test_fail "旧进程覆盖新 owner 或删除了未确认锁"
mock_teardown

test_start "16 个进程并发回收同一死锁，临界区不可重叠，最终不留锁"
tc_state_env
lock="$HNC_DIR/run/tc_action.lock"
mkdir "$lock"
echo '99999999 dead 1' > "$lock/owner"
i=1
while [ "$i" -le 16 ]; do
    sh -c '
        . "$HNC_DIR/bin/tc_ownership.sh"
        attempt=0
        until tc_lock_enter apply; do
            attempt=$((attempt+1))
            [ "$attempt" -lt 120 ] || exit 2
            sleep 0.02
        done
        mkdir "$HNC_DIR/critical" || exit 3
        sleep 0.025
        tc_lock_verify || exit 4
        rmdir "$HNC_DIR/critical" || exit 5
        echo "$$" >> "$HNC_DIR/finished"
        tc_lock_release
    ' > "$HNC_DIR/worker-$i.log" 2>&1 &
    echo "$!" >> "$HNC_DIR/pids"
    i=$((i+1))
done
ok=1
while read -r worker; do
    wait "$worker" || { echo "worker=$worker rc=$?"; ok=0; }
done < "$HNC_DIR/pids"
if [ "$ok" = 1 ] && [ ! -d "$lock" ] && [ "$(sort -u "$HNC_DIR/finished" | wc -l)" -eq 16 ]; then test_pass
else
    cat "$HNC_DIR"/worker-*.log
    ls -la "$lock" "$lock/reclaim" 2>/dev/null
    cat "$lock/owner" "$lock/reclaim/owner" "$HNC_DIR/finished" 2>/dev/null
    test_fail "多个写者同时进入，或接管后锁未释放"
fi
mock_teardown

for kind in app_qos tc_action; do
    test_start "应用 QoS 遇到持有中的 $kind 不删除活进程锁，并反馈待重试"
    tc_state_env
    printf '#!%s\nexit 0\n' "$HNC_TEST_SH" > "$MOCK_BIN_DIR/usleep"
    chmod +x "$MOCK_BIN_DIR/usleep"
    printf 'iface wlan2\ndev 5 aa:bb:cc:00:00:05 192.168.43.5\n' > "$HNC_DIR/run/app_qos.plan"
    lock="$HNC_DIR/run/$kind.lock"
    mkdir "$lock"
    echo "$$ hold 1" > "$lock/owner"
    rc=0
    sh "$HNC_DIR/bin/apply_app_qos.sh" || rc=$?
    if [ "$rc" = 12 ] && grep -qx "$$ hold 1" "$lock/owner" &&
       ! grep -Eq 'tc\|[^ ]+ (add|replace|del|change)' "$MOCK_LOG" && [ ! -f "$HNC_DIR/run/app_qos.sig" ]; then test_pass
    else test_fail "锁忙被误认为成功或发生并发写入 rc=$rc"; fi
    mock_teardown
done
