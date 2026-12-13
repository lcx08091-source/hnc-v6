#!/system/bin/sh
# 只在测试目录操作锁。保留 unlock 的幂等成功契约，但不能拆其他进程的锁。
own_lock="$HNC_REPO_ROOT/bin/hnc_lock.sh"
own_json="$HNC_REPO_ROOT/bin/hnc_json"
own_mac="aa:bb:cc:dd:ee:01"

test_start "mac_unlock and gate_unlock preserve another live owner's directory"
mkdir -p "$HNC_TEST_DIR/run/lock/mac/$own_mac" "$HNC_TEST_DIR/run/lock/gate"
echo "$$" > "$HNC_TEST_DIR/run/lock/mac/$own_mac/pid"
echo "$$" > "$HNC_TEST_DIR/run/lock/gate/pid"
HNC_DIR="$HNC_TEST_DIR" sh "$own_lock" mac_unlock --holder 9999999 "$own_mac"
HNC_DIR="$HNC_TEST_DIR" sh "$own_lock" gate_unlock --holder 9999999
assert_eq "$$" "$(cat "$HNC_TEST_DIR/run/lock/mac/$own_mac/pid" 2>/dev/null)" "foreign mac unlock" && \
    assert_eq "$$" "$(cat "$HNC_TEST_DIR/run/lock/gate/pid" 2>/dev/null)" "foreign gate unlock" && test_pass
HNC_DIR="$HNC_TEST_DIR" sh "$own_lock" mac_unlock --holder "$$" "$own_mac"
HNC_DIR="$HNC_TEST_DIR" sh "$own_lock" gate_unlock --holder "$$"

test_start "hnc_json cannot reclaim live lock after wall clock jump"
own_dir="$HNC_TEST_DIR/run/json.lock"
mkdir -p "$own_dir"
echo "$$" > "$own_dir/pid"
echo 1 > "$own_dir/ts"
printf '%s\n' '{"devices":{}}' > "$HNC_TEST_DIR/data/rules.json"
HNC="$HNC_TEST_DIR" sh "$own_json" set-top "$HNC_TEST_DIR/data/rules.json" after_lock yes str > "$HNC_TEST_DIR/run/after.log" 2>&1 &
own_pid=$!
sleep 1
own_seen="$(cat "$own_dir/pid" 2>/dev/null)"
own_prior="$(cat "$HNC_TEST_DIR/data/rules.json")"
if [ "$own_seen" = "$$" ]; then
    rm -f "$own_dir/pid" "$own_dir/ts"
    rmdir "$own_dir"
fi
wait "$own_pid"
own_rc=$?
assert_eq "$$" "$own_seen" "live lock missing" && \
    assert_eq '{"devices":{}}' "$own_prior" "writer changed file before unlock" && \
    assert_eq "0" "$own_rc" "writer did not recover" && \
    assert_contains "$(cat "$HNC_TEST_DIR/data/rules.json")" "after_lock" && test_pass

test_start "hnc_json never follows a symlink as the flock file"
mkdir -p "$HNC_TEST_DIR/run"
printf '%s\n' 'keep' > "$HNC_TEST_DIR/run/guard"
rm -f "$HNC_TEST_DIR/run/.json_fd"
ln -s "$HNC_TEST_DIR/run/guard" "$HNC_TEST_DIR/run/.json_fd"
HNC="$HNC_TEST_DIR" sh "$own_json" set-top "$HNC_TEST_DIR/data/rules.json" unsafe yes str > "$HNC_TEST_DIR/run/symlink.log" 2>&1
own_rc=$?
assert_eq "keep" "$(cat "$HNC_TEST_DIR/run/guard")" "symlink target changed" && \
    assert_eq "1" "$own_rc" "writer should fail closed" && test_pass
rm -f "$HNC_TEST_DIR/run/.json_fd"

test_start "hnc_json refuses to replace a non-regular JSON target"
mkdir -p "$HNC_TEST_DIR/data/not-file.json"
printf '{}\n' | HNC="$HNC_TEST_DIR" sh "$own_json" replace "$HNC_TEST_DIR/data/not-file.json" >"$HNC_TEST_DIR/run/invalid.log" 2>&1
own_rc=$?
assert_eq "1" "$own_rc" "replace should not claim success for a directory" && \
    assert_eq "" "$(ls -A "$HNC_TEST_DIR/data/not-file.json")" && test_pass

test_start "json_set initializes new files under the shared write lock"
own_test="$HNC_TEST_DIR/first-boot"
own_dir="$own_test/run/json.lock"
mkdir -p "$own_dir" "$own_test/data"
echo "$$" > "$own_dir/pid"
date +%s > "$own_dir/ts"
HNC="$own_test" sh "$HNC_REPO_ROOT/bin/json_set.sh" top hotspot_ssid new > "$own_test/run/output" 2>&1 &
own_pid=$!
sleep 1
own_exists=0
[ ! -e "$own_test/data/rules.json" ] || own_exists=1
printf '%s\n' '{"version":1,"retained":"owner"}' > "$own_test/data/rules.json"
rm -f "$own_dir/pid" "$own_dir/ts"
rmdir "$own_dir"
wait "$own_pid"
own_rc=$?
assert_eq "0" "$own_exists" "writer created file before acquiring lock" && \
    assert_eq "0" "$own_rc" "writer did not recover" && \
    assert_contains "$(cat "$own_test/data/rules.json")" "owner" && \
    assert_contains "$(cat "$own_test/data/rules.json")" "new" && test_pass

test_start "hnc_json refuses to commit after failed durable write"
own_test="$HNC_TEST_DIR/sync-failure"
mkdir -p "$own_test/bin" "$own_test/data"
for own_cmd in fsync toybox busybox sync python3; do
    printf '%s\n' "#!$(command -v sh)" 'exit 1' > "$own_test/bin/$own_cmd"
    chmod +x "$own_test/bin/$own_cmd"
done
printf '%s\n' '{"unchanged":true}' > "$own_test/data/rules.json"
PATH="$own_test/bin:$PATH" HNC="$own_test" HNC_TEST_MODE=1 sh "$own_json" set-top "$own_test/data/rules.json" updated true bool >"$own_test/output" 2>&1
own_rc=$?
assert_eq "1" "$own_rc" "fsync failure should reach caller" && \
    assert_eq '{"unchanged":true}' "$(cat "$own_test/data/rules.json")" "unsafe commit" && \
    assert_file_not_exists "$own_test/run/json.lock" && test_pass

test_start "hnc_json waits for unfinished backup recovery before writing"
own_test="$HNC_TEST_DIR/recovery"
mkdir -p "$own_test/data/.hnc-restore-v1" "$own_test/run"
echo '[]' > "$own_test/data/.hnc-restore-v1/pending"
printf '%s\n' '{"unchanged":true}' > "$own_test/data/rules.json"
HNC="$own_test" sh "$own_json" set-top "$own_test/data/rules.json" pending true bool >"$own_test/output" 2>&1
own_rc=$?
assert_eq "1" "$own_rc" "interrupted transaction requires recovery first" && \
    assert_eq '{"unchanged":true}' "$(cat "$own_test/data/rules.json")" "transaction overwritten" && \
    assert_file_not_exists "$own_test/run/json.lock" && test_pass
