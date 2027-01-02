#!/system/bin/sh
# test/unit/test_framework.sh — 测试框架自检
# 这个测试存在的意义:确保 lib.sh 的 assert/mock 自身工作正常
# 必须 100% 通过,否则任何其他测试结果都不可信

# 负例在独立作用域验收一次失败事件和返回码，外层只登记验收结果。
framework_expect_failure() {
    if (
        events=""
        _hnc_record_test() {
            events="$events$1"
            [ -n "${2:-}" ] || events="${events}-empty"
        }
        "$@" >/dev/null 2>&1
        [ "$?" -eq 1 ] && [ "$events" = fail ]
    ); then
        test_pass
    else
        test_fail "$1 应返回 1 并登记一次有原因的失败"
    fi
}

test_start "assert_eq with equal values"
assert_eq "abc" "abc" "should match" && test_pass

test_start "assert_eq with different values (expect this to FAIL on purpose)"
framework_expect_failure assert_eq "a" "b" "purposely different"

test_start "assert_contains positive case"
assert_contains "hello world" "world" && test_pass

test_start "assert_contains negative case"
framework_expect_failure assert_contains "hello" "xyz"

test_start "assert_file_exists positive"
echo "data" > "$HNC_TEST_DIR/exists.txt"
assert_file_exists "$HNC_TEST_DIR/exists.txt" && test_pass

test_start "assert_file_exists negative"
framework_expect_failure assert_file_exists "$HNC_TEST_DIR/nope.txt"

test_start "assert_json_valid positive"
echo '{"a":1,"b":[2,3]}' > "$HNC_TEST_DIR/test.json"
assert_json_valid "$HNC_TEST_DIR/test.json" && test_pass

test_start "assert_json_valid catches unbalanced braces"
echo '{"a":1' > "$HNC_TEST_DIR/bad.json"
framework_expect_failure assert_json_valid "$HNC_TEST_DIR/bad.json"

test_start "mock_setup creates shell function mocks"
mock_setup
# v3.5.0 alpha-1: mock 现在是 shell function 不是 binary
# 验证 function 已定义
if type iptables 2>&1 | grep -q "function\|is a function\|()"; then
    test_pass
else
    # busybox sh 的 type 输出可能是 "iptables is a shell function"
    # 或者 "function" 关键字。退而求其次:直接调用看是否走 mock
    iptables --test-mock 2>/dev/null
    if [ -f "$MOCK_LOG" ] && grep -q "iptables|--test-mock" "$MOCK_LOG"; then
        test_pass
    else
        test_fail "mock function not active"
    fi
fi
mock_teardown

test_start "mock records command calls"
mock_setup
iptables -t mangle -A FOO -j ACCEPT
iptables -t nat -L
if grep -q "iptables|-t mangle -A FOO" "$MOCK_LOG" && \
   grep -q "iptables|-t nat -L" "$MOCK_LOG"; then
    test_pass
else
    test_fail "mock did not record calls correctly
    log content:
$(cat "$MOCK_LOG")"
fi
mock_teardown

test_start "assert_mock_called positive"
mock_setup
"$TC_BIN" qdisc add dev wlan0 root htb
assert_mock_called "tc|qdisc add dev wlan0 root htb" && test_pass
mock_teardown

test_start "assert_mock_called negative"
mock_setup
"$TC_BIN" qdisc add dev wlan0 root htb
framework_expect_failure assert_mock_called "ip|link"
mock_teardown

test_start "mock_set_stdout produces fixed output"
mock_setup
mock_set_stdout iptables "fake output line 1"
output=$(iptables -L)
assert_eq "fake output line 1" "$output" "stdout should match" && test_pass
mock_teardown

test_start "mock_set_exit produces non-zero exit"
mock_setup
mock_set_exit iptables 2
iptables -L
rc=$?
assert_eq "2" "$rc" "exit code should be 2" && test_pass
mock_teardown

test_start "mock_call_count counts correctly"
mock_setup
iptables -L
iptables -L
iptables -F
count=$(mock_call_count "iptables|-L")
assert_eq "2" "$count" "should count 2 -L calls" && test_pass
mock_teardown
