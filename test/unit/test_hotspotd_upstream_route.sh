#!/system/bin/sh
test_start "hotspotd 路由兜底只选唯一最低 metric 默认上游"
_route_test_bin="$HNC_TEST_DIR/upstream_route_test"
if ! command -v cc >/dev/null 2>&1; then
    test_skip "需要主机 C 编译器"
elif ! _route_log=$(cc -std=gnu11 -Wall -Wextra -Werror -Wcast-align -Wsign-compare \
        -Wno-unused-parameter -ffunction-sections -fdata-sections \
        "$HNC_REPO_ROOT/daemon/hotspotd/test/test_upstream_proc_route.c" \
        -Wl,--gc-sections -pthread -o "$_route_test_bin" 2>&1); then
    test_fail "$_route_log"
elif _route_log=$("$_route_test_bin" 2>&1); then
    test_pass
else
    test_fail "$_route_log"
fi
