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

test_start "hotspotd 多上游切换、接口过滤与原配额归还"
_upstream_src="$HNC_REPO_ROOT/daemon/hotspotd"
_upstream_tmp="$HNC_TEST_DIR/upstream_selection"
if ! command -v cc >/dev/null 2>&1 || [ ! -f /usr/include/linux/bpf.h ]; then
    test_skip "需要主机 cc 和 Linux BPF 头文件"
elif ! mkdir -p "$_upstream_tmp"; then
    test_fail "创建临时目录失败"
elif ! _route_log=$(cc -std=gnu11 -Wall -Wextra -Werror -Wno-unused-parameter -pthread -I"$_upstream_src" \
        "$_upstream_src/test/test_upstream_selection.c" "$_upstream_src/offload/adapter.c" \
        "$_upstream_src/offload/adapter_null.c" "$_upstream_src/offload/quota_journal.c" -o "$_upstream_tmp/test" 2>&1); then
    test_fail "$_route_log"
elif _route_log=$(cd "$_upstream_tmp" && ./test 2>&1); then
    test_pass
else
    test_fail "$_route_log"
fi
