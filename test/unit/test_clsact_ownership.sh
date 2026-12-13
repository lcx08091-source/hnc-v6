#!/system/bin/sh
# 仅模拟 RTNL 和 BPF 接口，不能触碰宿主网络。
test_start "clsact_ctl 按精确句柄、方向、程序名和 direct-action 核验归属及操作结果"
_clsact_test_bin="$HNC_TEST_DIR/clsact_test"
if ! command -v cc >/dev/null 2>&1 || [ ! -f /usr/include/linux/bpf.h ]; then
    test_skip "需要主机 cc 和 Linux BPF 头文件"
elif ! _clsact_log=$(cc -std=c11 -Wall -Wextra -Werror -Wcast-align -Wsign-compare \
        "$HNC_REPO_ROOT/test/unit/test_clsact_ownership.c" -o "$_clsact_test_bin" 2>&1); then
    test_fail "$_clsact_log"
elif _clsact_log=$(cd "$HNC_TEST_DIR" && "$_clsact_test_bin" 2>&1); then
    test_pass
else
    test_fail "$_clsact_log"
fi
