#!/system/bin/sh
# 使用内存中的 BPF 表，禁止触碰真实硬件和系统网络设置。
test_start "hotspotd 仅还原自有配额，部分失败可重试，暂停和空闲不重放普通限速"
_power_c_src="$HNC_REPO_ROOT/daemon/hotspotd"
_power_c_tmp="$HNC_TEST_DIR/offload_mock"
if ! command -v cc >/dev/null 2>&1 || [ ! -f /usr/include/linux/bpf.h ]; then
    test_skip "需要主机 cc 和 Linux BPF 头文件"
elif ! mkdir -p "$_power_c_tmp"; then
    test_fail "创建临时目录失败"
elif ! _power_c_log=$(cc -std=gnu11 -D_GNU_SOURCE -Wall -Wextra -Wno-unused-parameter -pthread \
        "$_power_c_src/test/test_offload_power.c" "$_power_c_src/offload/adapter.c" \
        "$_power_c_src/offload/adapter_null.c" "$_power_c_src/offload/quota_journal.c" -o "$_power_c_tmp/test" 2>&1); then
    test_fail "$_power_c_log"
elif _power_c_log=$(cd "$_power_c_tmp" && ./test 2>&1); then
    test_pass
else
    test_fail "$_power_c_log"
fi
