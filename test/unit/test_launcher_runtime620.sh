#!/system/bin/sh
# 只运行源文件中的局部函数。路径重定向到私有测试目录，所有进程信号均替换为计数桩。
test_start "启动器仅操作 HNC 正在使用的普通文件与已核实的持锁进程"
_l620_dir="$HNC_TEST_DIR/launcher620"
if ! command -v cc >/dev/null 2>&1 || ! command -v timeout >/dev/null 2>&1; then
    test_skip "需要 Linux 主机 cc 和 timeout"
elif ! mkdir -p "$_l620_dir" ||
     ! sed -e 's|/data/local/hnc/|./|g' -e 's|"/proc|"./proc|g' \
        "$HNC_REPO_ROOT/src/launcher/hnc_launcher.c" >"$_l620_dir/isolated_launcher.c"; then
    test_fail "启动器隔离副本创建失败"
elif grep -Eq '"/(data|proc)(/|")' "$_l620_dir/isolated_launcher.c"; then
    test_fail "测试副本仍含绝对服务路径"
elif ! _l620_log=$(cc -std=c11 -O2 -D_GNU_SOURCE -D_FILE_OFFSET_BITS=64 \
        -Wall -Wextra -Werror -Wcast-align -Wsign-compare -Wno-unused-parameter \
        -I"$_l620_dir" "$HNC_REPO_ROOT/test/unit/test_launcher_runtime620.c" \
        -o "$_l620_dir/check" 2>&1); then
    test_fail "$_l620_log"
else
    _l620_failed=""
    for _l620_case in counter marker lock alias pid log fifo guard owner adj; do
        _l620_home="$_l620_dir/$_l620_case"
        mkdir -p "$_l620_home/run" "$_l620_home/logs" "$_l620_home/proc" "$_l620_home/bin"
        if ! _l620_log=$(cd "$_l620_home" && timeout 2 ../check "$_l620_case" 2>&1); then
            _l620_failed="$_l620_failed ${_l620_case}[$_l620_log]"
        fi
    done
    if [ -n "$_l620_failed" ]; then
        test_fail "$_l620_failed"
    else
        test_pass
    fi
fi
