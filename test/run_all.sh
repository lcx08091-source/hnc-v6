#!/system/bin/sh
# test/run_all.sh — HNC 测试主入口 (版本自 module.prop 动态读取)
#
# 用法:
#   sh test/run_all.sh                    # 跑所有单元测试
#   sh test/run_all.sh unit               # 同上
#   sh test/run_all.sh unit/test_json     # 跑单个测试文件
#   sh test/run_all.sh -v                 # verbose(打印每个 mock 调用)
#
# 退出码:
#   0 = all pass
#   1 = some failed
#   2 = test framework error

# 强制干净 PATH(防止 user app 干扰; 保留 Android 沙箱 $PREFIX/bin 在 /system/bin 之前)
export PATH="${PREFIX:+$PREFIX/bin:}/system/bin:/system/xbin:/vendor/bin:/usr/local/bin:/usr/bin:/bin"

# 仓库根目录(test/ 的父目录)
HNC_REPO_ROOT="$(cd "$(dirname "$0")/.." && pwd)"
export HNC_REPO_ROOT

cd "$HNC_REPO_ROOT" || exit 2

if [ ! -d test/unit ]; then
    echo "ERROR: test/unit directory not found at $HNC_REPO_ROOT/test/unit"
    exit 2
fi

# Source the framework lib
. "$HNC_REPO_ROOT/test/lib.sh"

# 解析参数
FILTER=""
VERBOSE=0
for arg in "$@"; do
    case "$arg" in
        -v|--verbose) VERBOSE=1 ;;
        unit) FILTER="unit" ;;
        unit/*) FILTER="$arg" ;;
        *) FILTER="$arg" ;;
    esac
done

[ -z "$FILTER" ] && FILTER="unit"

_HNC_SUITE_VER="$(awk -F= '$1=="version"{print $2; exit}' "$HNC_REPO_ROOT/module.prop" 2>/dev/null | tr -d '\r')"
echo "════════════════════════════════════════"
echo "  HNC ${_HNC_SUITE_VER:-v6} 测试套件"
echo "  仓库: $HNC_REPO_ROOT"
echo "  过滤: $FILTER"
echo "════════════════════════════════════════"
echo ""

# 找匹配的测试文件
TEST_FILES=""
if [ -f "$HNC_REPO_ROOT/test/$FILTER.sh" ]; then
    TEST_FILES="$HNC_REPO_ROOT/test/$FILTER.sh"
elif [ -d "$HNC_REPO_ROOT/test/$FILTER" ]; then
    TEST_FILES=$(find "$HNC_REPO_ROOT/test/$FILTER" -name "test_*.sh" -type f | sort)
else
    echo "ERROR: filter '$FILTER' matches no files"
    exit 2
fi

# 独立 PID 空间可能分到相同进程号，且仍共享临时文件系统。
# 复用 ./test/lib.sh 选好的可写父目录，计数和用例文件一并按运行隔离。
_hnc_suite_dir=$(mktemp -d "${HNC_TEST_DIR%/*}/hnc.XXXXXX") || {
    echo "无法创建独立的测试临时目录" >&2
    exit 2
}
readonly _hnc_suite_dir
trap 'rm -rf "$_hnc_suite_dir"' 0
export TMPDIR="$_hnc_suite_dir"

# 跑每个测试文件
for test_file in $TEST_FILES; do
    rel_path=${test_file#$HNC_REPO_ROOT/}
    echo "── $rel_path ──"
    # 在 subshell 里跑,避免测试文件污染主 shell
    # 但 TEST_PASS / TEST_FAIL 等计数需要持久化 → 用临时文件传递
    counter_file="$_hnc_suite_dir/counters"
    rm -f "$counter_file"
    (
        . "$HNC_REPO_ROOT/test/lib.sh"
        # rc30.12.14: 给测试一个可靠的当前测试文件路径.
        # 老逻辑下测试用 "$(dirname $0)/../.." 推 ROOT, 但 source 上下文 $0 是 runner,
        # 导致推出 /tmp/.. 这种错误根. 现在 export HNC_TEST_FILE 让测试优先用它.
        export HNC_TEST_FILE="$test_file"
        . "$test_file"
        # 写出计数到临时文件
        echo "$TEST_TOTAL $TEST_PASS $TEST_FAIL $TEST_SKIP" > "$counter_file"
        echo "$TEST_FAILED_NAMES" >> "$counter_file"
    )
    file_rc=$?
    # v5.12: 独立风格的测试(不用 test_start, 失败时直接 exit 1)会在写计数文件前
    # 退出子 shell —— 此前它们的成败都不计入总数, 失败了也显示 ALL PASS。
    # 没有计数文件时按"整个文件 = 1 个用例"记账, 以退出码判定。
    if [ ! -f "$counter_file" ]; then
        TEST_TOTAL=$((TEST_TOTAL + 1))
        if [ "$file_rc" -eq 0 ]; then
            TEST_PASS=$((TEST_PASS + 1))
        else
            TEST_FAIL=$((TEST_FAIL + 1))
            TEST_FAILED_NAMES="$TEST_FAILED_NAMES
  - $rel_path: 独立测试退出码 $file_rc"
        fi
    fi
    if [ -f "$counter_file" ]; then
        read -r ftotal fpass ffail fskip < "$counter_file"
        TEST_TOTAL=$((TEST_TOTAL + ftotal))
        TEST_PASS=$((TEST_PASS + fpass))
        TEST_FAIL=$((TEST_FAIL + ffail))
        TEST_SKIP=$((TEST_SKIP + fskip))
        # 失败名字(从第二行起)
        failed=$(tail -n +2 "$counter_file")
        if [ -n "$failed" ]; then
            TEST_FAILED_NAMES="$TEST_FAILED_NAMES$failed"
        fi
        rm -f "$counter_file"
    fi
done

print_test_summary
