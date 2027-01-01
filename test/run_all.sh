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

# 宿主上的构建工具可能只在 CI 的原始 PATH 可见。仅给 WebUI 检查留出绝对路径。
if [ ! -x /system/bin/sh ]; then
    _hnc_go=$(command -v go 2>/dev/null)
    _hnc_node=$(command -v node 2>/dev/null)
fi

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

if [ -z "$TEST_FILES" ]; then
    echo "ERROR: filter '$FILTER' matches no test scripts" >&2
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
    rm -f "$counter_file" "$counter_file.failed"
    (
        . "$HNC_REPO_ROOT/test/lib.sh"
        # rc30.12.14: 给测试一个可靠的当前测试文件路径.
        # 老逻辑下测试用 "$(dirname $0)/../.." 推 ROOT, 但 source 上下文 $0 是 runner,
        # 导致推出 /tmp/.. 这种错误根. 现在 export HNC_TEST_FILE 让测试优先用它.
        export HNC_TEST_FILE="$test_file"
        _hnc_save_counts() {
            # 频繁截断文件很慢。追加计数快照，失败原因只在发生时写一次。
            printf '%s %s %s %s\n' "$TEST_TOTAL" "$TEST_PASS" "$TEST_FAIL" "$TEST_SKIP" >> "$counter_file" || exit 2
            if [ "$#" -gt 0 ]; then
                printf '%s' "$1" >> "$counter_file.failed" || exit 2
            fi
        }
        # 点命令放在最后，保留脚本的退出码和 set -e 行为。
        . "$test_file"
    )
    file_rc=$?
    ftotal=0 fpass=0 ffail=0 fskip=0
    if [ -f "$counter_file" ]; then
        while read -r _total _passed _failed _skipped; do
            ftotal=$_total fpass=$_passed ffail=$_failed fskip=$_skipped
        done < "$counter_file" || exit 2
        if [ "$ffail" -gt 0 ]; then
            failed=$(cat "$counter_file.failed") || exit 2
            TEST_FAILED_NAMES="$TEST_FAILED_NAMES$failed"
        fi
        rm -f "$counter_file" "$counter_file.failed"
    fi
    # 已开始的用例没有结果时不能打印 ALL PASS，也不能把它当作独立脚本。
    completed=$((fpass + ffail + fskip))
    if [ "$completed" -lt "$ftotal" ]; then
        unfinished=$((ftotal - completed))
        ffail=$((ffail + unfinished))
        TEST_FAILED_NAMES="$TEST_FAILED_NAMES
  - $rel_path: $unfinished 项没有结束，脚本退出码 $file_rc"
    else
        ftotal=$completed
    fi
    # 独立脚本可能直接 exit，也可能正常返回而没有登记用例。两者都按文件计一例。
    # 已记成功或跳过后又返回错误，补记一次失败。已有失败则保留原用例和原因。
    if [ "$file_rc" -ne 0 ] && [ "$ffail" -eq 0 ]; then
        ftotal=$((ftotal + 1))
        ffail=1
        TEST_FAILED_NAMES="$TEST_FAILED_NAMES
  - $rel_path: 测试脚本退出码 $file_rc"
    elif [ "$ftotal" -eq 0 ] && [ "$ffail" -eq 0 ]; then
        ftotal=1 fpass=1
    fi
    TEST_TOTAL=$((TEST_TOTAL + ftotal))
    TEST_PASS=$((TEST_PASS + fpass))
    TEST_FAIL=$((TEST_FAIL + ffail))
    TEST_SKIP=$((TEST_SKIP + fskip))
done

print_test_summary
