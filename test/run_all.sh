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
    TEST_FILES=$(find "$HNC_REPO_ROOT/test/$FILTER" -name "test_*.sh" -type f) || exit 2
    TEST_FILES=$(printf '%s\n' "$TEST_FILES" | sort) || exit 2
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
case "$_hnc_suite_dir" in
    /*) ;;
    *) _hnc_suite_dir="$PWD/$_hnc_suite_dir" ;;
esac
readonly _hnc_suite_dir
trap 'rm -rf "$_hnc_suite_dir"' 0
# 用例可能切换目录或清空自己的临时文件，计数保留在上层绝对路径。
export TMPDIR="$_hnc_suite_dir/tmp"
mkdir "$TMPDIR" || exit 2

# 单独读取清单，路径里的空格和通配符保持原样，测试仍可使用标准输入。
while IFS= read -r test_file <&3; do
    rel_path=${test_file#"$HNC_REPO_ROOT"/}
    echo "── $rel_path ──"
    # 在 subshell 里跑,避免测试文件污染主 shell
    # 但 TEST_PASS / TEST_FAIL 等计数需要持久化 → 用临时文件传递
    _hnc_events="$_hnc_suite_dir/events"
    : > "$_hnc_events" || exit 2
    : > "$_hnc_events.failed" || exit 2
    (
        . "$HNC_REPO_ROOT/test/lib.sh"
        # rc30.12.14: 给测试一个可靠的当前测试文件路径.
        # 老逻辑下测试用 "$(dirname $0)/../.." 推 ROOT, 但 source 上下文 $0 是 runner,
        # 导致推出 /tmp/.. 这种错误根. 现在 export HNC_TEST_FILE 让测试优先用它.
        export HNC_TEST_FILE="$test_file"
        _hnc_pending=
        IFS=' ' read -r _hnc_owner _hnc_stat 2>/dev/null < /proc/self/stat || _hnc_owner=
        _hnc_record_test() {
            if [ "$1" = start ]; then
                # 子 Shell 继承 $$。只有它自己开始新用例时才换夹具和未结束标记。
                if [ -n "$_hnc_owner" ] && [ ! /proc/self -ef "/proc/$_hnc_owner" ]; then
                    IFS=' ' read -r _hnc_owner _hnc_stat < /proc/self/stat || exit 2
                    HNC_TEST_DIR="$_hnc_suite_dir/tmp/hnc_test_$_hnc_owner"
                fi
                _hnc_pending="$_hnc_suite_dir/pending.$_hnc_owner"
                printf . >| "$_hnc_pending" || exit 2
            elif [ -s "$_hnc_pending" ]; then
                : >| "$_hnc_pending" || exit 2
            elif [ -n "$_hnc_pending" ] && [ "$1" != fail ]; then
                # 重复的通过或跳过不能抵消另一个未完成的用例。
                return 0
            fi
            # 子 Shell 的计数互不可见，重新加载测试库也会清零。只追加本次事件。
            printf '%s\n' "$1" >> "$_hnc_events" || exit 2
            if [ "$1" = fail ]; then
                printf '%s' "$2" >> "$_hnc_events.failed" || exit 2
            fi
        }
        # 点命令放在最后，保留脚本的退出码和 set -e 行为。
        . "$test_file"
    ) 3<&-
    file_rc=$?
    ftotal=0 fpass=0 ffail=0 fskip=0
    while IFS= read -r event; do
        case "$event" in
            start) ftotal=$((ftotal + 1)) ;;
            pass) fpass=$((fpass + 1)) ;;
            fail) ffail=$((ffail + 1)) ;;
            skip) fskip=$((fskip + 1)) ;;
            *) echo "无效的测试记录 $rel_path" >&2; exit 2 ;;
        esac
    done < "$_hnc_events" || exit 2
    if [ "$ffail" -gt 0 ]; then
        failed=$(cat "$_hnc_events.failed") || exit 2
        TEST_FAILED_NAMES="$TEST_FAILED_NAMES$failed"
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
done 3<<HNC_TEST_LIST
$TEST_FILES
HNC_TEST_LIST

print_test_summary
