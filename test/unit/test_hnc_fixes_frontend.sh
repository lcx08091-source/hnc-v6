#!/system/bin/sh
# test/unit/test_hnc_fixes_frontend.sh — HNC-01..08 前端修复回归。
# 用 test/js/hnc_fixes_ui.js 从 webroot/js/*.js 抽出真实函数在 node 里跑(模拟 API 记录请求)。
# 其中 handoff-checker 用例直接运行随源码树交付的权威检查器 handoff/check-ui.cjs(fixed 模式)。
# 严格模式: 抽不到函数即失败, 不容忍缺失函数, 也不接受固定返回值式的假实现。

_HNCFIX_STANDALONE=0
if ! command -v test_start >/dev/null 2>&1; then
    _HNCFIX_STANDALONE=1
    HNC_REPO_ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
    export HNC_REPO_ROOT
    . "$HNC_REPO_ROOT/test/lib.sh"
fi

_hncfix_node=$(command -v node 2>/dev/null)
if [ -z "$_hncfix_node" ]; then
    for _c in ${PREFIX:+"$PREFIX/bin/node"} /opt/node*/bin/node /usr/local/bin/node; do
        [ -x "$_c" ] && { _hncfix_node="$_c"; break; }
    done
fi

_hncfix_case() {
    test_start "HNC 前端修复: $1"
    if [ -z "$_hncfix_node" ]; then
        test_skip "node not found"
        return 0
    fi
    _out=$("$_hncfix_node" "$HNC_REPO_ROOT/test/js/hnc_fixes_ui.js" "$HNC_REPO_ROOT" "$1" 2>&1)
    if [ $? -eq 0 ]; then
        test_pass
    else
        test_fail "$_out"
    fi
}

if [ -z "$_hncfix_node" ]; then
    _hncfix_case "(node 不可用)"
else
    _hncfix_cases=$("$_hncfix_node" "$HNC_REPO_ROOT/test/js/hnc_fixes_ui.js" "$HNC_REPO_ROOT" --list 2>/dev/null)
    if [ -z "$_hncfix_cases" ]; then
        test_start "HNC 前端修复: 用例清单"
        test_fail "检查器没有列出任何用例"
    else
        for _hncfix_c in $_hncfix_cases; do
            _hncfix_case "$_hncfix_c"
        done
    fi
fi
