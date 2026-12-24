#!/system/bin/sh
# 通过 ./test/run_all.sh 执行，Node 与其他 WebUI 测试使用相同查找路径。
test_start "KernelSU Next WebUI 桥接回归"
_ksu_node=$(command -v node 2>/dev/null)
if [ -z "$_ksu_node" ]; then
    for _candidate in /opt/node*/bin/node /usr/local/bin/node; do
        [ -x "$_candidate" ] && { _ksu_node="$_candidate"; break; }
    done
fi
if [ -z "$_ksu_node" ]; then
    test_skip "node not found"
elif _ksu_log=$("$_ksu_node" "$HNC_REPO_ROOT/test/js/ksu_bridge.js" 2>&1); then
    test_pass
else
    test_fail "$_ksu_log"
fi

test_start "WebUI 省电刷新、后台切换与录制状态轮询"
if [ -z "$_ksu_node" ]; then
    test_skip "node not found"
elif _poll_log=$("$_ksu_node" "$HNC_REPO_ROOT/test/js/power_poll.js" 2>&1); then
    test_pass
else
    test_fail "$_poll_log"
fi

test_start "WebUI 告警回读与并发写入"
if [ -z "$_ksu_node" ]; then
    test_skip "node not found"
elif _alert_log=$("$_ksu_node" "$HNC_REPO_ROOT/test/js/alerts_state.cjs" 2>&1); then
    test_pass
else
    test_fail "$_alert_log"
fi
