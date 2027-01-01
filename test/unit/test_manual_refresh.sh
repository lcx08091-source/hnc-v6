#!/system/bin/sh
test_start "手动刷新需区分新采样、沿用旧值、扫描回执及备用邻居表"
_refresh_node=$(command -v node 2>/dev/null)
if [ -z "$_refresh_node" ]; then
    for _candidate in /opt/node*/bin/node /usr/local/bin/node; do
        [ -x "$_candidate" ] && { _refresh_node="$_candidate"; break; }
    done
fi
if [ -z "$_refresh_node" ]; then
    test_skip "node not found"
elif _out=$("$_refresh_node" "$HNC_REPO_ROOT/test/js/manual_refresh.cjs" 2>&1); then
    test_pass
else
    test_fail "$_out"
fi
