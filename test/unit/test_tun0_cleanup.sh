#!/system/bin/sh
# 仅运行于临时目录，禁用宿主进程扫描。所有网络命令和停服务逻辑均为替身。
. "$HNC_REPO_ROOT/test/helpers/iptables_mock.sh"
_tun_fixture() {
    test_start "$1"
    mock_setup
    install_iptables_mock "$MOCK_BIN_DIR"
    export HNC_DIR="$HNC_TEST_DIR" HNC_SYS_NET="$HNC_TEST_DIR/net" HNC_PROC_ROOT="$HNC_TEST_DIR/proc"
    mkdir -p "$HNC_PROC_ROOT" "$HNC_SYS_NET" "$HNC_DIR/daemon/hnc_httpd"
    for _f in webui_guard dns_takeover hnc_offload_guard tc_state_snapshot device_detect; do
        echo 'exit 0' > "$HNC_DIR/bin/$_f.sh"
    done
    _db="$HNC_DIR/run/iptables.mangle"
    _out="$HNC_DIR/answer"
    _cli="$HNC_DIR/daemon/hnc_httpd/hnc_httpd"
    _ledger="$HNC_DIR/run/tun0_owned.json"
    _pending="$HNC_DIR/run/tun0_cleanup.pending"
    cat > "$_db" <<'TABLE'
-P FORWARD ACCEPT
-P PREROUTING ACCEPT
-N HNC_SAVE
-N HNC_TUN_GUARD
-N HNC_TUN_LOCAL
-N HNC_TUN_GUARD_BACKUP
-A FORWARD -j HNC_SAVE
-A FORWARD -j HNC_TUN_GUARD
-A PREROUTING -j HNC_TUN_LOCAL
-A FORWARD -j HNC_TUN_GUARD_BACKUP
TABLE
    { printf '#!%s\n' "$HNC_TEST_SH"; cat <<'MOCK'
[ "$#" = 3 ] && [ "$1" = -hnc-dir ] && [ "$2" = "$HNC_DIR" ] && [ "$3" = -cleanup-tun0 ] || exit 3
[ ! -d "$HNC_DIR/run/tc_action.lock" ] || exit 12
echo cleanup >> "$HNC_DIR/calls"
case "$(cat "$HNC_DIR/result" 2>/dev/null)" in
    denied) exit 4 ;;
    silent) exit 0 ;;
    invalid) echo 'HNC_TUN0=verified'; exit 0 ;;
esac
sed -i '/HNC_TUN_\(GUARD\|LOCAL\)$/d' "$HNC_DIR/run/iptables.mangle"
rm -f "$HNC_DIR/run/tun0_owned.json" "$HNC_DIR/run/tun0_cleanup.pending"
echo 'HNC_TUN0=verified'
MOCK
    } > "$_cli"
    chmod +x "$_cli"
}
_tun_run() {
    HNC_ALLOW_FULL_STOP=1 sh "$HNC_DIR/bin/cleanup.sh" "$@" > "$_out" 2>&1
}
_tun_fail() {
    test_fail "$(cat "$_out" "$HNC_DIR/logs/service.log" "$_db" 2>/dev/null)"
}

_tun_fixture "普通转发清理与无归属停机均保留 VPN 规则，只回收独立已知链"
if sh "$HNC_DIR/bin/iptables_manager.sh" cleanup > "$_out" 2>&1 &&
    ! grep -q HNC_SAVE "$_db" && [ "$(grep -c HNC_TUN_ "$_db")" = 6 ] &&
    ! _tun_run rules --daemon && grep -q 'VPN chain ownership unavailable' "$_out" &&
    [ ! -e "$HNC_DIR/calls" ] && [ ! -e "$_pending" ] && [ "$(grep -c HNC_TUN_ "$_db")" = 6 ] &&
    ! grep -Eq '(-D|-F|-X) .*HNC_TUN_' "$MOCK_LOG"; then test_pass
else _tun_fail; fi
mock_teardown

_tun_fixture "HTTPD 手动清理交接后不能宣称完成，保留归属、清理标记和恢复冷却"
echo owned > "$_ledger"
if _tun_run rules --daemon && [ "$(cat "$_out")" = HNC_TUN0=daemon_pending ] &&
    [ ! -e "$HNC_DIR/calls" ] && [ "$(cat "$_ledger")" = owned ] && [ "$(cat "$_pending")" = pending ] &&
    [ -s "$HNC_DIR/run/cleanup_rules.marker" ] && [ ! -e "$HNC_DIR/run/tc_action.lock" ] &&
    ! grep -q HNC_SAVE "$_db" && [ "$(grep -c HNC_TUN_ "$_db")" = 6 ]; then test_pass
else _tun_fail; fi
mock_teardown

_tun_fixture "长清理在移交前刷新交接窗口，后台不能抢先消耗 HTTPD 的成功回执"
echo owned > "$_ledger"
cat > "$HNC_DIR/bin/dns_takeover.sh" <<'MOCK'
dir="$HNC_DIR/run"
[ "$1" = remove ] && [ -f "$dir/tun0_cleanup.pending" ] && [ -d "$dir/tc_action.lock" ] || exit 1
# 用过去的时间戳模拟其他组件耗时超过交接保护窗口，不使用真实延时。
touch -t 200001010000 "$dir/tun0_cleanup.pending"
MOCK
_start=$(date +%s)
if _tun_run rules --daemon && [ "$(cat "$_out")" = HNC_TUN0=daemon_pending ] &&
    [ "$(stat -c %Y "$_pending")" -ge "$_start" ] && [ "$(stat -c %a "$_pending")" = 600 ] &&
    [ "$(cat "$_pending")" = pending ] && [ ! -e "$HNC_DIR/run/tc_action.lock" ]; then test_pass
else _tun_fail; fi
mock_teardown

_tun_fixture "停机清理校验状态和精确回执，工具出错或假成功后均可重试"
echo owned > "$_ledger"
_bad=0
for _effect in denied silent invalid; do
    echo "$_effect" > "$HNC_DIR/result"
    if _tun_run all || [ ! -f "$_pending" ] || [ ! -f "$_ledger" ] || [ "$(grep -c HNC_TUN_ "$_db")" != 6 ]; then _bad=1; fi
done
rm -f "$HNC_DIR/result"
if [ "$_bad" = 0 ] && _tun_run all && [ "$(wc -l < "$HNC_DIR/calls" | tr -d ' ')" = 4 ] &&
    [ ! -e "$_ledger" ] && [ ! -e "$_pending" ] && ! grep -Eq 'HNC_TUN_(GUARD|LOCAL)$' "$_db" &&
    [ "$(grep -c HNC_TUN_GUARD_BACKUP "$_db")" = 2 ]; then test_pass
else _tun_fail; fi
mock_teardown

_tun_fixture "停机不执行经符号链接替换的 HTTPD，手动重试只用安装目录内的程序"
echo owned > "$_ledger"
mv "$_cli" "$HNC_DIR/other"
ln -s "$HNC_DIR/other" "$_cli"
if ! _tun_run all && [ ! -e "$HNC_DIR/calls" ] && [ -f "$_ledger" ] && [ -f "$_pending" ] &&
    rm "$_cli" && mv "$HNC_DIR/other" "$_cli" && _tun_run rules &&
    [ "$(cat "$_out")" = HNC_CLEANUP=verified ] && [ ! -e "$_pending" ] &&
    [ ! -e "$_ledger" ] && [ "$(grep -c HNC_TUN_GUARD_BACKUP "$_db")" = 2 ]; then test_pass
else _tun_fail; fi
mock_teardown
unset HNC_DIR HNC_SYS_NET HNC_PROC_ROOT
