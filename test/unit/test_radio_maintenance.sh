#!/system/bin/sh
# 仅在隔离树运行。电话、进程发现、网络工具和安装目录都由替身提供。
. "$HNC_REPO_ROOT/test/helpers/iptables_mock.sh"
_radio_fixture() {
    test_start "$1"
    mock_setup
    install_iptables_mock "$MOCK_BIN_DIR"
    export HNC_DIR="$HNC_TEST_DIR" HNC_PROC_ROOT="$HNC_TEST_DIR/proc" HNC_SYS_NET="$HNC_TEST_DIR/net"
    export HNC_BACKUP_DIR="$HNC_TEST_DIR/backup"
    mkdir -p "$HNC_PROC_ROOT" "$HNC_SYS_NET" "$HNC_DIR/daemon/hnc_httpd"
    for f in hnc_offload_guard hotspot_autostart webui_guard dns_takeover tc_manager tc_state_snapshot device_detect; do
        echo 'exit 0' > "$HNC_DIR/bin/$f.sh"
    done
    _radio_record="$HNC_DIR/data/radio_trial.pending"
    _radio_helper="$HNC_DIR/daemon/hnc_httpd/hnc_httpd"
    _radio_answer="$HNC_DIR/answer"
    echo mock-private > "$_radio_record"
    { printf '#!%s\n' "$HNC_TEST_SH"; cat <<'MOCK'
[ "$#" = 3 ] && [ "$1" = -hnc-dir ] && [ "$2" = "$HNC_DIR" ] && [ "$3" = -recover-radio ] || exit 65
[ ! -d "$HNC_DIR/run/tc_action.lock" ] || exit 12
echo called >> "$HNC_DIR/calls"
case "$(cat "$HNC_DIR/result" 2>/dev/null)" in
    busy) exit 75 ;;
    incomplete) echo HNC_RADIO=verified; exit 0 ;;
    silent) exit 0 ;;
esac
rm "$HNC_DIR/data/radio_trial.pending" || exit 74
echo HNC_RADIO=verified
MOCK
    } > "$_radio_helper"
    chmod +x "$_radio_helper"
}
_radio_run() {
    HNC_ALLOW_FULL_STOP=1 sh "$HNC_DIR/bin/cleanup.sh" "$@" > "$_radio_answer" 2>&1
}

_radio_fixture "全停先核对原机恢复记录，清规则及无记录时不调用电话助手"
if _radio_run rules && [ -f "$_radio_record" ] && [ ! -e "$HNC_DIR/calls" ] &&
   _radio_run all && [ ! -e "$_radio_record" ] && _radio_run all &&
   [ "$(cat "$HNC_DIR/calls")" = called ] && ! grep -q mock-private "$_radio_answer" "$HNC_DIR/logs/service.log"; then
    test_pass
else test_fail "清理边界或接手失败"; fi
mock_teardown

_radio_fixture "全停保留未核销的原记录，拒绝忙碌、无回执、虚假回执和助手链接"
if echo busy > "$HNC_DIR/result" && ! _radio_run all &&
   echo silent > "$HNC_DIR/result" && ! _radio_run all &&
   echo incomplete > "$HNC_DIR/result" && ! _radio_run all &&
   mv "$_radio_helper" "$HNC_DIR/foreign" && ln -s "$HNC_DIR/foreign" "$_radio_helper" &&
   ! _radio_run all && [ "$(wc -l < "$HNC_DIR/calls")" -eq 3 ] &&
   [ "$(cat "$_radio_record")" = mock-private ] && ! grep -q 'all resources released' "$_radio_answer"; then
    test_pass
else test_fail "未恢复仍报告成功或执行了外部程序"; fi
mock_teardown

_radio_fixture "热重启交由新服务继续核对，不能假报完成，暂停时不得交接"
# 只在测试副本中把重启路径替换为临时安装目录。
sed 's|/data/adb/|$HNC_DIR/install/|g' "$HNC_DIR/bin/cleanup.sh" > "$HNC_DIR/bin/isolated.sh" &&
    mv "$HNC_DIR/bin/isolated.sh" "$HNC_DIR/bin/cleanup.sh" || exit 1
mkdir -p "$HNC_DIR/install/modules/hotspot_net_ctl"
echo 'echo started >> "$HNC_DIR/restarts"' > "$HNC_DIR/install/modules/hotspot_net_ctl/service.sh"
printf '#!%s\n"$@"\n' "$HNC_TEST_SH" > "$MOCK_BIN_DIR/nohup"
chmod +x "$MOCK_BIN_DIR/nohup"
echo busy > "$HNC_DIR/result"
echo pausing > "$HNC_DIR/data/hnc.paused"
if ! _radio_run restart && [ ! -e "$HNC_DIR/restarts" ] &&
   rm "$HNC_DIR/data/hnc.paused" && _radio_run restart &&
   [ "$(cat "$_radio_answer")" = HNC_RADIO=daemon_pending ] && [ -e "$_radio_record" ]; then
    _tries=0
    while [ ! -s "$HNC_DIR/restarts" ] && [ "$_tries" -lt 20 ]; do
        sleep 0.1
        _tries=$((_tries+1))
    done
    if [ "$(cat "$HNC_DIR/restarts")" = started ]; then test_pass
    else test_fail "未重新启动"; fi
else test_fail "热重启未能明确交接"; fi
mock_teardown

_radio_fixture "卸载独立检查旧清理工具遗留的蜂窝记录，不导出记录"
# uninstall.sh 的测试模式只允许 /data 以外的隔离路径。
case "$HNC_DIR" in
    /data/*) test_skip "卸载脚本拒绝 /data 下的测试树" ;;
    *)
        cp "$HNC_REPO_ROOT/uninstall.sh" "$HNC_DIR/uninstall.sh"
        echo 'exit 0' > "$HNC_DIR/bin/cleanup.sh"
        if ! sh "$HNC_DIR/uninstall.sh" > "$_radio_answer" 2>&1 &&
           grep -q 'radio trial recovery pending' "$_radio_answer" &&
           [ "$(cat "$_radio_record")" = mock-private ] && [ ! -d "$HNC_BACKUP_DIR" ] &&
           [ -e "$HNC_DIR/data/hnc.paused" ] &&
           rm "$_radio_record" && ln -s "$HNC_DIR/missing" "$_radio_record" &&
           ! sh "$HNC_DIR/uninstall.sh" > "$_radio_answer" 2>&1 &&
           [ -L "$_radio_record" ] && [ ! -d "$HNC_BACKUP_DIR" ]; then test_pass
        else test_fail "卸载绕过未核销记录"; fi ;;
esac
mock_teardown
