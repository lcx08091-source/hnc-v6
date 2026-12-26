#!/system/bin/sh
# 只运行真实回滚脚本的文件事务。健康检测、停进程和蜂窝助手全部使用隔离替身。
if ! command -v test_start >/dev/null 2>&1; then
    HNC_REPO_ROOT=$(cd "$(dirname "$0")/../.." && pwd)
    . "$HNC_REPO_ROOT/test/lib.sh"
fi

_radio_rollback_case() (
    root=$HNC_TEST_DIR/runtime
    helper=$root/daemon/hnc_httpd/hnc_httpd
    marker=$root/data/radio_trial.pending
    mkdir -p "$root/data" "$root/run" || exit 1
    for tree in "$root" "$root/.prev"; do
        mkdir -p "$tree/bin" "$tree/daemon/hnc_httpd" "$tree/webroot" || exit 1
        echo fixture > "$tree/bin/hnc_watchdog"
        echo fixture > "$tree/webroot/index.html"
    done
    echo legacy > "$root/.prev/daemon/hnc_httpd/hnc_httpd"
    echo 6020000 > "$root/.prev/version"
    echo 6029302 > "$root/data/runtime_version"
    echo 5 > "$root/data/rollback.failstreak"
    date +%s > "$root/data/rollback.observing"
    echo current > "$root/bin/hnc_applabel.dex"
    echo "$1" > "$root/mode"
    case "$1" in
        live)
            touch "$root/hnc_httpd.up" "$root/hnc_watchdog.up" "$root/port.up"
            echo 5 > "$root/data/rollback.restarts" ;;
        no-watchdog) touch "$root/hnc_httpd.up" "$root/port.up" ;;
        no-port) touch "$root/hnc_httpd.up" ;;
        no-httpd) touch "$root/port.up" ;;
    esac
    cat > "$root/stub" <<'STUB'
pidfile_pid_matches() { [ -f "$_hnc/$2.up" ]; }
rb_port_listening() { [ -f "$_hnc/port.up" ]; }
rb_stop_core() {
    : > "$_hnc/stopped"
    # 停机过程中才落盘。只在停机前检查会漏掉这条记录。
    if [ "$(cat "$_hnc/mode")" = late ]; then echo private-fixture > "$_hnc/data/radio_trial.pending"; fi
}
STUB
    printf '#!%s\n' "$HNC_TEST_SH" > "$helper"
    cat >> "$helper" <<'STUB'
[ "$#" = 3 ] && [ "$1" = -hnc-dir ] && [ "$3" = -recover-radio ] || exit 65
echo called >> "$2/calls"
[ -e "$2/stopped" ] && [ "$(cat "$2/bin/hnc_applabel.dex")" = current ] || exit 74
case "$(cat "$2/mode")" in
    busy) exit 75 ;;
    silent) exit 0 ;;
    false-receipt) echo HNC_RADIO=verified; exit 0 ;;
    late) rm "$2/data/radio_trial.pending" && echo HNC_RADIO=verified ;;
    *) exit 74 ;;
esac
STUB
    chmod 755 "$helper" || exit 1
    case "$1" in
        legacy|late) ;;
        dangling) ln -s "$root/missing" "$marker" || exit 1 ;;
        *) echo private-fixture > "$marker" ;;
    esac
    case "$1" in
        legacy|missing) rm "$helper" || exit 1 ;;
        linked) mv "$helper" "$root/untrusted" && ln -s "$root/untrusted" "$helper" || exit 1 ;;
    esac
    observe_radio_fixture() {
        HNC_RB_STUB="$root/stub" HNC_RB_LOG="$root/log" HNC_TEST_MODE=1 \
            sh "$HNC_REPO_ROOT/bin/hnc_rollback.sh" observe "$root" >> "$root/output" 2>&1
    }
    case "$1" in
        live|no-watchdog)
            # 连续两轮达到阈值时，本机仍须能打开提醒。核销后照常回滚。
            observe_radio_fixture && observe_radio_fixture &&
                [ ! -e "$root/stopped" ] && [ ! -e "$root/calls" ] &&
                [ ! -e "$root/.rollback-runtime" ] && [ ! -e "$root/data/rollback.pinned" ] &&
                [ ! -e "$root/data/rollback.json" ] && [ -f "$root/data/rollback.observing" ] &&
                [ "$(cat "$marker")" = private-fixture ] && [ "$(cat "$root/data/runtime_version")" = 6029302 ] ||
                exit 1
            rm "$marker" || exit 1 ;;
    esac
    rc=0
    observe_radio_fixture || rc=$?
    [ ! -e "$root/.rollback-runtime" ] && [ -e "$root/stopped" ] || exit 1
    ! grep -q private-fixture "$root/log" "$root/output" || exit 1
    case "$1" in
        legacy|missing|linked|dangling|live|no-watchdog) [ ! -e "$root/calls" ] || exit 1 ;;
        *) [ "$(cat "$root/calls")" = called ] || exit 1 ;;
    esac
    case "$1" in
        legacy|late|live|no-watchdog)
            [ "$rc" = 9 ] && [ ! -e "$marker" ] && [ "$(cat "$helper")" = legacy ] &&
                [ "$(cat "$root/data/runtime_version")" = 6020000 ] &&
                [ "$(cat "$root/data/rollback.pinned")" = 6029302 ] ;;
        *)
            [ "$rc" = 1 ] && [ ! -e "$root/data/rollback.pinned" ] && [ ! -e "$root/data/rollback.json" ] &&
                [ "$(cat "$root/data/runtime_version")" = 6029302 ] &&
                [ "$(cat "$root/bin/hnc_applabel.dex")" = current ] &&
                grep -q 'radio .*pending' "$root/log" || exit 1
            if [ "$1" = dangling ]; then [ -L "$marker" ]; else [ "$(cat "$marker")" = private-fixture ]; fi ;;
    esac
)

for _rr_mode in legacy late busy silent false-receipt missing linked dangling live no-watchdog no-port no-httpd; do
    test_start "自动回滚保护蜂窝恢复记录 ($_rr_mode)"
    if _radio_rollback_case "$_rr_mode"; then test_pass; else test_fail "未经核对切换运行目录或未保留原记录"; fi
done
[ "$TEST_FAIL" -eq 0 ]
