#!/system/bin/sh
# 本机 root 暂停/恢复入口，由管理器直接执行。后端退出后仍可用，绝不挂到 HTTP API。
# 标记放 data/ 而非 tmpfs。写入 pausing 即禁自启，确认清理完成后才改为 paused。
umask 077
BIN_DIR=$(cd "${0%/*}" && pwd) || exit 1
MODDIR=${BIN_DIR%/bin}
HNC_DIR=${HNC_DIR:-/data/local/hnc}
RUN="$HNC_DIR/run"
DATA_DIR="$HNC_DIR/data"
PAUSE_FILE="$DATA_DIR/hnc.paused"
LOCK="$DATA_DIR/hnc_control.lock"
[ -r "$BIN_DIR/hnc_env.sh" ] && . "$BIN_DIR/hnc_env.sh"

# 只返回预定义文案，不把服务错误、日志或调用者参数带入 JSON。
reply() {
    local paused=false ok=true rc=0
    [ -f "$PAUSE_FILE" ] && paused=true
    if [ -n "${2:-}" ]; then ok=false; rc=1; fi
    printf '{"ok":%s,"state":"%s","paused":%s,"error":"%s"}\n' "$ok" "$1" "$paused" "${2:-}"
    exit "$rc"
}
if [ "${HNC_TEST_MODE:-}" != 1 ]; then
    [ "$(id -u)" = 0 ] || reply error '需要本机 root 权限'
    [ "$HNC_DIR" = /data/local/hnc ] || reply error '运行目录异常'
fi
[ -r "$BIN_DIR/hnc_proc.sh" ] || reply error '缺少进程检查工具'
. "$BIN_DIR/hnc_proc.sh"

running() {
    local watchdog_pid
    pidfile_pid_matches "$RUN/httpd.pid" hnc_httpd || return 1
    watchdog_pid=$(cat "$RUN/watchdog.pid" 2>/dev/null) || return 1
    hnc_pid_for_role "$watchdog_pid" watchdog
}
fully_stopped() {
    local d
    # 仅暂停核验时枚举进程，覆盖 PID 文件丢失、启动器及后台哨兵。
    [ -d "$HNC_PROC_ROOT" ] || return 1
    for d in "$HNC_PROC_ROOT"/[0-9]*; do
        hnc_identify_service "${d##*/}" && return 1
    done
    return 0
}
httpd_healthy() {
    local response
    if command -v curl >/dev/null 2>&1; then
        response=$(curl -q -fsS --noproxy '*' --max-time 2 http://127.0.0.1:8444/api/health 2>/dev/null) || return 1
    else
        # 部分 Android 系统只提供 toybox nc，不发送任何管理密钥。
        response=$(printf 'GET /api/health HTTP/1.0\r\nHost: 127.0.0.1:8444\r\nConnection: close\r\n\r\n' |
            timeout 3 nc -w 2 127.0.0.1 8444 2>/dev/null) || return 1
        case "$response" in 'HTTP/1.'?' 200 '*) ;; *) return 1 ;; esac
    fi
    printf '%s\n' "$response" | grep -q '"status"[[:space:]]*:[[:space:]]*"ok"'
}
ready() {
    running && httpd_healthy
}
write_pause() {
    printf '%s\n' "$1" > "$PAUSE_FILE.tmp.$$" && mv -f "$PAUSE_FILE.tmp.$$" "$PAUSE_FILE" ||
        reply error '无法保存暂停状态，请检查存储空间'
}

case "${1:-}" in
    status)
        if [ -d "$LOCK" ]; then
            owner=$(cat "$LOCK/pid" 2>/dev/null)
            case "$owner" in ''|*[!0-9]*|0|1) ;; *)
                if kill -0 "$owner" 2>/dev/null; then
                    case "$(cat "$LOCK.action" 2>/dev/null)" in
                        pause) reply pausing ;;
                        resume) reply resuming ;;
                    esac
                fi ;;
            esac
        fi
        if [ -f "$PAUSE_FILE" ]; then
            [ "$(cat "$PAUSE_FILE")" = paused ] && fully_stopped && reply paused
            reply error '暂停未完成，请重试暂停或恢复服务'
        fi
        running && reply running
        reply stopped ;;
    prepare-620|cancel-620)
        [ "$#" = 1 ] || reply error '降级准备不接受其他参数'
        if [ "${HNC_TEST_MODE:-}" = 1 ]; then
            [ "$HNC_PROC_ROOT" = "$HNC_DIR/proc" ] && [ "$HNC_DIR" != /data/local/hnc ] ||
                reply error '测试目录不完整'
        else
            [ "$HNC_PROC_ROOT" = /proc ] || reply error '进程目录异常'
        fi
        [ -f "$BIN_DIR/hnc_rollback.sh" ] && [ ! -L "$BIN_DIR/hnc_rollback.sh" ] ||
            reply error '缺少回退工具'
        _hnc_import_guard=1
        . "$BIN_DIR/hnc_rollback.sh" || reply error '加载回退工具失败'
        unset _hnc_import_guard
        rb_safe_home "$HNC_DIR" && rb_regular_or_absent "$LOCK.action" &&
            { [ ! -e "$LOCK.action" ] || [ "$(stat -c %h "$LOCK.action")" = 1 ]; } &&
            [ ! -L "$LOCK" ] && [ ! -L "$RUN/lock" ] && [ ! -L "$RUN/lock/mac" ] &&
            [ -f "$PAUSE_FILE" ] && [ ! -L "$PAUSE_FILE" ] &&
            [ "$(cat "$PAUSE_FILE")" = paused ] && fully_stopped ||
            reply error '请先在本机暂停并确认已完全停服'
        ;;
    pause|resume) ;;
    *) reply error '用法：hnc_control.sh pause|resume|status|prepare-620|cancel-620' ;;
esac

[ -d "$DATA_DIR" ] || reply error '未找到 HNC 数据目录'
[ -r "$BIN_DIR/hnc_lock.sh" ] || reply error '缺少锁管理工具'
. "$BIN_DIR/hnc_lock.sh"
# 复用已有的僵尸锁判定。独立锁不放 run/，防止被清理脚本删除。
if ! mkdir "$LOCK" 2>/dev/null; then
    _try_reclaim_stale "$LOCK" && mkdir "$LOCK" 2>/dev/null || reply error '有其他启停操作正在进行，请稍后重试'
fi
resume_pending=0
restore_pause() {
    [ "$resume_pending" = 1 ] || return 0
    # 退出和正常失败共用撤销逻辑。停服过程中收到第二个信号也须完成清理。
    trap '' HUP INT TERM
    resume_pending=0
    perform_pause
}
control_exit() {
    trap '' HUP INT TERM
    # perform_pause 的失败回执会退出，隔离它以确保最后仍能解锁。
    if [ "$resume_pending" = 1 ]; then
        ( restore_pause ) >/dev/null || echo '恢复中断，暂停清理未完成，请重试暂停' >&2
    fi
    rm -f "$LOCK/pid" "$LOCK.action" "$PAUSE_FILE.tmp.$$"
    rmdir "$LOCK" 2>/dev/null
}
trap control_exit EXIT
trap 'exit 1' HUP INT TERM
if [ "$1" = prepare-620 ] || [ "$1" = cancel-620 ]; then
    trap 'if [ ! -L "$LOCK" ] && [ ! -L "$LOCK/pid" ] && [ "$(cat "$LOCK/pid" 2>/dev/null)" = "$$" ]; then
        rm -f "$LOCK/pid" "$LOCK.action"; rmdir "$LOCK" 2>/dev/null
    fi' EXIT
fi
echo "$$" > "$LOCK/pid" && echo "$1" > "$LOCK.action" || reply error '无法记录启停操作'

if [ "$1" = prepare-620 ] || [ "$1" = cancel-620 ]; then
    # 锁次序为本机启停、运行树、httpd 单实例、配置。只把 8 借给单次
    # 离线助手；没有 flock 的机型不尝试跨版本切换。
    command -v flock >/dev/null 2>&1 && rb_take_runtime_lock "$HNC_DIR" ||
        reply error '无法独占运行目录，请确认系统支持 flock 且没有其他升级操作'
    rb_safe_home "$HNC_DIR" && rb_runtime_ok "$HNC_DIR" && fully_stopped ||
        reply error '运行目录或进程状态已变化'
    if [ -e "$HNC_DIR/.prev" ]; then
        rb_known_snapshot "$HNC_DIR/.prev" || reply error '历史快照不完整，请保留现场'
    fi
    helper="$HNC_DIR/daemon/hnc_httpd/hnc_httpd"
    if [ "$1" = cancel-620 ]; then
        record="$HNC_DIR/.hnc-downgrade-620"
        rb_regular_or_absent "$record" || reply error '撤销记录类型异常'
        original_id=
        if [ -f "$record" ]; then
            read -r kind pid version original_id prepared_id extra < "$record" &&
                [ "$kind" = hnc-620-v1 ] && [ -n "$original_id" ] && [ -n "$prepared_id" ] &&
                [ "$version" = "$(cat "$DATA_DIR/runtime_version")" ] && [ -z "$extra" ] ||
                reply error '撤销记录不可读'
            case "$pid" in ''|0*|*[!0-9]*) reply error '撤销记录无效' ;; esac
            archive="$HNC_DIR/.hnc-preserved-620.$pid"
            [ ! -L "$archive" ] && { [ ! -e "$archive" ] || rb_known_snapshot "$archive"; } ||
                reply error '保留的快照不完整，未执行撤销'
        fi
        "$helper" -hnc-dir "$HNC_DIR" -rollback-config=cancel-620 8>&8 &&
            { [ ! -e "$HNC_DIR/.prev" ] || rb_known_snapshot "$HNC_DIR/.prev"; } ||
            reply error '未确认撤销完成，请保留快照和暂停状态'
        case "$original_id" in
            '') ;; # 原快照本来就兼容，无需交换
            -) [ ! -e "$HNC_DIR/.prev" ] && [ ! -L "$HNC_DIR/.prev" ] ||
                reply error '兼容副本仍在使用，未确认撤销' ;;
            *) [ "$original_id" = "$(stat -c '%d:%i' "$HNC_DIR/.prev" 2>/dev/null)" ] ||
                reply error '快照身份回读不符，未确认撤销' ;;
        esac
        reply cancelled_620
    fi
    stage="$HNC_DIR/.hnc-preserved-620.$$"
    [ ! -e "$stage" ] && [ ! -L "$stage" ] || reply error '保留槽已存在，请重试'
    "$helper" -hnc-dir "$HNC_DIR" -rollback-config=prepare-620 8>&8
    rc=$?
    staged_id=
    if [ "$rc" = 10 ]; then
        # 只在不同版本快照确有冲突时复制一次。
        rb_stage_runtime "$HNC_DIR" "$stage" snapshot &&
            staged_id=$(stat -c "%d:%i" "$stage") && [ -n "$staged_id" ] &&
            rb_safe_home "$HNC_DIR" && fully_stopped ||
            reply error '暂存未完成，请检查存储和服务状态'
        "$helper" -hnc-dir "$HNC_DIR" -rollback-config=prepare-620 8>&8
        rc=$?
        # 原子交换失败时仅回收本次创建且仍能核实的完整副本。
        # 交换后的归档已是另一 inode，绝不能按暂存目录清理。
        if [ "$rc" != 0 ] && [ "$staged_id" = "$(stat -c '%d:%i' "$stage" 2>/dev/null)" ]; then
            rb_clear_snapshot "$stage" || reply error '暂存未完成，已保留现场，请勿刷入旧版'
        fi
    fi
    case "$rc" in
        0)
            if [ -e "$HNC_DIR/.prev" ] || [ -e "$DATA_DIR/notifications.json" ] || [ -n "$staged_id" ]; then
                rb_known_snapshot "$HNC_DIR/.prev" && [ ! -e "$HNC_DIR/.prev/data_cfg/notifications.json" ] &&
                    { [ -z "$staged_id" ] || [ "$staged_id" = "$(stat -c '%d:%i' "$HNC_DIR/.prev")" ]; } ||
                    reply error '兼容快照回读不符，请勿刷入旧版'
            fi
            reply prepared_620 ;;
        75) reply error '服务或配置锁忙，请保持暂停后重试' ;;
        *) reply error '未确认降级准备完成。请勿刷入旧版或删除快照，核对终端提示后重试' ;;
    esac
fi

perform_pause() {
    write_pause pausing
    [ -r "$BIN_DIR/cleanup.sh" ] || reply error '缺少暂停清理工具'
    # 升级观察期内，显式停机不能算作守护进程异常退出。
    rm -f "$DATA_DIR/rollback.lastpid_httpd" "$DATA_DIR/rollback.lastpid_watchdog"
    HNC_DIR="$HNC_DIR" HNC_ALLOW_FULL_STOP=1 sh "$BIN_DIR/cleanup.sh" all >/dev/null 2>&1 ||
        reply error '暂停清理未通过核验，请重试或查看 service.log'
    fully_stopped || reply error '仍有 HNC 进程，请重试暂停'
    write_pause paused
}

if [ "$1" = pause ]; then
    if [ "$(cat "$PAUSE_FILE" 2>/dev/null)" = paused ] && fully_stopped; then reply paused; fi
    # 保留可用的本机核对入口。看门狗故障时 HTTPD 仍可能正常。
    # 仅拦截用户主动暂停，不影响恢复失败后的内部清理或离线接手。
    if { [ -e "$DATA_DIR/radio_trial.pending" ] || [ -L "$DATA_DIR/radio_trial.pending" ]; } &&
        pidfile_pid_matches "$RUN/httpd.pid" hnc_httpd && httpd_healthy; then
        reply error '请点「重新检查」返回本机「蜂窝网络」，先核对试用或撤销提醒，再暂停 HNC'
    fi
    perform_pause
    reply paused
fi

# 从运行目录手动执行时只回到已安装模块，不从缓存或 modules_update 执行。
[ "$MODDIR" = "$HNC_DIR" ] && [ "${HNC_TEST_MODE:-}" != 1 ] && MODDIR=/data/adb/modules/hotspot_net_ctl
[ -f "$MODDIR/service.sh" ] && [ ! -e "$MODDIR/disable" ] && [ ! -e "$MODDIR/remove" ] ||
    reply error '请先安装并启用 HNC 模块'
was_paused=0
if [ -f "$PAUSE_FILE" ]; then
    was_paused=1
else
    ready && reply running
    # 正常开机或此前控制器异常退出时，不能与后台启动脚本并发。
    starter=$(cat "$RUN/service.pid" 2>/dev/null)
    hnc_pid_for_role "$starter" service && reply error '服务仍在启动，请稍后检查'
fi
resume_failed() {
    # 仅在原本暂停时回滚，避免意外停止用户此前已运行的服务。
    restore_pause
    reply error "$1"
}
mkdir -p "$HNC_DIR/logs" || reply error '无法创建日志目录'
resume_pending=$was_paused
rm -f "$PAUSE_FILE" || reply error '无法解除暂停'
HNC_RESUME=1 nohup sh "$MODDIR/service.sh" </dev/null >>"$HNC_DIR/logs/service.log" 2>&1 &
starter=$!
# 仅在初始化脚本完成且健康检查成功后报告运行。释放控制锁前处理失败。
i=0
while kill -0 "$starter" 2>/dev/null; do
    [ "$i" -lt 30 ] || resume_failed '启动超时，请查看 service.log'
    sleep 1
    i=$((i + 1))
done
wait "$starter" || resume_failed '服务启动失败，请查看 service.log'
# 慢机上 httpd 可能刚开始监听，留出短暂的就绪窗口。
i=0
while [ "$i" -lt 3 ]; do
    if ready; then
        resume_pending=0
        reply running
    fi
    i=$((i + 1))
    [ "$i" -ge 3 ] || sleep 1
done
resume_failed '服务未通过健康检查，请查看 service.log'
