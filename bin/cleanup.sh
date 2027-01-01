#!/system/bin/sh

# v3.5.0 alpha-0: PATH 健壮性,见 service.sh
[ -z "$HNC_SKIP_PATH_HARDENING" ] && [ -z "$HNC_TEST_MODE" ] && export PATH=/system/bin:/system/xbin:/vendor/bin:$PATH:/data/local/hnc/bin
# cleanup.sh — HNC 资源完全释放
# 在模块禁用/卸载/手动调用时执行，确保无残留进程和规则

HNC_DIR=${HNC_DIR:-/data/local/hnc}
if [ -f "$HNC_DIR/bin/hnc_env.sh" ]; then
    . "$HNC_DIR/bin/hnc_env.sh"
elif [ -f "${0%/*}/hnc_env.sh" ]; then
    . "${0%/*}/hnc_env.sh"
fi
if [ -f "${0%/*}/hnc_proc.sh" ]; then
    . "${0%/*}/hnc_proc.sh"
else
    . "$HNC_DIR/bin/hnc_proc.sh"
fi
umask 077
RUN=$HNC_DIR/run
LOG=$HNC_DIR/logs/service.log

mkdir -p "$HNC_DIR/logs" 2>/dev/null
log() { echo "[$(date '+%Y-%m-%d %H:%M:%S' 2>/dev/null)] [CLEANUP] $1" >> "$LOG" 2>/dev/null; }

# rc3 修 N-15: mode dispatch
# rules   - 只清 tc/iptables 规则, 保留进程 + JSON 数据 (WebUI "清空限速规则")
# all     - 全清 + 杀所有进程 (默认, 模块卸载用)
# restart - 停机并清理，核验通过且未暂停时才重新启动服务
# 旧行为等价于 MODE=all, 向后兼容: 无参 = all
MODE="${1:-all}"
case "$MODE" in
    rules|all|restart|safe_release) ;;
    *)
        echo "cleanup.sh: unknown mode '$MODE' (rules|all|restart|safe_release)" >&2
        exit 2
        ;;
esac
log "=== Cleanup started (mode=$MODE) ==="

# v5.3.0-rc13 safety gate:
# Historical WebUI/old hnc_httpd calls cleanup.sh all for the visible
# “释放所有资源” button.  That killed hnc_httpd/watchdog and made re-entry fail.
# Treat bare all as safe restart unless a real uninstall/full-stop path opts in.
if [ "$MODE" = "all" ] && [ "${HNC_ALLOW_FULL_STOP:-0}" != "1" ] && [ "${HNC_UNINSTALL:-0}" != "1" ]; then
    MODE=restart
    log "all mode without HNC_ALLOW_FULL_STOP/HNC_UNINSTALL: using safe restart"
fi

if [ "$MODE" = "safe_release" ]; then
    MODE=restart
    log "safe_release alias: restart only after verified cleanup"
fi

# 完整停机与热重启都要先冻结写者，再通过仍存活的 hotspotd 撤销加速兜底。
cleanup_rc=0
cleanup_error() {
    cleanup_rc=1
    log "ERROR: $1"
    printf '%s\n' "$1" >&2
}

# 热重启只能使用管理器已启用的当前模块。旧版路径缓存及待重启安装目录
# 不能用于选择要启动的版本。交接共享和启动之前分别复核。
SERVICE_SH="/data/adb/modules/hotspot_net_ctl/service.sh"
restart_available() {
    local installed="${SERVICE_SH%/*}"
    [ -d "$installed" ] && [ ! -L "$installed" ] &&
        [ -f "$SERVICE_SH" ] && [ ! -L "$SERVICE_SH" ] &&
        [ ! -e "$installed/disable" ] && [ ! -L "$installed/disable" ] &&
        [ ! -e "$installed/remove" ] && [ ! -L "$installed/remove" ] &&
        [ ! -e "$HNC_DIR/data/hnc.paused" ] && [ ! -L "$HNC_DIR/data/hnc.paused" ]
}

# 进程清理可能在 HTTPD 完成电话服务回读前将其强停。只在停机时接手，
# 恢复记录由原生控制器在实例锁下核销，shell 不读取内容也不删除。
_radio_pending=0
_radio_evidence() {
    [ -e "$HNC_DIR/data/radio_trial.pending" ] || [ -L "$HNC_DIR/data/radio_trial.pending" ]
}
_recover_radio() {
    local helper="$HNC_DIR/daemon/hnc_httpd/hnc_httpd" receipt
    _radio_evidence || return 0
    [ ! -L "$HNC_DIR" ] && [ ! -L "$HNC_DIR/data" ] && [ ! -L "$HNC_DIR/daemon" ] &&
        [ ! -L "$HNC_DIR/daemon/hnc_httpd" ] && [ ! -L "$helper" ] && [ -f "$helper" ] && [ -x "$helper" ] &&
        receipt=$("$helper" -hnc-dir "$HNC_DIR" -recover-radio 2>>"$LOG") &&
        [ "$receipt" = HNC_RADIO=verified ] && ! _radio_evidence
}

if [ "$MODE" = "all" ] || [ "$MODE" = "restart" ]; then
# ── 1. 停止所有 HNC 进程 (rules 模式跳过) ────────────────────
# rc3.1.33 修 #20: watchdog 提到首位.
# 之前顺序 `hotspotd watchdog detect ...` 错: 先杀 hotspotd, 但 watchdog 还活,
# 在下一行 kill watchdog 之前的 ms 窗口内 watchdog 的 check_services 可能看到
# hotspotd.pid 文件被删 → 触发 hotspotd 重启 → cleanup 完成后 hotspotd 复活.
# 正确做法: 先杀看护进程 (watchdog), 再杀被看护的子进程, 避免被 "复活".
# netmon/api 是 v3.x 历史残留 (api/server.sh 已弃用), 保留只是为了清理可能的旧
# 残留 PID 文件, 不会真有进程在跑.
#
# rc3.1.34 修 #21: 之前 `kill PID` (SIGTERM) + `sleep 1` 不等真死, 直接走下面
# tc/iptables 清理. hotspotd 收 SIGTERM 后进 cleanup 路径会调 mdns_worker stop
# (Bug #8: 最坏阻塞 25.6s 等队列任务跑完), 期间 socket 还存在 / 可能还在写
# devices.json. 我们 cleanup 已经在删 socket / 清 tc 规则 → 竞态.
# 修法: 收集所有要杀的 PID, SIGTERM 后 polling kill -0 等死, 最多 3s,
# 仍活的升级 SIGKILL. SIGKILL 内核直接回收, hotspotd 没机会跑 mdns_worker stop,
# 但反正我们要 cleanup 全清, 子进程清理路径跑完跑半都无关紧要.
_cleanup_stop_group() {
PIDS_TO_WAIT=""
# v5.33 / RC2: 只列现在还有人写的 pidfile, 强制纯数字正整数校验 + 排除 $$/$PPID + pid_matches 精确身份核验!
for pidfile in "$@"; do
    [ -f "$RUN/$pidfile.pid" ] && [ ! -L "$RUN/$pidfile.pid" ] || continue
    PID=$(head -c 32 < "$RUN/$pidfile.pid" 2>/dev/null) || continue
    PID=${PID%"${_HNC_PROC_CR:-}"}
    # 两个 C 进程在 PID 文件本身持有单实例锁，不能提前删除。
    case "$pidfile" in dpid_guard|hotspotd) ;; *) rm -f "$RUN/$pidfile.pid" ;; esac
    case "$PID" in ''|*[!0-9]*|0*|1) continue ;; esac
    [ "${#PID}" -le 10 ] || continue
    [ "$PID" = "$$" ] && continue
    [ -n "${PPID:-}" ] && [ "$PID" = "$PPID" ] && continue
    if hnc_pid_for_role "$PID" "$pidfile" && kill -0 "$PID" 2>/dev/null; then
        kill "$PID" 2>/dev/null
        log "TERM $pidfile (PID=$PID)"
        PIDS_TO_WAIT="$PIDS_TO_WAIT $PID:$pidfile"
    fi
done

# 等所有 PID 真死, 最多 3s (30 轮 × 100ms)
WAIT_ROUND=0
while [ $WAIT_ROUND -lt 30 ]; do
    STILL_ALIVE=""
    for entry in $PIDS_TO_WAIT; do
        pid_only=${entry%%:*}
        case "$pid_only" in ''|*[!0-9]*|0|1) continue ;; esac
        if kill -0 "$pid_only" 2>/dev/null; then
            STILL_ALIVE="$STILL_ALIVE $entry"
        fi
    done
    [ -z "$STILL_ALIVE" ] && break
    PIDS_TO_WAIT="$STILL_ALIVE"
    # busybox sleep 支持小数; toybox 也支持
    sleep 0.1 2>/dev/null || sleep 1
    WAIT_ROUND=$((WAIT_ROUND + 1))
done

# 仍活的: SIGKILL
for entry in $PIDS_TO_WAIT; do
    pid_only=${entry%%:*}
    name_only=${entry#*:}
    case "$pid_only" in ''|*[!0-9]*|0|1) continue ;; esac
    [ "$pid_only" = "$$" ] && continue
    [ -n "${PPID:-}" ] && [ "$pid_only" = "$PPID" ] && continue
    if hnc_pid_for_role "$pid_only" "$name_only" && kill -0 "$pid_only" 2>/dev/null; then
        kill -9 "$pid_only" 2>/dev/null
        log "KILL -9 $name_only (PID=$pid_only) - did not exit cleanly within 3s"
    fi
done

}

# 热点转发恢复需要 IPC，hotspotd 放在第二批。先终止启动脚本及所有重拉入口。
# 待启动的后台任务可能还没有 PID。使清理前排队的热点开启请求全部过期。
if [ -f "$HNC_DIR/bin/hotspot_autostart.sh" ]; then
    HNC_DIR="$HNC_DIR" sh "$HNC_DIR/bin/hotspot_autostart.sh" cancel-pending >> "$LOG" 2>&1 ||
        cleanup_error "cannot cancel queued hotspot worker"
fi
_cleanup_stop_group service sentinel watchdog dpid_guard launcher dpid dpid.child hotspot httpd
# 两个进程均为主动停机。即使后续清理失败，手动恢复时的新 PID 也不能
# 计入升级观察期的崩溃次数。只重置 PID 基线，保留此前累计的次数。
if [ "$MODE" = restart ]; then
    rm -f "$HNC_DIR/data/rollback.lastpid_httpd" "$HNC_DIR/data/rollback.lastpid_watchdog" ||
        cleanup_error "cannot reset rollback PID baseline"
fi
_guard="${0%/*}/hnc_offload_guard.sh"
[ -f "$_guard" ] || _guard="$HNC_DIR/bin/hnc_offload_guard.sh"
if [ -f "$_guard" ]; then
    if ! sh "$_guard" restore_stop >/dev/null 2>&1; then
        sleep 1
        sh "$_guard" restore_stop >/dev/null 2>&1 || cleanup_error "offload guard restore_stop failed"
    fi
else
    cleanup_error "missing offload guard"
fi
# 暂停、重启或卸载都要等 IPC 恢复完成才能关闭端点。其它重拉入口已停止，
# 剩余配额或标记由 guard 在下一次清理时核销，不能随 socket 一并丢弃。
if [ -e "$RUN/offload_guard.ipc" ] || [ -L "$RUN/offload_guard.ipc" ] ||
   [ -e "$RUN/offload_quota.state" ] || [ -L "$RUN/offload_quota.state" ]; then
    log "cleanup incomplete: keep hotspotd for IPC retry"
    _recover_radio || log "radio trial recovery unconfirmed"
    exit 1
fi
_cleanup_stop_group hotspotd

# RC2 P1-2: 移除宽泛的 pkill -f, 改用 /proc/<pid>/comm + argv[0] 精确身份匹配清理未登记孤儿进程
# (非 /data/local/hnc 单测沙箱且未显式指定 HNC_PROC_ROOT 时绝不扫描宿主机 /proc!)
_proot="${HNC_PROC_ROOT:-/proc}"
if [ "$_proot" != "/proc" ] || { [ "${HNC_DIR:-/data/local/hnc}" = "/data/local/hnc" ] && [ -z "${HNC_TEST_MODE:-}" ]; }; then
    _SWEEP_PIDS=""
    for _d in "$_proot"/[0-9]*; do
        [ -r "$_d/cmdline" ] || continue
        _p=${_d##*/}
        case "$_p" in ''|*[!0-9]*|0|1) continue ;; esac
        [ "$_p" = "$$" ] && continue
        [ -n "${PPID:-}" ] && [ "$_p" = "$PPID" ] && continue
        hnc_identify_service "$_p" || continue
        _matched=$HNC_SERVICE_NAME
        if [ -n "$_matched" ]; then
            kill "$_p" 2>/dev/null && log "TERM orphan $_matched (PID=$_p)"
            _SWEEP_PIDS="$_SWEEP_PIDS $_p:$_matched"
        fi
    done
    if [ -n "$_SWEEP_PIDS" ]; then
        sleep 0.2 2>/dev/null || sleep 1
        for _se in $_SWEEP_PIDS; do
            _sp=${_se%%:*}
            _sn=${_se#*:}
            case "$_sp" in ''|*[!0-9]*|0|1) continue ;; esac
            [ "$_sp" = "$$" ] && continue
            [ -n "${PPID:-}" ] && [ "$_sp" = "$PPID" ] && continue
            _still_ours() {
                case "$_sn" in
                    service.sh) hnc_is_service_sh_pid "$_sp" ;;
                    bin/*.sh) hnc_is_script_pid "$_sp" "$_sn" ;;
                    *) pid_matches "$_sp" "$_sn" ;;
                esac
            }
            if kill -0 "$_sp" 2>/dev/null && _still_ours; then
                kill -9 "$_sp" 2>/dev/null && log "KILL -9 orphan $_sn (PID=$_sp)"
                sleep 0.1 2>/dev/null || sleep 1
                _still_ours && cleanup_error "still running: $_sn (PID=$_sp)"
            fi
        done
    fi
fi
# 在 TC 锁外执行，避免等待电话服务时占用网络控制锁。
_recover_radio || _radio_pending=1
# 全停撤销本模块添加的本地热点共享。热重启保留仍然有效的共享。
if [ -e "$RUN/hotspot_nat.owner" ] || [ -L "$RUN/hotspot_nat.owner" ]; then
    _nat_action=cleanup
    if [ "$MODE" = restart ] && [ "$cleanup_rc" = 0 ] && restart_available; then
        _nat_action=handoff
    fi
    HNC_DIR="$HNC_DIR" sh "$HNC_DIR/bin/hnc_hotspot_nat.sh" "$_nat_action" >> "$LOG" 2>&1 ||
        cleanup_error "manual hotspot sharing $_nat_action failed"
fi
fi  # end MODE=all|restart 的进程清理分支

# 停机后由独立维护入口依次获取 HTTPD 和 TC 锁。正在运行的 HTTPD 则通过
# --daemon 交接，避免 shell 递归获取进程锁或在 TC 锁内再次调用维护入口。
_tun0_pending=0
_tun0_daemon=0
if [ "$MODE" = rules ] && [ "${2:-}" = --daemon ]; then _tun0_daemon=1; fi
_tun0_evidence() {
    [ -e "$RUN/tun0_owned.json" ] || [ -L "$RUN/tun0_owned.json" ] ||
        [ -e "$RUN/tun0_cleanup.pending" ] || [ -L "$RUN/tun0_cleanup.pending" ]
}
_tun0_mark_pending() {
    local tmp="$RUN/.tun0_cleanup.$$"
    [ ! -d "$RUN/tun0_cleanup.pending" ] || return 1
    (umask 077; set -C; echo pending > "$tmp") 2>/dev/null || return 1
    mv -f "$tmp" "$RUN/tun0_cleanup.pending" && return 0
    rm -f "$tmp"
    return 1
}
if [ "$_tun0_daemon" = 0 ] && _tun0_evidence; then
    _httpd="$HNC_DIR/daemon/hnc_httpd/hnc_httpd"
    if [ -L "$HNC_DIR" ] || [ -L "$HNC_DIR/daemon" ] || [ -L "$HNC_DIR/daemon/hnc_httpd" ] ||
       [ ! -f "$_httpd" ] || [ ! -x "$_httpd" ] || [ -L "$_httpd" ] ||
       ! _receipt=$("$_httpd" -hnc-dir "$HNC_DIR" -cleanup-tun0 2>>"$LOG") ||
       [ "$_receipt" != HNC_TUN0=verified ] || _tun0_evidence; then
        cleanup_error "cannot verify VPN rule cleanup"
    fi
fi

# 刚提交的限速可能仍有 IPv6 同步在途。进入整个清理事务前等待同一把锁，
# 未取得锁时不能仅清防火墙或压制恢复。子脚本校验父 PID 后复用它。
if [ ! -f "$HNC_DIR/bin/tc_ownership.sh" ]; then
    cleanup_error "missing TC ownership helper"
    exit 1
fi
. "$HNC_DIR/bin/tc_ownership.sh"
_n=0
while ! tc_lock_enter cleanup_all; do
    if [ "$_n" -ge 24 ]; then
        cleanup_error "TC operation still running, retry cleanup"
        exit 12
    fi
    sleep 0.25 2>/dev/null || usleep 250000 2>/dev/null || sleep 1
    _n=$((_n+1))
done
trap 'tc_lock_release || log "ERROR: cleanup lock release failed"' EXIT
trap 'exit 130' INT TERM HUP

# rc3.1.13.2 修 P1 (review §2): rules mode 下不杀 watchdog,
# 60s 后 watchdog full_restore 把规则全恢复 = 用户清规则白清.
# 设 marker 让 watchdog skip restore 一段时间, marker 过期后恢复.
# 由于 mode=rules 的语义本来就是 "保留进程 + 清规则给用户重配", marker 600s
# 给用户充裕时间重新设. 用户重启 service 或再次 cleanup all 时 marker 自动清.
if [ "$MODE" = "rules" ]; then
    mkdir -p "$RUN" 2>/dev/null
    _tmp="$RUN/.cleanup_rules.$$"
    if [ -d "$RUN/cleanup_rules.marker" ] || ! (set -C; date +%s > "$_tmp") 2>/dev/null ||
       ! mv -f "$_tmp" "$RUN/cleanup_rules.marker"; then
        log "ERROR: cannot set restore-suppress marker"
        exit 1
    fi
    log "rules mode: set restore-suppress marker (600s)"
fi

if _tun0_evidence; then
    # 新写者抢先创建台账、维护入口失败、活跃 HTTPD 等情况都不能返回全部成功。
    if ! _tun0_mark_pending; then
        cleanup_error "cannot record pending VPN cleanup"
    elif [ "$_tun0_daemon" = 1 ]; then
        _tun0_pending=1
    else
        cleanup_error "VPN cleanup pending; ownership retained"
    fi
fi

if [ "$MODE" != rules ] && [ -d "$RUN/tc_tuning" ]; then
    HNC_DIR="$HNC_DIR" sh "${0%/*}/hnc_tc_tuning.sh" restore || cleanup_error "cannot restore TC tuning"
fi

# 统一走与限速设置相同的锁、代次和归属校验。旧口即使消失也交给
# tc_cleanup_one 判定，查询失败不能冒充设备已消失。所有下游结束后再收 IFB。
IFACE=$(sh "$HNC_DIR/bin/device_detect.sh" iface 2>/dev/null | head -n 1 | tr -d '\r\n ')
case "$IFACE" in ''|[-.]*|*..*|*[!a-zA-Z0-9_.-]*) IFACE="" ;; esac
_cleanup_tc() {
    if ! HNC_SKIP_TC_SNAPSHOT=1 HNC_DIR="$HNC_DIR" sh "$HNC_DIR/bin/tc_manager.sh" cleanup "$1" keep_ifb >/dev/null 2>&1; then
        cleanup_error "cannot verify TC cleanup: $1"
    fi
}
# 过滤器和 pin 共用，只有控制器有能力验证归属。不能递归删除 BPFFS。
if [ -x "$HNC_DIR/bin/hnc_clsact_ctl" ]; then
    if "$HNC_DIR/bin/hnc_clsact_ctl" uninstall --all >/dev/null 2>&1; then
        rm -f "$RUN/clsact.state"
    else
        cleanup_error "cannot verify clsact cleanup"
    fi
elif [ -s "$RUN/clsact.state" ]; then
    cleanup_error "missing clsact controller"
fi
for _mk in "$RUN"/tc_ifindex_*; do
    [ -f "$_mk" ] || continue
    _dev=${_mk#"$RUN/tc_ifindex_"}
    case "$_dev" in
        ifb0) continue ;;
        ''|[-.]*|*..*|*[!a-zA-Z0-9_.-]*) cleanup_error "invalid TC record"; continue ;;
    esac
    [ -n "$IFACE" ] || IFACE="$_dev"
    _cleanup_tc "$_dev"
done
for _mk in "$RUN"/tc_ifb_owned_ifb0 "$RUN"/tc_ifb_root_ifb0 "$RUN"/tc_ifb_up_ifb0 \
           "$RUN"/tc_class_before_ifb0.* "$RUN"/tc_class_owned_ifb0.* "$RUN"/tc_ifindex_ifb0; do
    [ -f "$_mk" ] || continue
    _cleanup_tc ifb0
    break
done
# 期间如果出现新的写者，不能宣布清理完成。仅核验，不删除归属记录。
for _mk in "$RUN"/tc_ifindex_* "$RUN"/tc_ifb_user_* "$RUN"/tc_ifb_owned_ifb0 "$RUN"/tc_ifb_root_ifb0 "$RUN"/tc_ifb_up_ifb0; do
    [ -f "$_mk" ] || continue
    cleanup_error "remaining TC owner: ${_mk##*/}"
    break
done
# 只刷新一次，避免每个队列分别异步写快照导致顺序颠倒。
if [ -x "$HNC_DIR/bin/tc_state_snapshot.sh" ]; then
    HNC_DIR="$HNC_DIR" sh "$HNC_DIR/bin/tc_state_snapshot.sh" "${IFACE:-wlan2}" >/dev/null 2>&1 ||
        { rm -f "$RUN/tc_state.json"; log "tc_state unavailable after cleanup"; }
else
    rm -f "$RUN/tc_state.json"
fi

# 清理热点转发链。只有已知名字和内置链上的直接跳转可由这里删除。
# 有参数的端口白名单与 DNS 跳转先交原写者清理，再把核验纳入同一轮读回。
if [ "$MODE" != rules ] && [ -f "$HNC_DIR/bin/webui_guard.sh" ]; then
    sh "$HNC_DIR/bin/webui_guard.sh" remove >/dev/null 2>&1 || cleanup_error "cannot remove WebUI guard"
fi
if [ -f "$HNC_DIR/bin/dns_takeover.sh" ]; then
    sh "$HNC_DIR/bin/dns_takeover.sh" remove >/dev/null 2>&1 || cleanup_error "cannot remove DNS takeover"
fi

if [ -f "$HNC_DIR/bin/hnc_iptables_lifecycle.sh" ]; then
    . "$HNC_DIR/bin/hnc_iptables_lifecycle.sh"
else
    cleanup_error "missing iptables lifecycle helper"
    exit 1
fi

_cleanup_ipt_table() {
    local cmd=$1 table=$2 waitargs=$3 output plan op parent jump chain after
    # -w 的兼容性由 hnc_env.sh 探测。旧版无超时 -w 会无限等待，改为快速失败可重试。
    case "$waitargs" in "-w 2") ;; *) waitargs="" ;; esac
    # shellcheck disable=SC2086
    output=$("$cmd" $waitargs -t "$table" -S 2>&1) || {
        # 仅缺失可选表可跳过。无权限、超时、空输出均不得冒充已清理。
        case "$cmd/$table/$output" in
            ip6tables/nat/*"Table does not exist"*|ip6tables/nat/*"table does not exist"*|ip6tables/nat/*"Address family not supported"*) return 0 ;;
        esac
        cleanup_error "cannot inspect $cmd $table"
        return 1
    }
    if [ "$cmd/$table/$_tun0_pending" = iptables/mangle/0 ] &&
       printf '%s\n' "$output" | grep -Eq '^-N[[:space:]]+HNC_TUN_(GUARD|LOCAL)[[:space:]]*$'; then
        cleanup_error "VPN chain ownership unavailable or cleanup incomplete; chain retained"
    fi
    plan=$(printf '%s\n' "$output" | hnc_ipt_cleanup_plan "$table" "$MODE") || { cleanup_error "unreadable $cmd $table"; return 1; }
    if [ -n "$plan" ]; then
        while read -r op parent jump chain; do
            # 所有参数均为上面生成的封闭格式，不执行或展开 -S 原文。
            case "$op" in
                unlink) set -- -D "$parent" "$jump" "$chain" ;;
                flush) set -- -F "$parent" ;;
                drop) set -- -X "$parent" ;;
                *) continue ;;
            esac
            # shellcheck disable=SC2086
            "$cmd" $waitargs -t "$table" "$@" >/dev/null 2>&1 ||
                log "retry by readback: $cmd $table $op $parent"
        done <<EOF
$plan
EOF
        # shellcheck disable=SC2086
        output=$("$cmd" $waitargs -t "$table" -S 2>&1) || { cleanup_error "cannot verify $cmd $table"; return 1; }
        after=$(printf '%s\n' "$output" | hnc_ipt_cleanup_plan "$table" "$MODE") || { cleanup_error "unreadable $cmd $table after cleanup"; return 1; }
        if [ -n "$after" ]; then
            cleanup_error "remaining HNC jump in $cmd $table or owned chain not removed"
            return 1
        fi
    fi
    return 0
}
for _cmd in iptables ip6tables; do
    if ! command -v "$_cmd" >/dev/null 2>&1; then
        if [ "$_cmd" = ip6tables ] && [ ! -d /proc/sys/net/ipv6 ] &&
            [ ! -e "$RUN/app_limits.ip6" ] && [ ! -L "$RUN/app_limits.ip6" ] &&
            [ ! -e "$RUN/app_qos.ip6" ] && [ ! -L "$RUN/app_qos.ip6" ]; then continue; fi
        cleanup_error "missing $_cmd"
        continue
    fi
    _wait="-w 2"
    if command -v hnc_ipt_wait_args >/dev/null 2>&1; then _wait=$(hnc_ipt_wait_args "$_cmd"); fi
    for _table in filter mangle nat; do
        _cleanup_ipt_table "$_cmd" "$_table" "$_wait"
    done
done
# 仅完整读回两族防火墙、仍持原锁时，才可撤下本次开机的应用 IPv6 凭据。
# 部分失败时保留两份，不能因其它缓存签名已失效就跳过下一次核验。
if [ "$cleanup_rc" = 0 ] && { [ -e "$RUN/app_limits.ip6" ] || [ -L "$RUN/app_limits.ip6" ] ||
    [ -e "$RUN/app_qos.ip6" ] || [ -L "$RUN/app_qos.ip6" ]; }; then
    [ -f "$HNC_DIR/bin/app_tree_ownership.sh" ] && [ ! -L "$HNC_DIR/bin/app_tree_ownership.sh" ] &&
        . "$HNC_DIR/bin/app_tree_ownership.sh" &&
        tc_app_ipv6_record_safe "$RUN/app_limits.ip6" && tc_app_ipv6_record_safe "$RUN/app_qos.ip6" &&
        tc_lock_verify && rm -f "$RUN/app_limits.ip6" "$RUN/app_qos.ip6" ||
        cleanup_error "cannot retire application IPv6 records"
fi
# 即使部分失败，原缓存签名也不能代表实际状态。
rm -f "$RUN"/app_limits.*.sig "$RUN/app_limits_ipstats.flat" "$RUN/app_limits_inactive.marker" \
      "$RUN/app_qos.state" "$RUN/app_qos.sig" "$RUN/app_qos.plan" \
      "$RUN/stats_v6_map" "$RUN/stats_v6_retired" 2>/dev/null
if [ "$cleanup_rc" = 0 ] && [ "$MODE" != rules ]; then
    # 当前所有 TC 归属均已回读消失。先检查整组路径，失败时保留恢复信息。
    for _file in app_limits.devs app_limits.tree app_limits.targets app_qos.pending app_qos.bindings app_qos.profile app_limit.dirty.processing app_limit.dirty.applying app_limit.dirty; do
        tc_regular_or_missing "$RUN/$_file" || cleanup_error "invalid application cleanup state: $_file"
    done
    for _file in "$RUN"/tc_app_hold_*; do
        tc_regular_or_missing "$_file" || cleanup_error "invalid application handoff record"
    done
    if [ "$cleanup_rc" = 0 ]; then
        rm -f "$RUN"/tc_app_hold_* &&
            rm -f "$RUN/app_limits.devs" "$RUN/app_limits.tree" "$RUN/app_limits.targets" &&
            rm -f "$RUN/app_qos.pending" "$RUN/app_qos.bindings" "$RUN/app_qos.profile" &&
            rm -f "$RUN/app_limit.dirty.processing" "$RUN/app_limit.dirty.applying" "$RUN/app_limit.dirty" ||
            cleanup_error "cannot retire application shaping state"
    fi
fi

# ── 4. 清理临时文件（保留 data/ 目录，用户配置不删）────────
# C078: MODE=rules 下守护进程仍在运行, 严禁删除 *.pid、run/hotspotd.sock、run/hnc_state 等进程/IPC 运行态!
rm -f "$RUN"/netevt_* "$RUN"/arp_hash 2>/dev/null
rm -f "$HNC_DIR/run/hostname_cache" 2>/dev/null  # v5.33 前 shell 扫描的名字缓存(旧版残留)
rm -rf "$HNC_DIR/run/v6" 2>/dev/null              # v3.4.0：v6_sync 快照目录
# v3.5.0 P2-5: 清理(v5.33 前)device_detect.sh shell 扫描留下的临时文件
rm -f "$RUN"/scan_tmp.* "$RUN"/scan_arp.* "$RUN"/.gc_* "$RUN"/.lock_check_* 2>/dev/null
# v5.9.3 BUG-010:portal(v5.8.9 实验分支,最终未合入 main)的残留。
# 守卫:portal 若将来真的合入 main,bin/portal_manager.sh 必然存在,那时这行绝不能删会话表。
if [ ! -f "$HNC_DIR/bin/portal_manager.sh" ]; then
    rm -f "$RUN/portal_pending.json" "$RUN/portal_sessions.json" 2>/dev/null
fi
# 目录锁由创建者释放，过期接管须在各模块的独占协议内完成。
# v3.9.1: stats 临时文件 + 日期标记(stats_raw / stats_daily 是用户数据,不删)
rm -f "$RUN"/stats_map.* "$RUN"/rollup_names.* "$RUN"/rollup_agg.* "$RUN"/.s4.* "$RUN"/.s6.* "$RUN"/.sm.* \
      "$RUN"/.stats_* 2>/dev/null
if [ "$cleanup_rc" = 0 ]; then
    # 热重启或清理失败必须保留恢复依据。成功撤销全部规则后才回收 1..99 的槽位。
    rm -f "$RUN"/tc_limit_repair_[1-9] "$RUN"/tc_limit_repair_[1-9][0-9] ||
        cleanup_error "cannot clear limit repair records"
fi
if [ "$cleanup_rc" = 0 ]; then
    rm -f "$RUN/tc_restore_pending" "$RUN/tc_restore_pending.working" "$RUN/tc_restore_partial" "$RUN/tc_restore_done" "$RUN/tc_restore_done.working" "$RUN/tc_cleanup_pending"
fi
if [ "$MODE" = "all" ] || [ "$MODE" = "restart" ]; then
    # 各进程记录已在对应停机阶段处理，禁止扫删锁、其他模块或后到实例的 PID。
    rm -f "$RUN/hotspotd.sock" "$RUN/dpid.netlink.event" \
          "$RUN/stats_last_date" "$RUN/watchdog_passive.marker" \
          "$RUN/cleanup_rules.marker" "$RUN/hnc_state" 2>/dev/null
fi
if [ "$MODE" = "all" ]; then
    rm -f "$RUN"/conn_blocks.* "$RUN/connblock_caps.json" "$RUN/encdns_caps.json" 2>/dev/null
fi

# 前面的清理可能超过交接窗口。仍在同一把锁内刷新时间，避免后台误认领
# 尚在执行的请求。较早的标记用于本进程意外退出后的恢复。
if [ "$_tun0_pending" = 1 ]; then
    _tun0_mark_pending || cleanup_error "cannot renew VPN cleanup handoff"
fi
tc_lock_release || cleanup_error "cannot release cleanup lock"
trap - EXIT INT TERM HUP

# 全停后没有后台恢复任务。热重启仍允许重启后的服务接手，未核验时不报告清理成功。
if [ "$MODE" != rules ] && _radio_evidence; then _radio_pending=1; fi

# rc3.1 修 N-15R: 原 rc3 留 service.wanted marker 依赖 watchdog poll,
# 但 watchdog 在上面 kill 循环里已经死了, 没人读 marker.
# 改为直接 fork service.sh · nohup + & 脱离 cleanup.sh 生命周期
# (cleanup.sh exit 后 service.sh 仍活 + setsid 保留 session 独立).
if [ "$MODE" = "restart" ] && [ "$cleanup_rc" = 0 ]; then
    if restart_available; then
        log "restart: respawning $SERVICE_SH"
        HNC_RESUME=1 nohup sh "$SERVICE_SH" </dev/null >> "$LOG" 2>&1 &
        log "service.sh forked, new pid=$!"
        if [ "$_radio_pending" = 1 ]; then
            log "radio trial recovery unconfirmed, service restart scheduled"
            echo "HNC_RADIO=daemon_pending"
            exit 0
        fi
    else
        cleanup_error "restart unavailable: module paused, disabled, removed or not installed"
    fi
fi

if [ "$_radio_pending" = 1 ]; then
    cleanup_error "radio trial recovery unconfirmed, check mobile network settings"
fi
if [ "$cleanup_rc" != 0 ]; then
    log "=== Cleanup incomplete ==="
    exit 1
fi
if [ "$_tun0_pending" = 1 ]; then
    log "=== Shell cleanup complete, VPN cleanup handed to HTTPD ==="
    echo "HNC_TUN0=daemon_pending"
    exit 0
fi
log "=== Cleanup complete ==="
if [ "$MODE" = rules ]; then
    echo "HNC_CLEANUP=verified"
elif [ "$MODE" = "restart" ]; then
    echo "HNC: resources released and service restart scheduled"
else
    echo "HNC: all resources released"
fi
