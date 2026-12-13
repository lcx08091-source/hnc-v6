#!/system/bin/sh
# service.sh — Magisk late_start service
# 在系统完全启动后执行,可访问所有系统服务

umask 022

MODDIR=${0%/*}
HNC_DIR=/data/local/hnc
LOG=$HNC_DIR/logs/service.log
RUN=$HNC_DIR/run
RUN_DIR=$RUN
DATA_DIR=$HNC_DIR/data
_HNC_MANUAL_RESUME=${HNC_RESUME:-0}
unset HNC_RESUME

# 启动入口、等待后的各启动阶段、延迟任务和哨兵都尊重持久暂停意图。
# 在挂载 run/ 和恢复本机防火墙之前退出，避免开机、热重启或旧任务绕过暂停。
check_pause() {
    [ ! -f "$DATA_DIR/hnc.paused" ] || exit 0
}
check_pause

sh "$MODDIR/bin/hnc_runtime_sync.sh" boot-check "$MODDIR" "$HNC_DIR" || exit 74
_he_loaded=0
for _he in "${MODDIR:-}/bin/hnc_env.sh" "$HNC_DIR/bin/hnc_env.sh" "${0%/*}/hnc_env.sh"; do
    case "$_he" in /bin/hnc_env.sh) continue ;; esac
    if [ -f "$_he" ]; then . "$_he"; _he_loaded=1; break; fi
done
if [ "$_he_loaded" = "0" ] && [ -z "${HNC_SKIP_PATH_HARDENING:-}" ] && [ -z "${HNC_TEST_MODE:-}" ]; then
    export PATH="/system/bin:/system/xbin:/vendor/bin:/apex/com.android.runtime/bin:${PATH:-}:/data/adb/ksu/bin:/data/adb/ap/bin:/data/adb/magisk:/data/local/hnc/bin"
fi
unset _he _he_loaded

# v5.28 A3: 哨兵的进程判活改读 /proc/<pid>/cmdline(不再依赖 ps 的输出格式,
# ColorOS 的 ps 只显示短名字曾造成进程风暴)。pid_matches / pidfile_pid_matches
# 定义在 bin/hnc_proc.sh; 优先用模块目录的副本, 运行目录副本兜底。
_HNC_PROC="$MODDIR/bin/hnc_proc.sh"
[ -f "$_HNC_PROC" ] || _HNC_PROC="$HNC_DIR/bin/hnc_proc.sh"
[ -f "$_HNC_PROC" ] && . "$_HNC_PROC"
command -v hnc_protect_daemon >/dev/null 2>&1 && hnc_protect_daemon "$$" -500 2>/dev/null || true

mkdir -p "$HNC_DIR/logs" "$RUN" "$HNC_DIR/data/self_studio" 2>/dev/null || true
chmod 700 "$HNC_DIR" "$HNC_DIR/logs" "$RUN" 2>/dev/null || true
[ -d "$HNC_DIR/data" ] && chmod 700 "$HNC_DIR/data" 2>/dev/null || true
[ -d "$HNC_DIR/data/self_studio" ] && chmod 0755 "$HNC_DIR/data/self_studio" 2>/dev/null || true

# 上轮同步若被中断，先恢复运行文件，随后才允许调用旧版离线命令及制作快照。
if [ -e "$HNC_DIR/.hnc-sync-v1" ] || [ -L "$HNC_DIR/.hnc-sync-v1" ]; then
    sh "$MODDIR/bin/hnc_runtime_sync.sh" recover "$MODDIR" "$HNC_DIR" >> "$LOG" 2>&1 || exit $?
fi
# 事务目录只由本模块整机恢复创建。先回滚中断的事务，再读规则、迁移或制作升级快照。
if [ -e "$HNC_DIR/data/.hnc-restore-v1" ] || [ -L "$HNC_DIR/data/.hnc-restore-v1" ]; then
    HNC_RB_LOG="$HNC_DIR/logs/rollback.log" sh "$MODDIR/bin/hnc_rollback.sh" recover-pending "$MODDIR" "$HNC_DIR" || exit $?
fi

# v5.29 T3: 升级快照 + 钉住检查
_RB=0
if [ ! -f "$MODDIR/bin/hnc_rollback.sh" ] && { [ -e "$HNC_DIR/.rollback-runtime" ] || [ -L "$HNC_DIR/.rollback-runtime" ]; }; then
    echo "[HNC] rollback: recovery helper missing, defer startup" >> "$LOG"
    exit 74
fi
if [ -f "$MODDIR/bin/hnc_rollback.sh" ]; then
    HNC_RB_DEFER_VERSION=1 HNC_RB_LOG="$HNC_DIR/logs/rollback.log" sh "$MODDIR/bin/hnc_rollback.sh" snapshot "$MODDIR" "$HNC_DIR"
    _RB=$?
    if [ "$_RB" = 75 ]; then
        echo "[HNC] rollback: upgrade busy, defer startup before migration" >> "$LOG"
        exit 75
    fi
    if [ "$_RB" = 74 ] || [ "$_RB" -ge 128 ] ||
        [ -e "$HNC_DIR/data/.hnc-restore-v1" ] || [ -L "$HNC_DIR/data/.hnc-restore-v1" ] ||
        [ -e "$HNC_DIR/.rollback-runtime" ] || [ -L "$HNC_DIR/.rollback-runtime" ]; then
        echo "[HNC] rollback: recovery unresolved, defer startup before migration" >> "$LOG"
        exit 74
    fi
fi

# 复用原生急救逻辑，避免 shell 另行截断 JSON 或清掉在途写入。
# 新挂载的空目录不需要再起一个进程。旧包没有维护命令时保留原文件。
_hnc_rescue_run_tmpfs() (
    _rr_dir="$1"
    _rr_pending() {
        for _rf in "$_rr_dir"/self_attrib.*.jsonl "$_rr_dir"/label_samples.*.jsonl "$_rr_dir"/self_fg.*.jsonl \
                   "$_rr_dir"/fg_timeline.*.json "$_rr_dir"/apk_domains.json "$_rr_dir"/app_labels_live.json \
                   "$_rr_dir"/label_samples.stats.json "$_rr_dir"/label_samples.*.capped \
                   "$_rr_dir"/*.tmp.* "$_rr_dir"/.*.tmp.* "$_rr_dir"/.*.hnc_json.* "$_rr_dir"/hnc_json_literal.*; do
            if [ -e "$_rf" ] || [ -L "$_rf" ]; then return 0; fi
        done
        return 1
    }
    _rr_pending || exit 0
    for _rr_root in "$MODDIR" "$HNC_DIR"; do
        _rr_bin="$_rr_root/daemon/hnc_httpd/hnc_httpd"
        [ ! -L "$_rr_root" ] && [ ! -L "$_rr_root/daemon" ] && [ ! -L "$_rr_root/daemon/hnc_httpd" ] &&
            [ ! -L "$_rr_bin" ] && [ -f "$_rr_bin" ] && [ -x "$_rr_bin" ] || continue
        _rr_reply=$("$_rr_bin" -hnc-dir "$HNC_DIR" -rescue-run 2>> "$LOG")
        _rr_rc=$?
        case "$_rr_rc" in
            0)
                _rr_count=${_rr_reply#HNC_RESCUE=verified files=}
                case "$_rr_count" in ''|*[!0-9]*) continue ;; esac
                [ "$_rr_count" != "$_rr_reply" ] || continue
                if ! _rr_pending; then echo "tmpfs rescue: $_rr_reply" >> "$LOG"; exit 0; fi
                echo "tmpfs rescue: pending source or active writer retained" >> "$LOG" ;;
            2|126|127) continue ;;
            75) echo "tmpfs rescue: instance busy, skipped" >> "$LOG" ;;
            *) echo "tmpfs rescue: not completed rc=$_rr_rc, inspect retained files" >> "$LOG" ;;
        esac
        exit 1
    done
    echo "tmpfs rescue: native helper unavailable, preserving files" >> "$LOG"
    exit 1
)

# 挂载前处理普通目录的遗留数据。错误或写入尚未结束时，保留该目录可见。
_hnc_can_mount=1
if ! _hnc_rescue_run_tmpfs "$RUN_DIR"; then
    _hnc_can_mount=0
    if ! grep -q " $RUN tmpfs " /proc/mounts 2>/dev/null; then
        printf '%s\n' "tmpfs deferred: runtime rescue pending" > "$RUN/tmpfs_unavailable" 2>/dev/null || true
    fi
fi

# v6.0.0 Vector: 将 /data/local/hnc/run 挂载为 32M 内存 tmpfs (mode=0700),
# 令 shm_vector.bin 双槽 seqlock 共享内存与高频运行态快照 100% 驻留 RAM, 实现手机 UFS 闪存零擦写寿命损耗。
if { [ -z "$HNC_TEST_MODE" ] && [ "$RUN" = "/data/local/hnc/run" ]; } || [ "${HNC_TEST_TMPFS_FALLBACK:-0}" = "1" ]; then
    if grep -q " $RUN tmpfs " /proc/mounts 2>/dev/null; then
        rm -f "$RUN/tmpfs_unavailable" 2>/dev/null || true
    else
        _live_daemon=0
        if command -v pidfile_pid_matches >/dev/null 2>&1; then
            for _pair in "httpd.pid:hnc_httpd" "watchdog.pid:hnc_watchdog" \
                         "dpid_guard.pid:hnc_launcher" "launcher.pid:hnc_launcher" \
                         "dpid.pid:hnc_dpid" "dpid.child.pid:hnc_dpid" \
                         "hotspotd.pid:hotspotd"; do
                _pf_n=${_pair%%:*}
                _kw_n=${_pair#*:}
                if [ -f "$RUN/$_pf_n" ] && pidfile_pid_matches "$RUN/$_pf_n" "$_kw_n"; then
                    _live_daemon=1
                    break
                fi
            done
            unset _pair _pf_n _kw_n
        fi
        if [ "$_live_daemon" -eq 0 ] && command -v pid_matches >/dev/null 2>&1; then
            _early_proot="${HNC_PROC_ROOT:-/proc}"
            if [ "$_early_proot" != "/proc" ] || { [ "${HNC_DIR:-/data/local/hnc}" = "/data/local/hnc" ] && [ -z "${HNC_TEST_MODE:-}" ] && [ "${HNC_TEST_TMPFS_FALLBACK:-0}" != "1" ]; }; then
                for _ed in "$_early_proot"/[0-9]*; do
                    [ -r "$_ed/cmdline" ] || continue
                    _ep=${_ed##*/}
                    for _ekw in hnc_httpd hnc_watchdog hnc_launcher hnc_dpid hotspotd; do
                        if pid_matches "$_ep" "$_ekw"; then
                            _live_daemon=1
                            break 2
                        fi
                    done
                done
            fi
            unset _early_proot _ed _ep _ekw
        fi
        # 同代普通目录可能已有写者和归属记录。禁止重试挂载时遮住它们。
        if [ "${_hnc_can_mount:-1}" = 1 ] && [ "$_live_daemon" -eq 0 ] && [ ! -f "$RUN/tmpfs_unavailable" ]; then
            if [ "${HNC_TEST_TMPFS_FALLBACK:-0}" != "1" ]; then
                mount -t tmpfs -o size=32M,mode=0700,nosuid,nodev tmpfs "$RUN" 2>/dev/null || true
            fi
            if grep -q " $RUN tmpfs " /proc/mounts 2>/dev/null; then
                rm -f "$RUN/tmpfs_unavailable" 2>/dev/null || true
            else
                # 回落普通目录只登记诊断。锁、归属和硬件恢复凭据由创建者管理。
                printf 'tmpfs mount failed at %s\n' "$(date +%s 2>/dev/null || echo 0)" > "$RUN/tmpfs_unavailable" 2>/dev/null \
                    || : > "$RUN/tmpfs_unavailable" 2>/dev/null || true
                chmod 644 "$RUN/tmpfs_unavailable" 2>/dev/null || true
            fi
        fi
        unset _live_daemon
    fi
fi
# 紧跟 mount -t tmpfs 之后(无论本次新挂载还是热重启已挂载), 确保 data/self_studio 就绪且 32M tmpfs 干净宽裕
sh "$MODDIR/bin/hnc_runtime_sync.sh" boot-check "$MODDIR" "$HNC_DIR" || exit 74
unset _hnc_can_mount
# P0-01: 若持久化 data/orig_tether_offload_disabled 存在(上次压制态重启), 镜像回新 tmpfs 的 run/orig_tether_offload_disabled,
# 使 hnc_watchdog (offload_sched.go:95) 即使在关热点 StateIdle 下也能感知待还原标记并立即恢复用户原设置!
if [ -s "$DATA_DIR/orig_tether_offload_disabled" ] && [ ! -f "$RUN/orig_tether_offload_disabled" ]; then
    _off_tmp=$(mktemp "$RUN/orig_tether_offload_disabled.tmp.$$.XXXXXX" 2>/dev/null)
    if [ -n "$_off_tmp" ]; then
        cp -f "$DATA_DIR/orig_tether_offload_disabled" "$_off_tmp" 2>/dev/null &&
            mv -f "$_off_tmp" "$RUN/orig_tether_offload_disabled" 2>/dev/null || rm -f "$_off_tmp"
    fi
    unset _off_tmp
fi

# v5.9.3 BUG-009:run/ 下有 local_admin.secret(middleware 认它就给 root 级
# 写 API)。secret 文件本身早已是 0600,但目录 0777 且无 sticky 位时,别人
# 可以直接 unlink 掉它再写一个自己的 —— 收目录才是真正的修法。
chmod 700 "$HNC_DIR" "$HNC_DIR/logs" "$RUN" 2>/dev/null
[ -d "$HNC_DIR/data" ] && chmod 700 "$HNC_DIR/data" 2>/dev/null
[ -d "$HNC_DIR/data/self_studio" ] && chmod 0755 "$HNC_DIR/data/self_studio" 2>/dev/null || true
# hotfix16.4 + v6.0 重启即焚: 清理陈旧的上行降级标记及运行态敏感瞬态文件(leakguard_events.json);
# C002: shm_vector.bin 仅在 hnc_dpid 未存活时删除, 防止热唤醒 unlink 掉存活 dpid 的活跃共享内存目录项!
rm -f "$RUN/uplink_unsupported" "$RUN/uplink_fail_count" "$RUN/uplink_unsupported_logged" \
      "$RUN_DIR/leakguard_events.json" 2>/dev/null || true
_dpid_live_early=0
if command -v pidfile_pid_matches >/dev/null 2>&1; then
    pidfile_pid_matches "$RUN_DIR/dpid.pid" hnc_dpid && _dpid_live_early=1
    [ "$_dpid_live_early" -eq 0 ] && pidfile_pid_matches "$RUN_DIR/dpid.child.pid" hnc_dpid && _dpid_live_early=1
fi
if [ "$_dpid_live_early" -eq 0 ] && command -v pid_matches >/dev/null 2>&1; then
    _dp_proot="${HNC_PROC_ROOT:-/proc}"
    if [ "$_dp_proot" != "/proc" ] || { [ "${HNC_DIR:-/data/local/hnc}" = "/data/local/hnc" ] && [ -z "${HNC_TEST_MODE:-}" ]; }; then
        for _dd in "$_dp_proot"/[0-9]*; do
            [ -r "$_dd/cmdline" ] || continue
            if pid_matches "${_dd##*/}" hnc_dpid; then
                _dpid_live_early=1
                break
            fi
        done
    fi
    unset _dp_proot _dd
fi
[ "$_dpid_live_early" -eq 0 ] && rm -f "$RUN_DIR/shm_vector.bin" 2>/dev/null || true
unset _dpid_live_early

provision_fallback_tools() {
    if ! command -v hnc_provision_fallback_tools >/dev/null 2>&1; then
        for _he in "${MODDIR:-}/bin/hnc_env.sh" "$HNC_DIR/bin/hnc_env.sh"; do
            case "$_he" in /bin/hnc_env.sh) continue ;; esac
            if [ -f "$_he" ]; then . "$_he"; break; fi
        done
        unset _he
    fi
    if command -v hnc_provision_fallback_tools >/dev/null 2>&1; then
        hnc_provision_fallback_tools "$HNC_DIR" "$MODDIR"
    fi
}
provision_fallback_tools 2>/dev/null || true

# 记下自己路径让 cleanup.sh restart 时能找到我们
echo "$MODDIR" > "$RUN/service.path" 2>/dev/null

log() {
    echo "[$(date '+%Y-%m-%d %H:%M:%S')] [HNC] $1" >> "$LOG"
}

_HNC_SVC_VER=""
for _mp in "$MODDIR/module.prop" "$HNC_DIR/module.prop" "/data/adb/modules/hotspot_net_ctl/module.prop"; do
    [ -f "$_mp" ] || continue
    _HNC_SVC_VER=$(sed -n '/^version=/{s/^version=//p;q;}' "$_mp" 2>/dev/null | tr -d ' \t\r\n"')
    [ -n "$_HNC_SVC_VER" ] && break
done
unset _mp

# 兼容性环境快照
_HNC_COMPAT="$MODDIR/bin/hnc_compat.sh"
[ -f "$_HNC_COMPAT" ] || _HNC_COMPAT="$HNC_DIR/bin/hnc_compat.sh"
if [ -f "$_HNC_COMPAT" ]; then
    HNC_DIR="$HNC_DIR" sh "$_HNC_COMPAT" root >/dev/null 2>&1 || true
    log "compat: $(tr -d '\n' < "$RUN/root_env.json" 2>/dev/null | cut -c1-400)"
    case "$(cat "$RUN/root_env.json" 2>/dev/null)" in
        *'"module_webui":false'*) log "compat: 当前 root 方案无模块 WebUI, 请用浏览器打开 $(cat "$RUN/webui_url" 2>/dev/null)" ;;
    esac
fi
rm -f "$RUN/iface_detect.json" 2>/dev/null

is_pid_alive() {
    [ -n "$1" ] && kill -0 "$1" 2>/dev/null
}

process_by_name_alive() {
    local n _proot _d _p
    n="$1"
    [ -z "$n" ] && return 1
    _proot="${HNC_PROC_ROOT:-/proc}"
    if command -v pid_matches >/dev/null 2>&1; then
        for _d in "$_proot"/[0-9]*; do
            [ -r "$_d/cmdline" ] || continue
            _p=${_d##*/}
            if pid_matches "$_p" "$n" && is_pid_alive "$_p"; then
                return 0
            fi
        done
    fi
    pidof "$n" >/dev/null 2>&1 && return 0
    return 1
}

list_watchdog_pids() {
    local _proot="${HNC_PROC_ROOT:-/proc}" _wp _d _p _cand
    (
        if command -v pidfile_live_pid >/dev/null 2>&1; then
            _wp=$(pidfile_live_pid "$RUN/watchdog.pid" hnc_watchdog 2>/dev/null)
            [ -n "$_wp" ] && echo "$_wp"
        fi
        if command -v pid_matches >/dev/null 2>&1; then
            for _d in "$_proot"/[0-9]*; do
                [ -r "$_d/cmdline" ] || continue
                _p=${_d##*/}
                pid_matches "$_p" hnc_watchdog && echo "$_p"
            done
        fi
        if [ ! -r "$_proot/self/cmdline" ] && [ ! -r "$_proot/$$/cmdline" ]; then
            for _cand in $(pidof hnc_watchdog 2>/dev/null) \
                         $(ps -A 2>/dev/null | awk '$0 !~ /awk/ && $0 !~ /grep/ && $0 ~ /(^|[ \/])hnc_watchdog([[:space:]]|$)/ { print $2 }'); do
                case "$_cand" in ''|*[!0-9]*) continue ;; esac
                if [ -r "$_proot/$_cand/cmdline" ] && command -v pid_matches >/dev/null 2>&1; then
                    pid_matches "$_cand" hnc_watchdog && echo "$_cand"
                else
                    echo "$_cand"
                fi
            done
        fi
    ) | awk 'NF && !seen[$1]++ { print $1 }'
}

find_live_watchdog_pid() {
    local p _wp
    if pidfile_pid_matches "$RUN/watchdog.pid" hnc_watchdog; then
        _wp="$(cat "$RUN/watchdog.pid" 2>/dev/null | tr -d ' \r\n')"
        echo "$_wp"
        return 0
    fi
    for p in $(list_watchdog_pids); do
        if is_pid_alive "$p"; then
            echo "$p"
            return 0
        fi
    done
    return 1
}

prune_duplicate_watchdogs() {
    local reason pids count keep p _proot="${HNC_PROC_ROOT:-/proc}"
    reason="$1"
    if [ "$_proot" = "/proc" ] && { [ "${HNC_DIR:-/data/local/hnc}" != "/data/local/hnc" ] || [ -n "${HNC_TEST_MODE:-}" ]; }; then
        return 0
    fi
    pids="$(list_watchdog_pids | tr '\n' ' ')"
    count=$(echo "$pids" | wc -w | tr -d ' ')
    [ -z "$count" ] && count=0
    [ "$count" -le 1 ] && return 0

    keep=$(cat "$RUN/watchdog.pid" 2>/dev/null | tr -d ' \r\n')
    case " $pids " in
        *" $keep "*) ;;
        *) keep="" ;;
    esac
    if [ -z "$keep" ]; then
        keep=$(echo "$pids" | tr ' ' '\n' | awk 'NF' | sort -n | head -n 1)
    fi
    [ -n "$keep" ] && echo "$keep" > "$RUN/watchdog.pid" 2>/dev/null || true
    log "duplicate watchdogs detected count=$count keep=$keep reason=$reason"

    for p in $pids; do
        [ -z "$p" ] && continue
        [ "$p" = "$$" ] && continue
        [ -n "${PPID:-}" ] && [ "$p" = "$PPID" ] && continue
        [ "$p" = "$keep" ] && continue
        kill "$p" 2>/dev/null || true
    done
    sleep 0.3 2>/dev/null || sleep 1
    for p in $pids; do
        [ -z "$p" ] && continue
        [ "$p" = "$$" ] && continue
        [ -n "${PPID:-}" ] && [ "$p" = "$PPID" ] && continue
        [ "$p" = "$keep" ] && continue
        if is_pid_alive "$p"; then
            kill -9 "$p" 2>/dev/null || true
            log "KILL duplicate hnc_watchdog pid=$p keep=$keep"
        fi
    done
}

_is_exact_service_sh_pid() {
    local _sp="$1" _proot="${2:-/proc}" _a0="" _a1=""
    case "$_sp" in ''|*[!0-9]*) return 1 ;; esac
    [ "$_sp" = "$$" ] && return 1
    [ -n "${PPID:-}" ] && [ "$_sp" = "$PPID" ] && return 1
    [ -r "$_proot/$_sp/cmdline" ] || return 1
    _a0=$(tr '\000' '\n' < "$_proot/$_sp/cmdline" 2>/dev/null | sed -n '1p')
    _a1=$(tr '\000' '\n' < "$_proot/$_sp/cmdline" 2>/dev/null | sed -n '2p')
    case "$_a0" in
        */hotspot_net_ctl/service.sh|*/hotspot_network_control/service.sh|/data/adb/hnc/service.sh|"$MODDIR/service.sh")
            return 0
            ;;
    esac
    case "${_a0##*/}" in
        sh|mksh|ash|dash|busybox)
            [ "$_a1" = "-c" ] && return 1
            case "$_a1" in
                */hotspot_net_ctl/service.sh|*/hotspot_network_control/service.sh|/data/adb/hnc/service.sh|"$MODDIR/service.sh")
                    return 0
                    ;;
            esac
            ;;
    esac
    return 1
}

prune_stale_service_sentinels() {
    local self proot old_spid pids d p
    self=$$
    proot="${HNC_PROC_ROOT:-/proc}"
    if [ "${HNC_DIR:-/data/local/hnc}" = "/data/local/hnc" ] && [ -z "${HNC_TEST_MODE:-}" ]; then
        if [ "$MODDIR" != "/data/adb/modules/hotspot_network_control" ] && [ -d "/data/adb/modules/hotspot_network_control" ]; then
            : > "/data/adb/modules/hotspot_network_control/disable" 2>/dev/null || true
            : > "/data/adb/modules/hotspot_network_control/remove" 2>/dev/null || true
        fi
    fi
    pids=""
    # 删除 sentinel.pid 前必须先读出旧哨兵 PID 并精确校验 argv 指向 service.sh,
    # 优雅终止后再删 pidfile, 根治重启后端时旧后台哨兵 subshell 残留堆积!
    if [ -f "$RUN/sentinel.pid" ]; then
        old_spid=$(cat "$RUN/sentinel.pid" 2>/dev/null | tr -dc '0-9')
        if [ -n "$old_spid" ] && [ "$old_spid" != "$self" ] && _is_exact_service_sh_pid "$old_spid" "$proot"; then
            pids="$old_spid"
        fi
    fi
    # 仅在真机运行环境扫描 /proc 兜底未登记在 sentinel.pid 的旧 service.sh 实例(沙箱单测绝不扫宿主机 /proc)
    if [ "$proot" != "/proc" ] || { [ "${HNC_DIR:-/data/local/hnc}" = "/data/local/hnc" ] && [ -z "${HNC_TEST_MODE:-}" ]; }; then
        for d in "$proot"/[0-9]*; do
            [ -r "$d/cmdline" ] || continue
            p=${d##*/}
            [ "$p" = "$self" ] && continue
            if _is_exact_service_sh_pid "$p" "$proot"; then
                pids="$pids $p"
            fi
        done
    fi
    pids=$(printf '%s\n' $pids | awk 'NF && !seen[$1]++ { print $1 }' | tr '\n' ' ')
    if [ -n "$pids" ]; then
        log "stopping stale service/sentinel pids: $pids"
        for p in $pids; do
            [ -n "$p" ] && [ "$p" != "$$" ] && [ "$p" != "${PPID:-}" ] && kill "$p" 2>/dev/null || true
        done
        sleep 0.3 2>/dev/null || sleep 1
        for p in $pids; do
            [ -z "$p" ] && continue
            [ "$p" = "$$" ] && continue
            [ -n "${PPID:-}" ] && [ "$p" = "$PPID" ] && continue
            if is_pid_alive "$p"; then
                kill -9 "$p" 2>/dev/null || true
                log "KILL stale service/sentinel pid=$p"
            fi
        done
    fi
    rm -f "$RUN/sentinel.pid" 2>/dev/null || true
}

# Kill old buggy sentinel/service shells before this fixed service starts supervisors.
if [ "$_RB" = 3 ]; then
    log "rollback: version pinned, skip runtime sync (staying on .prev)"
    sh "$MODDIR/bin/hnc_runtime_sync.sh" perms "$MODDIR" "$HNC_DIR" >> "$LOG" 2>&1 || exit $?
else
    HNC_RB_DEFER_VERSION=1 sh "$MODDIR/bin/hnc_runtime_sync.sh" sync "$MODDIR" "$HNC_DIR" >> "$LOG" 2>&1 || exit $?
fi

prune_stale_service_sentinels
echo "$$" > "$RUN/service.pid" 2>/dev/null || true
trap 'rm -f "$RUN/service.pid" 2>/dev/null || true' EXIT

log "=== HNC ${_HNC_SVC_VER:+$_HNC_SVC_VER }Service Starting ==="
log "Android $(getprop ro.build.version.release) / $(getprop ro.product.brand) $(getprop ro.product.model)"

# v5.22 (armeabi-v7a): ABI 兜底。正常安装由 customize.sh 选好二进制并删掉
# bin/<abi>/ 覆盖层; 若安装器没跑 customize.sh(覆盖层随 cp -rf 进了运行目录),
# 这里按设备 ABI 在 $HNC_DIR 上就地补做一次, 并对包/设备 ABI 不符打日志。
if [ -f "$HNC_DIR/bin/hnc_arch.sh" ]; then
    . "$HNC_DIR/bin/hnc_arch.sh"
    _hnc_dev_abi=$(hnc_arch_device_abi)
    if [ -d "$HNC_DIR/bin/$_hnc_dev_abi" ]; then
        if hnc_arch_apply_overlay "$HNC_DIR" "$_hnc_dev_abi" >/dev/null 2>&1; then
            for _b in "$HNC_DIR/bin/$_hnc_dev_abi"/*; do
                [ -f "$_b" ] || continue
                _b=${_b##*/}
                [ "$_b" = hnc_httpd ] && _b="../daemon/hnc_httpd/hnc_httpd"
                chcon u:object_r:system_file:s0 "$HNC_DIR/bin/$_b" 2>/dev/null || true
            done
            log "v5.22 ABI: applied runtime overlay bin/$_hnc_dev_abi (customize.sh did not run?)"
        else
            log "v5.22 ABI WARN: failed to apply runtime overlay bin/$_hnc_dev_abi"
        fi
    fi
    hnc_arch_remove_overlays "$HNC_DIR"
    _hnc_pkg_abi=$(hnc_arch_pkg_abi "$HNC_DIR")
    if [ "$_hnc_pkg_abi" = "$_hnc_dev_abi" ]; then
        log "v5.22 ABI: device=$_hnc_dev_abi binaries=$_hnc_pkg_abi"
    else
        log "v5.22 ABI ERROR: device=$_hnc_dev_abi but binaries=$_hnc_pkg_abi — 刷错了安装包? 原生二进制将无法执行"
    fi
    unset _hnc_dev_abi _hnc_pkg_abi _b
fi

# v6.x 升级迁移: nDPI 实验已整体移除
migrate_remove_ndpi() {
    _np=$(cat "$RUN/ndpi_continuous.pid" 2>/dev/null | tr -dc '0-9')
    if [ -n "$_np" ] && [ "$_np" != "$$" ] && [ "$_np" != "${PPID:-}" ] && kill -0 "$_np" 2>/dev/null; then
        _na0=$(tr '\000' '\n' < "/proc/$_np/cmdline" 2>/dev/null | sed -n '1p')
        _na1=$(tr '\000' '\n' < "/proc/$_np/cmdline" 2>/dev/null | sed -n '2p')
        if [ "${_na0##*/}" = "ndpi_continuous.sh" ] || { [ "$_na1" != "-c" ] && [ "${_na1##*/}" = "ndpi_continuous.sh" ]; }; then
            kill "$_np" 2>/dev/null
            sleep 1
            kill -9 "$_np" 2>/dev/null
            log "migrate: stopped legacy ndpi_continuous.sh pid=$_np"
        fi
        unset _na0 _na1
    fi
    if [ "${HNC_DIR:-/data/local/hnc}" = "/data/local/hnc" ] && [ -z "${HNC_TEST_MODE:-}" ] && command -v pkill >/dev/null 2>&1; then
        pkill -x hnc_ndpi_probe 2>/dev/null || true
    fi
    _nd_removed=0
    for _f in "$RUN/ndpi_continuous.pid" "$RUN/ndpi_continuous_current.csv" \
              "$RUN/ndpi_continuous_pending.csv" "$RUN/quic_dns_observations.json" \
              "$RUN/ip_to_host.json" "$RUN/ndpi_lab_state.json" \
              "$RUN/ndpi_lab_sample.txt" "$RUN/ndpi_lab_sample.json" \
              "$RUN/ndpi_lab_sample_state.json" "$RUN/ndpi_lab_sample_structured.json" \
              "$HNC_DIR/logs/ndpi_continuous.log" "$HNC_DIR/logs/ndpi_lab.log" \
              "$HNC_DIR/etc/dpi_ndpi_config.json" "$HNC_DIR/data/dpi_ndpi_config.json" \
              "$HNC_DIR/bin/hnc_ndpi_probe" "$HNC_DIR/bin/ndpiReader" "$HNC_DIR/bin/hnc_dpid_ndpi" \
              "$HNC_DIR/bin/ndpi_continuous.sh" "$HNC_DIR/bin/ndpi_lab_probe.sh" \
              "$HNC_DIR/bin/ndpi_lab_sample.sh" "$HNC_DIR/bin/ndpi_lab_status.sh" \
              "$HNC_DIR/bin/ndpi_parse_observations.sh" \
              "$HNC_DIR/webroot/ndpi-lab.html" "$HNC_DIR/webroot/classic.html"; do
        if [ -e "$_f" ]; then
            rm -f "$_f" 2>/dev/null && _nd_removed=$((_nd_removed + 1))
        fi
    done
    for _f in "$HNC_DIR"/bin/stats_shadow_*.sh "$HNC_DIR"/bin/stats_v52_*.sh "$HNC_DIR"/bin/stats_v52_README.md \
              "$HNC_DIR/bin/stats_compare.sh" "$HNC_DIR/bin/stats_migration_readiness.sh" \
              "$HNC_DIR/bin/stats_source_diag.sh" "$RUN/stats_shadow.enabled" \
              "$RUN/stats_v52_rc.enabled" "$RUN/stats_v52_rc1.enabled" \
              "$HNC_DIR/bin/ahnc_migration.sh" "$HNC_DIR/bin/hnc_common.sh" \
              "$RUN/.ahnc_migration_done" "$RUN/dpid_crashflag"; do
        if [ -e "$_f" ]; then
            rm -f "$_f" 2>/dev/null && _nd_removed=$((_nd_removed + 1))
        fi
    done
    [ "$_nd_removed" -gt 0 ] && log "migrate: removed $_nd_removed legacy file(s)"
    return 0
}
if [ "$_RB" != 3 ]; then
    migrate_remove_ndpi
else
    log "rollback: version pinned, skip migrate_remove_ndpi"
fi

if [ -f "$HNC_DIR/bin/capability_probe.sh" ]; then
    ( HNC="$HNC_DIR" sh "$HNC_DIR/bin/capability_probe.sh" >> "$HNC_DIR/logs/capabilities.log" 2>&1 ) &
fi

wait_for_network() {
    local max=60
    local cnt=0
    while [ $cnt -lt $max ]; do
        check_pause
        if ip link show 2>/dev/null | grep -qE 'wlan|ap0|swlan|rmnet|ccmni|eth|usb'; then
            log "Network interface ready"
            return 0
        fi
        sleep 2
        cnt=$((cnt+2))
    done
    log "WARN: Network wait timeout, continuing anyway"
    return 1
}

wait_boot_complete() {
    local cnt=0
    while [ "$(getprop sys.boot_completed)" != "1" ] && [ $cnt -lt 120 ]; do
        check_pause
        sleep 2
        cnt=$((cnt+2))
    done
    log "Boot completed at ${cnt}s"
}

wait_boot_complete
check_pause

# ─── 本机应用防火墙与本机 DNS 拦截开机早恢复(在 wait_for_network 之前落表防漏包) ──
if [ -s "$DATA_DIR/self_firewall.json" ] && [ -f "$HNC_DIR/bin/self_firewall_sync.sh" ]; then
    sh "$HNC_DIR/bin/self_firewall_sync.sh" apply >> "$HNC_DIR/logs/service.log" 2>&1 \
        && log "self_firewall: restored persisted rules from $DATA_DIR/self_firewall.json" \
        || log "WARN: self_firewall apply failed on boot (hnc_httpd will retry)"
fi

# 手动恢复时系统热点和移动数据都可能关闭，由看门狗等待接口出现。
[ "$_HNC_MANUAL_RESUME" = 1 ] || wait_for_network
check_pause

log "defer-init: iface detection + tc/iptables init delegated to watchdog"

# ─── auth_required 自动迁移到默认拒绝 ────────────────
RULES_JSON="$HNC_DIR/data/rules.json"
if [ ! -f "$RULES_JSON" ]; then
    HNC="$HNC_DIR" sh "$MODDIR/bin/hnc_json" init "$RULES_JSON" >> "$LOG" 2>&1 || exit 74
fi
[ ! -L "$RULES_JSON" ] && [ -f "$RULES_JSON" ] || exit 74
if [ -f "$RULES_JSON" ]; then
    CUR_AUTH=$(grep -o '"auth_required"[[:space:]]*:[[:space:]]*[a-z]*' \
        "$RULES_JSON" 2>/dev/null | awk -F: '{print $2}' | tr -d ' ')
    if [ "$CUR_AUTH" = "false" ]; then
        log "migration: auth_required=false in rules.json detected, auto-upgrading to true"
        log "  (default-deny enforced regardless; keeping WebUI toggle consistent)"
        JSON_SET="$MODDIR/bin/json_set.sh"
        [ -f "$JSON_SET" ] || JSON_SET="$HNC_DIR/bin/json_set.sh"
        if HNC=$HNC_DIR sh "$JSON_SET" top auth_required true >/dev/null 2>&1; then
            log "auth_required migrated to true via json_set.sh (locked writer)"
        else
            log "WARN: auth_required migration via json_set.sh failed rc=$? (cosmetic only)"
        fi
    fi
fi

# 验证 hnc_httpd binary 存在且可执行
HTTPD_BIN="$HNC_DIR/daemon/hnc_httpd/hnc_httpd"
if [ -f "$HTTPD_BIN" ] && [ ! -x "$HTTPD_BIN" ]; then
    chmod 755 "$HTTPD_BIN" 2>/dev/null
    log "fixed +x on $HTTPD_BIN"
fi
if [ ! -x "$HTTPD_BIN" ]; then
    log "WARN: $HTTPD_BIN missing or not executable — WebUI 将不可用"
    log "      check that post-fs-data.sh copied daemon/hnc_httpd/hnc_httpd"
fi

# ─── 生成本机管理员密钥 (loopback 鉴权加固) ───────────
LOCAL_ADMIN_SECRET="$RUN/local_admin.secret"
valid_admin_secret() {
    [ ! -L "$1" ] && [ -f "$1" ] && [ -s "$1" ] &&
        [ "$(wc -c < "$1" 2>/dev/null)" -le 65 ] 2>/dev/null &&
        grep -Eq '^[0-9a-fA-F]{64}$' "$1" 2>/dev/null
}
[ ! -L "$LOCAL_ADMIN_SECRET" ] && { [ ! -e "$LOCAL_ADMIN_SECRET" ] || [ -f "$LOCAL_ADMIN_SECRET" ]; } || exit 74
if ! valid_admin_secret "$LOCAL_ADMIN_SECRET"; then
    SECRET_VAL=""
    if [ -r /dev/urandom ]; then
        SECRET_VAL=$(head -c 32 /dev/urandom 2>/dev/null | od -An -tx1 | tr -d ' \n' 2>/dev/null)
        [ "${#SECRET_VAL}" -eq 64 ] || SECRET_VAL=""
    fi
    if [ -z "$SECRET_VAL" ] && [ -r /proc/sys/kernel/random/uuid ]; then
        SECRET_VAL=$( { cat /proc/sys/kernel/random/uuid /proc/sys/kernel/random/uuid \
                            /proc/sys/kernel/random/uuid 2>/dev/null; } | tr -dc '0-9a-f' | cut -c1-64 )
        [ "${#SECRET_VAL}" -eq 64 ] || SECRET_VAL=""
    fi
    if [ -n "$SECRET_VAL" ]; then
        _sec_tmp=$(umask 077; mktemp "$RUN/.local_admin.secret.tmp.$$.XXXXXX" 2>/dev/null)
        if [ -n "$_sec_tmp" ] && printf "%s" "$SECRET_VAL" > "$_sec_tmp" &&
            chmod 600 "$_sec_tmp" && valid_admin_secret "$_sec_tmp" &&
            mv -f "$_sec_tmp" "$LOCAL_ADMIN_SECRET" && [ ! -e "$_sec_tmp" ] && valid_admin_secret "$LOCAL_ADMIN_SECRET"; then
            log "generated local admin secret ($LOCAL_ADMIN_SECRET, mode 0600)"
        else
            [ -z "$_sec_tmp" ] || rm -f "$_sec_tmp"
            log "WARN: local admin secret publication failed, loopback access remains restricted"
        fi
        unset _sec_tmp
    else
        log "WARN: no CSPRNG available, NOT generating local_admin.secret — loopback write/sensitive paths stay fail-closed (cookie required), no weak-entropy fallback"
    fi
    unset SECRET_VAL
else
    chmod 600 "$LOCAL_ADMIN_SECRET" || exit 74
fi

# ─── 拉起 hotspotd(硬件加速兜底 + 控制接口)───────────────────
check_pause
log "Starting hotspotd (offload + control socket; device discovery is the Go watchdog's)..."
rm -f "$RUN/detect.pid" 2>/dev/null
sh "$HNC_DIR/bin/device_detect.sh" daemon >> "$HNC_DIR/logs/detect.log" 2>&1 &
HPID=""
i=0
while [ $i -lt 50 ]; do
    HPID=$(pidfile_live_pid "$RUN/hotspotd.pid" hotspotd)
    [ -n "$HPID" ] && kill -0 "$HPID" 2>/dev/null && break
    if usleep 100000 2>/dev/null; then
        i=$((i + 1))
    else
        sleep 1
        i=$((i + 10))
    fi
done
if [ -n "$HPID" ] && kill -0 "$HPID" 2>/dev/null; then
    log "hotspotd running (PID=$HPID)"
else
    log "WARN: hotspotd not up after 5s (watchdog will retry; device list unaffected)"
fi
prune_duplicate_hotspotd
_hp_keep=$(pidfile_live_pid "$RUN/hotspotd.pid" hotspotd 2>/dev/null)
[ -n "$_hp_keep" ] && command -v hnc_protect_daemon >/dev/null 2>&1 && hnc_protect_daemon "$_hp_keep" -800 2>/dev/null || true

# ─── WebUI 访问白名单落防火墙与 PENDING 初始状态(必须在 httpd 开监听之前) ────────
if [ ! -L "$RUN/hnc_state" ] && [ ! -e "$RUN/hnc_state" ]; then
    _state_tmp=$(mktemp "$RUN/hnc_state.tmp.$$.XXXXXX" 2>/dev/null)
    if [ -n "$_state_tmp" ]; then
        printf 'PENDING\n' > "$_state_tmp" && [ ! -e "$RUN/hnc_state" ] &&
            mv -f "$_state_tmp" "$RUN/hnc_state" || rm -f "$_state_tmp"
    fi
    unset _state_tmp
fi
if [ -f "$HNC_DIR/bin/webui_guard.sh" ]; then
    sh "$HNC_DIR/bin/webui_guard.sh" apply >> "$HNC_DIR/logs/service.log" 2>&1 \
        || log "WARN: webui_guard apply failed (HTTP-level guard in hnc_httpd still active)"
fi

# ─── shell pre-launch hnc_httpd ─────────────────────
launch_httpd_safe() {
    check_pause
    nohup "$HNC_DIR/daemon/hnc_httpd/hnc_httpd" -hnc-dir "$HNC_DIR" \
        >> "$HNC_DIR/logs/httpd.log" 2>&1 &
    echo $! > "$RUN/httpd.pid" 2>/dev/null || true
    log "launch_httpd_safe: hnc_httpd started (PID=$!; remote port follows remote_enabled)"
}

# 基于精确进程名/argv[0] 清理旧模块残留的重复 hnc_httpd 实例(严禁整条 cmdline *hnc_httpd* 通配)
prune_duplicate_httpds() {
    local proot="${HNC_PROC_ROOT:-/proc}"
    local keep="" d p cmd count=0 all_pids=""
    if [ "$proot" = "/proc" ] && { [ "${HNC_DIR:-/data/local/hnc}" != "/data/local/hnc" ] || [ -n "${HNC_TEST_MODE:-}" ]; }; then
        return 0
    fi
    keep=$(pidfile_live_pid "$RUN/httpd.pid" hnc_httpd 2>/dev/null)
    for d in "$proot"/[0-9]*; do
        [ -r "$d/cmdline" ] || continue
        p=${d##*/}
        [ "$p" = "$$" ] && continue
        [ -n "${PPID:-}" ] && [ "$p" = "$PPID" ] && continue
        pid_matches "$p" hnc_httpd || continue
        cmd=$(tr '\000' ' ' < "$d/cmdline" 2>/dev/null)
        case "$cmd" in
            *" -port "*|*" -loopback-port "*|*hotspot_network_control*)
                kill "$p" 2>/dev/null || true
                usleep 100000 2>/dev/null || sleep 1
                kill -9 "$p" 2>/dev/null || true
                log "terminated legacy hnc_httpd instance pid=$p"
                continue
                ;;
        esac
        all_pids="$all_pids $p"
        count=$((count + 1))
    done
    if [ "$count" -gt 1 ]; then
        case " $all_pids " in
            *" $keep "*) ;;
            *) keep=$(printf '%s\n' $all_pids | sort -n | head -n 1) ;;
        esac
        [ -n "$keep" ] && echo "$keep" > "$RUN/httpd.pid" 2>/dev/null || true
        for p in $all_pids; do
            [ "$p" = "$keep" ] && continue
            [ "$p" = "$$" ] && continue
            [ -n "${PPID:-}" ] && [ "$p" = "$PPID" ] && continue
            kill "$p" 2>/dev/null || true
            usleep 100000 2>/dev/null || sleep 1
            kill -9 "$p" 2>/dev/null || true
            log "terminated duplicate hnc_httpd pid=$p (kept=$keep)"
        done
    fi
}

find_live_httpd_by_proc() {
    local proot="${HNC_PROC_ROOT:-/proc}"
    local d p
    if [ "$proot" = "/proc" ] && { [ "${HNC_DIR:-/data/local/hnc}" != "/data/local/hnc" ] || [ -n "${HNC_TEST_MODE:-}" ]; }; then
        return 1
    fi
    for d in "$proot"/[0-9]*; do
        [ -r "$d/cmdline" ] || continue
        p=${d##*/}
        if pid_matches "$p" hnc_httpd; then
            echo "$p"
            return 0
        fi
    done
    return 1
}

# 本机采集由 httpd 按持久策略、屏幕和快训期限统一控制。热启动不能动正在使用的开关。
[ ! -x "$HNC_DIR/daemon/hnc_httpd/hnc_httpd" ] || prune_duplicate_httpds
HP=$(pidfile_live_pid "$RUN/httpd.pid" hnc_httpd 2>/dev/null)
[ -n "$HP" ] || HP=$(find_live_httpd_by_proc)
if [ -n "$HP" ] && kill -0 "$HP" 2>/dev/null; then
    echo "$HP" > "$RUN/httpd.pid" 2>/dev/null || true
    log "pre-launch: hnc_httpd already running (PID=$HP)"
else
    # 非 tmpfs 或上次异常退出可能留下运行标志。即使 httpd 不可用，也不能让 dpid 误开采集。
    rm -f "$RUN/self_capture.enabled" "$RUN/self_attrib.enabled" "$RUN/auto_expand.enabled" \
          "$RUN/auto_promote.enabled" "$RUN/self_runtime.json" "$RUN/self_studio.poke" 2>/dev/null || true
    HP=""
    if [ -x "$HNC_DIR/daemon/hnc_httpd/hnc_httpd" ]; then
        launch_httpd_safe
        sleep 1
        prune_duplicate_httpds
        HP=$(pidfile_live_pid "$RUN/httpd.pid" hnc_httpd 2>/dev/null)
    fi
fi
[ -n "$HP" ] && command -v hnc_protect_daemon >/dev/null 2>&1 && hnc_protect_daemon "$HP" -800 2>/dev/null || true

# ─── dpid_launcher.choice 预探测(必须在启动 hnc_watchdog 之前落盘, 防止看门狗缺省误拉 launcher) ──
DPID_BIN="$HNC_DIR/bin/hnc_dpid"
DPID_LAUNCHER_C="$HNC_DIR/bin/hnc_launcher"
FORK_PROBE="$HNC_DIR/bin/fork_probe"
DPID_LAUNCHER="$DPID_BIN"
DPID_CONFIG="$HNC_DIR/etc/dpi_config.json"
DPID_PID="$RUN/dpid.pid"
DPID_GUARD_PID="$RUN/dpid_guard.pid"

find_live_dpid_guard_pid() {
    local proot="${HNC_PROC_ROOT:-/proc}"
    local d p
    if [ "$proot" = "/proc" ] && { [ "${HNC_DIR:-/data/local/hnc}" != "/data/local/hnc" ] || [ -n "${HNC_TEST_MODE:-}" ]; }; then
        return 1
    fi
    for d in "$proot"/[0-9]*; do
        [ -r "$d/cmdline" ] || continue
        p=${d##*/}
        if pid_matches "$p" hnc_launcher; then
            echo "$p"
            return 0
        fi
    done
    return 1
}

LAUNCHER_CHOICE=""
if [ -x "$DPID_LAUNCHER_C" ] && [ -x "$FORK_PROBE" ]; then
    _probe_timeout=""
    if command -v timeout >/dev/null 2>&1; then _probe_timeout="timeout 5"; fi
    if $_probe_timeout "$FORK_PROBE" /system/bin/true >/dev/null 2>&1; then
        _launcher_test=$($_probe_timeout "$DPID_LAUNCHER_C" --version 2>&1)
        _launcher_test_rc=$?
        if echo "$_launcher_test" | grep -qE 'underaligned|Aborted|cannot execute|error:.*executable'; then
            log "dpid launcher: hnc_launcher binary broken (TLS/Bionic mismatch), skip"
            log "  diag: $(echo "$_launcher_test" | head -n 1)"
        elif [ "$_launcher_test_rc" != "0" ] || ! printf '%s\n' "$_launcher_test" | grep -qE '^hnc_launcher [^[:space:]]'; then
            log "dpid launcher: version probe failed or returned no version (rc=$_launcher_test_rc), skip"
        else
            DPID_LAUNCHER="$DPID_LAUNCHER_C"
            LAUNCHER_CHOICE="c_launcher"
            log "dpid launcher: hnc_launcher (C) — fork_probe PASS + exec PASS"
        fi
        unset _launcher_test _launcher_test_rc
    else
        log "dpid launcher: fork_probe FAIL on this device"
    fi
    unset _probe_timeout
fi

if [ -z "$LAUNCHER_CHOICE" ]; then
    log "dpid launcher: C launcher unavailable, direct mode (Go watchdog supervises hnc_dpid)"
fi

case "$LAUNCHER_CHOICE" in
    c_launcher)     _dpid_choice="launcher" ;;
    *)              _dpid_choice="direct" ;;
esac
_dlc_tmp=$(mktemp "$RUN/dpid_launcher.choice.tmp.$$.XXXXXX" 2>/dev/null)
_dlc_file="$RUN/dpid_launcher.choice"
if [ -n "$_dlc_tmp" ] && [ ! -L "$_dlc_file" ] && [ ! -d "$_dlc_file" ] && printf '%s\n' "$_dpid_choice" > "$_dlc_tmp" &&
    mv -f "$_dlc_tmp" "$_dlc_file" 2>/dev/null &&
    [ -f "$_dlc_file" ] && [ "$(cat "$_dlc_file" 2>/dev/null)" = "$_dpid_choice" ]; then
    log "dpid launcher choice persisted: $_dpid_choice (raw=$LAUNCHER_CHOICE)"
else
    rm -f "$_dlc_tmp" 2>/dev/null
    log "ERROR: cannot persist launcher choice, deferring watchdog startup"
    exit 1
fi
unset _dlc_tmp _dlc_file

if [ "$_dpid_choice" = "direct" ]; then
    _res_lps=""
    for _lpf in "$DPID_GUARD_PID" "$RUN/launcher.pid"; do
        _cand_lp=$(pidfile_live_pid "$_lpf" hnc_launcher 2>/dev/null)
        [ -n "$_cand_lp" ] && _res_lps="$_res_lps $_cand_lp"
    done
    _scan_lp=$(find_live_dpid_guard_pid)
    [ -n "$_scan_lp" ] && _res_lps="$_res_lps $_scan_lp"
    _res_proot="${HNC_PROC_ROOT:-/proc}"
    if [ "$_res_proot" != "/proc" ] || { [ "${HNC_DIR:-/data/local/hnc}" = "/data/local/hnc" ] && [ -z "${HNC_TEST_MODE:-}" ]; }; then
        for _rd in "$_res_proot"/[0-9]*; do
            [ -r "$_rd/cmdline" ] || continue
            _rp=${_rd##*/}
            pid_matches "$_rp" hnc_launcher && _res_lps="$_res_lps $_rp"
        done
    fi
    _res_lps=$(printf '%s\n' $_res_lps | awk 'NF && !seen[$1]++ { print $1 }' | tr '\n' ' ')
    if [ -n "$_res_lps" ]; then
        for _lp in $_res_lps; do
            [ -n "$_lp" ] && [ "$_lp" != "$$" ] && [ "$_lp" != "${PPID:-}" ] && pid_matches "$_lp" hnc_launcher && kill "$_lp" 2>/dev/null || true
        done
        usleep 200000 2>/dev/null || sleep 1
        for _lp in $_res_lps; do
            [ -n "$_lp" ] && [ "$_lp" != "$$" ] && [ "$_lp" != "${PPID:-}" ] || continue
            if pid_matches "$_lp" hnc_launcher && is_pid_alive "$_lp"; then
                kill -9 "$_lp" 2>/dev/null || true
            fi
        done
        rm -f "$DPID_GUARD_PID" "$RUN/launcher.pid" "$RUN/dpid.crashflag" "$RUN/dpid_crashflag" 2>/dev/null || true
        log "dpid launcher: terminated residual hnc_launcher pids=[$_res_lps] in direct mode and cleared crashflag"
    fi
    unset _res_lps _lpf _cand_lp _scan_lp _res_proot _rd _rp _lp
fi
unset _dpid_choice

# ─── 启动 Watchdog ──────────────────────────────────────────
check_pause
log "Starting watchdog..."
prune_duplicate_watchdogs "service-prestart"
WPID=$(pidfile_live_pid "$RUN/watchdog.pid" hnc_watchdog)
if [ -n "$WPID" ] && kill -0 "$WPID" 2>/dev/null; then
    log "watchdog already running (PID=$WPID), skip duplicate launch"
else
    LIVE_WD=$(find_live_watchdog_pid)
    if [ -n "$LIVE_WD" ] && kill -0 "$LIVE_WD" 2>/dev/null; then
        echo "$LIVE_WD" > "$RUN/watchdog.pid" 2>/dev/null || true
        WPID="$LIVE_WD"
        log "watchdog live without pidfile (PID=$LIVE_WD), repaired pidfile"
    else
        rm -f "$RUN/watchdog.pid" 2>/dev/null || true
        if [ -x "$HNC_DIR/bin/hnc_watchdog" ]; then
            check_pause
            nohup "$HNC_DIR/bin/hnc_watchdog" >> "$HNC_DIR/logs/watchdog.log" 2>&1 &
            WPID="$!"
            echo "$WPID" > "$RUN/watchdog.pid"
            log "watchdog (Go) started (PID=$(cat "$RUN/watchdog.pid" 2>/dev/null))"
        else
            log "FATAL: bin/hnc_watchdog missing, watchdog not started"
        fi
    fi
fi
[ -n "$WPID" ] && command -v hnc_protect_daemon >/dev/null 2>&1 && hnc_protect_daemon "$WPID" -900 2>/dev/null || true

# 启动后延迟清理一次长期未见的离线规则, 防止 rules.json 膨胀。
if [ -x "$HNC_DIR/bin/cleanup_stale_rules.sh" ]; then
    (sleep 60 && check_pause && sh "$HNC_DIR/bin/cleanup_stale_rules.sh") >> "$HNC_DIR/logs/cleanup_stale.log" 2>&1 &
fi

log "=== All services started ==="
log "All services started. WebUI: open KernelSU manager -> modules -> HNC"

# 活跃设备由看门狗和调度器恢复。不要延迟重发全部持久限速 MAC，
# 否则离线规则会重新压制硬件转发，且可能在暂停清理之后写入。

# ─── 热点自动启动 ────────────────────────────────────────────
HOTSPOT_AUTO=
if [ ! -L "$RULES_JSON" ] && [ -f "$RULES_JSON" ]; then
    HOTSPOT_AUTO=$(sh "$HNC_DIR/bin/hnc_json" get-top "$RULES_JSON" hotspot_auto 2>/dev/null)
    _hs_read=$?
    if [ "$_hs_read" = 3 ]; then
        HOTSPOT_AUTO=$(sh "$HNC_DIR/bin/hnc_json" get-top "$RULES_JSON" hotspot_autostart 2>/dev/null)
        _hs_read=$?
    fi
    if [ "$_hs_read" != 0 ]; then
        [ "$_hs_read" = 3 ] || log "hotspot settings unavailable, skipping autostart"
        HOTSPOT_AUTO=
    fi
    [ "$HOTSPOT_AUTO" != '"true"' ] || HOTSPOT_AUTO=true
fi

# 用户仅要求恢复 HNC 时，保持系统热点原有开关状态。
if [ "$HOTSPOT_AUTO" = "true" ] && [ "$_HNC_MANUAL_RESUME" != 1 ] &&
    _hs_epoch=$(sh "$HNC_DIR/bin/hotspot_autostart.sh" generation) && [ -n "$_hs_epoch" ]; then
    log "hotspot_auto=true, launching hotspot_autostart.sh in background..."
    (
        sleep 5 || exit 1
        check_pause
        sh "$HNC_DIR/bin/hotspot_autostart.sh" start "" "" "$_hs_epoch"
        _hs_rc=$?
        case "$_hs_rc" in
            0) ;;
            8) log "hotspot: sharing unverified, see hotspot.log or use system tethering" ;;
            *) log "hotspot worker failed (rc=$_hs_rc), see hotspot.log" ;;
        esac
        exit "$_hs_rc"
    ) >> "$HNC_DIR/logs/hotspot.log" 2>&1 &
    _hs_pid=$!
    _hs_tmp=$(mktemp "$RUN/.hotspot.pid.XXXXXX") &&
        [ ! -L "$RUN/hotspot.pid" ] && [ ! -d "$RUN/hotspot.pid" ] &&
        printf '%s\n' "$_hs_pid" > "$_hs_tmp" && mv -f "$_hs_tmp" "$RUN/hotspot.pid" ||
        { rm -f "$_hs_tmp" 2>/dev/null; log "cannot record hotspot worker PID"; }
    log "Hotspot autostart scheduled (PID: $_hs_pid)"
else
    log "skipping hotspot autostart"
fi

# ─── hnc_dpid (DPI 被动观察 daemon) ────────────


check_pause
if [ ! -x "$DPID_BIN" ]; then
    log "WARN: hnc_dpid binary missing at $DPID_BIN, DPI 功能不可用"
else
    mkdir -p "$HNC_DIR/etc" 2>/dev/null || true
    chmod 755 "$HNC_DIR/etc" 2>/dev/null || true

    if [ ! -f "$DPID_CONFIG" ] && [ -f "$MODDIR/data/dpi_config.json" ]; then
        cp -f "$MODDIR/data/dpi_config.json" "$DPID_CONFIG" 2>/dev/null
        chmod 644 "$DPID_CONFIG" 2>/dev/null
        log "dpid: installed default dpi_config.json to $DPID_CONFIG"
    fi

    if [ "$_RB" = 3 ]; then
        log "rollback: version pinned, skip etc/ DPI rules sync (keeping existing $HNC_DIR/etc)"
    else
        MOD_RULES_D="$MODDIR/data/dpi_rules.d"
        DPID_RULES_D="$HNC_DIR/etc/dpi_rules.d"
        if [ -d "$MOD_RULES_D" ]; then
            _RSYNC="$MODDIR/bin/dpi_rules_sync.sh"
            [ -f "$_RSYNC" ] || _RSYNC="$HNC_DIR/bin/dpi_rules_sync.sh"
            if [ -f "$_RSYNC" ] && sh "$_RSYNC" "$MOD_RULES_D" "$DPID_RULES_D" "$MODDIR/module.prop" >> "$LOG" 2>&1; then
                log "dpid: synced dpi_rules.d/ ($(find "$DPID_RULES_D" -maxdepth 1 -type f -name '*.json' 2>/dev/null | wc -l) subset files) to $DPID_RULES_D"
            else
                log "dpid: WARN dpi_rules.d sync failed (see logs/dpi_rules_sync.log); keeping existing $DPID_RULES_D"
            fi
        fi

        DPID_BLOCKLIST="$HNC_DIR/etc/auto_expand_blocklist.json"
        if [ ! -f "$DPID_BLOCKLIST" ] && [ -f "$MODDIR/data/auto_expand_blocklist.json" ]; then
            cp -f "$MODDIR/data/auto_expand_blocklist.json" "$DPID_BLOCKLIST" 2>/dev/null
            chmod 644 "$DPID_BLOCKLIST" 2>/dev/null
            log "dpid: installed default auto_expand_blocklist.json to $DPID_BLOCKLIST"
        elif [ -f "$DPID_BLOCKLIST" ] && [ -f "$MODDIR/data/auto_expand_blocklist.json" ]; then
            _BLK_TMP=$(mktemp "$DPID_BLOCKLIST.merge.$$.XXXXXX" 2>/dev/null)
            if [ -n "$_BLK_TMP" ] && awk '
                FNR == NR {
                    if (match($0, /"[A-Za-z0-9._-]+\.[A-Za-z0-9._-]+"/)) {
                        d = substr($0, RSTART + 1, RLENGTH - 2)
                        if (d !~ / /) seen[tolower(d)] = 1
                    }
                    lines[++n] = $0
                    next
                }
                {
                    if (match($0, /"[A-Za-z0-9._-]+\.[A-Za-z0-9._-]+"/)) {
                        d = substr($0, RSTART + 1, RLENGTH - 2)
                        dl = tolower(d)
                        if (d !~ / / && !(dl in seen)) {
                            seen[dl] = 1
                            add[++m] = dl
                        }
                    }
                }
                END {
                    if (m == 0) exit 2
                    ins = 0
                    for (i = n; i >= 1; i--) {
                        if (lines[i] ~ /\]/) { ins = i; break }
                    }
                    if (ins == 0) exit 1
                    prev = ins - 1
                    while (prev >= 1 && lines[prev] ~ /^[[:space:]]*$/) prev--
                    if (prev >= 1 && lines[prev] !~ /\[[[:space:]]*$/ && lines[prev] !~ /,[[:space:]]*$/) {
                        sub(/[[:space:]]*$/, ",", lines[prev])
                    }
                    for (i = 1; i <= n; i++) {
                        if (i == ins) {
                            for (j = 1; j <= m; j++) {
                                sep = (j < m) ? "," : ""
                                print "    \"" add[j] "\"" sep
                            }
                        }
                        print lines[i]
                    }
                }
            ' "$DPID_BLOCKLIST" "$MODDIR/data/auto_expand_blocklist.json" > "$_BLK_TMP" 2>/dev/null && [ -s "$_BLK_TMP" ]; then
                chmod 644 "$_BLK_TMP" 2>/dev/null || true
                mv -f "$_BLK_TMP" "$DPID_BLOCKLIST" 2>/dev/null && log "dpid: merged newly shipped shared-infra apexes into $DPID_BLOCKLIST"
            else
                rm -f "$_BLK_TMP" 2>/dev/null || true
            fi
        fi

        DPID_ENTITY="$HNC_DIR/etc/entity_db.json"
        MOD_ENTITY="$MODDIR/data/entity_db.json"
        if [ ! -f "$DPID_ENTITY" ] && [ -f "$MOD_ENTITY" ]; then
            cp -f "$MOD_ENTITY" "$DPID_ENTITY" 2>/dev/null
            chmod 644 "$DPID_ENTITY" 2>/dev/null
            log "dpid: installed default entity_db.json to $DPID_ENTITY"
        elif [ -f "$DPID_ENTITY" ] && [ -f "$MOD_ENTITY" ]; then
            MOD_EV=$(grep -m1 '"version"' "$MOD_ENTITY" 2>/dev/null | sed 's/.*"version"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/')
            ETC_EV=$(grep -m1 '"version"' "$DPID_ENTITY" 2>/dev/null | sed 's/.*"version"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/')
            if [ -n "$MOD_EV" ] && [ "$MOD_EV" != "$ETC_EV" ]; then
                BAK="$DPID_ENTITY.bak-$(date +%s 2>/dev/null || echo prev)"
                mv "$DPID_ENTITY" "$BAK" 2>/dev/null
                cp -f "$MOD_ENTITY" "$DPID_ENTITY" 2>/dev/null
                chmod 644 "$DPID_ENTITY" 2>/dev/null
                log "dpid: upgraded entity_db.json: was [$ETC_EV] -> now [$MOD_EV]; user backup at $BAK"
            fi
        fi

        DPID_JA4="$HNC_DIR/etc/dpi_ja4_fingerprints.json"
        MOD_JA4="$MODDIR/data/dpi_ja4_fingerprints.json"
        if [ ! -f "$DPID_JA4" ] && [ -f "$MOD_JA4" ]; then
            cp -f "$MOD_JA4" "$DPID_JA4" 2>/dev/null
            chmod 644 "$DPID_JA4" 2>/dev/null
            log "dpid: installed default dpi_ja4_fingerprints.json to $DPID_JA4"
        elif [ -f "$DPID_JA4" ] && [ -f "$MOD_JA4" ]; then
            MOD_JV=$(grep -m1 '"rules_version"' "$MOD_JA4" 2>/dev/null | sed 's/.*"rules_version"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/')
            ETC_JV=$(grep -m1 '"rules_version"' "$DPID_JA4" 2>/dev/null | sed 's/.*"rules_version"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/')
            if [ -n "$MOD_JV" ] && [ "$MOD_JV" != "$ETC_JV" ]; then
                JA4_BAK="$DPID_JA4.bak-$(date +%s 2>/dev/null || echo prev)"
                cp -f "$DPID_JA4" "$JA4_BAK" 2>/dev/null || true
                _ja4_tmp=$(mktemp "$DPID_JA4.tmp.$$.XXXXXX" 2>/dev/null)
                if [ -n "$_ja4_tmp" ] && cp -f "$MOD_JA4" "$_ja4_tmp" 2>/dev/null && mv -f "$_ja4_tmp" "$DPID_JA4" 2>/dev/null; then
                    chmod 644 "$DPID_JA4" 2>/dev/null
                    log "dpid: upgraded dpi_ja4_fingerprints.json: was [$ETC_JV] -> now [$MOD_JV]; backup at $JA4_BAK"
                else
                    rm -f "$_ja4_tmp" 2>/dev/null || true
                fi
            fi
        fi
    fi

    if [ "$DPID_LAUNCHER" != "$DPID_BIN" ]; then
        gp=$(pidfile_live_pid "$DPID_GUARD_PID" hnc_launcher)
        if [ -n "$gp" ] && kill -0 "$gp" 2>/dev/null; then
            log "hnc_dpid launcher already running (PID=$gp, choice=$LAUNCHER_CHOICE), skip duplicate launch"
        else
            live_gp=$(find_live_dpid_guard_pid)
            if [ -n "$live_gp" ] && kill -0 "$live_gp" 2>/dev/null; then
                echo "$live_gp" > "$DPID_GUARD_PID" 2>/dev/null || true
                gp="$live_gp"
                log "hnc_dpid launcher live without pidfile (PID=$live_gp, choice=$LAUNCHER_CHOICE), repaired pidfile and skipped duplicate launch"
            else
                rm -f "$DPID_GUARD_PID" 2>/dev/null || true
                log "starting hnc_dpid launcher: $DPID_LAUNCHER (choice=$LAUNCHER_CHOICE)"
                check_pause
                nohup "$DPID_LAUNCHER" >> "$HNC_DIR/logs/dpid_guard.log" 2>&1 &
                gp="$!"
                echo "$gp" > "$DPID_GUARD_PID"
                log "hnc_dpid launcher started (PID: $(cat "$DPID_GUARD_PID"))"
            fi
        fi
        [ -n "$gp" ] && command -v hnc_protect_daemon >/dev/null 2>&1 && hnc_protect_daemon "$gp" -850 2>/dev/null || true
        _dp_child=$(pidfile_live_pid "$DPID_PID" hnc_dpid 2>/dev/null)
        [ -n "$_dp_child" ] && command -v hnc_protect_daemon >/dev/null 2>&1 && hnc_protect_daemon "$_dp_child" -700 2>/dev/null || true
    else
        dp=$(pidfile_live_pid "$DPID_PID" hnc_dpid)
        if [ -n "$dp" ] && kill -0 "$dp" 2>/dev/null; then
            log "hnc_dpid already running (PID=$dp, direct mode), skip duplicate launch"
        else
            log "starting hnc_dpid direct: $DPID_BIN (no launcher available)"
            check_pause
            nohup "$DPID_BIN" -config "$DPID_CONFIG" >> "$HNC_DIR/logs/dpid.log" 2>&1 &
            dp="$!"
            echo "$dp" > "$DPID_PID"
            log "hnc_dpid started (PID: $(cat "$DPID_PID"))"
        fi
        [ -n "$dp" ] && command -v hnc_protect_daemon >/dev/null 2>&1 && hnc_protect_daemon "$dp" -700 2>/dev/null || true
    fi
fi

# ─── rc30.12.16: 进程哨兵循环 ──────────────────────────────────
check_pause
(
    command -v hnc_protect_daemon >/dev/null 2>&1 && hnc_protect_daemon "$$" -850 2>/dev/null || true
    sleep 15
    [ -f "$HNC_DIR/bin/hnc_activity.sh" ] && . "$HNC_DIR/bin/hnc_activity.sh"
    log "sentinel: starting (launcher_choice=$LAUNCHER_CHOICE, dpid_launcher=$DPID_LAUNCHER, scope=watchdog(+rollback); dpid->launcher+go-watchdog)"

    while true; do
        check_pause
        if [ -e "$HNC_DIR/.hnc-sync-v1" ] || [ -L "$HNC_DIR/.hnc-sync-v1" ]; then
            if ! sh "$MODDIR/bin/hnc_runtime_sync.sh" recover "$MODDIR" "$HNC_DIR" >> "$LOG" 2>&1; then
                log "sentinel: runtime sync unresolved, defer watchdog"
                sleep 30
                continue
            fi
        fi
        # 哨兵进程可能仍在运行，而上轮回滚脚本被中断。切换未结束时运行目录下
        # 的脚本或 watchdog 可能只替换了一部分，只能由模块副本先恢复。
        if [ -e "$HNC_DIR/.rollback-runtime" ] || [ -L "$HNC_DIR/.rollback-runtime" ]; then
            HNC_RB_LOG="$HNC_DIR/logs/rollback.log" sh "$MODDIR/bin/hnc_rollback.sh" observe "$HNC_DIR"
            if [ -e "$HNC_DIR/.rollback-runtime" ] || [ -L "$HNC_DIR/.rollback-runtime" ]; then
                log "sentinel: rollback unresolved, defer watchdog"
                sleep 30
                continue
            fi
        fi
        prune_duplicate_watchdogs "sentinel-loop"
        if ! find_live_watchdog_pid >/dev/null 2>&1; then
            check_pause
            log "sentinel: hnc_watchdog not running, relaunching"
            nohup "$HNC_DIR/bin/hnc_watchdog" \
                >> "$HNC_DIR/logs/watchdog.log" 2>&1 &
            _new_wd="$!"
            echo "$_new_wd" > "$RUN/watchdog.pid" 2>/dev/null || true
            command -v hnc_protect_daemon >/dev/null 2>&1 && hnc_protect_daemon "$_new_wd" -900 2>/dev/null || true
            sleep 2
        fi
        _cur_dp=$(pidfile_live_pid "$RUN/dpid.pid" hnc_dpid 2>/dev/null)
        [ -n "$_cur_dp" ] && command -v hnc_protect_daemon >/dev/null 2>&1 && hnc_protect_daemon "$_cur_dp" -700 2>/dev/null || true

        _sent_sleep=30
        if [ -f "$HNC_DIR/data/rollback.observing" ] && [ -f "$HNC_DIR/bin/hnc_rollback.sh" ]; then
            HNC_RB_LOG="$HNC_DIR/logs/rollback.log" sh "$HNC_DIR/bin/hnc_rollback.sh" observe "$HNC_DIR"
        elif command -v hnc_act_load >/dev/null 2>&1; then
            _sent_now=$(date +%s 2>/dev/null || echo 0)
            if hnc_act_load "$_sent_now" && [ "$ACT_OK" = "1" ] && [ "$ACT_LEVEL" = "hotspot_off" ]; then
                _sent_sleep=120
            fi
        fi

        sleep "$_sent_sleep"
    done
) >> "$HNC_DIR/logs/sentinel.log" 2>&1 &
_sent_pid="$!"
echo "$_sent_pid" > "$RUN/sentinel.pid" 2>/dev/null || true
command -v hnc_protect_daemon >/dev/null 2>&1 && hnc_protect_daemon "$_sent_pid" -850 2>/dev/null || true
rm -f "$RUN/service.pid" 2>/dev/null || true
log "sentinel started (PID=$(cat "$RUN/sentinel.pid" 2>/dev/null), dpid_launcher=$DPID_LAUNCHER, scope=watchdog+rollback, ${_HNC_SVC_VER:-v6.1})"
