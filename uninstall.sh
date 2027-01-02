#!/system/bin/sh
# Magisk / KernelSU 卸载钩子。保留 data/ 和诊断日志；发生错误时保留未验证的运行态。
umask 077
HNC=${HNC_DIR:-/data/local/hnc}
case "$0" in */*) MODDIR=${0%/*} ;; *) MODDIR=. ;; esac
MODDIR=$(cd "$MODDIR" && pwd -P) || exit 74
BACKUP=${HNC_BACKUP_DIR:-/data/local/hnc_backup}
DATA="$HNC/data"
RUN="$HNC/run"
LOG="$HNC/logs/uninstall.log"
LOCK="$DATA/hnc_control.lock"
# 不接受环境变量把生产卸载指向其他目录。隔离测试只在临时树下运行。
if [ "${HNC_TEST_MODE:-}" != 1 ]; then
    [ "$HNC" = /data/local/hnc ] && [ "$BACKUP" = /data/local/hnc_backup ] || exit 74
    unset HNC_SETTINGS_BIN
else
    case "$HNC:$BACKUP" in /data/*:*|*:/data/*) exit 74 ;; esac
fi
export HNC_DIR="$HNC"

safe_dir() (
    case "$1/" in *//*|*/../*|*/./*) exit 1 ;; esac
    case "$1" in /*) ;; *) exit 1 ;; esac
    _dir="$1"
    while [ -n "$_dir" ]; do
        [ ! -L "$_dir" ] && { [ ! -e "$_dir" ] || [ -d "$_dir" ]; } || exit 1
        _dir=${_dir%/*}
    done
)
safe_file() { [ ! -L "$1" ] && { [ ! -e "$1" ] || [ -f "$1" ]; }; }
regular() { [ ! -L "$1" ] && [ -f "$1" ] && [ -r "$1" ]; }

for _path in "$HNC" "$DATA" "$HNC/bin" "$RUN" "$RUN/offload_guard.lock" "$HNC/logs" "$MODDIR/bin"; do
    safe_dir "$_path" || { echo "HNC: unsafe directory $_path" >&2; exit 74; }
done
[ -d "$HNC" ] || { echo "HNC: no installation directory"; exit 0; }
for _he in "$MODDIR/bin/hnc_env.sh" "$HNC/bin/hnc_env.sh"; do
    # shellcheck source=bin/hnc_env.sh
    if regular "$_he"; then . "$_he"; break; fi
done
mkdir -p "$DATA" "$HNC/logs" && safe_file "$LOG" || exit 74
note() {
    echo "HNC: $*" >&2
    echo "HNC: $*" >> "$LOG" 2>/dev/null || true
}
stop() {
    note "$2"
    exit "$1"
}
for _file in "$DATA/hnc.paused" "$DATA/rules.json" "$DATA/orig_tether_offload_disabled" \
             "$DATA/offload_suppressed_by_hnc" "$RUN/orig_tether_offload_disabled" \
             "$RUN/offload_guard.ipc" "$RUN/offload_guard.lock/pid" "$RUN/pair_pending" "$RUN/local_admin.secret" \
             "$RUN"/httpd.lock "$RUN"/*.pid "$HNC"/logs/*.log; do
    safe_file "$_file" || stop 74 "unsafe file $_file"
done

# 检查实际挂载及子挂载。只卸载本模块在精确路径建立的独立 tmpfs，
# 不能对绑定目录、外部挂载或不可读的命名空间执行递归删除。
mount_kind() {
    _mounts=/proc/self/mountinfo
    [ -r "$_mounts" ] || _mounts=/proc/mounts
    HNC_RUN="$RUN" awk '
        BEGIN { path=ENVIRON["HNC_RUN"] }
        {
            if ($1 ~ /^[0-9]+$/ && $3 ~ /^[0-9]+:[0-9]+$/) {
                mountpoint=$5; opts=$6; base=$4; generation=$1 ":" $3
                for (i=7; i<=NF && $i!="-"; i++) {}
                if (i+3>NF) {bad=1; next}
                fs=$(i+1); source=$(i+2)
            } else {
                if (NF<6) {bad=1; next}
                mountpoint=$2; opts=$4; base="/"; fs=$3; source=$1; generation=""
            }
            gsub(/\\040/, " ", mountpoint)
            if (mountpoint=="/") root=1
            if (index(mountpoint, path "/")==1) bad=1
            if (mountpoint==path) {
                if (++found>1 || generation=="" || source!="tmpfs" || fs!="tmpfs" || base!="/" ||
                    opts !~ /(^|,)nodev(,|$)/ || opts !~ /(^|,)nosuid(,|$)/) bad=1
                id=generation
            }
        }
        END { if (bad || !root) exit 1; print found ? "tmpfs:" id : "plain" }
    ' "$_mounts"
}
mounted=$(mount_kind) || stop 74 "cannot verify runtime mount"
# 只收尾提交后遗留的空目录。带清单、备份或未知内容时仍保留现场。
if [ -e "$HNC/.hnc-sync-v1" ] || [ -L "$HNC/.hnc-sync-v1" ]; then
    _sync="$MODDIR/bin/hnc_runtime_sync.sh"
    regular "$_sync" && sh "$_sync" finish-empty "$MODDIR" "$HNC" >> "$LOG" 2>&1 ||
        stop 75 "recovery pending, preserve $HNC/.hnc-sync-v1"
fi
for _txn in "$HNC/.hnc-sync-v1" "$HNC/.rollback-runtime" "$DATA/.hnc-restore-v1"; do
    [ ! -e "$_txn" ] && [ ! -L "$_txn" ] || stop 75 "recovery pending, preserve $_txn"
done

# 与暂停/恢复共用互斥目录，不抢占活动控制器。失败时保留暂停状态。
if ! mkdir "$LOCK" 2>/dev/null; then
    _lib="$MODDIR/bin/hnc_lock.sh"
    # shellcheck source=bin/hnc_lock.sh
    [ ! -L "$LOCK" ] && [ -d "$LOCK" ] && safe_file "$LOCK/pid" && regular "$_lib" &&
        . "$_lib" && _try_reclaim_stale "$LOCK" && mkdir "$LOCK" 2>/dev/null ||
        stop 75 "control operation busy"
fi
release_control() {
    if regular "$LOCK/pid" && [ "$(cat "$LOCK/pid")" = "$$" ]; then
        rm -f "$LOCK/pid"
        rmdir "$LOCK" 2>/dev/null || true
    fi
}
trap 'release_control' EXIT
trap 'exit 1' HUP INT TERM
echo "$$" > "$LOCK/pid" || stop 74 "cannot record control owner"
if [ ! -e "$DATA/hnc.paused" ]; then
    _tmp=$(mktemp "$DATA/hnc.paused.tmp.$$.XXXXXX") || stop 74 "cannot stage pause"
    if ! printf 'pausing\n' > "$_tmp" || ! mv -f "$_tmp" "$DATA/hnc.paused" ||
        [ -e "$_tmp" ] || ! regular "$DATA/hnc.paused"; then
        rm -f "$_tmp"
        stop 74 "cannot pause launchers"
    fi
fi

# 所有内核资源只由 cleanup 及其带归属校验的控制器清理，不递归删除 BPFFS。
_clean="$HNC/bin/cleanup.sh"
regular "$_clean" || _clean="$MODDIR/bin/cleanup.sh"
regular "$_clean" || stop 74 "missing cleanup helper"
HNC_UNINSTALL=1 HNC_ALLOW_FULL_STOP=1 sh "$_clean" all >> "$LOG" 2>&1
_clean_rc=$?

# 共享加速的原值只能由 guard 校验后清除。旧助手若没有完成恢复，
# 系统尚未就绪时可延迟重试；旧任务必须仍匹配原始文件与原有运行代码。
tether_pending() {
    for _pending in "$DATA/orig_tether_offload_disabled" "$DATA/offload_suppressed_by_hnc" "$RUN/orig_tether_offload_disabled"; do
        if [ -e "$_pending" ] || [ -L "$_pending" ]; then return 0; fi
    done
    return 1
}
retry_tether() (
    _source="$DATA/orig_tether_offload_disabled"
    [ -f "$_source" ] || _source="$RUN/orig_tether_offload_disabled"
    _guard="$HNC/bin/hnc_offload_guard.sh"
    regular "$_source" && regular "$_guard" || exit 1
    _source_id=$(stat -c '%d:%i:%s:%Y:%Z' "$_source") && _guard_id=$(stat -c '%d:%i:%s:%Y:%Z' "$_guard") || exit 1
    _value=$(tr -d ' \t\r\n' < "$_source") || exit 1
    case "$_value" in 0|1|null) _source_id="$_source_id:$_value" ;; *) exit 1 ;; esac
    if [ "$(getprop sys.boot_completed 2>/dev/null)" = 1 ]; then
        [ "$_clean_rc" = 0 ] || exit 1
        _reply=$(sh "$_guard" restore_tether "$_source_id" 2>> "$LOG") &&
            [ "$_reply" = HNC_TETHER=verified ] && ! tether_pending
        exit $?
    fi
    # 只在确实有原值且能够观察开机完成时启动有界重试。没有授权清理其余资源。
    command -v getprop >/dev/null 2>&1 || exit 1
    _poll=2
    if [ "${HNC_TEST_MODE:-}" = 1 ]; then
        [ -n "${HNC_SETTINGS_BIN:-}" ] || exit 1
        _poll=${HNC_UNINSTALL_POLL_SEC:-2}
    fi
    cd / || exit 1
    nohup sh -c '
        dir="$1"; helper="$2"; identity="$3"; original="$4"; poll="$5"
        i=0; attempts=0
        while [ "$i" -lt 100 ] && [ "$attempts" -lt 10 ]; do
            i=$((i+1))
            sleep "$poll" || exit 1
            [ ! -L "$dir" ] && [ ! -L "$dir/bin" ] && [ ! -L "$dir/run" ] && [ ! -L "$dir/data" ] &&
                [ ! -L "$helper" ] && [ -f "$helper" ] &&
                [ "$(stat -c "%d:%i:%s:%Y:%Z" "$helper")" = "$identity" ] || exit 74
            [ "$(getprop sys.boot_completed 2>/dev/null)" = 1 ] || continue
            attempts=$((attempts+1))
            HNC_DIR="$dir" sh "$helper" restore_tether "$original"
            case "$?" in 0) exit 0 ;; 74) exit 74 ;; esac
        done
        echo "HNC: tether setting recovery still pending" >&2
        exit 1
    ' _ "$HNC" "$_guard" "$_guard_id" "$_source_id" "$_poll" </dev/null >> "$LOG" 2>&1 &
    exit 1
)
if tether_pending && ! retry_tether; then
    note "tether restoration not confirmed, retained recovery records"
    [ "$_clean_rc" != 0 ] || _clean_rc=1
fi
[ "$_clean_rc" = 0 ] || stop "$_clean_rc" "cleanup incomplete, preserving runtime and data"
safe_dir "$RUN" && safe_dir "$DATA" || stop 74 "runtime path changed during cleanup"
_current=$(mount_kind) && [ "$_current" = "$mounted" ] || stop 74 "runtime mount changed during cleanup"
# 旧运行目录的清理脚本可能不识别蜂窝试用记录，不能只依赖退出码。
[ ! -e "$DATA/radio_trial.pending" ] && [ ! -L "$DATA/radio_trial.pending" ] ||
    stop 1 "radio trial recovery pending, check mobile network settings"
for _marker in tun0_owned.json tun0_cleanup.pending tc_cleanup_pending offload_guard.ipc offload_quota.state \
               offload_guard.clsact mtk_hwnat.state clsact.state; do
    [ ! -e "$RUN/$_marker" ] && [ ! -L "$RUN/$_marker" ] || stop 1 "cleanup pending: $_marker"
done

# 已有历史快照时不能把缺失的规则当作干净首装导出。
_recovery="$MODDIR/bin/hnc_rollback.sh"
regular "$_recovery" || _recovery="$HNC/bin/hnc_rollback.sh"
if [ ! -e "$DATA/rules.json" ]; then
    safe_dir "$DATA/.json_backups" || stop 74 "unsafe rules backup directory"
    for _bak in "$DATA"/.json_backups/rules.json.*.bak; do
        [ -e "$_bak" ] || [ -L "$_bak" ] || continue
        regular "$_recovery" && HNC_RB_LOG="$LOG" sh "$_recovery" recover-pending "$MODDIR" "$HNC" &&
            regular "$DATA/rules.json" && [ -s "$DATA/rules.json" ] || stop 1 "missing rules could not be recovered"
        break
    done
fi

# 发布中出错，按已经触及的路径撤回。目标变成不属于本次事务的新文件时
# 保留副本并报告，不能擅自用旧数据覆盖。
undo_backup() (
    for _journal in "$_stage"/started/*.last; do
        [ -f "$_journal" ] || continue
        _name=${_journal##*/}
        _dst="$BACKUP/$_name"
        _old="$_stage/old/$_name"
        _src="$DATA/${_name%.last}"
        safe_file "$_dst" || exit 1
        if [ -f "$_dst" ]; then
            if [ -f "$_old" ] && cmp -s "$_old" "$_dst"; then continue; fi
            regular "$_src" && cmp -s "$_src" "$_dst" || exit 1
        fi
        if [ -f "$_old" ]; then
            cp "$_old" "$_stage/restore" && chmod 600 "$_stage/restore" &&
                mv -f "$_stage/restore" "$_dst" && cmp -s "$_old" "$_dst" || exit 1
        else
            rm -f "$_dst" && [ ! -e "$_dst" ] || exit 1
        fi
    done
)
finish_backup() {
    if [ -e "$_stage/publishing" ] && ! undo_backup; then
        note "backup rollback incomplete, retained $_stage"
        return 1
    fi
    rm -rf "$_stage"
}

# 在私有目录中只放这一份候选，实际恢复一次。不能让现有规则或另一份
# 历史记录掩盖坏文件，也不把恢复时补全的默认字段写回原件。
verify_rules_backup() (
    _check="$_stage/check"
    _candidate="$_check/data/.json_backups/rules.json.uninstall.bak"
    mkdir -p "${_candidate%/*}" && cp "$1" "$_candidate" && cmp -s "$1" "$_candidate" || exit 1
    regular "$_recovery" && HNC_DIR="$_check" HNC_RB_LOG="$LOG" \
        sh "$_recovery" recover-pending "$MODDIR" "$_check" "$HNC" &&
        regular "$_check/data/rules.json" && [ -s "$_check/data/rules.json" ]
)

# 先复制并核对整批候选，再按原 .last 约定逐个原子发布。
# 不跟随源或目标链接；复制失败时上一批备份不动，始终保留原 data/。
backup_config() (
    safe_dir "$BACKUP" && mkdir -p "$BACKUP" && chmod 700 "$BACKUP" || exit 1
    _stage=$(mktemp -d "$BACKUP/.hnc-uninstall.XXXXXX") || exit 1
    trap 'finish_backup' EXIT
    mkdir "$_stage/old" "$_stage/started" || exit 1
    _count=0
    for _src in "$DATA"/rules.json "$DATA"/device_names.json "$DATA"/templates.json "$DATA"/remote_tokens.json \
                "$DATA"/tokens.json "$DATA"/self_firewall.json "$DATA"/mac_aliases.json "$DATA"/conn_blocks.json \
                "$DATA"/app_limits.json "$DATA"/limit_policies.json "$DATA"/limit_ctl_state.json \
                "$DATA"/autorate.json "$DATA"/alerts_config.json "$DATA"/notifications.json \
                "$DATA"/app_controls.json "$DATA"/dns_takeover.json "$DATA"/encdns.json "$DATA"/dpi_user_rules.json \
                "$DATA"/phone_usage_config.json "$DATA"/dpi_experiment.json "$DATA"/device_ident_override.json \
                "$DATA"/startup_fp.json "$DATA"/fp_prototypes.json "$DATA"/dpi_self_config.json \
                "$DATA"/leakguard_config.json "$DATA"/vector_express.json "$DATA"/update_leash.json \
                "$DATA"/thermo_cruise.json "$DATA"/rmac_policy.json "$DATA"/webui_access.json \
                "$DATA"/dpi_fp_prototypes.json "$DATA"/self_policy.json "$DATA"/v6_*.json; do
        safe_file "$_src" || exit 1
        [ -e "$_src" ] || continue
        _name=${_src##*/}
        case "$_name" in *[!A-Za-z0-9_.-]*) exit 1 ;; esac
        _target="$_stage/$_name.last"
        safe_file "$BACKUP/$_name.last" && cp "$_src" "$_target" && chmod 600 "$_target" &&
            cmp -s "$_src" "$_target" || { note "cannot stage backup of $_name"; exit 1; }
        if [ "$_name" = rules.json ] && ! verify_rules_backup "$_target"; then
            note "cannot verify rules.json recovery, previous backups retained"
            exit 1
        fi
        if [ -f "$BACKUP/$_name.last" ]; then
            cp "$BACKUP/$_name.last" "$_stage/old/$_name.last" &&
                cmp -s "$BACKUP/$_name.last" "$_stage/old/$_name.last" || exit 1
        fi
        _count=$((_count+1))
    done
    : > "$_stage/publishing" || exit 1
    for _target in "$_stage"/*.last; do
        [ -f "$_target" ] || continue
        _name=${_target##*/}
        _dst="$BACKUP/$_name"
        _src="$DATA/${_name%.last}"
        : > "$_stage/started/$_name" || exit 1
        regular "$_src" && safe_file "$_dst" && mv -f "$_target" "$_dst" &&
            [ ! -e "$_target" ] && regular "$_dst" && cmp -s "$_src" "$_dst" || exit 1
    done
    rm -f "$_stage/publishing" || exit 1
    echo "$_count"
)
backed=$(backup_config) || stop 1 "backup incomplete, retained source files and runtime"
note "verified $backed configuration file(s) in $BACKUP"

# 卸载 tmpfs 之前不得丢失尚未迁移的旧样本或在途写入。与开机复用
# 同一原生迁移入口，真实文件残留时即便助手返回成功也保留现场。
migration_pending() {
    for _p in "$RUN"/apk_domains.json "$RUN"/app_labels_live.json "$RUN"/fg_timeline.*.json \
              "$RUN"/self_attrib.*.jsonl "$RUN"/self_fg.*.jsonl "$RUN"/label_samples.*.jsonl \
              "$RUN"/label_samples.stats.json "$RUN"/label_samples.*.capped "$RUN"/*.tmp.* "$RUN"/.*.tmp.*; do
        if [ -e "$_p" ] || [ -L "$_p" ]; then return 0; fi
    done
    return 1
}
if [ "${mounted%%:*}" = tmpfs ] && migration_pending; then
    _bin="$HNC/daemon/hnc_httpd/hnc_httpd"
    safe_dir "$HNC/daemon/hnc_httpd" && regular "$_bin" && [ -x "$_bin" ] &&
        _reply=$("$_bin" -hnc-dir "$HNC" -rescue-run 2>> "$LOG") &&
        printf '%s\n' "$_reply" | grep -Eq '^HNC_RESCUE=verified files=[0-9]+$' &&
        ! migration_pending || stop 1 "runtime snapshots not migrated, keeping mount"
fi
_current=$(mount_kind) && [ "$_current" = "$mounted" ] || stop 74 "runtime mount changed during cleanup"
if [ "${mounted%%:*}" = tmpfs ]; then
    umount "$RUN" >> "$LOG" 2>&1 && [ "$(mount_kind)" = plain ] ||
        stop 1 "runtime still mounted or unmount not confirmed"
fi
safe_dir "$RUN" || stop 74 "unsafe runtime path after unmount"
# 运行目录也可能是上次挂载前的普通目录。只移除临时凭据和本机硬件授权，
# 其余未知文件、活动锁及历史资料由原组件管理，绝不递归清空。
for _file in "$DATA/usb_enabled" "$DATA/perf_enabled" "$RUN/local_admin.secret" "$RUN/pair_pending" "$DATA/hnc.paused"; do
    safe_file "$_file" && rm -f "$_file" && [ ! -e "$_file" ] && [ ! -L "$_file" ] ||
        stop 1 "temporary state removal failed: $_file"
done
if [ -d "$RUN" ]; then
    rmdir "$RUN" 2>/dev/null || note "kept nonempty runtime directory"
fi
echo "HNC uninstalled. Verified backups: $backed. Configuration and logs retained at $HNC."
