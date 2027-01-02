#!/system/bin/sh
# hnc_rollback.sh — v5.29 T3: 升级自检 + 自动回滚。
#
# 目标: 刷了坏包(核心进程起不来)时自动退回上一版。只看「核心进程能
# 不能起来」(httpd 活着 + 8444 在听 + watchdog 活着), 不看网络规则
# —— 网络规则会因为各种原因暂时不健康, 拿它做回滚条件会误伤。
#
# 用法(post-fs-data.sh / service.sh / 哨兵调用, 也可手工):
#   hnc_rollback.sh snapshot <moddir> <hncdir>
#       post-fs-data.sh 拷模块文件之前调(service.sh 同步前再调一次, 同版本
#       是空操作, 只为钉住时跳过同步): 模块 versionCode 与
#       data/runtime_version 不同(= 刚升级)时, 把运行目录 bin/ daemon/
#       webroot/ 打包到 .prev/(先写临时目录再整体换, 失败不影响开机),
#       开始观察期; 记录新版本。3 = 已钉住，沿用旧版；74 = 恢复现场未确认；
#       75 = 旧实例或升级锁忙。74 和 75 均要求保留现场，
#       本次启动在配置迁移、运行目录同步和拉起新进程之前退出。
#   hnc_rollback.sh observe <hncdir>
#       观察期内每 30 秒调一次(哨兵): 连续 6 次(3 分钟)核心没起来
#       (httpd 活 + 8444 在听 + watchdog 活, 任一项不满足即算这轮失败),
#       或崩溃重启合计 ≥ 5 次(首次看到的 pid 只当基线) → 恢复 .prev/ + 写 rollback.json
#       + 钉住新版本 + 重启核心进程。data/rollback.disabled 存在时只记录。
#
# 端口判定不依赖 curl/nc(手机上不保证有): 读 /proc/net/tcp{,6},
# 本地端口 20FC(8444)且状态 0A(LISTEN)。

[ -z "$HNC_SKIP_PATH_HARDENING" ] && [ -z "$HNC_TEST_MODE" ] && export PATH=/system/bin:/system/xbin:/vendor/bin:$PATH:/data/local/hnc/bin
HNC_RB_LOG="${HNC_RB_LOG:-/dev/null}"
rb_log() { echo "$(date '+%Y-%m-%d %H:%M:%S') [rollback] $*" >> "$HNC_RB_LOG" 2>/dev/null || true; }

rb_mod_vc() { sed -n '/^versionCode=/{s/^versionCode=//p;q;}' "$1/module.prop" 2>/dev/null | tr -d ' \t\r\n'; }

# v6.1.0-alpha.1: 纯 POSIX 十进制归一化(剥离前导零 + <=9 位上限, 根除 dash/ash 八进制崩溃与 mksh 32 位溢出)
rb_norm_vc() {
    case "$1" in ''|*[!0-9]*) return 1 ;; esac
    _rb_vc=$1
    while [ "${_rb_vc#0}" != "$_rb_vc" ]; do
        _rb_vc=${_rb_vc#0}
    done
    [ -n "$_rb_vc" ] || _rb_vc=0
    [ "${#_rb_vc}" -le 9 ] || return 1
    return 0
}

# 判定是否为 v6+ 预发布走廊 versionCode (6009101..6009999; >=6000000 下界防 6 位历史码误判)
rb_is_prerelease_vc() {
    rb_norm_vc "$1" || return 1
    [ "$_rb_vc" -ge 6000000 ] || return 1
    _rb_rem=$(( _rb_vc % 10000 ))
    [ "$_rb_rem" -ge 9100 ] && return 0
    return 1
}

# 正向判定是否为合法正式版 versionCode (绝不用 ! rb_is_prerelease_vc 防止脏字符串取反为真)
rb_is_stable_vc() {
    rb_norm_vc "$1" || return 1
    [ "$_rb_vc" -gt 0 ] || return 1
    if [ "$_rb_vc" -ge 6000000 ]; then
        _rb_rem=$(( _rb_vc % 10000 ))
        [ "$_rb_rem" -lt 9100 ] && return 0
        return 1
    fi
    return 0
}

rb_data() { echo "$1/data"; }
rb_run() { echo "$1/run"; }

# v6.1.0-rc.10: 配置快照白名单(覆盖核心策略、本机防火墙、五大战术舱、隐私安检、随机 MAC / 访问守卫 / 自训策略及 v6_*.json; 严禁包含凭据与运行态文件)

rb_is_cfg_whitelisted() {
    case "$1" in
        ''|*/*|*'..'*) return 1 ;;
        remote_tokens.json|devices.json|rollback.*|runtime_version*|*.jsonl) return 1 ;;
        leakguard_config.json|vector_express.json|update_leash.json|thermo_cruise.json|\
        rmac_policy.json|webui_access.json|dpi_fp_prototypes.json|self_policy.json|\
        rules.json|self_firewall.json|device_names.json|templates.json|conn_blocks.json|app_limits.json|\
        limit_policies.json|autorate.json|alerts_config.json|notifications.json|app_controls.json|\
        dns_takeover.json|encdns.json|mac_aliases.json|dpi_user_rules.json|\
        phone_usage_config.json|dpi_experiment.json|device_ident_override.json|\
        startup_fp.json|fp_prototypes.json|dpi_self_config.json)
            return 0 ;;
        v6_*.json)
            case "${1#v6_}" in
                ''|.json|*[!A-Za-z0-9_.-]*) return 1 ;;
                *) return 0 ;;
            esac ;;
    esac
    return 1
}

# 允许实际安装创建的相对 multicall 软链。其余链接、管道及设备节点不得进入快照。
rb_regular_or_absent() {
    [ ! -L "$1" ] && { [ ! -e "$1" ] || [ -f "$1" ]; }
}

rb_readable_dir() {
    [ ! -L "$1" ] && [ -d "$1" ] && [ -r "$1" ] && [ -x "$1" ]
}

# mkdir 与首次写入归属标记之间可能被中断。持锁时只回收同一用户的
# 私有空目录，或仅剩单链接、零字节归属标记的目录。
rb_clear_unstarted() (
    _cu_uid=$(id -u) && rb_readable_dir "$1" &&
        [ "$(stat -c '%u:%a' "$1")" = "$_cu_uid:700" ] &&
        rb_regular_or_absent "$1/$2" || exit 1
    if [ -f "$1/$2" ]; then
        [ "$(stat -c '%u:%h:%s' "$1/$2")" = "$_cu_uid:1:0" ] || exit 1
        for _cu_item in "$1"/* "$1"/.[!.]* "$1"/..?*; do
            [ ! -L "$_cu_item" ] && { [ ! -e "$_cu_item" ] || [ "$_cu_item" = "$1/$2" ]; } || exit 1
        done
        rm "$1/$2" || exit 1
    fi
    rmdir "$1" 2>/dev/null
)

rb_known_config_files() {
    [ ! -L "$1" ] || return 1
    [ -e "$1" ] || return 0
    rb_readable_dir "$1" || return 1
    for _ks_file in "$1"/* "$1"/.[!.]* "$1"/..?*; do
        [ ! -L "$_ks_file" ] || return 1
        [ -e "$_ks_file" ] || continue
        [ -f "$_ks_file" ] && [ -r "$_ks_file" ] || return 1
        [ "${_ks_file##*/}" = manifest.sha256 ] || rb_is_cfg_whitelisted "${_ks_file##*/}" || return 1
    done
}

# v6.2 以前的快照没有归属标记，只有完整版本号、核心文件及已知结构可供核对。
# 新临时快照在复制前先写归属标记，否则中途退出和用户自建的同名目录无法区分。
rb_known_snapshot() {
    rb_readable_dir "$1" || return 1
    for _ks_entry in "$1"/* "$1"/.[!.]* "$1"/..?*; do
        [ ! -L "$_ks_entry" ] || return 1
        [ -e "$_ks_entry" ] || continue
        case "${_ks_entry##*/}" in
            bin|daemon|webroot|data_cfg) rb_readable_dir "$_ks_entry" || return 1 ;;
            module.prop|version|config.version|.hnc-snapshot)
                [ -f "$_ks_entry" ] && [ -r "$_ks_entry" ] || return 1 ;;
            *) return 1 ;;
        esac
    done
    rb_known_config_files "$1/data_cfg" || return 1
    if [ -f "$1/.hnc-snapshot" ]; then
        [ "$(cat "$1/.hnc-snapshot")" = hnc-snapshot-v1 ] || return 1
        [ "${1##*/}" != .prev.tmp ] || return 0
    fi
    [ -f "$1/version" ] && rb_norm_vc "$(cat "$1/version")" && rb_runtime_ok "$1"
}

rb_clear_snapshot() {
    [ ! -L "$1" ] || return 1
    [ -e "$1" ] || return 0
    rb_known_snapshot "$1" && rm -rf "$1"
}

rb_safe_home() {
    case "$1" in /*) ;; *) return 1 ;; esac
    [ "$1" != "/" ] || return 1
    for _rh_path in "$1" "$1/data" "$1/run"; do
        rb_readable_dir "$_rh_path" || return 1
    done
    for _rh_name in runtime_version rollback.observing rollback.restarts rollback.failstreak \
         rollback.lastpid_httpd rollback.lastpid_watchdog rollback.pinned rollback.ack rollback.json rollback.disabled; do
        rb_regular_or_absent "$1/data/$_rh_name" && rb_regular_or_absent "$1/data/$_rh_name.tmp" || return 1
    done
    for _rh_file in "$1/run/httpd.lock" "$1/run/.json_fd" "$1/run/"*.pid; do
        rb_regular_or_absent "$_rh_file" || return 1
    done
    for _rh_dir in "$1/.prev" "$1/.prev.tmp" "$1/.prev.old"; do
        [ ! -L "$_rh_dir" ] && { [ ! -e "$_rh_dir" ] || rb_readable_dir "$_rh_dir"; } || return 1
        rb_regular_or_absent "$_rh_dir/version" || return 1
    done
}

# /proc/<pid>/stat 的进程名可含右括号。去掉最后一个 ") " 后，
# 第 20 项即启动时刻（字段 22），按字符串比较，避免 32 位溢出。
rb_guard_instance() {
    { IFS= read -r _rg_stat < "/proc/$1/stat"; } 2>/dev/null || return 1
    case "$_rg_stat" in "$1 ("*") "*) ;; *) return 1 ;; esac
    set -- ${_rg_stat##*) }
    [ "$#" -ge 20 ] || return 1
    _rg_state=$1
    _rg_start=${20}
    case "$_rg_start" in ''|*[!0-9]*) return 1 ;; esac
    [ "${#_rg_start}" -le 19 ]
}

# 在绑定的目录中核对唯一登记，拒绝链接、陌生文件和混杂的持有者。
rb_guard_owner() {
    _rg_owner=
    for _rg_file in ./* ./.[!.]* ./..?*; do
        [ ! -L "$_rg_file" ] || return 1
        [ -e "$_rg_file" ] || continue
        [ -z "$_rg_owner" ] && [ -f "$_rg_file" ] || return 1
        case "$_rg_file" in ./pid.*) _rg_owner=$_rg_file ;; *) return 1 ;; esac
    done
}

# 传入目录和原身份时只释放自己；仅传路径时只回收已确认退出的实例。
# cd 后的 rm 只作用于已核实的原目录，最后用 rmdir 仲裁并发恢复。
rb_drop_runtime_dir() (
    _rg_path=$1
    _rg_mine=${2:-}
    rb_readable_dir "$_rg_path" && cd -P "$_rg_path" || exit 1
    _rg_id=$(stat -c '%d:%i' .) || exit 1
    rb_guard_owner || exit 1
    if [ -z "$_rg_owner" ]; then
        [ -z "$_rg_mine" ] || exit 1
        _rg_ts=$(stat -c %Y .) && _rg_now=$(date +%s) || exit 1
        case "$_rg_ts:$_rg_now" in :*|*:|*[!0-9:]*) exit 1 ;; esac
        [ $((_rg_now - _rg_ts)) -ge 5 ] || exit 1
    else
        _rg_pid=${_rg_owner#./pid.}
        case "$_rg_pid" in ''|0*|*[!0-9]*) exit 1 ;; esac
        [ "${#_rg_pid}" -le 10 ] && [ "$_rg_pid" -le 2147483647 ] || exit 1
        _rg_file_id=$(stat -c '%d:%i:%h:%s' "$_rg_owner") || exit 1
        _rg_len=${_rg_file_id##*:}
        case "$_rg_file_id" in *:1:"$_rg_len") ;; *) exit 1 ;; esac
        _rg_record=
        if [ "$_rg_len" -gt 0 ]; then
            # 与 Go 同样只接受最多 19 位十进制时钟节拍和一个换行。
            [ "$_rg_len" -le 20 ] && IFS= read -r _rg_record < "$_rg_owner" || exit 1
            case "$_rg_record" in ''|0?*|*[!0-9]*) exit 1 ;; esac
            [ $((${#_rg_record}+1)) -eq "$_rg_len" ] || exit 1
        fi
        if [ -n "$_rg_mine" ]; then
            [ "$_rg_mine" = "$_rg_id" ] && [ "$_rg_pid" = "$$" ] &&
                [ "$_rg_record" = "$3" ] || exit 1
        elif [ -d "/proc/$_rg_pid" ]; then
            rb_guard_instance "$_rg_pid" || exit 1
            case "$_rg_state" in
                Z|X|x) ;;
                *) [ -n "$_rg_record" ] && [ "$_rg_record" != "$_rg_start" ] || exit 1 ;;
            esac
        else
            [ -r "/proc/$$/stat" ] || exit 1
        fi
        [ "$(stat -c '%d:%i' "$_rg_path")" = "$_rg_id" ] &&
            [ "$(stat -c '%d:%i:%h:%s' "$_rg_owner")" = "$_rg_file_id" ] &&
            rm "$_rg_owner" || exit 1
    fi
    [ "$(stat -c '%d:%i' "$_rg_path")" = "$_rg_id" ] && rmdir "$_rg_path"
)

# 与 Go 启动入口双向核验。首次使用 flock 前先确认目录锁已释放，
# 一旦 .fd 存在就不能因工具暂缺退回目录锁。8 号描述符供离线助手继承。
rb_take_runtime_lock() {
    _guard="$1/run/.rollback-guard"
    rb_regular_or_absent "$_guard.fd" && [ ! -L "$_guard" ] || return 1
    if [ -e "$_guard" ]; then rb_drop_runtime_dir "$_guard" || return 1; fi
    if command -v flock >/dev/null 2>&1; then
        exec 8>>"$_guard.fd"
        if flock -n -x 8 8>&8 && [ ! -e "$_guard" ] && [ ! -L "$_guard" ] &&
            [ ! -L "$_guard.fd" ] && [ -f "$_guard.fd" ] &&
            _rg_fd=$(stat -Lc '%d:%i:%h' "/proc/$$/fd/8") &&
            [ "$_rg_fd" = "$(stat -c '%d:%i' "$_guard.fd"):1" ]; then
            return 0
        fi
        exec 8>&-
        return 1
    fi
    [ ! -e "$_guard.fd" ] && rb_guard_instance "$$" && mkdir "$_guard" 2>/dev/null || return 1
    _guard_start=$_rg_start
    _guard_id=$(stat -c '%d:%i' "$_guard") || return 1
    (set -C; printf '%s\n' "$_guard_start" > "$_guard/pid.$$") 2>/dev/null || return 1
    trap 'rb_drop_runtime_dir "$_guard" "$_guard_id" "$_guard_start" 2>/dev/null || true' EXIT
    [ ! -e "$_guard.fd" ] && [ ! -L "$_guard.fd" ] && rb_readable_dir "$_guard" &&
        (cd -P "$_guard" && [ "$(stat -c '%d:%i' .)" = "$_guard_id" ] &&
            rb_guard_owner && [ "$_rg_owner" = "./pid.$$" ])
}

# 拒绝跨文件系统的复制退路和把目录嵌进另一个同名目录。即使工具返回
# 成功，也要同时核实源已消失、目标仍是刚才检查过的 inode。
rb_move() {
    [ ! -L "$1" ] && [ ! -L "$2" ] && rb_readable_dir "${2%/*}" || return 1
    if [ -d "$1" ]; then
        [ ! -e "$2" ] || return 1
    else
        [ -f "$1" ] && rb_regular_or_absent "$2" || return 1
    fi
    _rm_id=$(stat -c '%d:%i' "$1") || return 1
    [ "${_rm_id%%:*}" = "$(stat -c '%d' "${2%/*}")" ] || return 1
    mv -f "$1" "$2" || rb_log "rollback: rename reported failure, checking destination"
    [ ! -e "$1" ] && [ ! -L "$1" ] && [ ! -L "$2" ] && [ "$(stat -c '%d:%i' "$2")" = "$_rm_id" ]
}

# 配置恢复前允许撤销运行树替换。写入 restoring 后可能已执行了配置提交，
# 此时必须完成同一轮恢复并补发版本及钉住标记，不能再单独撤销运行树。
rb_config_format() {
    if [ -f "$1/.prev/config.version" ] || [ -f "$1/.prev/data_cfg/manifest.sha256" ]; then
        _rb_format=native
    elif [ -d "$1/.prev/data_cfg" ]; then
        _rb_format=legacy
    else
        _rb_format=absent
    fi
}

rb_commit_config() {
    printf '%s %s %s\n' "$2" "$3" "$4" > "$1/commit.tmp" &&
        rb_move "$1/commit.tmp" "$1/committed"
}

# 原版覆盖安装会同时清掉 pin 和公开回执。成功恢复配置后，用硬链接
# 记住当时的快照代次。拷贝的标记、同版新快照和符号链接都不能作证。
rb_restore_proof() (
    _proof="$1/data/rollback.restored"
    _marker="$1/.prev/.hnc-snapshot"
    # 原生助手才能校验并刷新脱敏快照，不用旧版裸拷贝的成功记录触发刷新。
    [ ! -L "$_proof" ] && [ ! -L "$_marker" ] && [ -f "$_marker" ] &&
        [ -f "$1/.prev/config.version" ] && [ "$(cat "$1/.prev/config.version")" = 1 ] &&
        [ -s "$1/.prev/data_cfg/manifest.sha256" ] || return 1
    if [ "$2" = save ] && [ ! -e "$_proof" ]; then
        ln "$_marker" "$_proof" 2>/dev/null || return 1
    fi
    [ -f "$_proof" ] && [ "$_proof" -ef "$_marker" ] 2>/dev/null
)

rb_forget_restore_proof() {
    if [ -f "$1/data/rollback.restored" ] && [ ! -L "$1/data/rollback.restored" ] &&
        [ -f "$1/.prev/.hnc-snapshot" ] && [ ! -L "$1/.prev/.hnc-snapshot" ] &&
        cmp -s "$1/data/rollback.restored" "$1/.prev/.hnc-snapshot"; then
        rm -f "$1/data/rollback.restored" || rb_log "rollback: could not retire restore proof"
    fi
}

rb_publish_runtime() {
    _rp_stage="$1/.rollback-runtime"
    printf '%s\n' "$2" > "$_rp_stage/pinned" &&
        printf '%s\n' "$3" > "$_rp_stage/version" &&
        rb_move "$_rp_stage/pinned" "$1/data/rollback.pinned" &&
        rb_move "$_rp_stage/version" "$1/data/runtime_version" || return 1
    rb_write_record "$1/data" "$2" "$3" "$4" "$(date +%s)" rolled_back || return 1
    rb_observe_cleanup "$1/data" || return 1
    case "$4" in
        *" config_restore=restored")
            rb_restore_proof "$1" save || rb_log "rollback: cannot bind restore proof, relying on public receipt" ;;
    esac
    # 热回退不会重置内核。旧版本无法识别带动作编号的凭据，不能删行
    # 伪造旧格式，也不能在这里越过 tc 锁清理尚在使用的上行过滤。
    for _rp_proof in "$1/run"/tc_police_*; do
        [ -f "$_rp_proof" ] && [ ! -L "$_rp_proof" ] || continue
        rb_log "rollback: uplink police state retained. If the old build cannot verify it, reboot before editing limits."
        break
    done
    # 保留完整恢复记录，直到钉住、版本、记录及观察窗均处理完。换名后清理被
    # 中断时最多留下本轮私有目录，不会让下次启动误判为未提交的运行树。
    _rp_done="$1/.rollback-complete-$$"
    [ ! -L "$_rp_done" ] && [ ! -e "$_rp_done" ] && rb_move "$_rp_stage" "$_rp_done" || return 1
    rm -rf "$_rp_done" || rb_log "rollback: old runtime cleanup failed"
}

rb_resume_config() {
    _rr_commit="$_rr_stage/committed"
    if [ ! -f "$_rr_commit" ] && [ -f "$_rr_stage/commit.tmp" ]; then
        _rr_commit="$_rr_stage/commit.tmp"
    fi
    if [ -f "$_rr_commit" ] && read -r _rr_bad _rr_good _rr_config < "$_rr_commit"; then
        case "$_rr_config" in restored|skipped|absent) ;; *) return 1 ;; esac
    else
        # commit.tmp 可能在写入中途被截断。只有完成运行树替换后原子落下的
        # restoring 能证明这是可重放的阶段。已发布的 committed 损坏则保留现场。
        [ ! -e "$_rr_stage/committed" ] && [ -f "$_rr_stage/restoring" ] &&
            read -r _rr_bad _rr_good _rr_format < "$_rr_stage/restoring" || return 1
        _rr_config=""
    fi
    rb_norm_vc "$_rr_bad" && rb_norm_vc "$_rr_good" && rb_runtime_ok "$_rr_home" &&
        rb_known_snapshot "$_rr_home/.prev" && [ "$(cat "$_rr_home/.prev/version")" = "$_rr_good" ] || return 1
    rb_check_release "$_rr_home" "$_rr_good" "$_rr_home/.prev" || return 1
    _rr_version=$(cat "$_rr_home/data/runtime_version") || return 1
    if [ "$_rr_version" != "$_rr_bad" ]; then
        [ "$_rr_version" = "$_rr_good" ] && [ -f "$_rr_stage/committed" ] &&
            [ "$(cat "$_rr_home/data/rollback.pinned")" = "$_rr_bad" ] || return 1
    fi
    for _rr_part in bin/hnc_watchdog daemon/hnc_httpd/hnc_httpd webroot/index.html module.prop; do
        [ -e "$_rr_home/.prev/$_rr_part" ] || continue
        cmp -s "$_rr_home/.prev/$_rr_part" "$_rr_home/$_rr_part" || return 1
    done
    if [ ! -f "$_rr_stage/committed" ]; then
        [ "$(cat "$_rr_stage/pinned")" = "$_rr_bad" ] &&
            [ "$(cat "$_rr_stage/version")" = "$_rr_good" ] || return 1
    fi
    if [ -z "$_rr_config" ]; then
        rb_config_format "$_rr_home"
        [ "$_rr_format" = "$_rb_format" ] || return 1
        # 原生 helper 要重新取得同一实例锁，且会先恢复自己的配置日志。
        # 外层升级锁始终持有，配置完成后重新排除有其他进程接管运行目录。
        exec 7>&-
        rb_restore_cfg_snapshot "$_rr_home" "$_rr_stage/old" || return $?
        rb_check_instance "$_rr_home" || return 75
        [ "$_rb_config_state" != skipped ] || return 1
        _rr_config=$_rb_config_state
        rb_commit_config "$_rr_stage" "$_rr_bad" "$_rr_good" "$_rr_config" || return 1
    elif [ "$_rr_commit" = "$_rr_stage/commit.tmp" ]; then
        rb_move "$_rr_commit" "$_rr_stage/committed" || return 1
    fi
    rb_publish_runtime "$_rr_home" "$_rr_bad" "$_rr_good" "interrupted config_restore=$_rr_config"
}

# 对不明目录、未知文件、链接和第三方改动保留现场。
rb_resume_runtime() (
    _rr_home="$1"; _rr_stage="$1/.rollback-runtime"
    [ ! -L "$_rr_stage" ] || return 1
    [ -e "$_rr_stage" ] || return 0
    rb_check_instance "$1" || return 75
    if [ ! -s "$_rr_stage/owner" ]; then
        rb_clear_unstarted "$_rr_stage" owner
        return $?
    fi
    rb_readable_dir "$_rr_stage" && [ ! -L "$_rr_stage/owner" ] && [ -f "$_rr_stage/owner" ] &&
        [ "$(cat "$_rr_stage/owner")" = hnc-v1 ] || return 1
    for _rr_p in "$_rr_stage/"* "$_rr_stage"/.[!.]* "$_rr_stage"/..?*; do
        [ ! -L "$_rr_p" ] || return 1
        [ -e "$_rr_p" ] || continue
        case "${_rr_p##*/}" in
            old|new) rb_readable_dir "$_rr_p" || return 1 ;;
            owner|version|pinned|committed|commit.tmp|restoring|restoring.tmp|legacy|legacy.tmp|\
            missing.bin|missing.daemon|missing.webroot|missing.module.prop)
                [ -f "$_rr_p" ] && [ -r "$_rr_p" ] || return 1 ;;
            *) return 1 ;;
        esac
    done
    for _rr_p in "$_rr_stage"/old/* "$_rr_stage"/new/* "$_rr_stage"/old/.[!.]* \
        "$_rr_stage"/new/.[!.]* "$_rr_stage"/old/..?* "$_rr_stage"/new/..?*; do
        [ ! -L "$_rr_p" ] || return 1
        [ -e "$_rr_p" ] || continue
        case "${_rr_p##*/}" in
            bin|daemon|webroot) rb_readable_dir "$_rr_p" || return 1 ;;
            module.prop) [ -f "$_rr_p" ] || return 1 ;;
            *) return 1 ;;
        esac
    done
    if [ -f "$_rr_stage/committed" ] || [ -f "$_rr_stage/restoring" ] || [ -f "$_rr_stage/commit.tmp" ]; then
        rb_resume_config || return $?
        rb_log "rollback: completed interrupted configuration and runtime switch"
        return 9
    else
        for _rr_sub in module.prop webroot daemon bin; do
            _rr_saved="$_rr_stage/old/$_rr_sub"
            _rr_live="$_rr_home/$_rr_sub"
            _rr_new="$_rr_stage/new/$_rr_sub"
            [ ! -L "$_rr_saved" ] && [ ! -L "$_rr_live" ] && [ ! -L "$_rr_new" ] || return 1
            if [ ! -e "$_rr_saved" ]; then
                [ -f "$_rr_stage/missing.$_rr_sub" ] && [ ! -e "$_rr_new" ] || continue
            fi
            if [ -e "$_rr_live" ]; then
                case "$_rr_sub" in
                    bin) _rr_file=bin/hnc_watchdog ;;
                    webroot) _rr_file=webroot/index.html ;;
                    daemon) _rr_file=daemon/hnc_httpd/hnc_httpd ;;
                    module.prop) _rr_file=module.prop ;;
                esac
                rb_known_snapshot "$1/.prev" && [ -f "$1/$_rr_file" ] && [ ! -L "$1/$_rr_file" ] &&
                    cmp -s "$1/$_rr_file" "$1/.prev/$_rr_file" || return 1
                [ ! -e "$_rr_new" ] && rb_move "$_rr_live" "$_rr_new" || return 1
            fi
            if [ -e "$_rr_saved" ]; then rb_move "$_rr_saved" "$_rr_live" || return 1; fi
        done
    fi
    rb_log "rollback: recovered interrupted runtime switch"
    rm -rf "$_rr_stage"
)

rb_runtime_ok() {
    for _rt_dir in "$1/bin" "$1/daemon" "$1/daemon/hnc_httpd" "$1/webroot"; do
        [ -d "$_rt_dir" ] && [ ! -L "$_rt_dir" ] || return 1
    done
    for _rt_f in "$1/bin/hnc_watchdog" "$1/daemon/hnc_httpd/hnc_httpd" "$1/webroot/index.html"; do
        [ -f "$_rt_f" ] && [ -s "$_rt_f" ] && [ ! -L "$_rt_f" ] || return 1
    done
    rb_regular_or_absent "$1/module.prop" || return 1
    _rt_special=$(find "$1/bin" "$1/daemon" "$1/webroot" ! -type d ! -type f -print 2>/dev/null) || return 1
    [ -n "$_rt_special" ] || return 0
    [ -s "$1/bin/.hnc_mc" ] && [ -f "$1/bin/.hnc_mc" ] && [ ! -L "$1/bin/.hnc_mc" ] || return 1
    while IFS= read -r _rt_link; do
        [ "${_rt_link%/*}" = "$1/bin" ] && [ -L "$_rt_link" ] && [ "$(readlink "$_rt_link")" = .hnc_mc ] || return 1
        case "${_rt_link##*/}" in
            sh|sleep|head|tail|cat|printf|date|grep|sed|cut|tr|wc|awk|rm|mkdir|mv|touch|dirname|basename|stat|readlink|sort|uniq|find|ln|chmod|chown|id|seq|pidof|ps|xargs|nohup|cp|cmp|ls|rmdir|pkill|usleep|od|timeout|base64|strings|paste) ;;
            *) return 1 ;;
        esac
    done <<EOF
$_rt_special
EOF
}

rb_run_helper() {
    # 运行树互斥只由外层脚本持有。BusyBox timeout 会在助手退出后短暂
    # 保留监控子进程，继承 fd 8 会让紧接着的运行树同步误判锁忙。
    # 助手自行获取 httpd.lock 和配置锁，无需继承外层的描述符。
    if command -v timeout >/dev/null 2>&1; then
        timeout 15 "$@" 8>&- >> "$HNC_RB_LOG" 2>&1
    else
        "$@" 8>&- >> "$HNC_RB_LOG" 2>&1
    fi
}

# 优先用本版 httpd，损坏/不支持时再试备用版本。校验失败或锁忙不能改走裸拷贝。
# 127 仅表示两个版本均不能执行命令。
rb_native_config() {
    _rn_mode="$1"; _rn_home="$2"; shift 2
    for _rn_root in "$@"; do
        _rn_bin="$_rn_root/daemon/hnc_httpd/hnc_httpd"
        [ ! -L "$_rn_root" ] && [ ! -L "$_rn_root/daemon" ] && [ ! -L "$_rn_root/daemon/hnc_httpd" ] && [ ! -L "$_rn_bin" ] || return 1
        [ -f "$_rn_bin" ] && [ -x "$_rn_bin" ] || continue
        rb_run_helper "$_rn_bin" -hnc-dir "$_rn_home" -rollback-config="$_rn_mode"
        _rn_rc=$?
        case "$_rn_rc" in
            0) return 0 ;;
            2|126|127|132|134|139) ;; # 旧版 flag、无法执行、异常退出
            *) rb_log "rollback: $_rn_mode helper failed rc=$_rn_rc"; return "$_rn_rc" ;;
        esac
    done
    return 127
}

# 在生成新快照、保留黄金底包和从旧版初始化之前检查，避免热升级覆盖活跃实例。
# 调用者限定在子 shell 内持锁，原生命令会再次用同一把实例锁保护实际配置事务。
rb_check_instance() {
    if command -v flock >/dev/null 2>&1; then
        exec 7>>"$1/run/httpd.lock"
        flock -n -x 7 7>&7 || return 75
    elif [ -s "$1/run/httpd.pid" ]; then
        _instance_pid=$(tr -d ' \r\n' < "$1/run/httpd.pid")
        case "$_instance_pid" in ''|0*|*[!0-9]*) return 75 ;; esac
        [ ! -d "/proc/$_instance_pid" ] || return 75
    fi
}

# 旧版恢复可能在多个文件间中断。只回收本次事务记录过的锁和同名私有
# 暂存目录，其他写者的锁即使暂时没有 PID 也不能据此判定为自己的锁。
rb_recover_legacy() (
    read -r _lg_pid _lg_id _lg_stage_id < "$1/.rollback-runtime/legacy" || return 1
    case "$_lg_pid" in ''|0*|*[!0-9]*) return 1 ;; esac
    [ ! -d "/proc/$_lg_pid" ] || return 75
    _lg_stage="$1/data/.rollback-$_lg_pid"
    [ ! -L "$_lg_stage" ] || return 1
    if [ -e "$_lg_stage" ]; then
        rb_readable_dir "$_lg_stage" && [ -n "$_lg_stage_id" ] &&
            [ "$(stat -c '%d:%i' "$_lg_stage")" = "$_lg_stage_id" ] || return 1
        for _lg_sub in "$_lg_stage"/* "$_lg_stage"/.[!.]* "$_lg_stage"/..?*; do
            [ ! -L "$_lg_sub" ] || return 1
            [ -e "$_lg_sub" ] || continue
            case "${_lg_sub##*/}" in old|new) rb_known_config_files "$_lg_sub" || return 1 ;; *) return 1 ;; esac
        done
    fi
    if [ -e "$_rl_dir" ] || [ -L "$_rl_dir" ]; then
        rb_readable_dir "$_rl_dir" && mkdir "$_rl_dir.reclaim" 2>/dev/null || return 75
        trap 'rmdir "$_rl_dir.reclaim" 2>/dev/null || true' EXIT
        [ -n "$_lg_id" ] && [ "$(stat -c '%d:%i' "$_rl_dir")" = "$_lg_id" ] &&
            [ ! -L "$_rl_dir/pid" ] && [ -f "$_rl_dir/pid" ] &&
            [ "$(cat "$_rl_dir/pid")" = "$_lg_pid" ] && [ ! -d "/proc/$_lg_pid" ] || return 75
        for _lg_p in "$_rl_dir"/* "$_rl_dir"/.[!.]* "$_rl_dir"/..?*; do
            [ ! -L "$_lg_p" ] && { [ ! -e "$_lg_p" ] || [ "$_lg_p" = "$_rl_dir/pid" ]; } || return 75
        done
        [ "$(stat -c '%d:%i' "$_rl_dir")" = "$_lg_id" ] && rm -f "$_rl_dir/pid" && rmdir "$_rl_dir" || return 75
    fi
    if [ -d "$_lg_stage" ]; then
        [ "$(stat -c '%d:%i' "$_lg_stage")" = "$_lg_stage_id" ] && rm -rf "$_lg_stage" || return 1
    fi
    rm -f "$1/.rollback-runtime/legacy"
)

# 旧版本没有离线命令。沿用 httpd 和 hnc_json 的实例锁、文件锁、目录锁顺序。
rb_legacy_lock() {
    [ ! -e "$1/data/.hnc-restore-v1" ] && [ ! -L "$1/data/.hnc-restore-v1" ] || return 1
    rb_check_instance "$1" || return 75
    _rl_dir="$1/run/json.lock"
    if command -v flock >/dev/null 2>&1; then
        exec 9>>"$1/run/.json_fd"
        flock -n -x 9 9>&9 || return 75
    fi
    if [ "${2:-}" = restore ] && [ -f "$1/.rollback-runtime/legacy" ]; then
        rb_recover_legacy "$1" || return $?
    fi
    mkdir "$_rl_dir" || return 75
    _rl_id=$(stat -c '%d:%i' "$_rl_dir") || { rmdir "$_rl_dir"; return 1; }
    printf '%s\n' "$$" > "$_rl_dir/pid" || { rmdir "$_rl_dir"; return 1; }
    trap 'if [ ! -L "$_rl_dir" ] && [ "$(stat -c "%d:%i" "$_rl_dir" 2>/dev/null)" = "$_rl_id" ] &&
             [ ! -L "$_rl_dir/pid" ] && [ -f "$_rl_dir/pid" ] && [ "$(cat "$_rl_dir/pid" 2>/dev/null)" = "$$" ]; then
              rm -f "$_rl_dir/pid"; rmdir "$_rl_dir"
          fi' EXIT
}

rb_copy_config() {
    [ -f "$1" ] && [ ! -L "$1" ] && [ ! -e "$2" ] && [ ! -L "$2" ] &&
        cp "$1" "$2" && chmod 600 "$2" && cmp -s "$1" "$2"
}

rb_pack_cfg_snapshot() (
    umask 077
    _pc_home="$1"; _pc_dir="$1/.prev.tmp/data_cfg"
    rb_native_config snapshot "$1" "$2" "$1"
    _pc_rc=$?
    case "$_pc_rc" in
        0) [ -s "$_pc_dir/manifest.sha256" ] && { [ -s "$_pc_dir/rules.json" ] || [ ! -e "$1/data/rules.json" ]; } &&
                printf '1\n' > "$1/.prev.tmp/config.version"; return $? ;;
        # 刷新已有回退快照时，禁止把不可读或未脱敏的当前配置当作新基准。
        127) [ "${3:-}" != refresh ] || return 74 ;;
        *) return "$_pc_rc" ;;
    esac
    rb_log "snapshot: helper unavailable, using legacy configuration snapshot"
    rb_legacy_lock "$_pc_home" || return $?
    mkdir "$_pc_dir" || return 1
    for _pc_src in "$1/data/"*.json; do
        _pc_name=${_pc_src##*/}
        rb_is_cfg_whitelisted "$_pc_name" || continue
        rb_copy_config "$_pc_src" "$_pc_dir/$_pc_name" || return 1
    done
    return 0
)

rb_restore_legacy() (
    umask 077
    _lc_src="$1/.prev/data_cfg"; _lc_data="$1/data"
    [ -d "$_lc_src" ] || return 0
    rb_legacy_lock "$1" restore || return $?
    _lc_stage="$_lc_data/.rollback-$$"
    [ ! -e "$_lc_stage" ] && [ ! -L "$_lc_stage" ] || return 1
    mkdir "$_lc_stage" || return 1
    if ! _lc_id=$(stat -c '%d:%i' "$_lc_stage") ||
       ! printf '%s %s %s\n' "$$" "$_rl_id" "$_lc_id" > "$1/.rollback-runtime/legacy.tmp" ||
       ! rb_move "$1/.rollback-runtime/legacy.tmp" "$1/.rollback-runtime/legacy"; then
        rmdir "$_lc_stage"
        return 1
    fi
    mkdir "$_lc_stage/new" "$_lc_stage/old" || { rm -rf "$_lc_stage"; return 1; }
    _lc_files=""
    for _lc_path in "$_lc_src/"*.json; do
        _lc_name=${_lc_path##*/}
        rb_is_cfg_whitelisted "$_lc_name" || continue
        _lc_target="$_lc_data/$_lc_name"
        rb_regular_or_absent "$_lc_target" && rb_copy_config "$_lc_path" "$_lc_stage/new/$_lc_name" || {
            rm -rf "$_lc_stage"; return 1
        }
        if [ -f "$_lc_target" ]; then
            cp -p "$_lc_target" "$_lc_stage/old/$_lc_name" && cmp -s "$_lc_target" "$_lc_stage/old/$_lc_name" || {
                rm -rf "$_lc_stage"; return 1
            }
        fi
        _lc_files="$_lc_files $_lc_name"
    done
    _lc_done=""
    for _lc_name in $_lc_files; do
        if ! rb_move "$_lc_stage/new/$_lc_name" "$_lc_data/$_lc_name"; then
            for _lc_done_name in $_lc_done; do
                if [ -f "$_lc_stage/old/$_lc_done_name" ]; then
                    rb_move "$_lc_stage/old/$_lc_done_name" "$_lc_data/$_lc_done_name" || return 74
                else
                    rm -f "$_lc_data/$_lc_done_name" || return 74
                fi
            done
            rm -rf "$_lc_stage"
            return 1
        fi
        _lc_done="$_lc_name $_lc_done"
    done
    rm -rf "$_lc_stage" || return 74
    return 0
)

rb_restore_cfg_snapshot() {
    _rc_home="$1"; _rc_dir="$1/.prev/data_cfg"
    _rb_config_state=restored
    [ ! -L "$_rc_dir" ] && { [ ! -e "$_rc_dir" ] || [ -d "$_rc_dir" ]; } || return 1
    rb_regular_or_absent "$1/.prev/config.version" && rb_regular_or_absent "$_rc_dir/manifest.sha256" || return 1
    if [ -f "$1/.prev/config.version" ] || [ -f "$_rc_dir/manifest.sha256" ]; then
        [ "$(cat "$1/.prev/config.version")" = 1 ] && [ -s "$_rc_dir/manifest.sha256" ] || return 1
        rb_native_config restore "$1" "$2" "$1"
        _rc_status=$?
        case "$_rc_status" in
            0) return 0 ;;
            127)
                # 新快照已脱敏，不能裸拷覆盖口令或丢掉本机用量。仍可切回可运行的旧版。
                [ ! -e "$1/data/.hnc-restore-v1" ] && [ ! -L "$1/data/.hnc-restore-v1" ] || return 1
                ( rb_legacy_lock "$1" ) || return 1
                _rb_config_state=skipped
                rb_log "rollback: both helpers unavailable, keeping live configuration"
                return 0 ;;
            *) return "$_rc_status" ;;
        esac
    fi
    [ -d "$_rc_dir" ] || _rb_config_state=absent
    rb_restore_legacy "$_rc_home"
}

RB_SELF_DIR=${0%/*}

rb_load_proc() {
    _rlp_hnc="$1"
    for _rlp_f in "$_rlp_hnc/bin/hnc_proc.sh" "$RB_SELF_DIR/hnc_proc.sh"; do
        if [ -f "$_rlp_f" ] && [ ! -L "$_rlp_f" ] && [ ! -L "${_rlp_f%/*}" ]; then
            . "$_rlp_f"
            return 0
        fi
    done
    return 1
}

rb_uptime_sec() {
    if [ -n "${HNC_RB_UPTIME_OVERRIDE:-}" ]; then
        _rbu="${HNC_RB_UPTIME_OVERRIDE%%.*}"
    else
        _rbuf="${HNC_RB_UPTIME_FILE:-/proc/uptime}"
        [ -r "$_rbuf" ] || return 1
        read -r _rbu _rb_rest < "$_rbuf" 2>/dev/null || return 1
        _rbu="${_rbu%%.*}"
    fi
    case "$_rbu" in ''|*[!0-9]*) return 1 ;; esac
    printf '%s' "$_rbu"
    return 0
}

rb_boot_id() {
    if [ -n "${HNC_RB_BOOT_ID_OVERRIDE:-}" ]; then
        _rbb=$(printf '%s' "$HNC_RB_BOOT_ID_OVERRIDE" | tr -d ' \t\r\n')
    else
        _rbbf="${HNC_RB_BOOT_ID_FILE:-/proc/sys/kernel/random/boot_id}"
        [ -r "$_rbbf" ] || return 1
        _rbb=$(tr -d ' \t\r\n' < "$_rbbf" 2>/dev/null)
    fi
    [ -n "$_rbb" ] || return 1
    printf '%s' "$_rbb"
    return 0
}

rb_write_observing() {
    _wo_d="$1"
    _wo_ep="${HNC_RB_NOW_OVERRIDE:-$(date +%s 2>/dev/null || echo 0)}"
    case "$_wo_ep" in ''|*[!0-9]*) _wo_ep=0 ;; esac
    _wo_up=$(rb_uptime_sec 2>/dev/null || true)
    _wo_bid=$(rb_boot_id 2>/dev/null || true)
    # 首字段带目标版本。发布撤回后，旧哨兵只接受纯数字开头的记录，
    # 会跳过尚未发布的版本。独立 snapshot 仍写旧格式。
    if [ "${HNC_RB_DEFER_VERSION:-}" = 1 ]; then _wo_ep="target=$2 $_wo_ep"; fi
    if [ -n "$_wo_up" ] && [ -n "$_wo_bid" ]; then
        printf '%s %s %s\n' "$_wo_ep" "$_wo_up" "$_wo_bid" > "$_wo_d/rollback.observing.tmp" || return 1
    else
        printf '%s\n' "$_wo_ep" > "$_wo_d/rollback.observing.tmp" || return 1
    fi
    rb_move "$_wo_d/rollback.observing.tmp" "$_wo_d/rollback.observing"
}

# 回退后的运行助手可能仍接受新版拒绝的损坏规则。按当前模块清单核对解码器。
rb_recovery_helper_matches() (
    _manifest="$1/bin/hnc_runtime.manifest"
    _lib="$1/bin/hnc_manifest.sh"
    rb_readable_dir "$1" && rb_readable_dir "$1/bin" &&
        rb_regular_or_absent "$_manifest" && rb_regular_or_absent "$_lib" || exit 1
    if [ ! -f "$_manifest" ]; then
        [ ! -e "$_lib" ] && [ ! -e "$1/bin/hnc_pkg_abi" ]
        exit $?
    fi
    [ -f "$_lib" ] && . "$_lib" &&
        _expected=$(awk '$3 == "daemon/hnc_httpd/hnc_httpd" { print $2 }' "$_manifest") &&
        _actual=$(hnc_manifest_sha256 < "$2") &&
        [ -n "$_expected" ] && [ "${_actual%% *}" = "$_expected" ]
)

# ── 快照 ─────────────────────────────────────────────────────────────
# 返回: 0 = 正常(继续 sync); 3 = pinned 且模块版本没变(跳过 sync);
#       74 = 恢复或版本发布未完成；75 = 正在使用，保留现场并延后迁移。
# 启动前先处理被中断的配置事务。缺少规则但有历史快照时，同样必须先
# 由原生助手在单实例锁与配置锁下恢复，不能等到迁移脚本创建空文件。
rb_recover_pending() {
    _br_mod="$1"; _br_home="$2"; _br_dir="$2/data/.hnc-restore-v1"
    _br_rules="$2/data/rules.json"; _br_bak="$2/data/.json_backups"; _br_missing=0
    rb_readable_dir "$2" && rb_readable_dir "$2/data" && rb_regular_or_absent "$_br_rules" || return 74
    if [ ! -e "$_br_rules" ] && { [ -e "$_br_bak" ] || [ -L "$_br_bak" ]; }; then
        rb_readable_dir "$_br_bak" || return 74
        for _br_file in "$_br_bak"/rules.json.*.bak; do
            [ -e "$_br_file" ] || [ -L "$_br_file" ] || continue
            _br_missing=1
            break
        done
    fi
    if [ -e "$_br_dir" ] || [ -L "$_br_dir" ]; then
        rb_readable_dir "$_br_dir" || { rb_log "recovery: unsafe transaction path"; return 74; }
    elif [ "$_br_missing" = 0 ]; then
        return 0
    fi
    for _br_root in "$_br_mod" "${3:-$_br_home}"; do
        _br_bin="$_br_root/daemon/hnc_httpd/hnc_httpd"
        [ ! -L "$_br_root" ] && [ ! -L "$_br_root/daemon" ] && [ ! -L "$_br_root/daemon/hnc_httpd" ] || continue
        [ -f "$_br_bin" ] && [ -x "$_br_bin" ] && [ ! -L "$_br_bin" ] || continue
        rb_recovery_helper_matches "$_br_mod" "$_br_bin" || continue
        rb_run_helper "$_br_bin" -hnc-dir "$_br_home" -recover-backup
        _br_rc=$?
        if [ "$_br_rc" = 0 ] && [ ! -e "$_br_dir" ] && [ ! -L "$_br_dir" ] &&
            rb_regular_or_absent "$_br_rules" && { [ "$_br_missing" = 0 ] || [ -s "$_br_rules" ]; }; then
            rb_log "recovery: previous configuration transaction resolved"
            return 0
        fi
        case "$_br_rc" in
            75) rb_log "recovery: instance busy, defer startup"; return 75 ;;
            2|126|127) [ "$_br_missing" = 0 ] || [ ! -e "$_br_rules" ] || break ;;
            *) break ;;
        esac
    done
    rb_log "recovery: transaction unresolved, preserving files and stopping initialization"
    return 1
}

# 正式版底包继续跨预发布版本保留。直接安装 RC 的设备可能只有一份 RC
# 快照，退回后再次升级时，不能用混合运行树覆盖这份唯一的回退副本。
# 只保护 HNC 创建、与当前同代的 RC。运行版本不同的 RC 仍按原规则轮换。
rb_keep_snapshot() (
    rb_runtime_ok "$_prev" || return 1
    if rb_is_stable_vc "$_prev_ver"; then
        [ -f "$_d/rollback.observing" ] || rb_is_prerelease_vc "$_old" ||
            { [ -n "$_prev_norm" ] && [ "$_old_norm" = "$_prev_norm" ]; }
        return $?
    fi
    rb_is_prerelease_vc "$_prev_ver" && [ "$_old_norm" = "$_prev_norm" ] &&
        [ -f "$_prev/.hnc-snapshot" ] && [ "$(cat "$_prev/.hnc-snapshot")" = hnc-snapshot-v1 ] &&
        [ "$(rb_mod_vc "$_prev")" = "$_prev_ver" ]
)

# 只有识别已完成的回退时，允许管理器切换官方订阅。复制和发布仍逐字节核对。
rb_same_release_prop() (
    cmp -s "$1/module.prop" "$2/module.prop" && exit 0
    [ "${3:-}" = restored ] && [ -f "$1/bin/hnc_pkg_abi" ] &&
        [ "$(cat "$1/bin/hnc_pkg_abi")" = arm64-v8a ] && cmp -s "$1/bin/hnc_pkg_abi" "$2/bin/hnc_pkg_abi" &&
        [ -f "$RB_SELF_DIR/hnc_update_channel.sh" ] && [ ! -L "$RB_SELF_DIR/hnc_update_channel.sh" ] &&
        . "$RB_SELF_DIR/hnc_update_channel.sh" || exit 1
    _before=$(_hnc_channel_read "$1/module.prop") && _after=$(_hnc_channel_read "$2/module.prop") || exit 1
    case "$_before:$_after" in
        stable:dev) _url=$_UC_DEV ;;
        dev:stable) _url=$_UC_STABLE ;;
        *) exit 1 ;;
    esac
    _cr=$(printf '\r')
    sed "s|^updateJson=[^$_cr]*|updateJson=$_url|" "$1/module.prop" | cmp -s - "$2/module.prop"
)

# 只有明确完成回退之后才能更新该底包的用户配置。单凭版本号相同
# 不能区分回退、普通重启和上次同步中断。核对上次回执、钉住版本及核心
# 文件。仅恢复过配置才刷新。旧版正常回执没有配置结果，需有原配置目录
# 才能排除缺少快照的情况。旧版跳过恢复时已明确写入 skipped。
rb_confirmed_rollback() (
    [ "$_old_norm" = "$_prev_norm" ] && [ -n "$_new_norm" ] && [ "$_new_norm" != "$_old_norm" ] &&
        [ ! -e "$_d/rollback.observing" ] && [ -d "$_prev/data_cfg" ] && [ ! -L "$_prev/data_cfg" ] || return 1
    # 不绕过残缺或冲突的公开回执。原版已解钉时还须核对整版必需文件和架构。
    if [ ! -e "$_d/rollback.pinned" ] && [ ! -e "$_d/rollback.json" ]; then
        [ ! -e "$_d/rollback.ack" ] && rb_restore_proof "$_hnc" check || return 1
        [ -f "$_prev/module.prop" ] && rb_runtime_ok "$_hnc" &&
            rb_check_release "$_hnc" "$_old" "$_prev" restored && return 0
        rb_log "snapshot WARN: cannot verify reinstalled v$_old, previous configuration snapshot not refreshed"
        return 1
    fi
    rb_norm_vc "$_pin" && [ "$_rb_vc" -gt 0 ] &&
        [ "$_rb_vc" != "$_old_norm" ] && [ "$_rb_vc" != "$_new_norm" ] || return 1
    awk -v prefix="{\"from\":\"$_pin\",\"to\":\"$_old\",\"reason\":\"" '
        NR == 1 && index($0, prefix) == 1 {
            body=substr($0, length(prefix)+1)
            if (body ~ /^(failstreak=[0-9]+ restarts=[0-9]+|interrupted) config_restore=restored","at":[0-9]+,"action":"rolled_back"(,"record_id":"[a-zA-Z0-9-]+")?[}]$/ ||
                body ~ /^failstreak=[0-9]+ restarts=[0-9]+","at":[0-9]+,"action":"rolled_back"[}]$/) ok=1
        }
        END { exit !(ok && NR == 1) }
    ' "$_d/rollback.json" 2>/dev/null || return 1
    rb_runtime_ok "$_hnc" && [ "$(rb_mod_vc "$_hnc")" = "$_old" ] || return 1
    for _rs_file in bin/hnc_watchdog daemon/hnc_httpd/hnc_httpd webroot/index.html; do
        cmp -s "$_hnc/$_rs_file" "$_prev/$_rs_file" || return 1
    done
    rb_same_release_prop "$_prev" "$_hnc" restored
)

rb_snapshot() {
    rb_safe_home "$2" && rb_readable_dir "$1" && rb_regular_or_absent "$1/module.prop" || { rb_log "snapshot: unsafe paths"; return 74; }
    rb_take_runtime_lock "$2" || { rb_log "snapshot: upgrade lock busy, defer startup"; return 75; }
    [ ! -e "$2/.hnc-sync-v1" ] && [ ! -L "$2/.hnc-sync-v1" ] || return 74
    rb_recover_pending "$1" "$2" || { [ "$?" = 75 ] && return 75; return 74; }
    rb_resume_runtime "$2"
    case $? in
        0|9) ;;
        75) return 75 ;;
        *) rb_log "snapshot: interrupted rollback remains unresolved, defer startup"; return 74 ;;
    esac
    _moddir="$1"; _hnc="$2"; _d=$(rb_data "$_hnc")
    _mod_bn=$(basename "$_moddir" 2>/dev/null)
    if [ -e "$_moddir/update" ] && [ -n "$_mod_bn" ] && [ -d "${HNC_MODULES_UPDATE_ROOT:-/data/adb/modules_update}/$_mod_bn" ]; then
        rb_log "snapshot: live update staged at ${HNC_MODULES_UPDATE_ROOT:-/data/adb/modules_update}/$_mod_bn, skip premature runtime_version rewrite until reboot"
        if [ -s "$_d/rollback.pinned" ]; then
            return 3
        fi
        return 0
    fi
    _new=$(rb_mod_vc "$_moddir")
    [ -n "$_new" ] || _new=unknown
    _old=$(cat "$_d/runtime_version" 2>/dev/null | tr -d ' \r\n')
    _pin=$(cat "$_d/rollback.pinned" 2>/dev/null | tr -d ' \r\n')

    # 钉住: 坏版本还没换新包 → 跳过同步(否则下次开机又拷回来)
    if [ -n "$_pin" ] && [ "$_pin" = "$_new" ]; then
        rb_log "snapshot: pinned at $_new (module unchanged), skip sync"
        return 3
    fi
    # 先检查展开件，再轮换快照或解除旧钉住。已钉住的同一失败包不参与修复。
    if [ "$_new" != "$_old" ] && { [ "$_hnc" = /data/local/hnc ] ||
        [ -e "$_moddir/bin/hnc_pkg_abi" ] || [ -e "$_moddir/bin/hnc_runtime.manifest" ] ||
        [ -e "$_moddir/bin/hnc_manifest.sh" ]; }; then
        [ -f "$_moddir/bin/hnc_manifest.sh" ] && [ ! -L "$_moddir/bin/hnc_manifest.sh" ] &&
            . "$_moddir/bin/hnc_manifest.sh" && hnc_manifest_verify "$_moddir" ||
            { rb_log "snapshot: module manifest verification failed, retaining previous generation"; return 74; }
    fi
    if [ "$_new" != "$_old" ] && ! ( rb_check_instance "$_hnc" ); then
        rb_log "snapshot: previous httpd still active, defer version $_new"
        return 75
    fi

    if [ "$_new" = "$_old" ] || [ -z "$_old" ]; then
        : # 同版本重启 / 首次安装: 不做快照, 也没有观察期
    else
        _prev="$_hnc/.prev"; _tmp="$_hnc/.prev.tmp"; _bak="$_hnc/.prev.old"
        mkdir -p "$_d" 2>/dev/null || true
        for _snap_dir in "$_prev" "$_tmp" "$_bak"; do
            if [ -e "$_snap_dir" ] && ! rb_known_snapshot "$_snap_dir"; then
                if [ "$_snap_dir" = "$_tmp" ] && rb_clear_unstarted "$_tmp" .hnc-snapshot; then continue; fi
                rb_log "snapshot: unknown or inaccessible directory $_snap_dir, preserving files"
                return 74
            fi
        done
        if [ ! -d "$_prev" ] && [ -f "$_bak/version" ] && rb_runtime_ok "$_bak"; then
            rb_move "$_bak" "$_prev" || return 74
        fi
        rb_clear_snapshot "$_tmp" || return 74
        _prev_ver=""
        [ -f "$_prev/version" ] && _prev_ver=$(tr -d ' \t\r\n' < "$_prev/version" 2>/dev/null || true)
        rb_norm_vc "$_old" && _old_norm=$_rb_vc || _old_norm=""
        rb_norm_vc "$_new" && _new_norm=$_rb_vc || _new_norm=""
        rb_norm_vc "$_prev_ver" && _prev_norm=$_rb_vc || _prev_norm=""
        if rb_keep_snapshot; then
            if rb_confirmed_rollback; then
                # 用户可能在回退后改过限速与安全设置。复用先前底包，
                # 只重采配置；整组换名之前保留旧快照、钉住状态和回滚回执。
                rb_pack_snapshot refresh || {
                    _pack_rc=$?
                    rb_log "snapshot: configuration refresh failed rc=$_pack_rc; keeping pin, defer upgrade"
                    rb_clear_snapshot "$_tmp" || return 74
                    [ "$_pack_rc" != 75 ] || return 75
                    return 74
                }
                rb_log "snapshot: refreshed configuration after rollback to v$_old"
            fi
            rb_log "snapshot: preserve verified .prev (vc=$_prev_norm) across v$_old -> v$_new"
            rm -f "$_d/rollback.pinned" "$_d/rollback.json" "$_d/rollback.ack" 2>/dev/null || true
            echo 0 > "$_d/rollback.failstreak" 2>/dev/null || true
            echo 0 > "$_d/rollback.restarts" 2>/dev/null || true
            : > "$_d/rollback.lastpid_httpd" 2>/dev/null || true
            : > "$_d/rollback.lastpid_watchdog" 2>/dev/null || true
            if [ "$_new_norm" != "$_prev_norm" ]; then
                rb_write_observing "$_d" "$_new" || return 74
            else
                rm -f "$_d/rollback.observing" 2>/dev/null || true
            fi
        else
            # 升级: 打包旧运行目录到 .prev(整体换, 失败不影响开机)
            if rb_pack_snapshot; then
                rb_log "snapshot: v$_old -> v$_new packed to .prev"
                rm -f "$_d/rollback.pinned" "$_d/rollback.json" "$_d/rollback.ack" 2>/dev/null || true
                # 观察期标记(10 分钟, 哨兵按 30 秒一轮调 observe)
                rb_write_observing "$_d" "$_new" || return 74
                echo 0 > "$_d/rollback.failstreak" 2>/dev/null || true
                echo 0 > "$_d/rollback.restarts" 2>/dev/null || true
                : > "$_d/rollback.lastpid_httpd" 2>/dev/null || true
                : > "$_d/rollback.lastpid_watchdog" 2>/dev/null || true
            else
                _pack_rc=$?
                rb_clear_snapshot "$_tmp" || return 74
                [ "$_pack_rc" != 74 ] || return 74
                if [ "$_pack_rc" = 75 ]; then
                    rb_log "snapshot: instance became busy, defer version $_new"
                    return 75
                fi
                rb_log "snapshot WARN: pack failed, previous snapshot preserved, boot continues"
                rb_observe_cleanup "$_d" || return 74
            fi
        fi
    fi
    [ "$_new" = "$_old" ] || rb_forget_restore_proof "$_hnc"
    if [ -n "$_pin" ] && [ "$_pin" != "$_new" ]; then
        rb_log "snapshot: new version $_new != pinned $_pin, unpin"
        rm -f "$_d/rollback.pinned" "$_d/rollback.json" "$_d/rollback.ack" 2>/dev/null || true
    fi
    # 启动器将版本与运行文件一起提交。独立 snapshot 命令仍维持既有发布语义。
    if [ "$_new" != "$_old" ] && [ "${HNC_RB_DEFER_VERSION:-}" != 1 ]; then
        printf '%s\n' "$_new" > "$_d/runtime_version.tmp" &&
            rb_move "$_d/runtime_version.tmp" "$_d/runtime_version" || return 74
    fi
    return 0
}

# ── 观察期一轮 ───────────────────────────────────────────────────────
# 返回: 0 = 继续观察 / 无事; 9 = 已回滚(哨兵本轮后重启核心)。
rb_observe() {
    rb_safe_home "$1" || { rb_log "observe: unsafe paths"; return 1; }
    rb_take_runtime_lock "$1" || return 1
    [ ! -e "$1/.hnc-sync-v1" ] && [ ! -L "$1/.hnc-sync-v1" ] || return 74
    rb_resume_runtime "$1" || return $?
    _hnc="$1"; _d=$(rb_data "$_hnc"); _r=$(rb_run "$_hnc")
    _obs="$_d/rollback.observing"
    [ -f "$_obs" ] || return 0
    _obs_raw=$(sed -n '1p' "$_obs" 2>/dev/null | tr -d '\r')
    _obs_target=""
    case "$_obs_raw" in
        target=*" "*) _obs_target=${_obs_raw%% *}; _obs_raw=${_obs_raw#* } ;;
    esac
    _start=""; _start_up=""; _start_bid=""
    {
        read -r _start _start_up _start_bid _obs_rest
    } <<EOF
$_obs_raw
EOF
    case "$_start" in ''|*[!0-9]*) return 0 ;; esac
    case "$_start_up" in ''|*[!0-9]*) _start_up="" ;; esac
    _cur_up=$(rb_uptime_sec 2>/dev/null || true)
    _cur_bid=$(rb_boot_id 2>/dev/null || true)
    if [ -n "$_start_up" ] && [ -n "$_cur_up" ] && [ -n "$_start_bid" ] && [ -n "$_cur_bid" ] \
       && [ "$_start_bid" = "$_cur_bid" ] && [ "$_cur_up" -ge "$_start_up" ]; then
        if [ $(( _cur_up - _start_up )) -ge 600 ]; then
            rb_log "observe: window over (10 min, monotonic), clean"
            rb_observe_cleanup "$_d"
            return 0
        fi
    else
        _now="${HNC_RB_NOW_OVERRIDE:-$(date +%s 2>/dev/null || echo 0)}"
        case "$_now" in ''|*[!0-9]*) _now=0 ;; esac
        if [ $(( _now - _start )) -ge 600 ]; then
            rb_log "observe: window over (10 min), clean"
            rb_observe_cleanup "$_d"
            return 0
        fi
    fi

    [ -z "$_obs_target" ] || [ "${_obs_target#target=}" = "$(cat "$_d/runtime_version" 2>/dev/null)" ] || return 0
    rb_load_proc "$_hnc"
    # 测试注入: HNC_RB_STUB 指向桩脚本时可覆盖 pidfile_pid_matches /
    # rb_port_listening(沙箱里没法造 /proc 状态; 生产无此变量, 不生效)。
    if [ -n "$HNC_RB_STUB" ] && [ -f "$HNC_RB_STUB" ]; then
        . "$HNC_RB_STUB"
    fi

    # 核心进程判活: pidfile + /proc/<pid>/cmdline(不依赖 ps 输出格式)
    _httpd_ok=0
    if pidfile_pid_matches "$_r/httpd.pid" hnc_httpd 2>/dev/null; then _httpd_ok=1; fi
    _wd_ok=0
    if pidfile_pid_matches "$_r/watchdog.pid" hnc_watchdog 2>/dev/null; then _wd_ok=1; fi
    _port_ok=0
    if rb_port_listening; then _port_ok=1; fi

    _httpd_pid=$(cat "$_r/httpd.pid" 2>/dev/null | tr -d ' \r\n')
    _wd_pid=$(cat "$_r/watchdog.pid" 2>/dev/null | tr -d ' \r\n')

    # 崩溃重启计数: pid 变了且现在活着 = 重启过一次。第一次看到 pid 只记
    # 基线不计数(快照时 lastpid 清空; 不这样的话健康开机第一轮就 +2, 之后
    # 再有 3 次正常重启 —— 如热点 IP 变化导致 httpd 重绑 —— 就误回滚)。
    # pidfile 暂时没有(进程刚被杀、还没重拉)时保留上一个 pid 作基线。
    _rst=$(rb_readnum "$_d/rollback.restarts")
    _lh=$(cat "$_d/rollback.lastpid_httpd" 2>/dev/null | tr -d ' \r\n')
    _lw=$(cat "$_d/rollback.lastpid_watchdog" 2>/dev/null | tr -d ' \r\n')
    if [ -n "$_httpd_pid" ]; then
        if [ -n "$_lh" ] && [ "$_httpd_pid" != "$_lh" ] && [ "$_httpd_ok" = 1 ]; then _rst=$((_rst + 1)); fi
        printf '%s' "$_httpd_pid" > "$_d/rollback.lastpid_httpd" 2>/dev/null || true
    fi
    if [ -n "$_wd_pid" ]; then
        if [ -n "$_lw" ] && [ "$_wd_pid" != "$_lw" ] && [ "$_wd_ok" = 1 ]; then _rst=$((_rst + 1)); fi
        printf '%s' "$_wd_pid" > "$_d/rollback.lastpid_watchdog" 2>/dev/null || true
    fi
    echo "$_rst" > "$_d/rollback.restarts" 2>/dev/null || true

    _fail=0
    [ "$_httpd_ok" = 1 ] && [ "$_port_ok" = 1 ] && [ "$_wd_ok" = 1 ] || _fail=1
    if [ "$_fail" = 1 ]; then
        _streak=$(($(rb_readnum "$_d/rollback.failstreak") + 1))
    else
        _streak=0
    fi
    echo "$_streak" > "$_d/rollback.failstreak" 2>/dev/null || true

    if [ "$_streak" -ge 6 ] || [ "$_rst" -ge 5 ]; then
        # 仅有撤销回执时，必须由本机用户核对并关闭提醒。不要每轮都
        # 停掉仍在监听的管理入口。继续观察；真正停机后仍独立核对记录。
        if [ "$_httpd_ok" = 1 ] && [ "$_port_ok" = 1 ] &&
            [ ! -f "$_d/rollback.disabled" ] && [ -d "$_hnc/.prev" ] &&
            { [ -e "$_d/radio_trial.pending" ] || [ -L "$_d/radio_trial.pending" ]; }; then
            rb_log "observe: radio review pending, keeping local HTTPD available"
            return 0
        fi
        _reason="failstreak=$_streak restarts=$_rst"
        rb_do_rollback "$_hnc" "$_reason" || return 1
        return 9
    fi
    return 0
}

rb_readnum() { _v=$(cat "$1" 2>/dev/null | tr -d ' \r\n'); case "$_v" in ''|*[!0-9]*) echo 0 ;; *) echo "$_v" ;; esac; }

# 8444(0x20FC)是否 LISTEN(0A): 读 /proc/net/tcp 与 tcp6, 不依赖 curl/nc。
rb_port_listening() {
    _f1="/proc/net/tcp"; _f2="/proc/net/tcp6"
    for _f in "$_f1" "$_f2"; do
        [ -r "$_f" ] || continue
        if awk 'NR>1 { split($2, a, ":"); if (a[2] == "20FC" && $4 == "0A") { found=1 } }
               END { exit found ? 0 : 1 }' "$_f" 2>/dev/null; then
            return 0
        fi
    done
    return 1
}

rb_verify_daemon_pid() {
    _vdp_pid="$1"
    _vdp_kw="$2"
    _vdp_proot="${HNC_PROC_ROOT:-/proc}"
    case "$_vdp_pid" in ''|0*|*[!0-9]*) return 1 ;; esac
    [ "$_vdp_pid" = "$$" ] && return 1
    [ -n "${PPID:-}" ] && [ "$_vdp_pid" = "$PPID" ] && return 1
    if command -v pid_matches >/dev/null 2>&1 && pid_matches "$_vdp_pid" "$_vdp_kw"; then
        return 0
    fi
    if [ ! -s "$_vdp_proot/$_vdp_pid/cmdline" ] && [ -r "$_vdp_proot/$_vdp_pid/comm" ]; then
        _vdp_comm=$(tr -d '\r\n' < "$_vdp_proot/$_vdp_pid/comm" 2>/dev/null)
        case "$_vdp_comm" in
            sh|bash|mksh|ash|dash|zsh|toybox|busybox|toolbox) return 1 ;;
        esac
        [ -n "$_vdp_comm" ] && [ "$_vdp_comm" = "$_vdp_kw" ] && return 0
    fi
    return 1
}

# ── 回滚动作 ─────────────────────────────────────────────────────────
rb_stop_core() {
    # C007: 重启全部核心守护进程 —— 重新加载真实 hnc_proc.sh(覆盖沙箱 stub),
    # 严格核验 /proc/<pid>/cmdline(或 comm)匹配后才发信号停进程, 严禁裸 kill -9 误杀复用进程。
    rb_load_proc "$_hnc"
    _rb_stop_list=""
    for _pair in "watchdog.pid:hnc_watchdog" \
                 "dpid_guard.pid:hnc_launcher" "launcher.pid:hnc_launcher" \
                 "dpid.child.pid:hnc_dpid" "dpid.pid:hnc_dpid" \
                 "httpd.pid:hnc_httpd" "hotspotd.pid:hotspotd"; do
        _pf=${_pair%%:*}
        _kw=${_pair#*:}
        _pid=$(cat "$_r/$_pf" 2>/dev/null | tr -d ' \r\n')
        if [ -n "$_pid" ]; then
            if rb_verify_daemon_pid "$_pid" "$_kw"; then
                kill "$_pid" 2>/dev/null || true
                _rb_stop_list="$_rb_stop_list $_pid:$_kw"
            elif [ -d "${HNC_PROC_ROOT:-/proc}/$_pid" ]; then
                rb_log "rollback: skip reused pid=$_pid in $_pf (expected $_kw)"
            fi
        fi
        case "$_pf" in
            dpid_guard.pid|hotspotd.pid)
                # PID 文件本身是 C 端单实例锁。仅清理已释放的旧文件。
                if [ -f "$_r/$_pf" ] && [ ! -L "$_r/$_pf" ] && command -v flock >/dev/null 2>&1; then
                    (flock -n -x 6 6>&6 && [ /proc/self/fd/6 -ef "$_r/$_pf" ] &&
                        rm -f "$_r/$_pf") 6<"$_r/$_pf" 2>/dev/null || true
                fi ;;
            *) rm -f "$_r/$_pf" 2>/dev/null || true ;;
        esac
    done
    _rb_still_alive=0
    for _item in $_rb_stop_list; do
        _spid=${_item%%:*}
        kill -0 "$_spid" 2>/dev/null && { _rb_still_alive=1; break; }
    done
    if [ "$_rb_still_alive" -eq 1 ]; then
        usleep 200000 2>/dev/null || sleep 1
        for _item in $_rb_stop_list; do
            _spid=${_item%%:*}
            _skw=${_item#*:}
            if rb_verify_daemon_pid "$_spid" "$_skw" && kill -0 "$_spid" 2>/dev/null; then
                kill -9 "$_spid" 2>/dev/null || true
            fi
        done
    fi
}

# 启动器调用时参照模块 ABI。运行中的哨兵调用时参照正被替换的运行树。
rb_matches_abi() (
    _ab_marker="$1/bin/hnc_pkg_abi"
    _ab_active="$RB_SELF_DIR/hnc_pkg_abi"
    rb_regular_or_absent "$_ab_marker" && rb_regular_or_absent "$_ab_active" || exit 1
    if [ ! -f "$_ab_marker" ]; then [ ! -f "$_ab_active" ]; exit $?; fi
    _ab_target=$(cat "$_ab_marker") || exit 1
    case "$_ab_target" in arm64-v8a|armeabi-v7a) ;; *) exit 1 ;; esac
    [ ! -f "$_ab_active" ] || [ "$(cat "$_ab_active")" = "$_ab_target" ]
)

# 历史裸目录至少核对三个核心文件。带 ABI 标记的包还须具备启动程序和网页脚本。
rb_required_paths() {
    _rp_vc=$1; shift
    printf '%s\n' 'bin/hnc_watchdog daemon/hnc_httpd/hnc_httpd webroot/index.html'
    for _rp_root in "$@"; do
        if [ -e "$_rp_root/bin/hnc_pkg_abi" ] || [ -L "$_rp_root/bin/hnc_pkg_abi" ]; then
            printf '%s\n' 'bin/hnc_pkg_abi webroot/js/core.js bin/hotspotd bin/hnc_ipc bin/hnc_tc_ingress' \
                'bin/mdns_resolve bin/hnc_dpid bin/hnc_launcher bin/fork_probe bin/hnc_clsact_ctl'
            # 同步脚本在 5.33.0-rc1 开发期间引入，之后的包都应包含它。
            if rb_norm_vc "$_rp_vc" && [ "$_rb_vc" -gt 5330001 ]; then
                printf '%s\n' bin/hnc_runtime_sync.sh
            fi
            return 0
        fi
    done
}

# 各旧版加载的脚本、样式不同，按该版入口逐个核对。只接收随包发布的相对路径。
rb_legacy_page() (
    # 从 5.22 起 ABI 包的首页都有核心和启动脚本。截断的入口不能充当完整依赖清单。
    _packaged=0
    [ ! -f "$1/bin/hnc_pkg_abi" ] || _packaged=1
    _assets=$(awk -F'"' -v packaged="$_packaged" '
        /^[[:space:]]*<script (defer )?src="/ {
            path=$2
            if (path == "js/core.js") core=1
            if (path == "js/main.js") main=1
        }
        /^[[:space:]]*<\/html>[[:space:]]*$/ { closed=1 }
        /^[[:space:]]*<link rel="stylesheet" href="/ { path=$4 }
        path != "" {
            if (path !~ /^(js\/|css\/)?[a-zA-Z0-9_][a-zA-Z0-9_.-]*\.(js|css)$/) exit 1
            print path
            path=""
        }
        END { if (packaged && !(core && main && closed)) exit 1 }
    ' "$1/webroot/index.html") || exit 1
    for _asset in index.html $_assets; do
        _file="$1/webroot/$_asset"
        [ ! -L "$_file" ] && [ -f "$_file" ] && [ -s "$_file" ] || exit 1
        [ -z "${2:-}" ] || cmp -s "$_file" "$2/webroot/$_asset" || exit 1
    done
)

# 6.2.0 覆盖运行目录时可能留下新版清单。此时要求同步脚本确实早于
# 清单协议，且两个目录中的高版清单相同。新版缺少清单和校验脚本时同样拒绝。
rb_legacy_release() (
    _pl_manifest=bin/hnc_runtime.manifest
    _pl_sync="$1/bin/hnc_runtime_sync.sh"
    rb_regular_or_absent "$1/$_pl_manifest" && rb_regular_or_absent "$1/bin/hnc_manifest.sh" &&
        rb_regular_or_absent "$_pl_sync" || exit 1
    if [ ! -e "$1/$_pl_manifest" ] && [ ! -e "$1/bin/hnc_manifest.sh" ]; then
        [ -e "$_pl_sync" ] || exit 0
    else
        [ -f "$1/$_pl_manifest" ] && [ ! -L "$1/bin/hnc_pkg_abi" ] && [ -f "$1/bin/hnc_pkg_abi" ] &&
            read -r _pl_kind _pl_abi _pl_vc _pl_rest < "$1/$_pl_manifest" &&
            [ "$_pl_kind" = hnc-runtime-v1 ] && [ "$_pl_abi" = "$(cat "$1/bin/hnc_pkg_abi")" ] &&
            rb_norm_vc "$_pl_vc" && [ "$_rb_vc" -gt "$2" ] &&
            [ ! -L "$3/$_pl_manifest" ] && [ -f "$3/$_pl_manifest" ] &&
            cmp -s "$1/$_pl_manifest" "$3/$_pl_manifest" || exit 1
    fi
    [ -s "$_pl_sync" ] || exit 1
    grep -q '^SYNC_MANIFEST=' "$_pl_sync"
    [ "$?" = 1 ]
)

# 轮换快照、停服和中断重放前都检查实际副本。旧包没有摘要，逐个比对必需文件。
rb_check_release() (
    rb_matches_abi "$1" || exit 1
    if [ -f "$3/module.prop" ] || [ -f "$3/bin/hnc_pkg_abi" ]; then
        [ -f "$1/module.prop" ] && [ "$(rb_mod_vc "$1")" = "$2" ] &&
            rb_same_release_prop "$3" "$1" "${4:-}" || exit 1
    fi
    if rb_legacy_release "$3" "$2" "$1"; then
        rb_legacy_page "$3" "$1" || exit 1
        for _rel in $(rb_required_paths "$2" "$1" "$3"); do
            [ ! -L "$1/$_rel" ] && [ -f "$1/$_rel" ] && [ -s "$1/$_rel" ] &&
                cmp -s "$3/$_rel" "$1/$_rel" || exit 1
        done
        exit 0
    fi
    [ ! -L "$RB_SELF_DIR/hnc_manifest.sh" ] && [ -f "$RB_SELF_DIR/hnc_manifest.sh" ] &&
        . "$RB_SELF_DIR/hnc_manifest.sh" &&
        [ ! -L "$3/bin/hnc_runtime.manifest" ] && [ -f "$3/bin/hnc_runtime.manifest" ] &&
        hnc_manifest_verify "$1" && cmp -s "$3/bin/hnc_runtime.manifest" "$1/bin/hnc_runtime.manifest"
)

rb_stage_runtime() {
    _rs_src="$1"; _rs_dst="$2"
    rb_runtime_ok "$_rs_src" && mkdir "$_rs_dst" || return 1
    if [ "${3:-}" = snapshot ]; then
        printf 'hnc-snapshot-v1\n' > "$_rs_dst/.hnc-snapshot" || return 1
    fi
    for _rs_sub in bin daemon webroot; do
        cp -a "$_rs_src/$_rs_sub" "$_rs_dst/$_rs_sub" || return 1
    done
    if [ -f "$_rs_src/module.prop" ]; then
        cp -p "$_rs_src/module.prop" "$_rs_dst/module.prop" || return 1
    fi
    rb_runtime_ok "$_rs_dst" || return 1
    for _rs_name in bin/hnc_watchdog daemon/hnc_httpd/hnc_httpd webroot/index.html; do
        cmp -s "$_rs_src/$_rs_name" "$_rs_dst/$_rs_name" || return 1
    done
}

rb_pack_snapshot() (
    umask 077
    rb_clear_snapshot "$_bak" || return 74
    _ps_src=$_hnc
    if [ "${1:-}" = refresh ]; then _ps_src=$_prev; fi
    rb_stage_runtime "$_ps_src" "$_tmp" snapshot &&
        rb_check_release "$_tmp" "$_old" "$_ps_src" || return 1
    rb_pack_cfg_snapshot "$_hnc" "$_moddir" "${1:-}" || return $?
    if [ "${1:-}" = refresh ]; then
        # 清空规则会留下有效的空列表。曾存在的文件消失不能当作用户清空。
        for _ps_cfg in rules.json app_limits.json; do
            [ ! -f "$_prev/data_cfg/$_ps_cfg" ] || [ -s "$_tmp/data_cfg/$_ps_cfg" ] || return 74
        done
    fi
    printf '%s\n' "$_old" > "$_tmp/version" || return 1
    if [ -d "$_prev" ]; then
        rb_move "$_prev" "$_bak" || return 1
    fi
    if ! rb_move "$_tmp" "$_prev"; then
        if [ -d "$_bak" ] && [ ! -e "$_prev" ]; then rb_move "$_bak" "$_prev"; fi
        return 1
    fi
    rb_clear_snapshot "$_bak" || rb_log "snapshot: old snapshot cleanup failed"
    return 0
)

# 运行目录全部暂存、核对后再停服务。旧目录要保留到配置事务提交完成，
# 配置校验、单实例锁或任一换名失败均撤销已换目录，不写入钉住和成功记录。
rb_unwind_runtime() {
    for _ru_sub in $_rb_changed; do
        rb_move "$_hnc/$_ru_sub" "$_rb_stage/new/$_ru_sub" || return 1
        if [ -e "$_rb_stage/old/$_ru_sub" ]; then
            rb_move "$_rb_stage/old/$_ru_sub" "$_hnc/$_ru_sub" || return 1
        fi
    done
    return 0
}

# 停机时 HTTPD 可能尚未完成蜂窝恢复。换入 .prev 后旧版不一定识别
# 当前记录和 DEX，只允许现有助手在实例锁下核销。无记录时兼容旧底包。
rb_recover_radio() (
    _radio="$1/data/radio_trial.pending"
    rb_readable_dir "$1/data" && rb_regular_or_absent "$_radio" || return 1
    [ -e "$_radio" ] || return 0
    _helper="$1/daemon/hnc_httpd/hnc_httpd"
    rb_readable_dir "$1/daemon" && rb_readable_dir "$1/daemon/hnc_httpd" &&
        rb_regular_or_absent "$_helper" && [ -x "$_helper" ] &&
        rb_regular_or_absent "$1/bin/hnc_applabel.dex" || return 1
    set -- "$_helper" -hnc-dir "$1" -recover-radio
    if command -v timeout >/dev/null 2>&1; then set -- timeout 30 "$@"; fi
    _receipt=$("$@" 8>&- 2>>"$HNC_RB_LOG") &&
        [ "$_receipt" = HNC_RADIO=verified ] && [ ! -L "$_radio" ] && [ ! -e "$_radio" ]
)

rb_install_runtime() {
    _rb_parts="bin daemon webroot"
    if [ -f "$_rb_stage/new/module.prop" ]; then
        rb_regular_or_absent "$_hnc/module.prop" || return 1
        _rb_parts="$_rb_parts module.prop"
    fi
    for _ri_sub in bin daemon webroot; do
        [ ! -L "$_hnc/$_ri_sub" ] && { [ ! -e "$_hnc/$_ri_sub" ] || [ -d "$_hnc/$_ri_sub" ]; } || return 1
    done
    rb_stop_core
    rb_recover_radio "$_hnc" || {
        rb_log "rollback: radio trial recovery pending, keeping current runtime"
        return 1
    }
    for _ri_sub in $_rb_parts; do
        if [ -e "$_hnc/$_ri_sub" ]; then
            rb_move "$_hnc/$_ri_sub" "$_rb_stage/old/$_ri_sub" || return 1
        else
            : > "$_rb_stage/missing.$_ri_sub" || return 1
        fi
        if ! rb_move "$_rb_stage/new/$_ri_sub" "$_hnc/$_ri_sub"; then
            if [ -e "$_rb_stage/old/$_ri_sub" ]; then
                rb_move "$_rb_stage/old/$_ri_sub" "$_hnc/$_ri_sub" || _rb_keep_stage=1
            fi
            return 1
        fi
        _rb_changed="$_ri_sub $_rb_changed"
    done
    rb_runtime_ok "$_hnc" || return 1
    chmod 755 "$_hnc/daemon/hnc_httpd/hnc_httpd" || return 1
    chcon u:object_r:system_file:s0 "$_hnc/daemon/hnc_httpd/hnc_httpd" 2>/dev/null || true
    for _ri_b in "$_hnc/bin/"*; do
        [ -f "$_ri_b" ] && [ ! -L "$_ri_b" ] || continue
        chmod 755 "$_ri_b" || return 1
        chcon u:object_r:system_file:s0 "$_ri_b" 2>/dev/null || true
    done
    # 两个进程之间不能共享一个 rename。先记录恢复意图，只有明确未提交的
    # 校验/锁冲突才能删除意图并撤销运行树。超时、崩溃或残留事务留给下轮恢复。
    rb_config_format "$_hnc"
    printf '%s %s %s\n' "$_bad" "$_good" "$_rb_format" > "$_rb_stage/restoring.tmp" &&
        rb_move "$_rb_stage/restoring.tmp" "$_rb_stage/restoring" || return 1
    rb_restore_cfg_snapshot "$_hnc" "$_rb_stage/old" && return 0
    case $? in
        1|65|75)
            if [ ! -e "$_d/.hnc-restore-v1" ] && [ ! -L "$_d/.hnc-restore-v1" ]; then
                rm -f "$_rb_stage/restoring" || return 1
            fi ;;
    esac
    return 1
}

rb_restore_runtime() {
    _rb_stage="$_hnc/.rollback-runtime"
    _rb_keep_stage=0
    _rb_changed=""
    _rb_config_state=""
    if ! mkdir -m 700 "$_rb_stage"; then
        rb_log "rollback: incomplete runtime staging directory, preserving it for inspection"
        return 1
    fi
    if ! printf 'hnc-v1\n' > "$_rb_stage/owner" ||
       ! mkdir "$_rb_stage/old" ||
       ! rb_stage_runtime "$_prev" "$_rb_stage/new" ||
       ! rb_check_release "$_rb_stage/new" "$_good" "$_prev" ||
       ! printf '%s\n' "$_bad" > "$_rb_stage/pinned" ||
       ! printf '%s\n' "$_good" > "$_rb_stage/version" ||
       ! rb_install_runtime; then
        if [ -e "$_rb_stage/restoring" ]; then
            rb_log "rollback: configuration completion unknown, retaining recovery journal"
            return 1
        fi
        rb_unwind_runtime || _rb_keep_stage=1
        if [ "$_rb_keep_stage" = 0 ]; then rm -rf "$_rb_stage"; fi
        rb_log "rollback: staging / configuration failed; no successful rollback recorded"
        return 1
    fi
    _reason="$_reason config_restore=$_rb_config_state"
    if ! rb_commit_config "$_rb_stage" "$_bad" "$_good" "$_rb_config_state" ||
       ! rb_publish_runtime "$_hnc" "$_bad" "$_good" "$_reason"; then
        rb_log "rollback: restored files but pin/version publication failed; preserving previous runtime"
        return 1
    fi
    return 0
}

rb_do_rollback() {
    _hnc="$1"; _reason="$2"; _d=$(rb_data "$_hnc"); _r=$(rb_run "$_hnc"); _prev="$_hnc/.prev"
    _bad=$(cat "$_d/runtime_version" 2>/dev/null | tr -d ' \r\n')   # 坏的新版(升级时已写入 runtime_version)
    [ -n "$_bad" ] || _bad=unknown
    _good=$(cat "$_prev/version" 2>/dev/null | tr -d ' \r\n')     # .prev 里的上一版
    [ -n "$_good" ] || _good=unknown
    _at=$(date +%s)

    rb_forget_restore_proof "$_hnc"
    if [ -f "$_d/rollback.disabled" ]; then
        rb_log "rollback: DISABLED — record only (reason=$_reason)"
        rb_write_record "$_d" "$_bad" "$_good" "$_reason" "$_at" "recorded_only" || return 1
        rb_observe_cleanup "$_d"
        return 0
    fi

    if rb_known_snapshot "$_prev" && rb_norm_vc "$_good" && rb_norm_vc "$_bad"; then
        rb_restore_runtime || return 1
        rb_log "rollback: restored .prev (v$_good) over v$_bad (reason=$_reason, config=$_rb_config_state)"
        return 0
    fi
    rb_log "rollback WARN: no .prev to restore (reason=$_reason)"
    rb_write_record "$_d" "$_bad" "$_good" "$_reason" "$_at" "no_snapshot" || return 1
    rb_observe_cleanup "$_d"
    return 1
}

# rollback.json: from = 启动失败的新版, to = 退回到的上一版(versionCode);
# action = rolled_back / recorded_only(rollback.disabled)/ no_snapshot。
# 时间、PID 和本次创建的临时文件随机后缀组成独立标识。即使同一秒同一版本
# 再次发生回退，也不沿用上一条确认。发布前仍清掉旧标记以兼容历史后端。
rb_write_record() (
    _d="$1"; _from="$2"; _to="$3"; _reason="$4"; _at="$5"; _action="$6"
    umask 077
    _tmp=$(mktemp "$_d/rollback.json.tmp.XXXXXXXXXXXX") || exit 1
    trap 'rm -f "$_tmp"' EXIT
    _id="$_at-$$-${_tmp##*.}"
    printf '{"from":"%s","to":"%s","reason":"%s","at":%s,"action":"%s","record_id":"%s"}\n' \
        "$_from" "$_to" "$_reason" "$_at" "$_action" "$_id" > "$_tmp" &&
        rm -f "$_d/rollback.ack" && rb_move "$_tmp" "$_d/rollback.json"
)

rb_observe_cleanup() {
    _d="$1"
    rm -f "$_d/rollback.observing" "$_d/rollback.failstreak" "$_d/rollback.restarts" \
          "$_d/rollback.lastpid_httpd" "$_d/rollback.lastpid_watchdog" 2>/dev/null
}

# 本机控制器仅借用同一把运行锁和快照检查，不能经此脚本
# 的命令行进入降级准备。普通引导和观察不会整理或替换兼容副本。
if [ "${_hnc_import_guard:-}" = 1 ]; then
    case "${0##*/}" in hnc_control.sh|hnc_runtime_sync.sh) return 0 ;; esac
fi

case "${1:-}" in
    recover-pending)
        case $# in 3|4) ;; *) exit 4 ;; esac
        shift
        rb_recover_pending "$@"; exit $? ;;
    snapshot) [ "$#" -eq 3 ] && [ -n "$2" ] && [ -n "$3" ] || exit 4; rb_snapshot "$2" "$3"; exit $? ;;
    observe)  [ "$#" -eq 2 ] && [ -n "$2" ] || exit 4; rb_observe "$2"; exit $? ;;
    *)
        echo "usage: $0 recover-pending <moddir> <hncdir> [helper-root] | snapshot <moddir> <hncdir> | observe <hncdir>" >&2
        exit 4 ;;
esac
