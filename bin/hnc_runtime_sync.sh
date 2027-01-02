#!/system/bin/sh
# 模块目录 → 运行目录。sync 先校验整批差异与旧文件备份，再逐个原子替换，
# 最后用 committed 确认整批生效。recover 只处理本模块未完成的批次。
# 钉住旧版时 perms 只从同版快照补件并修权限，不发布失败包或改写版本。
MODE=$1
MODDIR=$2
HNC_DIR=$3
RUN="$HNC_DIR/run"
STAGE="$HNC_DIR/.hnc-sync-v1"
NATIVE_BINS="hotspotd hnc_ipc hnc_tc_ingress mdns_resolve hnc_dpid hnc_watchdog hnc_launcher fork_probe hnc_clsact_ctl"
COUNT=0
# 声明本版需要清单。旧包可能覆盖同步脚本却留下较新版本的额外文件。
SYNC_MANIFEST=bin/hnc_runtime.manifest
_manifest_digest=

case "$MODE" in sync|perms|recover|finish-empty|boot-check) ;; *) echo "usage: $0 sync|perms|recover|finish-empty|boot-check <MODDIR> <HNC_DIR>" >&2; exit 2 ;; esac
case "$MODDIR:$HNC_DIR" in /*:/*) ;; *) exit 2 ;; esac
[ "$MODDIR" != / ] && [ "$HNC_DIR" != / ] && [ "$MODDIR" != "$HNC_DIR" ] || exit 2

_dir() { [ ! -L "$1" ] && [ -d "$1" ] && [ -r "$1" ] && [ -x "$1" ]; }
_regular() { [ ! -L "$1" ] && [ -f "$1" ] && [ -r "$1" ]; }
_absent() { [ ! -L "$1" ] && [ ! -e "$1" ]; }
# 两个启动器在首次 mkdir/chmod、追加日志和读取配置之前检查。损坏的
# 目录、悬空链接与管道均不能交给 shell 重定向或阻塞式 cat/grep。
if [ "$MODE" = boot-check ]; then
    for _bd in "$HNC_DIR" "$HNC_DIR/data" "$RUN" "$HNC_DIR/logs" "$HNC_DIR/bin" "$HNC_DIR/etc" \
               "$HNC_DIR/data/self_studio" "$HNC_DIR/data/.json_backups" "$HNC_DIR/etc/dpi_rules.d"; do
        _absent "$_bd" || _dir "$_bd" || { echo "boot: unsafe directory $_bd" >&2; exit 74; }
    done
    for _bf in "$HNC_DIR/data/rules.json" "$HNC_DIR/data/config.json" "$HNC_DIR/data/hnc.boot_id" \
               "$HNC_DIR/data/orig_tether_offload_disabled" "$HNC_DIR/data/self_firewall.json" \
               "$HNC_DIR/etc/dpi_config.json" "$HNC_DIR/etc/entity_db.json" "$HNC_DIR/etc/auto_expand_blocklist.json" \
               "$HNC_DIR/etc/dpi_ja4_fingerprints.json" "$HNC_DIR"/etc/*.json.bak-* \
               "$RUN"/orig_tether_offload_disabled "$RUN"/config_json_mtime "$RUN"/local_admin.secret \
               "$RUN"/hnc_state "$RUN"/tmpfs_unavailable "$RUN"/dpid_launcher.choice "$RUN"/dpid_launcher.choice.tmp \
               "$RUN"/root_env.json "$RUN"/webui_url "$RUN"/httpd.lock "$RUN"/.json_fd "$RUN"/*.pid \
               "$HNC_DIR"/logs/*.log; do
        _absent "$_bf" || _regular "$_bf" || { echo "boot: unsafe file $_bf" >&2; exit 74; }
    done
    exit 0
fi
_ensure_dir() {
    _absent "$1" && mkdir -m "$2" "$1" 2>/dev/null
    _dir "$1"
}
_dir "$MODDIR" && _dir "$MODDIR/bin" && _ensure_dir "$HNC_DIR" 700 && _ensure_dir "$RUN" 700 || exit 74
if [ -z "$HNC_SKIP_PATH_HARDENING" ] && [ -z "$HNC_TEST_MODE" ]; then
    export PATH="/system/bin:/system/xbin:/vendor/bin:/apex/com.android.runtime/bin:${PATH:-}:/data/adb/ksu/bin:/data/adb/ap/bin:/data/adb/magisk:/data/local/hnc/bin"
fi
if _regular "$MODDIR/bin/hnc_env.sh"; then . "$MODDIR/bin/hnc_env.sh"; fi

# 安装包中的回滚脚本和同步脚本共用运行锁。旧版单独复制本脚本时沿用相同锁名。
_sync_lock() {
    _guard="$RUN/.rollback-guard"
    _guard_script="${0%/*}/hnc_rollback.sh"
    if _regular "$_guard_script" && [ "${0##*/}" = hnc_runtime_sync.sh ]; then
        _hnc_import_guard=1
        # shellcheck source=bin/hnc_rollback.sh
        . "$_guard_script" || return 1
        unset _hnc_import_guard
        rb_take_runtime_lock "$HNC_DIR"
    elif command -v flock >/dev/null 2>&1; then
        # 仅有旧版独立脚本时不猜测残留目录的归属。与完整协议一样，
        # 文件锁建立前后都必须排除正在使用的目录锁。
        _absent "$_guard" || return 1
        _regular "$_guard.fd" || _absent "$_guard.fd" || return 1
        exec 8>>"$_guard.fd"
        flock -n -x 8 8>&8 && _absent "$_guard" && _regular "$_guard.fd" &&
            _sync_fd=$(stat -Lc '%d:%i:%h' "/proc/$$/fd/8") &&
            [ "$_sync_fd" = "$(stat -c '%d:%i' "$_guard.fd"):1" ]
    else
        _absent "$_guard.fd" && mkdir "$_guard" || return 1
        _sync_id=$(stat -c '%d:%i' "$_guard") || return 1
        (set -C; : > "$_guard/pid.$$") || return 1
        trap 'if _dir "$_guard" && [ "$(stat -c "%d:%i" "$_guard")" = "$_sync_id" ]; then
            rm "$_guard/pid.$$" && rmdir "$_guard" 2>/dev/null || true
        fi' EXIT
        _absent "$_guard.fd" && _dir "$_guard" && [ "$(stat -c '%d:%i' "$_guard")" = "$_sync_id" ]
    fi
}

_is_native_bin_name() {
    case " $NATIVE_BINS .hnc_mc sh hnc_httpd " in *" $1 "*) return 0 ;; *) return 1 ;; esac
}

# Android 上从 /data 运行的程序要恢复 system_file 标签。链接本身不可 chmod，
# multicall 的相对 applet 链接通过修复 .hnc_mc 本体获得权限。
_set_file_mode() {
    _regular "$1" || return 1
    case "$(stat -c '%h:%a' "$1")" in
        "1:$2") ;;
        1:*) chmod "$2" "$1" || return 1 ;;
        *) return 1 ;; # 不对有其他硬链接的未知文件改权限或标签
    esac
    if _is_native_bin_name "${3##*/}"; then
        chcon u:object_r:system_file:s0 "$1" 2>/dev/null || true
    fi
}
_fix_existing() {
    _absent "$1" || _set_file_mode "$1" 755 "$1"
}
fix_perms() {
    for _fp_root in "$MODDIR" "$HNC_DIR"; do
        if [ "$MODE" = perms ] && [ "$_fp_root" != "$HNC_DIR" ]; then continue; fi
        _dir "$_fp_root/bin" || return 1
        for _fp_b in $NATIVE_BINS .hnc_mc hnc_json; do
            _fix_existing "$_fp_root/bin/$_fp_b" || return 1
        done
        for _fp_file in "$MODDIR"/bin/*.sh; do
            _absent "$_fp_file" && continue
            _regular "$_fp_file" && _fix_existing "$_fp_root/bin/${_fp_file##*/}" || return 1
        done
        if ! _absent "$_fp_root/bin/diag"; then
            _dir "$_fp_root/bin/diag" || return 1
            for _fp_file in "$MODDIR"/bin/diag/*; do
                _absent "$_fp_file" && continue
                _regular "$_fp_file" && _fix_existing "$_fp_root/bin/diag/${_fp_file##*/}" || return 1
            done
        fi
        _dir "$_fp_root/daemon" && _dir "$_fp_root/daemon/hnc_httpd" &&
            _fix_existing "$_fp_root/daemon/hnc_httpd/hnc_httpd" || return 1
    done
}

_first_tok() { set -- $1; printf '%s' "${1:-}"; }
_first_two_tok() { set -- $1; printf '%s:%s' "${1:-}" "${2:-}"; }

# _files_same <src> <dst>: 内容完全一致返回 0, 否则返回 1
_files_same() {
    _fs_a="$1"
    _fs_b="$2"
    _regular "$_fs_a" && _regular "$_fs_b" || return 1
    if command -v cmp >/dev/null 2>&1; then
        cmp -s "$_fs_a" "$_fs_b" 2>/dev/null && return 0
        return 1
    elif command -v sha256sum >/dev/null 2>&1; then
        _s_a=$(_first_tok "$(sha256sum "$_fs_a" 2>/dev/null)")
        _s_b=$(_first_tok "$(sha256sum "$_fs_b" 2>/dev/null)")
        [ -n "$_s_a" ] && [ "$_s_a" = "$_s_b" ] && return 0
        return 1
    elif command -v cksum >/dev/null 2>&1; then
        _c_a=$(_first_two_tok "$(cksum "$_fs_a" 2>/dev/null)")
        _c_b=$(_first_two_tok "$(cksum "$_fs_b" 2>/dev/null)")
        [ "$_c_a" != ":" ] && [ "$_c_a" = "$_c_b" ] && return 0
        return 1
    fi
    return 1
}



# 不从事务记录接收绝对路径或任意 data 文件。只允许模块的这两棵目录、
# httpd 及两个版本文件。每次重放还要重新核验所有上级目录。
_managed_path() {
    case "$1" in bin/*|webroot/*|daemon/hnc_httpd/hnc_httpd|module.prop|data/runtime_version) ;; *) return 1 ;; esac
    case "/$1/" in *//*|*/./*|*/../*|*[!a-zA-Z0-9_./@+-]*) return 1 ;; esac
    _mp_dir="${1%/*}"
    [ "$1" != "$_mp_dir" ] || return 0
    while :; do
        _dir "$HNC_DIR/$_mp_dir" || return 1
        case "$_mp_dir" in */*) _mp_dir="${_mp_dir%/*}" ;; *) return 0 ;; esac
    done
}
_file_id() {
    if _absent "$1"; then printf '%s' -; return 0; fi
    _regular "$1" && stat -c '%d:%i' "$1"
}

_known_stage() {
    _dir "$STAGE" && _regular "$STAGE/owner" && [ "$(cat "$STAGE/owner")" = hnc-sync-v1 ] || return 1
    for _ks_item in "$STAGE"/* "$STAGE"/.[!.]* "$STAGE"/..?*; do
        _absent "$_ks_item" && continue
        _regular "$_ks_item" || return 1
        _ks_name=${_ks_item##*/}
        case "$_ks_name" in
            owner|list|count|pending|committed) ;;
            n.*|o.*) case "${_ks_name#*.}" in ''|0*|*[!0-9]*) return 1 ;; esac ;;
            *) return 1 ;;
        esac
    done
}
_clear_stage() {
    _known_stage && rm -f "$STAGE"/n.* "$STAGE"/o.* "$STAGE/list" "$STAGE/pending" "$STAGE/committed" "$STAGE/count" &&
        rm -f "$STAGE/owner" && rmdir "$STAGE"
}

# 提前准备本轮所有变更。备份首选硬链接，受文件系统限制时保留原属性复制。
# 在最后一个目标准备成功前，运行目录中的旧文件和启动进程均不变。
_stage_file() {
    _sf_rel="$1"; _sf_mode="$2"; _sf_src="$MODDIR/$1"; _sf_dst="$HNC_DIR/$1"
    _managed_path "$_sf_rel" || return 1
    if [ "$1" = data/runtime_version ]; then
        if _regular "$_sf_dst" && [ "$(cat "$_sf_dst")" = "$SYNC_VERSION" ]; then return 0; fi
    else
        _regular "$_sf_src" || return 1
        if _files_same "$_sf_src" "$_sf_dst"; then return 0; fi
    fi
    _sf_prev=$(_file_id "$_sf_dst") || return 1
    if [ "$COUNT" = 0 ]; then
        mkdir -m 700 "$STAGE" && printf 'hnc-sync-v1\n' > "$STAGE/owner" || return 1
    fi
    COUNT=$((COUNT + 1))
    _sf_new="$STAGE/n.$COUNT"; _sf_old="$STAGE/o.$COUNT"; _sf_backup=-
    if [ "$_sf_rel" = data/runtime_version ]; then
        printf '%s\n' "$SYNC_VERSION" > "$_sf_new" && [ "$(cat "$_sf_new")" = "$SYNC_VERSION" ] || return 1
    else
        cp "$_sf_src" "$_sf_new" && _files_same "$_sf_src" "$_sf_new" || return 1
    fi
    _set_file_mode "$_sf_new" "$_sf_mode" "$_sf_rel" || return 1
    _sf_next=$(_file_id "$_sf_new") || return 1
    [ "${_sf_next%%:*}" = "$(stat -c '%d' "${_sf_dst%/*}")" ] || return 1
    if [ "$_sf_prev" != - ]; then
        if ! ln "$_sf_dst" "$_sf_old" 2>/dev/null; then
            _absent "$_sf_old" && cp -p "$_sf_dst" "$_sf_old" && _files_same "$_sf_dst" "$_sf_old" || return 1
            if _is_native_bin_name "${_sf_rel##*/}"; then chcon u:object_r:system_file:s0 "$_sf_old" 2>/dev/null || true; fi
        fi
        _sf_backup=$(_file_id "$_sf_old") || return 1
    fi
    printf '%s %s %s %s %s\n' "$COUNT" "$_sf_rel" "$_sf_prev" "$_sf_next" "$_sf_backup" >> "$STAGE/list"
}

_stage_tree() {
    _dir "$MODDIR/$1" && _ensure_dir "$HNC_DIR/$1" 755 || return 1
    for _st_item in "$MODDIR/$1"/*; do
        _absent "$_st_item" && continue
        _st_bn=${_st_item##*/}
        case "$_st_bn" in *.tmp.*|*.new.*) continue ;; *[!a-zA-Z0-9_.@+-]*) return 1 ;; esac
        # 已校验的旧快照可含启动时生成的 applet 链接，它们由引导单独提供。
        if [ "$MODE" = perms ] && [ "$1" = bin ] && [ -L "$_st_item" ] &&
            [ "$(readlink "$_st_item")" = .hnc_mc ]; then continue; fi
        [ ! -L "$_st_item" ] || return 1
        if [ -d "$_st_item" ]; then
            _stage_tree "$1/$_st_bn" "$2" || return 1
        else
            _st_mode="$2"
            if [ -x "$_st_item" ] || _is_native_bin_name "$_st_bn"; then _st_mode=755; fi
            _stage_file "$1/$_st_bn" "$_st_mode" || return 1
        fi
    done
    return 0
}

# 0 为本轮旧代，1 为已退出或无关实例，2 为标识不明。只看进程名或 PID
# 都不足以区分同名程序；发每个信号之前还需核对路径、inode 和启动时间。
_previous_matches() {
    _pm_name=${2##*/}; _pm_pid=${1##*/}
    case "$_pm_pid" in ''|0*|1|*[!0-9]*) return 1 ;; esac
    [ "$_pm_pid" != "$$" ] && [ "$_pm_pid" != "${PPID:-}" ] || return 1
    [ -r "$1/comm" ] && IFS= read -r _pm_comm < "$1/comm" && [ "$_pm_comm" = "$_pm_name" ] || return 1
    _pm_path=$(readlink "$1/exe" 2>/dev/null) || { [ -d "$1" ] && return 2; return 1; }
    case "$_pm_path" in "$HNC_DIR/$2"|"$HNC_DIR/$2 (deleted)") ;; *) return 1 ;; esac
    _pm_id=$(stat -Lc '%d:%i' "$1/exe" 2>/dev/null) || return 2
    [ "$_pm_id" != "$4" ] || return 1
    [ "$_pm_id" = "$3" ] || return 2
    _pm_arg=$(tr '\000' '\n' < "$1/cmdline" 2>/dev/null | head -n 1)
    case "$_pm_arg" in "$HNC_DIR/$2"|"$_pm_name") ;; *) return 2 ;; esac
    # 进程 stat 第 22 项为自开机起的启动时钟。上述固定的进程名均不含空格。
    IFS=' ' read -r _pm_num _pm_prog _pm_state _x _x _x _x _x _x _x _x _x \
        _x _x _x _x _x _x _x _x _x _pm_start _x < "$1/stat" || return 2
    [ "$_pm_num" = "$_pm_pid" ] && [ "$_pm_prog" = "($_pm_name)" ] || return 2
    case "$_pm_state" in Z|X) return 1 ;; esac
    case "$_pm_start" in ''|*[!0-9]*) return 2 ;; esac
    [ -z "${5:-}" ] || [ "$5" = "$_pm_start" ] || return 2
    [ "$(stat -Lc '%d:%i' "$1/exe" 2>/dev/null)" = "$3" ] || return 2
}

_retire_process() {
    _previous_matches "$@" || {
        if [ "$?" = 2 ]; then
            echo "runtime sync WARN: cannot verify prior $2 pid=${1##*/}, no signal sent"
        fi
        return 0
    }
    _rp_pid=${1##*/}; _rp_start=$_pm_start
    kill "$_rp_pid" 2>/dev/null || { [ ! -d "$1" ] && return 0; echo "runtime sync WARN: TERM failed for $2 pid=$_rp_pid"; return 1; }
    _rp_wait=0
    while [ "$_rp_wait" -lt 5 ]; do
        sleep 0.2 2>/dev/null || sleep 1
        _previous_matches "$@" "$_rp_start" || {
            if [ "$?" = 2 ]; then echo "runtime sync WARN: $2 pid=$_rp_pid identity changed, no further signal"; fi
            return 0
        }
        _rp_wait=$((_rp_wait+1))
    done
    kill -9 "$_rp_pid" 2>/dev/null || { [ ! -d "$1" ] && return 0; echo "runtime sync WARN: stop failed for $2 pid=$_rp_pid"; return 1; }
    sleep 0.2 2>/dev/null || sleep 1
    if _previous_matches "$@" "$_rp_start"; then
        echo "runtime sync WARN: previous $2 pid=$_rp_pid is still running"
        return 1
    fi
    return 0
}

# 先退役旧监督进程，再处理由它们拉起的服务，保留新一代已更新的 pid 文件。
_retire_plan() {
    for _rp_rel in bin/hnc_watchdog bin/hnc_launcher bin/hnc_dpid bin/hotspotd daemon/hnc_httpd/hnc_httpd; do
        while read -r _rp_no _rp_item _rp_old _rp_new _rp_saved; do
            [ "$_rp_rel" = "$_rp_item" ] || continue
            if [ "$_rp_rel" = daemon/hnc_httpd/hnc_httpd ]; then echo "runtime sync: refreshed hnc_httpd binary from module"; fi
            [ "$_rp_old" != - ] && [ -n "$1" ] || break
            for _rp_dir in "$1"/[0-9]*; do
                _retire_process "$_rp_dir" "$_rp_rel" "$_rp_old" "$_rp_new" || return 1
            done
            break
        done < "$STAGE/committed"
    done
    return 0
}

_retire_previous() {
    if [ "$HNC_DIR" = /data/local/hnc ] && [ -z "$HNC_TEST_MODE" ]; then
        _retire_plan /proc
    else
        _retire_plan ""
    fi
}

# 旧文件有两种可接受的身份，原 inode 或无硬链接支持时恢复出来的备份 inode。
# 其他身份表示同名文件已被别的写者替换，不能删除或覆盖。
_walk_plan() {
    _wp_count=0
    while read -r _wp_i _wp_rel _wp_orig _wp_new _wp_saved; do
        _wp_count=$((_wp_count+1))
        [ "$_wp_i" = "$_wp_count" ] && _managed_path "$_wp_rel" || return 1
        case "$_wp_orig:$_wp_new:$_wp_saved" in *[!0-9:-]*) return 1 ;; esac
        [ -n "$_wp_orig" ] && [ -n "$_wp_new" ] && [ "$_wp_new" != - ] && [ -n "$_wp_saved" ] || return 1
        _wp_dst="$HNC_DIR/$_wp_rel"
        _wp_live=$(_file_id "$_wp_dst") || return 1
        case "$1" in
            apply)
                [ "$_wp_live" = "$_wp_orig" ] && [ "$(_file_id "$STAGE/n.$_wp_i")" = "$_wp_new" ] &&
                    [ "$(_file_id "$STAGE/o.$_wp_i")" = "$_wp_saved" ] &&
                    mv -f "$STAGE/n.$_wp_i" "$_wp_dst" || return 1 ;;
            verify)
                [ "$_wp_live" = "$_wp_new" ] || return 1
                if [ "$_wp_rel" = data/runtime_version ]; then
                    [ "$(cat "$_wp_dst")" = "$SYNC_VERSION" ] || return 1
                else
                    _files_same "$MODDIR/$_wp_rel" "$_wp_dst" || return 1
                fi ;;
            committed)
                [ "$_wp_live" = "$_wp_new" ] || return 1 ;;
            restored)
                [ "$_wp_live" = "$_wp_orig" ] || [ "$_wp_live" = "$_wp_saved" ] || return 1 ;;
            check|undo)
                if [ "$_wp_live" = "$_wp_orig" ] || [ "$_wp_live" = "$_wp_saved" ]; then continue; fi
                [ "$_wp_live" = "$_wp_new" ] || return 1
                if [ "$_wp_orig" = - ]; then
                    [ "$1" = check ] || rm "$_wp_dst" || return 1
                else
                    [ "$_wp_saved" != - ] && [ "$(_file_id "$STAGE/o.$_wp_i")" = "$_wp_saved" ] || return 1
                    [ "$1" = check ] || mv -f "$STAGE/o.$_wp_i" "$_wp_dst" || return 1
                fi ;;
        esac
    done < "$2"
    [ "$_wp_count" -gt 0 ] && [ "$_wp_count" = "$(cat "$STAGE/count")" ]
}

_recover() {
    _absent "$STAGE" && return 0
    # mkdir 后或删除 owner 后均可能中断。仅在运行锁内回收本用户创建的
    # 私有空目录，实际空目录检查交给原子的 rmdir，未知内容一律保留。
    if _regular "$STAGE/owner" && [ ! -s "$STAGE/owner" ]; then
        command -v rb_clear_unstarted >/dev/null 2>&1 && rb_clear_unstarted "$STAGE" owner
        return $?
    fi
    if [ "$MODE" = finish-empty ] || _absent "$STAGE/owner"; then
        _dir "$STAGE" && [ "$(stat -c '%u:%a' "$STAGE")" = "$(id -u):700" ] || return 1
        # 卸载只接手最后的空目录或单个归属标记，任何事务清单都交给启动恢复。
        if ! _absent "$STAGE/owner"; then
            _known_stage || return 1
            for _entry in "$STAGE"/* "$STAGE"/.[!.]* "$STAGE"/..?*; do
                _absent "$_entry" || [ "$_entry" = "$STAGE/owner" ] || return 1
            done
            rm -f "$STAGE/owner" || return 1
        fi
        rmdir "$STAGE"
        return $?
    fi
    _known_stage || return 1
    if [ -f "$STAGE/committed" ]; then
        [ ! -e "$STAGE/pending" ] && _walk_plan committed "$STAGE/committed" && _retire_previous || return 1
    elif [ -f "$STAGE/pending" ]; then
        _walk_plan check "$STAGE/pending" && _walk_plan undo "$STAGE/pending" &&
            _walk_plan restored "$STAGE/pending" || return 1
        echo "runtime sync: restored previous files after interrupted upgrade"
    fi
    _clear_stage
}

# 重新读回已发布的受管文件。安装器可切换 updateJson，其他元数据和
# 文件必须与本轮开始时的成品一致，不能只比较两个可能同时变化的副本。
_manifest_start() {
    _regular "$MODDIR/bin/hnc_manifest.sh" && . "$MODDIR/bin/hnc_manifest.sh" &&
        _regular "$1/$SYNC_MANIFEST" &&
        _manifest_digest=$(hnc_manifest_sha256 < "$1/$SYNC_MANIFEST") &&
        hnc_manifest_verify "$1"
}
_verify_release() {
    [ -z "$_manifest_digest" ] || {
        _regular "$HNC_DIR/$SYNC_MANIFEST" &&
            [ "$_manifest_digest" = "$(hnc_manifest_sha256 < "$HNC_DIR/$SYNC_MANIFEST")" ] &&
            hnc_manifest_verify "$HNC_DIR"
    }
}
_publish() {
    if [ "$COUNT" = 0 ]; then fix_perms && _verify_release; return $?; fi
    printf '%s\n' "$COUNT" > "$STAGE/count" && mv "$STAGE/list" "$STAGE/pending" &&
        _walk_plan apply "$STAGE/pending" && _walk_plan verify "$STAGE/pending" &&
        fix_perms && _verify_release && mv "$STAGE/pending" "$STAGE/committed" &&
        _absent "$STAGE/pending" && _regular "$STAGE/committed"
}

# 历史裸快照没有文件摘要，仍须检查那一版的运行必需项和版本元数据。
_pin_required() {
    for _pr_path in $_pin_paths; do
        _regular "$1/$_pr_path" && [ -s "$1/$_pr_path" ] || return 1
    done
}
# 按父目录顺序补齐丢失的路径。每一层都要先排除链接。
_pin_ensure_dir() {
    case "$1" in */*) _pin_ensure_dir "${1%/*}" || return 1 ;; esac
    _ensure_dir "$HNC_DIR/$1" 755
}
_pin_snapshot() {
    rb_known_snapshot "$_pin_prev" && [ "$(cat "$_pin_prev/version")" = "$_pin_good" ] &&
        [ "$(rb_mod_vc "$_pin_prev")" = "$_pin_good" ] && _pin_required "$_pin_prev" &&
        rb_matches_abi "$_pin_prev"
}
_pinned() {
    command -v rb_known_snapshot >/dev/null 2>&1 && rb_safe_home "$HNC_DIR" || return 1
    _pin_bad=$(cat "$HNC_DIR/data/rollback.pinned") &&
        _pin_good=$(cat "$HNC_DIR/data/runtime_version") &&
        rb_norm_vc "$_pin_bad" && [ "$_rb_vc" -gt 0 ] && [ "$_rb_vc" = "$_pin_bad" ] &&
        rb_norm_vc "$_pin_good" && [ "$_rb_vc" -gt 0 ] && [ "$_rb_vc" = "$_pin_good" ] &&
        [ "$_pin_good" != "$_pin_bad" ] || return 1
    _pin_prev="$HNC_DIR/.prev"
    _pin_paths=$(rb_required_paths "$_pin_good" "$HNC_DIR" "$_pin_prev") || return 1
    if ! _absent "$HNC_DIR/module.prop"; then
        _regular "$HNC_DIR/module.prop" && [ "$(rb_mod_vc "$HNC_DIR")" = "$_pin_good" ] || return 1
    fi
    if rb_runtime_ok "$HNC_DIR" && _pin_required "$HNC_DIR" && rb_matches_abi "$HNC_DIR" &&
        { _regular "$HNC_DIR/module.prop" || _absent "$_pin_prev/module.prop"; }; then
        if rb_legacy_release "$HNC_DIR" "$_pin_good" "$_pin_prev" &&
            rb_legacy_release "$_pin_prev" "$_pin_good" "$HNC_DIR"; then
            _pin_ref=
            if _pin_snapshot && rb_legacy_page "$_pin_prev"; then _pin_ref=$_pin_prev; fi
            if rb_legacy_page "$HNC_DIR" "$_pin_ref"; then
                fix_perms
                return $?
            fi
        fi
        if _manifest_start "$HNC_DIR" 2>/dev/null; then
            fix_perms
            return $?
        fi
    fi

    # 缺件只允许来自同版已核验的 .prev，禁止从当前失败包或旧配置目录补。
    # 复用同步事务的预写、身份核验和中断恢复，版本与钉住标记不进入计划。
    _pin_snapshot || return 1
    _manifest_digest=
    if ! rb_legacy_release "$_pin_prev" "$_pin_good" "$HNC_DIR"; then
        _manifest_start "$_pin_prev" || return 1
        _pin_paths=$(sed -n '2,$s/^[^ ]* [^ ]* //p' "$_pin_prev/$SYNC_MANIFEST") || return 1
        _pin_paths="$_pin_paths $SYNC_MANIFEST"
    elif ! rb_legacy_release "$HNC_DIR" "$_pin_good" "$_pin_prev" || ! rb_legacy_page "$_pin_prev"; then
        return 1
    fi
    MODDIR=$_pin_prev
    if [ -z "$_manifest_digest" ]; then
        # 旧包没有文件清单。目录整体丢失时，只补核心程序会缺控制脚本和网页依赖。
        _stage_tree bin 755 && _stage_tree webroot 644 &&
            _pin_ensure_dir daemon/hnc_httpd && _stage_file daemon/hnc_httpd/hnc_httpd 755 || return 1
    else
        for _pin_path in $_pin_paths; do
            _pin_ensure_dir "${_pin_path%/*}" || return 1
            _pin_mode=755
            case "$_pin_path" in webroot/*) _pin_mode=644 ;; esac
            _stage_file "$_pin_path" "$_pin_mode" || return 1
        done
    fi
    if _absent "$HNC_DIR/module.prop"; then _stage_file module.prop 644 || return 1; fi
    _publish && rb_runtime_ok "$HNC_DIR" && _pin_required "$HNC_DIR" || return 1
    echo "runtime sync: repaired pinned version $_pin_good from .prev"
}

_sync() {
    echo "runtime sync: $MODDIR -> $HNC_DIR"
    _mod_bn=${MODDIR##*/}
    if [ -e "$MODDIR/update" ] && [ -n "$_mod_bn" ] && [ -d "${HNC_MODULES_UPDATE_ROOT:-/data/adb/modules_update}/$_mod_bn" ]; then
        echo "runtime sync: live update staged, defer publication until reboot"
        return 0
    fi
    # 设备上的发布一律要求清单，独立使用的历史裸目录不带包标记。
    if [ "$HNC_DIR" = /data/local/hnc ] || ! _absent "$MODDIR/bin/hnc_pkg_abi" ||
        ! _absent "$MODDIR/$SYNC_MANIFEST" || ! _absent "$MODDIR/bin/hnc_manifest.sh"; then
        _manifest_start "$MODDIR" || { echo "runtime sync: module manifest verification failed"; return 1; }
    fi
    _dir "$MODDIR/daemon" && _dir "$MODDIR/daemon/hnc_httpd" &&
        _regular "$MODDIR/daemon/hnc_httpd/hnc_httpd" && [ -s "$MODDIR/daemon/hnc_httpd/hnc_httpd" ] || return 1
    if [ "${HNC_RB_DEFER_VERSION:-}" = 1 ]; then
        _regular "$MODDIR/module.prop" && _regular "$MODDIR/bin/hnc_watchdog" && [ -s "$MODDIR/bin/hnc_watchdog" ] &&
            _dir "$MODDIR/webroot" && _regular "$MODDIR/webroot/index.html" && [ -s "$MODDIR/webroot/index.html" ] &&
            _dir "$HNC_DIR/data" || return 1
        SYNC_VERSION=$(sed -n '/^versionCode=/{s/^versionCode=//p;q;}' "$MODDIR/module.prop" | tr -d ' \t\r\n')
        case "$SYNC_VERSION" in ''|*[!0-9]*) return 1 ;; esac
    fi
    _ensure_dir "$HNC_DIR/daemon" 755 && _ensure_dir "$HNC_DIR/daemon/hnc_httpd" 755 &&
        _stage_tree bin 755 || return 1
    if ! _absent "$MODDIR/webroot"; then _stage_tree webroot 644 || return 1; fi
    _stage_file daemon/hnc_httpd/hnc_httpd 755 || return 1
    if ! _absent "$MODDIR/module.prop"; then _stage_file module.prop 644 || return 1; fi
    if [ "${HNC_RB_DEFER_VERSION:-}" = 1 ]; then _stage_file data/runtime_version 600 || return 1; fi
    _publish
}

_sync_lock || { echo "runtime sync: upgrade lock busy"; exit 75; }
_absent "$HNC_DIR/.rollback-runtime" || { echo "runtime sync: rollback in progress"; exit 74; }
_recover || { echo "runtime sync: previous transaction unresolved, preserving files"; exit 74; }
case "$MODE" in recover|finish-empty) exit 0 ;; esac
if [ "$MODE" = perms ]; then
    if ! _pinned; then
        echo "runtime sync: pinned runtime incomplete, no verified matching repair"
        _recover || echo "runtime sync: repair rollback incomplete, preserving journal"
        exit 74
    fi
elif ! _sync; then
    echo "runtime sync: failed, deferring startup"
    _recover || echo "runtime sync: previous files could not be restored, preserving journal"
    exit 74
fi
_recover || { echo "runtime sync: publication could not be verified, preserving journal"; exit 74; }
exit 0
