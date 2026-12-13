#!/system/bin/sh
# 只保存顶层接口偏好并通知正在运行的采集器。开机方式、保活、重试退避与
# 崩溃保护由 service / launcher / watchdog 管理，重绑不清标记、不收编进程。
umask 077
HNC_DIR=${HNC_DIR:-${HNC:-/data/local/hnc}}
export HNC_DIR HNC="$HNC_DIR"
fail() { echo "DPI_REBIND=$1"; exit 1; }

case "$HNC_DIR" in /|*/../*|*/..|*/./*|*/.) fail invalid_path ;; /*) ;; *) fail invalid_path ;; esac
BIN="$HNC_DIR/bin"
RUN="$HNC_DIR/run"
CONFIG="$HNC_DIR/etc/dpi_config.json"
RULES="$HNC_DIR/data/rules.json"
for d in "$HNC_DIR" "$BIN" "$RUN"; do
    [ ! -L "$d" ] && { [ ! -e "$d" ] || [ -d "$d" ]; } || fail invalid_path
done
[ ! -L "$BIN/hnc_env.sh" ] || fail invalid_path
if [ -f "$BIN/hnc_env.sh" ]; then
    . "$BIN/hnc_env.sh"
elif [ -z "${HNC_SKIP_PATH_HARDENING:-}" ] && [ -z "${HNC_TEST_MODE:-}" ]; then
    export PATH="/system/bin:/system/xbin:/vendor/bin:/apex/com.android.runtime/bin:${PATH:-}:/data/adb/ksu/bin:/data/adb/ap/bin:/data/adb/magisk:/data/local/hnc/bin"
fi
[ -d "$RUN" ] || mkdir -m 750 "$RUN" || fail invalid_path

regular_or_missing() {
    [ ! -L "$1" ] && { [ ! -e "$1" ] || [ -f "$1" ]; }
}
if [ "${1:-}" = "--rules-reload" ]; then
    regular_or_missing "$RUN/dpi_rules.reload" || fail reload_failed
    tmp=$(mktemp "$RUN/.dpi_rules.reload.XXXXXX") || fail reload_failed
    if printf '%s\n' "$$" > "$tmp" && mv -f "$tmp" "$RUN/dpi_rules.reload"; then
        echo "ok: DPI rules reload requested"
        exit 0
    fi
    rm -f "$tmp"
    fail reload_failed
fi

# 与 capture.ValidateOptions 的 IFNAMSIZ 和非法字符边界对齐。
valid_target() {
    case "$1" in ''|-*|.*|*..*|*[!A-Za-z0-9_.-]*) return 1 ;; esac
    [ "${#1}" -lt 16 ]
}
request_id=
if [ "${1:-}" = "--request-id" ]; then
    request_id=${2:-}
    [ "${#request_id}" -eq 32 ] || fail invalid_request
    case "$request_id" in *[!0-9a-f]*) fail invalid_request ;; esac
    shift 2
fi
keep=${HNC_DPI_REBIND_KEEP_CONFIG:-0}
if [ "${1:-}" = "--keep-config" ]; then keep=1; shift; fi
target=${1:-auto}
[ "$#" -le 1 ] && valid_target "$target" || fail invalid_iface

# 覆盖读偏好、写配置和等待回执整个事务。无 flock 的 ROM 仍以原子目录
# 串行化，回收时只移动对应旧 PID 的标记，不能删除新持有者。
lock_rebind() {
    local lock="$RUN/dpi_rebind.lock" old now stamp
    regular_or_missing "$lock" || return 1
    if command -v flock >/dev/null 2>&1; then
        exec 8>>"$lock"
        flock -n -x 8 8>&8
        return
    fi
    GUARD="$lock.d"
    if ! mkdir "$GUARD" 2>/dev/null; then
        [ ! -L "$GUARD" ] && [ -d "$GUARD" ] || return 1
        set -- "$GUARD"/owner.*
        [ "$#" -eq 1 ] && [ ! -L "$1" ] || return 1
        if [ -d "$1" ]; then
            old=${1##*.}
            case "$old" in ""|0*|*[!0-9]*) return 1 ;; esac
            [ ! -d "/proc/$old" ] && rmdir "$GUARD/owner.$old" || return 1
        else
            # 在目录已创建但持有者标志还未写入时中断，给初始化保留五秒。
            now=$(date +%s) && stamp=$(stat -c %Y "$GUARD") || return 1
            case "$now:$stamp" in :*|*:|*[!0-9:]*) return 1 ;; esac
            [ "$((now - stamp))" -ge 5 ] || return 1
        fi
        rmdir "$GUARD" && mkdir "$GUARD" || return 1
    fi
    mkdir "$GUARD/owner.$$" || return 1
    trap 'rmdir "$GUARD/owner.$$" 2>/dev/null && rmdir "$GUARD" 2>/dev/null' EXIT
    set -- "$GUARD"/owner.*
    [ "$#" -eq 1 ] && [ "$1" = "$GUARD/owner.$$" ]
}
lock_rebind || fail busy

[ ! -L "$HNC_DIR/data" ] && [ ! -L "$HNC_DIR/etc" ] &&
    regular_or_missing "$CONFIG" || fail invalid_path
saved=kept
if [ "$keep" != 1 ]; then
    if [ "$target" = auto ] && { [ -e "$RULES" ] || [ -L "$RULES" ]; }; then
        regular_or_missing "$RULES" && [ ! -L "$BIN/hnc_json" ] || fail invalid_path
        pinned=$(sh "$BIN/hnc_json" get-top "$RULES" hotspot_iface)
        case $? in 3) pinned="" ;; 0) ;; *) fail config_read_failed ;; esac
        case "$pinned" in
            '""'|''|null|'"null"'|'"auto"') ;;
            \"*\") target=${pinned#\"}; target=${target%\"}; valid_target "$target" || fail invalid_iface ;;
            *) fail invalid_iface ;;
        esac
    fi
    if [ "$target" != auto ]; then
        [ ! -L "$BIN/hnc_json" ] || fail invalid_path
        sh "$BIN/hnc_json" set-top "$CONFIG" iface "$target" str || fail config_write_failed
        [ "$(sh "$BIN/hnc_json" get-top "$CONFIG" iface)" = "\"$target\"" ] || fail config_verify_failed
        saved=saved
    fi
fi
echo "DPI_CONFIG=$saved target=$target"
[ ! -L "$BIN/hnc_dpid" ] && [ -f "$BIN/hnc_dpid" ] && [ -x "$BIN/hnc_dpid" ] || fail client_unavailable
"$BIN/hnc_dpid" -config "$CONFIG" -manual-rebind "$target" -rebind-id "$request_id"
rc=$?
# 旧版 flag 包遇到未知参数退出 2，保留原有进程，不回退到信号清理。
[ "$rc" -ne 2 ] || fail unsupported
exit "$rc"
