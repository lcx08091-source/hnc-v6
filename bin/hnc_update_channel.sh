#!/system/bin/sh
# 由本机模块管理器直接调用。更新源只有两个固定值，不接受自定义地址或模块路径。
# 安装期由 customize.sh 在子 shell 内加载同一套校验和替换逻辑。
_UC_STABLE=https://raw.githubusercontent.com/lcx08091-source/hnc-v6/main/update.json
_UC_DEV=https://raw.githubusercontent.com/lcx08091-source/hnc-v6/dev/update-dev.json
_UC_MODULES=/data/adb/modules
if [ "${HNC_TEST_MODE:-}" = 1 ]; then
    _UC_MODULES=${HNC_MODULES_DIR:-}
else
    # 部分旧 ROM 由 HNC 预置的 BusyBox 提供 awk。
    export PATH=/system/bin:/system/xbin:/vendor/bin:$PATH:/data/adb/ksu/bin:/data/adb/ap/bin:/data/adb/magisk:/data/local/hnc/bin
fi
_UC_LIVE="$_UC_MODULES/hotspot_net_ctl"

# 不执行 module.prop 的内容。重复键、非官方地址和错误 ID 一律拒绝。
_hnc_channel_read() {
    [ -f "$1" ] && [ ! -L "$1" ] || return 1
    awk -v stable="$_UC_STABLE" -v dev="$_UC_DEV" '
        { sub(/\r$/, "") }
        /^[[:space:]]*id[[:space:]]*=/ {
            if (++ids != 1 || $0 != "id=hotspot_net_ctl") bad=1
        }
        /^[[:space:]]*updateJson[[:space:]]*=/ {
            if (++urls != 1) bad=1
            if ($0 == "updateJson=" stable) channel="stable"
            else if ($0 == "updateJson=" dev) channel="dev"
            else bad=1
        }
        END {
            if (bad || ids != 1) exit 1
            print (urls == 1 ? channel : "none")
        }
    ' "$1"
}

# 在原目录下准备副本，保留所有权和权限。管理器若在此期间写入新包则放弃替换。
_hnc_channel_replace() (
    prop="$1/module.prop"
    case "$3" in stable) url="$_UC_STABLE" ;; dev) url="$_UC_DEV" ;; *) exit 1 ;; esac
    [ ! -L "$1" ] && [ ! -L "$prop" ] || exit 1
    tmp=$(mktemp -d "$1/.hnc-channel.XXXXXX") || exit 1
    trap 'rm -f "$tmp/original" "$tmp/new"; rmdir "$tmp"' EXIT
    trap 'exit 1' HUP INT TERM
    cp -p "$prop" "$tmp/original" && cp -p "$tmp/original" "$tmp/new" || exit 1
    [ "$(_hnc_channel_read "$tmp/original")" = "$2" ] || exit 1
    cr=$(printf '\r')
    sed "s|^updateJson=[^$cr]*|updateJson=$url|" "$tmp/original" > "$tmp/new" || exit 1
    [ "$(_hnc_channel_read "$tmp/new")" = "$3" ] || exit 1
    if [ "$1" = "$_UC_LIVE" ]; then
        [ ! -e "$1/disable" ] && [ ! -e "$1/remove" ] && [ ! -e "$1/update" ] &&
            [ ! -e "${_UC_MODULES%/*}/modules_update/hotspot_net_ctl/module.prop" ] || exit 1
    fi
    [ ! -L "$1" ] && [ ! -L "$prop" ] && cmp -s "$tmp/original" "$prop" && mv -f "$tmp/new" "$prop" || exit 1
    [ "$(_hnc_channel_read "$prop")" = "$3" ]
)

# 不另存订阅标记。只有同 ID 的旧模块明确选择了官方 Dev 地址才继承。
# 新装、卸载后重装及第三方地址均保持安装包的稳定源。32 位包没有 OTA。
hnc_channel_inherit() (
    target=stable
    [ -n "$_UC_MODULES" ] && [ ! -L "$1" ] || return 0
    [ "$(cat "$1/bin/hnc_pkg_abi" 2>/dev/null)" = arm64-v8a ] || return 0
    current=$(_hnc_channel_read "$1/module.prop") || return 0
    [ "$current" != none ] || return 0
    if [ "$1" != "$_UC_LIVE" ] && [ ! -L "$_UC_LIVE" ] &&
        [ ! -e "$_UC_LIVE/disable" ] && [ ! -e "$_UC_LIVE/remove" ] &&
        [ "$(_hnc_channel_read "$_UC_LIVE/module.prop")" = dev ]; then
        target=dev
    fi
    [ "$current" = "$target" ] || _hnc_channel_replace "$1" "$current" "$target"
)

_hnc_channel_reply() {
    ok=true
    rc=0
    if [ -n "${2:-}" ]; then ok=false; rc=1; fi
    printf '{"ok":%s,"channel":"%s","available":%s,"error":"%s"}\n' "$ok" "$channel" "$1" "${2:-}"
    exit "$rc"
}

_hnc_channel_main() {
    channel=stable
    [ "${HNC_TEST_MODE:-}" = 1 ] || [ "$(id -u)" = 0 ] || _hnc_channel_reply false '需要本机 root 权限'
    [ -n "$_UC_MODULES" ] && [ ! -L "$_UC_LIVE" ] || _hnc_channel_reply false '模块目录异常'
    [ "$#" = 1 ] || _hnc_channel_reply false '请指定 status、stable 或 dev'
    case "$1" in status|stable|dev) ;; *) _hnc_channel_reply false '不支持的更新通道' ;; esac
    current=$(_hnc_channel_read "$_UC_LIVE/module.prop") || _hnc_channel_reply false '未找到官方模块或更新地址异常'
    [ "$current" != dev ] || channel=dev
    [ ! -e "$_UC_LIVE/disable" ] && [ ! -e "$_UC_LIVE/remove" ] || _hnc_channel_reply false '请先启用 HNC 模块'
    [ ! -e "$_UC_LIVE/update" ] && [ ! -e "${_UC_MODULES%/*}/modules_update/hotspot_net_ctl/module.prop" ] ||
        _hnc_channel_reply false '更新待生效，请重启后再切换'
    case "$(cat "$_UC_LIVE/bin/hnc_pkg_abi" 2>/dev/null)" in
        arm64-v8a) ;;
        armeabi-v7a)
            [ "$1" != status ] || _hnc_channel_reply false
            _hnc_channel_reply false '32 位包不支持管理器在线更新' ;;
        *) _hnc_channel_reply false '无法确认模块架构' ;;
    esac
    [ "$current" != none ] || _hnc_channel_reply false '该模块未启用在线更新'
    if [ "$1" != status ] && [ "$1" != "$channel" ]; then
        _hnc_channel_replace "$_UC_LIVE" "$channel" "$1" || _hnc_channel_reply false '更新地址写入或校验失败，请重试'
        channel=$1
    fi
    _hnc_channel_reply true
}

case "${0##*/}" in
    hnc_update_channel.sh) _hnc_channel_main "$@" 2>/dev/null ;;
esac
