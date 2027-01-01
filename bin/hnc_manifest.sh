#!/system/bin/sh
# 安装、发布和旧版修复共用同一份清单。摘要来自构建时的成品，
# 不能在设备上枚举幸存文件重建。校验不替代下载时对整包的来源核对。
# 早期引导环境可能只提供多调用工具，尚未为各 applet 创建独立入口。
hnc_manifest_sha256() {
    if command -v sha256sum >/dev/null 2>&1; then
        sha256sum "$@"
    elif command -v busybox >/dev/null 2>&1; then
        busybox sha256sum "$@"
    elif command -v toybox >/dev/null 2>&1; then
        toybox sha256sum "$@"
    else
        return 1
    fi
}
hnc_manifest_verify() (
    [ ! -L "$1" ] && cd "$1" || exit 1
    export LC_ALL=C
    IFS=' '
    [ ! -L bin ] && [ -d bin ] || exit 1
    _hm_file=bin/hnc_runtime.manifest
    for _hm_f in module.prop bin/hnc_pkg_abi "$_hm_file"; do
        [ ! -L "$_hm_f" ] && [ -f "$_hm_f" ] && [ -s "$_hm_f" ] || exit 1
    done
    read -r _hm_format _hm_abi _hm_code _hm_prop _hm_sum < "$_hm_file" || exit 1
    [ "$_hm_format" = hnc-runtime-v1 ] && [ "$_hm_abi" = "$(cat bin/hnc_pkg_abi)" ] || exit 1
    case "$_hm_abi" in arm64-v8a|armeabi-v7a) ;; *) exit 1 ;; esac
    case "$_hm_code" in ''|*[!0-9]*) exit 1 ;; esac
    [ "$_hm_code" = "$(sed -n 's/^versionCode=//p' module.prop)" ] || exit 1
    _hm_actual=$(sed '/^updateJson=/d' module.prop | hnc_manifest_sha256) &&
        [ "${_hm_actual%% *}" = "$_hm_prop" ] || exit 1
    _hm_actual=$(sed '1d' "$_hm_file" | hnc_manifest_sha256) &&
        [ "${_hm_actual%% *}" = "$_hm_sum" ] || exit 1

    set --
    _hm_sizes= _hm_hashes= _hm_sep=
    {
        read -r _hm_header || exit 1
        while read -r _hm_size _hm_sha _hm_path || [ -n "$_hm_size$_hm_sha$_hm_path" ]; do
            case "$_hm_path" in bin/*|daemon/hnc_httpd/hnc_httpd|webroot/*) ;; *) exit 1 ;; esac
            case "/$_hm_path/" in *//*|*/.*|*[!a-zA-Z0-9_./@+-]*) exit 1 ;; esac
            _hm_dir=${_hm_path%/*}
            while :; do
                [ ! -L "$_hm_dir" ] && [ -d "$_hm_dir" ] || exit 1
                case "$_hm_dir" in */*) _hm_dir=${_hm_dir%/*} ;; *) break ;; esac
            done
            if [ -L "$_hm_path" ] || [ ! -f "$_hm_path" ] || [ ! -s "$_hm_path" ]; then
                echo "runtime: missing or invalid $_hm_path" >&2
                exit 1
            fi
            set -- "$@" "$_hm_path"
            _hm_sizes="$_hm_sizes$_hm_sep$_hm_size"
            _hm_hashes="$_hm_hashes$_hm_sep$_hm_sha  $_hm_path"
            _hm_sep='
'
        done
    } < "$_hm_file"
    # 一次传递全部路径，避免在早期引导阶段逐个启动校验工具。
    for _hm_need in bin/hnc_pkg_abi bin/hnc_dpid bin/hnc_watchdog daemon/hnc_httpd/hnc_httpd webroot/index.html webroot/js/core.js; do
        case " $* " in *" $_hm_need "*) ;; *) exit 1 ;; esac
    done
    _hm_actual=$(stat -c %s "$@") && [ "$_hm_actual" = "$_hm_sizes" ] &&
        _hm_actual=$(hnc_manifest_sha256 "$@") && [ "$_hm_actual" = "$_hm_hashes" ]
)
