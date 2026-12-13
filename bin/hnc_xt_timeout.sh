#!/system/bin/sh
# 调用者先按当前 PATH 设置 _HC_TIMEOUT。加载一次即可供双栈各次读写使用。
# Toybox 0.8.9 默认建进程组时，命令已执行也可能返回 127。每轮只探测一次，
# 仅对直接调用的 xtables 使用已确认支持的前台模式，写入失败不能重试。
_hnc_xt_foreground() {
    # 兼容统计命令的 -k 1 2。保留 sh、env 等外层命令原有的进程组超时。
    local xt=$2
    [ "$1" != -k ] || xt=$4
    case "${xt##*/}" in
        iptables|ip6tables|iptables-restore|ip6tables-restore) set -- --foreground "$@" ;;
    esac
    "$_HC_TOYBOX_TIMEOUT" "$@"
}

_hnc_xt_timeout_init() {
    local help rc=0
    case "$_HC_TIMEOUT" in */timeout) ;; *) return 0 ;; esac
    help=$("$_HC_TIMEOUT" --help 2>&1) || rc=$?
    # 部分 Toybox 输出完整帮助后返回 125。
    case "$rc:$help" in 0:Toybox\ *|125:Toybox\ *) ;; *) return 0 ;; esac
    if printf '%s\n' "$help" | awk '
        NR==1 && $1=="Toybox" && $2~/^[0-9]/ && $3=="multicall" && $4=="binary" {toy=1}
        $1=="usage:" && $2=="timeout" {cmd=1}
        $1=="--foreground" {flag=1}
        END {exit !(toy && cmd && flag)}
    '; then
        _HC_TOYBOX_TIMEOUT=$_HC_TIMEOUT
        _HC_TIMEOUT=_hnc_xt_foreground
    fi
}

_hnc_xt_timeout_init
