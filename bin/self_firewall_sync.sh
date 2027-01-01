#!/system/bin/sh
# self_firewall_sync.sh — HNC v6.x 本机应用防火墙 (HNC_SELF_UID) 与本机 DNS 拦截 (HNC_SELF_DNS) 同步器
#
# 用法:
#   sh bin/self_firewall_sync.sh apply [--dry-run]   # 从 data/self_firewall.json 恢复双栈 OUTPUT 规则(空规则自动拆链)
#   sh bin/self_firewall_sync.sh flush [--dry-run]   # 干净摘除并销毁 HNC_SELF_UID / HNC_SELF_DNS 双栈子链
#
# 安全铁律:
#   1. 硬性拒绝 appId = uid % 100000 < 10000 及受保护的 Root 管理器 / WebView / 宿主包名(含多用户与 SDK 沙盒反查);
#   2. HNC_SELF_UID 首条仅放行 -o lo -j RETURN (严禁无目的地址豁免 8443,8444,8080 导致公网端口穿透);
#   3. appId 在 10000..19999 (含多用户/双开) 自动协同封禁 SDK Sandbox (uid + 10000);
#   4. HNC_SELF_DNS 仅在 filter/OUTPUT 对 UDP/TCP :53 执行标签长度前缀 hex -j DROP (严禁 REJECT / :853 / mangle);
#   5. 通过内存管道调用 iptables-restore / ip6tables-restore -w 2 --noflush, 零 run/ tmpfs 常驻文件。

[ -z "${HNC_SKIP_PATH_HARDENING:-}" ] && [ -z "${HNC_TEST_MODE:-}" ] && export PATH=/system/bin:/system/xbin:/vendor/bin:${PATH:-}:/data/local/hnc/bin

HNC_DIR=${HNC_DIR:-/data/local/hnc}
if [ -f "$HNC_DIR/bin/hnc_env.sh" ]; then
    . "$HNC_DIR/bin/hnc_env.sh"
elif [ -f "${0%/*}/hnc_env.sh" ]; then
    . "${0%/*}/hnc_env.sh"
fi

umask 077
export LC_ALL=C
SF_JSON="$HNC_DIR/data/self_firewall.json"
SF_PKGS_LIST="${HNC_PACKAGES_LIST:-/data/system/packages.list}"
SF_LOCK="$HNC_DIR/run/self_firewall.lock"
LOG="$HNC_DIR/logs/service.log"

SF_MODE="apply"
SF_DRY=0
for _arg in "$@"; do
    case "$_arg" in
        apply) SF_MODE="apply" ;;
        flush|remove|clean|off) SF_MODE="flush" ;;
        --dry-run) SF_DRY=1 ;;
        *)
            echo "Usage: $0 {apply|flush} [--dry-run]" >&2
            exit 2
            ;;
    esac
done
unset _arg

sf_log() {
    [ ! -L "$HNC_DIR/logs" ] && [ ! -L "$LOG" ] && { [ ! -e "$LOG" ] || [ -f "$LOG" ]; } || return 0
    [ -d "$HNC_DIR/logs" ] || mkdir -p "$HNC_DIR/logs" 2>/dev/null || true
    echo "$(date '+%Y-%m-%d %H:%M:%S' 2>/dev/null) [self_firewall] $*" >> "$LOG" 2>/dev/null || true
}

sf_is_wait_flag_err() {
    case "$(printf '%s' "$1" | tr 'A-Z' 'a-z')" in
        *unknown\ option*|*unrecognized\ option*|*invalid\ option*|*option\ \"-w\"*|*option\ \'-w\'*|*wait*interval*)
            return 0
            ;;
    esac
    return 1
}

sf_is_xt_string_unsupported() {
    case "$(printf '%s' "$1" | tr 'A-Z' 'a-z')" in
        *xt_string*|*ipt_string*|*ip6t_string*|*string*|*couldn\'t\ load\ match*|*no\ chain/target/match\ by\ that\ name*)
            return 0
            ;;
    esac
    return 1
}

sf_is_ipv6_unsupported() {
    _sf6_m=$(printf '%s' "$1" | tr 'A-Z' 'a-z')
    case "$_sf6_m" in
        *ip6tables\ not\ found*|*ip6tables-restore\ not\ found*|*address\ family\ not\ supported*|*eafnosupport*|*table\ does\ not\ exist*|*table\ \'filter\'\ does\ not\ exist*|*table\ \`filter\'\ does\ not\ exist*)
            unset _sf6_m
            return 0
            ;;
        *ip6_tables*|*ip6table_filter*)
            case "$_sf6_m" in
                *does\ not\ exist*|*no\ such\ file*|*not\ found*)
                    unset _sf6_m
                    return 0
                    ;;
            esac
            ;;
    esac
    unset _sf6_m
    return 1
}

IPT=${HNC_IPT:-"iptables -w 2"}
IP6T=${HNC_IP6T:-"ip6tables -w 2"}
IPT_RESTORE=${HNC_IPT_RESTORE:-"iptables-restore"}
IP6T_RESTORE=${HNC_IP6T_RESTORE:-"ip6tables-restore"}

if [ -z "${HNC_TEST_MODE:-}" ] && [ "$SF_DRY" != 1 ]; then
    if [ -z "${HNC_IPT:-}" ] && command -v iptables >/dev/null 2>&1; then
        iptables -w 2 -t filter -L -n >/dev/null 2>&1 || [ "$?" != 2 ] || IPT=iptables
    fi
    if [ -z "${HNC_IP6T:-}" ] && command -v ip6tables >/dev/null 2>&1; then
        ip6tables -w 2 -t filter -L -n >/dev/null 2>&1 || [ "$?" != 2 ] || IP6T=ip6tables
    fi
fi

SF_V6_OK=0
if [ "$SF_DRY" = "1" ]; then
    SF_V6_OK=1
elif [ -n "${HNC_IP6T:-}" ] || [ -n "${HNC_IP6T_RESTORE:-}" ]; then
    SF_V6_OK=1
elif command -v "${IP6T%% *}" >/dev/null 2>&1; then
    # shellcheck disable=SC2086
    _sf_v6_probe=$($IP6T -t filter -L -n 2>&1 >/dev/null)
    if [ $? -eq 0 ]; then
        SF_V6_OK=1
    elif ! sf_is_ipv6_unsupported "$_sf_v6_probe"; then
        SF_V6_OK=1
    fi
    unset _sf_v6_probe
fi

# self_firewall.lock 是开机脚本私锁。沿用 Go 的目录身份与 5 秒
# 初始化宽限，绝不清理 Go 和 hnc_json 共用的 run/json.lock。
SF_LOCK_ID=""
sf_dir_id() {
    [ ! -L "$1" ] && [ -d "$1" ] || return 1
    stat -c '%d:%i' "$1" 2>/dev/null
}

sf_owner() {
    for _sfo_file in "$1"/* "$1"/.[!.]* "$1"/..?*; do
        [ ! -L "$_sfo_file" ] || return 1
        [ -e "$_sfo_file" ] || continue
        case "$_sfo_file" in "$1/pid"|"$1/ts") ;; *) return 1 ;; esac
        [ -f "$_sfo_file" ] && [ "$(stat -c %s "$_sfo_file")" -le 64 ] || return 1
    done
    [ -f "$1/pid" ] || return 0
    head -c 64 "$1/pid" 2>/dev/null
}

sf_abandoned() {
    if [ -z "$2" ]; then
        _sfa_mt=$(stat -c %Y "$1") || return 1
        _sfa_now=$(date +%s) || return 1
        case "$_sfa_mt:$_sfa_now" in *[!0-9:]*|:*|*:) return 1 ;; esac
        [ "$((_sfa_now - _sfa_mt))" -ge 5 ]
        return
    fi
    case "$2" in 0*|*[!0-9]*) return 1 ;; esac
    [ "$2" -le 2147483647 ] 2>/dev/null || return 1
    if _sfa_status=$(kill -0 "$2" 2>&1); then return 1; fi
    # 权限不足或 /proc 不可见，不是进程退出的证据。
    case "$_sfa_status" in *"No such process"*|*"no such process"*) return 0 ;; esac
    return 1
}

sf_remove_owned() {
    [ -n "$1" ] && [ "$(sf_dir_id "$SF_LOCK")" = "$1" ] || return 1
    # 进入已经验证的目录，在被替换时也不会越过目录边界删除新持有者文件。
    (
        cd "$SF_LOCK" || exit 1
        [ "$(sf_dir_id .)" = "$1" ] || exit 1
        _sfo_now=$(sf_owner .) && [ "$_sfo_now" = "$2" ] || exit 1
        rm -f ./ts ./pid
    ) || return 1
    [ "$(sf_dir_id "$SF_LOCK")" = "$1" ] && rmdir "$SF_LOCK" 2>/dev/null
}

sf_reclaim() {
    _sfr_id=$(sf_dir_id "$SF_LOCK") || return 1
    _sfr_pid=$(sf_owner "$SF_LOCK") || return 1
    sf_abandoned "$SF_LOCK" "$_sfr_pid" || return 1
    _sfr_guard="$SF_LOCK.reclaim"
    if ! mkdir "$_sfr_guard" 2>/dev/null; then
        if [ ! -L "$_sfr_guard" ] && [ -d "$_sfr_guard" ] && sf_abandoned "$_sfr_guard" ""; then
            rmdir "$_sfr_guard" 2>/dev/null || true
        fi
        return 1
    fi
    _sfr_rc=1
    if sf_abandoned "$SF_LOCK" "$_sfr_pid" && sf_remove_owned "$_sfr_id" "$_sfr_pid"; then _sfr_rc=0; fi
    rmdir "$_sfr_guard" 2>/dev/null || true
    return "$_sfr_rc"
}

sf_held() {
    [ "$SF_DRY" = 1 ] && return 0
    [ "$(sf_dir_id "$SF_LOCK")" = "$SF_LOCK_ID" ] && [ "$(sf_owner "$SF_LOCK")" = "$$" ]
}

sf_lock() {
    [ "$SF_DRY" = 1 ] && return 0
    [ ! -L "$HNC_DIR/run" ] && mkdir -p "$HNC_DIR/run" 2>/dev/null || return 1
    _sf_n=0
    while ! mkdir "$SF_LOCK" 2>/dev/null; do
        [ ! -L "$SF_LOCK" ] && [ -d "$SF_LOCK" ] || return 1
        sf_reclaim && continue
        _sf_n=$((_sf_n + 1))
        [ "$_sf_n" -ge 30 ] && return 1
        sleep 0.1 2>/dev/null || sleep 1
    done
    SF_LOCK_ID=$(sf_dir_id "$SF_LOCK") || return 1
    if ! (set -C; echo "$$" > "$SF_LOCK/pid") 2>/dev/null; then
        sf_remove_owned "$SF_LOCK_ID" "" || true
        return 1
    fi
    if ! (set -C; date +%s > "$SF_LOCK/ts") 2>/dev/null; then
        sf_remove_owned "$SF_LOCK_ID" "$$" || true
        return 1
    fi
    sf_held
}

sf_unlock() {
    [ "$SF_DRY" = 1 ] && return 0
    sf_remove_owned "$SF_LOCK_ID" "$$" || true
}

if ! sf_lock; then
    sf_log "WARN: self_firewall.lock timeout"
    echo "SELF_FIREWALL=lock_timeout"
    exit 11
fi
SF_TMP=""
sf_cleanup() {
    if [ -n "$SF_TMP" ] && [ ! -L "$SF_TMP" ]; then
        rm -f "$SF_TMP/config" "$SF_TMP/packages" "$SF_TMP/state"
        rmdir "$SF_TMP" 2>/dev/null || true
    fi
    sf_unlock
}
trap sf_cleanup EXIT
trap 'exit 129' HUP
trap 'exit 130' INT
trap 'exit 143' TERM

SF_LAST_ERR=""
_SF_RC=0

sf_run_ipt() {
    if [ "$SF_DRY" = "1" ]; then
        echo "DRY: $*"
        return 0
    fi
    SF_LAST_ERR=$("$@" 2>&1 >/dev/null)
}

# 与 Go 同步器一致。只有明确不存在才是幂等撤销，普通执行错误保留到最终回执。
sf_absent() {
    _sfa_msg=$(printf '%s' "$SF_LAST_ERR" | tr 'A-Z' 'a-z')
    case "$_sfa_msg" in
        *"no chain/target/match"*|*"chain does not exist"*|*"chain_delete failed (no such file or directory)"*) return 0 ;;
        *"bad rule (does a matching rule exist"*|*"rule_delete failed (no such file or directory)"*|*"already detached"*) [ "$1" = -D ] && return 0 ;;
    esac
    return 1
}

sf_detach_error() {
    if [ "$_sfd_family" = 6 ] && sf_is_ipv6_unsupported "$SF_LAST_ERR"; then return 0; fi
    sf_log "ERROR: $_sfd_ipt $1 $_sfd_ch failed: $SF_LAST_ERR"
    _SF_RC=1
}

sf_check_cleanup() {
    [ "$_SF_RC" = 0 ] && return 0
    echo "SELF_FIREWALL=error reason=cleanup"
    exit "$_SF_RC"
}

_sf_restore_with_wait_fallback() {
    _sfw_bin="$1"
    _sfw_data="$2"
    # shellcheck disable=SC2086
    _sfw_err=$(printf '%s' "$_sfw_data" | $_sfw_bin -w 2 --noflush 2>&1 >/dev/null)
    _sfw_rc=$?
    if [ "$_sfw_rc" -eq 0 ]; then
        SF_LAST_ERR=""
        return 0
    fi
    if [ "$_sfw_rc" -eq 2 ] || sf_is_wait_flag_err "$_sfw_err"; then
        # shellcheck disable=SC2086
        _sfw_err2=$(printf '%s' "$_sfw_data" | $_sfw_bin --noflush 2>&1 >/dev/null)
        _sfw_rc2=$?
        if [ "$_sfw_rc2" -eq 0 ]; then
            SF_LAST_ERR=""
            return 0
        fi
        SF_LAST_ERR="${_sfw_err2:-$_sfw_err}"
        return "$_sfw_rc2"
    fi
    SF_LAST_ERR="$_sfw_err"
    return "$_sfw_rc"
}

sf_pipe_restore() {
    sf_check_sources
    _sfr_bin="$1"
    _sfr_payload="$2"
    if [ "$SF_DRY" = "1" ]; then
        printf 'DRY_RESTORE(%s):\n%s' "$_sfr_bin" "$_sfr_payload"
        return 0
    fi
    _sfr_cmd0="${_sfr_bin%% *}"
    if ! command -v "$_sfr_cmd0" >/dev/null 2>&1 && [ ! -x "$_sfr_cmd0" ]; then
        SF_LAST_ERR="$_sfr_cmd0 not found"
        return 127
    fi
    _sf_restore_with_wait_fallback "$_sfr_bin" "$_sfr_payload" && return 0
    _sfr_orig_err="$SF_LAST_ERR"
    case "$_sfr_payload" in
        *REJECT*)
            _sfr_drop=$(printf '%s' "$_sfr_payload" | sed -e 's/-j REJECT --reject-with [^ ]*/-j DROP/g' -e 's/-j REJECT$/-j DROP/g')
            if [ "$_sfr_drop" != "$_sfr_payload" ]; then
                _sf_restore_with_wait_fallback "$_sfr_bin" "$_sfr_drop" && return 0
            fi
            ;;
    esac
    [ -n "$SF_LAST_ERR" ] || SF_LAST_ERR="$_sfr_orig_err"
    return 1
}

sf_detach_chain_one() {
    # 前一族已返回时，后续清理不能撤销在此期间更新的配置。
    [ "$SF_MODE" = flush ] || sf_still_current
    _sfd_ipt="$1"
    _sfd_ch="$2"
    _sfd_family="$3"
    _sfd_i=0
    while [ "$_sfd_i" -lt 16 ]; do
        # shellcheck disable=SC2086
        if ! sf_run_ipt $_sfd_ipt -t filter -D OUTPUT -j "$_sfd_ch"; then
            if ! sf_absent -D; then sf_detach_error -D; return 1; fi
            break
        fi
        _sfd_i=$((_sfd_i + 1))
        [ "$SF_DRY" = "1" ] && break
    done
    for _sfd_op in -F -X; do
        # shellcheck disable=SC2086
        if ! sf_run_ipt $_sfd_ipt -t filter "$_sfd_op" "$_sfd_ch" && ! sf_absent "$_sfd_op"; then
            sf_detach_error "$_sfd_op"
            return 1
        fi
    done
    return 0
}

sf_ensure_link_one() {
    sf_check_sources
    _sfl_ipt="$1"
    _sfl_ch="$2"
    [ -n "$_sfl_ipt" ] || { SF_LAST_ERR="empty iptables cmd"; return 1; }
    if [ "$SF_DRY" = "1" ]; then
        echo "DRY: $_sfl_ipt -t filter -I OUTPUT 1 -j $_sfl_ch"
        return 0
    fi
    _sfl_cmd0="${_sfl_ipt%% *}"
    if ! command -v "$_sfl_cmd0" >/dev/null 2>&1 && [ ! -x "$_sfl_cmd0" ]; then
        SF_LAST_ERR="$_sfl_cmd0 not found"
        return 127
    fi
    SF_LAST_ERR=""
    # shellcheck disable=SC2086
    if $_sfl_ipt -t filter -C OUTPUT -j "$_sfl_ch" >/dev/null 2>&1; then
        return 0
    fi
    # shellcheck disable=SC2086
    $_sfl_ipt -t filter -N "$_sfl_ch" >/dev/null 2>&1 || true
    # shellcheck disable=SC2086
    _sfl_err=$($_sfl_ipt -t filter -I OUTPUT 1 -j "$_sfl_ch" 2>&1 >/dev/null)
    _sfl_rc=$?
    if [ "$_sfl_rc" -ne 0 ]; then
        SF_LAST_ERR="$_sfl_err"
        return "$_sfl_rc"
    fi
    return 0
}

sf_flush_all() {
    sf_detach_chain_one "$IPT" HNC_SELF_UID 4
    sf_detach_chain_one "$IPT" HNC_SELF_DNS 4
    if [ "$SF_V6_OK" = "1" ]; then
        sf_detach_chain_one "$IP6T" HNC_SELF_UID 6
        sf_detach_chain_one "$IP6T" HNC_SELF_DNS 6
    fi
}

if [ "$SF_MODE" = "flush" ]; then
    sf_flush_all
    sf_check_cleanup
    sf_log "flushed HNC_SELF_UID and HNC_SELF_DNS"
    echo "SELF_FIREWALL=off"
    exit 0
fi

# apply 只能用完整、受限、同一代的普通文件。解析失败不能代替空规则；
# 直接 flush 仍是独立的明确撤销入口。
sf_invalid() {
    echo "SELF_FIREWALL=error reason=$1"
    exit 14
}
sf_check_locks() {
    [ "$SF_DRY" = 1 ] && return 0
    if ! sf_held || [ -e "$HNC_DIR/run/json.lock" ] || [ -L "$HNC_DIR/run/json.lock" ]; then
        echo "SELF_FIREWALL=lock_timeout"
        exit 11
    fi
}
sf_check_locks
sf_identity() {
    [ ! -L "${1%/*}" ] && [ ! -L "$1" ] && [ -f "$1" ] && [ -r "$1" ] || return 1
    stat -c '%d:%i:%s:%Y' "$1" 2>/dev/null
}
sf_snapshot() {
    _sfs_id=$(sf_identity "$1") || return 1
    _sfs_size=${_sfs_id%:*}
    _sfs_size=${_sfs_size##*:}
    [ "$_sfs_size" -gt 0 ] && [ "$_sfs_size" -le "$3" ] || return 1
    if command -v timeout >/dev/null 2>&1; then
        timeout 5 head -c "$(($3 + 1))" "$1" > "$2" || return 1
    else
        head -c "$(($3 + 1))" "$1" > "$2" || return 1
    fi
    [ "$_sfs_id" = "$(sf_identity "$1")" ] && [ "$_sfs_size" = "$(stat -c %s "$2")" ] || return 1
    printf '%s\n' "$_sfs_id"
}

[ ! -L "$HNC_DIR/run" ] && mkdir -p "$HNC_DIR/run" || sf_invalid directory
SF_TMP=$(mktemp -d "$HNC_DIR/run/.self-firewall.XXXXXX") || sf_invalid temporary
SF_CONFIG_ID=$(sf_snapshot "$SF_JSON" "$SF_TMP/config" 16777216) || sf_invalid config
SF_GUARD="$HNC_DIR/bin/json_guard.sh"
[ -f "$SF_GUARD" ] || SF_GUARD="${0%/*}/json_guard.sh"
[ -f "$SF_GUARD" ] && [ ! -L "$SF_GUARD" ] &&
    sh "$SF_GUARD" "$SF_TMP/config" >/dev/null 2>&1 || sf_invalid syntax

_SF_PKGS_IN=/dev/null
_SF_PKGS_ID=""
_SF_SKIP_PACKAGES=0
if [ "$SF_DRY" = 1 ] && [ -n "${HNC_TEST_MODE:-}" ] && [ -z "${HNC_PACKAGES_LIST:-}" ]; then
    # 无 Android 系统包表的离线测试只输出预览，不准用于真实下发。
    _SF_SKIP_PACKAGES=1
elif _SF_PKGS_ID=$(sf_snapshot "$SF_PKGS_LIST" "$SF_TMP/packages" 16777216); then
    _SF_PKGS_IN="$SF_TMP/packages"
fi

sf_detect_cell_only_vpn() {
    if [ "${HNC_SELF_FW_CELL_VPN:-}" = "1" ]; then
        return 0
    fi
    if [ "${HNC_SELF_FW_CELL_VPN:-}" = "0" ]; then
        return 1
    fi
    if [ -n "${HNC_TEST_MODE:-}" ] && [ -z "${HNC_SELF_FW_ROUTES_TEXT:-}" ]; then
        return 1
    fi
    _sfr_ap=""
    if sf_snapshot "$HNC_DIR/run/hnc_state" "$SF_TMP/state" 128 >/dev/null; then
        _sfr_st=$(cat "$SF_TMP/state" 2>/dev/null)
        case "$_sfr_st" in
            ACTIVE:*) _sfr_ap=${_sfr_st#ACTIVE:} ;;
        esac
    fi
    _sfr_txt=""
    if [ -n "${HNC_SELF_FW_ROUTES_TEXT:-}" ]; then
        _sfr_txt="$HNC_SELF_FW_ROUTES_TEXT"
    elif command -v ip >/dev/null 2>&1; then
        _sfr_txt="$(ip -4 route show table all 2>/dev/null; ip -6 route show table all 2>/dev/null)"
    fi
    if [ -z "$_sfr_txt" ] && [ -r /proc/net/route ]; then
        _sfr_txt=$(awk 'NR>1 && $2=="00000000" && $8=="00000000" { print "default dev " $1 }' /proc/net/route 2>/dev/null)
    fi
    [ -n "$_sfr_txt" ] || { unset _sfr_ap _sfr_st _sfr_txt; return 1; }

    printf '%s\n' "$_sfr_txt" | awk -v ap="$_sfr_ap" '
        {
            r0 = $1
            if (r0 == "unicast") r0 = $2
            if (r0 != "default" && r0 != "0.0.0.0/0" && r0 != "0.0.0.0/1" && r0 != "128.0.0.0/1" && r0 != "::/0" && r0 != "::/1" && r0 != "8000::/1") {
                next
            }
            for (i = 1; i < NF; i++) {
                if ($i == "dev") {
                    d = $(i + 1)
                    if (d == "" || d == "lo") continue
                    if (d ~ /^(tun[0-9]+|tap[0-9]+|ppp[0-9]+|wg[0-9]+|ipsec[0-9a-z_]*|xfrm[0-9]+|tailscale[0-9]*|utun[0-9]*|sing_tun[0-9]*|Meta)$/) {
                        has_vpn = 1
                        continue
                    }
                    p = d
                    sub(/^v4-/, "", p)
                    sub(/^clat4-/, "", p)
                    if ((ap != "" && (d == ap || p == ap)) || d ~ /^(ap[0-9]*|ap_br_[a-z0-9_]+|softap[0-9]+|swlan[0-9]+)$/) {
                        continue
                    }
                    if (p ~ /^(rmnet|ccmni|seth_|sipa_eth|gti[0-9]|wwan)/ || d ~ /^clat4/) {
                        has_cell = 1
                    } else if (p ~ /^(wlan|eth|usb|rndis|ncm|enx)/) {
                        has_wifi = 1
                    }
                }
            }
        }
        END {
            exit ((has_vpn && has_cell && !has_wifi) ? 0 : 1)
        }
    '
    _sfr_rc=$?
    unset _sfr_ap _sfr_st _sfr_txt
    return "$_sfr_rc"
}

_SF_CELL_VPN=0
if sf_detect_cell_only_vpn; then
    _SF_CELL_VPN=1
fi

_SF_PARSED=$(awk -v pkgs_file="$_SF_PKGS_IN" -v skip_packages="$_SF_SKIP_PACKAGES" -v cell_vpn="$_SF_CELL_VPN" '
    function is_protected_pkg(p) {
        p = tolower(p)
        return (p == "me.weishu.kernelsu" || p == "com.rifsxd.ksunext" || p == "com.sukisu.ultra" || \
                p == "io.github.vvb2060.magisk" || p == "com.topjohnwu.magisk" || p == "me.bmax.apatch" || \
                p == "com.google.android.webview" || p == "com.android.webview" || p == "com.agy")
    }
    function is_valid_tgt_chars(s,    j, n, c) {
        n = length(s)
        if (n < 2) return 0
        for (j = 1; j <= n; j++) {
            c = substr(s, j, 1)
            if (index("0123456789abcdefABCDEF:.[]", c) == 0) return 0
        }
        return 1
    }
    function is_public_dns_ip(ip) {
        ip = tolower(ip)
        return (ip == "8.8.8.8" || ip == "8.8.4.4" || ip == "1.1.1.1" || ip == "1.0.0.1" || \
                ip == "9.9.9.9" || ip == "149.112.112.112" || ip == "223.5.5.5" || ip == "223.6.6.6" || \
                ip == "119.29.29.29" || ip == "119.28.28.28" || ip == "182.254.116.116" || \
                ip == "114.114.114.114" || ip == "114.114.115.115" || ip == "180.76.76.76" || \
                ip == "2001:4860:4860::8888" || ip == "2001:4860:4860::8844" || \
                ip == "2606:4700:4700::1111" || ip == "2606:4700:4700::1001" || \
                ip == "2400:3200::1" || ip == "2400:3200:baba::1" || ip == "2402:4e00::")
    }
    function is_forbidden_ip(ip,    low, nb, oct, o1, o2) {
        low = tolower(ip)
        if (low == "" || low == "127.0.0.1" || low == "::1" || low == "0.0.0.0" || low == "::") return 1
        if (is_public_dns_ip(low)) return 1
        if (index(low, ":") > 0) {
            if (low ~ /^(fe[89ab]|fc|fd|ff)/) return 1
            return 0
        }
        nb = split(low, oct, ".")
        if (nb != 4) return 1
        if (oct[1] !~ /^[0-9]+$/ || oct[2] !~ /^[0-9]+$/ || oct[3] !~ /^[0-9]+$/ || oct[4] !~ /^[0-9]+$/) return 1
        o1 = oct[1] + 0; o2 = oct[2] + 0
        if (o1 == 0 || o1 == 10 || o1 == 127 || o1 >= 224) return 1
        if (o1 == 169 && o2 == 254) return 1
        if (o1 == 172 && o2 >= 16 && o2 <= 31) return 1
        if (o1 == 192 && o2 == 168) return 1
        if (o1 == 100 && o2 >= 64 && o2 <= 127) return 1
        if (o1 == 198 && (o2 == 18 || o2 == 19)) return 1
        return 0
    }
    function filter_valid_targets(csv,    n, arr, i, rawt, ip, prt, rb, c1, pnum, out) {
        if (csv == "") return ""
        n = split(csv, arr, ",")
        out = ""
        for (i = 1; i <= n; i++) {
            rawt = arr[i]
            if (!is_valid_tgt_chars(rawt)) continue
            ip = rawt; prt = ""
            if (substr(rawt, 1, 1) == "[") {
                rb = index(rawt, "]")
                if (rb <= 2) continue
                ip = substr(rawt, 2, rb - 2)
                if (substr(rawt, rb + 1, 1) == ":") prt = substr(rawt, rb + 2)
            } else {
                c1 = index(rawt, ":")
                if (c1 > 0 && index(substr(rawt, c1 + 1), ":") == 0) {
                    ip = substr(rawt, 1, c1 - 1)
                    prt = substr(rawt, c1 + 1)
                }
            }
            if (is_forbidden_ip(ip)) continue
            if (prt != "") {
                if (prt !~ /^[0-9]+$/) continue
                pnum = prt + 0
                if (pnum < 1 || pnum > 65535 || pnum == 53 || pnum == 853 || pnum == 8080 || pnum == 8443 || pnum == 8444) continue
            }
            out = (out == "" ? rawt : out "," rawt)
        }
        return out
    }
    function build_dns_hex(dom,    nb, labs, i, L, out) {
        dom = tolower(dom)
        sub(/^\*\./, "", dom)
        sub(/\.$/, "", dom)
        if (dom == "" || length(dom) > 253 || dom == "localhost" || dom ~ /\.localhost$/ || dom ~ /\.local$/) return ""
        if (dom ~ /[^a-z0-9.-]/ || dom ~ /^\./ || dom ~ /\.\./ || dom !~ /\./ || dom ~ /^[0-9.]+$/) return ""
        nb = split(dom, labs, ".")
        if (nb < 2) return ""
        out = ""
        for (i = 1; i <= nb; i++) {
            L = length(labs[i])
            if (L < 1 || L > 63 || substr(labs[i], 1, 1) == "-" || substr(labs[i], L, 1) == "-") return ""
            out = out sprintf("|%02x|%s", L, labs[i])
        }
        return out "|00|"
    }
    # 语法已经过 json_guard 校验。仅读取根对象的直接规则集合，
    # 跳过不相关的嵌套记录，避免昵称、日志或旧元数据被识别为撤销意图。
    function end_value(k,    d,t) {
        if (tok_type[k] != "{" && tok_type[k] != "[") return k+1
        d = 0
        while (k <= nt) {
            t=tok_type[k++]
            if (t == "{" || t == "[") d++
            if (t == "}" || t == "]") d--
            if (d == 0) return k
        }
        exit 14
    }
    function valid_pkg(p) {
        return length(p)<=160 && p ~ /^[A-Za-z0-9_]+([.][A-Za-z0-9_]+)+$/
    }
    # 包名和共享集合均按原文比较，只有旧版无集合的小写记录可做唯一匹配。
    function owner_ok(u, pkg, start, count,    host,id,sb,i,name) {
        if (is_protected_pkg(pkg)) return 0
        if (skip_packages) return 1
        id=u%100000
        host=((int(u/100000) in profile) ? u : id)
        if (id>=20000 && id<=29999) host-=10000
        if (host in prot_uid || !member_count[host] || !valid_pkg(pkg)) return 0
        if (host%100000>=10000 && host%100000<=19999) {
            sb=host+10000
            if (sb in prot_uid) return 0
            if (member_count[sb]) {
                if (member_count[host]!=member_count[sb]) return 0
                for (i=1; i<=member_count[sb]; i++) {
                    name=member[sb,i]
                    if (!((host,name) in by_uid)) return 0
                }
            }
        }
        if (!count) {
            if (member_count[host]!=1) return 0
            if (pkg==tolower(pkg)) return folded[pkg]==member[host,1]
            return pkg==member[host,1]
        }
        if (count!=member_count[host] || !((host,pkg) in by_uid)) return 0
        for (i=1; i<=count; i++) {
            name=saved[start,i]
            if (!((host,name) in by_uid)) return 0
        }
        return 1
    }
    function read_uid(start,    k,j,key,val,kind,m,pkg,uid,tgts,n,t,valid,app_id,count) {
        if (tok_type[start] != "{" || ++uid_items > 512) exit 14
        for (k=start+1; k<=nt && tok_type[k]!="}"; ) {
            key=tolower(tok_val[k])
            if (escaped[k] || duplicate[start,key]++) exit 14
            j=k+2; val=tok_val[j]; kind=tok_type[j]
            if (key=="uid") {
                if (val !~ /^[0-9]+$/ || val+0 < 1 || val+0 > 99999999) exit 14
                uid=val+0
            } else if (key=="mode" || key=="pkg") {
                if (kind!="S" || escaped[j]) exit 14
                if (key=="mode") m=tolower(val)
                else pkg=val
            } else if (key=="packages" && !(kind=="L" && val=="null")) {
                if (kind!="[") exit 14
                for (t=j+1; t<=nt && tok_type[t]!="]"; t++) {
                    if (tok_type[t]==",") continue
                    if (tok_type[t]!="S" || escaped[t] || !valid_pkg(tok_val[t]) || saved_seen[start,tok_val[t]]++) exit 14
                    saved[start,++count]=tok_val[t]
                }
                if (!count) exit 14
            } else if (key=="block_targets" && !(kind=="L" && val=="null")) {
                if (kind!="[") exit 14
                for (t=j+1; t<=nt && tok_type[t]!="]"; t++) {
                    if (tok_type[t]==",") continue
                    if (tok_type[t]!="S" || escaped[t] || ++n>64) exit 14
                    tgts=(tgts=="" ? tok_val[t] : tgts "," tok_val[t])
                }
            }
            k=end_value(j)
            if (tok_type[k]==",") k++
        }
        if (!uid || uid_seen[uid]++ || (m!="block_all" && m!="block_cellular" && m!="block_cleartext" && m!="allow")) exit 14
        valid=filter_valid_targets(tgts)
        if (n>0 && valid=="") exit 14
        app_id=uid%100000
        if (count && !pkg) exit 14
        if (app_id>=10000 && app_id<90000 && (m!="allow" || valid!="")) {
            if (!owner_ok(uid,pkg,start,count)) { reselect++; return k+1 }
            r_uid[++rcnt]=uid
            r_mode[rcnt]=m
            r_tgts[rcnt]=valid
            seen_uid[uid]=1
        }
        return k+1
    }
    function read_domain(start,    k,key,dom,hx) {
        if (++domain_items>1000) exit 14
        if (tok_type[start]=="S" && !escaped[start]) {
            dom=tok_val[start]
            k=start+1
        } else if (tok_type[start]=="{") {
            for (k=start+1; k<=nt && tok_type[k]!="}"; ) {
                key=tolower(tok_val[k])
                if (escaped[k] || duplicate[start,key]++) exit 14
                if (key=="domain") {
                    if (tok_type[k+2]!="S" || escaped[k+2]) exit 14
                    dom=tok_val[k+2]
                }
                k=end_value(k+2)
                if (tok_type[k]==",") k++
            }
            k++
        } else exit 14
        hx=build_dns_hex(dom)
        if (hx=="") exit 14
        if (!(hx in seen_hex)) { seen_hex[hx]=1; d_hex[++dcnt]=hx }
        return k
    }
    function read_config(    k,key,lists) {
        if (tok_type[1]!="{" || tok_type[nt]!="}") exit 14
        for (k=2; k<nt; ) {
            key=tolower(tok_val[k])
            if (tok_type[k]!="S" || escaped[k] || repeated[key]++) exit 14
            k+=2
            if (key=="version" && (tok_type[k]!="L" || tok_val[k] !~ /^[01]$/)) exit 14
            if ((key=="uid_rules" || key=="blocked_domains") && !(tok_type[k]=="L" && tok_val[k]=="null")) {
                if (tok_type[k]!="[") exit 14
                lists++; k++
                while (k<=nt && tok_type[k]!="]") {
                    if (key=="uid_rules") k=read_uid(k)
                    else k=read_domain(k)
                    if (tok_type[k]==",") k++
                }
                k++
            } else k=end_value(k)
            if (tok_type[k]==",") k++
        }
        if (!lists || (uid_items && !skip_packages && (bad_packages || !package_rows))) exit 14
    }
    FILENAME == pkgs_file {
        if (!NF || $1 ~ /^#/) next
        if (NF >= 2 && $1 ~ /^[A-Za-z0-9_]+([.][A-Za-z0-9_]+)*$/ && $2 ~ /^[0-9]+$/ && $2+0<=99999999) {
            package_rows++
            u = $2 + 0
            profile[int(u/100000)]=1
            if (!((u,$1) in by_uid)) {
                by_uid[u,$1]=1
                member[u,++member_count[u]]=$1
            }
            low=tolower($1)
            if ((low in folded) && folded[low]!=$1) folded[low]=""
            else folded[low]=$1
            if (is_protected_pkg($1)) prot_uid[u]=1
        } else bad_packages=1
        next
    }
    {
        json = json " " $0
    }
    END {
        # 轻量词法扫描提取 JSON token 序列
        len = length(json)
        nt = 0
        i = 1
        while (i <= len) {
            c = substr(json, i, 1)
            if (c == " " || c == "\t" || c == "\r" || c == "\n") { i++; continue }
            if (c == "{" || c == "}" || c == "[" || c == "]" || c == ":" || c == ",") {
                tok_type[++nt] = c
                tok_val[nt] = c
                i++
                continue
            }
            if (c == "\"") {
                i++
                s = ""
                while (i <= len) {
                    ch = substr(json, i, 1)
                    if (ch == "\\") {
                        escaped[nt+1]=1
                        s = s substr(json, i + 1, 1)
                        i += 2
                        continue
                    }
                    if (ch == "\"") { i++; break }
                    s = s ch
                    i++
                }
                tok_type[++nt] = "S"
                tok_val[nt] = s
                continue
            }
            s = ""
            while (i <= len) {
                ch = substr(json, i, 1)
                if (ch == " " || ch == "\t" || ch == "\r" || ch == "\n" || \
                    ch == "{" || ch == "}" || ch == "[" || ch == "]" || ch == ":" || ch == "," || ch == "\"") break
                s = s ch
                i++
            }
            tok_type[++nt] = "L"
            tok_val[nt] = s
        }

        rcnt = 0
        dcnt = 0
        read_config()
        printf "META %d %d\n", rcnt, dcnt
        if (rcnt > 0) {
            for (fam = 4; fam <= 6; fam += 2) {
                tag = (fam == 4 ? "UID4" : "UID6")
                print tag " *filter"
                print tag " :HNC_SELF_UID - [0:0]"
                # C063: 链首仅保留 -o lo -j RETURN, 移除 8443,8444,8080 无目的地址 RETURN 绕过规则
                print tag " -A HNC_SELF_UID -o lo -j RETURN"
                for (r = 1; r <= rcnt; r++) {
                    nu = 1; ulist[1] = r_uid[r]
                    app_id = r_uid[r] % 100000
                    sb_uid = r_uid[r] + 10000
                    # C064: 多用户/双开应用 appId 在 10000..19999 时自动配对 SDK Sandbox (uid + 10000)
                    if (app_id >= 10000 && app_id <= 19999 && sb_uid <= 99999999 && \
                        !(sb_uid in seen_uid)) {
                        ulist[++nu] = sb_uid
                    }
                    ntg = split(r_tgts[r], tarr, ",")
                    for (ui = 1; ui <= nu; ui++) {
                        u = ulist[ui]
                        for (ti = 1; ti <= ntg; ti++) {
                            rawt = tarr[ti]
                            if (!is_valid_tgt_chars(rawt)) continue
                            ip = rawt; prt = ""
                            if (substr(rawt, 1, 1) == "[") {
                                rb = index(rawt, "]")
                                if (rb <= 2) continue
                                ip = substr(rawt, 2, rb - 2)
                                if (substr(rawt, rb + 1, 1) == ":") prt = substr(rawt, rb + 2)
                            } else {
                                c1 = index(rawt, ":")
                                if (c1 > 0 && index(substr(rawt, c1 + 1), ":") == 0) {
                                    ip = substr(rawt, 1, c1 - 1)
                                    prt = substr(rawt, c1 + 1)
                                }
                            }
                            is6 = (index(ip, ":") > 0 ? 1 : 0)
                            if ((fam == 6 && !is6) || (fam == 4 && is6)) continue
                            if (is_forbidden_ip(ip)) continue
                            if (prt != "" && prt ~ /^[0-9]+$/) {
                                pnum = prt + 0
                                if (pnum >= 1 && pnum <= 65535 && pnum != 53 && pnum != 853 && pnum != 8443 && pnum != 8444 && pnum != 8080) {
                                    printf "%s -A HNC_SELF_UID -d %s -p tcp --dport %d -m owner --uid-owner %d -j REJECT --reject-with tcp-reset\n", tag, ip, pnum, u
                                    printf "%s -A HNC_SELF_UID -d %s -p udp --dport %d -m owner --uid-owner %d -j REJECT\n", tag, ip, pnum, u
                                }
                            } else if (prt == "") {
                                printf "%s -A HNC_SELF_UID -d %s -m owner --uid-owner %d -j REJECT\n", tag, ip, u
                            }
                        }
                        if (r_mode[r] == "block_cleartext") {
                            printf "%s -A HNC_SELF_UID -p tcp -m multiport --dports 80,8080,8000,8008,8888 -m owner --uid-owner %d -j REJECT --reject-with tcp-reset\n", tag, u
                        } else if (r_mode[r] == "block_cellular") {
                            printf "%s -A HNC_SELF_UID -o rmnet+ -m owner --uid-owner %d -j REJECT\n", tag, u
                            printf "%s -A HNC_SELF_UID -o ccmni+ -m owner --uid-owner %d -j REJECT\n", tag, u
                            printf "%s -A HNC_SELF_UID -o seth_w+ -m owner --uid-owner %d -j REJECT\n", tag, u
                            printf "%s -A HNC_SELF_UID -o clat4+ -m owner --uid-owner %d -j REJECT\n", tag, u
                            printf "%s -A HNC_SELF_UID -o v4-+ -m owner --uid-owner %d -j REJECT\n", tag, u
                            if (cell_vpn == 1) {
                                printf "%s -A HNC_SELF_UID -o tun+ -m owner --uid-owner %d -j REJECT\n", tag, u
                                printf "%s -A HNC_SELF_UID -o Meta -m owner --uid-owner %d -j REJECT\n", tag, u
                                printf "%s -A HNC_SELF_UID -o wg+ -m owner --uid-owner %d -j REJECT\n", tag, u
                                printf "%s -A HNC_SELF_UID -o utun+ -m owner --uid-owner %d -j REJECT\n", tag, u
                                printf "%s -A HNC_SELF_UID -o sing_tun+ -m owner --uid-owner %d -j REJECT\n", tag, u
                            }
                        } else if (r_mode[r] == "block_all") {
                            printf "%s -A HNC_SELF_UID -m owner --uid-owner %d -j REJECT\n", tag, u
                        }
                    }
                }
                print tag " COMMIT"
            }
        }
        if (dcnt > 0) {
            print "DNS *filter"
            print "DNS :HNC_SELF_DNS - [0:0]"
            for (d = 1; d <= dcnt; d++) {
                printf "DNS -A HNC_SELF_DNS -p udp --dport 53 -m string --algo bm --icase --hex-string \"%s\" -j DROP\n", d_hex[d]
                printf "DNS -A HNC_SELF_DNS -p tcp --dport 53 -m string --algo bm --icase --hex-string \"%s\" -j DROP\n", d_hex[d]
            }
            print "DNS COMMIT"
        }
        if (reselect) print "RESELECT " reselect
        printf "DONE %d %d\n", rcnt, dcnt
    }
' "$_SF_PKGS_IN" "$SF_TMP/config" 2>/dev/null) || sf_invalid parse

_SF_META=$(printf '%s\n' "$_SF_PARSED" | sed -n '1s/^META //p') || sf_invalid meta
_SF_END=$(printf '%s\n' "$_SF_PARSED" | sed -n '$s/^DONE //p') || sf_invalid meta
[ "$_SF_END" = "$_SF_META" ] || sf_invalid incomplete
_SF_WARN=""
_SF_RESELECT=$(printf '%s\n' "$_SF_PARSED" | sed -n 's/^RESELECT //p') || sf_invalid meta
case "$_SF_RESELECT" in
    "") ;;
    *[!0-9]*) sf_invalid meta ;;
    *) _SF_WARN=" reselect=$_SF_RESELECT"; sf_log "应用归属发生变化，$_SF_RESELECT 条旧规则已停用，请重新选择" ;;
esac
_SF_UCNT=${_SF_META%% *}
_SF_DCNT=${_SF_META#* }
case "$_SF_UCNT" in ''|*[!0-9]*) sf_invalid meta ;; esac
case "$_SF_DCNT" in ''|*[!0-9]*) sf_invalid meta ;; esac
[ "$_SF_META" = "$_SF_UCNT $_SF_DCNT" ] && [ "$_SF_UCNT" -le 512 ] &&
    [ "$_SF_DCNT" -le 1000 ] || sf_invalid meta

sf_payload_ok() {
    case "$1" in
        "*filter
:$2 - [0:0]
"*"
COMMIT") return 0 ;;
    esac
    return 1
}

# 先准备好两族的所有载荷，再触碰任何已有链。
if [ "$_SF_UCNT" -gt 0 ]; then
    _SF_UID4=$(printf '%s\n' "$_SF_PARSED" | sed -n 's/^UID4 //p') || sf_invalid payload
    _SF_UID6=$(printf '%s\n' "$_SF_PARSED" | sed -n 's/^UID6 //p') || sf_invalid payload
    sf_payload_ok "$_SF_UID4" HNC_SELF_UID && sf_payload_ok "$_SF_UID6" HNC_SELF_UID || sf_invalid payload
fi
if [ "$_SF_DCNT" -gt 0 ]; then
    _SF_DNS_BODY=$(printf '%s\n' "$_SF_PARSED" | sed -n 's/^DNS //p') || sf_invalid payload
    sf_payload_ok "$_SF_DNS_BODY" HNC_SELF_DNS || sf_invalid payload
fi
sf_check_sources() {
    [ "$SF_CONFIG_ID" = "$(sf_identity "$SF_JSON")" ] || sf_invalid changed
    if [ -n "$_SF_PKGS_ID" ]; then
        [ "$_SF_PKGS_ID" = "$(sf_identity "$SF_PKGS_LIST")" ] || sf_invalid packages_changed
    fi
}
sf_still_current() {
    sf_check_locks
    sf_check_sources
}
sf_still_current

if [ "$_SF_UCNT" -eq 0 ] && [ "$_SF_DCNT" -eq 0 ]; then
    sf_flush_all
    sf_check_cleanup
    sf_still_current
    echo "SELF_FIREWALL=off$_SF_WARN"
    exit 0
fi

# C065: 严格核验双栈 restore 与 OUTPUT 挂载退出码, 同时保留缺 xt_string 或无 IPv6 filter 表的内核降级容错

if [ "$_SF_UCNT" -gt 0 ]; then
    if sf_pipe_restore "$IPT_RESTORE" "${_SF_UID4}
"; then
        if ! sf_ensure_link_one "$IPT" HNC_SELF_UID; then
            sf_log "ERROR: ipv4 hook HNC_SELF_UID failed: $SF_LAST_ERR"
            _SF_RC=1
        fi
    else
        sf_log "ERROR: ipv4 restore HNC_SELF_UID failed: $SF_LAST_ERR"
        _SF_RC=1
    fi
    if [ "$SF_V6_OK" = "1" ]; then
        if sf_pipe_restore "$IP6T_RESTORE" "${_SF_UID6}
"; then
            if ! sf_ensure_link_one "$IP6T" HNC_SELF_UID; then
                if sf_is_ipv6_unsupported "$SF_LAST_ERR"; then
                    sf_log "WARN: ipv6 filter unsupported during HNC_SELF_UID hook, degraded to v4"
                else
                    sf_log "ERROR: ipv6 hook HNC_SELF_UID failed: $SF_LAST_ERR"
                    _SF_RC=1
                fi
            fi
        elif sf_is_ipv6_unsupported "$SF_LAST_ERR"; then
            sf_log "WARN: ipv6 filter unsupported during HNC_SELF_UID restore, degraded to v4"
        else
            sf_log "ERROR: ipv6 restore HNC_SELF_UID failed: $SF_LAST_ERR"
            _SF_RC=1
        fi
    fi
else
    sf_detach_chain_one "$IPT" HNC_SELF_UID 4
    [ "$SF_V6_OK" = "1" ] && sf_detach_chain_one "$IP6T" HNC_SELF_UID 6
fi

if [ "$_SF_DCNT" -gt 0 ]; then
    if sf_pipe_restore "$IPT_RESTORE" "${_SF_DNS_BODY}
"; then
        if ! sf_ensure_link_one "$IPT" HNC_SELF_DNS; then
            sf_log "ERROR: ipv4 hook HNC_SELF_DNS failed: $SF_LAST_ERR"
            _SF_RC=1
        fi
    elif sf_is_xt_string_unsupported "$SF_LAST_ERR"; then
        sf_log "WARN: xt_string missing on ipv4 kernel, HNC_SELF_DNS degraded (UID rules kept)"
        sf_detach_chain_one "$IPT" HNC_SELF_DNS 4
    else
        sf_log "ERROR: ipv4 restore HNC_SELF_DNS failed: $SF_LAST_ERR"
        _SF_RC=1
    fi
    if [ "$SF_V6_OK" = "1" ]; then
        if sf_pipe_restore "$IP6T_RESTORE" "${_SF_DNS_BODY}
"; then
            if ! sf_ensure_link_one "$IP6T" HNC_SELF_DNS; then
                if sf_is_ipv6_unsupported "$SF_LAST_ERR"; then
                    sf_log "WARN: ipv6 filter unsupported during HNC_SELF_DNS hook, degraded"
                else
                    sf_log "ERROR: ipv6 hook HNC_SELF_DNS failed: $SF_LAST_ERR"
                    _SF_RC=1
                fi
            fi
        elif sf_is_xt_string_unsupported "$SF_LAST_ERR" || sf_is_ipv6_unsupported "$SF_LAST_ERR"; then
            sf_log "WARN: xt_string or ipv6 filter unsupported on v6 kernel, HNC_SELF_DNS v6 degraded"
            sf_detach_chain_one "$IP6T" HNC_SELF_DNS 6
        else
            sf_log "ERROR: ipv6 restore HNC_SELF_DNS failed: $SF_LAST_ERR"
            _SF_RC=1
        fi
    fi
else
    sf_detach_chain_one "$IPT" HNC_SELF_DNS 4
    [ "$SF_V6_OK" = "1" ] && sf_detach_chain_one "$IP6T" HNC_SELF_DNS 6
fi

sf_still_current
sf_log "applied uid_rules=$_SF_UCNT blocked_domains=$_SF_DCNT v6=$SF_V6_OK rc=$_SF_RC"
if [ "$_SF_RC" -ne 0 ]; then
    echo "SELF_FIREWALL=error uid_rules=$_SF_UCNT blocked_domains=$_SF_DCNT"
    exit "$_SF_RC"
fi
echo "SELF_FIREWALL=on uid_rules=$_SF_UCNT blocked_domains=$_SF_DCNT$_SF_WARN"
exit 0
