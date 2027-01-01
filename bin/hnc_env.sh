#!/system/bin/sh
# hnc_env.sh — HNC 公共运行环境防弹衣 (v6.1+)
#
# 职责:
#   1) PATH 硬化: 仅在未设置 HNC_SKIP_PATH_HARDENING 与 HNC_TEST_MODE 时生效,
#      强制将 /system/bin 置于最前, 彻底阻断阉割版 busybox ip / tc / iptables 抢道,
#      并将各 Root 管理器目录与 /data/local/hnc/bin 放在末尾作为 applet 兜底。
#   2) hnc_ipt_wait_args: 探测并缓存 xtables 锁等待参数 (-w 2 或不等待)。
#   3) hnc_provision_fallback_tools: 提前在 /data/local/hnc/bin 建立 .hnc_mc 静态副本与安全
#      applet 软链白名单(含 awk / base64 / strings / paste, 严禁软链 ip / tc / iptables)。

if [ -z "${HNC_SKIP_PATH_HARDENING:-}" ] && [ -z "${HNC_TEST_MODE:-}" ]; then
    _he_pfx="/system/bin:/system/xbin:/vendor/bin:/apex/com.android.runtime/bin"
    _he_sfx="/data/adb/ksu/bin:/data/adb/ap/bin:/data/adb/magisk:/data/local/hnc/bin"
    case "${PATH:-}" in
        "${_he_pfx}:"*":/data/local/hnc/bin"|"${_he_pfx}:${_he_sfx}") ;;
        "") export PATH="${_he_pfx}:${_he_sfx}" ;;
        *)  export PATH="${_he_pfx}:${PATH}:${_he_sfx}" ;;
    esac
    unset _he_pfx _he_sfx
fi

# hnc_ipt_wait_args [iptables_bin]
# 只缓存已验证的「-w 2」或「none」。升级遗留的裸 -w 需重探，不能无限等锁。
hnc_ipt_wait_args() {
    local bin=${1:-iptables} run=${HNC_DIR:-${HNC:-/data/local/hnc}}/run
    local key=ipt file cached="" args=""
    if [ -n "${HNC_IPT_WAIT_OVERRIDE+1}" ]; then
        printf '%s\n' "$HNC_IPT_WAIT_OVERRIDE"
        return 0
    fi
    if [ -n "${MOCK_LOG:-}" ] && [ -z "${HNC_IPT_FORCE_PROBE:-}" ]; then
        printf '%s\n' "-w 2"
        return 0
    fi
    case "$bin" in
        *ip6tables*)
            key=ip6t
            [ "${_HNC_IP6T_WAIT_PROBED:-0}" != 1 ] || cached=${_HNC_IP6T_WAIT_ARGS:-none} ;;
        *)  [ "${_HNC_IPT_WAIT_PROBED:-0}" != 1 ] || cached=${_HNC_IPT_WAIT_ARGS:-none} ;;
    esac
    file="$run/${key}_wait.args"
    if [ -z "$cached" ] && [ -z "${HNC_IPT_FORCE_PROBE:-}" ] && [ -f "$file" ]; then
        cached=$(cat "$file" 2>/dev/null) || cached=""
    fi
    case "$cached" in
        "-w 2"|none) ;;
        *)
            if "$bin" -w 2 -n -L OUTPUT >/dev/null 2>&1; then
                cached="-w 2"
            elif [ "$?" = 2 ] && "$bin" -n -L OUTPUT >/dev/null 2>&1; then
                cached=none
            else
                # 锁忙、权限错误或旧写法读回失败均不能证明不支持等待参数。
                printf '%s\n' "-w 2"
                return 0
            fi
            if [ -d "$run" ] && [ -w "$run" ]; then
                printf '%s\n' "$cached" > "$file.tmp.$$" 2>/dev/null &&
                    mv -f "$file.tmp.$$" "$file" 2>/dev/null || rm -f "$file.tmp.$$" 2>/dev/null
            fi ;;
    esac
    [ "$cached" = none ] || args=$cached
    if [ "$key" = ip6t ]; then
        _HNC_IP6T_WAIT_PROBED=1; _HNC_IP6T_WAIT_ARGS=$args
    else
        _HNC_IPT_WAIT_PROBED=1; _HNC_IPT_WAIT_ARGS=$args
    fi
    printf '%s\n' "$args"
}

# 同一份链序供挂接与读回核对。未知链也占位置，只认每条规则的首个 -j 或 -g。
_HNC_FWD_ORDER="HNC_SCALPEL HNC_ISOLATE HNC_CTRL HNC_WHITELIST HNC_QUIC HNC_QUIC_APPLIM HNC_ENCDNS HNC_CONNBLK_DNS HNC_CONNBLK"
hnc_fwd_query() {
    local cmd=$1
    [ -n "$cmd" ] && [ -n "$2" ] || { echo 1; return 0; }
    $cmd -t filter -S FORWARD 2>/dev/null | awk -v target="$2" -v mode="$3" -v order="$_HNC_FWD_ORDER" '
        BEGIN {
            n=split(order,names," ")
            for (i=1;i<=n;i++) rank[names[i]]=i
            wanted=rank[target]+0
        }
        $1=="-A" && $2=="FORWARD" {
            idx++
            for (i=3;i<NF;i++) if ($i=="-j" || $i=="-g") {
                ch=$(i+1)
                if (ch==target) {count++; at=idx}
                else if (ch in rank) {
                    if (rank[ch]<wanted) pred=idx
                    else if (!succ) succ=idx
                }
                break
            }
        }
        END {
            if (mode=="pos") printf "%d\n",pred+1
            else if (!idx) print "probe_check"
            else if (!count) print "missing"
            else if (count>1 || at<pred || (succ && at>succ)) print "misordered"
            else print "ok"
        }
    ' 2>/dev/null
}

# 保留旧版双参数入口。空链或无前驱时插在首位。
hnc_fwd_insert_pos() {
    local pos
    pos=$(hnc_fwd_query "$1" "$2" pos)
    case "$pos" in ''|*[!0-9]*|0) pos=1 ;; esac
    printf '%s\n' "$pos"
}

# 兼容开机早期还没有 cmp applet 的系统，使用源工具自带的 cmp 校验副本。
_hnc_fallback_same() {
    if command -v cmp >/dev/null 2>&1; then
        cmp -s "$1" "$2"
    elif command -v sha256sum >/dev/null 2>&1; then
        _hfs_a=$(sha256sum "$1") && _hfs_b=$(sha256sum "$2") &&
            [ -n "${_hfs_a%% *}" ] && [ "${_hfs_a%% *}" = "${_hfs_b%% *}" ]
    else
        [ -n "$_hp_mc" ] && "$_hp_mc" cmp -s "$1" "$2"
    fi
}

# 只替换自有副本，先核实临时文件。尤其不能让 cp/chmod/chcon 跟随现有
# sh -> .hnc_mc 软链，导致切换到 mksh 时连带改写其他 applet 的可执行文件。
_hnc_fallback_copy() (
    _hfc_dst="$_hp_bbdir/$2"
    [ -f "$1" ] && [ -x "$1" ] || return 1
    if [ -L "$_hfc_dst" ]; then
        [ "$2" = sh ] && [ "$(readlink "$_hfc_dst")" = .hnc_mc ] || return 1
    elif [ -e "$_hfc_dst" ]; then
        [ "$2" = .hnc_mc ] && [ -f "$_hfc_dst" ] || return 1
        if [ -x "$_hfc_dst" ] && _hnc_fallback_same "$1" "$_hfc_dst"; then return 0; fi
    fi
    _hfc_tmp="$_hp_bbdir/.hnc-provision-$$"
    mkdir -m 700 "$_hfc_tmp" || return 1
    trap 'rm -f "$_hfc_tmp/new"; rmdir "$_hfc_tmp" 2>/dev/null || true' EXIT
    cp -L "$1" "$_hfc_tmp/new" && [ -s "$_hfc_tmp/new" ] &&
        _hnc_fallback_same "$1" "$_hfc_tmp/new" && chmod 755 "$_hfc_tmp/new" || return 1
    chcon u:object_r:system_file:s0 "$_hfc_tmp/new" 2>/dev/null || true
    [ ! -d "$_hfc_dst" ] && mv -f "$_hfc_tmp/new" "$_hfc_dst" &&
        [ ! -e "$_hfc_tmp/new" ] && [ ! -L "$_hfc_dst" ] && [ -x "$_hfc_dst" ] &&
        _hnc_fallback_same "$1" "$_hfc_dst"
)

_hnc_fallback_link() {
    # 安装目录可能已有独立工具、其他模块的链接或者同名目录。只补缺失项。
    [ ! -L "$_hp_bbdir/$1" ] && [ ! -e "$_hp_bbdir/$1" ] || return 0
    ln -s .hnc_mc "$_hp_bbdir/$1"
}

# hnc_provision_fallback_tools [hnc_dir] [mod_dir]
# 在 <hnc_dir>/bin 预置静态 multicall 副本 .hnc_mc 及白名单 applet 软链。
# 严禁将 ip / tc / iptables / ip6tables 放入软链白名单!
hnc_provision_fallback_tools() (
    _hp_hnc="${1:-${HNC_DIR:-${HNC:-/data/local/hnc}}}"
    _hp_mod="${2:-${MODDIR:-}}"
    _hp_bbdir="$_hp_hnc/bin"
    [ ! -L "$_hp_hnc" ] && [ ! -L "$_hp_bbdir" ] && mkdir -p "$_hp_bbdir" || return 1
    # 只移除历史 HNC 自己指向 multicall 的网络命令软链。
    for _hp_forbid in ip tc iptables ip6tables iptables-restore ip6tables-restore; do
        if [ -L "$_hp_bbdir/$_hp_forbid" ]; then
            case "$(readlink "$_hp_bbdir/$_hp_forbid")" in
                .hnc_mc|./.hnc_mc|"$_hp_bbdir/.hnc_mc") rm -f "$_hp_bbdir/$_hp_forbid" || return 1 ;;
            esac
        fi
    done
    [ ! -L "$_hp_bbdir/.hnc_mc" ] && { [ ! -e "$_hp_bbdir/.hnc_mc" ] || [ -f "$_hp_bbdir/.hnc_mc" ]; } || return 1
    _hp_adb="${HNC_ADB_DIR:-/data/adb}"
    _hp_ramdisk="${HNC_RAMDISK_DIR:-/debug_ramdisk}"
    _hp_mc=""
    _hp_bbl="$_hp_adb/ksu/bin/busybox $_hp_adb/ap/bin/busybox $_hp_adb/magisk/busybox $_hp_ramdisk/.magisk/busybox /debug_ramdisk/.magisk/busybox /system/xbin/busybox /system/bin/busybox"
    for _hp_cl in "${_hp_mod:+$_hp_mod/bin/hnc_compat.sh}" "$_hp_hnc/bin/hnc_compat.sh"; do
        [ -n "$_hp_cl" ] && [ ! -L "$_hp_cl" ] && [ ! -L "${_hp_cl%/*}" ] && [ -f "$_hp_cl" ] || continue
        _hp_bbx=$(HNC_COMPAT_LIB=1 . "$_hp_cl" && hnc_busybox_candidates 2>/dev/null | tr '\n' ' ')
        [ -n "$_hp_bbx" ] && _hp_bbl="$_hp_bbx $_hp_ramdisk/.magisk/busybox /debug_ramdisk/.magisk/busybox"
        break
    done
    if [ -n "${HNC_FALLBACK_BB:-}" ] && [ -f "${HNC_FALLBACK_BB}" ] && [ -x "${HNC_FALLBACK_BB}" ]; then
        _hp_mc="${HNC_FALLBACK_BB}"
    else
        for _hp_c in $_hp_bbl /system/bin/toybox; do
            [ -f "$_hp_c" ] && [ -x "$_hp_c" ] && { _hp_mc="$_hp_c"; break; }
        done
    fi
    if [ -n "$_hp_mc" ]; then
        _hnc_fallback_copy "$_hp_mc" .hnc_mc || return 1
        # BusyBox 按 argv[0] 选择 applet，直接执行改名后的 .hnc_mc 无法列出能力。
        _hp_al=" $("$_hp_mc" --list 2>/dev/null | tr '\n' ' ') "
        [ "$_hp_al" = "  " ] && _hp_al=" $("$_hp_mc" 2>/dev/null | tr '\n' ' ') "
        _hp_core="sleep head tail cat printf date grep sed cut tr wc"
        _hp_extra="awk rm mkdir mv touch dirname basename stat readlink sort uniq find ln chmod chown id seq pidof ps xargs nohup cp cmp ls rmdir pkill usleep od timeout base64 strings paste"
        for _hp_ap in $_hp_core $_hp_extra; do
            if [ "$_hp_al" != "  " ]; then
                case "$_hp_al" in *" $_hp_ap "*) _hnc_fallback_link "$_hp_ap" || return 1 ;; esac
            else
                case " $_hp_core " in *" $_hp_ap "*) _hnc_fallback_link "$_hp_ap" || return 1 ;; esac
            fi
        done
        command -v log >/dev/null 2>&1 && log "provisioned fallback applets from $_hp_mc -> $_hp_bbdir"
    fi
    if [ -L "$_hp_bbdir/sh" ]; then
        [ "$(readlink "$_hp_bbdir/sh")" = .hnc_mc ] || return 0
    elif [ -e "$_hp_bbdir/sh" ]; then
        return 0
    fi
    if [ -n "$_hp_mc" ] && "$_hp_mc" ash -c 'exit 0' 2>/dev/null; then
        _hnc_fallback_link sh || return 1
    elif [ -x /system/bin/mksh ]; then
        _hnc_fallback_copy /system/bin/mksh sh || return 1
    elif [ -x /system/bin/sh ]; then
        _hnc_fallback_copy /system/bin/sh sh || return 1
    fi
    return 0
)

:
