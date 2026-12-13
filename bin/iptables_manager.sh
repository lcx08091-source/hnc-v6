#!/system/bin/sh

# v3.5.0 alpha-0: PATH 健壮性,见 service.sh
# rc13: 追加 /data/local/hnc/bin —— /system/bin 被卸时裸命令 fallthrough 到 /data 预置副本。
[ -z "$HNC_SKIP_PATH_HARDENING" ] && [ -z "$HNC_TEST_MODE" ] && export PATH=/system/bin:/system/xbin:/vendor/bin:$PATH:/data/local/hnc/bin
# iptables_manager.sh — v3.4.1  双栈（IPv4 + IPv6）+ 安全 MARK 命名空间
#
# 【v3.4.1 关键修复】
#   MARK_BASE 从 0x10000 改为 0x800000，避开 ColorOS / Android netd 占用段。
#
#   背景：Android 上 fwmark 不是不透明值。netd 用 0x10000-0xdffff 段做
#   policy routing（ip rule 里能看到 fwmark 0x10063/0x1ffff lookup
#   local_network、0x10064/0x1ffff lookup rmnet_data2 等）。
#   旧 MARK_BASE=0x10000 + mark_id 1..99 落在 0x10001-0x10063 范围，
#   恰好和 ColorOS rmnet_data2 / local_network 等关键路由表的 mark
#   段冲突。被 mark 的包会被 ip rule 路由到错误的表，结果是设备看似
#   有限速但实际网络不可用（"网络受限"）。
#
#   新 MARK_BASE=0x800000（bit 23）完全空闲：
#     - Android netd 0x10000-0xdffff 段：避开
#     - VPN 0x60000+ 段：避开
#     - system uid 0xc0000+ 段：避开
#     - 0x800000+ 完全没人用
#   CONNMARK_MASK 同步扩到 0xffff0000（24 位），覆盖整个新段。
#
# 【v3.3.4 历史】双栈（IPv4 + IPv6）
#
# 核心改动（vs v3.3.3）:
#   1. 所有规则操作镜像到 ip6tables：mark / unmark / blacklist / whitelist / cleanup
#   2. v6 下行通过 CONNMARK save/restore 自动携带 mark，无需跟踪动态 IPv6 地址
#   3. CONNMARK mask 从 0xffff 扩为 0x1ffff，修复 mark_id > 0 时高位丢失的 bug
#      （旧 mask 只保留低 16 位，但 MARK_BASE=0x10000 刚好是第 17 位，
#        所以保存到 conntrack 时 mark 0x1003B 会被截断为 0x003B，
#        restore 后 tc fw filter 再也匹配不到 → v6 下行限速全部失效。
#        在 v4 侧不易察觉是因为 v4 下行还有一条 -d IP 规则直接打全 mark 兜底。)
#   4. $IP6T 不可用时优雅降级到纯 v4 模式（IPV6_OK=0，日志 warn）
#   5. 代码结构：引入 ipt_dual 与 hnc_iptables_lifecycle.sh 分别管理设备和全局链
#
# 架构（v4+v6）:
#   mangle/PREROUTING  → HNC_RESTORE: CONNMARK → MARK
#   mangle/FORWARD     → HNC_MARK:
#                          v4: -s IP -m mac → MARK       (上行最精确)
#                              -m mac -m mark 0 → MARK   (上行 MAC 兜底)
#                              -d IP → MARK              (下行)
#                          v6: -m mac -m mark 0 → MARK   (上行)
#                                                        (下行靠 CONNMARK)
#                        HNC_STATS: 流量计数 (仅 v4，因需跟踪地址)
#   mangle/POSTROUTING → HNC_SAVE: MARK → CONNMARK
#   filter/FORWARD     → HNC_CTRL:
#                          MAC DROP + TCP REJECT (v4+v6)
#                          src/dst IP DROP       (仅 v4)
#                        HNC_WHITELIST: 白名单模式 (v4+v6)
#
# 为什么 v6 下行只靠 CONNMARK 而不加 -d 地址规则：
#   IPv6 隐私扩展（RFC 4941）会让客户端每几个小时换一次临时地址。
#   硬编码地址很快失效，定期扫描又增加复杂度和故障面。
#   CONNMARK 方案完全不依赖地址：
#     1. 上行第一个包被 MAC match 打 mark → HNC_SAVE 存入 conntrack
#     2. 下行回包在 PREROUTING 被 HNC_RESTORE 从 conntrack 取回 mark
#     3. tc fw filter 按 mark 分类到 HTB 限速 class
#   缺点是无法限速"无对应上行连接的下行流量"（极罕见），可接受。

HNC_DIR=${HNC_DIR:-/data/local/hnc}
if [ -f "$HNC_DIR/bin/hnc_env.sh" ]; then
    . "$HNC_DIR/bin/hnc_env.sh"
elif [ -f "${0%/*}/hnc_env.sh" ]; then
    . "${0%/*}/hnc_env.sh"
fi
# rc30.13.1 cleanup: RULES_FILE 在此文件无引用. 子调用走 sh json_set.sh 自己拼路径.
LOG=$HNC_DIR/logs/iptables.log

log() {
    [ -d "$(dirname "$LOG")" ] || mkdir -p "$(dirname "$LOG")" 2>/dev/null
    echo "[$(date '+%H:%M:%S')] [IPT] $*" >> "$LOG" 2>/dev/null || true
}

if [ -f "$HNC_DIR/bin/hnc_constants.sh" ]; then
    . "$HNC_DIR/bin/hnc_constants.sh"
elif [ -f "${0%/*}/hnc_constants.sh" ]; then
    . "${0%/*}/hnc_constants.sh"
fi
MARK_BASE="${HNC_MARK_BASE:-0x00800000}"
DEV_MARK_MASK="${HNC_MARK_MASK:-0x00ff0000}"
CONNMARK_MASK="${HNC_CONNMARK_MASK:-0xffff0000}"
command -v hnc_dev_mark_hex >/dev/null 2>&1 || {
    hnc_dev_mark_hex() { printf '0x%08x\n' $(( 0x00800000 | ($1 << 16) )); }
}

IPT=${HNC_IPT:-"iptables -w 2"}
IP6T=${HNC_IP6T:-"ip6tables -w 2"}
_IPT_RESOLVED=0
_ipt_probe_wait_bin() {
    local _b="$1" _rc
    "$_b" -w 2 -t filter -L -n >/dev/null 2>&1
    _rc=$?
    if [ "$_rc" -eq 2 ]; then
        # 旧实现仅支持无限等待的 -w，改为可上报的快速失败。
        printf '%s\n' "$_b"
    else
        # rc=0 或 rc=4(短暂 xtables 锁竞争超时)等非语法错误: 保持 -w 2 绝不误清!
        printf '%s -w 2\n' "$_b"
    fi
}
_ipt_resolve() {
    [ "$_IPT_RESOLVED" = "1" ] && return 0
    _IPT_RESOLVED=1
    if [ -z "${HNC_IPT:-}" ] && [ -z "${HNC_TEST_MODE:-}" ] && command -v iptables >/dev/null 2>&1; then
        IPT=$(_ipt_probe_wait_bin iptables)
    fi
    if [ -z "${HNC_IP6T:-}" ] && [ -z "${HNC_TEST_MODE:-}" ] && command -v ip6tables >/dev/null 2>&1; then
        IP6T=$(_ipt_probe_wait_bin ip6tables)
    fi
}

command -v hnc_fwd_insert_pos >/dev/null 2>&1 || {
    hnc_fwd_insert_pos() {
        local _c="$1" _t="$2" _p
        [ -n "$_c" ] && [ -n "$_t" ] || { echo 1; return 0; }
        _p=$($_c -t filter -S FORWARD 2>/dev/null | awk -v target="$_t" '
            BEGIN {
                ord["HNC_SCALPEL"]=1; ord["HNC_ISOLATE"]=2; ord["HNC_CTRL"]=3
                ord["HNC_WHITELIST"]=4; ord["HNC_QUIC"]=5; ord["HNC_QUIC_APPLIM"]=6
                ord["HNC_ENCDNS"]=7; ord["HNC_CONNBLK_DNS"]=8; ord["HNC_CONNBLK"]=9
                t_ord = ord[target] + 0; idx = 0; last_pred = 0
            }
            $1 == "-A" && $2 == "FORWARD" {
                idx++; ch = ""
                for (i = 3; i < NF; i++) if ($i == "-j" || $i == "-g") { ch = $(i+1); break }
                if (ch != "" && (ch in ord) && ord[ch] < t_ord) last_pred = idx
            }
            END { printf "%d\n", last_pred + 1 }
        ' 2>/dev/null)
        case "$_p" in ''|*[!0-9]*|0) _p=1 ;; esac
        printf '%s\n' "$_p"
    }
}

# ═══════════════════════════════════════════════════════════════
# 双栈抽象: 按需懒探测并拆分 ipv6_mangle_ok / ipv6_filter_ok
# 缺 ip6table_mangle 时仍允许 *filter 表 IPv6 黑名单/白名单/客户端隔离生效
# ═══════════════════════════════════════════════════════════════
_IPV6_PROBED=0
IPV6_OK=0
_IPV6_FILTER_PROBED=0
IPV6_FILTER_OK=0

# 只有内核明确不支持时可按缺能力降级。锁竞争和权限错误属于暂时无法核验。
_ipt_probe_v6() {
    local table=$1 err
    if ! command -v "${IP6T%% *}" >/dev/null 2>&1; then
        if [ -d /proc/sys/net/ipv6 ]; then echo unknown; else echo 0; fi
    elif err=$($IP6T -t "$table" -L -n 2>&1 >/dev/null); then
        echo 1
    else
        case "$err" in
            *"Table does not exist"*|*"table does not exist"*|*"Address family not supported"*) echo 0 ;;
            *) echo unknown ;;
        esac
    fi
}

ipv6_mangle_ok() {
    _ipt_resolve
    if [ "$_IPV6_PROBED" = "0" ]; then
        _IPV6_PROBED=1
        IPV6_OK=$(_ipt_probe_v6 mangle)
    fi
    [ "$IPV6_OK" = "1" ]
}

ipv6_filter_ok() {
    _ipt_resolve
    if [ "$_IPV6_FILTER_PROBED" = "0" ]; then
        _IPV6_FILTER_PROBED=1
        IPV6_FILTER_OK=$(_ipt_probe_v6 filter)
    fi
    [ "$IPV6_FILTER_OK" = "1" ]
}

ipv6_ok() {
    ipv6_mangle_ok
}

ipv6_table_ok() {
    case "$1" in
        filter) ipv6_filter_ok ;;
        *)      ipv6_mangle_ok ;;
    esac
}

ipt_dual() {
    _ipt_resolve
    local _tbl="filter"
    [ "$1" = "-t" ] && _tbl=$2
    $IPT "$@"
    local r4=$?
    if ipv6_table_ok "$_tbl"; then
        $IP6T "$@" 2>/dev/null || true
    fi
    return $r4
}

ipt_dual_q() {
    _ipt_resolve
    local _tbl="filter"
    [ "$1" = "-t" ] && _tbl=$2
    $IPT "$@" 2>/dev/null
    ipv6_table_ok "$_tbl" && $IP6T "$@" 2>/dev/null
    return 0
}

ipt_del_all() {
    _ipt_resolve
    local cmd=$1
    shift
    local i=0
    while $cmd "$@" 2>/dev/null; do
        i=$((i + 1))
        [ "$i" -ge 100 ] && break
    done
    return 0
}

ipt_dual_del_all() {
    _ipt_resolve
    local _tbl="filter"
    [ "$1" = "-t" ] && _tbl=$2
    ipt_del_all "$IPT" "$@"
    ipv6_table_ok "$_tbl" && ipt_del_all "$IP6T" "$@"
    return 0
}

_ensure_fwd_ordered_one() {
    local _cmd="$1" _child="$2" _st _pos
    [ -n "$_cmd" ] && [ -n "$_child" ] || return 0
    _st=$($_cmd -t filter -S FORWARD 2>/dev/null | awk -v target="$_child" '
        BEGIN {
            ord["HNC_SCALPEL"]=1; ord["HNC_ISOLATE"]=2; ord["HNC_CTRL"]=3
            ord["HNC_WHITELIST"]=4; ord["HNC_QUIC"]=5; ord["HNC_QUIC_APPLIM"]=6
            ord["HNC_ENCDNS"]=7; ord["HNC_CONNBLK_DNS"]=8; ord["HNC_CONNBLK"]=9
            t_ord = ord[target] + 0; idx = 0; cnt = 0; t_idx = 0; max_pred = 0; min_succ = 0
        }
        $1 == "-A" && $2 == "FORWARD" {
            idx++; ch = ""
            for (i = 3; i < NF; i++) if ($i == "-j" || $i == "-g") { ch = $(i+1); break }
            if (ch == target) { cnt++; t_idx = idx }
            else if (ch != "" && (ch in ord)) {
                if (ord[ch] < t_ord) max_pred = idx
                else if (ord[ch] > t_ord && min_succ == 0) min_succ = idx
            }
        }
        END {
            if (idx == 0) { print "probe_check"; exit }
            if (cnt == 0) { print "missing"; exit }
            if (cnt > 1 || (max_pred > 0 && t_idx < max_pred) || (min_succ > 0 && t_idx > min_succ)) {
                print "misordered"; exit
            }
            print "ok"
        }
    ' 2>/dev/null)
    case "$_st" in
        ok) return 0 ;;
        probe_check)
            if $_cmd -t filter -C FORWARD -j "$_child" 2>/dev/null; then
                return 0
            fi
            _pos=$(hnc_fwd_insert_pos "$_cmd" "$_child")
            $_cmd -t filter -I FORWARD "$_pos" -j "$_child" 2>/dev/null
            ;;
        misordered)
            ipt_del_all "$_cmd" -t filter -D FORWARD -j "$_child"
            _pos=$(hnc_fwd_insert_pos "$_cmd" "$_child")
            $_cmd -t filter -I FORWARD "$_pos" -j "$_child" 2>/dev/null
            ;;
        *)
            _pos=$(hnc_fwd_insert_pos "$_cmd" "$_child")
            $_cmd -t filter -I FORWARD "$_pos" -j "$_child" 2>/dev/null
            ;;
    esac
}

_ensure_fwd_ordered_link() {
    _ipt_resolve
    local _child="$1"
    _ensure_fwd_ordered_one "$IPT" "$_child"
    if ipv6_filter_ok; then
        _ensure_fwd_ordered_one "$IP6T" "$_child"
    fi
}

_IPT_IP6_CANON_AWK='
function canon_ip6(raw,    s, hal, nl, nr, L, R, z, out, i, h) {
    s = tolower(raw)
    sub(/\/[0-9]+$/, "", s)
    sub(/%.*/, "", s)
    if (s !~ /:/) return s
    if (index(s, "::") > 0) {
        split(s, hal, "::")
        nl = (hal[1] == "") ? 0 : split(hal[1], L, ":")
        nr = (hal[2] == "") ? 0 : split(hal[2], R, ":")
        z = 8 - nl - nr
        out = ""
        for (i = 1; i <= nl; i++) { h = L[i]; sub(/^0+/, "", h); if (h == "") h = "0"; out = (out == "" ? h : out ":" h) }
        for (i = 1; i <= z; i++)  { out = (out == "" ? "0" : out ":0") }
        for (i = 1; i <= nr; i++) { h = R[i]; sub(/^0+/, "", h); if (h == "") h = "0"; out = (out == "" ? h : out ":" h) }
        return out
    }
    nl = split(s, L, ":")
    out = ""
    for (i = 1; i <= nl; i++) { h = L[i]; sub(/^0+/, "", h); if (h == "") h = "0"; out = (out == "" ? h : out ":" h) }
    return out
}
'

_sync_v6_dst_marks_for_mac() {
    local mac=$1 mark=$2
    [ -n "$mac" ] && [ -n "$mark" ] || return 0
    ipv6_mangle_ok || return 0
    local iface _want6 _a6
    iface="${HNC_IPT_IFACE:-}"
    [ -n "$iface" ] || iface=$(sed -n 's/^ACTIVE://p' "$HNC_DIR/run/hnc_state" 2>/dev/null | head -n 1 | tr -d ' \t\r\n')
    [ -n "$iface" ] || iface=$(cat "$HNC_DIR/run/iface.cache" 2>/dev/null | head -n 1 | tr -d ' \t\r\n')
    [ -n "$iface" ] || iface=$(cat "$HNC_DIR/run/active_iface" 2>/dev/null | head -n 1 | tr -d ' \t\r\n')
    [ -n "$iface" ] || [ -n "${HNC_TEST_MODE:-}" ] || iface=$(sh "$HNC_DIR/bin/device_detect.sh" iface 2>/dev/null | tr -d ' \t\r\n')
    [ -n "$iface" ] || return 0
    _hncip_neighbors6 "$iface" || return 1
    _hncip_gc_addresses "$IP6T" "$mac" "$mark" v6 - || return 1
    _want6=$(awk -v mac="$mac" "$_IPT_IP6_CANON_AWK"'
        {
            key=canon_ip6($2)
            if ((key in owner) && owner[key]!=$1) conflict[key]=1
            owner[key]=$1; ip[key]=$2
        }
        END {for (key in owner) if (!conflict[key] && owner[key]==mac) print ip[key]}
    ' "$_HC_TMP/live6") || return 1
    for _a6 in $_want6; do
        _ipt_ensure "$IP6T" mangle HNC_MARK -A -d "$_a6/128" \
            -j MARK --set-xmark "${mark}/${DEV_MARK_MASK}" || return 1
    done
}

# 保留仍然生效的规则。仅当 -C 明确未找到条目时新增，并在写入后复核。
_ipt_ensure() {
    local cmd=$1 table=$2 chain=$3 op=$4 rc=0
    shift 4
    _hncip_run "$cmd" "$table" -C "$chain" "$@" >/dev/null 2>&1 || rc=$?
    [ "$rc" != 0 ] || return 0
    [ "$rc" = 1 ] || return "$rc"
    [ "$table:$chain" != filter:HNC_CTRL ] || _HC_BLOCK_TOUCHED=1
    if [ "$op" = -I ]; then
        _hncip_run "$cmd" "$table" -I "$chain" 1 "$@" || return $?
    else
        _hncip_run "$cmd" "$table" -A "$chain" "$@" || return 1
    fi
    _hncip_run "$cmd" "$table" -C "$chain" "$@" >/dev/null 2>&1 ||
        { log "$cmd $table $chain write not verified"; return 14; }
    [ "$table:$chain" != filter:HNC_CTRL ] || _HC_BLOCK_UPDATED=1
}

# 旧版两种实时来源都不存在时保留显式调用方传入的地址。表已存在则必须有新鲜且唯一的绑定。
_ipt_binding_ok() {
    local ip=$1 mac=$2
    [ "$ip" != "-" ] || return 0
    case "$ip" in ''|*[!0-9.]*) return 1 ;; esac
    # 在线表可能只更新了 last_seen。重新解析发生变化的快照，禁止在本轮中退回无表兼容。
    if ! _hncip_same_clients; then
        _hncip_clients && [ -n "$_HC_SOURCE" ] || return 1
    fi
    awk -v ip="$ip" -v mac="$mac" -v source="$_HC_SOURCE" '
        BEGIN {
            if (split(ip,a,"[.]")!=4 || a[1]==0 || a[1]==127 || a[1]+0>=224) bad=1
            for (i=1;i<=4;i++) if (a[i]!~/^[0-9]+$/ || a[i]~/^0./ || a[i]+0>255) bad=1
        }
        $1==mac || $2==ip {
            if ($1!=mac || $2!=ip) bad=1
            else seen++
        }
        END {exit (bad || (source!="" && seen!=1))}
    ' "$_HC_TMP/live" || { log "unverified or conflicting binding $ip ($mac)"; return 1; }
}

mark_device() {
    local ip=$1 mac=$2 mark_id=$3 mark
    mark=$(hnc_dev_mark_hex "$mark_id") || return 1
    _ipt_binding_ok "$ip" "$mac" || return 1
    ipv6_mangle_ok || [ "$IPV6_OK" = 0 ] || { log "cannot verify IPv6 mangle"; return 1; }
    if [ "$ip" = "-" ]; then _hncip_slot_available "$mac" "$mark" || return 1; fi
    log "Marking $ip ($mac) mark=${mark}/${DEV_MARK_MASK}"
    _hncip_gc_addresses "$IPT" "$mac" "$mark" v4 "$ip" || return 1

    if [ "$ip" != "-" ]; then
        _ipt_ensure "$IPT" mangle HNC_MARK -A -s "$ip" -m mac --mac-source "$mac" \
            -j MARK --set-xmark "${mark}/${DEV_MARK_MASK}" || return 1
    fi
    # 兜底仅修改设备位。保留低 16 位 netd netId 与应用分流位。
    set -- -m mac --mac-source "$mac" -m mark --mark "0x0/${DEV_MARK_MASK}" \
        -j MARK --set-xmark "${mark}/${DEV_MARK_MASK}"
    _ipt_ensure "$IPT" mangle HNC_MARK -A "$@" || return 1
    if [ "$IPV6_OK" = 1 ]; then _ipt_ensure "$IP6T" mangle HNC_MARK -A "$@" || return 1; fi
    if [ "$ip" != "-" ]; then
        _ipt_binding_ok "$ip" "$mac" || return 1
        _ipt_ensure "$IPT" mangle HNC_MARK -A -d "$ip" \
            -j MARK --set-xmark "${mark}/${DEV_MARK_MASK}" || return 1
        _ensure_v4_stats_ip "$ip" || log "stats rule unavailable for $ip"
    fi
    _sync_v6_dst_marks_for_mac "$mac" "$mark" || return 1
    echo "$mark"
}

# ═══════════════════════════════════════════════════════════════
# 黑名单
# v4: MAC + 源 IP(强制绑定 MAC 防 DHCP 复用误杀) + 目标 IP DROP + TCP REJECT 立即断连
# v6: MAC DROP + TCP REJECT
# ═══════════════════════════════════════════════════════════════
_ipt_blacklist_mac() {
    local cmd=$1 mac=$2
    _ipt_ensure "$cmd" filter HNC_CTRL -A -m mac --mac-source "$mac" -j DROP || return 1
    # REJECT 并非所有内核可用。降级到 TCP DROP 也要确认已写入。
    _ipt_ensure "$cmd" filter HNC_CTRL -I -m mac --mac-source "$mac" \
        -p tcp -j REJECT --reject-with tcp-reset 2>/dev/null || {
        # 超时、锁忙或写后读回失败时，REJECT 可能已生效，不能再加一条 DROP。
        case "$?" in 1|2|3) ;; *) return 1 ;; esac
        _ipt_ensure "$cmd" filter HNC_CTRL -I -m mac --mac-source "$mac" -p tcp -j DROP
    }
}

blacklist_add() {
    local ip=${1:--} mac=$2
    _ipt_binding_ok "$ip" "$mac" || return 1
    ipv6_filter_ok || [ "$IPV6_FILTER_OK" = 0 ] || { log "cannot verify IPv6 filter"; return 1; }
    log "Blacklist add: $ip ($mac)"
    _ipt_blacklist_mac "$IPT" "$mac" || return 1
    if [ "$IPV6_FILTER_OK" = 1 ]; then _ipt_blacklist_mac "$IP6T" "$mac" || return 1; fi

    [ "$ip" != "-" ] || return 0
    _ipt_binding_ok "$ip" "$mac" || return 1
    _ipt_ensure "$IPT" filter HNC_CTRL -A -s "$ip" -m mac --mac-source "$mac" -j DROP || return 1
    _ipt_ensure "$IPT" filter HNC_CTRL -A -d "$ip" -j DROP
}

# ═══════════════════════════════════════════════════════════════
# 白名单模式（v4+v6）
# ═══════════════════════════════════════════════════════════════
# C038 修复:
#   1. 存在热点口 $iface 时, 链首仅对 `! -i $iface` 放行 ESTABLISHED,RELATED 回包,
#      严禁无条件放行从热点口进来的存量 ESTABLISHED 包(否则非白名单设备已有长连接不断);
#   2. 链尾对非白名单热点设备尾置 TCP RST(缺 REJECT 容错) + DROP 立即切断存量长连接;
#   3. 动态维护 filter/FORWARD 链序锚点 HNC_ISOLATE -> HNC_CTRL -> HNC_WHITELIST。
whitelist_mode_on() {
    local iface=${1:-}
    [ -n "$iface" ] || iface=$(sed -n 's/^ACTIVE://p' "$HNC_DIR/run/hnc_state" 2>/dev/null | head -n 1 | tr -d ' \t\r\n')
    if [ -z "$iface" ] && [ ! -e "$HNC_DIR/run/hnc_state" ]; then
        for _wf in "$HNC_DIR/run/active_iface" "$HNC_DIR/run/hotspot_iface"; do
            [ -f "$_wf" ] || continue
            iface=$(head -n 1 "$_wf" 2>/dev/null | tr -d ' \t\r\n')
            [ -n "$iface" ] && break
        done
    fi
    case "$iface" in *[!A-Za-z0-9_.-]*) iface="" ;; esac

    ipt_dual_del_all -t filter -D HNC_WHITELIST -j DROP
    ipt_dual_del_all -t filter -D HNC_WHITELIST -p tcp -j REJECT --reject-with tcp-reset
    ipt_dual_del_all -t filter -D HNC_WHITELIST -m conntrack --ctstate ESTABLISHED,RELATED -j RETURN
    if [ -n "$iface" ]; then
        ipt_dual_del_all -t filter -D HNC_WHITELIST -i "$iface" -j DROP
        ipt_dual_del_all -t filter -D HNC_WHITELIST -i "$iface" -p tcp -j REJECT --reject-with tcp-reset
        ipt_dual_del_all -t filter -D HNC_WHITELIST ! -i "$iface" -m conntrack --ctstate ESTABLISHED,RELATED -j RETURN
        ipt_dual -t filter -I HNC_WHITELIST 1 ! -i "$iface" -m conntrack --ctstate ESTABLISHED,RELATED -j RETURN
        $IPT -t filter -A HNC_WHITELIST -i "$iface" -p tcp -j REJECT --reject-with tcp-reset 2>/dev/null || true
        if ipv6_filter_ok; then
            $IP6T -t filter -A HNC_WHITELIST -i "$iface" -p tcp -j REJECT --reject-with tcp-reset 2>/dev/null || true
        fi
        ipt_dual -t filter -A HNC_WHITELIST -i "$iface" -j DROP
    else
        ipt_dual -t filter -I HNC_WHITELIST 1 -m conntrack --ctstate ESTABLISHED,RELATED -j RETURN
        $IPT -t filter -A HNC_WHITELIST -p tcp -j REJECT --reject-with tcp-reset 2>/dev/null || true
        if ipv6_filter_ok; then
            $IP6T -t filter -A HNC_WHITELIST -p tcp -j REJECT --reject-with tcp-reset 2>/dev/null || true
        fi
        ipt_dual -t filter -A HNC_WHITELIST -j DROP
    fi
    _ensure_fwd_ordered_link HNC_WHITELIST
    log "Whitelist mode ON (iface=${iface:-any})"
}

whitelist_mode_off() {
    _ipt_resolve
    $IPT -t filter -F HNC_WHITELIST 2>/dev/null
    ipv6_filter_ok && $IP6T -t filter -F HNC_WHITELIST 2>/dev/null
    log "Whitelist mode OFF"
}

whitelist_add() {
    local ip=$1 mac=$2
    ipt_dual_del_all -t filter -D HNC_WHITELIST -m mac --mac-source "$mac" -j RETURN
    ipt_dual_del_all -t filter -D HNC_WHITELIST -m mac --mac-source "$mac" -j ACCEPT
    ipt_dual -t filter -I HNC_WHITELIST 1 -m mac --mac-source "$mac" -j RETURN
    if [ -n "$ip" ]; then
        ipt_del_all "$IPT" -t filter -D HNC_WHITELIST -s "$ip" -m mac --mac-source "$mac" -j RETURN
        ipt_del_all "$IPT" -t filter -D HNC_WHITELIST -s "$ip" -j RETURN
        ipt_del_all "$IPT" -t filter -D HNC_WHITELIST -s "$ip" -j ACCEPT
        $IPT -t filter -I HNC_WHITELIST 1 -s "$ip" -m mac --mac-source "$mac" -j RETURN
    fi
    log "Whitelist add: $ip ($mac)"
}

whitelist_remove() {
    local ip=$1 mac=$2
    ipt_dual_del_all -t filter -D HNC_WHITELIST -m mac --mac-source "$mac" -j RETURN
    ipt_dual_del_all -t filter -D HNC_WHITELIST -m mac --mac-source "$mac" -j ACCEPT
    if [ -n "$ip" ]; then
        ipt_del_all "$IPT" -t filter -D HNC_WHITELIST -s "$ip" -m mac --mac-source "$mac" -j RETURN
        ipt_del_all "$IPT" -t filter -D HNC_WHITELIST -s "$ip" -j RETURN
        ipt_del_all "$IPT" -t filter -D HNC_WHITELIST -s "$ip" -j ACCEPT
    fi
    log "Whitelist remove: $ip ($mac)"
    return 0  # Patch 4.b: 幂等清理强制返 0,见 unmark_device
}

# ═══════════════════════════════════════════════════════════════
# 流量统计（双栈 v4 + v6）
# ═══════════════════════════════════════════════════════════════
# HNC_STATS 轻量互斥锁: 串行化 ensure_stats_online(结转 /128 退休字节 + 删内核规则)
# 与 stats_all(汇总内核实时字节 + stats_v6_retired), 消除并发读写导致的 2x 翻倍毛刺与归零重扣费。
STATS_LOCK_DIR="$HNC_DIR/run/stats_v6.lock"
_ST_LOCK_ID=""
_ST_WORK="$STATS_LOCK_DIR/dump"
_stats_file() {
    local size
    [ ! -L "$1" ] || return 1
    [ -e "$1" ] || return 0
    [ -f "$1" ] && [ -r "$1" ] && size=$(stat -c %s "$1") &&
        [ "$size" -le "${2:-1048576}" ]
}
_stats_pid() {
    local p="" path="$STATS_LOCK_DIR/pid"
    [ ! -L "$STATS_LOCK_DIR" ] && [ -d "$STATS_LOCK_DIR" ] &&
        _stats_file "$path" 32 || return 1
    [ -e "$path" ] || return 0
    IFS= read -r p < "$path" || [ -n "$p" ] || [ ! -s "$path" ] || return 1
    printf '%s\n' "$p"
}
_stats_remove_lock() {
    local dir=$1
    [ -d "$dir" ] && [ ! -L "$dir" ] && [ ! -L "$dir/dump" ] || return 1
    if [ -d "$dir/dump" ]; then
        rm -f "$dir/dump/"* && rmdir "$dir/dump" || return 1
    fi
    rm -f "$dir/pid" "$dir/ts" && rmdir "$dir"
}
stats_lock() {
    [ ! -L "$HNC_DIR/run" ] && mkdir -p "$HNC_DIR/run" 2>/dev/null || return 1
    local _n=0 _lp _ts _now _stale _grave _id
    while ! mkdir "$STATS_LOCK_DIR" 2>/dev/null; do
        _id=$(stat -c '%d:%i' "$STATS_LOCK_DIR" 2>/dev/null) && _lp=$(_stats_pid) || return 1
        _stale=0
        case "$_lp" in
            ''|0*|*[!0-9]*|??????????*)
                # 持锁进程在写 pid 前退出时，给目录初始化留出余量。
                _ts=$(stat -c %Y "$STATS_LOCK_DIR" 2>/dev/null)
                _now=$(date +%s 2>/dev/null || echo 0)
                case "$_ts:$_now" in *[!0-9:]*|:*) ;;
                    *) [ $((_now - _ts)) -ge 30 ] && _stale=1 ;;
                esac ;;
            *) [ ! -d "/proc/$_lp" ] && ! kill -0 "$_lp" 2>/dev/null && _stale=1 ;;
        esac
        if [ "$_stale" = 1 ] && mkdir "$STATS_LOCK_DIR/reclaim" 2>/dev/null; then
            # 先占用回收权再重读，避免两个读者先后移走残留锁和新锁。
            if [ "$_id" = "$(stat -c '%d:%i' "$STATS_LOCK_DIR")" ] &&
                [ "$(_stats_pid)" = "$_lp" ] &&
                _grave=$(mktemp -d "$HNC_DIR/run/.stats-old.XXXXXX") &&
                mv "$STATS_LOCK_DIR" "$_grave/lock"; then
                rmdir "$_grave/lock/reclaim" && _stats_remove_lock "$_grave/lock" && rmdir "$_grave" || return 1
                continue
            fi
            rmdir "$STATS_LOCK_DIR/reclaim" 2>/dev/null
            return 1
        fi
        _n=$((_n + 1))
        [ "$_n" -ge "${1:-30}" ] && return 1
        sleep 0.1 2>/dev/null || sleep 1
    done
    _ST_LOCK_ID=$(stat -c '%d:%i' "$STATS_LOCK_DIR") &&
        (umask 077; set -C; echo "$$" > "$STATS_LOCK_DIR/pid") || { rmdir "$STATS_LOCK_DIR"; return 1; }
    (umask 077; set -C; date +%s > "$STATS_LOCK_DIR/ts") 2>/dev/null ||
        { stats_unlock; return 1; }
    return 0
}

_stats_owned() {
    [ -n "$_ST_LOCK_ID" ] && [ "$(_stats_pid)" = "$$" ] &&
        [ "$_ST_LOCK_ID" = "$(stat -c '%d:%i' "$STATS_LOCK_DIR")" ]
}
stats_unlock() {
    _stats_owned || return 1
    _ST_LOCK_ID=""
    _stats_remove_lock "$STATS_LOCK_DIR"
}

# 幂等维护单 IP 的 v4 HNC_STATS 规则:
#   - 缺则 -A 补齐(保住已有规则的累计字节, 不因重设限速清零);
#   - 若历史竞态留下了 >1 条同向重复规则, 仅裁掉多余副本保留 1 条。
_ensure_v4_stats_ip() {
    _ipt_resolve
    local ip=$1 _cnt _extra
    [ -z "$ip" ] && return 1
    $IPT -t mangle -L HNC_STATS -n >/dev/null 2>&1 || $IPT -t mangle -N HNC_STATS 2>/dev/null
    if ! $IPT -t mangle -C HNC_STATS -s "$ip" -j RETURN 2>/dev/null; then
        $IPT -t mangle -A HNC_STATS -s "$ip" -j RETURN 2>/dev/null || return 1
    else
        _cnt=$($IPT -t mangle -S HNC_STATS 2>/dev/null | awk -v t="$ip" '$1=="-A" && $3=="-s" && ($4==t || $4==t"/32") && $NF=="RETURN"{c++} END{print c+0}')
        _extra=$((_cnt - 1))
        while [ "$_extra" -gt 0 ]; do
            $IPT -t mangle -D HNC_STATS -s "$ip" -j RETURN 2>/dev/null || break
            _extra=$((_extra - 1))
        done
    fi
    if ! $IPT -t mangle -C HNC_STATS -d "$ip" -j RETURN 2>/dev/null; then
        $IPT -t mangle -A HNC_STATS -d "$ip" -j RETURN 2>/dev/null || return 1
    else
        _cnt=$($IPT -t mangle -S HNC_STATS 2>/dev/null | awk -v t="$ip" '$1=="-A" && $3=="-d" && ($4==t || $4==t"/32") && $NF=="RETURN"{c++} END{print c+0}')
        _extra=$((_cnt - 1))
        while [ "$_extra" -gt 0 ]; do
            $IPT -t mangle -D HNC_STATS -d "$ip" -j RETURN 2>/dev/null || break
            _extra=$((_extra - 1))
        done
    fi
    return 0
}

# ═══════════════════════════════════════════════════════════════
# 双栈统计地址归一化
# ═══════════════════════════════════════════════════════════════
_IP6_CANON_AWK='
function canon_ip6(raw,    s, hal, nl, nr, L, R, z, out, i, h) {
    s = tolower(raw)
    sub(/\/[0-9]+$/, "", s)
    sub(/%.*/, "", s)
    if (s !~ /:/) return s
    if (index(s, "::") > 0) {
        split(s, hal, "::")
        nl = (hal[1] == "") ? 0 : split(hal[1], L, ":")
        nr = (hal[2] == "") ? 0 : split(hal[2], R, ":")
        z = 8 - nl - nr
        out = ""
        for (i = 1; i <= nl; i++) { h = L[i]; sub(/^0+/, "", h); if (h == "") h = "0"; out = (out == "" ? h : out ":" h) }
        for (i = 1; i <= z; i++)  { out = (out == "" ? "0" : out ":0") }
        for (i = 1; i <= nr; i++) { h = R[i]; sub(/^0+/, "", h); if (h == "") h = "0"; out = (out == "" ? h : out ":" h) }
        return out
    }
    nl = split(s, L, ":")
    out = ""
    for (i = 1; i <= nl; i++) { h = L[i]; sub(/^0+/, "", h); if (h == "") h = "0"; out = (out == "" ? h : out ":" h) }
    return out
}
'

# Shell 回退与 Go 的累计口径一致。awk 数值是 double，超过 2^53 后逐位相加，
# 上限取 int64 最大值，不能把合法大计数打印成科学计数或负数。
_STATS_AWK="$_IP6_CANON_AWK"'
function stat_mac(s,    a,j) {
    if (split(s,a,":")!=6) return 0
    for(j=1;j<=6;j++) if(a[j]!~/^[0-9a-fA-F][0-9a-fA-F]$/) return 0
    return 1
}
function stat_ip4(s,    a,j) {
    if (split(s,a,"[.]")!=4) return 0
    for(j=1;j<=4;j++) if(a[j]!~/^(0|[1-9][0-9]?[0-9]?)$/ || a[j]+0>255) return 0
    return 1
}
function stat_ip6(s,    a,j,n,k) {
    sub(/\/128$/,"",s)
    if (s!~/:/ || s~/[^0-9a-fA-F:]/ || s~/:::/ || length(s)>39) return 0
    if (gsub(/::/,"::",s)>1 || s~/^:[^:]/ || s~/[^:]:$/) return 0
    n=split(s,a,":"); k=0
    for(j=1;j<=n;j++) if(a[j]!=""){if(length(a[j])>4)return 0;k++}
    return index(s,"::") ? (k>0 && k<8) : (k==8)
}
function count_ok(s) {return s~/^[0-9]+$/ && length(s)<=20}
function valid_map(n,addr,mac,    key) {
    if(n!=2 || !stat_ip6(addr) || !stat_mac(mac)) return 0
    key=canon_ip6(addr)
    if((key in checked_map) && checked_map[key]!=tolower(mac)) return 0
    checked_map[key]=tolower(mac)
    return 1
}
function valid_ret(n,mac,rx,tx) {
    return (n==2 || n==3) && stat_mac(mac) && count_ok(rx) && (n==2 || count_ok(tx)) && !checked_ret[tolower(mac)]++
}
function add_count(a,b,    k,n,q,i,j) {
    if (length(a)<15 && length(b)<15) return sprintf("%.0f",a+b)
    q=0; k=""; i=length(a); j=length(b)
    while(i || j || q) {
        n=q
        if(i) n+=substr(a,i--,1)+0
        if(j) n+=substr(b,j--,1)+0
        k=(n%10) k; q=int(n/10)
    }
    sub(/^0+/,"",k)
    if (length(k)>19 || (length(k)==19 && ("x" k)>"x9223372036854775807")) return "9223372036854775807"
    return k=="" ? "0" : k
}
'

# 独立复制脚本或升级中尚未同步助手时，保留原有超时方式。
_ipt_timeout_init() {
    _HC_TIMEOUT=$(command -v timeout 2>/dev/null) || _HC_TIMEOUT=""
    if [ -f "$HNC_DIR/bin/hnc_xt_timeout.sh" ] && [ ! -L "$HNC_DIR/bin/hnc_xt_timeout.sh" ] &&
        [ -r "$HNC_DIR/bin/hnc_xt_timeout.sh" ]; then
        . "$HNC_DIR/bin/hnc_xt_timeout.sh"
    fi
}

# 完整接收退出码及输出后才解析。正常热路径每族只查一次；仅在旧版 -w
# 报参数不兼容时去掉 -w 2，绝不使用无限等待的裸 -w。
_stats_xt() {
    local cmd=$1 file=$2
    shift 2
    cmd=${cmd% -w}
    (
        ulimit -f 2048 2>/dev/null || exit 1
        if [ -n "$_HC_TIMEOUT" ]; then
            "$_HC_TIMEOUT" -k 1 2 $cmd -t mangle "$@"
        else
            $cmd -t mangle "$@"
        fi
    ) > "$file" 2> "$_ST_WORK/error"
}

# rc=8 仅供 stats_all 判断无 v6 能力。ensure 已确认 HNC_STATS 存在，
# 因此重读时同样的 8 表示证据发生变化，不能继续回收旧地址。
_stats_dump() {
    local family=$1 cmd=$2 raw="$_ST_WORK/raw" rc=0 err
    if ! command -v "${cmd%% *}" >/dev/null 2>&1; then
        [ "$family" != 6 ] || return 8
        return 1
    fi
    _stats_xt "$cmd" "$raw" -L HNC_STATS -nvx || rc=$?
    if [ "$rc" = 2 ] && [ ! -s "$raw" ] && [ "$cmd" != "${cmd% -w 2}" ]; then
        cmd=${cmd% -w 2}
        rc=0
        _stats_xt "$cmd" "$raw" -L HNC_STATS -nvx || rc=$?
    fi
    if [ "$rc" != 0 ]; then
        [ "$family" = 6 ] && [ ! -s "$raw" ] || return 1
        err=$(head -c 512 "$_ST_WORK/error") || return 1
        case "$rc:$err" in
            [13]:*"Table does not exist"*|[13]:*"table does not exist"*|[13]:*"Address family not supported"*) return 8 ;;
            1:*"No chain/target/match"*|1:*"Chain 'HNC_STATS' does not exist"*|1:*"chain 'HNC_STATS' does not exist"*)
                # 链不存在必须与可读的 mangle 全表一致。锁超时、无权限、
                # 读回截断或链仍在均不可降级。
                _stats_xt "$cmd" "$raw" -S && _stats_file "$raw" && awk '
                    $1=="-P" && $2=="FORWARD" && $3~/^(ACCEPT|DROP)$/ {policy=1}
                    $1!~/^-(P|A|N)$/ || NF<2 || ($1=="-N" && NF!=2) {bad=1}
                    {for(i=2;i<=NF;i++) if($i=="HNC_STATS") bad=1}
                    END {exit !(policy && !bad)}' "$raw" || return 1
                return 8 ;;
        esac
        return 1
    fi
    [ -s "$raw" ] && _stats_file "$raw" || return 1
    awk -v fam="$family" "$_STATS_AWK"'
    !NF {next}
    $1=="Chain" && $2=="HNC_STATS" && !chain && !rows {chain=1;next}
    $1=="pkts" && $2=="bytes" && $3=="target" && chain && !rows && $NF=="destination" {columns=1;next}
    {
        # legacy 有 "--" 列，iptables-nft 省略该列。
        first=($5=="--" ? 8 : 7)
        if (!count_ok($1) || !count_ok($2) || $3!="RETURN" || NF<=first) exit 1
        src=$first; dst=$(first+1); rows++
        if (fam==4) {
            sub(/\/32$/,"",src); sub(/\/32$/,"",dst)
            if (NF!=first+1) exit 1
            if (src=="0.0.0.0/0" && stat_ip4(dst)) rx[dst]=add_count(rx[dst],$2)
            else if (dst=="0.0.0.0/0" && stat_ip4(src)) tx[src]=add_count(tx[src],$2)
            else exit 1
        } else if (NF==first+3 && src=="::/0" && dst=="::/0" && $(first+2)=="MAC" && stat_mac($NF)) {
            mac=tolower($NF); tx[mac]=add_count(tx[mac],$2)
        } else if (NF==first+1 && src=="::/0" && stat_ip6(dst)) {
            dst=tolower(dst); sub(/\/128$/,"",dst)
            key=canon_ip6(dst); rx[key]=add_count(rx[key],$2); raw_of[key]=dst
        } else exit 1
    }
    END {
        if (!rows && !(chain && columns)) exit 1
        for (m in tx) printf "%s %s %s\n",(fam==4?"TX":"MAC"),m,tx[m]
        for (d in rx) printf "%s %s %s %s\n",(fam==4?"RX":"DST"),d,rx[d],raw_of[d]
    }' "$raw"
}
_ip6_stats_dump() {
    _stats_dump 6 "$IP6T"
}

ensure_stats_online() {
    local rc=0
    stats_lock || return 11
    trap 'stats_unlock' EXIT
    trap 'exit 143' HUP INT TERM
    (umask 077; mkdir "$_ST_WORK") && _stats_inputs_safe && _stats_maintain || rc=1
    stats_unlock || rc=1
    trap - EXIT HUP INT TERM
    return "$rc"
}

_stats_maintain() {
    _ipt_resolve
    _stats_owners || return 1
    local v6_map="$HNC_DIR/run/stats_v6_map"
    local v6_ret="$HNC_DIR/run/stats_v6_retired"

    if ! $IPT -t mangle -L HNC_STATS -n >/dev/null 2>&1; then
        # v4 读失败或新建并不意味着 v6 字节归零。
        $IPT -t mangle -N HNC_STATS 2>/dev/null &&
            $IPT -t mangle -L HNC_STATS -n >/dev/null 2>&1 || return 1
    fi
    $IPT -t mangle -C FORWARD -j HNC_STATS 2>/dev/null \
        || $IPT -t mangle -I FORWARD 3 -j HNC_STATS 2>/dev/null \
        || $IPT -t mangle -A FORWARD -j HNC_STATS 2>/dev/null || return 1
    if ipv6_mangle_ok; then
        if ! $IP6T -t mangle -L HNC_STATS -n >/dev/null 2>&1; then
            $IP6T -t mangle -N HNC_STATS 2>/dev/null &&
                $IP6T -t mangle -L HNC_STATS -n >/dev/null 2>&1 || return 1
        fi
        $IP6T -t mangle -C FORWARD -j HNC_STATS 2>/dev/null \
            || $IP6T -t mangle -I FORWARD 3 -j HNC_STATS 2>/dev/null \
            || $IP6T -t mangle -A FORWARD -j HNC_STATS 2>/dev/null || return 1
    else
        [ ! -e "$v6_map" ] && [ ! -e "$v6_ret" ] || return 1
        [ "$IPV6_OK" = 0 ] || ! command -v "${IP6T%% *}" >/dev/null 2>&1 || return 1
    fi

    local online_tmp="$_ST_WORK/online" mac_tmp="$_ST_WORK/owners" on_macs_tmp="$_ST_WORK/onmac"
    # 没有清单时不可清场。明确的空对象 {} 才允许清理最后一台离线设备。
    [ -s "$mac_tmp" ] || [ -s "$_ST_WORK/devices" ] || return 0
    awk '!seen[$2]++ {print $2}' "$mac_tmp" > "$on_macs_tmp" &&
        awk '!seen[$1]++ {print $1}' "$mac_tmp" > "$online_tmp" || return 1

    while IFS= read -r ip; do
        [ -z "$ip" ] && continue
        _ensure_v4_stats_ip "$ip" || return 1
    done < "$online_tmp"

    # 合法数据源下(含 "{}" 全员离线): 清理已离线 IPv4 计数规则
    $IPT -t mangle -S HNC_STATS 2>/dev/null \
        | awk '/-j RETURN/{for(i=1;i<=NF;i++) if($i=="-s"||$i=="-d"){t=$(i+1); sub(/\/32$/,"",t); print t}}' \
        | sort -u | while IFS= read -r ip; do
        [ -z "$ip" ] && continue
        grep -qxF "$ip" "$online_tmp" 2>/dev/null && continue
        ipt_del_all "$IPT" -t mangle -D HNC_STATS -s "$ip" -j RETURN
        ipt_del_all "$IPT" -t mangle -D HNC_STATS -d "$ip" -j RETURN
    done

    # IPv6 双栈设备流量计数闭环
    #   1) 在线 MAC: 幂等维护唯一一条 -m mac 上行计数与活跃邻居 -d <ip6>/128 下行计数;
    #   2) 在线设备过期的 RFC 4941 临时地址: 先把内核字节结转累加至 stats_v6_retired[mac], 再删 -d 规则, 零漏计零泄漏;
    #   3) 已离线设备(不在 on_macs_tmp): 同步删除 -m mac 与其名下全部 -d <ip6>/128 规则, 并清空 stats_v6_map/stats_v6_retired,
    #      保证 v4+v6 同步归零, 杜绝重连时 cur<prev 非对称残留引发 limit_policy 重复扣减配额!
    if ipv6_mangle_ok; then
        local iface neigh_tmp d6_now act_d6_tmp del_d6_tmp _cnt _extra _n6_raw
        _stats_file "$HNC_DIR/run/iface.cache" 128 || return 1
        iface=$(cat "$HNC_DIR/run/iface.cache" 2>/dev/null | tr -d '\r\n ')
        [ -z "$iface" ] && iface=$(sh "$HNC_DIR/bin/device_detect.sh" iface 2>/dev/null | tr -d '\r\n ')

        # 1) 在线 MAC 上行规则补齐 + 去重; 离线 MAC 上行规则清理
        while IFS= read -r m; do
            [ -z "$m" ] && continue
            if ! $IP6T -t mangle -C HNC_STATS -m mac --mac-source "$m" -j RETURN 2>/dev/null; then
                $IP6T -t mangle -A HNC_STATS -m mac --mac-source "$m" -j RETURN 2>/dev/null
            else
                _cnt=$($IP6T -t mangle -S HNC_STATS 2>/dev/null | awk -v m="$m" 'tolower($0) ~ ("--mac-source " m " ") && $NF=="RETURN"{c++} END{print c+0}')
                _extra=$((_cnt - 1))
                while [ "$_extra" -gt 0 ]; do
                    $IP6T -t mangle -D HNC_STATS -m mac --mac-source "$m" -j RETURN 2>/dev/null || break
                    _extra=$((_extra - 1))
                done
            fi
        done < "$on_macs_tmp"

        $IP6T -t mangle -S HNC_STATS 2>/dev/null \
            | awk '/--mac-source/ && /-j RETURN/{for(i=1;i<NF;i++) if($i=="--mac-source") print tolower($(i+1))}' \
            | sort -u | while IFS= read -r m; do
            [ -z "$m" ] && continue
            grep -qxF "$m" "$on_macs_tmp" 2>/dev/null && continue
            ipt_del_all "$IP6T" -t mangle -D HNC_STATS -m mac --mac-source "$m" -j RETURN
        done

        # 2) 采集当前活跃的全局/ULA IPv6 邻居(仅限在线 MAC; ip -6 neigh 失败时回退 ip neigh)
        neigh_tmp="$_ST_WORK/n6"
        act_d6_tmp="$_ST_WORK/act6"
        del_d6_tmp="$_ST_WORK/del6"
        d6_now="$_ST_WORK/d6now"
        : > "$neigh_tmp"
        if [ -n "$iface" ] && [ -s "$on_macs_tmp" ]; then
            if ! _n6_raw=$(ip -6 neigh show dev "$iface" 2>/dev/null) || { [ -z "$_n6_raw" ] && [ -z "${HNC_TEST_MODE:-}" ]; }; then
                _n6_raw=$(ip neigh show dev "$iface" 2>/dev/null)
            fi
            printf '%s\n' "$_n6_raw" | awk -v onf="$on_macs_tmp" "$_IP6_CANON_AWK"'
            BEGIN { while ((getline m < onf) > 0) if (m != "") on[m] = 1; close(onf) }
            $1 ~ /:/ {
                a = tolower($1)
                if (a ~ /^fe80:/ || a ~ /^ff/ || a == "::1" || a == "::") next
                st = $NF
                if (st == "FAILED" || st == "INCOMPLETE") next
                mac = ""
                for (i = 2; i <= NF; i++) {
                    if ($i == "lladdr" && i < NF) { mac = tolower($(i+1)); break }
                }
                if (mac in on) {
                    ca = canon_ip6(a)
                    if (!seen[ca]++) print ca, mac, a
                }
            }' > "$neigh_tmp"
        fi

        while read -r ca m raw_a; do
            [ -z "$ca" ] && continue
            if ! $IP6T -t mangle -C HNC_STATS -d "$raw_a/128" -j RETURN 2>/dev/null \
               && ! $IP6T -t mangle -C HNC_STATS -d "$ca/128" -j RETURN 2>/dev/null; then
                $IP6T -t mangle -A HNC_STATS -d "$raw_a/128" -j RETURN 2>/dev/null
            fi
        done < "$neigh_tmp"

        # 3) 读取当前内核 IPv6 HNC_STATS 计数: 对已不在活跃邻居表中的 /128 规则执行结转或离线淘汰
        # 空快照或错误不能当作旧地址已退役。读失败时完整保留原始映射。
        _ip6_stats_dump > "$d6_now" && _stats_owned &&
            _stats_file "$v6_map" && _stats_file "$v6_ret" || return 1
        : > "$_ST_WORK/map" && : > "$_ST_WORK/ret" && : > "$del_d6_tmp" || return 1
        awk -v nf="$neigh_tmp" -v onf="$on_macs_tmp" -v d6="$d6_now" \
            -v v6m="$v6_map" -v v6r="$v6_ret" \
            -v out_map="$_ST_WORK/map" -v out_ret="$_ST_WORK/ret" -v out_del="$del_d6_tmp" "$_STATS_AWK"'
        BEGIN {
            while ((getline m < onf) > 0) if (m != "") on[m] = 1
            close(onf)
            while ((getline ln < v6m) > 0) {
                n=split(ln, a, " ")
                if (!n) continue
                if (!valid_map(n,a[1],a[2])) exit 1
                owner[canon_ip6(a[1])] = tolower(a[2])
            }
            close(v6m)
            while ((getline ln < nf) > 0) {
                split(ln, a, " ")
                if (a[1] != "" && a[2] != "") {
                    active[a[1]] = a[2]
                    owner[a[1]] = a[2]
                }
            }
            close(nf)
            while ((getline ln < v6r) > 0) {
                n=split(ln, a, " ")
                if (!n) continue
                if (!valid_ret(n,a[1],a[2],a[3])) exit 1
                m = tolower(a[1])
                if (m in on) {
                    ret_rx[m] = add_count("",a[2])
                    ret_tx[m] = add_count("",a[3])
                }
            }
            close(v6r)
            while ((getline ln < d6) > 0) {
                split(ln, a, " ")
                if (a[1] != "DST") continue
                ca = a[2]; b = a[3]; raw_d = (a[4] != "" ? a[4] : a[2])
                if (ca in active) continue
                own = owner[ca]
                if (own != "" && (own in on) && b > 0) {
                    ret_rx[own] = add_count(ret_rx[own],b)
                }
                print raw_d > out_del
                if (raw_d != ca) print ca > out_del
                delete owner[ca]
            }
            close(d6)
            for (ca in active) {
                printf "%s %s\n", ca, active[ca] > out_map
            }
            for (m in ret_rx) {
                if ((m in on) && (ret_rx[m] > 0 || ret_tx[m] > 0)) {
                    printf "%s %s %s\n", m, ret_rx[m], add_count("",ret_tx[m]) > out_ret
                }
            }
        }' || return 1
        _stats_owned && _stats_file "$v6_map" && _stats_file "$v6_ret" || return 1
        # 两个文件共享统计锁。第二次改名失败必须还原第一份，否则重试时
        # 无法确定旧 /128 归属；两份均提交前不删内核记录。
        [ ! -f "$v6_map" ] || cp "$v6_map" "$_ST_WORK/previous" || return 1
        mv -f "$_ST_WORK/map" "$v6_map" || return 1
        if ! mv -f "$_ST_WORK/ret" "$v6_ret"; then
            if [ -f "$_ST_WORK/previous" ]; then
                mv -f "$_ST_WORK/previous" "$v6_map" || return 1
            else
                rm -f "$v6_map" || return 1
            fi
            return 1
        fi

        # 4) 从内核链彻底删除已结转/已离线的 -d <ip6>/128 规则(含任何孤立 -d 规则)
        if [ -s "$del_d6_tmp" ]; then
            sort -u "$del_d6_tmp" | while IFS= read -r old6; do
                [ -z "$old6" ] && continue
                ipt_del_all "$IP6T" -t mangle -D HNC_STATS -d "$old6/128" -j RETURN
            done
        fi
        # 兜底清理 byte=0 或未命中 dump 的残留 -d 规则, 并裁除活跃 /128 的重复副本
        awk '{print $1}' "$neigh_tmp" > "$act_d6_tmp"
        $IP6T -t mangle -S HNC_STATS 2>/dev/null \
            | awk "$_IP6_CANON_AWK"'/-d / && /-j RETURN/{for(i=1;i<NF;i++) if($i=="-d"){raw=$(i+1); sub(/\/128$/,"",raw); print canon_ip6(raw), raw}}' \
            | awk '{cnt[$1]++; raw[$1]=$2} END{for(c in cnt) print c, cnt[c], raw[c]}' \
            | while read -r ca cnt raw6; do
            [ -z "$ca" ] && continue
            if ! grep -qxF "$ca" "$act_d6_tmp" 2>/dev/null; then
                ipt_del_all "$IP6T" -t mangle -D HNC_STATS -d "$raw6/128" -j RETURN
            elif [ "${cnt:-0}" -gt 1 ]; then
                _extra=$((cnt - 1))
                while [ "$_extra" -gt 0 ]; do
                    $IP6T -t mangle -D HNC_STATS -d "$raw6/128" -j RETURN 2>/dev/null || break
                    _extra=$((_extra - 1))
                done
            fi
        done
        rm -f "$neigh_tmp" "$act_d6_tmp" "$del_d6_tmp" "$d6_now" 2>/dev/null
    fi

    rm -f "$online_tmp" "$mac_tmp" "$on_macs_tmp" 2>/dev/null
    return 0
}

_stats_inputs_safe() {
    [ ! -L "$HNC_DIR/data" ] && _stats_file "$HNC_DIR/run/devices.flat" 4194304 &&
        _stats_file "$HNC_DIR/data/devices.json" 4194304 &&
        _stats_file "$HNC_DIR/run/stats_v6_map" && _stats_file "$HNC_DIR/run/stats_v6_retired"
}

# 设备表只用于将 IPv6 计数归回 IPv4，保持旧版非空 flat 优先。不能用
# 损坏的清单产生看似合理的单栈总数。同一 MAC 的 IPv6 计数只加入一个地址。
_stats_owners() {
    local flat="$HNC_DIR/run/devices.flat" json="$HNC_DIR/data/devices.json" owners="$_ST_WORK/owners" rc=0
    : > "$owners" || return 1
    if [ -s "$flat" ]; then
        awk -F'[ \t|]+' "$_STATS_AWK"'
            !NF || /^[[:space:]]*($|#)/ {next}
            {
                m="";ip=""
                for(i=1;i<=NF;i++) {
                    if (!m && stat_mac($i)) m=tolower($i)
                    else if (!ip && stat_ip4($i)) ip=$i
                }
                if(!m) exit 1
                if(ip) print ip,m
            }' "$flat" > "$owners" || return 1
    fi
    if [ ! -s "$owners" ] && [ -f "$json" ]; then
        [ -f "$HNC_DIR/bin/json_guard.sh" ] && [ ! -L "$HNC_DIR/bin/json_guard.sh" ] || return 1
        tr '\r\n' '  ' < "$json" > "$_ST_WORK/devices" || return 1
        sh "$HNC_DIR/bin/json_guard.sh" "$_ST_WORK/devices" >/dev/null || return 1
        grep -Eq '^[[:space:]]*\{.*\}[[:space:]]*$' "$_ST_WORK/devices" || return 1
        grep -oE '"([0-9a-fA-F]{2}:){5}[0-9a-fA-F]{2}"[[:space:]]*:[[:space:]]*\{[^}]*\}' \
            "$_ST_WORK/devices" > "$_ST_WORK/blocks" || rc=$?
        [ "$rc" -le 1 ] || return 1
        awk -F'"' "$_STATS_AWK"'
            {
                for(i=4;i<NF;i+=2) if($i=="ip" && stat_ip4($(i+2))) {print $(i+2),tolower($2); break}
            }' "$_ST_WORK/blocks" > "$owners" || return 1
        [ -s "$owners" ] || grep -Eq '^[[:space:]]*\{[[:space:]]*\}[[:space:]]*$' "$_ST_WORK/devices" || return 1
    fi
    awk '($1 in owner) && owner[$1]!=$2 {exit 1} {owner[$1]=$2}' "$owners"
}

_stats_collect() {
    local v6_map="$HNC_DIR/run/stats_v6_map" v6_ret="$HNC_DIR/run/stats_v6_retired" rc=0
    local d4="$_ST_WORK/v4" d6="$_ST_WORK/v6"
    _stats_dump 4 "$IPT" > "$d4" || return 1
    _ip6_stats_dump > "$d6" || rc=$?
    _stats_owned && _stats_inputs_safe || return 1
    # 维护脚本只有成功读取 IPv6 链后才发布这些文件，即使文件当前为空，
    # 也不能把后来丢失的 IPv6 工具或链当作一开始就不支持。
    [ "$rc" = 0 ] || { [ "$rc" = 8 ] && [ ! -e "$v6_map" ] && [ ! -e "$v6_ret" ]; } || return 1
    _stats_owners || return 1
    [ -f "$v6_map" ] || v6_map=/dev/null
    [ -f "$v6_ret" ] || v6_ret=/dev/null
    awk "$_STATS_AWK"'
        !NF {next}
        FILENAME==ARGV[1] {
            if(!($2 in mac_ip)) mac_ip[$2]=$1
            next
        }
        FILENAME==ARGV[2] {
            if(!valid_map(NF,$1,$2)) exit 1
            next
        }
        FILENAME==ARGV[3] {
            if(!valid_ret(NF,$1,$2,$3)) exit 1
            m=tolower($1)
            ip=mac_ip[m]
            if(ip!=""){rx[ip]=add_count(rx[ip],$2); tx[ip]=add_count(tx[ip],$3); seen[ip]=1}
            next
        }
        {
            if(FILENAME==ARGV[4]) ip=$2
            else ip=mac_ip[$1=="MAC" ? $2 : checked_map[$2]]
            if(ip=="") next
            if($1=="MAC" || $1=="TX") tx[ip]=add_count(tx[ip],$3)
            else rx[ip]=add_count(rx[ip],$3)
            seen[ip]=1
        }
        END {for(ip in seen) printf "%s %s %s\n",ip,(ip in rx ? rx[ip] : "0"),(ip in tx ? tx[ip] : "0")}
    ' "$_ST_WORK/owners" "$v6_map" "$v6_ret" "$d4" "$d6"
}

stats_all() {
    local rows rc=0
    # Go 兜底预算 3 秒。读锁忙时返回 11，交由下一次采样处理。
    stats_lock 10 || return 11
    trap 'stats_unlock' EXIT
    trap 'exit 143' HUP INT TERM
    (umask 077; mkdir "$_ST_WORK") && rows=$(_stats_collect) || rc=1
    stats_unlock || rc=1
    trap - EXIT HUP INT TERM
    [ "$rc" = 0 ] || return "$rc"
    [ -z "$rows" ] || printf '%s\n' "$rows"
}

# ─── 命令分发 ────────────────────────────────────────────────
# v3.9.2 Patch 0: 写操作加锁,协调并发写入
#   - 单设备写(mark/whitelist 操作): 按 MAC 加锁
#   - 全局写(init/cleanup/whitelist_on/whitelist_off/unmark/blacklist_add/blacklist_remove): gate 锁
#   - 读(stats/stats_all/ensure_stats/reset_counters): 不加锁
# 锁失败(rc=11) 向上传递,调用方可选择重试或放弃。
# 见 bin/hnc_lock.sh 门禁模式说明。
if [ -r "$HNC_DIR/bin/hnc_lock.sh" ]; then
    . "$HNC_DIR/bin/hnc_lock.sh"
else
    # hnc_lock.sh 不可用时降级为无锁模式,保持向后兼容
    # 这不应该在正常部署里发生,但测试环境 / 部分升级场景下可能
    mac_lock()    { return 0; }
    mac_unlock()  { return 0; }
    gate_lock()   { return 0; }
    gate_unlock() { return 0; }
fi

case "$1" in
    # ═══ 生命周期与设备策略，按动作选择 gate 或 per-MAC 锁 ═══
    init|cleanup|mark|unmark|blacklist_add|blacklist_remove|bl_del)
        [ -r "$HNC_DIR/bin/hnc_lock.sh" ] && [ -r "$HNC_DIR/bin/hnc_iptables_lifecycle.sh" ] || {
            log "$1: required lifecycle or lock helper missing"
            exit 1
        }
        _ipt_timeout_init
        . "$HNC_DIR/bin/hnc_iptables_lifecycle.sh" || exit 1
        case "$1" in
            init|cleanup) hnc_ipt_lifecycle "$1" ;;
            blacklist_add|blacklist_remove|bl_del)
                _HC_BLOCK_TOUCHED=0 _HC_BLOCK_UPDATED=0
                hnc_ipt_device_update "$@"
                rc=$?
                if [ "$rc" != 0 ] && [ "$_HC_BLOCK_TOUCHED" = 1 ]; then
                    if [ "$_HC_BLOCK_UPDATED" = 1 ]; then echo "BLOCKLIST=failed changes=verified"
                    else echo "BLOCKLIST=failed changes=possible"; fi
                fi
                exit "$rc" ;;
            *) hnc_ipt_device_update "$@" ;;
        esac
        exit $? ;;
    whitelist_on)
        gate_lock || exit 11
        whitelist_mode_on "$2"
        rc=$?
        gate_unlock
        exit $rc ;;
    whitelist_off)
        gate_lock || exit 11
        whitelist_mode_off
        rc=$?
        gate_unlock
        exit $rc ;;

    # ═══ per-MAC 锁(参数 2 或 3 是 MAC) ══════════════════════
    # whitelist_add <ip> <mac>    → MAC 在 $3
    # whitelist_remove <ip> <mac> → MAC 在 $3
    whitelist_add)
        mac_lock "$3" || exit 11
        whitelist_add "$2" "$3"
        rc=$?
        mac_unlock "$3"
        exit $rc ;;
    whitelist_remove)
        mac_lock "$3" || exit 11
        whitelist_remove "$2" "$3"
        rc=$?
        mac_unlock "$3"
        exit $rc ;;

    # ═══ 客户端隔离与统计 ════════════════════════════════════
    set_isolation)
        gate_lock || exit 11
        _ipt_resolve
        trap 'gate_unlock' EXIT
        trap 'exit 143' TERM
        trap 'exit 130' INT
        [ -r "$HNC_DIR/bin/hnc_filter_verify.sh" ] || exit 14
        . "$HNC_DIR/bin/hnc_filter_verify.sh" || exit 14
        hncf_simple HNC_ISOLATE "$2" "$3"
        rc=$?
        case "$rc" in
            0) case "$3" in
                   1|on|true) echo "ISOLATION=on iface=$2" ;;
                   *) echo "ISOLATION=off" ;;
               esac ;;
            8) echo "ISOLATION=partial ipv6_filter=unsupported" ;;
            *) log "client isolation unavailable or unverified rc=$rc"
               echo "ISOLATION=unverified rc=$rc" ;;
        esac
        exit "$rc" ;;
    ensure_stats_online) _ipt_timeout_init; ensure_stats_online ;;
    stats_all) _ipt_timeout_init; stats_all ;;
    *)
        echo "Usage: $0 {init|mark|unmark|blacklist_add|blacklist_remove|"
        echo "           whitelist_add|whitelist_remove|whitelist_on|whitelist_off|"
        echo "           set_isolation|ensure_stats_online|stats_all|cleanup}"
        echo ""
        _ipt_root=$(CDPATH='' cd -P -- "$(dirname -- "$0")/.." 2>/dev/null && pwd -P)
        _ipt_ver=""
        for _ipt_p in "${_ipt_root:+$_ipt_root/module.prop}" "/data/local/hnc/module.prop" "/data/adb/modules/hotspot_net_ctl/module.prop"; do
            [ -n "$_ipt_p" ] && [ -f "$_ipt_p" ] || continue
            _ipt_ver=$(sed -n '/^version=/{s/^version=//p;q;}' "$_ipt_p" 2>/dev/null | tr -d ' \t\r\n"')
            [ -n "$_ipt_p" ] && [ -n "$_ipt_ver" ] && break
        done
        ipv6_mangle_ok >/dev/null 2>&1 || true
        ipv6_filter_ok >/dev/null 2>&1 || true
        echo "HNC ${_ipt_ver:-v6.1} 双栈支持（IPv4 + IPv6 · 保护低 16 位 netd 路由 netId）"
        echo "支持 ensure_stats_online / stats_all 双栈流量统计与 gate/mac 原子锁"
        echo "运行时检测：IPV6_OK=$IPV6_OK (filter=$IPV6_FILTER_OK)"
        echo ""
        echo "验证命令："
        echo "  $IPT  -t mangle -L HNC_MARK    -nv    # v4 MARK 规则"
        echo "  $IP6T -t mangle -L HNC_MARK    -nv    # v6 MARK 规则"
        echo "  $IPT  -t mangle -L HNC_RESTORE -nv    # v4 CONNMARK restore"
        echo "  $IP6T -t mangle -L HNC_RESTORE -nv    # v6 CONNMARK restore"
        echo "  $IPT  -t mangle -L HNC_SAVE    -nv    # v4 CONNMARK save"
        echo "  $IP6T -t mangle -L HNC_SAVE    -nv    # v6 CONNMARK save"
        echo "  $IPT  -t mangle -L HNC_STATS   -nvx   # v4 流量统计"
        exit 1 ;;
esac
