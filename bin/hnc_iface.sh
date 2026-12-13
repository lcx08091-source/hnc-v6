#!/system/bin/sh
# hnc_iface.sh — HNC 唯一权威的热点接口探测器 + 接口名分类表(v5.20)
#
# 为什么要有它: 此前热点口散落在 device_detect.sh(get_hotspot_iface)、
# hotspot_autostart.sh(detect_ap_iface)、hotspotd(黑名单)、dpid(自扫)、httpd
# (hnc_state→iface.cache→rules.json)各自判定, 名单互不一致(有的认 swlan0 不认
# ap_br_*, 有的把 wlan1 副 STA 当热点)。本文件是 shell 侧唯一实现; httpd 读它写的
# run/iface_detect.json; 接口名模式表与 Go 侧 daemon/hnc_httpd/iface_patterns.go
# 逐字一致(iface_patterns_test.go 读本文件校验, 改一边不改另一边测试直接挂)。
#
# ── 探测顺序(每一步都要求接口真实存在; 标 * 的是权威来源, 可返回 wlan0)────────
#   0* override     rules.json 顶层 hotspot_iface(WebUI「热点接口偏好」, auto=空):
#                   接口存在且有 IPv4 才生效, 否则继续探测(防止偏好指向已消失的接口)
#   1* tethering    `dumpsys tethering`(Android 11+ Tethering mainline 模块)/
#                   `dumpsys connectivity tethering`(Android 8–10): "Tether state:" 段
#                   的 `<iface> - TetheredState`(优先)或 `LocalHotspotState`,
#                   只取 Wi-Fi 类接口(USB/BT/以太/p2p 另行上报)
#   2* tetherctrl   iptables tetherctrl_FORWARD 的 `-i <iface>` ACCEPT 规则(netd 维护,
#                   与 v3.4.1 起的旧实现同款; 不要求 IPv4, 与旧行为一致)。跳过
#                   RELATED,ESTABLISHED 回程规则(其 -i 是上游, Wi-Fi 上游时就是 wlan0)
#                   以及当前上游 / 带 default route 的接口
#   3* wifi_softap  `dumpsys wifi` 的 SoftApManager `mApInterfaceName: <iface>`
#   4  scan         名字像 AP(ap0 / ap_br_* / swlan0 / softap0; 次选 wlan1+ / wigig0)
#                   且 UP、有 RFC1918 IPv4、没有任何路由表里的 default route(= 不是
#                   STA/上游)、不是当前上游; 有 ARP 邻居的优先
#   都失败 → 空, exit 1(绝不兜底 wlan0 —— 见 device_detect.sh v4.0.0-patch1.4 事故)
# 成本控制: 步骤 1/3 的 dumpsys 只在「存在带私网 IPv4、无 default route、非蜂窝」
#   的候选接口时才跑(热点关着时整轮只有一次 ip addr + 一次 ip route, 无 dumpsys);
#   dumpsys 带 timeout(有 timeout 命令时)。
#
# ── 输出契约(给 watchdog / 自检 / httpd / WebUI)────────────────────────────────
#   run/iface_detect.json   每次探测覆盖写(原子 mv):
#     {"schema":1,"ts":<unix>,"iface":"wlan2"|"","method":"override|tethering|
#      tetherctrl|wifi_softap|scan|none","authoritative":true|false,"ipv4":"10.x.x.1",
#      "wlan0_ap":bool,"override":"<pref>","override_state":"none|ok|invalid",
#      "tethered":[..所有 TetheredState 接口..],"local_only":[..LocalHotspotState..],
#      "wifi_tether":[..],"usb_tether":[..],"bt_tether":[..],"eth_tether":[..],
#      "upstream":"rmnet_data2","upstream_class":"cell|wifi|eth|usb|other|",
#      "upstream_source":"tethering|route|route_physical|",
#      "tether_upstream":"rmnet_data3"(dumpsys tethering 报的共享上游, 热点关/不可用时空),
#      "local_upstream":"tun0","local_upstream_class":"vpn|cell|wifi|..",(本机默认路由出口,
#      即 `ip route get 1.1.1.1`; root 在 VPN 的 uid 范围内, 开 VPN 时就是 tun0)
#      "vpn_active":bool,
#      "candidates":[..],"sig":"<候选签名>","scope_note":"..."}
#   v5.20.1: upstream = 热点流量真正走的物理上游 —— 优先 tethering 上游; 否则本机出口;
#     本机出口是 VPN(tun/ppp/wg…)时取带 default route 的物理口(wlan0 优先, 其次蜂窝)。
#     热点流量不走手机 VPN(Android 共享走 tethering 上游), 所以不能用 tun0 做热点上游。
#   run/hotspot_iface       探测成功且值变化时写一行接口名(dpid / hotspotd / clsact 的 hint)
#   run/iface.cache         同上(非 wlan0 时), 与 device_detect.sh iface 缓存同一文件
#   USB(rndis0/usb0/ncm0)/ 蓝牙(bt-pan)/ 以太网共享: 只探测并上报, HNC 的限速 /
#   封锁只作用于 Wi-Fi 热点口 —— 这些共享方式的客户端不在管控范围内(见 COMPATIBILITY)。
#
# ── 用法 ───────────────────────────────────────────────────────────────────────
#   hnc_iface.sh detect        强制重新探测, stdout 输出接口名(已确认关闭 exit 1，暂不可观测 exit 75)
#   hnc_iface.sh get           读缓存(TTL + 候选签名未变 + 接口仍有 IPv4), 否则重新探测
#   hnc_iface.sh info          get 后输出 run/iface_detect.json
#   hnc_iface.sh invalidate    删除缓存(热点开关/切换后调用)
#   hnc_iface.sh upstream      输出 "<上游接口> <分类>"
#   hnc_iface.sh classify <if> 输出接口分类: cell|ap|ap_maybe|wifi_sta|usb|bt|eth|p2p|ignore|other
#   hnc_iface.sh patterns      打印模式表
# 作为库: HNC_IFACE_LIB=1 . hnc_iface.sh  (只定义函数, 不执行 CLI)
# 测试钩子: HNC_SYS_NET(默认 /sys/class/net)、HNC_PROC_NET_ARP(默认 /proc/net/arp)、
#           HNC_IFACE_TTL(默认 60)、PATH 上的 dumpsys/ip/iptables 桩。

HNC_DIR=${HNC_DIR:-/data/local/hnc}

_he_loaded=0
for _he in "${MODDIR:-}/bin/hnc_env.sh" "$HNC_DIR/bin/hnc_env.sh" "${0%/*}/hnc_env.sh"; do
    case "$_he" in /bin/hnc_env.sh) continue ;; esac
    if [ -f "$_he" ]; then . "$_he"; _he_loaded=1; break; fi
done
if [ "$_he_loaded" = "0" ] && [ -z "${HNC_SKIP_PATH_HARDENING:-}" ] && [ -z "${HNC_TEST_MODE:-}" ]; then
    export PATH="/system/bin:/system/xbin:/vendor/bin:/apex/com.android.runtime/bin:${PATH:-}:/data/adb/ksu/bin:/data/adb/ap/bin:/data/adb/magisk:/data/local/hnc/bin"
fi
unset _he _he_loaded

_HI_RUN="$HNC_DIR/run"
_HI_JSON="$_HI_RUN/iface_detect.json"
_HI_SYS_NET=${HNC_SYS_NET:-/sys/class/net}
_HI_ARP=${HNC_PROC_NET_ARP:-/proc/net/arp}
_HI_TTL=${HNC_IFACE_TTL:-60}
_HI_LOG="$HNC_DIR/logs/detect.log"

# ─── 接口名模式表(POSIX ERE, 同一字符串 Go RE2 也能用; 与 iface_patterns.go 逐字一致)──
# 蜂窝上游: 高通 rmnet_dataN / 三星 Exynos & Tensor rmnetN, gtiN / 联发科 ccmniN /
#           展锐(Unisoc)seth_lteN 与新平台 sipa_ethN / 老三星展锐 seth_wN 等 / 通用 wwanN。
#           不含 v4-*(clat)、r_rmnet*(反向)、rmnet_ipa/mhi/usb*(物理聚合口)。
HNC_CELL_IFACE_ERE='^(rmnet_data[0-9]+|rmnet[0-9]+|ccmni[0-9]+|seth_[a-z]+[0-9]+|sipa_eth[0-9]+|gti[0-9]+|wwan[0-9]+)$'
# 明确是 AP 的名字: MTK/Pixel ap0、双频桥接 ap_br_wlanX(Android 12+)、三星 swlan0、softap0
HNC_AP_IFACE_ERE='^(ap[0-9]*|ap_br_[a-z0-9_]+|softap[0-9]+|swlan[0-9]+)$'
# 可能是 AP 也可能是副 STA(STA+STA 双 Wi-Fi)的名字: 需要额外证据(无 default route)
HNC_AP_MAYBE_IFACE_ERE='^(wlan[1-9][0-9]*|wigig[0-9]+)$'
HNC_USB_TETHER_ERE='^(rndis[0-9]+|usb[0-9]+|ncm[0-9]+)$'
HNC_BT_TETHER_ERE='^bt-pan[0-9]*$'
HNC_ETH_IFACE_ERE='^eth[0-9]+$'
HNC_P2P_IFACE_ERE='^p2p'
# v5.20.1+: VPN 虚拟口(含 Tailscale / Clash Meta / sing-box / utun; 永不是热点上游或 AP 口)
HNC_VPN_IFACE_ERE='^(tun[0-9]+|tap[0-9]+|ppp[0-9]+|wg[0-9]+|ipsec[0-9a-z_]*|xfrm[0-9]+|tailscale[0-9]*|utun[0-9]*|sing_tun[0-9]*|Meta)$'
# 永不作为热点/上游的虚拟口
HNC_IGNORE_IFACE_ERE='^(lo|dummy[0-9]*|v4-.*|tun[0-9]*|ifb[0-9]*|r_rmnet.*|rmnet_(ipa|mhi|usb).*|ip6tnl[0-9]*|sit[0-9]*|gre[0-9]*|gretap[0-9]*|erspan[0-9]*|ip_vti[0-9]*|ip6_vti[0-9]*|ip6gre[0-9]*|bond[0-9]*|umts_dm[0-9]*|clat.*|vgate[0-9]*|veth.*)$'

# hnc_iface_class <name>  —— 一次 awk 完成(同一组 ERE 字符串, 不逐条 fork grep)
hnc_iface_class() {
    [ -n "$1" ] || { echo ignore; return; }
    printf '%s\n' "$1" | awk -v ig="$HNC_IGNORE_IFACE_ERE" -v ce="$HNC_CELL_IFACE_ERE" -v ap="$HNC_AP_IFACE_ERE" \
        -v am="$HNC_AP_MAYBE_IFACE_ERE" -v us="$HNC_USB_TETHER_ERE" -v bt="$HNC_BT_TETHER_ERE" \
        -v et="$HNC_ETH_IFACE_ERE" -v pp="$HNC_P2P_IFACE_ERE" '
        NR == 1 {
            if ($0 ~ ig) c = "ignore"; else if ($0 ~ ce) c = "cell"; else if ($0 ~ ap) c = "ap"
            else if ($0 ~ am) c = "ap_maybe"; else if ($0 == "wlan0") c = "wifi_sta"
            else if ($0 ~ us) c = "usb"; else if ($0 ~ bt) c = "bt"; else if ($0 ~ et) c = "eth"
            else if ($0 ~ pp) c = "p2p"; else c = "other"
            print c; exit }'
}

_hi_is_vpn() {
    [ -n "$1" ] || return 1
    printf '%s\n' "$1" | grep -qE "$HNC_VPN_IFACE_ERE"
}

# 上游口的粗分类(json upstream_class / local_upstream_class 用)
_hi_upclass() {
    [ -n "$1" ] || { echo ""; return; }
    if _hi_is_vpn "$1"; then echo vpn; return; fi
    case "$(hnc_iface_class "${1#v4-}")" in
        cell) echo cell ;; wifi_sta|ap_maybe) echo wifi ;; eth) echo eth ;; usb) echo usb ;; *) echo other ;;
    esac
}

# 本机出口是 VPN 时, 找承载它的物理口: 任意路由表里带 default route、非 VPN/忽略类的口,
# Wi-Fi STA(wlan0)优先, 其次蜂窝, 再次以太/USB。排除热点口本身。
_hi_physical_upstream() {
    local n c best="" bestp=0 p
    for n in $_HI_DEFRT; do
        [ "$n" = "$1" ] && continue
        _hi_is_vpn "$n" && continue
        c=$(hnc_iface_class "${n#v4-}")
        case "$c" in
            wifi_sta) p=4 ;; cell) p=3 ;; eth) p=2 ;; usb|ap_maybe) p=1 ;; *) continue ;;
        esac
        if [ "$p" -gt "$bestp" ]; then best="${n#v4-}"; bestp=$p; fi
    done
    echo "$best"
}

# Wi-Fi 类(可作为 Wi-Fi 热点口): ap / ap_maybe / wifi_sta(wlan0, 仅权威来源) / other(排除 VPN)
_hi_wifiish() {
    _hi_is_vpn "$1" && return 1
    case "$(hnc_iface_class "$1")" in ap|ap_maybe|wifi_sta|other) return 0 ;; esac
    return 1
}

_hi_log() {
    [ -d "$HNC_DIR/logs" ] || return 0
    echo "[$(date '+%H:%M:%S' 2>/dev/null)] [IFACE] $*" >> "$_HI_LOG" 2>/dev/null || true
}

# 某些 Toybox 的空命令会偶发返回 127，不能因此失去超时保护。
# 只探测一次命令行格式。对只支持旧语法且未提供帮助的版本才尝试 -t。
_HI_TIMEOUT_MODE=""
_hi_timeout_init() {
    local help
    [ -z "$_HI_TIMEOUT_MODE" ] || return 0
    if ! command -v timeout >/dev/null 2>&1; then
        _HI_TIMEOUT_MODE=dumpsys
        return 0
    fi
    help=$(LC_ALL=C timeout --help 2>&1) || :
    case "$help" in
        *"[-t "*|*" -t "*) _HI_TIMEOUT_MODE=dash_t ;;
        *Toybox*--foreground*) _HI_TIMEOUT_MODE=toy ;;
        *DURATION*|*"SECS "*|*"SECONDS "*) _HI_TIMEOUT_MODE=pos ;;
        *) if timeout -t 1 true >/dev/null 2>&1; then
               _HI_TIMEOUT_MODE=dash_t
           else
               _HI_TIMEOUT_MODE=pos
           fi ;;
    esac
}
_hi_to() {
    local t="$1"; shift
    _hi_timeout_init
    case "$_HI_TIMEOUT_MODE" in
        pos)    timeout "$t" dumpsys "$@" ;;
        dash_t) timeout -t "$t" dumpsys "$@" ;;
        toy)    timeout --foreground "$t" dumpsys "$@" ;;
        *)      dumpsys -t "$t" "$@" ;;
    esac
}

# Wi-Fi 服务输出可能很长。只缓存有用行，管道最后一行带本次命令的
# 退出状态。超时前即使已经打印接口名，也不能用半份输出确认热点。
_hi_dump() {
    local kind="$1"; shift
    {
        if _hi_to "$@" 2>/dev/null; then
            printf '\nHNC_DUMP_OK\n'
        else
            printf '\nHNC_DUMP_FAIL\n'
        fi
    } | LC_ALL=C awk -v kind="$kind" '
        { last=$0 }
        kind=="wifi" {
            if (!ap && /mApInterfaceName[:=]/) {
                v=$0; sub(/.*mApInterfaceName[:=][[:space:]]*/, "", v); sub(/[[:space:],].*/, "", v)
                if (v!="" && v!="null" && length(v)<=32) ap=v
            }
            next
        }
        /Tether state|State - lastError|Current upstream interface|^[[:space:]]*[A-Za-z0-9_.:@-]+ - [A-Za-z]+State/ {
            size+=length($0)+1
            if (size<=65536) lines[++n]=$0
        }
        END {
            if (last!="HNC_DUMP_OK" || size>65536) exit 1
            if (kind=="wifi") { if (ap!="") print ap; exit }
            for(i=1;i<=n;i++) print lines[i]
        }'
}

# 私网/热点地址段判定: RFC 1918 + RFC 6598 CGNAT 100.64.0.0/10(Android 14+ 随机热点子网常用)
_hi_is_private() {
    case "$1" in
        10.*|192.168.*|172.1[6-9].*|172.2[0-9].*|172.3[0-1].*) return 0 ;;
        100.6[4-9].*|100.[7-9][0-9].*|100.1[01][0-9].*|100.12[0-7].*) return 0 ;;
    esac
    return 1
}

_hi_exists() { [ -n "$1" ] && [ -e "$_HI_SYS_NET/$1" ]; }

_hi_is_up() {
    local f
    f=$(cat "$_HI_SYS_NET/$1/flags" 2>/dev/null) || return 1
    case "$f" in 0x*[!0-9a-fA-Fx]*|0x) return 1 ;; 0x*) ;; *[!0-9]*|'') return 1 ;; esac
    [ $(( f & 1 )) -eq 1 ] 2>/dev/null
}

# ─── 一次性采集(每次 detect 只 fork 一次 ip addr / ip route)──────────────────
# _HI_ADDR4: 每行 "<iface> <ipv4>"
_hi_collect() {
    # 保存命令本身的退出码。Android 老版 ip 可能没有 -o 或不接受
    # "-4 route ... table all"。两种格式均失败时，不能借空输出宣告热点已关。
    local addr routes route4=0
    addr=$(ip -4 -o addr show 2>/dev/null) ||
        addr=$(ip -4 addr show 2>/dev/null) || return 75
    _HI_ADDR4=$(printf '%s\n' "$addr" | awk '
        $1 ~ /^[0-9]+:$/ { n=$2; sub(/:$/, "", n); sub(/@.*/, "", n) }
        { for(i=1;i<NF;i++) if($i=="inet" && n!="") {
              a=$(i+1); sub(/\/.*/, "", a); print n, a; break } }') || return 75
    if routes=$(ip -4 route show table all 2>/dev/null); then route4=1; else routes=""; fi
    case "$routes" in
        *default*) ;;
        *) if ! routes=$(ip route show table all 2>/dev/null); then
               [ "$route4" = 1 ] || return 75
               routes=""
           fi ;;
    esac
    _HI_DEFRT=$(printf '%s\n' "$routes" | awk '
        $1=="default" && $0 !~ / via [^ ]*:/ {for(i=1;i<NF;i++)if($i=="dev") print $(i+1)}' | sort -u | tr '\n' ' ')
    _HI_UPSTREAM=""
    local t r
    for t in 1.1.1.1 223.5.5.5 8.8.8.8; do
        r=$(ip -4 route get "$t" 2>/dev/null | awk '{ for (i = 1; i < NF; i++) if ($i == "dev") { print $(i+1); exit } }')
        [ -n "$r" ] || r=$(ip route get "$t" 2>/dev/null | awk '{ for (i = 1; i < NF; i++) if ($i == "dev") { print $(i+1); exit } }')
        [ -n "$r" ] && { _HI_UPSTREAM="$r"; break; }
    done
    return 0
}

_hi_ipv4_of() {
    printf '%s\n' "$_HI_ADDR4" | awk -v n="$1" '$1 == n { print $2; exit }'
}
_hi_private_ipv4_of() {
    local a
    for a in $(printf '%s\n' "$_HI_ADDR4" | awk -v n="$1" '$1 == n { print $2 }'); do
        _hi_is_private "$a" && { echo "$a"; return 0; }
    done
    return 1
}
_hi_has_defrt() { case " $_HI_DEFRT " in *" $1 "*) return 0 ;; esac; return 1; }

_hi_neigh_count() {
    awk -v n="$1" 'NR > 1 && $6 == n && $3 != "0x0" && $4 != "00:00:00:00:00:00" { c++ } END { print c + 0 }' "$_HI_ARP" 2>/dev/null || echo 0
}

# 候选: 有私网 IPv4、非 ignore/蜂窝/VPN、无 default route
_hi_candidates() {
    local n c out=""
    for n in $(printf '%s\n' "$_HI_ADDR4" | awk '{ print $1 }' | sort -u); do
        _hi_is_vpn "$n" && continue
        c=$(hnc_iface_class "$n")
        case "$c" in ignore|cell) continue ;; esac
        _hi_has_defrt "$n" && continue
        _hi_private_ipv4_of "$n" >/dev/null || continue
        out="$out $n"
    done
    echo "${out# }"
}

# ─── 数据源解析 ───────────────────────────────────────────────────────────────
# 原始 dumpsys 输出(必须在当前 shell 里赋给 _HI_TETHER_RAW, 不能放进 $(...):
# v5.20.1 修: 旧实现在 `states=$(_hi_tether_states)` 的子 shell 里给 _HI_TETHER_RAW
# 赋值, 父 shell 永远拿不到 → _hi_tether_upstream 恒空 → upstream 一直退回
# `ip route get` 的本机出口(开 VPN 时就是 tun0)。
_hi_tether_raw() {
    local out
    out=$(_hi_dump tether 5 tethering) || out=""
    case "$out" in
        *"State - lastError"*|*"Tether state"*) ;;
        *) out=$(_hi_dump tether 5 connectivity tethering) || out="" ;;
    esac
    printf '%s\n' "$out"
}
# 输出 "<iface> <State>" 行(解析 _HI_TETHER_RAW)
_hi_tether_states() {
    printf '%s\n' "$_HI_TETHER_RAW" | awk '
        /^[[:space:]]*[A-Za-z0-9_.:@-]+ - [A-Za-z]+State/ {
            sub(/^[[:space:]]+/, ""); split($0, a, " - "); print a[1], a[2] }'
}

_hi_tether_upstream() {
    printf '%s\n' "$_HI_TETHER_RAW" | awk '
        /Current upstream interface/ {
            s = $0; sub(/.*:[[:space:]]*/, "", s); gsub(/[][,]/, " ", s)
            n = split(s, a, " ")
            for (i = 1; i <= n; i++) if (a[i] != "" && a[i] != "null" && a[i] !~ /^v4-/) { print a[i]; exit } }'
}

_hi_tetherctrl_ifaces() {
    iptables -t filter -L tetherctrl_FORWARD -n -v 2>/dev/null | awk '
        BEGIN { hdr_in = 0; v4re = "^!?[0-9]+\\.[0-9]+\\.[0-9]+\\.[0-9]+(/[0-9]+)?$" }
        $1 == "pkts" && $2 == "bytes" && $3 == "target" {
            for (i = 4; i <= NF; i++) if ($i == "in") { hdr_in = i; break }
            next
        }
        $3 == "ACCEPT" && $0 !~ /RELATED|ESTABLISHED/ {
            ifc = ""
            if (NF >= 8 && $7 ~ v4re && $8 ~ v4re && $5 != "--") {
                ifc = $5
            } else if (NF >= 9 && $8 ~ v4re && $9 ~ v4re) {
                ifc = $6
            } else if (hdr_in > 0 && hdr_in <= NF) {
                ifc = $hdr_in
            } else {
                ifc = $6
            }
            if (ifc != "" && ifc != "*" && ifc != "--") print ifc
        }'
}

_hi_softap_iface() {
    _hi_dump wifi 8 wifi || :
}

_hi_read_override() {
    local v=""
    if [ -f "$HNC_DIR/bin/hnc_json" ]; then
        v=$(sh "$HNC_DIR/bin/hnc_json" get-top "$HNC_DIR/data/rules.json" hotspot_iface 2>/dev/null) || v=""
    fi
    if [ -z "$v" ]; then
        v=$(sed -n 's/.*"hotspot_iface"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p' "$HNC_DIR/data/rules.json" 2>/dev/null | head -n1)
    fi
    v=$(printf '%s' "$v" | tr -d '[:space:]')
    case "$v" in \"*\") v=${v#\"}; v=${v%\"} ;; esac
    case "$v" in auto|null) v="" ;; esac
    case "$v" in ''|-*|*..*|.|*[!A-Za-z0-9_.:-]*) v="" ;; esac
    echo "$v"
}

_hi_jlist() {
    local x out="" first=1
    for x in $1; do
        [ $first -eq 1 ] || out="$out,"
        out="$out\"$x\""; first=0
    done
    echo "[$out]"
}

# 候选签名: 热点开/关/换口都会改变它(get 用来判断缓存是否过期)
_hi_sig() {
    local n s=""
    for n in $1; do s="$s$n=$(_hi_ipv4_of "$n");"; done
    echo "${s}ov=$2"
}

# 只发布本次实际采集到的结果。拒绝特殊文件，包括会阻塞读者的 FIFO。
_hi_regular_or_missing() {
    [ ! -L "$1" ] && { [ ! -e "$1" ] || [ -f "$1" ]; }
}

_hi_publish_hint() {
    local tmp
    _hi_regular_or_missing "$1" || return 1
    tmp=$(umask 077; mktemp "$1.XXXXXX") || return 1
    printf '%s\n' "$2" > "$tmp" && mv -f "$tmp" "$1" && return 0
    rm -f "$tmp"
    return 1
}

# ─── 主探测 ───────────────────────────────────────────────────────────────────
# 设置 HI_IFACE HI_METHOD HI_AUTH, 写 run/iface_detect.json; 成功 return 0
hnc_iface_detect() {
    HI_IFACE=""; HI_METHOD=none; HI_AUTH=false
    local ov ov_state=none cands states="" tethered="" local_only="" wifi_t="" usb_t="" bt_t="" eth_t=""
    local n st c ip up upc best bestscore score
    _HI_TETHER_RAW=""
    _hi_collect || return 75
    cands=$(_hi_candidates)

    # 0. 用户偏好(防误绑带默认路由或当前上游的 wlan0 STA / VPN 口)
    ov=$(_hi_read_override)
    if [ -n "$ov" ]; then
        if _hi_exists "$ov" && [ -n "$(_hi_ipv4_of "$ov")" ] \
           && ! _hi_has_defrt "$ov" && [ "$ov" != "$_HI_UPSTREAM" ] \
           && ! _hi_is_vpn "$ov"; then
            ov_state=ok; HI_IFACE="$ov"; HI_METHOD=override; HI_AUTH=true
        else
            ov_state=invalid
        fi
    fi

    # 1. Tethering 服务(有候选才跑 dumpsys; 顺便收集 USB/BT/以太共享)
    if [ -n "$cands" ]; then
        _hi_timeout_init
        _HI_TETHER_RAW=$(_hi_tether_raw)
        states=$(_hi_tether_states)
        while read -r n st; do
            [ -n "$n" ] || continue
            c=$(hnc_iface_class "$n")
            case "$st" in
                TetheredState)
                    tethered="$tethered $n"
                    case "$c" in
                        usb) usb_t="$usb_t $n" ;;
                        bt) bt_t="$bt_t $n" ;;
                        eth) eth_t="$eth_t $n" ;;
                        p2p|ignore|cell) ;;
                        *) wifi_t="$wifi_t $n" ;;
                    esac ;;
                LocalHotspotState)
                    local_only="$local_only $n" ;;
            esac
        done <<EOF
$states
EOF
        # 未经 tethering 服务上报、但名字/地址明显是 USB/BT 共享的也记上
        for n in $cands; do
            c=$(hnc_iface_class "$n")
            case "$c" in
                usb) case " $usb_t " in *" $n "*) ;; *) usb_t="$usb_t $n" ;; esac ;;
                bt)  case " $bt_t " in *" $n "*) ;; *) bt_t="$bt_t $n" ;; esac ;;
            esac
        done
        if [ -z "$HI_IFACE" ]; then
            for n in $wifi_t $local_only; do
                _hi_wifiish "$n" || continue
                _hi_exists "$n" || continue
                [ -n "$(_hi_ipv4_of "$n")" ] || continue
                HI_IFACE="$n"; HI_METHOD=tethering; HI_AUTH=true; break
            done
        fi
    fi

    # 2. netd tetherctrl_FORWARD(旧实现同款, 不看 IPv4)
    if [ -z "$HI_IFACE" ]; then
        for n in $(_hi_tetherctrl_ifaces); do
            _hi_wifiish "$n" || continue
            [ "$n" = "$_HI_UPSTREAM" ] && continue
            _hi_has_defrt "$n" && continue
            HI_IFACE="$n"; HI_METHOD=tetherctrl; HI_AUTH=true; break
        done
    fi

    # 3. WifiService SoftApManager
    if [ -z "$HI_IFACE" ] && [ -n "$cands" ]; then
        n=$(_hi_softap_iface)
        if [ -n "$n" ] && _hi_wifiish "$n" && _hi_exists "$n" && [ -n "$(_hi_ipv4_of "$n")" ] \
           && ! _hi_has_defrt "$n"; then
            HI_IFACE="$n"; HI_METHOD=wifi_softap; HI_AUTH=true
        fi
    fi

    # 4. 启发式扫描
    if [ -z "$HI_IFACE" ] && [ -n "$cands" ]; then
        best=""; bestscore=0
        for n in $cands; do
            [ "$n" = "$_HI_UPSTREAM" ] && continue
            c=$(hnc_iface_class "$n")
            case "$c" in
                ap) score=30 ;;
                ap_maybe) score=20 ;;
                other) score=0 ;;
                *) continue ;;
            esac
            _hi_is_up "$n" || continue
            [ "$(_hi_neigh_count "$n")" -gt 0 ] 2>/dev/null && score=$((score + 10))
            # 名字不认识的接口必须有邻居才算(旧 ARP 法的兜底语义)
            [ "$score" -ge 10 ] || continue
            if [ "$score" -gt "$bestscore" ]; then best="$n"; bestscore=$score; fi
        done
        [ -n "$best" ] && { HI_IFACE="$best"; HI_METHOD=scan; HI_AUTH=false; }
    fi

    # 非权威来源绝不返回 wlan0
    if [ "$HI_IFACE" = wlan0 ] && [ "$HI_AUTH" != true ]; then
        HI_IFACE=""; HI_METHOD=none
    fi

    ip=""; [ -n "$HI_IFACE" ] && ip=$(_hi_private_ipv4_of "$HI_IFACE" || _hi_ipv4_of "$HI_IFACE")
    # v5.20.1: 区分热点上游(tethering)与本机出口(可能是 VPN tun0)
    local tup lup lupc vpn=false upsrc=""
    lup="$_HI_UPSTREAM"
    lupc=$(_hi_upclass "$lup")
    _hi_is_vpn "$lup" && vpn=true
    tup=$(_hi_tether_upstream)
    up=""
    if [ -n "$tup" ]; then
        up="$tup"; upsrc=tethering
    elif [ "$vpn" = true ]; then
        up=$(_hi_physical_upstream "$HI_IFACE"); [ -n "$up" ] && upsrc=route_physical
    elif [ -n "$lup" ]; then
        up="$lup"; upsrc=route
    fi
    upc=$(_hi_upclass "$up")
    local wl0=false; [ "$HI_IFACE" = wlan0 ] && wl0=true

    local tmp stamp
    mkdir -p "$_HI_RUN" 2>/dev/null && _hi_regular_or_missing "$_HI_JSON" &&
        _hi_regular_or_missing "$_HI_RUN/hotspot_iface" &&
        _hi_regular_or_missing "$_HI_RUN/iface.cache" || return 75
    stamp=$(date +%s) || return 75
    tmp=$(umask 077; mktemp "$_HI_JSON.XXXXXX") || return 75
    printf '{"schema":1,"ts":%s,"iface":"%s","method":"%s","authoritative":%s,"ipv4":"%s","wlan0_ap":%s,"override":"%s","override_state":"%s","tethered":%s,"local_only":%s,"wifi_tether":%s,"usb_tether":%s,"bt_tether":%s,"eth_tether":%s,"upstream":"%s","upstream_class":"%s","upstream_source":"%s","tether_upstream":"%s","local_upstream":"%s","local_upstream_class":"%s","vpn_active":%s,"default_route_ifaces":%s,"candidates":%s,"sig":"%s","scope_note":"limits apply to the Wi-Fi hotspot iface only; USB/BT/Ethernet tethering clients are reported but not managed"}\n' \
        "$stamp" "$HI_IFACE" "$HI_METHOD" "$HI_AUTH" "$ip" "$wl0" "$ov" "$ov_state" \
        "$(_hi_jlist "$tethered")" "$(_hi_jlist "$local_only")" "$(_hi_jlist "$wifi_t")" "$(_hi_jlist "$usb_t")" \
        "$(_hi_jlist "$bt_t")" "$(_hi_jlist "$eth_t")" "$up" "$upc" "$upsrc" "$tup" "$lup" "$lupc" "$vpn" "$(_hi_jlist "$_HI_DEFRT")" "$(_hi_jlist "$cands")" "$(_hi_sig "$cands" "$ov")" \
        > "$tmp" 2>/dev/null && mv -f "$tmp" "$_HI_JSON" 2>/dev/null ||
        { rm -f "$tmp"; return 75; }

    if [ -n "$HI_IFACE" ]; then
        if [ "$(head -n1 "$_HI_RUN/hotspot_iface" 2>/dev/null)" != "$HI_IFACE" ]; then
            _hi_publish_hint "$_HI_RUN/hotspot_iface" "$HI_IFACE" || return 75
            _hi_log "hotspot iface -> $HI_IFACE (method=$HI_METHOD usb=[${usb_t# }] bt=[${bt_t# }] upstream=$up)"
        fi
        if [ "$HI_IFACE" != wlan0 ]; then
            _hi_publish_hint "$_HI_RUN/iface.cache" "$HI_IFACE" || return 75
        elif [ -f "$_HI_RUN/iface.cache" ]; then
            rm -f "$_HI_RUN/iface.cache" 2>/dev/null || true
        fi
        return 0
    fi
    if [ -f "$_HI_RUN/hotspot_iface" ] || [ -f "$_HI_RUN/iface.cache" ]; then
        rm -f "$_HI_RUN/hotspot_iface" "$_HI_RUN/iface.cache" 2>/dev/null || true
        _hi_log "hotspot off -> removed stale iface hints"
    fi
    return 1
}

_hi_json_field() {
    sed -n "s/.*\"$1\":\"\\([^\"]*\\)\".*/\\1/p" "$_HI_JSON" 2>/dev/null | head -n1
}

# 带缓存的读取: TTL 内、候选签名未变、接口无默认路由且仍有 IPv4(或为 tetherctrl 结果)→ 直接用
hnc_iface_get() {
    local ts now iface sig method cands up rest size
    _hi_regular_or_missing "$_HI_JSON" || return 75
    if [ -f "$_HI_JSON" ] && size=$(stat -c %s "$_HI_JSON" 2>/dev/null) && [ "$size" -le 65536 ]; then
        ts=$(sed -n 's/.*"ts":\([0-9]*\).*/\1/p' "$_HI_JSON" 2>/dev/null | head -n1)
        now=$(date +%s 2>/dev/null || echo 0)
        case "$ts" in 0*|*[!0-9]*|????????????*) ts= ;; esac
        { IFS=. read -r up rest < /proc/uptime; } 2>/dev/null || up=0
        if [ -n "$ts" ] && [ $((now - ts)) -ge 0 ] && [ $((now - ts)) -le $((up+1)) ] && [ $((now - ts)) -lt "$_HI_TTL" ]; then
            iface=$(_hi_json_field iface)
            sig=$(_hi_json_field sig)
            method=$(_hi_json_field method)
            _hi_collect || return 75
            cands=$(_hi_candidates)
            if [ "$sig" = "$(_hi_sig "$cands" "$(_hi_read_override)")" ]; then
                if [ -z "$iface" ]; then
                    return 1
                fi
                if ! _hi_has_defrt "$iface" && { [ -n "$(_hi_ipv4_of "$iface")" ] || [ "$method" = tetherctrl ]; }; then
                    echo "$iface"
                    return 0
                fi
            fi
        fi
    fi
    hnc_iface_detect && echo "$HI_IFACE"
}

hnc_iface_invalidate() { rm -f "$_HI_JSON" 2>/dev/null; return 0; }

if [ "${HNC_IFACE_LIB:-0}" != 1 ]; then
    case "${1:-get}" in
        detect) hnc_iface_detect && echo "$HI_IFACE" ;;
        get) hnc_iface_get ;;
        info) hnc_iface_get >/dev/null; case $? in 0|1) cat "$_HI_JSON" 2>/dev/null ;; *) exit 75 ;; esac ;;
        invalidate) hnc_iface_invalidate ;;
        upstream)
            _hi_collect || exit 75
            [ -n "$_HI_UPSTREAM" ] || exit 1
            echo "$_HI_UPSTREAM $(hnc_iface_class "${_HI_UPSTREAM#v4-}")" ;;
        classify) hnc_iface_class "$2" ;;
        patterns)
            echo "cell=$HNC_CELL_IFACE_ERE"; echo "ap=$HNC_AP_IFACE_ERE"; echo "ap_maybe=$HNC_AP_MAYBE_IFACE_ERE"
            echo "usb=$HNC_USB_TETHER_ERE"; echo "bt=$HNC_BT_TETHER_ERE"; echo "vpn=$HNC_VPN_IFACE_ERE"; echo "ignore=$HNC_IGNORE_IFACE_ERE" ;;
        *) echo "usage: $0 detect|get|info|invalidate|upstream|classify <iface>|patterns" >&2; exit 2 ;;
    esac
fi
