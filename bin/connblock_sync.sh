#!/system/bin/sh
[ -z "$HNC_SKIP_PATH_HARDENING" ] && [ -z "$HNC_TEST_MODE" ] && export PATH=/system/bin:/system/xbin:/vendor/bin:$PATH:/data/local/hnc/bin
# connblock_sync.sh — 「封锁这个域名 / IP(仅这台设备)」落到 iptables(v5.16)
#
# 来源: WebUI 实时连接里点一条连接 → 封锁。hnc_httpd 把 data/conn_blocks.json
# (按设备的域名 / IP 封锁项)展开成 run/conn_blocks.flat —— 每行 "<mac> <ip>",
# 域名按 dpid 的 DNS/SNI 反查表展开成当前解析到的全部 IP, 反查表变化时 httpd
# 会重新展开并再次调用本脚本(域名换 IP 也能跟上)。
#
# 做法: 独立链 HNC_CONNBLK 挂在 filter/FORWARD 第 1 位; 每条
#   -m mac --mac-source <mac> -d <ip> -j REJECT
# 只拦这台设备发往该 IP 的包(客户端→外网方向, MAC 在热点口上可见);
# 用 REJECT 让 App 立刻失败而不是一直转圈。幂等, 随时可重跑。
#
# 调用方: hnc_httpd(conn_block_add/del、反查表变化); watchdog 在 iptables init /
#        热点接口迁移后(与 whitelist_sync.sh 同一位置)。
# DNS 层：httpd 写 run/conn_blocks.dns，普通后缀每行 "<mac> <domain>"。
# 派生项可加 exact、except、except-exact 前缀，按更长的域名在前排序。独立链
# HNC_CONNBLK_DNS 挂在 filter/INPUT 与 FORWARD 第 1 位(INPUT: 发给热点网关自身
# dnsmasq 的查询; FORWARD: 设备写死的公共 DNS), 每个 (mac, domain):
#   -m mac --mac-source <mac> -p udp|tcp --dport 53 \
#   -m string --algo bm --icase --hex-string "|06|google|03|com|00|" -j DROP
# qname 是长度前缀线格式, 带结尾 0 字节的后缀匹配 = 该域名及其全部子域名
# (www.google.com 的 |03|www|06|google|03|com|00| 包含它), 而 notgoogle.com
# 不会命中(google 前一字节是 't' 不是长度 06)。用 DROP 不用 REJECT: 对 DNS 服务器
# 回 ICMP 不可达可能让客户端把整个解析器判死, 影响其它域名; DROP 只让这一个名字超时。
# 需要 xt_string: 首次用到时在临时链里试加一条规则探测, 结果写
# run/connblock_caps.json {"dns_layer":bool,"dns_layer_v6":bool,"checked":ts}
# (httpd /api/config 的 conn_block_dns_layer 读它); 明确不支持则只做 IP 层，返回 8。
# DoT(tcp/853): 仅对「有域名封锁的设备」REJECT(tcp-reset)。取舍: Android「私人
# DNS=自动」会因此回落明文 53, DNS 层才看得见; 代价是该设备若设了「私人 DNS=指定
# 主机名」(严格模式)将整体无法解析 —— 只影响主动设了域名封锁的设备, 可接受。
# DoH(443)无法区分, 仍只能靠 IP 层。
# 输出(最后一行): CONN_BLOCK=off  或  CONN_BLOCK=on rules=<条数>
#   有 DNS 列表时追加: " dns=<条数> dns_layer=<1|0>"
# 用法: connblock_sync.sh [--dry-run]
# 环境: HNC_CONNBLK_REPROBE=1 强制重新探测 xt_string

HNC_DIR=${HNC_DIR:-/data/local/hnc}
if [ -f "$HNC_DIR/bin/hnc_env.sh" ]; then
    . "$HNC_DIR/bin/hnc_env.sh"
elif [ -f "${0%/*}/hnc_env.sh" ]; then
    . "${0%/*}/hnc_env.sh"
fi
FLAT="$HNC_DIR/run/conn_blocks.flat"
DNSLIST="$HNC_DIR/run/conn_blocks.dns"
CAPS="$HNC_DIR/run/connblock_caps.json"
LOG="$HNC_DIR/logs/service.log"
DRY=0
[ "$1" = "--dry-run" ] && DRY=1
IPT=${HNC_IPT:-"iptables -w 2"}
IP6T=${HNC_IP6T:-"ip6tables -w 2"}
MAX_RULES=2000

# C041: 解析当前热点接口供全零全局 MAC (00:00:00:00:00:00 -> -i $IFACE) 使用
IFACE=${HNC_CONNBLK_IFACE:-${HNC_WL_IFACE:-}}
if [ -z "$IFACE" ] && [ -e "$HNC_DIR/run/hnc_state" ]; then
    case "$(cat "$HNC_DIR/run/hnc_state" 2>/dev/null)" in
        ACTIVE:*)
            IFACE=$(cat "$HNC_DIR/run/hnc_state" 2>/dev/null)
            IFACE=${IFACE#ACTIVE:}
            IFACE=$(printf '%s' "$IFACE" | tr -d ' \t\r\n')
            ;;
    esac
elif [ -z "$IFACE" ]; then
    for _cbf in "$HNC_DIR/run/active_iface" "$HNC_DIR/run/hotspot_iface" "$HNC_DIR/run/iface.cache"; do
        [ -f "$_cbf" ] || continue
        _cbc=$(head -n 1 "$_cbf" 2>/dev/null | tr -d ' \t\r\n')
        if [ -n "$_cbc" ]; then IFACE="$_cbc"; break; fi
    done
    if [ -z "$IFACE" ] && [ -f "$HNC_DIR/run/iface_detect.json" ]; then
        IFACE=$(tr -d '\r\n' < "$HNC_DIR/run/iface_detect.json" 2>/dev/null \
            | grep -oE '"iface"[[:space:]]*:[[:space:]]*"[^"]*"' | head -1 | sed 's/.*"\([^"]*\)"$/\1/')
    fi
    if [ -z "$IFACE" ] && [ -f "$HNC_DIR/data/rules.json" ]; then
        _cbc=$(tr -d '\r\n' < "$HNC_DIR/data/rules.json" 2>/dev/null \
            | grep -oE '"hotspot_iface"[[:space:]]*:[[:space:]]*"[^"]*"' | head -1 | sed 's/.*"\([^"]*\)"$/\1/')
        case "$_cbc" in auto|null|"") ;; *) IFACE="$_cbc" ;; esac
    fi
fi
case "$IFACE" in [-.]*|lo|ifb0|*[!a-zA-Z0-9_.-]*|????????????????*) IFACE="" ;; esac

log() { { echo "$(date '+%Y-%m-%d %H:%M:%S') [connblock] $*" >> "$LOG"; } 2>/dev/null; }
umask 077
. "$HNC_DIR/bin/hnc_filter_verify.sh" || exit 14
[ -n "${HNC_IPT:-}${HNC_IP6T:-}" ] || hncf_probe_wait
cb_fail() { echo "CONN_BLOCK=unverified rc=$1"; exit "$1"; }
hncf_dns_start connblock || {
    rc=$?
    if [ "$rc" = 12 ]; then echo "CONN_BLOCK=lock_timeout"; exit 11; fi
    cb_fail "$rc"
}
hncf_dns_snapshot "$FLAT" "$HNCF_TMP/flat" &&
    hncf_dns_snapshot "$DNSLIST" "$HNCF_TMP/dns" || cb_fail 14
FLAT="$HNCF_TMP/flat"
DNSLIST="$HNCF_TMP/dns"
if [ ! -s "$FLAT" ] && [ ! -s "$DNSLIST" ]; then
    hncf_dns_sync connblock || cb_fail $?
    echo "CONN_BLOCK=off"
    exit 0
fi
DNS4=0; DNS6=0
if [ -s "$DNSLIST" ]; then
    hncf_dns_caps dns_layer HNC_CBPROBE "${HNC_CONNBLK_REPROBE:-0}" || cb_fail 14
    DNS4=$HNCF_S4; DNS6=$HNCF_S6
fi

# 无论第一份 IP 列表是否为空，都以输入文件身份区分 IP 与 DNS。
# 兼容路径与批量路径严格复用同一份计划及对应的读回校验。
_R4="$HNCF_TMP/4"; _R6="$HNCF_TMP/6"
awk -v f4="$_R4" -v f6="$_R6" -v v6="$v6" -v d4="$DNS4" -v d6="$DNS6" -v cap="$MAX_RULES" -v iface="$IFACE" '
        function valid_mac(m,    i,a) {
            if (split(m,a,":")!=6) return 0
            for (i=1;i<=6;i++) if(a[i]!~/^[a-fA-F0-9][a-fA-F0-9]$/)return 0
            return tolower(m)!="ff:ff:ff:ff:ff:ff" && tolower(m)!~/^02:5e:00:/
        }
        function valid_ip(ip,    n,i,a,b,l,r) {
            # 不让纯十六进制的主机名落入 iptables 的名称解析。
            if (!index(ip,":")) {
                if (split(ip,a,/[.]/)!=4) return 0
                for (i=1;i<=4;i++) if(a[i]!~/^(0|[1-9][0-9]?[0-9]?)$/ || a[i]+0>255) return 0
                return 1
            }
            if (ip~/[^a-fA-F0-9:]/ || ip~/:::/ || (ip~/^:/ && ip!~/^::/) || (ip~/:$/ && ip!~/::$/)) return 0
            n=split(ip,a,"::")
            if(n>2)return 0
            l=a[1]==""?0:split(a[1],b,":")
            for(i=1;i<=l;i++)if(!length(b[i]) || length(b[i])>4)return 0
            r=a[2]==""?0:split(a[2],b,":")
            for(i=1;i<=r;i++)if(!length(b[i]) || length(b[i])>4)return 0
            return n==2?(l+r<8):(l==8)
        }
        function sel_for(m,    lm) {
            lm = tolower(m)
            if (lm == "00:00:00:00:00:00") {
                if (iface == "") { pending=1; return "" }
                return "-i " iface
            }
            return "-m mac --mac-source " m
        }
        function build_hex(dom,    nb, labs, i, L, out) {
            if (dom == "" || length(dom) > 253) return ""
            if (dom ~ /[^a-z0-9.-]/ || dom ~ /^\./ || dom ~ /\.$/ || dom ~ /\.\./) return ""
            nb = split(dom, labs, ".")
            out = ""
            for (i = 1; i <= nb; i++) {
                L = length(labs[i])
                if (L < 1 || L > 63) return ""
                out = out sprintf("|%02x|%s", L, labs[i])
            }
            return out "|00|"
        }
        function emit_dns(file, sel, hex, target) {
            printf "-A HNC_CONNBLK_DNS %s -p udp --dport 53 -m string --algo bm --icase --hex-string %s -j %s\n", sel, hex, target >> file
            printf "-A HNC_CONNBLK_DNS %s -p tcp --dport 53 -m string --algo bm --icase --hex-string %s -j %s\n", sel, hex, target >> file
        }
        function emit_match(file, sel, hex, target, exact) {
            if (exact) {
                # 单问题查询，问题区之前为 QDCOUNT=1、ANCOUNT=NSCOUNT=0。
                # 分别支持无附加记录和带一条 OPT 的常见 EDNS 查询。
                # 连同这八字节一起匹配，子域中的同名尾串不能命中。
                emit_dns(file,sel,"|0001000000000000" substr(hex,2),target)
                emit_dns(file,sel,"|0001000000000001" substr(hex,2),target)
            } else emit_dns(file,sel,hex,target)
        }
        BEGIN {
            n = 0; dn = 0
            print "*filter" > f4
            print ":HNC_CONNBLK - [0:0]" >> f4
            if (d4 == 1) print ":HNC_CONNBLK_DNS - [0:0]" >> f4
            if (v6 == 1) {
                print "*filter" > f6
                print ":HNC_CONNBLK - [0:0]" >> f6
                if (d6 == 1) print ":HNC_CONNBLK_DNS - [0:0]" >> f6
            }
        }
        FILENAME == ARGV[1] {
            mac = $1; ip = $2
            if (!valid_mac(mac) || !valid_ip(ip) || NF!=2) next
            sel = sel_for(mac)
            if (sel == "") next
            if (n >= cap) {overflow=1;next}
            if (index(ip, ":") > 0) {
                if (v6 != 1) { skipped=1; next }
                printf "-A HNC_CONNBLK %s -d %s -j REJECT\n", sel, ip >> f6
                n++
            } else {
                printf "-A HNC_CONNBLK %s -d %s -j REJECT\n", sel, ip >> f4
                n++
            }
            next
        }
        FILENAME == ARGV[2] {
            mode = ""
            if (NF==3 && $1~/^(exact|except|except-exact)$/) {
                mode=$1; mac=tolower($2); dom=tolower($3)
            } else if (NF==2 && $1!~/^except/) {
                mac=tolower($1); dom=tolower($2)
            } else {
                if ($1~/^except/) overflow=1
                next
            }
            exact=(mode=="exact" || mode=="except-exact")
            target=(mode~/^except/ ? "RETURN" : "DROP")
            hex=build_hex(dom)
            if (!valid_mac(mac) || hex=="") {
                # 跳过一个例外会扩大父域封锁范围，保留旧表并上报失败。
                if (target=="RETURN") overflow=1
                next
            }
            sel=sel_for(mac)
            if (sel=="" || (d4!=1 && d6!=1)) next
            if (dn>=cap) {overflow=1;next}
            if (d4==1) emit_match(f4,sel,hex,target,exact)
            if (d6==1 && v6==1) emit_match(f6,sel,hex,target,exact)
            dn++
            if (target=="RETURN") next
            if (!(mac in dot_seen)) {
                dot_seen[mac] = 1
                if (d4 == 1) {
                    printf "-A HNC_CONNBLK_DNS %s -p tcp --dport 853 -j REJECT --reject-with tcp-reset\n", sel >> f4
                    printf "-A HNC_CONNBLK_DNS %s -p udp --dport 853 -j REJECT --reject-with icmp-port-unreachable\n", sel >> f4
                }
                if (d6 == 1 && v6 == 1) {
                    printf "-A HNC_CONNBLK_DNS %s -p tcp --dport 853 -j REJECT --reject-with tcp-reset\n", sel >> f6
                    printf "-A HNC_CONNBLK_DNS %s -p udp --dport 853 -j REJECT --reject-with icmp6-port-unreachable\n", sel >> f6
                }
            }
        }
        END {
            print "COMMIT" >> f4
            if (close(f4)!=0) overflow=1
            if (v6 == 1) {
                print "COMMIT" >> f6
                if (close(f6)!=0) overflow=1
            }
            if(overflow)exit 1
            printf "%d %d %d %d\n", n, dn, pending, skipped
        }
    ' "$FLAT" "$DNSLIST" > "$HNCF_TMP/meta" || cb_fail 14
read -r n dn pending skipped < "$HNCF_TMP/meta" || cb_fail 14
if [ "$skipped" != 0 ]; then HNCF_PARTIAL=8; fi
hncf_dns_sync connblock || cb_fail $?
log "rules=$n dns=$dn dns_layer=$DNS4/$DNS6 v6=$v6 iface=${IFACE:-none} fast=$HNCF_FAST"
suffix=""
if [ -s "$DNSLIST" ]; then suffix=" dns=$dn dns_layer=$DNS4"; fi
if [ "$pending" != 0 ]; then suffix="$suffix global=pending"; fi
echo "CONN_BLOCK=on rules=$n$suffix"
exit "$HNCF_PARTIAL"
