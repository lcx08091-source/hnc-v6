#!/system/bin/sh
# encdns_sync.sh — 加密 DNS 策略(v5.21)落到 iptables
#
# 为什么: 设备走 DoT(853)/ DoQ(udp 853)/ DoH(443)时, 热点看不到它查了哪些域名,
# 应用识别只能靠 TLS SNI; 「封锁域名」的 DNS 层也拦不住。把加密 DNS 挡掉后,
# Android「私人 DNS = 自动」、Chrome「安全 DNS = 自动」等会秒级回落到明文 53,
# dpid 就能看见每一次解析, 识别率和封锁效果都会明显提升。
#
# 档位(data/encdns.json, httpd 的 encdns_set 动作写; 形如
#   {"policy":"off|dot|strict","devices":{"aa:bb:cc:dd:ee:ff":"off|dot|strict"}}):
#   off    —— 不干预(默认)
#   dot    —— 拒绝 tcp/853(DoT, tcp-reset)与 udp/853(DoQ, icmp 端口不可达)
#   strict —— dot + 拦截公共 DoH 解析器:
#             · 解析器 IP(只提供 DNS 的地址, 如 8.8.8.8 / 1.1.1.1 / 223.5.5.5)
#               的 tcp/udp 443 → REJECT;
#             · 解析器主机名(dns.google、cloudflare-dns.com、doh.pub ...):
#               明文 DNS 查询(udp/tcp 53, qname 线格式后缀)→ DROP, 让 App 根本
#               拿不到 DoH 服务器地址; TLS ClientHello 里 SNI 等于该名字的 443
#               连接 → tcp-reset(覆盖共享 CDN IP 上的 DoH)。后两者需要 xt_string,
#               内核明确不支持时降级到 IP 层并返回 8(caps 写 run/encdns_caps.json)。
#   名单: data/encdns_resolvers.txt(模块自带; /data/local/hnc/etc/ 下同名文件优先)。
#   范围: policy 作用于热点口(-i <iface>)上的全部设备; devices 按 MAC 覆盖
#         (包括 "off" = 这台设备不受全局策略影响)。热点没开(接口未知)时全局部分
#         延后, 按 MAC 的覆盖照常下发。
#
# 取舍(一定要让用户知道): 设备若把「私人 DNS」设成「指定主机名」(严格模式,
# 如 dns.google / dns.alidns.com), dot/strict 下它的 DoT 被拒后不会回落明文,
# 这台设备会整体「无法上网」(所有域名都解析失败)。遇到这种设备: 让用户把私人
# DNS 改成「自动」, 或在这里给它单独设 "off"。
#
# 链结构(幂等, 每次全量重建; IPv4 与 IPv6 各一份):
#   HNC_ENCDNS        挂 filter/INPUT 与 FORWARD 第 1 位(INPUT: 发给热点自身 dnsmasq
#                     的查询; FORWARD: 发往外网的一切), 按 MAC 覆盖在前(末尾 RETURN),
#                     全局(-i iface)在后; 只把 53/443/853 端口的包跳进子链。
#   HNC_ENCDNS_DOT    853 拒绝规则
#   HNC_ENCDNS_STRICT 先跳 DOT, 再是解析器 IP / SNI / DNS 名字规则
#
# 计数: encdns_sync.sh --counters 输出一行 JSON(iptables -v -S 同快照；无 -c 字段时核对 -nvxL):
#   {"chain":bool,"v6":bool,"dot":{"pkts","bytes"},"doh_ip":{..},"doh_sni":{..},
#    "doh_dns":{..},"total_pkts":N,"total_bytes":N,"v4_pkts":N,"v6_pkts":N}
#   包数 ≈ 被挡下的尝试次数(tcp-reset 后客户端的重试也会计入)。规则没有变化时保留计数。
#
# 调用方: hnc_httpd(encdns_set 动作、GET /api/encdns 读计数); watchdog 在 iptables
#        init / 热点接口迁移后(与 quic_block_sync.sh 同一位置)。
# 输出(最后一行): ENCDNS=off
#   或 ENCDNS=on global=<off|dot|strict|pending> devices=<n> rules=<n> string_layer=<1|0>
# 用法: encdns_sync.sh [--dry-run | --counters]
# 环境: HNC_ENCDNS_IFACE / HNC_WL_IFACE 指定热点口; HNC_ENCDNS_LIST 指定名单文件;
#       HNC_ENCDNS_REPROBE=1 强制重新探测 xt_string

[ -z "$HNC_SKIP_PATH_HARDENING" ] && [ -z "$HNC_TEST_MODE" ] && export PATH=/system/bin:/system/xbin:/vendor/bin:$PATH:/data/local/hnc/bin
HNC_DIR=${HNC_DIR:-/data/local/hnc}
if [ -f "$HNC_DIR/bin/hnc_env.sh" ]; then
    . "$HNC_DIR/bin/hnc_env.sh"
elif [ -f "${0%/*}/hnc_env.sh" ]; then
    . "${0%/*}/hnc_env.sh"
fi
CONF="$HNC_DIR/data/encdns.json"
CAPS="$HNC_DIR/run/encdns_caps.json"
LOG="$HNC_DIR/logs/service.log"
DRY=0
MODE=sync
case "$1" in
    --dry-run) DRY=1 ;;
    --counters) MODE=counters ;;
esac
IPT=${HNC_IPT:-"iptables -w 2"}
IP6T=${HNC_IP6T:-"ip6tables -w 2"}
MAX_DEVICES=64
C_MAIN=HNC_ENCDNS
C_DOT=HNC_ENCDNS_DOT
C_STRICT=HNC_ENCDNS_STRICT

log() { { echo "$(date '+%Y-%m-%d %H:%M:%S') [encdns] $*" >> "$LOG"; } 2>/dev/null; }
if [ "$MODE" != counters ] && [ -z "${HNC_IPT:-}" ] && [ -z "${HNC_TEST_MODE:-}" ] && [ "$DRY" != "1" ] && command -v iptables >/dev/null 2>&1; then
    iptables -w 2 -t filter -L -n >/dev/null 2>&1
    if [ $? -eq 2 ]; then
        iptables -w -t filter -L -n >/dev/null 2>&1
        [ $? -eq 2 ] && IPT="iptables" || IPT="iptables -w"
    fi
fi
if [ "$MODE" != counters ] && [ -z "${HNC_IP6T:-}" ] && [ -z "${HNC_TEST_MODE:-}" ] && [ "$DRY" != "1" ] && command -v ip6tables >/dev/null 2>&1; then
    ip6tables -w 2 -t filter -L -n >/dev/null 2>&1
    if [ $? -eq 2 ]; then
        ip6tables -w -t filter -L -n >/dev/null 2>&1
        [ $? -eq 2 ] && IP6T="ip6tables" || IP6T="ip6tables -w"
    fi
fi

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

v6=0

# 只读计数。读取失败、残缺规则或外链不能当作 0 次。先由同步脚本共用的签名
# 解析器验证选择器，再从同份 -v -S 中读取计数，避免将入口跳转和子规则算两次。
ed_count_fail() {
    echo "ENCDNS_COUNTERS=unavailable reason=$1"
    exit 14
}

ed_count_list() {
    local cmd=$1
    if [ -n "${_HC_TIMEOUT:-}" ] || command -v timeout >/dev/null 2>&1; then
        "${_HC_TIMEOUT:-timeout}" 1 $cmd -t filter -nvxL "$2" 2>/dev/null
    else
        $cmd -t filter -nvxL "$2" 2>/dev/null
    fi
}

counters_family() {
    local cmd=$1 rows=$2 plain legacy=0 dot="" strict="" confirm
    plain=$(printf '%s\n' "$rows" | sed -E 's/ -c [0-9]+ [0-9]+( |$)/ /g') || return 1
    [ "$(hncf_dns_diff encdns /dev/null "$plain" body)" = same ] || return 1
    if printf '%s\n' "$rows" | grep -qE '^-A HNC_ENCDNS_(DOT|STRICT) ' &&
        ! printf '%s\n' "$rows" | grep -qE '^-A HNC_ENCDNS_(DOT|STRICT)( .*)? -c '; then
        # 旧 xtables 可能只显示规则。两份列表须完整并与前后同一规则快照逐条对应。
        legacy=1
        dot=$(ed_count_list "$cmd" "$C_DOT") && [ -n "$dot" ] || return 1
        strict=$(ed_count_list "$cmd" "$C_STRICT") && [ -n "$strict" ] || return 1
        confirm=$(hncf_read "$cmd -v" "$3") && [ "$confirm" = "$rows" ] || return 1
    fi
    printf '%s\n' "$rows" "$dot" "$strict" | awk -v legacy="$legacy" -v iface="$ED_IFACE" '
        function add(idx,p,b){
            if(p!~/^[0-9]+$/ || b!~/^[0-9]+$/ || length(p)>20 || length(b)>20){bad=1;return}
            if(idx){values[idx]+=p;values[idx+1]+=b}
        }
        function bucket(c,port,pat,jump){
            if(c==dot)return 1
            if(jump==dot)return 0
            if(port=="53")return 7
            if(port=="443")return pat?5:3
            bad=1
        }
        BEGIN{main="HNC_ENCDNS";dot=main "_DOT";strict=main "_STRICT"}
        $1=="-N"{exists[$2]++;next}
        $1=="-A"{
            ch=$2; jump=sel=port=proto=""; pat=nc=0
            for(i=3;i<NF;i++){
                if($i=="-j" || $i=="-g")jump=$(i+1)
                if($i=="-p")proto=$(i+1)
                if($i=="--dport")port=$(i+1)
                if($i=="--hex-string")pat=1
                if($i=="--mac-source")sel=tolower($(i+1))
                if($i=="-i"){
                    sel=$(i+1)
                    if(ch==main && iface!="" && sel!=iface)bad=1
                }
                if($i=="-c"){nc++;p=$(i+1);b=$(i+2)}
            }
            if(jump==main){hooks[ch]++;next}
            if(ch==main){
                routing=routing "|" sel "," proto "," port "," jump
                if(jump=="RETURN"){if(ret[sel]++)bad=1;next}
                if(used[sel,proto,port]++ || ret[sel] || (mode[sel] && mode[sel]!=jump))bad=1
                mode[sel]=jump; expected[sel]++;active=1;next
            }
            if(ch!=dot && ch!=strict)next
            n=++seen[ch]
            if(ch==dot){if(protocol[proto]++)bad=1}
            else if((n==1)!=(jump==dot))bad=1
            idx=bucket(ch,port,pat,jump)
            if(legacy) wanted[ch,n]=jump " " proto " " port " " idx
            else {if(nc!=1)bad=1;add(idx,p,b)}
            next
        }
        legacy && $1=="Chain"{
            current=$2
            if((current!=dot && current!=strict) || heads[current]++)bad=1
            next
        }
        legacy && $1=="pkts" && $2=="bytes" && $3=="target" {
            if(!heads[current] || columns[current]++)bad=1
            next
        }
        legacy && NF {
            if(!columns[current])bad=1
            jump=$3;proto=$4;port="";pat=0
            if(jump==dot && proto=="all")proto=""
            for(i=5;i<=NF;i++){
                if($i~/^dpt:[0-9]+$/)port=substr($i,5)
                if($i=="STRING")pat=1
            }
            idx=bucket(current,port,pat,jump)
            if(wanted[current,++listed[current]]!=jump " " proto " " port " " idx)bad=1
            add(idx,$1,$2)
        }
        END{
            if(!exists[main] && !exists[dot] && !exists[strict])state="missing"
            else {
                if(exists[main]!=1 || exists[dot]!=1 || exists[strict]!=1 ||
                    hooks["FORWARD"]!=1 || hooks["INPUT"]!=1 || seen[dot]!=2 || !seen[strict])bad=1
                for(sel in expected)if(expected[sel]!=(mode[sel]==dot?2:6) || (index(sel,":") && !ret[sel]))bad=1
                if(legacy && (listed[dot]!=seen[dot] || listed[strict]!=seen[strict]))bad=1
                state=(active?"active":"idle") routing
            }
            if(bad)exit 1
            printf "%s",state
            for(i=1;i<=8;i++)printf " %.0f",values[i]+0
            printf "\n"
        }'
}

if [ "$MODE" = counters ]; then
    export LC_ALL=C
    [ -f "$HNC_DIR/bin/hnc_filter_verify.sh" ] &&
        [ ! -L "$HNC_DIR/bin/hnc_filter_verify.sh" ] || ed_count_fail dependency
    . "$HNC_DIR/bin/hnc_filter_verify.sh" || ed_count_fail dependency
    ED_IFACE=${HNC_ENCDNS_IFACE:-${HNC_WL_IFACE:-}}
    if [ -z "$ED_IFACE" ] && [ -f "$HNC_DIR/run/hnc_state" ] && [ ! -L "$HNC_DIR/run/hnc_state" ]; then
        ED_IFACE=$(sed -n '1s/^ACTIVE://p' "$HNC_DIR/run/hnc_state") || ed_count_fail dependency
    fi
    # 不执行能力探针、写锁或恢复动作。单次只读不额外等 xtables 写锁。
    IPT=${IPT% -w 2}; IP6T=${IP6T% -w 2}
    rows=$(hncf_read "$IPT -v" 4) || ed_count_fail read_v4
    c4=$(counters_family "$IPT" "$rows" 4) || ed_count_fail invalid_v4
    state=${c4%% *}; c4=${c4#* }
    chain=false
    case "$state" in active*) chain=true ;; esac
    c6="0 0 0 0 0 0 0 0"
    v6j=false
    rc=0
    rows=$(hncf_read "$IP6T -v" 6) || rc=$?
    case "$rc" in
        0)
            v6j=true
            c6=$(counters_family "$IP6T" "$rows" 6) || ed_count_fail invalid_v6
            [ "$state" = "${c6%% *}" ] || ed_count_fail family_mismatch
            c6=${c6#* } ;;
        3|8) ;;
        *) ed_count_fail read_v6 ;;
    esac
    awk -v ch="$chain" -v v6j="$v6j" -v s4="$c4" -v s6="$c6" 'BEGIN {
        split(s4, a, " "); split(s6, b, " ")
        for (i = 1; i <= 8; i++) { a[i] += 0; b[i] += 0 }
        v4p = a[1] + a[3] + a[5] + a[7]
        v6p = b[1] + b[3] + b[5] + b[7]
        tb  = a[2] + a[4] + a[6] + a[8] + b[2] + b[4] + b[6] + b[8]
        printf "{\"chain\":%s,\"v6\":%s,\"dot\":{\"pkts\":%.0f,\"bytes\":%.0f},\"doh_ip\":{\"pkts\":%.0f,\"bytes\":%.0f},\"doh_sni\":{\"pkts\":%.0f,\"bytes\":%.0f},\"doh_dns\":{\"pkts\":%.0f,\"bytes\":%.0f},\"total_pkts\":%.0f,\"total_bytes\":%.0f,\"v4_pkts\":%.0f,\"v6_pkts\":%.0f}\n",
            ch, v6j, a[1]+b[1], a[2]+b[2], a[3]+b[3], a[4]+b[4], a[5]+b[5], a[6]+b[6], a[7]+b[7], a[8]+b[8],
            v4p+v6p, tb, v4p, v6p
    }' || ed_count_fail dependency
    exit 0
fi

umask 077
. "$HNC_DIR/bin/hnc_filter_verify.sh" || exit 14
ed_fail() { echo "ENCDNS=unverified rc=$1"; exit "$1"; }
hncf_dns_start encdns_sync || {
    rc=$?
    if [ "$rc" = 12 ]; then echo "ENCDNS=busy"; exit 12; fi
    ed_fail "$rc"
}
# 先完成配置/命名空间/能力预检，任何一项不确定时保留当前生效的策略。
if [ ! -e "$CONF" ] && [ ! -L "$CONF" ]; then
    echo '{"policy":"off"}' > "$HNCF_TMP/config" || ed_fail 14
else
    hncf_dns_snapshot "$CONF" "$HNCF_TMP/config" || ed_fail 14
fi
sh "$HNC_DIR/bin/hnc_json" validate "$HNCF_TMP/config" >/dev/null 2>&1 || ed_fail 14
awk -v cap="$MAX_DEVICES" '
    function valid_mac(m, a,i) {
        if(split(m,a,":")!=6) return 0
        for(i=1;i<=6;i++)if(a[i]!~/^[a-f0-9][a-f0-9]$/)return 0
        return m!="00:00:00:00:00:00" && m!="ff:ff:ff:ff:ff:ff" && m!~/^02:5e:00:/
    }
    {s=s $0 "\n"}
    END{
        total=split(s,quoted,/"/)
        for(i=2;i<=total;i+=2)if(quoted[i]~/[[:space:]]/)exit 1
        gsub(/[[:space:]]/,"",s)
        if(!sub(/^\{/,"",s) || !sub(/\}$/,"",s))exit 1
        while(length(s)){
            if(!match(s,/^"(devices|policy|ts)":/))exit 1
            key=substr(s,2,RLENGTH-3)
            if(seen[key]++)exit 1
            s=substr(s,RLENGTH+1)
            if(key=="policy"){
                if(!match(s,/^"(dot|strict|off)"/))exit 1
                policy=substr(s,2,RLENGTH-2)
                s=substr(s,RLENGTH+1)
            } else if(key=="ts"){
                if(!sub(/^[0-9]+/,"",s))exit 1
            } else{
                if(!match(s,/^\{[^{}]*\}/))exit 1
                d=substr(s,2,RLENGTH-2);s=substr(s,RLENGTH+1)
                while(length(d)){
                    if(!match(d,/^"[0-9a-fA-F:]+":"[a-z]+"/))exit 1
                    pair=substr(d,1,RLENGTH);d=substr(d,RLENGTH+1)
                    split(pair,x,"\"")
                    m=tolower(x[2]);p=x[4]
                    if(!valid_mac(m) || listed[m]++)exit 1
                    if(p~/^(dot|strict|off)$/){
                        if(++ndev>cap)exit 1
                        list=list m " " p "\n"
                        if(p=="strict")strict=1
                    }
                    if(length(d) && !sub(/^,/,"",d))exit 1
                }
            }
            if(length(s) && !sub(/^,/,"",s))exit 1
        }
        if(!policy)exit 1
        print policy,ndev+0,(policy=="strict" || strict)?1:0
        printf "%s",list
    }' "$HNCF_TMP/config" > "$HNCF_TMP/meta" || ed_fail 14
read -r policy ndev need_strict < "$HNCF_TMP/meta" || ed_fail 14
if [ "$policy" = off ] && [ "$ndev" = 0 ]; then
    hncf_dns_sync encdns || ed_fail $?
    echo "ENCDNS=off"
    exit 0
fi
iface=${HNC_ENCDNS_IFACE:-${HNC_WL_IFACE:-}}
if [ -z "$iface" ]; then
    case "$(cat "$HNC_DIR/run/hnc_state" 2>/dev/null)" in ACTIVE:*) iface=$(cat "$HNC_DIR/run/hnc_state" 2>/dev/null); iface=${iface#ACTIVE:} ;; esac
fi
case "$iface" in [-.]*|lo|ifb0|*[!a-zA-Z0-9_.-]*|????????????????*) iface="" ;; esac

# ── 解析器名单 ───────────────────────────────────────────────────────
LIST=${HNC_ENCDNS_LIST:-}
if [ -z "$LIST" ]; then
    for f in "$HNC_DIR/etc/encdns_resolvers.txt" "$(cat "$HNC_DIR/run/service.path" 2>/dev/null)/data/encdns_resolvers.txt" \
             "$(dirname "$0")/../data/encdns_resolvers.txt"; do
        [ -s "$f" ] && { LIST=$f; break; }
    done
fi
if [ -n "$LIST" ] && [ -s "$LIST" ]; then
    [ -f "$LIST" ] && [ ! -L "$LIST" ] && [ "$(wc -c < "$LIST")" -le 262144 ] || ed_fail 14
    entries=$(sed 's/#.*//' "$LIST" 2>/dev/null | tr -d '\r' | awk 'NF { print tolower($1) }')
else
    # 名单文件丢了: 内置最小集合, 保证 strict 仍有意义
    entries="dns.google
cloudflare-dns.com
dns.alidns.com
doh.pub
dns.quad9.net
8.8.8.8
8.8.4.4
1.1.1.1
1.0.0.1
223.5.5.5
223.6.6.6
1.12.12.12
120.53.53.53
2001:4860:4860::8888
2606:4700:4700::1111"
    log "WARN: resolver list not found, using built-in minimal set"
fi

# 批量和兼容模式共享一个计划，端口、设备例外顺序和统计均从该计划核实。
S4=0; S6=0
if [ "$need_strict" = 1 ] && printf '%s\n' "$entries" | grep -Eq '^[a-z0-9.-]*[a-z][a-z0-9.-]*$'; then
    hncf_dns_caps string_layer HNC_EDPROBE "${HNC_ENCDNS_REPROBE:-0}" || ed_fail 14
    S4=$HNCF_S4; S6=$HNCF_S6
fi
gstate=$policy
[ "$policy" != off ] && [ -z "$iface" ] && gstate=pending
nr=$(printf '%s\n' "$entries" | awk -v base="$HNCF_TMP" -v v6="$v6" -v s4="$S4" -v s6="$S6" \
    -v iface="$iface" -v mode="$gstate" -v strict="$need_strict" '
    function dns_hex(h, i,n,label,len,res){
        if(h~/[^a-z0-9.-]/ || length(h)>253)return ""
        n=split(h,label,/[.]/)
        for(i=1;i<=n;i++){
            len=length(label[i]);if(len<1 || len>63)return ""
            res=res sprintf("|%02x|%s",len,label[i])
        }
        return res "|00|"
    }
    function reject(ch,sel,port,pattern,proto, reason) {
        reason=proto=="tcp"?"tcp-reset":icmp
        print "-A " ch sel " -p " proto " --dport " port pattern " -j REJECT --reject-with " reason > target
        nr++
    }
    function ports(ch,sel,port){
        reject(ch,sel,port,"","tcp");reject(ch,sel,port,"","udp")
    }
    function jump(sel,policy, i,j,child,proto){
        child=policy=="dot"?dot:secure
        if(policy=="off")return
        for(i=0;i<=1;i++){
            proto=i?"udp":"tcp"
            for(j=policy=="dot"?3:1;j<=3;j++)print "-A " main sel " -p " proto " --dport " port[j] " -j " child > target
        }
    }
    function build(fam,layer, i,s,ip,h,hx,pat){
        target=base "/" fam;icmp=fam==6?"icmp6-port-unreachable":"icmp-port-unreachable"
        print "*filter" > target
        print ":" dot " - [0:0]" > target
        print ":" secure " - [0:0]" > target
        print ":" main " - [0:0]" > target
        ports(dot,"",853)
        print "-A " secure " -j " dot > target
        if(strict){
            for(i=1;i<=naddr[fam];i++) ports(secure," -d " addr[fam,i],443)
            if(layer)for(i=1;i<=nhost;i++){
                h=host[i];hx=dns_hex(h)
                if(hx=="")continue
                pat=" -m string --algo bm --icase --hex-string "
                print "-A " secure " -p udp --dport 53" pat hx " -j DROP" > target
                print "-A " secure " -p tcp --dport 53" pat hx " -j DROP" > target
                nr+=2
                reject(secure,"",443,pat sprintf("|00%04x|%s",length(h),h),"tcp")
            }
        }
        for(i=1;i<=ndev;i++){
            s=" -m mac --mac-source " dev[i]
            jump(s,policy[i])
            print "-A " main s " -j RETURN" > target
        }
        if(mode=="dot" || mode=="strict")jump(" -i " iface,mode)
        print "COMMIT" > target
        if(close(target)!=0)bad=1
    }
    BEGIN{
        main="HNC_ENCDNS";dot=main "_DOT";secure=main "_STRICT"
        port[1]=53;port[2]=443;port[3]=853
    }
    FILENAME==ARGV[1]{ if(FNR>1){dev[++ndev]=$1;policy[ndev]=$2}; next }
    !strict || !NF {next}
    $1~/^[0-9a-f:]+(\/[1-9][0-9]*)?$/ && $1~/:/ {addr[6,++naddr[6]]=$1;next}
    $1~/^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+(\/[1-9][0-9]*)?$/ {addr[4,++naddr[4]]=$1;next}
    $1~/^[a-z0-9.-]+$/ && $1~/[a-z]/ {host[++nhost]=$1}
    END{
        if(strict && !nhost && !naddr[4] && !naddr[6])exit 1
        build(4,s4)
        if(v6)build(6,s6)
        if(bad)exit 1
        print nr
    }' "$HNCF_TMP/meta" -) || ed_fail 14
hncf_dns_sync encdns || ed_fail $?
log "global=$gstate iface=${iface:-?} devices=$ndev rules=$nr string_layer=$S4/$S6 v6=$v6 fast=$HNCF_FAST"
echo "ENCDNS=on global=$gstate devices=$ndev rules=$nr string_layer=$S4"
exit "$HNCF_PARTIAL"
