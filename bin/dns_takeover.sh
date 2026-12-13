#!/system/bin/sh
# dns_takeover.sh — DPI v2「HNC DNS 接管」的 iptables 部分(由 hnc_httpd 调用)
#
# 打开后, 热点设备发给「网关自身地址」的 DNS(udp/tcp 53)被 DNAT 到 httpd 内的
# 转发器(默认 :15353)。转发器再把查询原样转给网关 :53(系统给热点用的解析器),
# 所以答案不变, 但 HNC 能精确记录每台设备查了什么、并在解析器层按设备封锁。
#
# 防环 / 安全:
#   · 只在 nat/PREROUTING 做, 且只匹配 -i <热点口> 的入包: 本机自己发出的包
#     (含转发器发往上游的查询)只走 OUTPUT, 永远不会被改写;
#   · 只 DNAT 目的地址 = 热点口自身地址的包; 设备写死的 8.8.8.8 等公共 DNS 不动;
#   · httpd 健康检查失败 / 停机 / 被杀(watchdog 发现)/ cleanup.sh 都会调 remove,
#     设备回到系统 DNS(fail-open)。
#
# 链(幂等, 每次 apply 先整体拆掉再建):
#   nat    HNC_DNSTK     挂 PREROUTING 第 1 位: -i <iface> -d <网关地址> -p udp|tcp --dport 53
#                        -j DNAT --to-destination <listen>:<port>
#   filter HNC_DNSTK_IN  挂 INPUT 第 1 位: -i <iface> -p udp|tcp --dport <port> -j ACCEPT
#   IPv6: ip6tables 有 nat 表且支持 DNAT 时同样建一份(每个 v6 地址 DNAT 到它自己的
#         [addr]:port); 否则输出 v6=unsupported, IPv6 DNS 不接管。
#
# 用法:
#   dns_takeover.sh apply <iface> <port> <listen4> <dst4,dst4..> [<v6addr,v6addr..>]
#     → 最后一行 DNSTK=on iface=<iface> port=<port> rules=<n> v6=<n|0|unsupported>
#   dns_takeover.sh remove      → DNSTK=off
#   dns_takeover.sh counters [iface port listen4 dst4 [dst6]] → {"present":bool,"pkts":N,"v6_present":bool,"pkts_v6":N}
#                                 (DNAT 规则命中包数; nat 表只看每条连接的首包)
# 环境: HNC_IPT / HNC_IP6T 覆盖 iptables 命令(测试用)

[ -z "$HNC_SKIP_PATH_HARDENING" ] && [ -z "$HNC_TEST_MODE" ] && export PATH=/system/bin:/system/xbin:/vendor/bin:$PATH:/data/local/hnc/bin
HNC_DIR=${HNC_DIR:-/data/local/hnc}
if [ -f "$HNC_DIR/bin/hnc_env.sh" ]; then
    . "$HNC_DIR/bin/hnc_env.sh"
elif [ -f "${0%/*}/hnc_env.sh" ]; then
    . "${0%/*}/hnc_env.sh"
fi
LOG="$HNC_DIR/logs/service.log"
IPT=${HNC_IPT:-"iptables -w 2"}
IP6T=${HNC_IP6T:-"ip6tables -w 2"}
C_NAT=HNC_DNSTK
C_IN=HNC_DNSTK_IN
V6_MARK="$HNC_DIR/run/dns_takeover.v6"
set -f

log() {
    [ ! -L "$HNC_DIR/logs" ] && [ ! -L "$LOG" ] && { [ ! -e "$LOG" ] || [ -f "$LOG" ]; } || return 1
    { echo "$(date '+%Y-%m-%d %H:%M:%S') [dns_takeover] $*" >> "$LOG"; } 2>/dev/null
}

# HTTPD、watchdog 与卸载清理共用一把非阻塞锁。无 flock 的 ROM 用原子 mkdir，
# 只能回收本目录下已消失的旧持有者，不递归删除目录。
dns_lock() {
    local dir="$HNC_DIR/run" file="$HNC_DIR/run/dns_takeover.lock" old
    [ ! -L "$dir" ] && [ -d "$dir" ] && [ ! -L "$file" ] || return 1
    if command -v flock >/dev/null 2>&1; then
        [ ! -e "$file" ] || [ -f "$file" ] || return 1
        exec 8>>"$file"
        flock -n -x 8 8>&8
        return
    fi
    DNS_GUARD="$file.d"
    if ! mkdir "$DNS_GUARD" 2>/dev/null; then
        [ ! -L "$DNS_GUARD" ] && [ -d "$DNS_GUARD" ] && [ ! -L "$DNS_GUARD/pid" ] && [ -f "$DNS_GUARD/pid" ] || return 1
        read -r old < "$DNS_GUARD/pid" || return 1
        case "$old" in ""|0|*[!0-9]*) return 1 ;; esac
        [ ! -d "/proc/$old" ] && ! kill -0 "$old" 2>/dev/null || return 1
        # 竞争者只能移走同一旧 PID 对应的标志，不能误删刚接手的新实例。
        rmdir "$DNS_GUARD/owner.$old" 2>/dev/null || return 1
        rm -f "$DNS_GUARD/pid" && rmdir "$DNS_GUARD" && mkdir "$DNS_GUARD" || return 1
    fi
    mkdir "$DNS_GUARD/owner.$$" && (set -C; echo "$$" > "$DNS_GUARD/pid") || return 1
    trap 'rmdir "$DNS_GUARD/owner.$$" 2>/dev/null && rm -f "$DNS_GUARD/pid" && rmdir "$DNS_GUARD" 2>/dev/null' EXIT
}

dns_error() {
    echo "DNSTK=error $1"
    exit 1
}

_IPT_RESOLVED=0
_ipt_probe_wait_bin() {
    local _b="$1" _rc
    "$_b" -w 2 -t filter -L -n >/dev/null 2>&1
    _rc=$?
    if [ "$_rc" -eq 2 ]; then
        # 不支持 -w 秒数时立即失败并由下一轮重试，避免无界等待。
        printf '%s\n' "$_b"
    else
        # rc=0 或 rc=4(短暂 xtables 锁竞争超时)等非语法错误: 保持 -w 2 绝不误剥!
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

has_v6() {
    _ipt_resolve
    if [ -n "${HNC_IP6T:-}" ]; then
        $IP6T -t filter -L -n >/dev/null 2>&1
        return
    fi
    command -v ip6tables >/dev/null 2>&1 && $IP6T -t filter -L -n >/dev/null 2>&1
}

# 只接受 HNC 保留链及本脚本产生的规则形态。检测其他模块写入或外部引用时
# 拒绝清空。必须看到两张表完整 -S 的结束标记，读取失败不能等同规则不存在。
# 返回 0 匹配，1 自有规则缺失，2 无法安全确认，3 当前没有 IPv6 nat 支持。
dns_scan() {
    local cmd="$1" family="$2" mode="$3" expected="$4" marked=0
    [ ! -e "$V6_MARK" ] && [ ! -L "$V6_MARK" ] || marked=1
    {
        $cmd -t nat -S 2>/dev/null && echo HNC_NAT_OK
        echo HNC_FILTER_BEGIN
        $cmd -t filter -S 2>/dev/null && echo HNC_FILTER_OK
    } | awk -v fam="$family" -v mode="$mode" -v marked="$marked" \
        -v iface="$iface" -v port="$port" -v listen="$listen4" -v expected="$expected" '
        BEGIN { chain="HNC_DNSTK"; hook="PREROUTING" }
        $1=="HNC_NAT_OK" { natOK=1; next }
        $1=="HNC_FILTER_BEGIN" { filter=1; chain="HNC_DNSTK_IN"; hook="INPUT"; next }
        $1=="HNC_FILTER_OK" { filterOK=1; next }
        $1=="-P" && $2==hook { policy[hook]=1; next }
        $1=="-N" && $2==chain { declared[hook]++; any=1; next }
        $1=="-A" && $2==hook && $3=="-j" && $4==chain && NF==4 { linked[hook]++; any=1; next }
        $1=="-A" && $2!=chain {
            for(i=3;i<NF;i++) if (($i=="-j" || $i=="-g") && $(i+1)==chain) foreign=1
            next
        }
        $1=="-A" && $2==chain {
            any=1
            dev=proto=dst=target=dp=to=rp=""
            for(i=3;i<=NF;i+=2) {
                opt=$i; arg=$(i+1)
                if(opt=="-i") dev=arg
                else if(opt=="-d" && !filter) {dst=arg; sub(/\/(32|128)$/, "", dst)}
                else if(opt=="-p") proto=arg
                else if(opt=="-m" && (arg=="udp" || arg=="tcp")) continue
                else if(opt=="--dport") dp=arg
                else if(opt=="-j") target=arg
                else if(opt=="--to-destination" && !filter) to=arg
                else if(opt=="--to-ports" && !filter) rp=arg
                else foreign=1
            }
            if(dev=="" || (proto!="tcp" && proto!="udp")) foreign=1
            if(filter) {
                if(target!="ACCEPT" || dp !~ /^[0-9]+$/ || dp<1024 || dp>65535) foreign=1
                p=dp
                accept[proto]++
            } else {
                if(dp!="53" || dst=="") foreign=1
                if(target=="DNAT" && to!="") {
                    p=to; sub(/^.*:/,"",p)
                    if(expected!="" && to!=(fam==6 ? "[" dst "]:" port : listen ":" port)) mismatch=1
                } else if(target=="REDIRECT") p=rp
                else foreign=1
                if(p !~ /^[0-9]+$/ || p<1024 || p>65535) foreign=1
                addr[dst]=1
                redirect[dst,proto]++
            }
            if(dev0==""){dev0=dev; p0=p}
            if(dev!=dev0 || p!=p0 || (expected!="" && (dev!=iface || p!=port))) mismatch=1
        }
        END {
            if(!filterOK || !policy["INPUT"] || foreign) exit 2
            if(!natOK || !policy["PREROUTING"]) exit (fam==6 && !marked && !any ? 3 : 2)
            if(mode=="owned") exit 0
            if(mode=="clean") exit (any ? 1 : 0)
            if(declared["PREROUTING"]!=1 || declared["INPUT"]!=1 || linked["PREROUTING"]!=1 || linked["INPUT"]!=1 ||
               accept["tcp"]!=1 || accept["udp"]!=1 || mismatch) exit 1
            for(a in addr) {
                if(redirect[a,"udp"]!=1 || redirect[a,"tcp"]!=1) exit 1
                count++
            }
            if(!count) exit 1
            if(expected!="") {
                n=split(expected,items," ")
                if(n!=count) exit 1
                for(i=1;i<=n;i++) if(!(items[i] in addr)) exit 1
            }
            exit 0
        }'
}

teardown_family() {
    local _T="$1" family="$2" _i rc
    dns_scan "$_T" "$family" owned
    rc=$?
    [ "$rc" = 3 ] && return 0
    [ "$rc" = 0 ] || return 1
    _i=0
    while $_T -t nat -D PREROUTING -j "$C_NAT" 2>/dev/null; do _i=$((_i + 1)); [ "$_i" -ge 20 ] && break; done
    _i=0
    while $_T -t filter -D INPUT -j "$C_IN" 2>/dev/null; do _i=$((_i + 1)); [ "$_i" -ge 20 ] && break; done
    $_T -t nat -F "$C_NAT" 2>/dev/null
    $_T -t nat -X "$C_NAT" 2>/dev/null
    $_T -t filter -F "$C_IN" 2>/dev/null
    $_T -t filter -X "$C_IN" 2>/dev/null
    dns_scan "$_T" "$family" clean || return 1
    if [ "$family" = 6 ]; then
        [ ! -L "$V6_MARK" ] && { [ ! -e "$V6_MARK" ] || [ -f "$V6_MARK" ]; } && rm -f "$V6_MARK" || return 1
    fi
    return 0
}

teardown_all() {
    local failed=0
    _ipt_resolve
    teardown_family "$IPT" 4 || failed=1
    if has_v6; then
        teardown_family "$IP6T" 6 || failed=1
    elif [ -e "$V6_MARK" ] || [ -L "$V6_MARK" ]; then
        failed=1
    fi
    return "$failed"
}

_check_tproxy_table() {
    # $1 = iptables 命令, $2 = nat|mangle
    _dump=$($1 -t "$2" -S 2>/dev/null)
    [ -n "$_dump" ] || return 1
    printf '%s\n' "$_dump" | awk '
        function is_tp_name(s) {
            return (toupper(s) ~ /(BOX_|CLASH|MIHOMO|SING|TPROXY)/)
        }
        function has_port53(line) {
            return (line ~ /(--dport|--dports)[[:space:]]+([0-9,]*,)?53([[:space:],]|$)/ || line ~ /dpt:53([^0-9]|$)/)
        }
        $1 == "-A" {
            ch = $2
            tgt = ""
            for (i = 3; i < NF; i++) {
                if ($i == "-j" || $i == "-g") { tgt = $(i+1); break }
            }
            p53 = has_port53($0)
            if (ch == "PREROUTING") {
                if (p53 && (is_tp_name(tgt) || is_tp_name($0))) { hit = 1; exit 0 }
                if (tgt != "") {
                    pre_jump[tgt] = 1
                    if (p53) pre_p53_jump[tgt] = 1
                }
            } else {
                if (p53) chain_has_53[ch] = 1
                if (is_tp_name(tgt)) chain_has_tp_tgt[ch] = 1
                if (tgt != "") sub_jump[ch, ++sub_cnt[ch]] = tgt
            }
        }
        END {
            if (hit) exit 0
            for (c in pre_jump) {
                if (c == "HNC_DNSTK") continue
                tp = is_tp_name(c) || chain_has_tp_tgt[c]
                h53 = chain_has_53[c] || pre_p53_jump[c]
                for (k = 1; k <= sub_cnt[c]; k++) {
                    sc = sub_jump[c, k]
                    if (is_tp_name(sc) || chain_has_tp_tgt[sc]) tp = 1
                    if (chain_has_53[sc]) h53 = 1
                }
                if (tp && h53) { hit = 1; break }
            }
            exit(hit ? 0 : 1)
        }
    '
}

has_tproxy_dns() {
    _ipt_resolve
    _check_tproxy_table "$IPT" nat && return 0
    _check_tproxy_table "$IPT" mangle && return 0
    if has_v6; then
        _check_tproxy_table "$IP6T" nat && return 0
        _check_tproxy_table "$IP6T" mangle && return 0
    fi
    return 1
}

valid_iface() { case "$1" in ""|-*|.*|*..*|*[!a-zA-Z0-9_.-]*) return 1 ;; esac; [ "${#1}" -le 32 ]; }
valid_port() {
    case "$1" in ""|*[!0-9]*) return 1 ;; esac
    [ "$1" -ge 1024 ] && [ "$1" -le 65535 ]
}
valid_v4() {
    case "$1" in ""|*[!0-9.]*) return 1 ;; esac
    _o=$(echo "$1" | awk -F. 'NF == 4 { for (i = 1; i <= 4; i++) if ($i == "" || $i > 255) { print 0; exit } print 1; exit } { print 0 }')
    [ "$_o" = 1 ]
}
valid_v6() {
    case "$1" in ""|*[!0-9a-fA-F:]*) return 1 ;; *:*) ;; *) return 1 ;; esac
    [ "${#1}" -le 39 ]
}

# 统计某族 HNC_DNSTK 里 DNAT/REDIRECT 规则的包数; 链不存在输出 "0 0"
counters_family() {
    local cmd="$1" family="$2" rc
    dns_scan "$cmd" "$family" live "$3"
    rc=$?
    case "$rc" in
        1|3) echo "0 0"; return 0 ;;
        0) ;;
        *) return 1 ;;
    esac
    { $cmd -t nat -nvxL "$C_NAT" 2>/dev/null && echo HNC_COUNTERS_OK; } | awk '
        $1 == "HNC_COUNTERS_OK" { ok=1 }
        $1 ~ /^[0-9]+$/ && ($3=="DNAT" || $3=="REDIRECT") { p += $1; n++ }
        END { if(!ok || !n) exit 1; printf "1 %.0f\n", p }'
}

case "$1" in
    remove)
        dns_lock || dns_error lock_busy
        teardown_all || dns_error remove_unverified
        log "removed"
        echo "DNSTK=off"
        exit 0
        ;;
    counters)
        iface=""; port=""; listen4=""; d4=""; d6=""
        if [ "$#" -gt 1 ]; then
            iface=$2; port=$3; listen4=$4
            valid_iface "$iface" && valid_port "$port" && valid_v4 "$listen4" || dns_error bad_args
            for a in $(echo "$5" | tr ',' ' '); do
                valid_v4 "$a" || dns_error bad_args
                d4="$d4 $a"
            done
            [ -n "$d4" ] || dns_error bad_args
            for a in $(echo "$6" | tr ',' ' '); do
                valid_v6 "$a" || dns_error bad_args
                d6="$d6 $a"
            done
        fi
        dns_lock || dns_error lock_busy
        _ipt_resolve
        pair=$(counters_family "$IPT" 4 "$d4") || dns_error counters_unavailable
        set -- $pair
        p4=$1; k4=$2
        p6=0; k6=0
        if has_v6; then
            pair=$(counters_family "$IP6T" 6 "$d6") || dns_error counters_unavailable
            set -- $pair
            p6=$1; k6=$2
        elif [ -e "$V6_MARK" ] || [ -L "$V6_MARK" ]; then
            dns_error counters_unavailable
        fi
        pres=false; [ "$p4" = 1 ] && pres=true
        pres6=false; [ "$p6" = 1 ] && pres6=true
        printf '{"present":%s,"pkts":%s,"v6_present":%s,"pkts_v6":%s}\n' "$pres" "$k4" "$pres6" "$k6"
        exit 0
        ;;
    apply) ;;
    *)
        echo "usage: dns_takeover.sh apply [--force] <iface> <port> <listen4> <dst4,..> [<v6,..>] | remove | counters" >&2
        exit 2
        ;;
esac

FORCE=0
if [ "${2:-}" = "--force" ]; then
    FORCE=1
    set -- "$1" "${3:-}" "${4:-}" "${5:-}" "${6:-}" "${7:-}"
elif [ "${6:-}" = "--force" ]; then
    FORCE=1
    set -- "$1" "$2" "$3" "$4" "$5" ""
elif [ "${7:-}" = "--force" ]; then
    FORCE=1
    set -- "$1" "$2" "$3" "$4" "$5" "$6"
fi

iface=$2; port=$3; listen4=$4; dst4=$5; dst6=$6
if ! valid_iface "$iface" || ! valid_port "$port" || ! valid_v4 "$listen4"; then
    echo "DNSTK=error bad_args"
    exit 2
fi
d4=""
for a in $(echo "$dst4" | tr ',' ' '); do
    valid_v4 "$a" && d4="$d4 $a"
done
[ -n "$d4" ] || d4=" $listen4"
d6=""
for a in $(echo "$dst6" | tr ',' ' '); do
    valid_v6 "$a" && d6="$d6 $a"
done

# 先整体拆(幂等), 再检测透明代理礼让或重建
dns_lock || dns_error lock_busy
teardown_all || dns_error remove_unverified

if [ "$FORCE" != "1" ] && has_tproxy_dns; then
    log "yielded to transparent proxy (BOX_/CLASH/MIHOMO/SING/TPROXY on port 53); HNC_DNSTK kept clean"
    echo "DNSTK=yield_tproxy"
    exit 0
fi

nr=0
fail=0
if ! $IPT -t nat -N "$C_NAT" 2>/dev/null || ! $IPT -t filter -N "$C_IN" 2>/dev/null; then
    teardown_all || dns_error rollback_unverified
    dns_error apply_failed
fi
for a in $d4; do
    for p in udp tcp; do
        if $IPT -t nat -A "$C_NAT" -i "$iface" -d "$a" -p "$p" --dport 53 -j DNAT --to-destination "$listen4:$port" 2>/dev/null \
           || $IPT -t nat -A "$C_NAT" -i "$iface" -d "$a" -p "$p" --dport 53 -j REDIRECT --to-ports "$port" 2>/dev/null; then
            nr=$((nr + 1))
        else
            fail=1
        fi
    done
done
for p in udp tcp; do
    $IPT -t filter -A "$C_IN" -i "$iface" -p "$p" --dport "$port" -j ACCEPT 2>/dev/null || fail=1
done
$IPT -t filter -I INPUT 1 -j "$C_IN" 2>/dev/null || fail=1
# 链接 PREROUTING 放最后: 前面任何一步失败都不让流量进来
if [ "$fail" = 0 ] && [ "$nr" -gt 0 ]; then
    $IPT -t nat -I PREROUTING 1 -j "$C_NAT" 2>/dev/null || fail=1
fi
if [ "$fail" != 0 ] || [ "$nr" = 0 ] || ! dns_scan "$IPT" 4 live "$d4"; then
    teardown_all || dns_error rollback_unverified
    log "apply FAILED iface=$iface listen=$listen4:$port (rules=$nr) — removed, DNS untouched"
    echo "DNSTK=error apply_failed"
    exit 1
fi

v6=0
if [ -n "$d6" ]; then
    if has_v6 && $IP6T -t nat -N "$C_NAT" 2>/dev/null; then
        n6=0; f6=0
        if ! (set -C; echo pending > "$V6_MARK") 2>/dev/null; then
            teardown_all || dns_error rollback_unverified
            dns_error apply_failed
        fi
        for a in $d6; do
            for p in udp tcp; do
                if $IP6T -t nat -A "$C_NAT" -i "$iface" -d "$a" -p "$p" --dport 53 -j DNAT --to-destination "[$a]:$port" 2>/dev/null \
                   || $IP6T -t nat -A "$C_NAT" -i "$iface" -d "$a" -p "$p" --dport 53 -j REDIRECT --to-ports "$port" 2>/dev/null; then
                    n6=$((n6 + 1))
                else
                    f6=1
                fi
            done
        done
        if [ "$f6" = 0 ] && [ "$n6" -gt 0 ]; then
            $IP6T -t filter -N "$C_IN" 2>/dev/null || f6=1
        fi
        if [ "$f6" = 0 ] && [ "$n6" -gt 0 ]; then
            for p in udp tcp; do
                $IP6T -t filter -A "$C_IN" -i "$iface" -p "$p" --dport "$port" -j ACCEPT 2>/dev/null || f6=1
            done
            $IP6T -t filter -I INPUT 1 -j "$C_IN" 2>/dev/null || f6=1
            [ "$f6" = 0 ] && { $IP6T -t nat -I PREROUTING 1 -j "$C_NAT" 2>/dev/null || f6=1; }
        fi
        if [ "$f6" = 0 ] && [ "$n6" -gt 0 ] && dns_scan "$IP6T" 6 live "$d6"; then
            v6=$n6
        else
            if ! teardown_family "$IP6T" 6; then
                teardown_all || dns_error rollback_unverified
                dns_error apply_failed
            fi
            v6=unsupported
        fi
    else
        v6=unsupported
    fi
fi
log "applied iface=$iface listen=$listen4:$port dst4=$(echo $d4 | tr ' ' ',') rules=$nr v6=$v6"
echo "DNSTK=on iface=$iface port=$port rules=$nr v6=$v6"
