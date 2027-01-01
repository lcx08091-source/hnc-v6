#!/system/bin/sh
# 由安全策略脚本加载。只读 filter 表，识别内核明确缺失的 IPv6 能力。
# 锁忙、无权限、读空或 ip6tables 程序异常都不能作为「本机不支持」的证据。
_HC_TIMEOUT=$(command -v timeout 2>/dev/null) || _HC_TIMEOUT=""
if [ "${DRY:-}" != 1 ] && [ -f "$HNC_DIR/bin/hnc_xt_timeout.sh" ] && [ ! -L "$HNC_DIR/bin/hnc_xt_timeout.sh" ] &&
    [ -r "$HNC_DIR/bin/hnc_xt_timeout.sh" ]; then
    . "$HNC_DIR/bin/hnc_xt_timeout.sh"
fi

# 三个独立策略入口都已加载本库。仅 rc=2 表示语法不兼容，不回退到裸 -w。
hncf_probe_wait() {
    [ "${DRY:-}" != 1 ] && [ -z "${HNC_TEST_MODE:-}" ] || return 0
    if [ -z "${HNC_IPT:-}" ] && command -v iptables >/dev/null 2>&1; then
        iptables -w 2 -t filter -L -n >/dev/null 2>&1 || [ "$?" != 2 ] || IPT=iptables
    fi
    if [ -z "${HNC_IP6T:-}" ] && command -v ip6tables >/dev/null 2>&1; then
        ip6tables -w 2 -t filter -L -n >/dev/null 2>&1 || [ "$?" != 2 ] || IP6T=ip6tables
    fi
}

# 兼容旧版环境以及只复制本库与策略入口的部署。
command -v hnc_fwd_query >/dev/null 2>&1 || _HNC_FWD_ORDER="HNC_SCALPEL HNC_ISOLATE HNC_CTRL HNC_WHITELIST HNC_QUIC HNC_QUIC_APPLIM HNC_ENCDNS HNC_CONNBLK_DNS HNC_CONNBLK"
command -v hnc_fwd_insert_pos >/dev/null 2>&1 || {
    hnc_fwd_insert_pos() {
        local cmd=$1 pos
        [ -n "$cmd" ] && [ -n "$2" ] || { echo 1; return 0; }
        pos=$($cmd -t filter -S FORWARD 2>/dev/null | awk -v target="$2" -v order="$_HNC_FWD_ORDER" '
            BEGIN {
                n=split(order,names," ")
                for (i=1;i<=n;i++) rank[names[i]]=i
            }
            $1=="-A" && $2=="FORWARD" {
                idx++
                for (i=3;i<NF;i++) if ($i=="-j" || $i=="-g") {
                    if ($(i+1) in rank && rank[$(i+1)]<rank[target]+0) pred=idx
                    break
                }
            }
            END {printf "%d\n",pred+1}
        ' 2>/dev/null)
        case "$pos" in ''|*[!0-9]*|0) pos=1 ;; esac
        printf '%s\n' "$pos"
    }
}

# 只串行化同一策略的重放和配置更新，避免占用 TC / 恢复主锁。
hncf_unlock() {
    local owner
    [ -d "$HNCF_LOCK" ] && [ ! -L "$HNCF_LOCK" ] &&
        [ -f "$HNCF_LOCK/owner" ] && [ ! -L "$HNCF_LOCK/owner" ] &&
        IFS= read -r owner < "$HNCF_LOCK/owner" && [ "$owner" = "$HNCF_OWNER" ] &&
        rm -f "$HNCF_LOCK/owner" && rmdir "$HNCF_LOCK" 2>/dev/null
}
hncf_lock() {
    local now
    case "$1" in webui_guard|whitelist_sync|quic_block_sync|connblock|encdns_sync) ;; *) return 1 ;; esac
    HNCF_LOCK="$HNC_DIR/run/$1.lock"
    now=$(date +%s) || return 1
    mkdir -p "$HNC_DIR/run" || return 1
    if ! mkdir "$HNCF_LOCK" 2>/dev/null; then
        [ -d "$HNCF_LOCK" ] && [ ! -L "$HNCF_LOCK" ] &&
            [ -r "$HNC_DIR/bin/tc_ownership.sh" ] && . "$HNC_DIR/bin/tc_ownership.sh" &&
            tc_regular_or_missing "$HNCF_LOCK/owner" &&
            tc_regular_or_missing "$HNCF_LOCK/pid" &&
            tc_regular_or_missing "$HNCF_LOCK/ts" &&
            tc_lock_reclaim "$HNCF_LOCK" "$now" legacy &&
            mkdir "$HNCF_LOCK" 2>/dev/null || return 12
    fi
    HNCF_OWNER="$$ $1 $now"
    # 正常路径不需要加载 TC 库。排他登记失败时不可清理其他代的目录。
    (set -C; printf '%s\n' "$HNCF_OWNER" > "$HNCF_LOCK/owner") || return 1
    trap 'hncf_unlock' EXIT
}

hncf_read() {
    local cmd=$1 family=$2 out rc=0
    cmd=${cmd% -w}
    if ! command -v "${cmd%% *}" >/dev/null 2>&1; then
        if [ "$family" = 6 ] && [ ! -d /proc/sys/net/ipv6 ]; then return 3; fi
        return 14
    fi
    if [ -n "$_HC_TIMEOUT" ]; then
        out=$("$_HC_TIMEOUT" 5 $cmd -t filter -S 2>&1) || rc=$?
    else
        out=$($cmd -t filter -S 2>&1) || rc=$?
    fi
    if [ "$rc" != 0 ]; then
        case "$family:$out" in
            6:*"Table does not exist"*|6:*"table does not exist"*|6:*"Address family not supported"*) return 8 ;;
        esac
        return 14
    fi
    printf '%s\n' "$out" | awk '
        $1=="-P" && $2=="FORWARD" && $3~/^(ACCEPT|DROP)$/ {policy++}
        ($1=="-A" && NF<2) || ($1=="-N" && NF!=2) {bad=1}
        ($1=="-A" || $1=="-N") && /HNC_/ {print}
        END {exit (bad || policy!=1)}' || return 14
}

# 写前先探测所有可用栈，写后再独立读取。退出码 8 只用于明确的单栈降级。
hncf_tables() {
    local rc=0
    HNCF_FAILED=4
    HNCF4=$(hncf_read "$IPT" 4) || return 14
    HNCF_FAILED=6
    HNCF6=$(hncf_read "$IP6T" 6) || rc=$?
    case "$rc" in
        0) v6=1; HNCF_PARTIAL=0 ;;
        3) v6=0; HNCF_PARTIAL=0 ;;
        8) v6=0; HNCF_PARTIAL=8 ;;
        *) return 14 ;;
    esac
    HNCF_FAILED=0
}
hncf_enabled() {
    local key=$1 f="$HNC_DIR/data/rules.json" value rc=0
    [ -f "$f" ] && [ ! -L "$f" ] || return 14
    value=$(sh "$HNC_DIR/bin/hnc_json" get-top "$f" "$key" 2>/dev/null) || rc=$?
    case "$rc:$value" in
        0:true|0:'"true"'|0:1) echo true ;;
        3:|0:false|0:'"false"'|0:0) echo false ;;
        *) return 14 ;;
    esac
}

# HNC_ISOLATE 与 HNC_QUIC 只有一条规则。相似名称、带条件的外部引用和
# 未知内容均不属于可清理的无条件入口。只在签名吻合时修复旧接口或重复挂链。
hncf_simple_plan() {
    printf '%s\n' "$1" | awk -v chain="$2" -v iface="$3" -v on="$4" '
        $1=="-N" && $2==chain {defined++}
        $1=="-A" && $NF==chain && $(NF-1)~/^-[jg]$/ {
            if($2!="FORWARD" || NF!=4 || $3!="-j")bad=1
            else {hooks++;if(preceded)misplaced=1}
        }
        $1=="-A" && $2=="FORWARD" && NF==4 && $3=="-j" {
            if(chain=="HNC_ISOLATE" && $4~/^HNC_(CTRL|WHITELIST|QUIC)$/)preceded=1
            if(chain=="HNC_QUIC" && $4~/^HNC_(ENCDNS|QUIC_APPLIM|CONNBLK|CONNBLK_DNS)$/)preceded=1
        }
        $1=="-A" && $2==chain {
            n++
            if($3!="-i" || $4!~/^[A-Za-z0-9_.-]+$/)bad=1
            if($4==iface)matchif++
            if(chain=="HNC_ISOLATE"){
                if(NF!=8 || $5!="-o" || $6!=$4 || $7!="-j" || $8!="DROP")bad=1
            }else{
                rule=""
                for(i=5;i<=NF;i++){
                    if($i=="-m" && $(i+1)=="udp"){i++;continue}
                    rule=rule " " $i
                }
                if(rule!~/^ -p udp --dport 443 -j (DROP|REJECT( --reject-with icmp6?-port-unreachable)?)$/)bad=1
            }
        }
        END{
            if(bad || hooks>128 || defined>1 || ((hooks||n)&&!defined))exit 1
            if(on==1 ? (n==1 && matchif==1 && hooks==1 && !misplaced) : (!defined && !hooks))print "ok"
            else print defined+0,hooks+0
        }'
}

hncf_simple_apply() {
    local cmd=$1 family=$2 chain=$3 iface=$4 on=$5 plan=$6 pos reject rows
    [ "$plan" != ok ] || return 0
    set -- $plan
    while [ "$2" -gt 0 ]; do
        $cmd -t filter -D FORWARD -j "$chain" 2>/dev/null || return 14
        set -- "$1" "$(($2-1))"
    done
    if [ "$1" = 1 ]; then
        $cmd -t filter -F "$chain" 2>/dev/null || return 14
    fi
    if [ "$on" = 1 ]; then
        [ "$1" = 1 ] || $cmd -t filter -N "$chain" 2>/dev/null || return 14
        case "$chain" in
            HNC_ISOLATE) $cmd -t filter -A "$chain" -i "$iface" -o "$iface" -j DROP 2>/dev/null || return 14 ;;
            HNC_QUIC)
                reject=icmp-port-unreachable
                [ "$family" != 6 ] || reject=icmp6-port-unreachable
                $cmd -t filter -A "$chain" -i "$iface" -p udp --dport 443 -j REJECT --reject-with "$reject" 2>/dev/null ||
                    $cmd -t filter -A "$chain" -i "$iface" -p udp --dport 443 -j DROP 2>/dev/null || return 14 ;;
        esac
        pos=$(hnc_fwd_insert_pos "$cmd" "$chain") || return 14
        $cmd -t filter -I FORWARD "$pos" -j "$chain" 2>/dev/null || return 14
    else
        $cmd -t filter -X "$chain" 2>/dev/null || return 14
    fi
    rows=$(hncf_read "$cmd" "$family") &&
        [ "$(hncf_simple_plan "$rows" "$chain" "$iface" "$on")" = ok ] || return 14
}

hncf_simple() {
    local chain=$1 iface=$2 on=$3 a b rc=0
    case "$chain" in HNC_ISOLATE|HNC_QUIC) ;; *) return 64 ;; esac
    case "$on" in
        1|on|true) on=1; case "$iface" in ''|[-.]*|lo|ifb0|*[!A-Za-z0-9_.-]*|????????????????*) return 64 ;; esac ;;
        0|off|false) on=0; iface="" ;;
        *) return 64 ;;
    esac
    hncf_tables || return 14
    a=$(hncf_simple_plan "$HNCF4" "$chain" "$iface" "$on") || return 13
    if [ "$v6" = 1 ]; then b=$(hncf_simple_plan "$HNCF6" "$chain" "$iface" "$on") || return 13; fi
    hncf_simple_apply "$IPT" 4 "$chain" "$iface" "$on" "$a" || rc=$?
    if [ "$v6" = 1 ]; then hncf_simple_apply "$IP6T" 6 "$chain" "$iface" "$on" "$b" || rc=$?; fi
    if [ "$rc" = 0 ] && [ "$on" = 1 ]; then return "$HNCF_PARTIAL"; fi
    return "$rc"
}


# 加密 DNS 和按设备域名封锁。生成一份只含本策略的 filter 规则计划，
# iptables-restore、逐条兼容执行和最后的读回共同使用它。
hncf_dns_done() {
    rm -f "$HNCF_TMP/4" "$HNCF_TMP/6" "$HNCF_TMP/drop" "$HNCF_TMP/meta" \
        "$HNCF_TMP/caps" "$HNCF_TMP/flat" "$HNCF_TMP/dns" "$HNCF_TMP/config"
    rmdir "$HNCF_TMP" 2>/dev/null
    [ "$DRY" = 1 ] || hncf_unlock
}
hncf_dns_start() {
    local name=$1
    HNCF_PARTIAL=0
    if [ "$DRY" != 1 ]; then
        hncf_lock "$name" || return 12
        hncf_tables || return 14
    else
        v6=1
        HNCF4=""; HNCF6=""
        mkdir -p "$HNC_DIR/run" || return 14
    fi
    HNCF_TMP=$(mktemp -d "$HNC_DIR/run/.$name.XXXXXX") || return 14
    trap 'hncf_dns_done' EXIT
    trap 'exit 143' TERM
    trap 'exit 130' INT
    : > "$HNCF_TMP/4" && : > "$HNCF_TMP/6" || return 14
    HNCF_FAST=0
    if [ "$DRY" != 1 ] && [ -z "${HNC_TEST_MODE:-}${HNC_IPT:-}${HNC_IP6T:-}" ] &&
        command -v iptables-restore >/dev/null && { [ "$v6" != 1 ] || command -v ip6tables-restore >/dev/null; }; then
        HNCF_FAST=1
    fi
}
hncf_dns_snapshot() {
    local src=$1 dst=$2
    if [ ! -e "$src" ] && [ ! -L "$src" ]; then : > "$dst"; return $?; fi
    [ -f "$src" ] && [ ! -L "$src" ] && head -c 1048577 "$src" > "$dst" &&
        [ "$(wc -c < "$dst")" -le 1048576 ]
}
hncf_dns_cmd() {
    if [ -n "$_HC_TIMEOUT" ]; then "$_HC_TIMEOUT" 6 "$@"; else "$@"; fi
}
hncf_probe_string() {
    local cmd=$1 family=$2 chain="$3$$" out err=0 rc=0
    hncf_dns_cmd $cmd -t filter -N "$chain" 2>/dev/null || return 14
    out=$(hncf_dns_cmd $cmd -t filter -A "$chain" -m string --algo bm --icase --hex-string '|03|com|00|' -j RETURN 2>&1) || err=$?
    if [ "$err" = 0 ]; then
        # 不能把吞掉 -A 的零退出码缓存为支持。
        out=$(hncf_read "$cmd" "$family") && printf '%s\n' "$out" |
            grep -q -- "^-A $chain -m string .* -j RETURN$" || rc=14
    else
        case "$out" in
            *"Couldn't load match"*|*"Couldn't load target"*|*"No chain/target/match by that name"*|*"Operation not supported"*|*"Kernel doesn't support --icase"*|*"unknown option \"--icase\""*) rc=8 ;;
            *) rc=14 ;;
        esac
    fi
    hncf_dns_cmd $cmd -t filter -F "$chain" 2>/dev/null || rc=14
    hncf_dns_cmd $cmd -t filter -X "$chain" 2>/dev/null || rc=14
    out=$(hncf_read "$cmd" "$family") || return 14
    if printf '%s\n' "$out" | grep -q -- "^-N $chain$"; then return 14; fi
    return "$rc"
}

# 负缓存必须来自明确的不支持回执，且在本次开机后产生。锁忙或拒绝不得写成 false。
hncf_dns_caps() {
    local key=$1 prefix=$2 reprobe=$3 now up cached="" r a b
    HNCF_S4=0; HNCF_S6=0
    if [ "$DRY" = 1 ]; then HNCF_S4=1; HNCF_S6=1; return 0; fi
    now=$(date +%s) || return 14
    up=$(cut -d. -f1 /proc/uptime 2>/dev/null) || up=0
    if [ "$reprobe" != 1 ] && [ -f "$CAPS" ] && [ ! -L "$CAPS" ]; then
        cached=$(head -c 1024 "$CAPS" | awk -F '[":,{}]+' -v key="$key" -v now="$now" -v up="$up" '
            NR==1 && $2==key && $3~/^(true|false)$/ && $4==(key "_v6") && $5~/^(true|false)$/ &&
            $6=="checked" && $7~/^[0-9]+$/ && $7>=now-up && $7<=now+5 && ($3=="true" || $8=="verified"){
                print ($3=="true"?1:0),($5=="true"?1:0)
            }')
    fi
    if [ -n "$cached" ]; then
        set -- $cached
        HNCF_S4=$1; [ "$v6" != 1 ] || HNCF_S6=$2
    else
        r=0; hncf_probe_string "$IPT" 4 "$prefix" || r=$?
        case "$r" in 0) HNCF_S4=1 ;; 8) ;; *) return 14 ;; esac
        if [ "$v6" = 1 ]; then
            r=0; hncf_probe_string "$IP6T" 6 "$prefix" || r=$?
            case "$r" in 0) HNCF_S6=1 ;; 8) ;; *) return 14 ;; esac
        fi
        a=false; b=false
        [ "$HNCF_S4" != 1 ] || a=true
        [ "$HNCF_S6" != 1 ] || b=true
        printf '{"%s":%s,"%s_v6":%s,"checked":%s,"verified":true}\n' "$key" "$a" "$key" "$b" "$now" > "$HNCF_TMP/caps" &&
            [ ! -d "$CAPS" ] && mv -f "$HNCF_TMP/caps" "$CAPS" || return 14
    fi
    if [ "$HNCF_S4" != 1 ] || { [ "$v6" = 1 ] && [ "$HNCF_S6" != 1 ]; }; then HNCF_PARTIAL=8; fi
}

# iptables -S 会移动 -p/-m 参数，扩展 MAC 和目标前缀，并把十进制标签的
# DNS/SNI 匹配内容打印为纯十六进制。按顺序比较每条规则的实际语义。
hncf_dns_diff() {
    printf '%s\n' "$3" | LC_ALL=C awk -v kind="$1" -v phase="${4:-full}" -v fwd="$_HNC_FWD_ORDER" '
    BEGIN {
        if(kind=="encdns") names="HNC_ENCDNS HNC_ENCDNS_STRICT HNC_ENCDNS_DOT"
        else if(kind=="connblock") names="HNC_CONNBLK_DNS HNC_CONNBLK"
        else bad=1
        n=split(names,order," ");for(i=1;i<=n;i++)own[order[i]]=1
        ranks=split(fwd,namesByRank," ")
        for(i=1;i<=ranks;i++)rank[namesByRank[i]]=i
        for(i=32;i<127;i++)code[sprintf("%c",i)]=sprintf("%02x",i)
    }
    function pattern(raw, i,c,hex,out) {
        gsub(/"/,"",raw)
        if(raw!~/^[|][a-zA-Z0-9.|-]+$/){bad=1;return ""}
        for(i=1;i<=length(raw);i++){
            c=substr(raw,i,1)
            if(c=="|"){hex=!hex;continue}
            if(hex && c!~/[a-fA-F0-9]/) bad=1
            out=out (hex?tolower(c):code[c])
        }
        if(hex || !length(out) || length(out)%2)bad=1
        return out
    }
    function signature(c, i,k,sel,ip,proto,port,pat,algo,icase,jump,mac,iface,ext) {
        for(i=3;i<=NF;i++){
            k=$i
            if(k=="-m"){
                i++
                if($i=="mac")mac++
                else if($i=="string")ext++
                else if($i!~/^(tcp|udp)$/ || $i!=proto) bad=1
            } else if(k=="-i" && !sel){
                i++;if($i!~/^[A-Za-z0-9_.][A-Za-z0-9_.-]*$/)bad=1
                sel="i:" $i; iface=1
            } else if(k=="--mac-source" && !sel){
                i++;if(length($i)!=17 || $i~/[^a-fA-F0-9:]/)bad=1
                sel="m:" tolower($i)
            } else if(k=="-d" && !ip){
                i++;ip=tolower($i)
                if(ip!~/^[0-9a-f:.]+(\/[0-9]+)?$/)bad=1
                if(index(ip,":")) sub(/\/128$/,"",ip); else sub(/\/32$/,"",ip)
            } else if(k=="-p" && proto==""){i++;proto=$i}
            else if(k=="--dport" && !port){i++;port=$i}
            else if(k=="--hex-string" && !pat){i++;pat=pattern($i)}
            else if(k=="--algo" && !algo){i++;algo=$i}
            else if(k=="--icase")icase++
            else if((k=="--to" && $(i+1)=="65535") || (k=="--from" && $(i+1)=="0"))i++
            else if(k=="-j" && !jump){i++;jump=$i}
            else if(k=="--reject-with" && jump=="REJECT" && $(i+1)~/^(icmp6?-port-unreachable|tcp-reset)$/)i++
            else bad=1
        }
        if((sel && !iface && mac!=1) || (mac && (!sel || iface)))bad=1
        if(ext || icase || algo || pat){
            if(ext!=1 || icase!=1 || algo!="bm" || pat=="")bad=1
        }
        if(proto || port){
            if(proto!~/^(tcp|udp)$/ || port!~/^(53|443|853)$/) bad=1
        }
        if(jump=="REJECT") jump="DROP"
        if(c=="HNC_CONNBLK"){
            if(!sel || !ip || proto || pat || jump!="DROP")bad=1
        }else if(c=="HNC_CONNBLK_DNS"){
            # 允许有设备选择器、DNS 问题匹配器的例外返回到调用链。
            if(!sel || ip || (jump!="DROP" && !(mac && pat && jump=="RETURN")) || (pat?port!=53:port!=853))bad=1
        }else if(c=="HNC_ENCDNS"){
            if(!sel || ip || pat || (jump=="RETURN"?(!mac||port):(jump=="HNC_ENCDNS_DOT"?port!=853:(jump!="HNC_ENCDNS_STRICT"||!port))))bad=1
        }else if(c=="HNC_ENCDNS_DOT"){
            if(sel || ip || pat || port!=853 || jump!="DROP")bad=1
        }else if(c=="HNC_ENCDNS_STRICT"){
            if(sel)bad=1
            if(jump=="HNC_ENCDNS_DOT"){if(ip||pat||port)bad=1}
            else if(jump!="DROP" || (ip?(pat||port!=443):(!pat || (port!=53 && port!=443))))bad=1
        }
        return sel " " ip " " proto " " port " " pat " " jump
    }
    FILENAME==ARGV[1] {
        if($1~/^:/){c=substr($1,2);if(!(c in own)||want[c]++)bad=1}
        else if($1=="-A"){
            c=$2
            if(!want[c])bad=1
            desired[c,++dc[c]]=signature(c)
        }
        else if($0!="*filter" && $0!="COMMIT") bad=1
        next
    }
    $1=="-A" && $2=="FORWARD" && ($NF in rank) && $(NF-1)~/^-[jg]$/ {
        if(!first[$NF]) first[$NF]=FNR
        last[$NF]=FNR
    }
    $1=="-N" && ($2 in own) {if(found[$2]++)bad=1;next}
    $1=="-A" && ($2 in own) {
        c=$2
        if(signature(c)!=desired[c,++ac[c]] && (phase!="body" || want[c]))diff=1
        next
    }
    $1=="-A" && ($NF in own) && $(NF-1)~/^-[jg]$/ {
        c=$NF
        if(NF!=4 || $3!="-j")bad=1
        else if($2=="FORWARD" && c!~/^HNC_ENCDNS_/)forward[c]++
        else if($2=="INPUT" && (c=="HNC_CONNBLK_DNS" || c=="HNC_ENCDNS"))input[c]++
        else bad=1
    }
    END{
        for(i=1;i<=n;i++){
            c=order[i];w=want[c]+0
            fw=w && c!~/^HNC_ENCDNS_/; inpt=fw && c!="HNC_CONNBLK"
            if(input[c]>32 || forward[c]>32 || ((ac[c] || input[c] || forward[c]) && !found[c]))bad=1
            if(phase=="body"){
                if(w && (found[c]!=1 || dc[c]+0!=ac[c]+0))diff=1
                continue
            }
            if(forward[c])for(j in rank){
                if(rank[j]<rank[c] && last[j]>first[c])fix[c]=1
                if(rank[j]>rank[c] && first[j] && first[j]<last[c])fix[c]=1
            }
            if(fix[c] || found[c]+0!=w || dc[c]+0!=ac[c]+0 || fw!=forward[c]+0 || inpt!=input[c]+0)diff=1
        }
        if(bad)exit 13
        if(!diff){print "same"; exit}
        for(i=1;i<=n;i++){
            c=order[i]
            print c, found[c]+0, input[c]+0, forward[c]+0, want[c]+0, fix[c]+0
        }
    }' "$2" -
}

hncf_restore_try() {
    local bin=$1 plan=$2 rc=0
    hncf_dns_cmd "$bin" -w 2 --noflush < "$plan" 2>/dev/null || rc=$?
    # 部分 Android 版本不接受带等待时长的 -w。不要重试无限等待的写法。
    if [ "$rc" = 2 ]; then hncf_dns_cmd "$bin" --noflush < "$plan" 2>/dev/null; return $?; fi
    return "$rc"
}
hncf_dns_batch() {
    local bin=$1 plan=$2 rc=0
    hncf_restore_try "$bin" "$plan" || rc=$?
    # 仅 xtables 自身的兼容错误允许改用 DROP。回执不明时整批可能已经提交。
    case "$rc" in 0) return 0 ;; 1|2|3) ;; *) return 14 ;; esac
    grep -q " -j REJECT" "$plan" || return 14
    sed 's/ -j REJECT.*$/ -j DROP/' "$plan" > "$HNCF_TMP/drop" || return 14
    hncf_restore_try "$bin" "$HNCF_TMP/drop" || return 14
}

hncf_dns_put() {
    if [ "$DRY" = 1 ]; then echo "DRY: $*"; return 0; fi
    hncf_dns_cmd "$@" 2>/dev/null
}
# 命令只取自当前进程生成并通过签名校验的受限文本。禁用 glob，绝不 eval。
hncf_dns_slow() (
    set -f
    cmd=$1;plan=$2
    while IFS= read -r line; do
        case "$line" in
            :*) chain=${line%% *}; hncf_dns_put $cmd -t filter -N "${chain#:}" || exit 14 ;;
            "-A "*)
                hncf_dns_put $cmd -t filter $line || {
                    case "$?" in 1|2|3) ;; *) exit 14 ;; esac
                    case "$line" in
                        *" -j REJECT"*) line=${line% -j REJECT*}; hncf_dns_put $cmd -t filter $line -j DROP || exit 14 ;;
                        *) exit 14 ;;
                    esac
                } ;;
        esac
    done < "$plan"
)
hncf_dns_apply() {
    local kind=$1 cmd=$2 family=$3 ops=$4 plan="$HNCF_TMP/$3" bin=iptables-restore \
        c name exists i f want pos rows fix
    [ "$ops" != same ] || return 0
    [ "$family" != 6 ] || bin=ip6tables-restore
    # -n/--noflush 只替换计划里用 : 声明的自有链，不清其他程序的规则。
    if [ "$HNCF_FAST" = 1 ] && [ -s "$plan" ]; then
        hncf_dns_batch "$bin" "$plan" && rows=$(hncf_read "$cmd" "$family") &&
            [ "$(hncf_dns_diff "$kind" "$plan" "$rows" body)" = same ] || return 14
    fi
    while read -r c exists i f want fix; do
        [ "$exists" = 1 ] || continue
        if [ "$HNCF_FAST" = 1 ] && [ "$want" = 1 ] && [ "$i" -le 1 ] && [ "$f" -le 1 ] && [ "$fix" = 0 ]; then continue; fi
        while [ "$i" -gt 0 ]; do
            hncf_dns_put $cmd -t filter -D INPUT -j "$c" || return 14
            i=$((i-1))
        done
        while [ "$f" -gt 0 ]; do
            hncf_dns_put $cmd -t filter -D FORWARD -j "$c" || return 14
            f=$((f-1))
        done
        if [ "$HNCF_FAST" != 1 ] || [ "$want" = 0 ]; then
            hncf_dns_put $cmd -t filter -F "$c" && hncf_dns_put $cmd -t filter -X "$c" || return 14
        fi
    done <<EOF
$ops
EOF
    if [ "$HNCF_FAST" != 1 ] && [ -s "$plan" ]; then hncf_dns_slow "$cmd" "$plan" || return 14; fi
    # 主链先挂，域名链后插入它之前，与统一 FORWARD 顺序约定对齐。
    for c in HNC_CONNBLK HNC_CONNBLK_DNS HNC_ENCDNS; do
        while read -r name exists i f want fix; do
            [ "$name" = "$c" ] && [ "$want" = 1 ] || continue
            if [ "$HNCF_FAST" != 1 ] || [ "$i" -gt 1 ] || [ "$f" -gt 1 ] || [ "$fix" = 1 ]; then i=0; f=0; fi
            if [ "$i" = 0 ] && [ "$c" != HNC_CONNBLK ]; then
                hncf_dns_put $cmd -t filter -I INPUT 1 -j "$c" || return 14
            fi
            if [ "$f" = 0 ]; then
                pos=1
                if [ "$DRY" != 1 ]; then pos=$(hnc_fwd_insert_pos "$cmd" "$c") || return 14; fi
                hncf_dns_put $cmd -t filter -I FORWARD "$pos" -j "$c" || return 14
            fi
        done <<EOF
$ops
EOF
    done
    [ "$DRY" = 1 ] || { rows=$(hncf_read "$cmd" "$family") &&
        [ "$(hncf_dns_diff "$kind" "$plan" "$rows")" = same ]; } || return 14
}
hncf_dns_sync() {
    local kind=$1 ops4 ops6 rc=0
    ops4=$(hncf_dns_diff "$kind" "$HNCF_TMP/4" "$HNCF4") || return 13
    if [ "$v6" = 1 ]; then ops6=$(hncf_dns_diff "$kind" "$HNCF_TMP/6" "$HNCF6") || return 13; fi
    hncf_dns_apply "$kind" "$IPT" 4 "$ops4" || rc=$?
    if [ "$v6" = 1 ]; then hncf_dns_apply "$kind" "$IP6T" 6 "$ops6" || rc=$?; fi
    return "$rc"
}
