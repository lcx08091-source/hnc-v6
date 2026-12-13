#!/system/bin/sh
# 由安全策略脚本加载。只读 filter 表，识别内核明确缺失的 IPv6 能力。
# 锁忙、无权限、读空或 ip6tables 程序异常都不能作为「本机不支持」的证据。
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
    case "$1" in webui_guard|whitelist_sync|quic_block_sync|connblock_sync|encdns_sync) ;; *) return 1 ;; esac
    HNCF_LOCK="$HNC_DIR/run/$1.lock"
    now=$(date +%s) || return 1
    mkdir -p "$HNC_DIR/run" || return 1
    if ! mkdir "$HNCF_LOCK" 2>/dev/null; then
        [ -d "$HNCF_LOCK" ] && [ ! -L "$HNCF_LOCK" ] &&
            [ -r "$HNC_DIR/bin/tc_ownership.sh" ] && . "$HNC_DIR/bin/tc_ownership.sh" &&
            tc_regular_or_missing "$HNCF_LOCK/owner" &&
            tc_lock_reclaim "$HNCF_LOCK" "$now" &&
            mkdir "$HNCF_LOCK" 2>/dev/null || return 12
    fi
    HNCF_OWNER="$$ $1 $now"
    if ! (set -C; printf '%s\n' "$HNCF_OWNER" > "$HNCF_LOCK/owner"); then
        rmdir "$HNCF_LOCK" 2>/dev/null
        return 1
    fi
    trap 'hncf_unlock' EXIT
}

hncf_read() {
    local cmd=$1 family=$2 out rc=0
    cmd=${cmd% -w}
    if ! command -v "${cmd%% *}" >/dev/null 2>&1; then
        if [ "$family" = 6 ] && [ ! -d /proc/sys/net/ipv6 ]; then return 3; fi
        return 14
    fi
    if command -v timeout >/dev/null 2>&1; then
        out=$(timeout 5 $cmd -t filter -S 2>&1) || rc=$?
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

