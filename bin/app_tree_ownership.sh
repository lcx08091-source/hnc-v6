#!/system/bin/sh
# 依赖 ./bin/tc_ownership.sh。调用方修改队列或规则前须持有 tc_action.lock。

# 先按显式配置选择 restore。自定义 iptables 不自动配对，测试环境仅查同目录。
tc_app_restore_bin() {
    local base_cmd=$1 restore_name=$2 env_override=$3 custom_ipt=$4 _bin _dir
    if [ -n "$env_override" ]; then
        # 部分 sh 对存在但不可执行的绝对路径也会返回 command -v 成功。
        _bin=${env_override%% *}
        case "$_bin" in
            */*) [ -f "$_bin" ] && [ -x "$_bin" ] || return 1 ;;
            *) command -v "$_bin" >/dev/null 2>&1 || return 1 ;;
        esac
        printf '%s' "$env_override"
        return 0
    fi
    [ -n "$custom_ipt" ] && return 1
    _bin=$(command -v "${base_cmd%% *}" 2>/dev/null) || return 1
    case "$_bin" in
        */*)
            _dir=${_bin%/*}
            if [ -f "$_dir/$restore_name" ] && [ -x "$_dir/$restore_name" ]; then
                printf '%s' "$_dir/$restore_name"
                return 0
            fi
            ;;
    esac
    [ -n "$HNC_TEST_MODE" ] && return 1
    command -v "$restore_name" 2>/dev/null || return 1
}

tc_app_xt_timeout() {
    _HC_TIMEOUT=$(command -v timeout 2>/dev/null) || _HC_TIMEOUT=""
    if [ -f "$HNC_DIR/bin/hnc_xt_timeout.sh" ] && [ ! -L "$HNC_DIR/bin/hnc_xt_timeout.sh" ]; then
        . "$HNC_DIR/bin/hnc_xt_timeout.sh" || return 1
    fi
}

# 仅参数错误允许换写法。每次提交前重新核验原锁及热点代次。
# 旧版裸 -w 仅在有外部限时时使用。回执不明返回 14，不能再改写或逐条补发。
tc_app_restore() {
    local rbin=$1 batch=$2 ready=$3 waitargs rc
    local _HC_TIMEOUT="" _HC_TOYBOX_TIMEOUT=""
    [ -n "$rbin" ] && [ -s "$batch" ] || return 1
    for waitargs in '-w 2' '-w' ''; do
        set -- $rbin $waitargs --noflush
        if [ "$waitargs" = -w ]; then
            tc_app_xt_timeout || return 14
            [ -n "$_HC_TIMEOUT" ] || continue
            set -- "$_HC_TIMEOUT" -k 1 2 "$@"
        fi
        "$ready" || return 1
        "$@" < "$batch" 2>/dev/null && return 0
        rc=$?
        # 超时、包装命令异常退出或被信号终止都可能发生在提交之后。
        if [ "$rc" -ge 124 ]; then
            log_error "restore unverified rc=$rc"
            return 14
        fi
        [ "$rc" = 2 ] || return "$rc"
    done
    return 2
}

# 同一次开机内，已发往 IPv6 的应用规则可能仍在。此标记只要求复核，
# 不提供链、设备或队列的写权限。原生和脚本两条路径均持有 tc_action.lock。
tc_app_ipv6_record_safe() {
    local path=$1 value
    case "$path" in "$HNC_DIR/run/app_limits.ip6"|"$HNC_DIR/run/app_qos.ip6") ;; *) return 1 ;; esac
    tc_regular_or_missing "$path" || return 1
    [ -e "$path" ] || return 0
    [ "$(stat -c '%a:%h:%s' "$path" 2>/dev/null)" = 600:1:2 ] &&
        IFS= read -r value < "$path" && [ "$value" = 1 ]
}

tc_app_ipv6_note() {
    tc_lock_verify && tc_app_ipv6_record_safe "$1" || return 1
    [ -e "$1" ] || { tc_save_marker "$1" 1 && tc_app_ipv6_record_safe "$1" && [ -f "$1" ]; }
}

# 仅在该模块涉及的所有表都已读回为空后调用。
tc_app_ipv6_clear() {
    tc_lock_verify && tc_app_ipv6_record_safe "$1" || return 1
    [ ! -e "$1" ] || { [ "$IPV6_OK" = 1 ] && rm -f "$1"; }
}

# 0 可用；8 明确无此能力且没有旧规则凭据；其他状态一律保留现场。
# 旧内核可能只缺一张表。限速需要 mangle 和 filter，三档调度只用 mangle。
tc_app_ipv6_probe() {
    local cmd=$1 dir=$2 marker=$3 need=$4 tabs table rc err
    local _HC_TIMEOUT="" _HC_TOYBOX_TIMEOUT=""
    tc_lock_verify && tc_app_ipv6_record_safe "$marker" || return 1
    case "$need" in
        limits) tabs="mangle filter" ;;
        mangle) tabs=mangle ;;
        *) return 1 ;;
    esac
    if ! command -v "${cmd%% *}" >/dev/null 2>&1; then
        [ ! -e "$marker" ] || return 1
        return 8
    fi
    tc_app_xt_timeout || return 1
    for table in $tabs; do
        rc=0
        (
            ulimit -f 2048 2>/dev/null || exit 1
            if [ -n "$_HC_TIMEOUT" ]; then
                "$_HC_TIMEOUT" -k 1 3 $cmd -t "$table" -L FORWARD -n
            else
                $cmd -t "$table" -L FORWARD -n
            fi
        ) > "$dir/ip6.out" 2> "$dir/ip6.err" || rc=$?
        [ "$rc" != 0 ] || continue
        # 锁忙、权限错误、部分输出或工具中途消失均不能证明只需 IPv4。
        [ ! -e "$marker" ] && [ ! -s "$dir/ip6.out" ] || return 1
        err=$(head -c 512 "$dir/ip6.err") || return 1
        case "$err" in
            *"Permission denied"*|*"Operation not permitted"*|*"xtables lock"*|*"timed out"*) return 1 ;;
        esac
        case "$rc:$err" in
            [13]:*"Table does not exist"*|[13]:*"table does not exist"*|[13]:*"Address family not supported"*) return 8 ;;
        esac
        return 1
    done
    return 0
}

# 旧内核的 u32 哈希表由同一个 qdisc 下的同优先级分类器共用。
# 默认类与三档各自预留一对优先级，允许先挂替代路径再拆旧规则。
tc_app_default_add() {
    local dev=$1 cid=$2 child=$3 proto=$4 mid=$2 pref
    [ "$mid" != 100 ] || mid=1
    case "$child" in
        9e*) pref=$((1000+mid*4)) ;;
        a*) pref=$((1002+mid*4)) ;;
        9f*) pref=$((2000+mid*2)) ;;
        *) return 1 ;;
    esac
    [ "$proto" != ipv6 ] || pref=$((pref+1))
    tc filter add dev "$dev" parent "1:$cid" protocol "$proto" prio "$pref" matchall flowid "1:$child" 2>/dev/null ||
        tc filter add dev "$dev" parent "1:$cid" protocol "$proto" prio "$pref" u32 match u32 0 0 flowid "1:$child" 2>/dev/null
}

tc_app_default_bind() {
    tc_app_default_add "$1" "$2" "$3" all && return 0
    tc_app_default_add "$1" "$2" "$3" ip || return 1
    [ "${IPV6_OK:-1}" = 0 ] || tc_app_default_add "$1" "$2" "$3" ipv6
}

# HTB 不能删除仍被分类器引用的最后一个子类。首次分叉和最终合并时，
# 临时用同速的 1:9fXX 接住默认流量。正常重放保留 9eXX，完全不走这条路径。
# 凭据只对当前接口代次有效，必须同时核实父类、临时叶子与完整分类器签名。
tc_app_guard_ready() {
    printf '%s\n' "$1" | awk -v type="$2" -v v6="${IPV6_OK:-1}" '
        $1==type && ($5=="matchall" || $5=="u32") {
            if($4=="all" || $4=="ip")four=1
            if($4=="all" || $4=="ipv6")six=1
        }
        END{exit !(four && (!v6 || six))}'
}

tc_app_guard_end() {
    local dev=$1 cid=$2 idx=$3 file="$HNC_DIR/run/tc_app_hold_$1.$3.$2" snap type child pref proto kind handle line
    [ -e "$file" ] || return 0
    tc_lock_verify && [ "$idx" = "$(tc_ifindex "$dev")" ] || return 1
    snap=$(tc_app_tree_snapshot "$dev" "$cid") || return 1
    if printf '%s\n' "$snap" | grep -q '^C '; then
        tc_app_guard_ready "$snap" F || return 1
    fi
    while read -r type child pref proto kind handle; do
        [ "$type" = G ] || continue
        [ "$idx" = "$(tc_ifindex "$dev")" ] &&
            tc filter del dev "$dev" parent "1:$cid" protocol "$proto" pref "$pref" handle "$handle" "$kind" 2>/dev/null || return 1
    done <<APP_GUARD
$snap
APP_GUARD
    snap=$(tc_app_tree_snapshot "$dev" "$cid") || return 1
    if printf '%s\n' "$snap" | grep -q '^G '; then return 1; fi
    child=$(printf '%s\n' "$snap" | awk '$1=="H"{print $2}')
    if [ -n "$child" ]; then
        tc_lock_verify && [ "$idx" = "$(tc_ifindex "$dev")" ] &&
            tc class del dev "$dev" parent 1:1 classid "1:$child" 2>/dev/null &&
            line=$(tc_class_line "$dev" "$child") && [ -z "$line" ] || return 1
    fi
    [ "$idx" = "$(tc_ifindex "$dev")" ] && rm -f "$file"
}

# 进程在交接完成和删除临时叶子之间退出时，旧状态中未必还有应用子类。
# 仅回收有本代凭据且已经具备默认路径的临时叶子。
tc_app_recover_guards() {
    local dev=$1 idx=$2 mode=$3 file cid snap
    for file in "$HNC_DIR/run/tc_app_hold_$dev.$idx."*; do
        [ -e "$file" ] || [ -L "$file" ] || continue
        cid=${file##*.}
        case "$cid" in [2-9]|[1-9][0-9]|100) ;; *) return 1 ;; esac
        snap=$(tc_app_tree_snapshot "$dev" "$cid") || return 1
        if [ "$mode" != check ] && { ! printf '%s\n' "$snap" | grep -q '^C ' || tc_app_guard_ready "$snap" F; }; then
            tc_app_guard_end "$dev" "$cid" "$idx" || return 1
        fi
    done
}

tc_app_guard_begin() {
    local dev=$1 cid=$2 idx=$3 file="$HNC_DIR/run/tc_app_hold_$1.$3.$2" mid=$2 child line terms snap sizes
    [ "$mid" != 100 ] || mid=1
    child=$(printf '9f%02x' "$mid") || return 1
    tc_regular_or_missing "$file" && tc_lock_verify && [ "$idx" = "$(tc_ifindex "$dev")" ] || return 1
    if [ -e "$file" ]; then
        snap=$(tc_app_tree_snapshot "$dev" "$cid") || return 1
        if tc_app_guard_ready "$snap" G; then return 0; fi
        tc_app_guard_end "$dev" "$cid" "$idx" || return 1
    fi
    line=$(tc_class_line "$dev" "$child") && [ -z "$line" ] || return 1
    line=$(tc_class_line "$dev" "$cid") || return 1
    terms=$(printf '%s\n' "$line" | awk "$TC_RATE_AWK$TC_APP_BUDGET_AWK"'
        {ab_read(); if(ab_b(ar)<=0 || ab_b(ar)>ab_b(ac))exit 1; print ar,ac}') || return 1
    set -- $terms
    [ "$#" = 2 ] && sizes=$(tc_app_term_size "$1" "$2") || return 1
    set -- $terms $sizes
    [ "$idx" = "$(tc_ifindex "$dev")" ] && tc_lock_verify &&
        tc class add dev "$dev" parent 1:1 classid "1:$child" htb rate "$1" ceil "$2" prio 7 \
            burst "$3" cburst "$4" quantum "$5" 2>/dev/null || return 1
    if ! tc_save_marker "$file" "$child $terms"; then
        [ "$idx" = "$(tc_ifindex "$dev")" ] && tc class del dev "$dev" parent 1:1 classid "1:$child" 2>/dev/null
        return 1
    fi
    if [ "$idx" = "$(tc_ifindex "$dev")" ] && tc_app_default_bind "$dev" "$cid" "$child" &&
        snap=$(tc_app_tree_snapshot "$dev" "$cid") && tc_app_guard_ready "$snap" G; then return 0; fi
    tc_app_guard_end "$dev" "$cid" "$idx" || return 1
    return 1
}

tc_app_drop_default() {
    local dev=$1 cid=$2 child=$3 idx=$4 snap other rc=0
    snap=$(tc_app_tree_snapshot "$dev" "$cid") || return 1
    if printf '%s\n' "$snap" | grep -Fxq "C $child"; then
        other=$(printf '%s\n' "$snap" | awk -v c="$child" '$2!=c')
        tc_app_guard_ready "$other" F || tc_app_guard_begin "$dev" "$cid" "$idx" || return 1
        tc_remove_inner_child "$dev" "$cid" "$child" || rc=$?
    fi
    tc_app_guard_end "$dev" "$cid" "$idx" && [ "$rc" = 0 ]
}

# 参数 cid、child 都不带 1:。设备 1 使用 cid=100，其余与 mark_id 一致。
# 输出 C <child> 和 F <child> <pref> <protocol> <kind> <handle>。
# 分类器全称含掩码、父类、目标类、协议和优先级，仅保留 HNC 应用子树的确证。
tc_app_tree_snapshot() {
    local dev=$1 cid=$2 allow_empty=${3:-} idx classes leaves
    idx=$(tc_ifindex "$dev") || return 1
    classes=$(tc class show dev "$dev" 2>/dev/null) || return 1
    leaves=$(tc qdisc show dev "$dev" 2>/dev/null) || return 1
    tc_app_tree_snapshot_from_dump "$dev" "$cid" "$allow_empty" "$idx" "$classes" "$leaves"
}

# 设备归属和子树须依据同一轮 class/qdisc；过滤器按对应父类单独回读。
tc_app_tree_snapshot_from_dump() {
    local dev=$1 cid=$2 allow_empty=$3 idx=$4 classes=$5 leaves=$6 filters guard="" file="$HNC_DIR/run/tc_app_hold_$1.$4.$2"
    if [ -e "$file" ] || [ -L "$file" ]; then
        guard=$(tc_marker_value "$file") && [ -n "$guard" ] || return 1
    fi
    tc_device_class_owned_from_dump "$dev" "$cid" "$idx" "$classes" "$leaves" || return 1
    filters=$(tc filter show dev "$dev" parent "1:$cid" 2>/dev/null) || return 1
    [ "$idx" = "$(tc_ifindex "$dev")" ] || return 1
    printf '%s\n' "$classes" "$leaves" "$filters" | awk -v cid="$cid" -v allow="$allow_empty" -v guard="$guard" '
    function hex(s,  n,i,c) {
        s=tolower(s);sub(/^0x/,"",s)
        if(s=="" || length(s)>8)return -1
        n=0
        for(i=1;i<=length(s);i++){
            c=index("0123456789abcdef",substr(s,i,1))-1
            if(c<0)return -1
            n=n*16+c
        }
        return n
    }
    function family(pref,v6) {
        return (p==pref && (proto=="ip" || proto=="all")) || (p==v6 && proto=="ipv6")
    }
    function finish(   a,slot,tier,good) {
        if(!entry)return
        entry=0
        if(chain!=0 || !h){bad=1;return}
        if(guard!="" && child==hold){
            if(!held || !family(2000+mid*2,2001+mid*2) ||
               !((kind=="u32" && h~/^[[:xdigit:]]+::[[:xdigit:]]+$/ && matches==1 && zero) ||
                 (kind=="matchall" && h~/^(0x)?[[:xdigit:]]+$/))){bad=1;return}
            print "G",child,p,proto,kind,h
            return
        }
        if(!children[child]){bad=1;return}
        slot=hex(child)-36864
        tier=hex(child)-40960-mid*4
        good=0
        if(kind=="fw"){
            if(split(h,a,"/")!=2 || h !~ /^0x[[:xdigit:]]+\/0x[[:xdigit:]]+$/){bad=1;return}
            if(slot>=1 && slot<=63 && family(1,3) && hex(a[1])==slot*67108864 && hex(a[2])==4227858432)good=1
            if((tier==1||tier==3) && (family(5,6)||family(2,4)) && hex(a[1])==tier*16777216 && hex(a[2])==50331648)good=1
        } else if((hex(child)==40448+mid && (family(9,10)||family(base,base+1))) ||
                  (tier==2 && (family(9,10)||family(base+2,base+3)))) {
            if(kind=="u32" && h~/^[[:xdigit:]]+::[[:xdigit:]]+$/ && matches==1 && zero)good=1
            if(kind=="matchall" && h~/^(0x)?[[:xdigit:]]+$/)good=1
        }
        if(!good){bad=1;return}
        bound[child]++
        print "F",child,p,proto,kind,h
    }
    BEGIN {
        mid=cid==100?1:cid+0; base=1000+mid*4
        if(guard!=""){
            hold=sprintf("9f%02x",mid)
            if(split(guard,g," ")!=3 || g[1]!=hold)bad=1
        }
    }
    $1=="class" {
        if($2=="htb" && $3=="1:"cid && $4=="parent" && $5=="1:1")parent=1
        if(guard!="" && $3=="1:"hold){
            if($2!="htb" || $4!="parent" || $5!="1:1" || held++)bad=1
            for(i=6;i<NF;i++){
                if($i=="rate")gr=$(i+1)
                if($i=="ceil")gc=$(i+1)
                if($i=="prio")gp=$(i+1)
            }
            if(gr!=g[2] || gc!=g[3] || gp!=7)bad=1
            print "H",hold
        }
        if(guard!="" && $4=="parent" && $5=="1:"hold)bad=1
        if($4=="parent" && $5=="1:"cid) {
            if($2!="htb" || $3!~/^1:[[:xdigit:]]+$/){bad=1;next}
            c=tolower(substr($3,3));children[c]=1
            print "C",c
        }
        if($4=="parent" && $5~/^1:/)nested[tolower(substr($5,3))]=1
        next
    }
    $1=="qdisc" {
        if($4!="parent" || $5!~/^1:/)next
        c=tolower(substr($5,3))
        if(guard!="" && c==hold && $3!="0:")bad=1
        if(!(c in children) || $3=="0:")next
        k=hex(c);leaf=hex(substr($3,1,length($3)-1));t=k-40960-mid*4
        if($2!~/^(fq_codel|fq|sfq|pfifo|pfifo_fast|bfifo)$/)bad=1
        if(leaf!=k && leaf!=k+12288 && !(t>=1 && t<=3 && (leaf==k+4096 || leaf==k+16384)))bad=1
        next
    }
    $1=="filter" {
        finish()
        p=proto=kind=h=child="";matches=zero=chain=entry=0
        for(i=2;i<=NF;i++){
            if($i=="pref" || $i=="prio")p=$(i+1)
            if($i=="protocol")proto=$(i+1)
            if($i=="chain")chain=$(i+1)
            if($i=="fw"||$i=="matchall"||$i=="u32")kind=$i
            if($i=="handle" || ($i=="fh" && index($(i+1),"::"))) {h=tolower($(i+1));entry=1}
            if($i=="flowid" || $i=="classid") {
                if($(i+1)!~/^1:[[:xdigit:]]+$/)bad=1
                child=tolower(substr($(i+1),3));entry=1
            }
        }
        if(!kind || chain!=0)bad=1
    }
    entry && $1=="match" {
        matches++
        if($2~/^0+\/0+$/ && $3=="at" && $4=="0")zero=1
    }
    entry && /(^|[[:space:]])(action|police|mirred|link|indev)([[:space:]]|$)/ {bad=1}
    END {
        finish()
        for(c in children)if(nested[c] || (!bound[c] && c!=allow))bad=1
        if(!parent || bad)exit 1
    }'
}

tc_app_tree_owned() {
    tc_app_tree_snapshot "$1" "$2" >/dev/null
}

tc_app_child_owned() {
    local snap
    snap=$(tc_app_tree_snapshot "$1" "$2") || return 1
    printf '%s\n' "$snap" | grep -Fxq "C $3"
}

# 单条删除前后均核验同代接口。读回时只有刚主动解绑定的这一个类可暂时没有过滤器。
# 分类器删除后若 class 删除失败，补回原分类器；否则留下无签名子类，下一轮无法判定归属。
tc_restore_inner_bindings() {
    local dev=$1 cid=$2 child=$3 idx=$4 before=$5 current type target pref proto kind handle
    current=$(tc_app_tree_snapshot "$dev" "$cid" "$child") || return 1
    printf '%s\n' "$current" | grep -Fxq "C $child" || return 1
    while read -r type target pref proto kind handle; do
        [ "$type" = F ] && [ "$target" = "$child" ] || continue
        printf '%s\n' "$current" | grep -Fxq "F $child $pref $proto $kind $handle" && continue
        [ "$idx" = "$(tc_ifindex "$dev")" ] || return 1
        set -- filter add dev "$dev" parent "1:$cid" protocol "$proto" pref "$pref" handle "$handle" "$kind"
        if [ "$kind" = u32 ]; then set -- "$@" match u32 0 0; fi
        tc "$@" flowid "1:$child" 2>/dev/null || return 1
    done <<SNAPSHOT
$before
SNAPSHOT
    current=$(tc_app_tree_snapshot "$dev" "$cid") || return 1
    [ "$idx" = "$(tc_ifindex "$dev")" ] &&
        [ "$(printf '%s\n' "$current" | grep "^F $child " | sort)" = "$(printf '%s\n' "$before" | grep "^F $child " | sort)" ]
}

tc_remove_inner_target() {
    local dev=$1 cid=$2 child=$3 remove_class=$4 idx snap line type target pref proto kind handle after
    case "$child" in ''|*[!0-9a-f]*) return 1 ;; esac
    idx=$(tc_ifindex "$dev") || return 1
    line=$(tc_class_line "$dev" "$child") || return 1
    [ -n "$line" ] || return 0
    case "$line " in "class htb 1:$child parent 1:$cid "*) ;; *) return 1 ;; esac
    snap=$(tc_app_tree_snapshot "$dev" "$cid") || return 1
    printf '%s\n' "$snap" | grep -Fxq "C $child" || return 1
    while read -r type target pref proto kind handle; do
        [ "$type" = F ] && [ "$target" = "$child" ] || continue
        [ "$idx" = "$(tc_ifindex "$dev")" ] || return 1
        if ! tc filter del dev "$dev" parent "1:$cid" protocol "$proto" pref "$pref" handle "$handle" "$kind" 2>/dev/null; then
            tc_restore_inner_bindings "$dev" "$cid" "$child" "$idx" "$snap" || return 2
            return 1
        fi
    done <<SNAPSHOT
$snap
SNAPSHOT
    if ! after=$(tc_app_tree_snapshot "$dev" "$cid" "$child") ||
        printf '%s\n' "$after" | grep -q "^F $child "; then
        tc_restore_inner_bindings "$dev" "$cid" "$child" "$idx" "$snap" || return 2
        return 1
    fi
    [ "$idx" = "$(tc_ifindex "$dev")" ] || return 1
    if [ "$remove_class" = 1 ]; then
        if ! tc class del dev "$dev" parent "1:$cid" classid "1:$child" 2>/dev/null ||
            ! line=$(tc_class_line "$dev" "$child") || [ -n "$line" ]; then
            tc_restore_inner_bindings "$dev" "$cid" "$child" "$idx" "$snap" || return 2
            return 1
        fi
        [ "$idx" = "$(tc_ifindex "$dev")" ] || return 1
    fi
    return 0
}

tc_remove_inner_filters() { tc_remove_inner_target "$1" "$2" "$3" 0; }
tc_remove_inner_child() { tc_remove_inner_target "$1" "$2" "$3" 1; }

# 无 flock 的系统只认可 dpid 本人持有的同一文件独占锁。
# fdinfo 不可读、PID 复用或单纯打开了文件，均不能证明本轮正在采集。
tc_app_dpid_holds_lock() {
    local file="$1/dpid.pid" pid proc name fd kind owner advisory mode start _num _rest
    [ -f "$file" ] && [ ! -L "$file" ] && pid=$(head -c 32 < "$file") || return 1
    case "$pid" in ''|0*|*[!0-9]*|???????????*) return 1 ;; esac
    proc="/proc/$pid"
    IFS= read -r name < "$proc/comm" && [ "$name" = hnc_dpid ] || return 1
    for fd in "$proc"/fd/*; do
        [ "$fd" -ef /proc/self/fd/0 ] || continue
        while read -r start _num kind advisory mode owner _rest; do
            [ "$start$kind:$advisory:$mode:$owner" = "lock:FLOCK:ADVISORY:WRITE:$pid" ] &&
                [ "$fd" -ef "$1/dpid.lock" ] && return 0
        done < "$proc/fdinfo/${fd##*/}"
    done
    return 1
}

tc_app_read_session() {
    local dir=$1 line id reason rc LC_ALL=C
    [ "$(stat -Lc '%h:%s' /proc/self/fd/0 2>/dev/null)" = 1:31 ] &&
        IFS= read -r line || return 1
    case "$line" in 'HNC1 ready '*) id=${line#HNC1 ready } ;; *) return 1 ;; esac
    [ "${#id}" = 19 ] || return 1
    case "$id" in
        0*|*[!0-9]*) return 1 ;;
        9*) [ "$id" = 9223372036854775807 ] || [ "x$id" \< x9223372036854775807 ] || return 1 ;;
    esac
    # 共享锁成功意味着独占者已离开。无报错且状态为 1 也需通过独立对照，
    # 避免把不支持 fd 的工具或执行失败误认作锁冲突。
    if command -v flock >/dev/null 2>&1 && flock -s -n 0 < "$dir" >/dev/null 2>&1; then
        reason=$(flock -s -n 0 2>&1) && return 1
        rc=$?
        [ "$rc" = 1 ] && [ -z "$reason" ] || return 1
    else
        tc_app_dpid_holds_lock "$dir" 2>/dev/null || return 1
    fi
    [ ! -L "$dir/dpid.lock" ] && [ /proc/self/fd/0 -ef "$dir/dpid.lock" ] || return 1
    printf '%s\n' "$id"
}

# 与 runfs.HotspotSession 同一契约，无锁、无 PID 且无运行版本才是旧档。
# reset、残缺或异常文件均禁止使用动态地址。纳秒串不能转浮点数或 32 位整数。
tc_app_hotspot_session() {
    local dir=$1 lock="$1/dpid.lock"
    [ -d "$dir" ] && [ -x "$dir" ] && [ ! -L "$dir" ] && [ ! -L "$lock" ] || return 1
    if [ ! -e "$lock" ]; then
        [ ! -e "$dir/dpid.pid" ] && [ ! -L "$dir/dpid.pid" ] || return 1
        [ ! -e "$dir/../data/runtime_version" ] && [ ! -L "$dir/../data/runtime_version" ] || return 1
        printf '%s\n' -
        return
    fi
    [ -f "$lock" ] && [ -r "$lock" ] && tc_app_read_session "$dir" < "$lock"
}

# 计算统一用字节/秒，传给 tc 时才转换成 bit/kbit。与 HTTPD 的 appBudget
# 保持一致。共享保底 512bit 不能先四舍五入成 1kbit 再分三档。
TC_APP_BUDGET_AWK='
function ab_b(v, n) { n=bps(v); return n>0 ? int(n/8+0.5) : 0 }
function ab_hex(s, h,i,n){
    if(s!~/^[0-9a-fA-F]+$/)return 0
    for(i=1;i<=length(s);i++){
        h=index("0123456789abcdef",tolower(substr(s,i,1)))-1
        n=n*16+h
    }
    return n
}
# 低于 1 kbit 时固定使用 1600 字节桶；拒绝超出内核 32 位时钟的参数。
function ab_valid_rate(r, rec,parts,x,y,z){
    if(r<8)return 0
    if(r>=125)return 1
    if(!tick){
        if((getline rec < "/proc/net/psched")<=0)return 0
        close("/proc/net/psched")
        if(split(rec,parts," ")<3)return 0
        x=ab_hex(parts[1]); y=ab_hex(parts[2]); z=ab_hex(parts[3])
        if(!x || !y || !z)return 0
        tick=x/y*z/1000000
    }
    return int(1600000000/r)*tick<4294967295
}
function ab_min(a,b) { return a<b?a:b }
function ab_max(a,b) { return a>b?a:b }
function ab_quant(v) {
    return v>=125000000 ? int(v/125000)*125000 : v>=125000 ? int(v/125)*125 : int(v)
}
function ab_token(v) {
    return v%125==0 ? sprintf("%.0fkbit",v/125) : sprintf("%.0fbit",v*8)
}
function ab_share(r,c,shared,n, per) {
    if(r<=0 || r>c || n>63) return -1
    per=ab_quant((shared?c:r)/(n+1))
    return shared?ab_min(per,16):per
}
function ab_rest(r,c,shared,used, v) {
    v=(shared?c:r)-used
    return shared?ab_min(64,v):ab_quant(v)
}
function ab_tiers(v,out,w1,w2,total) {
    if(v<24)return 0
    if(total<1000){w1=(aq_one?aq_one:50);w2=(aq_two?aq_two:35);total=100}
    out[1]=ab_quant(ab_min(v-16,ab_max(8,int(v*w1/total))))
    out[2]=ab_quant(ab_min(v-out[1]-8,ab_max(8,int(v*w2/total))))
    out[3]=ab_quant(v-out[1]-out[2])
    return ab_valid_rate(out[1]) && ab_valid_rate(out[2]) && ab_valid_rate(out[3])
}
function ab_read( i) {
    ar=ac=ap=aq=ab=acb=""
    for(i=6;i<NF;i++){
        if($i=="rate")ar=$(i+1)
        if($i=="ceil")ac=$(i+1)
        if($i=="prio")ap=$(i+1)
        if($i=="quantum")aq=$(i+1)
        if($i=="burst")ab=$(i+1)
        if($i=="cburst")acb=$(i+1)
    }
}
'

# 低保底的 burst 不能沿用上限桶；cburst 和轮询量仍依据实际可借用上限。
# 由调用者加载 tc_rate_calc.sh，与设备限速使用相同的参数换算。
tc_app_term_size() {
    local values burst cburst q
    values=$(awk -v r="$1" -v c="$2" "$TC_RATE_AWK$TC_APP_BUDGET_AWK"'BEGIN{
        r=ab_b(r); c=ab_b(c)
        if(r>c || !ab_valid_rate(r))exit 1
        printf "%.6f %.6f %.0f",r/125000,c/125000,r
    }') || return 1
    set -- $values
    cburst=$(hnc_burst_k "$2" compat) && q=$(hnc_quantum "$2") || return 1
    if [ "$3" -lt 125 ]; then burst=1600b
    elif [ "$1" = "$2" ]; then burst=$cburst
    else burst=$(hnc_burst_k "$1" compat) || return 1; fi
    printf '%s %s %s\n' "$burst" "$cburst" "$q"
}

# 三档启停只使用未被单应用占用的余量。先读实际应用保底，不能把
# 未核验的意图算作已经释放的额度。
tc_app_available() {
    local dev=$1 cid=$2 classes shared=1 rc=0
    classes=$(tc_dump_dev class "$dev") || return 1
    tc_budget_shared "$dev" "$classes" || rc=$?
    case "$rc" in 0) ;; 1) shared=0 ;; *) return 1 ;; esac
    printf '%s\n' "$classes" | awk -v aq_one="${AQ_ONE:-50}" -v aq_two="${AQ_TWO:-35}" \
        -v p="1:$cid" -v shared="$shared" "$TC_RATE_AWK$TC_APP_BUDGET_AWK"'
        $1=="class" && $2=="htb" && $4=="parent" {
            if($3==p && $5=="1:1"){ ab_read(); nr++; r=ab_b(ar); c=ab_b(ac); ceil=ac }
            if($5==p && $3~/^1:90(0[1-9a-f]|[1-3][0-9a-f])$/){
                ab_read()
                if(ab_b(ar)<16 || ab_b(ar)>ab_b(ac) || (shared && ab_b(ar)!=16))bad=1
                used+=ab_b(ar)
            }
        }
        END{
            rest=ab_rest(r,c,shared,used)
            if(bad || nr!=1 || r<=0 || r>c || rest<16 || !ab_valid_rate(rest) || (shared && r!=64))exit 1
            if(!ab_tiers(rest,t)) {print ceil,ab_token(rest);exit}
            print ceil,ab_token(rest),ab_token(t[1]),ab_token(t[2]),ab_token(t[3])
        }'
}

# 仅为已知二级树制定计划。其它树由外层预算检查计入，不取得修改权。
# 输出为 parent child oldRate newRate ceil oldBurst newBurst cburst prio quantum。
tc_app_budget_plan() {
    local classes=$1 limited=$2 selected=${3:-} detail=${4:-}
    printf '%s\n' "$detail" --classes-- "$classes" | awk -v shared="$limited" -v only="$selected" \
        -v aq_one="${AQ_ONE:-}" -v aq_two="${AQ_TWO:-}" "$TC_RATE_AWK$TC_APP_BUDGET_AWK"'
        $1=="--classes--"{main=1;next}
        $1=="class" && $2=="htb" && $4=="parent" {
            id=substr($3,3); p=substr($5,3)
            if(!main){ab_read(); if(aq~/^[1-9][0-9]*$/)q[id]=aq;next}
            if($5=="1:1" && $3~/^1:([2-9]|[1-9][0-9]|100)$/){
                ab_read(); pr[id]=ab_b(ar); pc[id]=ab_b(ac); parents[id]++; next
            }
            if($5!~/^1:([2-9]|[1-9][0-9]|100)$/ || (only!="" && only!=p))next
            ab_read()
            if($3!~/^1:[a-f0-9]+$/ || seen[id]++ || ab_b(ar)<=0 || ab_b(ac)<ab_b(ar))bad[p]=1
            child[p,++count[p]]=id
            rate[id]=ar; ceil[id]=ac; burst[id]=ab; cb[id]=acb; prio[id]=ap
            if(aq!="")q[id]=aq
            mid=p==100?1:p+0
            if(id~/^90(0[1-9a-f]|[1-3][0-9a-f])$/){apps[p]++;app[id]=1}
            else if(id==sprintf("9e%02x",mid))def[p]=id
            else {
                for(t=1;t<=3;t++)if(id==sprintf("%x",40960+mid*4+t))break
                if(t==4){unknown[p]=1;next}
                tier[p,t]=id; nt[p]++; ts[p]+=ab_b(ar)
            }
        }
        function valid_size(v){return v~/^[1-9][0-9]*([.][0-9]+)?([kKmMgG][bB]?|[bB])$/}
        END{
            for(p in count){
                if(only=="" && pr[p]!=pc[p] && pr[p]!=64)continue
                if(!apps[p] && !nt[p] && !(p in def))continue
                if(bad[p] || unknown[p] || parents[p]!=1 ||
                   ((p in def) ? (!apps[p] || nt[p]) : nt[p]!=3))exit 1
                per=ab_share(pr[p],pc[p],shared,apps[p])
                used=0
                for(i=1;i<=count[p];i++){
                    id=child[p,i]
                    if(!app[id])continue
                    want[id]=ab_min(per,ab_b(ceil[id]))
                    if(want[id]<16)exit 1
                    used+=want[id]
                }
                rest=ab_rest(pr[p],pc[p],shared,used)
                if(rest<16)exit 1
                if(p in def)want[def[p]]=ab_min(rest,ab_b(ceil[def[p]]))
                else {
                    if(!ab_tiers(rest,tiers,ab_b(rate[tier[p,1]]),ab_b(rate[tier[p,2]]),aq_one?0:ts[p]))exit 1
                    keep=(!aq_one && ts[p]==rest)
                    for(t=1;t<=3;t++)if(ab_b(rate[tier[p,t]])<8)keep=0
                    for(t=1;t<=3;t++){
                        id=tier[p,t]
                        want[id]=keep?ab_b(rate[id]):ab_min(tiers[t],ab_b(ceil[id]))
                    }
                }
                for(i=1;i<=count[p];i++){
                    id=child[p,i]; old=ab_b(rate[id])
                    if(!ab_valid_rate(want[id]))exit 1
                    if(want[id]==old)continue
                    if(!valid_size(burst[id]) || !valid_size(cb[id]) || prio[id]!~/^[0-7]$/ ||
                       (q[id]!="" && q[id]!~/^[1-9][0-9]*$/))exit 1
                    # 降低保底的行先提交。上限桶、调度量与优先级保持不变。
                    b=want[id]<125 || want[id]*64<ab_b(ceil[id]) ? "1600b" : cb[id]
                    row=p" "id" "rate[id]" "ab_token(want[id])" "ceil[id]" "burst[id]" "b" "cb[id]" "prio[id]" "(q[id]!=""?q[id]:"-")
                    if(want[id]<old)print row
                    else raise[++k]=row
                }
            }
            for(i=1;i<=k;i++)print raise[i]
        }'
}

tc_app_term_matches() {
    local line
    line=$(tc_class_line "$1" "$4") || return 1
    printf '%s\n' "$line" | awk -v p="1:$3" -v h="1:$4" -v r="$5" -v c="$6" -v pr="$7" "$TC_RATE_AWK$TC_APP_BUDGET_AWK"'
        $1=="class" && $2=="htb" && $3==h && $4=="parent" && $5==p {ab_read();n++}
        END{exit !(n==1 && bps(ar)==bps(r) && bps(ac)==bps(c) && ap!="" && ap==pr)}' &&
        tc_ifindex "$1" "$2"
}

tc_set_app_term() {
    local dev=$1 idx=$2 p=$3 child=$4 r=$5 c=$6 b=$7 cb=$8 pr=$9 q=${10}
    set -- class change dev "$dev" parent "1:$p" classid "1:$child" htb rate "$r" ceil "$c" burst "$b" cburst "$cb" prio "$pr"
    [ "$q" = - ] || set -- "$@" quantum "$q"
    tc_ifindex "$dev" "$idx" && tc_lock_verify && tc "$@"
}

tc_restore_app_budget() {
    local dev idx p child old new ceil ob nb cb pr q rc=0
    while read -r dev idx p child old new ceil ob nb cb pr q; do
        [ -n "$dev" ] || continue
        if tc_app_term_matches "$dev" "$idx" "$p" "$child" "$old" "$ceil" "$pr"; then continue; fi
        tc_app_tree_owned "$dev" "$p" &&
            tc_app_term_matches "$dev" "$idx" "$p" "$child" "$new" "$ceil" "$pr" &&
            tc_set_app_term "$dev" "$idx" "$p" "$child" "$old" "$ceil" "$ob" "$cb" "$pr" "$q" &&
            tc_app_term_matches "$dev" "$idx" "$p" "$child" "$old" "$ceil" "$pr" || rc=1
    done <<APP_REVERSE
$1
APP_REVERSE
    return "$rc"
}

# 与 dataplan.ReadAppQoSProfile 一致。只有主口未切换、当前出口同名同代时才沿用发布的权重。
tc_app_budget_ratios() {
    local file="$HNC_DIR/run/app_qos.profile" state size
    [ -f "$file" ] && [ ! -L "$file" ] && size=$(stat -c %s "$file") && [ "$size" -le 4096 ] &&
        state=$(tc_marker_value "$HNC_DIR/run/hnc_state") || return 1
    awk -v state="$state" -v dev="$1" -v idx="$2" -v size="$size" '
        {bytes+=length($0)+1}
        $1=="iface" && !weights && NR<=64 && $0==("iface " $2 " " $3) && NF==3 &&
        $2~/^[a-zA-Z0-9_][a-zA-Z0-9_.-]*$/ && length($2)<=15 && !index($2,"..") && $2!="lo" && $2!="ifb0" &&
        $3~/^[1-9][0-9]*$/ && $3<=2147483647 && !names[$2]++ && !indexes[$3]++ {
            if(NR==1 && state!=("ACTIVE:" $2))bad=1
            if($2==dev && $3==idx)found=1
            next
        }
        $0~/^ratios [0-9][0-9] [0-9][0-9] [0-9][0-9]$/ && !weights &&
        $2>=50 && $2<=70 && $3>=20 && $3<=35 && $4>=10 && $4<=15 && $2+$3+$4==100 {
            weights=$2 " " $3;next
        }
        {bad=1}
        END{if(bad || !found || !weights || bytes!=size)exit 1;print weights}' "$file"
}

# 在同一把 tc_action.lock 内应用计划。跨方向失败由外层恢复 GS_APP_ROLLBACK。
tc_sync_app_budget() {
    local dev=$1 idx=$2 classes=$3 limited=$4 selected=${5:-} detail plan leaves parents
    local p child old new ceil ob nb cb pr q reverse="" rc=0
    case "$classes" in *"class htb 1:90"*|*"class htb 1:9e"*|*"class htb 1:a"*) ;; *) return 0 ;; esac
    local ratios AQ_ONE="" AQ_TWO=""
    if ratios=$(tc_app_budget_ratios "$dev" "$idx"); then
        AQ_ONE=${ratios% *}
        AQ_TWO=${ratios#* }
    fi
    detail=$(tc -d class show dev "$dev" 2>/dev/null) || detail=""
    plan=$(tc_app_budget_plan "$classes" "$limited" "$selected" "$detail") || return 1
    [ -n "$plan" ] || return 0
    [ "$dev" != ifb0 ] && tc_ifindex "$dev" "$idx" && tc_lock_verify || return 1
    leaves=$(tc_dump_dev qdisc "$dev") || return 1
    parents=$(printf '%s\n' "$plan" | awk '!seen[$1]++ {print $1}') || return 1
    for p in $parents; do
        tc_app_tree_snapshot_from_dump "$dev" "$p" "" "$idx" "$classes" "$leaves" >/dev/null || return 1
    done
    while read -r p child old new ceil ob nb cb pr q; do
        if ! tc_app_term_matches "$dev" "$idx" "$p" "$child" "$old" "$ceil" "$pr"; then rc=1; break; fi
        reverse="$dev $idx $p $child $old $new $ceil $ob $nb $cb $pr $q
$reverse"
        if ! tc_set_app_term "$dev" "$idx" "$p" "$child" "$new" "$ceil" "$nb" "$cb" "$pr" "$q" ||
           ! tc_app_term_matches "$dev" "$idx" "$p" "$child" "$new" "$ceil" "$pr"; then rc=1; break; fi
    done <<APP_PLAN
$plan
APP_PLAN
    if [ "$rc" != 0 ]; then
        tc_restore_app_budget "$reverse" || GS_APP_ROLLBACK="$reverse${GS_APP_ROLLBACK:-}"
        return 1
    fi
    GS_APP_ROLLBACK="$reverse${GS_APP_ROLLBACK:-}"
}
