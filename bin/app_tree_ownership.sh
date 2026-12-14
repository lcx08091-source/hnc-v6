#!/system/bin/sh
# 由已持有 tc_action.lock 的调用方加载，依赖 tc_ownership.sh。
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
    _HC_TIMEOUT=$(command -v timeout 2>/dev/null) || _HC_TIMEOUT=""
    if [ -f "$HNC_DIR/bin/hnc_xt_timeout.sh" ] && [ ! -L "$HNC_DIR/bin/hnc_xt_timeout.sh" ]; then
        . "$HNC_DIR/bin/hnc_xt_timeout.sh" || return 1
    fi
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
    local dev=$1 cid=$2 allow_empty=$3 idx=$4 classes=$5 leaves=$6 filters
    tc_device_class_owned_from_dump "$dev" "$cid" "$idx" "$classes" "$leaves" || return 1
    filters=$(tc filter show dev "$dev" parent "1:$cid" 2>/dev/null) || return 1
    [ "$idx" = "$(tc_ifindex "$dev")" ] || return 1
    printf '%s\n' "$classes" "$leaves" "$filters" | awk -v cid="$cid" -v allow="$allow_empty" '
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
        if(!children[child] || chain!=0 || !h){bad=1;return}
        slot=hex(child)-36864
        tier=hex(child)-40960-mid*4
        good=0
        if(kind=="fw"){
            if(split(h,a,"/")!=2 || h !~ /^0x[[:xdigit:]]+\/0x[[:xdigit:]]+$/){bad=1;return}
            if(slot>=1 && slot<=63 && family(1,3) && hex(a[1])==slot*67108864 && hex(a[2])==4227858432)good=1
            if((tier==1||tier==3) && family(2,4) && hex(a[1])==tier*16777216 && hex(a[2])==50331648)good=1
        } else if((hex(child)==40448+mid || tier==2) && family(9,10)) {
            if(kind=="u32" && h~/^[[:xdigit:]]+::[[:xdigit:]]+$/ && matches==1 && zero)good=1
            if(kind=="matchall" && h~/^(0x)?[[:xdigit:]]+$/)good=1
        }
        if(!good){bad=1;return}
        bound[child]++
        print "F",child,p,proto,kind,h
    }
    BEGIN {mid=cid==100?1:cid+0}
    $1=="class" {
        if($2=="htb" && $3=="1:"cid && $4=="parent" && $5=="1:1")parent=1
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
