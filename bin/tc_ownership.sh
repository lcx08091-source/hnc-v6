#!/system/bin/sh
# ./bin/tc_manager.sh 持有 tc_action.lock 时调用。这里不启动后台任务、不取第二把锁。
# IFB 为多个热点接口共享，设备名只用于定位；所有权还需核对 ifindex 和实际对象。

tc_valid_iface() {
    case "$1" in ''|[-.]*|*..*|*[!a-zA-Z0-9_.-]*) return 1 ;; esac
    [ "${#1}" -le 32 ]
}

tc_ifindex() {
    local dev=$1 idx
    tc_valid_iface "$dev" || return 1
    IFS= read -r idx 2>/dev/null < "${HNC_SYS_NET:-/sys/class/net}/$dev/ifindex" || return 1
    case "$idx" in ''|0*|*[!0-9]*) return 1 ;; esac
    printf '%s\n' "$idx"
}

tc_dump_dev() {
    local kind=$1 dev=$2 dump
    tc_valid_iface "$dev" || return 2
    if ! dump=$(tc "$kind" show dev "$dev" 2>&1); then
        case "$dump" in
            *"Cannot find device"*|*"No such device"*|*"does not exist"*) return 0 ;;
        esac
        log_error "tc $kind show dev $dev failed"
        return 2
    fi
    printf '%s\n' "$dump"
}

tc_leaf() {
    local dump
    dump=$(tc_dump_dev qdisc "$1") || return 2
    printf '%s\n' "$dump" | awk -v p="1:$2" '
        $1=="qdisc" {for(i=3;i<NF;i++) if($i=="parent" && $(i+1)==p){print;exit}}'
}

tc_class_line() {
    local dump
    dump=$(tc_dump_dev class "$1") || return 2
    printf '%s\n' "$dump" | awk -v cid="1:$2" '$1=="class" && $2=="htb" && $3==cid {print;exit}'
}

tc_class_rate() {
    local line
    line=$(tc_class_line "$1" "$2") || return 2
    printf '%s\n' "$line" | awk '{for(i=4;i<NF;i++) if($i=="rate"){print $(i+1);exit}}'
}

# 根队列可以由 ROM 预先安装。只允许同一代网卡上有创建记录的 HNC 根被重调或删除。
tc_root_marker() {
    local dev=$1 idx run="$HNC_DIR/run"
    idx=$(tc_ifindex "$dev") || return 1
    if [ "$dev" = "$IFB_IFACE" ]; then
        [ "$(cat "$run/tc_ifb_root_$dev" 2>/dev/null)" = "$idx" ] || return 1
        echo root
    elif [ "$(cat "$run/tc_ifindex_$dev" 2>/dev/null)" = "$idx" ]; then
        if [ "$(cat "$run/tc_root_owned_$dev" 2>/dev/null)" = "$dev" ]; then
            echo root
        else
            case "$(cat "$run/tc_mq_child_$dev" 2>/dev/null)" in
                "$dev parent=:1"|"$dev parent=0:1") echo mq ;;
                *) return 1 ;;
            esac
        fi
    else
        return 1
    fi
}

tc_htb_owned() {
    local dev=$1 kind dump
    kind=$(tc_root_marker "$dev") || return 1
    dump=$(tc_dump_dev qdisc "$dev") || return 1
    case "$kind" in
        root) printf '%s\n' "$dump" | grep -Eq '^qdisc htb 1: root( |$)' || return 1 ;;
        mq) printf '%s\n' "$dump" | grep -Eq '^qdisc htb 1: parent 0?:1( |$)' || return 1 ;;
    esac
    class_exists "$dev" 1
}

class_exists() {
    local line
    line=$(tc_class_line "$1" "$2") || return 2
    [ -n "$line" ]
}


tc_save_marker() {
    local path=$1 value=$2
    (umask 077; printf '%s\n' "$value" > "$path.tmp.$$") &&
        mv -f "$path.tmp.$$" "$path" && return 0
    rm -f "$path.tmp.$$" 2>/dev/null
    log_error "cannot update ownership marker: ${path##*/}"
    return 1
}

tc_register_dev() {
    local dev=$1 idx old run="$HNC_DIR/run"
    idx=$(tc_ifindex "$dev") || return 1
    old=$(cat "$run/tc_ifindex_$dev" 2>/dev/null)
    [ "$old" != "$idx" ] || return 0
    case "$old" in
        ''|0*|*[!0-9]*) ;;
        *) tc_forget_generation "$dev" "$old" || return 1 ;;
    esac
    rm -f "$run/tc_root_owned_$dev" "$run/tc_mq_child_$dev" || return 1
    tc_save_marker "$run/tc_ifindex_$dev" "$idx"
}

tc_forget_generation() {
    local dev=$1 idx=$2 run="$HNC_DIR/run" f
    tc_valid_iface "$dev" || return 1
    case "$idx" in ''|0*|*[!0-9]*) return 1 ;; esac
    if [ "$(cat "$run/tc_ifindex_$dev" 2>/dev/null)" = "$idx" ]; then
        rm -f "$run/tc_root_owned_$dev" "$run/tc_mq_child_$dev" "$run/tc_ifindex_$dev" || return 1
    fi
    if [ "$(cat "$QOS_FALLBACK_MARKER" 2>/dev/null)" = "root_htb $dev $idx" ]; then
        rm -f "$QOS_FALLBACK_MARKER" || return 1
    fi
    for f in "$run/tc_ifb_root_$dev" "$run/tc_ifb_owned_$dev" "$run/tc_ifb_up_$dev" "$run/tc_netem_$dev."*; do
        [ -f "$f" ] || continue
        if [ "$(awk 'NR==1 {print $1;exit}' "$f")" = "$idx" ]; then rm -f "$f" || return 1; fi
    done
    rm -f "$run/tc_class_before_$dev.$idx" "$run/tc_class_owned_$dev.$idx."* \
        "$run/tc_ingress_$dev.$idx" "$run/tc_mirred_$dev.$idx" \
        "$run/tc_police_$dev.$idx."* "$run/tc_ifb_user_$dev.$idx" "$run/tc_u32_$dev.$idx."*
}

tc_builtin_root() {
    # 只把内核默认的 0: 视为可接管。mq 有非默认子队列时必须整棵保留。
    printf '%s\n' "$1" | awk '
        $1=="qdisc" && $4=="root" {
            if($3!="0:" || $2!~/^(noqueue|pfifo|pfifo_fast|bfifo|fq_codel|fq|mq)$/) bad=1
        }
        $1=="qdisc" && $4=="parent" && $3!="0:" && $3!="ffff:" {bad=1}
        END{exit bad}'
}

# parent 1:1/默认类已存在时不修改原速率。复用外部 HTB 只允许加新类。
tc_base_class() {
    local dev=$1 parent=$2 cid=$3 line
    line=$(tc_class_line "$dev" "$cid") || return 1
    if [ -z "$line" ]; then
        tc class add dev "$dev" parent "$parent" classid "1:$cid" htb \
            rate "$DEFAULT_RATE" ceil "$DEFAULT_RATE" burst 200k cburst 200k 2>/dev/null || return 1
        tc_class_owner "$dev" "$cid" add || return 1
        line=$(tc_class_line "$dev" "$cid") || return 1
    fi
    case "$cid:$line" in
        '1:class htb 1:1 root '*|'1:class htb 1:1 parent 1: '*|'9999:class htb 1:9999 parent 1:1 '*) return 0 ;;
    esac
    return 1
}

tc_root_ready() {
    local dev=$1 dump idx
    idx=$(tc_ifindex "$dev") || return 1
    dump=$(tc_dump_dev qdisc "$dev") || return 1
    printf '%s\n' "$dump" | grep -Eq '^qdisc htb 1: (root|parent 0?:1)( |$)' || return 1
    if ! tc_root_marker "$dev" >/dev/null; then tc_snapshot_shared_classes "$dev" || return 1; fi
    tc_base_class "$dev" 1: 1 && tc_base_class "$dev" 1:1 9999 || return 1
    if tc_root_marker "$dev" >/dev/null || [ -f "$HNC_DIR/run/tc_class_owned_$dev.$idx.9999" ]; then
        # 没有低时延 qdisc 的内核可保留内建 FIFO，HTB 本身仍有效。
        default_class_leaf_ensure "$dev" || log "no optional default AQM on $dev"
    fi
    [ "$idx" = "$(tc_ifindex "$dev")" ]
}

tc_add_root() {
    local dev=$1 idx=$2 dump=$3 action=add
    tc_builtin_root "$dump" || return 1
    if printf '%s\n' "$dump" | grep -Eq '^qdisc [^ ]+ 0: root( |$)'; then action=replace; fi
    [ "$idx" = "$(tc_ifindex "$dev")" ] || return 1
    tc qdisc "$action" dev "$dev" root handle 1: htb default 9999 2>/dev/null || return 1
    if [ "$dev" = "$IFB_IFACE" ]; then
        tc_save_marker "$HNC_DIR/run/tc_ifb_root_$dev" "$idx" || return 1
    else
        tc_save_marker "$HNC_DIR/run/tc_root_owned_$dev" "$dev" || return 1
        rm -f "$HNC_DIR/run/tc_mq_child_$dev"
        if printf '%s\n' "$dump" | grep -q '^qdisc mq 0: root'; then
            tc_save_marker "$QOS_FALLBACK_MARKER" "root_htb $dev $idx" || return 1
        fi
    fi
    [ "$idx" = "$(tc_ifindex "$dev")" ] || return 1
    dump=$(tc_dump_dev qdisc "$dev") || return 1
    printf '%s\n' "$dump" | grep -Eq '^qdisc htb 1: root( |$)'
}

tc_ensure_root() {
    local dev=$1 dump idx parent
    idx=$(tc_ifindex "$dev") || return 1
    dump=$(tc_dump_dev qdisc "$dev") || return 1
    if ! printf '%s\n' "$dump" | grep -Eq '^qdisc htb 1: (root|parent 0?:1)( |$)'; then
        tc_builtin_root "$dump" || { log_error "foreign root on $dev, skipped"; return 1; }
        if ! tc_add_root "$dev" "$idx" "$dump"; then
            # 某些 ROM 锁住 mq 根，只可在空的第一队列安装 HTB 子树。
            [ "$dev" != "$IFB_IFACE" ] || return 1
            dump=$(tc_dump_dev qdisc "$dev") || return 1
            printf '%s\n' "$dump" | grep -q '^qdisc mq 0: root' && tc_builtin_root "$dump" || return 1
            for parent in :1 0:1; do
                [ "$idx" = "$(tc_ifindex "$dev")" ] || return 1
                tc qdisc replace dev "$dev" parent "$parent" handle 1: htb default 9999 2>/dev/null || continue
                tc_save_marker "$HNC_DIR/run/tc_mq_child_$dev" "$dev parent=$parent" || return 1
                rm -f "$HNC_DIR/run/tc_root_owned_$dev"
                if [ "$(cat "$QOS_FALLBACK_MARKER" 2>/dev/null)" = "root_htb $dev $idx" ]; then rm -f "$QOS_FALLBACK_MARKER"; fi
                break
            done
        fi
    fi
    tc_root_ready "$dev" && [ "$idx" = "$(tc_ifindex "$dev")" ]
}

# 按完整协议和优先级分类。返回 1 表示空，2 表示冲突或无法唯一识别。
# 兼容 iproute2 的分类器头行、u32 哈希表头和多行 action。
tc_read_mirred() {
    printf '%s\n' "$1" | awk -v pref="$2" -v ifb="$IFB_IFACE" '
        $1=="filter"{
            p="";pr="";k="";entry=0
            for(i=2;i<=NF;i++){
                if($i=="pref"||$i=="prio") p=$(i+1)
                if($i=="protocol") pr=$(i+1)
                if($i=="matchall"||$i=="u32") k=$i
                if($i=="handle"||($i=="fh"&&$(i+1)~/::/))entry=1
            }
            selected=(p==pref)
            if(selected){
                if(!k || (seen && (k!=kind || pr!=proto)))bad=1
                kind=k;proto=pr;seen=1;entries+=entry
                if(/(flowid|classid) 1:/)bad=1
            }
        }
        selected{
            if(tolower($0) ~ ("mirred.*redirect.*[[:space:]]" ifb "([[:space:])]|$)"))hit++
            else if(/action order|police|mirred/)bad=1
            if($1=="match" && $2!~/^0+\/0+$/)bad=1
        }
        END {
            if(!seen)exit 1
            if(!bad && hit==1 && entries<=1 &&
               ((kind=="matchall" && proto=="all") ||
                (kind=="u32" && (proto=="ip" || proto=="ipv6"))))print proto,kind
            else exit 2
        }'
}

tc_own_filter() {
    local marker=$1 row=$2
    if [ -f "$marker" ] && grep -Fxq "$row" "$marker"; then return 0; fi
    { if [ -f "$marker" ]; then cat "$marker" || return 1; fi; printf '%s\n' "$row"; } > "$marker.tmp.$$" &&
        mv -f "$marker.tmp.$$" "$marker" && return 0
    rm -f "$marker.tmp.$$" 2>/dev/null
    return 1
}

tc_forget_filter() {
    local marker=$1 row=$2
    [ -f "$marker" ] || return 0
    awk -v row="$row" '$0!=row' "$marker" > "$marker.tmp.$$" && mv -f "$marker.tmp.$$" "$marker" || return 1
    if [ ! -s "$marker" ]; then rm -f "$marker"; fi
}

tc_mirred_remove() {
    local iface=$1 idx=$2 row=$3 marker="$HNC_DIR/run/tc_mirred_$1.$2" dump pref proto kind actual rc=0
    [ "$idx" = "$(tc_ifindex "$iface")" ] || return 1
    grep -Fxq "$row" "$marker" 2>/dev/null || return 1
    read -r pref proto kind <<EOF
$row
EOF
    case "$row" in '1 all matchall'|'2 all matchall'|'2 ip u32'|'3 ipv6 u32') ;; *) return 1 ;; esac
    dump=$(tc_ingress_dump "$iface") || return 1
    actual=$(tc_read_mirred "$dump" "$pref") || rc=$?
    if [ "$rc" != 1 ]; then
        [ "$actual" = "$proto $kind" ] || return 1
        tc filter del dev "$iface" ingress pref "$pref" protocol "$proto" "$kind" 2>/dev/null ||
            tc filter del dev "$iface" parent ffff: pref "$pref" protocol "$proto" "$kind" 2>/dev/null || return 1
        dump=$(tc_ingress_dump "$iface") || return 1
        rc=0
        tc_read_mirred "$dump" "$pref" >/dev/null || rc=$?
        [ "$rc" = 1 ] || return 1
    fi
    tc_forget_filter "$marker" "$row"
}


ensure_ingress_qdisc() {
    local iface=$1 idx dump kind
    idx=$(tc_ifindex "$iface") || return 1
    dump=$(tc_dump_dev qdisc "$iface") || return 1
    printf '%s\n' "$dump" | grep -Eq '^qdisc (ingress|clsact) ffff:' && return 0
    if tc qdisc add dev "$iface" clsact 2>/dev/null; then
        kind=clsact
    elif tc qdisc add dev "$iface" handle ffff: ingress 2>/dev/null; then
        kind=ingress
    else
        # 部分 ROM 可能在两次探测间装入 clsact，允许复用但不标记归属。
        dump=$(tc_dump_dev qdisc "$iface") || return 1
        printf '%s\n' "$dump" | grep -Eq '^qdisc (ingress|clsact) ffff:'
        return $?
    fi
    tc_save_marker "$HNC_DIR/run/tc_ingress_$iface.$idx" "$kind" || return 1
    dump=$(tc_dump_dev qdisc "$iface") || return 1
    printf '%s\n' "$dump" | grep -q "^qdisc $kind ffff:"
}

tc_mirred_add() {
    local iface=$1 idx=$2 pref=$3 proto=$4 kind=$5 marker="$HNC_DIR/run/tc_mirred_$1.$2"
    local dump rc=0 target cli path
    [ "$idx" = "$(tc_ifindex "$iface")" ] && [ ! -f "$HNC_DIR/data/hnc.paused" ] || return 1
    dump=$(tc_ingress_dump "$iface") || return 1
    tc_read_mirred "$dump" "$pref" >/dev/null || rc=$?
    [ "$rc" = 1 ] || return 1
    cli="$HNC_DIR/bin/hnc_tc_ingress"
    for path in native ingress parent; do
        if [ "$path" = native ]; then
            [ "$kind" = matchall ] && [ -x "$cli" ] || continue
            "$cli" "$iface" "$IFB_IFACE" "$pref" >/dev/null 2>&1 || continue
        else
            if [ "$path" = ingress ]; then set -- ingress; else set -- parent ffff:; fi
            if [ "$kind" = matchall ]; then
                set -- "$@" prio "$pref" protocol "$proto" matchall
            else
                set -- "$@" protocol "$proto" prio "$pref" u32 match u32 0 0
            fi
            tc filter add dev "$iface" "$@" action mirred egress redirect dev "$IFB_IFACE" 2>/dev/null || continue
        fi
        tc_own_filter "$marker" "$pref $proto $kind" || return 1
        dump=$(tc_ingress_dump "$iface") || return 1
        target=$(tc_read_mirred "$dump" "$pref") || return 1
        [ "$target" = "$proto $kind" ] && [ "$idx" = "$(tc_ifindex "$iface")" ]
        return $?
    done
    return 1
}

install_ingress_mirred() {
    local iface=$1 idx marker dump current legacy rc=0 new4=0
    idx=$(tc_ifindex "$iface") || return 1
    marker="$HNC_DIR/run/tc_mirred_$iface.$idx"
    ensure_ingress_qdisc "$iface" || return 1
    dump=$(tc_ingress_dump "$iface") || return 1
    legacy=$(tc_read_mirred "$dump" 1) || legacy=""
    current=$(tc_read_mirred "$dump" 2) || rc=$?
    if [ "$rc" = 2 ]; then
        log_error "external or mixed ingress pref 2 on $iface"
        return 1
    fi
    if [ "$legacy" = 'all matchall' ]; then
        # 不因为 pref=1 就认定可删；旧版无确切归属时只复用原来的路径。
        if ! grep -Fxq '1 all matchall' "$marker" 2>/dev/null; then
            [ ! -x "$HNC_DIR/bin/hnc_clsact_ctl" ] && return 0
            return 1
        fi
    fi
    if [ "$rc" = 1 ]; then
        if tc_mirred_add "$iface" "$idx" 2 all matchall; then
            current='all matchall'
        else
            # u32 需要两族都被规则覆盖，第二族失败应撤回本次新建的第一族。
            tc_mirred_add "$iface" "$idx" 2 ip u32 || return 1
            new4=1
            current='ip u32'
        fi
    fi
    if [ "$current" = 'ip u32' ] && [ "$(tc_read_mirred "$dump" 3)" != 'ipv6 u32' ]; then
        if ! tc_mirred_add "$iface" "$idx" 3 ipv6 u32; then
            if [ "$new4" = 1 ]; then tc_mirred_remove "$iface" "$idx" '2 ip u32' || log_error "mirred rollback failed on $iface"; fi
            return 1
        fi
    fi
    if [ "$legacy" = 'all matchall' ]; then tc_mirred_remove "$iface" "$idx" '1 all matchall' || return 1; fi
    tc_has_ifb_redirect "$iface"
}

load_ifb() {
    local idx dump out
    uplink_supported_runtime || return 1
    if ! out=$(ip link show dev "$IFB_IFACE" 2>&1); then
        case "$out" in *'Permission denied'*|*'Operation not permitted'*) return 1 ;; esac
        modprobe ifb numifbs=2 2>/dev/null || insmod /system/lib/modules/ifb.ko numifbs=2 2>/dev/null || :
        if ! ip link show dev "$IFB_IFACE" >/dev/null 2>&1; then
            ip link add "$IFB_IFACE" type ifb 2>/dev/null || return 1
            idx=$(tc_ifindex "$IFB_IFACE") || return 1
            tc_save_marker "$HNC_DIR/run/tc_ifb_owned_$IFB_IFACE" "$idx" || return 1
        fi
    fi
    idx=$(tc_ifindex "$IFB_IFACE") || return 1
    dump=$(tc_dump_dev qdisc "$IFB_IFACE") || return 1
    printf '%s\n' "$dump" | grep -q '^qdisc htb 1: root' || tc_builtin_root "$dump" || return 1
    if ! tc_ifb_up; then
        ip link set dev "$IFB_IFACE" up 2>/dev/null || return 1
        tc_save_marker "$HNC_DIR/run/tc_ifb_up_$IFB_IFACE" "$idx" || return 1
        tc_ifb_up || return 1
    fi
    [ "$idx" = "$(tc_ifindex "$IFB_IFACE")" ]
}

ensure_ifb_root_v1() {
    load_ifb && tc_ensure_root "$IFB_IFACE"
}

ensure_ingress_mirred_v1() {
    local iface=$1 idx
    tc_register_dev "$iface" || return 1
    idx=$(tc_ifindex "$iface") || return 1
    ensure_ifb_root_v1 || return 1
    install_ingress_mirred "$iface" || return 1
    tc_ifb_path_ready "$iface" && [ "$idx" = "$(tc_ifindex "$iface")" ] || return 1
    tc_save_marker "$HNC_DIR/run/tc_ifb_user_$iface.$idx" "$(tc_ifindex "$IFB_IFACE")" || return 1
    echo 'TC_IFB_PATH=verified'
}

# 兼容 Go 原生 HTB 分支：只有创建快照中不存在的类，且精确命中
# HNC 设备标记、掩码、优先级和目标类时，才可据此接管已有的子类。
tc_device_fw_signature() {
    local cid=$1 dump=$2 mid=$1
    [ "$mid" != 100 ] || mid=1
    printf '%s\n' "$dump" | awk -v cid="1:$cid" -v mid="$mid" '
        BEGIN{sig=sprintf("0x%x0000/0xff0000",128+mid)}
        $1=="filter" && / fw /{
            p="";h="";c="";proto=""
            for(i=2;i<NF;i++){
                if($i=="pref"||$i=="prio")p=$(i+1)
                if($i=="protocol")proto=$(i+1)
                if($i=="handle")h=tolower($(i+1))
                if($i=="classid"||$i=="flowid")c=$(i+1)
            }
            gsub(/0x0+/,"0x",h)
            if(c==cid && h==sig && ((p==1 || p==50) && proto~/^(all|ip|ipv6)$/ ||
                (p==3 || p==51) && proto=="ipv6"))found=1
        }
        END{exit !found}'
}

tc_device_class_owned() {
    local dev=$1 cid=$2 idx before classes dump
    case "$cid" in [2-9]|[1-9][0-9]|100) ;; *) return 1 ;; esac
    idx=$(tc_ifindex "$dev") || return 1
    classes=$(tc_class_line "$dev" "$cid") || return 1
    case "$classes " in "class htb 1:$cid parent 1:1 "*) ;; *) return 1 ;; esac
    dump=$(tc_dump_dev qdisc "$dev") || return 1
    printf '%s\n' "$dump" | grep -Eq '^qdisc htb 1: (root|parent 0?:1)( |$)' || return 1
    if [ -f "$HNC_DIR/run/tc_class_owned_$dev.$idx.$cid" ]; then return 0; fi
    before="$HNC_DIR/run/tc_class_before_$dev.$idx"
    if [ -f "$before" ]; then
        [ -r "$before" ] && ! grep -Fxq "1:$cid" "$before" || return 1
    else
        tc_root_marker "$dev" >/dev/null || return 1
    fi
    dump=$(tc filter show dev "$dev" parent 1: 2>/dev/null) || return 1
    tc_device_fw_signature "$cid" "$dump"
}
