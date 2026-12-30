#!/system/bin/sh
# 仅由 tc_manager 在 tc_action.lock 内调用。对每个方向先读取完整状态，
# 全部预检后再写；背景池最后收窄。读回不符按旧快照补偿，不删除整组 pref。
# 只收没有设备有效位的 Tier 1 标记；0x00800000 置位时必须继续设备分类。
# 仅改变 TC 的匹配掩码，mangle 和 clsact 的打标协议不变。
VE_SIG=0x01000000/0x03800000
VE_OLD_SIG=0x01000000/0x03000000

# 输出 idx 根ceil 背景rate 背景ceil 背景prio 特快rate 特快ceil 叶子 协议4 协议6 旧协议4。
# 旧掩码在相应协议前加 old.，确保两个方向、两族都能独立迁移或恢复。
# 上限均为整数 kbit/s。保底另允许总控的精确值 512bit，不能四舍五入为 1kbit。
# 缺少类/叶子/过滤器用 0 或 - 表示，绝不以默认 1G 推断根。
ve_read() {
    local dev=$1 idx own=0 marker classes leaves filters out
    if ! idx=$(tc_ifindex "$dev"); then
        tc_missing_dev "$dev" || return 1
        echo -
        return
    fi
    marker="$HNC_DIR/run/tc_class_owned_$dev.$idx.8010"
    if [ -e "$marker" ] || [ -L "$marker" ]; then
        [ "$(tc_marker_value "$marker")" = 8010 ] || return 1
        own=1
    fi
    if ! tc_root_marker "$dev" >/dev/null; then
        [ "$own" = 0 ] || return 1
        echo -
        return
    fi
    tc_htb_owned "$dev" || return 1
    classes=$(tc_dump_dev class "$dev") && leaves=$(tc_dump_dev qdisc "$dev") &&
        filters=$(tc filter show dev "$dev" parent 1: 2>/dev/null) || return 1
    out=$(printf '%s\n' "$classes" "$leaves" "$filters" |
        awk -v idx="$idx" -v own="$own" -v up="$([ "$dev" = "$IFB_IFACE" ] && echo 1 || echo 0)" "$TC_LEAF_AWK"'
        function kb(s,guaranteed,    n){
            s=tolower(s)
            if(s!~/^[0-9]+([.][0-9]+)?[kmg]?bit$/)return 0
            n=s*(s~/gbit$/?1000000:s~/mbit$/?1000:s~/kbit$/?1:0.001)
            if(guaranteed && n==0.512)return n
            if(n<1 || n>10000000 || n!=int(n))return 0
            return n
        }
        function floor_value(n){return n==0.512?"512bit":sprintf("%.0f",n)}
        BEGIN{leaf=v4=v6=old="-"; e=ec=0}
        $1=="class" {
            if($4=="parent" && ($5=="1:8010" || $5=="1:9999"))bad=1
            if($4=="parent" && $5=="1:10")child=1
            if($3=="1:10"){legacy=($2=="htb" && $4=="parent" && $5=="1:1"); next}
            if($3!~/^1:(1|9999|8010)$/)next
            if($2!="htb" || seen[$3]++ || ($3!="1:1" && ($4!="parent" || $5!="1:1")))bad=1
            r=c=0; p=""
            for(i=4;i<NF;i++){
                if($i=="rate")r=kb($(i+1),$3!="1:1")
                if($i=="ceil")c=kb($(i+1))
                if($i=="prio")p=$(i+1)
            }
            if(!r || c<r)bad=1
            if($3=="1:1"){root=c; next}
            if(p!~/^[0-7]$/)bad=1
            if($3=="1:9999"){bg=r; bc=c; bp=p}
            else {e=r; ec=c; if(p!=0)bad=1}
        }
        $1=="qdisc" {
            if($3==(up?"8110:":"8010:") && ($4!="parent" || $5!="1:8010"))bad=1
            if($4!="parent")next
            if($5=="1:10")oldleaf=($3==(up?"1110:":"1010:") && $2=="fq_codel")
            if($5!="1:8010" && $5!="1:9999")next
            if(q[$5]++ || !leaf_allowed(substr($5,3),$2,$3,up))bad=1
            if($5=="1:8010" && $3!="0:"){
                if($2!~/^(fq_codel|cake|fq|sfq|pfifo)$/)bad=1
                leaf=$2
            }
        }
        $1=="filter" {
            slot=0; pref=h=pr=flow=""; fw=chain=0
            for(i=2;i<=NF;i++){
                if($i=="fw")fw=1
                if($i=="chain")chain=$(i+1)
                if($i=="pref"||$i=="prio")pref=$(i+1)
                if($i=="protocol")pr=$(i+1)
                if($i=="handle")h=tolower($(i+1))
                if($i=="classid"||$i=="flowid")flow=$(i+1)
            }
            gsub(/0x0+/,"0x",h)
            previous=(h=="0x1000000/0x3000000")
            hit=(previous || h=="0x1000000/0x3800000")
            if(flow=="1:10" && !previous)other10=1
            if(pref!=4 && pref!=5 && flow!="1:8010" && !(pref==2 && hit))next
            slot=1
            if(!fw || chain!=0 || / (action|police|indev) /){bad=1; next}
            if(h=="" && flow=="")next
            if(!hit){bad=1; next}
            if(pref==4 && pr~/^(ip|all)$/ && flow=="1:8010" && v4=="-")v4=(previous?"old.":"") pr
            else if(pref==5 && pr=="ipv6" && flow=="1:8010" && v6=="-")v6=(previous?"old.":"") pr
            else if(pref==2 && pr~/^(ip|all)$/ && flow=="1:10" && previous && old=="-")old=pr
            else if(pref==4 && pr=="ipv6" && flow=="1:10" && previous && !old6)old6=1
            else bad=1
            next
        }
        slot && /(^|[[:space:]])(action|police|indev)[[:space:]]/{bad=1}
        END{
            if(bad || !root || !bg || (!e && leaf!="-"))exit 1
            if(!own && (e || v4!="-" || v6!="-") && (!e || leaf=="-" || v4=="-" || v6=="-"))exit 1
            if((old!="-" || old6) && (!legacy || !oldleaf || other10 || child || old=="-" || !old6))exit 1
            printf "%s %.0f %s %.0f %s %s %.0f %s %s %s %s\n",idx,root,floor_value(bg),bc,bp,floor_value(e),ec,leaf,v4,v6,old
        }') || return 1
    [ "$idx" = "$(tc_ifindex "$dev")" ] || return 1
    printf '%s\n' "$out"
}

ve_guard() {
    tc_lock_verify && [ "$(tc_ifindex "$1")" = "$2" ] && tc_root_marker "$1" >/dev/null
}

ve_fw() {
    local op=$1 dev=$2 proto=$3 pref=$4 cid=$5 sig=$VE_SIG
    case "$cid:$proto" in
        10:*|8010:old.*) sig=$VE_OLD_SIG; proto=${proto#old.} ;;
    esac
    case "$proto" in ip|ipv6|all) ;; *) return 1 ;; esac
    if [ "$op" = add ]; then
        tc filter add dev "$dev" parent 1: protocol "$proto" prio "$pref" handle "$sig" fw flowid "1:$cid"
    else
        tc filter del dev "$dev" parent 1: protocol "$proto" prio "$pref" handle "$sig" fw
    fi
}

# fw 在同一优先级不允许混用掩码。只在精确删除并确认该槽已空后安装新规则。
# 回滚使用快照中的原协议及原掩码，绝不按 pref 清整个分类器。
ve_fw_update() {
    local dev=$1 idx=$2 pref=$3 from=$4 target=$5 now
    if [ "$target" = either ]; then
        case "$from" in
            all|ip) return 0 ;;
            old.all|old.ip) target=${from#old.} ;;
        esac
    fi
    [ "$target" != "$from" ] || return 0
    if [ "$from" != - ]; then
        ve_guard "$dev" "$idx" && ve_fw del "$dev" "$from" "$pref" 8010 || return 1
        [ "$target" != - ] || return 0
        now=$(ve_read "$dev") || return 1
        set -- $now
        [ "$#" = 11 ] || return 1
        case "$pref" in 4) [ "$9" = - ] || return 1 ;; 5) [ "${10}" = - ] || return 1 ;; esac
    fi
    ve_guard "$dev" "$idx" || return 1
    if [ "$target" = either ]; then
        ve_fw add "$dev" all "$pref" 8010 2>/dev/null || ve_fw add "$dev" ip "$pref" 8010
    else
        ve_fw add "$dev" "$target" "$pref" 8010
    fi
}

# 老版 1:10 与设备槽重叠。必须同时有完整旧过滤器、方向特定叶子、无设备归属。
ve_legacy_free() {
    local dev=$1 idx=$2 path inner plan
    path="$HNC_DIR/run/tc_class_owned_$dev.$idx.10"
    [ ! -e "$path" ] && [ ! -L "$path" ] && [ -s "$RULES_FILE" ] || return 1
    plan=$(sh "$HNC_DIR/bin/tc_restore_plan.sh" - --slots) || return 1
    printf '%s\n' "$plan" | awk '$1=="client" && $5==10 {occupied=1} END{exit occupied?1:0}' || return 1
    inner=$(tc filter show dev "$dev" parent 1:10 2>/dev/null) && [ -z "$inner" ]
}

ve_legacy_check() {
    [ "$2" != - ] && [ "${2##* }" != - ] || return 0
    ve_legacy_free "$1" "${2%% *}"
}

ve_migrate() {
    local dev=$1 orig=$2 idx proto now oldline current
    [ "$orig" != - ] && [ "${orig##* }" != - ] || return 0
    idx=${orig%% *}; proto=${orig##* }
    ve_guard "$dev" "$idx" && ve_legacy_free "$dev" "$idx" && [ "$(ve_read "$dev")" = "$orig" ] || return 1
    oldline=$(tc_class_line "$dev" 10) && [ -n "$oldline" ] || return 1
    ve_fw del "$dev" ipv6 4 10 || return 1
    if ve_fw del "$dev" "$proto" 2 10; then
        if tc class del dev "$dev" parent 1:1 classid 1:10 &&
            now=$(ve_read "$dev") && [ "$now" = "${orig% *} -" ] &&
            [ -z "$(tc_class_line "$dev" 10 || echo unknown)" ]; then
            return 0
        fi
        # 拒删或假 ACK 时确认还是原类才允许补回原过滤器。
        ve_guard "$dev" "$idx" && current=$(tc_class_line "$dev" 10) && [ "$oldline" = "$current" ] || return 1
        ve_fw add "$dev" "$proto" 2 10 || log_error "Vector: legacy filter recovery failed: $dev"
    fi
    if ! ve_fw add "$dev" ipv6 4 10 || [ "$(ve_read "$dev")" != "$orig" ]; then
        log_error "Vector: legacy filter recovery unverified: $dev"
    fi
    return 1
}

ve_target() {
    local dev=$1 snap=$2 mode=$3 pct=$4 kb=$5 root bg exp cap=250000 shared=0
    if [ "$snap" = - ]; then [ "$mode" = off ] || return 1; echo -; return; fi
    set -- $snap
    root=$2
    # 由本方向的已核验默认类判断，1G 也可能是用户显式设置的总限速。
    if [ "$3" = 512bit ]; then shared=1; fi
    if [ "$mode" = off ]; then
        if [ "$6" = 0 ] && [ "$9" = - ] && [ "${10}" = - ] && [ "${11}" = - ] &&
            [ ! -f "$HNC_DIR/run/tc_class_owned_$dev.$1.8010" ]; then
            echo "$snap"
        elif [ "$shared" = 1 ]; then
            # 根负责总上限。不能把此时的 1M/10M 固化到撤限后的默认队列。
            echo "$1 $root 512bit 1000000 3 0 0 - - - -"
        else
            [ "$3" = "$4" ] || return 1
            echo "$1 $root $root $root 0 0 0 - - - -"
        fi
        return
    fi
    [ "$shared" = 1 ] || [ "$3" = "$4" ] || return 1
    if [ "$pct" = kbps ]; then
        if [ "$kb" = 0 ]; then bg=$root
        else
            [ "$kb" -ge $((root*50/100)) ] && [ "$kb" -le $((root*98/100)) ] || return 1
            bg=$kb
        fi
    elif [ "$dev" = "$IFB_IFACE" ] && [ "$shared" != 1 ] && ! _ve_up_shaper_active "$root"; then
        bg=$root
    else
        bg=$((root*pct/100))
    fi
    if [ "$shared" = 1 ]; then
        echo "$1 $root 512bit $bg 7 512bit $root best either ipv6 -"
        return
    fi
    [ "$dev" != "$IFB_IFACE" ] || cap=100000
    exp=$((root/4))
    [ "$exp" -ge 20000 ] || exp=20000
    [ "$exp" -le "$cap" ] || exp=$cap
    [ "$exp" -le "$root" ] || exp=$root
    echo "$1 $root $bg $bg 7 $exp $root best either ipv6 -"
}

ve_match() {
    local got=$1 want=$2 leaf proto
    [ "$got" != "$want" ] || return 0
    case "$want" in *" best either ipv6 -") ;; *) return 1 ;; esac
    set -- $got
    [ "$#" = 11 ] || return 1
    leaf=$8; proto=$9
    [ "$leaf" != - ] && { [ "$proto" = all ] || [ "$proto" = ip ]; } &&
        [ "$got" = "${want% best either ipv6 -} $leaf $proto ipv6 -" ]
}

ve_leaf() {
    local dev=$1 want=$2 handle=8010 k
    [ "$dev" != "$IFB_IFACE" ] || handle=8110
    [ "$want" != best ] || want="fq_codel fq sfq pfifo"
    for k in $want; do
        case "$k" in
            fq_codel) set -- fq_codel target 2ms interval 40ms quantum 300 limit 512 ;;
            cake) set -- cake besteffort ;;
            fq) set -- fq limit 512 ;;
            sfq) set -- sfq perturb 10 ;;
            pfifo) set -- pfifo limit 64 ;;
            *) return 1 ;;
        esac
        tc qdisc replace dev "$dev" parent 1:8010 handle "$handle:" "$@" 2>/dev/null && return 0
    done
    return 1
}

ve_set_bg() {
    local dev=$1 rate=$2 ceil=$3 prio=$4 burst cburst quantum
    cburst=$(burst_for_rate "${ceil}kbit") || return 1
    if [ "$rate" = 512bit ]; then
        quantum=$(quantum_for_rate "${ceil}kbit") && [ -n "$quantum" ] || return 1
        tc class change dev "$dev" parent 1:1 classid 1:9999 htb rate 512bit ceil "${ceil}kbit" \
            burst 1600b cburst "$cburst" prio "$prio" quantum "$quantum"
    else
        burst=$cburst
        [ "$rate" = "$ceil" ] || burst=$(burst_for_rate "${rate}kbit") || return 1
        tc class change dev "$dev" parent 1:1 classid 1:9999 htb rate "${rate}kbit" ceil "${ceil}kbit" \
            burst "$burst" cburst "$cburst" prio "$prio"
    fi
}

ve_apply() {
    local dev=$1 from=$2 target=$3 now inner idx bg rate ceil leaf proto v6 op burst=64k cburst=200k guaranteed
    [ "$from" != - ] || [ "$target" = - ] || return 1
    [ "$from" != - ] || return 0
    set -- $from
    idx=$1; bg="$3 $4 $5"; rate=$6; ceil=$7; leaf=$8; proto=$9; v6=${10}
    set -- $target
    [ "$1" = "$idx" ] && ve_guard "$dev" "$idx" || return 1
    if ve_match "$from" "$target"; then return 0; fi
    [ "$(ve_read "$dev")" = "$from" ] || return 1
    if [ "$rate" != 0 ]; then
        inner=$(tc filter show dev "$dev" parent 1:8010 2>/dev/null) && [ -z "$inner" ] || return 1
        tc_class_owner "$dev" 8010 add || return 1
    fi
    if [ "$6" != 0 ] && { [ "$6" != "$rate" ] || [ "$7" != "$ceil" ]; }; then
        [ "$dev" != "$IFB_IFACE" ] || burst=32k
        guaranteed=${6}kbit
        if [ "$6" = 512bit ]; then
            guaranteed=512bit
            burst=1600b
            cburst=$(burst_for_rate "${7}kbit") || return 1
        fi
        if [ "$rate" = 0 ]; then op=add; else op=change; fi
        tc class "$op" dev "$dev" parent 1:1 classid 1:8010 htb rate "$guaranteed" ceil "${7}kbit" \
            burst "$burst" cburst "$cburst" prio 0 quantum 1514 || return 1
        if [ "$op" = add ]; then
            class_exists "$dev" 8010 && ve_guard "$dev" "$idx" || return 1
            if ! tc_class_owner "$dev" 8010 add; then
                tc class del dev "$dev" parent 1:1 classid 1:8010 || log_error "Vector: marker and cleanup failed: $dev"
                return 1
            fi
        fi
    fi
    if [ "$8" != - ] && [ "$leaf" = - ]; then ve_leaf "$dev" "$8" || return 1; fi
    ve_fw_update "$dev" "$idx" 4 "$proto" "$9" &&
        ve_fw_update "$dev" "$idx" 5 "$v6" "${10}" || return 1
    if [ "$6" = 0 ] && [ "$rate" != 0 ]; then
        # 不先删叶子，class 删除失败时原叶子必须仍可使用。
        now=$(ve_read "$dev") && ve_guard "$dev" "$idx" || return 1
        case "$now" in *" - - -") ;; *) return 1 ;; esac
        tc class del dev "$dev" parent 1:1 classid 1:8010 || return 1
    fi
    if [ "$bg" != "$3 $4 $5" ]; then
        ve_guard "$dev" "$idx" && ve_set_bg "$dev" "$3" "$4" "$5" || return 1
    fi
    now=$(ve_read "$dev") && ve_match "$now" "$target"
}

ve_restore() {
    local now
    now=$(ve_read "$1") && ve_apply "$1" "$now" "$2" || return 1
    ve_finish "$1" "$2"
}

ve_finish() {
    local dev=$1 state=$2
    [ "$state" != - ] || return 0
    set -- $state
    [ "$6" != 0 ] || { ve_guard "$dev" "$1" && tc_class_owner "$dev" 8010 del; }
}

ve_pct() {
    local f val
    for f in "$HNC_DIR/data/vector_express.json" "$HNC_DIR/run/vector_express_state.json"; do
        [ -f "$f" ] && [ ! -L "$f" ] || continue
        val=$(tr -d '\r\n\t ' < "$f" | awk '
            { for(i=1;i<=3;i++) {
                k=(i==1?"\"bg_ceil_pct\":":i==2?"\"bg_pct\":":"\"bg_pool_ceil_pct\":")
                if(i==3 && index($0,"\"active\":false"))continue
                p=index($0,k)
                if(p && substr($0,p+length(k),3)~/^([5-8][0-9]|9[0-8])[,}]/){
                    print substr($0,p+length(k),2);exit
                }
            }}')
        if [ -n "$val" ]; then echo "$val"; return; fi
    done
    echo 85
}

ve_uint() {
    case "$1" in ''|0?*|*[!0-9]*) return 1 ;; esac
    [ "${#1}" -le 8 ] && [ "$1" -le 10000000 ]
}

# IFB 先于 PREROUTING/FORWARD，普通 iptables 打标赶不上这一方向。
# 只有经核实的 clsact ingress 先对实时流量打标、随后再导流，fw 才可匹配。
ve_up_ready() {
    local dev=$1 dump first idx ifbidx last=2 guard="$HNC_DIR/bin/hnc_offload_guard.sh"
    [ -s "$guard" ] && [ ! -L "$guard" ] || return 1
    idx=$(tc_ifindex "$dev") && ifbidx=$(tc_ifindex "$IFB_IFACE") &&
        tc_ifb_path_ready "$dev" || return 1
    dump=$(tc_ingress_dump "$dev") && first=$(tc_read_mirred "$dump" 2) || return 1
    case "$first" in
        'all matchall') ;;
        'ip u32') [ "$(tc_read_mirred "$dump" 3)" = 'ipv6 u32' ] || return 1; last=3 ;;
        *) return 1 ;;
    esac
    # ctl 以 netlink 校验真实程序、map 和代次。文本读回额外排除导流前的
    # 外部动作、非零链和 skip_sw；部分 Android tc 不显示 BPF 的扩展字段。
    printf '%s\n' "$dump" | awk -v last="$last" '
        $1=="filter"{
            p=h=proto=kind=""; chain=0
            for(i=2;i<=NF;i++){
                if($i=="pref" || $i=="prio")p=$(i+1)
                if($i=="protocol")proto=$(i+1)
                if($i=="chain")chain=$(i+1)
                if($i=="handle")h=tolower($(i+1))
                if($i=="bpf")kind=$i
            }
            if(p!~/^[1-9][0-9]*$/)exit 1
            if(p==1){
                if(proto!="all" || kind!="bpf")exit 1
                if(h!="" && (h!~/^(0x0*)?1$/ || ++bpf>1 ||
                    (/ direct-action( |$)/ && !/ hnc_clsact direct-action( |$)/)))exit 1
            }
        }
        p<=last && (chain!=0 || /(^|[[:space:]])skip_sw([[:space:]]|$)/){exit 1}
        p<=last && /action order/ && (p==1 || !/action order 1: mirred/){exit 1}
    ' || return 1
    sh "$guard" clsact_verify "$dev" >/dev/null &&
        [ "$(tc_ifindex "$dev")" = "$idx" ] && [ "$(tc_ifindex "$IFB_IFACE")" = "$ifbidx" ]
}

set_vector_express() {
    local iface=$1 mode=$2 pct=$3 down=${4:-} up=${5:-}
    local down_old up_old down_goal up_goal up_mode=off status=off rc=0 failed=0
    tc_valid_iface "$iface" && [ "$iface" != "$IFB_IFACE" ] || return 1
    case "$mode" in on|off) ;; *) return 1 ;; esac
    if [ "$pct" = kbps ]; then
        [ "$#" = 5 ] && ve_uint "$down" && ve_uint "$up" || return 1
        [ "$mode" = on ] || [ "$down$up" = 00 ] || return 1
    else
        [ "$#" -le 3 ] || return 1
        if [ "$mode" = on ]; then
            [ -n "$pct" ] || pct=$(ve_pct)
            ve_uint "$pct" && [ "$pct" -ge 50 ] && [ "$pct" -le 98 ] || return 1
        else
            case "$pct" in ''|100|[5-8][0-9]|9[0-8]) ;; *) return 1 ;; esac
        fi
    fi
    down_old=$(ve_read "$iface") && up_old=$(ve_read "$IFB_IFACE") || return 14
    if [ "$mode" = on ]; then
        if [ "$up_old" != - ] && ve_up_ready "$iface"; then
            up_mode=on
            status=full
        else
            status=down_only
            rc=8
        fi
    fi
    down_goal=$(ve_target "$iface" "$down_old" "$mode" "$pct" "$down") &&
        up_goal=$(ve_target "$IFB_IFACE" "$up_old" "$up_mode" "$pct" "$up") || return 14
    # 一次性老版本迁移独立于新队列事务。移除后仅回到无特快队列状态。
    if ! ve_legacy_check "$iface" "$down_old" || ! ve_legacy_check "$IFB_IFACE" "$up_old" ||
        ! ve_migrate "$iface" "$down_old" || ! ve_migrate "$IFB_IFACE" "$up_old"; then
        log_error "Vector: legacy Express conflict or incomplete migration"
        return 14
    fi
    [ "$down_old" = - ] || down_old="${down_old% *} -"
    [ "$up_old" = - ] || up_old="${up_old% *} -"
    if ! ve_apply "$iface" "$down_old" "$down_goal" ||
        ! ve_apply "$IFB_IFACE" "$up_old" "$up_goal" ||
        { [ "$up_mode" = on ] && ! ve_up_ready "$iface"; } ||
        ! ve_match "$(ve_read "$iface")" "$down_goal" || ! ve_match "$(ve_read "$IFB_IFACE")" "$up_goal" ||
        ! ve_finish "$iface" "$down_goal" || ! ve_finish "$IFB_IFACE" "$up_goal"; then
        ve_restore "$IFB_IFACE" "$up_old" || failed=1
        ve_restore "$iface" "$down_old" || failed=1
        if [ "$failed" = 1 ]; then
            echo VECTOR_ROLLBACK=unverified
            log_error "Vector: rollback unverified"
        else
            echo VECTOR_ROLLBACK=verified
        fi
        return 14
    fi
    echo "VECTOR_EXPRESS=$mode"
    echo "VECTOR_APPLY_MODE=$status"
    echo "VECTOR_VERIFY=verified"
    return "$rc"
}
