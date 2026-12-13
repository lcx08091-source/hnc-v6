#!/system/bin/sh
# 仅由持有 tc_action.lock 的 apply_app_limits.sh 调用。
# 与 v6_app_targets.go 共享接口索引。目标名和 ifindex 只用于查找，
# 不能跳过 tc_htb_owned、tc_app_tree_owned 及精确句柄回读。

al_target_syntax() {
    LC_ALL=C awk '
        NF!=3 || $0!=$1 " " $2 " " $3 || NR>64 ||
        length($1)>32 || $1!~/^(ap[0-9]*|ap_br_[a-z0-9_]+|softap[0-9]+|swlan[0-9]+|wlan(0|[1-9][0-9]*)|wigig[0-9]+|rndis[0-9]+|usb[0-9]+|ncm[0-9]+|bt-pan[0-9]*)$/ ||
        $2!~/^[1-9][0-9]*$/ || $2+0>2147483647 || seen[$2]++ ||
        $3!~/^(active|retire)$/ || $1<=prev {exit 1}
        {prev=$1; print}
        END{if(!NR)exit 1}' "$1"
}

# 生命周期清理成功后，网卡本身可继续存在。标记消失和内核无 HTB 必须
# 同时成立，单次读取失败或残存外部同号队列不能作为成功证据。
al_confirm_detached() {
    local dev=$1 idx=$2 dump path
    for path in "$RUN/tc_ifindex_$dev" "$RUN/tc_root_owned_$dev" "$RUN/tc_mq_child_$dev"; do
        [ ! -e "$path" ] && [ ! -L "$path" ] || return 1
    done
    dump=$(tc qdisc show dev "$dev" 2>/dev/null) || return 1
    printf '%s\n' "$dump" | awk '
        $1=="qdisc" && $4=="root"{root=1}
        $1=="qdisc" && $2=="htb" && $3=="1:"{htb=1}
        END{exit !root||htb}' || return 1
    [ "$idx" = "$(tc_ifindex "$dev")" ]
}

al_saved_parents() {
    [ -s "$AL_TREE_FILE" ] || return 0
    [ "$1" != "$AL_PRIMARY" ] || [ "$AL_PRIMARY_REBUILT" = 0 ] || return 0
    awk -v d="$1" '$1=="DEV" && $2==d && $3~/^([2-9]|[1-9][0-9]|100)$/{print $3}' "$AL_TREE_FILE"
}

# 旧版本未必记录过二级树。先写下已确认父类，避免删除最后一个子类后、
# 恢复直接叶子前中断时找不到设备。恢复时仍需核验设备的实际归属。
al_remember_parents() {
    local parents=$1 saved=$2 cid mid extra="" old=""
    for cid in $parents; do
        if printf '%s\n' "$saved" | grep -Fxq "$cid"; then continue; fi
        mid=$cid
        [ "$mid" != 100 ] || mid=1
        extra="$extra
DEV $IFACE $cid $mid -"
    done
    [ -n "$extra" ] || return 0
    if [ -s "$AL_TREE_FILE" ]; then old=$(cat "$AL_TREE_FILE") || return 1; fi
    if [ -z "$old" ]; then extra=${extra#"
"}; fi
    tc_save_marker "$AL_TREE_FILE" "$old$extra"
}

al_load_targets() {
    local dev idx mode actual enrolled=0 old="" line path
    AL_PRIMARY=$IFACE
    AL_PRIMARY_IDX=$IFACE_IDX
    AL_PRIMARY_REBUILT=0
    AL_TARGET_FILE="$RUN/app_limits.targets"
    AL_RAW=""
    AL_RETIRED=""
    AL_ACTIVE="$IFACE $IFACE_IDX active"
    AL_MULTI=0
    tc_regular_or_missing "$AL_TARGET_FILE" && tc_regular_or_missing "$AL_TREE_FILE" &&
        tc_regular_or_missing "$AL_DEVS_FILE" || return 1
    [ ! -f "$AL_TREE_FILE" ] || [ "$(stat -c %s "$AL_TREE_FILE")" -le 1048576 ] || return 1
    if [ -f "$AL_TARGET_FILE" ]; then
        [ "$(stat -c %s "$AL_TARGET_FILE")" -le 4096 ] || return 1
        AL_RAW=$(al_target_syntax "$AL_TARGET_FILE") || return 1
        printf '%s\n' "$AL_RAW" | cmp -s - "$AL_TARGET_FILE" || return 1
        old=$AL_RAW
        if printf '%s\n' "$old" | grep -Fxq "$AL_ACTIVE"; then enrolled=1; fi
    else
        # 老版本的原生恢复可能不写 .devs。仅寻找同代、仍有应用类的 HNC
        # 根。旧记录没有活动口证明，只可回收，不据此新增队列或转发入口。
        for path in "$RUN"/tc_ifindex_*; do
            [ -f "$path" ] || continue
            dev=${path##*/tc_ifindex_}
            [ "$dev" != "$IFACE" ] && [ "$dev" != ifb0 ] || continue
            idx=$(tc_marker_value "$path") || continue
            line=$(printf '%s %s retire\n' "$dev" "$idx" | al_target_syntax -) || continue
            old="$old$line
"
        done
    fi
    while read -r dev idx mode; do
        [ -n "$dev" ] || continue
        if [ "$dev" = "$IFACE" ]; then
            [ "$idx" = "$IFACE_IDX" ] || AL_PRIMARY_REBUILT=1
            continue
        fi
        if ! actual=$(tc_ifindex "$dev"); then
            tc_missing_dev "$dev" && continue
            return 1
        fi
        [ "$idx" = "$actual" ] || continue
        if al_confirm_detached "$dev" "$idx"; then continue; fi
        if [ "$mode" = active ] && [ "$enrolled" = 1 ]; then
            tc_htb_owned "$dev" || return 1
            AL_MULTI=1
            AL_ACTIVE="$AL_ACTIVE
$dev $idx active"
        else
            # 被清理过的旧口可能已无 HNC 根。只有读到确实无目标才可略过。
            line=$(tc class show dev "$dev" 2>/dev/null) || return 1
            [ "$idx" = "$(tc_ifindex "$dev")" ] || return 1
            line=$(printf '%s\n' "$line" | al_candidates) || return 1
            [ -n "$line" ] || line=$(al_saved_parents "$dev") || return 1
            [ -n "$line" ] || continue
            tc_htb_owned "$dev" || return 1
            AL_RETIRED="$AL_RETIRED$dev $idx retire
"
        fi
    done <<AL_OLD
$old
AL_OLD
    AL_LIVE=$(printf '%s\n' "$AL_ACTIVE" | LC_ALL=C sort) || return 1
    AL_ALL=$(printf '%s\n%s' "$AL_ACTIVE" "$AL_RETIRED" | LC_ALL=C sort) || return 1
    if [ -n "$AL_RAW" ] || [ -n "$AL_RETIRED" ]; then
        printf '%s\n' "$AL_ALL" | al_target_syntax - >/dev/null || return 1
        if [ "$AL_RAW" != "$AL_ALL" ] || [ -n "$AL_RETIRED" ]; then HAD_DIRTY=1; fi
    fi
}

# 在拆任何入口之前查清所有下游。清理失败时旧索引保留，下一轮可重试。
al_preflight_targets() {
    local IFACE IFACE_IDX mode
    if [ "$AL_MULTI" != 1 ] && [ -z "$AL_RETIRED" ]; then
        IFACE=$AL_PRIMARY
        IFACE_IDX=$AL_PRIMARY_IDX
        # 单口也须在拆 iptables 入口前识别读失败及外来同号类。
        # 稳态命中已核验的快照时不进入本函数。
        reset_tc_app_limits check
        return $?
    fi
    while read -r IFACE IFACE_IDX mode; do
        al_still_owned && tc_htb_owned "$IFACE" && reset_tc_app_limits check || return 1
    done <<AL_CHECK
$AL_ALL
AL_CHECK
    al_verify_bindings || return 1
    if [ "$AL_ALL" != "$AL_RAW" ]; then
        tc_save_marker "$AL_TARGET_FILE" "$AL_ALL" || return 1
        AL_RAW=$AL_ALL
    fi
}

al_reset_targets() {
    local IFACE IFACE_IDX mode restore=$1 action cid
    AL_PREVIOUS=""
    # 旧版本可能只有设备表。读取失败或补叶中断时仍需保留，不能先拆保护。
    # 在同一把 tc_action.lock 下，ensure_class 读内核实际子类决定是否补叶。
    while read -r IFACE IFACE_IDX mode; do
        action=$restore
        [ "$mode" != retire ] || action=1
        reset_tc_app_limits "$action" || return 1
        if [ "$action" = 0 ]; then
            for cid in $LAST_RESET_DEVS; do
                AL_PREVIOUS="$AL_PREVIOUS$IFACE $IFACE_IDX $cid
"
            done
        fi
    done <<AL_RESET_ALL
$AL_ALL
AL_RESET_ALL
    # 重建时由调用方在核验新树后原子替换；撤销时须确认所有接口仍是这一代。
    [ "$restore" != 0 ] || return 0
    IFACE=$AL_PRIMARY
    IFACE_IDX=$AL_PRIMARY_IDX
    al_still_owned && al_verify_bindings &&
        tc_app_snapshot_current "$AL_DEVS_FILE" "$AL_INPUT/app_limits.devs" &&
        tc_app_state_safe "$AL_TREE_FILE" && rm -f "$AL_TREE_FILE" "$AL_DEVS_FILE"
}

al_restore_unused_leaves() {
    local IFACE IFACE_IDX cid
    while read -r IFACE IFACE_IDX cid; do
        [ -n "$cid" ] || continue
        if ! grep -Fxq "$IFACE $cid" "$DEVS_TMP"; then
            restore_device_leaf "$cid" || return 1
        fi
    done <<AL_PREVIOUS_ROWS
$AL_PREVIOUS
AL_PREVIOUS_ROWS
}

al_verify_bindings() {
    local dev idx mode
    while read -r dev idx mode; do
        [ "$idx" = "$(tc_ifindex "$dev")" ] || return 1
    done <<AL_FINISH
$AL_ALL
AL_FINISH
}

al_finish_targets() {
    al_still_owned || return 1
    [ -n "$AL_RAW" ] || return 0
    al_verify_bindings || return 1
    if [ ! -s "$LIMITS_FLAT" ]; then
        rm -f "$AL_TARGET_FILE"
    elif [ "$AL_RAW" != "$AL_LIVE" ]; then
        tc_save_marker "$AL_TARGET_FILE" "$AL_LIVE"
    fi
}

# 单口保留原来的签名格式。并管时一行一个接口及其代次，允许两口父类
# 有不同的实际 ceil，也允许其中一口已由三档 QoS 接管兜底类。
al_all_classes_alive() {
    local sig=${1:-} IFACE=$AL_PRIMARY IFACE_IDX=$AL_PRIMARY_IDX mode row expected=""
    [ -n "$sig" ] || sig=$(cat "$APP_SIG_FILE" 2>/dev/null) || return 1
    [ -n "$sig" ] || return 1
    if [ "$AL_MULTI" = 0 ]; then app_classes_alive "$sig"; return $?; fi
    while read -r IFACE IFACE_IDX mode; do
        row=$(printf '%s\n' "$sig" | awk -v d="$IFACE" -v i="$IFACE_IDX" '
            $1==d && $2==i && NF==3 {print $3; n++}
            END{exit n!=1}') || return 1
        app_classes_alive "$row" || return 1
        expected="$expected$IFACE $IFACE_IDX $row
"
    done <<AL_SIGS
$AL_ACTIVE
AL_SIGS
    [ "$expected" = "$sig
" ]
}

# 每个接口分别按现有客户端规则筛选。仅当不同快照的槽号和策略一致时
# 才合并在线集合；地址只在能证明其归属的接口生成 -d 或 u32。
al_load_clients() {
    local IFACE IFACE_IDX mode rows="" net6="" merged
    while read -r IFACE IFACE_IDX mode; do
        al_still_owned && al_read_neighbours && load_limit_clients || return 1
        [ "$AL_MULTI" = 1 ] || return 0
        rows="$rows$(printf '%s\n' "$LIMIT_CLIENTS" | awk -v d="$IFACE" '$1=="client"{print d,$0}')
"
        net6="$net6$(printf '%s\n' "$V6_NEIGH_SORTED" | awk -v d="$IFACE" 'NF==2{print d,$0}')
"
    done <<AL_LIVE_ROWS
$AL_ACTIVE
AL_LIVE_ROWS
    merged=$(printf '%s' "$rows" | awk '
        NF==11{
            m=$3
            key=$6 FS $7 FS $8 FS $9 FS $10 FS $11
            if((m in policy) && policy[m]!=key)bad=1
            policy[m]=key
            count[m]++
            if(!$5)next
            if(m in src && ip[m]!=$4)bad=1
            # 历史设备表可能没有 iface。MAC 可用于两口，上次 IPv4 不能猜属主。
            if(m in src && src[m]!=$1)src[m]="-"
            if(!(m in src)){src[m]=$1;ip[m]=$4}
            if($4!="-"){
                if(($4 in owner)&&owner[$4]!=m)ambiguous[$4]=1
                owner[$4]=m
            }
        }
        END{
            for(m in policy){
                if(count[m]!=n)bad=1
                online=(m in src)&&!ambiguous[ip[m]]
                print "client",m,(online?ip[m]:"-"),online+0,policy[m],(online?src[m]:"-")
            }
            exit bad+0
        }' n="$(printf '%s\n' "$AL_ACTIVE" | wc -l)") || return 1
    LIMIT_CLIENTS=$(printf '%s\n' "$merged" | awk 'NF==11{NF=10;print}')
    DEV_MAC_IP_MAP=$(printf '%s\n' "$merged" | awk '$4==1 && $3!="-"{print $2,$3,$11}' | sort)
    V6_NEIGH_SORTED=$(printf '%s' "$net6" | awk '
        NF==3{
            if(($2 in owner) && (owner[$2]!=$3||dev[$2]!=$1))bad[$2]=1
            owner[$2]=$3;dev[$2]=$1
        }
        END{for(i in owner)if(!bad[i])print i,owner[i],dev[i]}' | sort)
}

al_device_address() {
    printf '%s\n' "$1" | awk -v m="$2" -v d="$IFACE" -v col="$3" '$col==m&&$3==d{print $(3-col); if(++n==8)exit}'
}
