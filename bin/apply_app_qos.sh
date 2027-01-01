#!/system/bin/sh
# apply_app_qos.sh — HNC v6.0.0: 应用感知三档 fq_codel QoS 双栈引擎 (32位正交位域 + 单应用限速无损共存 + tc_action 协同锁)
#
# 正交契约 (T2 第 1 & 8 项):
#   - [25:24] 0x03000000: Tier 1 实时档 0x01000000/0x03000000 (prio 0, 50% rate)
#                         Tier 2 交互默认档 0x00000000/0x03000000 (prio 1, 35% rate, 逐父类默认分类器)
#                         Tier 3 后台大流档 0x03000000/0x03000000 (prio 2, 15% rate)
#   - parent 1:<cid> 二级 fw 过滤器挂于 prio 5/6, 让同设备的单应用限速 app_limits (prio 1/3, 0xfc000000) 优先匹配;
#   - iptables 打标前判 -m mark --mark 0x0/0xfc000000, 跳过已被单应用限速打标的包;
#   - 拆除/更新时若该设备仍有 app_limits 活跃 (run/app_limits.devs), 绝不盲删 prio 1, 并在拆除 app_qos 后自动补回 1:9eXX 默认兜底子类!
#   - 五锁统一协议: 修改内核 tc 队列树期间协调获取 run/tc_action.lock (兼容 HNC_TC_LOCK_HELD 父子重入与超时防死锁)。

[ -z "$HNC_SKIP_PATH_HARDENING" ] && [ -z "$HNC_TEST_MODE" ] && \
    export PATH=/system/bin:/system/xbin:/vendor/bin:$PATH:/data/local/hnc/bin

HNC_DIR=${HNC_DIR:-/data/local/hnc}
if [ -f "$HNC_DIR/bin/hnc_env.sh" ]; then
    . "$HNC_DIR/bin/hnc_env.sh"
elif [ -f "${0%/*}/hnc_env.sh" ]; then
    . "${0%/*}/hnc_env.sh"
fi
# 私有快照内生成的文件随后会原子发布到 run，不能继承调用者的宽松权限。
umask 077
RUN="$HNC_DIR/run"
PLAN="$RUN/app_qos.plan"
STATE="$RUN/app_qos.state"
PENDING="$RUN/app_qos.pending"
SIG="$RUN/app_qos.sig"
BINDINGS="$RUN/app_qos.bindings"
PROFILE="$RUN/app_qos.profile"
LOG="$HNC_DIR/logs/app_qos.log"
TCM="$HNC_DIR/bin/tc_manager.sh"

if [ -f "${0%/*}/tc_ownership.sh" ]; then
    . "${0%/*}/tc_ownership.sh"
else
    . "$HNC_DIR/bin/tc_ownership.sh"
fi

tc_bind_iproute "$HNC_DIR" || exit 14

if [ -f "${0%/*}/app_tree_ownership.sh" ]; then
    . "${0%/*}/app_tree_ownership.sh"
else
    . "$HNC_DIR/bin/app_tree_ownership.sh"
fi

if [ -f "${0%/*}/tc_rate_calc.sh" ]; then
    . "${0%/*}/tc_rate_calc.sh"
else
    . "$HNC_DIR/bin/tc_rate_calc.sh"
fi

if [ -f "$HNC_DIR/bin/hnc_constants.sh" ]; then
    . "$HNC_DIR/bin/hnc_constants.sh"
elif [ -f "${0%/*}/hnc_constants.sh" ]; then
    . "${0%/*}/hnc_constants.sh"
fi
command -v hnc_dev_mark_hex >/dev/null 2>&1 || {
    hnc_dev_mark_hex() { printf '0x%08x\n' $(( 0x00800000 | ($1 << 16) )); }
}

CHAIN=HNC_APP_QOS
CHAIN_IP=HNC_APP_QOS_IP
CHAIN_MARK=HNC_APP_QOS_MARK
DEV_MASK="${HNC_MARK_MASK:-0x00ff0000}"
TIER_MASK="${HNC_QOS_MASK:-0x03000000}"
TIER_RT="${HNC_QOS_TIER1:-0x01000000}"
TIER_BG="${HNC_QOS_TIER3:-0x03000000}"
APPLIM_MASK="${HNC_APPLIM_MASK:-0xfc000000}"
ROOT_PREF=50
ROOT_PREF_V6=51
INNER_PREF_FW=5
INNER_PREF_FW_V6=6

[ ! -L "$RUN" ] && [ ! -L "$HNC_DIR/data" ] || exit 14
mkdir -p "$HNC_DIR/logs" "$RUN" 2>/dev/null || exit 14
[ ! -L "$LOG" ] && { [ ! -e "$LOG" ] || [ -f "$LOG" ]; } || exit 14
log() { echo "[$(date '+%Y-%m-%d %H:%M:%S' 2>/dev/null)] $*" >> "$LOG" 2>/dev/null; }

log_error() { log "ERROR: $*"; }
class_for_mid() { if [ "$1" = "1" ]; then echo 100; else printf '%d' "$1"; fi; }
child_minor() { printf '%x' $((0xa000 + $1 * 4 + $2)); }
leaf_major() { printf '%x' $((0xb000 + $1 * 4 + $2)); }
applim_def_minor() { printf '%x' $((0x9e00 + $1)); }
dev_mark() { hnc_dev_mark_hex "$1"; }

class_rate_ceil() {
    local classes
    classes=$(tc class show dev "$1" 2>/dev/null) || return 1
    printf '%s\n' "$classes" | awk -v c0="1:$2" '
        $1 == "class" && $2 == "htb" && $3 == c0 && $4 == "parent" && $5 == "1:1" {
            n++
            for (i=6;i<NF;i++) {
                if ($i=="rate") r=$(i+1)
                if ($i=="ceil") c=$(i+1)
            }
        }
        END { if (n!=1 || !r) exit 1; if (c=="") c=r; print r,c }'
}


# 当关闭某台设备的 app_qos 但该设备仍有 app_limits 时, 自动恢复 1:9eXX 兜底子类及其过滤器, 严防逃逸至 1:9999!
# 一个新子类必须在同一把动作锁内完成建类、挂叶子、绑定和读回；
# 允许某个在建类尚无过滤器的例外只对本次确认新建的那个类生效。
aq_bound() {
    printf '%s\n' "$1" | awk -v c="$2" -v v6="${IPV6_OK:-1}" '$1=="F" && $2==c {
        if ($4=="all") a++; else if ($4=="ip") i++; else if ($4=="ipv6") v++
    } END {
        if (a>1 || i>1 || v>1 || (a && (i || v))) exit 1
        if (a || (i && (v || !v6))) print "ready"
        else print (i?"4":"") (v?"6":"")
    }'
}

aq_filter_add() {
    local dev=$1 cid=$2 child=$3 tier=$4 proto=$5 pref bits
    case "$tier" in
        1|3)
            pref=$INNER_PREF_FW
            [ "$proto" != ipv6 ] || pref=$INNER_PREF_FW_V6
            bits=$TIER_RT; [ "$tier" != 3 ] || bits=$TIER_BG
            tc filter add dev "$dev" parent "1:$cid" protocol "$proto" prio "$pref" \
                handle "$bits/$TIER_MASK" fw flowid "1:$child" 2>/dev/null ;;
        2|default) tc_app_default_add "$dev" "$cid" "$child" "$proto" ;;
        *) return 1 ;;
    esac
}

aq_bind() {
    local dev=$1 cid=$2 child=$3 tier=$4 bound=$5 after
    case "$bound" in
        ready) return 0 ;;
        4) aq_filter_add "$dev" "$cid" "$child" "$tier" ipv6 || return 1 ;;
        6) aq_filter_add "$dev" "$cid" "$child" "$tier" ip || return 1 ;;
        '')
            if ! aq_filter_add "$dev" "$cid" "$child" "$tier" all; then
                aq_filter_add "$dev" "$cid" "$child" "$tier" ip || return 1
                [ "$IPV6_OK" = 0 ] || aq_filter_add "$dev" "$cid" "$child" "$tier" ipv6 || return 1
            fi ;;
        *) return 1 ;;
    esac
    after=$(tc_app_tree_snapshot "$dev" "$cid") || return 1
    case "$tier" in 1|3) after=$(printf '%s\n' "$after" | awk '$3==5||$3==6') || return 1 ;; esac
    [ "$(aq_bound "$after" "$child")" = ready ]
}

aq_ensure_leaf() {
    local dev=$1 child=$2 primary=$3 alt leaf kind handle want target
    alt=$(printf '%x' "$((0x$primary+0x3000))")
    leaf=$(tc_leaf "$dev" "$child") || return 1
    set -- $leaf
    kind=$2; handle=${3%:}
    # 已核验的备用 handle 无需切回。首次安装仅在本类的两组 handle 之间降级。
    case "$kind:$handle" in
        fq_codel:"$primary"|fq_codel:"$alt"|pfifo:"$primary"|pfifo:"$alt"|fq:"$primary"|sfq:"$primary") return 0 ;;
    esac
    for want in fq_codel pfifo; do
        if [ "$handle" = "$primary" ] && [ "$kind" != "$want" ]; then target=$alt
        else target=$primary; fi
        if tc qdisc replace dev "$dev" parent "1:$child" handle "$target:" "$want" 2>/dev/null; then
            leaf=$(tc_leaf "$dev" "$child") || return 1
            case "$leaf " in "qdisc $want $target: parent 1:$child "*) return 0 ;; *) return 1 ;; esac
        fi
    done
    return 1
}

aq_recover_child() {
    local dev=$1 cid=$2 marker=$3 idx=$4 snap child line
    [ -f "$marker" ] || return 0
    [ ! -L "$marker" ] && IFS= read -r child < "$marker" || return 1
    local mid=$cid
    [ "$cid" != 100 ] || mid=1
    case "$child" in
        "$(child_minor "$mid" 1)"|"$(child_minor "$mid" 2)"|"$(child_minor "$mid" 3)"|"$(applim_def_minor "$mid")") ;;
        *) return 1 ;;
    esac
    line=$(tc_class_line "$dev" "$child") || return 1
    if [ -n "$line" ]; then
        snap=$(tc_app_tree_snapshot "$dev" "$cid" "$child") || return 1
        printf '%s\n' "$snap" | grep -Fxq "C $child" || return 1
        [ "$idx" = "$(tc_ifindex "$dev")" ] || return 1
        if printf '%s\n' "$snap" | grep -q "^F $child "; then
            tc_remove_inner_child "$dev" "$cid" "$child" || return 1
        else
            tc class del dev "$dev" parent "1:$cid" classid "1:$child" 2>/dev/null &&
                line=$(tc_class_line "$dev" "$child") && [ -z "$line" ] || return 1
        fi
    fi
    rm -f "$marker"
}

aq_upgrade_tier() {
    local dev=$1 cid=$2 child=$3 tier=$4 idx=$5 rows=$6 old type target pref proto kind handle current
    old=$(printf '%s\n' "$rows" | awk -v c="$child" '$1=="F" && $2==c && ($3==2||$3==4)') || return 1
    [ -n "$old" ] || { printf '%s\n' "$rows"; return 0; }
    current=$(printf '%s\n' "$rows" | awk '$3==5||$3==6') || return 1
    aq_bind "$dev" "$cid" "$child" "$tier" "$(aq_bound "$current" "$child")" || return 1
    while read -r type target pref proto kind handle; do
        [ "$idx" = "$(tc_ifindex "$dev")" ] && tc_lock_verify &&
            tc filter del dev "$dev" parent "1:$cid" protocol "$proto" pref "$pref" handle "$handle" fw 2>/dev/null || return 1
    done <<AQ_OLD_TIER
$old
AQ_OLD_TIER
    tc_app_tree_snapshot "$dev" "$cid"
}

aq_child() {
    local dev=$1 cid=$2 child=$3 major=$4 tier=$5 rate=$6 ceil=$7 prio=$8
    local snap bound created=0 idx marker line mode=add sizes
    idx=$(tc_ifindex "$dev") || return 1
    marker="$RUN/tc_aq_new_$dev.$idx.$cid"
    snap=$(tc_app_tree_snapshot "$dev" "$cid") || return 1
    # 旧 2/4 仍可按完整签名回收。先补新分类器，再逐条撤旧，切换失败可重试。
    if [ "$tier" = 1 ] || [ "$tier" = 3 ]; then
        snap=$(aq_upgrade_tier "$dev" "$cid" "$child" "$tier" "$idx" "$snap") || return 1
    fi
    bound=$(aq_bound "$snap" "$child") || return 1
    if printf '%s\n' "$snap" | grep -Fxq "C $child"; then
        mode=change
    else
        line=$(tc_class_line "$dev" "$child") && [ -z "$line" ] || return 1
    fi
    [ "$idx" = "$(tc_ifindex "$dev")" ] || return 1
    sizes=$(tc_app_term_size "$rate" "$ceil") || return 1
    set -- $sizes
    tc class "$mode" dev "$dev" parent "1:$cid" classid "1:$child" htb rate "$rate" ceil "$ceil" prio "$prio" \
        burst "$1" cburst "$2" quantum "$3" 2>/dev/null || return 1
    if [ "$mode" = add ]; then
        created=1
        tc_save_marker "$marker" "$child" || return 1
    fi
    if line=$(tc_class_line "$dev" "$child") &&
        [ "${line#class htb 1:$child parent 1:$cid }" != "$line" ] &&
        printf '%s\n' "$line" | awk -v r="$rate" -v c="$ceil" -v p="$prio" "$TC_RATE_AWK$TC_APP_BUDGET_AWK"'
            {ab_read()}
            END{exit !(NR==1 && bps(ar)==bps(r) && bps(ac)==bps(c) && ap!="" && ap==p)}' &&
        aq_ensure_leaf "$dev" "$child" "$major" &&
        aq_bind "$dev" "$cid" "$child" "$tier" "$bound" &&
        [ "$idx" = "$(tc_ifindex "$dev")" ]; then
        [ "$created" = 0 ] || rm -f "$marker" || return 1
        return 0
    fi
    if [ "$created" = 1 ]; then
        aq_recover_child "$dev" "$cid" "$marker" "$idx" ||
            log_error "incomplete child recovery on $dev 1:$child"
    fi
    return 1
}

restore_applim_default_child() {
    local iface=$1 mid=$2 cid def_hex available
    cid=$(class_for_mid "$mid")
    def_hex=$(applim_def_minor "$mid")
    available=$(tc_app_available "$iface" "$cid") || return 1
    set -- $available
    [ "$#" -ge 2 ] && aq_child "$iface" "$cid" "$def_hex" "$def_hex" default "$2" "$1" 2
}

AQ_LOCK="$RUN/app_qos.lock"
GATE_LOCK_DIR="$RUN/lock/gate"
aq_lock() {
    local attempt=0 now
    while [ "$attempt" -lt 50 ]; do
        now=$(date +%s 2>/dev/null) || return 1
        if mkdir "$AQ_LOCK" 2>/dev/null || { tc_lock_reclaim "$AQ_LOCK" "$now" legacy && mkdir "$AQ_LOCK" 2>/dev/null; }; then
            _AQ_LOCK_OWNER="$$ app_qos $now"
            tc_lock_publish "$AQ_LOCK" owner "$_AQ_LOCK_OWNER" && return 0
            unset _AQ_LOCK_OWNER
            return 1
        fi
        attempt=$((attempt+1))
        usleep 100000 2>/dev/null || sleep 0.1 2>/dev/null || { [ "$attempt" -ge 5 ] && break; sleep 1; }
    done
    return 1
}

aq_unlock() {
    if [ -n "${_AQ_LOCK_OWNER:-}" ] && [ "$(cat "$AQ_LOCK/owner" 2>/dev/null)" = "$_AQ_LOCK_OWNER" ]; then
        rm -f "$AQ_LOCK/owner" && rmdir "$AQ_LOCK" 2>/dev/null
        unset _AQ_LOCK_OWNER
    fi
}

aq_gate_ready() {
    [ ! -d "$GATE_LOCK_DIR" ] && return 0
    [ -n "${HNC_GATE_HELD:-}" ] && tc_pid_live "$HNC_GATE_HELD" &&
        [ "$(cat "$GATE_LOCK_DIR/pid" 2>/dev/null)" = "$HNC_GATE_HELD" ]
}

aq_tc_lock() {
    local attempt=0
    while [ "$attempt" -lt 40 ]; do
        if aq_gate_ready && tc_lock_enter app_qos; then
            aq_gate_ready && return 0
            tc_lock_release || return 1
        fi
        attempt=$((attempt+1))
        usleep 100000 2>/dev/null || sleep 0.1 2>/dev/null || { [ "$attempt" -ge 4 ] && break; sleep 1; }
    done
    return 1
}

aq_tc_unlock() {
    tc_lock_release || log_error "owner changed or unavailable; preserved tc_action.lock"
}

# 根 fw 与设备/其他模块共用父类。只触碰本设备位、目标、协议、
# chain 和优先级均一致的完整项，绝不按整个 pref 或 parent 删除。
aq_root_rows() {
    local dev=$1 mid=$2 cid=$3 dump
    dump=$(tc filter show dev "$dev" parent 1: 2>/dev/null) || return 1
    printf '%s\n' "$dump" | awk -v sig="$(dev_mark "$mid")/$DEV_MASK" -v cid="$cid" \
        -v v4="$ROOT_PREF" -v v6="$ROOT_PREF_V6" '
        BEGIN{gsub(/0x0+/,"0x",sig);split(sig,s,"/")}
        $1=="filter"{
            p=h=pr=c=kind=""; chain=0; selected=0
            for(i=2;i<=NF;i++){
                if($i=="pref"||$i=="prio")p=$(i+1)
                if($i=="protocol")pr=$(i+1)
                if($i=="handle")h=tolower($(i+1))
                if($i=="fw")kind=$i
                if($i=="chain")chain=$(i+1)
                if($i=="flowid"||$i=="classid")c=$(i+1)
            }
            if(p!=v4 && p!=v6)next
            key=h;gsub(/0x0+/,"0x",key);split(key,a,"/")
            if(a[1]!=s[1] && c!="1:"cid)next
            if(kind!="fw" || chain!=0 || c!="1:"cid || key!=sig ||
                !((p==v4 && (pr=="all"||pr=="ip")) || (p==v6 && pr=="ipv6"))){bad=1;next}
            selected=1
            print "F",cid,p,pr,kind,h
        }
        selected && /(^|[[:space:]])(action|police|mirred|link|indev)([[:space:]]|$)/{bad=1}
        END{if(bad)exit 1}'
}

aq_root_enable() {
    local dev=$1 mid=$2 cid=$3 rows current mask
    mask="$(dev_mark "$mid")/$DEV_MASK"
    rows=$(aq_root_rows "$dev" "$mid" "$cid") && current=$(aq_bound "$rows" "$cid") || return 1
    [ "$current" != ready ] || return 0
    if [ -z "$current" ] && tc filter add dev "$dev" parent 1: protocol all pref "$ROOT_PREF" \
        handle "$mask" fw flowid "1:$cid" 2>/dev/null; then :
    else
        [ "$current" = 4 ] || tc filter add dev "$dev" parent 1: protocol ip pref "$ROOT_PREF" \
            handle "$mask" fw flowid "1:$cid" 2>/dev/null || return 1
        [ "$current" = 6 ] || [ "$IPV6_OK" = 0 ] || tc filter add dev "$dev" parent 1: protocol ipv6 pref "$ROOT_PREF_V6" \
            handle "$mask" fw flowid "1:$cid" 2>/dev/null || return 1
    fi
    rows=$(aq_root_rows "$dev" "$mid" "$cid") || return 1
    [ "$(aq_bound "$rows" "$cid")" = ready ]
}

aq_root_remove() {
    local dev=$1 mid=$2 cid=$3 idx=$4 rows type child pref proto kind handle
    rows=$(aq_root_rows "$dev" "$mid" "$cid") || return 1
    [ -n "$rows" ] || return 0
    while read -r type child pref proto kind handle; do
        [ "$type" = F ] && [ "$child" = "$cid" ] && [ "$kind" = fw ] || return 1
        [ "$idx" = "$(tc_ifindex "$dev")" ] || return 1
        tc filter del dev "$dev" parent 1: protocol "$proto" pref "$pref" handle "$handle" fw 2>/dev/null || return 1
    done <<EOF
$rows
EOF
    rows=$(aq_root_rows "$dev" "$mid" "$cid") && [ -z "$rows" ]
}

teardown_dev() {
    local dev=$1 mid=$2 cid idx line snapshot tier
    cid=$(class_for_mid "$mid")
    idx=$(tc_ifindex "$dev") || {
        # 网卡已消失时其内核对象也不存在；读不到仍存在的接口必须失败。
        [ ! -e "${HNC_SYS_NET:-/sys/class/net}/$dev" ] && return 0
        return 1
    }
    line=$(tc_class_line "$dev" "$cid") || return 1
    if [ -z "$line" ]; then
        snapshot=$(aq_root_rows "$dev" "$mid" "$cid") && [ -z "$snapshot" ]
        return $?
    fi
    tc_device_class_owned "$dev" "$cid" &&
        aq_recover_child "$dev" "$cid" "$RUN/tc_aq_new_$dev.$idx.$cid" "$idx" &&
        tc_app_tree_owned "$dev" "$cid" && aq_root_rows "$dev" "$mid" "$cid" >/dev/null || return 1
    for tier in 1 3; do
        tc_remove_inner_child "$dev" "$cid" "$(child_minor "$mid" "$tier")" || return 1
    done
    snapshot=$(tc_app_tree_snapshot "$dev" "$cid") || return 1
    if printf '%s\n' "$snapshot" | grep -Eq '^C 90[0-3][0-9a-f]$'; then
        restore_applim_default_child "$dev" "$mid" || return 1
    fi
    tc_app_drop_default "$dev" "$cid" "$(child_minor "$mid" 2)" "$idx" &&
        aq_root_remove "$dev" "$mid" "$cid" "$idx" || return 1
    [ "$idx" = "$(tc_ifindex "$dev")" ]
}

aq_parent_leaf() {
    local dev=$1 cid=$2 idx=$3 action=$4 line kind handle marker stored d j l
    line=$(tc_leaf "$dev" "$cid") || return 1
    [ -n "$line" ] || return 0
    set -- $line
    kind=$2; handle=${3%:}
    [ "$handle" != 0 ] || return 0
    [ "$handle" = "$((1000+cid))" ] || [ "$handle" = "$((3000+cid))" ] || return 1
    case "$kind" in
        netem)
            # 只接受零参数占位队列；部分手机不回显纯抖动，需再查同代收据。
            case " $line " in *" delay "*|*" loss "*|*" corrupt "*|*" reorder "*|*" duplicate "*) return 1 ;; esac
            marker="$RUN/tc_netem_$dev.$cid"
            if [ -f "$marker" ]; then
                read -r stored d j l < "$marker" || return 1
                [ "$stored" != "$idx" ] || return 1
            fi ;;
        fq_codel|fq|sfq|cake|pfifo|pfifo_fast|bfifo) ;;
        *) return 1 ;;
    esac
    [ "$action" = remove ] || return 0
    [ "$idx" = "$(tc_ifindex "$dev")" ] &&
        tc qdisc del dev "$dev" parent "1:$cid" handle "$handle:" 2>/dev/null || return 1
    line=$(tc_leaf "$dev" "$cid") || return 1
    case "$line" in ""|"qdisc "*' 0: parent '*) return 0 ;; *) return 1 ;; esac
}

children_ok() {
    local iface=$1; shift
    local all shared=1 rc=0
    all=$(tc class show dev "$iface" 2>/dev/null) || return 1
    [ -n "$all" ] || return 1
    tc_budget_shared "$iface" "$all" || rc=$?
    case "$rc" in 0) ;; 1) shared=0 ;; *) return 1 ;; esac
    printf '%s\n' "$all" | awk -v aq_one="$AQ_ONE" -v aq_two="$AQ_TWO" \
        -v mids="$*" -v shared="$shared" "$TC_RATE_AWK$TC_APP_BUDGET_AWK"'
        $1=="class" && $2=="htb" && $4=="parent" {
            ab_read()
            count[$3]++; parent[$3]=$5; prio[$3]=ap
            rate[$3]=ab_b(ar); ceil[$3]=ab_b(ac)
            if($3~/^1:90(0[1-9a-f]|[1-3][0-9a-f])$/)used[$5]+=rate[$3]
        }
        END{
            n=split(mids,arr," ")
            for(idx=1;idx<=n;idx++){
                mid=arr[idx]+0
                if(mid<=0)continue
                p=(mid==1)?"1:100":sprintf("1:%d",mid)
                if(count[p]!=1 || parent[p]!="1:1" || rate[p]<=0 || rate[p]>ceil[p] || (shared && rate[p]!=64))exit 1
                rest=ab_rest(rate[p],ceil[p],shared,used[p])
                if(!ab_tiers(rest,tiers))exit 1
                for(t=1;t<=3;t++){
                    id=sprintf("1:%x",40960+mid*4+t)
                    if(count[id]!=1 || parent[id]!=p || prio[id]=="" || prio[id]!=t-1 ||
                       rate[id]!=tiers[t] || ceil[id]!=ceil[p])exit 1
                }
            }
        }'
}

aq_ready() {
    local dev=$1 mid=$2 cid=$3 snap leaf rows t child main alt
    snap=$(tc_app_tree_snapshot "$dev" "$cid") || return 1
    if printf '%s\n' "$snap" | awk '$1=="G" || $1=="H" || ($1=="F"&&($3==2||$3==4)){found=1}END{exit !found}'; then return 1; fi
    rows=$(aq_root_rows "$dev" "$mid" "$cid") || return 1
    [ "$(aq_bound "$rows" "$cid")" = ready ] || return 1
    for t in 1 2 3; do
        child=$(child_minor "$mid" "$t")
        [ "$(aq_bound "$snap" "$child")" = ready ] || return 1
        leaf=$(tc_leaf "$dev" "$child") || return 1
        main=$(leaf_major "$mid" "$t")
        alt=$(printf '%x' "$((0x$main+0x3000))")
        set -- $leaf
        case "$2" in fq_codel|fq|sfq|pfifo) ;; *) return 1 ;; esac
        case "$3" in "$main:"|"$alt:") ;; *) return 1 ;; esac
    done
    ! printf '%s\n' "$snap" | grep -Fxq "C $(applim_def_minor "$mid")"
}

build_dev() {
    local dev=$1 mid=$2 ip=$3 cid info rate ceil available t r p child idx snapshot
    cid=$(class_for_mid "$mid")
    idx=$(tc_ifindex "$dev") || return 1
    aq_root_rows "$dev" "$mid" "$cid" >/dev/null || return 1
    if ! info=$(class_rate_ceil "$dev" "$cid"); then
        sh "$TCM" ensure_class "$dev" "$mid" "$ip" >> "$LOG" 2>&1 &&
            info=$(class_rate_ceil "$dev" "$cid") || return 1
    fi
    tc_device_class_owned "$dev" "$cid" &&
        aq_recover_child "$dev" "$cid" "$RUN/tc_aq_new_$dev.$idx.$cid" "$idx" || return 1
    snapshot=$(tc_app_tree_snapshot "$dev" "$cid") && aq_parent_leaf "$dev" "$cid" "$idx" check || return 1
    available=$(tc_app_available "$dev" "$cid") || return 1
    set -- $available
    [ "$#" = 5 ] || return 1
    ceil=$1; rate=$2
    [ "$idx" = "$(tc_ifindex "$dev")" ] || return 1
    if ! printf '%s\n' "$snapshot" | grep -q '^C a'; then
        AQ_NEW="$dev $mid"
    fi
    aq_parent_leaf "$dev" "$cid" "$idx" remove || return 1
    # 先建立兜底队列；如分类器安装失败，未分类流量仍有去处。
    for t in 2 1 3; do
        case "$t" in 1) p=0; r=$3 ;; 2) p=1; r=$4 ;; 3) p=2; r=$5 ;; esac
        child=$(child_minor "$mid" "$t")
        if [ "$t" = 2 ] && ! tc_app_guard_ready "$snapshot" F; then
            tc_app_guard_begin "$dev" "$cid" "$idx" || return 1
        fi
        if ! aq_child "$dev" "$cid" "$child" "$(leaf_major "$mid" "$t")" "$t" "$r" "$ceil" "$p"; then
            tc_app_guard_end "$dev" "$cid" "$idx" || log_error "pending default path on $dev 1:$cid"
            return 1
        fi
        if [ "$t" = 2 ]; then
            tc_app_guard_end "$dev" "$cid" "$idx" &&
                tc_app_drop_default "$dev" "$cid" "$(applim_def_minor "$mid")" "$idx" || return 1
        fi
    done
    aq_root_enable "$dev" "$mid" "$cid" &&
        aq_ready "$dev" "$mid" "$cid" && children_ok "$dev" "$mid" &&
        [ "$idx" = "$(tc_ifindex "$dev")" ] || return 1
    AQ_NEW=""
    log "verified $dev mid=$mid class=1:$cid rate=$rate ceil=$ceil ($AQ_ONE/$AQ_TWO/$AQ_THREE)"
}

IPT=${HNC_IPT:-"iptables -w 2"}
IP6T=${HNC_IP6T:-"ip6tables -w 2"}
IPV6_OK=""
IPT_RESTORE_BIN=""
IP6T_RESTORE_BIN=""

probe_ipv6() {
    local rc=0
    tc_lock_verify || return 1
    if [ -z "${HNC_IPT:-}" ] && [ -z "${HNC_TEST_MODE:-}" ] && command -v iptables >/dev/null 2>&1; then
        IPT=$(tc_probe_ipt_wait iptables)
    fi
    if [ -z "${HNC_IP6T:-}" ] && [ -z "${HNC_TEST_MODE:-}" ] && command -v ip6tables >/dev/null 2>&1; then
        IP6T=$(tc_probe_ipt_wait ip6tables)
    fi
    IPT_RESTORE_BIN=$(tc_app_restore_bin "$IPT" "iptables-restore" "${HNC_IPT_RESTORE:-}" "${HNC_IPT:-}")
    tc_app_ipv6_probe "$IP6T" "$AQ_TMP" "$RUN/app_qos.ip6" mangle || rc=$?
    case "$rc" in
        0)
            IPV6_OK=1
            IP6T_RESTORE_BIN=$(tc_app_restore_bin "$IP6T" "ip6tables-restore" "${HNC_IP6T_RESTORE:-}" "${HNC_IP6T:-}") ;;
        8) IPV6_OK=0 ;;
        *) log_error "IPv6 mangle state unavailable; preserving previous queues"; return 1 ;;
    esac
    return 0
}

aq_restore_ready() {
    tc_lock_verify && aq_session_current
}

replay_qos_batch_fallback() {
    local T=$1 batch=$2 line _ch
    [ -s "$batch" ] && aq_session_current || return 1
    while IFS= read -r line; do
        case "$line" in
            ''|'# '*'*'|'*mangle'|'COMMIT') continue ;;
            :*' - [0:0]')
                _ch=${line#:}
                _ch=${_ch%% *}
                tc_lock_verify || return 1
                $T -t mangle -N "$_ch" 2>/dev/null ||
                    { tc_lock_verify && $T -t mangle -F "$_ch" 2>/dev/null; } || return 1
                ;;
            -A\ *)
                set -f
                # shellcheck disable=SC2086
                set -- $line
                set +f
                tc_lock_verify && $T -t mangle "$@" 2>/dev/null || return 1
                ;;
        esac
    done < "$batch"
}

# 每个地址族只取一次完整读数，逐条比对本脚本自己生成的链。
# -S 可能调整模块顺序、缩写地址、MARK 零前缀以及补 /32、/128。
aq_family_rows() {
    local rows
    rows=$($1 -t mangle -S 2>/dev/null) || return 1
    printf '%s\n' "$rows" | awk '
        $1=="-N" && $2~/^HNC_APP_QOS(_IP|_MARK)?$/{print}
        $1=="-A" && ($2~/^HNC_APP_QOS(_IP|_MARK)?$/ || $NF~/^HNC_APP_QOS(_IP|_MARK)?$/ ||
            ($2=="POSTROUTING" && $NF=="HNC_SAVE")){print}'
}

aq_family_matches() {
    local batch=$1 rows=$2 body_only=${3:-0}
    printf '%s\n' "$rows" | awk -v body="$body_only" "$TC_IPV6_AWK"'
        function mark(v, a,i) {
            if(split(v,a,"/")!=2){bad=1;return ""}
            for(i=1;i<=2;i++){
                if (a[i]!~/^0x[0-9a-f]+$/)bad=1
                sub(/^0x0*/,"",a[i]); if(a[i]=="")a[i]="0"
            }
            return a[1] "/" a[2]
        }
        function canonical(   k,v,i,x) {
            for(x in val)delete val[x]
            for(i=3;i<=NF;i++){
                k=$i
                if(k=="!") { if($(i+1)!="-o"||val[k])bad=1;val[k]=1;continue }
                if (++i>NF) {bad=1;break}
                v=tolower($i)
                if (k=="-m" && (v=="mark"||v=="mac"))continue
                if(k!~/^(-[sdiojg]|--mark|--set-xmark|--mac-source)$/ || (k in val))bad=1
                if(k=="-s"||k=="-d"){
                    sub(/\/(32|128)$/,"",v)
                    if(index(v,":"))v=v6key(v)
                }
                if(k=="--mark"||k=="--set-xmark")v=mark(v)
                val[k]=v
            }
            return val["!"] "|" val["-o"] "|" val["-i"] "|" val["-s"] "|" val["-d"] "|" \
                val["--mac-source"] "|" val["--mark"] "|" val["-j"] "|" val["-g"] "|" val["--set-xmark"]
        }
        FILENAME==ARGV[1] {
            if($1=="-A"){expected[$2,++count[$2]]=canonical();remaining++}
            next
        }
        $1=="-A" {
            if($2=="FORWARD" && NF==4 && $3=="-j" && $4=="HNC_APP_QOS_MARK"){f++;next}
            if($2=="POSTROUTING" && $(NF-1)=="-j" && $NF=="HNC_SAVE"){save=1;next}
            if($2=="POSTROUTING" && NF==4 && $3=="-j" && $4=="HNC_APP_QOS"){if(save && !body)bad=1;p++;next}
            # 指向同一链的条件跳转不属于 HNC 的无条件入口。
            if($2!~/^HNC_APP_QOS(_IP|_MARK)?$/)next
            if(canonical()!=expected[$2,++seen[$2]])bad=1
            remaining--
        }
        END {exit (bad||remaining!=0||(!body && (f!=1||p!=1)))}
    ' "$batch" -
}

aq_family_remove() {
    local T=$1 rows ch anchor chain count
    rows=$(aq_family_rows "$T") || return 1
    # 外部链仍引用本组件时保留链内容，不能先 -F 再从 -X 失败推测归属。
    printf '%s\n' "$rows" | awk '
        $1=="-A" && $2!~/^HNC_APP_QOS(_IP|_MARK)?$/ && $NF~/^HNC_APP_QOS(_IP|_MARK)?$/ {
            if(NF!=4 || $3!="-j" || !(($2=="FORWARD" && $4=="HNC_APP_QOS_MARK") ||
                ($2=="POSTROUTING" && $4=="HNC_APP_QOS")))exit 1
        }' || return 1
    for anchor in FORWARD POSTROUTING; do
        chain=$CHAIN
        [ "$anchor" != FORWARD ] || chain=$CHAIN_MARK
        count=$(printf '%s\n' "$rows" | awk -v a="$anchor" -v c="$chain" '
            $1=="-A" && $2==a && NF==4 && $3=="-j" && $4==c{n++} END{print n+0}')
        while [ "$count" -gt 0 ]; do
            $T -t mangle -D "$anchor" -j "$chain" 2>/dev/null || return 1
            count=$((count-1))
        done
    done
    for ch in "$CHAIN" "$CHAIN_IP" "$CHAIN_MARK"; do
        if printf '%s\n' "$rows" | grep -Fxq -e "-N $ch"; then
            $T -t mangle -F "$ch" 2>/dev/null && $T -t mangle -X "$ch" 2>/dev/null || return 1
        fi
    done
    rows=$(aq_family_rows "$T") || return 1
    ! printf '%s\n' "$rows" | grep -q 'HNC_APP_QOS'
}

ipt_remove() {
    [ -n "$IPV6_OK" ] && aq_family_remove "$IPT" || return 1
    if [ "$IPV6_OK" = 1 ]; then aq_family_remove "$IP6T" || return 1; fi
    tc_app_ipv6_clear "$RUN/app_qos.ip6"
}

# 只计数完整的无条件跳转。-L 显示同名 target 的规则可能还带接口或地址限制，
# 因而不能按 -L 的行号删除。每次删除均使用完整参数，次数以本轮读数为上限。
aq_hook_counts() {
    printf '%s\n' "$1" | awk '
        $1=="-A" && $2=="POSTROUTING" && $(NF-1)=="-j" && $NF=="HNC_SAVE" {save=1}
        $1=="-A" && NF==4 && $3=="-j" {
            if($2=="FORWARD" && $4=="HNC_APP_QOS_MARK")f++
            if($2=="POSTROUTING" && $4=="HNC_APP_QOS"){p++; if(save)late=1}
        }
        END{print f+0,p+0,late+0}'
}

aq_insert_hook() {
    local T=$1 anchor=$2 chain=$3 rows pos
    rows=$($T -t mangle -S "$anchor" 2>/dev/null) || return 1
    pos=$(printf '%s\n' "$rows" | awk -v a="$anchor" '
        $1=="-A" && $2==a {
            n++
            if($(NF-1)!="-j")next
            if(a=="FORWARD" && $NF~/^HNC_(MARK|STATS)$/)pos=n+1
            if(a=="POSTROUTING" && $NF=="HNC_SAVE" && !pos)pos=n
        }
        END{print pos+0}') || return 1
    tc_lock_verify || return 1
    if [ "$pos" = 0 ]; then
        $T -t mangle -A "$anchor" -j "$chain" 2>/dev/null
    else
        $T -t mangle -I "$anchor" "$pos" -j "$chain" 2>/dev/null
    fi
}

aq_reconcile_hooks() {
    local T=$1 rows=$2 counts f p late changed=0
    counts=$(aq_hook_counts "$rows") || return 1
    set -- $counts
    f=$1; p=$2; late=$3
    while [ "$f" -gt 1 ]; do
        tc_lock_verify && $T -t mangle -D FORWARD -j "$CHAIN_MARK" 2>/dev/null || return 1
        f=$((f-1)); changed=1
    done
    # -D 按顺序删第一条。最后一条落在 HNC_SAVE 之后时必须重新插到其前面。
    while [ "$p" -gt "$((1-late))" ]; do
        tc_lock_verify && $T -t mangle -D POSTROUTING -j "$CHAIN" 2>/dev/null || return 1
        p=$((p-1)); changed=1
    done
    if [ "$changed" = 1 ]; then
        rows=$(aq_family_rows "$T") && [ "$(aq_hook_counts "$rows")" = "$f $p 0" ] || return 1
    fi
    [ "$f" = 1 ] || aq_insert_hook "$T" FORWARD "$CHAIN_MARK" || return 1
    [ "$p" = 1 ] || aq_insert_hook "$T" POSTROUTING "$CHAIN" || return 1
    $T -t mangle -C POSTROUTING -j "$CHAIN" 2>/dev/null
}

ipt_build() {
    [ -n "$IPV6_OK" ] || return 1
    local v4_batch="$AQ_TMP/v4" v6_batch="$AQ_TMP/v6" dev idx T batch rbin rows multi=0
    # 逐出口取邻居，未归属的地址不跨出口展开。避免多口邻居总表超过 exec 参数上限。
    : > "$AQ_TMP/neighbors" || return 1
    if [ "$IPV6_OK" = 1 ] && [ -z "$AQ_SLOT_GEN" ]; then
        while read -r dev idx; do
            ip -6 neigh show dev "$dev" > "$AQ_TMP/neigh" 2>/dev/null ||
                ip neigh show dev "$dev" > "$AQ_TMP/neigh" 2>/dev/null || return 1
            awk -v dev="$dev" "$TC_IPV6_AWK"'
                $1 ~ /:/ && $NF != "FAILED" && $NF != "INCOMPLETE" {
                    k=v6key($1)
                    if(!k)next
                    for(i=2;i<NF;i++) if($i=="lladdr") {
                        m=tolower($(i+1))
                        if(owner[k] && owner[k]!=m)ambiguous[k]=1
                        owner[k]=m;addr[k]=tolower($1)
                    }
                }
                END{for(k in owner)if(!ambiguous[k])print dev,owner[k],addr[k]}' "$AQ_TMP/neigh" >> "$AQ_TMP/neighbors" || return 1
        done <<EOF
$AQ_TARGETS
EOF
    fi
    LC_ALL=C sort "$AQ_TMP/neighbors" > "$AQ_TMP/sorted" || return 1
    [ "$AQ_TARGETS" = "$IFACE $AQ_IDX" ] || multi=1
    awk -v multi="$multi" -v iface="$IFACE" -v cm="$CHAIN_MARK" -v ch="$CHAIN" -v ci="$CHAIN_IP" \
        -v dmask="$DEV_MASK" -v amask="$APPLIM_MASK" -v rt="$TIER_RT" -v bg="$TIER_BG" -v tmask="$TIER_MASK" \
        -v v4f="$v4_batch" -v v6f="$v6_batch" -v has6="$IPV6_OK" '
        BEGIN {
            print "*mangle" > v4f
            printf ":%s - [0:0]\n:%s - [0:0]\n:%s - [0:0]\n", cm, ch, ci > v4f
            if(!multi)printf "-A %s ! -o %s -j RETURN\n", ch, iface > v4f
            if (has6 == 1) {
                print "*mangle" > v6f
                printf ":%s - [0:0]\n:%s - [0:0]\n:%s - [0:0]\n", cm, ch, ci > v6f
                if(!multi)printf "-A %s ! -o %s -j RETURN\n", ch, iface > v6f
            }
        }
        FILENAME==ARGV[1] {
            if(mac6_cnt[$1,$2]<8)mac6[$1,$2,++mac6_cnt[$1,$2]]=$3
            next
        }
        $1 == "iface" {
            iface=$2
            output=multi?" -o " iface:""
            next
        }
        $1 == "dev" {
            mid = $2 + 0; mac = tolower($3); ip = $4
            dmark = sprintf("0x%08x", 8388608 + mid * 65536)
            if (mac != "") {
                printf "-A %s -i %s -m mac --mac-source %s -m mark --mark 0x0/%s -j MARK --set-xmark %s/%s\n", cm, iface, mac, dmask, dmark, dmask > v4f
                if (has6 == 1)
                    printf "-A %s -i %s -m mac --mac-source %s -m mark --mark 0x0/%s -j MARK --set-xmark %s/%s\n", cm, iface, mac, dmask, dmark, dmask > v6f
            }
            printf "-A %s%s -m mark --mark %s/%s -g %s\n", ch, output, dmark, dmask, ci > v4f
            if (ip != "")
                printf "-A %s%s -d %s -m mark --mark 0x0/%s -g %s\n", ch, output, ip, amask, ci > v4f
            if (has6 == 1) {
                printf "-A %s%s -m mark --mark %s/%s -g %s\n", ch, output, dmark, dmask, ci > v6f
                for (j = 1; j <= mac6_cnt[iface,mac]; j++)
                    printf "-A %s%s -d %s -m mark --mark 0x0/%s -g %s\n", ch, output, mac6[iface,mac,j], amask, ci > v6f
            }
        }
        $1 == "ip" {
            bits = ($2 == "1") ? rt : (($2 == "3") ? bg : "")
            if (bits == "" || $3 == "") next
            # 跳过已被单应用限速打标的包 (-m mark --mark 0x0/0xfc000000), 每条规则仅一个 -m mark
            if (index($3, ":") > 0) {
                if (has6 == 1) printf "-A %s -s %s -m mark --mark 0x0/%s -j MARK --set-xmark %s/%s\n", ci, $3, amask, bits, tmask > v6f
            } else {
                printf "-A %s -s %s -m mark --mark 0x0/%s -j MARK --set-xmark %s/%s\n", ci, $3, amask, bits, tmask > v4f
            }
        }
        END {
            print "COMMIT" > v4f
            close(v4f)
            if (has6 == 1) {
                print "COMMIT" > v6f
                close(v6f)
            }
        }
    ' "$AQ_TMP/sorted" "$PLAN" || return 1
    for T in "$IPT" "$([ "$IPV6_OK" = 1 ] && echo "$IP6T")"; do
        [ -n "$T" ] || continue
        if [ "$T" = "$IPT" ]; then batch=$v4_batch; rbin=$IPT_RESTORE_BIN
        else batch=$v6_batch; rbin=$IP6T_RESTORE_BIN; fi
        aq_session_current && [ -s "$batch" ] && rows=$(aq_family_rows "$T") || return 1
        if aq_family_matches "$batch" "$rows" && $T -t mangle -C POSTROUTING -j "$CHAIN" 2>/dev/null; then
            continue
        fi
        # 若仅入口重复或顺序漂移，复用已逐条核验的分类链。
        if ! aq_family_matches "$batch" "$rows" 1; then
            tc_app_restore "$rbin" "$batch" aq_restore_ready || {
                [ "$?" != 14 ] && replay_qos_batch_fallback "$T" "$batch" || return 1
            }
            rows=$(aq_family_rows "$T") || return 1
        fi
        aq_session_current && aq_reconcile_hooks "$T" "$rows" || return 1
        rows=$(aq_family_rows "$T") && aq_family_matches "$batch" "$rows" || return 1
    done
}

_aq_hash_stream() {
    if command -v cksum >/dev/null 2>&1; then
        cksum | awk 'NF>=2 && $1!="" {print $1 "-" $2}'
    elif command -v sha256sum >/dev/null 2>&1; then
        sha256sum | awk 'NF>=1 && $1!="" {print $1}'
    elif command -v md5sum >/dev/null 2>&1; then
        md5sum | awk 'NF>=1 && $1!="" {print $1}'
    else
        return 1
    fi
}

# 完整校验后才允许计划中的字符串进入 tc / iptables / restore。
aq_validate_plan() {
    LC_ALL=C awk "$TC_IPV6_AWK"'
        function ipv4(v,   b,i) {
            if(split(v,b,"[.]")!=4)return 0
            for(i=1;i<=4;i++)if(b[i]!~/^(0|[1-9][0-9]?[0-9]?)$/ || b[i]+0>255)return 0
            return b[1]>0 && b[1]<224 && b[1]!=127
        }
        function mac(v,   b,i) {
            if(split(v,b,":")!=6)return 0
            for(i=1;i<=6;i++)if(b[i]!~/^[a-fA-F0-9][a-fA-F0-9]$/)return 0
            return v!="00:00:00:00:00:00" && tolower(v)!="ff:ff:ff:ff:ff:ff" && tolower(v)!~/^02:5e:00:/
        }
        !NF {next}
        $1=="iface" {
            if(++ifaces>64 || ratios || epoch || addresses || (NF!=2&&NF!=3) || names[$2]++ ||
               $2!~/^[a-zA-Z0-9_][a-zA-Z0-9_.-]*$/ || length($2)>15 || $2~/[.][.]/ || $2=="ifb0" || $2=="lo")exit 1
            if(NF==2)legacy=1
            if((legacy && ifaces>1) || (NF==3 && ($3!~/^[1-9][0-9]*$/ || $3+0>2147483647 || indexes[$3]++)))exit 1
            next
        }
        $1=="dev" {
            if(!ifaces || ratios || epoch || addresses || (NF!=3 && NF!=4) || $2!~/^[1-9][0-9]?$/ || !mac($3) ||
                mids[ifaces,$2]++ || macs[ifaces,tolower($3)]++ || (NF==4 && (!ipv4($4)||ips[ifaces,$4]++)))exit 1
            if(ifaces==1)owner[$2]=tolower($3)
            if(owner[$2]!=tolower($3))exit 1
            devices++;ndevs[ifaces]++;next
        }
        $1=="ratios" {
            if(!devices || ratios++ || epoch || addresses || NF!=4 || $2!~/^[0-9][0-9]$/ ||
               $3!~/^[0-9][0-9]$/ || $4!~/^[0-9][0-9]$/ || $2<50 || $2>70 || $3<20 ||
               $3>35 || $4<10 || $4>15 || $2+$3+$4!=100)exit 1
            next
        }
        $1=="epoch" {
            if(!devices || epoch!="" || addresses || $0!~/^epoch [1-9][0-9]*$/ ||
                length($2)!=19 || ("x" $2)>"x9223372036854775807")exit 1
            epoch=substr($0,7); next
        }
        $1=="ip" {
            if(!devices || NF!=3 || $2!~/^[13]$/)exit 1
            key=ipv4($3)?$3:v6key($3)
            if(!key || targets[key]++)exit 1
            addresses++; next
        }
        {exit 1}
        END{
            if(epoch!="" && !addresses)exit 1
            for(i=1;i<=ifaces;i++)if(!ndevs[i] || ndevs[i]!=ndevs[1])exit 1
            if(addresses)print (epoch!=""?epoch:"-")
        }' "$PLAN"
}

# 在线表缺失或过期不能授权任何地址。仅槽位撤回仍须确认同一热点、接口
# 代次和规则快照，避免旧计划在接口重建后抢走另一批设备的配置。
aq_slot_generation() {
    local rules="$HNC_DIR/data/rules.json"
    [ -f "$rules" ] && [ ! -L "$rules" ] &&
        [ "$(tc_marker_value "$RUN/hnc_state")" = "ACTIVE:$IFACE" ] &&
        [ "$AQ_IDX" = "$(tc_ifindex "$IFACE")" ] &&
        [ "$AQ_IDX" = "$(tc_marker_value "$RUN/tc_ifindex_$IFACE")" ] &&
        stat -c '%d:%i:%s:%Y' "$RUN/hnc_state" "$rules" 2>/dev/null
}
# 计划和实际清单都只作候选，写入前后再次确认每个 ifindex 及主口。
aq_targets_current() {
    local dev idx targets=$AQ_TARGETS
    [ -n "$targets" ] || return 0
    # 逐设备只复核当前口，在写批次前后再核实全表，避免多口遍历的平方开销。
    if [ "$#" = 2 ]; then targets="$1 $2"; fi
    if [ "$AQ_STAMPED" = 1 ]; then
        [ "$(tc_marker_value "$RUN/hnc_state")" = "ACTIVE:$IFACE" ] || return 1
    fi
    while read -r dev idx; do
        tc_ifindex "$dev" "$idx" &&
            [ "$idx" = "$(tc_marker_value "$RUN/tc_ifindex_$dev")" ] || return 1
    done <<EOF
$targets
EOF
}
aq_slot_current() {
    aq_targets_current "$@" && { [ -z "$AQ_SLOT_GEN" ] || [ "$AQ_SLOT_GEN" = "$(aq_slot_generation)" ]; }
}

aq_read_targets() {
    local dev idx ratios
    IFACE=$(awk '$1=="iface"{print $2;exit}' "$PLAN") || return 1
    [ -n "$IFACE" ] || return 0
    tc_valid_iface "$IFACE" && AQ_IDX=$(tc_ifindex "$IFACE") || return 1
    AQ_TARGETS=$(awk -v idx="$AQ_IDX" '$1=="iface"{print $2,($3!=""?$3:idx)}' "$PLAN") || return 1
    if awk '$1=="iface"&&NF==3{stamped=1} END{exit !stamped}' "$PLAN"; then AQ_STAMPED=1; fi
    ratios=$(awk '$1=="ratios"{print $2,$3,$4}' "$PLAN") || return 1
    if [ -n "$ratios" ]; then
        set -- $ratios
        AQ_ONE=$1; AQ_TWO=$2; AQ_THREE=$3
    fi
    if [ -e "$AQ_TMP/profile" ]; then
        awk '$1=="iface"||$1=="ratios"' "$PLAN" > "$AQ_TMP/selection" &&
            cmp -s "$AQ_TMP/profile" "$AQ_TMP/selection" || return 1
    elif [ "$AQ_STAMPED" = 1 ]; then
        [ -z "$ratios" ] || return 1
        # 升级过渡期只有应用限速清单。忽略 retire，按名称比对，不要求主口排在字典序第一。
        [ -f "$AQ_TMP/targets" ] && printf '%s\n' "$AQ_TARGETS" | awk '
            FILENAME==ARGV[1]{if($3=="active"){a[$1]=$2;n++};next}
            {if(a[$1]!=$2)exit 1;n--} END{if(n)exit 1}' "$AQ_TMP/targets" - || return 1
    elif [ -f "$AQ_TMP/targets" ]; then
        awk -v primary="$IFACE" -v idx="$AQ_IDX" '$3=="active"&&($1!=primary||$2!=idx){exit 1}' "$AQ_TMP/targets" || return 1
    fi
    aq_targets_current || return 1
    while read -r dev idx; do
        tc_htb_owned "$dev" || return 1
    done <<EOF
$AQ_TARGETS
EOF
}

# 仅带动态地址的计划需要核对会话。无代次的旧地址只供无锁、无 PID 的旧档使用。
aq_session_current() {
    aq_slot_current && { [ -z "$AQ_SESSION" ] || [ "$AQ_SESSION" = "$(tc_app_hotspot_session "$RUN")" ]; }
}

# 原始快照留给 aq_inputs_current 比对，实际签名和下发均使用去掉旧地址的副本。
aq_drop_ips() {
    # 旧租约可能已经换主。仍核对配置中的 MAC 和槽位，不用旧 IPv4 阻塞分类撤回。
    awk '$1=="dev" {print $1,$2,$3; next}
         $1!="ip" && $1!="epoch"' "$AQ_RAW_PLAN" > "$AQ_TMP/no_ips" || return 1
    PLAN="$AQ_TMP/no_ips"
    AQ_SESSION=""
}

# 计划由调度器生成，安装前后重新核对持久化开关、槽号与在线表。
# 避免排队期间撤销的应用策略、DHCP 换主或转给弱网的父类被旧计划抢回。
aq_check_clients() {
    local dev idx
    while read -r dev idx; do
        [ -n "$dev" ] || continue
        aq_check_target "$dev" || return 1
    done <<EOF
$AQ_TARGETS
EOF
}
aq_check_target() {
    local target=$1 clients="$AQ_TMP/clients" rc=0 slots=0
    sh "$HNC_DIR/bin/tc_restore_plan.sh" "$target" --clients > "$clients" || rc=$?
    if [ "$rc" = 3 ] && [ ! -s "$clients" ]; then
        # 只接受调度器明确生成的纯槽位计划。会话失效之后临时移除地址
        # 的副本不能绕过原本对本地 IP、远端分类和 epoch 的归属检查。
        awk '!NF || $1=="iface" || $1=="ratios"{next}
            $1=="dev" && NF==3 {n++;next}
            {bad=1} END{exit (bad || !n)}' "$AQ_RAW_PLAN" || return 1
        if [ -z "$AQ_SLOT_GEN" ]; then
            AQ_SLOT_GEN=$(aq_slot_generation) && [ -n "$AQ_SLOT_GEN" ] || return 1
        fi
        aq_slot_current && sh "$HNC_DIR/bin/tc_restore_plan.sh" - --slots > "$clients" &&
            aq_slot_current || return 1
        slots=1
    else
        [ "$rc" = 0 ] && [ -z "$AQ_SLOT_GEN" ] || return 1
    fi
    awk -v slots="$slots" -v target="$target" '
        FILENAME==ARGV[1] {
            if($1!="client" || NF!=10)exit 1
            m=$2
            if($8==0 && $9==1 && $5>0 && m!~/^02:5e:00:/ && m!="00:00:00:00:00:00" && m!="ff:ff:ff:ff:ff:ff") {
                owner[m]=$5
                if($4==1)addr[m]=$3
            }
            next
        }
        $1=="iface"{here=$2; next}
        here==target && $1=="dev"{
            m=tolower($3)
            if(!(m in owner) || owner[m]!=$2 || (NF==4 && addr[m]!=$4))exit 1
            delete owner[m]
        }
        END{if(slots) for(m in owner)exit 1}
    ' "$clients" "$PLAN"
}

aq_cleanup() {
    if [ -n "${AQ_TMP:-}" ] && [ -d "$AQ_TMP" ] && [ ! -L "$AQ_TMP" ]; then
        rm -f "$AQ_TMP"/* && rmdir "$AQ_TMP" || log_error "cannot release temporary snapshot"
    fi
    if [ -n "${_HNC_TC_OWNER:-}" ]; then aq_tc_unlock; fi
    aq_unlock
}

# tc_app_prepare_inputs 已校验全部行。回收阶段只接受可实际操作的热点接口，
# 其余保留原文件，避免在部分拆树后才发现后续设备无法处理。
aq_saved_rows() {
    [ -f "$1" ] || return 0
    LC_ALL=C awk '
        {gsub(/[\r\v\f]/," ")}
        !NF {next}
        $1~/[^a-zA-Z0-9_.-]/ || length($1)>15 || $1=="ifb0" || $1=="lo" {exit 1}
        !seen[$1,$2]++ {print $1,$2}' "$1"
}

aq_inputs_current() {
    tc_lock_verify && aq_session_current &&
        { [ -z "$SOURCE" ] || tc_app_snapshot_current "$SOURCE" "$AQ_RAW_PLAN"; } &&
        tc_app_snapshot_current "$HNC_DIR/data/app_limits.json" "$AQ_TMP/app_limits.json" &&
        tc_app_snapshot_current "$HNC_DIR/data/app_limits.flat" "$AQ_TMP/app_limits.flat" &&
        tc_app_snapshot_current "$RUN/app_limits.devs" "$AQ_TMP/app_limits.devs" &&
        tc_app_snapshot_current "$RUN/app_limits.tree" "$AQ_TMP/app_limits.tree" &&
        tc_app_snapshot_current "$PROFILE" "$AQ_TMP/profile" &&
        tc_app_snapshot_current "$RUN/app_limits.targets" "$AQ_TMP/targets" &&
        tc_app_snapshot_current "$BINDINGS" "$AQ_TMP/bindings" &&
        tc_app_snapshot_current "$STATE" "$AQ_TMP/app_qos.state" &&
        tc_app_snapshot_current "$PENDING" "$AQ_TMP/app_qos.pending"
}

aq_save_rows() {
    if [ -n "$2" ]; then
        [ "${#2}" -lt 1048576 ] && tc_save_marker "$1" "$2"
    else
        rm -f "$1"
    fi
}

# 保留旧的两列 state/pending 文件供其它管理入口使用。按接口、父类记录
# 本次实际接管的接口代次，防止退役凭据在同名接口重建后删除新队列。
aq_read_bindings() {
    [ -f "$AQ_TMP/bindings" ] || return 0
    LC_ALL=C awk '
        NF!=3 || $1!~/^[a-zA-Z0-9_][a-zA-Z0-9_.-]*$/ || length($1)>15 ||
        $2!~/^([1-9][0-9]?|100)$/ || $3!~/^[1-9][0-9]*$/ || $3+0>2147483647 || seen[$1,$2]++ {exit 1}
        {print $1,$2,$3}' "$AQ_TMP/bindings"
}
aq_save_bindings() {
    [ "$AQ_BINDINGS" != "$1" ] || return 0
    aq_save_rows "$BINDINGS" "$1" || return 1
    AQ_BINDINGS=$1
    rm -f "$AQ_TMP/bindings" &&
        tc_app_state_copy "$BINDINGS" "$AQ_TMP/bindings" && [ "$AQ_BINDINGS" = "$(aq_read_bindings)" ]
}

# 退役及直接叶子恢复都成功后再清理凭据。其它设备仅留 pending 时仍需保留入口。
aq_teardown() {
    local dev=$1 mid=$2 cid rest pending
    case "$mid" in [1-9]|[1-9][0-9]) ;; *) return 1 ;; esac
    cid=$(class_for_mid "$mid") || return 1
    rest=$(printf '%s\n' "$AQ_SAVED" | awk -v d="$dev" -v c="$cid" 'NF&&($1!=d||$2!=c)') || return 1
    pending=$(printf '%s\n' "$AQ_PENDING" | awk -v d="$dev" -v c="$cid" 'NF&&($1!=d||$2!=c)') || return 1
    # 仅最后一个已登记设备需要全局退役。孤立的 IPv6 凭据不能授权清链。
    if [ -n "$AQ_SAVED$AQ_PENDING" ] && [ -z "$rest$pending" ]; then
        probe_ipv6 || return 1
        [ "$IPV6_OK" != 1 ] || tc_app_ipv6_note "$RUN/app_qos.ip6" || return 1
    fi
    aq_inputs_current && aq_retire "$dev" "$mid" && aq_inputs_current || return 1
    if [ "$rest" = "$AQ_SAVED" ] && [ "$pending" = "$AQ_PENDING" ]; then return 0; fi
    if [ -z "$rest$pending" ]; then ipt_remove || return 1; fi
    aq_inputs_current && aq_save_rows "$STATE" "$rest" && aq_save_rows "$PENDING" "$pending" &&
        aq_save_bindings "$(printf '%s\n' "$AQ_BINDINGS" | awk -v d="$dev" -v c="$cid" 'NF&&($1!=d||$2!=c)')" &&
        rm -f "$SIG"
}

aq_retire() {
    local dev=$1 mid=$2 cid line snap bound live
    tc_valid_iface "$dev" && [ "$dev" != ifb0 ] && [ "$dev" != lo ] || return 1
    case "$mid" in [1-9]|[1-9][0-9]) ;; *) return 1 ;; esac
    cid=$(class_for_mid "$mid")
    bound=$(printf '%s\n' "$AQ_BINDINGS" | awk -v d="$dev" -v c="$cid" '$1==d&&$2==c{print $3}') || return 1
    if [ -n "$bound" ]; then
        if ! live=$(tc_ifindex "$dev"); then tc_missing_dev "$dev"; return $?; fi
        [ "$live" = "$bound" ] || return 0
    fi
    teardown_dev "$dev" "$mid" || return 1
    [ "${HNC_SKIP_ENSURE_CLASS:-0}" != 1 ] || return 0
    line=$(tc_class_line "$dev" "$cid") || return 1
    [ -n "$line" ] || return 0
    snap=$(tc_app_tree_snapshot "$dev" "$cid") || return 1
    if ! printf '%s\n' "$snap" | grep -q '^C '; then
        sh "$TCM" ensure_class "$dev" "$mid" "" >> "$LOG" 2>&1 || return 1
        line=$(tc_leaf "$dev" "$cid") && [ -n "$line" ] || return 1
    fi
}

aq_sync() {
    local old desired combined oldsig sig rows dev cid mid ip mac rc=0 key idx bindings held
    old="$AQ_SAVED
$AQ_PENDING"
    desired=$(awk '$1=="iface"{d=$2}$1=="dev"{print d,($2==1?100:$2)}' "$PLAN") || return 1
    combined=$(printf '%s\n%s\n' "$old" "$desired" | awk 'NF && !seen[$0]++') || return 1
    rows=$(awk -v idx="${AQ_IDX:-0}" '$1=="iface"{d=$2;i=($3!=""?$3:idx)}
        $1=="dev"{print d,i,$2,tolower($3),$4}' "$PLAN") || return 1
    bindings=$(printf '%s\n' "$rows" | awk 'NF{print $1,($3==1?100:$3),$2}') || return 1
    held=$(printf '%s\n%s\n' "$bindings" "$AQ_BINDINGS" | awk 'NF && !seen[$1,$2]++') || return 1
    sig=$(_aq_hash_stream < "$PLAN") || return 1
    key=$(printf '%s\n' "$desired" | _aq_hash_stream) || return 1
    [ -n "$key" ] && [ -n "$sig" ] || return 1
    if [ -f "$AQ_TMP/sig" ]; then oldsig=$(cat "$AQ_TMP/sig") || return 1; fi
    if [ -n "$desired" ]; then aq_check_clients || return 1; fi
    aq_inputs_current || return 1
    if [ -n "$combined" ] && [ "$IPV6_OK" = 1 ]; then
        # 在首个队列或状态变更前记录可能残留。记录失败不能走部分写入的失效逻辑。
        tc_app_ipv6_note "$RUN/app_qos.ip6" || {
            log_error "cannot save IPv6 recovery marker; preserving previous queues"
            exit 14
        }
    fi
    aq_save_bindings "$held" && aq_inputs_current || return 1
    if [ -n "$combined" ] && { [ "$AQ_SAVED" != "$desired" ] || [ -n "$AQ_PENDING" ]; }; then
        aq_save_rows "$PENDING" "$combined" &&
            printf '%s\n' "$combined" > "$AQ_TMP/app_qos.pending" && aq_inputs_current || return 1
    fi
    while read -r dev cid; do
        [ -n "$dev" ] || continue
        printf '%s\n' "$desired" | grep -Fxq "$dev $cid" && continue
        mid=$cid; [ "$cid" != 100 ] || mid=1
        tc_lock_verify && aq_slot_current && aq_retire "$dev" "$mid" || return 1
    done <<EOF
$combined
EOF
    if [ -z "$desired" ]; then
        aq_inputs_current && ipt_remove && aq_inputs_current && rm -f "$STATE" "$SIG" "$PENDING" "$BINDINGS"
        return $?
    fi
    while read -r dev idx mid mac ip; do
        [ -n "$mid" ] || continue
        tc_lock_verify && aq_slot_current "$dev" "$idx" || return 1
        cid=$(class_for_mid "$mid")
        if children_ok "$dev" "$mid" && aq_ready "$dev" "$mid" "$cid"; then continue; fi
        AQ_NEW=""
        if ! build_dev "$dev" "$mid" "$ip"; then
            log_error "build or readback failed on $dev mid=$mid"
            if [ "$AQ_NEW" = "$dev $mid" ]; then
                aq_retire "$dev" "$mid" || log_error "rollback pending on $dev mid=$mid"
            fi
            rc=1
        fi
    done <<EOF
$rows
EOF
    while read -r dev idx; do
        if tc_budget_shared "$dev"; then
            tc_lock_verify && sh "$TCM" verify_budget "$dev" "$idx" >>"$LOG" 2>&1 || return 1
        else
            [ "$?" = 1 ] || return 1
        fi
    done <<EOF
$AQ_TARGETS
EOF
    [ "$rc" = 0 ] && aq_check_clients && aq_inputs_current && ipt_build && aq_inputs_current &&
        [ "$AQ_IDX" = "$(tc_ifindex "$IFACE")" ] || return 1
    if [ "$AQ_SAVED" != "$desired" ] || [ ! -f "$STATE" ]; then
        tc_save_marker "$STATE" "$desired" || return 1
    fi
    sig="$key
$sig"
    if [ "$oldsig" != "$sig" ]; then tc_save_marker "$SIG" "$sig" || return 1; fi
    aq_save_bindings "$bindings" && rm -f "$PENDING"
}

case "${1:-}" in
    teardown) ;;
    "")
        tc_regular_or_missing "$PLAN" || exit 14
        [ -s "$PLAN" ] || [ -e "$STATE" ] || [ -L "$STATE" ] || [ -e "$PENDING" ] ||
            [ -L "$PENDING" ] || [ -e "$BINDINGS" ] || [ -L "$BINDINGS" ] ||
            [ -e "$SIG" ] || [ -L "$SIG" ] ||
            [ -e "$RUN/app_qos.ip6" ] || [ -L "$RUN/app_qos.ip6" ] || exit 0 ;;
    *) exit 1 ;;
esac

aq_lock || exit 12
AQ_TMP=""
trap aq_cleanup EXIT
trap 'exit 143' TERM HUP
trap 'exit 130' INT
aq_tc_lock || { log "busy: preserve previous application QoS state"; exit 12; }

AQ_TMP=$(mktemp -d "$RUN/.al_input.XXXXXX") || exit 14
SOURCE=""
AQ_SESSION=""
AQ_SLOT_GEN=""
AQ_TARGETS=""
AQ_STAMPED=0
AQ_ONE=50; AQ_TWO=35; AQ_THREE=15
if ! tc_app_prepare_inputs "$AQ_TMP"; then
    log_error "application state unavailable or inconsistent; preserving previous queues"
    if [ ! -e "$RUN/app_limit.dirty" ] && [ ! -L "$RUN/app_limit.dirty" ]; then
        tc_save_marker "$RUN/app_limit.dirty" "" || log_error "cannot mark app limits for retry"
    fi
    exit 14
fi
tc_app_state_copy "$SIG" "$AQ_TMP/sig" &&
    tc_app_state_copy "$PROFILE" "$AQ_TMP/profile" &&
    tc_app_state_copy "$RUN/app_limits.targets" "$AQ_TMP/targets" &&
    tc_app_state_copy "$BINDINGS" "$AQ_TMP/bindings" &&
    AQ_BINDINGS=$(aq_read_bindings) &&
    AQ_SAVED=$(aq_saved_rows "$AQ_TMP/app_qos.state") &&
    AQ_PENDING=$(aq_saved_rows "$AQ_TMP/app_qos.pending") || exit 14
if [ "$1" = teardown ]; then
    aq_teardown "$2" "$3" || exit 14
    exit 0
fi

SOURCE=$PLAN
AQ_RAW_PLAN="$AQ_TMP/plan"
PLAN=$AQ_RAW_PLAN
tc_app_state_copy "$SOURCE" "$PLAN" || exit 14
[ -f "$PLAN" ] && AQ_SESSION=$(aq_validate_plan) || {
    log_error "invalid or missing plan"
    exit 1
}
aq_read_targets || { log_error "changed or unavailable QoS target"; exit 14; }
# 仅在持锁、计划有效时探测一次。结果不明时保留原签名、队列和待恢复记录。
probe_ipv6 || exit 14
aq_session_current || aq_drop_ips || exit 14
if ! aq_sync; then
    tc_lock_verify || { log_error "lost TC lock; preserving application QoS state"; exit 14; }
    # 双栈写入期间换代，仍持有原锁时立即重建默认档。只退一次，不带旧 IP 重试。
    if [ -n "$AQ_SESSION" ] && ! aq_session_current &&
        [ "$AQ_IDX" = "$(tc_ifindex "$IFACE")" ] && aq_drop_ips && aq_sync; then
        exit 0
    fi
    log_error "incomplete application QoS sync; retry required"
    tc_app_snapshot_current "$SIG" "$AQ_TMP/sig" && tc_lock_verify && rm -f "$SIG"
    exit 14
fi
exit 0
