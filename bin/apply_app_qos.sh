#!/system/bin/sh
# apply_app_qos.sh — HNC v6.0.0: 应用感知三档 fq_codel QoS 双栈引擎 (32位正交位域 + 单应用限速无损共存 + tc_action 协同锁)
#
# 正交契约 (T2 第 1 & 8 项):
#   - [25:24] 0x03000000: Tier 1 实时档 0x01000000/0x03000000 (prio 0, 50% rate)
#                         Tier 2 交互默认档 0x00000000/0x03000000 (prio 1, 35% rate, prio 9 u32 兜底)
#                         Tier 3 后台大流档 0x03000000/0x03000000 (prio 2, 15% rate)
#   - parent 1:<cid> 二级 fw 过滤器挂于 prio 2, 让同设备的单应用限速 app_limits (prio 1, 0xfc000000) 优先匹配;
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
INNER_PREF_FW=2
INNER_PREF_FW_V6=4
INNER_PREF_ALL=9
INNER_PREF_ALL_V6=10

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

to_kbit() {
    awk -v v="$1" 'BEGIN{
        n = v + 0; u = v; sub(/^[0-9.]+/, "", u); u = tolower(u)
        if (u ~ /^g/) k = n * 1000000; else if (u ~ /^m/) k = n * 1000; else if (u ~ /^k/) k = n; else k = n / 1000
        k = int(k + 0.5); if (k < 1) k = 1; print k }'
}

# 当关闭某台设备的 app_qos 但该设备仍有 app_limits 时, 自动恢复 1:9eXX 兜底子类 + prio 9 过滤器, 严防逃逸至 1:9999!
# 一个新子类必须在同一把动作锁内完成建类、挂叶子、绑定和读回；
# 允许某个在建类尚无过滤器的例外只对本次确认新建的那个类生效。
aq_bound() {
    printf '%s\n' "$1" | awk -v c="$2" '$1=="F" && $2==c {
        if ($4=="all") a++; else if ($4=="ip") i++; else if ($4=="ipv6") v++
    } END {
        if (a==1 && !i && !v) print "all"
        else if (!a && i<=1 && v<=1) print (i?"4":"") (v?"6":"")
        else exit 1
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
        2|default)
            pref=$INNER_PREF_ALL
            [ "$proto" != ipv6 ] || pref=$INNER_PREF_ALL_V6
            tc filter add dev "$dev" parent "1:$cid" protocol "$proto" prio "$pref" u32 \
                match u32 0 0 flowid "1:$child" 2>/dev/null ||
                tc filter add dev "$dev" parent "1:$cid" protocol "$proto" prio "$pref" \
                    matchall flowid "1:$child" 2>/dev/null ;;
        *) return 1 ;;
    esac
}

aq_bind() {
    local dev=$1 cid=$2 child=$3 tier=$4 bound=$5 after
    case "$bound" in
        all|46) return 0 ;;
        4) aq_filter_add "$dev" "$cid" "$child" "$tier" ipv6 || return 1 ;;
        6) aq_filter_add "$dev" "$cid" "$child" "$tier" ip || return 1 ;;
        '')
            if ! aq_filter_add "$dev" "$cid" "$child" "$tier" all; then
                aq_filter_add "$dev" "$cid" "$child" "$tier" ip &&
                    aq_filter_add "$dev" "$cid" "$child" "$tier" ipv6 || return 1
            fi ;;
        *) return 1 ;;
    esac
    after=$(tc_app_tree_snapshot "$dev" "$cid") || return 1
    case "$(aq_bound "$after" "$child")" in all|46) return 0 ;; *) return 1 ;; esac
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

aq_child() {
    local dev=$1 cid=$2 child=$3 major=$4 tier=$5 rate=$6 ceil=$7 prio=$8
    local snap bound created=0 idx marker line mode=add
    idx=$(tc_ifindex "$dev") || return 1
    marker="$RUN/tc_aq_new_$dev.$idx.$cid"
    snap=$(tc_app_tree_snapshot "$dev" "$cid") || return 1
    bound=$(aq_bound "$snap" "$child") || return 1
    if printf '%s\n' "$snap" | grep -Fxq "C $child"; then
        mode=change
    else
        line=$(tc_class_line "$dev" "$child") && [ -z "$line" ] || return 1
    fi
    [ "$idx" = "$(tc_ifindex "$dev")" ] || return 1
    tc class "$mode" dev "$dev" parent "1:$cid" classid "1:$child" htb rate "$rate" ceil "$ceil" prio "$prio" 2>/dev/null || return 1
    if [ "$mode" = add ]; then
        created=1
        tc_save_marker "$marker" "$child" || return 1
    fi
    if line=$(tc_class_line "$dev" "$child") &&
        [ "${line#class htb 1:$child parent 1:$cid }" != "$line" ] &&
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
    local iface=$1 mid=$2 cid rc ceil ck def_hex def_rate
    cid=$(class_for_mid "$mid")
    def_hex=$(applim_def_minor "$mid")
    rc=$(class_rate_ceil "$iface" "$cid") || return 1
    ceil=${rc#* }
    ck=$(to_kbit "$ceil")
    def_rate=$((ck / 2))
    [ "$def_rate" -lt 1000 ] && def_rate=1000
    [ "$def_rate" -gt "$ck" ] && def_rate="$ck"
    aq_child "$iface" "$cid" "$def_hex" "$def_hex" default "${def_rate}kbit" "${ck}kbit" 2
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
    case "$current" in all|46) return 0 ;; esac
    if [ -z "$current" ] && tc filter add dev "$dev" parent 1: protocol all pref "$ROOT_PREF" \
        handle "$mask" fw flowid "1:$cid" 2>/dev/null; then :
    else
        [ "$current" = 4 ] || tc filter add dev "$dev" parent 1: protocol ip pref "$ROOT_PREF" \
            handle "$mask" fw flowid "1:$cid" 2>/dev/null || return 1
        [ "$current" = 6 ] || tc filter add dev "$dev" parent 1: protocol ipv6 pref "$ROOT_PREF_V6" \
            handle "$mask" fw flowid "1:$cid" 2>/dev/null || return 1
    fi
    rows=$(aq_root_rows "$dev" "$mid" "$cid") || return 1
    case "$(aq_bound "$rows" "$cid")" in all|46) return 0 ;; *) return 1 ;; esac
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
    for tier in 1 3 2; do
        tc_remove_inner_child "$dev" "$cid" "$(child_minor "$mid" "$tier")" || return 1
    done
    aq_root_remove "$dev" "$mid" "$cid" "$idx" || return 1
    snapshot=$(tc_app_tree_snapshot "$dev" "$cid") || return 1
    if printf '%s\n' "$snapshot" | grep -Eq '^C 90[0-3][0-9a-f]$'; then
        restore_applim_default_child "$dev" "$mid" || return 1
    fi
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
    local all
    all=$(tc class show dev "$iface" 2>/dev/null) || return 1
    [ -n "$all" ] || return 1
    printf '%s\n' "$all" | awk -v mids="$*" '
        function kbit(v,   n, u, k) {
            n = v + 0; u = v; sub(/^[0-9.]+/, "", u); u = tolower(u)
            if (u ~ /^g/) k = n * 1000000
            else if (u ~ /^m/) k = n * 1000
            else if (u ~ /^k/) k = n
            else k = n / 1000
            k = int(k + 0.5)
            return (k < 1) ? 1 : k
        }
        $1 == "class" && $2 == "htb" {
            r = ""; c = ""
            for (i = 4; i <= NF; i++) {
                if ($i == "rate") r = $(i+1)
                if ($i == "ceil") c = $(i+1)
                if ($i == "parent") parent[$3] = $(i+1)
                if ($i == "prio") prio[$3] = $(i+1)
            }
            if (r != "") {
                if (c == "") c = r
                rate_k[$3] = kbit(r)
                ceil_k[$3] = kbit(c)
            }
        }
        END {
            n = split(mids, arr, " ")
            pct[1] = 50; pct[2] = 35; pct[3] = 15
            for (idx = 1; idx <= n; idx++) {
                mid = arr[idx] + 0
                if (mid <= 0) continue
                pcid = (mid == 1) ? "1:100" : sprintf("1:%d", mid)
                if (!(pcid in rate_k)) exit 1
                pr = rate_k[pcid]; pc = ceil_k[pcid]
                for (t = 1; t <= 3; t++) {
                    ccid = sprintf("1:%x", 40960 + mid * 4 + t)
                    if (!(ccid in rate_k) || parent[ccid]!=pcid || !(ccid in prio) || prio[ccid]!=(t-1)) exit 1
                    want = int(pr * pct[t] / 100)
                    if (want < 1) want = 1
                    d = rate_k[ccid] - want
                    if (d < 0) d = -d
                    if (d > want * 0.02 + 1) exit 1
                    if (ceil_k[ccid] != pc) exit 1
                }
            }
        }'
}

aq_ready() {
    local dev=$1 mid=$2 cid=$3 snap leaf rows t child main alt
    snap=$(tc_app_tree_snapshot "$dev" "$cid") || return 1
    rows=$(aq_root_rows "$dev" "$mid" "$cid") || return 1
    case "$(aq_bound "$rows" "$cid")" in all|46) ;; *) return 1 ;; esac
    for t in 1 2 3; do
        child=$(child_minor "$mid" "$t")
        case "$(aq_bound "$snap" "$child")" in all|46) ;; *) return 1 ;; esac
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
    local dev=$1 mid=$2 ip=$3 cid info rate ceil rk t r p child idx snapshot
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
    rate=${info% *}; ceil=${info#* }
    rk=$(to_kbit "$rate") || return 1
    [ "$idx" = "$(tc_ifindex "$dev")" ] || return 1
    if ! printf '%s\n' "$snapshot" | grep -q '^C a'; then
        AQ_NEW="$dev $mid"
    fi
    aq_parent_leaf "$dev" "$cid" "$idx" remove || return 1
    if printf '%s\n' "$snapshot" | grep -Fxq "C $(applim_def_minor "$mid")"; then
        tc_remove_inner_child "$dev" "$cid" "$(applim_def_minor "$mid")" || return 1
    fi
    # 先建立兜底队列；如分类器安装失败，未分类流量仍有去处。
    for t in 2 1 3; do
        case "$t" in 1) p=0; r=$((rk / 2)) ;; 2) p=1; r=$((rk * 35 / 100)) ;; 3) p=2; r=$((rk * 15 / 100)) ;; esac
        [ "$r" -ge 1 ] || r=1
        child=$(child_minor "$mid" "$t")
        aq_child "$dev" "$cid" "$child" "$(leaf_major "$mid" "$t")" "$t" "${r}kbit" "$ceil" "$p" || return 1
    done
    aq_root_enable "$dev" "$mid" "$cid" &&
        aq_ready "$dev" "$mid" "$cid" && children_ok "$dev" "$mid" &&
        [ "$idx" = "$(tc_ifindex "$dev")" ] || return 1
    AQ_NEW=""
    log "verified $dev mid=$mid class=1:$cid rate=$rate ceil=$ceil (50/35/15)"
}

IPT=${HNC_IPT:-"iptables -w 2"}
IP6T=${HNC_IP6T:-"ip6tables -w 2"}
IPV6_OK=""
IPT_RESTORE_BIN=""
IP6T_RESTORE_BIN=""

resolve_restore_bin() {
    local base_cmd=$1 restore_name=$2 env_override=$3 custom_ipt=$4 _bin _dir
    if [ -n "$env_override" ]; then
        command -v "${env_override%% *}" >/dev/null 2>&1 && { printf '%s' "$env_override"; return 0; }
        return 1
    fi
    [ -n "$custom_ipt" ] && return 1
    _bin=$(command -v "${base_cmd%% *}" 2>/dev/null) || return 1
    case "$_bin" in
        */*)
            _dir=${_bin%/*}
            if [ -x "$_dir/$restore_name" ]; then
                printf '%s' "$_dir/$restore_name"
                return 0
            fi
            [ -n "$HNC_TEST_MODE" ] && return 1
            ;;
    esac
    [ -n "$HNC_TEST_MODE" ] && return 1
    command -v "$restore_name" 2>/dev/null || return 1
}

_aq_probe_wait_bin() {
    local _b="$1" _rc
    "$_b" -w 2 -t filter -L -n >/dev/null 2>&1
    _rc=$?
    if [ "$_rc" -eq 2 ]; then
        "$_b" -w -t filter -L -n >/dev/null 2>&1
        _rc=$?
        if [ "$_rc" -eq 2 ]; then
            printf '%s\n' "$_b"
        else
            printf '%s -w\n' "$_b"
        fi
    else
        # rc=0 或 rc=4(短暂 xtables 锁竞争超时)等非语法错误: 保持 -w 2 绝不误剥!
        printf '%s -w 2\n' "$_b"
    fi
}

probe_ipv6() {
    local rc=0
    tc_lock_verify || return 1
    if [ -z "${HNC_IPT:-}" ] && [ -z "${HNC_TEST_MODE:-}" ] && command -v iptables >/dev/null 2>&1; then
        IPT=$(_aq_probe_wait_bin iptables)
    fi
    if [ -z "${HNC_IP6T:-}" ] && [ -z "${HNC_TEST_MODE:-}" ] && command -v ip6tables >/dev/null 2>&1; then
        IP6T=$(_aq_probe_wait_bin ip6tables)
    fi
    IPT_RESTORE_BIN=$(resolve_restore_bin "$IPT" "iptables-restore" "${HNC_IPT_RESTORE:-}" "${HNC_IPT:-}")
    tc_app_ipv6_probe "$IP6T" "$AQ_TMP" "$RUN/app_qos.ip6" mangle || rc=$?
    case "$rc" in
        0)
            IPV6_OK=1
            IP6T_RESTORE_BIN=$(resolve_restore_bin "$IP6T" "ip6tables-restore" "${HNC_IP6T_RESTORE:-}" "${HNC_IP6T:-}") ;;
        8) IPV6_OK=0 ;;
        *) log_error "IPv6 mangle state unavailable; preserving previous queues"; return 1 ;;
    esac
    return 0
}

run_restore_noflush() {
    local rbin=$1 batch=$2 _rc
    [ -n "$rbin" ] && [ -s "$batch" ] || return 1
    # 仅参数错误允许换写法。等待 xtables 期间锁和热点代次都可能改变。
    tc_lock_verify && aq_session_current || return 1
    $rbin -w 2 --noflush < "$batch" 2>/dev/null
    _rc=$?
    [ "$_rc" = 2 ] || return "$_rc"
    tc_lock_verify && aq_session_current || return 1
    $rbin -w --noflush < "$batch" 2>/dev/null
    _rc=$?
    [ "$_rc" = 2 ] || return "$_rc"
    tc_lock_verify && aq_session_current || return 1
    $rbin --noflush < "$batch" 2>/dev/null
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
    local v4_batch="$AQ_TMP/v4" v6_batch="$AQ_TMP/v6" v6_neigh="" _n6_raw="" T batch rbin rows
    # 纯槽位计划不重建历史邻居地址，保留两族 MAC 与队列归属。
    if [ "$IPV6_OK" = 1 ] && [ -z "$AQ_SLOT_GEN" ]; then
        _n6_raw=$(ip -6 neigh show dev "$IFACE" 2>/dev/null) ||
            _n6_raw=$(ip neigh show dev "$IFACE" 2>/dev/null) || return 1
        v6_neigh=$(printf '%s\n' "$_n6_raw" | awk "$TC_IPV6_AWK"'
            $1 ~ /:/ && $NF != "FAILED" && $NF != "INCOMPLETE" {
                k=v6key($1)
                if(!k)next
                for(i=2;i<NF;i++) if($i=="lladdr") {
                    m=tolower($(i+1))
                    if(owner[k] && owner[k]!=m)ambiguous[k]=1
                    owner[k]=m;addr[k]=tolower($1)
                }
            }
            END{for(k in owner) if(!ambiguous[k]) print owner[k],addr[k]}' | sort | tr "\n" ";")
    fi

    awk -v iface="$IFACE" -v cm="$CHAIN_MARK" -v ch="$CHAIN" -v ci="$CHAIN_IP" \
        -v dmask="$DEV_MASK" -v amask="$APPLIM_MASK" -v rt="$TIER_RT" -v bg="$TIER_BG" -v tmask="$TIER_MASK" \
        -v v4f="$v4_batch" -v v6f="$v6_batch" -v has6="$IPV6_OK" -v neigh="$v6_neigh" '
        BEGIN {
            if (has6 == 1 && neigh != "") {
                nn = split(neigh, arr, ";")
                for (k = 1; k <= nn; k++) {
                    if (split(arr[k], kv, " ") == 2 && mac6_cnt[kv[1]] < 8) {
                        mac6_cnt[kv[1]]++
                        mac6[kv[1], mac6_cnt[kv[1]]] = kv[2]
                    }
                }
            }
            print "*mangle" > v4f
            printf ":%s - [0:0]\n:%s - [0:0]\n:%s - [0:0]\n", cm, ch, ci > v4f
            printf "-A %s ! -o %s -j RETURN\n", ch, iface > v4f
            if (has6 == 1) {
                print "*mangle" > v6f
                printf ":%s - [0:0]\n:%s - [0:0]\n:%s - [0:0]\n", cm, ch, ci > v6f
                printf "-A %s ! -o %s -j RETURN\n", ch, iface > v6f
            }
        }
        $1 == "dev" {
            mid = $2 + 0; mac = tolower($3); ip = $4
            dmark = sprintf("0x%08x", 8388608 + mid * 65536)
            if (mac != "") {
                printf "-A %s -i %s -m mac --mac-source %s -m mark --mark 0x0/%s -j MARK --set-xmark %s/%s\n", cm, iface, mac, dmask, dmark, dmask > v4f
                if (has6 == 1)
                    printf "-A %s -i %s -m mac --mac-source %s -m mark --mark 0x0/%s -j MARK --set-xmark %s/%s\n", cm, iface, mac, dmask, dmark, dmask > v6f
            }
            printf "-A %s -m mark --mark %s/%s -g %s\n", ch, dmark, dmask, ci > v4f
            if (ip != "")
                printf "-A %s -d %s -m mark --mark 0x0/%s -g %s\n", ch, ip, amask, ci > v4f
            if (has6 == 1) {
                printf "-A %s -m mark --mark %s/%s -g %s\n", ch, dmark, dmask, ci > v6f
                for (j = 1; j <= mac6_cnt[mac]; j++)
                    printf "-A %s -d %s -m mark --mark 0x0/%s -g %s\n", ch, mac6[mac, j], amask, ci > v6f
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
    ' "$PLAN" || return 1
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
            run_restore_noflush "$rbin" "$batch" ||
                replay_qos_batch_fallback "$T" "$batch" || return 1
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
            if(++ifaces!=1||NF!=2||$2!~/^[a-zA-Z0-9_][a-zA-Z0-9_.-]*$/||length($2)>15||$2=="ifb0"||$2=="lo")exit 1
            next
        }
        $1=="dev" {
            if(!ifaces || (NF!=3 && NF!=4) || $2!~/^[1-9][0-9]?$/ || !mac($3) ||
                mids[$2]++ || macs[tolower($3)]++ || (NF==4 && (!ipv4($4)||ips[$4]++)))exit 1
            devices++; next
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
aq_slot_current() {
    [ -z "$AQ_SLOT_GEN" ] || [ "$AQ_SLOT_GEN" = "$(aq_slot_generation)" ]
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
    local clients="$AQ_TMP/clients" rc=0 slots=0
    sh "$HNC_DIR/bin/tc_restore_plan.sh" "$IFACE" --clients > "$clients" || rc=$?
    if [ "$rc" = 3 ] && [ ! -s "$clients" ]; then
        # 只接受调度器明确生成的纯槽位计划。会话失效之后临时移除地址
        # 的副本不能绕过原本对本地 IP、远端分类和 epoch 的归属检查。
        awk '!NF || ($1=="iface" && NF==2){next}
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
    awk -v slots="$slots" '
        FILENAME==ARGV[1] {
            if($1!="client" || NF!=10)exit 1
            m=$2
            if($8==0 && $9==1 && $5>0 && m!~/^02:5e:00:/ && m!="00:00:00:00:00:00" && m!="ff:ff:ff:ff:ff:ff") {
                owner[m]=$5
                if($4==1)addr[m]=$3
            }
            next
        }
        $1=="dev"{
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
        rm -f "$SIG"
}

aq_retire() {
    local dev=$1 mid=$2 cid line snap
    tc_valid_iface "$dev" && [ "$dev" != ifb0 ] && [ "$dev" != lo ] || return 1
    case "$mid" in [1-9]|[1-9][0-9]) ;; *) return 1 ;; esac
    cid=$(class_for_mid "$mid")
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
    local old desired combined oldsig sig rows dev cid mid ip mac rc=0 key
    old="$AQ_SAVED
$AQ_PENDING"
    desired=$(awk '$1=="iface"{d=$2}$1=="dev"{print d,($2==1?100:$2)}' "$PLAN") || return 1
    combined=$(printf '%s\n%s\n' "$old" "$desired" | awk 'NF && !seen[$0]++') || return 1
    rows=$(awk '$1=="dev"{print $2,tolower($3),$4}' "$PLAN") || return 1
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
        aq_inputs_current && ipt_remove && aq_inputs_current && rm -f "$STATE" "$SIG" "$PENDING"
        return $?
    fi
    while read -r mid mac ip; do
        [ -n "$mid" ] || continue
        tc_lock_verify && aq_slot_current && [ "$AQ_IDX" = "$(tc_ifindex "$IFACE")" ] || return 1
        cid=$(class_for_mid "$mid")
        if children_ok "$IFACE" "$mid" && aq_ready "$IFACE" "$mid" "$cid"; then continue; fi
        AQ_NEW=""
        if ! build_dev "$IFACE" "$mid" "$ip"; then
            log_error "build or readback failed on $IFACE mid=$mid"
            if [ "$AQ_NEW" = "$IFACE $mid" ]; then
                aq_retire "$IFACE" "$mid" || log_error "rollback pending on $IFACE mid=$mid"
            fi
            rc=1
        fi
    done <<EOF
$rows
EOF
    [ "$rc" = 0 ] && aq_check_clients && aq_inputs_current && ipt_build && aq_inputs_current &&
        [ "$AQ_IDX" = "$(tc_ifindex "$IFACE")" ] || return 1
    if [ "$AQ_SAVED" != "$desired" ] || [ ! -f "$STATE" ]; then
        tc_save_marker "$STATE" "$desired" || return 1
    fi
    sig="$key
$sig"
    if [ "$oldsig" != "$sig" ]; then tc_save_marker "$SIG" "$sig" || return 1; fi
    rm -f "$PENDING"
}

case "${1:-}" in
    teardown) ;;
    "")
        tc_regular_or_missing "$PLAN" || exit 14
        [ -s "$PLAN" ] || [ -e "$STATE" ] || [ -L "$STATE" ] || [ -e "$PENDING" ] ||
            [ -L "$PENDING" ] || [ -e "$SIG" ] || [ -L "$SIG" ] ||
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
if ! tc_app_prepare_inputs "$AQ_TMP"; then
    log_error "application state unavailable or inconsistent; preserving previous queues"
    if [ ! -e "$RUN/app_limit.dirty" ] && [ ! -L "$RUN/app_limit.dirty" ]; then
        tc_save_marker "$RUN/app_limit.dirty" "" || log_error "cannot mark app limits for retry"
    fi
    exit 14
fi
tc_app_state_copy "$SIG" "$AQ_TMP/sig" &&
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
IFACE=$(awk '$1=="iface"{print $2;exit}' "$PLAN")
if [ -n "$IFACE" ]; then
    tc_valid_iface "$IFACE" && AQ_IDX=$(tc_ifindex "$IFACE") || exit 14
fi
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
