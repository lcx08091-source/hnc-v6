#!/system/bin/sh

# v3.5.0 alpha-0: PATH 健壮性,见 service.sh
[ -z "$HNC_SKIP_PATH_HARDENING" ] && [ -z "$HNC_TEST_MODE" ] && export PATH=/system/bin:/system/xbin:/vendor/bin:$PATH:/data/local/hnc/bin
# tc_manager.sh — v3.2.0  Android 16 / KSU 强化版
#
# 核心修复（解释"限速时好时坏"根因）：
#
#  问题1 — 上传方向 TC 永不生效：
#    mirred redirect → ifb0 发生在 PREROUTING 之前
#    此时 iptables MARK=0，ifb0 fw filter 匹配不到，上传走 class 9999
#    修复：ifb0 改用 u32 src IP 匹配，完全不依赖 iptables mark
#
#  问题2 — 下载偶发绕过：
#    旧 burst = 128×Mbps KB → 2Mbps 时 256KB（约1秒数据量）太宽松
#    多线程同时命中 burst 窗口可轻松冲破限速线
#    修复：burst = 2.5×Mbps KB（约 20ms 数据量），严格限速
#
#  问题3 — 硬件 offload 绕过：
#    GRO/GSO/TSO 将小包合并成超大包，tc 按包整形时等效带宽翻倍
#    修复：init_tc 时通过 ethtool + sysfs 禁用全部 offload
#
#  问题4 — QUIC/多线程绕过：
#    fw mark 依赖 iptables 时序，新连接第一包 mark=0 走默认 class
#    修复：主分类改用 u32 IP 匹配（dst=下载, src=上传），fw mark 降为备用
#
# set_limit 签名（v3.2.0 新增第5参数）：
#   set_limit <iface> <mark_id> <down_mbps> <up_mbps> [ip]

HNC_DIR=${HNC_DIR:-/data/local/hnc}
if [ -f "$HNC_DIR/bin/hnc_env.sh" ]; then
    . "$HNC_DIR/bin/hnc_env.sh"
elif [ -f "${0%/*}/hnc_env.sh" ]; then
    . "${0%/*}/hnc_env.sh"
fi
if [ -f "$HNC_DIR/bin/hnc_constants.sh" ]; then
    . "$HNC_DIR/bin/hnc_constants.sh"
elif [ -f "${0%/*}/hnc_constants.sh" ]; then
    . "${0%/*}/hnc_constants.sh"
fi
DEV_MARK_MASK="${HNC_MARK_MASK:-0x00ff0000}"
command -v hnc_dev_mark_hex >/dev/null 2>&1 || {
    hnc_dev_mark_hex() { printf '0x%08x
' $(( 0x00800000 | ($1 << 16) )); }
}
RULES_FILE=$HNC_DIR/data/rules.json
# IP 只从已校验的在线表读取，规则文件中的历史 IP 不能证明当前归属。
LOG=$HNC_DIR/logs/tc.log

log() {
    # v3.5.0 P2-1: 路径不存在时不让 redirect 失败导致整个脚本退出
    [ -d "$(dirname "$LOG")" ] || mkdir -p "$(dirname "$LOG")" 2>/dev/null
    echo "[$(date '+%H:%M:%S')] [TC] $*" >> "$LOG" 2>/dev/null || true
}

# v4.0 Patch 1.6: [ERROR] 前缀便于 grep 故障排查
log_error() {
    [ -d "$(dirname "$LOG")" ] || mkdir -p "$(dirname "$LOG")" 2>/dev/null
    echo "[$(date '+%H:%M:%S')] [TC] [ERROR] $*" >> "$LOG" 2>/dev/null || true
}

# hotfix16.5: unified uplink capability gate.
# If capability_probe says IFB/mirred is unavailable, never try modprobe/ifb0/mirred
# from apply/init/restore/watchdog paths. Downlink HTB/netem stays usable.
CAP_FILE="$HNC_DIR/run/capabilities.json"
UPLINK_MARKER="$HNC_DIR/run/uplink_unsupported"

# hotfix17.5: QoS profile for MIUI/root-HTB fallback.
# compat   = safer bursts, better compatibility with Android Wi-Fi drivers.
# precise  = smaller burst/cburst, closer speed cap, may increase CPU/latency.
QOS_FALLBACK_MARKER="$HNC_DIR/run/tc_qos_fallback"

# v5.3 Smart Queue / SQM foundation. Default is off to keep v5.2.1 behavior.
# When enabled, delay-free device classes use fq_codel/CAKE leaf qdisc instead of
# the old netem-0ms placeholder. Any real delay/jitter/loss still forces netem.
SQM_MODE_FILE="$HNC_DIR/run/sqm_mode"
# rc30.13.1 cleanup: SQM_PROFILE_FILE 在此文件无任何引用 (真实使用在
# sqm_manager.sh 自己声明). 这里只是 SC2034 死变量, 删掉.

json_top_string() {
    local key=$1 file=${2:-$RULES_FILE}
    [ -f "$file" ] || return 1
    tr -d '\n' < "$file" 2>/dev/null \
        | grep -oE '"'"$key"'"[[:space:]]*:[[:space:]]*"[^"]*"' 2>/dev/null \
        | head -1 \
        | sed 's/^[^:]*:[[:space:]]*"//; s/"$//'
}

qos_mode() { echo "$TC_QOS_PROFILE"; }

qos_root_fallback_active() {
    local dev=${1:-} idx current
    if [ -z "$dev" ]; then
        # calc_class_args 的离线参数演算允许旧版单值文件；实际应用必须匹配接口代次。
        current=$(tc_marker_value "$QOS_FALLBACK_MARKER") || current=""
        printf '%s\n' "$current" | grep -Eq '^root_htb( [a-zA-Z0-9_][a-zA-Z0-9_.-]* [1-9][0-9]*)?$' && return 0
        [ -f "$CAP_FILE" ] && grep -Eq '"downlink_mode"[[:space:]]*:[[:space:]]*"(root_htb|htb_root)"|"qos_fallback_required"[[:space:]]*:[[:space:]]*true' "$CAP_FILE" 2>/dev/null
        return $?
    fi
    idx=$(tc_ifindex "$dev") || return 1
    tc_qos_fallback_same "$HNC_DIR/run" "$dev" "$idx"
}

sqm_mode_raw() {
    local v
    v=$(tc_marker_value "$SQM_MODE_FILE" | tr -d '\r\n ' | tr 'A-Z' 'a-z')
    [ -n "$v" ] || v=$(json_top_string sqm_mode | tr -d '\r\n ' | tr 'A-Z' 'a-z')
    case "$v" in
        off|disable|disabled|0|false|no|"") echo off ;;
        fq|fq-codel|fqcodel|fq_codel|lowlatency|low-latency) echo fq_codel ;;
        cake) echo cake ;;
        game|gaming) echo game ;;
        auto|smart|sqm) echo auto ;;
        *) echo off ;;
    esac
}

sqm_mode() { sqm_mode_raw; }

cap_string_value() {
    tc_runtime_caps
    [ "$1" = sqm_recommended_mode ] && [ "$TC_CAP_SQM" != unknown ] || return 1
    printf '%s\n' "$TC_CAP_SQM"
}

sqm_cap_bool() { cap_bool_value "$1" 2>/dev/null || echo unknown; }

sqm_preferred_leaf() {
    local mode cake fqc rec
    mode=$(sqm_mode)
    [ "$mode" = "off" ] && { echo off; return 0; }
    cake=$(sqm_cap_bool tc_cake_supported)
    fqc=$(sqm_cap_bool tc_fq_codel_supported)
    case "$mode" in
        cake)
            [ "$cake" = "false" ] && { echo off; return 0; }
            echo cake ;;
        fq_codel|game)
            [ "$fqc" = "false" ] && { echo off; return 0; }
            echo fq_codel ;;
        auto)
            # v5.20: qdisc_caps 探测(含模块加载)结果优先
            case "$(lowlat_chosen)" in
                cake) echo cake; return 0 ;;
                fq_codel) echo fq_codel; return 0 ;;
            esac
            rec=$(cap_string_value sqm_recommended_mode 2>/dev/null || echo "")
            if [ "$rec" = "cake" ] && [ "$cake" != "false" ]; then echo cake; return 0; fi
            if [ "$fqc" != "false" ]; then echo fq_codel; return 0; fi
            [ "$cake" != "false" ] && { echo cake; return 0; }
            echo off ;;
        *) echo off ;;
    esac
}

tc_needs_v6_redirect() {
    tc_valid_iface "$1" && [ "$(cat "/proc/sys/net/ipv6/conf/$1/disable_ipv6" 2>/dev/null)" != 1 ]
}

tc_has_ifb_redirect() {
    local dump pref2 family=ip
    dump=$(tc_ingress_dump "$1") || return 2
    tc_needs_v6_redirect "$1" && family=all
    pref2=$(tc_read_mirred "$dump" 2 "$family") || return 1
    case "$pref2" in
        'all matchall'|'all u32') return 0 ;;
        'ip u32'|'ip matchall')
            [ "$family" = ip ] && return 0
            case "$(tc_read_mirred "$dump" 3 ipv6)" in 'ipv6 u32'|'ipv6 matchall') return 0 ;; *) return 1 ;; esac ;;
        *) return 1 ;;
    esac
}
tc_ifb_up() {
    ip link show dev "$IFB_IFACE" 2>/dev/null | grep -Eq '<([^>]*,)?UP(,|>)'
}

tc_ifb_path_ready() {
    local dump
    tc_ifb_up || return 1
    dump=$(tc_dump_dev qdisc "$IFB_IFACE") || return 1
    tc_htb_header "$dump" root &&
        class_exists "$IFB_IFACE" 1 && tc_has_ifb_redirect "$1"
}

# 旧版 tc 在 delay=0 时完全省略 jitter。pending 表示这次写入尚无回读，
# 不能按占位叶子调整。数字记录也只用于防覆盖，不是内核生效证明。
netem_remember() {
    local dev=$1 cid=$2 delay=$3 jitter=$4 loss=$5 idx="" marker
    tc_valid_iface "$dev" || return 1
    marker="$HNC_DIR/run/tc_netem_$dev.$cid"
    if [ -n "${6:-}" ]; then
        idx=$6
        tc_ifindex "$dev" "$idx" || return 1
    fi
    if ! gt0 "$delay" && ! gt0 "$jitter" && ! gt0 "$loss"; then
        rm -f "$marker" 2>/dev/null
        return $?
    fi
    [ -n "${idx:-}" ] || idx=$(tc_ifindex "$dev") || idx=-
    tc_save_marker "$marker" "$idx $delay $jitter $loss"
}

netem_remembered() {
    local dev=$1 cid=$2 old delay jitter loss idx marker
    tc_valid_iface "$dev" || return 1
    marker="$HNC_DIR/run/tc_netem_$dev.$cid"
    [ -f "$marker" ] && read -r old delay jitter loss < "$marker" || return 1
    idx=$(tc_ifindex "$dev") || idx=-
    [ "$idx" = "$old" ] || return 1
    if [ "$delay" = pending ]; then echo pending; return 0; fi
    case "$delay$jitter$loss" in ''|*[!0-9.]*) return 1 ;; esac
    printf '%s %s %s\n' "$delay" "$jitter" "$loss"
}

leaf_has_active_netem() {
    local dev=$1 class_id=$2 line
    # 未读到可信状态时不可替换未知的叶子。
    if [ "$#" = 3 ]; then line=$3
    else line=$(tc_leaf "$dev" "$class_id") || return 0; fi
    case "$line" in 'qdisc netem '*) ;; *) return 1 ;; esac
    if printf '%s\n' "$line" | awk '
        {for(i=1;i<NF;i++){
            if($i=="loss" && ($(i+1)+0>0 || ($(i+1)=="random" && $(i+2)+0>0))) exit 0
            if($i=="delay" && ($(i+1)+0>0 || ($(i+2) ~ /(ns|us|ms|s)$/ && $(i+2)+0>0))) exit 0
        }}
        {exit 1}'; then return 0; fi
    netem_remembered "$dev" "$class_id" | awk '{if($1=="pending" || ($1+0==0 && $2+0>0)) hidden=1} END{exit !hidden}'
}

# Linux 对同 handle 的不同 qdisc 类型返回 Invalid qdisc name。换类型时
# 使用另一组保留 handle 做一次 replace，保留旧队列直到内核接受新队列。
# 候选 handle 已挂在其他父类时拒绝，避免嫁接到非本模块的队列。
tc_leaf_handle() {
    local dev=$1 cid=$2 primary=$3 wanted=$4 force=${5:-} alt dump
    case "$primary" in
        9999) alt=7999 ;;
        1[0-9][0-9][0-9]|2[0-9][0-9][0-9]) alt=$((primary+2000)) ;;
        *) return 1 ;;
    esac
    # 弱网可传入同一端口本次写前的读数，空结果也必须接受完整归属核验。
    if [ "$#" = 8 ]; then dump=$8
    else dump=$(tc_dump_dev qdisc "$dev") || return 1; fi
    # 弱网在即将写入时复核父类归属，使用本次选取句柄的同一份队列数据。
    if [ "$#" -ge 7 ]; then
        tc_device_class_owned_from_dump "$dev" "$cid" "$6" "$7" "$dump" || return 1
    fi
    printf '%s\n' "$dump" | awk -v p="1:$cid" -v a="$primary:" -v b="$alt:" -v k="$wanted" -v force="$force" \
        -v iface="$dev" -v ifb="$IFB_IFACE" "$TC_LEAF_AWK"'
        $1=="qdisc" {
            if (NF<4 || $NF=="parent") bad=1
            parent=""
            for(i=3;i<NF;i++) if($i=="parent") parent=$(i+1)
            if(parent==p){current=$3; kind=$2; n++}
            else used[$3]=1
        }
        END {
            if(bad || n>1 || (n && !leaf_allowed(substr(p,3),kind,current,iface==ifb)))exit 1
            chosen=a
            if(current==a && (kind!=k || force=="new")) chosen=b
            if(current==b && kind==k && force!="new") chosen=b
            if(used[chosen]) exit 1
            sub(/:$/,"",chosen); print chosen
        }'
}

tc_leaf_matches() {
    local dump line
    dump=$(tc_dump_dev qdisc "$1") && tc_htb_header "$dump" || return 1
    line=$(tc_leaf_from_dump "$dump" "$2" strict) || return 1
    tc_leaf_line_matches "$line" "$3" "$4"
}

tc_leaf_line_matches() {
    case "$1" in "qdisc $3 $2:"|"qdisc $3 $2: "*) return 0 ;; esac
    return 1
}

# 写设备叶子之前核验同一代端口、父类、应用子树与句柄。写入报错后
# 同样可能已有部分变动，兼容语法和降级算法不能继续使用旧快照。
tc_leaf_classes() {
    local dev=$1 cid=$2 idx=$3 classes
    tc_ifindex "$dev" "$idx" || return 1
    classes=$(tc_dump_dev class "$dev") || return 1
    subclasses_own_class "$dev" "$cid" "$classes" && return 1
    printf '%s\n' "$classes"
}

tc_fresh_leaf_handle() {
    local dev=$1 cid=$2 primary=$3 kind=$4 idx=$5 classes leaves line
    if [ "$cid" = 9999 ]; then
        tc_leaf_handle "$dev" "$cid" "$primary" "$kind"
        return $?
    fi
    classes=$(tc_leaf_classes "$dev" "$cid" "$idx") || return 1
    # SQM 和占位队列不得抢占同步地址或重试期间刚接管的弱网。
    # 只有显式清除弱网时可以替换活动 netem。
    if [ "${6:-}" = idle ]; then
        leaves=$(tc_dump_dev qdisc "$dev") || return 1
        line=$(tc_leaf_from_dump "$leaves" "$cid" strict) || return 1
        leaf_has_active_netem "$dev" "$cid" "$line" && return 1
        tc_leaf_handle "$dev" "$cid" "$primary" "$kind" "" "$idx" "$classes" "$leaves"
        return $?
    fi
    tc_leaf_handle "$dev" "$cid" "$primary" "$kind" "${6:-}" "$idx" "$classes"
}

sqm_leaf_replace() {
    local dev=$1 class_id=$2 leaf_handle=$3 kind=${4:-}
    [ -n "$kind" ] || kind=$(sqm_preferred_leaf)
    lowlat_leaf_set "$dev" "1:$class_id" "$leaf_handle" "$kind" replace "$5" "${6:-}"
}

netem_leaf_replace_zero() {
    local dev=$1 class_id=$2 primary=$3 idx=$4 leaf_handle lim current
    leaf_handle=$(tc_fresh_leaf_handle "$dev" "$class_id" "$primary" netem "$idx" idle) || return 1
    lim=$(netem_limit_pkts "${5:-0}" 0 0)
    tc_ifindex "$dev" "$idx" && tc_lock_verify || return 1
    if tc qdisc replace dev "$dev" parent "1:$class_id" handle "${leaf_handle}:" netem delay 0ms limit "$lim" 2>/dev/null ||
        { netem_retry_allowed "$dev" "$class_id" "$idx" "$primary" idle "$leaf_handle" || return 1
          tc qdisc add dev "$dev" parent "1:$class_id" handle "${leaf_handle}:" netem delay 0ms limit "$lim" 2>/dev/null; }; then
        netem_verify "$dev" "$class_id" 0 0 0 "$leaf_handle" && tc_ifindex "$dev" "$idx" && tc_lock_verify
        return $?
    else
        netem_retry_allowed "$dev" "$class_id" "$idx" "$primary" idle "$leaf_handle" || return 1
        current=$(tc_leaf "$dev" "$class_id" strict) && tc_ifindex "$dev" "$idx" || return 1
    fi
    # HTB-only 内核可保留内建 FIFO，不把仍在的 AQM 当成已关闭。
    case "$current" in ''|'qdisc pfifo '*|'qdisc pfifo_fast '*|'qdisc bfifo '*) return 0 ;; esac
    return 1
}

# ═══════════════════════════════════════════════════════════════
# v5.20: 低延迟 qdisc 兜底链 cake → fq_codel → fq → sfq(→ pfifo 不算 AQM)
# run/qdisc_caps.json 由 bin/qdisc_caps.sh probe 写(capability_probe 开头调用,
# 会先尝试 modprobe/insmod sch_cake / sch_fq_codel / sch_fq)。这里只读 chosen,
# 从 chosen 起往下试; json 缺失/chosen=pfifo → 整条链都试(探测可能过期, 多试
# 几次失败的 tc 调用代价很小)。
# ═══════════════════════════════════════════════════════════════
QDISC_CAPS_FILE="$HNC_DIR/run/qdisc_caps.json"
LEAF_AQM_FILE="$HNC_DIR/run/tc_leaf_aqm"
LOWLAT_ORDER="cake fq_codel fq sfq"
LOWLAT_APPLIED=""

lowlat_chosen() {
    [ -f "$QDISC_CAPS_FILE" ] || return 0
    local v
    v=$(tr -d '\n' < "$QDISC_CAPS_FILE" 2>/dev/null | sed -n 's/.*"chosen"[[:space:]]*:[[:space:]]*"\([a-z_]*\)".*/\1/p' | head -1)
    case "$v" in cake|fq_codel|fq|sfq|pfifo) echo "$v" ;; esac
}

# 低延迟开关(每设备「低延迟」/ 全局整形默认类)用: 从 chosen 起
lowlat_chain() {
    local c k started=0 out=""
    c=$(lowlat_chosen)
    case "$c" in ''|pfifo) echo "$LOWLAT_ORDER"; return 0 ;; esac
    for k in $LOWLAT_ORDER; do
        [ "$k" = "$c" ] && started=1
        [ "$started" = 1 ] && out="$out $k"
    done
    echo "${out# }"
}

# 默认叶子(未开低延迟的设备 class / 默认类 1:9999)用: fq_codel 可用时优先 fq_codel
# (HTB 下的标准叶子, CPU 开销比 cake 低), 否则同 lowlat_chain。
lowlat_chain_default() {
    local ch k out=""
    ch=$(lowlat_chain)
    case " $ch " in *" fq_codel "*) ;; *) echo "$ch"; return 0 ;; esac
    for k in $ch; do [ "$k" = fq_codel ] || out="$out $k"; done
    echo "fq_codel${out}"
}

# lowlat_leaf_set <dev> <parent 1:N> <handle 不带冒号> [chain] [add|replace] [设备 ifindex] [idle]
# 成功: LOWLAT_APPLIED=<kind>, return 0。链上全失败 return 1(不碰 pfifo)。
lowlat_leaf_set() {
    local dev=$1 parent=$2 primary=$3 chain=${4:-} op=${5:-replace} idx=${6:-} guard=${7:-} k handle retry cid=${2#1:}
    LOWLAT_APPLIED=""
    if [ "$cid" = 9999 ]; then
        subclasses_own_class "$dev" "$cid" && return 1
    else
        tc_ifindex "$dev" "$idx" || return 1
    fi
    [ -n "$chain" ] || chain=$(lowlat_chain)
    for k in $chain; do
        handle=$(tc_fresh_leaf_handle "$dev" "$cid" "$primary" "$k" "$idx" "$guard") || return 1
        case "$k" in
            cake) set -- besteffort ;;
            fq_codel) set -- target 5ms interval 100ms quantum 1514 limit 1024 ;;
            fq) set -- ;;
            sfq) set -- perturb 10 ;;
            *) continue ;;
        esac
        if [ "$cid" = 9999 ] && [ "$op" = replace ] && tc_leaf_matches "$dev" "$cid" "$handle" "$k"; then
            netem_same_port "$dev" "$idx" && tc_lock_verify || return 1
            LOWLAT_APPLIED=$k
            return 0
        fi
        netem_same_port "$dev" "$idx" && tc_lock_verify || return 1
        if ! tc qdisc "$op" dev "$dev" parent "$parent" handle "${handle}:" "$k" "$@" 2>/dev/null; then
            case "$k" in cake|fq_codel) ;; *) continue ;; esac
            if [ "$cid" != 9999 ]; then
                retry=$(tc_fresh_leaf_handle "$dev" "$cid" "$primary" "$k" "$idx" "$guard") || return 1
                [ "$retry" = "$handle" ] && tc_ifindex "$dev" "$idx" || return 1
            fi
            netem_same_port "$dev" "$idx" && tc_lock_verify || return 1
            tc qdisc "$op" dev "$dev" parent "$parent" handle "${handle}:" "$k" 2>/dev/null || continue
        fi
        tc_leaf_matches "$dev" "$cid" "$handle" "$k" && netem_same_port "$dev" "$idx" && tc_lock_verify || return 1
        LOWLAT_APPLIED=$k
        return 0
    done
    return 1
}

# 默认类 1:9999 叶子: 已有叶子不动(init 幂等, 不重置队列), 没有才按默认链 add。
default_class_leaf_ensure() {
    local dev=$1
    local leaf
    leaf=$(tc_leaf "$dev" 9999) || return 1
    [ -n "$leaf" ] && return 0
    lowlat_leaf_set "$dev" 1:9999 9999 "$(lowlat_chain_default)" add
}

# tc_leaf_aqm: 设备 class 默认叶子用 AQM(fq_codel/cake…)代替 netem-0ms 占位。
# 取值 auto(默认)| on | off; run/tc_leaf_aqm 优先, 其次 rules.json 顶层 tc_leaf_aqm。
#   auto: 采用 qdisc_caps 的 cake/fq_codel；无缓存时只认同接口受管默认类的实际能力
#   on  : 链上任一可用即开; off: 保持旧 netem 占位
# 用户配了真实延迟/抖动/丢包时叶子一律是 netem(ensure_device_class/set_netem_only 保证)。
leaf_aqm_mode() {
    local v
    v=$(tc_marker_value "$LEAF_AQM_FILE" | tr -d '\r\n ' | tr 'A-Z' 'a-z')
    [ -n "$v" ] || v=$(json_top_string tc_leaf_aqm 2>/dev/null | tr -d '\r\n ' | tr 'A-Z' 'a-z')
    [ -n "$v" ] || v=$(tr -d '\n' 2>/dev/null < "$RULES_FILE" | sed -nE 's/.*"tc_leaf_aqm"[[:space:]]*:[[:space:]]*(true|false).*/\1/p' | head -1)
    case "$v" in
        on|true|1|yes) echo on ;;
        off|false|0|no|netem) echo off ;;
        *) echo auto ;;
    esac
}
default_leaf_aqm_enabled() {
    local nic=${1:-} line
    case "$(leaf_aqm_mode)" in
        off) return 1 ;;
        on) return 0 ;;
    esac
    case "$(lowlat_chosen)" in cake|fq_codel) return 0 ;; esac
    # 探测尚未落盘时，原生限速可能已用上 fq_codel。仅在本代受管根的
    # 默认类有明确证据时恢复 AQM；不采信其他端口、外部叶子或失效缓存。
    [ ! -e "$QDISC_CAPS_FILE" ] && [ ! -L "$QDISC_CAPS_FILE" ] &&
        tc_valid_iface "$nic" && tc_root_marker "$nic" >/dev/null || return 1
    if [ "$#" = 2 ]; then line=$(tc_leaf_from_dump "$2" 9999 strict) || return 1
    else line=$(tc_leaf "$nic" 9999 strict) || return 1; fi
    tc_leaf_line_matches "$line" 9999 fq_codel || tc_leaf_line_matches "$line" 9999 cake
}

leaf_qdisc_kind_exact() {
    tc_leaf "$1" "$2" | awk '$1=="qdisc"{print $2; exit}'
}
leaf_is_lowlat() {
    local kind line
    if [ "$#" = 3 ]; then
        line=$(tc_leaf_from_dump "$3" "$2" strict) || return 1
        kind=$(printf '%s\n' "$line" | awk '{print $2}')
    else
        kind=$(leaf_qdisc_kind_exact "$1" "$2")
    fi
    case "$kind" in cake|fq_codel|fq|sfq) return 0 ;; esac
    return 1
}

if [ -r "${0%/*}/hnc_capability_read.sh" ]; then
    . "${0%/*}/hnc_capability_read.sh" || exit 1
elif [ -r "$HNC_DIR/bin/hnc_capability_read.sh" ]; then
    . "$HNC_DIR/bin/hnc_capability_read.sh" || exit 1
else
    log_error "missing hnc_capability_read.sh"
    case "$1" in cleanup|status) ;; *) exit 1 ;; esac
fi

# 调用各处理函数的 local iface 是热点口，即使当前叶子在共享 ifb0 上。
# 一条命令只解析一次同代快照，恢复多个设备时不重复启动 awk 或 sh。
TC_CAP_GENERATION=
tc_runtime_caps() {
    local ap=${iface:-} index= row
    if tc_valid_iface "$ap" && { read -r index < "${HNC_SYS_NET:-/sys/class/net}/$ap/ifindex"; } 2>/dev/null; then
        case "$index" in ''|0*|*[!0-9]*) index= ;; esac
    fi
    [ "$TC_CAP_GENERATION" != "$ap/$index" ] || return 0
    TC_CAP_GENERATION="$ap/$index"
    TC_CAP_HTB=unknown TC_CAP_NETEM=unknown TC_CAP_UP=unknown TC_CAP_UP_MODE=unknown
    TC_CAP_CAKE=unknown TC_CAP_FQ=unknown TC_CAP_SQM=unknown TC_CAP_COOLING=0
    [ -n "$index" ] || return 0
    if [ -f "$UPLINK_MARKER" ] && hnc_cap_read "$ap" "$index" 0 cooling >/dev/null; then TC_CAP_COOLING=1; fi
    [ -f "$CAP_FILE" ] && row=$(hnc_cap_read "$ap" "$index" 0 tc) || return 0
    read -r TC_CAP_HTB TC_CAP_NETEM TC_CAP_UP TC_CAP_UP_MODE TC_CAP_CAKE TC_CAP_FQ TC_CAP_SQM <<EOF_CAP
$row
EOF_CAP
}

cap_bool_value() {
    tc_runtime_caps
    case "$1" in
        tc_cake_supported) echo "$TC_CAP_CAKE" ;;
        tc_fq_codel_supported) echo "$TC_CAP_FQ" ;;
        *) return 1 ;;
    esac
}

# 无法观测时仍允许真实操作并核验；只有当前代次明确不支持才提前返回。
tc_limit_supported_runtime() {
    tc_runtime_caps
    [ "$TC_CAP_HTB" != false ]
}

tc_delay_supported_runtime() {
    tc_limit_supported_runtime && [ "$TC_CAP_NETEM" != false ]
}

log_tc_unsupported_once() {
    local where=${1:-tc} kind=${2:-tc}
    mkdir -p "$HNC_DIR/run" 2>/dev/null || true
    local once="$HNC_DIR/run/${kind}_unsupported_logged"
    # 诊断记录不参与是否支持的判定。不可在持锁时打开已有 FIFO 或链接。
    if [ ! -e "$once" ] && [ ! -L "$once" ]; then
        log "$where: $kind unsupported by capabilities; skip tc operation and return fast"
        tc_save_marker "$once" 1 || log_error "cannot record $kind warning"
    fi
}

uplink_supported_runtime() {
    tc_runtime_caps
    [ "$TC_CAP_COOLING" = 0 ] && [ "$TC_CAP_UP" != false ]
}

cap_uplink_mode_value() {
    tc_runtime_caps
    [ "$TC_CAP_UP_MODE" != unknown ] || return 1
    printf '%s\n' "$TC_CAP_UP_MODE"
}

# ═══════════════════════════════════════════════════════════════
# v3.3.1 浮点数比较助手
# 问题：shell 内置 `[ x -gt 0 ]` 对 "0.2" 这种小数直接报错，
# 导致 set_limit/set_delay 里所有 `if [ "${val:-0}" -gt 0 ]` 判断
# 在小数输入下统统走 false 分支，限速规则永远不会被创建。
# 症状：整数 Mbps 生效、小数 Mbps（0.1 / 0.2 / 0.5）完全不生效。
#
# 用法：gt0 "$var"            # $var > 0 ?
# ═══════════════════════════════════════════════════════════════
gt0() {
    # 延迟和抖动通常是整数。只检查数字，避免前导零被解释成八进制。
    case "${1:-0}" in
        *[!0123456789]*) awk -v v="$1" 'BEGIN{exit !(v+0 > 0)}' ;;
        *[123456789]*) return 0 ;;
        *) return 1 ;;
    esac
}

# rc18: parse a tc rate string (e.g. "10Mbit", "500Kbit", "1Gbit", "8000000bit")
# into bits/sec. Empty/unparseable → 0 (callers treat 0 as "unlimited/unknown").
rate_to_bps() {
    awk -v s="${1:-}" 'BEGIN{
        if(s==""){print 0; exit}
        n=s; sub(/[A-Za-z]+$/,"",n); u=s; sub(/^[0-9.]+/,"",u);
        m=1;
        if(u ~ /^[Gg]/) m=1000000000;
        else if(u ~ /^[Mm]/) m=1000000;
        else if(u ~ /^[Kk]/) m=1000;
        v=(n+0)*m; if(v<0)v=0; printf "%.0f\n", (v - (v % 1));
    }'
}

# rc18: pick a netem queue limit (packets) that won't bottleneck the class rate
# (old fixed "limit 100" tail-drops above ~50Mbit and caps throughput) but also
# won't add bufferbloat at low rates. packets ≈ rate_bps × (delay+jitter+50ms)
# of buffer, clamped [100, 20000]. rate_bps 0/empty → assume 1Gbit (generous,
# used for the unlimited default class so it never bottlenecks).
netem_limit_pkts() {
    awk -v r="${1:-0}" -v d="${2:-0}" -v j="${3:-0}" 'BEGIN{
        if(r+0<=0) r=1000000000;
        win=(d+j+50)/1000.0;
        p=int(r*win/8/1500)+1;
        if(p<100)p=100; if(p>20000)p=20000;
        print p;
    }'
}

# ─── 常量 ────────────────────────────────────────────────────
DEFAULT_RATE="1000mbit"
IFB_IFACE="ifb0"
FILTER_PRIO_FW=1       # fw mark filter（备用）
FILTER_PRIO_BASE=100   # u32 IP filter 基准优先级（每设备 100+class_id）
INGRESS_POLICE_PRIO_BASE=300  # rc18: per-client ingress police filter prio (IFB-less uplink fallback)

# rc3.1.34 修 #14: 防御 mark_id 非数字传入. 3 处 set_limit/set_delay/remove_device
# 之前 `printf "%d" "$mark_id"` 对非数字会输出 0 + stderr 报错 → class_id=0 →
# 跟 tc root class 冲突或全局影响. 上游 silent fail 漏出垃圾 mid 时整个 tc
# 链被污染. 用 case glob 校验, 仿 Go 端 intRE 模式.
_validate_mark_id() {
    local mid=$1
    case "$mid" in
        ''|0*|???*|*[!0-9]*)
            log "ERROR: invalid mark_id '$mid' (not a positive integer)"
            return 1 ;;
        *)
            # 范围检查: 1-99 跟 apply_device_rule.sh get_or_assign_mid 一致
            if [ "$mid" -lt 1 ] || [ "$mid" -gt 99 ]; then
                log "ERROR: mark_id '$mid' out of range [1,99]"
                return 1
            fi
            return 0 ;;
    esac
}

# v5.12: mark_id → HTB class 号映射。
# 旧实现 class 号 = mark_id,mark_id=1 得到 classid "1:1" —— 正是 init_tc 建的
# HTB 父类 1:1(所有设备 class + 默认类 1:9999 的父亲)。后果:
#   - class_exists 命中父类,leaf qdisc 挂到内部类被内核拒(htb_graft -EINVAL),
#     该设备的 set_limit / set_delay / set_sqm 永远失败,restore 计入连续失败;
#   - down=0 的"清限速"分支 set_rate_only 1:1 → 把父类 ceil 复位成 1000mbit,
#     全局带宽整形静默失效。
# apply_device_rule 的分配起点 lb%99+1 在 MAC 末字节 00/63/c6 时必然落到 1。
# 这里只把 mark_id=1 挪到空闲的 class 号 100(tc 按十六进制解析 = 0x100,
# 与 1:2..1:99 / 1:9999 / 应用限速 0x9001+ 均不冲突)。fwmark(0x800001)、u32
# filter 优先级(按 mark_id 算)、rules.json 里的 mark_id 都不变,无需数据迁移。
_class_id_for_mark() {
    if [ "$1" = "1" ]; then echo 100; else printf '%d' "$1"; fi
}
_mark_for_class_id() {
    if [ "$1" = "100" ]; then echo 1; else echo "$1"; fi
}

# v5.30 T4: 应用感知 QoS(默认关, 逐台开; 见 bin/apply_app_qos.sh)。开着的设备
# class 1:N 下挂了 3 个子 class(实时 / 交互 / 后台), 它成了 HTB 内部节点, 叶子
# qdisc 由子 class 各自持有 —— 设备级的叶子操作(延迟 netem / SQM / 低延迟叶子)
# 对它一律跳过(内核对内部节点 graft 叶子会 EINVAL)。
# 状态文件可以表示正在构建中的子树，也可能在进程退出后丢失。
# 修改设备叶子前还需检查真实的直接子类，读不到时保护现状。
APP_QOS_STATE="$HNC_DIR/run/app_qos.state"
APP_LIMITS_DEVS="$HNC_DIR/run/app_limits.devs"
TC_VERIFY_CHILDREN=0
TC_CHILDREN_UNKNOWN=0
subclasses_own_class() {
    local classes status=0
    # 同一持锁的应用事务在拆除最后一层后先补叶再清状态。
    # 仅此路径按实际子类决定；其它时刻 pending 和子树记录也保护父类。
    if [ "$TC_VERIFY_CHILDREN" != 1 ]; then
        tc_app_recorded_parent "$HNC_DIR/run" "$1" "$2" || status=$?
        [ "$status" != 2 ] || TC_CHILDREN_UNKNOWN=1
        [ "$status" = 1 ] || return 0
    fi
    if [ "$#" = 3 ]; then
        classes=$3
    else
        classes=$(tc_dump_dev class "$1") || { TC_CHILDREN_UNKNOWN=1; return 0; }
    fi
    printf '%s\n' "$classes" | awk -v p="1:$2" '
        $1=="class" && $2=="htb" && $4=="parent" && $5==p{found=1}
        END{exit !found}'
}

# ═══════════════════════════════════════════════════════════════
# 顶层辅助函数（Android ash 不支持嵌套函数定义）
# ═══════════════════════════════════════════════════════════════

rate_to_mbps_num() {
    local val=$1 n
    case "$val" in
        *[gG][bB][iI][tT]|*[gG])
            # v5.20: tc class show 回显 "1Gbit"; 旧实现落到 v+0=1 → 把"不限"类当 1Mbps
            # 算出 16k burst(ensure_device_class 复用已存 rate 时)。
            n=$(printf '%s' "$val" | sed 's/[gG][bB][iI][tT]$//; s/[gG]$//')
            awk -v v="$n" 'BEGIN{printf "%.6f", (v+0)*1000}'
            ;;
        *[kK][bB][iI][tT]|*[kK][bB][pP][sS]|*[kK])
            n=$(printf '%s' "$val" | sed 's/[kK][bB][iI][tT]$//; s/[kK][bB][pP][sS]$//; s/[kK]$//')
            awk -v v="$n" 'BEGIN{printf "%.6f", (v+0)/1000}'
            ;;
        *[mM][bB][iI][tT]|*[mM][bB][pP][sS]|*[mM])
            n=$(printf '%s' "$val" | sed 's/[mM][bB][iI][tT]$//; s/[mM][bB][pP][sS]$//; s/[mM]$//')
            awk -v v="$n" 'BEGIN{printf "%.6f", v+0}'
            ;;
        *[bB][iI][tT])
            n=$(printf '%s' "$val" | sed 's/[bB][iI][tT]$//')
            awk -v v="$n" 'BEGIN{printf "%.6f", (v+0)/1000000}'
            ;;
        *)
            awk -v v="$val" 'BEGIN{printf "%.6f", v+0}'
            ;;
    esac
}

mbps_to_rate() {
    local val=$1 mbps
    mbps=$(rate_to_mbps_num "$val")
    # 统一换算为 kbit 输出，兼顾小数精度；避免 tc 不接受 1.5mbit。
    if gt0 "$mbps"; then
        # Mbps 此时已是六位小数。按整数位舍入，避免 0.501500 的浮点
        # 近似值乘千后略低于 501.5，使下发的速率与后端读回相差 1 kbit。
        local kbps; kbps=$(awk -v v="$mbps" 'BEGIN{
            split(v,a,"[.]")
            printf "%d", a[1]*1000 + substr(a[2],1,3) + (substr(a[2],4,1)+0>=5)
        }')
        [ "${kbps:-0}" -lt 1 ] && kbps=1
        echo "${kbps}kbit"
    else
        echo "64kbit"
    fi
}

# burst/cburst strategy.
# hotfix17.5:
# - compat  : keep ~20ms bucket for driver tolerance.
# - precise : smaller bucket for root-HTB fallback, closer to requested MB/s.
# Very high DEFAULT_RATE classes keep a safe 200k bucket to avoid accidental
# throttling of delay-only/unlimited paths.
# v5.20: 计算挪到 bin/tc_rate_calc.sh(与 apply_app_limits.sh 共用), 算法说明见该文件头:
# 1~100Mbps 结果与旧版一致; <1Mbps 下限按速率缩放(不再 16k≈1 秒量);
# 100~999Mbps 由固定 200k 改为 max(200k, 时间窗量); ≥1000Mbps(DEFAULT_RATE)仍 200k。
# v5.33: 删掉了「tc_rate_calc.sh 缺失时」的内联历史算法(第二份 burst 公式); 该文件随模块
# 一起装, 缺了就是安装不完整。
BIN_DIR="${BIN_DIR:-$(dirname "$0")}"
if [ -r "$HNC_DIR/bin/tc_rate_calc.sh" ]; then
    . "$HNC_DIR/bin/tc_rate_calc.sh"
else
    [ -r "$BIN_DIR/tc_rate_calc.sh" ] && . "$BIN_DIR/tc_rate_calc.sh"
fi
command -v hnc_burst_k >/dev/null 2>&1 || { hnc_burst_k() { echo "200k"; }; }
command -v hnc_quantum >/dev/null 2>&1 || { hnc_quantum() { :; }; }
burst_for_rate() {
    local mbps mode
    mbps=$(rate_to_mbps_num "$1")
    mode=$(qos_mode)
    hnc_burst_k "$mbps" "$mode"
}

qos_class_burst_for_rate() { burst_for_rate "$1"; }

# v5.20: 显式 HTB quantum(clamp 1514..60000), 见 tc_rate_calc.sh。空 = 不显式给。
quantum_for_rate() {
    local mbps; mbps=$(rate_to_mbps_num "$1")
    hnc_quantum "$mbps"
}

# 复用 OEM 根时记录写入前的 class。Go 原生 netlink 绕开本脚本，
# 后续只能在排除这些既有类且校验 HNC 专用 fw 标记后认领新增项。
tc_snapshot_shared_classes() {
    local dev=$1 idx snapshot dump
    idx=$(tc_ifindex "$dev") || return 1
    snapshot="$HNC_DIR/run/tc_class_before_$dev.$idx"
    tc_regular_or_missing "$snapshot" || return 1
    [ ! -f "$snapshot" ] || return 0
    dump=$(tc_dump_dev class "$dev") || return 1
    tc_save_marker "$snapshot" "$(printf '%s\n' "$dump" | awk '$1=="class" {print $3}')"
}

tc_class_owner() {
    local dev=$1 cid=${2#1:} idx marker
    case "$cid" in ''|*[!0-9]*) return 1 ;; esac
    idx=$(tc_ifindex "$dev") || return 1
    [ -z "${4:-}" ] || [ "$idx" = "$4" ] || return 1
    marker="$HNC_DIR/run/tc_class_owned_$dev.$idx.$cid"
    if [ "$3" = add ]; then
        tc_save_marker "$marker" "$cid"
    else
        rm -f "$marker" 2>/dev/null
    fi
}
# 设备分类器更新以实际地址、方向、优先级、掩码和目标类为依据。
# 重放无需删除现有规则；设备换地址时先安装新地址，再按 handle 撤旧。
tc_ipv4_key() {
    case "$1" in ''|*[!0-9.]*) return 1 ;; esac
    printf '%s\n' "$1" | awk -F. '
        NF!=4 {exit 1}
        {for(i=1;i<=4;i++)if($i!~/^[0-9]+$/||$i>255||$i~/^0[0-9]/)exit 1
         printf "%02x%02x%02x%02x\n",$1,$2,$3,$4}'
}

tc_valid_client_ip() {
    case "$1" in
        ''|-) return 0 ;;
        *:*) tc_ipv6_key "$1" >/dev/null ;;
        *) tc_ipv4_key "$1" >/dev/null ;;
    esac
}

tc_fw_state() {
    local dev=$1 mark=$2 cid=$3 dump
    dump=$(tc filter show dev "$dev" parent 1: 2>/dev/null) || return 2
    printf '%s\n' "$dump" | awk -v sig="$mark/$DEV_MARK_MASK" -v flow="1:$cid" '
        BEGIN{gsub(/0x0+/,"0x",sig)}
        $1=="filter" && / fw /{
            p="";h="";pr="";c=""
            for(i=2;i<NF;i++){
                if($i=="pref"||$i=="prio")p=$(i+1)
                if($i=="protocol")pr=$(i+1)
                if($i=="handle")h=tolower($(i+1))
                if($i=="flowid"||$i=="classid")c=$(i+1)
            }
            gsub(/0x0+/,"0x",h)
            if((p!=1&&p!=3) || h!=sig)next
            if(c!=flow){bad=1;next}
            if(p==1&&(pr=="ip"||pr=="all"))v4=1
            if(p==3&&pr=="ipv6" || p==1&&pr=="all")v6=1
        }
        END{if(bad)exit 2; print (v4 ? "4" : "") (v6 ? "6" : "")}'
}

tc_filter_fw_set() {
    local dev=$1 mark=$2 cid=$3 state
    state=$(tc_fw_state "$dev" "$mark" "$cid") || return 2
    [ "$state" != 46 ] || return 0
    if [ -z "$state" ] && tc filter add dev "$dev" parent 1: protocol all pref "$FILTER_PRIO_FW" \
        handle "$mark/$DEV_MARK_MASK" fw flowid "1:$cid" 2>/dev/null; then
        [ "$(tc_fw_state "$dev" "$mark" "$cid")" = 46 ] || return 2
        return 0
    fi
    if [ "$state" != 4 ]; then
        tc filter add dev "$dev" parent 1: protocol ip pref "$FILTER_PRIO_FW" handle "$mark/$DEV_MARK_MASK" \
            fw flowid "1:$cid" 2>/dev/null || return 1
    fi
    if [ "$state" != 6 ]; then
        tc filter add dev "$dev" parent 1: protocol ipv6 pref 3 handle "$mark/$DEV_MARK_MASK" \
            fw flowid "1:$cid" 2>/dev/null || return 1
    fi
    [ "$(tc_fw_state "$dev" "$mark" "$cid")" = 46 ] || return 2
}

tc_u32_ip_rows() {
    local dev=$1 prio=$2 cid=$3 direction=$4 dump off=16
    [ "$direction" != src ] || off=12
    dump=$(tc filter show dev "$dev" parent 1: 2>/dev/null) || return 2
    printf '%s\n' "$dump" | awk -v prio="$prio" -v c="1:$cid" -v off="$off" '
        function finish(){
            if(!picked)return
            if(h==""){if(target!="" || n)bad=1; return}
            if(h!~/^[[:xdigit:]]+::[[:xdigit:]]+$/ || seen[h]++ || n!=1 || !key || target!=c)bad=1
            else print h,key
        }
        $1=="filter"{
            finish()
            pr="";kind="";p="";h="";target="";key="";n=0;chain=0
            for(i=2;i<=NF;i++){
                if($i=="pref"||$i=="prio")p=$(i+1)
                if($i=="protocol")pr=$(i+1)
                if($i=="u32")kind=$i
                if($i=="fh")h=$(i+1)
                if($i=="flowid"||$i=="classid")target=$(i+1)
                if($i=="chain")chain=$(i+1)
            }
            picked=(p==prio)
            if(picked && (kind!="u32"||pr!="ip"||chain!=0))bad=1
            if(/ ht divisor /)h=""
        }
        picked && $1=="match"{
            if(split(tolower($2),a,"/")!=2)bad=1
            n++
            if(length(a[1])==8 && a[1]~/^[0-9a-f]+$/ && a[2]=="ffffffff" && $3=="at" && $4==off)key=a[1]
        }
        picked && /police|mirred|action order/{bad=1}
        END{finish(); if(bad)exit 2}'
}

# 地址已不再属于本设备时，先移除本设备旧 IPv4 分类器。不能因 fw
# 标记仍存在而把 DHCP 重分配后的流量继续送入旧队列。
tc_filter_u32_clear() {
    local dev=$1 prio=$2 cid=$3 direction=$4 idx=$5 rows h key
    rows=$(tc_u32_ip_rows "$dev" "$prio" "$cid" "$direction") || return 1
    tc_ifindex "$dev" "$idx" || return 1
    [ "$#" != 6 ] || [ "$rows" = "$6" ] || return 1
    [ -n "$rows" ] || return 0
    tc_device_class_owned "$dev" "$cid" || return 1
    while read -r h key; do
        [ -n "$h" ] || continue
        tc_ifindex "$dev" "$idx" || return 1
        tc filter del dev "$dev" parent 1: protocol ip pref "$prio" handle "$h" u32 2>/dev/null || return 1
    done <<EOF
$rows
EOF
    rows=$(tc_u32_ip_rows "$dev" "$prio" "$cid" "$direction") && [ -z "$rows" ] &&
        tc_ifindex "$dev" "$idx"
}

# 新匹配被拒或写后未出现时，原地址不再归属该设备，不能退到 fw 后保留误伤。
# 只在有明确换址来源、代次与旧匹配逐条一致时撤旧，否则保留现场供重放核验。
tc_u32_rejected_change() {
    local dev=$1 prio=$2 cid=$3 direction=$4 idx=$5 before=$6 ip=$7
    tc_save_marker "$HNC_DIR/run/tc_restore_pending" "" || log_error "IPv4 pending marker failed on $dev 1:$cid"
    if tc_queue_address_needed "$ip" && tc_ifindex "$dev" "$idx"; then
        tc_filter_u32_clear "$dev" "$prio" "$cid" "$direction" "$idx" "$before" ||
            log_error "IPv4 stale match unverified on $dev 1:$cid"
    fi
    return 14
}

tc_filter_u32_set() {
    local dev=$1 prio=$2 ip=$3 cid=$4 direction=$5 idx=$6 key rows before h addr kept=0 changed=0
    key=$(tc_ipv4_key "$ip") || return 2
    rows=$(tc_u32_ip_rows "$dev" "$prio" "$cid" "$direction") || return 2
    if [ "${7:-}" = existing ]; then
        # 关闭或降级只跟随原有匹配换址，不能给未使用 u32 的旁路类加地址。
        tc_ifindex "$dev" "$idx" || return 2
        if [ -z "$rows" ] || [ "${rows#* }" = "$key" ]; then return 0; fi
        tc_device_class_owned "$dev" "$cid" || return 2
    fi
    # 例如 644002e2 与 64400200 会被 awk 当成相同数字。加前缀强制按原串比较。
    if [ -z "$rows" ] || ! printf '%s\n' "$rows" | awk -v k="$key" '("ip/" $2)==("ip/" k){ok=1} END{exit !ok}'; then
        before=$rows
        tc_ifindex "$dev" "$idx" || return 2
        if ! tc filter add dev "$dev" parent 1: protocol ip prio "$prio" u32 \
            match ip "$direction" "$ip/32" flowid "1:$cid" 2>/dev/null; then
            [ -n "$before" ] || return 1
            tc_u32_rejected_change "$dev" "$prio" "$cid" "$direction" "$idx" "$before" "$ip"
            return $?
        fi
        rows=$(tc_u32_ip_rows "$dev" "$prio" "$cid" "$direction") || return 2
        # 写入期间同一 handle 可能被复用。回读除本次新增地址外只能包含已知旧行。
        # 旧行只含已验证的句柄和八位十六进制地址，单独的 "-" 不可能是记录。
        # 部分 Android awk 拒绝 -v 参数中包含换行。
        if ! printf '%s\n' "$before" - "$rows" | awk -v k="$key" '
            $0=="-"{current=1; next}
            !current{seen[$0]=1; next}
            ("ip/" $2)==("ip/" k){ok++;next}
            !($0 in seen){bad=1}
            END{exit (ok!=1 || bad)}'; then
            [ -n "$before" ] || return 2
            tc_u32_rejected_change "$dev" "$prio" "$cid" "$direction" "$idx" "$before" "$ip"
            return $?
        fi
        if [ -n "$before" ] && ! { tc_ifindex "$dev" "$idx" && tc_device_class_owned "$dev" "$cid"; }; then
            tc_save_marker "$HNC_DIR/run/tc_restore_pending" ""
            return 14
        fi
    fi
    while read -r h addr; do
        [ -n "$addr" ] || continue
        if [ "$addr" = "$key" ] && [ "$kept" = 0 ]; then kept=1; continue; fi
        tc_ifindex "$dev" "$idx" || return 2
        tc filter del dev "$dev" parent 1: protocol ip pref "$prio" handle "$h" u32 2>/dev/null || return 2
        changed=1
    done <<EOF
$rows
EOF
    if [ "$changed" = 1 ]; then
        rows=$(tc_u32_ip_rows "$dev" "$prio" "$cid" "$direction") || return 2
        printf '%s\n' "$rows" | awk -v k="$key" '("ip/" $2)==("ip/" k){ok++} END{exit !(ok==1&&NR==1)}' || return 2
    fi
    tc_ifindex "$dev" "$idx" || return 2
    return 0
}

# 设备队列由限速与弱网等共享。空地址表示未知，"-" 明确撤销旧 IPv4。
# 正向地址只信任已按 MAC 核验槽位的控制面或同锁重放，旧脚本调用不变。
tc_queue_address_needed() {
    case "$1" in
        '') return 1 ;;
        -) return 0 ;;
        *:*) return 1 ;;
    esac
    local oct='[0123456789abcdefABCDEF][0123456789abcdefABCDEF]'
    case "${HNC_CLIENT_MAC:-}" in
        $oct:$oct:$oct:$oct:$oct:$oct) return 0 ;;
        *) return 1 ;;
    esac
}

# 调用方在同锁内已取 netem_snapshot，缺类时不能凭同号过滤器推断归属。
# 只更改原方向的精确 u32；类、速率、共享叶子、fw 和 IPv6 均保持不动。
tc_queue_address_sync() {
    local dev=$1 mid=$2 cid=$3 ip=$4 before=$5 idx=$6 direction=dst
    [ "$before" != absent ] && tc_queue_address_needed "$ip" || return 0
    tc_ifindex "$dev" "$idx" || return 1
    [ "$dev" != "$IFB_IFACE" ] || direction=src
    if [ "$ip" = - ]; then
        tc_filter_u32_clear "$dev" "$((FILTER_PRIO_BASE+mid))" "$cid" "$direction" "$idx"
    else
        tc_filter_u32_set "$dev" "$((FILTER_PRIO_BASE+mid))" "$ip" "$cid" "$direction" "$idx" existing
    fi
}

# ═══════════════════════════════════════════════════════════════
# v3.3.2 设备 class 生命周期管理
#
# 【新架构】
# 限速（HTB rate）与延迟（netem）使用同一个 HTB class，但互不干扰：
#
#   class 1:$class_id  (HTB, rate = 限速值 或 DEFAULT_RATE 表示不限速)
#     └─ qdisc leaf: netem [delay Xms] limit <按 rate×延迟 缩放, rc18>
#                    （无延迟时仅 limit，不带 delay 参数；limit 见 netem_limit_pkts）
#
# 【分工】
#   - ensure_device_class : 幂等创建 class + leaf netem + filter
#   - set_rate_only       : 仅改 class 的 rate/ceil/burst
#   - set_netem_only      : 仅改 leaf netem 参数
#   - class_exists        : 查询 class 是否存在（用于关闭分支保护 leaf）
#   - leaf_has_netem      : 查询 leaf 是否为 netem（兼容 v3.3.1 fq_codel 残留）
#
# 【解决 v3.3.1 的核心 bug】
#   原 set_limit 的 "关闭限速" 分支会 `tc class del`，连带删除挂在该
#   class 下的 netem qdisc → 关掉限速就误杀了延迟。反向也有类似问题
#   （换叶子 qdisc 会影响限速）。新架构下两者完全解耦：
#     - set_limit(0)  → 只 set_rate_only 为 DEFAULT_RATE，leaf netem 不动
#     - set_delay(0)  → 只 set_netem_only 为无延迟，class rate 不动
# ═══════════════════════════════════════════════════════════════

# 查询 class 是否存在
leaf_has_netem() {
    [ "$(leaf_qdisc_kind_exact "$1" "$2")" = netem ]
}

# 幂等创建设备 class + leaf netem + filters
# 参数：dev class_id ip [keep_rate]
# 方向由 dev 推断：$IFB_IFACE → src IP（上传），其他 → dst IP（下载）
#
# hotfix7: ColorOS 16 / kernel 6.6 上, 已存在 class 时 del+add 不是原子操作。
# set_limit 成功后再 set_delay 会进入旧 rebuild 路径: class del 成功, 但同
# classid add 失败, 导致之前的限速 class 被破坏。这里改为:
#   - class 已存在: tc class change 原地刷新 rate/ceil/burst, 不删 class, 不动 leaf/filter
#   - class 不存在: 首次创建仍用 tc class add
# leaf netem 同样优先 change, 不存在才 add。这样 set_limit ↔ set_delay 不再互相破坏。
ensure_device_class() {
    local dev=$1 class_id=$2 ip=$3
    # v5.12: fwmark / u32 优先级按 mark_id 算(class 号可能被 _class_id_for_mark 挪过)
    local _mid; _mid=$(_mark_for_class_id "$class_id")
    local mark; mark=$(hnc_dev_mark_hex "$_mid")
    local prio=$((FILTER_PRIO_BASE + _mid))
    local leaf_handle direction
    if [ "$dev" = "$IFB_IFACE" ]; then
        leaf_handle=$((class_id + 2000))
        direction=src
    else
        leaf_handle=$((class_id + 1000))
        direction=dst
    fi

    # 1. 读取当前 rate / netem, 但不删除已有 class。
    # v3.3.6 的 del+add 是为了刷新 cburst, 但在 ColorOS oplus_netd 接管 root htb
    # 时会出现 del 成功、add 失败的破坏性中间态。tc class change 可以原地刷新
    # rate/burst/cburst, 不触碰子 qdisc 和 filter, 是这里唯一安全的幂等路径。
    local class_line idx classes leaves guaranteed TC_ROOT_REBUILT=0 TC_BASE_CREATED=0
    if [ "$#" = 6 ]; then
        idx=$6
        tc_ifindex "$dev" "$idx" || return 1
    else
        idx=$(tc_ifindex "$dev") || return 1
    fi
    if [ "$dev" != "$IFB_IFACE" ]; then tc_register_dev "$dev" || return 1; fi
    classes=$(tc_dump_dev class "$dev") || return 1
    # ROM 仅清掉默认类时，不能让新设备或未分类流量脱离已生效的总控。
    case "$classes" in
        *' 1:9999 '*) ;;
        *' 1:1 '*)
            if tc_budget_shared "$dev" "$classes"; then
                tc_ifindex "$dev" "$idx" && tc_lock_verify && tc_htb_owned "$dev" &&
                    tc_base_class "$dev" 1:1 9999 shared "$idx" && classes=$(tc_dump_dev class "$dev") || return 1
            fi ;;
    esac
    class_line=$(tc_class_line_from_dump "$classes" "$class_id") || return 1
    if [ -z "$class_line" ]; then
        # 弱网和 SQM 已先核验出口能力。仅在同代且没有写入时借用刚读到的
        # class 表，仍复查根队列。若树不完整，继续走原有重建与读回。
        if [ "$dev" != "$IFB_IFACE" ]; then
            if [ "${4:-}" != keep_rate ] || [ "$#" != 6 ] || ! egress_htb_shape_ready "$dev" "$classes"; then
                ensure_egress_htb_ready "$dev" ensure_device_class || return 1
                # 只有初始化实际重建时，才重新取根类读数。
                if [ "$TC_ROOT_REBUILT" = 1 ]; then classes=$(tc_dump_dev class "$dev") || return 1; fi
            fi
        fi
        tc_ifindex "$dev" "$idx" || return 1
        guaranteed=$(tc_child_rate "$dev" "$DEFAULT_RATE" "$classes") || return 1
        # 新增队列前先留出它自己的 512bit，避免预算已满时遗留半建的类。
        [ "$guaranteed" != 512bit ] || gs_verify_budget "$dev" "$idx" "$classes" 512 || return 1
        tc_write_device_class add "$dev" "$idx" "$class_id" "$DEFAULT_RATE" 200k 60000 "$guaranteed" || return 1
        tc_ifindex "$dev" "$idx" || return 1
        tc_class_owner "$dev" "$class_id" add || return 1
        # 新建后必须读回，不可沿用创建前的空表。
        classes=$(tc_dump_dev class "$dev") || return 1
        class_line=$(tc_class_line_from_dump "$classes" "$class_id") || return 1
        tc_rate_matches "$class_line" "$DEFAULT_RATE" "$guaranteed" || return 1
        [ "$guaranteed" != 512bit ] || gs_verify_budget "$dev" "$idx" "$classes" || return 1
    fi
    leaves=$(tc_dump_dev qdisc "$dev") || return 1
    tc_device_class_owned_from_dump "$dev" "$class_id" "$idx" "$classes" "$leaves" || {
        log_error "class 1:$class_id on $dev has no verified owner"
        return 1
    }
    local leaf_kind
    if [ "${4:-}" = keep_rate ]; then
        : # 由弱网更新流程操作叶子
    elif subclasses_own_class "$dev" "$class_id"; then
        log "  Leaf of 1:$class_id managed by child classes (app_qos/app_limits), skip"
    elif leaf_has_active_netem "$dev" "$class_id"; then
        : # keep real netem as-is; set_netem_only owns delay parameters.
    elif leaf_kind=$(sqm_preferred_leaf) && [ "$leaf_kind" != "off" ]; then
        if sqm_leaf_replace "$dev" "$class_id" "$leaf_handle" "$leaf_kind" "$idx" idle; then
            log "  Set leaf ${leaf_handle}: $leaf_kind for SQM mode=$(sqm_mode)"
        else
            log_error "ensure_device_class: SQM leaf $leaf_kind failed dev=$dev class=1:$class_id; fallback netem-0ms"
            if ! netem_leaf_replace_zero "$dev" "$class_id" "$leaf_handle" "$idx"; then
                log_error "ensure_device_class: fallback netem leaf failed dev=$dev class=1:$class_id"
                return 1
            fi
        fi
    elif default_leaf_aqm_enabled "$dev" && ! leaf_is_lowlat "$dev" "$class_id" && \
        lowlat_leaf_set "$dev" "1:$class_id" "$leaf_handle" "$(lowlat_chain_default)" replace "$idx" idle; then
        # v5.20 tc_leaf_aqm: 无真实延迟时, 默认叶子用 AQM 替代 netem-0ms 占位(抗 bufferbloat)。
        # 已是 AQM 叶子则不重复 replace(避免清空队列); 链全失败落到下面的 netem 占位。
        log "  Set default leaf ${leaf_handle}: $LOWLAT_APPLIED (tc_leaf_aqm=$(leaf_aqm_mode))"
    elif leaf_is_lowlat "$dev" "$class_id" || leaf_has_netem "$dev" "$class_id"; then
        : # keep existing AQM leaf / netem-0ms placeholder.
    else
        if netem_leaf_replace_zero "$dev" "$class_id" "$leaf_handle" "$idx"; then
            log "  Created leaf netem ${leaf_handle}: (delay 0ms placeholder)"
        else
            log_error "ensure_device_class: leaf netem add failed dev=$dev class=1:$class_id"
            return 1
        fi
    fi

    local u32_ok=0 rc=0
    if [ -n "$ip" ] && [ "$ip" != "-" ] && [ "${ip#*:}" = "$ip" ]; then
        tc_filter_u32_set "$dev" "$prio" "$ip" "$class_id" "$direction" "$idx" || rc=$?
        [ "$rc" != 0 ] || u32_ok=1
    elif [ "$ip" = - ] || [ "${ip#*:}" != "$ip" ]; then
        tc_filter_u32_clear "$dev" "$prio" "$class_id" "$direction" "$idx" || rc=2
    fi
    if [ "$rc" = 14 ]; then return 14; fi
    if [ "$rc" = 2 ]; then
        if [ "${4:-}" = keep_rate ] && tc_queue_address_needed "$ip"; then
            tc_save_marker "$HNC_DIR/run/tc_restore_pending" ""
            return 14
        fi
        return 1
    fi
    # 原生恢复已在两个方向安装了选中的地址。只在持有该操作的父锁时
    # 采用专用读回，避免叶子重放时又按脚本的排序改写原生选集。
    local native_proof=""
    if [ "$dev" = "$IFB_IFACE" ] && [ "${4:-}" = keep_rate ]; then
        case "${_HNC_TC_PARENT:-}:$_HNC_TC_OWNER" in
            1:*" restore_v6_leaf "*) native_proof=native_queue ;;
        esac
    fi
    if [ -n "$native_proof" ]; then
        if [ "$u32_ok" != 1 ]; then
            case "$ip" in ''|-|*:*) native_proof=native_up ;; *) return 14 ;; esac
        fi
        sh "$HNC_DIR/bin/v6_sync.sh" sync_target "${HNC_CLIENT_MAC:-}" "${5:-}" "$_mid" "$native_proof" >> "$LOG" 2>&1 || return 14
        u32_ok=1
    # IFB 的转发先于 PREROUTING，单独 fw 无法证明上传已进入该设备类。
    elif [ "$dev" = "$IFB_IFACE" ] && [ "$u32_ok" != 1 ]; then
        # IFB 在常规 mangle 打标之前接收上行包。纯 IPv6 设备必须有
        # 同代、当前邻居的源地址 filter；单独 fw 或旧快照均不能替代。
        case "$ip" in ''|-|*:*) ;; *) return 1 ;; esac
        local ap=${5:-} client=${HNC_CLIENT_MAC:-} proof=up
        [ -n "$client" ] || client=$(_resolve_mac_by_mid "$_mid")
        tc_valid_iface "$ap" && [ -n "$client" ] || return 1
        # 仅全量重放可先核实有界集合，随后 sync restore 统一报告覆盖缺口。
        # 设置和单槽回滚仍须覆盖全部实时源，不能靠环境中的跳过标志绕过。
        case "$_HNC_TC_OWNER" in *" restore "*) proof=restore_up ;; esac
        sh "$HNC_DIR/bin/v6_sync.sh" sync_target "$client" "$ap" "$_mid" "$proof" >> "$LOG" 2>&1 || rc=$?
        case "$proof:$rc" in
            *:0) ;;
            restore_up:9) return 1 ;; # 无实时源，保留原有单向降级语义
            restore_up:*) return 14 ;; # 未能读取或写回，不能冒充容量降级
            *) return 1 ;;
        esac
        u32_ok=1
    elif [ "$dev" = "$IFB_IFACE" ] && [ "${4:-}" = keep_rate ]; then
        # 弱网、SQM 共用限速类。IPv4 已命中不等于双栈均命中，必须在同锁内
        # 核实本设备的 IPv6 分类器。同步中途失败交给调用方还原叶子并标记重放。
        _maybe_sync_target_v6 "${5:-}" "$_mid" queue || return 14
    fi
    rc=0
    tc_filter_fw_set "$dev" "$mark" "$class_id" || rc=$?
    if [ "$rc" != 0 ] && { [ "$rc" != 1 ] || [ "$u32_ok" != 1 ]; }; then return 1; fi
    # 同一设备的限速紧接着下发，复用持锁期间取得的类表，写后重新查表。
    [ "${4:-}" != rate ] || TC_DEVICE_CLASSES=$classes
    tc_ifindex "$dev" "$idx"
}

# 仅修改 class 的 rate/ceil/burst（不动 leaf qdisc）
# v3.3.5：cburst 必须和 burst 一起改，不然 cburst 永远是初始建 class 时的值
# v5.20: 可选第 5 参数 quantum。先带 quantum 下发; 个别魔改 tc 不认 quantum 时
# 退回旧参数(不带 quantum), 绝不因为 quantum 让限速整体失败。ceil 始终保留设备硬上限。
# 仅限设备类，低优先级默认类、根和应用子类使用各自的参数。
tc_write_device_class() {
    local op=$1 dev=$2 idx=$3 cid=$4 rate=$5 burst=$6 quantum=$7 err rc=0 line dump
    local guaranteed=$8 buffer=$burst
    [ "$guaranteed" != 512bit ] || buffer=1600b
    tc_ifindex "$dev" "$idx" && tc_lock_verify || return 1
    set -- class "$op" dev "$dev" parent 1:1 classid "1:$cid" htb rate "$guaranteed" ceil "$rate" burst "$buffer" cburst "$burst"
    if [ -n "$quantum" ]; then
        err=$(tc "$@" quantum "$quantum" prio 3 2>&1) || rc=$?
    else
        err=$(tc "$@" prio 3 2>&1) || rc=$?
    fi
    [ "$rc" != 0 ] || return 0
    # 旧版 Android tc 拒绝可选参数时，仅重试一次最小语法。
    # 超时、权限、同名类冲突、未知执行错误均不能伪装成参数降级。
    case "$rc" in 1|2) ;; *) return 1 ;; esac
    case "$err" in
        *"not permitted"*|*"Permission denied"*|*"File exists"*|*"timed out"*|*"No such"*) return 1 ;;
        # 有些旧 tc 不输出语法诊断，只以 2 退出。空的普通执行失败不可重试。
        "") [ "$rc" = 2 ] || return 1 ;;
        *"quantum"*|*"prio"*|*"Invalid argument"*|*"not supported"*|*"What is "*|*"Usage:"*) ;;
        *) return 1 ;;
    esac
    [ "$idx" = "$(tc_ifindex "$dev")" ] || return 1
    if [ "$dev" = "$IFB_IFACE" ]; then tc_htb_owned "$dev" || return 1; fi
    if [ "$op" = add ]; then
        dump=$(tc_dump_dev qdisc "$dev") && tc_htb_header "$dump" && tc_root_records_safe "$dev" || return 1
        line=$(tc_class_line "$dev" "$cid") && [ -z "$line" ] || return 1
    else
        tc_device_class_owned "$dev" "$cid" || return 1
    fi
    tc_ifindex "$dev" "$idx" && tc_lock_verify && tc "$@" 2>/dev/null
}

set_rate_only() {
    local dev=$1 class_id=$2 rate=$3 burst=$4 quantum=${5:-} idx=${6:-} line
    if [ -n "$idx" ]; then tc_ifindex "$dev" "$idx" || return 1
    else idx=$(tc_ifindex "$dev") || return 1; fi
    local guaranteed classes adjust_app=0
    if [ "$#" = 7 ]; then classes=$7
    else classes=$(tc_dump_dev class "$dev") || return 1; fi
    guaranteed=$(tc_child_rate "$dev" "$rate" "$classes") || return 1
    # 独立模式下放宽设备上限不会挤压子类保底。即使应用状态不完整，也应
    # 保留子树并让原有 app_limits_pending 流程处理，不阻止用户撤销设备限速。
    case "$classes" in
        *" parent 1:$class_id "*)
            if [ "$guaranteed" = 512bit ]; then adjust_app=1
            else
                line=$(tc_class_line_from_dump "$classes" "$class_id") || return 1
                adjust_app=$(printf '%s\n' "$line" | awk -v want="$rate" "$TC_RATE_AWK"'
                    {for(i=6;i<NF;i++)if($i=="ceil")old=bps($(i+1))}
                    END{if(old<=0 || bps(want)<=0)exit 1;print (old>bps(want)?1:0)}') || return 1
            fi ;;
    esac
    tc_write_device_class change "$dev" "$idx" "$class_id" "$rate" "$burst" "$quantum" "$guaranteed" || return 1
    classes=$(tc_dump_dev class "$dev") || return 1
    line=$(tc_class_line_from_dump "$classes" "$class_id") || return 1
    guaranteed=$(tc_child_rate "$dev" "$rate" "$classes") || return 1
    tc_ifindex "$dev" "$idx" && tc_lock_verify && tc_rate_matches "$line" "$rate" "$guaranteed" || return 1
    local limited=0 GS_APP_ROLLBACK=""
    [ "$guaranteed" != 512bit ] || limited=1
    if [ "$adjust_app" = 1 ]; then
        command -v tc_sync_app_budget >/dev/null 2>&1 &&
            tc_sync_app_budget "$dev" "$idx" "$classes" "$limited" "$class_id" || return 1
        classes=$(tc_dump_dev class "$dev") || return 1
    fi
    [ "$limited" = 0 ] || gs_verify_budget "$dev" "$idx" "$classes" || return 1
    tc_ifindex "$dev" "$idx" && tc_lock_verify
}

TC_SIZE_AWK='
        function size(v) {
            v=tolower(v)
            sub(/\/[0-9]+$/, "", v)
            if (v !~ /^[0-9]+([.][0-9]+)?[km]?b?$/) return 0
            return int((v+0)*(v~/mb?$/ ? 1048576 : v~/kb?$/ ? 1024 : 1)+0.5)
        }
        # tc 在换算到时钟刻度和从刻度转回字节时各可能截断一次微秒。
        function same(got, want, rate, delta) {
            delta=got-size(want)
            return (delta<0 ? -delta : delta) <= int(rate/4000000)+1
        }
'

tc_rate_matches() {
    printf '%s\n' "$1" | awk -v requested="$2" -v guaranteed="${3:-$2}" -v priority="${4:-}" \
        -v wb="${5:-}" -v wc="${6:-}" -v wq="${7:-}" "$TC_RATE_AWK$TC_SIZE_AWK"'
        $1=="class" && $2=="htb" && $4=="parent" && $5=="1:1"{
            for(i=6;i<NF;i++){
                if($i=="rate"){rate=bps($(i+1));nr++}
                if($i=="ceil"){ceil=bps($(i+1));nc++}
                if($i=="prio")prio=$(i+1)
                if($i=="burst")b=size($(i+1))
                if($i=="cburst")cb=size($(i+1))
                if($i=="quantum")q=$(i+1)
            }
        }
        END{
            want=bps(requested); g=bps(guaranteed)
            exit !(nr==1 && nc==1 && want>0 && g>0 && rate==g && ceil==want &&
                (priority=="" || (prio!="" && prio==priority)) &&
                (wb=="" || (b>0 && same(b,wb,rate))) && (wc=="" || (cb>0 && same(cb,wc,ceil))) &&
                (wq=="" || wq=="-" || wq=="auto" || q=="" || q==wq))
        }'
}

tc_reset_rate() {
    local dev=$1 cid=$2 idx=$3 line
    tc_queue_port_current "$dev" "$idx" || return 1
    [ "$idx" != - ] || return 0
    line=$(tc_class_line "$dev" "$cid") || return 1
    tc_ifindex "$dev" "$idx" || return 1
    [ -n "$line" ] || return 0
    tc_device_class_owned "$dev" "$cid" || return 1
    local guaranteed
    guaranteed=$(tc_child_rate "$dev" "$DEFAULT_RATE") || return 1
    tc_rate_matches "$line" "$DEFAULT_RATE" "$guaranteed" && return 0
    set_rate_only "$dev" "$cid" "$DEFAULT_RATE" 200k 60000 "$idx"
}

# v5.20: 限速参数计算(纯函数, 无 tc 调用), 供 set_limit 与 calc_class_args 自检共用。
# 用法: class_args_for <mbps> <down|up> → "effective_mbps rate burst quantum scale fallback"
# 校准比例(tc_qos_scale 100/85/75)语义: 只在 root-HTB 兜底激活时作用于下行;
# precise 模式且用户未保存比例时默认 85; 上行(ifb0/police)永不缩放。
class_args_for() {
    local mbps=${1:-0} dir=${2:-down} eff scale=100 fb=false rate q
    [ "$TC_QOS_READY" = 1 ] || return 1
    qos_root_fallback_active "${3:-}" && fb=true
    if [ "$dir" = down ] && [ "$fb" = true ]; then scale=$TC_QOS_PERCENT; fi
    eff=$(awk -v v="$mbps" -v s="$scale" 'BEGIN{printf "%.6f", (s==100?v+0:(v+0)*s/100)}')
    if [ "$eff" = 0.000000 ]; then
        # 零目标走 tc_reset_rate，只有共享类需要恢复默认带宽。
        echo "$eff $DEFAULT_RATE 200k 60000 100 $fb"
        return 0
    fi
    # burst 和 quantum 均必须对应发给内核的速率，而非六位日志中的中间值。
    rate=$(mbps_to_rate "$eff") || return 1
    q=$(quantum_for_rate "$rate")
    echo "$eff $rate $(burst_for_rate "$rate") ${q:--} $scale $fb"
}

# 仅修改 leaf netem 参数（不动 class rate）
# 参数：dev class_id delay_ms jitter_ms loss
# 系统 tc 可能以 us、ms、s 打印时间。未打印 delay 时无法根据文本
# 断言是否还有纯抖动，返回 "-"，不能把这个未知量标为已验证。
tc_netem_values() {
    printf '%s\n' "$1" | awk '
        function ms(v) {
            if (v !~ /^[0-9]+([.][0-9]+)?(ns|us|ms|s)$/) exit 2
            if (v ~ /ns$/) return (v+0)/1000000
            if (v ~ /us$/) return (v+0)/1000
            if (v ~ /ms$/) return v+0
            return (v+0)*1000
        }
        $1=="qdisc" && $2=="netem" {
            delay=0; jitter="-"; loss=0
            for(i=4;i<=NF;i++){
                if($i=="delay"){
                    if(seen_delay++)exit 2
                    delay=ms($(i+1))
                    jitter=($(i+2) ~ /^[0-9]+([.][0-9]+)?(ns|us|ms|s)$/ ? ms($(i+2)) : 0)
                } else if($i=="loss"){
                    if(seen_loss++)exit 2
                    v=($(i+1)=="random" ? $(i+2) : $(i+1))
                    # iproute2 以六位有效数字显示百分比，极小值使用科学计数法。
                    if(v !~ /^[0-9]+([.][0-9]+)?([eE][-+]?[0-9][0-9]?)?%$/) exit 2
                    loss=v+0
                }
            }
            if(delay>10000 || jitter+0>5000 || loss>100 || (loss>0 && loss<1e-12)) exit 2
            printf "%.6f %s %.12f\n",delay,(jitter=="-" ? "-" : sprintf("%.6f",jitter)),loss
            exit 0
        }
        {exit 2}'
}

# 快照只包含可安全传回 tc 的固定参数。未安装 class 和已有低延迟队列要区分。
netem_snapshot() {
    local dev=$1 cid=$2 cls leaf values delay jitter loss old kind idx classes leaves
    idx=$(tc_ifindex "$dev") || idx=""
    if [ "$#" = 3 ]; then classes=$3
    else classes=$(tc_dump_dev class "$dev") || return 2; fi
    cls=$(tc_class_line_from_dump "$classes" "$cid") || return 2
    leaves=$(tc_dump_dev qdisc "$dev") || return 2
    leaf=$(tc_leaf_from_dump "$leaves" "$cid" strict) || return 2
    if [ -z "$cls" ]; then
        # class 输出被截断时仍可能存在活动叶子，两者矛盾不可报已清除。
        [ -z "$leaf" ] || return 2
        [ "$idx" = "$(tc_ifindex "$dev")" ] || return 2
        echo absent
        return 0
    fi
    tc_device_class_owned_from_dump "$dev" "$cid" "$idx" "$classes" "$leaves" || return 2
    case "$leaf" in
        'qdisc netem '*)
            values=$(tc_netem_values "$leaf") || return 2
            read -r delay jitter loss <<EOF
$values
EOF
            if [ -f "$HNC_DIR/run/tc_netem_$dev.$cid" ] && old=$(netem_remembered "$dev" "$cid"); then
                if [ "$old" = pending ]; then echo uncertain; return 0; fi
                if [ "$jitter" = - ] && ! gt0 "${old%% *}"; then
                    old=${old#* }
                    jitter=${old%% *}
                fi
            fi
            [ "$jitter" != - ] || jitter=0
            # 补偿时使用普通小数，避免旧版 tc 或保护记录拒绝指数形式。
            awk -v d="$delay" -v j="$jitter" -v l="$loss" 'BEGIN{
                sub(/0+$/,"",l);sub(/[.]$/,"",l)
                printf "netem %.10g %.10g %s\n",d,j,l
            }'
            ;;
        *)
            kind=$(printf '%s\n' "$leaf" | awk '$1=="qdisc"{print $2;exit}')
            case "$kind" in
                cake|fq_codel|fq|sfq) echo "$kind" ;;
                *) echo default ;;
            esac ;;
    esac
}

netem_active() {
    case "$1" in
        uncertain) return 0 ;;
        'netem '*) printf '%s\n' "$1" | awk '{exit !($2+0>0 || $3+0>0 || $4+0>0)}' ;;
        *) return 1 ;;
    esac
}

netem_verify() {
    local dev=$1 cid=$2 d=$3 j=$4 l=$5 line values
    line=$(tc_leaf "$dev" "$cid" strict) || return 1
    # 只接受同一次写后读回中同时匹配的句柄和参数，不能拼接两次结果。
    [ -z "${6:-}" ] || tc_leaf_line_matches "$line" "$6" netem || return 1
    case "$line" in
        'qdisc netem '*) ;;
        *) ! gt0 "$d" && ! gt0 "$j" && ! gt0 "$l"; return $? ;;
    esac
    values=$(tc_netem_values "$line") || return 1
    # tc 的时间与百分比文本存在小数舍入，仍严格区分零与任何正数。
    printf '%s\n' "$values" | awk -v d="$d" -v j="$j" -v l="$l" '
        function close_to(a,b,e){return ((a+0>0)==(b+0>0) && a-b<=e && b-a<=e)}
        function time_ok(a,b){return close_to(a,b,b>=1000 ? 5 : 0.05)}
        # 一个 32 位概率步长，加上 tc 六位有效数字的末位舍入。
        # 与后端 netemLossMatches 一致，仅证明队列配置在输出精度内相符。
        function loss_ok(a,b,  rounding,n){
            rounding=0.00005
            for(n=b+0;n>0 && n<10;n*=10)rounding/=10
            return close_to(a,b,100/4294967295+rounding)
        }
        {exit !(time_ok($1,d) && ($2=="-" || time_ok($2,j)) && loss_ok($3,l))}' || return 1
    case "$values" in *' - '*) if gt0 "$j"; then DELAY_VERIFY=applied; fi ;; esac
    return 0
}

# 空参数仅供未固定代次的独立 SQM 补偿。弱网用 "-" 明确记录初始没有 IFB。
netem_same_port() {
    case "${2:-}" in
        '') return 0 ;;
        -) [ "$1" = "$IFB_IFACE" ] && [ ! -e "${HNC_SYS_NET:-/sys/class/net}/$1" ] ;;
        *) tc_ifindex "$1" "$2" ;;
    esac
}

# 建立下行根可能首次启用 IFB。仅可接纳本代受管根下仍未使用的槽位。
# 入口处已经存在的 IFB 即使没有该类，也不允许中途换成同名的新端口。
tc_queue_ifb_index() {
    local cid=$1 idx=$2
    if ! netem_same_port "$IFB_IFACE" "$idx"; then
        [ "$idx" = - ] && idx=$(tc_ifindex "$IFB_IFACE") && tc_htb_owned "$IFB_IFACE" &&
            [ "$(netem_snapshot "$IFB_IFACE" "$cid")" = absent ] &&
            tc_ifindex "$IFB_IFACE" "$idx" || return 1
    fi
    printf '%s\n' "$idx"
}

set_netem_only() {
    local prev force="" idx NETEM_WRITTEN_HANDLE="" NETEM_PREVIOUS_LEAF="" current d j l
    tc_lock_verify || return 14
    if [ -n "${6:-}" ]; then
        idx=$6
        tc_ifindex "$1" "$idx" || return 1
    else
        idx=$(tc_ifindex "$1") || return 1
    fi
    # AOSP 会隐藏零基础延迟下的抖动。开启、修改和撤下隐藏抖动都换句柄，
    # 使未写入和写入后无法读回两种情况可区分。转纯丢包也必须撤下旧抖动。
    if ! gt0 "$3"; then
        prev=$(netem_remembered "$1" "$2") || prev="0 0 0"
        if gt0 "$4" || [ "$prev" = pending ] ||
            printf '%s\n' "$prev" | awk '{exit !($1+0==0 && $2+0>0)}'; then
            force=new
        fi
    fi
    if apply_netem_leaf "$1" "$2" "$3" "$4" "$5" "$force" "$idx" &&
        netem_verify "$1" "$2" "$3" "$4" "$5" "$NETEM_WRITTEN_HANDLE"; then
        tc_lock_verify || return 14
        netem_remember "$1" "$2" "$3" "$4" "$5" "$idx"
        return $?
    fi
    # 只有本代仍归 HNC 且原叶子（包括句柄）完全未变时，才撤回写前保护。
    # 其余情况保留 pending，让降级、补偿或下次清除实际重写该叶子。
    if [ "$force" = new ] && [ -n "$NETEM_WRITTEN_HANDLE" ] && [ -n "$NETEM_PREVIOUS_LEAF" ] && [ "$prev" != pending ] &&
        tc_ifindex "$1" "$idx" && tc_device_class_owned "$1" "$2" &&
        current=$(tc_leaf "$1" "$2" strict) && [ "$current" = "$NETEM_PREVIOUS_LEAF" ] && tc_lock_verify; then
        read -r d j l <<EOF
$prev
EOF
        netem_remember "$1" "$2" "$d" "$j" "$l" "$idx" || return 1
    fi
    log_error "netem write or readback failed on $1 1:$2"
    return 1
}

netem_restore_leaf() {
    local dev=$1 cid=$2 snapshot=$3 idx=${4:-} guard=${5:-} current kind d j l handle rate DELAY_VERIFY=verified
    netem_same_port "$dev" "$idx" || return 1
    tc_lock_verify || return 14
    [ "$snapshot" != uncertain ] || return 1
    current=$(netem_snapshot "$dev" "$cid") && netem_same_port "$dev" "$idx" || return 1
    [ "$snapshot" != "$current" ] || return 0
    # SQM 不会设置延迟、丢包或抖动。若发现新弱网，补偿同样不可覆盖。
    if [ "$guard" = idle ] && netem_active "$current"; then return 1; fi
    handle=$((cid+1000))
    [ "$dev" != "$IFB_IFACE" ] || handle=$((cid+2000))
    case "$snapshot" in
        'netem '*)
            # 恢复 SQM 之前的占位队列，不能让当前默认 AQM 策略再次接管，
            # 同时按原设备速率定队长，保留写前的弱网占用检查。
            if [ "$guard" = idle ]; then
                ! netem_active "$snapshot" && rate=$(tc_class_line "$dev" "$cid") &&
                    rate=$(tc_rate_from_class_line "$rate") && [ -n "$rate" ] &&
                    netem_leaf_replace_zero "$dev" "$cid" "$handle" "$idx" "$(rate_to_bps "$rate")"
                return $?
            fi
            read -r kind d j l <<EOF
$snapshot
EOF
            set_netem_only "$dev" "$cid" "$d" "$j" "$l" "$idx" && [ "$DELAY_VERIFY" = verified ]
            ;;
        cake|fq_codel|fq|sfq)
            lowlat_leaf_set "$dev" "1:$cid" "$handle" "$snapshot" replace "$idx" "$guard" &&
                [ "$(leaf_qdisc_kind_exact "$dev" "$cid")" = "$snapshot" ] &&
                netem_remember "$dev" "$cid" 0 0 0 "$idx" ;;
        absent|default)
            case "$guard:$current" in
                idle:cake|idle:fq_codel|idle:fq|idle:sfq)
                    netem_leaf_replace_zero "$dev" "$cid" "$handle" "$idx"; return $? ;;
            esac
            if netem_active "$current"; then set_netem_only "$dev" "$cid" 0 0 0 "$idx" || return 1; fi
            netem_verify "$dev" "$cid" 0 0 0 ;;
        *) return 1 ;;
    esac
}

# 前一次命令失败不代表现场没变。兼容重试必须重新读类、子树和句柄归属。
netem_retry_allowed() {
    local dev=$1 cid=$2 idx=$3 primary=$4 force=$5 handle=$6 chosen
    chosen=$(tc_fresh_leaf_handle "$dev" "$cid" "$primary" netem "$idx" "$force") || return 1
    [ "$chosen" = "$handle" ] && tc_ifindex "$dev" "$idx" && tc_lock_verify
}

apply_netem_leaf() {
    local dev=$1 class_id=$2 delay_ms=${3:-0} jitter_ms=${4:-0} loss=${5:-0}
    local idx=$7 classes line rate
    classes=$(tc_dump_dev class "$dev") || return 1
    if subclasses_own_class "$dev" "$class_id" "$classes"; then
        log_error "netem owner conflict: $dev 1:$class_id"
        return 1
    fi
    local leaf_handle
    if [ "$dev" = "$IFB_IFACE" ]; then
        leaf_handle=$((class_id + 2000))
    else
        leaf_handle=$((class_id + 1000))
    fi

    # 抖动与丢包均可独立开启。没有固定延迟时用内置分布，
    # 避免 tc 拒绝为零延迟指定外部分布表。
    local args="delay ${delay_ms}ms"
    if gt0 "$jitter_ms"; then
        args="$args ${jitter_ms}ms 25%"
        gt0 "$delay_ms" && args="$args distribution normal"
    fi
    gt0 "$loss" && args="$args loss ${loss}%"
    # rc18: scale netem queue to the class rate + delay window so high-rate limits
    # aren't tail-dropped (old fixed "limit 100" capped throughput above ~50Mbit),
    # while low rates keep a small queue (floor 100) to avoid bufferbloat.
    line=$(tc_class_line_from_dump "$classes" "$class_id") && [ -n "$line" ] || return 1
    rate=$(tc_rate_from_class_line "$line") && [ -n "$rate" ] || return 1
    netem_same_port "$dev" "$idx" || return 1
    local _rate_bps; _rate_bps=$(rate_to_bps "$rate")
    args="$args limit $(netem_limit_pkts "$_rate_bps" "$delay_ms" "$jitter_ms")"

    # v5.3: clearing delay can safely return to SQM leaf if the user enabled it.
    local _zero_netem=0 leaves
    if ! gt0 "$delay_ms" && ! gt0 "$jitter_ms" && ! gt0 "$loss"; then
        _zero_netem=1
        local leaf_kind; leaf_kind=$(sqm_preferred_leaf)
        if [ "$leaf_kind" != "off" ]; then
            sqm_leaf_replace "$dev" "$class_id" "$leaf_handle" "$leaf_kind" "$idx" && return 0
            classes=$(tc_leaf_classes "$dev" "$class_id" "$idx") || return 1
        fi
    fi
    # 默认类能力与设备句柄共用本次写前快照，不能沿用入口处的补偿快照。
    leaves=$(tc_dump_dev qdisc "$dev") || return 1
    if [ "$_zero_netem" = 1 ] && default_leaf_aqm_enabled "$dev" "$leaves"; then
        netem_same_port "$dev" "$idx" || return 1
        tc_device_class_owned_from_dump "$dev" "$class_id" "$idx" "$classes" "$leaves" || return 1
        leaf_is_lowlat "$dev" "$class_id" "$leaves" && return 0
        lowlat_leaf_set "$dev" "1:$class_id" "$leaf_handle" "$(lowlat_chain_default)" replace "$idx" && return 0
        # AQM 写入失败也可能改变现场，回退前重新读取。
        classes=$(tc_leaf_classes "$dev" "$class_id" "$idx") || return 1
        leaves=$(tc_dump_dev qdisc "$dev") || return 1
    fi

    # 幂等：优先 replace，兼容当前 leaf 不是 netem 的 v5.3 SQM 情况。
    local primary=$leaf_handle
    leaf_handle=$(tc_leaf_handle "$dev" "$class_id" "$primary" netem "${6:-}" "$idx" "$classes" "$leaves") || return 1
    if [ "${6:-}" = new ]; then
        # 预先标为未知，绝不把目标值当成实际值。若进程在写后退出，
        # 下一次操作仍能识别可能存在的隐藏抖动。
        NETEM_PREVIOUS_LEAF=$(tc_leaf_from_dump "$leaves" "$class_id" strict) || return 1
        tc_ifindex "$dev" "$idx" && tc_lock_verify &&
            tc_save_marker "$HNC_DIR/run/tc_netem_$dev.$class_id" "$idx pending" || return 1
        # 落盘期间若父类或候选句柄换主，不向新对象写入。
        netem_retry_allowed "$dev" "$class_id" "$idx" "$primary" new "$leaf_handle" || return 1
    fi
    netem_same_port "$dev" "$idx" && tc_lock_verify || return 1
    NETEM_WRITTEN_HANDLE=$leaf_handle
    # shellcheck disable=SC2086
    if tc qdisc replace dev "$dev" parent "1:$class_id" handle "${leaf_handle}:" netem $args 2>/dev/null; then
        return 0
    fi
    # Android 上 tc 可能没有配套 normal.dist。先保留全部数字参数，
    # 改用内置均匀分布重试，避免删除原有叶子后才发现分布表不可用。
    case "$args" in
        *" distribution normal"*)
            args=$(printf '%s\n' "$args" | sed 's/ distribution normal//')
            netem_retry_allowed "$dev" "$class_id" "$idx" "$primary" "${6:-}" "$leaf_handle" || return 1
            # shellcheck disable=SC2086
            if tc qdisc replace dev "$dev" parent "1:$class_id" handle "${leaf_handle}:" netem $args 2>/dev/null; then
                log "set_netem_only: using built-in jitter distribution on $dev 1:$class_id"
                return 0
            fi ;;
    esac
    # 旧 ROM 可能只支持 add。不能先删旧叶子再发现新参数不可用。
    netem_retry_allowed "$dev" "$class_id" "$idx" "$primary" "${6:-}" "$leaf_handle" || return 1
    # shellcheck disable=SC2086
    tc qdisc add dev "$dev" parent "1:$class_id" handle "${leaf_handle}:" netem $args 2>/dev/null
}

# rc18: re-tune the zero-delay netem placeholder's queue limit to match the
# class's actual rate (called from set_limit right after set_rate_only). Active
# delay/loss netem and SQM (fq_codel/cake) leaves are left untouched — they own
# their own queue management.
tune_leaf_netem_limit() {
    local dev=$1 class_id=$2 mbps=$3 idx=$4 classes leaves line primary leaf_handle bps lim
    tc_ifindex "$dev" "$idx" || return 1
    classes=$(tc_dump_dev class "$dev") || return 1
    subclasses_own_class "$dev" "$class_id" "$classes" && return 0
    # 同一份读数判断类型、实际弱网参数和归属。旧版三次读取若跨越换代，
    # 最后的 change 可能意外清除另一个队列的延迟。
    leaves=$(tc_dump_dev qdisc "$dev") || return 1
    line=$(tc_leaf_from_dump "$leaves" "$class_id" strict) || return 1
    case "$line" in
        'qdisc netem '*) ;;
        *) tc_device_class_owned_from_dump "$dev" "$class_id" "$idx" "$classes" "$leaves"; return $? ;;
    esac
    if [ "$dev" = "$IFB_IFACE" ]; then primary=$((class_id + 2000)); else primary=$((class_id + 1000)); fi
    leaf_handle=$(tc_leaf_handle "$dev" "$class_id" "$primary" netem "" "$idx" "$classes" "$leaves") || return 1
    tc_leaf_line_matches "$line" "$leaf_handle" netem || return 1
    leaf_has_active_netem "$dev" "$class_id" "$line" && return 0
    bps=$(awk -v m="${mbps:-0}" 'BEGIN{v=(m+0)*1000000; if(v<0)v=0; printf "%.0f\n", (v - (v % 1))}')
    lim=$(netem_limit_pkts "$bps" 0 0)
    tc_ifindex "$dev" "$idx" && tc_lock_verify || return 1
    # 限速由 HTB 提供。旧内核不支持更改占位队列长度时保留原队列。
    tc qdisc change dev "$dev" parent "1:$class_id" handle "${leaf_handle}:" netem delay 0ms limit "$lim" 2>/dev/null ||
        log "netem queue tuning unavailable: $dev 1:$class_id"
    tc_ifindex "$dev" "$idx"
}

# ─── rc18: IFB-less uplink fallback via ingress police ───────────
# When capability_probe reports uplink_mode=police (IFB/mirred unavailable but
# tc `police` works — common on vendor wifi drivers / GKI without act_mirred),
# limit per-client uplink with an ingress police filter matched by src IP on the
# hotspot iface. No IFB redirect needed. Best-effort: any failure falls back to
# downlink-only (same as before this path existed). IPv4 + pure-IPv6 dual-stack.
_ingress_filter_parent() {
    local iface=$1
    if tc qdisc show dev "$iface" 2>/dev/null | grep -q 'qdisc clsact ffff:'; then
        echo "ingress"
    else
        echo "parent ffff:"
    fi
}
# v5.38.0+: 双栈化无 IFB 机型的 ingress police 上行限速 (支持 IPv4 与纯 IPv6 设备, 彻底堵住 GKI 6.1/6.6 无 IFB 时上行逃逸漏洞)
# 计算 police 突发桶字节数: burst = max(rate_bytes_per_sec / 8, 65536), 确保 >= 64KB 容纳 GRO/TSO 超大帧!
police_burst_bytes() {
    awk -v r="$1" 'BEGIN {
        n = r + 0; u = r; sub(/^[0-9.]+/, "", u); u = tolower(u)
        if (u ~ /^g/) bps = n * 1000000000.0
        else if (u ~ /^m/) bps = n * 1000000.0
        else if (u ~ /^k/) bps = n * 1000.0
        else bps = n * 1.0
        bytes_per_sec = bps / 8.0
        win = int(bytes_per_sec / 8.0 + 0.5)
        if (win < 65536) win = 65536
        print win "b"
    }'
}

_resolve_mac_by_mid() {
    _validate_mark_id "$1" && sh "$HNC_DIR/bin/tc_restore_plan.sh" - "$1"
}

# 为每个来源地址验证方向、分类器和速率。部分内核禁止 fw，已验证的
# 按地址匹配可独立生效；反过来仅有 fw 不足以确认热点入口已经打标。
tc_police_verify() {
    local iface=$1 idx=$2 cid=$3 marker=$4 expected=$5 rate=$6 dump rows
    tc_ifindex "$iface" "$idx" && tc_lock_verify || return 1
    dump=$(tc_ingress_rules "$iface") || return 1
    if printf '%s\n' "$dump" | grep -Eiq 'mirred.*redirect'; then return 1; fi
    rows=$(tc_police_rows "$cid" "$marker" "$dump") || return 1
    TC_POLICE_INDEX=$(printf '%s\n' "$rows" | awk -v need="$expected" -v kbit="${rate%kbit}" '
        BEGIN{n=split(need,a," "); for(i=1;i<=n;i++)want[a[i]]=1}
        NF{
            if(!$6 || (id && id!=$6))bad=1
            id=$6
            unit=tolower($5)
            if(unit!~/^[0-9]+([.][0-9]+)?[kmg]?bit$/)bad=1
            sub(/^[0-9.]+/,"",unit)
            scale=(unit=="bit"?1:unit=="kbit"?1000:unit=="mbit"?1000000:1000000000)
            diff=$5*scale-kbit*1000
            if(diff<=-0.5 || diff>=0.5)bad=1
            if($3=="fw" && need=="fw")seen["fw"]=1
            if($3=="u32"){
                k=$2 "/" $4
                if(!(k in want) || seen[k]++)bad=1
            }
        }
        END{
            for(k in want)if(!seen[k])bad=1
            if(!n || bad || !id)exit 1
            print id
        }') && tc_ifindex "$iface" "$idx" && tc_lock_verify
}

tc_add_police() {
    local iface=$1 parent=$2 pref=$3 proto=$4 marker=$5 kind=$6 rate=$7 burst=$8 idx=$9
    shift 9
    tc_ifindex "$iface" "$idx" && tc_lock_verify || return 14
    # 首条由内核分配令牌桶，其余地址及 fw 仅引用刚核验过的动作。
    if [ -n "$TC_POLICE_INDEX" ]; then
        set -- "$@" police index "$TC_POLICE_INDEX"
    else
        set -- "$@" police rate "$rate" burst "$burst" mtu 65535 drop
    fi
    # parent 仅来自 _ingress_filter_parent 的固定枚举。
    tc filter add dev "$iface" $parent protocol "$proto" prio "$pref" "$@" 2>/dev/null || return 1
    tc_ifindex "$iface" "$idx" && tc_lock_verify && tc_own_filter "$marker" "$pref $proto $kind" || return 14
    if [ -z "$TC_POLICE_INDEX" ]; then
        local first=${expected%% *}
        [ "$kind" != fw ] || first=fw
        tc_police_verify "$iface" "$idx" "$class_id" "$marker" "$first" "$rate" || return 14
        # 下一族可能已入内核、命令尚未返回就超时。先用核实过的动作
        # 绑定双栈计划，回收时仍须逐条核对动作编号及真实选择器。
        local proof="$pref $proto $kind"
        if [ "$kind" = u32 ] && [ "$proto" = ip ] && [ -n "$sources" ]; then
            proof="$proof
$prio6 ipv6 u32"
        fi
        tc_save_marker "$marker" "$proof
index $TC_POLICE_INDEX" || return 14
    fi
}

# 入口 u32 比防火墙打标早，只能采用当前接口的实时唯一地址。
# 用规范化的 128 位键判断换主，保留首条地址的文本给旧版 tc。
tc_police_sources6() {
    local dev=$1 mac=$2 direct=$3 neighbours
    neighbours=$(tc_read_neighbours6 "$dev") || return 1
    printf '%s\n' "$neighbours" | awk -v dev="$dev" -v mac="$mac" -v direct="$direct" "$TC_IPV6_AWK"'
        $1 ~ /:/ {
            owner="";skip=0
            for(i=2;i<=NF;i++){
                if($i=="dev" && $(i+1)!=dev)skip=1
                if($i=="lladdr")owner=tolower($(i+1))
                if($i=="FAILED" || $i=="INCOMPLETE")skip=1
            }
            if(skip || split(owner,octet,":")!=6)next
            for(i=1;i<=6;i++)if(octet[i]!~/^[0-9a-f][0-9a-f]$/)skip=1
            if(skip)next
            k=v6key($1)
            if(k==""){
                if(owner==mac && tolower($1)!~/^(fe[89ab][0-9a-f]:|ff[0-9a-f][0-9a-f]:|::1?$|::ffff:|0:0:0:0:0:0:0:[01]$)/)bad=1
                next
            }
            k="/" k
            if(k in seen){
                if(seen[k]!=owner)seen[k]=""
            }else{
                key[++n]=k; seen[k]=owner; ip[k]=$1
            }
        }
        END{
            if(bad)exit 1
            if(mac=="" || (direct!="" && seen["/" v6key(direct)]!=mac))exit 0
            for(i=1;i<=n;i++)if(seen[key[i]]==mac)print ip[key[i]]
        }'
}

set_uplink_police() {
    local iface=$1 class_id=$2 ip=${3:-} rate=$4 hint_mac=${5:-}
    local idx marker dump expected="" key sources="" failed=0 _hm _rc TC_POLICE_INDEX=""
    tc_valid_iface "$iface" && [ "$iface" != "$IFB_IFACE" ] || return 1
    case "$rate" in *kbit) ;; *) return 1 ;; esac
    case "${rate%kbit}" in ''|*[!0-9]*|0*) return 1 ;; esac
    [ "${rate%kbit}" -le 10485760 ] 2>/dev/null || return 1
    idx=$(tc_ifindex "$iface") || return 14
    [ -z "${6:-}" ] || [ "$idx" = "$6" ] || return 14
    marker="$HNC_DIR/run/tc_police_$iface.$idx.$class_id"
    local _mid; _mid=$(_mark_for_class_id "$class_id")
    local _dmark; _dmark=$(hnc_dev_mark_hex "$_mid") || return 1
    local pburst; pburst=$(police_burst_bytes "$rate")
    local _ing_parent
    local prio=$((INGRESS_POLICE_PRIO_BASE + class_id))
    local prio6=$((INGRESS_POLICE_PRIO_BASE + 5000 + class_id))
    local prio_fw4=$((INGRESS_POLICE_PRIO_BASE + 6000 + class_id))
    local prio_fw6=$((INGRESS_POLICE_PRIO_BASE + 7000 + class_id))

    local _ip4="" _mac="" _direct_v6="" _v6 _n4_out _clients _v6_list=""
    case "$ip" in
        ""|"-") ;;
        [0-9a-fA-F][0-9a-fA-F]:[0-9a-fA-F][0-9a-fA-F]:[0-9a-fA-F][0-9a-fA-F]:[0-9a-fA-F][0-9a-fA-F]:[0-9a-fA-F][0-9a-fA-F]:[0-9a-fA-F][0-9a-fA-F])
            _mac=$(printf '%s' "$ip" | tr 'A-Z' 'a-z')
            ;;
        *:*)
            _direct_v6="${ip%%/*}"
            ;;
        *)
            _ip4="$ip"
            ;;
    esac
    if [ -z "$_mac" ]; then
        for _hm in "$hint_mac" "${HNC_CLIENT_MAC:-}"; do
            case "$_hm" in
                [0-9a-fA-F][0-9a-fA-F]:[0-9a-fA-F][0-9a-fA-F]:[0-9a-fA-F][0-9a-fA-F]:[0-9a-fA-F][0-9a-fA-F]:[0-9a-fA-F][0-9a-fA-F]:[0-9a-fA-F][0-9a-fA-F])
                    _mac=$(printf '%s' "$_hm" | tr 'A-Z' 'a-z')
                    break
                    ;;
            esac
        done
    fi

    if [ -n "$_ip4" ]; then
        key=$(tc_ipv4_key "$_ip4") || return 1
        expected="ip/$key"
    fi
    if [ -n "$_direct_v6" ]; then tc_ipv6_key "$_direct_v6" >/dev/null || return 1; fi
    if [ -z "$_mac" ] && [ -n "$_ip4" ]; then
        # 按在线记录的 ip 字段匹配，不能用设备名或旧配置倒推 MAC。
        if _clients=$(sh "$HNC_DIR/bin/tc_restore_plan.sh" "$iface" --clients); then
            _mac=$(printf '%s\n' "$_clients" | awk -v t="$_ip4" '
                $1=="client" && $3==t && $4==1 {if(m && m!=$2)exit 1; m=$2}
                END{if(m)print m}') || return 14
        elif [ "$?" != 3 ]; then
            return 14
        fi
    fi
    if [ -z "$_mac" ] && [ -n "$_ip4" ] && command -v ip >/dev/null 2>&1; then
        _n4_out=$(ip -4 neigh show dev "$iface" to "$_ip4" 2>/dev/null) ||
            _n4_out=$(ip neigh show dev "$iface" 2>/dev/null) || return 14
        _mac=$(printf '%s\n' "$_n4_out" | awk -v want="$_ip4" -v dev="$iface" '
            $1==want && $NF!="FAILED" && $NF!="INCOMPLETE" {
                for(i=1;i<NF;i++)if($i=="dev" && $(i+1)!=dev)next
                for(i=1;i<NF;i++) if($i=="lladdr") {
                    m=tolower($(i+1)); if(owner && owner!=m) exit 1
                    owner=m
                }
            }
            END{if(owner)print owner}') || return 14
    fi
    if [ -z "$_mac" ] && [ -z "$_ip4" ]; then
        _mac=$(_resolve_mac_by_mid "$_mid")
    fi

    if [ -n "$_mac" ]; then
        _v6_list=$(tc_police_sources6 "$iface" "$_mac" "$_direct_v6") || return 14
    fi
    for _v6 in $_v6_list; do
        key=$(tc_ipv6_key "$_v6") || return 14
        sources="$sources $_v6"
        expected="${expected}${expected:+ }ipv6/$key"
    done
    if [ -z "$expected" ]; then
        # 只有重放已提交策略或邻居同步才可撤掉失去归属的旧来源。
        # 读取失败在此之前返回 14，交互设置失败也不能顺带删除旧规则。
        case "$_HNC_TC_OWNER" in
            *" restore "*|*" v6_sync "*)
                [ "$ip" = - ] && [ -n "$_mac" ] || return 1
                clear_uplink_police "$iface" "$class_id" "" "$idx" || return 14
                case "$_HNC_TC_OWNER" in *" v6_sync "*) return 0 ;; esac ;;
        esac
        return 1
    fi
    tc_ifindex "$iface" "$idx" && tc_lock_verify || return 14
    if ! ensure_ingress_qdisc "$iface"; then
        # 有旧归属时，第一次读失败后再清理可能恰好成功，造成旧规则丢失。
        [ ! -e "$marker" ] && [ ! -L "$marker" ] || return 14
        return 1
    fi
    dump=$(tc_ingress_rules "$iface") || return 14
    # 先到的 redirect 会截走数据包，不得宣称后续 police 生效，也不在此
    # 撤掉同口其他设备依赖的导流。
    if printf '%s\n' "$dump" | grep -Eiq 'mirred.*redirect'; then return 1; fi
    tc_lock_verify && clear_uplink_police "$iface" "$class_id" "" "$idx" || return 14
    _ing_parent=$(_ingress_filter_parent "$iface")
    # 优先用可凭高位标记核对归属的 fw 建立动作。即使首个 u32 写入后
    # 立即中断，也可按同一编号回收。内核不支持 fw 时仍由源地址建桶。
    _rc=0
    tc_add_police "$iface" "$_ing_parent" "$prio_fw4" ip "$marker" fw "$rate" "$pburst" "$idx" \
        handle "$_dmark/$DEV_MARK_MASK" fw || _rc=$?
    if [ "$_rc" != 14 ]; then
        tc_add_police "$iface" "$_ing_parent" "$prio_fw6" ipv6 "$marker" fw "$rate" "$pburst" "$idx" \
            handle "$_dmark/$DEV_MARK_MASK" fw || _rc=$?
    fi
    [ "$_rc" != 14 ] || failed=1
    if [ "$failed" = 0 ] && [ -n "$_ip4" ]; then
        tc_add_police "$iface" "$_ing_parent" "$prio" ip "$marker" u32 "$rate" "$pburst" "$idx" \
            u32 match ip src "$_ip4/32" || failed=1
    fi
    for _v6 in $sources; do
        [ "$failed" = 0 ] || break
        tc_add_police "$iface" "$_ing_parent" "$prio6" ipv6 "$marker" u32 "$rate" "$pburst" "$idx" \
            u32 match ip6 src "$_v6/128" || failed=1
    done
    if [ "$failed" = 0 ] && tc_police_verify "$iface" "$idx" "$class_id" "$marker" "$expected" "$rate"; then
        # 返回本次已核实的来源键，下行和多口修复结束后按同一集合再次读回。
        TC_POLICE_VERIFIED_KEYS=$expected
        return 0
    fi
    tc_lock_verify && clear_uplink_police "$iface" "$class_id" "" "$idx" || return 14
    return 1
}

# 由独立的 IPv6 邻居同步发起。当前 MAC、编号、速率与 IPv4 都重读自
# 同一份已提交计划，不从旧分类器或上一次的设备记录推断。
tc_refresh_police_sources() {
    local iface=$1 mid=$2 idx=$3 mac=$4 cid rows row
    case "${_HNC_TC_PARENT:-}:$_HNC_TC_OWNER" in 1:*" v6_sync "*) ;; *) return 14 ;; esac
    tc_ifindex "$iface" "$idx" && tc_lock_verify || return 14
    cid=$(_class_id_for_mark "$mid")
    if [ ! -f "$HNC_DIR/run/tc_police_$iface.$idx.$cid" ]; then
        [ "$(cap_uplink_mode_value)" = police ] && tc_limit_supported_runtime || return 14
    fi
    [ ! -e "$HNC_DIR/run/tc_limit_repair_$mid" ] || return 14
    rows=$(sh "$HNC_DIR/bin/tc_restore_plan.sh" "$iface" --repairs-app) || return 14
    row=$(tc_repair_row_for "$rows" "$mid") || return 14
    set -- $row
    [ "$2" = "$mac" ] && [ "$8" = 1 ] && [ "$9" = 0 ] && gt0 "$6" || return 14
    set_uplink_police "$iface" "$cid" "$4" "$(mbps_to_rate "$6")" "$mac" "$idx"
}

device_sqm_leaf() {
    local dev=$1 class_id=$2 want=$3 idx=$4
    local leaf_handle
    if [ "$dev" = "$IFB_IFACE" ]; then leaf_handle=$((class_id + 2000)); else leaf_handle=$((class_id + 1000)); fi
    if [ "$want" = on ]; then
        # v5.20: 按 run/qdisc_caps.json 的 chosen 起走兜底链 cake → fq_codel → fq → sfq
        # (rc24 起 sfq 兜底;v5.20 在 fq_codel 与 sfq 之间加 fq, 并由 qdisc_caps.sh 先
        # 尝试加载 sch_cake/sch_fq_codel/sch_fq 模块)。连 sfq 都装不上才算真没 AQM。
        lowlat_leaf_set "$dev" "1:$class_id" "$leaf_handle" "$(lowlat_chain)" replace "$idx" idle && [ -n "$LOWLAT_APPLIED" ] && return 0
        return 1
    fi
    # off：地址同步之后，不能把不可读或已换主的同名叶子当成默认 AQM。
    # 只读一次当前队列；若需要实际替换，仍由 lowlat_leaf_set 逐次复核。
    local classes leaves chain line first TC_CHILDREN_UNKNOWN=0
    classes=$(tc_dump_dev class "$dev") || return 14
    if subclasses_own_class "$dev" "$class_id" "$classes"; then
        [ "$TC_CHILDREN_UNKNOWN" = 0 ] || return 14
        return 0
    fi
    if default_leaf_aqm_enabled "$dev"; then
        leaves=$(tc_dump_dev qdisc "$dev") || return 14
        tc_device_class_owned_from_dump "$dev" "$class_id" "$idx" "$classes" "$leaves" || return 14
        line=$(tc_leaf_from_dump "$leaves" "$class_id" strict) || return 14
        chain=$(lowlat_chain_default) || return 14
        first=${chain%% *}
        case "$line" in
            "qdisc $first "*) LOWLAT_APPLIED=$first; return 0 ;;
        esac
        lowlat_leaf_set "$dev" "1:$class_id" "$leaf_handle" "$chain" replace "$idx" idle && return 0
    fi
    netem_leaf_replace_zero "$dev" "$class_id" "$leaf_handle" "$idx" || return 1
    local _mbps; _mbps=$(rate_to_mbps_num "$(tc_class_rate "$dev" "$class_id")")
    tune_leaf_netem_limit "$dev" "$class_id" "$_mbps" "$idx"
}

# set_sqm <iface> <mark_id> <on|off> [ip]
set_sqm() {
    local iface=$1 mark_id=$2 want=$3 ip=${4:-} class_id down up kind rc=0
    _validate_mark_id "$mark_id" && tc_valid_iface "$iface" && [ "$iface" != "$IFB_IFACE" ] &&
        tc_valid_client_ip "$ip" || return 1
    case "$want" in on|off) ;; *) return 1 ;; esac
    class_id=$(_class_id_for_mark "$mark_id")
    if [ "$want" = on ] && ! tc_limit_supported_runtime; then
        log_tc_unsupported_once set_sqm tc_htb
        echo "SQM_APPLY_MODE=unsupported"
        return 66
    fi
    local down_idx="" up_idx="" up_kind="" up_ready=0 candidate
    # 纯 IPv4 也可能在兼容重试或补偿期间重新创建同名热点。
    down_idx=$(tc_ifindex "$iface") || return 14
    up_idx=$(tc_ifindex "$IFB_IFACE") || up_idx=-
    # 快照与初次子类检查之间没有写入。复用两份类表，实际写叶子前仍取新读数。
    local down_classes up_classes
    down_classes=$(tc_dump_dev class "$iface") || return 14
    down=$(netem_snapshot "$iface" "$class_id" "$down_classes") || return 14
    up_classes=$(tc_dump_dev class "$IFB_IFACE") || return 14
    up=$(netem_snapshot "$IFB_IFACE" "$class_id" "$up_classes") || return 14
    netem_same_port "$iface" "$down_idx" && netem_same_port "$IFB_IFACE" "$up_idx" || return 14
    if [ "$want" = on ]; then
        if netem_active "$down" || netem_active "$up" ||
            subclasses_own_class "$iface" "$class_id" "$down_classes" ||
            subclasses_own_class "$IFB_IFACE" "$class_id" "$up_classes"; then
            echo "SQM_APPLY_MODE=conflict"
            return 13
        fi
        tc_lock_verify || return 14
        ensure_egress_htb_ready "$iface" set_sqm "$down_classes" || return 1
        if ! candidate=$(tc_queue_ifb_index "$class_id" "$up_idx"); then
            tc_lock_verify && tc_save_marker "$HNC_DIR/run/tc_restore_pending" ""
            return 14
        fi
        up_idx=$candidate
        netem_same_port "$iface" "$down_idx" && tc_lock_verify || return 14
        ensure_device_class "$iface" "$class_id" "$ip" keep_rate "" "$down_idx" || return $?
        # 新建设备类时没有原叶子可供还原。先核实双向分类器，再打开任一
        # AQM，避免上行地址同步失败后仍留下活动的下行队列。
        if [ "$up_idx" != - ] && uplink_supported_runtime && tc_ifb_path_ready "$iface" &&
            netem_same_port "$IFB_IFACE" "$up_idx" && tc_lock_verify &&
            ensure_device_class "$IFB_IFACE" "$class_id" "$ip" keep_rate "$iface" "$up_idx"; then
            up_ready=1
        elif [ "$?" = 14 ] || ! netem_same_port "$IFB_IFACE" "$up_idx"; then
            tc_lock_verify && tc_save_marker "$HNC_DIR/run/tc_restore_pending" ""
            return 14
        fi
        netem_same_port "$iface" "$down_idx" && tc_lock_verify || return 14
        if device_sqm_leaf "$iface" "$class_id" on "$down_idx"; then
            kind=$LOWLAT_APPLIED
            if [ "$up_ready" = 1 ] && tc_lock_verify && netem_same_port "$IFB_IFACE" "$up_idx" &&
                device_sqm_leaf "$IFB_IFACE" "$class_id" on "$up_idx"; then
                up_kind=$LOWLAT_APPLIED
                # 写后叶子及 HTB 已核实，仍需确认热点的流量仍经本 IFB。
                tc_ifb_up && tc_has_ifb_redirect "$iface" || rc=14
            else
                tc_lock_verify || return 14
                # 内核拒绝所有 AQM 时允许仅下行生效。读回矛盾、换主或
                # 写后现场不明时不能以降级掩盖上行已变更的事实。
                if [ "$up_ready" = 1 ]; then
                    candidate=$(netem_snapshot "$IFB_IFACE" "$class_id") || rc=14
                    [ "$candidate" = "$up" ] || [ "$up:$candidate" = absent:default ] || rc=14
                fi
                [ "$rc" = 0 ] && tc_queue_address_sync "$IFB_IFACE" "$mark_id" "$class_id" "$ip" "$up" "$up_idx" || rc=14
            fi
            if [ "$rc" = 0 ] && netem_same_port "$iface" "$down_idx" &&
                netem_same_port "$IFB_IFACE" "$up_idx" && tc_lock_verify &&
                tc_queue_peers "$iface" "$class_id" on "$up_kind"; then
                if [ -n "$up_kind" ]; then
                    echo "SQM_APPLY_MODE=on"
                    echo "SQM_QDISC_UP=$up_kind"
                else
                    echo "SQM_APPLY_MODE=egress_only"
                fi
                echo "SQM_QDISC=$kind"
                return 0
            fi
            rc=14
        else
            tc_lock_verify || return 14
            rc=67
        fi
    elif tc_queue_address_sync "$iface" "$mark_id" "$class_id" "$ip" "$down" "$down_idx" &&
        tc_queue_address_sync "$IFB_IFACE" "$mark_id" "$class_id" "$ip" "$up" "$up_idx" &&
        tc_refresh_remaining_v6 "$iface" "$mark_id" "$ip" "$down" "$up" &&
        netem_same_port "$iface" "$down_idx" && netem_same_port "$IFB_IFACE" "$up_idx"; then
        # 关闭脏状态时，仅还原没有被弱网或单应用策略占用的叶子。
        if [ "$down" != absent ] && ! netem_active "$down"; then
            if netem_same_port "$iface" "$down_idx"; then
                device_sqm_leaf "$iface" "$class_id" off "$down_idx" || rc=$?
            else rc=14; fi
        fi
        if [ "$rc" = 0 ] && [ "$up" != absent ] && ! netem_active "$up"; then
            if netem_same_port "$IFB_IFACE" "$up_idx"; then
                device_sqm_leaf "$IFB_IFACE" "$class_id" off "$up_idx" || rc=$?
            else rc=14; fi
        fi
        netem_same_port "$iface" "$down_idx" && netem_same_port "$IFB_IFACE" "$up_idx" || rc=14
        tc_lock_verify || return 14
        if [ "$rc" = 0 ]; then tc_queue_peers "$iface" "$class_id" off || rc=14; fi
        if [ "$rc" = 0 ]; then echo "SQM_APPLY_MODE=off"; return 0; fi
    else
        rc=14
    fi

    # DHCP 旧地址已不再属于本设备，补偿只还原队列，不得重挂旧地址。
    local failed=0
    [ "$rc" != 14 ] || failed=1
    netem_restore_leaf "$iface" "$class_id" "$down" "$down_idx" idle || failed=1
    netem_restore_leaf "$IFB_IFACE" "$class_id" "$up" "$up_idx" idle || failed=1
    tc_lock_verify || return 14
    if [ "$failed" != 0 ]; then
        tc_save_marker "$HNC_DIR/run/tc_restore_pending" ""
        return 14
    fi
    if [ "$rc" = 67 ]; then echo "SQM_APPLY_MODE=no_aqm"; fi
    return "$rc"
}

# ═══════════════════════════════════════════════════════════════
# rc32: 全局带宽整形器 (opt-in, 默认关)
#
# 把整个热点的 HTB 父类 1:1 的 ceil 设成 WAN 带宽,并把默认类 1:9999 的叶子升级成
# 最优 AQM (cake → fq_codel → sfq)。HTB 借用模型下,所有子类(每设备 class + 默认类)
# 都借不出 1:1 的 ceil → 整个热点总吞吐受 WAN 瓶颈管;此时队列排在我们能管的叶子上,
# AQM 才压得住 bufferbloat。关闭时把 1:1 复位回 DEFAULT_RATE(≈ 不限)。
#
# 方向:egress on AP iface = 客户端下载(WAN down);ifb0 = 客户端上传(WAN up)。
# 用法: set_global_shaper <iface> <on|off> <down_rate> <up_rate>
#   down_rate/up_rate: "<n>mbit"/"<n>kbit",或 "0" = 该方向不整形
# ═══════════════════════════════════════════════════════════════
global_shaper_default_leaf() {
    # 默认类 1:9999 叶子升级成最优 AQM(整条链路抗 bufferbloat)
    # v5.20: 走 qdisc_caps 兜底链(cake → fq_codel → fq → sfq, 从 chosen 起)
    local dev=$1 idx=$2
    tc_ifindex "$dev" "$idx" && tc_root_marker "$dev" >/dev/null &&
        lowlat_leaf_set "$dev" 1:9999 9999 "$(lowlat_chain)" replace "$idx"
}
_rate_is_nonzero() {
    local _r="${1:-}"
    case "$_r" in ''|0|0mbit|0kbit|0bit|0gbit|0.0|0.00) return 1 ;; esac
    gt0 "$(rate_to_mbps_num "$_r")"
}

_ve_up_shaper_active() {
    local _ukbps="${1:-0}" _ar_up _gs_en _gs_up
    case "$_ukbps" in ''|*[!0-9]*) _ukbps=0 ;; esac
    if [ "$_ukbps" -gt 0 ] && [ "$_ukbps" -lt 1000000 ]; then
        return 0
    fi
    if [ -f "$HNC_DIR/run/autorate.json" ]; then
        _ar_up=$(tr -d '\r\n ' < "$HNC_DIR/run/autorate.json" 2>/dev/null | awk '
            index($0, "\"enabled\":true") > 0 && match($0, /"cur_up_mbps":[0-9.]+/) {
                s = substr($0, RSTART, RLENGTH); sub(/.*:/, "", s)
                if (s + 0 > 0) print s
            }')
        [ -n "$_ar_up" ] && return 0
    fi
    if [ -f "$RULES_FILE" ]; then
        _gs_en=$(tr -d '\r\n' < "$RULES_FILE" 2>/dev/null | sed -nE 's/.*"global_shaper_enabled"[[:space:]]*:[[:space:]]*(true|false).*/\1/p' | head -1)
        if [ "$_gs_en" = "true" ]; then
            _gs_up=$(json_top_string global_shaper_up "$RULES_FILE" 2>/dev/null)
            if _rate_is_nonzero "$_gs_up"; then
                return 0
            fi
        fi
    fi
    return 1
}

# 只有已拥有且可读回的根类才能改速。0 表示撤销该方向限制，不创建新树。
# 预检两个方向后再写，兼容脚本与原生路径使用相同的 64..10485760 kbit/s 边界。
gs_valid_rate() {
    case "$1" in 0|0mbit|0kbit|0gbit) return 0 ;; esac
    awk -v r="$1" 'BEGIN {
        if (r !~ /^[0-9]+(kbit|mbit)$/) exit 1
        v=(r+0)*(r ~ /mbit$/ ? 1000 : 1)
        exit !(v >= 64 && v <= 10485760)
    }'
}

# 无目标时保存原速率和两个桶，供失败时逐项还原。指定目标时只核对，不输出。
# tc 文本中的 Kb 表示 1024 字节，速率 Kbit 表示 1000 位/秒。
gs_read() {
    local line
    if [ "$#" = 6 ]; then line=$(tc_class_line_from_dump "$6" 1) || return 1
    else line=$(tc_class_line "$1" 1) || return 1; fi
    printf '%s\n' "$line" | awk -v wr="${2:-}" -v wc="${3:-}" -v wb="${4:-}" -v wcb="${5:-}" "$TC_RATE_AWK$TC_SIZE_AWK"'
        {for(i=4;i<NF;i++) {
            if($i=="rate") r=$(i+1)
            if($i=="ceil") c=$(i+1)
            if($i=="burst") b=size($(i+1))
            if($i=="cburst") cb=size($(i+1))
        }}
        END {
            if (bps(r)<=0 || bps(r)!=bps(c) || !b || !cb) exit 1
            if (wr=="") {printf "%s %s %.0fb %.0fb\n",r,c,b,cb; exit}
            exit !(bps(r)==bps(wr) && bps(c)==bps(wc) && same(b,wb,bps(r)) && same(cb,wcb,bps(c)))
        }'
}

# 1:1 和它的子类分开记账。显式 1000mbit 也是启用，只有关闭或本方向为零
# 才恢复独立保底。失败时按写前快照逆序恢复，不由旧根速率猜测原子类。
gs_write() {
    local dev=$1 idx=$2 r=$3 c=$4 limited=$5 b= cb= expected_b
    tc_ifindex "$dev" "$idx" && tc_lock_verify && tc_htb_owned "$dev" || return 1
    if [ "$limited" = restore ]; then
        b=$6; cb=$7
    else
        if [ "$r" = "$DEFAULT_RATE" ]; then b=200k; else b=$(burst_for_rate "$r") || return 1; fi
        cb=$b
    fi
    [ -n "$b" ] && [ -n "$cb" ] || return 1
    if ! gs_read "$dev" "$r" "$c" "$b" "$cb"; then
        # 原根或本轮目标之外的第三个值代表已有其他写入者接手。
        if [ "$limited" = restore ]; then
            if [ "$8" = "$DEFAULT_RATE" ]; then expected_b=200k
            else expected_b=$(burst_for_rate "$8") || return 1; fi
            gs_read "$dev" "$8" "$8" "$expected_b" "$expected_b" || return 1
        fi
        tc_ifindex "$dev" "$idx" && tc_lock_verify || return 1
        tc class change dev "$dev" parent 1: classid 1:1 htb rate "$r" ceil "$c" burst "$b" cburst "$cb" || return 1
        tc_ifindex "$dev" "$idx" && gs_read "$dev" "$r" "$c" "$b" "$cb" || return 1
    fi
    [ "$limited" = restore ] || gs_sync_children "$dev" "$idx" "$r" "$limited" "$b" "$cb"
}

# 原地调整直接设备类和已核验的专用类。保持 ceil、cburst、普通设备优先级
# 以及护航的背景池上限，护航会在根速率提交之后重新核算背景池比例。
gs_child_plan() {
    # 部分 tc 仅在详细模式输出 quantum。无详细模式时按设备上限推算。
    printf '%s\n' "$3" "--classes--" "$1" | awk -v limited="$2" -v up="$4" -v root="$5" "$TC_RATE_AWK$TC_SIZE_AWK"'
        $1=="--classes--"{main=1; next}
        !main {
            if($1=="class" && $2=="htb" && $4=="parent" && $5=="1:1")
                for(i=6;i<NF;i++)if($i=="quantum" && $(i+1)~/^[1-9][0-9]*$/)q[$3]=$(i+1)
            next
        }
        $1=="class" && $2=="htb" && $3=="1:1" {
            roots++
            for(i=4;i<NF;i++){
                if($i=="rate")actual=bps($(i+1))
                if($i=="ceil")cap=bps($(i+1))
            }
        }
        $1=="class" && $2=="htb" && $3~/^1:([2-9]|[1-9][0-9]|100|8010|9990|9999)$/ && $4=="parent" && $5=="1:1" {
            cid=substr($3,3)
            if(seen[cid]++)exit 1
            rate=ceil=burst=cburst="-"
            quantum=(($3 in q)?q[$3]:"-")
            prio=cid=="9999" ? 0 : 3
            for(i=6;i<NF;i++){
                if($i=="rate")rate=$(i+1)
                if($i=="ceil")ceil=$(i+1)
                if($i=="burst")burst=$(i+1)
                if($i=="cburst")cburst=$(i+1)
                if($i=="prio")prio=$(i+1)
                if($i=="quantum")quantum=$(i+1)
            }
            r=bps(rate); c=bps(ceil)
            if(r<=0 || c<r || (cid=="8010" && prio!=0) || (cid=="9990" && prio!=7)){print cid,"invalid";next}
            if((cid=="9999" || cid=="9990") && (c<=512 || (r!=c && r!=512)))exit 1
            if(cid!="8010" && r!=c && r!=512)next
            if(c<=512)next
            oldq=quantum; oldp=prio
            if(cid=="8010")quantum=1514
            if(limited){
                if(cid=="9999"){
                    if(prio==0)prio=3
                    if(quantum=="-" || quantum+0>=60000)quantum=60000
                }
                if(r==512 && oldp==prio && (oldq=="-" || oldq==quantum) && same(size(burst),"1600b",r))next
                target="512bit"; buffer="1600b"
            }else{
                if(r!=512)next
                target=ceil; buffer=cburst
                if(cid=="9999" && prio==3){
                    prio=0
                    if(quantum=="-" || quantum+0>=60000)quantum="auto"
                }else if(cid=="8010"){
                    exp_rate=int(c/4000)
                    if(exp_rate<20000)exp_rate=20000
                    if(exp_rate*1000>c)exp_rate=int(c/1000)
                    target=sprintf("%.0fkbit",exp_rate)
                    buffer=up?"32k":"64k"
                }else if(cid=="9990")buffer="precise"
            }
            if(!size(burst) || !size(cburst) || prio!~/^[0-7]$/ ||
               (oldq!="-" && oldq!~/^[1-9][0-9]*$/)){print cid,"invalid";next}
            print cid,target,ceil,buffer,cburst,prio,quantum,rate,burst,oldp,oldq
        }
        END{if(roots!=1 || actual<=0 || actual!=bps(root) || actual!=cap)exit 1}'
}

# 根代次、精确 fw 签名和叶子必须同时吻合。LAN 仅从公网预算中排除，
# 不写入 1:fffe。设备类不借用此签名，一律走单设备归属检查。
gs_specials() {
    local dev=$1 idx=$2 classes=$3 leaves plan cid inner
    case "$classes" in
        *' 1:fffe '*) [ "$dev" != "$IFB_IFACE" ] || return 1 ;;
        *' 1:8010 '*|*' 1:9990 '*) ;;
        *) return 0 ;;
    esac
    tc_ifindex "$dev" "$idx" && tc_root_marker "$dev" >/dev/null || return 1
    plan=$(tc_htb_cleanup_plan "$dev" "$idx" budget all "$classes") &&
        leaves=$(tc_dump_dev qdisc "$dev") &&
        tc_validate_cleanup_plan "$dev" "$plan" "$leaves" budget all &&
        tc_ifindex "$dev" "$idx" || return 1
    for cid in 8010 9990; do
        case "$plan" in
            *"class 1:$cid"*)
                inner=$(tc filter show dev "$dev" parent "1:$cid" 2>/dev/null) && [ -z "$inner" ] || return 1 ;;
        esac
    done
    printf '%s\n' "$plan"
}

# 从最深层向上汇总，父类至少消耗自身保底和其子树保底之中的较大值。
# 未登记的其他类不改写，也不能从预算中消失。缺项或层级不明都不能报成功。
gs_verify_budget() {
    local dev=$1 idx=$2 classes=$3 special lan=0
    gs_child_owned "$dev" "$idx" 9999 "$classes" || return 1
    special=$(gs_specials "$dev" "$idx" "$classes") || return 1
    case "$special" in *'class 1:fffe'*) lan=1 ;; esac
    printf '%s\n' "$classes" | awk -v lan="$lan" -v reserve="${4:-0}" "$TC_RATE_AWK"'
        $1=="class" && $2=="htb" && $3~/^1:/{
            id=$3
            if(seen[id]++)bad=1
            if(id!="1:1"){
                if($4!="parent" || $5!~/^1:[0-9a-f]+$/)bad=1
                parent[id]=$5
            }
            for(i=4;i<NF;i++){
                if($i=="rate"){rate[id]=bps($(i+1));nr[id]++}
                if($i=="ceil"){cap[id]=bps($(i+1));nc[id]++}
            }
            if(nr[id]!=1 || nc[id]!=1 || rate[id]<=0 || cap[id]<rate[id])bad=1
        }
        END{
            if(bad || !seen["1:1"] || rate["1:1"]!=cap["1:1"] || parent["1:9999"]!="1:1" ||
                rate["1:9999"]!=512 || cap["1:9999"]<=512)exit 1
            for(c in parent){
                p=c
                for(d=0;d<8 && p!="1:1";d++){
                    if(!(p in parent))exit 1
                    p=parent[p]
                }
                if(p!="1:1")exit 1
                depth[c]=d
            }
            for(d=8;d>0;d--)for(c in parent)if(depth[c]==d){
                if(lan && c=="1:fffe")continue
                if(total[c]>cap[c])exit 1
                total[parent[c]]+=total[c]>rate[c]?total[c]:rate[c]
            }
            exit (total["1:1"]+reserve>cap["1:1"])
        }'
}

# 返回 2 表示未登记的外部设备类，只纳入总预算，不能改写。
gs_child_owned() {
    local dev=$1 idx=$2 cid=$3 classes=$4 marker leaves kind special
    marker="$HNC_DIR/run/tc_class_owned_$dev.$idx.$cid"
    kind=$(tc_root_marker "$dev") && tc_ifindex "$dev" "$idx" || return 1
    leaves=$(tc_dump_dev qdisc "$dev") && tc_htb_header "$leaves" "$kind" || return 1
    case "$cid" in
        9999)
            case "$classes" in *' parent 1:9999 '*) return 1 ;; esac
            tc_regular_or_missing "$marker" || return 1
            [ ! -f "$marker" ] || [ "$(tc_marker_value "$marker")" = 9999 ] || return 1
            printf '%s\n' "$leaves" | awk "$TC_LEAF_AWK"'
                $1=="qdisc" && $4=="parent" && $5=="1:9999" {
                    if(++n>1 || !leaf_allowed("9999",$2,$3,0))exit 1
                }' ;;
        8010|9990)
            special=$(gs_specials "$dev" "$idx" "$classes") && printf '%s\n' "$special" | grep -Fxq "class 1:$cid" ;;
        *)
            tc_device_class_owned_from_dump "$dev" "$cid" "$idx" "$classes" "$leaves" && return 0
            [ ! -e "$marker" ] && [ ! -L "$marker" ] && return 2
            return 1 ;;
    esac
}

gs_change_child() {
    local dev=$1 idx=$2 cid=$3 rate=$4 ceil=$5 burst=$6 cburst=$7 prio=$8 quantum=$9
    if [ "$quantum" = - ]; then quantum=$(quantum_for_rate "$ceil") || return 1; fi
    set -- class change dev "$dev" parent 1:1 classid "1:$cid" htb rate "$rate" ceil "$ceil" \
        burst "$burst" cburst "$cburst"
    [ "$quantum" = auto ] || set -- "$@" quantum "$quantum"
    tc_ifindex "$dev" "$idx" && tc_lock_verify && tc "$@" prio "$prio"
}

gs_sync_children() {
    local dev=$1 idx=$2 target=$3 limited=$4 root_burst=$5 root_cburst=$6
    local classes detail plan cid rate ceil burst cburst prio quantum old oldb oldp oldq line check_prio rc
    local uplink=0 marker pre=0 TC_BASE_CREATED=0
    [ "$dev" != "$IFB_IFACE" ] || uplink=1
    classes=$(tc_dump_dev class "$dev") || return 1
    if [ "$limited" = 1 ] && [ -z "$(tc_class_line_from_dump "$classes" 9999)" ]; then
        marker="$HNC_DIR/run/tc_class_owned_$dev.$idx.9999"
        tc_regular_or_missing "$marker" || return 1
        if [ -f "$marker" ]; then [ "$(tc_marker_value "$marker")" = 9999 ] || return 1; pre=1; fi
        tc_ifindex "$dev" "$idx" && tc_lock_verify && tc_htb_owned "$dev" || return 1
        rc=0
        tc_base_class "$dev" 1:1 9999 shared "$idx" || rc=$?
        [ "$TC_BASE_CREATED" = 0 ] || GS_NEW_DEFAULTS="$dev $idx $pre
$GS_NEW_DEFAULTS"
        [ "$rc" = 0 ] && classes=$(tc_dump_dev class "$dev") || return 1
    fi
    detail=$(tc -d class show dev "$dev" 2>/dev/null) || detail=""
    plan=$(gs_child_plan "$classes" "$limited" "$detail" "$uplink" "$target") || return 1
    tc_ifindex "$dev" "$idx" || return 1
    while read -r cid rate ceil burst cburst prio quantum old oldb oldp oldq; do
        [ -n "$cid" ] || continue
        rc=0
        gs_child_owned "$dev" "$idx" "$cid" "$classes" || rc=$?
        [ "$rc" != 2 ] || continue
        [ "$rc" = 0 ] && [ "$rate" != invalid ] || return 1
        line=$(tc_class_line_from_dump "$classes" "$cid") || return 1
        # 内层 HTB 类的 prio/quantum 在部分内核上不可见，普通叶类必须保持原优先级。
        case "$line" in *' prio '*) check_prio=$oldp ;; *) check_prio="" ;; esac
        tc_rate_matches "$line" "$ceil" "$old" "$check_prio" "$oldb" "$cburst" "$oldq" || return 1
        if [ "$burst" = precise ]; then burst=$(hnc_burst_k "$(rate_to_mbps_num "$rate")" precise) || return 1; fi
        GS_CHILD_ROLLBACK="$dev $idx $cid $old $ceil $oldb $cburst $oldp $oldq $rate $burst $prio $quantum
$GS_CHILD_ROLLBACK"
        gs_change_child "$dev" "$idx" "$cid" "$rate" "$ceil" "$burst" "$cburst" "$prio" "$quantum" || return 1
        classes=$(tc_dump_dev class "$dev") && tc_ifindex "$dev" "$idx" || return 1
        line=$(tc_class_line_from_dump "$classes" "$cid") || return 1
        case "$cid:$check_prio" in 9999:*|8010:*|9990:*|*:[0-7]) check_prio=$prio ;; esac
        tc_rate_matches "$line" "$ceil" "$rate" "$check_prio" "$burst" "$cburst" "$quantum" || return 1
    done <<EOF
$plan
EOF
    if command -v tc_sync_app_budget >/dev/null 2>&1; then
        tc_sync_app_budget "$dev" "$idx" "$classes" "$limited" || return 1
    fi
    classes=$(tc_dump_dev class "$dev") || return 1
    if [ "$limited" = 1 ]; then
        gs_verify_budget "$dev" "$idx" "$classes" || { log_error "global shaper: unverified child budget on $dev"; return 1; }
    fi
    tc_ifindex "$dev" "$idx" && tc_lock_verify && tc_root_marker "$dev" >/dev/null &&
        gs_read "$dev" "$target" "$target" "$root_burst" "$root_cburst" "$classes" || return 1
    if [ "$uplink" = 1 ]; then GS_UP_TREE=$classes; else GS_DOWN_TREE=$classes; fi
}

# 另一方向及导流提交期间，前一方向也可能被重建。只比较同一接口的
# HTB 参数，忽略叶队列随流量变化的 fq_codel 流编号和行顺序。
gs_confirm_tree() {
    local dev=$1 idx=$2 expected=$3 classes
    tc_ifindex "$dev" "$idx" && tc_lock_verify &&
        classes=$(tc_dump_dev class "$dev") && gs_child_owned "$dev" "$idx" 9999 "$classes" || return 1
    printf '%s\n' "$expected" --live-- "$classes" | awk '
        $1=="--live--"{live=1;next}
        $1=="class" && $2=="htb" && $3~/^1:/{
            if(!live){
                if($3 in want)bad=1
                want[$3]=$0
            }else{
                if(!($3 in want) || want[$3]!=$0)bad=1
                delete want[$3]
                if($3=="1:1")root=1
            }
        }
        END{for(c in want)bad=1;exit (bad || !root)}' && tc_ifindex "$dev" "$idx"
}

gs_restore_children() {
    local dev idx cid rate ceil burst cburst prio quantum changed newb newp newq classes line pre rc=0
    while read -r dev idx cid rate ceil burst cburst prio quantum changed newb newp newq; do
        [ -n "$dev" ] || continue
        classes=$(tc_dump_dev class "$dev") && gs_child_owned "$dev" "$idx" "$cid" "$classes" &&
            line=$(tc_class_line_from_dump "$classes" "$cid") || { rc=1; continue; }
        case "$line" in *' prio '*) ;; *) prio=""; newp="" ;; esac
        tc_rate_matches "$line" "$ceil" "$rate" "$prio" "$burst" "$cburst" "$quantum" && continue
        tc_rate_matches "$line" "$ceil" "$changed" "$newp" "$newb" "$cburst" "$newq" &&
            gs_change_child "$dev" "$idx" "$cid" "$rate" "$ceil" "$burst" "$cburst" "${prio:-3}" "$quantum" &&
            tc_ifindex "$dev" "$idx" && line=$(tc_class_line "$dev" "$cid") &&
            tc_rate_matches "$line" "$ceil" "$rate" "$prio" "$burst" "$cburst" "$quantum" || rc=1
    done <<EOF
$GS_CHILD_ROLLBACK
EOF
    if [ -n "$GS_APP_ROLLBACK" ]; then tc_restore_app_budget "$GS_APP_ROLLBACK" || rc=1; fi
    while read -r dev idx pre; do
        [ -n "$dev" ] || continue
        classes=$(tc_dump_dev class "$dev") && gs_child_owned "$dev" "$idx" 9999 "$classes" &&
            line=$(tc_class_line_from_dump "$classes" 9999) || { rc=1; continue; }
        if [ -n "$line" ]; then
            tc_rate_matches "$line" "$DEFAULT_RATE" 512bit 3 1600b 200k 60000 &&
                tc_ifindex "$dev" "$idx" && tc_lock_verify &&
                tc class del dev "$dev" parent 1:1 classid 1:9999 &&
                line=$(tc_class_line "$dev" 9999) && [ -z "$line" ] || { rc=1; continue; }
        fi
        [ "$pre" = 1 ] || { tc_ifindex "$dev" "$idx" && tc_class_owner "$dev" 9999 del "$idx"; } || rc=1
    done <<EOF
$GS_NEW_DEFAULTS
EOF
    return "$rc"
}

gs_restore() {
    local r c b cb
    read -r r c b cb <<EOF
$3
EOF
    gs_write "$1" "$2" "$r" "$c" restore "$b" "$cb" "$4"
}
# 只有缺文件或合法的其他代次才能排除本口，损坏的凭据也要留待核实。
gs_active_index() {
    local file="$HNC_DIR/run/tc_shaper_active_$1" old
    if [ ! -e "$file" ] && [ ! -L "$file" ]; then echo -; return 0; fi
    old=$(tc_marker_value "$file") || return 1
    case "$old" in ''|0*|*[!0-9]*) return 1 ;; esac
    [ "${#old}" -le 10 ] && [ "$old" -le 2147483647 ] || return 1
    printf '%s\n' "$old"
}

# 归属标记用于授权；活动标记仅表示曾参与，缺少授权时必须停止撤销。
# 已消失或换代的网卡不再参与，未参与的外部 HTB 不读写其类。
gs_reset_needed() {
    local dev=$1 idx old
    if ! idx=$(tc_ifindex "$dev"); then
        [ ! -d "${HNC_SYS_NET:-/sys/class/net}/$dev" ] || return 2
        return 1
    fi
    if ! tc_root_marker "$dev" >/dev/null; then
        old=$(gs_active_index "$dev") && [ "$old" != "$idx" ] || return 2
        return 1
    fi
    tc_htb_owned "$dev" || return 2
}

# 先记录所有根及活动代次。整组读回通过后才确认限速方向。
gs_plan_root() {
    local dev=$1 idx=$2 prev prior
    tc_ifindex "$dev" "$idx" && prev=$(gs_read "$dev") && prior=$(gs_active_index "$dev") || return 1
    GS_PLAN="$GS_PLAN$dev $idx $3 $4 $prior $prev
"
}

gs_record_root() {
    local file="$HNC_DIR/run/tc_shaper_active_$1" value=$2
    [ "$value" != "$3" ] || return 0
    if [ "$value" = - ]; then rm -f "$file"; else tc_save_marker "$file" "$value"; fi
}

# 只允许默认根进入初始化。外部 HTB 即使句柄和 HNC 相同也不接管。
gs_prepare_root() {
    local dev=$1 idx=$2 dump
    tc_ifindex "$dev" "$idx" && tc_lock_verify || return 1
    tc_htb_owned "$dev" && return 0
    [ "$3" != tune ] && dump=$(tc_dump_dev qdisc "$dev") && tc_builtin_root "$dump" || return 1
    if [ "$dev" = "$IFB_IFACE" ]; then
        ensure_ifb_root_v1 || return 1
    else
        tc_ifindex "$dev" "$idx" && ensure_egress_htb_ready "$dev" set_global_shaper || return 1
    fi
    tc_ifindex "$dev" "$idx" && tc_htb_owned "$dev"
}

set_global_shaper() {
    local iface=$1 want=$2 down_rate=${3:-0} up_rate=${4:-0} kind=${5:-setup}
    local up=0 down=0 partial=0 down_only=0 rc=0 rollback=0 covered_down=0
    local GS_CHILD_ROLLBACK="" GS_NEW_DEFAULTS="" GS_APP_ROLLBACK="" GS_IN_PROGRESS=1
    local GS_DOWN_TREE="" GS_UP_TREE="" GS_PLAN="" ap_idx targets count budget n=0
    local dev idx rate active prior desired prev ui expected trees="" undo="" verified="" path=0
    tc_valid_iface "$iface" && [ "$iface" != "$IFB_IFACE" ] || return 1
    case "$want" in
        on)
            [ "$TC_QOS_READY" = 1 ] && gs_valid_rate "$down_rate" && gs_valid_rate "$up_rate" || return 1
            _rate_is_nonzero "$down_rate" && down=1
            _rate_is_nonzero "$up_rate" && up=1
            [ "$down" = 1 ] || [ "$up" = 1 ] || return 1
            if ! tc_limit_supported_runtime; then
                log_tc_unsupported_once "set_global_shaper" "tc_htb"
                echo "GLOBAL_SHAPER=unsupported"
                return 66
            fi ;;
        off) ;;
        *) return 1 ;;
    esac
    ap_idx=$(tc_ifindex "$iface") && targets=$(tc_wifi_targets "$iface" "$ap_idx") || return 1
    count=$(printf '%s\n' "$targets" | awk 'END{print NR}') || return 1
    if [ "$down" = 1 ] && [ "$count" -gt 1 ]; then
        budget=$(awk -v r="$down_rate" 'BEGIN{printf "%.0f",(r+0)*(r~/mbit$/ ? 1000 : 1)}') || return 1
        [ "$budget" -ge "$count" ] || return 1
    fi
    if [ "$up" = 1 ]; then
        # 所有入口共享一棵 IFB 树，只有开启上行时才允许尝试补齐。
        if ui=$(tc_ifindex "$IFB_IFACE"); then
            gs_prepare_root "$IFB_IFACE" "$ui" "$kind" || ui=''
        elif [ "$kind" != tune ] && ensure_ifb_root_v1 && tc_htb_owned "$IFB_IFACE"; then
            ui=$(tc_ifindex "$IFB_IFACE") || return 1
        fi
    fi
    while read -r dev idx; do
        tc_ifindex "$dev" "$idx" && tc_lock_verify || return 1
        if [ "$down" = 1 ]; then
            if gs_prepare_root "$dev" "$idx" "$kind"; then
                rate=$down_rate
                if [ "$count" -gt 1 ]; then
                    rate=$((budget/count + (n < budget%count)))kbit
                fi
                gs_plan_root "$dev" "$idx" "$rate" 1 || return 1
                covered_down=1
            elif [ "$count" -gt 1 ] && ! tc_root_marker "$dev" >/dev/null &&
                    prior=$(gs_active_index "$dev") && [ "$prior" != "$idx" ]; then
                echo "GLOBAL_SHAPER_MISSING=down $dev $idx"
                partial=1
            else
                return 1
            fi
        elif gs_reset_needed "$dev"; then
            gs_plan_root "$dev" "$idx" "$DEFAULT_RATE" 0 || return 1
        else
            [ "$?" = 1 ] || return 1
        fi
        n=$((n+1))
        if [ "$up" = 1 ]; then
            if [ -n "$ui" ] && [ "$kind" != tune ] && ! tc_ifb_path_ready "$dev" &&
                    uplink_supported_runtime && tc_ifindex "$dev" "$idx" && tc_ifindex "$IFB_IFACE" "$ui"; then
                ensure_ingress_mirred_v1 "$dev" || log "global shaper: ingress unavailable on $dev"
            fi
            if [ -n "$ui" ] && tc_ifb_path_ready "$dev"; then
                verified="$verified$dev $idx
"
                path=1
            else
                echo "GLOBAL_SHAPER_MISSING=up $dev $idx"
                partial=1
            fi
        fi
    done <<EOF
$targets
EOF
    # 主口仅决定排序。主口缺失也可保护其他路径，但不能整组都没有实际覆盖。
    if [ "$down" = 1 ] && [ "$covered_down" = 0 ] && [ "$path" = 0 ]; then return 1; fi
    if [ "$up" = 1 ]; then
        if [ "$path" = 1 ]; then
            gs_plan_root "$IFB_IFACE" "$ui" "$up_rate" 1 || return 1
        elif [ "$down" = 0 ]; then echo "GLOBAL_SHAPER=unsupported"; return 66
        else down_only=1; fi
    elif gs_reset_needed "$IFB_IFACE"; then
        ui=$(tc_ifindex "$IFB_IFACE") && gs_plan_root "$IFB_IFACE" "$ui" "$DEFAULT_RATE" 0 || return 1
    else
        [ "$?" = 1 ] || return 1
    fi

    while read -r dev idx rate active prior prev; do
        [ -n "$dev" ] || continue
        undo="$dev $idx $rate $active $prior $prev
$undo"
        gs_write "$dev" "$idx" "$rate" "$rate" "$active" || { rc=1; break; }
        if [ "$dev" = "$IFB_IFACE" ]; then expected=$GS_UP_TREE; else expected=$GS_DOWN_TREE; fi
        trees="$trees$(printf '%s\n' "$expected" | awk -v d="$dev" '{print d "|" $0}')
"
    done <<EOF
$GS_PLAN
EOF
    while read -r dev idx; do
        [ "$rc" = 0 ] && [ -n "$dev" ] || break
        tc_ifindex "$dev" "$idx" && tc_ifb_path_ready "$dev" || rc=1
    done <<EOF
$verified
EOF
    while read -r dev idx rate active prior prev; do
        [ "$rc" = 0 ] && [ -n "$dev" ] || break
        expected=$(printf '%s\n' "$trees" | awk -v d="$dev|" 'index($0,d)==1{print substr($0,length(d)+1)}')
        gs_confirm_tree "$dev" "$idx" "$expected" || { rc=1; break; }
        if [ "$active" = 1 ] && [ "$kind" = setup ]; then
            global_shaper_default_leaf "$dev" "$idx" || log "global shaper: no AQM leaf on $dev default class"
        fi
        desired=-
        [ "$active" = 0 ] || desired=$idx
        tc_ifindex "$dev" "$idx" && tc_lock_verify && gs_record_root "$dev" "$desired" "$prior" || rc=1
    done <<EOF
$GS_PLAN
EOF
    if [ "$rc" = 0 ]; then
        [ "$targets" = "$(tc_wifi_targets "$iface" "$ap_idx")" ] && tc_lock_verify || rc=1
    fi
    if [ "$rc" != 0 ]; then
        while read -r dev idx rate active prior prev; do
            [ -n "$dev" ] || continue
            gs_restore "$dev" "$idx" "$prev" "$rate" &&
                desired=$(gs_active_index "$dev") && gs_record_root "$dev" "$prior" "$desired" || rollback=1
        done <<EOF
$undo
EOF
        gs_restore_children || rollback=1
        if [ "$rollback" != 0 ]; then echo "GLOBAL_SHAPER=rollback_failed"; else echo "GLOBAL_SHAPER=failed_restored"; fi
        return 1
    fi
    if [ "$want" = off ]; then echo "GLOBAL_SHAPER=off"; return 0; fi
    [ "$partial" = 0 ] || [ "$count" = 1 ] || echo "GLOBAL_SHAPER=partial"
    [ "$down_only" = 0 ] || echo "GLOBAL_SHAPER=down_only"
    [ "$partial" = 0 ] || return 8
    echo "GLOBAL_SHAPER=on down=${3:-0} up=${4:-0}"
}

set_global_shaper_tune() {
    set_global_shaper "$1" on "${2:-0}" "${3:-0}" tune
}

# rc36 (GS-1): 应用持久化的全局带宽整形(opt-in)。供 init_tc 末尾 + restore_rules 共用。
# 关键:ROM 把根 qdisc 换成 mq/noqueue 触发 ensure_egress_htb_ready→init_tc 重建时,
# 1:1 被重建为 DEFAULT_RATE;init_tc 末尾调本函数把 ceil 重新压回 WAN 带宽,避免全局
# 整形"UI 显示开着、实际全速"的静默失效。直接调 set_global_shaper 函数(不经 CLI 锁),
# 因为 init_tc/restore_rules 自身已在 tc_action_lock 下。set_global_shaper 内部的
# ensure_egress_htb_ready 在树已就绪时直接返回,不会递归回 init_tc。
# ─── T1 tier: clsact BPF at pref 1 (before AOSP offload pref 2/3) ─────
# 回移自 5.9.91 分叉并重写: 不再走 /system/bin tc(ColorOS 魔改 tc 会拒
# ingress 关键字), 改走 hnc_clsact_ctl(netlink 直通 + 裸 bpf(2) 迷你加载器,
# 负责 ELF 加载/map pin/filter 挂载)。
# v5.18: 是否安装统一由 hnc_offload_guard.sh clsact_wanted 决定(rules.json 顶层
# clsact_bpf_mode: on=总装; auto=仅当 offload 兜底已启用; off=不装), 且 pref 1
# 已被 HNC 上行 mirred 占用时不装(同 prio 不同 kind 内核 EINVAL, 打标也无意义,
# 见 hnc_offload_guard.sh 文件头)。一切缺失(obj/ctl/脚本)静默降级。
_hnc_clsact_enabled() {
    [ -f "${HNC_DIR:-/data/local/hnc}/bin/hnc_clsact.o" ] || return 1
    [ -x "${HNC_DIR:-/data/local/hnc}/bin/hnc_clsact_ctl" ] || return 1
    [ -f "${HNC_DIR:-/data/local/hnc}/bin/hnc_offload_guard.sh" ] || return 1
    sh "${HNC_DIR:-/data/local/hnc}/bin/hnc_offload_guard.sh" clsact_wanted "$1" 2>/dev/null
}

_hnc_install_clsact_bpf() {
    local iface="$1" rc=0
    _hnc_clsact_enabled "$iface" || return 0
    # guard 在自身锁内检查代次、安装、同步和读回。避免单独调用 ctl
    # 绕过 guard 的资源登记。本优化失败不改变已经核验的 IFB 结果。
    sh "$HNC_DIR/bin/hnc_offload_guard.sh" clsact_repair "$iface" >> "$LOG" 2>&1 || rc=$?
    case "$rc" in
        0) log "clsact BPF verified on $iface" ;;
        8) log "WARN: clsact BPF ingress only on $iface" ;;
        *) log "WARN: clsact BPF repair on $iface failed (rc=$rc)" ;;
    esac
    return 0
}

_hnc_mark_restore_done() {
    local idx now donefile="$HNC_DIR/run/tc_restore_done"
    idx=$(tc_ifindex "$1") && [ "$idx" = "$2" ] || return 1
    now=$(date +%s) || return 1
    tc_save_marker "$donefile" "iface=$1 ifindex=$idx attempt=0 epoch=$now"
}

# 构树和恢复都先校验完整配置。恢复重用设备计划来自的快照，不在写入后重读。
gs_snapshot() {
    local header extra
    read -r header GS_ENABLED GS_DOWN GS_UP extra <<EOF
$1
EOF
    [ "$header" = shaper ] && [ -z "$extra" ] && gs_valid_rate "$GS_DOWN" && gs_valid_rate "$GS_UP" || return 1
    case "$GS_ENABLED" in
        false) return 0 ;;
        true) _rate_is_nonzero "$GS_DOWN" || _rate_is_nonzero "$GS_UP" ;;
        *) return 1 ;;
    esac
}

apply_global_shaper_if_enabled() {
    [ "$GS_ENABLED" = true ] || return 0
    local result rc=0
    result=$(set_global_shaper "$1" on "$GS_DOWN" "$GS_UP" replay) || rc=$?
    if [ "$rc" = 0 ]; then
        log "global shaper (re)applied: down=$GS_DOWN up=$GS_UP iface=$1"
    else
        printf '%s\n' "$result"
        if [ "$rc" = 8 ]; then GS_PARTIAL=$result; fi
        log_error "global shaper (re)apply incomplete: iface=$1 rc=$rc $result"
        return "$rc"
    fi
}

# ═══════════════════════════════════════════════════════════════
# 禁用硬件加速 / offload
# 必须在 tc qdisc 建立之前调用，否则大包绕过整形层
# ═══════════════════════════════════════════════════════════════
disable_offload() {
    local iface=$1
    log "Disabling offload on $iface..."

    # 不强制打开 bridge-nf-call-iptables，桥内互传不应计入外网配额。
    modprobe nf_conntrack 2>/dev/null || true
    HNC_DIR="$HNC_DIR" IP_BIN="$IP_BIN" sh "${0%/*}/hnc_tc_tuning.sh" apply "$iface" ||
        log "WARN: skipped unverifiable TC tuning on $iface"
}

# 接口代次、根队列和 IFB 的创建/回读/回收共用相同的归属判断。
if [ -f "${0%/*}/tc_ownership.sh" ]; then
    . "${0%/*}/tc_ownership.sh"
elif [ -f "$HNC_DIR/bin/tc_ownership.sh" ]; then
    . "$HNC_DIR/bin/tc_ownership.sh"
else
    log_error "missing tc_ownership.sh"
    exit 1
fi

tc_bind_iproute "$HNC_DIR" || exit 1

# 仅当发现应用子树时清理路径才要求本库存在。
if [ -f "${0%/*}/app_tree_ownership.sh" ]; then
    . "${0%/*}/app_tree_ownership.sh"
elif [ -f "$HNC_DIR/bin/app_tree_ownership.sh" ]; then
    . "$HNC_DIR/bin/app_tree_ownership.sh"
fi

egress_htb_tree_ready() {
    local iface=$1
    tc_valid_iface "$iface" || return 1
    ip link show "$iface" >/dev/null 2>&1 || return 1
    egress_htb_shape_ready "$iface"
}

egress_htb_shape_ready() {
    local iface=$1 dump
    dump=$(tc_dump_dev qdisc "$iface") || return 1
    printf '%s\n' "$dump" | grep -Eq '^qdisc htb 1: (root|parent 0?:1)( |$)' || return 1
    if [ "$#" = 2 ]; then
        [ -n "$(tc_class_line_from_dump "$2" 1)" ]
    else
        class_exists "$iface" 1
    fi
}

egress_root_summary() {
    local iface=$1
    tc qdisc show dev "$iface" 2>/dev/null | grep ' root' | head -1
}

ensure_egress_htb_ready() {
    local iface=$1 where=${2:-tc}
    [ -n "$iface" ] || { log_error "$where: empty iface, cannot ensure HTB"; return 1; }
    if ! ip link show "$iface" >/dev/null 2>&1; then
        log_error "$where: iface $iface missing, cannot ensure HTB"
        return 1
    fi
    if ! tc_limit_supported_runtime; then
        log_tc_unsupported_once "$where" "tc_htb"
        return 66
    fi
    # 上方已直接读取此接口，期间只核对能力；重建后必须重新查接口和树。
    tc_valid_iface "$iface" || return 1
    # SQM 入口已经在同锁、同代且无中间写入的窗口内读取了下行类表。
    if [ "$#" = 3 ]; then
        egress_htb_shape_ready "$iface" "$3" && return 0
    elif egress_htb_shape_ready "$iface"; then
        return 0
    fi

    local before
    before=$(egress_root_summary "$iface")
    log "$where: HNC HTB tree missing on $iface (root=${before:-none}); re-init before applying"
    init_tc "$iface" || {
        log_error "$where: init_tc failed while rebuilding HTB on $iface"
        return 1
    }
    if egress_htb_tree_ready "$iface"; then
        [ "$where" != ensure_device_class ] || TC_ROOT_REBUILT=1
        log "$where: HNC HTB tree rebuilt on $iface"
        return 0
    fi
    local after
    after=$(egress_root_summary "$iface")
    log_error "$where: HNC HTB tree still missing after init_tc on $iface (root=${after:-none})"
    return 1
}

# ═══════════════════════════════════════════════════════════════
# 初始化 TC 基础结构
# ═══════════════════════════════════════════════════════════════
init_tc() {
    local iface=${1:-$(sh "$HNC_DIR/bin/device_detect.sh" iface)}
    local GS_ENABLED=false GS_DOWN=0 GS_UP=0 snapshot targets idx
    if ! tc_valid_iface "$iface" || ! ip link show "$iface" >/dev/null 2>&1 ||
        ! idx=$(tc_ifindex "$iface") || ! targets=$(tc_wifi_targets "$iface" "$idx"); then
        log_error "init_tc: invalid or missing Wi-Fi hotspot iface"
        return 1
    fi
    if ! tc_limit_supported_runtime; then
        log_tc_unsupported_once init_tc tc_htb
        echo "TC_INIT_MODE=unsupported"
        return 0
    fi
    if [ "${GS_IN_PROGRESS:-0}" != 1 ]; then
        snapshot=$(sh "$HNC_DIR/bin/tc_restore_plan.sh" "$iface" --shaper) && gs_snapshot "$snapshot" || return 1
    fi
    tc_ifindex "$iface" "$idx" && tc_adopt_legacy_mirred "$iface" && tc_register_dev "$iface" &&
        tc_ifindex "$iface" "$idx" && tc_ensure_root "$iface" || {
        log_error "init_tc: HTB root or base classes unavailable on $iface"
        return 1
    }
    disable_offload "$iface"
    # 接口变化后的重试归 watchdog 调度，不在锁外留可能改写下一代接口的后台进程。
    if uplink_supported_runtime && ensure_ingress_mirred_v1 "$iface" initialized; then
        echo "TC_INIT_MODE=full"
    else
        log "init_tc: no verified IFB route on $iface; using downlink and police fallback"
        echo "TC_INIT_MODE=egress_only"
    fi
    _hnc_install_clsact_bpf "$iface"
    # 全局整形与建树分开报告。上行暂不可用保留下行，不强制重建全部设备。
    local _gs_init_rc=0
    apply_global_shaper_if_enabled "$iface" || _gs_init_rc=$?
    case "$_gs_init_rc" in
        0) ;;
        8) ;;
        *) echo "GLOBAL_SHAPER=failed"; return "$_gs_init_rc" ;;
    esac
    log "=== TC init OK ==="
}

_maybe_sync_target_v6() {
    [ "${HNC_SKIP_INNER_V6_SYNC:-0}" = "1" ] && return 0
    # 常规调用已携带 MAC。只同步本次目标，避免一台设备故障劫持
    # 其他设备的队列设置。批量恢复仍在末尾集中核验。
    [ -n "${HNC_CLIENT_MAC:-}" ] || return 0
    sh "$HNC_DIR/bin/v6_sync.sh" sync_target "$HNC_CLIENT_MAC" "$@" >> "$LOG" 2>&1
}

# 撤销弱网或 SQM 后可能仍有限速。IPv4 换址和 IPv6 换主在同一次操作内确认。
# 只有快照两侧均有设备类时才要求双向，避免给没有 IFB 的设备新增依赖。
tc_refresh_remaining_v6() {
    local mode=""
    [ "$4:$5" != absent:absent ] && tc_queue_address_needed "$3" || return 0
    if [ "$4" != absent ] && [ "$5" != absent ]; then mode=queue; fi
    _maybe_sync_target_v6 "$1" "$2" "$mode"
}

# 清限速时弱网和 SQM 仍使用原设备类。只刷新已有类，不为缺失的
# 方向建树，不改变叶子。下行允许继续靠 fw，IFB 上行必须核实源地址。
tc_refresh_shared_addresses() {
    local iface=$1 mid=$2 cid=$3 ip=$4 down=$5 up idx=$7 mode=queue
    [ -n "$ip" ] && [ -n "${HNC_CLIENT_MAC:-}" ] || return 0
    tc_queue_address_needed "$ip" || return 1
    if [ -n "$down" ]; then
        tc_queue_address_sync "$iface" "$mid" "$cid" "$ip" "$down" "$6" || return 1
    else
        mode=""
    fi
    tc_queue_current "$iface" "$6" "$idx" || return 1
    [ "$idx" != - ] || return 0
    up=$(tc_class_line "$IFB_IFACE" "$cid") || return 1
    [ -n "$up" ] || return 0
    tc_ifindex "$IFB_IFACE" "$idx" && tc_device_class_owned "$IFB_IFACE" "$cid" || return 1
    if ! uplink_supported_runtime || ! tc_ifb_path_ready "$iface"; then
        tc_queue_address_sync "$IFB_IFACE" "$mid" "$cid" "$ip" "$up" "$idx"
        return $?
    fi
    if [ "$ip" = - ]; then
        tc_filter_u32_clear "$IFB_IFACE" "$((FILTER_PRIO_BASE+mid))" "$cid" src "$idx" || return 1
        mode=up
    else
        tc_filter_u32_set "$IFB_IFACE" "$((FILTER_PRIO_BASE+mid))" "$ip" "$cid" src "$idx" || return 1
    fi
    _maybe_sync_target_v6 "$iface" "$mid" "$mode" && tc_ifindex "$IFB_IFACE" "$idx"
}

tc_apply_device_rate() {
    local dev=$1 cid=$2 mbps=$3 ip=$4 idx=$6 direction=down args eff rate burst quantum scale fb
    [ "$dev" != "$IFB_IFACE" ] || direction=up
    if ! gt0 "$mbps"; then tc_reset_rate "$dev" "$cid" "$idx"; return $?; fi
    tc_ifindex "$dev" "$idx" && tc_lock_verify || return 14
    if [ "$direction" = down ]; then ensure_egress_htb_ready "$dev" set_limit || return 1; fi
    local TC_DEVICE_CLASSES=""
    tc_ifindex "$dev" "$idx" && tc_lock_verify || return 14
    ensure_device_class "$dev" "$cid" "$ip" rate "${5:-}" "$idx" || return $?
    args=$(class_args_for "$mbps" "$direction" "$dev") || return 1
    read -r eff rate burst quantum scale fb <<EOF
$args
EOF
    [ "$quantum" != - ] || quantum=""
    # 进入写入阶段后，失败可能意味着速率已改变但现场无法核实。
    # 交给事务恢复，不能再按能力不足清空 IFB 或提交仅下载。
    set_rate_only "$dev" "$cid" "$rate" "$burst" "$quantum" "$idx" "$TC_DEVICE_CLASSES" || return 14
    tune_leaf_netem_limit "$dev" "$cid" "$eff" "$idx" || return 14
    if [ "$direction" = up ]; then
        tc_ifb_path_ready "$5" && tc_ifindex "$dev" "$idx" || return 14
    fi
    log "rate verified $dev 1:$cid $rate (requested=$mbps effective=$eff scale=$scale fallback=$fb)"
}

set_limit() {
    local iface=$1 mark_id=$2 down=${3:-0} up=${4:-0} ip=${5:-}
    local cid mode=full rc=0 line police_rc=1 ap_idx up_idx up_rc=1 TC_POLICE_VERIFIED_KEYS="" TC_POLICE_INDEX="" police_keys=""
    _validate_mark_id "$mark_id" && tc_valid_iface "$iface" && [ "$iface" != "$IFB_IFACE" ] || return 1
    case "$down$up" in *[!0-9.]*) return 1 ;; esac
    awk -v d="$down" -v u="$up" 'function valid(v){return v~/^[0-9]+([.][0-9]+)?$/ && v<=10485.76 && (v==0||v>=0.001)}
        BEGIN{exit !(valid(d)&&valid(u))}' || return 1
    tc_valid_client_ip "$ip" || return 1
    cid=$(_class_id_for_mark "$mark_id")
    if [ "$TC_QOS_READY" != 1 ] && { gt0 "$down" || gt0 "$up"; }; then return 14; fi
    if ! tc_limit_supported_runtime && { gt0 "$down" || gt0 "$up"; }; then
        log_tc_unsupported_once set_limit tc_htb
        echo "LIMIT_APPLY_MODE=unsupported"
        return 66
    fi

    # 上下行会共用 mark。先确认下行类可写，不能修改完 IFB 才发现同槽外部叶子。
    ap_idx=$(tc_queue_port "$iface" "${HNC_QUEUE_IFINDEX:-}") &&
        up_idx=$(tc_queue_port "$IFB_IFACE" "${HNC_QUEUE_IFB_INDEX:-}") || return 14
    if gt0 "$down" || gt0 "$up"; then [ "$ap_idx" != - ] || return 14; fi
    line=$(tc_class_line "$iface" "$cid") || return 14
    [ -z "$line" ] || tc_device_class_owned "$iface" "$cid" || return 14
    tc_queue_current "$iface" "$ap_idx" "$up_idx" || return 14
    if [ "${6:-}" = 1 ] && ! gt0 "$down" && ! gt0 "$up"; then
        tc_refresh_shared_addresses "$iface" "$mark_id" "$cid" "$ip" "$line" "$ap_idx" "$up_idx" || return 14
        tc_queue_current "$iface" "$ap_idx" "$up_idx" || return 14
    fi

    # 上传先行。仅限上传的请求若动态探测失败，不得先把原下行复位。
    # 下发/移除时均需检查另一条链路，避免旧 IFB 与 police 双重限速。
    if gt0 "$up"; then
        if uplink_supported_runtime; then
            up_rc=0
            if ! tc_ifb_path_ready "$iface"; then
                tc_queue_current "$iface" "$ap_idx" "$up_idx" || return 14
                ensure_ingress_mirred_v1 "$iface" || up_rc=$?
                # 初始化可首次带起 IFB。只有此前没有端口且这个类仍空闲时才接纳。
                if [ "$up_idx" = - ] && tc_ifindex "$IFB_IFACE" >/dev/null; then
                    up_idx=$(tc_queue_ifb_index "$cid" -) || return 14
                fi
            fi
            tc_queue_current "$iface" "$ap_idx" "$up_idx" || return 14
            if [ "$up_rc" = 0 ]; then
                tc_apply_device_rate "$IFB_IFACE" "$cid" "$up" "$ip" "$iface" "$up_idx" || up_rc=$?
            fi
        fi
        tc_queue_current "$iface" "$ap_idx" "$up_idx" || return 14
        if [ "$up_rc" = 0 ]; then
            clear_uplink_police "$iface" "$cid" "" "$ap_idx" || return 14
            if [ "$ip" = - ] && [ "${restore_v6_up:-}" = 0 ]; then restore_v6_up=1; fi
        elif [ "$up_rc" = 14 ]; then
            # 旧地址撤销、换址或写后核验失败，均须交给事务恢复。
            return 14
        else
            if [ "$(cap_uplink_mode_value)" = police ]; then
                police_rc=0
                set_uplink_police "$iface" "$cid" "$ip" "$(mbps_to_rate "$up")" "${HNC_CLIENT_MAC:-}" "$ap_idx" || police_rc=$?
                tc_queue_current "$iface" "$ap_idx" "$up_idx" || return 14
            fi
            # 只有明确不支持或已补偿的安装失败才能降级。证据读取失败、
            # 接口换代或撤销未确认时，不得清掉原上行并回执下行成功。
            case "$police_rc" in
                0)
                    police_keys=$TC_POLICE_VERIFIED_KEYS
                    tc_reset_rate "$IFB_IFACE" "$cid" "$up_idx" || return 14
                    mode=full_police ;;
                1)
                    if ! gt0 "$down"; then echo "LIMIT_APPLY_MODE=unsupported"; return 8; fi
                    clear_uplink_police "$iface" "$cid" "" "$ap_idx" && tc_reset_rate "$IFB_IFACE" "$cid" "$up_idx" || return 14
                    mode=down_only
                    rc=8 ;;
                *) return 14 ;;
            esac
        fi
    else
        if [ "$ap_idx" != - ]; then clear_uplink_police "$iface" "$cid" "" "$ap_idx" || return 14; fi
        tc_reset_rate "$IFB_IFACE" "$cid" "$up_idx" || return 14
    fi
    tc_queue_current "$iface" "$ap_idx" "$up_idx" || return 14
    tc_apply_device_rate "$iface" "$cid" "$down" "$ip" "" "$ap_idx" || return 14
    if [ "$up_idx" = - ] && tc_ifindex "$IFB_IFACE" >/dev/null; then
        up_idx=$(tc_queue_ifb_index "$cid" -) || return 14
    fi
    tc_queue_current "$iface" "$ap_idx" "$up_idx" || return 14
    if gt0 "$down" || gt0 "$up"; then _maybe_sync_target_v6 "$iface" "$mark_id" || return 14; fi
    if [ "${6:-}" = 1 ]; then
        [ "$rc" = 0 ] || up=0
        tc_repair_extra "$iface" "$cid" "$down" "$up" 1 || return 14
        if [ "$TC_EXTRA_APPS" = 1 ] || subclasses_own_class "$iface" "$cid"; then echo LIMIT_PARENT=shared; fi
    fi
    # 下行建根、地址同步或多口修复结束后，上行仍须经过最初核实的路径。
    if [ "$mode" = full ] && gt0 "$up"; then
        local check_up check_guarantee check_classes
        tc_ifb_path_ready "$iface" && check_classes=$(tc_dump_dev class "$IFB_IFACE") &&
            line=$(tc_class_line_from_dump "$check_classes" "$cid") &&
            check_up=$(mbps_to_rate "$up") &&
            check_guarantee=$(tc_child_rate "$IFB_IFACE" "$check_up" "$check_classes") &&
            tc_rate_matches "$line" "$check_up" "$check_guarantee" || return 14
    elif [ "$mode" = full_police ]; then
        tc_police_verify "$iface" "$ap_idx" "$cid" "$HNC_DIR/run/tc_police_$iface.$ap_idx.$cid" \
            "$police_keys" "$(mbps_to_rate "$up")" || return 14
    fi
    tc_queue_current "$iface" "$ap_idx" "$up_idx" || return 14
    echo "LIMIT_APPLY_MODE=$mode"
    echo "LIMIT_PORTS=$iface $ap_idx $up_idx"
    echo "LIMIT_VERIFY=verified"
    return "$rc"
}

# ═══════════════════════════════════════════════════════════════
# 设置延迟（netem）
# 用法: set_delay <iface> <mark_id> <delay_ms> [jitter_ms] [loss%] [ip]
#
# v3.3.2 重构：
#   - 启用延迟：ensure_device_class + set_netem_only（只改 leaf netem）
#   - 关闭延迟：只重置 leaf netem 为无延迟，不动 class rate
#   - 结果：关延迟时若该设备还有限速，限速保持不变
#
# v3.8.5 RTT 语义修复：
#   v3.3.2 以来 delay_ms 被每方向(egress wlan2 + ingress ifb0)各加一次,
#   用户 ping 看到的 RTT 是设置值的 2 倍。v3.3.2 作者意图是"真实弱网模拟"
#   (双向对称延迟),但用户心智模型是"RTT 增量"(ping 看到的数字)。
#
#   v3.8.5 修复:用户输入的 delay_ms 现在是 RTT 视角。内部除以 2 分给两个
#   方向,ping RTT 就会增加 delay_ms(+基础 RTT)。
#   - 奇数处理: egress 向上取整,ingress 向下取整(101 → 51 + 50)
#   - jitter 保持每方向原值(合并后 RTT jitter ≈ √2 × 单方向,精确除法需浮点,
#     不值得)
#   - loss 保持每方向原值(端到端 loss ≈ 2p,同样不做精确除)
#   - 所以 v3.8.5 的语义:delay 是 RTT,jitter/loss 是每方向(在 WebUI 说明)
#
#   实测:设 250ms,ping RTT 从 ~500ms 降到 ~270ms(250 + ~20 base RTT)
# ═══════════════════════════════════════════════════════════════
# 更新结果只写入有界运行记录，供手动设置、脚本恢复和原生恢复共用。
# marker 中的请求值与设备代次一起核对，不能用上次操作代替本次核验。
delay_runtime_state() {
    local iface=$1 mid=$2 idx=$7 marker
    tc_ifindex "$iface" "$idx" || return 1
    marker="$HNC_DIR/run/tc_delay_$mid"
    local extra=''
    if [ "$6" = full ]; then
        # 第七列为必要上传半程的代次。仅 1ms 且无抖动、丢包时上传为零。
        if [ "$3" -ge 2 ] || gt0 "$4" || gt0 "$5"; then
            tc_ifindex "$IFB_IFACE" "$DELAY_UP_IDX" || return 1
            extra=" $IFB_IFACE:$DELAY_UP_IDX"
        else
            extra=' -'
        fi
    fi
    tc_save_marker "$marker" "$iface $idx $3 $4 $5 $6$extra"
}

# 同一个 tc_action.lock 内先保存两侧，后写入并核验。只有确认旧上行
# 不再产生弱网效果时才允许把全部 RTT 放在下行。
delay_apply_leaves() {
    local iface=$1 cid=$2 delay=$3 jitter=$4 loss=$5 ip=$6 down_before=$7 up_before=$8 policy=$9
    local half eg ig ifb_ok=0 down_idx=${10} mid=${11} fresh
    tc_lock_verify || return 14
    if ! gt0 "$delay" && ! gt0 "$jitter" && ! gt0 "$loss"; then
        tc_queue_address_sync "$iface" "$mid" "$cid" "$ip" "$down_before" "$down_idx" &&
            tc_queue_address_sync "$IFB_IFACE" "$mid" "$cid" "$ip" "$up_before" "$DELAY_UP_IDX" &&
            tc_refresh_remaining_v6 "$iface" "$mid" "$ip" "$down_before" "$up_before" || return 14
        if netem_active "$down_before"; then
            set_netem_only "$iface" "$cid" 0 0 0 "$down_idx" || return 1
        fi
        if netem_active "$up_before"; then
            set_netem_only "$IFB_IFACE" "$cid" 0 0 0 "$DELAY_UP_IDX" || return 1
        fi
        DELAY_MODE=none
        tc_queue_peers "$iface" "$cid" none || return 14
        return 0
    fi

    ensure_egress_htb_ready "$iface" set_delay && netem_same_port "$iface" "$down_idx" || return 1
    # 建根可能首次带起 IFB。仅接受本代 HNC 根且目标槽仍为空的情形，
    # 并将新代次留给同一轮的写后核实和补偿。持续无 IFB 时仍可单向生效。
    fresh=$(tc_queue_ifb_index "$cid" "$DELAY_UP_IDX") || return 1
    DELAY_UP_IDX=$fresh
    tc_lock_verify || return 14
    ensure_device_class "$iface" "$cid" "$ip" keep_rate "" "$down_idx" || return $?
    # 升级到双向前需确认 IFB 已 UP、HTB 及来自当前 AP 的重定向都齐备。
    # 上传类别存在且可用时先装上传，再决定下行分配半程或全部 RTT。
    half=$(awk -v d="$delay" 'BEGIN{print int((d+1)/2),int(d/2)}')
    eg=${half% *}
    ig=${half#* }
    if [ "$policy" != strict_egress ] && [ "$DELAY_UP_IDX" != - ] && uplink_supported_runtime && tc_ifb_path_ready "$iface" &&
        tc_lock_verify && ensure_device_class "$IFB_IFACE" "$cid" "$ip" keep_rate "$iface" "$DELAY_UP_IDX" &&
        set_netem_only "$IFB_IFACE" "$cid" "$ig" "$jitter" "$loss" "$DELAY_UP_IDX"; then
        ifb_ok=1
    elif [ "$?" = 14 ]; then
        return 14
    fi
    netem_same_port "$IFB_IFACE" "$DELAY_UP_IDX" || return 1
    if [ "$ifb_ok" = 1 ]; then
        DELAY_MODE=full
    else
        # 失去父进程借出的锁时，上行可能已属于下一笔操作。不能清除后降级。
        tc_lock_verify || return 14
        # 上行安装失败可能遗留旧参数。先读回，残留清不掉则整体回滚。
        local up_now
        tc_queue_address_sync "$IFB_IFACE" "$mid" "$cid" "$ip" "$up_before" "$DELAY_UP_IDX" || return 14
        up_now=$(netem_snapshot "$IFB_IFACE" "$cid") || return 1
        if netem_active "$up_now"; then
            set_netem_only "$IFB_IFACE" "$cid" 0 0 0 "$DELAY_UP_IDX" || return 1
        fi
        eg=$delay
        DELAY_MODE=egress_only
    fi
    set_netem_only "$iface" "$cid" "$eg" "$jitter" "$loss" "$down_idx" || return 1
    tc_queue_peers "$iface" "$cid" "$DELAY_MODE" "$eg" "$jitter" "$loss" || return 14
    if [ "$ifb_ok" = 1 ]; then tc_ifb_path_ready "$iface" || return 1; fi
    return 0
}

set_delay() {
    local iface=$1 mark_id=$2 delay_ms=${3:-0} jitter_ms=${4:-0} loss=${5:-0} ip=${6:-}
    _validate_mark_id "$mark_id" && tc_valid_iface "$iface" && [ "$iface" != "$IFB_IFACE" ] &&
        tc_valid_client_ip "$ip" || return 1
    case "$delay_ms$jitter_ms$loss" in *[!0-9.]*) return 1 ;; esac
    [ "${#delay_ms}" -le 5 ] && [ "${#jitter_ms}" -le 4 ] && [ "${#loss}" -le 32 ] || return 1
    # 兼容脚本恢复的数值与 Go API 使用相同上限，拒绝非法数值和非整毫秒。
    awk -v d="$delay_ms" -v j="$jitter_ms" -v l="$loss" 'BEGIN{
        exit !(d~/^[0-9]+$/ && j~/^[0-9]+$/ && l~/^[0-9]+([.][0-9]+)?$/ &&
               d+0<=10000 && j+0<=5000 && l+0<=100)}' || return 1
    local cid down_before up_before down_idx DELAY_UP_IDX rollback=0
    down_idx=$(tc_ifindex "$iface") || return 14
    DELAY_UP_IDX=$(tc_ifindex "$IFB_IFACE") || DELAY_UP_IDX=-
    cid=$(_class_id_for_mark "$mark_id")
    if gt0 "$delay_ms" || gt0 "$jitter_ms" || gt0 "$loss"; then
        if ! tc_delay_supported_runtime; then
            log_tc_unsupported_once set_delay tc_netem
            echo "DELAY_APPLY_MODE=unsupported"
            return 66
        fi
        if subclasses_own_class "$iface" "$cid" || subclasses_own_class "$IFB_IFACE" "$cid"; then
            echo "DELAY_APPLY_MODE=conflict"
            return 13
        fi
    fi

    # 即使缓存显示 tc_netem=false，也不能在未读取已有队列时声称已清除。
    down_before=$(netem_snapshot "$iface" "$cid") || return 14
    up_before=$(netem_snapshot "$IFB_IFACE" "$cid") || return 14
    netem_same_port "$iface" "$down_idx" && netem_same_port "$IFB_IFACE" "$DELAY_UP_IDX" || return 14
    DELAY_MODE=""
    DELAY_VERIFY=verified
    local rc=0
    delay_apply_leaves "$iface" "$cid" "$delay_ms" "$jitter_ms" "$loss" "$ip" "$down_before" "$up_before" "${7:-}" "$down_idx" "$mark_id" || rc=$?
    # httpd 异常退出时，旧脚本可能仍存活。锁已换主后不可继续写回执、
    # 重放旧快照或创建待恢复标记，即使设备编号和接口代次完全相同。
    tc_lock_verify || return 14
    if [ "$rc" = 0 ] && netem_same_port "$IFB_IFACE" "$DELAY_UP_IDX" &&
        delay_runtime_state "$iface" "$mark_id" "$delay_ms" "$jitter_ms" "$loss" "$DELAY_MODE" "$down_idx"; then
        tc_lock_verify || return 14
        echo "DELAY_APPLY_MODE=$DELAY_MODE"
        echo "DELAY_VERIFY=$DELAY_VERIFY"
        log "set_delay: $DELAY_MODE mark=$mark_id RTT=${delay_ms}ms jitter=${jitter_ms}ms loss=${loss}% ($DELAY_VERIFY)"
        return 0
    fi

    [ "$rc" != 14 ] || rollback=1
    netem_restore_leaf "$iface" "$cid" "$down_before" "$down_idx" || rollback=1
    netem_restore_leaf "$IFB_IFACE" "$cid" "$up_before" "$DELAY_UP_IDX" || rollback=1
    tc_lock_verify || return 14
    netem_same_port "$iface" "$down_idx" && netem_same_port "$IFB_IFACE" "$DELAY_UP_IDX" || rollback=1
    if [ "$rollback" != 0 ]; then
        delay_runtime_state "$iface" "$mark_id" "$delay_ms" "$jitter_ms" "$loss" pending "$down_idx" || true
        tc_lock_verify || return 14
        tc_save_marker "$HNC_DIR/run/tc_restore_pending" ""
        log_error "set_delay: rollback unverified $iface 1:$cid"
        return 14
    fi
    echo "DELAY_ROLLBACK=ok"
    return 1
}

# ─── 移除设备所有规则 ────────────────────────────────────────
# 只有回读确认本设备类和过滤器已消失，才释放设备归属和二级队列记录。
tc_forget_device_state() {
    local iface=$1 cid=$2 file temp
    tc_app_states_safe "$HNC_DIR" || return 1
    for file in "$APP_QOS_STATE" "$HNC_DIR/run/app_qos.pending" "$APP_LIMITS_DEVS" "$HNC_DIR/run/app_limits.tree"; do
        [ -f "$file" ] || continue
        temp=$(tc_marker_temp "$file") || return 1
        awk -v dev="$iface" -v c="$cid" '
            $1==dev && $2==c {next}
            $1=="DEV" && $2==dev && $3==c {next}
            ($1=="APP"||$1=="DEF") && $2==dev && $3=="1:" c {next}
            {print}' "$file" > "$temp" || return 1
        if cmp -s "$temp" "$file" 2>/dev/null; then
            rm -f "$temp"
            continue
        fi
        # 清设备时仅释放该设备的持有记录。让观察器随后同步应用链，
        # 避免此处在 tc_action.lock 内调用锁顺序相反的子脚本。
        tc_save_marker "$HNC_DIR/run/app_limit.dirty" "" || return 1
        rm -f "$HNC_DIR/run/app_limits.full_state.sig" "$HNC_DIR/run/app_qos.sig" || return 1
        if [ -s "$temp" ]; then
            mv -f "$temp" "$file" || return 1
        else
            rm -f "$temp" "$file" || return 1
        fi
    done
}

tc_repair_guard() {
    local generation port
    tc_pid_live "${_HNC_TC_OWNER%% *}" || return 1
    generation=$(tc_limit_generation "$TC_REPAIR_PATH" "$TC_REPAIR_GATE") &&
        [ -n "$generation" ] && [ "$generation" = "$TC_REPAIR_GENERATION" ] || return 1
    tc_ifindex "$TC_REPAIR_IFACE" "$TC_REPAIR_IDX" && netem_same_port "$IFB_IFACE" "$TC_REPAIR_IFB" || return 1
    for port in $TC_REPAIR_PORTS; do
        tc_ifindex "${port%/*}" "${port##*/}" || return 1
    done
}

# 限速与撤销允许端口从一开始就不存在。预检后新出现的同名设备不在本次授权内。
tc_queue_port() {
    local idx
    if idx=$(tc_ifindex "$1"); then
        [ -z "${2:-}" ] || [ "$idx" = "$2" ] || return 1
    else
        [ -z "${2:-}" ] && tc_missing_dev "$1" || return 1
        idx=-
    fi
    printf '%s\n' "$idx"
}

tc_queue_port_current() {
    if [ "$2" = - ]; then
        [ ! -e "${HNC_SYS_NET:-/sys/class/net}/$1" ] || { ! tc_ifindex "$1" >/dev/null && tc_missing_dev "$1"; }
    else
        tc_ifindex "$1" "$2"
    fi
}

tc_queue_current() {
    tc_lock_verify && tc_queue_port_current "$1" "$2" && tc_queue_port_current "$IFB_IFACE" "$3"
}

remove_device() {
    local iface=$1 mark_id=$2 cid dev idx line classes leaves repair=${3:-} ap_idx up_idx
    _validate_mark_id "$mark_id" && tc_valid_iface "$iface" && [ "$iface" != "$IFB_IFACE" ] || return 1
    cid=$(_class_id_for_mark "$mark_id")
    # 先核对两侧，任一侧归属不明时保留另一侧。
    ap_idx=$(tc_queue_port "$iface" "${HNC_QUEUE_IFINDEX:-}") &&
        up_idx=$(tc_queue_port "$IFB_IFACE" "${HNC_QUEUE_IFB_INDEX:-}") || return 14
    for dev in "$iface" "$IFB_IFACE"; do
        if [ "$dev" = "$iface" ]; then idx=$ap_idx; else idx=$up_idx; fi
        [ "$idx" != - ] || continue
        classes=$(tc_dump_dev class "$dev") || return 14
        line=$(tc_class_line_from_dump "$classes" "$cid") || return 14
        tc_ifindex "$dev" "$idx" || return 14
        if [ -n "$line" ]; then
            leaves=$(tc_dump_dev qdisc "$dev") || return 14
            tc_device_class_owned_from_dump "$dev" "$cid" "$idx" "$classes" "$leaves" || return 14
        fi
    done
    if [ "$repair" = repair ]; then
        tc_repair_extra "$iface" "$cid" 0 0 0 check && tc_repair_guard || return 14
    elif [ "${HNC_QUEUE_ALL:-}" = 1 ] && [ "${_HNC_TC_PARENT:-}" = 1 ]; then
        tc_repair_extra "$iface" "$cid" 0 0 0 queue || return 14
    fi
    tc_queue_current "$iface" "$ap_idx" "$up_idx" || return 14
    if [ "$ap_idx" != - ]; then clear_uplink_police "$iface" "$cid" "$repair" "$ap_idx" || return 14; fi
    for dev in "$iface" "$IFB_IFACE"; do
        if [ "$dev" = "$iface" ]; then idx=$ap_idx; else idx=$up_idx; fi
        [ "$idx" != - ] || continue
        tc_queue_current "$iface" "$ap_idx" "$up_idx" || return 14
        tc_cleanup_htb "$dev" "$idx" "$cid" "$repair" || return 14
        line=$(tc_class_line "$dev" "$cid") || return 14
        [ -z "$line" ] && tc_queue_current "$iface" "$ap_idx" "$up_idx" || return 14
        [ "$repair" != repair ] || tc_repair_guard || return 14
        tc_class_owner "$dev" "$cid" del "$idx" && netem_remember "$dev" "$cid" 0 0 0 "$idx" || return 14
    done
    # 修复票无权改写应用管理器发布的记录；弱网回执也须等到最终核验再释放。
    tc_queue_current "$iface" "$ap_idx" "$up_idx" || return 14
    if [ "$repair" != repair ]; then
        tc_forget_device_state "$iface" "$cid" || return 14
        rm -f "$HNC_DIR/run/tc_delay_$mark_id" || return 14
    fi
    log "Removed TC rules: mark_id=$mark_id"
    echo "LIMIT_VERIFY=verified"
    return 0
}

# 供两个遍历器共用，返回调用者的局部 dev、idx。跳过主口、共享 IFB
# 与已换代的旧凭据，读取失败则不能继续。
tc_extra_port() {
    local primary=$1 path=$2 cur
    case "$path" in
        */tc_class_owned_*) dev=${path##*/tc_class_owned_} ;;
        *) dev=${path##*/tc_police_} ;;
    esac
    dev=${dev%.*}
    idx=${dev##*.}
    dev=${dev%.*}
    if [ "$dev" = "$primary" ] || [ "$dev" = "$IFB_IFACE" ]; then dev=""; return 0; fi
    tc_valid_iface "$dev" && tc_regular_or_missing "$path" || return 1
    case "$idx" in ''|0*|*[!0-9]*) return 1 ;; esac
    if ! cur=$(tc_ifindex "$dev"); then tc_missing_dev "$dev" || return 1; cur=""; fi
    [ "$cur" = "$idx" ] || dev=""
    return 0
}

# 整树重放可在多个下游建立同一个设备类。交互变更只更新已有的同代
# 叶子，不向副口复制 IP、重建已消失的类或再次修改共享 IFB。
tc_queue_peers() {
    [ "${HNC_QUEUE_ALL:-}" = 1 ] && [ "${_HNC_TC_PARENT:-}" = 1 ] || return 0
    local primary=$1 cid=$2 kind=$3 path dev idx leaf classes TC_CHILDREN_UNKNOWN=0
    for path in "$HNC_DIR/run/tc_class_owned_"*."$cid"; do
        [ -e "$path" ] || [ -L "$path" ] || continue
        tc_extra_port "$primary" "$path" || return 1
        [ -n "$dev" ] || continue
        [ "$(tc_marker_value "$path")" = "$cid" ] && tc_lock_verify || return 1
        classes=$(tc_dump_dev class "$dev") && leaf=$(netem_snapshot "$dev" "$cid" "$classes") || return 1
        [ "$leaf" != absent ] || continue
        tc_ifindex "$dev" "$idx" && tc_htb_owned "$dev" || return 1
        if subclasses_own_class "$dev" "$cid" "$classes"; then return 1; fi
        case "$kind" in
            none) if netem_active "$leaf"; then set_netem_only "$dev" "$cid" 0 0 0 "$idx" || return 1; fi ;;
            full|egress_only)
                [ "$kind" != full ] || tc_ifb_path_ready "$dev" || return 1
                set_netem_only "$dev" "$cid" "$4" "$5" "$6" "$idx" || return 1 ;;
            on|off)
                if netem_active "$leaf"; then return 1; fi
                [ -z "${4:-}" ] || tc_ifb_path_ready "$dev" || return 1
                device_sqm_leaf "$dev" "$cid" "$kind" "$idx" || return 1 ;;
            *) return 1 ;;
        esac
        tc_lock_verify && tc_ifindex "$dev" "$idx" || return 1
    done
    return 0
}

# 当原生全量恢复曾经建立多个出口时，单设备动作仍可能只经过主热点。
# 只对有同代凭据的其它出口核对速率，不在旧口重建类，不向其它接口复制 IP。
# 归属或读回不明必须保留待办；共享 IFB 和主口由下方一次性核验。
tc_repair_extra() {
    local primary=$1 cid=$2 down=$3 up=$4 shared=$5 path dev idx cur line args eff rate burst quantum rest
    local plan row mid guaranteed repair=${6:-}
    TC_EXTRA_APPS=0
    for path in "$HNC_DIR/run/tc_class_owned_"*."$cid" "$HNC_DIR/run/tc_police_"*."$cid"; do
        [ -e "$path" ] || [ -L "$path" ] || continue
        tc_extra_port "$primary" "$path" || return 1
        [ -n "$dev" ] || continue
        # 裸槽修复已核验其它出口，主口预检或撤标前再出现同号持有者时只能中止。
        [ "$repair" != check ] || return 1
        if [ "$repair" = repair ]; then TC_REPAIR_PORTS="$TC_REPAIR_PORTS $dev/$idx"; fi
        case "$path" in
            */tc_police_*)
                # 不能凭主口的 MAC / 地址或上传降级回执推断另一条 police 已生效。
                if gt0 "$up"; then
                    mid=$(_mark_for_class_id "$cid")
                    plan=$(sh "$HNC_DIR/bin/tc_restore_plan.sh" "$dev" --repairs-app) || return 1
                    row=$(tc_repair_row_for "$plan" "$mid") || return 1
                    set -- $row
                    [ "$2" = "${HNC_CLIENT_MAC:-}" ] && [ "$4" != - ] &&
                        [ "$idx" = "$(tc_ifindex "$dev")" ] &&
                        set_uplink_police "$dev" "$cid" "$4" "$(mbps_to_rate "$up")" "$2" "$idx" || return 1
                else
                    clear_uplink_police "$dev" "$cid" "$repair" "$idx" || return 1
                fi ;;
            *)
                [ "$(tc_marker_value "$path")" = "$cid" ] || return 1
                line=$(tc_class_line "$dev" "$cid") || return 1
                if [ -n "$line" ]; then
                    tc_htb_owned "$dev" && tc_device_class_owned "$dev" "$cid" || return 1
                    if subclasses_own_class "$dev" "$cid"; then
                        [ "$repair" != repair ] || [ "$TC_CHILDREN_UNKNOWN" = 0 ] || return 1
                        [ "$repair" != queue ] || return 1
                        TC_EXTRA_APPS=1
                    fi
                fi
                [ "$repair" != repair ] || tc_repair_guard || return 1
                if gt0 "$down"; then
                    [ -n "$line" ] || return 1
                    args=$(class_args_for "$down" down "$dev") || return 1
                    read -r eff rate burst quantum rest <<EOF
$args
EOF
                    [ "$quantum" != - ] || quantum=""
                    [ "$idx" = "$(tc_ifindex "$dev")" ] || return 1
                    guaranteed=$(tc_child_rate "$dev" "$rate") || return 1
                    tc_rate_matches "$line" "$rate" "$guaranteed" || set_rate_only "$dev" "$cid" "$rate" "$burst" "$quantum" || return 1
                elif [ "$shared" = 1 ] || gt0 "$up" || [ "$TC_EXTRA_APPS" = 1 ]; then
                    tc_reset_rate "$dev" "$cid" "$idx" || return 1
                else
                    tc_cleanup_htb "$dev" "$idx" "$cid" "$repair" || return 1
                    line=$(tc_class_line "$dev" "$cid") || return 1
                    [ "$repair" != repair ] || tc_repair_guard || return 1
                    [ -z "$line" ] && tc_delete_current "$dev" "$idx" "$repair" &&
                        tc_class_owner "$dev" "$cid" del "$idx" && netem_remember "$dev" "$cid" 0 0 0 "$idx" || return 1
                fi ;;
        esac
        [ "$idx" = "$(tc_ifindex "$dev")" ] || return 1
    done
}

# 交互撤限由父脚本持票并决定是否撤标。仅复用修复的逐次删除保护，
# 不消费票据，不改写应用记录，也不在这里取得 gate。
tc_clear_limit() {
    local iface=$1 mid=$2 cid shared=0 TC_CHILDREN_UNKNOWN=0
    local TC_REPAIR_IFACE=$iface TC_REPAIR_IDX=$HNC_LIMIT_IFINDEX TC_REPAIR_PORTS=""
    local TC_REPAIR_PATH="$HNC_DIR/run/tc_limit_repair_$mid" TC_REPAIR_GENERATION=$HNC_LIMIT_CLEAR_GENERATION
    local TC_REPAIR_IFB TC_REPAIR_GATE=""
    [ "${_HNC_TC_PARENT:-}" = 1 ] && [ -n "$TC_REPAIR_GENERATION" ] &&
        [ "$(tc_marker_value "$TC_REPAIR_PATH")" = "$HNC_CLIENT_MAC $mid" ] || return 14
    case "$_HNC_TC_OWNER" in *" limit "*) ;; *) return 14 ;; esac
    if ! TC_REPAIR_IFB=$(tc_ifindex "$IFB_IFACE"); then
        tc_missing_dev "$IFB_IFACE" || return 14
        TC_REPAIR_IFB=-
    fi
    cid=$(_class_id_for_mark "$mid")
    if subclasses_own_class "$iface" "$cid"; then
        [ "$TC_CHILDREN_UNKNOWN" = 0 ] || return 14
        shared=1
    fi
    tc_repair_guard && tc_repair_extra "$iface" "$cid" 0 0 "$shared" repair || return 14
    if [ "$shared" = 1 ] || [ "$TC_EXTRA_APPS" = 1 ]; then
        set_limit "$iface" "$mid" 0 0 || return 14
        echo LIMIT_PARENT=shared
    else
        remove_device "$iface" "$mid" repair || return 14
    fi
    tc_repair_guard || return 14
}

tc_repair_limit_row() {
    local iface=$1 mid=$2 mac=$3 ip=$4 down=$5 up=$6 shared=$7 replay=$8 cid apps=$9
    local HNC_CLIENT_MAC="$mac" HNC_SKIP_INNER_V6_SYNC=0
    cid=$(_class_id_for_mark "$mid")
    local repair="" status=0 firewall current TC_CHILDREN_UNKNOWN=0
    # 应用子树可能正在撤销，除配置外仍检查现存子类。不能据修复记录删共享队列。
    if subclasses_own_class "$iface" "$cid"; then
        [ "$TC_CHILDREN_UNKNOWN" = 0 ] || return 1
        shared=1; apps=1
    fi
    if [ "$shared" = 0 ] && [ "$down" = 0 ] && [ "$up" = 0 ]; then
        # MARK 与 IFB 跨出口共享，另一口即使尚未挂上父类也可能已登记持有。
        tc_app_recorded_parent "$HNC_DIR/run" "" "$cid" || status=$?
        case "$status" in
            0) shared=1; apps=1 ;;
            1)
                # --repairs-app 不含黑名单，不能由空速率推断可撤 MARK。
                firewall=$(sh "$HNC_DIR/bin/tc_restore_plan.sh" "$iface" --firewall) || return 1
                printf '%s\n' "$firewall" | awk -v m="$mac" '$1=="blacklist" && $2==m {exit 1}' || return 1
                repair=repair ;;
            *) return 1 ;;
        esac
    fi
    tc_repair_guard || return 1
    tc_repair_extra "$iface" "$cid" "$down" "$up" "$shared" "$repair" || return 1
    if [ "$TC_EXTRA_APPS" = 1 ]; then shared=1; apps=1; fi
    if [ "$shared" = 0 ] && [ "$down" = 0 ] && [ "$up" = 0 ]; then
        [ "$repair" = repair ] || return 1
        TC_REPAIR_BARE=1
        remove_device "$iface" "$mid" repair >> "$LOG" 2>&1 || return 1
        # 设备地址由在线表提供，不依赖队列清理前的旧租约。
        current=$(sh "$HNC_DIR/bin/tc_restore_plan.sh" "$iface" --repairs-app) || return 1
        [ "$TC_REPAIR_ROW" = "$(tc_repair_row_for "$current" "$mid")" ] &&
            tc_repair_extra "$iface" "$cid" 0 0 0 check && tc_lock_verify && tc_repair_guard &&
            sh "$HNC_DIR/bin/iptables_manager.sh" unmark "$ip" "$mac" "$mid" >> "$LOG" 2>&1 || return 1
    elif [ -n "$replay" ] && { gt0 "$down" || gt0 "$up"; }; then
        # 完整恢复本轮已执行且核实了这条限速。仅在当前用户意图、实际地址仍
        # 与该条重放相符时复用，避免旧快照吞掉新策略或以降级结果冒充成功。
        printf '%s\n' "$replay" | awk -v m="$mac" -v i="$mid" -v ip="$ip" -v d="$down" -v u="$up" '
            $1=="device" && $2==m && $3==i && $4==ip && $5==d && $6==u && !$11 {ok=1}
            END{exit !ok}' || return 1
        if printf '%s' "$RESTORE_PARTIAL" | awk -v i="$mid" '$2==i && ($3=="unsupported" || $3=="down_only"){bad=1} END {exit !bad}'; then
            # 已持久化的仅下行降级（up=0，target>0）与当前生效目标相符。
            [ "$up" = 0 ] && tc_limit_supported_runtime || return 1
        fi
    else
        sh "$HNC_DIR/bin/iptables_manager.sh" mark "$ip" "$mac" "$mid" >> "$LOG" 2>&1 &&
            set_limit "$iface" "$mid" "$down" "$up" "$ip" >> "$LOG" 2>&1 || return 1
    fi
    if [ "$apps" = 1 ]; then
        tc_save_marker "$HNC_DIR/run/app_limit.dirty" "" || return 1
    fi
}

tc_repair_row_for() {
    printf '%s\n' "$1" | awk -v mid="$2" '
        $1=="repair" && $3==mid && NF==11 {n++; print}
        END {exit n!=1}'
}

tc_repair_state() {
    local file="$HNC_DIR/run/hnc_state" state
    if [ ! -e "$file" ] && [ ! -L "$file" ]; then echo absent; return 0; fi
    state=$(tc_marker_value "$file") || return 1
    # 迁移时看门狗先退回 PENDING，再为新接口重放，最后才写 ACTIVE。
    case "$state" in
        "ACTIVE:$1"|PENDING) ;;
        ACTIVE:*)
            # 仅允许由持锁的设备事务指定附加口。独立恢复仍以当前主口为准。
            [ "${HNC_LIMIT_TXN:-}" = 1 ] && [ "$state" = "$HNC_LIMIT_STATE" ] &&
                tc_limit_link "${state#ACTIVE:}" "$HNC_LIMIT_PRIMARY_INDEX" "$1" "$HNC_LIMIT_IFINDEX" || return 1 ;;
        *) return 1 ;;
    esac
    echo "$state"
}

tc_repair_one() {
    local iface=$1 idx=$2 requested=$3 expected=$4 replay=$5 path=$6 state=$7
    local ticket mac mid row plan current inode
    local TC_REPAIR_IFACE=$iface TC_REPAIR_IDX=$idx TC_REPAIR_PATH=$path TC_REPAIR_PORTS=""
    local TC_REPAIR_GENERATION TC_REPAIR_IFB="" TC_REPAIR_ROW TC_REPAIR_BARE=0 TC_REPAIR_GATE="$GATE_LOCK"
    mid=${path##*_}
    inode=$(stat -c '%d:%i' "$path") || return 1
    ticket=$(tc_marker_value "$path") || return 1
    mac=${ticket% *}
    [ "$ticket" = "$mac $mid" ] && printf '%s\n' "$mac" | grep -Eq '^([0-9a-f]{2}:){5}[0-9a-f]{2}$' || return 1
    [ -z "$expected" ] || [ "$expected" = "$mac" ] || return 1
    [ -n "$TC_REPAIR_GATE" ] && TC_REPAIR_GENERATION=$(tc_limit_generation "$path" "$TC_REPAIR_GATE") || return 1
    plan=$(sh "$HNC_DIR/bin/tc_restore_plan.sh" "$iface" --repairs-app) || return 1
    row=$(tc_repair_row_for "$plan" "$mid") || return 1
    tc_lock_verify && [ "$idx" = "$(tc_ifindex "$iface")" ] && [ "$state" = "$(tc_repair_state "$iface")" ] &&
        [ "$ticket" = "$(tc_marker_value "$path")" ] && [ "$inode" = "$(stat -c '%d:%i' "$path")" ] || return 1
    set -- $row
    if [ "$2" != "$mac" ]; then
        # 仅有新预约不能证明旧限速已消失。只有完整重放确已下发新主的
        # 设备策略，才能按新主的目标检查其它下游，绝不按旧 MAC 删除。
        [ -z "$requested" ] && printf '%s\n' "$replay" | awk -v m="$2" -v i="$mid" '
            $1=="device" && $2==m && $3==i && !$11 && $5+$6+$7+$8+$9+$10>0 {ok=1}
            END{exit !ok}' || return 1
    fi
    TC_REPAIR_ROW=$row
    if [ "$5" = 0 ] && [ "$6" = 0 ] && [ "$7" = 0 ] && ! TC_REPAIR_IFB=$(tc_ifindex "$IFB_IFACE"); then
        tc_missing_dev "$IFB_IFACE" || return 1
        TC_REPAIR_IFB=-
    fi
    tc_repair_limit_row "$iface" "$mid" "$2" "$4" "$5" "$6" "$7" "$replay" "${11}" || return 1
    tc_app_states_safe "$HNC_DIR" || return 1
    current=$(sh "$HNC_DIR/bin/tc_restore_plan.sh" "$iface" --repairs-app) || return 1
    [ "$row" = "$(tc_repair_row_for "$current" "$mid")" ] &&
        tc_lock_verify && [ "$idx" = "$(tc_ifindex "$iface")" ] && [ "$state" = "$(tc_repair_state "$iface")" ] &&
        [ "$inode" = "$(stat -c '%d:%i' "$path")" ] &&
        [ "$ticket" = "$(tc_marker_value "$path")" ] || return 1
    if [ "$TC_REPAIR_BARE" = 1 ]; then
        tc_repair_extra "$iface" "$(_class_id_for_mark "$mid")" 0 0 0 check && tc_repair_guard &&
            rm -f "$HNC_DIR/run/tc_delay_$mid" || return 1
    fi
    rm -f "$path"
}

# 记录仅指向待核验的槽，不能证明当前规则、地址或内核对象归属。
# 普通重放没有记录时不额外启动子进程。单槽失败不阻挡其它槽的独立恢复。
tc_repair_limits() {
    local iface=$1 idx=$2 requested=$3 expected=$4 replay=$5 path state="" found=0 failed=0
    for path in "$HNC_DIR/run/tc_limit_repair_"[1-9] "$HNC_DIR/run/tc_limit_repair_"[1-9][0-9]; do
        [ -e "$path" ] || [ -L "$path" ] || continue
        [ -z "$requested" ] || [ "$requested" = "${path##*_}" ] || continue
        found=1
        [ -n "$state" ] || state=$(tc_repair_state "$iface") || return 1
        if ! tc_repair_one "$iface" "$idx" "$requested" "$expected" "$replay" "$path" "$state"; then
            failed=1
            log_error "limit repair incomplete: slot=${path##*_} interface=$iface"
        fi
    done
    [ "$failed" = 0 ] && { [ -z "$requested" ] || [ "$found" = 1 ]; }
}

# 仅能力不足或等待上线时返回 8，保留原因供能力/设备变化时重新同步。
# 数据无效、命令失败或无法回读都应返回硬错误，保留恢复待办。
restore_partial() {
    RESTORE_PARTIAL="${RESTORE_PARTIAL}$1 $2 $3
"
}

restore_device() {
    local iface=$1 mac=$2 mid=$3 ip=$4 down=$5 up=$6 delay=$7 jitter=$8 loss=$9
    shift 9
    local sqm=$1 pending=$2 target=$3 rc=0 active=0 out
    local HNC_CLIENT_MAC="$mac" HNC_SKIP_INNER_V6_SYNC=1 restore_v6_up=0
    if [ "$pending" = 1 ]; then
        restore_partial "$iface" "$mid" pending_sync
        down=0; up=0
    elif [ "$target" = 1 ]; then
        restore_partial "$iface" "$mid" down_only
    fi
    if [ "$delay" != 0 ] || [ "$jitter" != 0 ] || [ "$loss" != 0 ]; then active=1; fi
    if [ "$down" = 0 ] && [ "$up" = 0 ] && [ "$active" = 0 ] && [ "$sqm" = 0 ]; then return 0; fi
    if ! tc_limit_supported_runtime; then
        restore_partial "$iface" "$mid" unsupported
        return 0
    fi
    # MARK 是按 MAC/IPv6 分类的前提，失败不能继续写 TC 并向上层报成功。
    sh "$HNC_DIR/bin/iptables_manager.sh" mark "$ip" "$mac" "$mid" || return 1
    RESTORE_MARKED=1
    if [ "$down" != 0 ] || [ "$up" != 0 ]; then
        set_limit "$iface" "$mid" "$down" "$up" "$ip" || rc=$?
        case "$rc" in
            0) ;;
            8) if uplink_supported_runtime && [ "$ip" != - ]; then RESTORE_RETRY=1; fi
               if [ "$down" = 0 ]; then restore_partial "$iface" "$mid" unsupported
               else restore_partial "$iface" "$mid" down_only; fi ;;
            66) restore_partial "$iface" "$mid" unsupported ;;
            *) return "$rc" ;;
        esac
    fi
    if [ "$active" = 1 ] || [ "$sqm" = 1 ]; then
        if uplink_supported_runtime && ! tc_ifb_path_ready "$iface"; then
            ensure_ingress_mirred_v1 "$iface" || log "restore: IFB unavailable for $iface"
        fi
    fi
    rc=0
    set_delay "$iface" "$mid" "$delay" "$jitter" "$loss" "$ip" || rc=$?
    case "$rc" in
        0) if [ "$DELAY_MODE" = full ]; then
               restore_v6_up=1
               # 不回显抖动属于观测能力限制。与原生恢复一样保留部分结果，
               # 不为同一份不可见数据持续触发看门狗重放。
               if [ "$DELAY_VERIFY" != verified ]; then
                   restore_partial "$iface" "$mid" netem_unconfirmed
               fi
           elif [ "$DELAY_MODE" = egress_only ]; then
               restore_partial "$iface" "$mid" egress_only
               if uplink_supported_runtime && [ "$ip" != - ]; then RESTORE_RETRY=1; fi
           fi ;;
        66) restore_partial "$iface" "$mid" unsupported ;;
        *) return "$rc" ;;
    esac
    # 弱网优先，用户预设的 SQM 留在配置中，关闭弱网后自动挂回。
    if [ "$sqm" = 1 ] && [ "$active" = 0 ]; then
        rc=0
        out=$(set_sqm "$iface" "$mid" on "$ip") || rc=$?
        case "$rc:$out" in
            0:SQM_APPLY_MODE=on*) restore_v6_up=1 ;;
            0:SQM_APPLY_MODE=egress_only*)
                restore_partial "$iface" "$mid" sqm_egress_only
                if uplink_supported_runtime && [ "$ip" != - ]; then RESTORE_RETRY=1; fi ;;
            66:*|67:*) restore_partial "$iface" "$mid" sqm_unsupported ;;
            *) return 1 ;;
        esac
    fi
    if [ "$ip" = - ] && [ "$restore_v6_up" = 1 ]; then
        RESTORE_V6_SOURCES="$RESTORE_V6_SOURCES $mac/$mid"
    fi
    return 0
}

# tc_restore_pending 是边沿通知，不能在长时间重放结束时直接删除原路径。
# 只有持有 TC 锁的重放者能领取 .working。两者并存表示上次中断后又有
# 新请求；本轮重新读取全部规则即可覆盖两份，重放期间的新通知留给下一轮。
tc_restore_claim() {
    tc_regular_or_missing "$restore_pending" && tc_regular_or_missing "$restore_work" || return 1
    if [ -f "$restore_pending" ]; then
        mv -f "$restore_pending" "$restore_work" || return 1
    elif [ ! -f "$restore_work" ]; then
        tc_save_marker "$restore_work" "" || return 1
    fi
    [ -f "$restore_work" ] && [ ! -L "$restore_work" ] &&
        restore_owner=$(stat -c '%d:%i' "$restore_work")
}

tc_restore_resignal() {
    tc_regular_or_missing "$restore_pending" || return 1
    [ -f "$restore_pending" ] && return 0
    # 纯存在性信号。创建失败时只接受另一位写入者已成功放下的普通文件。
    (umask 077; set -C; : > "$restore_pending") 2>/dev/null ||
        { [ -f "$restore_pending" ] && [ ! -L "$restore_pending" ]; }
}

tc_restore_finish() {
    local result=$1
    tc_regular_or_missing "$restore_pending" && [ -f "$restore_work" ] && [ ! -L "$restore_work" ] &&
        [ "$restore_owner" = "$(stat -c '%d:%i' "$restore_work")" ] || return 1
    if [ "$result" != 0 ] && { [ "$result" != 8 ] || [ "$RESTORE_RETRY" != 0 ]; }; then
        tc_restore_resignal || return 1
    fi
    rm -f "$restore_work" || return 1
    tc_regular_or_missing "$restore_pending" || return 1
    if [ -f "$restore_pending" ] && { [ "$result" = 0 ] || { [ "$result" = 8 ] && [ "$RESTORE_RETRY" = 0 ]; }; }; then
        RESTORE_NEW=1
    fi
}

restore_rules() {
    local iface=${1:-} plan idx type mac mid ip down up delay jitter loss sqm pending target rc
    local failures=0 partial="$HNC_DIR/run/tc_restore_partial"
    local RESTORE_PARTIAL="" RESTORE_MARKED=0 RESTORE_V6_SOURCES=""
    RESTORE_RETRY=0
    RESTORE_NOTIFY=0
    [ -n "$iface" ] || iface=$(sh "$HNC_DIR/bin/device_detect.sh" iface)
    if ! tc_valid_iface "$iface" || [ "$iface" = "$IFB_IFACE" ] ||
        ! idx=$(tc_ifindex "$iface") || ! ip link show dev "$iface" >/dev/null 2>&1; then
        log_error "restore_rules: invalid iface=$iface"
        return 1
    fi
    local GS_ENABLED=false GS_DOWN=0 GS_UP=0 GS_PARTIAL=''
    plan=$(sh "$HNC_DIR/bin/tc_restore_plan.sh" "$iface" --restore) && gs_snapshot "$plan" || {
        log_error "restore_rules: cannot validate configuration snapshots"
        return 1
    }
    case "$plan" in
        *'
'*) plan=${plan#*'
'} ;;
        *) plan='' ;;
    esac
    while read -r type mac mid ip down up delay jitter loss sqm pending target; do
        [ -n "$type" ] || continue
        tc_action_lock_renew || return 12
        [ "$idx" = "$(tc_ifindex "$iface")" ] || return 1
        rc=0
        case "$type" in
            blacklist) sh "$HNC_DIR/bin/iptables_manager.sh" blacklist_add "" "$mac" || rc=$? ;;
            device) restore_device "$iface" "$mac" "$mid" "$ip" "$down" "$up" "$delay" "$jitter" "$loss" "$sqm" "$pending" "$target" || rc=$? ;;
            *) rc=1 ;;
        esac
        if [ "$rc" != 0 ]; then
            failures=$((failures+1))
            log_error "restore_rules: $type $mac field/mark=$mid failed rc=$rc"
        fi
    done <<EOF
$plan
EOF
    tc_action_lock_renew || return 12
    [ "$idx" = "$(tc_ifindex "$iface")" ] || return 1
    if [ "$RESTORE_MARKED" = 1 ]; then
        rc=0
        sh "$HNC_DIR/bin/v6_sync.sh" sync restore "$iface" "$RESTORE_V6_SOURCES" >> "$LOG" 2>&1 || rc=$?
        case "$rc" in
            0) ;;
            8) restore_partial "$iface" 0 ipv6_capacity ;;
            *) log_error "restore_rules: IPv6 sync failed"; failures=$((failures+1)) ;;
        esac
        if [ -n "$RESTORE_V6_SOURCES" ]; then tc_ifb_path_ready "$iface" || return 1; fi
    fi
    rc=0
    apply_global_shaper_if_enabled "$iface" || rc=$?
    case "$rc" in
        0) ;;
        8)
            # 以主口登记本次恢复，同时保留真实方向和缺失的口，便于逐口重试。
            if printf '%s\n' "$GS_PARTIAL" | grep -Fxq 'GLOBAL_SHAPER=partial'; then
                local missing port generation extra seen=0
                while read -r missing port generation extra; do
                    case "$missing" in GLOBAL_SHAPER_MISSING=down|GLOBAL_SHAPER_MISSING=up) ;; *) continue ;; esac
                    tc_valid_iface "$port" && tc_ifindex "$port" "$generation" && [ -z "$extra" ] || return 1
                    restore_partial "$iface" 0 "shaper_${missing#*=}_missing_$port"
                    seen=1
                done <<EOF
$GS_PARTIAL
EOF
                [ "$seen" = 1 ] || return 1
            else
                restore_partial "$iface" 0 down_only
            fi ;;
        *) failures=$((failures+1)) ;;
    esac
    _hnc_install_clsact_bpf "$iface"
    [ "$failures" = 0 ] || return 1
    tc_repair_limits "$iface" "$idx" "" "" "$plan" || {
        log_error "restore_rules: per-device limit repair unverified"
        return 1
    }
    tc_action_lock_renew || return 12
    [ "$idx" = "$(tc_ifindex "$iface")" ] || return 1
    if [ -n "$RESTORE_PARTIAL" ]; then
        tc_save_marker "$partial" "${RESTORE_PARTIAL%?}" || return 1
        # 主口未参与时，已写入的次口和共享 IFB 也须重放动态目标。
        if [ -n "$GS_PARTIAL" ] || tc_htb_owned "$iface"; then RESTORE_NOTIFY=1; fi
        rc=8
    else
        rm -f "$partial" || return 1
        RESTORE_NOTIFY=1
        rc=0
    fi
    RESTORE_IFACE=$iface
    RESTORE_IDX=$idx
    log "Restore complete: $iface rc=$rc"
    return "$rc"
}

# ─── 清理 ────────────────────────────────────────────────────
cleanup_tc() {
    local iface=${1:-$(sh "$HNC_DIR/bin/device_detect.sh" iface)}
    tc_valid_iface "$iface" || return 1
    tc_cleanup_one "$iface" || { log_error "incomplete TC cleanup: $iface"; return 14; }
    if [ "$iface" != "$IFB_IFACE" ] && [ "${2:-}" != keep_ifb ]; then
        tc_cleanup_one "$IFB_IFACE" || { log_error "incomplete IFB cleanup"; return 14; }
    fi
    log "TC cleanup verified for $iface"
    return 0
}

tc_action_lock() {
    if tc_lock_enter "$1"; then
        case "$1" in
            set_limit|remove|repair_limit|restore|ensure_class|set_sqm|set_delay)
                if ! tc_app_states_safe "$HNC_DIR"; then
                    log_error "unsafe application ownership state: $1"
                    tc_action_unlock
                    exit 14
                fi ;;
        esac
        case "$1" in cleanup|ensure_ingress|set_uplink_police) ;; *) tc_load_qos "$HNC_DIR" || log_error "QoS settings unavailable" ;; esac
        return 0
    fi
    if [ "${2:-}" != quiet ]; then
        log "tc_action_lock: busy requester=$1"
        echo "TC_ACTION_BUSY=1"
    fi
    return 1
}

# 存活不超时，因此恢复循环只需确认仍持有同一把锁，无需覆盖 owner。
tc_action_lock_renew() {
    tc_lock_verify
}

tc_action_unlock() {
    tc_lock_release || log_error "tc_action_unlock: owner changed or unavailable; preserved lock"
}

# 交互操作短暂退避，允许并发的原生限速或恢复完成。只有最终失败才
# 输出一次 TC_ACTION_BUSY，保持 rc=12 及既有锁租约，不在等待时持锁。
tc_interactive_lock() {
    local attempt=1
    while [ "$attempt" -lt 12 ]; do
        [ ! -f "$HNC_DIR/data/hnc.paused" ] || return 1
        if tc_action_lock "$1" quiet >/dev/null; then
            [ ! -f "$HNC_DIR/data/hnc.paused" ] && return 0
            tc_action_unlock
            return 1
        fi
        sleep 0.25 2>/dev/null || usleep 250000 2>/dev/null || sleep 1
        attempt=$((attempt + 1))
    done
    [ ! -f "$HNC_DIR/data/hnc.paused" ] || return 1
    tc_action_lock "$1" || return 1
    [ ! -f "$HNC_DIR/data/hnc.paused" ] && return 0
    tc_action_unlock
    return 1
}

# 弱网、SQM 和它们的撤销步骤可能在排队前就已经固定端口。
# 取锁后复核，避免同名接口已换代时第一条命令就写到新队列。
tc_queue_lock() {
    tc_interactive_lock "$1" || exit 12
    if { [ -n "${HNC_QUEUE_IFINDEX:-}" ] && ! tc_ifindex "$2" "$HNC_QUEUE_IFINDEX"; } ||
        { [ -n "${HNC_QUEUE_IFB_INDEX:-}" ] && ! tc_ifindex "$IFB_IFACE" "$HNC_QUEUE_IFB_INDEX"; }; then
        tc_action_unlock
        exit 14
    fi
}

tc_snapshot_async() {
    local iface="$1"
    [ "${HNC_SKIP_TC_SNAPSHOT:-0}" = "1" ] && return 0
    [ -x "$HNC_DIR/bin/tc_state_snapshot.sh" ] || return 0
    # v5.12: 重定向放到子 shell 外层 —— 旧写法子 shell 进程本身仍持有调用方的
    # stdout/stderr 管道,httpd runBin(CombinedOutput)要等快照跑完才返回。
    ( HNC_DIR="$HNC_DIR" sh "$HNC_DIR/bin/tc_state_snapshot.sh" "$iface" ) </dev/null >/dev/null 2>&1 &
}


# ─── 命令分发 ────────────────────────────────────────────────
# v3.9.2 Patch 0 锁策略:
#   - 全局写(init / cleanup / restore): gate 锁
#   - 单设备写(set_limit / set_delay / remove): 共享 tc_action.lock，短暂退避
#   - 只读(status): 不加锁
if [ -r "$HNC_DIR/bin/hnc_lock.sh" ]; then
    . "$HNC_DIR/bin/hnc_lock.sh"
else
    gate_lock()   { return 0; }
    gate_unlock() { return 0; }
fi

# 拒绝已脱离看门狗的延迟恢复任务在暂停后重装规则。
if [ -f "$HNC_DIR/data/hnc.paused" ]; then
    case "$1" in cleanup|status) ;; *) exit 1 ;; esac
fi
# 给操作排队期间的热点换代留一道入口校验，不能在新口上把同名视作同设备。
case "$1" in
    set_limit|remove|repair_limit)
        if [ "${HNC_LIMIT_TXN:-}" = 1 ]; then
            [ -n "${HNC_LIMIT_IFINDEX:-}" ] && [ "$HNC_LIMIT_IFINDEX" = "$(tc_ifindex "$2")" ] || exit 14
            [ -n "${HNC_LIMIT_STATE:-}" ] && [ "$HNC_LIMIT_STATE" = "$(tc_repair_state "$2")" ] || exit 14
        fi ;;
esac
case "$1" in
    init)
        tc_action_lock init || exit 12
        gate_lock || { tc_action_unlock; exit 11; }
        init_tc "$2"
        rc=$?
        gate_unlock
        tc_snapshot_async "$2"
        tc_action_unlock
        exit $rc ;;
    cleanup)
        tc_action_lock cleanup || exit 12
        gate_lock || { tc_action_unlock; exit 11; }
        cleanup_tc "$2" "${3:-}"
        rc=$?
        gate_unlock
        tc_snapshot_async "$2"
        tc_action_unlock
        exit $rc ;;
    repair_limit)
        tc_valid_iface "$2" && [ "$2" != "$IFB_IFACE" ] && _validate_mark_id "$3" &&
            [ -n "$4" ] && { [ "$#" = 4 ] || [ "$#" = 6 ]; } || exit 14
        tc_action_lock repair_limit || exit 12
        gate_lock || { tc_action_unlock; exit 11; }
        export HNC_GATE_HELD=$$
        rc=14
        if idx=$(tc_ifindex "$2") &&
           { [ "$#" = 4 ] || { [ "$idx" = "$5" ] && tc_queue_port_current "$IFB_IFACE" "$6" && [ "$(tc_repair_state "$2")" = "ACTIVE:$2" ]; }; } &&
           tc_repair_limits "$2" "$idx" "$3" "$4" ""; then
            echo LIMIT_ROLLBACK=verified
            rc=0
        fi
        unset HNC_GATE_HELD
        gate_unlock
        tc_action_unlock
        exit "$rc" ;;
    restore)
        tc_action_lock restore || exit 12
        restore_pending="$HNC_DIR/run/tc_restore_pending"
        restore_work="$restore_pending.working"
        RESTORE_NEW=0
        gate_lock || { tc_restore_resignal; tc_action_unlock; exit 11; }
        if ! tc_restore_claim; then
            tc_restore_resignal
            gate_unlock
            tc_action_unlock
            exit 14
        fi
        # v5.9.0 gate 传递: restore 循环内 fork 的 iptables_manager(mark/
        # blacklist_add)要抢 mac_lock,而 mac_lock 见 gate 目录会等满 5s 退 11
        # (自阻塞,且失败此前被静默丢弃)。export 持有者 pid,hnc_lock.sh 校验
        # 其与 gate/pid 一致时豁免门禁等待(per-MAC 锁照常取)。
        export HNC_GATE_HELD=$$
        restore_rules "$2"
        rc=$?
        unset HNC_GATE_HELD
        if tc_action_lock_renew; then
            tc_restore_finish "$rc" || { tc_restore_resignal; rc=1; }
            [ "$RESTORE_NEW" != 1 ] || rc=8
        else
            rc=12
        fi
        gate_unlock
        tc_snapshot_async "${2:-$(tc_marker_value "$HNC_DIR/run/iface.cache")}"
        tc_action_unlock
        # HNC-07：释放锁后再通知重放根带宽，且新一代接口不能接收旧的完成凭证。
        if [ "$RESTORE_NOTIFY" = 1 ] && { [ "$rc" -eq 0 ] || [ "$rc" -eq 8 ]; }; then
            _hnc_mark_restore_done "$RESTORE_IFACE" "$RESTORE_IDX" || {
                tc_restore_resignal
                rc=1
            }
        fi
        if [ "$rc" = 0 ]; then
            printf 'RESTORE_VERIFY=verified iface=%s ifindex=%s\n' "$RESTORE_IFACE" "$RESTORE_IDX"
        elif [ "$rc" = 8 ] && [ "$RESTORE_NEW" = 1 ]; then
            echo RESTORE_PENDING=new_request
        elif [ "$rc" = 8 ]; then
            printf 'RESTORE_VERIFY=partial iface=%s ifindex=%s\n' "$RESTORE_IFACE" "$RESTORE_IDX"
        fi
        exit "$rc" ;;
    ensure_ingress)
        tc_action_lock ensure_ingress || exit 12
        ensure_ingress_mirred_v1 "$2"
        rc=$?
        if [ "$rc" = 0 ]; then _hnc_install_clsact_bpf "$2"; fi
        tc_snapshot_async "$2"
        tc_action_unlock
        exit $rc ;;

    set_limit)
        tc_queue_lock set_limit "$2"
        set_limit "$2" "$3" "$4" "$5" "$6" "${HNC_LIMIT_TXN:-}"
        rc=$?
        tc_snapshot_async "$2"
        tc_action_unlock
        exit $rc ;;
    set_delay)
        tc_queue_lock set_delay "$2"
        set_delay "$2" "$3" "$4" "$5" "$6" "$7" "${8:-}"
        rc=$?
        if tc_lock_verify; then tc_snapshot_async "$2"; else rc=14; fi
        tc_action_unlock
        exit $rc ;;
    set_sqm)
        tc_queue_lock set_sqm "$2"
        set_sqm "$2" "$3" "$4" "$5"
        rc=$?
        if tc_lock_verify; then tc_snapshot_async "$2"; else rc=14; fi
        tc_action_unlock
        exit $rc ;;
    verify_budget)
        # 应用子树完成更新后在同一把锁内核对整个下行共享预算。只读，不补建。
        [ "$#" = 3 ] && tc_valid_iface "$2" && [ "$2" != "$IFB_IFACE" ] && tc_ifindex "$2" "$3" || exit 14
        tc_action_lock verify_budget || exit 12
        rc=14
        if tc_ifindex "$2" "$3" && classes=$(tc_dump_dev class "$2") &&
            gs_verify_budget "$2" "$3" "$classes" && tc_lock_verify && tc_ifindex "$2" "$3"; then rc=0; fi
        tc_action_unlock
        exit "$rc" ;;
    global_shaper_tune)
        tc_action_lock global_shaper_tune || exit 12
        set_global_shaper_tune "$2" "$3" "$4"
        rc=$?
        tc_action_unlock
        exit $rc ;;
    vector_express)
        if [ -f "${0%/*}/tc_vector.sh" ]; then
            . "${0%/*}/tc_vector.sh"
        elif [ -f "$HNC_DIR/bin/tc_vector.sh" ]; then
            . "$HNC_DIR/bin/tc_vector.sh"
        else
            exit 14
        fi
        tc_interactive_lock vector_express || exit 12
        shift
        set_vector_express "$@"
        rc=$?
        tc_action_unlock
        exit $rc ;;
    global_shaper)
        # rc32: 全局带宽整形器 (opt-in)。$2=iface $3=on|off $4=down_rate $5=up_rate
        _gs_try=0
        until tc_action_lock global_shaper; do
            _gs_try=$((_gs_try + 1))
            [ "$_gs_try" -ge 12 ] && exit 12
            sleep 0.25 2>/dev/null || sleep 1
        done
        set_global_shaper "$2" "$3" "$4" "$5"
        rc=$?
        tc_snapshot_async "$2"
        tc_action_unlock
        exit $rc ;;
    ensure_class)
        # v5.30 T4 / v5.40 W4: 应用感知 QoS / 单应用限速挂在设备 class 下及拆树后补回 fq_codel 叶子;
        # 瞬时锁竞争带 12 次 × 250ms 退避重试, 杜绝直接 exit 12 导致设备类退回 pfifo!
        _ec_try=0
        until tc_action_lock ensure_class; do
            _ec_try=$((_ec_try + 1))
            [ "$_ec_try" -ge 12 ] && exit 12
            usleep 250000 2>/dev/null || sleep 0.25 2>/dev/null || sleep 1
        done
        if [ "${_HNC_TC_PARENT:-}" = 1 ] && tc_lock_verify; then
            case "$_HNC_TC_OWNER" in *" app_qos "*|*" app_limits "*) TC_VERIFY_CHILDREN=1 ;; esac
        fi
        _validate_mark_id "$3" && tc_valid_iface "$2" && [ "$2" != "$IFB_IFACE" ] &&
            tc_valid_client_ip "$4" && ensure_device_class "$2" "$(_class_id_for_mark "$3")" "$4"
        rc=$?
        [ "$TC_CHILDREN_UNKNOWN" = 0 ] || rc=14
        tc_action_unlock
        exit $rc ;;
    set_uplink_police)
        # $2=iface $3=mark_id $4=ip $5=rate [$6=mac]
        tc_action_lock set_uplink_police || exit 12
        if [ "$4" = --refresh ]; then
            _validate_mark_id "$3" && tc_refresh_police_sources "$2" "$3" "$5" "$6"
        else
            _validate_mark_id "$3" && set_uplink_police "$2" "$(_class_id_for_mark "$3")" "$4" "$5" "$6"
        fi
        rc=$?
        tc_action_unlock
        exit $rc ;;
    remove)
        tc_queue_lock remove "$2"
        # 配置或状态文件缺失时，内核中仍可能有其它管理器持有的应用子类。
        # 仅撤设备限速与完整拆除设备分开处理，不能凭空状态摘掉真实的子树。
        if [ "${HNC_LIMIT_TXN:-}" = 1 ] && [ -n "${HNC_LIMIT_CLEAR_GENERATION:-}" ]; then
            tc_valid_iface "$2" && _validate_mark_id "$3" && tc_clear_limit "$2" "$3"
            rc=$?
        elif [ "${HNC_LIMIT_TXN:-}" = 1 ] && tc_valid_iface "$2" && _validate_mark_id "$3"; then
            cid=$(_class_id_for_mark "$3")
            if ! tc_repair_extra "$2" "$cid" 0 0 0; then
                rc=14
            elif [ "$TC_EXTRA_APPS" = 1 ] || subclasses_own_class "$2" "$cid"; then
                set_limit "$2" "$3" 0 0
                rc=$?
                if [ "$rc" = 0 ]; then echo LIMIT_PARENT=shared; fi
            else
                remove_device "$2" "$3"
                rc=$?
            fi
        else
            remove_device "$2" "$3"
            rc=$?
        fi
        tc_snapshot_async "$2"
        tc_action_unlock
        exit $rc ;;

    calc_class_args)
        # v5.20 只读自检: 打印某个限速值实际会下发的 HTB 参数(不调用 tc)。
        # 用法: tc_manager.sh calc_class_args <mbps> [down|up]
        tc_load_qos "$HNC_DIR" || exit 1
        set -- $(class_args_for "${2:-0}" "${3:-down}")
        echo "effective_mbps=$1 rate=$2 ceil=$2 burst=$3 cburst=$3 quantum=$4 scale=$5 root_fallback=$6 qos_mode=$(qos_mode)"
        exit 0 ;;
    qdisc_caps)
        # v5.20 只读: 低延迟兜底链的当前决策(读 run/qdisc_caps.json, 不调用 tc)
        _dl=false; default_leaf_aqm_enabled && _dl=true
        echo "chosen=$(lowlat_chosen) chain=$(lowlat_chain | tr ' ' ',') default_chain=$(lowlat_chain_default | tr ' ' ',') tc_leaf_aqm=$(leaf_aqm_mode) default_leaf_aqm=$_dl"
        exit 0 ;;
    *)
        echo "Usage: tc_manager.sh {init|set_limit|set_delay|set_sqm|global_shaper|global_shaper_tune|verify_budget|vector_express|remove|restore|ensure_ingress|ensure_class|set_uplink_police|cleanup}"
        echo ""
        _tcm_root=$(CDPATH='' cd -P -- "$(dirname -- "$0")/.." 2>/dev/null && pwd -P)
        _tcm_ver=""
        for _tcm_p in "${_tcm_root:+$_tcm_root/module.prop}" "/data/local/hnc/module.prop" "/data/adb/modules/hotspot_net_ctl/module.prop"; do
            [ -n "$_tcm_p" ] && [ -f "$_tcm_p" ] || continue
            _tcm_ver=$(sed -n '/^version=/{s/^version=//p;q;}' "$_tcm_p" 2>/dev/null | tr -d ' \t\r\n"')
            [ -n "$_tcm_ver" ] && break
        done
        echo "HNC ${_tcm_ver:-v6.1}: Orthogonal skb->mark [31:16] HTB/AQM + dual-stack ingress police + serialized snapshot"
        echo ""
        echo "验证限速命令："
        echo "  tc qdisc show dev \$IFACE"
        echo "  tc class show dev \$IFACE"
        echo "  tc filter show dev \$IFACE ingress"
        echo "  tc filter show dev ifb0"
        echo "  tc -s class show dev ifb0      # 查看上传流量字节数"
        echo "  iptables -t mangle -L HNC_MARK -nv"
        exit 1 ;;
esac
