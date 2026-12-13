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
# rc3.1.30 Bug B 修复 · restore 时用 devices.json 的实时 IP, rules.json 只作 fallback
# devices.json 由 hotspotd C daemon 实时维护 (netlink RTGRP_NEIGH),
# rules.json 里的 ip 字段可能是上次会话的旧值 · 手机热点 NAT 段每次随机.
DEVICES_FILE=$HNC_DIR/data/devices.json
LOG=$HNC_DIR/logs/tc.log

# hotfix17.3: force stable system iproute2 binaries.
# KSU/SukiSU shells may resolve `tc` to a busybox/toybox implementation; probes
# showed /system/bin/tc accepts root HTB/netem on MIUI14 while the runtime path did not.
TC_BIN=${TC_BIN:-}
IP_BIN=${IP_BIN:-}
if [ -z "$TC_BIN" ]; then
    for _tc in "$HNC_DIR/bin/hnc_tc" "$HNC_DIR/bin/tc" /system/bin/tc /vendor/bin/tc /system/xbin/tc; do
        [ -x "$_tc" ] && { TC_BIN="$_tc"; break; }
    done
    [ -z "$TC_BIN" ] && TC_BIN=$(command -v tc 2>/dev/null || echo tc)
fi
if [ -z "$IP_BIN" ]; then
    for _ip in "$HNC_DIR/bin/hnc_ip" /system/bin/ip /vendor/bin/ip /system/xbin/ip; do
        [ -x "$_ip" ] && { IP_BIN="$_ip"; break; }
    done
    [ -z "$IP_BIN" ] && IP_BIN=$(command -v ip 2>/dev/null || echo ip)
fi
tc() { "$TC_BIN" "$@"; }
ip() { "$IP_BIN" "$@"; }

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
UPLINK_LOG_ONCE="$HNC_DIR/run/uplink_unsupported_logged"

# hotfix17.5: QoS profile for MIUI/root-HTB fallback.
# compat   = safer bursts, better compatibility with Android Wi-Fi drivers.
# precise  = smaller burst/cburst, closer speed cap, may increase CPU/latency.
QOS_MODE_FILE="$HNC_DIR/run/tc_qos_mode"
QOS_FALLBACK_MARKER="$HNC_DIR/run/tc_qos_fallback"
QOS_SCALE_FILE="$HNC_DIR/run/tc_qos_scale"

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

qos_mode_raw() {
    local v
    v=$(cat "$QOS_MODE_FILE" 2>/dev/null | head -1 | tr -d '\r\n ' | tr 'A-Z' 'a-z')
    [ -n "$v" ] || v=$(json_top_string tc_qos_mode | tr -d '\r\n ' | tr 'A-Z' 'a-z')
    case "$v" in
        precise|precision|strict|accurate) echo precise ;;
        compat|compatible|safe|balance|balanced|"") echo compat ;;
        *) echo compat ;;
    esac
}

qos_mode() { qos_mode_raw; }

# hotfix17.6: root-HTB fallback rate calibration.
# Android Wi-Fi root HTB can report higher real throughput than configured rate
# because of driver/airtime buffering and speed-test bursts. The calibration scale
# is only applied when root HTB fallback is active, so normal full-path devices are
# unaffected.
qos_scale_raw() {
    local v
    v=$(cat "$QOS_SCALE_FILE" 2>/dev/null | head -1 | tr -d '\r\n %')
    [ -n "$v" ] || v=$(json_top_string tc_qos_scale | tr -d '\r\n %')
    case "$v" in
        ''|*[!0-9]*) v=100 ;;
    esac
    [ "$v" -lt 50 ] && v=50
    [ "$v" -gt 120 ] && v=120
    echo "$v"
}
qos_scale_percent() { qos_scale_raw; }

qos_root_fallback_active() {
    [ -f "$QOS_FALLBACK_MARKER" ] && return 0
    [ -f "$CAP_FILE" ] && grep -Eq '"downlink_mode"[[:space:]]*:[[:space:]]*"(root_htb|htb_root)"|"qos_fallback_required"[[:space:]]*:[[:space:]]*true' "$CAP_FILE" 2>/dev/null && return 0
    return 1
}

qos_effective_mbps_for_downlink() {
    local requested=${1:-0} scale mode saved
    mode=$(qos_mode)
    saved=$(cat "$QOS_SCALE_FILE" 2>/dev/null | head -1 | tr -d '\r\n %')
    [ -n "$saved" ] || saved=$(json_top_string tc_qos_scale 2>/dev/null | tr -d '\r\n %')
    scale=$(qos_scale_percent)
    # Precise mode defaults to 85% only when user has not saved a scale.
    if qos_root_fallback_active; then
        if [ -z "$saved" ] && [ "$mode" = "precise" ]; then
            scale=85
        fi
        awk -v v="$requested" -v s="$scale" 'BEGIN{printf "%.6f", (v+0)*s/100}'
    else
        awk -v v="$requested" 'BEGIN{printf "%.6f", v+0}'
    fi
}

qos_mark_root_fallback() {
    mkdir -p "$HNC_DIR/run" 2>/dev/null || true
    echo root_htb > "$QOS_FALLBACK_MARKER" 2>/dev/null || true
}
qos_clear_root_fallback() { rm -f "$QOS_FALLBACK_MARKER" 2>/dev/null || true; }

sqm_mode_raw() {
    local v
    v=$(cat "$SQM_MODE_FILE" 2>/dev/null | head -1 | tr -d '\r\n ' | tr 'A-Z' 'a-z')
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
    local key=$1
    [ -f "$CAP_FILE" ] || return 1
    tr -d '\n' < "$CAP_FILE" 2>/dev/null \
        | grep -oE '"'"$key"'"[[:space:]]*:[[:space:]]*"[^"]*"' 2>/dev/null \
        | head -1 \
        | sed 's/^[^:]*:[[:space:]]*"//; s/"$//'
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

# Android 16 系统 tc 不接受 qdisc show ... parent，部分 ROM 也不接受
# class show ... classid。完整读取后按字段精确匹配，避免把 1:50 认成 1:5。
# 读取失败必须和「命令成功但设备没有该队列」分开。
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

tc_ingress_dump() {
    local dev=$1 dump ok=0
    tc_valid_iface "$dev" || return 2
    if dump=$(tc filter show dev "$dev" ingress 2>/dev/null); then
        [ -z "$dump" ] || { printf '%s\n' "$dump"; return 0; }
        ok=1
    fi
    if dump=$(tc filter show dev "$dev" parent ffff: 2>/dev/null); then
        printf '%s\n' "$dump"
    elif [ "$ok" != 1 ]; then
        return 2
    fi
}

# 接口名必须完整匹配，不能把指向 ifb01 或 ifb1 的重定向当作 ifb0。
# 仅凭共享 IFB 上存在历史 class 无法确认本接口的上行数据路径。
tc_has_ifb_redirect() {
    local dump
    dump=$(tc_ingress_dump "$1") || return 2
    printf '%s\n' "$dump" | awk -v ifb="$IFB_IFACE" '
        $1=="filter"{proto=""; for(i=2;i<NF;i++) if($i=="protocol") proto=$(i+1)}
        tolower($0) ~ ("mirred.*redirect.*[[:space:]]" ifb "([[:space:])]|$)") {
            if(proto=="all") all=1
            if(proto=="ip") ip=1
            if(proto=="ipv6") ip6=1
        }
        END{exit !(all || (ip && ip6))}'
}

tc_ifb_up() {
    ip link show dev "$IFB_IFACE" 2>/dev/null | grep -Eq '<([^>]*,)?UP(,|>)'
}

tc_ifb_path_ready() {
    local dump
    tc_ifb_up || return 1
    dump=$(tc_dump_dev qdisc "$IFB_IFACE") || return 1
    printf '%s\n' "$dump" | grep -Eq '^qdisc htb 1: root( |$)' &&
        class_exists "$IFB_IFACE" 1 && tc_has_ifb_redirect "$1"
}

# 旧版 tc 在 delay=0 时完全省略 jitter。只保护本次实际写入的弱网叶子，
# 普通 netem 占位仍可按带宽调整。记录仅用于防覆盖，不是内核生效证明。
netem_remember() {
    local dev=$1 cid=$2 delay=$3 jitter=$4 loss=$5 idx marker
    tc_valid_iface "$dev" || return 1
    marker="$HNC_DIR/run/tc_netem_$dev.$cid"
    if ! gt0 "$delay" && ! gt0 "$jitter" && ! gt0 "$loss"; then
        rm -f "$marker" 2>/dev/null
        return $?
    fi
    idx=$(tc_ifindex "$dev") || idx=-
    printf '%s %s %s %s\n' "$idx" "$delay" "$jitter" "$loss" > "$marker.tmp.$$" &&
        mv -f "$marker.tmp.$$" "$marker" && return 0
    rm -f "$marker.tmp.$$" 2>/dev/null
    return 1
}

netem_remembered() {
    local dev=$1 cid=$2 old delay jitter loss idx marker
    tc_valid_iface "$dev" || return 1
    marker="$HNC_DIR/run/tc_netem_$dev.$cid"
    [ -f "$marker" ] && read -r old delay jitter loss < "$marker" || return 1
    idx=$(tc_ifindex "$dev") || idx=-
    [ "$idx" = "$old" ] || return 1
    case "$delay$jitter$loss" in ''|*[!0-9.]*) return 1 ;; esac
    printf '%s %s %s\n' "$delay" "$jitter" "$loss"
}

leaf_has_active_netem() {
    local dev=$1 class_id=$2 line
    # 未读到可信状态时不可替换未知的叶子。
    line=$(tc_leaf "$dev" "$class_id") || return 0
    case "$line" in 'qdisc netem '*) ;; *) return 1 ;; esac
    if printf '%s\n' "$line" | awk '
        {for(i=1;i<NF;i++){
            if($i=="loss" && ($(i+1)+0>0 || ($(i+1)=="random" && $(i+2)+0>0))) exit 0
            if($i=="delay" && ($(i+1)+0>0 || ($(i+2) ~ /(ns|us|ms|s)$/ && $(i+2)+0>0))) exit 0
        }}
        {exit 1}'; then return 0; fi
    netem_remembered "$dev" "$class_id" | awk '{if($1+0==0 && $2+0>0) hidden=1} END{exit !hidden}'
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
    dump=$(tc_dump_dev qdisc "$dev") || return 1
    printf '%s\n' "$dump" | awk -v p="1:$cid" -v a="$primary:" -v b="$alt:" -v k="$wanted" -v force="$force" '
        $1=="qdisc" {
            parent=""
            for(i=3;i<NF;i++) if($i=="parent") parent=$(i+1)
            if(parent==p){current=$3; kind=$2}
            else used[$3]=1
        }
        END {
            chosen=a
            if(current==a && (kind!=k || force=="new")) chosen=b
            if(current==b && kind==k && force!="new") chosen=b
            if(used[chosen]) exit 1
            sub(/:$/,"",chosen); print chosen
        }'
}

tc_leaf_matches() {
    local line
    line=$(tc_leaf "$1" "$2") || return 1
    case "$line" in "qdisc $4 $3:"|"qdisc $4 $3: "*) return 0 ;; esac
    return 1
}

sqm_leaf_replace() {
    local dev=$1 class_id=$2 leaf_handle=$3 kind=${4:-}
    [ -n "$kind" ] || kind=$(sqm_preferred_leaf)
    lowlat_leaf_set "$dev" "1:$class_id" "$leaf_handle" "$kind"
}

netem_leaf_replace_zero() {
    local dev=$1 class_id=$2 leaf_handle=$3 lim current
    subclasses_own_class "$dev" "$class_id" && return 0
    leaf_handle=$(tc_leaf_handle "$dev" "$class_id" "$leaf_handle" netem) || return 1
    lim=$(netem_limit_pkts 0 0 0)
    if tc qdisc replace dev "$dev" parent "1:$class_id" handle "${leaf_handle}:" netem delay 0ms limit "$lim" 2>/dev/null ||
        tc qdisc add dev "$dev" parent "1:$class_id" handle "${leaf_handle}:" netem delay 0ms limit "$lim" 2>/dev/null; then
        current=$(tc_leaf "$dev" "$class_id") || return 1
        case "$current" in
            "qdisc netem $leaf_handle: "*) netem_verify "$dev" "$class_id" 0 0 0; return $? ;;
        esac
    else
        current=$(tc_leaf "$dev" "$class_id") || return 1
    fi
    # HTB-only 内核可保留内建 FIFO，不把仍在的 AQM 当成已关闭。
    case "$current" in ''|'qdisc pfifo '*|'qdisc bfifo '*) return 0 ;; esac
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

# lowlat_leaf_set <dev> <parent 1:N> <handle 不带冒号> [chain] [add|replace]
# 成功: LOWLAT_APPLIED=<kind>, return 0。链上全失败 return 1(不碰 pfifo)。
lowlat_leaf_set() {
    local dev=$1 parent=$2 primary=$3 chain=${4:-} op=${5:-replace} k handle
    LOWLAT_APPLIED=""
    subclasses_own_class "$dev" "${parent#1:}" && return 0  # v5.40: 子类持有叶子
    [ -n "$chain" ] || chain=$(lowlat_chain)
    for k in $chain; do
        handle=$(tc_leaf_handle "$dev" "${parent#1:}" "$primary" "$k") || return 1
        case "$k" in
            cake)
                tc qdisc "$op" dev "$dev" parent "$parent" handle "${handle}:" cake besteffort 2>/dev/null \
                    || tc qdisc "$op" dev "$dev" parent "$parent" handle "${handle}:" cake 2>/dev/null \
                    || continue ;;
            fq_codel)
                tc qdisc "$op" dev "$dev" parent "$parent" handle "${handle}:" fq_codel target 5ms interval 100ms quantum 1514 limit 1024 2>/dev/null \
                    || tc qdisc "$op" dev "$dev" parent "$parent" handle "${handle}:" fq_codel 2>/dev/null \
                    || continue ;;
            fq)
                tc qdisc "$op" dev "$dev" parent "$parent" handle "${handle}:" fq 2>/dev/null || continue ;;
            sfq)
                tc qdisc "$op" dev "$dev" parent "$parent" handle "${handle}:" sfq perturb 10 2>/dev/null || continue ;;
            *) continue ;;
        esac
        tc_leaf_matches "$dev" "${parent#1:}" "$handle" "$k" || return 1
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
#   auto: 仅当 qdisc_caps chosen ∈ {cake, fq_codel} 时开(sfq/fq 不做默认叶子)
#   on  : 链上任一可用即开; off: 保持旧 netem 占位
# 用户配了真实延迟/抖动/丢包时叶子一律是 netem(ensure_device_class/set_netem_only 保证)。
leaf_aqm_mode() {
    local v
    v=$(cat "$LEAF_AQM_FILE" 2>/dev/null | head -1 | tr -d '\r\n ' | tr 'A-Z' 'a-z')
    [ -n "$v" ] || v=$(json_top_string tc_leaf_aqm 2>/dev/null | tr -d '\r\n ' | tr 'A-Z' 'a-z')
    [ -n "$v" ] || v=$(tr -d '\n' 2>/dev/null < "$RULES_FILE" | sed -nE 's/.*"tc_leaf_aqm"[[:space:]]*:[[:space:]]*(true|false).*/\1/p' | head -1)
    case "$v" in
        on|true|1|yes) echo on ;;
        off|false|0|no|netem) echo off ;;
        *) echo auto ;;
    esac
}
default_leaf_aqm_enabled() {
    case "$(leaf_aqm_mode)" in
        off) return 1 ;;
        on) return 0 ;;
    esac
    case "$(lowlat_chosen)" in cake|fq_codel) return 0 ;; esac
    return 1
}

leaf_qdisc_kind_exact() {
    tc_leaf "$1" "$2" | awk '$1=="qdisc"{print $2; exit}'
}
leaf_is_lowlat() {
    local kind
    kind=$(leaf_qdisc_kind_exact "$1" "$2")
    case "$kind" in cake|fq_codel|fq|sfq) return 0 ;; esac
    return 1
}

cap_bool_value() {
    local key=$1
    [ -f "$CAP_FILE" ] || return 1
    if grep -Eq "\"${key}\"[[:space:]]*:[[:space:]]*true" "$CAP_FILE" 2>/dev/null; then
        echo true
        return 0
    fi
    if grep -Eq "\"${key}\"[[:space:]]*:[[:space:]]*false" "$CAP_FILE" 2>/dev/null; then
        echo false
        return 0
    fi
    return 1
}

tc_htb_supported_runtime() {
    local v
    v=$(cap_bool_value tc_htb 2>/dev/null || echo unknown)
    [ "$v" = "false" ] && return 1
    return 0
}

tc_netem_supported_runtime() {
    local v
    v=$(cap_bool_value tc_netem 2>/dev/null || echo unknown)
    [ "$v" = "false" ] && return 1
    return 0
}

tc_limit_supported_runtime() {
    tc_htb_supported_runtime
}

tc_delay_supported_runtime() {
    tc_htb_supported_runtime && tc_netem_supported_runtime
}

log_tc_unsupported_once() {
    local where=${1:-tc} kind=${2:-tc}
    mkdir -p "$HNC_DIR/run" 2>/dev/null || true
    local once="$HNC_DIR/run/${kind}_unsupported_logged"
    if [ ! -f "$once" ]; then
        log "$where: $kind unsupported by capabilities; skip tc operation and return fast"
        echo 1 > "$once" 2>/dev/null || true
    fi
}

cap_uplink_value() {
    [ -f "$CAP_FILE" ] || return 1
    if grep -q '"uplink_supported"[[:space:]]*:[[:space:]]*true' "$CAP_FILE" 2>/dev/null; then
        echo true
        return 0
    fi
    if grep -q '"uplink_supported"[[:space:]]*:[[:space:]]*false' "$CAP_FILE" 2>/dev/null; then
        echo false
        return 0
    fi
    return 1
}

uplink_supported_runtime() {
    [ -f "$UPLINK_MARKER" ] && return 1
    local v
    v=$(cap_uplink_value 2>/dev/null || echo unknown)
    [ "$v" = "false" ] && return 1
    # Unknown keeps legacy best-effort behavior so older installs without capabilities.json still work.
    return 0
}

# rc18: capability_probe records uplink_mode = ifb_htb | police | unsupported.
# When IFB/mirred is unavailable but tc supports ingress `police`, we can still
# rate-limit uplink per client (ingress police by src IP, no IFB needed).
cap_uplink_mode_value() {
    [ -f "$CAP_FILE" ] || return 1
    sed -n 's/.*"uplink_mode"[[:space:]]*:[[:space:]]*"\([a-z_]*\)".*/\1/p' "$CAP_FILE" 2>/dev/null | head -1
}

log_uplink_unsupported_once() {
    local where=${1:-tc}
    mkdir -p "$HNC_DIR/run" 2>/dev/null || true
    if [ ! -f "$UPLINK_MARKER" ]; then
        local now
        now=$(date +%s 2>/dev/null || echo 0)
        printf '%s\n' "{\"ifb_unsupported\":true,\"since\":$now,\"reason\":\"capability_probe uplink_supported=false\"}" > "$UPLINK_MARKER" 2>/dev/null || true
    fi
    if [ ! -f "$UPLINK_LOG_ONCE" ]; then
        log "$where: uplink unsupported by capabilities; skip IFB/mirred and use downlink-only / egress-only mode"
        echo 1 > "$UPLINK_LOG_ONCE" 2>/dev/null || true
    fi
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
    awk -v v="${1:-0}" 'BEGIN{exit !(v+0 > 0)}'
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
# run/app_qos.state 每行 "<dev> <class_id>"(apply_app_qos.sh 维护)。文件不存在
# (默认 = 没有设备开)时只做一次文件判断, 不发任何 tc 命令 —— 关闭时命令序列
# 与 v5.29 逐条一致(test/unit/test_v530_app_qos.sh 对照 golden)。
APP_QOS_STATE="$HNC_DIR/run/app_qos.state"
APP_LIMITS_DEVS="$HNC_DIR/run/app_limits.devs"
app_qos_owns_class() {
    [ -f "$APP_QOS_STATE" ] || return 1
    grep -qx "$1 $2" "$APP_QOS_STATE" 2>/dev/null
}
app_limits_owns_class() {
    [ -f "$APP_LIMITS_DEVS" ] || return 1
    grep -qx "$1 $2" "$APP_LIMITS_DEVS" 2>/dev/null
}
subclasses_own_class() {
    app_qos_owns_class "$1" "$2" && return 0
    app_limits_owns_class "$1" "$2" && return 0
    return 1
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
        local kbps; kbps=$(awk -v v="$mbps" 'BEGIN{printf "%d", v*1000 + 0.5}')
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
    IFS= read -r idx 2>/dev/null < "${HNC_SYS_NET:-/sys/class/net}/$dev/ifindex" || return 0
    case "$idx" in ''|0|*[!0-9]*) return 0 ;; esac
    snapshot="$HNC_DIR/run/tc_class_before_$dev.$idx"
    [ ! -f "$snapshot" ] || return 0
    dump=$(tc class show dev "$dev" 2>/dev/null) || return 0
    printf '%s\n' "$dump" | awk '$1=="class" {print $3}' > "$snapshot.tmp.$$" &&
        mv -f "$snapshot.tmp.$$" "$snapshot" || rm -f "$snapshot.tmp.$$"
}

# 在 OEM 预装的 HTB 根下仅跟踪成功 add 的 class，change 不接管存量。
# ifindex 与标记一起保存，重建接口或删除设备后旧记录立即失效。
tc_class_owner() {
    local dev=$1 cid=${2#1:} idx marker
    case "$cid" in ''|*[!0-9]*) return 0 ;; esac
    IFS= read -r idx 2>/dev/null < "${HNC_SYS_NET:-/sys/class/net}/$dev/ifindex" || return 0
    case "$idx" in ''|0|*[!0-9]*) return 0 ;; esac
    marker="$HNC_DIR/run/tc_class_owned_$dev.$idx.$cid"
    if [ "$3" = add ]; then
        printf '%s\n' "$cid" > "$marker" 2>/dev/null || log "WARN: cannot record HTB class 1:$cid on $dev"
    else
        rm -f "$marker" 2>/dev/null
    fi
    return 0
}

# HTB class add-or-change（幂等）
tc_class_set() {
    local dev=$1 parent=$2 classid=$3; shift 3
    tc class change dev "$dev" parent "$parent" classid "$classid" htb "$@" 2>/dev/null && return 0
    tc class add   dev "$dev" parent "$parent" classid "$classid" htb "$@" 2>/dev/null && { tc_class_owner "$dev" "$classid" add; return 0; }
    return 1
}

# fw mark filter（备用，prio=1）
tc_filter_fw_set() {
    local dev=$1 mark=$2 flowid=$3
    local handle_spec="${mark}/${DEV_MARK_MASK}"
    if [ -z "$HNC_TEST_MODE" ]; then
        tc filter del dev "$dev" parent 1: protocol all pref "$FILTER_PRIO_FW" handle "$handle_spec" fw 2>/dev/null || true
        tc filter del dev "$dev" parent 1: protocol ip pref "$FILTER_PRIO_FW" handle "$handle_spec" fw 2>/dev/null || true
        tc filter del dev "$dev" parent 1: protocol ipv6 pref 3 handle "$handle_spec" fw 2>/dev/null || true
        if tc filter add dev "$dev" parent 1: protocol all pref "$FILTER_PRIO_FW" handle "$handle_spec" fw flowid "$flowid" 2>/dev/null; then
            return 0
        fi
        tc filter add dev "$dev" parent 1: protocol ip pref "$FILTER_PRIO_FW" handle "$handle_spec" fw flowid "$flowid" 2>/dev/null || return 1
        tc filter add dev "$dev" parent 1: protocol ipv6 pref 3 handle "$handle_spec" fw flowid "$flowid" 2>/dev/null || true
        return 0
    fi
    tc filter del dev "$dev" parent 1: protocol all pref "$FILTER_PRIO_FW" handle "$handle_spec" fw 2>/dev/null || true
    if tc filter add dev "$dev" parent 1: protocol all pref "$FILTER_PRIO_FW" handle "$handle_spec" fw \
        flowid "$flowid" 2>/dev/null; then
        return 0
    fi
    log_error "fw filter add failed on $dev mark=$handle_spec flowid=$flowid"
    return 1
}

# u32 dst IP filter（下载方向：热点→设备，按 dst IP 分类）
# 关键：不依赖 iptables mark，捕获所有协议（TCP/UDP/QUIC）
# v3.3.4：删除了原 IPv6 u32 分支——原代码用 $ip（IPv4 地址）做 "ip6 dst $ip/128"
#         永远不可能匹配，是静默失败的死代码。IPv6 流量现在完全靠 fw mark filter
#         （由 tc_filter_fw_set 注册）配合 iptables_manager.sh 的 CONNMARK 路径分类。
tc_filter_u32_dst() {
    local dev=$1 prio=$2 ip=$3 flowid=$4
    [ -z "$ip" ] && return 0
    tc filter del dev "$dev" parent 1: prio "$prio" 2>/dev/null || true
    tc filter add dev "$dev" parent 1: protocol ip prio "$prio" u32 \
        match ip dst "$ip/32" flowid "$flowid" 2>/dev/null \
        && log "u32 dst $ip → $flowid on $dev"
}

# u32 src IP filter（上传方向：设备→ifb0，按 src IP 分类）
# 核心修复：替代 fw mark，解决 mirred redirect 时序问题
# v3.3.4：同样删除了假的 IPv6 分支
tc_filter_u32_src() {
    local dev=$1 prio=$2 ip=$3 flowid=$4
    [ -z "$ip" ] && return 0
    tc filter del dev "$dev" parent 1: prio "$prio" 2>/dev/null || true
    tc filter add dev "$dev" parent 1: protocol ip prio "$prio" u32 \
        match ip src "$ip/32" flowid "$flowid" 2>/dev/null \
        && log "u32 src $ip → $flowid on $dev"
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
class_exists() {
    local line
    line=$(tc_class_line "$1" "$2") || return 2
    [ -n "$line" ]
}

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
    local class_line saved_rate="" class_present=0
    class_line=$(tc_class_line "$dev" "$class_id") || return 1
    if [ -n "$class_line" ]; then
        class_present=1
        saved_rate=$(printf '%s\n' "$class_line" | awk '{for(i=4;i<NF;i++) if($i=="rate"){print $(i+1);exit}}')
    fi

    # 2. class 生命周期: 已存在就 change, 不存在才 add。绝不在 ensure 路径 del class。
    local use_rate="${saved_rate:-$DEFAULT_RATE}"
    local use_burst; use_burst=$(qos_class_burst_for_rate "$use_rate")
    if [ "$class_present" = 1 ] && { [ "${4:-}" = keep_rate ] || [ -z "$saved_rate" ]; }; then
        # 调整弱网只改叶子。部分 ROM 的 tc 不支持 classid 查询，读不到
        # rate 时强刷 DEFAULT_RATE 会把既有限速意外重置为 1000 Mbit。
        :
    elif [ "$class_present" = "1" ]; then
        if tc class change dev "$dev" parent 1:1 classid "1:$class_id" \
            htb rate "$use_rate" ceil "$use_rate" burst "$use_burst" cburst "$use_burst" 2>/dev/null; then
            log "  Updated class 1:$class_id on $dev (rate=$use_rate, no rebuild)"
        else
            # hotfix17.4: root qdisc may have been restored to mq after class was
            # observed. Rebuild HTB once and retry before failing.
            if [ "$dev" != "$IFB_IFACE" ] && ensure_egress_htb_ready "$dev" "ensure_device_class_change" && \
                tc class change dev "$dev" parent 1:1 classid "1:$class_id" \
                    htb rate "$use_rate" ceil "$use_rate" burst "$use_burst" cburst "$use_burst" 2>/dev/null; then
                log "  Updated class 1:$class_id on $dev after HTB self-heal"
            else
                log_error "ensure_device_class: class change failed dev=$dev class=1:$class_id (kept existing class, no del+add)"
                return 1
            fi
        fi
    else
        if [ "$dev" != "$IFB_IFACE" ]; then
            ensure_egress_htb_ready "$dev" "ensure_device_class" || return 1
        fi
        if tc class add dev "$dev" parent 1:1 classid "1:$class_id" \
            htb rate "$use_rate" ceil "$use_rate" burst "$use_burst" cburst "$use_burst" 2>/dev/null; then
            tc_class_owner "$dev" "$class_id" add
            log "  Created class 1:$class_id on $dev (rate=$use_rate)"
        else
            if [ "$dev" != "$IFB_IFACE" ] && ensure_egress_htb_ready "$dev" "ensure_device_class_retry" && \
                tc class add dev "$dev" parent 1:1 classid "1:$class_id" \
                    htb rate "$use_rate" ceil "$use_rate" burst "$use_burst" cburst "$use_burst" 2>/dev/null; then
                tc_class_owner "$dev" "$class_id" add
                log "  Created class 1:$class_id on $dev after HTB self-heal"
            else
                log_error "ensure_device_class: class add failed dev=$dev class=1:$class_id"
                return 1
            fi
        fi
    fi

    # 3. leaf qdisc: v5.3 adds optional SQM leaf for delay-free classes.
    # Existing active netem must be preserved; real delay/jitter/loss still wins over SQM.
    # v5.30 T4: 应用感知 QoS 开着的设备, 叶子在 3 个子 class 上(apply_app_qos.sh), 这里不动。
    local leaf_kind; leaf_kind=$(sqm_preferred_leaf)
    if [ "${4:-}" = keep_rate ]; then
        : # 由弱网更新流程操作叶子
    elif subclasses_own_class "$dev" "$class_id"; then
        log "  Leaf of 1:$class_id managed by child classes (app_qos/app_limits), skip"
    elif leaf_has_active_netem "$dev" "$class_id"; then
        : # keep real netem as-is; set_netem_only owns delay parameters.
    elif [ "$leaf_kind" != "off" ]; then
        if sqm_leaf_replace "$dev" "$class_id" "$leaf_handle" "$leaf_kind"; then
            log "  Set leaf ${leaf_handle}: $leaf_kind for SQM mode=$(sqm_mode)"
        else
            log_error "ensure_device_class: SQM leaf $leaf_kind failed dev=$dev class=1:$class_id; fallback netem-0ms"
            if ! netem_leaf_replace_zero "$dev" "$class_id" "$leaf_handle"; then
                log_error "ensure_device_class: fallback netem leaf failed dev=$dev class=1:$class_id"
                return 1
            fi
        fi
    elif default_leaf_aqm_enabled && ! leaf_is_lowlat "$dev" "$class_id" && \
        lowlat_leaf_set "$dev" "1:$class_id" "$leaf_handle" "$(lowlat_chain_default)"; then
        # v5.20 tc_leaf_aqm: 无真实延迟时, 默认叶子用 AQM 替代 netem-0ms 占位(抗 bufferbloat)。
        # 已是 AQM 叶子则不重复 replace(避免清空队列); 链全失败落到下面的 netem 占位。
        log "  Set default leaf ${leaf_handle}: $LOWLAT_APPLIED (tc_leaf_aqm=$(leaf_aqm_mode))"
    elif leaf_is_lowlat "$dev" "$class_id" || leaf_has_netem "$dev" "$class_id"; then
        : # keep existing AQM leaf / netem-0ms placeholder.
    else
        if netem_leaf_replace_zero "$dev" "$class_id" "$leaf_handle"; then
            log "  Created leaf netem ${leaf_handle}: (delay 0ms placeholder)"
        else
            log_error "ensure_device_class: leaf netem add failed dev=$dev class=1:$class_id"
            return 1
        fi
    fi

    # 4. 创建 u32 filter (若有 IP)
    # rc30.13.1 fix: 上一版续行 `（若有 IP）` 没有 `#` 前缀, shell 把中文括号
    # 当成命令执行, 每次 ensure_device_class 都报 command not found 污染 stderr.
    # 还活着是因为没开 set -e. 合并进上一行注释即可.
    local u32_ok=0
    if [ -n "$ip" ] && [ "$ip" != "-" ] && [ "${ip#*:}" = "$ip" ]; then
        if [ "$direction" = "src" ]; then
            tc_filter_u32_src "$dev" "$prio" "$ip" "1:$class_id" && u32_ok=1 || \
                log_error "ensure_device_class: u32 src filter failed dev=$dev ip=$ip class=1:$class_id"
        else
            tc_filter_u32_dst "$dev" "$prio" "$ip" "1:$class_id" && u32_ok=1 || \
                log_error "ensure_device_class: u32 dst filter failed dev=$dev ip=$ip class=1:$class_id"
        fi
    fi

    # 5. 创建 fw 备用 filter。若没有 IP/u32,fw filter 是唯一分类路径,失败必须上报。
    if ! tc_filter_fw_set "$dev" "$mark" "1:$class_id"; then
        [ "$u32_ok" = "1" ] || return 1
    fi
    return 0
}

# 仅修改 class 的 rate/ceil/burst（不动 leaf qdisc）
# v3.3.5：cburst 必须和 burst 一起改，不然 cburst 永远是初始建 class 时的值
# v5.20: 可选第 5 参数 quantum。先带 quantum 下发; 个别魔改 tc 不认 quantum 时
# 退回旧参数(不带 quantum), 绝不因为 quantum 让限速整体失败。ceil 恒 = rate(硬上限)。
set_rate_only() {
    local dev=$1 class_id=$2 rate=$3 burst=$4 quantum=${5:-}
    if [ -n "$quantum" ]; then
        tc_class_set "$dev" 1:1 "1:$class_id" rate "$rate" ceil "$rate" burst "$burst" cburst "$burst" quantum "$quantum" && return 0
        log "set_rate_only: quantum $quantum rejected on $dev 1:$class_id; retry without quantum"
    fi
    tc_class_set "$dev" 1:1 "1:$class_id" rate "$rate" ceil "$rate" burst "$burst" cburst "$burst"
}

# v5.20: 限速参数计算(纯函数, 无 tc 调用), 供 set_limit 与 calc_class_args 自检共用。
# 用法: class_args_for <mbps> <down|up> → "effective_mbps rate burst quantum scale fallback"
# 校准比例(tc_qos_scale 100/85/75)语义: 只在 root-HTB 兜底激活时作用于下行;
# precise 模式且用户未保存比例时默认 85; 上行(ifb0/police)永不缩放。
class_args_for() {
    local mbps=${1:-0} dir=${2:-down} eff scale fb=false
    qos_root_fallback_active && fb=true
    if [ "$dir" = "down" ]; then
        eff=$(qos_effective_mbps_for_downlink "$mbps")
        scale=100
        if [ "$fb" = true ]; then
            local saved; saved=$(cat "$QOS_SCALE_FILE" 2>/dev/null | head -1 | tr -d '\r\n %')
            [ -n "$saved" ] || saved=$(json_top_string tc_qos_scale 2>/dev/null | tr -d '\r\n %')
            scale=$(qos_scale_percent)
            [ -z "$saved" ] && [ "$(qos_mode)" = "precise" ] && scale=85
        fi
    else
        eff=$(awk -v v="$mbps" 'BEGIN{printf "%.6f", v+0}')
        scale=100
    fi
    local q; q=$(quantum_for_rate "$eff")
    echo "$eff $(mbps_to_rate "$eff") $(burst_for_rate "$eff") ${q:--} $scale $fb"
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
                    delay=ms($(i+1))
                    jitter=($(i+2) ~ /^[0-9]+([.][0-9]+)?(ns|us|ms|s)$/ ? ms($(i+2)) : 0)
                } else if($i=="loss"){
                    v=($(i+1)=="random" ? $(i+2) : $(i+1))
                    if(v !~ /^[0-9]+([.][0-9]+)?%$/) exit 2
                    loss=v+0
                }
            }
            if(delay>10000 || jitter+0>5000 || loss>100) exit 2
            printf "%.6f %s %.8f\n",delay,(jitter=="-" ? "-" : sprintf("%.6f",jitter)),loss
            exit 0
        }
        {exit 2}'
}

# 快照只包含可安全传回 tc 的固定参数。未安装 class 和已有低延迟队列要区分。
netem_snapshot() {
    local dev=$1 cid=$2 cls leaf values delay jitter loss old kind
    cls=$(tc_class_line "$dev" "$cid") || return 2
    [ -n "$cls" ] || { echo absent; return 0; }
    leaf=$(tc_leaf "$dev" "$cid") || return 2
    case "$leaf" in
        'qdisc netem '*)
            values=$(tc_netem_values "$leaf") || return 2
            read -r delay jitter loss <<EOF
$values
EOF
            if [ "$jitter" = - ]; then
                jitter=0
                if old=$(netem_remembered "$dev" "$cid") && ! gt0 "${old%% *}"; then
                    old=${old#* }
                    jitter=${old%% *}
                fi
            fi
            awk -v d="$delay" -v j="$jitter" -v l="$loss" 'BEGIN{printf "netem %.10g %.10g %.10g\n",d,j,l}'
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
        'netem '*) printf '%s\n' "$1" | awk '{exit !($2+0>0 || $3+0>0 || $4+0>0)}' ;;
        *) return 1 ;;
    esac
}

netem_verify() {
    local dev=$1 cid=$2 d=$3 j=$4 l=$5 line values
    line=$(tc_leaf "$dev" "$cid") || return 1
    case "$line" in
        'qdisc netem '*) ;;
        *) ! gt0 "$d" && ! gt0 "$j" && ! gt0 "$l"; return $? ;;
    esac
    values=$(tc_netem_values "$line") || return 1
    # tc 的时间与百分比文本存在小数舍入，仍严格区分零与任何正数。
    printf '%s\n' "$values" | awk -v d="$d" -v j="$j" -v l="$l" '
        function close_to(a,b,e){return ((a+0>0)==(b+0>0) && a-b<=e && b-a<=e)}
        function time_ok(a,b){return close_to(a,b,b>=1000 ? 5 : 0.05)}
        {exit !(time_ok($1,d) && ($2=="-" || time_ok($2,j)) && close_to($3,l,0.001))}' || return 1
    case "$values" in *' - '*) if gt0 "$j"; then DELAY_VERIFY=applied; fi ;; esac
    return 0
}

set_netem_only() {
    local prev force=""
    # AOSP 在基础延迟为零时隐藏 jitter。清除时换 handle 后读回，
    # 以排除原叶子保留旧参数而命令却返回 0 的情况。
    if ! gt0 "$3" && ! gt0 "$4" && ! gt0 "$5" && prev=$(netem_remembered "$1" "$2") &&
        printf '%s\n' "$prev" | awk '{exit !($1+0==0 && $2+0>0)}'; then
        force=new
    fi
    apply_netem_leaf "$@" "$force" || return 1
    netem_verify "$@" || { log_error "netem readback mismatch on $1 1:$2"; return 1; }
    netem_remember "$@" || return 1
}

netem_restore_leaf() {
    local dev=$1 cid=$2 snapshot=$3 current kind d j l handle
    current=$(netem_snapshot "$dev" "$cid") || return 1
    [ "$snapshot" != "$current" ] || return 0
    case "$snapshot" in
        'netem '*)
            read -r kind d j l <<EOF
$snapshot
EOF
            set_netem_only "$dev" "$cid" "$d" "$j" "$l"
            ;;
        cake|fq_codel|fq|sfq)
            handle=$((cid+1000))
            [ "$dev" != "$IFB_IFACE" ] || handle=$((cid+2000))
            lowlat_leaf_set "$dev" "1:$cid" "$handle" "$snapshot" &&
                [ "$(leaf_qdisc_kind_exact "$dev" "$cid")" = "$snapshot" ] &&
                netem_remember "$dev" "$cid" 0 0 0 ;;
        absent|default)
            if netem_active "$current"; then set_netem_only "$dev" "$cid" 0 0 0 || return 1; fi
            netem_verify "$dev" "$cid" 0 0 0 ;;
        *) return 1 ;;
    esac
}

apply_netem_leaf() {
    local dev=$1 class_id=$2 delay_ms=${3:-0} jitter_ms=${4:-0} loss=${5:-0}
    if subclasses_own_class "$dev" "$class_id"; then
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
    local _rate_bps; _rate_bps=$(rate_to_bps "$(tc_class_rate "$dev" "$class_id")")
    args="$args limit $(netem_limit_pkts "$_rate_bps" "$delay_ms" "$jitter_ms")"

    # v5.3: clearing delay can safely return to SQM leaf if the user enabled it.
    local _zero_netem=0
    if ! gt0 "$delay_ms" && ! gt0 "$jitter_ms" && ! gt0 "$loss"; then
        _zero_netem=1
        local leaf_kind; leaf_kind=$(sqm_preferred_leaf)
        if [ "$leaf_kind" != "off" ]; then
            sqm_leaf_replace "$dev" "$class_id" "$leaf_handle" "$leaf_kind" && return 0
        fi
        # v5.20 tc_leaf_aqm: 清延迟后回到 AQM 默认叶子(而不是 netem-0ms 占位)
        if default_leaf_aqm_enabled; then
            leaf_is_lowlat "$dev" "$class_id" && return 0
            lowlat_leaf_set "$dev" "1:$class_id" "$leaf_handle" "$(lowlat_chain_default)" && return 0
        fi
    fi

    # 幂等：优先 replace，兼容当前 leaf 不是 netem 的 v5.3 SQM 情况。
    # shellcheck disable=SC2086
    leaf_handle=$(tc_leaf_handle "$dev" "$class_id" "$leaf_handle" netem "${6:-}") || return 1
    if tc qdisc replace dev "$dev" parent "1:$class_id" handle "${leaf_handle}:" netem $args 2>/dev/null; then
        tc_leaf_matches "$dev" "$class_id" "$leaf_handle" netem
        return $?
    fi
    # Android 上 tc 可能没有配套 normal.dist。先保留全部数字参数，
    # 改用内置均匀分布重试，避免删除原有叶子后才发现分布表不可用。
    case "$args" in
        *" distribution normal"*)
            args=$(printf '%s\n' "$args" | sed 's/ distribution normal//')
            # shellcheck disable=SC2086
            if tc qdisc replace dev "$dev" parent "1:$class_id" handle "${leaf_handle}:" netem $args 2>/dev/null; then
                log "set_netem_only: using built-in jitter distribution on $dev 1:$class_id"
                tc_leaf_matches "$dev" "$class_id" "$leaf_handle" netem
                return $?
            fi ;;
    esac
    # 旧 ROM 可能只支持 add。不能先删旧叶子再发现新参数不可用。
    # shellcheck disable=SC2086
    tc qdisc add dev "$dev" parent "1:$class_id" handle "${leaf_handle}:" netem $args 2>/dev/null &&
        tc_leaf_matches "$dev" "$class_id" "$leaf_handle" netem && return 0
    return 1
}

# rc18: re-tune the zero-delay netem placeholder's queue limit to match the
# class's actual rate (called from set_limit right after set_rate_only). Active
# delay/loss netem and SQM (fq_codel/cake) leaves are left untouched — they own
# their own queue management.
tune_leaf_netem_limit() {
    local dev=$1 class_id=$2 mbps=$3
    subclasses_own_class "$dev" "$class_id" && return 0  # v5.40
    leaf_has_netem "$dev" "$class_id" || return 0
    leaf_has_active_netem "$dev" "$class_id" && return 0
    local leaf_handle
    if [ "$dev" = "$IFB_IFACE" ]; then leaf_handle=$((class_id + 2000)); else leaf_handle=$((class_id + 1000)); fi
    leaf_handle=$(tc_leaf_handle "$dev" "$class_id" "$leaf_handle" netem) || return 1
    local bps; bps=$(awk -v m="${mbps:-0}" 'BEGIN{v=(m+0)*1000000; if(v<0)v=0; printf "%.0f\n", (v - (v % 1))}')
    tc qdisc change dev "$dev" parent "1:$class_id" handle "${leaf_handle}:" netem delay 0ms limit "$(netem_limit_pkts "$bps" 0 0)" 2>/dev/null || true
}

# ─── rc18: IFB-less uplink fallback via ingress police ───────────
# When capability_probe reports uplink_mode=police (IFB/mirred unavailable but
# tc `police` works — common on vendor wifi drivers / GKI without act_mirred),
# limit per-client uplink with an ingress police filter matched by src IP on the
# hotspot iface. No IFB redirect needed. Best-effort: any failure falls back to
# downlink-only (same as before this path existed). IPv4 + pure-IPv6 dual-stack.
ensure_ingress_qdisc() {
    local iface=$1
    tc qdisc show dev "$iface" 2>/dev/null | grep -qE 'qdisc (ingress|clsact) ffff:' && return 0
    tc qdisc add dev "$iface" handle ffff: ingress 2>/dev/null && return 0
    # clsact and ingress are mutually exclusive; if one already exists reuse it
    tc qdisc show dev "$iface" 2>/dev/null | grep -qE 'qdisc (ingress|clsact) ffff:'
}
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
    local _mid="$1"
    [ -n "$_mid" ] && [ -f "$RULES_FILE" ] || return 0
    tr -d '\r\n' < "$RULES_FILE" 2>/dev/null | awk -v want="$_mid" '
    {
        s = $0
        while (match(s, /"([0-9a-fA-F]{2}:){5}[0-9a-fA-F]{2}"[[:space:]]*:[[:space:]]*\{[^{}]*\}/)) {
            blk = substr(s, RSTART, RLENGTH)
            s = substr(s, RSTART + RLENGTH)
            if (match(blk, /"mark_id"[[:space:]]*:[[:space:]]*[0-9]+/)) {
                seg = substr(blk, RSTART, RLENGTH)
                sub(/.*:[[:space:]]*/, "", seg)
                if (seg == want) {
                    print tolower(substr(blk, 2, 17))
                    exit
                }
            }
        }
    }'
}

set_uplink_police() {
    local iface=$1 class_id=$2 ip=${3:-} rate=$4 hint_mac=${5:-}
    [ -n "$rate" ] || return 1
    local _mid; _mid=$(_mark_for_class_id "$class_id")
    local _dmark; _dmark=$(hnc_dev_mark_hex "$_mid") || return 1
    local pburst; pburst=$(police_burst_bytes "$rate")
    local _ing_parent; _ing_parent=$(_ingress_filter_parent "$iface")
    local prio=$((INGRESS_POLICE_PRIO_BASE + class_id))
    local prio6=$((INGRESS_POLICE_PRIO_BASE + 5000 + class_id))
    local prio_fw4=$((INGRESS_POLICE_PRIO_BASE + 6000 + class_id))
    local prio_fw6=$((INGRESS_POLICE_PRIO_BASE + 7000 + class_id))

    clear_uplink_police "$iface" "$class_id" "$_ing_parent"

    local _ip4="" _mac="" _direct_v6="" _v6 _n6_out _v6_list="" _seen_v6=" "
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

    local _any_ok=0
    if [ -n "$_ip4" ]; then
        # shellcheck disable=SC2086
        tc filter add dev "$iface" $_ing_parent protocol ip prio "$prio" u32             match ip src "$_ip4/32" police rate "$rate" burst "$pburst" mtu 65535 drop 2>/dev/null && _any_ok=1
    fi

    # 解析该客户端 MAC 并为所有全局单播 IPv6 邻居挂载 u32 ip6 src police
    if [ -z "$_mac" ] && [ -n "$_ip4" ] && [ -f "$DEVICES_FILE" ]; then
        _mac=$(tr -d '\r\n' < "$DEVICES_FILE" 2>/dev/null | awk -v t="$_ip4" '
            {
                s = $0
                while (match(s, /"[0-9a-fA-F:]{17}"[[:space:]]*:[[:space:]]*\{[^{}]*\}/)) {
                    blk = substr(s, RSTART, RLENGTH)
                    if (index(blk, "\"" t "\"") > 0) {
                        m = substr(blk, 2, 17)
                        print tolower(m); exit
                    }
                    s = substr(s, RSTART + RLENGTH)
                }
            }')
    fi
    if [ -z "$_mac" ] && [ -n "$_ip4" ] && command -v ip >/dev/null 2>&1; then
        _mac=$(ip -4 neigh show dev "$iface" to "$_ip4" 2>/dev/null | awk '{for(i=1;i<=NF;i++) if($i=="lladdr"){print tolower($(i+1)); exit}}')
    fi
    if [ -z "$_mac" ] && [ -z "$_ip4" ]; then
        _mac=$(_resolve_mac_by_mid "$_mid")
    fi

    if { [ -n "$_mac" ] || [ -n "$_direct_v6" ]; } && command -v ip >/dev/null 2>&1; then
        if ! _n6_out=$(ip -6 neigh show dev "$iface" 2>/dev/null) || { [ -z "$_n6_out" ] && [ -z "${HNC_TEST_MODE:-}" ]; }; then
            _n6_out=$(ip neigh show dev "$iface" 2>/dev/null)
        fi
        if [ -z "$_mac" ] && [ -n "$_direct_v6" ] && [ -n "$_n6_out" ]; then
            _mac=$(printf '%s\n' "$_n6_out" | awk -v t="$_direct_v6" 'tolower($1) == tolower(t) {for(i=2;i<NF;i++) if($i=="lladdr"){print tolower($(i+1)); exit}}')
        fi
        if [ -n "$_mac" ] && [ -n "$_n6_out" ]; then
            _v6_list=$(printf '%s\n' "$_n6_out" | awk -v m="$_mac" 'tolower($0) ~ ("lladdr " m) && $1 ~ /:/ && tolower($1) !~ /^(fe80:|ff)/ && $1 != "::1" && $1 != "::" && $NF != "FAILED" && $NF != "INCOMPLETE" {print $1}')
        fi
    fi
    if [ -z "$_v6_list" ] && [ -n "$_mac" ] && [ -f "$DEVICES_FILE" ]; then
        _v6_list=$(tr -d '\r\n' < "$DEVICES_FILE" 2>/dev/null | awk -v m="$_mac" '
            {
                s = tolower($0)
                if (match(s, "\"" tolower(m) "\"[[:space:]]*:[[:space:]]*\\{[^{}]*\\}")) {
                    blk = substr(s, RSTART, RLENGTH)
                    while (match(blk, /"[0-9a-f:]{3,39}"/)) {
                        cand = substr(blk, RSTART + 1, RLENGTH - 2)
                        if (cand ~ /:/ && cand != tolower(m) && cand !~ /^(fe80:|ff)/ && cand != "::1" && cand != "::") print cand
                        blk = substr(blk, RSTART + RLENGTH)
                    }
                }
            }')
    fi
    for _v6 in $_direct_v6 $_v6_list; do
        [ -n "$_v6" ] || continue
        case "$_seen_v6" in *" $_v6 "*) continue ;; esac
        _seen_v6="${_seen_v6}${_v6} "
        # shellcheck disable=SC2086
        tc filter add dev "$iface" $_ing_parent protocol ipv6 prio "$prio6" u32             match ip6 src "${_v6}/128" police rate "$rate" burst "$pburst" mtu 65535 drop 2>/dev/null && _any_ok=1 || true
    done

    # 若既无 IPv4、又无 MAC、又无 IPv6 地址, 拒绝空挂假成功
    [ -n "$_ip4" ] || [ -n "$_mac" ] || [ "$_seen_v6" != " " ] || return 1

    # 双栈正交 fw 掩码兜底 (配合 pref 1 clsact L2 MAC 打标器覆盖临时 IPv6 轮换!)
    # shellcheck disable=SC2086
    tc filter add dev "$iface" $_ing_parent protocol ip prio "$prio_fw4"         handle "${_dmark}/${DEV_MARK_MASK}" fw police rate "$rate" burst "$pburst" mtu 65535 drop 2>/dev/null && _any_ok=1 || true
    # shellcheck disable=SC2086
    tc filter add dev "$iface" $_ing_parent protocol ipv6 prio "$prio_fw6"         handle "${_dmark}/${DEV_MARK_MASK}" fw police rate "$rate" burst "$pburst" mtu 65535 drop 2>/dev/null && _any_ok=1 || true

    [ "$_any_ok" = 1 ]
}

clear_uplink_police() {
    local iface=$1 class_id=$2 _ing_parent=${3:-}
    if [ -z "$_ing_parent" ]; then
        if [ -z "${HNC_TEST_MODE:-}" ]; then
            _ing_parent=$(_ingress_filter_parent "$iface")
        else
            _ing_parent="parent ffff:"
        fi
    fi
    local prio=$((INGRESS_POLICE_PRIO_BASE + class_id))
    local prio6=$((INGRESS_POLICE_PRIO_BASE + 5000 + class_id))
    local prio_fw4=$((INGRESS_POLICE_PRIO_BASE + 6000 + class_id))
    local prio_fw6=$((INGRESS_POLICE_PRIO_BASE + 7000 + class_id))
    local nprio=$((20000 + class_id))
    local nprio6=$((25000 + class_id))
    local nprio_fw4=$((26000 + class_id))
    local nprio_fw6=$((27000 + class_id))
    # shellcheck disable=SC2086
    tc filter del dev "$iface" $_ing_parent protocol ip prio "$prio" 2>/dev/null || true
    if [ -z "${HNC_TEST_MODE:-}" ]; then
        # shellcheck disable=SC2086
        tc filter del dev "$iface" $_ing_parent protocol ipv6 prio "$prio6" 2>/dev/null || true
        # shellcheck disable=SC2086
        tc filter del dev "$iface" $_ing_parent protocol ip prio "$prio_fw4" 2>/dev/null || true
        # shellcheck disable=SC2086
        tc filter del dev "$iface" $_ing_parent protocol ipv6 prio "$prio_fw6" 2>/dev/null || true
        # 兼容清理历史旧版 Go 原生下发的 20001..20100 与 25001..27100 ingress police
        # shellcheck disable=SC2086
        tc filter del dev "$iface" $_ing_parent protocol ip prio "$nprio" 2>/dev/null || true
        # shellcheck disable=SC2086
        tc filter del dev "$iface" $_ing_parent protocol ipv6 prio "$nprio6" 2>/dev/null || true
        # shellcheck disable=SC2086
        tc filter del dev "$iface" $_ing_parent protocol ip prio "$nprio_fw4" 2>/dev/null || true
        # shellcheck disable=SC2086
        tc filter del dev "$iface" $_ing_parent protocol ipv6 prio "$nprio_fw6" 2>/dev/null || true
    fi
}

# ═══════════════════════════════════════════════════════════════
# rc20: 每设备「低延迟」(智能队列) — 把该设备 class 的叶子换成 CAKE/fq_codel
# (AQM),关闭时换回按速率缩放的 netem 占位。配合限速效果最好(限速=瓶颈,
# 队列排在我们能管的地方,AQM 才压得住延迟)。与延迟/弱网注入互斥:叶子上若有
# 真实 netem(delay/loss)则不动它(延迟优先,UI 也做互斥)。
# ═══════════════════════════════════════════════════════════════
device_sqm_leaf() {
    local dev=$1 class_id=$2 want=$3
    local leaf_handle
    if [ "$dev" = "$IFB_IFACE" ]; then leaf_handle=$((class_id + 2000)); else leaf_handle=$((class_id + 1000)); fi
    if [ "$want" = on ]; then
        # v5.20: 按 run/qdisc_caps.json 的 chosen 起走兜底链 cake → fq_codel → fq → sfq
        # (rc24 起 sfq 兜底;v5.20 在 fq_codel 与 sfq 之间加 fq, 并由 qdisc_caps.sh 先
        # 尝试加载 sch_cake/sch_fq_codel/sch_fq 模块)。连 sfq 都装不上才算真没 AQM。
        lowlat_leaf_set "$dev" "1:$class_id" "$leaf_handle" "$(lowlat_chain)" && return 0
        return 1
    fi
    # off: tc_leaf_aqm 开着时默认叶子本就是 AQM → 保持/换回默认链; 否则换回 netem 占位
    if default_leaf_aqm_enabled; then
        if leaf_is_lowlat "$dev" "$class_id" && [ "$(leaf_qdisc_kind_exact "$dev" "$class_id")" = "$(lowlat_chain_default | awk '{print $1}')" ]; then
            LOWLAT_APPLIED=$(leaf_qdisc_kind_exact "$dev" "$class_id")
            return 0
        fi
        lowlat_leaf_set "$dev" "1:$class_id" "$leaf_handle" "$(lowlat_chain_default)" && return 0
    fi
    netem_leaf_replace_zero "$dev" "$class_id" "$leaf_handle" || return 1
    local _mbps; _mbps=$(rate_to_mbps_num "$(tc_class_rate "$dev" "$class_id")")
    tune_leaf_netem_limit "$dev" "$class_id" "$_mbps"
    return 0
}

# set_sqm <iface> <mark_id> <on|off> [ip]
set_sqm() {
    local iface=$1 mark_id=$2 want=$3 ip=${4:-} class_id down up kind rc=0
    _validate_mark_id "$mark_id" && tc_valid_iface "$iface" || return 1
    case "$want" in on|off) ;; *) return 1 ;; esac
    class_id=$(_class_id_for_mark "$mark_id")
    if [ "$want" = on ] && ! tc_limit_supported_runtime; then
        log_tc_unsupported_once set_sqm tc_htb
        echo "SQM_APPLY_MODE=unsupported"
        return 66
    fi
    down=$(netem_snapshot "$iface" "$class_id") || return 14
    up=$(netem_snapshot "$IFB_IFACE" "$class_id") || return 14
    if [ "$want" = on ]; then
        if netem_active "$down" || netem_active "$up" ||
            subclasses_own_class "$iface" "$class_id" || subclasses_own_class "$IFB_IFACE" "$class_id"; then
            echo "SQM_APPLY_MODE=conflict"
            return 13
        fi
        ensure_egress_htb_ready "$iface" set_sqm || return 1
        ensure_device_class "$iface" "$class_id" "$ip" keep_rate || return 1
        if device_sqm_leaf "$iface" "$class_id" on; then
            kind=$LOWLAT_APPLIED
            if uplink_supported_runtime && tc_ifb_path_ready "$iface" &&
                ensure_device_class "$IFB_IFACE" "$class_id" "$ip" keep_rate &&
                device_sqm_leaf "$IFB_IFACE" "$class_id" on; then
                echo "SQM_APPLY_MODE=on"
            else
                echo "SQM_APPLY_MODE=egress_only"
            fi
            echo "SQM_QDISC=$kind"
            return 0
        fi
        rc=67
        echo "SQM_APPLY_MODE=no_aqm"
    else
        # 关闭脏状态时，仅还原没有被弱网或单应用策略占用的叶子。
        if [ "$down" != absent ] && ! netem_active "$down" && ! subclasses_own_class "$iface" "$class_id"; then
            device_sqm_leaf "$iface" "$class_id" off || rc=1
        fi
        if [ "$rc" = 0 ] && [ "$up" != absent ] && ! netem_active "$up" && ! subclasses_own_class "$IFB_IFACE" "$class_id"; then
            device_sqm_leaf "$IFB_IFACE" "$class_id" off || rc=1
        fi
        if [ "$rc" = 0 ]; then echo "SQM_APPLY_MODE=off"; return 0; fi
    fi

    local failed=0
    netem_restore_leaf "$iface" "$class_id" "$down" || failed=1
    netem_restore_leaf "$IFB_IFACE" "$class_id" "$up" || failed=1
    if [ "$failed" != 0 ]; then
        : > "$HNC_DIR/run/tc_restore_pending"
        return 14
    fi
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
    local dev=$1
    lowlat_leaf_set "$dev" 1:9999 9999 "$(lowlat_chain)"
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
# 预检两个方向后再写，兼容脚本与原生路径使用相同的 64 kbit..10 Gbit 边界。
gs_valid_rate() {
    case "$1" in 0|0mbit|0kbit) return 0 ;; esac
    awk -v r="$1" 'BEGIN {
        if (r !~ /^[0-9]+(kbit|mbit)$/) exit 1
        v=(r+0)*(r ~ /mbit$/ ? 1000 : 1)
        exit !(v >= 64 && v <= 10000000)
    }'
}

gs_rates() {
    local line
    line=$(tc_class_line "$1" 1) || return 1
    printf '%s\n' "$line" | awk '
        {for(i=4;i<NF;i++) {
            if($i=="rate") r=$(i+1)
            if($i=="ceil") c=$(i+1)
        }}
        END {
            if(r !~ /^[0-9]+([.][0-9]+)?[kKmMgG]?[bB]it$/ || c !~ /^[0-9]+([.][0-9]+)?[kKmMgG]?[bB]it$/) exit 1
            print r,c
        }'
}

gs_match() {
    local rates
    rates=$(gs_rates "$1") || return 1
    [ "$(rate_to_bps "${rates% *}")" = "$(rate_to_bps "$2")" ] &&
        [ "$(rate_to_bps "${rates#* }")" = "$(rate_to_bps "$3")" ]
}

gs_write() {
    local dev=$1 idx=$2 r=$3 c=$4 b
    [ -n "$idx" ] && [ "$(tc_ifindex "$dev")" = "$idx" ] && tc_htb_owned "$dev" || return 1
    if gs_match "$dev" "$r" "$c"; then return 0; fi
    if [ "$r" = "$DEFAULT_RATE" ]; then b=200k; else b=$(burst_for_rate "$r") || return 1; fi
    tc class change dev "$dev" parent 1: classid 1:1 htb rate "$r" ceil "$c" burst "$b" cburst "$b" || return 1
    [ "$(tc_ifindex "$dev")" = "$idx" ] && gs_match "$dev" "$r" "$c"
}

# 无此接口或无 HNC 根时，关闭目标无需操作。已有归属凭据但内核不可读时拒绝假成功。
gs_reset_needed() {
    local dev=$1 dump
    if ! tc_root_marker "$dev" >/dev/null; then
        dump=$(tc_dump_dev qdisc "$dev") || return 2
        if printf '%s\n' "$dump" | grep -Eq '^qdisc htb 1: (root|parent 0?:1)( |$)'; then
            return 2
        fi
        return 1
    fi
    tc_htb_owned "$dev" || return 2
}

set_global_shaper() {
    local iface=$1 want=$2 down_rate=${3:-0} up_rate=${4:-0} kind=${5:-setup}
    local prev_d= prev_u= di= ui= down=0 up=0 partial=0 rc=0 rollback=0
    tc_valid_iface "$iface" && [ "$iface" != "$IFB_IFACE" ] || return 1
    case "$want" in
        on)
            gs_valid_rate "$down_rate" && gs_valid_rate "$up_rate" || return 1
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
    # 仅在显式设置时允许由初始化入口补齐缺少的树。热更新与恢复绝不递归建树。
    if [ "$up" = 1 ]; then
        if [ "$kind" = setup ] && uplink_supported_runtime && ! tc_ifb_path_ready "$iface"; then
            if ensure_ifb_root_v1 && tc_htb_owned "$IFB_IFACE"; then
                ensure_ingress_mirred_v1 "$iface" || log "global shaper: ingress unavailable"
            fi
        fi
        if ! tc_htb_owned "$IFB_IFACE" || ! tc_ifb_path_ready "$iface"; then
            if [ "$down" = 0 ]; then echo "GLOBAL_SHAPER=unsupported"; return 66; fi
            partial=1
        fi
    fi
    if [ "$down" = 1 ]; then
        if [ "$kind" = setup ]; then ensure_egress_htb_ready "$iface" "set_global_shaper" || return 1; fi
        tc_htb_owned "$iface" || return 1
    else
        down_rate=$DEFAULT_RATE
        gs_reset_needed "$iface" && down=1 || { [ "$?" = 1 ] || return 1; }
    fi
    if [ "$up" = 0 ]; then
        up_rate=$DEFAULT_RATE
        gs_reset_needed "$IFB_IFACE" && up=1 || { [ "$?" = 1 ] || return 1; }
    elif [ "$partial" = 1 ]; then
        up=0
    fi
    if [ "$down" = 1 ]; then
        di=$(tc_ifindex "$iface") && prev_d=$(gs_rates "$iface") || return 1
    fi
    if [ "$up" = 1 ]; then
        ui=$(tc_ifindex "$IFB_IFACE") && prev_u=$(gs_rates "$IFB_IFACE") || return 1
    fi

    if [ -n "$di" ]; then
        gs_write "$iface" "$di" "$down_rate" "$down_rate" || rc=1
    fi
    if [ "$rc" = 0 ] && [ -n "$ui" ]; then
        gs_write "$IFB_IFACE" "$ui" "$up_rate" "$up_rate" || rc=1
    fi
    if [ "$rc" = 0 ] && [ "$want" = on ] && [ "$partial" = 0 ] && _rate_is_nonzero "${4:-0}"; then
        tc_ifb_path_ready "$iface" || rc=1
    fi
    if [ "$rc" != 0 ]; then
        if [ -n "$ui" ]; then
            gs_write "$IFB_IFACE" "$ui" "${prev_u% *}" "${prev_u#* }" || rollback=1
        fi
        if [ -n "$di" ]; then
            gs_write "$iface" "$di" "${prev_d% *}" "${prev_d#* }" || rollback=1
        fi
        if [ "$rollback" != 0 ]; then echo "GLOBAL_SHAPER=rollback_failed"; else echo "GLOBAL_SHAPER=failed_restored"; fi
        return 1
    fi
    if [ "$want" = off ]; then echo "GLOBAL_SHAPER=off"; return 0; fi
    if [ "$kind" = setup ]; then
        if _rate_is_nonzero "${3:-0}"; then
            global_shaper_default_leaf "$iface" || log "global shaper: no AQM leaf on $iface default class"
        fi
        if [ "$partial" = 0 ] && _rate_is_nonzero "${4:-0}"; then
            global_shaper_default_leaf "$IFB_IFACE" || log "global shaper: no AQM leaf on $IFB_IFACE default class"
        fi
    fi
    if [ "$partial" = 1 ]; then echo "GLOBAL_SHAPER=down_only"; return 8; fi
    echo "GLOBAL_SHAPER=on down=${3:-0} up=${4:-0}"
}

_ve_root_kbps() {
    local _d=$1 _ln _rt _kbps
    _ln=$(tc class show dev "$_d" 2>/dev/null | awk '$1=="class" && $2=="htb" && $3=="1:1" {print; exit}')
    _rt=$(printf '%s\n' "$_ln" | awk '{for(i=1;i<NF;i++) if($i=="ceil"){print $(i+1); exit}}')
    [ -n "$_rt" ] || _rt=$(printf '%s\n' "$_ln" | awk '{for(i=1;i<NF;i++) if($i=="rate"){print $(i+1); exit}}')
    [ -n "$_rt" ] || _rt="$DEFAULT_RATE"
    _kbps=$(rate_to_bps "$_rt" | awk '{v = ($1 + 0) / 1000.0; if (v > 0) printf "%.0f\n", (v - (v % 1)); else print 1000000}')
    echo "${_kbps:-1000000}"
}

_ve_clean_legacy() {
    local _d=$1 _allow_c10=$2 _fshow _qshow _has_legacy_p2=0 _has_legacy_p4v6=0 _has_legacy_10=0
    _fshow=$(tc filter show dev "$_d" parent 1: 2>/dev/null)
    if [ -n "$_fshow" ]; then
        printf '%s\n' "$_fshow" | awk '
            /(pref|prio) 2 / && (/0x0*1000000/ || /(flowid|classid) 1:10([^0-9]|$)/) { found=1; exit 0 }
            END { exit(found ? 0 : 1) }
        ' && _has_legacy_p2=1
        printf '%s\n' "$_fshow" | awk '
            /protocol ipv6/ && /(pref|prio) 4 / && (/0x0*1000000/ || /(flowid|classid) 1:10([^0-9]|$)/) { found=1; exit 0 }
            END { exit(found ? 0 : 1) }
        ' && _has_legacy_p4v6=1
        printf '%s\n' "$_fshow" | awk '
            /0x0*1000000/ && /(flowid|classid) 1:10([^0-9]|$)/ { found=1; exit 0 }
            END { exit(found ? 0 : 1) }
        ' && _has_legacy_10=1
    fi
    # 仅当内核确有旧版 prio 2/4 Express 过滤器时按精确 handle 清理(绝不裸删或盲删 prio 2!)
    if [ "$_has_legacy_p2" = "1" ]; then
        tc filter del dev "$_d" parent 1: protocol all prio 2 handle 0x01000000/0x03000000 fw 2>/dev/null || true
        tc filter del dev "$_d" parent 1: protocol ip prio 2 handle 0x01000000/0x03000000 fw 2>/dev/null || true
    fi
    if [ "$_has_legacy_p4v6" = "1" ]; then
        tc filter del dev "$_d" parent 1: protocol ipv6 prio 4 handle 0x01000000/0x03000000 fw 2>/dev/null || true
    fi
    # 清理当前 prio 4/5 同 handle 过滤器以保证幂等更新/拆除
    tc filter del dev "$_d" parent 1: protocol all prio 4 handle 0x01000000/0x03000000 fw 2>/dev/null || true
    tc filter del dev "$_d" parent 1: protocol ip prio 4 handle 0x01000000/0x03000000 fw 2>/dev/null || true
    tc filter del dev "$_d" parent 1: protocol ipv6 prio 5 handle 0x01000000/0x03000000 fw 2>/dev/null || true
    # 仅在 rules.json 无 "mark_id": 10 且内核确有旧版 Express 孤儿 1:10(handle 1010:/1110: 或指向 1:10 的 Express filter)时回收
    if [ "$_allow_c10" = "1" ]; then
        if [ "$_has_legacy_10" != "1" ]; then
            _qshow=$(tc qdisc show dev "$_d" 2>/dev/null)
            printf '%s\n' "$_qshow" | grep -qE 'qdisc fq_codel (1010|1110): parent 1:10([^0-9]|$)' && _has_legacy_10=1
        fi
        if [ "$_has_legacy_10" = "1" ]; then
            tc qdisc del dev "$_d" parent 1:10 2>/dev/null || true
            tc class del dev "$_d" parent 1:1 classid 1:10 2>/dev/null || true
        fi
    fi
}

_ve_install_filters() {
    local _d=$1
    if ! tc filter add dev "$_d" parent 1: protocol all prio 4 handle 0x01000000/0x03000000 fw flowid 1:8010 2>/dev/null; then
        tc filter add dev "$_d" parent 1: protocol ip prio 4 handle 0x01000000/0x03000000 fw flowid 1:8010 2>/dev/null || true
    fi
    tc filter add dev "$_d" parent 1: protocol ipv6 prio 5 handle 0x01000000/0x03000000 fw flowid 1:8010 2>/dev/null || true
}

# Vector Express 1:8010 (prio 0) 浅驻留 fq_codel 特快护航子命令兜底
set_vector_express() {
    local iface=$1 mode=${2:-off} bg_pct=${3:-}
    [ -n "$iface" ] || return 1
    if [ -z "$bg_pct" ]; then
        local _vef _ve_val
        for _vef in "$HNC_DIR/data/vector_express.json" "$HNC_DIR/run/vector_express_state.json"; do
            [ -f "$_vef" ] || continue
            _ve_val=$(tr -d '\r\n\t ' < "$_vef" 2>/dev/null | awk '
                {
                    for (i = 1; i <= 3; i++) {
                        k = (i == 1 ? "\"bg_ceil_pct\":" : (i == 2 ? "\"bg_pct\":" : "\"bg_pool_ceil_pct\":"))
                        if (i == 3 && index($0, "\"active\":false") > 0) continue
                        p = index($0, k)
                        if (p > 0) {
                            s = substr($0, p + length(k))
                            if (match(s, /^[0-9]+/)) {
                                v = substr(s, 1, RLENGTH) + 0
                                if (v > 0 && !(i == 3 && v == 100)) { print v; exit }
                            }
                        }
                    }
                }')
            if [ -n "$_ve_val" ]; then
                bg_pct="$_ve_val"
                break
            fi
        done
    fi
    case "$bg_pct" in ''|*[!0-9]*) bg_pct=85 ;; esac
    [ "$bg_pct" -lt 50 ] && bg_pct=50
    [ "$bg_pct" -gt 98 ] && bg_pct=98

    local _clean_1_10=1
    if [ -f "$RULES_FILE" ] && grep -qE '"mark_id"[[:space:]]*:[[:space:]]*10([^0-9]|$)' "$RULES_FILE" 2>/dev/null; then
        _clean_1_10=0
    fi

    if [ "$mode" = "on" ]; then
        ensure_egress_htb_ready "$iface" || return 1
        _ve_clean_legacy "$iface" "$_clean_1_10"
        local _dkbps _drate _dbgk _dburst
        _dkbps=$(_ve_root_kbps "$iface")
        _drate=$(( _dkbps / 4 ))
        [ "$_drate" -lt 20000 ] && _drate=20000
        [ "$_drate" -gt 250000 ] && _drate=250000
        [ "$_drate" -gt "$_dkbps" ] && _drate="$_dkbps"
        tc class replace dev "$iface" parent 1:1 classid 1:8010 htb rate "${_drate}kbit" ceil "${_dkbps}kbit" burst 64k cburst 200k prio 0 quantum 1514 2>/dev/null || true
        tc qdisc replace dev "$iface" parent 1:8010 handle 8010: fq_codel target 2ms interval 40ms quantum 300 limit 512 2>/dev/null || true
        _ve_install_filters "$iface"
        _dbgk=$(( (_dkbps / 100) * bg_pct + ((_dkbps % 100) * bg_pct) / 100 ))
        [ "$_dbgk" -lt 1000 ] && _dbgk=1000
        _dburst=$(burst_for_rate "${_dbgk}kbit")
        tc_class_set "$iface" 1:1 1:9999 rate "${_dbgk}kbit" ceil "${_dbgk}kbit" burst "$_dburst" cburst "$_dburst" prio 7 || true

        if tc qdisc show dev "$IFB_IFACE" 2>/dev/null | grep -q "htb 1:"; then
            _ve_clean_legacy "$IFB_IFACE" "$_clean_1_10"
            local _ukbps _urate _ubgk _uburst
            _ukbps=$(_ve_root_kbps "$IFB_IFACE")
            _urate=$(( _ukbps / 4 ))
            [ "$_urate" -lt 20000 ] && _urate=20000
            [ "$_urate" -gt 100000 ] && _urate=100000
            [ "$_urate" -gt "$_ukbps" ] && _urate="$_ukbps"
            tc class replace dev "$IFB_IFACE" parent 1:1 classid 1:8010 htb rate "${_urate}kbit" ceil "${_ukbps}kbit" burst 32k cburst 200k prio 0 quantum 1514 2>/dev/null || true
            tc qdisc replace dev "$IFB_IFACE" parent 1:8010 handle 8110: fq_codel target 2ms interval 40ms quantum 300 limit 512 2>/dev/null || true
            _ve_install_filters "$IFB_IFACE"
            # C026: 未设上行限速时绝不把 ifb0 1:9999 误压到 bg_pct(85%), 保持根速率全放行!
            if _ve_up_shaper_active "$_ukbps"; then
                _ubgk=$(( (_ukbps / 100) * bg_pct + ((_ukbps % 100) * bg_pct) / 100 ))
                [ "$_ubgk" -lt 1000 ] && _ubgk=1000
                _uburst=$(burst_for_rate "${_ubgk}kbit")
                tc_class_set "$IFB_IFACE" 1:1 1:9999 rate "${_ubgk}kbit" ceil "${_ubgk}kbit" burst "$_uburst" cburst "$_uburst" prio 7 || true
            else
                _uburst=$(burst_for_rate "${_ukbps}kbit")
                tc_class_set "$IFB_IFACE" 1:1 1:9999 rate "${_ukbps}kbit" ceil "${_ukbps}kbit" burst "$_uburst" cburst "$_uburst" prio 7 || true
            fi
        fi
    else
        _ve_clean_legacy "$iface" "$_clean_1_10"
        tc qdisc del dev "$iface" parent 1:8010 2>/dev/null || true
        tc class del dev "$iface" parent 1:1 classid 1:8010 2>/dev/null || true
        if tc qdisc show dev "$iface" 2>/dev/null | grep -q "htb 1:"; then
            local _rdk _rdb
            _rdk=$(_ve_root_kbps "$iface")
            _rdb=$(burst_for_rate "${_rdk}kbit")
            tc_class_set "$iface" 1:1 1:9999 rate "${_rdk}kbit" ceil "${_rdk}kbit" burst "$_rdb" cburst "$_rdb" || true
        fi
        if tc qdisc show dev "$IFB_IFACE" 2>/dev/null | grep -q "htb 1:"; then
            _ve_clean_legacy "$IFB_IFACE" "$_clean_1_10"
            tc qdisc del dev "$IFB_IFACE" parent 1:8010 2>/dev/null || true
            tc class del dev "$IFB_IFACE" parent 1:1 classid 1:8010 2>/dev/null || true
            local _ruk _rub
            _ruk=$(_ve_root_kbps "$IFB_IFACE")
            _rub=$(burst_for_rate "${_ruk}kbit")
            tc_class_set "$IFB_IFACE" 1:1 1:9999 rate "${_ruk}kbit" ceil "${_ruk}kbit" burst "$_rub" cburst "$_rub" || true
        fi
    fi
    return 0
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
    local iface="$1"
    _hnc_clsact_enabled "$iface" || return 0
    if "${HNC_DIR:-/data/local/hnc}/bin/hnc_clsact_ctl" install "$iface" >> "$LOG" 2>&1; then
        log "clsact BPF installed at pref 1 on $iface"
        # filter 建好(或已在)后把 ip→mark 灌进 map
        sh "${HNC_DIR:-/data/local/hnc}/bin/hnc_clsact_sync.sh" >> "$LOG" 2>&1 || true
    else
        log "WARN: clsact BPF install failed on $iface (see $LOG)"
    fi
}

# HNC-07: 恢复完成通知 —— 只写标记, 由 HTTPD 低频轮询消费并执行统一恢复收尾
# (重放动态带宽仲裁结果 + 读回核验)。绝不回调 tc_manager.sh restore, 避免重复重建或递归。
_hnc_mark_restore_done() {
    local _rd_iface=$1 _rd_idx _rd_epoch
    [ -n "$_rd_iface" ] || return 0
    [ -d "$HNC_DIR/run" ] || return 0
    _rd_idx=$(cat "/sys/class/net/$_rd_iface/ifindex" 2>/dev/null)
    case "$_rd_idx" in *[!0-9]*|'') _rd_idx=0 ;; esac
    _rd_epoch=$(date +%s 2>/dev/null)
    case "$_rd_epoch" in *[!0-9]*|'') _rd_epoch=0 ;; esac
    printf 'iface=%s ifindex=%s attempt=0 epoch=%s\n' "$_rd_iface" "$_rd_idx" "$_rd_epoch" \
        > "$HNC_DIR/run/tc_restore_done.tmp" 2>/dev/null || return 0
    mv -f "$HNC_DIR/run/tc_restore_done.tmp" "$HNC_DIR/run/tc_restore_done" 2>/dev/null \
        || rm -f "$HNC_DIR/run/tc_restore_done.tmp" 2>/dev/null
}

apply_global_shaper_if_enabled() {
    local _gs_iface=$1
    [ -n "$_gs_iface" ] || return 0
    local _gs_en
    _gs_en=$(sh "$HNC_DIR/bin/json_set.sh" top_get global_shaper_enabled 2>/dev/null)
    [ "$_gs_en" = "true" ] || return 0
    local _gs_down _gs_up
    _gs_down=$(sh "$HNC_DIR/bin/json_set.sh" top_get global_shaper_down 2>/dev/null); [ -n "$_gs_down" ] || _gs_down=0
    _gs_up=$(sh "$HNC_DIR/bin/json_set.sh" top_get global_shaper_up 2>/dev/null);     [ -n "$_gs_up" ]   || _gs_up=0
    if set_global_shaper "$_gs_iface" on "$_gs_down" "$_gs_up" replay >/dev/null 2>&1; then
        log "global shaper (re)applied: down=$_gs_down up=$_gs_up iface=$_gs_iface"
    else
        local _gs_rc=$?
        log_error "global shaper (re)apply incomplete: down=$_gs_down up=$_gs_up iface=$_gs_iface rc=$_gs_rc"
        return "$_gs_rc"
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

# 仅对成功创建的设备或 HTB 根记账，记录 ifindex 防止接口同名重建后误删。
record_ifb_owner() {
    local idx
    idx=$(cat "${HNC_SYS_NET:-/sys/class/net}/$IFB_IFACE/ifindex" 2>/dev/null)
    case "$idx" in ''|0|*[!0-9]*) return 0 ;; esac
    echo "$idx" > "$HNC_DIR/run/tc_ifb_${1}_$IFB_IFACE" 2>/dev/null || true
}

# ─── 加载 IFB 模块 ───────────────────────────────────────────
load_ifb() {
    if ! uplink_supported_runtime; then
        log_uplink_unsupported_once "load_ifb"
        return 1
    fi
    modprobe ifb numifbs=2 2>/dev/null \
        || insmod /system/lib/modules/ifb.ko numifbs=2 2>/dev/null || true
    local i=0
    while [ $i -lt 3 ] && ! ip link show "$IFB_IFACE" >/dev/null 2>&1; do
        ip link add "$IFB_IFACE" type ifb 2>/dev/null && record_ifb_owner owned
        i=$((i+1))
        usleep 200000 2>/dev/null || sleep 1
    done
    if ! ip link show "$IFB_IFACE" >/dev/null 2>&1; then
        log_error "load_ifb: $IFB_IFACE unavailable"
        return 1
    fi
    ip link set "$IFB_IFACE" up 2>/dev/null || true
    log "IFB $IFB_IFACE ready"
    return 0
}

# ═══════════════════════════════════════════════════════════════
# v5.0 alpha.2 P0-0: 独立安装 ingress mirred (wlan2 → ifb0)
#
# 背景:
#   v4.x init_tc 把 mirred 安装放在 root htb add 之后的同一流程里。
#   ColorOS / RMX5010 上 wlan2 的 root htb 被 oplus-netd 预装, HNC 的
#   `tc qdisc add dev wlan2 root handle 1:` 会因 File exists 失败(tc.log
#   显示 "invalid argument 'root'", 是 ColorOS 定制 iproute2 的错误翻译),
#   init_tc 直接 return, 导致 ingress mirred 永远不装。
#
#   结果: 上行流量被 oplus pref 49152 mirred 抢到 ifb1, HNC 的 ifb0 永远
#   收不到数据包, 上行限速在 v4.x 所有版本都完全失效。
#
#   真机验证 (RMX5010 + SD8 Elite + ColorOS 16 + Android 16):
#   装前: 上行限速 2 Mbit/s 实际 45-55 Mbps (~22x 超标)
#   装后: 上行 2.16 Mbit/s (92% 精度)
#
# 设计:
#   - 跟 root htb add 完全解耦, 任何情况下都尝试装
#   - 用 matchall (而非 u32 match u32 0 0), 一条 filter 同时覆盖 v4+v6
#   - pref 1 抢在 ColorOS oplus-netd 的 pref 49152 之前
#   - 幂等: 重复调用会先 del 旧 filter 再 add
# ═══════════════════════════════════════════════════════════════
install_ingress_mirred_once() {
    [ ! -f "$HNC_DIR/data/hnc.paused" ] || return 1
    local iface=$1
    [ -z "$iface" ] && { log_error "install_ingress_mirred: empty iface"; return 1; }

    # v5.0 alpha.2 hotfix4: iface 不存在时 silent skip
    # ColorOS 上 wlan2 按需创建, 热点没开时不存在。restore_rules / watchdog 会
    # 在热点没开时调我们, 此时 tc 报 "Cannot find device" 会被翻译成
    # "invalid argument 'ingress'" 等迷惑性错误。静默跳过, 等 wlan2 真的 UP
    # 再装。
    if ! ip link show "$iface" >/dev/null 2>&1; then
        log "install_ingress_mirred: $iface not present yet, skip (will retry when iface up)"
        return 0
    fi

    # v5.0 alpha.2 hotfix3: 直接用 ingress 简写, 不再用 parent spec 探测
    # ColorOS 定制 tc 有多重错误翻译:
    #   - hotfix1 以为要用 parent ffff:fff2 (因为某次 ingress 简写报错)
    #   - hotfix3 真机验证: ColorOS tc 反而不认 parent ffff:fff2, 只认 ingress 简写
    # 真机上 Ling 手动跑 "tc filter add dev wlan2 ingress prio 1 protocol all matchall..."
    # 永远成功, 改回这个语法。
    #
    # 如果 ingress 失败, 再试 parent ffff: (老式 ingress qdisc) 作为 fallback.

    # 确保有 ingress 挂点 (clsact 或老式 ingress qdisc 都行)
    if ! tc qdisc show dev "$iface" 2>/dev/null | grep -qE "clsact ffff:|ingress "; then
        # 什么都没有, 尝试装 clsact (优先) 或 ingress
        tc qdisc add dev "$iface" clsact 2>/dev/null \
            || tc qdisc add dev "$iface" handle ffff: ingress 2>/dev/null \
            || log_error "install_ingress_mirred: cannot add clsact/ingress qdisc on $iface"
    fi

    # v5.40.0 T2 第 4 项: 将 ifb0 mirred 统一挂载于 prio 2 (pref 2), 把 prio 1 永久留给 hnc_clsact.o!
    tc filter del dev "$iface" ingress pref 2 2>/dev/null || true
    if [ -z "${HNC_TEST_MODE:-}" ]; then
        tc filter del dev "$iface" ingress pref 3 2>/dev/null || true
    fi

    # 主路径: ingress 简写 + prio 2 matchall
    local _out
    _out=$(tc filter add dev "$iface" ingress prio 2 protocol all matchall \
           action mirred egress redirect dev "$IFB_IFACE" 2>&1)
    if [ -z "$_out" ]; then
        log "install_ingress_mirred: $iface ingress pref 2 matchall → $IFB_IFACE OK"
        return 0
    fi

    log_error "install_ingress_mirred: matchall failed: $_out, trying u32 fallback"

    # Fallback 1: ingress 简写 + prio 2/3 u32 (旧内核)
    _out=$(tc filter add dev "$iface" ingress protocol ip prio 2 u32 \
           match u32 0 0 action mirred egress redirect dev "$IFB_IFACE" 2>&1)
    if [ -z "$_out" ]; then
        log "install_ingress_mirred: $iface ingress pref 2 u32 (v4+v6) → $IFB_IFACE OK"
        tc filter add dev "$iface" ingress protocol ipv6 prio 3 u32 \
            match u32 0 0 action mirred egress redirect dev "$IFB_IFACE" 2>/dev/null || true
        return 0
    fi

    log_error "install_ingress_mirred: u32 also failed: $_out, trying parent ffff: fallback"

    # Fallback 2: 老式 parent ffff: prio 2 (非 clsact 内核)
    tc filter del dev "$iface" parent ffff: pref 2 2>/dev/null || true
    if [ -z "${HNC_TEST_MODE:-}" ]; then
        tc filter del dev "$iface" parent ffff: pref 3 2>/dev/null || true
    fi
    _out=$(tc filter add dev "$iface" parent ffff: prio 2 protocol all matchall \
           action mirred egress redirect dev "$IFB_IFACE" 2>&1)
    if [ -z "$_out" ]; then
        log "install_ingress_mirred: $iface parent ffff: pref 2 matchall → $IFB_IFACE OK"
        return 0
    fi

    log_error "install_ingress_mirred: $iface mirred add FAILED (all paths): $_out (上行限速将失效!)"
    return 1
}

# v5.0 beta.1: netlink 直通路径 (方向 B)
#
# 背景: alpha.4 hotfix2 的异步 45s 长轮询能 work, 但用户重启后要等 30-45s
# 才能有上行限速. 用户感知不佳, 且 oplus-netd 如果改为 > 45s 窗口就会彻底
# 失败 (已见 RMX5010 真机偶发 FAILED after 15 attempts).
#
# 方向 B: 写一个独立 C 工具 hnc_tc_ingress, 绕过 /system/bin/tc 魔改二进制,
# 直接构造 RTM_NEWTFILTER netlink 消息发给内核 rtnetlink socket.
#
# 外部 AI 审查判定根因: ColorOS /system/bin/tc 在用户空间前置校验阶段就抛
# "invalid argument 'ingress'", netlink 消息根本没发给内核. 内核本身一直
# 能接受这消息. 绕过魔改 tc 之后, wlan2 一 UP 就能立即注入, 耗时 < 10ms.
#
# 集成策略:
#   1. 先试 netlink 直通工具 (10ms 成功)
#   2. 失败才回落 hotfix2 异步长轮询 (30-45s 后成功)
# 双保险, 支持所有 ROM (netlink 失败会优雅降级到 shell tc 路径)
install_ingress_mirred_via_netlink() {
    [ ! -f "$HNC_DIR/data/hnc.paused" ] || return 1
    local iface=$1
    local netlink_bin="$HNC_DIR/bin/hnc_tc_ingress"

    # 工具缺失 → 调用方回落异步路径
    if [ ! -x "$netlink_bin" ]; then
        return 99
    fi

    # 确保 ifb0 存在 + UP (netlink 工具要求 ifb 已就绪)
    if ! ip link show "$IFB_IFACE" >/dev/null 2>&1; then
        modprobe ifb 2>/dev/null || true
        ip link add "$IFB_IFACE" type ifb 2>/dev/null && record_ifb_owner owned
    fi
    ip link set "$IFB_IFACE" up 2>/dev/null || true

    # 调直通工具, 输出拼到我们自己日志
    local _out
    _out=$("$netlink_bin" "$iface" "$IFB_IFACE" 2 2>&1)
    local rc=$?
    if [ $rc -eq 0 ]; then
        log "install_ingress_mirred: via netlink OK (${_out})"
        return 0
    fi

    # netlink 失败原因分类
    case $rc in
        1) log_error "install_ingress_mirred: netlink iface '$iface' not found (rc=1)" ;;
        2) log_error "install_ingress_mirred: netlink ifb '$IFB_IFACE' not found (rc=2)" ;;
        3) log "install_ingress_mirred: netlink kernel reject (rc=3, ${_out}), will fallback" ;;
        4) log_error "install_ingress_mirred: netlink CLI error (rc=4, ${_out})" ;;
        *) log "install_ingress_mirred: netlink unknown rc=$rc (${_out}), will fallback" ;;
    esac
    return $rc
}

install_ingress_mirred() {
    local iface=$1
    [ -z "$iface" ] && { log_error "install_ingress_mirred: empty iface"; return 1; }

    if ! uplink_supported_runtime; then
        log_uplink_unsupported_once "install_ingress_mirred"
        return 0
    fi

    # 热点关了时 silent skip (hotfix4)
    if ! ip link show "$iface" >/dev/null 2>&1; then
        log "install_ingress_mirred: $iface not present yet, skip (will retry when iface up)"
        return 0
    fi

    # beta.1 优先路径: netlink 直通 (< 10ms, ColorOS 免受魔改 tc 阻塞)
    install_ingress_mirred_via_netlink "$iface"
    case $? in
        0)
            # netlink 路径成功, 不再跑 shell tc, 不启动异步 worker
            return 0
            ;;
        1)
            # iface missing: shell path will also fail.
            return 1
            ;;
        *)
            # netlink 不可用 (99) 或 kernel reject (3) 或其他 → 回落
            log "install_ingress_mirred: falling back to async shell tc path"
            ;;
    esac

    # === 回落路径 (alpha.4 hotfix2 + async worker) ===

    # 首次同步尝试
    install_ingress_mirred_once "$iface"
    if [ $? -eq 0 ]; then
        return 0
    fi

    [ -n "$HNC_TEST_MODE" ] && return 0
    log "install_ingress_mirred: initial shell attempt failed, spawning async worker (ColorOS race window)"

    # 后台 worker: 最多等 45s, 每 3s 重试一次
    (
        local attempt=1
        local max=15
        local sleep_s=3

        while [ $attempt -le $max ]; do
            sleep $sleep_s
            [ -f "$HNC_DIR/data/hnc.paused" ] && exit 0

            # 热点关了就退出
            if ! ip link show "$iface" >/dev/null 2>&1; then
                log "install_ingress_mirred (async): $iface gone, worker exit"
                exit 0
            fi

            # 每次重试前先试 netlink 一次 (可能工具现在起效了)
            install_ingress_mirred_via_netlink "$iface"
            if [ $? -eq 0 ]; then
                log "install_ingress_mirred (async): netlink succeeded on attempt $attempt"
                exit 0
            fi

            # 再试 shell tc
            local oplus_ready=0
            if tc filter show dev "$iface" ingress 2>/dev/null | grep -qE "pref (4[89][0-9]{3}|5[0-9]{4})"; then
                oplus_ready=1
            fi

            install_ingress_mirred_once "$iface"
            if [ $? -eq 0 ]; then
                if [ $oplus_ready -eq 1 ]; then
                    log "install_ingress_mirred (async): shell succeeded on attempt $attempt (oplus-netd ready detected)"
                else
                    log "install_ingress_mirred (async): shell succeeded on attempt $attempt"
                fi
                exit 0
            fi

            attempt=$((attempt + 1))
        done

        log_error "install_ingress_mirred (async): FAILED after $max attempts (~45s). Uplink shaping broken."
    ) >/dev/null 2>&1 &

    return 0
}

# hotfix17.2/17.3: Xiaomi/MIUI mq handling.
# Child leaves under qdisc mq look tempting, but Mi 10 rejects parent :1/0:1.
# Keep one best-effort child attempt for ROMs that allow it, then immediately
# fall back to root replace. Root replace with /system/bin/tc and WITHOUT r2q is
# verified on Mi 10 and restore-to-mq works in cleanup/probe.
try_mq_child_htb() {
    local iface=$1
    local parent out last_out
    [ -n "$iface" ] || return 1
    for parent in :1 0:1; do
        out=$(tc qdisc replace dev "$iface" parent "$parent" handle 1: htb default 9999 2>&1)
        if [ -z "$out" ]; then
            log "init_tc: mq child htb installed on $iface parent $parent"
            echo "$iface parent=$parent" > "$HNC_DIR/run/tc_mq_child_$iface" 2>/dev/null || true
            qos_clear_root_fallback
            return 0
        fi
        last_out=$out
    done
    log "init_tc: mq child htb unsupported on $iface, will try root HTB fallback: $last_out"
    return 1
}

root_htb_replace_verified() {
    local iface=$1 out
    out=$(tc qdisc replace dev "$iface" root handle 1: htb default 9999 2>&1)
    if [ -z "$out" ]; then
        echo "$iface" > "$HNC_DIR/run/tc_root_owned_$iface" 2>/dev/null || true
        qos_mark_root_fallback
        log "init_tc: root HTB installed on $iface via verified root fallback (qos=$(qos_mode))"
        return 0
    fi
    log_error "init_tc: verified root HTB fallback failed on $iface: $out"
    return 1
}


# hotfix17.4: just-in-time TC self-heal.
# MIUI14 may restore wlan1 root qdisc from HNC HTB back to mq after hotspot
# recreation/cleanup. set_limit/set_delay must not assume class 1:* still exists.
egress_htb_tree_ready() {
    local iface=$1
    [ -n "$iface" ] || return 1
    ip link show "$iface" >/dev/null 2>&1 || return 1
    tc qdisc show dev "$iface" 2>/dev/null | grep -q '^qdisc htb 1:' || return 1
    tc class show dev "$iface" 2>/dev/null | grep -q 'class htb 1:1' || return 1
    return 0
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
    if egress_htb_tree_ready "$iface"; then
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

    # v3.4.1: 参数验证。空 iface 或不存在的接口直接 return，
    # 避免 watchdog 误调时把 tc 命令带空参数运行（v3.4.0 真机日志里
    # 出现过 "tc: invalid argument '1:1'" 这类错误就是这里来的）
    if [ -z "$iface" ] || ! ip link show "$iface" >/dev/null 2>&1; then
        log_error "init_tc: skipped, invalid iface='$iface'"
        return 1
    fi

    log "=== TC init: $iface ==="

    if ! tc_limit_supported_runtime; then
        log_tc_unsupported_once "init_tc" "tc_htb"
        echo "TC_INIT_MODE=unsupported"
        return 0
    fi

    # 立即记录本次 ifindex，以便建树中途退出时也能清理已完成的部分。
    local _ifidx _oldidx
    _ifidx=$(cat "${HNC_SYS_NET:-/sys/class/net}/$iface/ifindex" 2>/dev/null)
    if [ -n "$_ifidx" ]; then
        _oldidx=$(cat "$HNC_DIR/run/tc_ifindex_$iface" 2>/dev/null)
        if [ "$_ifidx" != "$_oldidx" ]; then
            rm -f "$HNC_DIR/run/tc_root_owned_$iface" "$HNC_DIR/run/tc_mq_child_$iface"
        fi
        echo "$_ifidx" > "$HNC_DIR/run/tc_ifindex_$iface" 2>/dev/null
    fi
    disable_offload "$iface"
    if uplink_supported_runtime; then
        load_ifb || log "init_tc: IFB unavailable; continuing downlink-only"
    else
        log_uplink_unsupported_once "init_tc"
    fi

    # ── Egress HTB（下载：热点→设备）────────────────────────
    # rc3.1.32: root htb add 冷启时可能失败 (wlan2 kernel 状态切换中, kernel tc
    # offload 锁等), 20:04:04 真机日志 `init_tc: failed to add root htb on wlan2`
    # 之后 return 1 导致 ifb0 + mirred 全没跑. 学 rc3.1.29 范式: 捕获 stderr +
    # 失败重试最多 3 次 (each retry sleep 1s). 手动 20 分钟后跑同样命令能成功,
    # 印证是时序问题.
    #
    # HNC_TEST_MODE=1 时跳过重试逻辑 · mock 环境的 tc 会 echo 调用记录到 stdout
    # (非空 != 失败), 新逻辑会误判. 测试只需验证命令组合正确性, 不验证重试,
    # 走单次 add 的老路径就够了.
    #
    # v5.0 alpha.3 P1: 不再无条件 del root qdisc
    # alpha.2 真机发现: 每次 init_tc (watchdog 10s 触发 + restore_rules 触发) 都
    # `tc qdisc del root` 把 wlan2 上已有的 class 1:80 清掉, 然后 restore_rules
    # 要重建所有 class. 如果 watchdog 在 restore 之间插一脚, class 临时消失,
    # 下行限速在那个窗口里飞。
    # 改为: 先检测, 是 htb root 就保留 (下面 add 会因 File exists 失败, 走复用
    # 分支); 不是 htb (比如 noqueue, 或 pfifo) 才删重建。
    # hotfix13: only reuse HNC-compatible root qdisc (htb handle 1:).
    # Other roots such as fq/fq_codel/cake/hfsc are not compatible with HNC classes
    # under 1:, so delete/rebuild instead of falsely preserving them.
    _htb_added_by_hnc=0
    _root_htb_ok=0
    _existing_root_line=$(tc qdisc show dev "$iface" 2>/dev/null | grep " root" | head -1)
    case "$_existing_root_line" in
        *"qdisc htb 1:"*root*)
            log "init_tc: reusing existing HNC-compatible root qdisc on $iface: $_existing_root_line"
            _root_htb_ok=1
            ;;
        "")
            ;;
        *"qdisc mq "*root*)
            log "init_tc: detected mq root on $iface; trying root HTB replace first (mq child fallback if locked)"
            ;;
        *)
            log "init_tc: replacing incompatible root qdisc on $iface: $_existing_root_line"
            tc qdisc del dev "$iface" root 2>/dev/null || true
            ;;
    esac
    if [ "$_root_htb_ok" = "1" ]; then
        _htb_add_ok=1
    elif [ -n "$HNC_TEST_MODE" ]; then
        # 测试路径: 单次 add, 保持旧行为方便 mock 断言
        tc qdisc add dev "$iface" root handle 1: htb default 9999 2>/dev/null \
            || { log_error "init_tc: failed to add root htb on $iface (test mode)"; return 1; }
        _htb_add_ok=1     # v5.0 alpha.2 P0-0: 测试模式下也要设, 避免后续 return 0
        _htb_added_by_hnc=1
    else
        # 生产路径: 捕获 stderr + 重试 3 次
        _htb_add_ok=0
        _htb_retry=0

        # C031: mq 根队列下优先尝试 root_htb_replace_verified 用根 htb 1: 替换 mq 统管全部 TX 队列,
        # 仅在锁根 ROM 失败时降级 try_mq_child_htb!
        if echo "$_existing_root_line" | grep -q "qdisc mq"; then
            if root_htb_replace_verified "$iface"; then
                rm -f "$HNC_DIR/run/tc_mq_child_$iface" 2>/dev/null || true
                _htb_add_ok=1
                _htb_added_by_hnc=1
            elif try_mq_child_htb "$iface"; then
                rm -f "$HNC_DIR/run/tc_root_owned_$iface" 2>/dev/null || true
                _htb_add_ok=1
            fi
        fi

        while [ $_htb_add_ok -ne 1 ] && [ $_htb_retry -lt 3 ]; do
            _htb_out=$(tc qdisc replace dev "$iface" root handle 1: htb default 9999 2>&1)
            if [ -z "$_htb_out" ]; then
                _htb_add_ok=1
                _htb_added_by_hnc=1
                [ $_htb_retry -gt 0 ] && log "init_tc: root htb add succeeded on retry #$_htb_retry"
                break
            fi
            # v5.0 alpha.2 P0-0: 识别 "root qdisc 已被 ROM 预装" 的情况
            # ColorOS oplus-netd 在 wlan2 预装 htb 1: root, 再 add 会失败:
            #   上游 iproute2 报: RTNETLINK answers: File exists
            #   ColorOS 定制 tc 报: tc: invalid argument 'root' to 'command'
            # 此时检查现有 root qdisc 是否为 htb, 是则复用 (HNC 的 class 1:80
            # 会挂到这个已有 htb 下, set_limit 正常工作). 不是则按原逻辑重试.
            # hotfix16.2: fixed mq root fallback. Some ColorOS builds keep qdisc mq as an immutable root.
            # Attach HNC handle 1: under mq child :1 so existing class/filter code can work.
            # hotfix17.3: do not repeatedly re-try mq child leaves inside the retry loop.
            if echo "$_htb_out" | grep -qE "File exists|invalid argument 'root'"; then
                _existing_qdisc=$(tc qdisc show dev "$iface" 2>/dev/null | \
                                   grep "^qdisc htb 1:" | grep "root" | head -1)
                if [ -n "$_existing_qdisc" ]; then
                    log "init_tc: root htb already installed by ROM on $iface, reusing: $_existing_qdisc"
                    _htb_add_ok=1
                    break
                fi
            fi
            log_error "init_tc: root htb add failed (attempt $((_htb_retry+1))/3) on $iface: $_htb_out"
            # 冷启时序问题 retry 前 del 一次 (可能上次 add 部分成功了残留).
            # hotfix17.2: do not delete mq root between retries; qdisc replace root handles it.
            if ! echo "$_existing_root_line" | grep -q "qdisc mq"; then
                tc qdisc del dev "$iface" root 2>/dev/null || true
            fi
            sleep 1
            _htb_retry=$((_htb_retry + 1))
        done

        if [ $_htb_add_ok -eq 0 ]; then
            log_error "init_tc: root htb add FAILED after 3 retries on $iface, continuing to install ingress mirred anyway (上行仍需要)"
            # v5.0 alpha.2 P0-0: 不再 return 1
            # 即使 root htb add 失败, 也要装 ingress mirred, 不然上行限速直接挂.
            # 下行 class 可能因为没有 default 9999 class 表现略异, 但 set_limit
            # 的 ensure_device_class 会建自己的 class, 影响面仅限于未限速设备.
        fi
    fi

    # v5.0 alpha.2 P0-0: 独立装 ingress mirred, 与 root htb add 结果脱钩
    if uplink_supported_runtime; then
        install_ingress_mirred "$iface"
    else
        log_uplink_unsupported_once "init_tc"
    fi
    _hnc_install_clsact_bpf "$iface"

    # 以下 class / ingress qdisc / ifb 等代码只在 root htb OK 时执行
    # rc36 (TC-1): root htb 彻底失败时返回 1(此前静默 return 0 误导调用方)。ingress
    # mirred 已在上面无条件装好,这里返回 1 只是如实上报"HTB 树没建成",让
    # ensure_egress_htb_ready / CLI init 拿到准确状态;set_limit 等会据此正确中止而非
    # 在缺失的 parent 1:1 上继续。
    if [ "$_htb_add_ok" != "1" ]; then
        log_error "init_tc: HTB tree NOT built on $iface (root htb failed); returning 1 after ingress mirred install"
        return 1
    fi

    if [ "$_htb_added_by_hnc" = "1" ]; then
        echo "$iface" > "$HNC_DIR/run/tc_root_owned_$iface" 2>/dev/null || true
    elif [ ! -f "$HNC_DIR/run/tc_root_owned_$iface" ] && [ ! -f "$HNC_DIR/run/tc_mq_child_$iface" ]; then
        tc_snapshot_shared_classes "$iface"
    fi
    tc class add dev "$iface" parent 1:  classid 1:1    htb rate "$DEFAULT_RATE" ceil "$DEFAULT_RATE" burst 200k cburst 200k 2>/dev/null
    tc class add dev "$iface" parent 1:1 classid 1:9999 htb rate "$DEFAULT_RATE" ceil "$DEFAULT_RATE" burst 200k cburst 200k 2>/dev/null && tc_class_owner "$iface" 9999 add || true
    # v5.20: 默认类叶子走 qdisc_caps 默认链(fq_codel 优先 → cake → fq → sfq), 已有叶子不动
    default_class_leaf_ensure "$iface" || true

    if uplink_supported_runtime; then
        # 非测试模式下 L1869 已完成首轮 install_ingress_mirred, 跳过冗余第二次调用; 测试模式保留黄金序列不变
        if [ -n "${HNC_TEST_MODE:-}" ]; then
            install_ingress_mirred "$iface" || log_error "init_tc: ingress mirred ensure failed on $iface"
        fi
        # ── IFB0 Egress HTB（上传整形）──────────────────────────
        # v5.0 alpha.3 P1: 同 wlan2, 保留已有 htb qdisc, 避免清掉 class 1:XX
        _ifb_root=$(tc qdisc show dev "$IFB_IFACE" 2>/dev/null | awk '$4 == "root" {print $2; exit}')
        case "$_ifb_root" in
            htb)
                tc_snapshot_shared_classes "$IFB_IFACE"
                log "init_tc: preserving existing ifb0 htb root"
                ;;
            *)
                tc qdisc del dev "$IFB_IFACE" root 2>/dev/null || true
                tc qdisc add dev "$IFB_IFACE" root handle 1: htb default 9999 2>/dev/null && record_ifb_owner root
                ;;
        esac
        # class 1:1 / 1:9999 add 是幂等的 (已存在会 silent fail, 无害)
        tc class add dev "$IFB_IFACE" parent 1:  classid 1:1    htb rate "$DEFAULT_RATE" ceil "$DEFAULT_RATE" burst 200k cburst 200k 2>/dev/null
        tc class add dev "$IFB_IFACE" parent 1:1 classid 1:9999 htb rate "$DEFAULT_RATE" ceil "$DEFAULT_RATE" burst 200k cburst 200k 2>/dev/null && tc_class_owner "$IFB_IFACE" 9999 add || true
        default_class_leaf_ensure "$IFB_IFACE" || true  # v5.20
    else
        log_uplink_unsupported_once "init_tc"
        log "init_tc: skip IFB0 root/classes because uplink is unsupported"
    fi

    # rc36 (GS-1): HTB 树刚建好,若持久化里全局整形是开的,把 1:1 ceil 重新压回 WAN 带宽。
    # 防 ROM 换根 qdisc 触发重建后整形静默失效。树已就绪,set_global_shaper 不会递归。
    apply_global_shaper_if_enabled "$iface" || log "init: global shaper needs reconciliation"

    # 非测试模式下 L1873 已安装 clsact BPF, 跳过冗余第二次调用
    if [ -n "${HNC_TEST_MODE:-}" ]; then
        _hnc_install_clsact_bpf "$iface"
    fi

    log "=== TC init OK ==="
}

# ═══════════════════════════════════════════════════════════════
# 设置设备限速
# 用法: set_limit <iface> <mark_id> <down_mbps> <up_mbps> [ip]
#
# v3.3.2 重构：限速与延迟完全解耦
#   - 启用限速：ensure_device_class（首次建 class+leaf+filter）+ set_rate_only
#   - 关闭限速：只把 rate 重置为 DEFAULT_RATE，不删 class，不碰 leaf netem
#   - 结果：关限速时若该设备还有延迟，延迟保持不变
# ═══════════════════════════════════════════════════════════════
# ─── v5.1 hotfix: ifb0 root htb 自愈 ──────────────────────
ensure_ifb_root_v1() {
    if ! uplink_supported_runtime; then
        log_uplink_unsupported_once "ensure_ifb_root_v1"
        return 1
    fi
    if ! ip link show "$IFB_IFACE" >/dev/null 2>&1; then
        load_ifb || return 1
    fi
    local _root
    _root=$(tc qdisc show dev "$IFB_IFACE" 2>/dev/null | awk '$4 == "root" {print $2; exit}')
    [ "$_root" = "htb" ] && return 0
    log "ensure_ifb_root_v1: ifb0 root='$_root' rebuilding htb"
    ip link set dev "$IFB_IFACE" up 2>/dev/null || true
    tc qdisc del dev "$IFB_IFACE" root 2>/dev/null || true
    tc qdisc add dev "$IFB_IFACE" root handle 1: htb default 9999 2>/dev/null || return 1
    record_ifb_owner root
    tc class add dev "$IFB_IFACE" parent 1:  classid 1:1    htb rate "$DEFAULT_RATE" ceil "$DEFAULT_RATE" burst 200k cburst 200k 2>/dev/null || true
    tc class add dev "$IFB_IFACE" parent 1:1 classid 1:9999 htb rate "$DEFAULT_RATE" ceil "$DEFAULT_RATE" burst 200k cburst 200k 2>/dev/null && tc_class_owner "$IFB_IFACE" 9999 add || true
    default_class_leaf_ensure "$IFB_IFACE" || true  # v5.20
    log "ensure_ifb_root_v1: rebuilt OK"
    return 0
}

# ─── v5.1 hotfix: wlan2 ingress pref 1 mirred 自愈 ─────
ensure_ingress_mirred_v1() {
    local iface=$1
    [ -z "$iface" ] && return 1
    if ! uplink_supported_runtime; then
        log_uplink_unsupported_once "ensure_ingress_mirred_v1"
        return 0
    fi
    # hotfix13: use the unified netlink/shell fallback path.
    # Accept matchall, u32 and parent ffff: variants instead of only pref-1 matchall.
    # v5.12: iproute2 实际输出是 "mirred (Egress Redirect to device ifb0) stolen",
    # 旧模式 "mirred.*redirect dev ifb0"(区分大小写 + "dev")永远匹配不到 → 每次
    # set_limit(up>0)/ensure_ingress 都判"缺失"去 del pref 1 再重装:上行在重装
    # 窗口内不经 ifb0 整形;netlink 工具不可用时还会每次再起一个 45s 的异步重试
    # worker。改为与 watchdog ensure_tc_uplink_healthy 相同的宽松匹配。
    local _ing_dump
    _ing_dump=$(tc filter show dev "$iface" ingress 2>/dev/null)
    [ -z "$_ing_dump" ] && _ing_dump=$(tc filter show dev "$iface" parent ffff: 2>/dev/null)
    if printf '%s
' "$_ing_dump" | grep -qiE "mirred.*redirect.*$IFB_IFACE"; then
        # 若旧版 mirred 仍占在 pref 1 且当前存在 clsact 产物, 平滑迁至 pref 2 释放 pref 1 并安装 clsact!
        if printf '%s
' "$_ing_dump" | awk -v ifb="$IFB_IFACE" '
            BEGIN { cur=0; hit=0; ifb_lc=tolower(ifb) }
            {
                ln=tolower($0)
                for (i=1; i<NF; i++) if (($i=="pref" || $i=="prio") && $(i+1) ~ /^[0-9]+$/) cur=$(i+1)+0
                if (ln ~ ("mirred.*redirect.*" ifb_lc) && cur == 1) { hit=1; exit 0 }
            }
            END { exit(hit ? 0 : 1) }
        ' && [ -f "${HNC_DIR:-/data/local/hnc}/bin/hnc_clsact.o" ] && [ -x "${HNC_DIR:-/data/local/hnc}/bin/hnc_clsact_ctl" ]; then
            log "ensure_ingress_mirred_v1: migrating legacy pref 1 mirred to pref 2 on $iface for clsact"
            tc filter del dev "$iface" ingress pref 1 2>/dev/null || tc filter del dev "$iface" parent ffff: pref 1 2>/dev/null || true
            install_ingress_mirred "$iface"
            _hnc_install_clsact_bpf "$iface"
            return 0
        fi
        return 0
    fi
    log "ensure_ingress_mirred_v1: mirred missing on $iface, reinstalling via unified path"
    install_ingress_mirred "$iface"
    local _mrc=$?
    _hnc_install_clsact_bpf "$iface"
    return $_mrc
}

_maybe_v6_sync_in_set_limit() {
    [ "${HNC_SKIP_INNER_V6_SYNC:-0}" = "1" ] && return 0
    sh "$HNC_DIR/bin/v6_sync.sh" sync >> "$LOG" 2>&1 || true
}

set_limit() {
    local iface=$1 mark_id=$2 down_mbps=${3:-0} up_mbps=${4:-0} ip=${5:-}
    _validate_mark_id "$mark_id" || return 1
    local class_id; class_id=$(_class_id_for_mark "$mark_id")  # v5.12: mid=1 → 1:100

    log "set_limit: mark=$mark_id ip=${ip:-(none)} dn=${down_mbps}M up=${up_mbps}M qos=$(qos_mode) scale=$(qos_scale_percent)%"

    # hotfix16.9: if capability_probe proved HTB unavailable, do not try to
    # create classes/qdiscs. On MIUI14 this used to block WebUI until timeout.
    if ! tc_limit_supported_runtime; then
        if gt0 "$down_mbps" || gt0 "$up_mbps"; then
            log_tc_unsupported_once "set_limit" "tc_htb"
            echo "LIMIT_APPLY_MODE=unsupported"
            return 66
        fi
        log_tc_unsupported_once "set_limit_clear" "tc_htb"
        echo "LIMIT_APPLY_MODE=unsupported_clear_skip"
        return 0
    fi

    # ── Egress（下载：热点→设备）──────────────────────────────
    if gt0 "$down_mbps"; then
        ensure_egress_htb_ready "$iface" "set_limit" || return 1
        ensure_device_class "$iface" "$class_id" "$ip" || return 1
        # v5.20: rate/burst/quantum 统一由 class_args_for 计算(含校准比例语义)
        local _dn_args; _dn_args=$(class_args_for "$down_mbps" down)
        local dn_effective_mbps dn_rate dn_burst dn_quantum
        dn_effective_mbps=$(echo "$_dn_args" | awk '{print $1}')
        dn_rate=$(echo "$_dn_args" | awk '{print $2}')
        dn_burst=$(echo "$_dn_args" | awk '{print $3}')
        dn_quantum=$(echo "$_dn_args" | awk '{print $4}'); [ "$dn_quantum" = "-" ] && dn_quantum=""
        if ! set_rate_only "$iface" "$class_id" "$dn_rate" "$dn_burst" "$dn_quantum"; then
            log_error "set_limit: egress rate set failed dev=$iface class=1:$class_id; retrying after HTB self-heal"
            ensure_egress_htb_ready "$iface" "set_limit_rate_retry" && ensure_device_class "$iface" "$class_id" "$ip" && \
                set_rate_only "$iface" "$class_id" "$dn_rate" "$dn_burst" "$dn_quantum" || { log_error "set_limit: egress rate set failed after retry dev=$iface class=1:$class_id"; return 1; }
        fi
        tune_leaf_netem_limit "$iface" "$class_id" "$dn_effective_mbps"  # rc18: size placeholder queue to the rate
        log "  Egress 1:$class_id @ $dn_rate burst $dn_burst quantum ${dn_quantum:-auto} (requested=${down_mbps}M effective=${dn_effective_mbps}M)"
    else
        # 关限速：只重置 rate，保留 leaf netem（可能承载延迟）
        if class_exists "$iface" "$class_id"; then
            set_rate_only "$iface" "$class_id" "$DEFAULT_RATE" 200k || { log_error "set_limit: egress rate clear failed dev=$iface class=1:$class_id"; return 1; }
            tune_leaf_netem_limit "$iface" "$class_id" 0  # rc18: rate cleared → generous placeholder queue
            log "  Egress 1:$class_id rate cleared (leaf preserved)"
        fi
    fi

    # ── Ingress（上传：设备→热点，通过 ifb0）────────────────
    # hotfix5: do not make downlink-only rules depend on IFB/mirred. Some Android
    # kernels/ROM states cannot prepare IFB immediately; downlink shaping can still
    # work, so only initialise IFB when an uplink limit is requested. When up=0,
    # best-effort clear an existing ifb class if it is present, but never fail the
    # whole downlink rule just because IFB is unavailable.
    if gt0 "$up_mbps"; then
        if ! uplink_supported_runtime; then
            # rc18: IFB/mirred unavailable. Try the ingress-police fallback that
            # capability_probe already detected (uplink_mode=police) before giving
            # up on uplink. Per-client police by src IP on the hotspot iface — no
            # IFB needed. IPv4 only; best-effort → falls back to downlink-only.
            if [ "$(cap_uplink_mode_value 2>/dev/null)" = "police" ] && \
               ensure_ingress_qdisc "$iface" && \
               set_uplink_police "$iface" "$class_id" "$ip" "$(mbps_to_rate "$up_mbps")" "${HNC_CLIENT_MAC:-}"; then
                log "  Ingress(police) src=${ip:-(v6-only)} @ ${up_mbps}M (IFB unavailable → police fallback)"
                echo "LIMIT_APPLY_MODE=full_police"
                _maybe_v6_sync_in_set_limit
                return 0
            fi
            log_uplink_unsupported_once "set_limit"
            log "  Ingress skipped: uplink unsupported (no IFB, no police); keeping downlink only"
            echo "LIMIT_APPLY_MODE=down_only"
            _maybe_v6_sync_in_set_limit
            return 8
        fi
        if ! ensure_ifb_root_v1; then
            log_error "set_limit: ensure_ifb_root_v1 failed, keeping downlink only"
            echo "LIMIT_APPLY_MODE=down_only"
            _maybe_v6_sync_in_set_limit
            return 8
        fi
        if ! ensure_ingress_mirred_v1 "$iface"; then
            log_error "set_limit: ensure_ingress_mirred_v1 failed, keeping downlink only"
            echo "LIMIT_APPLY_MODE=down_only"
            _maybe_v6_sync_in_set_limit
            return 8
        fi
        if ! ensure_device_class "$IFB_IFACE" "$class_id" "$ip"; then
            log_error "set_limit: ensure_device_class ifb0 failed, keeping downlink only"
            echo "LIMIT_APPLY_MODE=down_only"
            _maybe_v6_sync_in_set_limit
            return 8
        fi
        local up_rate;  up_rate=$(mbps_to_rate "$up_mbps")
        local up_burst; up_burst=$(burst_for_rate "$up_mbps")
        local up_quantum; up_quantum=$(quantum_for_rate "$up_mbps")  # v5.20
        if ! set_rate_only "$IFB_IFACE" "$class_id" "$up_rate" "$up_burst" "$up_quantum"; then
            log_error "set_limit: ingress rate set failed, keeping downlink only"
            echo "LIMIT_APPLY_MODE=down_only"
            _maybe_v6_sync_in_set_limit
            return 8
        fi
        log "  Ingress(ifb0) 1:$class_id @ $up_rate burst $up_burst"
        echo "LIMIT_APPLY_MODE=full"
    else
        clear_uplink_police "$iface" "$class_id"  # rc18: best-effort clear police fallback filter
        if class_exists "$IFB_IFACE" "$class_id"; then
            set_rate_only "$IFB_IFACE" "$class_id" "$DEFAULT_RATE" 200k || log_error "set_limit: ingress rate clear best-effort failed dev=$IFB_IFACE class=1:$class_id"
            log "  Ingress(ifb0) 1:$class_id rate cleared best-effort (leaf preserved)"
        else
            log "  Ingress(ifb0) skipped: up=0 and no existing class 1:$class_id"
        fi
        echo "LIMIT_APPLY_MODE=full"
    fi

    # v3.4.0：触发 v6 sync，让 IPv6 流量也能被这条限速规则覆盖
    # sync_all 是幂等的，对没有变化的设备零开销
    _maybe_v6_sync_in_set_limit
    return 0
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
    local iface=$1 mid=$2 idx marker
    idx=$(tc_ifindex "$iface") || idx=-
    marker="$HNC_DIR/run/tc_delay_$mid"
    printf '%s %s %s %s %s %s\n' "$iface" "$idx" "$3" "$4" "$5" "$6" > "$marker.tmp.$$" &&
        mv -f "$marker.tmp.$$" "$marker" && return 0
    rm -f "$marker.tmp.$$" 2>/dev/null
    return 1
}

# 同一个 tc_action.lock 内先保存两侧，后写入并核验。只有确认旧上行
# 不再产生弱网效果时才允许把全部 RTT 放在下行。
delay_apply_leaves() {
    local iface=$1 cid=$2 delay=$3 jitter=$4 loss=$5 ip=$6 down_before=$7 up_before=$8 policy=$9
    local half eg ig ifb_ok=0
    if ! gt0 "$delay" && ! gt0 "$jitter" && ! gt0 "$loss"; then
        if netem_active "$down_before"; then
            set_netem_only "$iface" "$cid" 0 0 0 || return 1
        fi
        if netem_active "$up_before"; then
            set_netem_only "$IFB_IFACE" "$cid" 0 0 0 || return 1
        fi
        DELAY_MODE=none
        return 0
    fi

    ensure_egress_htb_ready "$iface" set_delay || return 1
    ensure_device_class "$iface" "$cid" "$ip" keep_rate || return 1
    # 升级到双向前需确认 IFB 已 UP、HTB 及来自当前 AP 的重定向都齐备。
    # 上传类别存在且可用时先装上传，再决定下行分配半程或全部 RTT。
    half=$(awk -v d="$delay" 'BEGIN{print int((d+1)/2),int(d/2)}')
    eg=${half% *}
    ig=${half#* }
    if [ "$policy" != strict_egress ] && uplink_supported_runtime && tc_ifb_path_ready "$iface" &&
        ensure_device_class "$IFB_IFACE" "$cid" "$ip" keep_rate &&
        set_netem_only "$IFB_IFACE" "$cid" "$ig" "$jitter" "$loss"; then
        ifb_ok=1
    fi
    if [ "$ifb_ok" = 1 ]; then
        DELAY_MODE=full
    else
        # 上行安装失败可能遗留旧参数。先读回，残留清不掉则整体回滚。
        local up_now
        up_now=$(netem_snapshot "$IFB_IFACE" "$cid") || return 1
        if netem_active "$up_now"; then
            set_netem_only "$IFB_IFACE" "$cid" 0 0 0 || return 1
        fi
        eg=$delay
        DELAY_MODE=egress_only
    fi
    set_netem_only "$iface" "$cid" "$eg" "$jitter" "$loss" || return 1
    if [ "$ifb_ok" = 1 ]; then tc_ifb_path_ready "$iface" || return 1; fi
    return 0
}

set_delay() {
    local iface=$1 mark_id=$2 delay_ms=${3:-0} jitter_ms=${4:-0} loss=${5:-0} ip=${6:-}
    _validate_mark_id "$mark_id" && tc_valid_iface "$iface" || return 1
    case "$delay_ms$jitter_ms$loss" in *[!0-9.]*) return 1 ;; esac
    [ "${#delay_ms}" -le 5 ] && [ "${#jitter_ms}" -le 4 ] && [ "${#loss}" -le 32 ] || return 1
    # 兼容脚本恢复的数值与 Go API 使用相同上限，拒绝非法数值和非整毫秒。
    awk -v d="$delay_ms" -v j="$jitter_ms" -v l="$loss" 'BEGIN{
        exit !(d~/^[0-9]+$/ && j~/^[0-9]+$/ && l~/^[0-9]+([.][0-9]+)?$/ &&
               d+0<=10000 && j+0<=5000 && l+0<=100)}' || return 1
    local cid down_before up_before rollback=0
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
    DELAY_MODE=""
    DELAY_VERIFY=verified
    if delay_apply_leaves "$iface" "$cid" "$delay_ms" "$jitter_ms" "$loss" "$ip" "$down_before" "$up_before" "$7" &&
        delay_runtime_state "$iface" "$mark_id" "$delay_ms" "$jitter_ms" "$loss" "$DELAY_MODE"; then
        echo "DELAY_APPLY_MODE=$DELAY_MODE"
        echo "DELAY_VERIFY=$DELAY_VERIFY"
        log "set_delay: $DELAY_MODE mark=$mark_id RTT=${delay_ms}ms jitter=${jitter_ms}ms loss=${loss}% ($DELAY_VERIFY)"
        return 0
    fi

    netem_restore_leaf "$iface" "$cid" "$down_before" || rollback=1
    netem_restore_leaf "$IFB_IFACE" "$cid" "$up_before" || rollback=1
    if [ "$rollback" != 0 ]; then
        delay_runtime_state "$iface" "$mark_id" "$delay_ms" "$jitter_ms" "$loss" pending || true
        : > "$HNC_DIR/run/tc_restore_pending"
        log_error "set_delay: rollback unverified $iface 1:$cid"
        return 14
    fi
    echo "DELAY_ROLLBACK=ok"
    return 1
}

set_all() {
    # hotfix16.4: set_limit / set_delay may return 8 for partial success
    # (downlink/egress applied, IFB uplink unavailable). Do not abort restore/apply in that case.
    local rc_limit rc_delay partial=0
    set_limit "$1" "$2" "$3" "$4" "${8:-}"
    rc_limit=$?
    [ "$rc_limit" = "8" ] && partial=1
    [ "$rc_limit" != "0" ] && [ "$rc_limit" != "8" ] && return "$rc_limit"

    set_delay "$1" "$2" "$5" "${6:-0}" "${7:-0}" "${8:-}"
    rc_delay=$?
    [ "$rc_delay" = "8" ] && partial=1
    [ "$rc_delay" != "0" ] && [ "$rc_delay" != "8" ] && return "$rc_delay"

    [ "$partial" = "1" ] && return 8
    return 0
}

# ─── 移除设备所有规则 ────────────────────────────────────────
remove_device() {
    local iface=$1 mark_id=$2
    _validate_mark_id "$mark_id" || return 1
    local class_id; class_id=$(_class_id_for_mark "$mark_id")  # v5.12: mid=1 → 1:100
    local mark; mark=$(hnc_dev_mark_hex "$mark_id")
    local handle_spec="${mark}/${DEV_MARK_MASK}"
    local prio=$((FILTER_PRIO_BASE + mark_id))

    # 1) 若挂载了 app_qos 或 app_limits 子类, 必须先清空 parent 1:$class_id 的过滤器和所有子类(1:a0XX, 1:9XXX, 1:9eXX)!
    local _had_aq=0
    if app_qos_owns_class "$iface" "$class_id"; then
        _had_aq=1
        HNC_SKIP_ENSURE_CLASS=1 sh "$HNC_DIR/bin/apply_app_qos.sh" teardown "$iface" "$mark_id" >/dev/null 2>&1 || true
    fi
    if app_limits_owns_class "$iface" "$class_id"; then
        tc filter del dev "$iface" parent "1:$class_id" 2>/dev/null || true
        if [ -f "$HNC_DIR/run/app_limits.tree" ]; then
            awk -v d="$iface" -v p="1:$class_id" '($1=="APP" || $1=="DEF") && $2==d && $3==p {print $4}' "$HNC_DIR/run/app_limits.tree" 2>/dev/null |                 while read -r _sc; do
                    [ -n "$_sc" ] && tc class del dev "$iface" classid "$_sc" 2>/dev/null || true
                done
            awk -v d="$iface" -v p="1:$class_id" -v c="$class_id" '
                $1=="DEV" && $2==d && $3==c { next }
                ($1=="APP" || $1=="DEF") && $2==d && $3==p { next }
                { print }
            ' "$HNC_DIR/run/app_limits.tree" > "$HNC_DIR/run/app_limits.tree.tmp" 2>/dev/null                 && mv -f "$HNC_DIR/run/app_limits.tree.tmp" "$HNC_DIR/run/app_limits.tree" 2>/dev/null || true
        fi
        tc class show dev "$iface" 2>/dev/null | awk -v p="1:$class_id" '
            $1=="class" && $2=="htb" {
                for(i=4;i<=NF;i++) if($i=="parent" && $(i+1)==p) print $3
            }' | while read -r _sc; do
                [ -n "$_sc" ] && tc class del dev "$iface" classid "$_sc" 2>/dev/null || true
            done
        tc class del dev "$iface" classid "1:$(printf '%x' $((0x9e00 + mark_id)))" 2>/dev/null || true
        grep -vx "$iface $class_id" "$APP_LIMITS_DEVS" > "$APP_LIMITS_DEVS.tmp" 2>/dev/null || : > "$APP_LIMITS_DEVS.tmp"
        if [ -s "$APP_LIMITS_DEVS.tmp" ]; then
            mv -f "$APP_LIMITS_DEVS.tmp" "$APP_LIMITS_DEVS"
        else
            rm -f "$APP_LIMITS_DEVS.tmp" "$APP_LIMITS_DEVS" 2>/dev/null
        fi
    fi

    for dev in "$iface" "$IFB_IFACE"; do
        tc filter del dev "$dev" parent 1: prio "$prio" 2>/dev/null || true
        tc filter del dev "$dev" parent 1: protocol all pref "$FILTER_PRIO_FW" handle "$handle_spec" fw 2>/dev/null || true
        if [ -z "$HNC_TEST_MODE" ]; then
            tc filter del dev "$dev" parent 1: protocol ip pref "$FILTER_PRIO_FW" handle "$handle_spec" fw 2>/dev/null || true
            tc filter del dev "$dev" parent 1: protocol ipv6 pref 3 handle "$handle_spec" fw 2>/dev/null || true
        fi
        if [ "$dev" = "$iface" ] && { [ -z "$HNC_TEST_MODE" ] || [ "$_had_aq" = "1" ]; }; then
            tc filter del dev "$dev" parent 1: protocol all pref 50 handle "$handle_spec" fw 2>/dev/null || true
            tc filter del dev "$dev" parent 1: protocol ip pref 50 handle "$handle_spec" fw 2>/dev/null || true
            tc filter del dev "$dev" parent 1: protocol ipv6 pref 50 handle "$handle_spec" fw 2>/dev/null || true
            tc filter del dev "$dev" parent 1: protocol ipv6 pref 51 handle "$handle_spec" fw 2>/dev/null || true
        fi
        tc qdisc del dev "$dev" parent "1:$class_id" 2>/dev/null || true
        tc class del dev "$dev" classid "1:$class_id" 2>/dev/null && { tc_class_owner "$dev" "$class_id" del; netem_remember "$dev" "$class_id" 0 0 0; } || true
    done
    clear_uplink_police "$iface" "$class_id"
    log "Removed TC rules: mark_id=$mark_id"
}

# ─── 恢复持久化规则 ──────────────────────────────────────────
# rc3.1.30 Bug B 修复 · 用 MAC 查 devices.json 里当前真实 IP
# devices.json 由 hotspotd C daemon 实时维护 (netlink RTGRP_NEIGH event-driven).
# 跟 apply_device_rule.sh 的 get_ip() 同逻辑 · 挪过来避免跨脚本 source 依赖.
# 找不到时返回空字符串 (调用方需 fallback).
get_current_ip() {
    local mac=$1
    [ -f "$DEVICES_FILE" ] || { echo ""; return; }
    tr -d '\r\n' < "$DEVICES_FILE" 2>/dev/null | awk -v m="$mac" '
    {
        s = tolower($0)
        needle = "\"" tolower(m) "\""
        pos = 1
        while ((off = index(substr(s, pos), needle)) > 0) {
            idx = pos + off - 1
            tail = substr(s, idx + length(needle))
            if (match(tail, /^[[:space:]]*:[[:space:]]*\{/)) {
                rest = substr(tail, RSTART + RLENGTH)
                depth = 1; ins = 0; endpos = 0; n = length(rest)
                for (i = 1; i <= n && depth > 0; i++) {
                    c = substr(rest, i, 1)
                    if (ins) {
                        if (c == "\\") { i++; continue }
                        if (c == "\"") ins = 0
                    } else {
                        if (c == "\"") ins = 1
                        else if (c == "{") depth++
                        else if (c == "}") { depth--; if (depth == 0) { endpos = i - 1; break } }
                    }
                }
                blk = (endpos > 0) ? substr(rest, 1, endpos) : ""
                if (match(blk, /"ip"[[:space:]]*:[[:space:]]*"[0-9.]+"/)) {
                    seg = substr(blk, RSTART, RLENGTH)
                    if (match(seg, /[0-9.]+/)) {
                        print substr(seg, RSTART, RLENGTH)
                        exit
                    }
                }
                exit
            }
            pos = idx + length(needle)
        }
    }
    '
}


current_iface_prefix24() {
    local iface=$1 ip
    ip=$(ip -4 addr show "$iface" 2>/dev/null | awk '/inet /{split($2,a,"/"); print a[1]; exit}')
    [ -n "$ip" ] || return 1
    echo "$ip" | awk -F. 'NF==4{print $1"."$2"."$3"."}'
}

ip_prefix24() {
    echo "$1" | awk -F. 'NF==4{print $1"."$2"."$3"."}'
}

# v3.4.1：彻底移除 python3 依赖。改用纯 awk 解析 rules.json，
# 正确处理浮点数（v3.3.6 用 grep `[0-9]*` 会把 0.8 截断为 0 这种祖传 bug
# 已经修复，但仍依赖 python3。某些精简 ROM 没有 python3，restore 直接静默
# 失败，看起来"重启后规则丢了"。现在用 awk 一遍解析整个 MAC block，
# 输出 mark_id|ip|down|up|delay|jitter 格式。）
restore_rules() {
    log "Restoring rules from $RULES_FILE"
    [ -f "$RULES_FILE" ] || return 0
    local iface=${1:-}
    [ -n "$iface" ] || iface=$(sh "$HNC_DIR/bin/device_detect.sh" iface)
    # v5.9.91 修: 空 iface 提前退出(对齐 init_tc 的守卫)。启动早期 device_detect
    # 可能探测失败,旧代码 iface="" 时整条恢复链空跑,末尾的 clsact 安装也拿到
    # 空 iface 只打 WARN —— watchdog 以为恢复完成,实际什么都没恢复。
    if [ -z "$iface" ] || ! ip link show "$iface" >/dev/null 2>&1; then
        log_error "restore_rules: skipped, invalid iface='$iface'"
        return 1
    fi
    local cur_prefix; cur_prefix=$(current_iface_prefix24 "$iface" 2>/dev/null)
    local limit_supported=1 delay_supported=1
    tc_limit_supported_runtime || limit_supported=0
    tc_delay_supported_runtime || delay_supported=0
    [ "$limit_supported" = "0" ] && log_tc_unsupported_once "restore_rules" "tc_htb"
    [ "$delay_supported" = "0" ] && log_tc_unsupported_once "restore_rules" "tc_netem"

    # v5.0 alpha.2 hotfix2: 强制装 ingress mirred (保证重启后上行限速生效)
    # watchdog 判定 "qdisc htb 1: 已存在" (oplus 装的) 时会跳过 init_tc, 导致
    # install_ingress_mirred 从没被调用。restore_rules 开头强制调一次, 幂等,
    # 保证 HNC 的 pref 1 matchall → ifb0 就位。
    if [ -n "$iface" ] && ip link show "$iface" >/dev/null 2>&1; then
        if uplink_supported_runtime; then
            install_ingress_mirred "$iface"
        else
            log_uplink_unsupported_once "restore_rules"
        fi
    fi

    # 提取所有设备 MAC（只匹配 devices 对象里有 mark_id 的条目）
    # rc3.1.34 修 #15: 之前 `grep -oE` 全文搜会把 blacklist 数组里的 MAC 也匹进来.
    # 这些 MAC 在下面 awk 找 `"$mac": {` 模式时永远 fail, fields 空 → continue.
    # 正确性 OK 但浪费 N 次全文件 awk 扫. 现在用 awk 锁定 devices section, 只在
    # 那里抽 MAC. brace counting 跟 #11 一样识别字符串 (hostname 含 brace).
    local macs; macs=$(awk '
    BEGIN { in_devices = 0; depth = 0; in_string = 0 }
    {
        line = $0
        i = 1
        while (i <= length(line)) {
            if (!in_devices) {
                # 找 "devices": {
                rest = substr(line, i)
                if (match(rest, /"devices"[[:space:]]*:[[:space:]]*\{/)) {
                    i += RSTART + RLENGTH - 1
                    in_devices = 1
                    depth = 1
                    in_string = 0
                    continue
                }
                i++
            } else {
                c = substr(line, i, 1)
                if (in_string) {
                    if (c == "\\") {
                        i += 2
                        continue
                    } else if (c == "\"") {
                        in_string = 0
                    }
                } else {
                    if (c == "\"") {
                        # 可能是 mac key, 试着抽 17 字符 mac
                        rest = substr(line, i)
                        if (match(rest, /^"([0-9a-fA-F]{2}:){5}[0-9a-fA-F]{2}"[[:space:]]*:/)) {
                            mac = substr(rest, 2, 17)
                            print tolower(mac)
                        }
                        in_string = 1
                    } else if (c == "{") {
                        depth++
                    } else if (c == "}") {
                        depth--
                        if (depth == 0) {
                            in_devices = 0  # devices section 结束
                        }
                    }
                }
                i++
            }
        }
    }' "$RULES_FILE" | sort -u)
    local restore_fail_streak=0
    # v5.9.0: 侧信道失败计数(iptables mark / blacklist_add)。此前这些返回值被
    # 静默丢弃 —— gate/mac 自阻塞时代每台设备的 mark 都超时失败且无人知晓。
    # 失败不中断循环(尽力恢复其余设备),但计数>0 时 restore 最终 rc=1。
    local restore_side_fail=0 restore_tc_fail=0
    export HNC_SKIP_INNER_V6_SYNC=1
    for mac in $macs; do
        # v5.9.1 P1: 续租失败 = 锁已易主(被陈旧回收交给别人)。必须立即中止:
        # 继续跑就是无锁写 tc 树,正是这把锁要防的双写者。rc 12 复用 dispatcher
        # 既有的 busy 约定,watchdog 据此判为"竞争"而非"修复失败",不污染熔断。
        if ! tc_action_lock_renew; then
            unset HNC_SKIP_INNER_V6_SYNC
            log_error "restore_rules: 锁已易主, 中止恢复 (mac=$mac)"
            return 12
        fi
        # v3.4.1：纯 awk 解析。先在 rules.json 里定位 "mac": { ... } 块，
        # 然后从块里逐字段抽 mark_id/ip/down_mbps/up_mbps/delay_ms/jitter_ms。
        # 不依赖 python3，浮点数原样保留。
        # rc3.1.34 修 #11: brace counting 必须跳过 JSON 字符串内的 `{` `}`.
        # 之前 hostname 含 `{` `}` (DHCP option 12 / mDNS, 罕见但合法字符) 会
        # 让 depth 计数错位 → block 边界错 → 后续 mark_id 字段抽不到 → 设备
        # restore 失败 (限速规则丢失). 加 in_string 状态机, 见 `"` 翻转状态,
        # 字符串内的 brace 不计入 depth. 同时识别 `\"` (转义引号不结束字符串)
        # 和 `\\` (转义反斜杠).
        local fields; fields=$(awk -v mac="$mac" '
        { doc = doc $0 "\n" }
        END {
            pat = "\"" mac "\"[[:space:]]*:[[:space:]]*\\{"
            if (match(doc, pat)) {
                start = RSTART + RLENGTH
                depth = 1
                in_string = 0
                i = start
                while (i <= length(doc) && depth > 0) {
                    c = substr(doc, i, 1)
                    if (in_string) {
                        if (c == "\\") {
                            # 转义序列, 跳过下一字符 (\" \\ 都不算字符串边界)
                            i++
                        } else if (c == "\"") {
                            in_string = 0
                        }
                    } else {
                        if (c == "\"") in_string = 1
                        else if (c == "{") depth++
                        else if (c == "}") depth--
                    }
                    i++
                }
                block = substr(doc, start, i - start - 1)
                mark_id = ""; ip = ""; down = "0"; up = "0"; delay = "0"; jitter = "0"; loss = "0"; sqm = "false"; limit_disabled = 0
                n = split(block, parts, ",")
                for (j = 1; j <= n; j++) {
                    if (match(parts[j], /"mark_id"[[:space:]]*:[[:space:]]*[0-9]+/)) {
                        s = substr(parts[j], RSTART, RLENGTH)
                        sub(/.*:[[:space:]]*/, "", s); mark_id = s
                    } else if (match(parts[j], /"ip"[[:space:]]*:[[:space:]]*"[^"]*"/)) {
                        s = substr(parts[j], RSTART, RLENGTH)
                        sub(/.*:[[:space:]]*"/, "", s); sub(/"$/, "", s); ip = s
                    } else if (match(parts[j], /"down_mbps"[[:space:]]*:[[:space:]]*[0-9.]+/)) {
                        s = substr(parts[j], RSTART, RLENGTH)
                        sub(/.*:[[:space:]]*/, "", s); down = s
                    } else if (match(parts[j], /"up_mbps"[[:space:]]*:[[:space:]]*[0-9.]+/)) {
                        s = substr(parts[j], RSTART, RLENGTH)
                        sub(/.*:[[:space:]]*/, "", s); up = s
                    } else if (match(parts[j], /"limit_enabled"[[:space:]]*:[[:space:]]*(false|"false")/)) {
                        limit_disabled = 1
                    } else if (match(parts[j], /"delay_ms"[[:space:]]*:[[:space:]]*[0-9.]+/)) {
                        s = substr(parts[j], RSTART, RLENGTH)
                        sub(/.*:[[:space:]]*/, "", s); delay = s
                    } else if (match(parts[j], /"jitter_ms"[[:space:]]*:[[:space:]]*[0-9.]+/)) {
                        s = substr(parts[j], RSTART, RLENGTH)
                        sub(/.*:[[:space:]]*/, "", s); jitter = s
                    } else if (match(parts[j], /"loss_pct"[[:space:]]*:[[:space:]]*[0-9.]+/)) {
                        # rc5.1.1 修 S1: restore_rules 之前忽略了 loss_pct,
                        # 导致用户设置的丢包率每次重启都被清零 (下面 set_all
                        # 调用硬编码 "0"). 现在正确解析并传递.
                        s = substr(parts[j], RSTART, RLENGTH)
                        sub(/.*:[[:space:]]*/, "", s); loss = s
                    } else if (match(parts[j], /"sqm_enabled"[[:space:]]*:[[:space:]]*true/)) {
                        # rc20: 每设备低延迟标志, restore 时一并恢复 AQM 叶子
                        sqm = "true"
                    }
                }
                if (mark_id != "") {
                    if (limit_disabled) { down = "0"; up = "0" }
                    print mark_id "|" ip "|" down "|" up "|" delay "|" jitter "|" loss "|" sqm
                    exit
                }
            }
        }' "$RULES_FILE")
        [ -z "$fields" ] && continue

        local mark_id; mark_id=$(echo "$fields" | cut -d'|' -f1)
        local ip;      ip=$(echo      "$fields" | cut -d'|' -f2)
        local down;    down=$(echo    "$fields" | cut -d'|' -f3)
        local up;      up=$(echo      "$fields" | cut -d'|' -f4)
        local delay;   delay=$(echo   "$fields" | cut -d'|' -f5)
        local jitter;  jitter=$(echo  "$fields" | cut -d'|' -f6)
        local loss;    loss=$(echo    "$fields" | cut -d'|' -f7)
        local sqm;     sqm=$(echo     "$fields" | cut -d'|' -f8)
        [ -z "$mark_id" ] && continue

        # rc3.1.30 Bug B: 优先用 devices.json 里的实时 IP.
        # 手机热点 NAT 段每次随机 (Ling 实测从 10.41.31.x 漂到 10.206.148.x 漂到
        # 10.231.141.x), rules.json 里的 IP 可能是上次会话旧值, restore 时
        # tc u32 filter 装到旧 IP 新流量不 match, 限速/延迟全失效.
        # 实时 IP 查不到 (设备还没上线) 时保留 rules.json 的 fallback.
        # rc3.1.31: 补 else 分支打 stale log, 方便真机装机后 grep "no live IP" 计数
        # 走 stale 路径的规则数量 · 配合 do_full_init 里 +15s 的 delayed restore,
        # 期望第一次 restore 有若干 stale, 第二次 restore 全部收敛 (客户端已上线).
        local live_ip; live_ip=$(get_current_ip "$mac")
        if [ -n "$live_ip" ] && [ "$live_ip" != "$ip" ]; then
            log "  IP updated from rules.json($ip) to live($live_ip) for $mac"
            ip="$live_ip"
        elif [ -z "$live_ip" ]; then
            log "  no live IP for $mac in devices.json, using stale rules.json($ip)"
            # hotfix17.3: skip TC restore for stale offline rules from an old
            # hotspot subnet. Mi 10 changes NAT segments frequently; restoring
            # old 192.168.x.y rules can hold locks and break current actions.
            if [ -n "$ip" ] && [ -n "$cur_prefix" ]; then
                stale_prefix=$(ip_prefix24 "$ip")
                if [ -n "$stale_prefix" ] && [ "$stale_prefix" != "$cur_prefix" ]; then
                    log "  restore skip stale-offline $mac: rule ip=$ip not in current hotspot prefix ${cur_prefix}x"
                    continue
                fi
            fi
        fi

        local want_limit=0 want_delay=0 want_sqm=0
        if gt0 "${down:-0}" || gt0 "${up:-0}"; then want_limit=1; fi
        if gt0 "${delay:-0}" || gt0 "${jitter:-0}" || gt0 "${loss:-0}"; then want_delay=1; fi
        if [ "$sqm" = "true" ]; then want_sqm=1; fi
        if [ "$want_limit" = "1" ] && [ "$limit_supported" = "0" ]; then
            log "  restore skip limit for $mac: tc_htb=false"
            down=0; up=0; want_limit=0
        fi
        if [ "$want_delay" = "1" ] && [ "$delay_supported" = "0" ]; then
            log "  restore skip delay for $mac: tc_netem/tc_htb unsupported"
            delay=0; jitter=0; loss=0; want_delay=0
        fi
        # rc20: 低延迟需要 HTB 叶子类; tc_htb 不支持就别恢复
        if [ "$want_sqm" = "1" ] && [ "$limit_supported" = "0" ]; then want_sqm=0; fi
        if [ "$want_limit" = "0" ] && [ "$want_delay" = "0" ] && [ "$want_sqm" = "0" ]; then
            log "  restore skip tc for $mac: all tc features unsupported or rule is zero"
            continue
        fi

        log "Restoring: $mac mark=$mark_id ip=${ip:-(v6-only)} dn=${down}M up=${up}M delay=${delay}ms loss=${loss}%"
        sh "$HNC_DIR/bin/iptables_manager.sh" mark "${ip:--}" "$mac" "$mark_id"
        mark_rc=$?
        if [ "$mark_rc" -ne 0 ]; then
            restore_side_fail=$((restore_side_fail + 1))
            log_error "restore_rules: iptables mark failed for $mac rc=$mark_rc (counted, continuing)"
        fi
        if HNC_CLIENT_MAC="$mac" set_all "$iface" "$mark_id" "${down:-0}" "${up:-0}" "${delay:-0}" "${jitter:-0}" "${loss:-0}" "$ip"; then
            restore_fail_streak=0
        else
            restore_fail_streak=$((restore_fail_streak + 1))
            restore_tc_fail=$((restore_tc_fail + 1))
            log_error "restore_rules: failed for $mac mark=$mark_id streak=$restore_fail_streak"
            if [ "$restore_fail_streak" -ge 2 ]; then
                log_error "restore_rules: abort after 2 consecutive failures to avoid holding gate_lock/UI stall"
                break
            fi
        fi
        # rc20: 恢复每设备「低延迟」AQM 叶子(set_all 之后, 延迟未占叶子时才生效)
        if [ "$want_sqm" = "1" ]; then
            if ! set_sqm "$iface" "$mark_id" on "$ip" >/dev/null 2>&1; then
                restore_tc_fail=$((restore_tc_fail + 1))
                log_error "restore_rules: set_sqm on failed for $mac"
            fi
        fi
    done
    unset HNC_SKIP_INNER_V6_SYNC
    if [ -f "$HNC_DIR/bin/v6_sync.sh" ]; then
        sh "$HNC_DIR/bin/v6_sync.sh" sync >> "$LOG" 2>&1 || true
    fi

    # 恢复黑名单
    # 修复:旧逐行 in_bl 循环假设 "blacklist": [...] 跨行,但 json_set.sh bl_add
    # 写出的是单行格式 `"blacklist": ["aa:...","bb:..."]`,in_bl 在同一行先被
    # 置 1 立刻又被 ']' 置 0,后面 if 分支永远进不去 → 重启后黑名单从不恢复。
    # 改成:一次性抽整段 "blacklist":[...],再从段里抽所有 MAC,不依赖行边界。
    # v5.9.0: 原 `grep | while read` 管道的 while 体在子 shell 里,失败计数
    # 传不回父 shell;MAC 是无空白 token,word-splitting 安全,改 for 循环。
    local bl_seg bl_macs bl_mac bl_rc
    bl_seg=$(grep -oE '"blacklist"[[:space:]]*:[[:space:]]*\[[^]]*\]' "$RULES_FILE" 2>/dev/null)
    if [ -n "$bl_seg" ]; then
        # v5.9.1 P1: 同上 —— 锁易主即中止(见 per-MAC 循环处注释)
        if ! tc_action_lock_renew; then
            log_error "restore_rules: 锁已易主, 中止恢复 (blacklist 阶段)"
            return 12
        fi
        bl_macs=$(echo "$bl_seg" | grep -oE '([0-9a-f]{2}:){5}[0-9a-f]{2}')
        for bl_mac in $bl_macs; do
            [ -n "$bl_mac" ] || continue
            sh "$HNC_DIR/bin/iptables_manager.sh" blacklist_add "" "$bl_mac"
            bl_rc=$?
            if [ "$bl_rc" -ne 0 ]; then
                restore_side_fail=$((restore_side_fail + 1))
                log_error "restore_rules: blacklist_add failed for $bl_mac rc=$bl_rc (counted, continuing)"
            fi
        done
    fi

    # rc32/rc36: 恢复全局带宽整形器 (opt-in, 默认关)。抽成 apply_global_shaper_if_enabled,
    # 与 init_tc 末尾共用同一逻辑(GS-1),避免两处各写一份导致行为漂移。
    apply_global_shaper_if_enabled "$iface" || {
        # 上传路径缺失时保留下行并交给 HTTPD 的能力恢复轮询，避免整树重建循环。
        [ "$?" = 8 ] || restore_tc_fail=$((restore_tc_fail + 1))
    }

    # T1 tier: ensure clsact BPF filter persists across restore
    _hnc_install_clsact_bpf "$iface"

    if [ "$restore_side_fail" -gt 0 ] || [ "$restore_tc_fail" -gt 0 ]; then
        log_error "restore_rules: $restore_tc_fail tc failures, $restore_side_fail firewall failures"
        return 1
    fi
    log "Restore complete"
}

# ─── 清理 ────────────────────────────────────────────────────
cleanup_tc() {
    local iface=${1:-$(sh "$HNC_DIR/bin/device_detect.sh" iface)}
    # hotfix13: delete root qdisc only when this boot actually created it.
    # Avoid removing ROM/other-module qdisc roots that HNC merely reused.
    if [ -n "$iface" ] && [ -f "$HNC_DIR/run/tc_root_owned_$iface" ]; then
        tc qdisc del dev "$iface" root 2>/dev/null || true
        rm -f "$HNC_DIR/run/tc_root_owned_$iface" 2>/dev/null || true
    elif [ -n "$iface" ] && [ -f "$HNC_DIR/run/tc_mq_child_$iface" ]; then
        tc qdisc del dev "$iface" parent :1 2>/dev/null || tc qdisc del dev "$iface" parent 0:1 2>/dev/null || true
        rm -f "$HNC_DIR/run/tc_mq_child_$iface" 2>/dev/null || true
    else
        log "cleanup_tc: preserving root qdisc on $iface (not owned by HNC)"
    fi
    if [ -n "$iface" ]; then
        # 绝不删整个 clsact qdisc(GKI AOSP tether offload BPF 程序挂载于其上), 仅摘除 HNC 自装的 pref 1/2/3 与 police 301..400 / 5301..7400 / 20001..20100 / 25001..27100!
        tc filter del dev "$iface" ingress pref 3 2>/dev/null || true
        tc filter del dev "$iface" parent ffff: pref 3 2>/dev/null || true
        tc filter del dev "$iface" ingress pref 2 2>/dev/null || true
        tc filter del dev "$iface" parent ffff: pref 2 2>/dev/null || true
        tc filter del dev "$iface" ingress pref 1 2>/dev/null || true
        tc filter del dev "$iface" parent ffff: pref 1 2>/dev/null || true
        local _ing_parent; _ing_parent=$(_ingress_filter_parent "$iface")
        _pp=1
        while [ "$_pp" -le 100 ]; do
            _p4=$((300 + _pp))
            _p6=$((5300 + _pp))
            _pfw4=$((6300 + _pp))
            _pfw6=$((7300 + _pp))
            _np4=$((20000 + _pp))
            _np6=$((25000 + _pp))
            _npfw4=$((26000 + _pp))
            _npfw6=$((27000 + _pp))
            # shellcheck disable=SC2086
            tc filter del dev "$iface" $_ing_parent prio "$_p4" protocol all 2>/dev/null || true
            # shellcheck disable=SC2086
            tc filter del dev "$iface" $_ing_parent prio "$_p4" protocol ip 2>/dev/null || true
            # shellcheck disable=SC2086
            tc filter del dev "$iface" $_ing_parent prio "$_p4" protocol ipv6 2>/dev/null || true
            # shellcheck disable=SC2086
            tc filter del dev "$iface" $_ing_parent prio "$_p6" protocol ipv6 2>/dev/null || true
            # shellcheck disable=SC2086
            tc filter del dev "$iface" $_ing_parent prio "$_pfw4" protocol ip 2>/dev/null || true
            # shellcheck disable=SC2086
            tc filter del dev "$iface" $_ing_parent prio "$_pfw6" protocol ipv6 2>/dev/null || true
            # shellcheck disable=SC2086
            tc filter del dev "$iface" $_ing_parent prio "$_np4" protocol ip 2>/dev/null || true
            # shellcheck disable=SC2086
            tc filter del dev "$iface" $_ing_parent prio "$_np6" protocol ipv6 2>/dev/null || true
            # shellcheck disable=SC2086
            tc filter del dev "$iface" $_ing_parent prio "$_npfw4" protocol ip 2>/dev/null || true
            # shellcheck disable=SC2086
            tc filter del dev "$iface" $_ing_parent prio "$_npfw6" protocol ipv6 2>/dev/null || true
            _pp=$((_pp + 1))
        done
        # 动态兜底扫描并清理落在 301..400 / 5301..7400 / 20001..20100 / 25001..27100 内的其余残留 police 过滤器
        # shellcheck disable=SC2086
        _ing_dump=$(tc filter show dev "$iface" $_ing_parent 2>/dev/null)
        if [ -n "$_ing_dump" ]; then
            printf '%s\n' "$_ing_dump" | awk '
                /^filter / {
                    pf=""; pr=""
                    for (i=1; i<NF; i++) {
                        if ($i == "pref" || $i == "prio") pf=$(i+1)
                        else if ($i == "protocol") pr=$(i+1)
                    }
                    cur_pf = (pf ~ /^[0-9]+$/) ? (pf + 0) : 0
                    if ((cur_pf >= 301 && cur_pf <= 400) || (cur_pf >= 5301 && cur_pf <= 7400) || (cur_pf >= 20001 && cur_pf <= 20100) || (cur_pf >= 25001 && cur_pf <= 27100)) {
                        want[cur_pf " " pr] = 1
                    }
                }
                END { for (k in want) print k }
            ' | while read -r _ipf _ipr; do
                [ -n "$_ipf" ] || continue
                if [ -n "$_ipr" ]; then
                    # shellcheck disable=SC2086
                    tc filter del dev "$iface" $_ing_parent pref "$_ipf" protocol "$_ipr" 2>/dev/null \
                        || tc filter del dev "$iface" $_ing_parent pref "$_ipf" 2>/dev/null || true
                else
                    # shellcheck disable=SC2086
                    tc filter del dev "$iface" $_ing_parent pref "$_ipf" 2>/dev/null || true
                fi
            done
        fi
        unset _ing_dump
        tc qdisc show dev "$iface" 2>/dev/null | grep -q "qdisc ingress ffff:" && tc qdisc del dev "$iface" ingress 2>/dev/null || true
    fi
    local _ifb_idx
    _ifb_idx=$(cat "${HNC_SYS_NET:-/sys/class/net}/$IFB_IFACE/ifindex" 2>/dev/null)
    if [ -n "$_ifb_idx" ]; then
        if [ "$(cat "$HNC_DIR/run/tc_ifb_owned_$IFB_IFACE" 2>/dev/null)" = "$_ifb_idx" ]; then
            ip link del "$IFB_IFACE" 2>/dev/null || true
        elif [ "$(cat "$HNC_DIR/run/tc_ifb_root_$IFB_IFACE" 2>/dev/null)" = "$_ifb_idx" ] &&
             tc qdisc show dev "$IFB_IFACE" 2>/dev/null | grep -q '^qdisc htb 1: root'; then
            tc qdisc del dev "$IFB_IFACE" root 2>/dev/null || true
        fi
    fi
    log "TC cleanup done"
}

# hotfix17.7: serialize TC writers and snapshot kernel state.
# This protects set_limit/set_delay/restore/cleanup from overlapping with each other
# when WebUI, watchdog, and delayed restore fire at the same time.
#
# v5.9.0 强拆三态(修"假陈旧强拆":长 restore 超 25s 被并发 set_limit 拆锁
# → 两个 TC 写者并发改树,恰是这把锁要防的场景):
#   1. 持有者活着(kill -0)且租约未超 LEASE_MAX → 只返回 busy,永不强拆;
#      restore 每设备调 tc_action_lock_renew 续租,长恢复合法续命。
#   2. 持有者活着但租约超 LEASE_MAX(不续租 = hung,或 PID 被复用)→ 回收。
#      LEASE_MAX 必须存在:纯 kill -0 方案在 PID 复用或 tc 卡内核时会永久 busy。
#   3. 持有者已死 → 按原 STALE_SEC(25s)回收。
# owner 文件格式不变: "<pid> <requester> <epoch>",续租只重写第 3 字段。
TC_ACTION_LOCK="$HNC_DIR/run/tc_action.lock"
TC_ACTION_STALE_SEC=25
TC_ACTION_LEASE_MAX_SEC=90

_TC_LOCK_REENTRANT=0
tc_action_lock() {
    if [ -n "${HNC_TC_LOCK_HELD:-}" ] && [ -d "$TC_ACTION_LOCK" ]; then
        local _cur_pid
        _cur_pid=$(awk '{print $1}' "$TC_ACTION_LOCK/owner" 2>/dev/null)
        if [ "$_cur_pid" = "$HNC_TC_LOCK_HELD" ]; then
            _TC_LOCK_REENTRANT=1
            return 0
        fi
    fi
    mkdir -p "$HNC_DIR/run" 2>/dev/null || true
    # v5.9.1: 清理 mv 抢占后可能残留的 stale 坟场目录(mv 与 rm 之间被
    # SIGKILL 的极端情况),防 run/ 下堆积。
    rm -rf "$TC_ACTION_LOCK".stale.* 2>/dev/null || true
    local now old age owner owner_pid
    now=$(date +%s 2>/dev/null || echo 0)
    if mkdir "$TC_ACTION_LOCK" 2>/dev/null; then
        echo "$$ $1 $now" > "$TC_ACTION_LOCK/owner" 2>/dev/null || true
        export HNC_TC_LOCK_HELD="$$"
        return 0
    fi
    owner=$(cat "$TC_ACTION_LOCK/owner" 2>/dev/null)
    owner_pid=$(echo "$owner" | awk '{print $1}')
    old=$(echo "$owner" | awk '{print $3}')
    # mkdir 与写 owner 之间有窗口，Go 原生路径也使用该目录。
    # 无时间戳时按目录 mtime 判断，不能把刚建的新锁立即抢走。
    case "$old" in
        ''|0|*[!0-9]*) old=$(stat -c %Y "$TC_ACTION_LOCK" 2>/dev/null) || old=$now ;;
    esac
    case "$old" in ''|*[!0-9]*) old=$now ;; esac
    age=$((now - old))
    if [ -n "$owner_pid" ] && kill -0 "$owner_pid" 2>/dev/null; then
        # 持有者活着: 租约内 → busy;租约过期(不续租,视为 hung)→ 回收
        if [ "$age" -lt "$TC_ACTION_LEASE_MAX_SEC" ] 2>/dev/null; then
            [ "${2:-}" = quiet ] || log "tc_action_lock: busy owner=${owner} requester=$1"
            echo "TC_ACTION_BUSY=1"
            return 1
        fi
        log_error "tc_action_lock: owner pid=$owner_pid alive but lease expired age=${age}s (no renewal); reclaim"
    else
        # 持有者已死或 owner 文件缺失: 按 25s 回收
        if [ "$age" -lt "$TC_ACTION_STALE_SEC" ] 2>/dev/null; then
            [ "${2:-}" = quiet ] || log "tc_action_lock: busy (dead-owner grace) owner=${owner} requester=$1"
            echo "TC_ACTION_BUSY=1"
            return 1
        fi
        log_error "tc_action_lock: stale lock age=${age}s owner=${owner}; reclaim"
    fi
    # v5.9.1 P1: 陈旧回收用 mv 原子抢占。原 `rm -rf`+`mkdir` 非互斥 —— 两个
    # racer 都过陈旧判定时,后到的 rm -rf 会删掉先到者刚建的新锁,双方 mkdir
    # 均成功 → 双持有并发改 tc 树。rename(2) 同目录原子,只有一个 racer 能把
    # 陈旧目录搬到自己的私有名字下,失败者源已不存在,落回 busy。
    _stale_grave="${TC_ACTION_LOCK}.stale.$$.$now"
    if ! mv "$TC_ACTION_LOCK" "$_stale_grave" 2>/dev/null; then
        log "tc_action_lock: reclaim lost race owner=${owner} requester=$1"
        echo "TC_ACTION_BUSY=1"
        return 1
    fi
    rm -rf "$_stale_grave" 2>/dev/null || true
    if mkdir "$TC_ACTION_LOCK" 2>/dev/null; then
        echo "$$ $1 $now" > "$TC_ACTION_LOCK/owner" 2>/dev/null || true
        export HNC_TC_LOCK_HELD="$$"
        return 0
    fi
    log "tc_action_lock: busy owner=${owner} requester=$1"
    echo "TC_ACTION_BUSY=1"
    return 1
}

# v5.9.0: 长操作(restore)在循环内周期续租,配合上面的三态判定。
# v5.9.1 P1: 续租必须校验属主 —— 锁被陈旧回收(活着但 90s 未续租的 hung
# 场景)交给别人后,老 restore 醒来不得覆写新持有者的 owner 静默偷回锁;
# 第 2 字段 requester 原样保留(不再硬编码 restore 污染 busy 日志)。
# 返回: 0=续租成功(仍是自己的锁) / 1=锁已易主或已消失(调用方必须中止)。
tc_action_lock_renew() {
    local owner owner_pid owner_req now
    [ -d "$TC_ACTION_LOCK" ] || return 1
    owner=$(cat "$TC_ACTION_LOCK/owner" 2>/dev/null)
    [ -n "$owner" ] || return 1
    owner_pid=$(echo "$owner" | awk '{print $1}')
    owner_req=$(echo "$owner" | awk '{print $2}')
    [ "$owner_pid" = "$$" ] || return 1
    [ -n "$owner_req" ] || owner_req=restore
    now=$(date +%s 2>/dev/null || echo 0)
    echo "$$ $owner_req $now" > "$TC_ACTION_LOCK/owner" 2>/dev/null || return 1
    return 0
}

# v5.9.1 P1: 只有属主能释放。锁已易主时仅告警不删 —— 删了会把新属主的
# 临界区一起打开,比"漏删一次由 25s/90s 陈旧回收兜底"危险得多。
# rc 刻意保持 0: dispatcher 各分支依赖 unlock 不干扰 exit $rc 传播。
tc_action_unlock() {
    local owner owner_pid
    if [ "${_TC_LOCK_REENTRANT:-0}" = "1" ]; then
        _TC_LOCK_REENTRANT=0
        return 0
    fi
    [ -d "$TC_ACTION_LOCK" ] || return 0
    owner=$(cat "$TC_ACTION_LOCK/owner" 2>/dev/null)
    owner_pid=$(echo "$owner" | awk '{print $1}')
    if [ -n "$owner_pid" ] && [ "$owner_pid" != "$$" ]; then
        log_error "tc_action_unlock: lock now owned by pid=$owner_pid (self=$$); refuse to release"
        return 0
    fi
    rm -rf "$TC_ACTION_LOCK" 2>/dev/null || true
    unset HNC_TC_LOCK_HELD
    return 0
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
        cleanup_tc "$2"
        rc=$?
        gate_unlock
        tc_snapshot_async "$2"
        tc_action_unlock
        exit $rc ;;
    restore)
        tc_action_lock restore || exit 12
        restore_pending="$HNC_DIR/run/tc_restore_pending"
        gate_lock || { : > "$restore_pending"; tc_action_unlock; exit 11; }
        # v5.9.0 gate 传递: restore 循环内 fork 的 iptables_manager(mark/
        # blacklist_add)要抢 mac_lock,而 mac_lock 见 gate 目录会等满 5s 退 11
        # (自阻塞,且失败此前被静默丢弃)。export 持有者 pid,hnc_lock.sh 校验
        # 其与 gate/pid 一致时豁免门禁等待(per-MAC 锁照常取)。
        export HNC_GATE_HELD=$$
        restore_rules "$2"
        rc=$?
        unset HNC_GATE_HELD
        # 所有调用共用恢复状态，只有仍持有动作锁的一方更新。
        if tc_action_lock_renew; then
            if [ "$rc" -eq 0 ]; then
                rm -f "$restore_pending"
            else
                : > "$restore_pending"
            fi
        fi
        gate_unlock
        tc_snapshot_async "${2:-$(head -n 1 "$HNC_DIR/run/iface.cache" 2>/dev/null)}"
        tc_action_unlock
        # HNC-07: 必须在释放动作锁之后再写标记 —— 收尾会重放根带宽, 不能与本次恢复抢锁。
        if [ "$rc" -eq 0 ]; then
            _hnc_mark_restore_done "${2:-$(head -n 1 "$HNC_DIR/run/iface.cache" 2>/dev/null)}"
        fi
        exit $rc ;;
    ensure_ingress)
        tc_action_lock ensure_ingress || exit 12
        ensure_ingress_mirred_v1 "$2"
        rc=$?
        tc_snapshot_async "$2"
        tc_action_unlock
        exit $rc ;;

    set_limit)
        tc_interactive_lock set_limit || exit 12
        set_limit "$2" "$3" "$4" "$5" "$6"
        rc=$?
        tc_snapshot_async "$2"
        tc_action_unlock
        exit $rc ;;
    set_delay)
        tc_interactive_lock set_delay || exit 12
        set_delay "$2" "$3" "$4" "$5" "$6" "$7" "${8:-}"
        rc=$?
        tc_snapshot_async "$2"
        tc_action_unlock
        exit $rc ;;
    set_sqm)
        # rc22: retry lock briefly — the per-device 低延迟 toggle kept failing with
        # TC_ACTION_BUSY when a watchdog restore/health tc action held the lock at
        # tap time. Ride out short contention (~3s); tc_action_lock also reclaims a
        # stale (>25s) lock on its own.
        _sqm_try=0
        until tc_action_lock set_sqm; do
            _sqm_try=$((_sqm_try + 1))
            [ "$_sqm_try" -ge 12 ] && exit 12
            sleep 0.25 2>/dev/null || sleep 1
        done
        set_sqm "$2" "$3" "$4" "$5"
        rc=$?
        tc_snapshot_async "$2"
        tc_action_unlock
        exit $rc ;;
    global_shaper_tune)
        tc_action_lock global_shaper_tune || exit 12
        set_global_shaper_tune "$2" "$3" "$4"
        rc=$?
        tc_action_unlock
        exit $rc ;;
    vector_express)
        _ve_try=0
        until tc_action_lock vector_express; do
            _ve_try=$((_ve_try + 1))
            [ "$_ve_try" -ge 12 ] && exit 0
            sleep 0.25 2>/dev/null || sleep 1
        done
        set_vector_express "$2" "$3" "$4"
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
        _validate_mark_id "$3" && ensure_device_class "$2" "$(_class_id_for_mark "$3")" "$4"
        rc=$?
        tc_action_unlock
        exit $rc ;;
    set_uplink_police)
        # $2=iface $3=mark_id $4=ip $5=rate [$6=mac]
        tc_action_lock set_uplink_police || exit 12
        _validate_mark_id "$3" && set_uplink_police "$2" "$(_class_id_for_mark "$3")" "$4" "$5" "$6"
        rc=$?
        tc_action_unlock
        exit $rc ;;
    remove)
        tc_interactive_lock remove || exit 12
        remove_device "$2" "$3"
        rc=$?
        tc_snapshot_async "$2"
        tc_action_unlock
        exit $rc ;;

    calc_class_args)
        # v5.20 只读自检: 打印某个限速值实际会下发的 HTB 参数(不调用 tc)。
        # 用法: tc_manager.sh calc_class_args <mbps> [down|up]
        set -- $(class_args_for "${2:-0}" "${3:-down}")
        echo "effective_mbps=$1 rate=$2 ceil=$2 burst=$3 cburst=$3 quantum=$4 scale=$5 root_fallback=$6 qos_mode=$(qos_mode)"
        exit 0 ;;
    qdisc_caps)
        # v5.20 只读: 低延迟兜底链的当前决策(读 run/qdisc_caps.json, 不调用 tc)
        _dl=false; default_leaf_aqm_enabled && _dl=true
        echo "chosen=$(lowlat_chosen) chain=$(lowlat_chain | tr ' ' ',') default_chain=$(lowlat_chain_default | tr ' ' ',') tc_leaf_aqm=$(leaf_aqm_mode) default_leaf_aqm=$_dl"
        exit 0 ;;
    *)
        echo "Usage: tc_manager.sh {init|set_limit|set_delay|set_sqm|global_shaper|global_shaper_tune|vector_express|remove|restore|ensure_ingress|ensure_class|set_uplink_police|cleanup}"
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
