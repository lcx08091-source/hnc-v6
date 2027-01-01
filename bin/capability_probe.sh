#!/system/bin/sh
# HNC hotfix17.0 capability_probe.sh
# Safe tc capability probe using a disposable dummy interface. The result is
# written to /data/local/hnc/run/capabilities.json and consumed by WebUI,
# tc_manager.sh, watchdog.sh and hnc_httpd.

HNC=${HNC:-${HNC_DIR:-/data/local/hnc}}
_he_loaded=0
for _he in "${MODDIR:-}/bin/hnc_env.sh" "$HNC/bin/hnc_env.sh" "${0%/*}/hnc_env.sh"; do
    case "$_he" in /bin/hnc_env.sh) continue ;; esac
    if [ -f "$_he" ]; then . "$_he"; _he_loaded=1; break; fi
done
if [ "$_he_loaded" = "0" ] && [ -z "${HNC_SKIP_PATH_HARDENING:-}" ] && [ -z "${HNC_TEST_MODE:-}" ]; then
    export PATH="/system/bin:/system/xbin:/vendor/bin:/apex/com.android.runtime/bin:${PATH:-}:/data/adb/ksu/bin:/data/adb/ap/bin:/data/adb/magisk:/data/local/hnc/bin"
fi
unset _he _he_loaded

for _owner in "${0%/*}/tc_ownership.sh" "$HNC/bin/tc_ownership.sh"; do
    if [ -f "$_owner" ] && [ ! -L "$_owner" ]; then . "$_owner" || exit 1; break; fi
done
command -v tc_marker_value >/dev/null 2>&1 || exit 1

RUN="$HNC/run"
LOGDIR="$HNC/logs"
OUT="$RUN/capabilities.json"
RAW="$RUN/capabilities.raw.log"
mkdir -p "$RUN" "$LOGDIR" 2>/dev/null || true

log() { echo "[$(date '+%Y-%m-%d %H:%M:%S')] [CAP] $*"; }
json_escape() {
    # Android Toybox 的 tr 不展开八进制范围，会误删接口名中的连字符。
    # v5.20.1: 顺带去掉 TAB/换行/其它控制字符(JSON 字符串里裸控制字符非法, Go 解析直接失败)
    printf '%s' "$1" | tr '\r\n	' '   ' | LC_ALL=C tr -d '[:cntrl:]' | sed 's/\\/\\\\/g; s/"/\\"/g; s/	/ /g'
}
# v5.20.1: 只保留纯数字(给 JSON 数值字段兜底; 空/多行/非数字 → $2 或 0)
json_int() {
    case "$1" in
        ''|*[!0-9]*) echo "${2:-0}" ;;
        *) echo "$1" ;;
    esac
}

find_bin() {
    # Prefer a future bundled full iproute2 tc if present; otherwise use system tc.
    for c in "$HNC/bin/hnc_tc" "$HNC/bin/tc" /system/bin/tc /vendor/bin/tc /system/xbin/tc; do
        [ -x "$c" ] && { echo "$c"; return 0; }
    done
    command -v tc 2>/dev/null && return 0
    echo tc
}

TC_BIN=$(find_bin)
IP_BIN=$(command -v ip 2>/dev/null || echo ip)
# Linux 的 PID 最多 7 位，加上前缀仍不超过 IFNAMSIZ-1。并发探测不能截断 PID。
DUMMY="hnc_p_d_$$"
PEER="hnc_p_p_$$"
IFB="hnc_p_i_$$"
TMPERR="$RUN/cap_probe_err.$$"
TMP="$OUT.tmp.$$"
SYS_NET=${HNC_SYS_NET:-/sys/class/net}
cap_index() {
    local v
    { read -r v < "$SYS_NET/$1/ifindex"; } 2>/dev/null || v=
    if [ -z "$v" ]; then
        v=$("$IP_BIN" -o link show dev "$1" 2>/dev/null | sed -n '1s/^\([0-9][0-9]*\):.*/\1/p')
    fi
    case "$v" in ''|0*|*[!0-9]*|???????????*) echo 0 ;; *) echo "$v" ;; esac
}

# 设备名可能冲突；创建失败时绝不能清理同名的外部设备。删链路自带清理 qdisc。
cap_del_owned() {
    [ -n "$2" ] || return 0
    [ "$(cap_index "$1")" = "$2" ] || return 0
    "$IP_BIN" link del "$1" >/dev/null 2>&1
}

DUMMY_OWN=""
PEER_OWN=""
IFB_OWN=""
RESTORE_TMP=""
PROBE_LOCK="$RUN/capability_probe.lock"
PROBE_LOCKED=0
cleanup() {
    local err=0
    cap_del_owned "$DUMMY" "$DUMMY_OWN" || err=1
    cap_del_owned "$PEER" "$PEER_OWN" || err=1
    cap_del_owned "$IFB" "$IFB_OWN" || err=1
    [ -z "$RESTORE_TMP" ] || rm -f "$RESTORE_TMP" 2>/dev/null
    rm -f "$TMPERR" "$TMP" "$RUN/cap_qdisc_out.$$" 2>/dev/null || true
    if [ "$PROBE_LOCKED" = 1 ] && [ ! -L "$PROBE_LOCK" ] && [ "$(tc_marker_value "$PROBE_LOCK/pid")" = "$$" ]; then
        rm -f "$PROBE_LOCK/pid" && rmdir "$PROBE_LOCK" || err=1
    fi
    if [ "$err" != 0 ]; then
        log "scratch cleanup incomplete pid=$$"
        exit 75
    fi
}
trap cleanup EXIT
trap 'exit 75' INT TERM

# 启动、看门狗和手工复测都发布同一对快照。仅串行探测，不占用业务队列的锁。
# 繁忙时由发起方稍后重试，异常退出留下的锁沿用已有的 PID 回收逻辑。
if ! mkdir "$PROBE_LOCK" 2>/dev/null; then
    (
        HNC_DIR="$HNC"
        _hnc_reclaim_only=1
        [ -f "$HNC/bin/hnc_lock.sh" ] && [ ! -L "$HNC/bin/hnc_lock.sh" ] &&
            . "$HNC/bin/hnc_lock.sh" && _try_reclaim_stale "$PROBE_LOCK"
    ) && mkdir "$PROBE_LOCK" 2>/dev/null || exit 75
fi
(set -C; echo "$$" > "$PROBE_LOCK/pid") 2>/dev/null || exit 75
PROBE_LOCKED=1

# 由 HTTP 自检传入已确认的活动接口、代次与本轮编号。禁止回退到上次的 iface.cache。
PROBE_ID=""
cap_target_current() {
    [ -z "$PROBE_ID" ] && return 0
    [ "$(tc_marker_value "$RUN/hnc_state")" = "ACTIVE:$HNC_PROBE_IFACE" ] &&
        [ "$(cap_index "$HNC_PROBE_IFACE")" = "$PROBE_INDEX" ]
}
if [ "${1:-}" = --refresh ]; then
    [ "$#" -eq 4 ] && tc_valid_iface "$2" && [ "${#2}" -le 15 ] || exit 64
    case "$3" in ''|0*|*[!0-9]*|???????????*) exit 64 ;; esac
    case "$4" in ''|*[!A-Z2-7]*) exit 64 ;; esac
    [ "${#4}" -le 64 ] || exit 64
    HNC_PROBE_IFACE=$2 PROBE_INDEX=$3 PROBE_ID=$4
    cap_target_current || exit 75
fi
# 后台与手动探测的两份 JSON 都必须可关联。编号只用于区分轮次，
# 手动探测的接口校验、禁止加载模块等策略仍由 PROBE_ID 单独指示。
CAP_ROUND_ID=$PROBE_ID
if [ -z "$CAP_ROUND_ID" ]; then
    _cap_epoch=$(json_int "$(date +%s 2>/dev/null)" 0)
    CAP_ROUND_ID=$(printf 'AUTO%sX%s' "$_cap_epoch" "$$" | tr '0123456789' 'ABCDEFGHIJ') || exit 1
fi

# 仅在明确可用的沙箱中判定内核能力。权限、忙碌、接口消失等不证明内核不支持。
PROBE_COMPLETE=true
PROBE_REASON=ready
cap_incomplete() {
    PROBE_COMPLETE=false
    if [ "$PROBE_REASON" = ready ] || [ "$1" = permissions ]; then PROBE_REASON=$1; fi
}
cap_transient() {
    case "$1" in
        *"Operation not permitted"*|*"Permission denied"*|*"permission denied"*)
            cap_incomplete permissions ;;
        *"temporarily unavailable"*|*"or resource busy"*|*"File exists"*|*"No such device"*|*"Cannot find device"*|*"Cannot allocate memory"*|*"timed out"*)
            cap_incomplete temporary_error ;;
        *) return 1 ;;
    esac
    return 0
}

run_tc() {
    [ "${DUMMY_CREATE:-}" != true ] || [ "$(cap_index "$DUMMY")" = "$DUMMY_OWN" ] || {
        echo 'No such device' > "$TMPERR"
        return 1
    }
    : > "$TMPERR"
    "$TC_BIN" "$@" > /dev/null 2>"$TMPERR"
}
run_ip() {
    : > "$TMPERR"
    "$IP_BIN" "$@" > /dev/null 2>"$TMPERR"
}
last_err() { head -1 "$TMPERR" 2>/dev/null | tr '\r\n' ' ' | cut -c1-180; }

probe_root_qdisc() {
    # $1=name, rest=tc args after qdisc replace dev DUMMY root
    run_tc qdisc del dev "$DUMMY" root || true
    run_tc qdisc replace dev "$DUMMY" root "$@"
}

reset_ingress() {
    run_tc qdisc del dev "$DUMMY" clsact >/dev/null 2>&1 || true
    run_tc qdisc del dev "$DUMMY" ingress >/dev/null 2>&1 || true
}
ensure_ingress_parent() {
    # rc1.22 webfix5: prefer 'ingress' qdisc over 'clsact' for filter probes.
    # Older Android iproute2 (e.g. ss171113 on ColorOS) doesn't accept
    # 'parent ffff:' (the ingress shorthand) when the actual qdisc is clsact;
    # it returns "RTNETLINK answers: Invalid argument" or
    # "Unknown action \"noact\", hence option \"drop\" is unparsable",
    # making mirred/u32/matchall/flower probes spuriously fail even though
    # the kernel fully supports them. ingress qdisc with parent ffff: is the
    # most compatible combination across iproute2 versions.
    reset_ingress
    if run_tc qdisc add dev "$DUMMY" ingress; then
        echo ingress
        return 0
    fi
    if run_tc qdisc add dev "$DUMMY" clsact; then
        echo clsact
        return 0
    fi
    echo none
    return 1
}

# v5.20: 低延迟 qdisc 兜底链(bin/qdisc_caps.sh: 可能 modprobe/insmod sch_cake 等)。
# v5.20.1 修真机 "开机 3 分钟 capabilities.json 仍缺失/损坏":
#   旧实现在写 capabilities.json 之前同步跑 qdisc_caps.sh probe(命令替换, 无总超时),
#   模块加载在个别 ROM/SELinux 下可能卡很久(每次 modprobe/insmod 最多 8s × 多目录 × 多档,
#   D 状态时 timeout 也杀不掉) → 基础能力文件迟迟不落盘。现在:
#   1) 先用上次 qdisc_caps.json 的 chosen(只读, 很快)跑完基础 tc 探测并**先写一次**
#      capabilities.json("qdisc_probe": "pending");
#   2) 再带总超时(CAP_QDISC_TIMEOUT, 默认 45s)跑 qdisc_caps.sh probe; 超时则记
#      run/qdisc_caps_timeout(本次开机后续探测不再尝试加载模块);
#   3) 若加载了新模块/选择变化, 重测 fq_codel/cake 并重写 capabilities.json。
QDISC_LOWLAT_CHOSEN=""
QDISC_PROBE_STATE=skipped
if [ -f "$HNC/bin/qdisc_caps.sh" ]; then
    QDISC_LOWLAT_CHOSEN=$(HNC_DIR="$HNC" sh "$HNC/bin/qdisc_caps.sh" chosen 2>/dev/null | tail -1 | tr -d '\r\n ')
    QDISC_PROBE_STATE=pending
fi
case "$QDISC_LOWLAT_CHOSEN" in cake|fq_codel|fq|sfq|pfifo) ;; *) QDISC_LOWLAT_CHOSEN="" ;; esac
CAP_QDISC_TIMEOUT=$(json_int "$CAP_QDISC_TIMEOUT" 45)

# 带总超时跑命令, stdout 写 $2。纯 shell 轮询(不依赖 timeout applet 的参数方言:
# 老 busybox 是 -t SECS)。超时 return 124。
cap_run_bounded() {
    _cr_secs=$1; _cr_out=$2; shift 2
    "$@" > "$_cr_out" 2>/dev/null &
    _cr_pid=$!
    _cr_i=0
    while kill -0 "$_cr_pid" 2>/dev/null; do
        if [ "$_cr_i" -ge "$_cr_secs" ]; then
            kill -TERM "$_cr_pid" 2>/dev/null
            sleep 1
            kill -KILL "$_cr_pid" 2>/dev/null
            wait "$_cr_pid" 2>/dev/null || true
            # 仅在确认由该子进程创建且 ifindex 未变时，代为清理超时残留。
            local _owner="$RUN/qdisc_probe_$_cr_pid.owner" _idx
            if [ -s "$_owner" ] && read -r _idx < "$_owner"; then
                case "$_idx" in ''|0*|*[!0-9]*) ;; *) cap_del_owned "hnc_q_$_cr_pid" "$_idx" || return 75 ;; esac
                rm -f "$_owner"
            fi
            return 124
        fi
        sleep 1
        _cr_i=$((_cr_i + 1))
    done
    wait "$_cr_pid"
}

# Basic tc binary check.
TC_VERSION=$({ "$TC_BIN" -V 2>&1 || true; } | head -1 | tr '\r\n' ' ' | cut -c1-160)
[ -n "$TC_VERSION" ] || TC_VERSION="unknown"
TC_BINARY_OK=false
if run_tc qdisc show; then
    TC_BINARY_OK=true
else
    cap_transient "$(last_err)" || cap_incomplete tc_unavailable
fi

DUMMY_CREATE=false
PEER_CREATE=false
if run_ip link add dev "$DUMMY" type dummy; then
    DUMMY_OWN=$(cap_index "$DUMMY")
    DUMMY_CREATE=true
    if ! run_ip link set dev "$DUMMY" up; then
        DUMMY_CREATE=false
        cap_transient "$(last_err)" || cap_incomplete sandbox_unavailable
    fi
else
    cap_transient "$(last_err)" || cap_incomplete sandbox_unavailable
fi
if run_ip link add dev "$PEER" type dummy; then
    PEER_OWN=$(cap_index "$PEER")
    PEER_CREATE=true
    if ! run_ip link set dev "$PEER" up; then
        PEER_CREATE=false
        cap_transient "$(last_err)" || cap_incomplete sandbox_unavailable
    fi
else
    cap_transient "$(last_err)" || cap_incomplete sandbox_unavailable
fi

# Defaults: null means unknown/unsafe to decide. Existing HNC gates only disable on explicit false.
TC_HTB=null; TC_HTB_ERR=""
TC_TBF=null; TC_TBF_ERR=""
TC_FQ_CODEL=null; TC_FQ_CODEL_ERR=""
TC_CAKE=null; TC_CAKE_ERR=""
TC_CAKE_AUTORATE=null; TC_CAKE_AUTORATE_ERR=""
TC_NETEM=null; TC_NETEM_ERR=""
TC_INGRESS=null; TC_CLSACT=null; TC_U32=null; TC_FLOWER=null; TC_MATCHALL=null; TC_POLICE=null; TC_MIRRED=null
TC_U32_ERR=""; TC_FLOWER_ERR=""; TC_MATCHALL_ERR=""; TC_POLICE_ERR=""; TC_MIRRED_ERR=""

if [ "$DUMMY_CREATE" = true ] && [ "$TC_BINARY_OK" = true ]; then
    if probe_root_qdisc handle 1: htb default 9999; then TC_HTB=true; else TC_HTB=false; TC_HTB_ERR=$(last_err); fi
    if probe_root_qdisc tbf rate 1mbit burst 32kbit latency 400ms; then TC_TBF=true; else TC_TBF=false; TC_TBF_ERR=$(last_err); fi
    # v5.3 Smart Queue foundation: detect low-latency qdiscs on dummy only.
    # CAKE/fq_codel are optional; never use them unless a later layer explicitly enables SQM.
    if probe_root_qdisc fq_codel; then TC_FQ_CODEL=true; else TC_FQ_CODEL=false; TC_FQ_CODEL_ERR=$(last_err); fi
    if probe_root_qdisc cake; then TC_CAKE=true; else TC_CAKE=false; TC_CAKE_ERR=$(last_err); fi
    if [ "$TC_CAKE" = true ]; then
        if probe_root_qdisc cake autorate-ingress; then TC_CAKE_AUTORATE=true; else TC_CAKE_AUTORATE=false; TC_CAKE_AUTORATE_ERR=$(last_err); fi
    else
        TC_CAKE_AUTORATE=false
        TC_CAKE_AUTORATE_ERR="$TC_CAKE_ERR"
    fi
    if probe_root_qdisc netem delay 50ms; then TC_NETEM=true; else TC_NETEM=false; TC_NETEM_ERR=$(last_err); fi
    run_tc qdisc del dev "$DUMMY" root >/dev/null 2>&1 || true

    reset_ingress
    if run_tc qdisc add dev "$DUMMY" ingress; then TC_INGRESS=true; else TC_INGRESS=false; cap_transient "$(last_err)" && TC_INGRESS=null; fi
    reset_ingress
    if run_tc qdisc add dev "$DUMMY" clsact; then TC_CLSACT=true; else TC_CLSACT=false; cap_transient "$(last_err)" && TC_CLSACT=null; fi

    PARENT=$(ensure_ingress_parent)
    if [ "$PARENT" != none ]; then
        if run_tc filter add dev "$DUMMY" parent ffff: protocol ip prio 10 u32 match ip src 0.0.0.0/0; then
            TC_U32=true
        else
            TC_U32=false; TC_U32_ERR=$(last_err)
        fi
        run_tc filter del dev "$DUMMY" parent ffff: >/dev/null 2>&1 || true

        if run_tc filter add dev "$DUMMY" parent ffff: protocol ip prio 11 u32 match ip src 0.0.0.0/0 police rate 1mbit burst 32k drop; then
            TC_POLICE=true
        else
            TC_POLICE=false; TC_POLICE_ERR=$(last_err)
        fi
        run_tc filter del dev "$DUMMY" parent ffff: >/dev/null 2>&1 || true

        if [ "$PEER_CREATE" != true ] || [ "$(cap_index "$PEER")" != "$PEER_OWN" ]; then
            TC_MIRRED=null; cap_incomplete sandbox_unavailable
        elif run_tc filter add dev "$DUMMY" parent ffff: protocol ip prio 12 u32 match ip src 0.0.0.0/0 action mirred egress redirect dev "$PEER"; then
            TC_MIRRED=true
        else
            TC_MIRRED=false; TC_MIRRED_ERR=$(last_err)
        fi
        run_tc filter del dev "$DUMMY" parent ffff: >/dev/null 2>&1 || true

        if run_tc filter add dev "$DUMMY" parent ffff: protocol ip prio 13 matchall action drop; then
            TC_MATCHALL=true
        else
            TC_MATCHALL=false; TC_MATCHALL_ERR=$(last_err)
        fi
        run_tc filter del dev "$DUMMY" parent ffff: >/dev/null 2>&1 || true

        if run_tc filter add dev "$DUMMY" parent ffff: protocol ip prio 14 flower src_ip 0.0.0.0/0 action drop; then
            TC_FLOWER=true
        else
            TC_FLOWER=false; TC_FLOWER_ERR=$(last_err)
        fi
        run_tc filter del dev "$DUMMY" parent ffff: >/dev/null 2>&1 || true
    fi
fi

IFB_CREATE=false
if run_ip link add dev "$IFB" type ifb; then
    IFB_OWN=$(cap_index "$IFB")
    IFB_CREATE=true
elif cap_transient "$(last_err)"; then
    IFB_CREATE=null
fi

cap_transient "$TC_HTB_ERR" && TC_HTB=null
cap_transient "$TC_TBF_ERR" && TC_TBF=null
cap_transient "$TC_NETEM_ERR" && TC_NETEM=null
cap_transient "$TC_MIRRED_ERR" && TC_MIRRED=null
cap_transient "$TC_POLICE_ERR" && TC_POLICE=null
cap_transient "$TC_U32_ERR" && TC_U32=null
cap_transient "$TC_MATCHALL_ERR" && TC_MATCHALL=null
cap_transient "$TC_FLOWER_ERR" && TC_FLOWER=null
if [ "$TC_INGRESS" = false ] && [ "$TC_CLSACT" = false ]; then
    TC_MIRRED=false; TC_POLICE=false
fi
UPLINK_SUPPORTED=null
case "$IFB_CREATE $TC_MIRRED $TC_HTB" in
    "true true true") UPLINK_SUPPORTED=true ;;
    *false*) UPLINK_SUPPORTED=false ;;
esac
UPLINK_POLICE_SUPPORTED=$TC_POLICE

DOWNLINK_MODE=unknown
if [ "$TC_HTB" = true ]; then DOWNLINK_MODE=htb; elif [ "$TC_TBF" = true ]; then DOWNLINK_MODE=tbf_global; elif [ "$TC_HTB" = false ]; then DOWNLINK_MODE=unsupported; fi
UPLINK_MODE=unknown
if [ "$UPLINK_SUPPORTED" = true ]; then UPLINK_MODE=ifb_htb
elif [ "$UPLINK_POLICE_SUPPORTED" = true ]; then UPLINK_MODE=police
elif [ "$UPLINK_SUPPORTED" = false ] && [ "$UPLINK_POLICE_SUPPORTED" = false ]; then UPLINK_MODE=unsupported
fi
DELAY_MODE=unknown
if [ "$TC_NETEM" = true ] && [ "$TC_HTB" = true ]; then DELAY_MODE=netem; elif [ "$TC_NETEM" = false ] || [ "$TC_HTB" = false ]; then DELAY_MODE=unsupported; fi
compute_sqm() {
    cap_transient "$TC_FQ_CODEL_ERR" && TC_FQ_CODEL=null
    cap_transient "$TC_CAKE_ERR" && TC_CAKE=null
    cap_transient "$TC_CAKE_AUTORATE_ERR" && TC_CAKE_AUTORATE=null
    SQM_SUPPORTED=false
    if [ "$TC_FQ_CODEL" = null ] || [ "$TC_CAKE" = null ]; then SQM_SUPPORTED=null; fi
    SQM_RECOMMENDED_MODE=off
    if [ "$TC_FQ_CODEL" = true ] || [ "$TC_CAKE" = true ]; then
        SQM_SUPPORTED=true
        if [ "$TC_CAKE" = true ]; then SQM_RECOMMENDED_MODE=cake; else SQM_RECOMMENDED_MODE=fq_codel; fi
    fi
}
compute_sqm

IFACE="${HNC_PROBE_IFACE:-}"
if [ -z "$IFACE" ] && [ -f "$RUN/iface.cache" ]; then
    IFACE=$(tc_marker_value "$RUN/iface.cache" | tr -d '\r\n')
    [ "$IFACE" != wlan0 ] || IFACE=""
fi
case "$IFACE" in -*|.|..|*[!a-zA-Z0-9_.:-]*|????????????????*) IFACE="" ;; esac
IFINDEX=0
[ -n "$IFACE" ] && IFINDEX=$(cap_index "$IFACE")
REAL_QDISC=""
if [ -n "$IFACE" ]; then
    REAL_QDISC=$("$TC_BIN" qdisc show dev "$IFACE" 2>&1 | head -3 | tr '\r\n' ' ' | cut -c1-240)
fi

# hotfix17.5: surface root-HTB fallback and QoS profile to WebUI.
QOS_MODE=unknown
if tc_load_qos "$HNC"; then QOS_MODE=$TC_QOS_PROFILE; fi
QOS_FALLBACK_REQUIRED=false
# 真实接口是否降级由 tc_manager 判定。沙箱无法证明真实网卡精确模式已恢复，
# 也不能清理其它接口（或同名旧一代）的标记。
if [ "$DOWNLINK_MODE" = htb ] && tc_qos_fallback_same "$RUN" "$IFACE" "$IFINDEX"; then
    QOS_FALLBACK_REQUIRED=true
    DOWNLINK_MODE=root_htb
fi


# ═══════════════════════════════════════════════════════════════════════════════
# rc30.12 新增: fork / launcher / 安全机制 兼容性探测
# 为什么:Go runtime 用 CLONE_VM|CLONE_VFORK 在某些国产 ROM (ColorOS 16 + SukiSU)
# 被内核 hook 拦截, fork+exec 必报 EPERM. C bionic fork 不带 CLONE_VM, 不受影响.
# 详见 PATCH-NOTES-v5.3.0-rc30.12.3.md 和 ARCHITECTURE.md.
# 这些字段被 WebUI 设置页"兼容性能力"卡片读取, 也供 diag.sh 一键诊断.
# ═══════════════════════════════════════════════════════════════════════════════

# C fork+execv 是否工作 (用 fork_probe 验证)
FORK_PROBE_PRESENT=false
C_FORK_OK=false
if [ -x "$HNC/bin/fork_probe" ]; then
    FORK_PROBE_PRESENT=true
    if "$HNC/bin/fork_probe" /system/bin/true >/dev/null 2>&1; then
        C_FORK_OK=true
    fi
fi

# v5.33: Go fork 探针(gofork_probe)从没被编进包里, go_fork_* / kernel_blocks_clone_vm
# 恒为 false, 已删; 自检「进程拉起兼容」改看 c_fork_supported。

# 当前使用的 launcher 路径
SELECTED_LAUNCHER="unknown"
# v5.33: 只剩 C launcher 与 direct(看门狗直接盯 dpid)两种
if pidof hnc_launcher >/dev/null 2>&1; then
    SELECTED_LAUNCHER="c_launcher"
elif [ "$(tc_marker_value "$RUN/dpid_launcher.choice")" = "direct" ]; then
    SELECTED_LAUNCHER="direct"
fi

# hnc_launcher 是否存在
HNC_LAUNCHER_PRESENT=false
[ -x "$HNC/bin/hnc_launcher" ] && HNC_LAUNCHER_PRESENT=true

# HTTP 优先读 dpi_state.json。这里仅离线识别引擎版本和旧版接口重试标记。
# Go 字符串池里的引擎前缀后面可能紧接别的常量，不能把它们当作模块版本。
DPID_HAS_IFACE_RETRY=false
DPID_VERSION="unknown"
if [ -f "$HNC/bin/hnc_dpid" ] && [ -x "$HNC/bin/hnc_dpid" ]; then
    _dpid_markers=$(strings "$HNC/bin/hnc_dpid" 2>/dev/null | LC_ALL=C awk '
        /iface-retry/ { retry = 1 }
        /0[.]5[.]/ {
            for (i = 1; i <= NF; i++) {
                v = $i
                if (v !~ /^0[.]5[.][0-9]+(-|$)/) continue
                if (v !~ /^0[.]5[.][0-9]+-rc[0-9]+([.][0-9]+)*(-iface-retry)?$/) sub(/-.*/, "", v)
                if (length(v) > 64) continue
                if (version != "" && version != v) version = "unknown"
                else version = v
            }
        }
        END { print (retry ? "true" : "false"), (version == "" ? "unknown" : version) }
    ')
    if [ -n "$_dpid_markers" ]; then
        DPID_HAS_IFACE_RETRY=${_dpid_markers%% *}
        DPID_VERSION=${_dpid_markers#* }
    fi
fi

# SELinux 状态
SELINUX_ENFORCING=false
if [ -x /system/bin/getenforce ]; then
    case "$(/system/bin/getenforce 2>/dev/null)" in
        Enforcing) SELINUX_ENFORCING=true ;;
    esac
fi

# 最近 24h 内 HNC 相关 AVC denied 计数
SELINUX_AVC_DENIED_COUNT=0
if [ -r /dev/kmsg ] || dmesg >/dev/null 2>&1; then
    # v5.20.1 真机根因: 旧写法 `grep -c ... || echo 0` 在没有匹配时 grep 输出 "0" 且
    # 退出码 1, 再追加一个 "0" → 值变成 "0\n0", 写进 JSON 数值位 → capabilities.json
    # 整个解析失败(自检报"不存在或损坏", 即使重新探测也一样)。
    SELINUX_AVC_DENIED_COUNT=$(dmesg 2>/dev/null | grep -ciE "avc.*denied.*(hnc|dpid|hotspotd|launcher)" 2>/dev/null)
fi
SELINUX_AVC_DENIED_COUNT=$(json_int "$(printf '%s' "$SELINUX_AVC_DENIED_COUNT" | head -1 | tr -d '\r ')" 0)

# 当前进程的 Seccomp / NoNewPrivs / CapEff
SECCOMP_ACTIVE=false
NO_NEW_PRIVS=false
CAP_EFF_FULL=false
if [ -r "/proc/self/status" ]; then
    SEC_VAL=$(grep '^Seccomp:' /proc/self/status 2>/dev/null | awk '{print $2}')
    [ "$SEC_VAL" != "0" ] && [ -n "$SEC_VAL" ] && SECCOMP_ACTIVE=true
    NNP_VAL=$(grep '^NoNewPrivs:' /proc/self/status 2>/dev/null | awk '{print $2}')
    [ "$NNP_VAL" = "1" ] && NO_NEW_PRIVS=true
    CAP_EFF=$(grep '^CapEff:' /proc/self/status 2>/dev/null | awk '{print $2}')
    # CapEff=000001ffffffffff 是 full caps (41 bits, ambient included)
    case "$CAP_EFF" in 000001ffffffffff|1ffffffffff|ffffffffff) CAP_EFF_FULL=true ;; esac
fi

# 当前进程的 SELinux domain
SU_DOMAIN="unknown"
if [ -r /proc/self/attr/current ]; then
    SU_DOMAIN=$(cat /proc/self/attr/current 2>/dev/null | tr -d '\0\r\n' | cut -c1-64)
    [ -z "$SU_DOMAIN" ] && SU_DOMAIN="unknown"
fi

write_caps_json() {
NOW=$(json_int "$(date +%s 2>/dev/null)" 0)
TMP="$OUT.tmp.$$"
cat > "$TMP" <<EOF_JSON || return 1
{
  "schema": 2,
  "probe_id": "$CAP_ROUND_ID",
  "generated_at": $NOW,
  "probe_complete": $PROBE_COMPLETE,
  "probe_reason": "$PROBE_REASON",
  "probe_ifindex": $IFINDEX,
  "qdisc_probe": "$(json_escape "$QDISC_PROBE_STATE")",
  "probe": "hotfix17_dummy_sandbox",
  "tc_binary": "$(json_escape "$TC_BIN")",
  "tc_binary_source": "$(case "$TC_BIN" in "$HNC"/*) echo bundled ;; *) echo system ;; esac)",
  "tc_binary_ok": $TC_BINARY_OK,
  "tc_version": "$(json_escape "$TC_VERSION")",
  "dummy_create": $DUMMY_CREATE,
  "dummy_iface": "$(json_escape "$DUMMY")",
  "probe_iface": "$(json_escape "$IFACE")",
  "probe_iface_qdisc": "$(json_escape "$REAL_QDISC")",
  "tc_qos_mode": "$(json_escape "$QOS_MODE")",
  "qos_fallback_required": $QOS_FALLBACK_REQUIRED,

  "tc_htb": $TC_HTB,
  "tc_htb_supported": $TC_HTB,
  "tc_htb_error": "$(json_escape "$TC_HTB_ERR")",
  "tc_tbf_supported": $TC_TBF,
  "tc_tbf_error": "$(json_escape "$TC_TBF_ERR")",
  "tc_fq_codel": $TC_FQ_CODEL,
  "tc_fq_codel_supported": $TC_FQ_CODEL,
  "tc_fq_codel_error": "$(json_escape "$TC_FQ_CODEL_ERR")",
  "tc_cake": $TC_CAKE,
  "tc_cake_supported": $TC_CAKE,
  "tc_cake_error": "$(json_escape "$TC_CAKE_ERR")",
  "tc_cake_autorate_ingress_supported": $TC_CAKE_AUTORATE,
  "tc_cake_autorate_ingress_error": "$(json_escape "$TC_CAKE_AUTORATE_ERR")",
  "sqm_supported": $SQM_SUPPORTED,
  "sqm_recommended_mode": "$(json_escape "$SQM_RECOMMENDED_MODE")",
  "qdisc_lowlat_chosen": "$(json_escape "$QDISC_LOWLAT_CHOSEN")",
  "qdisc_caps_file": "run/qdisc_caps.json",
  "tc_netem": $TC_NETEM,
  "tc_netem_supported": $TC_NETEM,
  "tc_netem_error": "$(json_escape "$TC_NETEM_ERR")",
  "tc_ingress_supported": $TC_INGRESS,
  "tc_clsact_supported": $TC_CLSACT,
  "tc_u32_supported": $TC_U32,
  "tc_u32_error": "$(json_escape "$TC_U32_ERR")",
  "tc_flower_supported": $TC_FLOWER,
  "tc_flower_error": "$(json_escape "$TC_FLOWER_ERR")",
  "tc_matchall": $TC_MATCHALL,
  "tc_matchall_supported": $TC_MATCHALL,
  "tc_matchall_error": "$(json_escape "$TC_MATCHALL_ERR")",
  "tc_police_supported": $TC_POLICE,
  "tc_police_error": "$(json_escape "$TC_POLICE_ERR")",
  "tc_mirred": $TC_MIRRED,
  "tc_mirred_supported": $TC_MIRRED,
  "tc_mirred_error": "$(json_escape "$TC_MIRRED_ERR")",
  "tc_ifb": $IFB_CREATE,
  "tc_ifb_create": $IFB_CREATE,
  "ifb_supported": $IFB_CREATE,

  "uplink_supported": $UPLINK_SUPPORTED,
  "uplink_police_supported": $UPLINK_POLICE_SUPPORTED,
  "downlink_mode": "$(json_escape "$DOWNLINK_MODE")",
  "uplink_mode": "$(json_escape "$UPLINK_MODE")",
  "delay_mode": "$(json_escape "$DELAY_MODE")",

  "fork_compat_schema": 1,
  "c_fork_supported": $C_FORK_OK,
  "selected_launcher": "$(json_escape "$SELECTED_LAUNCHER")",
  "fork_probe_present": $FORK_PROBE_PRESENT,
  "hnc_launcher_present": $HNC_LAUNCHER_PRESENT,
  "dpid_has_iface_retry": $DPID_HAS_IFACE_RETRY,
  "dpid_version": "$(json_escape "$DPID_VERSION")",

  "selinux_enforcing": $SELINUX_ENFORCING,
  "selinux_avc_denied_recent": $SELINUX_AVC_DENIED_COUNT,
  "seccomp_active": $SECCOMP_ACTIVE,
  "no_new_privs": $NO_NEW_PRIVS,
  "cap_eff_full": $CAP_EFF_FULL,
  "su_domain": "$(json_escape "$SU_DOMAIN")"
}
EOF_JSON

cap_target_current && [ ! -d "$OUT" ] && chmod 600 "$TMP" && mv -f "$TMP" "$OUT"
}

# 仅记录同一活动接口从降级到可用的变化，通知看门狗恢复规则。
# 单看设备数或已有 HTB 根无法发现之前未装上的上行、延迟规则。
CAP_PROMOTED=0
if [ -f "$OUT" ] && [ ! -L "$OUT" ] && [ -s "$OUT" ] && [ -n "$IFACE" ] &&
   [ "$(tc_marker_value "$RUN/hnc_state")" = "ACTIVE:$IFACE" ]; then
    for _cap in tc_htb tc_netem uplink_supported uplink_police_supported; do
        case "$_cap" in
            tc_htb) _v=$TC_HTB ;;
            tc_netem) _v=$TC_NETEM ;;
            uplink_supported) _v=$UPLINK_SUPPORTED ;;
            uplink_police_supported) _v=$UPLINK_POLICE_SUPPORTED ;;
        esac
        if [ "$_v" = true ] && grep -Eq "\"$_cap\"[[:space:]]*:[[:space:]]*(null|false)" "$OUT"; then
            CAP_PROMOTED=1; break
        fi
    done
fi

# 第 1 次落盘: 基础能力先写(qdisc_probe=pending), 保证开机后很快就有 capabilities.json
write_caps_json || exit 1

# 第 2 步: 带总超时的低延迟 qdisc 兜底链探测, 结果变化时重测并重写
if [ "$QDISC_PROBE_STATE" = pending ]; then
    _qc_boot=$(cat /proc/sys/kernel/random/boot_id 2>/dev/null | tr -d '\r\n')
    # 手工复测仅核对当前可用的队列，不尝试加载模块，也不影响守护程序的开机重试。
    _qc_noload=""
    [ -z "$PROBE_ID" ] || _qc_noload=manual
    if [ -n "$_qc_boot" ] && [ "$(tc_marker_value "$RUN/qdisc_caps_timeout")" = "$_qc_boot" ]; then
        _qc_noload=1   # 本次开机已超时过一次: 只做 tc 探测, 不再碰内核模块
    fi
    _qc_out="$RUN/cap_qdisc_out.$$"
    _qc_prev="$QDISC_LOWLAT_CHOSEN"
    HNC_DIR="$HNC"; QDISC_CAPS_NO_LOAD="$_qc_noload"
    QDISC_CAPS_PROBE_ID=$CAP_ROUND_ID
    export HNC_DIR TC_BIN QDISC_CAPS_NO_LOAD QDISC_CAPS_PROBE_ID
    if cap_run_bounded "$CAP_QDISC_TIMEOUT" "$_qc_out" sh "$HNC/bin/qdisc_caps.sh" probe; then
        QDISC_PROBE_STATE=done
    else
        _qc_rc=$?
        if [ "$_qc_rc" = 124 ]; then
            QDISC_PROBE_STATE=timeout
            if [ -z "$PROBE_ID" ] && [ -n "$_qc_boot" ] && tc_regular_or_missing "$RUN/qdisc_caps_timeout"; then
                tc_save_marker "$RUN/qdisc_caps_timeout" "$_qc_boot" || log "cannot persist qdisc timeout"
            fi
            log "qdisc_caps.sh probe timed out after ${CAP_QDISC_TIMEOUT}s"
        else
            QDISC_PROBE_STATE=failed
            cap_incomplete sandbox_unavailable
        fi
    fi
    _qc_new=$(tail -1 "$_qc_out" 2>/dev/null | tr -d '\r\n ')
    rm -f "$_qc_out" 2>/dev/null
    # 本次返回 none、失败或超时均不能继承旧队列。超时仍保留已完成的基础探测。
    QDISC_LOWLAT_CHOSEN=""
    if [ "$QDISC_PROBE_STATE" = done ]; then
        case "$_qc_new" in cake|fq_codel|fq|sfq|pfifo) QDISC_LOWLAT_CHOSEN="$_qc_new" ;; esac
    fi
    # 新加载了模块(或选择变化) → 重测 fq_codel/cake(一次性 dummy 仍在, EXIT 时才清理)
    if [ "$QDISC_LOWLAT_CHOSEN" != "$_qc_prev" ] && [ "$DUMMY_CREATE" = true ] && [ "$TC_BINARY_OK" = true ]; then
        if probe_root_qdisc fq_codel; then TC_FQ_CODEL=true; TC_FQ_CODEL_ERR=""; else TC_FQ_CODEL=false; TC_FQ_CODEL_ERR=$(last_err); fi
        if probe_root_qdisc cake; then TC_CAKE=true; TC_CAKE_ERR=""; else TC_CAKE=false; TC_CAKE_ERR=$(last_err); fi
        if [ "$TC_CAKE" = true ]; then
            if probe_root_qdisc cake autorate-ingress; then TC_CAKE_AUTORATE=true; TC_CAKE_AUTORATE_ERR=""; else TC_CAKE_AUTORATE=false; TC_CAKE_AUTORATE_ERR=$(last_err); fi
        else
            TC_CAKE_AUTORATE=false; TC_CAKE_AUTORATE_ERR="$TC_CAKE_ERR"
        fi
        run_tc qdisc del dev "$DUMMY" root >/dev/null 2>&1 || true
        compute_sqm
    fi
    write_caps_json || exit 1
fi

{
    log "tc=$TC_BIN version=$TC_VERSION dummy=$DUMMY_CREATE htb=$TC_HTB tbf=$TC_TBF fq_codel=$TC_FQ_CODEL cake=$TC_CAKE cake_autorate=$TC_CAKE_AUTORATE netem=$TC_NETEM ifb=$IFB_CREATE mirred=$TC_MIRRED police=$TC_POLICE"
    log "modes: downlink=$DOWNLINK_MODE uplink=$UPLINK_MODE delay=$DELAY_MODE sqm=$SQM_RECOMMENDED_MODE lowlat=${QDISC_LOWLAT_CHOSEN:-unknown} qos=$QOS_MODE fallback=$QOS_FALLBACK_REQUIRED iface=$IFACE qdisc=$REAL_QDISC"
} | tee "$RAW" 2>/dev/null


if [ "$PROBE_COMPLETE" = true ] && [ "$CAP_PROMOTED" = 1 ] && [ "$IFINDEX" = "$(cap_index "$IFACE")" ] &&
   [ "$(tc_marker_value "$RUN/hnc_state")" = "ACTIVE:$IFACE" ] &&
   [ ! -e "$HNC/data/hnc.paused" ]; then
    # 每次晋级都是独立的新请求，不能复用已被上一轮恢复领取的文件。
    RESTORE_TMP=$(mktemp "$RUN/.tc_restore_pending.XXXXXX") || exit 1
    printf '%s\n' capability > "$RESTORE_TMP" &&
        chmod 600 "$RESTORE_TMP" &&
        [ ! -d "$RUN/tc_restore_pending" ] &&
        mv -f "$RESTORE_TMP" "$RUN/tc_restore_pending" || exit 1
    RESTORE_TMP=""
fi
[ "$PROBE_COMPLETE" = true ] || exit 75
# 仅确认能力晋级时解除历史的能力门禁。实际 IFB 故障的退避由 watchdog 管理。
if [ "$UPLINK_SUPPORTED" = true ] && tc_marker_value "$RUN/uplink_unsupported" | grep -q 'capability_probe uplink_supported=false'; then
    rm -f "$RUN/uplink_unsupported" "$RUN/uplink_fail_count" "$RUN/uplink_unsupported_logged" 2>/dev/null || true
fi
if [ "$TC_HTB" = true ] && [ "$TC_NETEM" = true ]; then
    rm -f "$RUN/tc_netem_unsupported_logged" "$RUN/tc_htb_unsupported_logged" 2>/dev/null || true
fi

exit 0
