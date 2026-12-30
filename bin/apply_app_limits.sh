#!/system/bin/sh
# apply_app_limits.sh — HNC v6.0.0: 双栈按设备单应用限速引擎 (HTB 父子层级归位 + 32位正交位域 + 原子 QUIC 回落 + tc_action 协同锁)
#
# 核心重构 (v5.40.0 ~ v6.0.0 T2):
#   1. 父子层级归位: 每条单应用限速类 1:9001..903f 严格挂在对应客户端的设备 HTB 类 parent 1:<cid> 下
#      (若该设备未开整机限速, 自动以全局上限或 1000mbit 创建 1:<cid> 及根 pref 1 handle <dev_mark>/0x00ff0000 fw),
#      且应用类 ceil 严格钳制 <= 父设备 ceil, 彻底杜绝多个应用限速之和冲破设备总带宽上限!
#   2. 正交高位打标: [31:26] 0xfc000000 段 (slot 1..63 -> (slot << 26)/0xfc000000),
#      并在 parent 1:<cid> 挂 protocol all prio 1 handle <app_mark>/0xfc000000 fw flowid 1:<app_cls>。
#   3. 防内核 sch_htb 逃逸至 1:9999: 若某台开启单应用限速的设备未开启 app_qos, 自动在 parent 1:<cid> 下创建
#      默认兜底子类 1:9eXX (0x9e00 + mid, rate=剩余带宽至少 1000kbit, ceil=父设备 ceil, 挂 fq_codel) 及
#      prio 9 u32 match u32 0 0 兜底过滤器; 若已开启 app_qos, 非受限应用流量自然落入 prio 2/9 的 1:a0XX 三档队列!
#   4. 受限应用双栈 QUIC 定向回落 TCP (v6.0.0 原子批处理): 构造 *filter + :HNC_QUIC_APPLIM - [0:0] 批处理缓冲,
#      优先走 iptables-restore / ip6tables-restore -w 2 --noflush 一次性原子提交, 仅失败时回退逐行下发!
#   5. 五锁统一协议: 修改内核 tc 队列树期间协调获取 run/tc_action.lock (支持 HNC_TC_LOCK_HELD 父子重入与超时防死锁)。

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
IP_APP_FLAT="$HNC_DIR/run/ip_app_map.flat"
USER_RULES_JSON="$HNC_DIR/data/dpi_user_rules.json"
DEVICES_FLAT="$HNC_DIR/run/devices.flat"
DEVICES="$HNC_DIR/data/devices.json"
RULES="$HNC_DIR/data/rules.json"
DIRTY="$HNC_DIR/run/app_limit.dirty"
LOG="$HNC_DIR/logs/app_limits.log"
TCM="$HNC_DIR/bin/tc_manager.sh"

APP_SIG_FILE="$RUN/app_limits.applied.sig"
FULL_SIG_FILE="$RUN/app_limits.full_state.sig"
INACTIVE_MARKER="$RUN/app_limits_inactive.marker"
IPSTATS_FLAT="$RUN/app_limits_ipstats.flat"
AL_DEVS_FILE="$RUN/app_limits.devs"
AL_TREE_FILE="$RUN/app_limits.tree"
AL_SLOT_FILE="$RUN/app_limits.slots.sig"
AL_INPUT=""
AL_READ_OK=0
AL_MUTATING=0
AL_SESSION=""
AL_CANDIDATE_MAC=""
AL_NOTIFY_MAC=""
HAD_DIRTY=0

if [ -f "$HNC_DIR/bin/hnc_constants.sh" ]; then
    . "$HNC_DIR/bin/hnc_constants.sh"
elif [ -f "${0%/*}/hnc_constants.sh" ]; then
    . "${0%/*}/hnc_constants.sh"
fi
command -v hnc_dev_mark_hex >/dev/null 2>&1 || {
    hnc_dev_mark_hex() { printf '0x%08x\n' $(( 0x00800000 | ($1 << 16) )); }
}
command -v hnc_applim_mark_hex >/dev/null 2>&1 || {
    hnc_applim_mark_hex() {
        local _slot="${1:-0}"
        case "$_slot" in ''|*[!0-9]*) return 1 ;; esac
        [ "$_slot" -ge 1 ] && [ "$_slot" -le 63 ] || return 1
        printf '0x%02x000000\n' $(( (_slot & 63) << 2 ))
    }
}

DEV_MASK="${HNC_MARK_MASK:-0x00ff0000}"
APPLIM_MASK="${HNC_APPLIM_MASK:-0xfc000000}"
APP_CLASS_MINOR_BASE=36864  # 0x9000 -> 1:9001..1:9998
APP_CLASS_MINOR_MAX=36927   # 0x903f, 只认 [31:26] 非零槽位
DEF_CLASS_MINOR_BASE=40448  # 0x9e00 -> 1:9e01..1:9e63 (每设备默认兜底子类)
DEF_CLASS_MINOR_MAX=40547
CHAIN_UP=HNC_APP_LIMIT_UP
CHAIN_DOWN=HNC_APP_LIMIT_DOWN
CHAIN_QUIC=HNC_QUIC_APPLIM
LEGACY_CHAIN=HNC_APP_LIMIT
INNER_PRIO_APP=1
INNER_PRIO_APP_V6=3
INNER_PRIO_DEF=9
INNER_PRIO_DEF_V6=10

[ ! -L "$RUN" ] && [ ! -L "$HNC_DIR/data" ] || exit 14
mkdir -p "$HNC_DIR/logs" "$RUN" 2>/dev/null || exit 14
[ ! -L "$LOG" ] && { [ ! -e "$LOG" ] || [ -f "$LOG" ]; } || exit 14
log() { echo "[$(date '+%Y-%m-%d %H:%M:%S')] $*" >> "$LOG"; }

if [ -f "$LOG" ]; then
    sz=$(stat -c %s "$LOG" 2>/dev/null || echo 0)
    [ "$sz" -gt 262144 ] && mv "$LOG" "${LOG}.1" 2>/dev/null
fi

IPT=${HNC_IPT:-"iptables -w 2"}
IP6T=${HNC_IP6T:-"ip6tables -w 2"}
_al_probe_wait_bin() {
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
if [ -z "${HNC_IPT:-}" ] && [ -z "${HNC_TEST_MODE:-}" ] && command -v iptables >/dev/null 2>&1; then
    IPT=$(_al_probe_wait_bin iptables)
fi
if [ -z "${HNC_IP6T:-}" ] && [ -z "${HNC_TEST_MODE:-}" ] && command -v ip6tables >/dev/null 2>&1; then
    IP6T=$(_al_probe_wait_bin ip6tables)
fi
IPV6_OK=0
AL_V6_RECORD="$RUN/app_limits.ip6"

command -v hnc_fwd_insert_pos >/dev/null 2>&1 || {
    hnc_fwd_insert_pos() {
        local _c="$1" _t="$2" _p
        [ -n "$_c" ] && [ -n "$_t" ] || { echo 1; return 0; }
        _p=$($_c -t filter -S FORWARD 2>/dev/null | awk -v target="$_t" '
            BEGIN {
                ord["HNC_SCALPEL"]=1; ord["HNC_ISOLATE"]=2; ord["HNC_CTRL"]=3
                ord["HNC_WHITELIST"]=4; ord["HNC_QUIC"]=5; ord["HNC_QUIC_APPLIM"]=6
                ord["HNC_ENCDNS"]=7; ord["HNC_CONNBLK_DNS"]=8; ord["HNC_CONNBLK"]=9
                t_ord = ord[target] + 0; idx = 0; last_pred = 0
            }
            $1 == "-A" && $2 == "FORWARD" {
                idx++; ch = ""
                for (i = 3; i < NF; i++) if ($i == "-j" || $i == "-g") { ch = $(i+1); break }
                if (ch != "" && (ch in ord) && ord[ch] < t_ord) last_pred = idx
            }
            END { printf "%d\n", last_pred + 1 }
        ' 2>/dev/null)
        case "$_p" in ''|*[!0-9]*|0) _p=1 ;; esac
        printf '%s\n' "$_p"
    }
}

# 入口位置依赖多次查询，不能只在查询前验锁。
al_write_hook() {
    tc_lock_verify && "$@"
}

ensure_quic_fwd_hook() {
    local _T="$1" _st _qpos _k
    [ -n "$_T" ] || return 0
    _st=$($_T -t filter -S FORWARD 2>/dev/null | awk -v target="$CHAIN_QUIC" '
        BEGIN {
            ord["HNC_SCALPEL"]=1; ord["HNC_ISOLATE"]=2; ord["HNC_CTRL"]=3
            ord["HNC_WHITELIST"]=4; ord["HNC_QUIC"]=5; ord["HNC_QUIC_APPLIM"]=6
            ord["HNC_ENCDNS"]=7; ord["HNC_CONNBLK_DNS"]=8; ord["HNC_CONNBLK"]=9
            t_ord = ord[target] + 0; idx = 0; cnt = 0; t_idx = 0; max_pred = 0; min_succ = 0
        }
        $1 == "-A" && $2 == "FORWARD" {
            idx++; ch = ""
            for (i = 3; i < NF; i++) if ($i == "-j" || $i == "-g") { ch = $(i+1); break }
            if (ch == target) { cnt++; t_idx = idx }
            else if (ch != "" && (ch in ord)) {
                if (ord[ch] < t_ord) max_pred = idx
                else if (ord[ch] > t_ord && min_succ == 0) min_succ = idx
            }
        }
        END {
            if (idx == 0) { print "probe_check"; exit }
            if (cnt == 0) { print "missing"; exit }
            if (cnt > 1 || (max_pred > 0 && t_idx < max_pred) || (min_succ > 0 && t_idx > min_succ)) {
                print "misordered"; exit
            }
            print "ok"
        }
    ' 2>/dev/null)
    case "$_st" in
        ok) return 0 ;;
        probe_check)
            if ! $_T -t filter -C FORWARD -j "$CHAIN_QUIC" 2>/dev/null; then
                _qpos=$(hnc_fwd_insert_pos "$_T" "$CHAIN_QUIC")
                al_write_hook $_T -t filter -I FORWARD "$_qpos" -j "$CHAIN_QUIC" 2>/dev/null
            fi
            ;;
        misordered)
            for _k in 1 2 3 4; do al_write_hook $_T -t filter -D FORWARD -j "$CHAIN_QUIC" 2>/dev/null || break; done
            _qpos=$(hnc_fwd_insert_pos "$_T" "$CHAIN_QUIC")
            al_write_hook $_T -t filter -I FORWARD "$_qpos" -j "$CHAIN_QUIC" 2>/dev/null
            ;;
        *)
            _qpos=$(hnc_fwd_insert_pos "$_T" "$CHAIN_QUIC")
            al_write_hook $_T -t filter -I FORWARD "$_qpos" -j "$CHAIN_QUIC" 2>/dev/null
            ;;
    esac
}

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

IPT_RESTORE_BIN=$(resolve_restore_bin "$IPT" "iptables-restore" "${HNC_IPT_RESTORE:-}" "${HNC_IPT:-}")
IP6T_RESTORE_BIN=""

# 旧版 restore 可能不认识带秒数的 -w。只有参数错误才切换写法；
# 一次调用结束后锁和热点代次都可能已经变化。
al_restore_variants() {
    local rbin=$1 batch=$2 rc
    al_still_owned && al_session_current || return 1
    $rbin -w 2 --noflush < "$batch" 2>/dev/null
    rc=$?
    [ "$rc" = 2 ] || return "$rc"
    al_still_owned && al_session_current || return 1
    $rbin -w --noflush < "$batch" 2>/dev/null
    rc=$?
    [ "$rc" = 2 ] || return "$rc"
    al_still_owned && al_session_current || return 1
    $rbin --noflush < "$batch" 2>/dev/null
}

run_restore_noflush() {
    local rbin=$1 batch=$2 drop="$2.drop" rc=1
    [ -n "$rbin" ] && [ -s "$batch" ] || return 1
    al_restore_variants "$rbin" "$batch" && return 0
    if grep -q -- '-j REJECT' "$batch" 2>/dev/null; then
        if sed -e 's/-j REJECT --reject-with [^ ]*/-j DROP/g' -e 's/-j REJECT$/-j DROP/g' "$batch" > "$drop" 2>/dev/null; then
            al_restore_variants "$rbin" "$drop" && rc=0
        fi
        rm -f "$drop" 2>/dev/null
    fi
    return "$rc"
}

# 锁和设备树归属与 tc_manager/Go 控制面一致。未安装依赖不得降级成无锁修改。
IFB_IFACE=ifb0
log_error() { log "ERROR: $*"; }
for _lib in tc_ownership.sh app_tree_ownership.sh app_limits_targets.sh; do
    [ -f "$HNC_DIR/bin/$_lib" ] || { log_error "$_lib missing"; exit 14; }
    . "$HNC_DIR/bin/$_lib" || exit 14
done

tc_bind_iproute "$HNC_DIR" || exit 14

AL_LOCK="$RUN/app_limits.lock"
al_lock() {
    local n=0 now
    while ! mkdir "$AL_LOCK" 2>/dev/null; do
        now=$(date +%s) || return 1
        tc_lock_reclaim "$AL_LOCK" "$now" pid && continue
        n=$((n+1))
        [ "$n" -lt 30 ] || return 1
        usleep 100000 2>/dev/null || sleep 0.1 2>/dev/null || { [ "$n" -lt 3 ] || return 1; sleep 1; }
    done
    AL_INODE=$(stat -c %i "$AL_LOCK" 2>/dev/null) || return 1
    now=$(date +%s) || return 1
    tc_lock_publish "$AL_LOCK" pid "$$" || return 1
    [ "$AL_INODE" = "$(stat -c %i "$AL_LOCK" 2>/dev/null)" ] &&
        (set -C; printf '%s\n' "$now" > "$AL_LOCK/ts") && return 0
    [ "$(tc_marker_value "$AL_LOCK/pid")" = "$$" ] && rm -f "$AL_LOCK/pid"
    return 1
}
al_unlock() {
    [ "$AL_INODE" = "$(stat -c %i "$AL_LOCK" 2>/dev/null)" ] &&
        [ "$(tc_marker_value "$AL_LOCK/pid")" = "$$" ] || return 1
    rm -f "$AL_LOCK/pid" "$AL_LOCK/ts" && rmdir "$AL_LOCK" 2>/dev/null
}

GATE_LOCK_DIR="$RUN/lock/gate"
_al_gate_held_by_self() {
    [ -n "${HNC_GATE_HELD:-}" ] || return 1
    [ -d "$GATE_LOCK_DIR" ] || return 1
    [ "$(cat "$GATE_LOCK_DIR/pid" 2>/dev/null)" = "$HNC_GATE_HELD" ]
}

al_tc_lock() {
    local n=0
    while [ "$n" -lt 30 ]; do
        if { [ ! -d "$GATE_LOCK_DIR" ] || _al_gate_held_by_self; } && tc_lock_enter app_limits; then
            if [ ! -d "$GATE_LOCK_DIR" ] || _al_gate_held_by_self; then return 0; fi
            tc_lock_release || return 1
        fi
        n=$((n+1))
        usleep 100000 2>/dev/null || sleep 0.1 2>/dev/null || { [ "$n" -lt 3 ] || return 1; sleep 1; }
    done
    return 1
}

# 这里只提示已提交的应用限速发生变化。调度器自行复核持久配置和上游。
# 父进程仍持锁或已有下一轮事务时，交由常规守护复核，不在锁内等待 IPC。
al_notify_limit() {
    local ipc="$HNC_DIR/bin/hnc_ipc" rc=0 reply="" state="" reason=""
    [ -z "${HNC_TEST_MODE:-}" ] || return 0
    if [ -n "${HNC_TC_LOCK_HELD:-}" ] || [ -e "$RUN/tc_action.lock" ] || [ -e "$AL_LOCK" ] ||
       [ -e "$GATE_LOCK_DIR" ] || [ -e "$DIRTY" ] || [ -e "$DIRTY.processing" ]; then
        reason=busy
    elif [ -e "$HNC_DIR/data/hnc.paused" ] || [ -e "$HNC_DIR/data/.hnc-restore-v1/pending" ] ||
         ! state=$(tc_marker_value "$RUN/hnc_state") || [ "$state" != "ACTIVE:$AL_PRIMARY" ] ||
         [ "$AL_PRIMARY_IDX" != "$(tc_ifindex "$AL_PRIMARY")" ]; then
        reason=stale
    elif [ ! -f "$ipc" ] || [ -L "$ipc" ] || [ ! -x "$ipc" ] || ! command -v timeout >/dev/null 2>&1; then
        reason=unavailable
    else
        reply=$(HNC_IPC_TIMEOUT=1 timeout -k 1 2 "$ipc" OFFLOAD_NOTIFY_LIMIT "$AL_NOTIFY_MAC" 1 2>/dev/null) || rc=$?
        case "$rc:$reply" in
            0:OK) return 0 ;;
            0:*) reason=bad_reply ;;
            124:*|137:*|143:*) reason=timeout ;;
            *) reason=exit_$rc ;;
        esac
    fi
    log "WARN: OFFLOAD_NOTIFY_LIMIT 未确认送达 ($reason)，应用限速已提交，等待守护复核"
}

if ! al_lock; then
    log "WARN: app_limits.lock busy, deferring to next cycle"
    exit 12
fi
_al_cleanup() {
    local rc=$1
    # 签名复核期间也可能换代。仅在仍持有同一代接口与锁时断开本模块旧分类入口。
    if [ "$rc" != 0 ] && { [ "$AL_MUTATING" = 1 ] ||
        { [ -n "$AL_SESSION" ] && ! al_session_current; }; } && al_still_owned; then
        detach_app_hooks || log_error "failed to detach partial netfilter rules"
    fi
    # 清理仅限仍持锁的本轮，不能在解锁后抹掉原生恢复刚发布的新槽位。
    if [ "$rc" != 0 ] && [ "$AL_READ_OK" = 1 ] && tc_lock_verify; then
        rm -f "$FULL_SIG_FILE" "$IPSTATS_FLAT" "$AL_SLOT_FILE"
    fi
    tc_lock_release || rc=14
    if [ "$rc" != 0 ]; then
        log_error "app_limits: unverified state rc=$rc; defer to watchdog"
        if [ ! -e "$DIRTY" ] && [ ! -L "$DIRTY" ]; then
            tc_save_marker "$DIRTY" "" || log_error "cannot mark app limits for retry"
        fi
    fi
    if [ "$HAD_DIRTY" = 1 ] && { [ "$rc" = 0 ] || [ -f "$DIRTY" ]; }; then
        rm -f "$DIRTY.processing" || rc=14
    fi
    if [ -n "$AL_INPUT" ] && [ -d "$AL_INPUT" ] && [ ! -L "$AL_INPUT" ]; then
        rm -f "$AL_INPUT"/* && rmdir "$AL_INPUT" || rc=14
    fi
    al_unlock || rc=14
    trap - EXIT
    if [ "$rc" = 0 ] && [ -n "$AL_NOTIFY_MAC" ]; then al_notify_limit; fi
    exit "$rc"
}
trap '_al_cleanup $?' EXIT
trap 'exit 143' TERM
trap 'exit 130' INT

tc_app_state_safe "$DIRTY" && tc_app_state_safe "$DIRTY.processing" || exit 14
if [ -f "$DIRTY" ]; then
    mv -f "$DIRTY" "${DIRTY}.processing" 2>/dev/null || exit 14
    HAD_DIRTY=1
elif [ -f "${DIRTY}.processing" ]; then
    # 独立调用被中断时，下一轮仍须完整核验，不按旧签名跳过。
    HAD_DIRTY=1
fi

APP_SIG=""
tc_snapshot_if_changed() {
    local prev=""
    al_inputs_current || return 1
    if [ -f "$AL_INPUT/applied.sig" ]; then
        prev=$(cat "$AL_INPUT/applied.sig") || return 1
    fi
    # 只在实际子树已核验或回收后更新。历史版本会将空签名写成换行，
    # 看门狗若仅按文件存在判断，撤销最后一条限速后仍会每 30 秒启动脚本。
    if [ -z "$APP_SIG" ]; then
        [ -f "$APP_SIG_FILE" ] || return 0
        rm -f "$APP_SIG_FILE" || return 1
        [ -n "$prev" ] || return 0
    else
        [ "$prev" = "$APP_SIG" ] && return 0
        tc_save_marker "$APP_SIG_FILE" "$APP_SIG" || return 1
    fi
    log "tc app rules changed ['$prev' -> '$APP_SIG'], refreshing tc_state snapshot"
    [ -x "$HNC_DIR/bin/tc_state_snapshot.sh" ] || return 0
    HNC_DIR="$HNC_DIR" sh "$HNC_DIR/bin/tc_state_snapshot.sh" "$IFACE" >/dev/null 2>&1
    return 0
}

IFACE=""
AL_PRIMARY=""
AL_INITIAL_STATE=""
if [ -f "$RUN/hnc_state" ]; then
    [ ! -L "$RUN/hnc_state" ] || exit 14
    AL_INITIAL_STATE=$(cat "$RUN/hnc_state") || exit 14
    case "$AL_INITIAL_STATE" in
        ACTIVE:*) IFACE=$(printf '%s' "${AL_INITIAL_STATE#ACTIVE:}" | tr -d '\r\n ') ;;
    esac
fi
[ -z "$IFACE" ] && [ -f "$RUN/active_iface" ] && IFACE=$(head -n 1 "$RUN/active_iface" 2>/dev/null | tr -d '\r\n ')
if [ -z "$IFACE" ] && [ -x "$HNC_DIR/bin/device_detect.sh" ]; then
    IFACE=$(sh "$HNC_DIR/bin/device_detect.sh" iface 2>/dev/null | tr -d '\r\n ')
fi
if [ -z "$IFACE" ]; then
    if [ "$HAD_DIRTY" = 1 ] && [ ! -f "$DIRTY" ]; then
        mv -f "$DIRTY.processing" "$DIRTY" || exit 14
    fi
    exit 0
fi

tc_valid_iface "$IFACE" || exit 14
IFACE_IDX=$(tc_ifindex "$IFACE") || exit 14
al_still_owned() {
    local current=""
    tc_lock_verify && [ "$IFACE_IDX" = "$(tc_ifindex "$IFACE")" ] || return 1
    # 热点可换主口而两块网卡的 ifindex 均保持不变。
    if [ -n "$AL_INITIAL_STATE" ] || [ -e "$RUN/hnc_state" ]; then
        [ -f "$RUN/hnc_state" ] && [ ! -L "$RUN/hnc_state" ] || return 1
        IFS= read -r current < "$RUN/hnc_state" || [ -n "$current" ] || return 1
        [ "$current" = "$AL_INITIAL_STATE" ] || return 1
    fi
    [ -z "${AL_PRIMARY:-}" ] || [ "$IFACE" = "$AL_PRIMARY" ] || [ "$AL_PRIMARY_IDX" = "$(tc_ifindex "$AL_PRIMARY")" ]
}

al_read_neighbours() {
    if [ "$IPV6_OK" != 1 ]; then V6_NEIGH_SORTED=""; return 0; fi
    V6_NEIGH_RAW=$(tc_read_neighbours6 "$IFACE") || { log_error "IPv6 neighbours unavailable on $IFACE"; return 1; }
    V6_NEIGH_SORTED=$(printf '%s\n' "$V6_NEIGH_RAW" | awk '
        $1 ~ /^[[:xdigit:]:]+$/ && $1 ~ /:/ && tolower($1) !~ /^(fe80:|ff)/ && $1 != "::1" && $1 != "::" && $NF != "FAILED" && $NF != "INCOMPLETE" {
            for (i = 2; i < NF; i++) if ($i == "lladdr") print tolower($1), tolower($(i+1))
        }' | sort -u | awk '{if(seen[$1]++)bad[$1]++;else addr[$1]=$2}END{for(ip in addr)if(!bad[ip])print ip,addr[ip]}' | sort)
}

_al_hash_stream() {
    if command -v cksum >/dev/null 2>&1; then
        cksum | awk 'NF>=2 && $1!="" {print $1 "-" $2}'
    elif command -v sha256sum >/dev/null 2>&1; then
        sha256sum | awk 'NF>=1 && $1!="" {print $1}'
    elif command -v md5sum >/dev/null 2>&1; then
        md5sum | awk 'NF>=1 && $1!="" {print $1}'
    else
        cat >/dev/null
        return 1
    fi
}

NOW=$(date +%s) || exit 14
# 独占性与时效分开判断。域名有自身过期时间，也不能借此复用链接到别处的表。
al_evidence_stamp() {
    local meta
    [ -f "$1" ] && [ ! -L "$1" ] && [ -r "$1" ] && [ -s "$1" ] &&
        meta=$(stat -c '%h:%Y' "$1" 2>/dev/null) || return 1
    case "$meta" in 1:*) printf '%s\n' "${meta#*:}" ;; *) return 1 ;; esac
}
al_stamp_fresh() {
    local stamp=$1
    case "$stamp" in ''|0*|*[!0-9]*) return 1 ;; esac
    [ "$stamp" -le $((NOW+5)) ] && [ "$stamp" -ge $((NOW-$2)) ]
}

# 在 TC 串行区内只解析一次在线/规则并集。明确离线或地址冲突须同时屏蔽 IPv6；
# 旧版无设备表可依靠新鲜邻居表，已有过期表则等待有效快照，并清旧地址规则。
load_limit_clients() {
    local rc=0
    LIMIT_CLIENTS=$(sh "$HNC_DIR/bin/tc_restore_plan.sh" "$IFACE" --clients) || rc=$?
    case "$rc" in
        0) ;;
        3)
            if [ -e "$DEVICES" ] || [ -e "$DEVICES_FLAT" ]; then V6_NEIGH_SORTED=""; fi
            LIMIT_CLIENTS=$(sh "$HNC_DIR/bin/tc_restore_plan.sh" - --slots) || return 1
            ;;
        *) return 1 ;;
    esac
    DEV_MAC_IP_MAP=$(printf '%s\n' "$LIMIT_CLIENTS" | awk '$1=="client" && $3!="-" && $4==1 {print $2,$3}' | sort)
    V6_NEIGH_SORTED=$({
        printf '%s\n' "$LIMIT_CLIENTS"
        printf '%s\n' "$V6_NEIGH_SORTED"
    } | awk '$1=="client"{if($10==1 && $4!=1)skip[$2]=1;next} NF==2 && !($2 in skip){print $1,$2}') || return 1
}

# 热点正在切换或 dpid 已退出时，两个动态源都不可用。
# 用户直接指定的 IP 不依赖这两个文件，仍按原来的优先级参加匹配。
al_select_evidence() {
    local stamp
    FLAT_FRESH=0
    NAMES_FRESH=0
    IPNAME_JSON="$RUN/dpi_ipname.json"
    AL_SESSION=$(tc_app_hotspot_session "$RUN") || AL_SESSION=""
    if [ -z "$AL_SESSION" ]; then
        IP_APP_FLAT=""
        IPNAME_JSON=""
        return 0
    fi
    stamp=$(al_evidence_stamp "$IP_APP_FLAT") && al_stamp_fresh "$stamp" 300 && FLAT_FRESH=1
    if stamp=$(al_evidence_stamp "$IPNAME_JSON"); then
        al_stamp_fresh "$stamp" 300 && NAMES_FRESH=1
    else
        IPNAME_JSON=""
    fi
    return 0
}

al_session_current() {
    [ -z "$AL_SESSION" ] || [ "$AL_SESSION" = "$(tc_app_hotspot_session "$RUN")" ]
}

compute_full_sig() {
    {
        printf 'budget=2|iface=%s|v6=%s|rules=%s\n' "$IFACE" "$IPV6_OK" "$APP_FW_SIG"
        cat "$LIMITS_FLAT" 2>/dev/null
        printf 'generation=%s|session=%s|flat=%s|names=%s\n%s\n' "$IFACE_IDX" "$AL_SESSION" "$FLAT_FRESH" "$NAMES_FRESH" "$DEV_MAC_IP_MAP"
        printf 'targets=%s\n' "$AL_LIVE"
        if [ -f "$AL_INPUT/applied_slots" ]; then cat "$AL_INPUT/applied_slots"
        elif [ -f "$AL_INPUT/old_slots" ]; then cat "$AL_INPUT/old_slots"; fi
        sort "$EFF_IP_APP_FLAT"
        sort "$IPNAME_APP_FLAT"
        cat "$RULES" 2>/dev/null
        if [ -f "$AL_INPUT/app_qos.state" ]; then cat "$AL_INPUT/app_qos.state"; fi
        printf '%s\n' "$V6_NEIGH_SORTED"
    } | _al_hash_stream
}

# 签名须与当前 ifindex、内核 class 的 parent/rate/ceil、叶子及有效过滤器共同吻合。
# 同一父类只读一轮过滤器，避免按目的 IP 数量启动 tc。
app_classes_alive() {
    local sig="${1:-}" classes leaves parents cid snap candidates shared=1 rc=0
    [ -n "$sig" ] && al_still_owned || return 1
    classes=$(tc class show dev "$IFACE" 2>/dev/null) || return 1
    leaves=$(tc qdisc show dev "$IFACE" 2>/dev/null) || return 1
    tc_budget_shared "$IFACE" "$classes" || rc=$?
    case "$rc" in 0) ;; 1) shared=0 ;; *) return 1 ;; esac
    candidates=$(printf '%s\n' "$classes" | al_candidates) || return 1
    printf '%s\n' "$candidates" | awk -v sig=",$sig" '
        NF==2 && !index(sig,","$1"/"$2"="){exit 1}' || return 1
    parents=$(printf '%s' "$sig" | tr ',' '\n' | cut -d/ -f1 | sort -u)
    [ -n "$parents" ] || return 1
    for cid in $parents; do
        snap=$(tc_app_tree_snapshot_from_dump "$IFACE" "$cid" "" "$IFACE_IDX" "$classes" "$leaves") || return 1
        printf '%s\n' "$classes" "$leaves" "$snap" | awk -v sig="$sig" -v cid="$cid" -v v6="$IPV6_OK" -v shared="$shared" "$TC_RATE_AWK$TC_APP_BUDGET_AWK"'
            BEGIN{
                n=split(sig,a,",")
                for(i=1;i<=n;i++){
                    if(!a[i])continue
                    if(split(a[i],b,"[/=:]")!=4 || b[1]!~/^[0-9]+$/ || b[2]!~/^([0-9a-f]+|parent)$/ || b[3]+0<=0 || b[4]+0<=0){bad=1;continue}
                    if(b[2]=="parent"){if(b[1]==cid)expected=b[4]+0;continue}
                    if(b[1]==cid){rate[b[2]]=b[3]~/bit$/?ab_b(b[3]):b[3]*125;ceil[b[2]]=b[4]+0;any=1}
                }
            }
            $1=="class" && $2=="htb" && $3=="1:"cid && $5=="1:1" {
                ab_read(); actual=ab_b(ac)/125; budget=ab_b(ar)
            }
            $1=="class" && $2=="htb" && $5=="1:"cid {
                c=substr($3,3)
                ab_read(); r[c]=ab_b(ar); k[c]=ab_b(ac)/125
                if(!ab_valid_rate(r[c]) || r[c]>ab_b(ac))bad=1
                total+=r[c]
                if(c~/^90/)napp++
            }
            $1=="qdisc" && $4=="parent" && $3!="0:" {leaf[substr($5,3)]=1}
            $1=="C" && $2~/^9/ && !($2 in rate) {bad=1}
            $1=="C"&&$2~/^a/ {tiers++}
            $1=="F"{if($4=="all"||$4=="ip")v4ok[$2]=1;if($4=="all"||$4=="ipv6")v6ok[$2]=1}
            END{
                for(c in rate)if(!leaf[c] || !v4ok[c] || (v6==1&&!v6ok[c]) || r[c]!=rate[c] || k[c]!=ceil[c])bad=1
                d=sprintf("9e%02x",cid==100?1:cid)
                if((d in rate) ? tiers!=0 : tiers!=3)bad=1
                if(d in rate)expected=ceil[d]
                if(actual<=0 || expected!=actual || budget<=0 || budget>actual*125 || total>actual*125)bad=1
                if(shared ? (budget!=64 || total>64+napp*16) : (total>budget))bad=1
                exit (!any || bad)
            }' || return 1
    done
    # 每增加一个应用保底均可能改变祖先总预算，同代共享根还需核验整树。
    if [ "$shared" = 1 ]; then
        al_still_owned && sh "$TCM" verify_budget "$IFACE" "$IFACE_IDX" >>"$LOG" 2>&1 || return 1
    fi
    al_still_owned
}

heal_postrouting_before_save() {
    local _cmd="$1" _ch="$2" _del_n _k _save_ln
    [ -n "$_cmd" ] || return 0
    _del_n=$($_cmd -t mangle -L POSTROUTING -n --line-numbers 2>/dev/null | awk -v ch="$_ch" '
        $1 ~ /^[0-9]+$/ {
            ln = $1 + 0
            if ($2 == "HNC_SAVE" && save_ln == 0) save_ln = ln
            if ($2 == ch) { cnt++; max_ch = ln }
        }
        END {
            if (cnt > 0 && save_ln > 0 && (max_ch > save_ln || cnt > 1)) printf "%d\n", cnt
        }
    ')
    [ -n "$_del_n" ] || return 0
    _k=0
    while [ "$_k" -lt "$_del_n" ]; do
        al_write_hook $_cmd -t mangle -D POSTROUTING -j "$_ch" 2>/dev/null || break
        _k=$((_k + 1))
    done
    _save_ln=$($_cmd -t mangle -L POSTROUTING -n --line-numbers 2>/dev/null | awk '$1 ~ /^[0-9]+$/ && $2 == "HNC_SAVE" {print $1; exit}')
    if [ -n "$_save_ln" ]; then
        al_write_hook $_cmd -t mangle -I POSTROUTING "$_save_ln" -j "$_ch" 2>/dev/null \
            || al_write_hook $_cmd -t mangle -A POSTROUTING -j "$_ch" 2>/dev/null
    else
        al_write_hook $_cmd -t mangle -A POSTROUTING -j "$_ch" 2>/dev/null
    fi
}

# 确认钩子及所有业务规则。不要逐 IP 执行 -C，大规则集只做两次 -S。
# iptables-save 可能重排匹配项、缩写十六进制并加 /32 或 /128，按字段归一。
app_family_rows() {
    local T=$1 m f
    m=$($T -t mangle -S 2>/dev/null) && f=$($T -t filter -S 2>/dev/null) || return 1
    printf '%s\n' "$m" "$f" | awk '
        $1=="-A" && ($2~/^HNC_(AL_C[1-9][0-9]?|APP_LIMIT(_UP|_DOWN)?|QUIC_APPLIM)$/ ||
        $NF~/^HNC_(AL_C[1-9][0-9]?|APP_LIMIT(_UP|_DOWN)?|QUIC_APPLIM)$/){print}
        $1=="-N" && $2~/^HNC_(AL_C[1-9][0-9]?|APP_LIMIT(_UP|_DOWN)?|QUIC_APPLIM)$/{print}'
}

app_family_matches() {
    local batch=$1 rows=$2
    printf '%s\n' "$rows" | awk '
        function mark(v, a,i){
            split(tolower(v),a,"/")
            for(i=1;i<=2;i++){sub(/^0x0*/,"",a[i]);if(!a[i])a[i]="0"}
            return a[1] "/" a[2]
        }
        function key(   i,x,k,v){
            # 支持的字段列表与本脚本生成的规则同源；意外附加的限制条件不算成功。
            for(x in val)delete val[x]
            for(i=3;i<=NF;i++){
                k=$i
                if(k=="!"){val[k]=1;continue}
                if(++i>NF){bad=1;break}
                v=tolower($i)
                if(k=="-m" && v~/^(udp|mac|mark)$/)continue
                if(k=="--reject-with" && v~/^icmp6?-port-unreachable$/)continue
                if(k=="-j" && v=="reject")v="drop"
                if(k=="-s" || k=="-d")sub(/\/(32|128)$/,"",v)
                if(k=="--mark" || k=="--set-xmark")v=mark(v)
                if(k!~/^(-[sdiojpg]|--mark|--mac-source|--dport|--set-xmark)$/ || k in val)bad=1
                val[k]=v
            }
            return $2 "|" val["!"] "|" val["-s"] "|" val["-d"] "|" val["-i"] "|" val["-o"] "|" \
                val["-p"] "|" val["--dport"] "|" val["--mac-source"] "|" val["--mark"] "|" \
                val["-j"] "|" val["-g"] "|" val["--set-xmark"]
        }
        FILENAME==ARGV[1] {
            if($1=="-A"){expected[key()]++;cnt++}
            if(substr($1,1,1)==":"){chains[substr($1,2)]++;nc++}
            next
        }
        $1=="-N" {if(--chains[$2]<0)bad=1; nc--; next}
        $1=="-A" {
            if($2=="FORWARD" && $3=="-j" && $4=="HNC_APP_LIMIT_UP" && NF==4){up++;next}
            if($2=="POSTROUTING" && $3=="-j" && $4=="HNC_APP_LIMIT_DOWN" && NF==4){down++;next}
            if($2=="FORWARD" && $3=="-j" && $4=="HNC_QUIC_APPLIM" && NF==4){quic++;next}
            if(--expected[key()]<0)bad=1
            cnt--
        }
        END{exit bad || nc!=0 || cnt!=0 || up!=1 || down!=1 || quic!=1}
    ' "$batch" -
}

app_rules_digest() {
    local rows4 rows6=""
    rows4=$(app_family_rows "$IPT") || return 1
    if [ "$IPV6_OK" = 1 ]; then rows6=$(app_family_rows "$IP6T") || return 1; fi
    if [ "${1:-}" = verify ]; then
        app_family_matches "$V4_BATCH" "$rows4" || return 1
        if [ "$IPV6_OK" = 1 ]; then app_family_matches "$V6_BATCH" "$rows6" || return 1; fi
    fi
    APP_FW_SIG=$(printf 'v4\n%s\nv6\n%s\n' "$rows4" "$rows6" | _al_hash_stream) || APP_FW_SIG=""
}

detach_app_hooks() {
    local T item tab chain target n rows
    for T in "$IPT" "$([ "$IPV6_OK" = 1 ] && echo "$IP6T")"; do
        [ -n "$T" ] || continue
        for item in "filter FORWARD $CHAIN_QUIC" "mangle FORWARD $CHAIN_UP" "mangle POSTROUTING $CHAIN_DOWN"; do
            set -- $item; tab=$1; chain=$2; target=$3
            for n in 1 2 3 4 5; do
                # legacy 未建目标链时 -C 也会返回 2，只有 -S 成功且无跳转才能证明已拆除。
                rows=$($T -t "$tab" -S "$chain" 2>/dev/null) || return 1
                printf '%s\n' "$rows" | grep -Fxq -e "-A $chain -j $target" || break
                [ "$n" -lt 5 ] && tc_lock_verify &&
                    $T -t "$tab" -D "$chain" -j "$target" 2>/dev/null || return 1
            done
        done
    done
}

al_tc_lock || { log "WARN: tc_action.lock busy, deferring app_limits refresh"; exit 12; }
# JSON 与伴生表由另一进程依次发布。只根据同一轮完整快照安装或撤销；
# 有目标但缺伴生表、两份不一致及读取失败均留给看门狗重试。
al_inputs_current() {
    al_session_current &&
        tc_app_snapshot_current "$HNC_DIR/data/app_limits.json" "$AL_INPUT/app_limits.json" &&
        tc_app_snapshot_current "$HNC_DIR/data/app_limits.flat" "$AL_INPUT/app_limits.flat"
}
al_before_write() {
    al_still_owned && al_inputs_current &&
        tc_app_snapshot_current "$AL_DEVS_FILE" "$AL_INPUT/app_limits.devs" &&
        tc_app_snapshot_current "$AL_TREE_FILE" "$AL_INPUT/app_limits.tree" &&
        tc_app_snapshot_current "$AL_SLOT_FILE" "$AL_INPUT/old_slots" &&
        tc_app_snapshot_current "$RUN/app_qos.state" "$AL_INPUT/app_qos.state" &&
        tc_app_snapshot_current "$RUN/app_qos.pending" "$AL_INPUT/app_qos.pending" || return 1
    if [ "$IPV6_OK" = 1 ]; then
        tc_app_ipv6_note "$AL_V6_RECORD" || { AL_READ_OK=0; return 1; }
        al_still_owned && al_session_current || return 1
    fi
    return 0
}
AL_INPUT=$(mktemp -d "$RUN/.al_input.XXXXXX") || exit 14
tc_app_prepare_inputs "$AL_INPUT" &&
    tc_app_state_copy "$APP_SIG_FILE" "$AL_INPUT/applied.sig" &&
    tc_app_state_copy "$FULL_SIG_FILE" "$AL_INPUT/full.sig" &&
    tc_app_state_copy "$INACTIVE_MARKER" "$AL_INPUT/inactive" &&
    tc_app_state_copy "$AL_SLOT_FILE" "$AL_INPUT/old_slots" &&
    tc_app_state_safe "$IPSTATS_FLAT" && al_still_owned || {
    log_error "application state unavailable or inconsistent; keeping previous rules"
    exit 14
}
LIMITS_FLAT="$AL_INPUT/limits"

# 在读取邻居、重用签名或撤销任何一族之前，先确认本轮应处理的地址族。
# 探测无法确认时仍走原错误收尾，保留旧签名并登记重试。
if tc_app_ipv6_probe "$IP6T" "$AL_INPUT" "$AL_V6_RECORD" limits; then
    IPV6_OK=1
    IP6T_RESTORE_BIN=$(resolve_restore_bin "$IP6T" "ip6tables-restore" "${HNC_IP6T_RESTORE:-}" "${HNC_IP6T:-}")
elif [ "$?" != 8 ]; then
    log_error "IPv6 application firewall unavailable; preserving previous rules"
    exit 14
fi

class_for_mid() { if [ "$1" = "1" ]; then echo 100; else printf '%d' "$1"; fi; }
def_minor_for_mid() { printf '%x' $((0x9e00 + $1)); }
# app_qos.state 只是期望状态。三档真实子类和签名须同时存在才允许跳过默认子类。
has_app_qos_on_dev() {
    local snap
    snap=$(tc_app_tree_snapshot "$1" "$2") || return 2
    printf '%s\n' "$snap" | awk '
        $1=="C" && $2~/^a/ {n++}
        END{if(!n)exit 1; if(n!=3)exit 2}'
}

to_kbit() {
    awk -v v="$1" 'BEGIN{
        n = v + 0; u = v; sub(/^[0-9.]+/, "", u); u = tolower(u)
        if (u ~ /^g/) k = n * 1000000; else if (u ~ /^m/) k = n * 1000; else if (u ~ /^k/) k = n; else k = n / 1000
        k = int(k + 0.5); if (k < 1) k = 1; print k }'
}

# 读取当前批次的、经过结构校验的设备字段，不从昵称或嵌套对象猜测配置。
rules_dev_info() {
    printf '%s\n' "$LIMIT_CLIENTS" | awk -v m="$1" '$1=="client" && $2==m {print $5,$6,($7==1?"true":"false"),$8;exit}'
}

alloc_ephemeral_mid() {
    local mac=$1 used_extra="$2" used lb start k cand _ts
    used=$(printf '%s\n' "$LIMIT_CLIENTS" | awk '$1=="client" && $5>0 {print $5}')
    used="$used
$used_extra"
    lb=$(printf '%s' "$mac" | awk -F: '{print $6}')
    start=$((0x${lb:-1} % 99 + 1))
    k=0
    while [ "$k" -lt 99 ]; do
        cand=$(((start - 1 + k) % 99 + 1))
        if ! printf '%s\n' "$used" | grep -qx "$cand"; then
            # hnc_json 在写锁内再次核对槽位。只写本次拥有的字段，避免关闭并发新增的整机限速。
            _ts=$(date +%s) || return 1
            HNC="$HNC_DIR" HNC_DIR="$HNC_DIR" sh "$HNC_DIR/bin/json_set_batch.sh" device "$mac" \
                mark_id "$cand" last_seen_persist "$_ts" >/dev/null 2>&1 || return 1
            LIMIT_CLIENTS=$(sh "$HNC_DIR/bin/tc_restore_plan.sh" - --slots) || return 1
            [ "$(rules_dev_info "$mac" | awk '{print $1}')" = "$cand" ] || return 1
            echo "$cand"
            return 0
        fi
        k=$((k + 1))
    done
    return 1
}

# 按实际存在的规则生成撤销计划。外部链或有条件入口引用 HNC 链时，
# 不能先清空被引用的链再靠 -X 报错。两族全部预检后才开始写入。
al_clean_plan() {
    local T=$1 tab=$2 file=$3
    $T -t "$tab" -S > "$file.raw" 2>/dev/null || return 1
    awk -v tab="$tab" -v legacy="$LEGACY_CHAIN" -v check="${4:-}" -v keep="${5:-0}" '
        function own(c) {
            return tab=="filter" ? c=="HNC_QUIC_APPLIM" : c~/^HNC_(APP_LIMIT(_UP|_DOWN)?|AL_C[1-9][0-9]?)$/
        }
        function hook(p,c) {
            return (p=="FORWARD" && (c=="HNC_APP_LIMIT_UP" || c=="HNC_QUIC_APPLIM" || c=="HNC_APP_LIMIT")) ||
                   (p=="POSTROUTING" && (c=="HNC_APP_LIMIT_DOWN" || c=="HNC_APP_LIMIT"))
        }
        NF==0 || $1~/^#/ {next}
        $1=="-P" {
            if(NF!=3 || $3!~/^(ACCEPT|DROP)$/ || $2!~/^(INPUT|OUTPUT|FORWARD|PREROUTING|POSTROUTING)$/ ||
               (tab=="filter" && $2~/^(PRE|POST)ROUTING$/) || seen[$2]++) bad=1
            policy[$2]=1
            next
        }
        $1=="-N" {
            if(NF!=2 || seen[$2]++) bad=1
            if(own($2)) { declared[$2]=1;names[++n]=$2 }
            next
        }
        $1=="-A" && NF>=2 {
            if(own($2)) required[$2]=1
            for(i=3;i<=NF;i++) {
                if($i!~/^(-j|-g|--jump|--goto)$/) continue
                if(i==NF) {bad=1;break}
                target=$(i+1)
                if(!own(target)) continue
                required[target]=1
                linked[target]=1
                if(own($2)) continue
                if(NF!=4 || $3!="-j" || !hook($2,target)) bad=1
                else del[++d]="-D " $2 " -j " target
            }
            next
        }
        {bad=1}
        END {
            if(bad || !policy["INPUT"] || !policy["FORWARD"] || !policy["OUTPUT"] ||
                (tab=="mangle" && (!policy["PREROUTING"] || !policy["POSTROUTING"]))) exit 1
            if(check=="detached" && (!declared[legacy] || linked[legacy])) exit 1
            if(check=="removed" && declared[legacy]) exit 1
            if(check=="prune") for(c in linked)
                if(c~/^HNC_AL_C/ && substr(c,9)+0>keep) exit 1
            for(c in required) if(!declared[c]) exit 1
            for(i=1;i<=d;i++) print del[i]
            for(i=1;i<=n;i++) print "-F",names[i]
            for(i=1;i<=n;i++) print "-X",names[i]
        }' "$file.raw" > "$file"
}

al_clean_submit() {
    local T=$1 rbin=$2 tab=$3 file=$4 op name jump target
    [ -s "$file" ] || return 0
    al_still_owned && al_inputs_current || return 1
    if [ -n "$rbin" ]; then
        { echo "*$tab" && cat "$file" && echo COMMIT; } > "$file.batch" || return 1
        tc_lock_verify || return 1
        # 撤销不是幂等操作。旧版不认识 -w 2 或删除指令时也不换参数重发批次。
        if $rbin -w 2 --noflush < "$file.batch" 2>/dev/null; then return 0; fi
        al_still_owned && al_inputs_current && al_clean_plan "$T" "$tab" "$file.again" &&
            cmp -s "$file" "$file.again" || return 1
    fi
    while read -r op name jump target; do
        tc_lock_verify || return 1
        case "$op" in
            -D) $T -t "$tab" -D "$name" -j "$target" 2>/dev/null || return 1 ;;
            -F|-X) $T -t "$tab" "$op" "$name" 2>/dev/null || return 1 ;;
            *) return 1 ;;
        esac
    done < "$file"
}

al_clean_read() {
    local tab family T file
    for family in v4 v6; do
        if [ "$family" = v4 ]; then T=$IPT
        else [ "$IPV6_OK" = 1 ] || continue; T=$IP6T; fi
        for tab in filter mangle; do
            file="$AL_INPUT/clean.$family.$tab"
            al_clean_plan "$T" "$tab" "$file" || return 1
            [ "$1" != verify ] || [ ! -s "$file" ] || return 1
        done
    done
    return 0
}

cleanup_ipt_app_limits() {
    local tab
    al_clean_read prepare || return 1
    for tab in filter mangle; do
        al_clean_submit "$IPT" "$IPT_RESTORE_BIN" "$tab" "$AL_INPUT/clean.v4.$tab" || return 1
        if [ "$IPV6_OK" = 1 ]; then
            al_clean_submit "$IP6T" "$IP6T_RESTORE_BIN" "$tab" "$AL_INPUT/clean.v6.$tab" || return 1
        fi
    done
    al_clean_read verify && al_still_owned && tc_app_ipv6_clear "$AL_V6_RECORD"
}

# 活动重建不能像撤销一样删除整组现行链。只按预检清单退役旧入口，
# 确认所有引用已断开后才清空旧链，读回确认链已移除才可重用 tc 槽位。
al_retire_legacy() {
    local T=$1 file=$2 op name jump target
    while read -r op name jump target; do
        case "$op" in
            -D)
                [ "$target" = "$LEGACY_CHAIN" ] || continue
                al_still_owned && $T -t mangle -D "$name" -j "$target" 2>/dev/null || return 1 ;;
            -F)
                [ "$name" = "$LEGACY_CHAIN" ] || continue
                al_clean_plan "$T" mangle "$file.check" detached &&
                    al_still_owned && $T -t mangle -F "$name" 2>/dev/null || return 1 ;;
            -X)
                [ "$name" = "$LEGACY_CHAIN" ] || continue
                al_still_owned && $T -t mangle -X "$name" 2>/dev/null &&
                    al_clean_plan "$T" mangle "$file.check" removed || return 1 ;;
            *) return 1 ;;
        esac
    done < "$file" || return 1
    return 0
}

prune_stale_subchains() {
    local T max_slot=$1 file="$AL_INPUT/stale" op name n _rest
    for T in "$IPT" "$([ "$IPV6_OK" = 1 ] && echo "$IP6T")"; do
        [ -n "$T" ] || continue
        al_clean_plan "$T" mangle "$file" prune "$max_slot" || return 1
        while read -r op name _rest; do
            case "$op:$name" in -F:HNC_AL_C*|-X:HNC_AL_C*) ;; *) continue ;; esac
            n=${name#HNC_AL_C}
            [ "$n" -gt "$max_slot" ] || continue
            al_still_owned && $T -t mangle "$op" "$name" 2>/dev/null || return 1
        done < "$file" || return 1
    done
    return 0
}

ensure_top_hooks() {
    local T _rc _anchor_ln _save_ln
    for T in "$IPT" "$([ "$IPV6_OK" = 1 ] && echo "$IP6T")"; do
        [ -z "$T" ] && continue
        $T -t mangle -C FORWARD -j "$CHAIN_UP" 2>/dev/null
        _rc=$?
        if [ "$_rc" -eq 1 ]; then
            _anchor_ln=$($T -t mangle -L FORWARD -n --line-numbers 2>/dev/null | awk '$2 == "HNC_STATS" || $2 == "HNC_MARK" {ln=$1} END{if(ln) print ln}')
            if [ -n "$_anchor_ln" ]; then
                al_write_hook $T -t mangle -I FORWARD $((_anchor_ln + 1)) -j "$CHAIN_UP" 2>/dev/null \
                    || al_write_hook $T -t mangle -A FORWARD -j "$CHAIN_UP" 2>/dev/null
            else
                al_write_hook $T -t mangle -A FORWARD -j "$CHAIN_UP" 2>/dev/null
            fi
        fi
        $T -t mangle -C POSTROUTING -j "$CHAIN_DOWN" 2>/dev/null
        _rc=$?
        if [ "$_rc" -eq 1 ]; then
            # v5.40.2: 插入到 HNC_SAVE 之前, 使 [31:24] 单应用标记同步写入 CONNMARK, 防止尾部 HNC_EGRESS_FIX 还原时清零 [31:24]
            _save_ln=$($T -t mangle -L POSTROUTING -n --line-numbers 2>/dev/null | awk '$1 ~ /^[0-9]+$/ && $2 == "HNC_SAVE" {print $1; exit}')
            if [ -n "$_save_ln" ]; then
                al_write_hook $T -t mangle -I POSTROUTING "$_save_ln" -j "$CHAIN_DOWN" 2>/dev/null \
                    || al_write_hook $T -t mangle -A POSTROUTING -j "$CHAIN_DOWN" 2>/dev/null
            else
                al_write_hook $T -t mangle -A POSTROUTING -j "$CHAIN_DOWN" 2>/dev/null
            fi
        elif [ "$_rc" -eq 0 ]; then
            heal_postrouting_before_save "$T" "$CHAIN_DOWN"
        fi
    done
}

replay_al_batch_fallback() {
    local T=$1 batch=$2 tbl=${3:-mangle} line _ch _dline
    [ -s "$batch" ] || return 0
    al_still_owned && al_session_current || return 1
    while IFS= read -r line; do
        case "$line" in
            '*mangle') tbl=mangle; continue ;;
            '*filter') tbl=filter; continue ;;
            ''|'# '*'*'|'COMMIT') continue ;;
            :*' - [0:0]')
                _ch=${line#:}
                _ch=${_ch%% *}
                tc_lock_verify || return 1
                $T -t "$tbl" -N "$_ch" 2>/dev/null ||
                    { tc_lock_verify && $T -t "$tbl" -F "$_ch" 2>/dev/null; } || return 1
                ;;
            -A\ *)
                set -f
                # shellcheck disable=SC2086
                set -- $line
                set +f
                tc_lock_verify || return 1
                if ! $T -t "$tbl" "$@" 2>/dev/null; then
                    case "$line" in
                        *" -j REJECT"*)
                            _dline=$(printf '%s\n' "$line" | sed -e 's/-j REJECT --reject-with [^ ]*/-j DROP/g' -e 's/-j REJECT$/-j DROP/g')
                            set -f
                            # shellcheck disable=SC2086
                            set -- $_dline
                            set +f
                            tc_lock_verify && $T -t "$tbl" "$@" 2>/dev/null || return 1
                            ;;
                        *) return 1 ;;
                    esac
                fi
                ;;
        esac
    done < "$batch"
}

LAST_RESET_DEVS=""
# 只从实际 class 推导候选。parent + 子类号 + 精确过滤器 + 叶子归属全匹配才能清理。
# 若中途断电导致状态文件丢失，仍能回收签名完整的 HNC 子树；绝不批量删根优先级。
al_refresh_tiers() {
    local classes shared=1 rc=0
    classes=$(tc_dump_dev class "$IFACE") || return 1
    tc_budget_shared "$IFACE" "$classes" || rc=$?
    case "$rc" in 0) ;; 1) shared=0 ;; *) return 1 ;; esac
    tc_sync_app_budget "$IFACE" "$IFACE_IDX" "$classes" "$shared" "$1"
}

restore_device_leaf() {
    local cid=$1 mid=$1 line qrc=0
    [ "$cid" != 100 ] || mid=1
    line=$(tc_class_line "$IFACE" "$cid") || return 1
    [ -n "$line" ] || return 0
    tc_device_class_owned "$IFACE" "$cid" && al_still_owned || return 1
    has_app_qos_on_dev "$IFACE" "$cid" || qrc=$?
    if [ "$qrc" = 0 ]; then al_refresh_tiers "$cid"; return $?; fi
    [ "$qrc" = 1 ] || return 1
    # 原树中的设备 IPv4 可能已重新分配，回补叶子不用旧地址重写 u32。
    sh "$TCM" ensure_class "$IFACE" "$mid" "" >/dev/null 2>&1 || return 1
    line=$(tc_leaf "$IFACE" "$cid") || return 1
    [ -n "$line" ] && tc_device_class_owned "$IFACE" "$cid" && al_still_owned
}

al_candidates() {
    awk '
        $1=="class" && $2=="htb" && $4=="parent" &&
        ($3~/^1:90(0[1-9a-f]|[1-3][0-9a-f])$/ || $3~/^1:9e(0[1-9a-f]|[1-5][0-9a-f]|6[0-3])$/){
            if($5!~/^1:([2-9]|[1-9][0-9]|100)$/)exit 1
            print substr($5,3),substr($3,3)
        }'
}

reset_tc_app_limits() {
    local restore_leaves=$1 shown candidates cid child parents saved
    al_still_owned || return 1
    shown=$(tc class show dev "$IFACE" 2>/dev/null) || return 1
    candidates=$(printf '%s\n' "$shown" | al_candidates) || return 1
    parents=$(printf '%s\n' "$candidates" | awk 'NF==2{print $1}' | sort -u)
    for cid in $parents; do
        tc_app_tree_owned "$IFACE" "$cid" || { log_error "foreign class/filter at $IFACE 1:$cid"; return 1; }
    done
    if [ "$restore_leaves" = check ]; then al_still_owned; return $?; fi
    saved=$(al_saved_parents "$IFACE") || return 1
    al_remember_parents "$parents" "$saved" || return 1
    while read -r cid child; do
        [ -n "$cid" ] || continue
        al_still_owned && tc_remove_inner_child "$IFACE" "$cid" "$child" || return 1
    done <<AL_RESET
$candidates
AL_RESET
    # 补回上一轮已删除子树但尚未来得及补叶子的设备。状态文件本身不提供写权限。
    LAST_RESET_DEVS=$(printf '%s\n%s\n' "$parents" "$saved" | sort -u)
    if [ "$restore_leaves" = 1 ]; then
        for cid in $LAST_RESET_DEVS; do restore_device_leaf "$cid" || return 1; done
    fi
    al_still_owned
}

al_load_targets || { log_error "invalid or unavailable application targets"; exit 14; }

if [ ! -s "$LIMITS_FLAT" ]; then
    AL_READ_OK=1
    al_preflight_targets && al_before_write && cleanup_ipt_app_limits && al_reset_targets 1 || exit 14
    rm -f "$INACTIVE_MARKER" "$FULL_SIG_FILE" "$IPSTATS_FLAT" "$AL_SLOT_FILE" || exit 14
    log "no app_limits configured (cleaned old dual-stack rules and restored device leaves)"
    tc_snapshot_if_changed && al_finish_targets || exit 14
    exit 0
fi

al_load_clients || { log_error "invalid device or rule snapshot"; exit 14; }
AL_READ_OK=1
al_select_evidence
EFF_IP_APP_FLAT="$AL_INPUT/effective"
: > "$EFF_IP_APP_FLAT.raw" || exit 14
# 两列旧表无法证明客户端归属；任何输入文件中的 "*" 均不是合法客户端。
if [ "$FLAT_FRESH" = 1 ]; then
    awk 'NF==3 && length($3)==17 && $3~/^[0-9a-f:]+$/ {print tolower($1),$2,$3,1}' \
        "$IP_APP_FLAT" > "$EFF_IP_APP_FLAT.raw" || exit 14
fi

if [ -s "$USER_RULES_JSON" ]; then
    _now_ts=$(date +%s 2>/dev/null || echo 0)
    awk -v urf="$USER_RULES_JSON" -v ipnf="$IPNAME_JSON" -v now="$_now_ts" -v fresh="$NAMES_FRESH" '
    function jfield(b, k,   pat, s) {
        pat = "\"" k "\"[[:space:]]*:[[:space:]]*\"[^\"]*\""
        if (!match(b, pat)) return ""
        s = substr(b, RSTART, RLENGTH)
        sub("^.*" k "\"[[:space:]]*:[[:space:]]*\"", "", s)
        sub("\"$", "", s)
        return s
    }
    function jnum(b, k,   pat, s) {
        pat = "\"" k "\"[[:space:]]*:[[:space:]]*[0-9]+"
        if (!match(b, pat)) return 0
        s = substr(b, RSTART, RLENGTH)
        sub("^.*:[[:space:]]*", "", s)
        return s + 0
    }
    function is_priv_ip(ip,   low) {
        low = tolower(ip)
        if (low ~ /^(10\.|127\.|192\.168\.|169\.254\.|0\.|::1$|fe80:|fc|fd)/) return 1
        if (low ~ /^172\.(1[6-9]|2[0-9]|3[0-1])\./) return 1
        return 0
    }
    function match_udom(h,   cur, dot) {
        gsub(/^[ \t\r\n.]+|[ \t\r\n.]+$/, "", h)
        cur = tolower(h)
        while (cur != "") {
            if (cur in udom) return udom[cur]
            dot = index(cur, ".")
            if (dot <= 0) break
            cur = substr(cur, dot + 1)
        }
        return ""
    }
    BEGIN {
        ur = ""
        while ((getline ln < urf) > 0) ur = ur ln " "
        close(urf)
        rest = ur
        while (match(rest, /\{[^{}]*"kind"[[:space:]]*:[^{}]*\}/)) {
            blk = substr(rest, RSTART, RLENGTH)
            rest = substr(rest, RSTART + RLENGTH)
            exp_ts = jnum(blk, "expires")
            if (exp_ts > 0 && now > 0 && exp_ts <= now + 0) continue
            if (jnum(blk, "port") > 0) continue
            aid = jfield(blk, "app_id")
            knd = jfield(blk, "kind")
            val = jfield(blk, "value")
            if (aid == "" || val == "") continue
            if (knd == "domain") {
                gsub(/^[ \t\r\n.]+|[ \t\r\n.]+$/, "", val)
                val = tolower(val)
                if (val != "") udom[val] = aid
            } else if (knd == "ip") {
                if (!is_priv_ip(val)) print tolower(val), aid, "*", 3
            }
        }
        if (ipnf != "") {
            in_s = ""
            while ((getline ln2 < ipnf) > 0) in_s = in_s ln2 " "
            close(ipnf)
            rest2 = in_s
            while (match(rest2, /"[0-9A-Fa-f.:]+"[[:space:]]*:[[:space:]]*\{[^{}]*\}/)) {
                blk2 = substr(rest2, RSTART, RLENGTH)
                rest2 = substr(rest2, RSTART + RLENGTH)
                ip = blk2
                sub(/^"/, "", ip); sub(/".*/, "", ip)
                if (ip == "" || ip == "entries" || (ip !~ /\./ && ip !~ /:/) || is_priv_ip(ip)) continue
                body = blk2
                sub(/^"[0-9A-Fa-f.:]+"[[:space:]]*:[[:space:]]*\{/, "", body)
                ex = jnum(body, "exp")
                if ((ex>0 && ex<=now) || (!ex && !fresh) || jnum(body,"ts")>now+5 ||
                    body ~ /"(ambiguous|inferred)"[[:space:]]*:[[:space:]]*(true|1)/) continue
                nm = jfield(body, "name")
                if (nm != "") {
                    ua = match_udom(nm)
                    client=tolower(jfield(body,"client"))
                    if (ua != "" && client ~ /^[0-9a-f:]+$/ && length(client)==17) print tolower(ip), ua, client, 2
                }
            }
        }
    }' >> "$EFF_IP_APP_FLAT.raw" || exit 14
fi

# 显式 IP 纠正 > 当前客户端域名纠正 > 当前客户端 DPI。冲突项不当作正常命中。
awk '
function valid_ip(ip,  n,i,a,k) {
    if(ip ~ /:/) {
        if(ip !~ /^[0-9a-f:]+$/ || ip ~ /^(fe80:|ff|::1$|::$)/ || ip ~ /:::/)return 0
        if(ip ~ /^:[^:]/ || ip ~ /[^:]:$/)return 0
        n=split(ip,a,":");k=0
        for(i=1;i<=n;i++)if(a[i]!=""){if(length(a[i])>4)return 0;k++}
        if(index(ip,"::"))return k<8 && !index(substr(ip,index(ip,"::")+2),"::")
        return k==8
    }
    if(split(ip,a,".")!=4 || a[1]+0==0 || a[1]+0==127 || a[1]+0>=224)return 0
    for(i=1;i<=4;i++)if(a[i]!~/^[0-9]+$/ || a[i]+0>255 || a[i]~/^0[0-9]/)return 0
    return 1
}
NF==4 && valid_ip($1) {
    if($3!="*"){
        if(split($3,m,":")!=6)next
        for(i=1;i<=6;i++)if(m[i]!~/^[0-9a-f][0-9a-f]$/)next
    }
    key=$1 SUBSEP $3
    if($4>rank[key]){rank[key]=$4;val[key]=$2;bad[key]=0}
    else if($4==rank[key] && $2!=val[key])bad[key]=1
}
END{
    for(key in val) {
        split(key,a,SUBSEP)
        if(!bad[key] && (a[2]=="*" || !((a[1] SUBSEP "*") in val)))print a[1],val[key],a[2]
    }
}' "$EFF_IP_APP_FLAT.raw" > "$EFF_IP_APP_FLAT" || exit 14
if [ ! -s "$EFF_IP_APP_FLAT" ]; then
    al_preflight_targets && al_before_write && cleanup_ipt_app_limits && al_reset_targets 1 || exit 14
    rm -f "$IPSTATS_FLAT"
    printf '%s\n' "$AL_ACTIVE" | awk 'NF>=2 {print $1,$2}' > "$AL_INPUT/applied_slots" &&
        tc_app_state_safe "$AL_SLOT_FILE" && mv -f "$AL_INPUT/applied_slots" "$AL_SLOT_FILE" || exit 14
    n_cfg=$(grep -c . "$LIMITS_FLAT" 2>/dev/null)
    case "$n_cfg" in *[!0-9]*|'') n_cfg=0 ;; esac
    since=$(sed -n '1p' "$AL_INPUT/inactive" 2>/dev/null)
    case "$since" in *[!0-9]*|'') since=$(date +%s 2>/dev/null || echo 0) ;; esac
    streak=$(sed -n '2p' "$AL_INPUT/inactive" 2>/dev/null)
    case "$streak" in *[!0-9]*|'') streak=0 ;; esac
    streak=$((streak + 1))
    tc_save_marker "$INACTIVE_MARKER" "$since
$streak" || exit 14
    rm -f "$FULL_SIG_FILE" || exit 14
    log "HNC_APP_LIMIT_INACTIVE: ip_app_map.flat empty/missing (configured=$n_cfg, streak=$streak)"
    tc_snapshot_if_changed && al_finish_targets || exit 14
    exit 0
fi
rm -f "$INACTIVE_MARKER" 2>/dev/null

resolve_mac_ip() {
    printf '%s\n' "$DEV_MAC_IP_MAP" | awk -v m="$1" '$1 == m { print $2; exit }'
}

resolve_mac_ip6s() {
    printf '%s\n' "$V6_NEIGH_SORTED" | awk -v m="$1" '$2 == m { print $1; if (++n >= 8) exit }'
}

client_online_any() {
    [ -n "$2" ] || { [ "$IPV6_OK" = 1 ] && [ -n "$3" ]; }
}

classid_for_index() {
    local minor=$((APP_CLASS_MINOR_BASE + 1 + $1))
    [ "$minor" -gt "$APP_CLASS_MINOR_MAX" ] && { echo ""; return; }
    printf '1:%x\n' "$minor"
}

if [ -f "$HNC_DIR/bin/tc_rate_calc.sh" ]; then
    . "$HNC_DIR/bin/tc_rate_calc.sh"
else
    . "$(dirname "$0")/tc_rate_calc.sh"
fi
IPNAME_APP_FLAT="$AL_INPUT/ipname_app.flat"
DEV_META_MAP="$AL_INPUT/al_devmeta"
V4_HDR="$AL_INPUT/al_v4_hdr"
V4_RULES="$AL_INPUT/al_v4_rules"
V4_BATCH="$AL_INPUT/al_v4_batch"
V6_HDR="$AL_INPUT/al_v6_hdr"
V6_RULES="$AL_INPUT/al_v6_rules"
V6_BATCH="$AL_INPUT/al_v6_batch"
QUIC_V4_RULES="$AL_INPUT/al_qv4"
QUIC_V6_RULES="$AL_INPUT/al_qv6"
QUIC_V4_BATCH="$AL_INPUT/al_qv4_batch"
QUIC_V6_BATCH="$AL_INPUT/al_qv6_batch"
TREE_TMP="$AL_INPUT/al_tree"
DEVS_TMP="$AL_INPUT/al_devs"

INCLUDE_SHARED=0
tr -d '\n' < "$RULES" 2>/dev/null | \
    grep -Eq '"app_limit_include_shared_ips"[[:space:]]*:[[:space:]]*(true|"true"|1|"1"|"on")' && INCLUDE_SHARED=1

SHARED_INFRA_TXT=""
for _sif in \
    "$HNC_DIR/etc/dpi_rules.d/shared_infra.txt" \
    "$HNC_DIR/data/dpi_rules.d/shared_infra.txt" \
    "${MODDIR:-}/data/dpi_rules.d/shared_infra.txt" \
    "$(dirname "$0")/../data/dpi_rules.d/shared_infra.txt"; do
    case "$_sif" in /data/dpi_rules.d/*) continue ;; esac
    if [ -s "$_sif" ]; then
        SHARED_INFRA_TXT="$_sif"
        break
    fi
done
unset _sif

{
    echo "#sentinel -"
    if [ -s "$IPNAME_JSON" ]; then
        _now_ts2=$(date +%s 2>/dev/null || echo 0)
        awk -v sif="$SHARED_INFRA_TXT" -v urf="$USER_RULES_JSON" -v now="$_now_ts2" -v fresh="$NAMES_FRESH" '
        function add_rule(ln) {
            sub(/#.*/, "", ln)
            gsub(/^[ \t\r\n.]+|[ \t\r\n.]+$/, "", ln)
            ln = tolower(ln)
            if (ln == "" || ln ~ /[ \t\/]/) return
            if (index(ln, "*") > 0) {
                g_n++
                globs[g_n] = ln
            } else {
                suf[ln] = 1
            }
        }
        function jfield(b, k,   pat, st) {
            pat = "\"" k "\"[[:space:]]*:[[:space:]]*\"[^\"]*\""
            if (!match(b, pat)) return ""
            st = substr(b, RSTART, RLENGTH)
            sub("^.*" k "\"[[:space:]]*:[[:space:]]*\"", "", st)
            sub("\"$", "", st)
            return st
        }
        function jnum(b, k,   pat, st) {
            pat = "\"" k "\"[[:space:]]*:[[:space:]]*[0-9]+"
            if (!match(b, pat)) return 0
            st = substr(b, RSTART, RLENGTH)
            sub("^.*:[[:space:]]*", "", st)
            return st + 0
        }
        function match_udom(h,   cur, dot) {
            gsub(/^[ \t\r\n.]+|[ \t\r\n.]+$/, "", h)
            cur = tolower(h)
            while (cur != "") {
                if (cur in udom) return udom[cur]
                dot = index(cur, ".")
                if (dot <= 0) break
                cur = substr(cur, dot + 1)
            }
            return ""
        }
        function reg_domain(h,   n, a, t2) {
            n = split(h, a, ".")
            if (n <= 2) return h
            t2 = a[n-1] "." a[n]
            if (n >= 3 && (t2 == "com.cn" || t2 == "net.cn" || t2 == "org.cn" || t2 == "gov.cn" || t2 == "ac.cn" || t2 == "co.uk" || t2 == "co.jp" || t2 == "com.hk" || t2 == "com.tw")) {
                return a[n-2] "." a[n-1] "." a[n]
            }
            return t2
        }
        function glob_labels(pat, s,   pn, sn, pa, sa, i, r) {
            pn = split(pat, pa, ".")
            sn = split(s, sa, ".")
            if (pn != sn) return 0
            for (i = 1; i <= pn; i++) {
                if (index(pa[i], "*") == 0) {
                    if (pa[i] != sa[i]) return 0
                } else {
                    r = pa[i]
                    gsub(/[^a-z0-9*-]/, "\\\\&", r)
                    gsub(/\*/, "[^.]*", r)
                    if (sa[i] !~ ("^" r "$")) return 0
                }
            }
            return 1
        }
        function is_shared_host(h,   cur, dot, rd, i) {
            gsub(/^[ \t\r\n.]+|[ \t\r\n.]+$/, "", h)
            h = tolower(h)
            if (h == "") return 0
            cur = h
            while (cur != "") {
                if (cur in suf) return 1
                dot = index(cur, ".")
                if (dot <= 0) break
                cur = substr(cur, dot + 1)
            }
            if (g_n > 0) {
                rd = reg_domain(h)
                for (i = 1; i <= g_n; i++) {
                    if (glob_labels(globs[i], rd)) return 1
                }
            }
            return 0
        }
        function foreign_payment_owner(h) {
            gsub(/^[ \t\r\n.]+|[ \t\r\n.]+$/, "", h)
            h = tolower(h)
            if (h == "alipay.com" || h ~ /\.alipay\.com$/ || h == "alipayobjects.com" || h ~ /\.alipayobjects\.com$/ || h == "alipaydns.com" || h ~ /\.alipaydns\.com$/) return "alipay"
            if (h == "unionpay.com" || h ~ /\.unionpay\.com$/ || h == "95516.com" || h ~ /\.95516\.com$/) return "unionpay"
            if (h == "paypal.com" || h ~ /\.paypal\.com$/ || h == "paypalobjects.com" || h ~ /\.paypalobjects\.com$/) return "paypal"
            return ""
        }
        BEGIN {
            g_n = 0
            # 内置多租户共享托管后缀(含代码托管 gitlab.io/bitbucket.io/gitee.io)与跨应用共享基础设施兜底
            builtin = "github.io githubusercontent.com githubassets.com gitlab.io bitbucket.io gitee.io pages.dev workers.dev vercel.app netlify.app herokuapp.com appspot.com azurewebsites.net firebaseapp.com web.app cloudfunctions.net run.app snssdk.com pstatp.com alicdn.com aliyuncs.com wechatpay.cn mdap.alipay.com mobilegw.alipay.com akamaized.net cloudfront.net fastly.net cloudflare-dns.com alibabadns.com dnspod.cn myqcloud.com tencentcos.cn bytecdn.com byteimg.com"
            bn = split(builtin, ba, " ")
            for (bi = 1; bi <= bn; bi++) add_rule(ba[bi])
            if (sif != "") {
                while ((getline sl < sif) > 0) add_rule(sl)
                close(sif)
            }
            if (urf != "") {
                ur = ""
                while ((getline uln < urf) > 0) ur = ur uln " "
                close(urf)
                urest = ur
                while (match(urest, /\{[^{}]*"kind"[[:space:]]*:[^{}]*\}/)) {
                    ublk = substr(urest, RSTART, RLENGTH)
                    urest = substr(urest, RSTART + RLENGTH)
                    uexp = jnum(ublk, "expires")
                    if (uexp > 0 && now > 0 && uexp <= now + 0) continue
                    if (jnum(ublk, "port") > 0) continue
                    uaid = jfield(ublk, "app_id")
                    uknd = jfield(ublk, "kind")
                    uval = jfield(ublk, "value")
                    if (uaid == "" || uval == "") continue
                    if (uknd == "domain") {
                        gsub(/^[ \t\r\n.]+|[ \t\r\n.]+$/, "", uval)
                        uval = tolower(uval)
                        if (uval != "") udom[uval] = uaid
                    } else if (uknd == "ip") {
                        uip[uval] = uaid
                    }
                }
            }
            s = ""
        }
        { s = s $0 " " }
        END {
            rest = s
            while (match(rest, /"[0-9A-Fa-f.:]+"[[:space:]]*:[[:space:]]*\{[^{}]*\}/)) {
                blk = substr(rest, RSTART, RLENGTH)
                rest = substr(rest, RSTART + RLENGTH)
                ip = blk
                sub(/^"/, "", ip)
                sub(/".*/, "", ip)
                if (ip == "" || ip == "entries" || (ip !~ /\./ && ip !~ /:/)) continue
                body = blk
                sub(/^"[0-9A-Fa-f.:]+"[[:space:]]*:[[:space:]]*\{/, "", body)
                sub(/\}[[:space:]]*$/, "", body)
                app = jfield(body, "app")
                ex = jnum(body, "exp")
                if ((ex>0 && ex<=now) || (!ex && !fresh) || jnum(body,"ts")>now+5 ||
                    body ~ /"(ambiguous|inferred)"[[:space:]]*:[[:space:]]*(true|1)/) continue
                nm = jfield(body, "name")
                if (ip in uip) {
                    app = uip[ip]
                } else if (nm != "") {
                    ua = match_udom(nm)
                    if (ua != "") app = ua
                }
                pay = (nm != "") ? foreign_payment_owner(nm) : ""
                if (nm != "" && is_shared_host(nm)) {
                    print ip, "__shared_infra__"
                } else if (pay != "" && app != pay) {
                    print ip, pay
                } else if (app != "") {
                    print ip, app
                }
            }
        }' "$IPNAME_JSON"
    fi
} > "$IPNAME_APP_FLAT" 2>/dev/null || exit 14

if [ "$HAD_DIRTY" = 0 ] && [ -s "$LIMITS_FLAT" ] && { [ -s "$IP_APP_FLAT" ] || [ -s "$USER_RULES_JSON" ]; } && [ -f "$AL_INPUT/full.sig" ] && [ -s "$AL_INPUT/applied.sig" ] && [ -s "$AL_INPUT/old_slots" ]; then
    app_rules_digest || exit 14
    CUR_FULL_SIG=$(compute_full_sig)
    OLD_FULL_SIG=$(cat "$AL_INPUT/full.sig") || exit 14
    OLD_APP_SIG=$(cat "$AL_INPUT/applied.sig") || exit 14
    if [ -n "$APP_FW_SIG" ] && [ -n "$CUR_FULL_SIG" ] && [ "$CUR_FULL_SIG" = "$OLD_FULL_SIG" ] \
       && $IPT -t mangle -C FORWARD -j "$CHAIN_UP" 2>/dev/null \
       && $IPT -t mangle -C POSTROUTING -j "$CHAIN_DOWN" 2>/dev/null \
       && $IPT -t filter -C FORWARD -j "$CHAIN_QUIC" 2>/dev/null \
       && { [ "$IPV6_OK" = 0 ] || { $IP6T -t mangle -C FORWARD -j "$CHAIN_UP" 2>/dev/null && $IP6T -t mangle -C POSTROUTING -j "$CHAIN_DOWN" 2>/dev/null && $IP6T -t filter -C FORWARD -j "$CHAIN_QUIC" 2>/dev/null; }; } \
       && [ -n "$OLD_APP_SIG" ] && al_all_classes_alive "$OLD_APP_SIG"; then
        al_before_write || exit 14
        heal_postrouting_before_save "$IPT" "$CHAIN_DOWN" || exit 14
        ensure_quic_fwd_hook "$IPT" || exit 14
        if [ "$IPV6_OK" = 1 ]; then
            heal_postrouting_before_save "$IP6T" "$CHAIN_DOWN" || exit 14
            ensure_quic_fwd_hook "$IP6T" || exit 14
        fi
        al_still_owned && al_inputs_current || exit 14
        exit 0
    fi
fi

# 避免重用槽位时旧的地址标记在新设备/应用子类上短暂生效。
# 校验失败可能由同名接口换代或锁失效引起，不得先摘除新一代的入口。
al_still_owned || exit 14
# 重建时也会覆盖整组链。与撤销共享引用检查，避免外部入口在重建后被重新分类。
al_preflight_targets && al_clean_read prepare && al_before_write || exit 14
al_retire_legacy "$IPT" "$AL_INPUT/clean.v4.mangle" || exit 14
if [ "$IPV6_OK" = 1 ]; then al_retire_legacy "$IP6T" "$AL_INPUT/clean.v6.mangle" || exit 14; fi
AL_MUTATING=1
rm -f "$AL_SLOT_FILE" || exit 14
detach_app_hooks && al_reset_targets 0 || exit 14

: > "$AL_INPUT/ipstats" && : > "$AL_INPUT/applied_slots" || exit 14
: > "$DEV_META_MAP" 2>/dev/null
: > "$V4_HDR"; : > "$V4_RULES"
: > "$V6_HDR"; : > "$V6_RULES"
: > "$QUIC_V4_RULES"; : > "$QUIC_V6_RULES"
: > "$TREE_TMP"; : > "$DEVS_TMP"

split_app_ips() {
    awk -v want="$1" -v mac="$2" -v inc="$INCLUDE_SHARED" -v v6="$IPV6_OK" '
        FILENAME == ARGV[1] { if ($1 !~ /^#/ && $2 != "" && $2 != want) sh[$1] = 1; next }
        $2 == want && ($3==mac || $3=="*") && (v6==1 || $1 !~ /:/) {
            if (seen[$1]++) next
            if (inc != 1 && ($1 in sh)) print "S " $1; else print "K " $1
        }' "$IPNAME_APP_FLAT" "$EFF_IP_APP_FLAT"
}

batch_top_inited=0
init_batch_top() {
    [ "$batch_top_inited" = 1 ] && return 0
    {
        echo ":$CHAIN_UP - [0:0]"
        echo ":$CHAIN_DOWN - [0:0]"
    } >> "$V4_HDR"
    [ "$AL_MULTI" = 1 ] || echo "-A $CHAIN_DOWN ! -o $IFACE -j RETURN" >> "$V4_RULES"
    if [ "$IPV6_OK" = 1 ]; then
        {
            echo ":$CHAIN_UP - [0:0]"
            echo ":$CHAIN_DOWN - [0:0]"
        } >> "$V6_HDR"
        [ "$AL_MULTI" = 1 ] || echo "-A $CHAIN_DOWN ! -o $IFACE -j RETURN" >> "$V6_RULES"
    fi
    batch_top_inited=1
}

# 确保客户端父设备 HTB 类 1:<dev_cid>、根 fw 过滤器、正交设备打标链 HNC_AL_C<slot> 就绪
# DEV_META_MAP 每行: mac slot mid dev_cid parent_ceil_kbit sum_app_bytes_sec v4 parent_bytes_sec per_slot_bytes_sec
next_client_idx=1
ALLOC_MIDS=""
SUB_CHAIN=""
CUR_DEV_MID=""
CUR_DEV_CID=""
CUR_DEV_CEIL_KBIT=1000000
CUR_DEV_SHARE=0

# 转为内部节点前仅允许拆本设备的空闲 HNC 叶子。未知 netem/其他模块句柄保留。
app_parent_leaf() {
    local cid=$1 action=$2 leaf kind h
    leaf=$(tc_leaf "$IFACE" "$cid") || return 1
    [ -n "$leaf" ] || return 0
    set -- $leaf
    kind=$2; h=$3
    [ "$h" != 0: ] || return 0
    case "$h" in "$((1000+cid)):"|"$((3000+cid)):") ;; *) return 1 ;; esac
    case "$kind" in
        fq|fq_codel|sfq|pfifo|bfifo|pfifo_fast) ;;
        netem)
            # 仅允许延迟 0 的空占位；不碰带丢包、延迟、整形等参数的真实 netem。
            if printf '%s\n' "$leaf" | grep -Eq ' (delay|loss|gap|duplicate|corrupt|reorder|rate|slot|ecn)( |$)'; then return 1; fi ;;
        *) return 1 ;;
    esac
    [ "$action" = detach ] || return 0
    al_still_owned && tc qdisc del dev "$IFACE" parent "1:$cid" handle "$h" 2>/dev/null || return 1
    leaf=$(tc_leaf "$IFACE" "$cid") || return 1
    case "$leaf" in ''|'qdisc '*" 0: parent 1:$cid"*) return 0 ;; *) return 1 ;; esac
}

ensure_parent_device_ready() {
    local mac=$1 v4=$2 v6s=$3 row info mid dn le dev_cid dmark ceil_kbit shown rc_line r_tok c_tok sub v6 b q
    SUB_CHAIN=""
    row=$(awk -v m="$mac" '$1==m{print; exit}' "$DEV_META_MAP" 2>/dev/null)
    if [ -n "$row" ]; then
        set -- $row
        SUB_CHAIN="HNC_AL_C$2"
        CUR_DEV_MID="$3"
        CUR_DEV_CID="$4"
        CUR_DEV_CEIL_KBIT="$5"
        CUR_DEV_SHARE="$9"
        return 0
    fi
    [ "$next_client_idx" -gt 99 ] && return 1

    local route="" filter_ip=$v4
    if [ "$AL_MULTI" = 1 ]; then
        route="-o $IFACE "
        v4=$(al_device_address "$DEV_MAC_IP_MAP" "$mac" 1) || return 1
        v6s=$(al_device_address "$V6_NEIGH_SORTED" "$mac" 2) || return 1
        filter_ip=${v4:--}
    fi
    info=$(rules_dev_info "$mac")
    mid=""; dn="0"; le="false"
    if [ -n "$info" ]; then
        set -- $info
        mid="${1:-}"; dn="${2:-0}"; le="${3:-false}"
        [ "${4:-0}" = 0 ] || { log_error "device $mac busy with SQM/netem"; return 1; }
    fi
    case "$mid" in ''|*[!0-9]*) mid="" ;; esac
    if [ -z "$mid" ] || [ "$mid" -lt 1 ] || [ "$mid" -gt 99 ]; then
        if [ "$IFACE" = "$AL_PRIMARY" ]; then
            mid=$(alloc_ephemeral_mid "$mac" "$ALLOC_MIDS") || return 1
            ALLOC_MIDS="$ALLOC_MIDS
$mid"
            AL_ALLOC_MAP="$AL_ALLOC_MAP$mac $mid
"
        else
            mid=$(printf '%s' "$AL_ALLOC_MAP" | awk -v m="$mac" '$1==m{print $2;exit}')
            [ -n "$mid" ] || return 1
        fi
    fi
    dev_cid=$(class_for_mid "$mid")
    dmark=$(hnc_dev_mark_hex "$mid") || return 1

    # 使用当前设备实际上限。未配设备限速时使用默认值，总控仅约束借用额度。
    al_still_owned || return 1
    shown=$(tc_class_line "$IFACE" "$dev_cid") || return 1
    if [ -n "$shown" ]; then
        tc_device_class_owned "$IFACE" "$dev_cid" && tc_app_tree_owned "$IFACE" "$dev_cid" || return 1
        app_parent_leaf "$dev_cid" check || return 1
    else
        tc_htb_owned "$IFACE" || return 1
    fi
    rc_line=$(printf '%s\n' "$shown" | awk -v c0="1:$dev_cid" '
        $1=="class" && $2=="htb" && $3==c0 {
            r=""; c=""
            for(i=4;i<=NF;i++){ if($i=="rate") r=$(i+1); if($i=="ceil") c=$(i+1) }
            if(r!=""){ if(c=="") c=r; print r, c; exit }
        }')

    if [ -n "$rc_line" ]; then
        c_tok=${rc_line#* }
        ceil_kbit=$(to_kbit "$c_tok")
    else
        [ -z "$shown" ] || return 1
        if [ "$le" = "true" ] && awk -v v="$dn" 'BEGIN{exit !(v+0 > 0)}'; then
            ceil_kbit=$(awk -v v="$dn" 'BEGIN{k=int(v*1000+0.5); if(k<1)k=1; print k}')
        else
            ceil_kbit=1000000
        fi
        local ceil_mbps burst
        ceil_mbps=$(awk -v k="$ceil_kbit" 'BEGIN{printf "%.2f", k/1000.0}')
        b=$(hnc_burst_k "$ceil_mbps" compat)
        q=$(hnc_quantum "$ceil_mbps")
        r_tok="${ceil_kbit}kbit"; burst=$b
        if [ "$shared" = 1 ]; then
            awk "$TC_RATE_AWK$TC_APP_BUDGET_AWK"'BEGIN{exit !ab_valid_rate(64)}' || return 1
            r_tok=512bit; burst=1600b
        fi
        if [ -n "$q" ]; then
            tc class add dev "$IFACE" parent 1:1 classid "1:$dev_cid" htb rate "$r_tok" ceil "${ceil_kbit}kbit" burst "$burst" cburst "$b" quantum "$q" 2>/dev/null \
                || tc class add dev "$IFACE" parent 1:1 classid "1:$dev_cid" htb rate "$r_tok" ceil "${ceil_kbit}kbit" burst "$burst" cburst "$b" 2>/dev/null || return 1
        else
            tc class add dev "$IFACE" parent 1:1 classid "1:$dev_cid" htb rate "$r_tok" ceil "${ceil_kbit}kbit" burst "$burst" cburst "$b" 2>/dev/null || return 1
        fi
        tc_save_marker "$RUN/tc_class_owned_$IFACE.$IFACE_IDX.$dev_cid" "$dev_cid" || return 1
    fi
    # 设备级 fw/u32 的签名、优先级冲突和回读仅由 tc_manager 处理。
    al_still_owned && sh "$TCM" ensure_class "$IFACE" "$mid" "$filter_ip" >/dev/null 2>&1 || return 1
    al_still_owned && tc_device_class_owned "$IFACE" "$dev_cid" || return 1
    shown=$(tc_class_line "$IFACE" "$dev_cid") || return 1
    local budget parent_rate
    budget=$(printf '%s\n' "$shown" | awk -v m="$mac" -v c="1:$dev_cid" -v k="$ceil_kbit" -v shared="$shared" "$TC_RATE_AWK$TC_APP_BUDGET_AWK"'
        FILENAME==ARGV[1]{if($1==m)n++;next}
        $1=="class" && $2=="htb" && $3==c && $4=="parent" && $5=="1:1"{ab_read(); nr++}
        END{
            r=ab_b(ar); per=ab_share(r,ab_b(ac),shared,n)
            if(nr!=1 || n<1 || ab_b(ac)!=k*125 || (shared && r!=64) || per<16 || !ab_valid_rate(per))exit 1
            printf "%.0f %.0f\n",r,per
        }' "$AL_INPUT/slots" -) || return 1
    parent_rate=${budget% *}
    CUR_DEV_SHARE=${budget#* }
    app_parent_leaf "$dev_cid" detach || return 1

    init_batch_top
    local cslot=$next_client_idx
    next_client_idx=$((next_client_idx + 1))
    sub="HNC_AL_C$cslot"

    # 使用 [23:16] 0x00ff0000 正交设备段锚定连接与方向(与 HNC_SAVE/HNC_RESTORE 0xffff0000 天然统一, 绝不侵占 [31:26] 应用槽位段!)
    [ "$IFACE" != "$AL_PRIMARY" ] || echo ":$sub - [0:0]" >> "$V4_HDR"
    {
        echo "-A $CHAIN_UP -i $IFACE -m mac --mac-source $mac -m mark --mark 0x0/$DEV_MASK -j MARK --set-xmark ${dmark}/${DEV_MASK}"
        echo "-A $CHAIN_DOWN ${route}-m mark --mark ${dmark}/${DEV_MASK} -g $sub"
        [ -n "$v4" ] && echo "-A $CHAIN_DOWN ${route}-d $v4 -g $sub"
        [ "$IFACE" != "$AL_PRIMARY" ] || echo "-A $sub -m mark --mark 0x0/$DEV_MASK -j MARK --set-xmark ${dmark}/${DEV_MASK}"
    } >> "$V4_RULES"

    if [ "$IPV6_OK" = 1 ]; then
        [ "$IFACE" != "$AL_PRIMARY" ] || echo ":$sub - [0:0]" >> "$V6_HDR"
        {
            echo "-A $CHAIN_UP -i $IFACE -m mac --mac-source $mac -m mark --mark 0x0/$DEV_MASK -j MARK --set-xmark ${dmark}/${DEV_MASK}"
            echo "-A $CHAIN_DOWN ${route}-m mark --mark ${dmark}/${DEV_MASK} -g $sub"
            for v6 in $v6s; do
                echo "-A $CHAIN_DOWN ${route}-d $v6 -g $sub"
            done
            [ "$IFACE" != "$AL_PRIMARY" ] || echo "-A $sub -m mark --mark 0x0/$DEV_MASK -j MARK --set-xmark ${dmark}/${DEV_MASK}"
        } >> "$V6_RULES"
    fi

    echo "$mac $cslot $mid $dev_cid $ceil_kbit 0 ${v4:--} $parent_rate $CUR_DEV_SHARE" >> "$DEV_META_MAP" || return 1
    echo "$IFACE $dev_cid" >> "$DEVS_TMP" || return 1
    echo "DEV $IFACE $dev_cid $mid ${v4:--}" >> "$TREE_TMP" || return 1

    SUB_CHAIN="$sub"
    CUR_DEV_MID="$mid"
    CUR_DEV_CID="$dev_cid"
    CUR_DEV_CEIL_KBIT="$ceil_kbit"
    return 0
}

add_dev_app_sum() {
    local mac=$1 add_bytes=$2
    awk -v m="$mac" -v a="$add_bytes" '
        $1 == m { $6 = sprintf("%.0f",$6+a) }
        { print }
    ' "$DEV_META_MAP" > "${DEV_META_MAP}.new" && mv -f "${DEV_META_MAP}.new" "$DEV_META_MAP"
}

add_inner_app_fw() {
    local dev_cid=$1 app_mark=$2 app_cls=$3
    if tc filter add dev "$IFACE" parent "1:$dev_cid" protocol all prio "$INNER_PRIO_APP" \
            handle "${app_mark}/${APPLIM_MASK}" fw flowid "$app_cls" 2>/dev/null; then
        return 0
    fi
    tc filter add dev "$IFACE" parent "1:$dev_cid" protocol ip prio "$INNER_PRIO_APP" \
        handle "${app_mark}/${APPLIM_MASK}" fw flowid "$app_cls" 2>/dev/null || return 1
    if [ "$IPV6_OK" = 1 ]; then
        tc filter add dev "$IFACE" parent "1:$dev_cid" protocol ipv6 prio "$INNER_PRIO_APP_V6" \
            handle "${app_mark}/${APPLIM_MASK}" fw flowid "$app_cls" 2>/dev/null || return 1
    fi
    return 0
}

app_child_leaf() {
    local child=$1 leaves line
    al_still_owned || return 1
    leaves=$(tc qdisc show dev "$IFACE" 2>/dev/null) || return 1
    if printf '%s\n' "$leaves" | awk -v h="$child:" '$3==h {found=1}END{exit !found}'; then return 1; fi
    tc qdisc replace dev "$IFACE" parent "1:$child" handle "$child:" fq_codel 2>/dev/null ||
        tc qdisc replace dev "$IFACE" parent "1:$child" handle "$child:" pfifo 2>/dev/null || return 1
    line=$(tc_leaf "$IFACE" "$child") || return 1
    case "$line " in "qdisc fq_codel $child: parent 1:$child "*|"qdisc pfifo $child: parent 1:$child "*) return 0 ;; *) return 1 ;; esac
}

# 仅允许本次 class add 已成功的子类回滚。分类器尚未建成时须证明父子关系及无未知过滤器。
rollback_app_tc() {
    local cid=$1 child=$2 snap line
    al_still_owned || return 1
    snap=$(tc_app_tree_snapshot "$IFACE" "$cid" "$child") || return 1
    printf '%s\n' "$snap" | grep -Fxq "C $child" || return 1
    if printf '%s\n' "$snap" | grep -q "^F $child "; then
        tc_remove_inner_child "$IFACE" "$cid" "$child" || return 1
    else
        al_still_owned && tc class del dev "$IFACE" parent "1:$cid" classid "1:$child" 2>/dev/null || return 1
    fi
    line=$(tc_class_line "$IFACE" "$child") || return 1
    [ -z "$line" ]
}

add_default_filter() {
    local cid=$1 child=$2 proto=$3 prio=$4
    tc filter add dev "$IFACE" parent "1:$cid" protocol "$proto" prio "$prio" u32 match u32 0 0 flowid "1:$child" 2>/dev/null ||
        tc filter add dev "$IFACE" parent "1:$cid" protocol "$proto" prio "$prio" matchall flowid "1:$child" 2>/dev/null
}
add_default_filters() {
    add_default_filter "$1" "$2" all "$INNER_PRIO_DEF" && return 0
    add_default_filter "$1" "$2" ip "$INNER_PRIO_DEF" || return 1
    [ "$IPV6_OK" != 1 ] || add_default_filter "$1" "$2" ipv6 "$INNER_PRIO_DEF_V6"
}

# 多口使用同一份已校验配置和客户端集合。槽位、应用优先级相同，
# 只有父级实测速率、设备地址与是否需要 9eXX 兜底按接口单独判断。
al_apply_target() {
    local IFACE=$1 IFACE_IDX=$2 APP_SIG="" eligible=0 slot shared=1 rc=0
    al_still_owned || return 1
    tc_budget_shared "$IFACE" || rc=$?
    case "$rc" in 0) ;; 1) shared=0 ;; *) return 1 ;; esac
    echo "$IFACE $IFACE_IDX" >> "$AL_INPUT/applied_slots" || return 1
    : > "$AL_INPUT/slots" || return 1
    : > "$DEV_META_MAP" || return 1
    next_client_idx=1
    i=0
    app_slot=0
    applied=0
    skipped=0
    had_err=0
    while IFS=' ' read -r MAC APP RATE _; do
        [ -z "$MAC" ] && continue
        case "$MAC" in '#'*) continue ;; esac
        MAC=$(printf '%s' "$MAC" | tr 'A-Z' 'a-z')
        case "$MAC" in
            [0-9a-f][0-9a-f]:[0-9a-f][0-9a-f]:[0-9a-f][0-9a-f]:[0-9a-f][0-9a-f]:[0-9a-f][0-9a-f]:[0-9a-f][0-9a-f]) ;;
            *) had_err=1; skipped=$((skipped + 1)); continue ;;
        esac
        # 兼容 Go 格式化小速率时产生的科学记数法。只接收规范数字。
        awk -v d="$RATE" 'BEGIN{exit !(d~/^[0-9]+([.][0-9]+)?([eE][+-]?[0-9]+)?$/ && d+0>0 && d+0<=10000)}' ||
            { had_err=1; continue; }
        CLIENT_IP=$(resolve_mac_ip "$MAC")
        CLIENT_IP6S=$(resolve_mac_ip6s "$MAC")
        if ! client_online_any "$MAC" "$CLIENT_IP" "$CLIENT_IP6S"; then
            log "skip $MAC/$APP: client not online (v4/v6)"
            skipped=$((skipped + 1))
            i=$((i + 1))
            continue
        fi

        SPLIT=$(split_app_ips "$APP" "$MAC") || exit 14
        set -- $(printf '%s\n' "$SPLIT" | awk '
            $1 == "K" { k++ }
            $1 == "S" { s++ }
            END { printf "%d %d\n", k + s, s + 0 }')
        n_total=${1:-0}
        n_shared=${2:-0}
        APP_IPS=$(printf '%s\n' "$SPLIT" | awk '$1 == "K" { print $2 }' | sort -u)
        if [ -z "$APP_IPS" ]; then
            [ "$IFACE" != "$AL_PRIMARY" ] || echo "$MAC $APP $n_total $n_shared 0" >> "$AL_INPUT/ipstats"
            if [ "$n_total" -gt 0 ]; then
                log "skip $MAC/$APP: all $n_total IP(s) are shared with other apps"
            else
                log "skip $MAC/$APP: no v4/v6 IPs observed for app yet"
            fi
            skipped=$((skipped + 1))
            i=$((i + 1))
            continue
        fi

        # 先压紧有地址且确实可执行的条目。各设备的保底只分给这些活动槽。
        eligible=$((eligible+1))
        [ "$eligible" -le 63 ] || { log_error "app_limits slot exhausted (>63)"; return 1; }
        echo "$MAC $APP $RATE $n_total $n_shared $eligible" >> "$AL_INPUT/slots" &&
            printf '%s\n' "$APP_IPS" > "$AL_INPUT/slot.$eligible" || return 1
    done < "$LIMITS_FLAT"
    [ "$had_err" = 0 ] || return 1
    while read -r MAC APP RATE n_total n_shared slot; do
        CLIENT_IP=$(resolve_mac_ip "$MAC")
        CLIENT_IP6S=$(resolve_mac_ip6s "$MAC")
        APP_IPS=$(cat "$AL_INPUT/slot.$slot") || return 1
        next_slot_cand=$((app_slot + 1))
        CID=$(classid_for_index "$app_slot")
        if [ -z "$CID" ]; then
            log "skip $MAC/$APP: classid space exhausted"
            skipped=$((skipped + 1))
            i=$((i + 1))
            continue
        fi
        if ! ensure_parent_device_ready "$MAC" "$CLIENT_IP" "$CLIENT_IP6S" || [ -z "$SUB_CHAIN" ]; then
            log "skip $MAC/$APP: parent device class setup failed"
            had_err=1
            skipped=$((skipped + 1))
            i=$((i + 1))
            continue
        fi

        app_slot=$next_slot_cand
        MARK=$(hnc_applim_mark_hex "$app_slot")

        RATE_KBIT=$(awk -v v="$RATE" 'BEGIN{k=int(v*1000+0.5); if(k<1)k=1; print k}')
        # 铁律: 应用类 ceil 绝不允许超过父设备总 ceil!
        EFF_CEIL_KBIT=$RATE_KBIT
        if [ "$EFF_CEIL_KBIT" -gt "$CUR_DEV_CEIL_KBIT" ]; then
            EFF_CEIL_KBIT=$CUR_DEV_CEIL_KBIT
        fi
        rate_info=$(awk -v c="$EFF_CEIL_KBIT" -v per="$CUR_DEV_SHARE" "$TC_RATE_AWK$TC_APP_BUDGET_AWK"'BEGIN{
            r=ab_min(c*125,per)
            if(!ab_valid_rate(r))exit 1
            printf "%.0f %s",r,ab_token(r)
        }') || return 1
        EFF_RATE_BYTES=${rate_info% *}
        EFF_RATE=${rate_info#* }
        sizes=$(tc_app_term_size "$EFF_RATE" "${EFF_CEIL_KBIT}kbit") || return 1
        set -- $sizes
        APP_BURST=$1; APP_CBURST=$2; APP_QUANTUM=$3
        APP_LEAF_HEX=${CID#1:}

        al_still_owned || exit 14
        _cls_ok=0
        if [ -n "$APP_QUANTUM" ] && tc class add dev "$IFACE" parent "1:$CUR_DEV_CID" classid "$CID" htb \
            rate "$EFF_RATE" ceil "${EFF_CEIL_KBIT}kbit" prio 0 \
            burst "$APP_BURST" cburst "$APP_CBURST" quantum "$APP_QUANTUM" 2>/dev/null; then
            _cls_ok=1
        elif tc class add dev "$IFACE" parent "1:$CUR_DEV_CID" classid "$CID" htb \
            rate "$EFF_RATE" ceil "${EFF_CEIL_KBIT}kbit" prio 0 \
            burst "$APP_BURST" cburst "$APP_CBURST" 2>/dev/null; then
            _cls_ok=1
        fi
        if [ "$_cls_ok" != 1 ] || ! app_child_leaf "$APP_LEAF_HEX" ||
            ! add_inner_app_fw "$CUR_DEV_CID" "$MARK" "$CID" || ! tc_app_child_owned "$IFACE" "$CUR_DEV_CID" "$APP_LEAF_HEX"; then
            log_error "tc class/filter setup failed for $MAC/$APP (parent=1:$CUR_DEV_CID cid=$CID mark=$MARK)"
            if [ "$_cls_ok" = 1 ]; then rollback_app_tc "$CUR_DEV_CID" "$APP_LEAF_HEX" || exit 14; fi
            had_err=1
            skipped=$((skipped + 1))
            i=$((i + 1))
            continue
        fi

        add_dev_app_sum "$MAC" "$EFF_RATE_BYTES" || exit 14
        echo "APP $IFACE 1:$CUR_DEV_CID $CID" >> "$TREE_TMP" || exit 14

        n_v4=0
        n_v6=0
        for IP in $APP_IPS; do
            case "$IP" in
                *[!0-9a-fA-F:.]*|'') continue ;;
                *:*)
                    if [ "$IPV6_OK" = 1 ]; then
                        [ "$IFACE" != "$AL_PRIMARY" ] || echo "-A $SUB_CHAIN -s $IP -j MARK --set-xmark ${MARK}/${APPLIM_MASK}" >> "$V6_RULES"
                        echo "-A $CHAIN_QUIC -i $IFACE -m mac --mac-source $MAC -d $IP -p udp --dport 443 -j REJECT --reject-with icmp6-port-unreachable" >> "$QUIC_V6_RULES"
                        n_v6=$((n_v6 + 1))
                    fi
                    ;;
                *)
                    [ "$IFACE" != "$AL_PRIMARY" ] || echo "-A $SUB_CHAIN -s $IP -j MARK --set-xmark ${MARK}/${APPLIM_MASK}" >> "$V4_RULES"
                    echo "-A $CHAIN_QUIC -i $IFACE -m mac --mac-source $MAC -d $IP -p udp --dport 443 -j REJECT --reject-with icmp-port-unreachable" >> "$QUIC_V4_RULES"
                    n_v4=$((n_v4 + 1))
                    ;;
            esac
        done

        n_ips=$((n_v4 + n_v6))
        [ "$n_ips" -gt 0 ] || exit 14
        if [ "$IFACE" = "$AL_PRIMARY" ]; then
            echo "$MAC $APP $n_total $n_shared $n_ips" >> "$AL_INPUT/ipstats" || exit 14
            # 只候选已通过 MAC、客户端、子类和过滤器核验且实际有目标的槽。
            if [ -z "$AL_CANDIDATE_MAC" ]; then AL_CANDIDATE_MAC=$MAC; fi
        fi
        echo "$IFACE $IFACE_IDX $CUR_DEV_CID $MAC $APP $app_slot $RATE_KBIT" >> "$AL_INPUT/applied_slots" || return 1
        APP_SIG="$APP_SIG$CUR_DEV_CID/$APP_LEAF_HEX=${EFF_RATE%kbit}:$EFF_CEIL_KBIT,"
        log "prepared $MAC (v4=${CLIENT_IP:-none}, parent=1:$CUR_DEV_CID) / $APP / $EFF_RATE(ceil=${EFF_CEIL_KBIT}kbit) / ips=${n_ips}(v4=$n_v4,v6=$n_v6,shared_skip=$n_shared) / mark=${MARK}/${APPLIM_MASK} class=$CID"
        applied=$((applied + 1))
        i=$((i + 1))
    done < "$AL_INPUT/slots"

    # 为每台开启了单应用限速但【未开启 app_qos】的设备建立默认兜底子类 1:9eXX + prio 9 u32 兜底过滤器!
    if [ "$applied" -gt 0 ] && [ -s "$DEV_META_MAP" ]; then
        while read -r d_mac d_slot d_mid d_cid d_ceil d_sum d_ip d_rate d_share; do
            [ -n "$d_cid" ] || continue
            _qrc=0
            has_app_qos_on_dev "$IFACE" "$d_cid" || _qrc=$?
            [ "$_qrc" != 2 ] || exit 14
            if [ "$_qrc" = 0 ]; then
                log "device $d_mac (1:$d_cid) has active app_qos; non-limited apps fall through to prio 2/9 1:a0XX tiers"
                al_refresh_tiers "$d_cid" || exit 14
                # 三档 QoS 不建 9eXX，所以需单独记住计算应用上限时的父级 ceil。
                APP_SIG="$APP_SIG$d_cid/parent=$d_ceil:$d_ceil,"
                continue
            fi
            def_hex=$(def_minor_for_mid "$d_mid")
            remainder=$(awk -v r="$d_rate" -v c="$d_ceil" -v shared="$shared" -v used="$d_sum" "$TC_RATE_AWK$TC_APP_BUDGET_AWK"'BEGIN{
                rest=ab_rest(r,c*125,shared,used)
                if(rest<16 || !ab_valid_rate(rest))exit 1
                print ab_token(rest)
            }') || exit 14
            sizes=$(tc_app_term_size "$remainder" "${d_ceil}kbit") || exit 14
            set -- $sizes
            al_still_owned && tc class add dev "$IFACE" parent "1:$d_cid" classid "1:$def_hex" htb \
                rate "$remainder" ceil "${d_ceil}kbit" prio 2 burst "$1" cburst "$2" quantum "$3" 2>/dev/null || exit 14
            if ! app_child_leaf "$def_hex" || ! add_default_filters "$d_cid" "$def_hex" ||
                ! tc_app_child_owned "$IFACE" "$d_cid" "$def_hex"; then
                rollback_app_tc "$d_cid" "$def_hex" || log_error "cannot roll back default class 1:$def_hex"
                exit 14
            fi
            APP_SIG="$APP_SIG$d_cid/$def_hex=${remainder%kbit}:$d_ceil,"
            echo "DEF $IFACE 1:$d_cid 1:$def_hex" >> "$TREE_TMP" || exit 14
        done < "$DEV_META_MAP"
    fi
    [ "$had_err" = 0 ] && al_still_owned || return 1
    if [ "$applied" -gt 0 ]; then
        if [ "$AL_MULTI" = 1 ]; then
            AL_SIGNATURES="$AL_SIGNATURES$IFACE $IFACE_IDX $APP_SIG
"
        else
            AL_SIGNATURES=$APP_SIG
        fi
    fi
}

AL_SIGNATURES=""
AL_ALLOC_MAP=""
while read -r al_iface al_idx al_mode; do
    al_apply_target "$al_iface" "$al_idx" || exit 14
done <<AL_APPLY
$AL_ACTIVE
AL_APPLY
APP_SIG=${AL_SIGNATURES%"
"}
al_restore_unused_leaves || exit 14

if [ "$applied" -gt 0 ] && [ "$batch_top_inited" = 1 ]; then
    al_all_classes_alive "$APP_SIG" || exit 14
    tc_app_snapshot_current "$AL_DEVS_FILE" "$AL_INPUT/app_limits.devs" && tc_app_state_safe "$AL_TREE_FILE" &&
        sort -u "$DEVS_TMP" > "$AL_INPUT/devs" && mv -f "$AL_INPUT/devs" "$AL_DEVS_FILE" || exit 14
    mv -f "$TREE_TMP" "$AL_TREE_FILE" || exit 14
    used_slots=$((next_client_idx - 1))
    # 两张表可分开 COMMIT，因此命令成功后仍须逐表读回；失败时解除已挂的入口。
    {
        echo "*mangle"
        cat "$V4_HDR"
        cat "$V4_RULES"
        echo "COMMIT"
        echo "*filter"
        echo ":$CHAIN_QUIC - [0:0]"
        if [ -s "$QUIC_V4_RULES" ]; then
            sort -u "$QUIC_V4_RULES"
        fi
        echo "COMMIT"
    } > "$V4_BATCH"
    al_session_current || exit 14
    if ! run_restore_noflush "$IPT_RESTORE_BIN" "$V4_BATCH"; then
        replay_al_batch_fallback "$IPT" "$V4_BATCH" mangle || exit 14
    fi
    al_still_owned && al_session_current && ensure_quic_fwd_hook "$IPT" || exit 14

    if [ "$IPV6_OK" = 1 ]; then
        {
            echo "*mangle"
            cat "$V6_HDR"
            cat "$V6_RULES"
            echo "COMMIT"
            echo "*filter"
            echo ":$CHAIN_QUIC - [0:0]"
            if [ -s "$QUIC_V6_RULES" ]; then
                sort -u "$QUIC_V6_RULES"
            fi
            echo "COMMIT"
        } > "$V6_BATCH"
        if ! run_restore_noflush "$IP6T_RESTORE_BIN" "$V6_BATCH"; then
            replay_al_batch_fallback "$IP6T" "$V6_BATCH" mangle || exit 14
        fi
        al_still_owned && al_session_current && ensure_quic_fwd_hook "$IP6T" || exit 14
    fi

    al_still_owned && ensure_top_hooks || exit 14
    al_still_owned && prune_stale_subchains "$used_slots" || exit 14
    app_rules_digest verify || { log_error "iptables readback mismatch"; exit 14; }
else
    if [ -s "$TREE_TMP" ]; then mv -f "$TREE_TMP" "$AL_TREE_FILE" || exit 14; fi
    al_reset_targets 1 || exit 14
    cleanup_ipt_app_limits || exit 14
fi

al_still_owned && [ "$had_err" = 0 ] && al_inputs_current || exit 14
if [ "$applied" -gt 0 ]; then
    _new_full_sig=$(compute_full_sig)
    if [ -n "$APP_FW_SIG" ] && [ -n "$_new_full_sig" ]; then
        tc_save_marker "$FULL_SIG_FILE" "$_new_full_sig" || exit 14
    else
        rm -f "$FULL_SIG_FILE" 2>/dev/null
    fi
else
    rm -f "$FULL_SIG_FILE" 2>/dev/null
fi

log "summary: applied=$applied skipped=$skipped err=$had_err ipv6=$IPV6_OK"
mv -f "$AL_INPUT/ipstats" "$IPSTATS_FLAT" || exit 14
tc_app_state_safe "$AL_SLOT_FILE" && mv -f "$AL_INPUT/applied_slots" "$AL_SLOT_FILE" || exit 14
tc_snapshot_if_changed && al_finish_targets || exit 14
if [ "$applied" -gt 0 ] && [ "$batch_top_inited" = 1 ]; then
    # 快照和目标发布期间输入也可能换代。最后核对一次，再由退出路径在成功解锁后通知。
    al_inputs_current && al_still_owned && [ -n "$AL_CANDIDATE_MAC" ] || exit 14
    AL_NOTIFY_MAC=$AL_CANDIDATE_MAC
fi
