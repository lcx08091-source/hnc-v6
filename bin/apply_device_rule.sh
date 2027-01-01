#!/system/bin/sh
# apply_device_rule.sh — Patch 3.b.1 · Go /api/action 调用的应用脚本
#
# 设计目标:封装 WebUI applyLimit 的完整链路 (mark + tc set_limit + json 写入)
# 让 Go httpd 一次 exec 完成"远端设限速→实际生效"
#
# 用法:
#   apply_device_rule.sh limit  <mac> <down_mbps> <up_mbps> [manual_target_up_mbps]
#   apply_device_rule.sh clear  <mac>
#   apply_device_rule.sh alloc_mid <mac> [--new-only]
#   apply_device_rule.sh bl_add <mac>
#   apply_device_rule.sh bl_del <mac>
#   apply_device_rule.sh bl_reconcile <mac>  # 仅供后端在执行中断后按现存名单校正
#
# 黑名单整体验证后才回 BLOCKLIST=applied action=bl_add|bl_del v6=0|1，
# 争用 11、失败或无法核验 14。限速与分配使用各自的回执。
#
# 关键差异 vs WebUI 的 applyLimit:
#   - mid 查 rules.json 复用,不存在则按 MAC 哈希分配 + 线性探测避碰
#   - IP 从 devices.json 现读 (不信任 caller 传入)

HNC_DIR=${HNC_DIR:-/data/local/hnc}

_he_loaded=0
for _he in "${MODDIR:-}/bin/hnc_env.sh" "$HNC_DIR/bin/hnc_env.sh" "${0%/*}/hnc_env.sh"; do
    case "$_he" in /bin/hnc_env.sh) continue ;; esac
    if [ -f "$_he" ]; then . "$_he"; _he_loaded=1; break; fi
done
if [ "$_he_loaded" = "0" ] && [ -z "${HNC_SKIP_PATH_HARDENING:-}" ] && [ -z "${HNC_TEST_MODE:-}" ]; then
    export PATH="/system/bin:/system/xbin:/vendor/bin:/apex/com.android.runtime/bin:${PATH:-}:/data/adb/ksu/bin:/data/adb/ap/bin:/data/adb/magisk:/data/local/hnc/bin"
fi
unset _he _he_loaded

is_authoritative_wlan0_ap() {
    local _jf="$HNC_DIR/run/iface_detect.json"
    [ -f "$_jf" ] || return 1
    grep -q '"authoritative"[[:space:]]*:[[:space:]]*true' "$_jf" 2>/dev/null \
        && grep -q '"wlan0_ap"[[:space:]]*:[[:space:]]*true' "$_jf" 2>/dev/null
}

RULES="$HNC_DIR/data/rules.json"
DEVICES="$HNC_DIR/data/devices.json"
JSON_SET="$HNC_DIR/bin/json_set.sh"
IPT="$HNC_DIR/bin/iptables_manager.sh"
TC="$HNC_DIR/bin/tc_manager.sh"
DETECT="$HNC_DIR/bin/device_detect.sh"
LOG="$HNC_DIR/logs/apply.log"
if [ -f "$HNC_DIR/bin/hnc_constants.sh" ]; then
    . "$HNC_DIR/bin/hnc_constants.sh"
elif [ -f "${0%/*}/hnc_constants.sh" ]; then
    . "${0%/*}/hnc_constants.sh"
fi

# v5.0: scheduler notify helper
# tc 规则发生变化后调, 让 scheduler 决定是否触发 BPF disable_upstream
HNC_IPC="$HNC_DIR/bin/hnc_ipc"
notify_offload() {
    local mac="$1"
    local flag="$2"   # 1=limited / 0=cleared
    [ -x "$HNC_IPC" ] || return 0   # 二进制不在 (老版本 hotspotd 或 build 没装) → silently skip
    "$HNC_IPC" OFFLOAD_NOTIFY_LIMIT "$mac" "$flag" >> "$LOG" 2>&1 || \
        log "notify_offload mac=$mac flag=$flag failed (non-fatal)"
}

log() {
    [ -d "$(dirname "$LOG")" ] || mkdir -p "$(dirname "$LOG")" 2>/dev/null
    echo "[$(date '+%H:%M:%S')] [APPLY] $*" >> "$LOG" 2>/dev/null || true
}

emit_err() {
    log "ERROR: $1"
    echo "error: $1"
    exit 1
}

# v5.1.0-rc1 hotfix: busybox ash 安全数值判断,支持整数/小数。
# 用于 clear 判断 delay/jitter/loss 是否仍然启用。
num_gt0() {
    awk -v v="${1:-0}" 'BEGIN{exit !(v+0 > 0)}'
}

now_ts() {
    date +%s 2>/dev/null || echo 0
}

# ── helper: 读/分配 mark_id ──────────────────────────────────────
# 1. 优先复用 rules.json 里 devices.<mac>.mark_id
# 2. 没有就按 MAC 后两字节哈希算起点, 在 1-99 范围线性探测避开已用
# 持有 gate 后重读，否则输入快照可能早于另一台设备的分配。
# hnc_json 在最终写锁内再次复核，竞争失败时不能占走其他设备的槽。
get_or_assign_mid() {
    local mac=$1 plan last start file reserved=""
    plan=$(sh "$HNC_DIR/bin/tc_restore_plan.sh" - --slots) || return 1
    # 规则可能先于内核被撤销。旧限速仍待核验的槽不能抢给新设备，
    # 但已有明确持有人的槽仍由该设备继续核验、重试。
    for file in "$HNC_DIR/run/tc_limit_repair_"[1-9] "$HNC_DIR/run/tc_limit_repair_"[1-9][0-9]; do
        [ -e "$file" ] || [ -L "$file" ] || continue
        reserved="$reserved ${file##*_}"
    done
    last=${mac##*:}; start=$((0x$last % 99 + 1))
    printf '%s\n' "$plan" | awk -v m="$mac" -v start="$start" -v reserved="$reserved" -v fresh="${2:-0}" '
        BEGIN { n=split(reserved,a," "); for(i=1;i<=n;i++) used[a[i]]=1 }
        $1=="client" && $5>0 { used[$5]=1; if ($2==m) found=$5 }
        END {
            if (found>0) {
                if (fresh==1) exit 14
                print found
                exit
            }
            for(i=0;i<99;i++) {
                id=((start-1+i)%99)+1
                if (!(id in used)) { print id; exit }
            }
            exit 1
        }'
}

JSON_FAILED=""
JSET_BUF=""
BATCH_HELPER="$HNC_DIR/bin/json_set_batch.sh"
js_set_dev() {
    local field=$1 val=$2
    JSET_BUF="${JSET_BUF}${field}$(printf '\037')${val}$(printf '\036')"
}

js_set_dev_flush() {
    [ -z "$JSET_BUF" ] && return 0
    local SEP_REC="$(printf '\036')"
    local SEP_KV="$(printf '\037')"
    local rec k v keys_csv=""
    local _buf="$JSET_BUF"
    JSET_BUF=""
    set --
    while [ -n "$_buf" ]; do
        rec="${_buf%%${SEP_REC}*}"
        _buf="${_buf#*${SEP_REC}}"
        [ -z "$rec" ] && continue
        k="${rec%%${SEP_KV}*}"
        v="${rec#*${SEP_KV}}"
        set -- "$@" "$k" "$v"
        if [ -z "$keys_csv" ]; then keys_csv="$k"
        else keys_csv="$keys_csv,$k"
        fi
    done
    [ $# -eq 0 ] && return 0
    local out rc
    out=$(sh "$BATCH_HELPER" device "$MAC" "$@" 2>&1)
    rc=$?
    if [ $rc -ne 0 ]; then
        log "WARN: js_set_dev_flush failed rc=$rc keys=$keys_csv out=$out"
        if [ -z "$JSON_FAILED" ]; then JSON_FAILED="$keys_csv"
        else JSON_FAILED="$JSON_FAILED,$keys_csv"
        fi
        return 1
    fi
    return 0
}

[ -f "$HNC_DIR/bin/hnc_lock.sh" ] && [ ! -L "$HNC_DIR/bin/hnc_lock.sh" ] || emit_err "missing gate lock"
. "$HNC_DIR/bin/hnc_lock.sh" 2>/dev/null || emit_err "cannot load gate lock"

valid_mac() {
    case "$1" in *[!0-9A-Fa-f:]*) return 1 ;; esac
    printf '%s' "$1" | grep -Eq '^[0-9A-Fa-f]{2}(:[0-9A-Fa-f]{2}){5}$'
}
valid_ipv4() {
    printf '%s' "$1" | grep -Eq '^((25[0-5]|2[0-4][0-9]|1[0-9][0-9]|[1-9]?[0-9])\.){3}(25[0-5]|2[0-4][0-9]|1[0-9][0-9]|[1-9]?[0-9])$'
}
valid_nonneg_num() {
    case "$1" in *[!0-9.]*) return 1 ;; esac
    printf '%s' "$1" | grep -Eq '^[0-9]+(\.[0-9]+)?$'
}

# ── main ─────────────────────────────────────────────────────────

CMD=$1
LIMIT_PORTS=""
LIMIT_LINKS=""
MAC=$2
shift 2

if ! valid_mac "$MAC"; then
    emit_err "invalid mac: $MAC"
fi

live_v6_neighbour() {
    local _n6 target
    [ -n "$IFACE" ] || return 1
    if [ -n "$LIMIT_PORTS" ]; then
        _n6=$(sh "$HNC_DIR/bin/tc_restore_plan.sh" "$MAC" --limit-neighbors6 "${1:--}" $LIMIT_PORTS) || return 1
        target=$(printf '%s\n' "$_n6" | awk -v m="$MAC" '$2==m {print $3;exit}') || return 1
        tc_valid_iface "$target" && { [ "${1:--}" = - ] || [ "$target" = "$1" ]; } || return 1
        # ARP 只能否定“纯 IPv6”，不能替代设备清单作为共享 IFB 的下发依据。
        if [ "$CMD" = limit ]; then
            _n6=$(ip -4 neigh show dev "$target" 2>/dev/null) ||
                _n6=$(ip neigh show dev "$target" 2>/dev/null) || return 1
            printf '%s\n' "$_n6" | awk -v mac="$MAC" -v dev="$target" '
                $1~/^[0-9.]+$/ && toupper($NF)~/^(REACHABLE|STALE|DELAY|PROBE)$/ {
                    for(i=2;i<NF;i++) if($i=="dev" && $(i+1)!=dev) next
                    for(i=2;i<NF;i++) if($i=="lladdr" && tolower($(i+1))==mac) exit 1
                }' || return 1
        fi
        IFACE=$target
        limit_target_check
        return 0
    fi
    _n6=$(sh "$HNC_DIR/bin/tc_restore_plan.sh" "$IFACE" --neighbors6) || return 1
    printf '%s\n' "$_n6" | awk -v m="$MAC" '$2==m {found=1} END {exit !found}'
}

# 设备表的离线、冲突和过期信息优先于缓存或 IPv6 邻居。不要从存档 IP 回填。
load_limit_target() {
    local plan rc=0 allow_v6=1 row
    IP=""; MID=""; OFFLINE=true; PREV_LIMIT=false; LIMIT_SHARED=0
    if [ -n "$LIMIT_PORTS" ]; then
        plan=$(sh "$HNC_DIR/bin/tc_restore_plan.sh" "$LIMIT_PRIMARY" --limit-clients "$LIMIT_PORTS") || rc=$?
    else
        plan=$(sh "$HNC_DIR/bin/tc_restore_plan.sh" "${IFACE:--}" --clients) || rc=$?
    fi
    case "$rc" in
        0) ;;
        3)
            if [ -e "$DEVICES" ] || [ -e "$HNC_DIR/run/devices.flat" ]; then allow_v6=0; fi
            plan=$(sh "$HNC_DIR/bin/tc_restore_plan.sh" - --slots) || return 1
            ;;
        *) return 1 ;;
    esac
    row=$(printf '%s\n' "$plan" | awk -v m="$MAC" '$1=="client" && $2==m { print; exit }') || return 1
    if [ -n "$row" ]; then
        set -- $row
        if [ "$rc" = 0 ] && [ -n "$LIMIT_PORTS" ]; then
            [ "$#" = 11 ] || return 1
            if [ "${11}" != - ]; then
                tc_valid_iface "${11}" || return 1
                IFACE=${11}
                limit_target_check
            fi
        else
            [ "$#" = 10 ] || return 1
        fi
        [ "$5" = 0 ] || MID=$5
        [ "$7" != 1 ] || PREV_LIMIT=true
        if [ "$8" = 1 ] || [ "$9" = 1 ]; then LIMIT_SHARED=1; fi
        if [ "${10}" = 1 ]; then
            if [ -n "$LIMIT_PORTS" ] && [ "$3" = - ]; then
                case "$4" in
                    probe|1) if live_v6_neighbour "${11}"; then OFFLINE=false; fi ;;
                esac
            elif [ "$4" = 1 ]; then
                [ "$3" = "-" ] || IP=$3
                OFFLINE=false
            fi
            return 0
        fi
    fi
    if [ "$allow_v6" = 1 ] && live_v6_neighbour; then OFFLINE=false; fi
    return 0
}

is_mac_blacklisted() {
    local _m
    [ -f "$RULES" ] || return 1
    _m=$(printf '%s' "$1" | tr 'A-Z' 'a-z')
    tr -d '\r\n' < "$RULES" 2>/dev/null | grep -oiE '"blacklist"[[:space:]]*:[[:space:]]*\[[^]]*\]' \
        | tr 'A-Z' 'a-z' | grep -qF "\"$_m\""
}

# 整机限速与延迟、SQM 和应用子类共用设备标记与父类。
has_other_tc_policy() {
    local cid row status=0
    [ "$LIMIT_SHARED" = 1 ] && return 0
    # 黑名单撤销没有进入 limit_lock。无法确定共享归属时保留 offload 标记。
    if [ "$CMD" = bl_del ]; then
        [ -f "$HNC_DIR/bin/tc_ownership.sh" ] && [ ! -L "$HNC_DIR/bin/tc_ownership.sh" ] || return 0
        . "$HNC_DIR/bin/tc_ownership.sh" || return 0
        tc_app_states_safe "$HNC_DIR" || return 0
        if [ -n "$MID" ]; then
            row=$(limit_row) || return 0
            set -- $row
            [ "$7" != 1 ] || return 0
        fi
    fi
    cid="$MID"; [ "$MID" = "1" ] && cid=100
    [ -n "$IFACE" ] || return 1
    if [ "$CMD" = clear ]; then
        # MARK 和 IFB 是同号共用资源。次出口在发布 pending 后可能还未创建父类。
        tc_app_recorded_parent "$HNC_DIR/run" "" "$cid" || status=$?
        case "$status" in 0) LIMIT_CLEAR_APPS=1 ;; 1) ;; *) limit_clear_conflict ;; esac
    else
        tc_app_recorded_parent "$HNC_DIR/run" "$IFACE" "$cid" || status=$?
    fi
    [ "$status" != 1 ]
}

valid_limit_rate() {
    valid_nonneg_num "$1" && awk -v v="$1" 'BEGIN{exit !(v+0==0 || (v+0>=0.064 && v+0<=10485.76))}'
}

limit_marker() {
    local _file="$HNC_DIR/run/$1" _tmp
    [ ! -L "$_file" ] && { [ ! -e "$_file" ] || [ -f "$_file" ]; } || return 1
    _tmp=$(mktemp "$HNC_DIR/run/.$1.XXXXXX") || return 1
    mv -f "$_tmp" "$_file" || { rm -f "$_tmp"; return 1; }
}

# 从分配槽到最终核验均持有 tc_action.lock。子进程按 owner 重入，不在
# 取 TC 锁时持 gate。超时被杀后，记录仍可供看门狗按最新规则恢复。
limit_lock() {
    local attempt=1 lib="$HNC_DIR/bin/tc_ownership.sh"
    [ -f "$lib" ] && [ ! -L "$lib" ] || emit_err "missing queue owner helper"
    # shellcheck source=bin/tc_ownership.sh
    . "$lib" || emit_err "cannot load queue owner helper"
    until tc_lock_enter limit; do
        [ "$attempt" -lt 12 ] || emit_err "TC_ACTION_BUSY=1 limit"
        sleep 0.25 2>/dev/null || usleep 250000 2>/dev/null || sleep 1
        attempt=$((attempt+1))
    done
    trap 'tc_lock_release || log "limit lock owner changed"' EXIT
    trap 'exit 143' TERM HUP INT
    [ ! -e "$HNC_DIR/data/hnc.paused" ] || emit_err "paused"
    tc_app_states_safe "$HNC_DIR" || emit_err "unsafe application ownership state"
}
log_error() { log "$1"; }

# 实时地址、共享归属及双向目标都来自同一份已校验的快照。不得只信脚本退出码。
limit_row() {
    local plan
    plan=$(sh "$HNC_DIR/bin/tc_restore_plan.sh" "$IFACE" --repairs-app) || return 1
    printf '%s\n' "$plan" | awk -v m="$MAC" -v n="$MID" '
        NF==11 && $1=="repair" && $2==m && $3==n {print; found++}
        END {exit found!=1}'
}

# 离线预设和无热点撤限不执行 limit_arm，不能靠写配置代替裸槽的内核恢复。
# 仅同一设备已有真实限速的重试沿用旧语义，不在此消费或替换原修复票。
limit_offline_ready() {
    local path="$HNC_DIR/run/tc_limit_repair_$MID" generation current row gate=""
    [ -e "$path" ] || [ -L "$path" ] || return 0
    [ "$CMD" != limit ] || gate=$GATE_LOCK
    generation=$(tc_limit_generation "$path" "$gate") && [ -n "$generation" ] &&
        [ "$(tc_marker_value "$path")" = "$MAC $MID" ] && row=$(IFACE="${IFACE:--}" limit_row) || return 1
    set -- $row
    [ "$8" = 1 ] && [ "$9" = 0 ] && { num_gt0 "$5" || num_gt0 "$6"; } &&
        tc_lock_verify && current=$(tc_limit_generation "$path" "$gate") && [ "$generation" = "$current" ]
}

limit_hotspot() {
    local p="$HNC_DIR/run/hnc_state" link
    if [ -z "$LIMIT_PORTS" ] && [ ! -e "$p" ] && [ ! -L "$p" ]; then echo absent; return 0; fi
    [ "$(tc_marker_value "$p")" = "ACTIVE:$LIMIT_PRIMARY" ] || return 1
    for link in $LIMIT_LINKS; do
        tc_ifindex "${link%/*}" "${link##*/}" || return 1
    done
    [ "$IFACE" = "$LIMIT_PRIMARY" ] || tc_root_marker "$IFACE" >/dev/null || return 1
    echo "ACTIVE:$LIMIT_PRIMARY"
}

# 双栈 MARK 也会写 IPv6 目的地址。冲突时保留已提交的 IPv4 策略和旧速率。
limit_dual_current() {
    [ "$CMD" = limit ] && [ -n "$LIMIT_PORTS" ] && [ -n "$IP" ] || return 0
    sh "$HNC_DIR/bin/tc_restore_plan.sh" "$MAC" --limit-neighbors6 "$IFACE" $LIMIT_PORTS >/dev/null
}

# 分配或批写槽位期间，设备清单可由看门狗换代。按同一批端口重新排除地址冲突。
limit_binding_current() {
    [ -n "$LIMIT_PORTS" ] || return 0
    (
        expected="$IFACE $MID $IP $OFFLINE"
        IFACE=$LIMIT_PRIMARY
        load_limit_target && limit_dual_current && [ "$expected" = "$IFACE $MID $IP $OFFLINE" ]
    )
}

limit_current() {
    tc_lock_verify && [ "$LIMIT_STATE" = "$(limit_hotspot)" ] &&
        [ "$LIMIT_IDX" = "$(tc_ifindex "$IFACE")" ] &&
        [ "$LIMIT_INODE" = "$(stat -c '%d:%i' "$LIMIT_FILE" 2>/dev/null)" ] &&
        [ "$(tc_marker_value "$LIMIT_FILE")" = "$MAC $MID" ]
}

limit_tc() {
    limit_current || return 14
    HNC_IPT_IFACE="$IFACE" HNC_LIMIT_PORTS="$LIMIT_PORTS" HNC_LIMIT_PRIMARY_INDEX="$LIMIT_PRIMARY_IDX" \
    HNC_LIMIT_TXN=1 HNC_CLIENT_MAC="$MAC" HNC_LIMIT_IFINDEX="$LIMIT_IDX" \
        HNC_LIMIT_STATE="$LIMIT_STATE" HNC_LIMIT_CLEAR_GENERATION="${LIMIT_CLEAR_GENERATION:-}" sh "$TC" "$@"
}

# 新持有者出现时不能立即以旧意图发起补偿。保留同一张票和全局待办，
# 由下一次持锁重放按最新策略恢复。
limit_clear_conflict() {
    limit_marker tc_restore_pending || log "cannot set tc_restore_pending"
    emit_err "tc clear: owner or interface changed limit_repair_pending=1"
}

# 立票本身会改变票据，前后先只比较生成用户意图的三个文件。
limit_clear_intent() {
    local file
    set -- "$RULES"
    for file in "$HNC_DIR/data/app_limits.flat" "$HNC_DIR/data/app_limits.json"; do
        tc_regular_or_missing "$file" || return 1
        [ ! -e "$file" ] || set -- "$@" "$file"
    done
    stat -c '%n:%d:%i:%s:%y:%z' "$@"
}

limit_clear_current() {
    local now expected="$LIMIT_CLEAR_GENERATION"
    [ "${1:-}" != stored ] || expected=$LIMIT_CLEAR_RECEIPT
    now=$(tc_limit_generation "$LIMIT_FILE" "" "${1:-}") && [ -n "$now" ] && [ "$now" = "$expected" ] &&
        tc_ifindex "$IFACE" "$LIMIT_IDX"
}

limit_arm() {
    local prev
    LIMIT_STATE=$(limit_hotspot) || emit_err "inactive or changed hotspot interface"
    LIMIT_IDX=$(tc_ifindex "$IFACE") || emit_err "cannot identify hotspot interface"
    prev=$(limit_row) || emit_err "invalid or changed device slot"
    set -- $prev
    # 排队或写槽时地址已变化，只允许使用现在可以证明仍归本设备的地址。
    if [ -n "$LIMIT_PORTS" ]; then
        [ "${IP:--}" = "$4" ] && limit_binding_current || emit_err "limit client binding changed"
    fi
    IP=$4
    [ "$IP" != - ] || IP=""
    LIMIT_SHARED=$7
    PREV_LIMIT=false
    if [ "$8" = 1 ] && [ "$9" != 1 ] && { num_gt0 "$5" || num_gt0 "$6"; }; then PREV_LIMIT=true; fi
    LIMIT_BEFORE="$5 $6 $7 $8 $9 ${10}"
    LIMIT_FILE="$HNC_DIR/run/tc_limit_repair_$MID"
    tc_lock_verify && tc_regular_or_missing "$LIMIT_FILE" || emit_err "invalid limit repair ticket"
    if [ -f "$LIMIT_FILE" ]; then
        # 未核完的上一次写入不能被本轮成功覆盖，尤其是其它下游的旧类。
        LIMIT_INODE=$(stat -c '%d:%i' "$LIMIT_FILE") || emit_err "unreadable limit ticket"
        limit_current && limit_repair || limit_pending_error "previous limit repair incomplete"
    fi
    tc_save_marker "$LIMIT_FILE" "$MAC $MID" && LIMIT_INODE=$(stat -c '%d:%i' "$LIMIT_FILE") && limit_current ||
        emit_err "cannot record limit repair"
    LIMIT_ARMED=1
}

limit_finish() {
    local row
    limit_current && limit_binding_current && tc_app_states_safe "$HNC_DIR" && row=$(limit_row) || return 1
    printf '%s\n' "$row" | awk -v dn="$1" -v up="$2" -v enabled="$3" -v target="$4" '
        NF==11 && $5+0==dn+0 && $6+0==up+0 && $8==enabled && $9==0 && $10+0==target+0 {ok=1}
        END {exit !ok}' || return 1
    set -- $row
    if [ "${11}" = 1 ] || { [ "$CMD" = clear ] && [ "$LIMIT_CLEAR_APPS" = 1 ]; } ||
        printf '%s\n' "$TC_OUT" | grep -Fxq 'LIMIT_PARENT=shared'; then
        # 仅父级已经核实。子树按其独立锁重算，在通知落地前不能清除修复记录。
        if ! limit_marker app_limit.dirty; then
            limit_marker tc_restore_pending || log "cannot set tc_restore_pending"
            emit_err "app_limits_notify=failed limit_repair_pending=1"
        fi
        RESULT="$RESULT app_limits_pending=1"
    fi
    limit_current || return 1
    if [ "$CMD" = clear ]; then
        limit_clear_current stored || limit_clear_conflict
        [ "$RELEASE" != true ] || rm -f "$HNC_DIR/run/tc_delay_$MID" || return 1
    fi
    rm -f "$LIMIT_FILE" || return 1
    LIMIT_ARMED=0
}

limit_repair() {
    local result rc=0
    limit_current && limit_binding_current || return 1
    result=$(limit_tc repair_limit "$IFACE" "$MID" "$MAC" 2>&1) || rc=$?
    log "repair mid=$MID rc=$rc: $result"
    [ ! -e "$LIMIT_FILE" ] && [ ! -L "$LIMIT_FILE" ] || return 1
    if [ "$rc" = 0 ] && [ "$LIMIT_STATE" = "$(limit_hotspot)" ] &&
        [ "$LIMIT_IDX" = "$(tc_ifindex "$IFACE")" ] && tc_lock_verify &&
        printf '%s\n' "$result" | awk '/^LIMIT_ROLLBACK=/{n++} END{exit !(n==1 && $0=="LIMIT_ROLLBACK=verified")}'; then
        return 0
    fi
    # 子进程可能在删记录到发回执之间中断。无回执不认成功，也不能丢掉重试对象。
    tc_lock_verify && tc_save_marker "$LIMIT_FILE" "$MAC $MID"
    return 1
}

# 明确发生在 TC 写入前的拒绝只需要撤销本次新增的 MARK。已有策略及其
# 正在使用的队列不能因为请求被拒而重建。
limit_refused() {
    if [ "$CMD" = limit ] && [ "$PREV_LIMIT" != true ] && ! has_other_tc_policy; then
        limit_current && HNC_IPT_IFACE="$IFACE" sh "$IPT" unmark "${IP:--}" "$MAC" "$MID" >> "$LOG" 2>&1 ||
            limit_pending_error "iptables rollback failed (mid=$MID)"
    fi
    limit_current && rm -f "$LIMIT_FILE" || limit_pending_error "$1"
    emit_err "$1"
}

limit_pending_error() {
    local row reason=$1
    if [ "${LIMIT_ARMED:-0}" = 1 ] && limit_repair; then
        LIMIT_ARMED=0
        # 子进程也可能在原子替换规则后异常退出。此时最新意图已核实，
        # 但不能将已提交的新值称为恢复旧值。
        if row=$(limit_row); then
            set -- $row
            [ "$LIMIT_BEFORE" != "$5 $6 $7 $8 $9 ${10}" ] ||
                emit_err "$reason limit_rollback=verified"
            emit_err "$reason limit_reconciled=verified"
        fi
    fi
    limit_marker tc_restore_pending || log "cannot set tc_restore_pending"
    emit_err "$reason limit_repair_pending=1"
}

limit_target_check() {
    case "$MAC" in 00:00:00:00:00:00|ff:ff:ff:ff:ff:ff) emit_err "protected mac" ;; esac
    case "$IFACE" in
        "") return 0 ;;
        [-.]*|*..*|*[!A-Za-z0-9_.:-]*) emit_err "invalid hotspot interface" ;;
    esac
    if [ -r "/sys/class/net/$IFACE/address" ] && [ "$(cat "/sys/class/net/$IFACE/address")" = "$MAC" ]; then
        emit_err "protected mac"
    fi
}

# tc_manager 在成功或下行部分降级时单独报告核验结果。旧脚本仅退出 0 时不能伪造已验证。
# 两端代次必须来自同一条已通过最终读回的 set_limit，不能按 IFB 是否存在猜测实际路径。
limit_tc_path() {
    local path
    path=$(printf '%s\n' "$1" | awk -v ap="$IFACE" -v idx="$LIMIT_IDX" -v rc="$TC_RC" '
        /^LIMIT_APPLY_MODE=/{mode=substr($0,18); modes++}
        /^LIMIT_PORTS=/{
            if(NF!=3 || $1!="LIMIT_PORTS=" ap || $2!=idx || ($3!="-" && $3!~/^[1-9][0-9]*$/))bad=1
            up=$3; ports++
        }
        END {
            if (modes!=1 || ports!=1 || bad || (rc==8 ? mode!="down_only" : (mode!="full" && mode!="full_police")))exit 1
            print mode,up
        }') || return 1
    LIMIT_MODE=${path% *}
    LIMIT_IFB=${path##* }
    if [ "$LIMIT_IFB" = - ]; then
        ! tc_ifindex ifb0 >/dev/null && tc_missing_dev ifb0
    else
        tc_ifindex ifb0 "$LIMIT_IFB"
    fi
}

limit_tc_verified() {
    printf '%s\n' "$1" | awk '/^LIMIT_VERIFY=/{n++; if($0!="LIMIT_VERIFY=verified")bad=1} END{exit !(n==1 && !bad)}'
}

# 封禁的地址只取本轮活跃接口的在线唯一绑定。blocked_ip 是结果记录，不是归属证明。
bl_target() {
    local file="$HNC_DIR/run/hnc_state" state="" idx=""
    IFACE=""
    if [ -e "$file" ] || [ -L "$file" ]; then
        [ -f "$file" ] && [ ! -L "$file" ] || return 1
        state=$(head -c 128 "$file") || return 1
    fi
    case "$state" in
        ACTIVE:*)
            IFACE=${state#ACTIVE:}
            case "$IFACE" in ''|[-.]*|*..*|*[!A-Za-z0-9_.:-]*) return 1 ;; esac
            read -r idx < "${HNC_SYS_NET:-/sys/class/net}/$IFACE/ifindex" || return 1
            case "$idx" in ''|0*|*[!0-9]*) return 1 ;; esac ;;
    esac
    BL_GENERATION="$IFACE:$idx"
    [ -f "$RULES" ] && [ ! -L "$RULES" ] && load_limit_target || return 1
    [ -n "$IFACE" ] || IP=""
    [ -z "$IP" ] || valid_ipv4 "$IP"
}

# 接口与默认网关不能被当成客户端封禁。撤销旧规则不受此限制。
bl_protected_target() {
    local file addr current gateway
    case "$MAC" in 00:00:00:00:00:00|ff:ff:ff:ff:ff:ff|02:5e:00:*) return 0 ;; esac
    for file in "${HNC_SYS_NET:-/sys/class/net}"/*/address; do
        [ -f "$file" ] || continue
        addr=$(tr 'A-F' 'a-f' < "$file") || return 0
        [ "$MAC" != "$addr" ] || return 0
    done
    [ -n "$IP" ] || return 1
    current=$("${IP_BIN:-ip}" -o -4 addr show 2>/dev/null) || return 0
    gateway=$("${IP_BIN:-ip}" -4 route show default 2>/dev/null) || return 0
    printf '%s\n' "$current" "$gateway" | awk -v ip="$IP" '
        { for (i=1;i<NF;i++) if ($i=="inet" || $i=="via") {
            split($(i+1), a, "/"); if (a[1]==ip) hit=1
        } }
        END { exit !hit }'
}

bl_error() {
    log "ERROR: $CMD $1"
    echo "error: $1"
    exit 14
}

# 直接读已持久化的两项，不接受仅依赖写脚本返回码的成功状态。
bl_read_intent() {
    local raw rc=0 json="$HNC_DIR/bin/hnc_json"
    raw=$(sh "$json" get-top "$RULES" blacklist 2>> "$LOG") || rc=$?
    case "$rc" in
        0) ;;
        3) [ "$CMD" != bl_reconcile ] || return 1; raw='[]' ;;
        *) return 1 ;;
    esac
    BL_ENTRY=$(printf '%s\n' "$raw" | awk -v mac="$MAC" '
        {s=s $0}
        END {
            gsub(/[[:space:]]/,"",s)
            if (s !~ /^\[("[0-9A-Fa-f:]+"(,"[0-9A-Fa-f:]+")*)?\]$/) exit 1
            s=substr(s,2,length(s)-2); gsub(/"/,"",s)
            n=split(s,entries,",")
            for(i=1;i<=n;i++) if(tolower(entries[i])==mac) {
                if(found++) exit 1
                print entries[i]
            }
        }') || return 1
    rc=0
    raw=$(sh "$json" get-device "$RULES" "$MAC" blocked_ip 2>> "$LOG") || rc=$?
    case "$rc" in 0) ;; 3) raw='""' ;; *) return 1 ;; esac
    case "$raw" in \"*\") BL_IP=${raw#\"}; BL_IP=${BL_IP%\"} ;; *) return 1 ;; esac
    [ -z "$BL_IP" ] || valid_ipv4 "$BL_IP"
}

bl_store() {
    local action=$1 ip=$2 entry=$3
    bl_read_intent || return 1
    if [ "$CMD" = bl_reconcile ]; then
        # 校正只可更新本设备的地址记录。名单或地址已被他人改写时停止。
        _gate_held_by_caller && [ "$BL_ENTRY" = "$old_entry" ] && [ "$BL_IP" = "$old_ip" ] || return 1
    elif [ "$action" = bl_add ] && [ -z "$BL_ENTRY" ]; then
        HNC="$HNC_DIR" sh "$JSON_SET" bl_add "$entry" >> "$LOG" 2>&1 || return 1
    elif [ "$action" = bl_del ] && [ -n "$BL_ENTRY" ]; then
        HNC="$HNC_DIR" sh "$JSON_SET" bl_del "$BL_ENTRY" >> "$LOG" 2>&1 || return 1
    fi
    if [ "$BL_IP" != "$ip" ]; then
        HNC="$HNC_DIR" sh "$JSON_SET" device "$MAC" blocked_ip "$ip" >> "$LOG" 2>&1 || return 1
    fi
    bl_read_intent && [ "$BL_IP" = "$ip" ] || return 1
    case "$action:$BL_ENTRY" in bl_add:?*|bl_del:) return 0 ;; *) return 1 ;; esac
}

bl_filter() {
    local command=blacklist_remove
    [ "$1" != bl_add ] || command=blacklist_add
    BL_REPLY=$(sh "$IPT" "$command" "${IP:--}" "$MAC" 2>> "$LOG") || return 1
    case "$BL_REPLY" in "BLOCKLIST=applied action=$1 v6="[01]) return 0 ;; esac
    return 1
}

bl_finish() {
    if [ "$CMD" = bl_add ]; then
        notify_offload "$MAC" 1
    elif [ "$PREV_LIMIT" = false ] && ! has_other_tc_policy; then
        notify_offload "$MAC" 0
    fi
    gate_unlock
    trap - EXIT
    if [ -f "$HNC_DIR/bin/hnc_clsact_sync.sh" ]; then
        sh "$HNC_DIR/bin/hnc_clsact_sync.sh" >> "$LOG" 2>&1 || bl_error "filter and config saved, clsact sync failed"
    elif [ -e "$HNC_DIR/run/offload_guard.clsact" ]; then
        bl_error "filter and config saved, clsact sync unavailable"
    fi
    printf '%s\n' "$BL_REPLY"
}

# 只补偿本设备，不回写整份旧 rules.json。旧地址已经换主时仅按当前证据补挂。
bl_compensate() {
    local reason=$1 recovered=1
    if ! bl_target; then recovered=0; IP=""; fi
    [ "$old_action" != bl_add ] || old_ip=$IP
    bl_store "$old_action" "$old_ip" "$old_entry" || recovered=0
    if [ "$old_action" = bl_add ] && bl_protected_target; then
        recovered=0
    else
        bl_filter "$old_action" || recovered=0
    fi
    if [ "$recovered" != 1 ] && [ "$BL_MUTATION" = 1 ]; then
        limit_marker tc_restore_pending || log "cannot set tc_restore_pending"
    fi
    bl_error "$reason rollback_verified=$recovered"
}

case "$CMD" in
    limit)
        MAC=$(printf '%s' "$MAC" | tr 'A-F' 'a-f')
        DN_MBPS=${1:-0}; UP_MBPS=${2:-0}; TARGET_UP=${3:-$UP_MBPS}
        if ! valid_limit_rate "$DN_MBPS" || ! valid_limit_rate "$UP_MBPS" || ! valid_limit_rate "$TARGET_UP"; then
            emit_err "invalid rate"
        fi
        if ! num_gt0 "$DN_MBPS" && ! num_gt0 "$UP_MBPS"; then
            emit_err "zero limit needs clear"
        fi
        if num_gt0 "$UP_MBPS"; then PENDING_UP=0; else PENDING_UP=$TARGET_UP; fi
        limit_lock
        IFACE=$(sh "$DETECT" iface 2>/dev/null)
        limit_target_check
        tc_limit_ports "$IFACE" || emit_err "invalid limit ports"
        load_limit_target || emit_err "invalid device or rule snapshot"
        if [ -z "$IFACE" ] || { [ "$IFACE" = wlan0 ] && ! is_authoritative_wlan0_ap; }; then
            OFFLINE=true
        fi
        limit_dual_current || emit_err "无法核实 IPv6 地址归属，保留原限速"
        gate_lock || emit_err "TC_ACTION_BUSY=1 gate_lock timeout"
        if ! MID=$(get_or_assign_mid "$MAC"); then
            gate_unlock
            emit_err "mark_id exhausted; too many devices with persistent rules"
        fi
        if [ "$OFFLINE" = true ]; then
            js_set_dev mark_id "$MID"
            js_set_dev down_mbps "$DN_MBPS"
            js_set_dev up_mbps "$UP_MBPS"
            js_set_dev limit_enabled true
            js_set_dev limit_pending_sync true
            js_set_dev limit_target_up_mbps "$PENDING_UP"
            js_set_dev last_seen_persist "$(now_ts)"
            if ! limit_offline_ready; then
                gate_unlock
                emit_err "TC_ACTION_BUSY=1 limit repair"
            fi
            js_set_dev_flush
            gate_unlock
            [ -z "$JSON_FAILED" ] || emit_err "offline preset write failed"
            echo "ok limit_pending_sync=1 limit_mid=$MID"
            exit 0
        fi
        if ! sh "$JSON_SET" device "$MAC" mark_id "$MID" >> "$LOG" 2>&1; then
            gate_unlock
            emit_err "failed to write mark_id=$MID to rules.json"
        fi
        gate_unlock
        limit_arm
        log "limit mac=$MAC ip=${IP:-(v6-only)} mid=$MID dn=$DN_MBPS up=$UP_MBPS iface=$IFACE"
        HNC_IPT_IFACE="$IFACE" HNC_LIMIT_PORTS="$LIMIT_PORTS" sh "$IPT" mark "${IP:--}" "$MAC" "$MID" >> "$LOG" 2>&1 ||
            limit_pending_error "iptables mark failed (mid=$MID)"
        TC_OUT=$(limit_tc set_limit "$IFACE" "$MID" "$DN_MBPS" "$UP_MBPS" "$IP" 2>&1)
        TC_RC=$?
        log "tc set_limit output rc=$TC_RC: $TC_OUT"
        if [ "$TC_RC" != 0 ] && [ "$TC_RC" != 8 ]; then
            case "$TC_RC" in
                11|12|13|66) limit_refused "tc set_limit failed (rc=$TC_RC)" ;;
                *) limit_pending_error "tc set_limit failed (rc=$TC_RC)" ;;
            esac
        fi
        RESULT="ok"
        if [ "$TC_RC" = 8 ]; then
            if ! num_gt0 "$DN_MBPS"; then
                limit_pending_error "uplink shaping unsupported on this kernel/ROM and downlink limit is 0"
            fi
            PENDING_UP=$TARGET_UP
            UP_MBPS=0
            RESULT="ok partial_tc_fail=uplink"
        fi
        limit_tc_verified "$TC_OUT" && limit_tc_path "$TC_OUT" || limit_pending_error "tc set_limit: missing or ambiguous readback"
        [ -n "$IP" ] && js_set_dev ip "$IP"
        js_set_dev down_mbps "$DN_MBPS"
        js_set_dev up_mbps "$UP_MBPS"
        js_set_dev limit_enabled true
        js_set_dev limit_pending_sync false
        js_set_dev limit_target_up_mbps "$PENDING_UP"
        js_set_dev last_seen_persist "$(now_ts)"
        limit_current && limit_binding_current || limit_pending_error "limit interface or owner changed"
        js_set_dev_flush || limit_pending_error "partial_json_fail=$JSON_FAILED"
        limit_finish "$DN_MBPS" "$UP_MBPS" 1 "$PENDING_UP" || limit_pending_error "unverified limit commit"
        notify_offload "$MAC" 1
        if [ -x "$HNC_DIR/bin/hnc_clsact_sync.sh" ]; then
            sh "$HNC_DIR/bin/hnc_clsact_sync.sh" >> "$LOG" 2>&1 || log "clsact map sync pending"
        fi
        echo "$RESULT limit_verified=1 limit_mid=$MID limit_apply_mode=$LIMIT_MODE limit_iface=$IFACE limit_ifindex=$LIMIT_IDX limit_ifb=$LIMIT_IFB"
        ;;

    alloc_mid)
        MAC=$(printf '%s' "$MAC" | tr 'A-F' 'a-f')
        IFACE=$(sh "$DETECT" iface 2>/dev/null)
        limit_target_check
        load_limit_target || emit_err "invalid device or rule snapshot"
        [ "$OFFLINE" = false ] || emit_err "device not online (mac=$MAC)"
        gate_lock || emit_err "gate_lock timeout (5s)"
        # 弱网和 SQM 只允许回收自己新建的标记，其他入口保留原有幂等语义。
        fresh=0
        [ "${1:-}" != "--new-only" ] || fresh=1
        MID=$(get_or_assign_mid "$MAC" "$fresh") || {
            mid_rc=$?
            gate_unlock
            if [ "$fresh" = 1 ] && [ "$mid_rc" = 14 ]; then
                echo "error: mark_id already assigned"
                exit 14
            fi
            emit_err "mark_id exhausted; too many devices with persistent rules"
        }
        if [ "$fresh" = 1 ]; then
            # 交互式首次分配只提交一次。失败时不得再拆成两次单字段写入。
            if ! sh "$BATCH_HELPER" device "$MAC" mark_id "$MID" last_seen_persist "$(now_ts)" >> "$LOG" 2>&1; then
                gate_unlock
                emit_err "failed to commit new mark_id=$MID and last_seen_persist"
            fi
        else
            if ! sh "$JSON_SET" device "$MAC" mark_id "$MID" >> "$LOG" 2>&1; then
                gate_unlock
                emit_err "failed to write mark_id=$MID to rules.json (mid alloc race risk)"
            fi
            sh "$JSON_SET" device "$MAC" last_seen_persist "$(now_ts)" >> "$LOG" 2>&1 || log "WARN: failed to update last_seen_persist for $MAC"
        fi
        gate_unlock
        log "alloc_mid mac=$MAC ip=${IP:-(v6-only)} mid=$MID"
        if ! sh "$IPT" mark "${IP:--}" "$MAC" "$MID" >> "$LOG" 2>&1; then
            if [ "$fresh" = 1 ]; then
                # 只向首次分配的调用方报告已写入的编号。回收前仍须复核归属。
                log "ERROR: iptables mark failed (new mid=$MID)"
                echo "new_mark_failed=$MID"
                exit 15
            fi
            emit_err "iptables mark failed (mid=$MID)"
        fi
        echo "$MID"
        ;;

    clear)
        MAC=$(printf '%s' "$MAC" | tr 'A-F' 'a-f')
        limit_lock
        IFACE=$(sh "$DETECT" iface 2>/dev/null)
        limit_target_check
        tc_limit_ports "$IFACE" || emit_err "invalid limit ports"
        load_limit_target || emit_err "invalid device or rule snapshot"
        RESULT="ok"
        RELEASE=false
        LIMIT_CLEAR_APPS=0
        LIMIT_CLEAR_GENERATION=""
        if [ -z "$MID" ]; then
            [ "$PREV_LIMIT" != true ] || limit_pending_error "missing mark_id for active limit"
        elif ! printf '%s' "$MID" | grep -Eq '^[1-9][0-9]?$'; then
            limit_pending_error "invalid mark_id"
        elif [ -n "$IFACE" ] && { [ "$IFACE" != wlan0 ] || is_authoritative_wlan0_ap; }; then
            clear_intent=$(limit_clear_intent) || emit_err "cannot identify clear inputs"
            limit_arm
            LIMIT_CLEAR_GENERATION=$(tc_limit_generation "$LIMIT_FILE") &&
                [ -n "$clear_intent" ] && [ "$clear_intent" = "$(limit_clear_intent)" ] || limit_clear_conflict
            if has_other_tc_policy; then
                # 空地址不代表在线。仅在设备在线且有实时 IPv6 证据时
                # 才显式撤旧 IPv4，TC 侧在同锁内再次核实上传源地址。
                shared_ip=$IP
                if [ -z "$shared_ip" ] && [ "$OFFLINE" = false ] && live_v6_neighbour "$IFACE"; then shared_ip=-; fi
                TC_OUT=$(limit_tc set_limit "$IFACE" "$MID" 0 0 "$shared_ip" 2>&1)
                TC_RC=$?
            else
                TC_OUT=$(limit_tc remove "$IFACE" "$MID" 2>&1)
                TC_RC=$?
                if ! printf '%s\n' "$TC_OUT" | grep -Fxq 'LIMIT_PARENT=shared'; then RELEASE=true; fi
            fi
            log "tc clear mid=$MID rc=$TC_RC: $TC_OUT"
            limit_clear_current || limit_clear_conflict
            case "$TC_RC" in
                0)
                    limit_tc_verified "$TC_OUT" || limit_pending_error "tc clear: missing or ambiguous readback"
                    RESULT="$RESULT limit_verified=1" ;;
                11|12|13|66) limit_refused "tc clear failed (mid=$MID rc=$TC_RC)" ;;
                *) limit_pending_error "tc clear failed (mid=$MID rc=$TC_RC)" ;;
            esac
            if [ "$RELEASE" = true ]; then
                limit_clear_current || limit_clear_conflict
                unmark_rc=0
                HNC_IPT_IFACE="$IFACE" sh "$IPT" unmark "$IP" "$MAC" "$MID" >> "$LOG" 2>&1 || unmark_rc=$?
                limit_clear_current || limit_clear_conflict
                [ "$unmark_rc" = 0 ] || limit_pending_error "iptables unmark failed (mid=$MID)"
            fi
        fi
        js_set_dev down_mbps 0
        js_set_dev up_mbps 0
        js_set_dev limit_enabled false
        js_set_dev limit_pending_sync false
        js_set_dev limit_target_up_mbps 0
        if [ "${LIMIT_ARMED:-0}" = 1 ]; then
            LIMIT_CLEAR_RECEIPT=$(tc_limit_generation "$LIMIT_FILE" "" stored) &&
                limit_current && limit_clear_current || limit_clear_conflict
        elif [ -n "$MID" ] && ! limit_offline_ready; then
            emit_err "TC_ACTION_BUSY=1 limit repair"
        fi
        if ! js_set_dev_flush; then
            [ "${LIMIT_ARMED:-0}" != 1 ] || limit_clear_current stored || limit_clear_conflict
            limit_pending_error "partial_json_fail=$JSON_FAILED"
        fi
        [ "${LIMIT_ARMED:-0}" != 1 ] || limit_finish 0 0 0 0 || limit_pending_error "unverified clear commit"
        if [ "$RELEASE" = true ]; then is_mac_blacklisted "$MAC" || notify_offload "$MAC" 0; fi
        if [ -n "$MID" ]; then RESULT="$RESULT limit_mid=$MID"; fi
        echo "$RESULT"
        ;;

    bl_add|bl_del|bl_reconcile)
        [ "$CMD" != bl_reconcile ] || [ "$#" = 0 ] || emit_err "unexpected reconciliation arguments"
        MAC=$(printf '%s' "$MAC" | tr 'A-F' 'a-f')
        gate_lock || { echo "error: blocklist gate busy"; exit 11; }
        trap 'gate_unlock' EXIT
        trap 'exit 143' TERM
        trap 'exit 130' INT
        bl_target && bl_read_intent || bl_error "invalid blocklist or device snapshot"
        old_ip=$BL_IP; old_entry=$BL_ENTRY
        old_action=bl_del; [ -z "$old_entry" ] || old_action=bl_add
        target_ip=$IP; generation=$BL_GENERATION
        desired_ip=""
        if [ "$CMD" = bl_add ] || { [ "$CMD" = bl_reconcile ] && [ "$old_action" = bl_add ]; }; then
            bl_protected_target && bl_error "protected or unverified target"
            desired_ip=$IP
        fi
        log "$CMD mac=$MAC ip=${IP:-(mac-only)}"
        if [ "$CMD" = bl_reconcile ]; then
            # 只跟随持锁后确认的最新名单。失败时不能再用中断前的意图回滚。
            _gate_held_by_caller && bl_filter "$old_action" || bl_error "filter not verified"
            bl_target && [ "$BL_GENERATION" = "$generation" ] && [ "$IP" = "$target_ip" ] ||
                bl_error "client binding changed"
            bl_store "$old_action" "$desired_ip" "$MAC" && _gate_held_by_caller ||
                bl_error "persisted state not verified"
            CMD=$old_action
            bl_finish
            exit $?
        fi
        BL_MUTATION=0
        if ! bl_filter "$CMD"; then
            case "$BL_REPLY" in
                "BLOCKLIST=failed changes=verified") BL_MUTATION=1; bl_compensate "filter not verified" ;;
                "BLOCKLIST=failed changes=possible") bl_compensate "filter not verified" ;;
            esac
            bl_error "filter not verified"
        fi
        BL_MUTATION=1
        if ! bl_target || [ "$BL_GENERATION" != "$generation" ] || [ "$IP" != "$target_ip" ]; then
            bl_compensate "client binding changed"
        fi
        bl_store "$CMD" "$desired_ip" "$MAC" || bl_compensate "persisted state not verified"
        bl_finish
        ;;

    *)
        emit_err "unknown cmd: $CMD (expected: limit|alloc_mid|clear|bl_add|bl_del)"
        ;;
esac
