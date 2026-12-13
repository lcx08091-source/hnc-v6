#!/system/bin/sh
# cleanup_stale_rules.sh — hotfix10
# 清理长期未见的 devices 规则记录,防止 rules.json 无限膨胀。
# 只删除 rules.json.devices[mac] 里的规则状态; 不删除 blacklist / whitelist / device_names。

[ -z "$HNC_SKIP_PATH_HARDENING" ] && [ -z "$HNC_TEST_MODE" ] && \
    export PATH=/system/bin:/system/xbin:/vendor/bin:$PATH

HNC_DIR=${HNC_DIR:-/data/local/hnc}
if [ -f "$HNC_DIR/bin/hnc_env.sh" ]; then
    . "$HNC_DIR/bin/hnc_env.sh"
elif [ -f "${0%/*}/hnc_env.sh" ]; then
    . "${0%/*}/hnc_env.sh"
fi
RULES="$HNC_DIR/data/rules.json"
DEVICES="$HNC_DIR/data/devices.json"
TC="$HNC_DIR/bin/tc_manager.sh"
IPTM="$HNC_DIR/bin/iptables_manager.sh"
LOG="$HNC_DIR/logs/cleanup_stale.log"
if [ -f "$HNC_DIR/bin/hnc_constants.sh" ]; then
    . "$HNC_DIR/bin/hnc_constants.sh"
elif [ -f "${0%/*}/hnc_constants.sh" ]; then
    . "${0%/*}/hnc_constants.sh"
fi

log() {
    mkdir -p "$(dirname "$LOG")" 2>/dev/null
    echo "[$(date '+%Y-%m-%d %H:%M:%S')] $*" >> "$LOG" 2>/dev/null || true
}

# 0 完成或无需动作，8 配置/依赖异常，11 锁忙，14 时钟/在线快照或撤销需重试。
stop_cleanup() {
    log "cleanup rc=$1 reason=$2"
    exit "$1"
}
log_error() { log "$*"; }

export HNC="$HNC_DIR" HNC_DIR
JSON="$HNC_DIR/bin/hnc_json"
PLAN="$HNC_DIR/bin/tc_restore_plan.sh"
FLAT="$HNC_DIR/run/devices.flat"
for helper in "$JSON" "$PLAN" "$TC" "$IPTM" "$HNC_DIR/bin/hnc_iptables_lifecycle.sh" "$HNC_DIR/bin/hnc_clock.sh" "$HNC_DIR/bin/hnc_lock.sh" "$HNC_DIR/bin/tc_ownership.sh"; do
    [ -f "$helper" ] && [ ! -L "$helper" ] || stop_cleanup 8 "missing helper ${helper##*/}"
done
. "$HNC_DIR/bin/hnc_clock.sh" || stop_cleanup 8 clock_helper
. "$HNC_DIR/bin/hnc_lock.sh" || stop_cleanup 8 lock_helper
. "$HNC_DIR/bin/tc_ownership.sh" || stop_cleanup 8 owner_helper
. "$HNC_DIR/bin/hnc_iptables_lifecycle.sh" || stop_cleanup 8 firewall_helper
[ -d "$HNC_DIR/run" ] && [ ! -L "$HNC_DIR/run" ] && [ -d "$HNC_DIR/data" ] && [ ! -L "$HNC_DIR/data" ] ||
    stop_cleanup 8 unsafe_directory

# 文件大小也可能溢出 mksh 整数。先判位数再比较，避免管道、链接或超大文件参与清理。
csr_identity() {
    local id size
    [ -f "$1" ] && [ ! -L "$1" ] && [ -r "$1" ] || return 1
    id=$(stat -c '%d:%i:%s:%Y' "$1") || return 1
    size=${id%:*}; size=${size##*:}
    case "$size" in ''|*[!0-9]*|????????*) return 1 ;; esac
    [ "$size" -le 4194304 ] && printf '%s\n' "$id"
}
csr_generation() {
    local id sum
    id=$(csr_identity "$RULES") && sum=$(sha256sum < "$RULES") || return 1
    sum=${sum%% *}
    case "$sum" in *[!0-9a-f]*) return 1 ;; esac
    [ "${#sum}" = 64 ] && [ "$id" = "$(csr_identity "$RULES")" ] && printf '%s:%s\n' "$id" "$sum"
}
csr_ttl() {
    local days rc=0
    days=$(sh "$JSON" get-top "$RULES" stale_rule_ttl_days) || rc=$?
    case "$rc" in 0) ;; 3) days=30 ;; *) return 1 ;; esac
    case "$days" in ''|*[!0-9]*|0?*|?????*) return 1 ;; esac
    [ "$days" -le 3650 ] && printf '%s\n' "$days"
}
csr_live_id() {
    local id flat=-
    id=$(csr_identity "$DEVICES") && _hnc_clock_seconds "${id##*:}" || return 1
    if [ -e "$FLAT" ] || [ -L "$FLAT" ]; then flat=$(csr_identity "$FLAT") || return 1; fi
    printf '%s %s\n' "$id" "$flat"
}
csr_clients() {
    local id plan
    id=$(csr_live_id) && plan=$(sh "$PLAN" "$iface" --clients) || return 1
    # JSON 是全量设备表。flat 只含部分设备，若反而多出 MAC，说明读到了
    # 两个代次，不能把缺项判断为离线。新鲜度和完整 JSON 校验由 --clients 负责。
    if [ -s "$FLAT" ]; then
        printf '%s\n' "$plan" | awk '
            FILENAME=="-" {if ($1=="client" && $10==1) live[$2]=1; next}
            NF && $1!~/^#/ && ((NF!=2 && NF!=3) || !(tolower($1) in live)) {exit 1}
        ' - "$FLAT" || return 1
    fi
    [ "$id" = "$(csr_live_id)" ] || return 1
    live_id=$id
    clients=$plan
}
# 0 可继续，1 已有在线证据，2 状态不确定。可见但无地址的客户端也受保护；
# JSON 未收录的 IPv6 邻居不能当作离线。清理和提交前各自核实。
csr_offline() {
    local neighbors rc=0
    [ "$live_id" = "$(csr_live_id)" ] || csr_clients || return 2
    # 表内其它记录把这个 MAC 作为自身字段，不容许按错误键删除。
    grep -Fiq "\"$mac\"" "$DEVICES" || rc=$?
    [ "$rc" = 1 ] || return 2
    neighbors=$(csr_timeout 2 "${IP_BIN:-ip}" neigh show 2>/dev/null) || return 2
    rc=0
    printf '%s\n' "$neighbors" | awk -v m="$mac" '
        $NF!~/^(FAILED|INCOMPLETE)$/ {for (i=1;i<NF;i++) if ($i=="lladdr" && tolower($(i+1))==m) exit 3}
    ' || rc=$?
    case "$rc" in 0) ;; 3) return 1 ;; *) return 2 ;; esac
    [ "$live_id" = "$(csr_live_id)" ] || return 2
}
# 0 可回收，1 仍有独立策略或待补挂意图，2 归属不明。
csr_unshared() {
    local plans row rc=0 allow cid
    allow=$(sh "$JSON" get-device "$RULES" "$mac" whitelist) || rc=$?
    case "$rc:$allow" in 0:false|3:) ;; 0:true) return 1 ;; *) return 2 ;; esac
    [ "$mid" != 0 ] || return 0
    plans=$(sh "$PLAN" "$iface" --repairs-app) || return 2
    row=$(printf '%s\n' "$plans" | awk -v m="$mac" -v n="$mid" '
        NF==11 && $1=="repair" && $2==m && $3==n { print; found++ }
        END { exit found!=1 }
    ') || return 2
    set -- $row
    [ "$7" = 0 ] && [ "$9" = 0 ] && [ "${10}" = 0 ] || return 1
    cid=$mid; [ "$cid" != 1 ] || cid=100
    rc=0
    tc_app_recorded_parent "$HNC_DIR/run" "$iface" "$cid" || rc=$?
    case "$rc" in 0) return 1 ;; 1) ;; *) return 2 ;; esac
    [ ! -e "$HNC_DIR/run/tc_limit_repair_$mid" ] && [ ! -L "$HNC_DIR/run/tc_limit_repair_$mid" ] || return 2
}
csr_defer() { stop_cleanup 14 "$mac $1"; }

csr_hotspot() {
    local active current_id
    if [ -e "$state" ] || [ -L "$state" ]; then
        active=$(tc_marker_value "$state") || return 1
        iface=${active#ACTIVE:}
        [ "$active" = "ACTIVE:$iface" ] || return 1
    else
        # 老版直接调用时只留下接口缓存。实际撤销仍要求同名接口与 ifindex 同时匹配。
        active=absent
        iface=$(tc_marker_value "$HNC_DIR/run/iface.cache") || return 1
    fi
    tc_valid_iface "$iface" && [ "$iface" != lo ] && [ "$iface" != ifb0 ] || return 1
    current_id=$(tc_ifindex "$iface") || return 1
    printf '%s %s %s\n' "$active" "$iface" "$current_id"
}
csr_current() {
    tc_lock_verify && _gate_held_by_caller && [ ! -e "$HNC_DIR/data/hnc.paused" ] &&
        [ "$hotspot" = "$(csr_hotspot)" ] && [ "$rules_id" = "$(csr_identity "$RULES")" ]
}
# 重放者也持有 tc_action.lock。只占用空闲的 .working，绝不删除之前已有的
# 记录或后来到达的 pending。故障、进程退出或重启时，原配置仍可用于恢复。
csr_arm() {
    work_owner=""
    tc_regular_or_missing "$work" || return 1
    [ ! -f "$work" ] || return 0
    (umask 077; set -C; printf 'stale %s\n' "$$" > "$work") || return 1
    work_owner=$(stat -c '%d:%i' "$work")
}
csr_disarm() {
    [ -n "$work_owner" ] || return 0
    tc_lock_verify && [ "$work_owner" = "$(stat -c '%d:%i' "$work")" ] &&
        [ "stale $$" = "$(tc_marker_value "$work")" ] && rm -f "$work"
}
csr_release() {
    if [ -n "$_HC_TMP" ]; then
        rm -f "$_HC_TMP/clients" "$_HC_TMP/v4" "$_HC_TMP/v6" "$_HC_TMP/stderr" "$_HC_TMP/plan"
        rmdir "$_HC_TMP"
    fi
    [ "$held_gate" != 1 ] || gate_unlock
    tc_lock_release || log "TC lock release failed"
}
csr_remove() {
    local receipt rc=0
    csr_arm || return 1
    receipt=$(HNC_LIMIT_TXN=1 HNC_CLIENT_MAC="$mac" HNC_LIMIT_IFINDEX="$idx" HNC_LIMIT_STATE="$active" \
        sh "$TC" remove "$iface" "$mid" </dev/null 2>> "$LOG") || rc=$?
    # 11 / 12 为锁未取得，尚无任何写入。其它错误可能已有部分改动，必须保留重放凭据。
    case "$rc" in 11|12) csr_disarm; return 1 ;; 0) ;; *) return 1 ;; esac
    [ "$receipt" = LIMIT_VERIFY=verified ] && csr_current && csr_offline || return 1
    sh "$IPTM" unmark "" "$mac" "$mid" </dev/null >> "$LOG" 2>&1
}

# Toybox 0.8.9 的默认超时进程组可能在子命令已执行时误报 127。
# 单次 ip / xtables 调用尽量只等待并终止直接子进程，不重试网络写入。
csr_timeout() { timeout $foreground "$@"; }
# 只认 FORWARD 到 HNC_MARK 的直连与本项目的完整规则形状。读失败、外部引用、
# 重复入口不能解释成空表。两族都核实后才允许撤销任何规则。
csr_read_marks() {
    local family cmd rc
    for family in v4 v6; do
        cmd=$IPT; [ "$family" = v4 ] || cmd=$IP6T
        if [ "$family" = v6 ] && ! command -v "${cmd%% *}" >/dev/null 2>&1 && [ ! -d /proc/sys/net/ipv6 ]; then
            : > "$_HC_TMP/v6" || return 1
            continue
        fi
        rc=0
        _hncip_read "$cmd" mangle "$_HC_TMP/$family" || rc=$?
        if [ "$rc" = 3 ] && [ "$family" = v6 ]; then
            : > "$_HC_TMP/v6" || return 1
            continue
        fi
        [ "$rc" = 0 ] && awk '
            $1=="-N" && $2=="HNC_MARK" {decl++}
            $1=="-A" {
                if ($2=="HNC_MARK") body++
                for (i=3;i<NF;i++) if (($i=="-j" || $i=="-g") && $(i+1)=="HNC_MARK") {
                    if ($0=="-A FORWARD -j HNC_MARK") link++
                    else bad=1
                }
            }
            END { exit (bad || link>1 || decl>1 || ((body||link) && !decl)) }
        ' "$_HC_TMP/$family" || return 1
    done
}
# C039 双栈孤儿清理。设备和编号来自同代 TC 解析器。只要有归属就保留，
# 只有已确认换址才清旧 IPv4 地址，不能把缺失观测或历史地址当成证据。
csr_orphans() {
    awk '
        function plain_ip(s, a,i) {
            if (s~/:/) {sub(/\/128$/,"",s);return (s~/^[a-f0-9:]+$/ && length(s)<=39) ? s : ""}
            sub(/\/32$/,"",s)
            if (split(s,a,"[.]")!=4) return ""
            for (i=1;i<=4;i++) if (a[i]!~/^(0|[1-9][0-9]?[0-9]?)$/ || a[i]+0>255) return ""
            return s
        }
        function valid_mac(m,a,i) {
            if (split(m,a,":")!=6) return 0
            for (i=1;i<=6;i++) if (a[i]!~/^[a-f0-9][a-f0-9]$/) return 0
            return 1
        }
        FILENAME==ARGV[1] {
            if (!NF) next
            if ($1!="client" || NF!=10) exit 1
            if ($5>0) {
                if ($5 in owner) exit 1
                bymac[$2]=$5
                owner[$5]=$2
            }
            if ($4 && $3!="-") ip[$2]=$3
            next
        }
        $1=="-A" && $2=="HNC_MARK" {
            if ($(NF-3)!="-j" || $(NF-2)!="MARK" || $(NF-1)!="--set-xmark") next
            if (split(tolower($NF),b,"/")!=2) next
            sub(/^0x0+/,"0x",b[1]);sub(/^0x0+/,"0x",b[2])
            if (b[2]!="0xff0000" || b[1]!~/^0x[89a-f][0-9a-f]0000$/) next
            hex="0123456789abcdef"
            mid=(index(hex,substr(b[1],3,1))-1)*16+index(hex,substr(b[1],4,1))-1-128
            if (mid<1 || mid>99) next
            mac=src=dst="-";kind=""
            if ((NF==14 || NF==10) && $3=="-m" && $4=="mac" && $5=="--mac-source") {
                mac=tolower($6)
                if (NF==10) kind="legacy_mac"
                else if ($7=="-m" && $8=="mark" && $9=="--mark" && tolower($10)~/^0x0+\/0x0*ff0000$/) kind="mark_mac"
            } else if (NF==12 && $3=="-s" && $5=="-m" && $6=="mac" && $7=="--mac-source") {
                mac=tolower($8);src=plain_ip(tolower($4));kind="mark_src"
            } else if (NF==8 && $3=="-d") {
                dst=plain_ip(tolower($4));kind="mark_dst"
            } else if (NF==8 && $3=="-s") {
                src=plain_ip(tolower($4));kind="legacy_src"
            } else if (NF==10 && $3=="-s" && $5=="-d") {
                src=plain_ip(tolower($4));dst=plain_ip(tolower($6));kind="legacy_pair"
            }
            if (!kind || !src || !dst || (mac!="-" && !valid_mac(mac))) next
            if (mid in owner) {
                addr=(dst=="-" ? src : dst)
                if ((mac=="-" || mac==owner[mid]) &&
                    (addr!~/[.]/ || !(owner[mid] in ip) || addr==ip[owner[mid]])) next
            }
            print (FILENAME==ARGV[2]?"v4":"v6"),kind,mac,src,dst,mid,b[1]
        }
    ' "$_HC_TMP/clients" "$_HC_TMP/v4" "$_HC_TMP/v6"
}
csr_delete_orphans() {
    local family kind owner src dst id slot cmd rc after
    printf '%s\n' "$clients" > "$_HC_TMP/clients" || return 1
    csr_orphans > "$_HC_TMP/plan" || return 1
    [ -s "$_HC_TMP/plan" ] || return 0
    while read -r family kind owner src dst id slot; do
        [ ! -e "$HNC_DIR/run/tc_limit_repair_$id" ] && [ ! -L "$HNC_DIR/run/tc_limit_repair_$id" ] || return 1
        csr_current && [ "$live_id" = "$(csr_live_id)" ] || return 1
        cmd=$IPT; [ "$family" = v4 ] || cmd=$IP6T
        rc=0
        case "$kind" in
            mark_mac|mark_src) _hncip_delete "$cmd" mangle "$kind" "$owner" "$src" "$slot" || rc=$? ;;
            mark_dst) _hncip_delete "$cmd" mangle "$kind" - "$dst" "$slot" || rc=$? ;;
            legacy_*)
                case "$kind" in
                    legacy_mac) set -- -m mac --mac-source "$owner" ;;
                    legacy_src) set -- -s "$src" ;;
                    legacy_pair) set -- -s "$src" -d "$dst" ;;
                    *) return 1 ;;
                esac
                _hncip_run "$cmd" mangle -D HNC_MARK "$@" -j MARK --set-xmark "$slot/$DEV_MARK_MASK" || rc=$? ;;
            *) return 1 ;;
        esac
        [ "$rc" = 0 ] || log "$family $kind rc=$rc, verifying"
        orphan_deleted=$((orphan_deleted+1))
    done < "$_HC_TMP/plan"
    csr_read_marks && after=$(csr_orphans) && [ -z "$after" ]
}

rules_id=$(csr_identity "$RULES") || stop_cleanup 8 unsafe_rules
ttl_days=$(csr_ttl) || stop_cleanup 8 invalid_ttl
[ "$ttl_days" != 0 ] || stop_cleanup 0 disabled
now=$(date +%s) && hnc_clock_sane "$now" || stop_cleanup 14 "clock not trustworthy"
threshold=$((now - ttl_days * 86400))
state="$HNC_DIR/run/hnc_state"
work="$HNC_DIR/run/tc_restore_pending.working"
# 与 init / restore 一致，先取 TC 锁再取全局门禁，子进程复用两把锁。
_HC_TMP=""
held_gate=0
tc_lock_enter stale_cleanup || stop_cleanup 11 tc_busy
trap 'csr_release' EXIT
trap 'exit 143' TERM
trap 'exit 130' INT
gate_lock || stop_cleanup 11 lock_busy
held_gate=1
hotspot=$(csr_hotspot) || stop_cleanup 14 hotspot_unavailable
read -r active iface idx <<HOTSPOT
$hotspot
HOTSPOT
csr_current || stop_cleanup 14 snapshot_changed
csr_clients || stop_cleanup 14 device_snapshot
[ "$rules_id" = "$(csr_identity "$RULES")" ] || stop_cleanup 14 rules_changed
command -v timeout >/dev/null 2>&1 || stop_cleanup 8 missing_timeout
foreground=""
if timeout --help 2>&1 | grep -q -- --foreground; then foreground=--foreground; fi
_HC_TMP=$(umask 077; mktemp -d "$HNC_DIR/run/.stale.XXXXXX") || stop_cleanup 14 snapshot_directory
_HC_TIMEOUT=csr_timeout
IPT=${HNC_IPT:-"iptables -w 2"}
IP6T=${HNC_IP6T:-"ip6tables -w 2"}
DEV_MARK_MASK=0x00ff0000
csr_read_marks || stop_cleanup 14 unreadable_marks
removed=0
scanned=0
skipped_online=0
skipped_no_seen=0
skipped_protected=0
while read -r kind mac ip online mid down enabled shared qos present; do
    [ "$kind" = client ] || continue
    scanned=$((scanned + 1))
    if [ "$present" = 1 ]; then skipped_online=$((skipped_online + 1)); continue; fi
    if [ "$shared" = 1 ] || [ "$qos" = 1 ] || { [ "$mid" = 0 ] && [ "$enabled" = 1 ]; }; then
        skipped_protected=$((skipped_protected + 1)); continue
    fi
    work_owner=""
    seen_rc=0
    last_seen=$(sh "$JSON" get-device "$RULES" "$mac" last_seen_persist) || seen_rc=$?
    case "$seen_rc" in 0|3) ;; *) csr_defer read_failed ;; esac
    if ! _hnc_clock_seconds "$last_seen" || [ "$last_seen" = 0 ]; then
        skipped_no_seen=$((skipped_no_seen + 1)); continue
    fi
    [ "$last_seen" -lt "$threshold" ] || continue
    check=0
    csr_offline || check=$?
    case "$check" in 1) skipped_online=$((skipped_online + 1)); continue ;; 0) ;; *) csr_defer offline_unknown ;; esac
    check=0
    csr_unshared || check=$?
    case "$check" in 1) skipped_protected=$((skipped_protected + 1)); continue ;; 0) ;; *) csr_defer shared_unknown ;; esac
    generation=$(csr_generation) || csr_defer rules_changed
    [ "${generation%:*}" = "$rules_id" ] && csr_current && [ "$live_id" = "$(csr_live_id)" ] || csr_defer changed
    # 普通 clear 还会把保留的限速写成零。过期清理先仅撤销系统规则，
    # 所有读回通过后才一次性删记录，期间重新上线或配置变化都能按原意重放。
    if [ "$mid" != 0 ]; then csr_remove || csr_defer clear_failed; fi
    csr_current && csr_unshared && csr_offline && current=$(date +%s) && hnc_clock_sane "$current" &&
        [ "$last_seen" -lt "$((current - ttl_days * 86400))" ] || csr_defer changed_after_clear
    sh "$JSON" del-device "$RULES" "$mac" "$generation" >> "$LOG" 2>&1 || csr_defer delete_failed
    rules_id=$(csr_identity "$RULES") || csr_defer lost_rules
    rc=0
    sh "$JSON" get-device "$RULES" "$mac" last_seen_persist >/dev/null || rc=$?
    [ "$rc" = 3 ] || csr_defer still_present
    csr_disarm || csr_defer pending_changed
    removed=$((removed + 1))
    log "removed stale device=$mac age=$(((now - last_seen) / 86400))d ttl=${ttl_days}d"
done <<CLIENTS
$clients
CLIENTS

if [ "$removed" -gt 0 ]; then
    csr_clients && csr_read_marks || stop_cleanup 14 refresh_failed
fi
orphan_deleted=0
csr_current && [ "$live_id" = "$(csr_live_id)" ] && csr_delete_orphans || stop_cleanup 14 orphan_unverified
log "cleanup done scanned=$scanned removed=$removed orphan_mark_deleted=$orphan_deleted skipped_online=$skipped_online skipped_no_seen=$skipped_no_seen skipped_protected=$skipped_protected ttl_days=$ttl_days"
exit 0
