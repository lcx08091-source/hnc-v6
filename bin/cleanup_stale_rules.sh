#!/system/bin/sh
# HNC-OFFLINE-V1
# 无参数时按期限回收。手动模式每次只允许一个确认过的目标。
# 清理长期未见的 devices 规则记录,防止 rules.json 无限膨胀。
# 只删除 rules.json.devices[mac] 里的规则状态; 不删除 blacklist / whitelist / device_names。

[ -z "$HNC_SKIP_PATH_HARDENING" ] && [ -z "$HNC_TEST_MODE" ] && \
    export PATH=/system/bin:/system/xbin:/vendor/bin:$PATH

umask 077
HNC_DIR=${HNC_DIR:-/data/local/hnc}
if [ -f "$HNC_DIR/bin/hnc_env.sh" ]; then
    . "$HNC_DIR/bin/hnc_env.sh"
elif [ -f "${0%/*}/hnc_env.sh" ]; then
    . "${0%/*}/hnc_env.sh"
fi
confirmed_mac=""
confirmed_digest=""
if [ "$#" != 0 ]; then
    [ "$#" = 3 ] && [ "$1" = --confirmed-offline-v1 ] || exit 2
    case "$2" in ''|*[!a-f0-9]*) exit 2 ;; esac
    [ "${#2}" = 64 ] && [ "${#3}" = 17 ] &&
        printf '%s\n' "$3" | grep -Eq '^([a-f0-9]{2}:){5}[a-f0-9]{2}$' || exit 2
    confirmed_digest=$2
    confirmed_mac=$3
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

# 0 完成或无需动作，8 配置/依赖异常，11 锁忙，14 时钟/在线快照或撤销需重试，75 分批让出。
stop_cleanup() {
    log "cleanup rc=$1 reason=$2"
    exit "$1"
}
log_error() { log "$*"; }

export HNC="$HNC_DIR" HNC_DIR
JSON="$HNC_DIR/bin/hnc_json"
PLAN="$HNC_DIR/bin/tc_restore_plan.sh"
FLAT="$HNC_DIR/run/devices.flat"
for helper in "$JSON" "$PLAN" "$TC" "$IPTM" "$HNC_DIR/bin/hnc_iptables_lifecycle.sh" "$HNC_DIR/bin/hnc_clock.sh" "$HNC_DIR/bin/hnc_rule_seen.sh" "$HNC_DIR/bin/hnc_lock.sh" "$HNC_DIR/bin/tc_ownership.sh"; do
    [ -f "$helper" ] && [ ! -L "$helper" ] || stop_cleanup 8 "missing helper ${helper##*/}"
done
. "$HNC_DIR/bin/hnc_clock.sh" || stop_cleanup 8 clock_helper
. "$HNC_DIR/bin/hnc_rule_seen.sh" || stop_cleanup 8 seen_helper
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
# 初筛不占门禁，配置可能在同秒原地更新。比较内容和元数据，避免用旧
# TTL 删除新规则。单个设备的最终提交仍由 hnc_json 在写锁内再次核对。
csr_digest() {
    local id sum
    id=$(csr_identity "$1") && sum=$(sha256sum < "$1") &&
        [ "$id" = "$(csr_identity "$1")" ] || return 1
    sum=${sum%% *}
    case "$sum" in *[!a-f0-9]*) return 1 ;; esac
    [ "${#sum}" = 64 ] && printf '%s:%s\n' "$sum" "$id"
}
# 只包含影响初筛结果的附加输入。运行中的父类凭据、队列与双栈规则
# 不在此处推断，仍等 TC 锁和门禁都取得后读回。
csr_policy_id() {
    local file id sig=""
    [ ! -e "$HNC_DIR/run/rule_seen.pending" ] && [ ! -L "$HNC_DIR/run/rule_seen.pending" ] || return 1
    for file in "$HNC_DIR/data/app_limits.flat" "$HNC_DIR/data/app_limits.json" \
        "$HNC_DIR/data/limit_policies.json" "$HNC_DIR/data/app_controls.json" "$HNC_DIR/data/conn_blocks.json" \
        "$HNC_DIR/data/rule_seen.v1"; do
        id=-
        if [ -e "$file" ] || [ -L "$file" ]; then
            id=$(csr_digest "$file") || return 1
        fi
        sig="$sig $id"
    done
    printf '%s\n' "$sig"
}
csr_time_ok() {
    local high
    hnc_clock_sane "$1" && high=$(hnc_clock_hwm) || return 1
    # 清理不可逆。时间大幅前跳时，等可信写者重新确认时间再决定是否过期。
    [ "$high" = 0 ] || [ "$(($1 - high))" -le "$HNC_CLOCK_TOLERANCE" ]
}
csr_generation() {
    sh "$JSON" device-generation "$RULES" "$mid" "$iface"
}
# 空闲记录来自已成功的弱网关闭操作，不再持有队列。只接受同代的原始回执。
# 真正的文件删除仍由 tc_manager remove 在双向撤销核实后完成。
csr_delay_idle() {
    local file="$HNC_DIR/run/tc_delay_$mid"
    { [ ! -e "$file" ] && [ ! -L "$file" ]; } ||
        [ "$(tc_marker_value "$file")" = "$iface $idx 0 0 0 none" ]
}
csr_ttl() {
    local days rc=0
    days=$(sh "$JSON" get-top "$RULES" stale_rule_ttl_days) || rc=$?
    case "$rc" in 0) ;; 3) days=30 ;; *) return 1 ;; esac
    case "$days" in ''|*[!0-9]*|0?*|?????*) return 1 ;; esac
    [ "$days" -le 3650 ] && printf '%s\n' "$days"
}
csr_live_id() {
    local id flat=- wall stamp
    # 周期刷新可能只替换了文件。复核每份新表的内容与新鲜度，字节完全
    # 一致时不必重跑整份解析。实际撤销时 device-generation 仍绑定 inode。
    id=$(csr_digest "$DEVICES") && wall=$(date +%s) || return 1
    stamp=${id##*:}
    _hnc_clock_seconds "$stamp" && _hnc_clock_seconds "$wall" &&
        [ "$stamp" -ge "$((wall-90))" ] && [ "$stamp" -le "$((wall+5))" ] || return 1
    if [ -e "$FLAT" ] || [ -L "$FLAT" ]; then flat=$(csr_digest "$FLAT") || return 1; fi
    printf '%s %s\n' "${id%%:*}" "${flat%%:*}"
}
csr_clients() {
    local id
    id=$(csr_live_id) && sh "$PLAN" "$iface" --stale > "$_HC_TMP/clients" || return 1
    # JSON 是全量设备表。flat 只含部分设备，若反而多出 MAC，说明读到了
    # 两个代次，不能把缺项判断为离线。新鲜度和完整 JSON 校验由 --stale 负责。
    if [ -s "$FLAT" ]; then
        awk '
            FILENAME==ARGV[1] {if ($1=="client" && $10==1) live[$2]=1; next}
            NF && $1!~/^#/ && ((NF!=2 && NF!=3) || !(tolower($1) in live)) {exit 1}
        ' "$_HC_TMP/clients" "$FLAT" || return 1
    fi
    [ "$id" = "$(csr_live_id)" ] || return 3
    live_id=$id
}
# 0 可继续，1 已有在线证据，2 状态不确定。可见但无地址的客户端也受保护；
# JSON 未收录的 IPv6 邻居不能当作离线。清理和提交前各自核实。
csr_offline() {
    local neighbors rc=0
    [ "$live_id" = "$(csr_live_id)" ] || return 2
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
    local rc cid
    # 只用已经比对过内容与代次的快照。上一台成功提交后会刷新清单，
    # 不会将旧设备号和应用配置沿用到下一台。
    [ "$live_id" = "$(csr_live_id)" ] && awk -v expected="client $mac $ip $online $mid $down $enabled $shared $qos $present $saved $protected" '
        $0==expected {found++}
        END {exit found!=1}
    ' "$_HC_TMP/clients" || return 2
    [ "$mid" != 0 ] || return 0
    cid=$mid; [ "$cid" != 1 ] || cid=100
    rc=0
    tc_app_recorded_parent "$HNC_DIR/run" "$iface" "$cid" || rc=$?
    case "$rc" in 0) return 1 ;; 1) ;; *) return 2 ;; esac
    [ ! -e "$HNC_DIR/run/tc_limit_repair_$mid" ] && [ ! -L "$HNC_DIR/run/tc_limit_repair_$mid" ] || return 2
    if [ "$1" = before ]; then csr_delay_idle; return $?; fi
    [ ! -e "$HNC_DIR/run/tc_delay_$mid" ] && [ ! -L "$HNC_DIR/run/tc_delay_$mid" ] || return 1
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
        [ ! -L "$HNC_DIR/data/hnc.paused" ] && [ "$hotspot" = "$(csr_hotspot)" ] &&
        [ "$rules_id" = "$(csr_digest "$RULES")" ] && [ "$policy_id" = "$(csr_policy_id)" ]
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
csr_unlock() {
    if [ "$held_gate" = 1 ]; then gate_unlock || return 1; held_gate=0; fi
    if [ "$held_tc" = 1 ]; then tc_lock_release || return 1; held_tc=0; fi
}
csr_release() {
    csr_unlock || log "cleanup lock release failed"
    if [ -n "$_HC_TMP" ]; then
        rm -f "$_HC_TMP/clients" "$_HC_TMP/scan" "$_HC_TMP/seen" "$_HC_TMP/v4" "$_HC_TMP/v6" "$_HC_TMP/stderr" "$_HC_TMP/plan"
        rmdir "$_HC_TMP"
    fi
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
# 旧版 xtables 不识别带秒数的 -w。只有明确的参数错误才退到不等待，
# 不沿用会无限阻塞的裸 -w，也不能把权限不足当作语法差异。
csr_ipt_cmd() {
    local rc=0
    if [ -z "${MOCK_LOG:-}" ] || [ -n "${HNC_IPT_FORCE_PROBE:-}" ]; then
        csr_timeout 3 "$1" -w 2 -t mangle -L -n >/dev/null 2>&1 || rc=$?
    fi
    if [ "$rc" = 2 ]; then printf '%s\n' "$1"; else printf '%s -w 2\n' "$1"; fi
}
# TC 父类只有编号，不携带 MAC。如果任一栈还把这一位分配给另一个
# 设备，撤销本设备前不能只凭 rules.json 推断内核仍归它。
csr_slot_matches() {
    awk -v m="$mac" -v slot="$mid" '
        BEGIN {want=sprintf("0x%x0000",128+slot)}
        $1=="-A" && $2=="HNC_MARK" {
            addr=""; key=""
            for (i=3;i<NF;i++) {
                if ($i=="--mac-source") addr=tolower($(i+1))
                if ($i=="--set-xmark" && split(tolower($(i+1)),a,"/")==2) {
                    sub(/^0x0+/,"0x",a[1]); sub(/^0x0+/,"0x",a[2])
                    if (a[2]=="0xff0000") key=a[1]
                }
            }
            if (addr && key && ((slot && key==want && addr!=m) || (addr==m && (!slot || key!=want)))) exit 1
        }
    ' "$_HC_TMP/v4" "$_HC_TMP/v6"
}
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
            if ($1!="client" || NF!=12) exit 1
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
            print (FILENAME==ARGV[2]?"v4":"v6"),kind,mac,src,dst,mid,b[1],(mid in owner)+0
        }
    ' "$_HC_TMP/clients" "$_HC_TMP/v4" "$_HC_TMP/v6"
}
csr_delete_orphans() {
    local family kind owner src dst id slot cmd rc after assigned cid
    csr_orphans > "$_HC_TMP/plan" || return 1
    [ -s "$_HC_TMP/plan" ] || return 0
    while read -r family kind owner src dst id slot assigned; do
        [ ! -e "$HNC_DIR/run/tc_limit_repair_$id" ] && [ ! -L "$HNC_DIR/run/tc_limit_repair_$id" ] || return 1
        [ ! -e "$HNC_DIR/run/tc_delay_$id" ] && [ ! -L "$HNC_DIR/run/tc_delay_$id" ] || return 1
        # 规则快照未列出父类，但应用子树或待补挂状态仍有归属时，不动该槽。
        # 已明确换主的槽只清旧 MAC，不能因新主也用了应用策略而阻止回收。
        if [ "$assigned" = 0 ]; then
            cid=$id; [ "$cid" != 1 ] || cid=100
            rc=0
            tc_app_recorded_parent "$HNC_DIR/run" "$iface" "$cid" || rc=$?
            [ "$rc" = 1 ] || return 1
        fi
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

csr_prescan() {
    local rc=0
    csr_clients || rc=$?
    case "$rc" in
        0) ;;
        3) return 3 ;;
        *)
            # 正常路径中 --stale 已经严格校验 devices，不再重复解析整份配置。
            sh "$JSON" get-top "$RULES" devices >/dev/null || stop_cleanup 8 missing_devices
            stop_cleanup 14 device_snapshot ;;
    esac
    # 旧配置很多但近期刚使用过的热点，只需读一遍最近在线表。这里仅能保留，
    # 真正回收还要在核验代次后逐个读取，不能凭初筛结论删除。
    if [ -n "$confirmed_mac" ]; then
        # 必须在规则中，且不在设备表内。allowed 和 blocked 都可能在线。
        awk -v m="$confirmed_mac" '$1=="client" && $2==m && !$10 {print; n++} END {exit n!=1}' \
            "$_HC_TMP/clients" > "$_HC_TMP/scan" || stop_cleanup 14 no_offline_rule
    elif [ -e "$HNC_DIR/data/rule_seen.v1" ] || [ -L "$HNC_DIR/data/rule_seen.v1" ]; then
        hnc_rule_seen_table "$now" > "$_HC_TMP/seen" || stop_cleanup 14 last_seen_unknown
        awk -v t="$threshold" '
            FILENAME==ARGV[1] {
                if ($1=="-") start=$2
                else seen[$1]=$2
                next
            }
            start+0>=t || seen[$2]+0>=t {$12=1}
            {print}
        ' "$_HC_TMP/seen" "$_HC_TMP/clients" > "$_HC_TMP/scan" || stop_cleanup 14 snapshot_failed
    else
        cp "$_HC_TMP/clients" "$_HC_TMP/scan" || stop_cleanup 14 snapshot_failed
    fi
    [ "$rules_id" = "$(csr_digest "$RULES")" ] && [ "$policy_id" = "$(csr_policy_id)" ] ||
        stop_cleanup 14 rules_changed
    # 与 init / restore 一致，先取 TC 锁再取全局门禁，子进程复用两把锁。
    started=$(hnc_clock_uptime) && _hnc_clock_seconds "$started" || stop_cleanup 14 uptime
    tc_lock_enter stale_cleanup || stop_cleanup 11 tc_busy
    held_tc=1
    gate_lock || stop_cleanup 11 lock_busy
    held_gate=1
    csr_current && current=$(hnc_clock_now) && csr_time_ok "$current" || stop_cleanup 14 snapshot_changed
    [ "$current" -ge "$now" ] || threshold=$((current - ttl_days * 86400))
    [ "$live_id" = "$(csr_live_id)" ] || return 3
}

rules_id=$(csr_digest "$RULES") || stop_cleanup 8 unsafe_rules
ttl_days=$(csr_ttl) || stop_cleanup 8 invalid_ttl
if [ -n "$confirmed_mac" ]; then
    [ "$confirmed_digest" = "${rules_id%%:*}" ] || stop_cleanup 14 unconfirmed_rules
else
    [ "$ttl_days" != 0 ] || stop_cleanup 0 disabled
fi
now=$(hnc_clock_now) && csr_time_ok "$now" || stop_cleanup 14 "clock not trustworthy"
threshold=$((now - ttl_days * 86400))
state="$HNC_DIR/run/hnc_state"
work="$HNC_DIR/run/tc_restore_pending.working"
_HC_TMP=""
held_tc=0
held_gate=0
trap 'csr_release' EXIT
trap 'exit 143' TERM
trap 'exit 130' INT
hotspot=$(csr_hotspot) || stop_cleanup 14 hotspot_unavailable
read -r active iface idx <<HOTSPOT
$hotspot
HOTSPOT
[ -z "$confirmed_mac" ] || [ "$active" = "ACTIVE:$iface" ] || stop_cleanup 14 inactive
# PID 与随机后缀同时保留，供看门狗仅在进程退出且过期后清理中断遗留。
_HC_TMP=$(mktemp -d "$HNC_DIR/run/.stale.$$.XXXXXX") || stop_cleanup 14 snapshot_directory
policy_id=$(csr_policy_id) || stop_cleanup 14 snapshot_changed
# 短暂的上线刷新遇到慢速解析器时，先让出两把锁，再读取一次最新设备。
# 持续换代交给看门狗的有界重试，不在门禁里循环。
if ! csr_prescan; then
    csr_unlock || stop_cleanup 14 unlock_failed
    csr_prescan || stop_cleanup 14 devices_changed
fi
command -v timeout >/dev/null 2>&1 || stop_cleanup 8 missing_timeout
foreground=""
if timeout --help 2>&1 | grep -q -- --foreground; then foreground=--foreground; fi
_HC_TIMEOUT=csr_timeout
IPT=${HNC_IPT:-$(csr_ipt_cmd iptables)}
IP6T=${HNC_IP6T:-$(csr_ipt_cmd ip6tables)}
DEV_MARK_MASK=0x00ff0000
csr_read_marks || stop_cleanup 14 unreadable_marks
removed=0
scanned=0
skipped_online=0
skipped_no_seen=0
skipped_protected=0
while read -r kind mac ip online mid down enabled shared qos present saved protected; do
    [ "$kind" = client ] || continue
    scanned=$((scanned + 1))
    if [ "$present" = 1 ]; then skipped_online=$((skipped_online + 1)); continue; fi
    if [ "$protected" = 1 ] || [ "$shared" = 1 ] || [ "$qos" = 1 ] || { [ "$mid" = 0 ] && [ "$enabled" = 1 ]; }; then
        skipped_protected=$((skipped_protected + 1)); continue
    fi
    work_owner=""
    last_seen=$saved
    if [ -z "$confirmed_mac" ]; then
        if ! _hnc_clock_wall "$last_seen" || [ "$last_seen" -gt "$now" ]; then
            skipped_no_seen=$((skipped_no_seen + 1)); continue
        fi
        [ "$last_seen" -lt "$threshold" ] || continue
    fi
    # 已提交的记录不会再被下轮枚举。仅在两台设备之间释放锁，让出门禁；
    # 不提前写入看门狗的当日完成标记，不中断单台撤销和回执核实。
    if [ "$removed" -gt 0 ]; then
        elapsed=$(hnc_clock_uptime) && _hnc_clock_seconds "$elapsed" || csr_defer uptime
        if [ "$removed" -ge 4 ] || [ "$((elapsed - started))" -ge 2 ]; then
            stop_cleanup 75 "batch_yield removed=$removed"
        fi
        # 上一条已落盘，另一写者可能在我们重新取快照前调整了保留期。
        [ "$ttl_days" = "$(csr_ttl)" ] || csr_defer ttl_changed
    fi
    # 正在恢复的弱网动作仍可持有队列。跳过该台，不应挡住本批的其他设备。
    if [ "$mid" != 0 ] && ! csr_delay_idle; then
        skipped_protected=$((skipped_protected + 1))
        continue
    fi
    generation=$(csr_generation) || csr_defer rules_changed
    if [ -z "$confirmed_mac" ]; then
        last_seen=$(hnc_rule_seen "$mac" "$now" "$last_seen") && _hnc_clock_wall "$last_seen" ||
            csr_defer last_seen_unknown
        [ "$last_seen" -lt "$threshold" ] || continue
    fi
    check=0
    csr_offline || check=$?
    case "$check" in 1) skipped_online=$((skipped_online + 1)); continue ;; 0) ;; *) csr_defer offline_unknown ;; esac
    check=0
    csr_unshared before || check=$?
    case "$check" in 1) skipped_protected=$((skipped_protected + 1)); continue ;; 0) ;; *) csr_defer shared_unknown ;; esac
    csr_slot_matches || csr_defer slot_conflict
    csr_current && [ "$generation" = "$(csr_generation)" ] || csr_defer changed
    # 普通 clear 还会把保留的限速写成零。过期清理先仅撤销系统规则，
    # 所有读回通过后才一次性删记录，期间重新上线或配置变化都能按原意重放。
    if [ "$mid" != 0 ]; then csr_remove || csr_defer clear_failed; fi
    csr_current && csr_unshared after && csr_offline && current=$(hnc_clock_now) && csr_time_ok "$current" &&
        { [ "$mac" = "$confirmed_mac" ] || [ "$last_seen" -lt "$((current - ttl_days * 86400))" ]; } ||
        csr_defer changed_after_clear
    sh "$JSON" del-device "$RULES" "$mac" "$generation" >> "$LOG" 2>&1 || csr_defer delete_failed
    rules_id=$(csr_digest "$RULES") || csr_defer lost_rules
    # 复用下一台设备及末尾孤儿检查需要的新清单做读回，不能把解析失败
    # 解释为对象消失。审核期间设备重新加入时仍留重放凭据。
    csr_clients && csr_current && awk -v m="$mac" '$2==m {exit 1}' "$_HC_TMP/clients" ||
        csr_defer still_present
    csr_disarm || csr_defer pending_changed
    removed=$((removed + 1))
    if [ -n "$confirmed_mac" ]; then
        [ "$mac" = "$confirmed_mac" ] && csr_unlock || csr_defer unlock_failed
        log "removed confirmed offline device=$mac"
        printf 'HNC_OFFLINE_REMOVED=%s\n' "$mac"
        exit 0
    fi
    log "removed stale device=$mac age=$(((now - last_seen) / 86400))d ttl=${ttl_days}d"
done < "$_HC_TMP/scan"
# 手动清理绝不进入跨设备的孤儿标记回收。
[ -z "$confirmed_mac" ] || stop_cleanup 14 offline_protected

if [ "$removed" -gt 0 ]; then
    csr_read_marks || stop_cleanup 14 refresh_failed
fi
orphan_deleted=0
csr_current && [ "$live_id" = "$(csr_live_id)" ] && csr_delete_orphans || stop_cleanup 14 orphan_unverified
log "cleanup done scanned=$scanned removed=$removed orphan_mark_deleted=$orphan_deleted skipped_online=$skipped_online skipped_no_seen=$skipped_no_seen skipped_protected=$skipped_protected ttl_days=$ttl_days"
exit 0
