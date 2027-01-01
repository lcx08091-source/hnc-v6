#!/system/bin/sh

# PATH 健壮性,见 service.sh
[ -z "$HNC_SKIP_PATH_HARDENING" ] && [ -z "$HNC_TEST_MODE" ] && export PATH=/system/bin:/system/xbin:/vendor/bin:$PATH:/data/local/hnc/bin
# 从 HNC_MARK 读取设备标记，按邻居表为 AP 目的和 IFB 源地址同步
# 128 位 u32 分类器。按句柄差量更新并读回，失败不提交快照。
# sync 为全量，sync_one/sync_macs 来自邻居事件，sync_target 由
# tc_manager 在已有 tc_action.lock 时调用，clear 仅回收设备所拥有的规则。

HNC_DIR=${HNC_DIR:-/data/local/hnc}
if [ -f "$HNC_DIR/bin/hnc_env.sh" ]; then
    . "$HNC_DIR/bin/hnc_env.sh"
elif [ -f "${0%/*}/hnc_env.sh" ]; then
    . "${0%/*}/hnc_env.sh"
fi
LOG=$HNC_DIR/logs/v6_sync.log
SNAP_DIR=$HNC_DIR/run/v6
IFB_IFACE=ifb0
if [ -f "${0%/*}/tc_ownership.sh" ]; then
    . "${0%/*}/tc_ownership.sh"
else
    . "$HNC_DIR/bin/tc_ownership.sh"
fi
tc_bind_iproute "$HNC_DIR" || exit 1
log_error() { log "ERROR: $*"; }
PRIO_BASE=200    # v6 u32 filter 优先级 = 200 + mark_id（占 201-299 段）
if [ -f "$HNC_DIR/bin/hnc_constants.sh" ]; then
    . "$HNC_DIR/bin/hnc_constants.sh"
elif [ -f "${0%/*}/hnc_constants.sh" ]; then
    . "${0%/*}/hnc_constants.sh"
fi
MARK_BASE="${HNC_MARK_BASE:-0x00800000}"
DEV_MARK_MASK="${HNC_MARK_MASK:-0x00ff0000}"
command -v hnc_dev_mark_hex >/dev/null 2>&1 || {
    hnc_dev_mark_hex() { printf '0x%08x\n' $(( 0x00800000 | ($1 << 16) )); }
}
command -v hnc_parse_mid_from_mark >/dev/null 2>&1 || {
    hnc_parse_mid_from_mark() {
        local _r="${1%%/*}"
        local _v=$((_r))
        local _seg=$(( (_v >> 16) & 0xff ))
        if [ "$_seg" -gt 128 ] && [ "$_seg" -le 227 ]; then echo $((_seg - 128)); return 0; fi
        local _low=$(( _v & 0xffff ))
        if [ "$_seg" -eq 128 ] && [ "$_low" -ge 1 ] && [ "$_low" -le 99 ]; then echo "$_low"; return 0; fi
        return 1
    }
}

IP6T=${HNC_IP6T:-"ip6tables -w 2"}
_V6_IP6T_PROBED=0
_V6_IP6T_OK=0
_V6_IP6T_ERROR=0
v6_ip6t_mangle_ok() {
    if [ "$_V6_IP6T_PROBED" = "0" ]; then
        _V6_IP6T_PROBED=1
        if [ -z "${HNC_IP6T:-}" ] && [ -z "${HNC_TEST_MODE:-}" ] && command -v ip6tables >/dev/null 2>&1; then
            IP6T=$(tc_probe_ipt_wait ip6tables)
        fi
        if command -v "${IP6T%% *}" >/dev/null 2>&1; then
            local msg rc=0
            msg=$($IP6T -t mangle -L HNC_MARK -n 2>&1) || rc=$?
            if [ "$rc" = 0 ]; then
                _V6_IP6T_OK=1
            else
                case "$rc:$msg" in
                    4:*|*'Permission denied'*|*'Operation not permitted'*|*'xtables lock'*) _V6_IP6T_ERROR=1 ;;
                    *) log "ip6tables HNC_MARK unavailable, using tc selectors" ;;
                esac
            fi
        fi
    fi
    [ "$_V6_IP6T_OK" = "1" ]
}

# 返回增删计划。targets 为 "规范 128 位键 原地址"，rows 为
# "已读回的句柄或目标地址 规范键"。重复项按句柄单独移除。
v6_diff() {
    local rows=$1 targets=$2
    [ -n "$rows" ] || [ -n "$targets" ] || return 0
    printf '%s\n' "$rows" | awk -v targets="$targets" '
        BEGIN{
            lines=split(targets,a,"\n")
            for(i=1;i<=lines;i++)if(split(a[i],p," ")==2)want["/" p[1]]=p[2]
        }
        NF==2{
            key="/" $2
            if(!(key in want)||found[key]++)del[++n]=$1
        }
        END{
            for(key in want)if(!found[key])print "add",want[key]
            for(i=1;i<=n;i++)print "del",del[i]
        }'
}

# 辅助 MARK 仅管理 HNC_MARK 链内目标地址 /128、完整设备掩码且
# 无额外条件的规则。相同前缀的其他掩码和 MAC 来源规则保持原样。
v6_mark_rows() {
    local mark=$1 raw
    raw=$($IP6T -t mangle -S HNC_MARK 2>/dev/null) || return 1
    printf '%s\n' "$raw" | awk -v sig="$mark/$DEV_MARK_MASK" "$TC_IPV6_AWK"'
        BEGIN{gsub(/0x0+/,"0x",sig)}
        NF==8 && $1=="-A" && $2=="HNC_MARK" && $3=="-d" && $5=="-j" && $6=="MARK" &&
            ($7=="--set-xmark" || $7=="--set-mark") {
            m=tolower($8);gsub(/0x0+/,"0x",m)
            if(m!=sig)next
            a=$4
            sub(/\/128$/,"",a)
            key=v6key(a)
            if(key!="")print $4,key
        }'
}

v6_commit_marks() {
    local mid=$1 targets=$2 mark rows plan op addr
    if ! v6_ip6t_mangle_ok; then return "$_V6_IP6T_ERROR"; fi
    mark=$(hnc_dev_mark_hex "$mid") || return 1
    rows=$(v6_mark_rows "$mark") || return 1
    plan=$(v6_diff "$rows" "$targets") || return 1
    [ -n "$plan" ] || return 0
    while read -r op addr; do
        case "$op" in
            add) $IP6T -t mangle -A HNC_MARK -d "$addr/128" -j MARK --set-xmark "$mark/$DEV_MARK_MASK" 2>/dev/null || return 1 ;;
            del) $IP6T -t mangle -D HNC_MARK -d "$addr" -j MARK --set-xmark "$mark/$DEV_MARK_MASK" 2>/dev/null || return 1 ;;
            *) return 1 ;;
        esac
    done <<EOF
$plan
EOF
    rows=$(v6_mark_rows "$mark") || return 1
    plan=$(v6_diff "$rows" "$targets") || return 1
    [ -z "$plan" ]
}

# 只有同代、有归属的设备类才允许写入。没有这一方向的设备类
# 时仅跳过该方向（例如纯下行限速），不能捏造一个 IFB 类。
v6_class_index() {
    local dev=$1 cid=$2 idx line classes leaves
    if ! idx=$(tc_ifindex "$dev"); then
        tc_missing_dev "$dev" || return 1
        echo 0
        return 0
    fi
    classes=$(tc_dump_dev class "$dev") || return 1
    line=$(tc_class_line_from_dump "$classes" "$cid") || return 1
    tc_ifindex "$dev" "$idx" || return 1
    if [ -z "$line" ]; then
        echo 0
    else
        leaves=$(tc_dump_dev qdisc "$dev") || return 1
        tc_device_class_owned_from_dump "$dev" "$cid" "$idx" "$classes" "$leaves" &&
            tc_ifindex "$dev" "$idx" || return 1
        echo "$idx"
    fi
}

v6_commit_filters() {
    local dev=$1 idx=$2 cid=$3 targets=$4 direction=dst prio rows plan op arg changed=0
    [ "$idx" != 0 ] || return 0
    [ "$dev" != "$IFB_IFACE" ] || direction=src
    if [ "$cid" = 100 ]; then prio=$((PRIO_BASE+1)); else prio=$((PRIO_BASE+cid)); fi
    tc_ifindex "$dev" "$idx" || return 1
    rows=$(tc_v6_rows "$dev" "$cid") || return 1
    plan=$(v6_diff "$rows" "$targets") || return 1
    [ -n "$plan" ] || return 0
    # 先新增。全部新地址读回之后再撤过期地址，失败时保留旧快照，
    # 下一轮根据内核实态重算，不会因为只写了一侧而重复添加。
    while read -r op arg; do
        [ "$op" = add ] || continue
        tc_ifindex "$dev" "$idx" || return 1
        tc filter add dev "$dev" parent 1: protocol ipv6 prio "$prio" u32 \
            match ip6 "$direction" "$arg/128" flowid "1:$cid" 2>/dev/null || return 1
        changed=1
    done <<EOF
$plan
EOF
    if [ "$changed" = 1 ]; then
        rows=$(tc_v6_rows "$dev" "$cid") || return 1
        plan=$(v6_diff "$rows" "$targets") || return 1
    fi
    if [ -n "$plan" ]; then
        while read -r op arg; do
            [ "$op" = del ] && tc_ifindex "$dev" "$idx" || return 1
            tc filter del dev "$dev" parent 1: protocol ipv6 pref "$prio" handle "$arg" u32 2>/dev/null || return 1
        done <<EOF
$plan
EOF
        rows=$(tc_v6_rows "$dev" "$cid") || return 1
        plan=$(v6_diff "$rows" "$targets") || return 1
    fi
    [ -z "$plan" ] && tc_ifindex "$dev" "$idx"
}

log() { echo "[$(date '+%H:%M:%S')] [V6] $*" >> "$LOG" 2>/dev/null; }

# v5.20: 地址宽限 + 每台上限
#   - 地址从邻居表消失(或短暂 FAILED/INCOMPLETE)后, 过滤器再保留 V6_GRACE 秒:
#     NDP 探测抖动时不至于先删后加、让设备在空窗里绕过限速; 超过宽限才真正删除。
#   - 每台设备最多 V6_MAX_ADDRS 个地址(优先保留 REACHABLE/DELAY/PROBE, 再排 STALE,
#     最后按最近看到排序, 超出的最旧地址不装): 隐私地址轮换 + 宽限叠加时限制过滤器条数。
#   快照格式: 头行 "#hnc_v6 iface= mark= ing=" + 每行 "<地址> <最近看到的单调秒>"
#   (旧格式只有地址, 读入时按"刚看到"处理, 向后兼容)。
V6_GRACE=${HNC_V6_GRACE:-300}
V6_MAX_ADDRS=${HNC_V6_MAX_ADDRS:-16}
V6_LOCK="$HNC_DIR/run/v6_sync.lock"
V6_NEIGH_IFACE=""
V6_PARTIAL=0
unset V6_POLICE_DUMP V6_POLICE_ELIGIBLE

# 单调秒: /proc/uptime(CLOCK_BOOTTIME, 不受墙钟跳变影响)。run/v6 开机即清
# (post-fs-data.sh), 快照里的时间戳不需要跨重启可比。测试可用 HNC_V6_NOW 注入。
v6_now() {
    if [ -n "$HNC_V6_NOW" ]; then echo "$HNC_V6_NOW"; return 0; fi
    local up _rest
    if read -r up _rest < /proc/uptime 2>/dev/null && [ -n "$up" ]; then
        echo "${up%%.*}"; return 0
    fi
    date +%s
}

_v6_sleep() {
    usleep 100000 2>/dev/null && return 0
    sleep 0.1 2>/dev/null && return 0
    sleep 1
}

# v5.20: 进程级互斥。watchdog 60s 周期全量同步与 httpd 事件驱动的 sync_macs 可能
# 同时跑; 同一 prio 段的 del/add 交错会留下重复或缺失的 filter。mkdir 原子锁,
# 持有者已死(pid 不在)则回收; 最多等 ~10s。
v6_lock() {
    local i=0 now
    while [ "$i" -lt 100 ]; do
        now=$(date +%s) || return 1
        if mkdir "$V6_LOCK" 2>/dev/null || { tc_lock_reclaim "$V6_LOCK" "$now" pid v6 && mkdir "$V6_LOCK" 2>/dev/null; }; then
            tc_lock_publish "$V6_LOCK" pid "$$"
            return $?
        fi
        # 若目标队列在取邻居后等待过，持锁后应重新读取。
        V6_NEIGH_IFACE=""
        i=$((i+1))
        _v6_sleep
    done
    return 1
}

v6_unlock() {
    if [ "$(cat "$V6_LOCK/pid" 2>/dev/null)" = "$$" ]; then
        rm -f "$V6_LOCK/pid" && rmdir "$V6_LOCK" 2>/dev/null || log_error "could not release v6_sync.lock"
    fi
    tc_lock_release || log_error "changed tc_action.lock owner"
}

# ═══════════════════════════════════════════════════════════════
# 数据源：从 iptables HNC_MARK 提取 (mac, mark_hex) 对
# 输出每行 "MAC MARK_HEX" 形如 "e2:0d:4a:48:5d:40 0x00bb0000/0x00ff0000"
# ═══════════════════════════════════════════════════════════════
_parse_hnc_mark_raw() {
    local _in="$1" _out
    [ -n "$_in" ] || return 0
    _out=$(printf '%s\n' "$_in" | awk '
    /MAC/ && /MARK/ {
        mac=""; mark=""
        for (i=1; i<=NF; i++) {
            if ($i == "MAC") mac=tolower($(i+1))
            if (($i == "set" || $i == "xset") && $(i-1) == "MARK") mark=$(i+1)
        }
        if (mac != "" && mark != "") print mac, mark
    }') || return 1
    if [ -z "$_out" ]; then
        _out=$(printf '%s\n' "$_in" | awk '
        /--mac-source/ && /--set-(x)?mark/ {
            mac=""; mark=""
            for (i=1; i<=NF; i++) {
                if ($i == "--mac-source") mac=tolower($(i+1))
                if ($i == "--set-xmark" || $i == "--set-mark") mark=$(i+1)
            }
            if (mac != "" && mark != "") print mac, mark
        }') || return 1
    fi
    # 安卓 sh 不保证支持 pipefail。解析器失败时不能把 sort 的空输出
    # 当成成功读取到空表，否则 sync_macs 会误清仍在用的设备。
    [ -n "$_out" ] || return 0
    printf '%s\n' "$_out" | sort -u
}

list_marked_devices() {
    local raw parsed raw6 parsed6
    if [ -n "${HNC_IPT:-}" ]; then
        raw=$($HNC_IPT -t mangle -L HNC_MARK -n 2>/dev/null) || return 1
    else
        raw=$(iptables -w 2 -t mangle -L HNC_MARK -n 2>/dev/null) || {
            # 仅旧版参数错误可改成不等锁；锁忙或读取失败必须保留旧快照。
            [ "$?" = 2 ] && [ -z "${HNC_TEST_MODE:-}" ] || return 1
            raw=$(iptables -t mangle -L HNC_MARK -n 2>/dev/null) || return 1
        }
    fi
    parsed=$(_parse_hnc_mark_raw "$raw") || return 1
    if [ -z "$parsed" ] && v6_ip6t_mangle_ok; then
        raw6=$($IP6T -t mangle -L HNC_MARK -n 2>/dev/null) || return 1
        parsed6=$(_parse_hnc_mark_raw "$raw6") || return 1
        [ -n "$parsed6" ] && parsed="$parsed6"
    fi
    [ "$_V6_IP6T_ERROR" = 0 ] || return 1
    [ -n "$parsed" ] && printf '%s\n' "$parsed"
    return 0
}

# 同一次调用内复用 iptables 读数(sync_all / sync_macs 一次读、逐台用)
# 对同一批操作只读一次 MARK 表。读失败与“表是空的”必须区分，
# 否则一次 xtables 争用就会把所有设备判断成已撤销。
v6_load_devices() {
    local marked mac raw mid
    marked=$(list_marked_devices) || return 1
    V6_DEVICES=""
    while read -r mac raw; do
        [ -n "$mac" ] || continue
        _v6_valid_mac "$mac" || return 1
        case "$raw" in ''|*[!a-fA-FxX0-9/]*) return 1 ;; esac
        mid=$(hnc_parse_mid_from_mark "$raw") || return 1
        case "$mid" in [1-9]|[1-9][0-9]) ;; *) return 1 ;; esac
        V6_DEVICES="$V6_DEVICES$mac $mid
"
    done <<EOF
$marked
EOF
    V6_DEVICES=$(printf '%s' "$V6_DEVICES" | awk '
        NF==2{
            if((mac[$1]&&mac[$1]!=$2) || (mark[$2]&&mark[$2]!=$1))exit 1
            if(!mac[$1])print
            mac[$1]=$2;mark[$2]=$1
        }') || return 1
}

v6_current_mid() {
    local owner id
    while read -r owner id; do
        if [ "$owner" = "$1" ]; then printf '%s\n' "$id"; return $?; fi
    done <<EOF
$V6_DEVICES
EOF
    return 0
}

v6_reassigned() {
    local owner id
    while read -r owner id; do
        if [ "$owner" != "$1" ] && [ "$id" = "$2" ]; then return 0; fi
    done <<EOF
$V6_DEVICES
EOF
    return 1
}

# 设备事件和周期同步只给出主口。持锁后逐口各读一份邻居，用完整集合判重，
# 不允许主口的空表覆盖附加口刚装好的共享 IFB 分类器。
v6_batch_ports() {
    local dev raw rows
    tc_limit_ports "$1" || return 1
    [ -n "$LIMIT_PORTS" ] || return 0
    V6_ALL_NEIGH=""
    for dev in $LIMIT_PORTS; do
        raw=$(tc_read_neighbours6 "$dev") || return 1
        rows=$(printf '%s\n' "$raw" | awk -v dev="$dev" '
            $1~/:/ && toupper($NF)~/^(REACHABLE|STALE|DELAY|PROBE|PERMANENT)$/ {
                mac=""
                for(i=2;i<NF;i++) {
                    if($i=="dev" && $(i+1)!=dev) next
                    if($i=="lladdr") mac=tolower($(i+1))
                }
                if(mac!="") print $1,"dev",dev,"lladdr",mac,$NF
            }') || return 1
        V6_ALL_NEIGH="$V6_ALL_NEIGH
$rows"
    done
    v6_batch_current
}

v6_batch_current() {
    local link
    [ -n "${LIMIT_PORTS:-}" ] || return 0
    [ "$(tc_marker_value "$HNC_DIR/run/hnc_state")" = "ACTIVE:$LIMIT_PRIMARY" ] || return 1
    for link in $LIMIT_LINKS; do
        tc_ifindex "${link%/*}" "${link##*/}" || return 1
    done
}

# 实时邻居优先。邻居暂时消失时，只在原代次延续隐私地址宽限。
v6_device_port() {
    local mac=$1 cid=$2 primary=$3 mid=$4 current link name idx owner="" run="$HNC_DIR/run"
    if [ -z "$LIMIT_PORTS" ]; then
        if [ "$LIMIT_OTHER" = 1 ]; then
            # 附加口换代或探测失败时，不能把没有下行类的共享上传槽猜成主口设备。
            idx=$(tc_ifindex "$primary") || return 1
            [ -f "$run/tc_class_owned_$primary.$idx.$cid" ] || [ -f "$run/tc_police_$primary.$idx.$cid" ] ||
                { [ "$prev_iface" = "$primary" ] && [ "$prev_mark" = "$mid" ] &&
                  { [ "$prev_idx" = "$idx" ] || [ "$prev_ap" = "$idx" ]; }; } || return 1
        fi
        echo "$primary"
        return 0
    fi
    current=$(printf '%s\n' "$V6_ALL_NEIGH" | awk -v m="$mac" "$TC_IPV6_AWK"'
        $5==m && v6key($1)!="" {
            if (found && found!=$3) exit 1
            found=$3
        }
        END {print found}') || return 1
    if [ -n "$current" ]; then echo "$current"; return 0; fi
    for link in $LIMIT_LINKS; do
        name=${link%/*}; idx=${link##*/}
        if [ "$prev_iface" = "$name" ] && [ "$prev_mark" = "$mid" ] &&
            { [ "$prev_idx" = "$idx" ] || [ "$prev_ap" = "$idx" ]; }; then
            echo "$name"
            return 0
        fi
        if [ -f "$run/tc_class_owned_$name.$idx.$cid" ] || [ -f "$run/tc_police_$name.$idx.$cid" ]; then
            if [ -n "$owner" ]; then owner=ambiguous; else owner=$name; fi
        fi
    done
    [ -n "$owner" ] && [ "$owner" != ambiguous ] || return 1
    echo "$owner"
}

v6_read_neighbors() {
    local iface=$1
    tc_valid_iface "$iface" || return 1
    if [ -n "${LIMIT_PORTS:-}" ]; then
        v6_batch_current || return 1
        V6_NEIGH_INDEX=$(tc_ifindex "$iface") || return 1
        V6_NEIGH=$V6_ALL_NEIGH
        return 0
    fi
    if [ "${V6_NEIGH_IFACE:-}" != "$iface" ]; then
        # 邻居与接口代次绑定。缓存跨设备复用时也要重新核对，不能在
        # 热点重建后将上一代的邻居表当成新接口的实时数据。
        V6_NEIGH_INDEX=$(tc_ifindex "$iface") || V6_NEIGH_INDEX=0
        V6_NEIGH=$(tc_read_neighbours6 "$iface") || return 1
        V6_NEIGH_IFACE=$iface
    fi
    [ "$V6_NEIGH_INDEX" = 0 ] || tc_ifindex "$iface" "$V6_NEIGH_INDEX"
}

# 弱网/SQM 只有 IPv4 时不应等待 IPv6 锁和防火墙。仍在 tc_action.lock 内
# 排除该 MAC 的当前地址、宽限地址及中断后未提交快照的任一方向分类器。
v6_queue_ipv4_only() {
    local mac cid=$3 current rows prev_iface prev_mark prev_idx prev_ifb prev_ap prev_list
    mac=$1
    case "$mac" in *[A-F]*) mac=$(printf '%s' "$mac" | tr 'A-F' 'a-f') || return 1 ;; esac
    current=$(printf '%s\n' "$V6_NEIGH" | awk -v m="$mac" "$TC_IPV6_AWK"'
        $1~/:/ && v6key($1)!="" && toupper($NF)!~/^(FAILED|INCOMPLETE)$/ {
            for(i=2;i<NF;i++)if($i=="lladdr" && tolower($(i+1))==m){print 1;exit}
        }') || return 1
    [ -z "$current" ] || return 1
    if [ -e "$SNAP_DIR/$mac" ]; then
        v6_read_snapshot "$SNAP_DIR/$mac" && [ -z "$prev_list" ] &&
            [ "$prev_iface:$prev_mark" = "$2:$3" ] || return 1
    fi
    [ "$cid" != 1 ] || cid=100
    rows=$(tc_v6_rows "$2" "$cid") && [ -z "$rows" ] &&
        rows=$(tc_v6_rows "$IFB_IFACE" "$cid") && [ -z "$rows" ]
}

# 已转给另一 MAC 的地址立即撤销，不套用离线宽限。抓取失败时不调用
# 此函数，不推进快照。旧快照中缺失时间戳的行按首次看到处理。
v6_merge() {
    local mac=$1 previous=$2 now=$3 ranked count
    ranked=$(printf '%s\n' "$V6_NEIGH" | awk -v mac="$mac" -v prev="$previous" -v now="$now" -v grace="$V6_GRACE" "$TC_IPV6_AWK"'
        BEGIN{
            n=split(prev,items,"\n")
            for(i=1;i<=n;i++){
                if(!split(items[i],a," "))continue
                key=v6key(a[1])
                if(key=="")continue
                k="/" key
                if(a[2]~/^[0-9]+$/ && a[2]+0>now+0)continue
                ts=(a[2]!~/^[0-9]+$/)?now:a[2]
                if(now-ts<grace && (!(k in seen)||seen[k]<ts)){
                    seen[k]=ts;addr[k]=a[1];tier[k]=0
                }
            }
        }
        $1~/:/ {
            key=v6key($1)
            if(key=="")next
            k="/" key
            who="";st=toupper($NF)
            if(st=="FAILED" || st=="INCOMPLETE")next
            for(i=2;i<NF;i++)if($i=="lladdr")who=tolower($(i+1))
            if(who=="")next
            if(who!=mac){other[k]=1;next}
            rank=(st=="REACHABLE"||st=="DELAY"||st=="PROBE"||st=="PERMANENT")?2:1
            if(rank>tier[k])tier[k]=rank
            seen[k]=now;addr[k]=$1
        }
        END{
            for(k in seen)if(!other[k])printf "%d %d %s %s\n",tier[k],seen[k],addr[k],substr(k,2)
        }') || return 1
    [ -n "$ranked" ] || return 0
    ranked=$(printf '%s\n' "$ranked" | sort -k1,1nr -k2,2nr -k3,3) || return 1
    if [ "${4:-}" = all_live ]; then printf '%s\n' "$ranked"; return 0; fi
    count=$(printf '%s\n' "$ranked" | awk 'NF{n++} END{print n+0}') || return 1
    if [ "$count" -gt "$V6_MAX_ADDRS" ]; then
        log "$mac: $count v6 addresses, capping to newest $V6_MAX_ADDRS"
    fi
    # 只有被裁掉的实时地址才代表当前覆盖不完整，宽限项可让位。
    printf '%s\n' "$ranked" | awk -v max="$V6_MAX_ADDRS" '
        NF==4 {if(++n<=max)print; else if($1>0)overflow=1}
        END{if(overflow)exit 8}'
}

get_v6_addrs() {
    local now merged rc=0
    v6_read_neighbors "$2" && now=$(v6_now) || return 1
    merged=$(v6_merge "$1" "" "$now") || rc=$?
    case "$rc" in 0|8) ;; *) return 1 ;; esac
    printf '%s\n' "$merged" | awk 'NF==4{print $3}'
}

_v6_valid_mac() {
    case "$1" in
        [0-9a-fA-F][0-9a-fA-F]:[0-9a-fA-F][0-9a-fA-F]:[0-9a-fA-F][0-9a-fA-F]:[0-9a-fA-F][0-9a-fA-F]:[0-9a-fA-F][0-9a-fA-F]:[0-9a-fA-F][0-9a-fA-F])
            return 0 ;;
        *) return 1 ;;
    esac
}

v6_read_snapshot() {
    local snap=$1 raw header
    prev_iface="";prev_mark="";prev_idx="";prev_ifb="";prev_ap="";prev_list=""
    [ -f "$snap" ] || return 0
    raw=$(cat "$snap") || return 1
    header=$(printf '%s\n' "$raw" | awk '
        $1=="#hnc_v6" {
            for(i=2;i<=NF;i++){
                split($i,p,"=")
                if(p[1]~/^(iface|mark|ifindex|ifbindex|apindex)$/)a[p[1]]=p[2]
            }
            print a["iface"] "|" a["mark"] "|" a["ifindex"] "|" a["ifbindex"] "|" a["apindex"]
            exit
        }') || return 1
    IFS='|' read -r prev_iface prev_mark prev_idx prev_ifb prev_ap <<EOF
$header
EOF
    [ -z "$prev_iface" ] || tc_valid_iface "$prev_iface" || return 1
    case "$prev_mark" in ''|[1-9]|[1-9][0-9]) ;; *) return 1 ;; esac
    case "$prev_idx$prev_ifb$prev_ap" in *[!0-9]*) return 1 ;; esac
    prev_list=$(printf '%s\n' "$raw" | awk 'NF && $1!~/^#/ && $1~/^[[:xdigit:]:]+$/ {print $1,$2}')
}

v6_save_snapshot() {
    local snap=$1 hdr=$2 data=$3
    [ ! -d "$snap" ] || return 1
    printf '%s\n' "$hdr" > "$snap.tmp.$$" &&
        printf '%s\n' "$data" | awk 'NF==4{print $3,$2}' >> "$snap.tmp.$$" &&
        mv -f "$snap.tmp.$$" "$snap" && return 0
    rm -f "$snap.tmp.$$"
    return 1
}

v6_clear_direction() {
    local dev=$1 old_idx=$2 cid=$3 idx rows dump
    [ -n "$dev" ] || return 0
    tc_valid_iface "$dev" || return 1
    if ! idx=$(tc_ifindex "$dev"); then tc_missing_dev "$dev"; return $?; fi
    [ -z "$old_idx" ] || [ "$old_idx" = "$idx" ] || return 0
    dump=$(tc_dump_dev qdisc "$dev") || return 1
    printf '%s\n' "$dump" | grep -Eq '^qdisc htb 1: (root|parent 0?:1)( |$)' || return 0
    rows=$(tc_v6_rows "$dev" "$cid") || return 1
    [ -n "$rows" ] || return 0
    tc_device_class_owned "$dev" "$cid" ||
        [ "$(cat "$HNC_DIR/run/tc_class_owned_$dev.$idx.$cid" 2>/dev/null)" = "$cid" ] || return 1
    v6_commit_filters "$dev" "$idx" "$cid" ""
}

v6_retire() {
    local mac=$1 dev=$2 mid=$3 idx=$4 ifb=$5 cid=$3
    case "$mid" in '') return 0 ;; [1-9]|[1-9][0-9]) ;; *) return 1 ;; esac
    # 别的设备已经接过该 mark 时，只能忘掉旧快照，不能删除新持有者的规则。
    v6_reassigned "$mac" "$mid" && return 0
    [ "$mid" != 1 ] || cid=100
    v6_clear_direction "$dev" "$idx" "$cid" &&
        v6_clear_direction "$IFB_IFACE" "$ifb" "$cid" &&
        v6_commit_marks "$mid" ""
}

clear_one() {
    local mac=$1 iface=$2 snap mid prev_mark prev_idx prev_ifb prev_ap prev_iface prev_list
    _v6_valid_mac "$mac" || return 1
    case "$mac" in *[A-F]*) mac=$(printf '%s' "$mac" | tr 'A-F' 'a-f') || return 1 ;; esac
    snap="$SNAP_DIR/$mac"
    v6_read_snapshot "$snap" || return 1
    mid=$(v6_current_mid "$mac") || return 1
    if [ -n "$prev_mark" ]; then
        v6_retire "$mac" "${prev_iface:-$iface}" "$prev_mark" "$prev_idx" "$prev_ifb" || return 1
    fi
    if [ -n "$mid" ] && [ "$mid" != "$prev_mark" ]; then
        v6_retire "$mac" "$iface" "$mid" "" "" || return 1
    fi
    rm -f "$snap"
}

# HTTPD 在原生整树恢复中已经选取并安装了地址。只读复核上一阶段
# 的完整子集，不能以 Shell 的同级字典序换掉 Go 按邻居确认时间选出的地址。
v6_native_leaf() {
    local mac=$1 iface=$2 mid=$3 cid=$4 idx=$5 ifb=$6 require=$7
    local snap="$SNAP_DIR/$1" live targets rows plan dev size
    [ "$idx" != 0 ] && [ "$idx" = "$V6_NEIGH_INDEX" ] && [ "$ifb" != 0 ] &&
        [ -f "$snap" ] && [ ! -L "$snap" ] && size=$(stat -c %s "$snap") && [ "$size" -le 4096 ] || return 1
    live=$(v6_merge "$mac" "" 0 all_live) || return 1
    targets=$(printf '%s\n' "$live" | awk -v max="$V6_MAX_ADDRS" \
        -v header="#hnc_v6 iface=$iface mark=$mid ing=1 ifindex=$idx ifbindex=$ifb" "$TC_IPV6_AWK"'
        FILENAME==ARGV[1] {if(NF==4){live["/" $4]=1; n++} next}
        FNR==1 {ok=($0==header); next}
        {
            key=v6key($1)
            if(NF!=2 || $2!~/^[0-9]+$/ || key=="" || !live["/" key] || seen["/" key]++) exit 1
            print key,$1; selected++
        }
        END {if(!ok || selected+0!=(n>max?max:n+0))exit 1}' - "$snap") || return 1
    [ "$require" != native_up ] || [ -n "$targets" ] || return 1
    for dev in "$iface" "$IFB_IFACE"; do
        rows=$(tc_v6_rows "$dev" "$cid") && plan=$(v6_diff "$rows" "$targets") && [ -z "$plan" ] || return 1
    done
    tc_ifindex "$iface" "$idx" && tc_ifindex "$IFB_IFACE" "$ifb" && tc_lock_verify
}

# 只有上行明确降级到 police、且首个实时 IPv6 地址出现，才需要
# 补装没有旧凭据的限速。一个同步批次只读一次能力和候选表。
v6_police_candidates() {
    local iface=$1 idx=$2 caps rows
    [ -r "$HNC_DIR/bin/hnc_capability_read.sh" ] || return 0
    . "$HNC_DIR/bin/hnc_capability_read.sh" || return 1
    caps=$(hnc_cap_read "$iface" "$idx" 0 tc) || return 0
    set -- $caps
    [ "$1" = true ] && [ "$4" = police ] || return 0
    rows=$(sh "$HNC_DIR/bin/tc_restore_plan.sh" "$iface" --repairs-app) || return 1
    printf '%s\n' "$rows" | awk '$1=="repair" && $6+0>0 && $8==1 && $9==0 {printf " %s/%s ",$2,$3}'
}

# 入口不能沿用转给另一设备或仅在宽限期的源地址。对比时用所有实时
# 地址，不受下行选择器容量或另一台设备溢出的影响。
v6_sync_police() {
    local iface=$1 idx=$2 cid=$3 mid=$4 mac=$5 live=$6 rows marker dump
    marker="$HNC_DIR/run/tc_police_$iface.$idx.$cid"
    if [ ! -f "$marker" ]; then
        [ "$8" = 0 ] && [ -s "$HNC_DIR/run/capabilities.json" ] || return 0
        case "$live" in "1 "*|"2 "*) ;; *) return 0 ;; esac
        if [ -z "${V6_POLICE_ELIGIBLE+x}" ]; then
            rows=$(v6_police_candidates "$iface" "$idx") || return 1
            V6_POLICE_ELIGIBLE=$rows
        fi
        case "$V6_POLICE_ELIGIBLE" in *" $mac/$mid "*) ;; *) return 0 ;; esac
    else
        if [ -z "${V6_POLICE_DUMP+x}" ]; then
            dump=$(tc_ingress_rules "$iface") || return 1
            V6_POLICE_DUMP=$dump
        fi
        rows=$(tc_police_rows "$cid" "$marker" "$V6_POLICE_DUMP") || return 1
        if [ "$7" = 8 ]; then live=$(v6_merge "$mac" "" 0 all_live) || return 1; fi
        if printf '%s\n' "$rows" | awk -v live="$live" '
            BEGIN{n=split(live,v,"\n"); for(i=1;i<=n;i++)if(split(v[i],a," ")==4 && a[1]>0)want["/" a[4]]=1}
            $2=="ipv6" && $3=="u32"{k="/" $4; if(!(k in want))bad=1;delete want[k]}
            END{for(k in want)bad=1;exit bad+0}'; then
            return 0
        fi
    fi
    tc_lock_verify && tc_ifindex "$iface" "$idx" &&
        sh "$HNC_DIR/bin/tc_manager.sh" set_uplink_police "$iface" "$mid" --refresh "$idx" "$mac" >> "$LOG" 2>&1
}

# 宽限到期只赋予复核权限。等待双锁期间可能重启热点或撤销规则，
# 必须仍是看门狗确认的同一热点会话。会话号是十进制纳秒串。
v6_recheck_current() {
    local state session
    [ ! -e "$HNC_DIR/data/hnc.paused" ] &&
        state=$(tc_marker_value "$HNC_DIR/run/hnc_state") && [ "$state" = "ACTIVE:$1" ] &&
        session=$(tc_app_hotspot_session "$HNC_DIR/run") && [ "$session" != - ] &&
        [ "$session" = "$HNC_V6_RECHECK_SESSION" ]
}

sync_one() {
    local mac=$1 iface=$2 expect=${3:-} require=${4:-} snap mid cid idx ifb ing=0
    local review=${5:-} saved
    local prev_mark prev_idx prev_ifb prev_ap prev_iface prev_list now merged targets header apidx ifb_now merge_rc=0
    _v6_valid_mac "$mac" && tc_valid_iface "$iface" || return 1
    case "$mac" in *[A-F]*) mac=$(printf '%s' "$mac" | tr 'A-F' 'a-f') || return 1 ;; esac
    snap="$SNAP_DIR/$mac"
    mid=$(v6_current_mid "$mac") || return 1
    [ -z "$expect" ] || [ "$expect" = "$mid" ] || return 1
    if [ -n "$review" ]; then
        [ -n "$mid" ] && [ -f "$snap" ] && [ ! -L "$snap" ] &&
            IFS= read -r saved < "$snap" && [ "$saved" = "$review" ] &&
            v6_recheck_current "$LIMIT_PRIMARY" || return 1
    fi
    if [ -z "$mid" ]; then
        [ -f "$snap" ] || return 0
        clear_one "$mac" "$iface"
        return $?
    fi
    cid=$mid; [ "$mid" != 1 ] || cid=100
    if [ "$_cmd" != sync_target ]; then
        v6_read_snapshot "$snap" || return 1
        if [ -n "$review" ] && [ -n "$LIMIT_PORTS" ]; then v6_batch_ports "$iface" || return 1; fi
        iface=$(v6_device_port "$mac" "$cid" "$iface" "$mid") || return 1
        if [ "${V6_POLICE_IFACE:-}" != "$iface" ]; then
            unset V6_POLICE_DUMP V6_POLICE_ELIGIBLE
            V6_POLICE_IFACE=$iface
        fi
    fi
    [ -n "$review" ] || v6_read_neighbors "$iface" || return 1
    idx=$(v6_class_index "$iface" "$cid") || return 1
    ifb=$(v6_class_index "$IFB_IFACE" "$cid") || return 1
    case "$require" in
        native_up|native_queue)
            v6_native_leaf "$mac" "$iface" "$mid" "$cid" "$idx" "$ifb" "$require"
            return $? ;;
    esac
    [ "$_cmd" != sync_target ] || v6_read_snapshot "$snap" || return 1
    [ "$ifb" = 0 ] || ing=1
    if [ -n "$review" ]; then
        # 其他设备执行过同步时，之前缓存的邻居可能已经回来。
        V6_NEIGH_IFACE=""
        v6_read_neighbors "$iface" && [ "$V6_NEIGH_INDEX" != 0 ] || return 1
    fi
    # queue 仅用于双向队列。常规限速仍允许任一方向无设备类。
    if [ "$require" = queue ]; then [ "$idx" != 0 ] && [ "$ing" = 1 ] || return 1; fi
    # ifindex 表示下行设备类归属，纯上行时其值必须仍为 0。额外记下
    # 热点本身的代次，避免仅因 IFB 没换就沿用上一轮热点的地址。
    apidx=$V6_NEIGH_INDEX
    [ "$idx" = 0 ] || [ "$idx" = "$apidx" ] || return 1
    header="#hnc_v6 iface=$iface mark=$mid ing=$ing ifindex=$idx ifbindex=$ifb"
    if [ "$idx" = 0 ] && [ "$ing" = 1 ] && [ "$apidx" != 0 ]; then header="$header apindex=$apidx"; fi
    [ -z "$review" ] || [ "$review" = "$header" ] || return 1
    if [ "$prev_idx" != 0 ]; then prev_ap=$prev_idx; fi
    # 第一次安装与全量收尾之间可能换代或丢失设备类。纯 IPv6 上行
    # 没有 IPv4 兜底，最终回读必须仍归属于刚刚核实的设备和接口。
    if [ "$require" = recheck_up ]; then
        [ "$prev_iface:$prev_mark:$prev_ap:$prev_ifb" = "$iface:$mid:$apidx:$ifb" ] || return 1
    fi
    # 没有此设备的上传类不代表 IFB 换代。只有旧快照确有代次才需补查。
    ifb_now=$ifb
    if [ "$ifb" = 0 ] && [ -n "$prev_ifb" ] && [ "$prev_ifb" != 0 ]; then
        ifb_now=$(tc_ifindex "$IFB_IFACE") || ifb_now=0
    fi
    if { [ -n "$prev_iface" ] && [ "$prev_iface" != "$iface" ]; } ||
        { [ -n "$prev_mark" ] && [ "$prev_mark" != "$mid" ]; } ||
        { [ -n "$prev_ap" ] && [ "$prev_ap" != "$apidx" ]; } ||
        { [ "$prev_idx" = 0 ] && [ -z "$prev_ap" ]; } ||
        { [ "$idx" = 0 ] && { [ "$apidx" = 0 ] || [ -z "$prev_ap" ]; }; } ||
        { [ -n "$prev_ifb" ] && [ "$prev_ifb" != 0 ] && [ "$prev_ifb" != "$ifb_now" ]; }; then
        prev_list=""
    fi
    now=$(v6_now) || return 1
    merged=$(v6_merge "$mac" "$prev_list" "$now") || merge_rc=$?
    case "$merge_rc" in
        0) ;;
        8)
            # 交互设置不得先写半套再宣称成功。周期与恢复按上限维护，
            # 恢复在所有方向读回后另行报告部分生效。
            log_error "$mac: active v6 addresses exceed $V6_MAX_ADDRS"
            [ "$_cmd" != sync_target ] || [ "$require" = restore_up ] || return 1
            V6_PARTIAL=1 ;;
        *) return 1 ;;
    esac
    targets=$(printf '%s\n' "$merged" | awk 'NF==4 {print $4,$3}') || return 1
    case "$require" in
        up|restore_up|recheck_up)
            [ "$ing" = 1 ] && [ "$apidx" != 0 ] || return 1
            if ! printf '%s\n' "$merged" | grep -Eq '^[12] '; then
                # 仅首次重放可以和原来一样等待设备上线。收尾时丢了
                # 实时源则重放结果无效，不能把宽限项当成在线证明。
                [ "$require" != restore_up ] || return 9
                return 1
            fi ;;
    esac
    [ "$apidx" = 0 ] || tc_ifindex "$iface" "$apidx" || return 1
    [ -z "$review" ] || v6_recheck_current "$LIMIT_PRIMARY" || return 1
    v6_batch_current || return 1
    if [ -n "$prev_mark" ] && [ "$prev_mark" != "$mid" ]; then
        v6_retire "$mac" "${prev_iface:-$iface}" "$prev_mark" "$prev_idx" "$prev_ifb" || return 1
    elif [ -n "$prev_iface" ] && [ "$prev_iface" != "$iface" ]; then
        v6_clear_direction "$prev_iface" "$prev_idx" "$cid" || return 1
    fi
    if [ "${_HNC_TC_PARENT:-}" = 0 ] && [ "$_cmd" != sync_target ]; then
        v6_sync_police "$iface" "$apidx" "$cid" "$mid" "$mac" "$merged" "$merge_rc" "$ifb" || return 1
    fi
    v6_commit_filters "$iface" "$idx" "$cid" "$targets" &&
        v6_commit_filters "$IFB_IFACE" "$ifb" "$cid" "$targets" &&
        v6_commit_marks "$mid" "$targets" && tc_lock_verify || return 1
    [ "$apidx" = 0 ] || tc_ifindex "$iface" "$apidx" || return 1
    [ "$ifb" = 0 ] || tc_ifindex "$IFB_IFACE" "$ifb" || return 1
    [ -z "$review" ] || v6_recheck_current "$LIMIT_PRIMARY" || return 1
    v6_batch_current && v6_save_snapshot "$snap" "$header" "$merged"
}

sync_macs() {
    local iface=$1 mac rc=0 review owner header
    shift
    tc_valid_iface "$iface" || return 1
    if [ -n "${HNC_V6_RECHECK:-}" ]; then
        . "${0%/*}/app_tree_ownership.sh" || return 1
    fi
    for mac in "$@"; do
        if ! _v6_valid_mac "$mac"; then log "WARN: sync_macs: bad mac"; rc=1; continue; fi
        review=""
        if [ -n "${HNC_V6_RECHECK:-}" ]; then
            # 一批允许夹带独立的新地址事件，只对到期任务校验原快照头。
            while read -r owner header; do
                if [ "$owner" = "$mac" ]; then review=$header; break; fi
            done <<EOF
$HNC_V6_RECHECK
EOF
        fi
        sync_one "$mac" "$iface" "" "" "$review" || { log_error "failed to sync $mac on $iface"; rc=1; }
    done
    return "$rc"
}

sync_all() {
    local iface=$1 needed=${2:-} mac mid f require rc=0
    tc_valid_iface "$iface" || return 1
    if [ -n "$needed" ]; then
        printf '%s\n' "$V6_DEVICES" | awk -v needed="$needed" '
            NF==2 {present[$1 "/" $2]=1}
            END {n=split(needed,a," "); for(i=1;i<=n;i++)if(!present[a[i]])exit 1}' || return 1
    fi
    while read -r mac mid; do
        [ -n "$mac" ] || continue
        case " $needed " in *" $mac/$mid "*) require=recheck_up ;; *) require="" ;; esac
        sync_one "$mac" "$iface" "$mid" "$require" || { log_error "failed to sync $mac on $iface"; rc=1; }
    done <<EOF
$V6_DEVICES
EOF
    for f in "$SNAP_DIR"/*; do
        [ -f "$f" ] || continue
        mac=${f##*/}
        _v6_valid_mac "$mac" || continue
        mid=$(v6_current_mid "$mac") || return 1
        [ -z "$mid" ] || continue
        clear_one "$mac" "$iface" || { log_error "failed to clear $mac on $iface"; rc=1; }
    done
    return "$rc"
}

# 只有同代全量同步成功才能改变本接口的容量状态。保持 tc_action.lock
# 到原子提交结束，保留其它接口和其它原因，状态未变化时不写盘。
v6_capacity_status() {
    local iface=$1 idx=$2 file="$HNC_DIR/run/tc_restore_partial"
    local old="" next key="$1 0 ipv6_capacity" size="" latest
    tc_regular_or_missing "$file" || return 1
    if [ -f "$file" ]; then
        size=$(stat -c %s "$file") && [ "$size" -le 65536 ] && old=$(cat "$file") || return 1
    elif [ "$V6_PARTIAL" = 0 ]; then
        return 0
    fi
    next=$(printf '%s\n' "$old" | awk -v key="$key" -v partial="$V6_PARTIAL" '
        $0==key {if(partial && !seen++)print;next}
        NF {print}
        END {if(partial && !seen)print key}') || return 1
    [ "$old" != "$next" ] || return 0
    # 与 HTTPD 共用 64 KiB 上限。热点切换或服务清理可能在 TC 锁外
    # 接管这份文件，不能用本轮旧值覆盖另一位写入者的降级信息。
    [ "${#next}" -lt 65536 ] && [ "$idx" != 0 ] &&
        [ "$(sh "$HNC_DIR/bin/device_detect.sh" iface 2>/dev/null)" = "$iface" ] &&
        tc_ifindex "$iface" "$idx" && tc_regular_or_missing "$file" || return 1
    if [ -n "$size" ]; then
        [ "$size" = "$(stat -c %s "$file")" ] && latest=$(cat "$file") && [ "$latest" = "$old" ] || return 1
    else
        [ ! -e "$file" ] || return 1
    fi
    tc_lock_verify || return 1
    if [ -n "$next" ]; then tc_save_marker "$file" "$next"; else rm -f "$file"; fi
}

show_status() {
    local iface _v6_root _v6_ver="" _mp
    _v6_root=$(CDPATH='' cd -P -- "$(dirname -- "$0")/.." 2>/dev/null && pwd -P)
    for _mp in "${_v6_root:+$_v6_root/module.prop}" "$HNC_DIR/module.prop" "/data/adb/modules/hotspot_net_ctl/module.prop"; do
        [ -n "$_mp" ] && [ -f "$_mp" ] || continue
        _v6_ver=$(sed -n '/^version=/{s/^version=//p;q;}' "$_mp" 2>/dev/null | tr -d ' \t\r\n"')
        [ -n "$_v6_ver" ] && break
    done
    iface=$(sh "$HNC_DIR/bin/device_detect.sh" iface 2>/dev/null)
    echo "=== HNC ${_v6_ver:+$_v6_ver }v6 sync status ==="
    echo "iface: $iface"
    echo "snap dir: $SNAP_DIR"
    echo ""

    local devices
    devices=$(list_marked_devices) || { echo "(HNC_MARK unreadable)"; return 1; }
    if [ -z "$devices" ]; then
        echo "(no marked devices)"
        return 0
    fi

    echo "$devices" | while read -r mac mark_hex; do
        [ -z "$mac" ] && continue
        local mark_id
        mark_id=$(hnc_parse_mid_from_mark "$mark_hex" 2>/dev/null) || continue
        local prio=$((PRIO_BASE + mark_id))
        echo "----------------------------------------"
        echo "Device $mac"
        echo "  mark_id=$mark_id (mark=$mark_hex) prio=$prio"
        local addrs
        if ! addrs=$(get_v6_addrs "$mac" "$iface"); then
            echo "  active v6 addresses: unavailable"
        elif [ -z "$addrs" ]; then
            echo "  active v6 addresses: (none)"
        else
            echo "  active v6 addresses:"
            echo "$addrs" | sed 's/^/    /'
        fi
        local fcount cid=$mark_id rows
        [ "$mark_id" != 1 ] || cid=100
        if rows=$(tc_v6_rows "$iface" "$cid"); then
            fcount=$(printf '%s\n' "$rows" | awk 'NF==2{n++}END{print n+0}')
        else
            fcount=unavailable
        fi
        echo "  egress filters on $iface: $fcount"
    done
}

# ─── 命令分发 ────────────────────────────────────────────────
_cmd=${1:-sync}
LIMIT_PORTS=""
case "$_cmd" in
    status) show_status; exit $? ;;
    sync|sync_all|sync_one|sync_macs|sync_target|clear) ;;
    *) echo "Usage: v6_sync.sh {sync|sync_one MAC|sync_macs MAC...|sync_target MAC IFACE MID [up|queue]|clear MAC|status}"; exit 1 ;;
esac
case "$V6_GRACE:$V6_MAX_ADDRS" in *[!0-9:]*|:*|*:) exit 1 ;; esac
[ "$V6_MAX_ADDRS" -gt 0 ] && [ "$V6_MAX_ADDRS" -le 256 ] || exit 1
mkdir -p "$SNAP_DIR" || exit 1
# 与 native restore 的顺序一致。若由 tc_manager 发起，沿用父进程锁。
tc_lock_enter v6_sync || exit 12
trap 'v6_unlock' EXIT
trap 'exit 130' INT TERM
if [ "$_cmd" = sync_target ] && [ "${5:-}" = queue ]; then
    _v6_valid_mac "$2" && v6_read_neighbors "$3" || exit 1
    case "$4" in [1-9]|[1-9][0-9]) ;; *) exit 1 ;; esac
    if v6_queue_ipv4_only "$2" "$3" "$4"; then tc_lock_verify; exit $?; fi
fi
v6_lock || { log "WARN: v6_sync.lock busy"; exit 11; }
v6_load_devices || { log_error "HNC_MARK missing or ambiguous"; exit 1; }
if [ "$_cmd" = sync_target ]; then
    case "${5:-}" in
        restore_up) case "${_HNC_TC_PARENT:-}:$_HNC_TC_OWNER" in 1:*" restore "*) ;; *) exit 1 ;; esac ;;
        native_up|native_queue)
            case "${_HNC_TC_PARENT:-}:$_HNC_TC_OWNER" in 1:*" restore_v6_leaf "*) ;; *) exit 1 ;; esac ;;
    esac
    sync_one "$2" "$3" "$4" "${5:-}"
    exit $?
fi
active_iface=$(sh "$HNC_DIR/bin/device_detect.sh" iface 2>/dev/null)
if [ "$_cmd" != clear ]; then v6_batch_ports "$active_iface" || exit 1; fi
case "$_cmd" in
    sync|sync_all)
        if [ "${2:-}" = restore ]; then
            [ -z "${3:-}" ] || [ "$active_iface" = "$3" ] || exit 1
            sync_all "$active_iface" "${4:-}" || exit 1
            [ "$V6_PARTIAL" = 0 ] || exit 8
        else
            active_idx=$(tc_ifindex "$active_iface") || active_idx=0
            sync_all "$active_iface" && v6_capacity_status "$active_iface" "$active_idx" || exit 1
        fi ;;
    sync_one) sync_one "$2" "$active_iface" ;;
    sync_macs) shift;sync_macs "$active_iface" "$@" ;;
    clear) clear_one "$2" "$active_iface" ;;
esac
