#!/system/bin/sh
# TC 加速调优只保留当前内核、本次网卡实例的快照。先记原值再动手，恢复时
# 只回写仍保持 HNC 目标值的项目。系统/用户随后改过的设置，以新值为准。
umask 077
HNC_DIR=${HNC_DIR:-/data/local/hnc}
root=
if [ -n "${HNC_TEST_MODE:-}" ]; then
    # 常规单测没有模拟内核文件时绝不访问宿主节点。
    [ -n "${HNC_TUNING_ROOT:-}" ] || exit 0
    root=$HNC_TUNING_ROOT
fi
net="$root/sys/class/net"
state="$HNC_DIR/run/tc_tuning"
mode=${1:-}
case "$mode" in
    apply|perf-apply) [ ! -f "$HNC_DIR/data/hnc.paused" ] || exit 1 ;;
    restore|perf-restore) [ -d "$state" ] || exit 0 ;;
    *) exit 2 ;;
esac
boot=$(cat "$root/proc/sys/kernel/random/boot_id" 2>/dev/null)
case "$boot" in ''|*[!a-fA-F0-9-]*) exit 1 ;; esac
[ ! -L "$state" ] && [ ! -L "$state/$boot" ] && mkdir -p "$state/$boot" || exit 1
state="$state/$boot"
# TC 优先，性能模式遇到占用即让出。缺少 flock 的旧机保留原 TC 功能。
lock=
if command -v flock >/dev/null 2>&1; then
    lock="$state/tuning.lock"
    [ ! -L "$lock" ] && { [ ! -e "$lock" ] || [ -f "$lock" ]; } || exit 1
    exec 8>> "$lock"
    tries=0
    while ! flock -n -x 8 8>&8; do
        [ "$mode" != perf-apply ] && [ "$tries" -lt 10 ] || exit 11
        tries=$((tries+1))
        sleep 0.1 || exit 11
    done
elif [ "$mode" = perf-apply ]; then
    exit 13
fi
failed=0

save_original() {
    local tmp="$1.tmp.$$"
    [ ! -e "$tmp" ] && [ ! -L "$tmp" ] || return 1
    if ! printf '%s\n' "$2" > "$tmp" || ! mv -f "$tmp" "$1"; then
        rm -f "$tmp"
        return 1
    fi
}

# 只在持有调优锁时回收中断的性能队列快照。未知后缀不能冒充临时文件。
perf_cleanup_temps() {
    local rec key queue pid
    for rec in "$dir"/perf.rx-*; do
        [ -e "$rec" ] || [ -L "$rec" ] || continue
        [ -f "$rec" ] && [ ! -L "$rec" ] || return 1
        key=${rec##*/perf.rx-}
        case "$key" in
            *.tmp.*)
                queue=${key%%.tmp.*} pid=${key#*.tmp.}
                case "$queue" in ''|*[!0-9]*) return 1 ;; esac
                case "$pid" in ''|0*|*[!0-9]*) return 1 ;; esac
                case "$iface" in *[!a-zA-Z0-9_]*) return 1 ;; esac
                case "$idx" in 0*) return 1 ;; esac
                [ -n "$lock" ] && [ "$(stat -c %h "$rec" 2>/dev/null)" = 1 ] &&
                    rm -f "$rec" || return 1 ;;
            ''|*[!0-9]*) return 1 ;;
            *) [ "$mode" != perf-apply ] || return 1 ;;
        esac
    done
    return 0
}

# 按快照所属接口留标记。先确认标记成功，才能移除第三方已接管的队列记录。
perf_mark_changed() {
    [ ! -L "$dir/perf.changed" ] && mkdir -p "$dir/perf.changed" || return 1
    perf_changed=1
    # 确认底层 TC 的零掩码也已被改写时，一并归还该队列的控制权。
    if [ -n "${1:-}" ] && [ -f "$dir/$1" ] && [ ! -L "$dir/$1" ]; then
        same_instance && rm -f "$dir/$1" || return 1
    fi
    return 0
}

# 旧 rx-N 保留 TC 的原值，perf.rx-N 临时叠在上面，先退性能模式再退 TC。
# 系统 ff → TC 0 → 性能 70，关性能后恢复 0，停止 HNC 后再恢复 ff。
# 部分失败或进程被杀时记录保留到下一次清理，外部改动不覆盖。
perf_changed=0
rps_mask() {
    local value=$1
    case "$value" in ''|*[!0-9a-fA-F,]*|,*|*,|*,,*) return 1 ;; esac
    # 内核按 32 位分组输出；此轮只支持 CPU 0..31。
    while [ "${value#*,}" != "$value" ]; do
        case "${value%%,*}" in *[!0]*) return 1 ;; esac
        value=${value#*,}
    done
    case "$value" in ?????????*) return 1 ;; esac
    printf '%x' "$((0x$value))"
}

same_instance() {
    [ -n "$idx" ] && [ "$(cat "$net/$iface/ifindex" 2>/dev/null)" = "$idx" ]
}

perf_allowed() {
    same_instance && [ ! -f "$HNC_DIR/data/hnc.paused" ] &&
        [ ! -L "$HNC_DIR/data/perf_enabled" ] &&
        [ "$(cat "$HNC_DIR/data/perf_enabled" 2>/dev/null)" = 1 ] &&
        [ "$(cat "$net/$iface/operstate" 2>/dev/null)" = up ] &&
        [ "$(cat "$HNC_DIR/run/hnc_state" 2>/dev/null)" = "ACTIVE:$iface" ]
}

# 温控暂停、暂时离线或切换热点会归还快照。按实例保留最初的底层掩码，
# 只比较、不回写。这样重启后即使 TC 先接管也能识别暂停期间的外部调整。
perf_check_base() {
    local queue=$1 original=$2 first=0 base
    set -- "$dir"/perf.base."$queue".*
    if [ ! -e "$1" ] && [ ! -L "$1" ]; then
        [ "$mode" = perf-apply ] || return 0
        first=1
    fi
    if [ -f "$dir/$queue" ]; then
        [ ! -L "$dir/$queue" ] && read -r original < "$dir/$queue" || return 1
    fi
    base=$(rps_mask "$original") || return 1
    if [ "$first" = 1 ]; then
        mkdir "$dir/perf.base.$queue.$base" || return 1
    elif [ "$#" != 1 ] || [ ! -d "$1" ] || [ -L "$1" ]; then
        return 1
    elif [ "$1" != "$dir/perf.base.$queue.$base" ]; then
        perf_mark_changed || return 1
        return 12
    fi
    return 0
}

perf_write() {
    local queue=$1 node="$1/rps_cpus" record="$dir/perf.${1##*/}" now seen
    [ -d "$queue" ] && [ ! -L "$queue" ] && [ ! -L "$node" ] &&
        [ -w "$node" ] && [ -f "$node" ] && [ ! -e "$record" ] && [ ! -L "$record" ] || return 1
    now=$(cat "$node" 2>/dev/null) && seen=$(rps_mask "$now") || return 1
    if [ -f "$dir/${queue##*/}" ] && [ "$seen" != 0 ]; then
        perf_mark_changed "${queue##*/}" || return 1
        return 12
    fi
    perf_check_base "${queue##*/}" "$now" || return $?
    # 与已有目标相同也保留占位，防止随后的 TC apply 重置为零。
    save_original "$record" "$now $mask" || return 1
    [ "$seen" != "$mask" ] || return 0
    perf_allowed || { rm -f "$record"; return 1; }
    if [ "$(cat "$node" 2>/dev/null)" != "$now" ]; then
        # 尚未写入，即便外部刚好改成目标掩码，也不能据此回写原值。
        rm -f "$record" && perf_mark_changed || return 1
        return 12
    fi
    printf '%s\n' "$mask" 2>/dev/null > "$node" &&
        [ "$(rps_mask "$(cat "$node" 2>/dev/null)")" = "$mask" ] && same_instance
}

perf_undo() {
    local record=$1 queue node now original target more before seen
    queue=${record##*/perf.}
    case "${queue#rx-}" in ''|*[!0-9]*) return 1 ;; esac
    node="$net/$iface/queues/$queue/rps_cpus"
    [ -f "$record" ] && [ ! -L "$record" ] &&
        read -r original target more < "$record" && [ -z "$more" ] || return 1
    before=$(rps_mask "$original") && [ "$(rps_mask "$target")" = "$target" ] || return 1
    # TC 可能在性能模式生效之后才接管，此时先退到 TC 的目标。
    if [ -f "$dir/$queue" ]; then before=0; original=0; fi
    [ -f "$node" ] && [ ! -L "$node" ] && [ ! -L "${node%/*}" ] && same_instance || return 1
    now=$(cat "$node" 2>/dev/null) && seen=$(rps_mask "$now") || return 1
    if [ "$seen" = "$target" ]; then
        if [ "$before" != "$target" ]; then
            same_instance && [ "$(cat "$node" 2>/dev/null)" = "$now" ] &&
                printf '%s\n' "$original" 2>/dev/null > "$node" &&
                [ "$(rps_mask "$(cat "$node" 2>/dev/null)")" = "$before" ] && same_instance || return 1
        fi
    elif [ "$seen" != "$before" ]; then
        perf_mark_changed "$queue" || return 1
    fi
    rm -f "$record"
}

# 同名重建、接口删除和改名的处理不同。只有旧 ifindex 确认已经消失
# 才能丢弃快照。只在有待恢复记录且原接口不匹配时枚举，正常路径不扫网卡。
old_instance_gone() {
    local dev other
    [ -r "$net" ] && [ -x "$net" ] || return 1
    for dev in "$net"/*; do
        [ "$dev" != "$net/*" ] || break
        read -r other 2>/dev/null < "$dev/ifindex" || return 1
        case "$other" in ''|0|*[!0-9]*|"$idx") return 1 ;; esac
    done
    return 0
}

# 先退性能模式再退 TC。只处理当前模式拥有的、名称明确的普通文件。
# 不可读的接口或队列保留到下次恢复，其他模块的记录不参与清理。
undo_queue_records() {
    local rec current key queue gone
    for dir in "$state"/if.*; do
        [ -d "$dir" ] && [ ! -L "$dir" ] || continue
        iface=${dir##*/if.}
        iface=${iface%.*}
        idx=${dir##*.}
        case "$iface" in ''|.|..|*[!a-zA-Z0-9_.-]*) failed=1; continue ;; esac
        case "$idx" in ''|0|*[!0-9]*) failed=1; continue ;; esac
        perf_cleanup_temps || failed=1
        if [ "$mode" = perf-restore ]; then
            set -- "$dir"/perf.rx-*
        else
            set -- "$dir"/perf.rx-* "$dir"/rx-* "$dir"/mtu "$dir"/feature.*
        fi
        gone=
        for rec in "$@"; do
            [ -e "$rec" ] || continue
            key=${rec##*/}
            queue=
            case "$key" in
                mtu|feature.sg|feature.gso|feature.tso|feature.gro|feature.lro|feature.rxvlan|feature.txvlan) ;;
                rx-*|perf.rx-*)
                    queue=${key#perf.}
                    case "${queue#rx-}" in ''|*[!0-9]*) continue ;; esac ;;
                *) continue ;;
            esac
            [ -f "$rec" ] && [ ! -L "$rec" ] || { failed=1; continue; }
            if [ -z "$gone" ]; then
                gone=0
                if [ ! -e "$net/$iface" ] && [ ! -L "$net/$iface" ]; then
                    gone=1
                else
                    read -r current 2>/dev/null < "$net/$iface/ifindex" || { failed=1; break; }
                    case "$current" in ''|0|*[!0-9]*) failed=1; break ;; esac
                    [ "$current" = "$idx" ] || gone=1
                fi
                [ "$gone" = 0 ] || old_instance_gone || { failed=1; break; }
            fi
            if [ "$gone" = 1 ]; then
                rm -f "$rec" || failed=1
            elif [ -n "$queue" ]; then
                if [ -x "$net/$iface/queues" ] && [ ! -e "$net/$iface/queues/$queue" ] &&
                   [ ! -L "$net/$iface/queues/$queue" ] && same_instance; then
                    rm -f "$rec" || failed=1
                elif [ "$key" != "$queue" ]; then
                    perf_undo "$rec" || failed=1
                elif [ ! -d "$net/$iface/queues/$queue" ]; then
                    failed=1
                fi
            fi
        done
        if [ "$gone" = 1 ]; then rmdir "$dir" 2>/dev/null || :; fi
    done
}

case "$mode" in
    perf-apply)
        iface=$2 idx=$3 mask=$4
        case "$iface" in wlan*|ap*|softap*|swlan*|wigig*) ;; *) exit 2 ;; esac
        case "$iface" in *[!a-zA-Z0-9_]*) exit 2 ;; esac
        case "$idx" in ''|0*|*[!0-9]*) exit 2 ;; esac
        case "$mask" in ''|0*|*[!0-9a-f]*|?????????*) exit 2 ;; esac
        perf_allowed || exit 1
        dir="$state/if.$iface.$idx"
        [ ! -L "$dir" ] && mkdir -p "$dir" || exit 1
        perf_cleanup_temps || exit 1
        [ ! -e "$dir/perf.changed" ] && [ ! -L "$dir/perf.changed" ] || exit 12
        set -- "$net/$iface"/queues/rx-*
        [ -d "$1" ] && [ "$#" -le 64 ] || exit 1
        for q in "$@"; do
            case "${q##*/rx-}" in ''|*[!0-9]*) exit 1 ;; esac
            perf_write "$q" || exit $?
        done
        exit 0 ;;
    perf-restore|restore)
        undo_queue_records
        if [ "$mode" = perf-restore ]; then
            [ "$failed" = 0 ] || exit 1
            [ "$perf_changed" = 0 ] || exit 12
            exit 0
        fi ;;
esac

# RPS 可能把 0 补齐为 00000000,00000000。
is_target() {
    if [ "$1" = rps ]; then
        case "$2" in ''|*[!0,]*) return 1 ;; *) return 0 ;; esac
    fi
    [ "$2" = "$3" ]
}

tune_node() {
    local kind=$1 node=$2 record=$3 target=$4 current wanted after
    if [ "$mode" = apply ]; then
        [ ! -f "$record" ] && [ -w "$node" ] || return 0
    else
        [ -f "$record" ] || return 0
    fi
    current=$(cat "$node" 2>/dev/null) || { [ "$mode" = restore ] && failed=1; return; }
    if [ "$mode" = apply ]; then
        if [ "$kind" = rps ]; then
            perf_check_base "${record##*/}" "$current" || { [ "$?" = 12 ] || failed=1; return; }
        fi
        is_target "$kind" "$current" "$target" && return 0
        case "$kind" in
            bool) case "$current" in 0|1) ;; *) return 0 ;; esac ;;
            mtu) [ "$current" -gt 1500 ] 2>/dev/null || return 0 ;;
            rps) case "$current" in ''|*[!0-9a-fA-F,]*) return 0 ;; esac ;;
        esac
        save_original "$record" "$current" || { failed=1; return; }
        wanted=$target
    else
        if ! is_target "$kind" "$current" "$target"; then
            rm -f "$record"
            return 0
        fi
        wanted=$(cat "$record" 2>/dev/null)
        case "$wanted" in ''|*[!0-9a-fA-F,]*) failed=1; return ;; esac
    fi
    case "$kind" in mtu|rps) same_instance || { failed=1; return; } ;; esac
    if [ "$kind" = rps ]; then
        after=$(cat "$node" 2>/dev/null) || {
            [ "$mode" = apply ] && rm -f "$record"
            failed=1
            return
        }
        if [ "$after" != "$current" ] && { [ "$mode" = apply ] || ! is_target "$kind" "$after" "$target"; }; then
            rm -f "$record" || { failed=1; return; }
            perf_check_base "${record##*/}" "$after" || { [ "$?" = 12 ] || failed=1; }
            return
        fi
    fi
    if [ "$kind" = mtu ]; then
        "${IP_BIN:-ip}" link set dev "$iface" mtu "$wanted" 2>/dev/null
    else
        printf '%s\n' "$wanted" 2>/dev/null > "$node"
    fi
    after=$(cat "$node" 2>/dev/null) || { failed=1; return; }
    if [ "$mode" = restore ]; then
        if [ "$after" = "$wanted" ]; then rm -f "$record"; else failed=1; fi
    elif ! is_target "$kind" "$after" "$target"; then
        rm -f "$record"
    fi
}

# 一次获取全部开关再批量写入，避免关闭 SG 间接禁用 TSO 后才记录 TSO。
features() {
    ethtool -k "$iface" 2>/dev/null | awk '
        BEGIN {
            name["generic-receive-offload:"]="gro"; name["generic-segmentation-offload:"]="gso"
            name["tcp-segmentation-offload:"]="tso"; name["large-receive-offload:"]="lro"
            name["scatter-gather:"]="sg"; name["rx-vlan-offload:"]="rxvlan"; name["tx-vlan-offload:"]="txvlan"
        }
        ($1 in name) && $3=="" && ($2=="on" || $2=="off") { printf "%s=%s ", name[$1], $2 }
    '
}
tune_features() {
    local key flags record keys="" target
    if [ "$mode" = restore ]; then
        set -- "$dir"/feature.*
        [ -f "$1" ] || return 0
    fi
    flags=" $(features)"
    set --
    for key in sg gso tso gro lro rxvlan txvlan; do
        record="$dir/feature.$key"
        if [ "$mode" = apply ]; then
            [ ! -f "$record" ] || continue
            case "$flags" in *" $key=on "*) ;; *) continue ;; esac
            save_original "$record" on || { failed=1; continue; }
            target=off
        else
            [ -f "$record" ] || continue
            case "$flags" in
                *" $key=on "*) rm -f "$record"; continue ;;
                *" $key=off "*) ;;
                *) failed=1; continue ;;
            esac
            target=on
        fi
        set -- "$@" "$key" "$target"
        keys="$keys $key"
    done
    [ "$#" -gt 0 ] || return 0
    same_instance || { failed=1; return; }
    ethtool -K "$iface" "$@" >/dev/null 2>&1
    flags=" $(features)"
    for key in $keys; do
        case "$flags" in
            *" $key=on "*) rm -f "$dir/feature.$key" ;;
            *" $key=off "*) [ "$mode" = restore ] && failed=1 ;;
            *) failed=1 ;;
        esac
    done
}

tune_iface() {
    local q rec original target more
    tune_features
    same_instance || { failed=1; return; }
    for q in "$net/$iface"/queues/rx-*; do
        [ -d "$q" ] || continue
        if [ "$mode" = apply ] && { [ -e "$dir/perf.changed" ] || [ -L "$dir/perf.changed" ]; }; then
            continue
        fi
        # 性能模式正常接管时不可重置，未恢复的失败记录也要保留。
        rec="$dir/perf.${q##*/}"
        if [ -e "$rec" ]; then
            if [ "$mode" = apply ] && [ ! -e "$dir/${q##*/}" ] &&
               [ -f "$rec" ] && [ ! -L "$rec" ] && read -r original target more < "$rec" &&
               [ -z "$more" ] && rps_mask "$original" >/dev/null &&
               ! is_target rps "$original" 0 &&
               [ "$(rps_mask "$(cat "$q/rps_cpus" 2>/dev/null)")" = "$target" ]; then
                save_original "$dir/${q##*/}" "$original" || failed=1
            fi
            continue
        fi
        tune_node rps "$q/rps_cpus" "$dir/${q##*/}" 0
    done
    tune_node mtu "$net/$iface/mtu" "$dir/mtu" 1500
}
if [ "$mode" = apply ]; then
    iface=$2
    case "$iface" in ''|.|..|*[!a-zA-Z0-9_.-]*) exit 1 ;; esac
    idx=$(cat "$net/$iface/ifindex" 2>/dev/null)
    case "$idx" in ''|0|*[!0-9]*) exit 1 ;; esac
    dir="$state/if.$iface.$idx"
    [ ! -L "$dir" ] && mkdir -p "$dir" || exit 1
    tune_iface
else
    for dir in "$state"/if.*; do
        [ -d "$dir" ] && [ ! -L "$dir" ] || continue
        iface=${dir##*/if.}
        iface=${iface%.*}
        idx=${dir##*.}
        case "$iface" in ''|.|..|*[!a-zA-Z0-9_.-]*) continue ;; esac
        case "$idx" in ''|0|*[!0-9]*) continue ;; esac
        # 不对同名重建的接口应用旧调优。
        [ -d "$net/$iface" ] || continue
        current=$(cat "$net/$iface/ifindex" 2>/dev/null) || { failed=1; continue; }
        [ "$idx" = "$current" ] && tune_iface
    done
fi
tune_node bool "$root/proc/sys/net/netfilter/nf_fastroute" "$state/fast" 0
tune_node bool "$root/proc/sys/net/rmnet/nf_hook_enable" "$state/hook" 0
tune_node bool "$root/sys/kernel/hnk/nf_conntrack_skip" "$state/skip" 0
tune_node bool "$root/proc/sys/net/netfilter/nf_conntrack_acct" "$state/acct" 1
exit "$failed"
