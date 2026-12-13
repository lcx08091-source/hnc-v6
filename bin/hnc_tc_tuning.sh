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
    apply) [ ! -f "$HNC_DIR/data/hnc.paused" ] || exit 1 ;;
    restore) [ -d "$state" ] || exit 0 ;;
    *) exit 2 ;;
esac
boot=$(cat "$root/proc/sys/kernel/random/boot_id" 2>/dev/null)
case "$boot" in ''|*[!a-fA-F0-9-]*) exit 1 ;; esac
state="$state/$boot"
failed=0

save_original() {
    printf '%s\n' "$2" > "$1.tmp.$$" && mv -f "$1.tmp.$$" "$1"
}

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
    local q
    tune_features
    for q in "$net/$iface"/queues/rx-*; do
        [ -d "$q" ] || continue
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
    mkdir -p "$dir" || exit 1
    tune_iface
else
    for dir in "$state"/if.*; do
        [ -d "$dir" ] || continue
        iface=${dir##*/if.}
        iface=${iface%.*}
        idx=${dir##*.}
        # 同名重建后不再拥有原网卡，内核已自动回收旧接口状态。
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
