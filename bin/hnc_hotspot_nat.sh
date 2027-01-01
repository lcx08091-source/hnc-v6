#!/system/bin/sh
# 仅在请求开启本地 SoftAP 后使用。转发与原生网络共享由 Android 管理。
# 修改前先记录操作意图。仅凭地址匹配或无标记的 MASQUERADE 规则不能判定归属。
umask 077
HNC_DIR=${HNC_DIR:-/data/local/hnc}
run="$HNC_DIR/run"
owner="$run/hotspot_nat.owner"
forward=/proc/sys/net/ipv4/ip_forward
if [ "${HNC_TEST_MODE:-}" = 1 ]; then
    forward=${HNC_HOTSPOT_FORWARD:-$forward}
else
    export PATH=/system/bin:/system/xbin:/vendor/bin:/data/local/hnc/bin:$PATH
    unset HNC_SYS_NET
fi
export HNC_DIR
log_error() { printf '[hotspot NAT] %s\n' "$*" >> "$HNC_DIR/logs/hotspot.log"; }
[ ! -L "$run" ] && [ -d "$run" ] || exit 1
[ -f "$HNC_DIR/bin/tc_ownership.sh" ] && [ ! -L "$HNC_DIR/bin/tc_ownership.sh" ] || exit 1
. "$HNC_DIR/bin/tc_ownership.sh"

[ -f "$HNC_DIR/bin/hnc_compat.sh" ] && [ ! -L "$HNC_DIR/bin/hnc_compat.sh" ] || exit 1
HNC_COMPAT_LIB=1 . "$HNC_DIR/bin/hnc_compat.sh"

# 仅接受一个完全落在 RFC 1918 或 RFC 6598 指定范围内的网段。
# 拒绝多个地址、非法掩码以及 /31 和 /32 前缀。
hs_prefix() {
    LC_ALL=C awk '
    NF{n++;cidr=$1}
    END{
        if(n!=1 || split(cidr,s,"/")!=2 || split(s[1],o,".")!=4 || s[2]!~/^[1-9][0-9]?$/) exit 1
        p=s[2]+0
        for(i=1;i<=4;i++){
            if(o[i]!~/^[0-9]+$/ || length(o[i])>3 || o[i]+0>255 || o[i]~/^0[0-9]/) exit 1
            addr=addr*256+o[i]
        }
        if(p>30 || !((o[1]==10 && p>=8) || (o[1]==172 && o[2]>=16 && o[2]<=31 && p>=12) ||
          (o[1]==192 && o[2]==168 && p>=16) || (o[1]==100 && o[2]>=64 && o[2]<=127 && p>=10))) exit 1
        block=1; for(i=p;i<32;i++) block*=2
        net=int(addr/block)*block
        printf "%d.%d.%d.%d/%d\n",int(net/16777216),int(net/65536)%256,int(net/256)%256,net%256,p
    }'
}
hs_address() {
    local rows
    rows=$(ip -4 -o addr show dev "$1" 2>/dev/null) || rows=$(ip -4 addr show dev "$1" 2>/dev/null) || return 1
    printf '%s\n' "$rows" | awk '{for(i=1;i<NF;i++) if($i=="inet") print $(i+1)}' | hs_prefix
}
hs_iface() {
    tc_valid_iface "$1" && [ "${#1}" -le 15 ] && [ "$1" != lo ]
}
hs_field() { sh "$HNC_DIR/bin/hnc_json" get-top "$run/iface_detect.json" "$1" 2>/dev/null; }
hs_local_ap() {
    local active method defaults locals file_tag iface detected vpn tether auth
    active=$(sh "$HNC_DIR/bin/hnc_iface.sh" detect 2>/dev/null) || return $?
    [ "$active" = "$ap" ] || return 1
    file_tag=$(stat -c '%d:%i' "$run/iface_detect.json" 2>/dev/null) || return 75
    iface=$(hs_field iface) && detected=$(hs_field local_upstream) &&
        vpn=$(hs_field vpn_active) && tether=$(hs_field wifi_tether) &&
        defaults=$(hs_field default_route_ifaces) && method=$(hs_field method) || return 75
    case "$method" in
        '"wifi_softap"'|'"override"') auth=$(hs_field authoritative) || return 75 ;;
        '"tethering"') locals=$(hs_field local_only) || return 75 ;;
    esac
    [ "$file_tag" = "$(stat -c '%d:%i' "$run/iface_detect.json" 2>/dev/null)" ] && [ "$iface" = "\"$ap\"" ] || return 75
    [ "$vpn" = false ] && [ "$tether" = '[]' ] || return 1
    case "$defaults" in *"\"$ap\""*) return 1 ;; esac
    case "$method" in
        '"wifi_softap"'|'"override"') [ "$auth" = true ] || return 1 ;;
        '"tethering"') case "$locals" in *"\"$ap\""*) ;; *) return 1 ;; esac ;;
        '"scan"') case "$ap" in ap[0-9]*|swlan[0-9]*|softap[0-9]*|ap_br_*) ;; *) return 1 ;; esac ;;
        *) return 1 ;;
    esac
    # 路由查询暂时失败或返回空值，不能证明上游迁移，也不能授权新装。
    case "$detected" in '""'|''|null) return 75 ;; esac
    [ "$detected" = "\"$up\"" ]
}
hs_bound() {
    [ ! -e "$HNC_DIR/data/hnc.paused" ] && [ ! -L "$HNC_DIR/data/hnc.paused" ] &&
    [ "$ai" = "$(tc_ifindex "$ap")" ] && [ "$ui" = "$(tc_ifindex "$up")" ] &&
    [ "$subnet" = "$(hs_address "$ap")" ] && [ "$(cat "$forward" 2>/dev/null)" = 1 ]
}

hs_save() {
    tc_save_marker "$owner" "1 $boot $nonce $ap $ai $up $ui $subnet $mode $phase"
}
hs_load() {
    local n version saved rest
    [ -f "$owner" ] && [ ! -L "$owner" ] || return 1
    n=$(stat -c %s "$owner" 2>/dev/null) && [ "$n" -gt 0 ] && [ "$n" -le 192 ] || return 1
    IFS= read -r saved < "$owner" && [ "$n" -eq $((${#saved}+1)) ] || return 1
    read -r version epoch nonce ap ai up ui subnet mode phase rest <<EOF
$saved
EOF
    [ "$saved" = "1 $epoch $nonce $ap $ai $up $ui $subnet $mode $phase" ] || return 1
    hs_iface "$ap" && hs_iface "$up" && [ "$ap" != "$up" ] || return 1
    [ "${#epoch}" = 36 ] && [ "${#nonce}" = 32 ] || return 1
    printf '%s\n' "$epoch" | grep -Eq '^[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}$' || return 1
    case "$nonce" in *[!a-f0-9]*) return 1 ;; esac
    for n in "$ai" "$ui"; do case "$n" in ''|0*|*[!0-9]*) return 1 ;; esac; done
    case "$mode" in conntrack|state) ;; *) return 1 ;; esac
    case "$phase" in active|pending) ;; *) return 1 ;; esac
    [ "$subnet" = "$(printf '%s\n' "$subnet" | hs_prefix)" ] && [ -n "$subnet" ]
}

hs_ipt() {
    if [ -n "$_HC_TIMEOUT" ]; then "$_HC_TIMEOUT" 4 iptables -w 2 "$@"
    else iptables -w 2 "$@"; fi
}
hs_rule() {
    local op=$1 side=$2 tag="hnc-hs-$nonce-$2"
    case "$side" in
        nat) hs_ipt -t nat "$op" POSTROUTING -s "$subnet" -o "$up" -m comment --comment "$tag" -j MASQUERADE ;;
        out) hs_ipt -t filter "$op" FORWARD -s "$subnet" -i "$ap" -o "$up" -m comment --comment "$tag" -j ACCEPT ;;
        in)
            if [ "$mode" = conntrack ]; then set -- -m conntrack --ctstate RELATED,ESTABLISHED
            else set -- -m state --state RELATED,ESTABLISHED; fi
            hs_ipt -t filter "$op" FORWARD -d "$subnet" -i "$up" -o "$ap" "$@" -m comment --comment "$tag" -j ACCEPT ;;
        *) return 1 ;;
    esac
}

# 规则缺失、参数错误或权限不足都会让 -C 返回非零。
# 0 表示带标记的规则唯一且完全匹配，1 表示确认缺失，2 表示无法判断，3 表示不支持检查。
hs_lookup() {
    local table=filter chain=FORWARD dump count why rc
    [ "$1" != nat ] || { table=nat; chain=POSTROUTING; }
    dump=$(hs_ipt -t "$table" -S "$chain" 2>/dev/null) || return 2
    count=$(printf '%s\n' "$dump" | awk -v c="$chain" -v target="hnc-hs-$nonce-$1" '
        $1=="-P" && $2==c && ($3=="ACCEPT"||$3=="DROP"){header++;next}
        $1=="-A" && $2==c{
            for(i=3;i<NF;i++)if($i=="--comment"){v=$(i+1);gsub(/"/,"",v);if(v==target)hits++}
            next
        }
        {bad=1}
        END{if(bad||header!=1||hits>1)exit 2;print 0+hits}') || return 2
    if [ "$count" = 0 ]; then
        why=$(LC_ALL=C hs_rule -C "$1" 2>&1); rc=$?
        # iptables 1.8.11 legacy 在内置链存在但没有匹配规则时也会返回 ENOENT。
        # 只有在这里已核实链存在时，才能据此判定规则缺失。
        # 插入规则成功后仍需用 -S 和 -C 分别读回核对。
        case "$rc/$why" in
            1/|1/"iptables: No chain/target/match by that name."|1/*"Bad rule (does a matching rule exist in that chain?)"*) return 1 ;;
            2/*|1/*"load match"*) return 3 ;;
            *) return 2 ;;
        esac
    fi
    hs_rule -C "$1" >/dev/null 2>&1 || return 2
}
hs_remove() {
    local side rc failed=0
    # 升级前的无标记规则留待重启清除，避免误删。
    for side in out in nat; do
        hs_lookup "$side"; rc=$?
        case "$rc" in
            0) hs_rule -D "$side" >/dev/null 2>&1 || failed=1
               hs_lookup "$side"; [ "$?" = 1 ] || failed=1 ;;
            1) ;;
            *) failed=1 ;;
        esac
    done
    [ "$failed" = 0 ] && rm -f "$owner"
}
hs_verified() {
    hs_bound && hs_lookup nat && hs_lookup in && hs_lookup out && hs_bound
}
# 有些 ROM 能列出规则，却不能精确检查匹配条件。写入前逐条确认
# 所有目标规则均不存在，避免只装好部分转发规则。
hs_preflight() {
    local side
    for side in nat in out; do
        hs_lookup "$side"
        case "$side:$?" in
            *:1) ;;
            in:3) mode=state; hs_lookup in; [ "$?" = 1 ] || return 1 ;;
            *) return 1 ;;
        esac
    done
}

hs_add() {
    local side
    for side in nat in out; do
        hs_bound || return 1
        if ! hs_rule -A "$side" >/dev/null 2>&1; then
            # 只有确认回程规则不存在，才能改用旧版 state 模块。
            [ "$side" = in ] && [ "$mode" = conntrack ] || return 1
            hs_lookup in; [ "$?" = 1 ] || return 1
            mode=state
            hs_lookup in; [ "$?" = 1 ] || return 1
            hs_save && hs_bound && hs_rule -A in >/dev/null 2>&1 || return 1
        fi
        hs_lookup "$side" || return 1
    done
    hs_local_ap && hs_verified || return 1
    phase=active
    hs_save
}
# 探测暂时失败或规则不可读时，保留现有转发路径。
# 确认要切换路径后，必须清理原来的规则。
hs_keep() {
    local side observed probe=0
    [ "$phase" = active ] && [ "$ap" = "$2" ] || return 1
    [ "$1" != check ] || [ "$ai" = "$3" ] || return 1
    hs_local_ap || probe=$?
    [ "$probe" != 1 ] || return 1
    # 即使出口暂不可读，也不能把同名新接口当作原绑定。
    observed=$(tc_ifindex "$ap") || return 75
    [ "$observed" = "$ai" ] || return 1
    observed=$(tc_ifindex "$up") || return 75
    [ "$observed" = "$ui" ] || return 1
    observed=$(hs_address "$ap") || return 75
    [ "$observed" = "$subnet" ] || return 1
    observed=$(cat "$forward" 2>/dev/null) || return 75
    [ "$observed" = 1 ] || return 1
    [ "$probe" = 0 ] || return 75
    [ "$1" = check ] || [ "$up" = "$3" ] || return 75
    for side in nat in out; do
        hs_lookup "$side"
        case $? in 0) ;; 1) return 1 ;; *) return 75 ;; esac
    done
    hs_bound || return 75
}
hs_main() {
    case "$1" in
        apply) hs_iface "$2" && hs_iface "$3" && [ "$2" != "$3" ] || return 64 ;;
        check) hs_iface "$2" || return 64 ;;
        handoff) [ "$#" = 1 ] || return 64 ;;
        cleanup) [ -z "${2:-}" ] || hs_iface "$2" || return 64 ;;
        *) return 64 ;;
    esac
    if [ "$1" != cleanup ]; then
        tc_bind_iproute "$HNC_DIR" || return 75
    fi
    _HC_TIMEOUT=$(command -v timeout 2>/dev/null) || _HC_TIMEOUT=""
    if [ -f "$HNC_DIR/bin/hnc_xt_timeout.sh" ] && [ ! -L "$HNC_DIR/bin/hnc_xt_timeout.sh" ] &&
        [ -r "$HNC_DIR/bin/hnc_xt_timeout.sh" ]; then
        . "$HNC_DIR/bin/hnc_xt_timeout.sh"
    fi
    hnc_hotspot_lock nat || return 75
    boot=$(cat /proc/sys/kernel/random/boot_id 2>/dev/null) || return 1
    [ "${#boot}" = 36 ] || return 1
    if [ -e "$owner" ] || [ -L "$owner" ]; then
        hs_load || return 1
        if [ "$epoch" != "$boot" ]; then
            rm -f "$owner" || return 1
        else
            case "$1" in
                cleanup) [ -z "${2:-}" ] || [ "$ap" = "$2" ] || return 0 ;;
                handoff)
                    # 热重启只交接已登记的现有共享，不新建规则。沿用看门狗的
                    # 接口、上游和规则读回校验。短暂不可读时保留凭据供下一轮核对。
                    hs_keep check "$ap" "$ai"
                    case $? in
                        0) return 0 ;;
                        1) ;;
                        *) log_error "handoff deferred, retry on active interface"; return 0 ;;
                    esac ;;
                check|apply)
                    hs_keep "$@"
                    case $? in 0) return 0 ;; 1) ;; *) return 75 ;; esac ;;
            esac
            hs_remove || return 1
            [ "$1" != check ] || log_error "expired or incomplete manual sharing removed"
        fi
    fi
    [ "$1" = apply ] || return 0
    ap=$2; up=$3
    ai=$(tc_ifindex "$ap") && ui=$(tc_ifindex "$up") && [ "$ai" != "$ui" ] || return 1
    subnet=$(hs_address "$ap") && hs_bound && hs_local_ap && hs_bound || return 1
    nonce=$(tr -d '-' < /proc/sys/kernel/random/uuid) || return 1
    [ "${#nonce}" = 32 ] || return 1
    mode=conntrack; phase=pending
    hs_preflight && hs_save || return 1
    if ! hs_add; then
        hs_remove || log_error "manual sharing rollback pending"
        return 1
    fi
    log_error "manual IPv4 rules verified ($ap -> $up); reachability not tested"
}
hs_main "$@"
rc=$?
[ "$rc" = 0 ] || log_error "${1:-invalid} failed rc=$rc"
exit "$rc"
