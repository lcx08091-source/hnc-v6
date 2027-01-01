#!/system/bin/sh
# hnc_clsact_sync.sh — v5.40.0+: 双栈同步受控设备的 MAC + IPv4 + 全局 IPv6 到 clsact BPF
#
# 正交位域契约:
#   mid (1..99) -> 0x00800000 | (mid << 16) (例如 mid=5 -> 0x00850000)
#   输出 "<mac|ipv4|ipv6> <mark_hex>" 喂给 hnc_clsact_ctl sync:
#     - MAC 条目写入 mac_mark_map, 零延迟覆盖 IPv4 与全部 RFC 4941 临时 IPv6 地址;
#     - IPv4 条目写入 ip_mark_map, 保持 L3 兜底 100% 兼容;
#     - 活跃全局 IPv6 邻居一并输出, 供支持 v6 L3 map 的守护进程平滑消费。

HNC_DIR="${HNC_DIR:-/data/local/hnc}"

_he_loaded=0
for _he in "${MODDIR:-}/bin/hnc_env.sh" "$HNC_DIR/bin/hnc_env.sh" "${0%/*}/hnc_env.sh"; do
    case "$_he" in /bin/hnc_env.sh) continue ;; esac
    if [ -f "$_he" ]; then . "$_he"; _he_loaded=1; break; fi
done
if [ "$_he_loaded" = "0" ] && [ -z "${HNC_SKIP_PATH_HARDENING:-}" ] && [ -z "${HNC_TEST_MODE:-}" ]; then
    export PATH="/system/bin:/system/xbin:/vendor/bin:/apex/com.android.runtime/bin:${PATH:-}:/data/adb/ksu/bin:/data/adb/ap/bin:/data/adb/magisk:/data/local/hnc/bin"
fi
unset _he _he_loaded

CTL="$HNC_DIR/bin/hnc_clsact_ctl"
DEVICES_FLAT="$HNC_DIR/run/devices.flat"
DEVICES="$HNC_DIR/data/devices.json"
RULES="$HNC_DIR/data/rules.json"

RUN="$HNC_DIR/run"
JSON="$HNC_DIR/bin/hnc_json"
EXPLICIT=${1:-}
inactive() {
    # 旧调用者会在完全未启用 clsact 时执行无参数同步。
    [ -z "$EXPLICIT" ] && [ ! -e "$RUN/offload_guard.clsact" ] && exit 0
    exit 1
}
active_iface() {
    sed -n 's/^ACTIVE://p' "$RUN/hnc_state" 2>/dev/null | head -n1 | tr -d '\r\n'
}
IFACE=$(active_iface)
case "$IFACE" in ''|.|..|*[!a-zA-Z0-9_.:-]*) inactive ;; esac
[ -z "$EXPLICIT" ] || [ "$EXPLICIT" = "$IFACE" ] || exit 1
[ -x "$CTL" ] || inactive
. "$HNC_DIR/bin/tc_ownership.sh" || exit 1
IFACE_IDX=$(tc_ifindex "$IFACE") || IFACE_IDX=""
_CHECK=$("$CTL" check "$IFACE" --hooks 2>/dev/null) || exit $?
case "$_CHECK" in
    *'"check_available":false'*) exit 1 ;;
    *'"map":true'*) ;;
    *) inactive ;;
esac

# 先在私有目录生成、核对完整输入。管道上游失败不能被误当成空策略而清空两张表。
umask 077
WORK=$(mktemp -d "$RUN/clsact_sync.XXXXXX") || exit 1
trap 'rm -rf "$WORK"' EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
[ -f "$JSON" ] && [ -f "$RULES" ] || exit 1
cat "$RULES" > "$WORK/rules" || exit 1
get_top() {
    sh "$JSON" get-top "$WORK/rules" "$1" > "$WORK/$1" && return 0
    [ "$?" = 3 ] || return 1
    printf '%s\n' "$2" > "$WORK/$1"
}
get_top devices '{}' && get_top blacklist '[]' || exit 1
grep -q '^[[:space:]]*{' "$WORK/devices" || exit 1
grep -q '^[[:space:]]*\[' "$WORK/blacklist" || exit 1

# 保存主表和派生文件的同一批输入。三列 flat 不能表达 IPv6-only 客户端，
# 只有在主表从未建立的旧安装上才可成为独立来源。
snapshot() {
    [ ! -L "$1" ] || return 1
    [ -e "$1" ] || return 0
    [ -f "$1" ] && head -c 4194305 "$1" > "$WORK/$2" &&
        [ "$(stat -c %s "$WORK/$2")" -le 4194304 ]
}
unchanged() {
    [ ! -L "$1" ] || return 1
    if [ -f "$WORK/$2" ]; then
        [ -f "$1" ] && cmp -s "$WORK/$2" "$1"
    else
        [ ! -e "$1" ]
    fi
}
snapshot "$DEVICES" json && snapshot "$DEVICES_FLAT" flat &&
    snapshot "$DEVICES_FLAT.source" generation && snapshot "$HNC_DIR/data/app_limits.json" apps &&
    snapshot "$HNC_DIR/data/app_limits.flat" app_flat || exit 1
# 即使配置已撤回，仍在用的应用子类也会让 --clsact-live 保留父类标记。
APP_OWNERS="app_qos.state app_qos.pending app_limits.devs app_limits.tree"
for file in $APP_OWNERS; do
    tc_app_state_copy "$RUN/$file" "$WORK/$file" || exit 1
done

# 发布过程中任何一步失败都可能留下上一代 flat。若摘要不匹配或工具不可用，
# 直接从主表重算，绝不能拿旧地址补全。无代次的旧版 flat 只能缩小结果。
digest() {
    local out
    out=$(sha256sum < "$1" 2>/dev/null) || return 1
    printf '%s' "${out%% *}"
}
constrain=0
if [ -f "$WORK/generation" ]; then
    [ -f "$WORK/json" ] || exit 12
    if [ -f "$WORK/flat" ] && json_sum=$(digest "$WORK/json") && flat_sum=$(digest "$WORK/flat") &&
            [ "$(cat "$WORK/generation")" = "v1 $json_sum $flat_sum" ]; then
        constrain=1
    fi
elif [ -f "$WORK/json" ] && [ -f "$WORK/flat" ]; then
    constrain=1
fi

: > "$WORK/clients" || exit 1
if [ -f "$WORK/json" ] || [ -f "$WORK/flat" ]; then
    sh "$HNC_DIR/bin/tc_restore_plan.sh" "$IFACE" --clsact-live > "$WORK/clients" || exit 1
else
    # 冷启尚未写出在线表时，有设备策略就保留旧映射并等待下一轮。
    grep -q '"mark_id"' "$WORK/devices" && exit 1
fi

: > "$WORK/owned" || exit 1
if [ "$constrain" = 1 ]; then
    awk -v iface="$IFACE" '
        NF && $1 !~ /^#/ {
            if ((NF != 2 && NF != 3) || split(tolower($1),mac,":")!=6 || split($2,octet,"[.]")!=4) exit 1
            for (i=1;i<=6;i++) if (mac[i] !~ /^[0-9a-f][0-9a-f]$/) exit 1
            for (i=1;i<=4;i++) if (octet[i] !~ /^[0-9]+$/ || octet[i]+0>255) exit 1
            if (NF==2 || $3==iface) print tolower($1),$2
        }
    ' "$WORK/flat" > "$WORK/owned" || exit 1
fi

awk -v constrain="$constrain" '
    FILENAME==ARGV[1] {
        if (($1 in address) && address[$1]!=$2) exit 1
        if (($2 in owner) && owner[$2]!=$1) conflict[$2]=1
        owner[$2]=$1; address[$1]=$2; next
    }
    $1=="client" && $4==1 && $10==1 {
        if ($3=="-") print $2
        else if (!constrain || address[$2]==$3) print $2, (conflict[$3] ? "" : $3)
    }
' "$WORK/owned" "$WORK/clients" > "$WORK/live" || exit 1
awk '$1=="client" && $11==1 {print $2,$5}' "$WORK/clients" > "$WORK/mids" || exit 1
awk '$1=="v6" {print $2,$3}' "$WORK/clients" > "$WORK/v6" || exit 1

# 旧 blocked_ip 可能已经转租。只有当前接口上的唯一在线 MAC 才能生成 IPv4 键。
awk -v root="$WORK" '
    function validmac(mac, part, i) {
        if (split(mac,part,":")!=6) return 0
        for (i=1;i<=6;i++) if (length(part[i])!=2 || part[i] !~ /^[0-9a-f]+$/) return 0
        return 1
    }
    FILENAME==root"/blacklist" {
        s=$0
        while (match(s,/"[0-9a-fA-F:]+"/)) {
            mac=tolower(substr(s,RSTART+1,RLENGTH-2))
            s=substr(s,RSTART+RLENGTH)
            if (!validmac(mac)) {bad=1; exit}
            block[mac]=1
        }
        next
    }
    FILENAME==root"/mids" {
        if (!validmac($1) || $2 !~ /^[0-9]+$/ || $2+0>99) {bad=1; exit}
        if ($2+0>0) mark[$1]=sprintf("0x00%02x0000",128+$2)
        next
    }
    FILENAME==root"/live" {
        if (!validmac($1) || (($1 in live) && live[$1]!=$2)) {bad=1; exit}
        live[$1]=$2
        if ($2!="") {
            if (($2 in owner) && owner[$2]!=$1) conflict[$2]=1
            owner[$2]=$1
        }
        next
    }
    FILENAME==root"/v6" {
        v6[$1]=$2
    }
    END {
        if (bad) exit 1
        for (mac in block) print mac, "0x00ff0000"
        for (mac in live) {
            if (!(mac in block) && !(mac in mark)) continue
            val=(mac in block)?"0x00ff0000":mark[mac]
            if (!(mac in block)) print mac,val
            ip=live[mac]
            if (ip!="" && !(ip in conflict)) print ip,val
        }
        for (ip in v6) if ((v6[ip] in live) && (v6[ip] in mark) && !(v6[ip] in block))
            print ip,mark[v6[ip]]
    }
' "$WORK/blacklist" "$WORK/mids" "$WORK/live" "$WORK/v6" > "$WORK/entries" || exit 1

current_input() {
    local file
    [ "$(active_iface)" = "$IFACE" ] && [ "$(tc_ifindex "$IFACE")" = "$IFACE_IDX" ] &&
        cmp -s "$RULES" "$WORK/rules" || return 1
    for file in $APP_OWNERS; do
        tc_app_snapshot_current "$RUN/$file" "$WORK/$file" || return 1
    done
    unchanged "$DEVICES" json && unchanged "$DEVICES_FLAT" flat &&
        unchanged "$DEVICES_FLAT.source" generation && unchanged "$HNC_DIR/data/app_limits.json" apps &&
        unchanged "$HNC_DIR/data/app_limits.flat" app_flat
}
current_input || exit 12
"$CTL" sync < "$WORK/entries"
rc=$?
[ "$rc" != 0 ] || current_input || rc=12
if [ "$rc" != 0 ]; then
    echo "$(date '+%Y-%m-%d %H:%M:%S') [clsact-sync] rc=$rc" >> "$HNC_DIR/logs/offload_guard.log" 2>/dev/null
fi
exit "$rc"
