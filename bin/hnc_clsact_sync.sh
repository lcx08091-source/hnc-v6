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

# run/devices.flat 由 devscan 原子写出。零长度代表已经确认无人在线。
if [ -f "$DEVICES_FLAT" ]; then
    SOURCE=$DEVICES_FLAT
    cat "$SOURCE" > "$WORK/source" || exit 1
    awk -v iface="$IFACE" '
        NF && $1 !~ /^#/ {
            if ((NF != 2 && NF != 3) || length($1)!=17 || $1 !~ /^[0-9a-fA-F:]+$/ ||
                split($2, octet, "[.]")!=4) exit 1
            for (i=1;i<=4;i++) if (octet[i] !~ /^[0-9]+$/ || octet[i]+0>255) exit 1
            if (NF == 2 || $3 == iface) print tolower($1), $2
        }
    ' "$WORK/source" > "$WORK/live" || exit 1
elif [ -f "$DEVICES" ]; then
    SOURCE=$DEVICES
    cat "$SOURCE" > "$WORK/source" && sh "$JSON" validate "$WORK/source" || exit 1
    grep -q '^[[:space:]]*{' "$WORK/source" || exit 1
    awk -v iface="$IFACE" '
        { s = s $0 " " }
        END {
            while (match(s, /"[0-9a-fA-F:]+"[[:space:]]*:[[:space:]]*\{[^{}]*\}/)) {
                block=substr(s, RSTART, RLENGTH)
                s=substr(s,RSTART+RLENGTH)
                mac=tolower(substr(block,2,17))
                if (substr(block,19,1)!="\"" || mac !~ /:/ ||
                    block ~ /"online"[[:space:]]*:[[:space:]]*false/) continue
                if (match(block,/"iface"[[:space:]]*:[[:space:]]*"[^"]+"/)) {
                    name=substr(block,RSTART,RLENGTH)
                    sub(/.*:[[:space:]]*"/,"",name); sub(/"$/,"",name)
                    if (name!=iface) continue
                }
                ip=""
                if (match(block,/"ip"[[:space:]]*:[[:space:]]*"[0-9.]+"/)) {
                    ip=substr(block,RSTART,RLENGTH)
                    sub(/.*:[[:space:]]*"/,"",ip); sub(/"$/,"",ip)
                }
                print mac,ip
            }
        }
    ' "$WORK/source" > "$WORK/live" || exit 1
else
    # 冷启尚未写出在线表时，有设备策略就保留旧映射并等待下一轮。
    grep -q '"mark_id"' "$WORK/devices" && exit 1
    SOURCE=""
    : > "$WORK/live" || exit 1
fi

# 一次展开常见扁平设备规则。含子对象的规则逐项回退到同一 JSON 读取器。
awk '
    { s=s $0 " " }
    END {
        while (match(s, /"[0-9a-fA-F:]+"[[:space:]]*:[[:space:]]*\{[^{}]*\}/)) {
            block=substr(s,RSTART,RLENGTH)
            s=substr(s,RSTART+RLENGTH)
            mac=tolower(substr(block,2,17))
            if (substr(block,19,1)!="\"" || mac !~ /:/) continue
            if (match(block,/"mark_id"[[:space:]]*:[[:space:]]*[0-9]+[[:space:]]*[,}]/)) {
                mid=substr(block,RSTART,RLENGTH-1)
                sub(/.*:[[:space:]]*/,"",mid)
                print mac,mid+0
            }
        }
    }
' "$WORK/devices" > "$WORK/mids" || exit 1
while read -r mac _; do
    [ -n "$mac" ] || continue
    grep -qF "$mac " "$WORK/mids" && continue
    grep -qiF "\"$mac\"" "$WORK/devices" || continue
    mid=$(sh "$JSON" get-device "$WORK/rules" "$mac" mark_id 2>/dev/null) || {
        [ "$?" = 3 ] && continue
        exit 1
    }
    case "$mid" in ''|*[!0-9]*) exit 1 ;; esac
    printf '%s %s\n' "$mac" "$mid" >> "$WORK/mids" || exit 1
done < "$WORK/live"

: > "$WORK/v6" || exit 1
if [ -s "$WORK/mids" ] && [ -s "$WORK/live" ] && command -v ip >/dev/null 2>&1; then
    # 只作可选的 IPv6 地址提示，真正的 IPv6 标记由 MAC 键执行。
    ip -6 neigh show dev "$IFACE" > "$WORK/v6" 2>/dev/null || : > "$WORK/v6"
fi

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
        ip=tolower($1)
        if (ip !~ /:/ || ip ~ /^(fe80:|ff)/ || toupper($NF) ~ /^(FAILED|INCOMPLETE)$/) next
        for (i=2;i<NF;i++) if (tolower($i)=="lladdr") v6[ip]=tolower($(i+1))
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
    [ "$(active_iface)" = "$IFACE" ] && cmp -s "$RULES" "$WORK/rules" || return 1
    if [ -n "$SOURCE" ]; then
        cmp -s "$SOURCE" "$WORK/source" || return 1
    fi
    [ "$SOURCE" = "$DEVICES_FLAT" ] || [ ! -e "$DEVICES_FLAT" ]
}
current_input || exit 12
"$CTL" sync < "$WORK/entries"
rc=$?
[ "$rc" != 0 ] || current_input || rc=12
if [ "$rc" != 0 ]; then
    echo "$(date '+%Y-%m-%d %H:%M:%S') [clsact-sync] rc=$rc" >> "$HNC_DIR/logs/offload_guard.log" 2>/dev/null
fi
exit "$rc"
