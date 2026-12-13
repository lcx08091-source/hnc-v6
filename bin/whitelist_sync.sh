#!/system/bin/sh
[ -z "$HNC_SKIP_PATH_HARDENING" ] && [ -z "$HNC_TEST_MODE" ] && export PATH=/system/bin:/system/xbin:/vendor/bin:$PATH:/data/local/hnc/bin
# whitelist_sync.sh — 按 rules.json 把白名单模式真正落到 iptables(v5.11)
#
# 背景: 此前 WebUI 的「白名单模式」开关(action whitelist_set)只把
# rules.json 顶层 whitelist_mode 写成 true/false, 从来没有任何地方调用
# iptables_manager.sh 的 whitelist_on / whitelist_add —— HNC_WHITELIST 链
# 永远是空的, 开关打开后不拦截任何设备(视觉欺骗)。
#
# 本脚本是白名单的唯一执行入口, 幂等, 随时可重跑:
#   1. 先整链清空(whitelist_off);
#   2. whitelist_mode=false → 到此为止;
#   3. whitelist_mode=true  → 把 rules.json.devices 里 "whitelist":true 的
#      每台设备按 MAC(+当前 IP)放行, 最后在链尾追加 DROP。
# 链挂在 filter/FORWARD 上, 只拦截经热点转发出去的流量; 设备访问本机
# (DHCP/DNS/WebUI :8443)走 INPUT, 不受影响, 所以不会把管理端锁在外面。
#
# 调用方: hnc_httpd 的 whitelist_set / device_whitelist_set 动作,
#        以及 watchdog / service.sh 在 iptables_manager.sh init 之后。
#
# 输出(最后一行): WHITELIST=off  或  WHITELIST=on count=<放行台数>
# 用法: whitelist_sync.sh [--dry-run]   (--dry-run 只打印将执行的动作)

HNC_DIR=${HNC_DIR:-/data/local/hnc}
if [ -f "$HNC_DIR/bin/hnc_env.sh" ]; then
    . "$HNC_DIR/bin/hnc_env.sh"
elif [ -f "${0%/*}/hnc_env.sh" ]; then
    . "${0%/*}/hnc_env.sh"
fi
RULES="$HNC_DIR/data/rules.json"
DEVICES_FLAT="$HNC_DIR/run/devices.flat"
DEVICES="$HNC_DIR/data/devices.json"
IPTM="$HNC_DIR/bin/iptables_manager.sh"
[ -f "$IPTM" ] || IPTM="${0%/*}/iptables_manager.sh"
LOG="$HNC_DIR/logs/service.log"
DRY=0
[ "$1" = "--dry-run" ] && DRY=1

log() { { echo "$(date '+%Y-%m-%d %H:%M:%S') [whitelist_sync] $*" >> "$LOG"; } 2>/dev/null; }

ipt() {
    if [ "$DRY" = "1" ]; then
        echo "DRY: iptables_manager.sh $*"
        return 0
    fi
    sh "$IPTM" "$@" >> "$LOG" 2>&1
}

. "$HNC_DIR/bin/hnc_filter_verify.sh" || exit 14
mode=$(hncf_enabled whitelist_mode) || { echo 'WHITELIST=invalid_config'; exit 14; }
IPT=${HNC_IPT:-"iptables -w 2"}
IP6T=${HNC_IP6T:-"ip6tables -w 2"}
if command -v hnc_ipt_wait_args >/dev/null 2>&1 && [ "$DRY" != 1 ]; then
    [ -n "${HNC_IPT:-}" ] || IPT="iptables $(hnc_ipt_wait_args iptables)"
    [ -n "${HNC_IP6T:-}" ] || IP6T="ip6tables $(hnc_ipt_wait_args ip6tables)"
fi

wl_matches() {
    printf '%s\n' "$1" | awk -v iface="$wl_iface" -v mode="$mode" -v allowed="$macs" '
        BEGIN {n=split(allowed,a);for(i=1;i<=n;i++)want[a[i]]=1}
        $1=="-N"&&$2=="HNC_WHITELIST"{defined++}
        $1=="-A"&&$2=="FORWARD"&&NF==4&&$3=="-j"&&$4=="HNC_WHITELIST"{link++}
        $1=="-A"&&$2=="HNC_WHITELIST"{
            if(mode!="true" || drop)bad=1
            if($3=="!" && $4=="-i" && $5==iface && $6=="-m" && $7=="conntrack" &&
                $8=="--ctstate" && $9~/^(ESTABLISHED,RELATED|RELATED,ESTABLISHED)$/ &&
                $10=="-j" && $11=="RETURN" && NF==11){est++;next}
            if($3=="-i" && $4==iface && $5=="-j" && $6=="DROP" && NF==6){drop++;next}
            if($3=="-i" && $4==iface && $5=="-p" && $6=="tcp" && $7=="-j" &&
                $8=="REJECT" && $9=="--reject-with" && $10=="tcp-reset" && NF==10){rst++;next}
            i=3
            if($i=="-s" && $(i+1)~/^[0-9.]+(\/32)?$/)i+=2
            mac=tolower($(i+3))
            if(rst || NF!=i+5 || $i!="-m" || $(i+1)!="mac" || $(i+2)!="--mac-source" ||
                !(mac in want) || $(i+4)!="-j" || $(i+5)!="RETURN"){bad=1;next}
            if(i==3)seen[mac]++
        }
        END {
            if(mode=="true"){
                if(defined!=1||link!=1||drop!=1||est!=1)bad=1
                for(m in want)if(seen[m]!=1)bad=1
            }
            exit bad
        }'
}
wl_both() {
    wl_matches "$HNCF4" && { [ "$v6" != 1 ] || wl_matches "$HNCF6"; }
}

wl_iface="" macs="" v6=0 HNCF_PARTIAL=0
if [ "$DRY" != 1 ]; then
    hncf_tables || { echo 'WHITELIST=unreadable'; exit 14; }
fi
if [ "$mode" != true ]; then
    if [ "$DRY" = 1 ] || ! wl_both; then
        ipt whitelist_off || exit $?
        [ "$DRY" = 1 ] || { hncf_tables && wl_both; } || { echo 'WHITELIST=unverified'; exit 14; }
    fi
    echo "WHITELIST=off"
    exit 0
fi

# 只取 devices 对象里 "whitelist":true 的条目。块内不含嵌套对象(与
# cleanup_offline_devices.sh 的 device_has_rule 同一约定)。
# rules.json / devices.json 可能是多行格式化的, grep 按行匹配会漏掉跨行的块 ——
# 先压成一行再匹配。优先读 run/devices.flat, 缺失或未命中时回退 data/devices.json。
FLAT_RULES=$(sh "$HNC_DIR/bin/hnc_json" get-top "$RULES" devices 2>/dev/null) || {
    [ "$?" = 3 ] || exit 14
    FLAT_RULES="{}"
}
FLAT_RULES=$(printf '%s' "$FLAT_RULES" | tr -d '\r\n')
FLAT_DEVS=""
[ -f "$DEVICES" ] && FLAT_DEVS=$(tr -d '\r\n' < "$DEVICES" 2>/dev/null)
macs=$(printf '%s' "$FLAT_RULES" | grep -oE '"[0-9a-fA-F:]{17}"[[:space:]]*:[[:space:]]*\{[^}]*"whitelist"[[:space:]]*:[[:space:]]*true[^}]*\}' 2>/dev/null \
       | grep -oE '^"[0-9a-fA-F:]{17}"' | tr -d '"' | tr 'A-F' 'a-f' | sort -u)

# C038: 解析当前热点接口透传给 whitelist_on(在 iptables_manager.sh 中执行 ! -i $iface 回包放行、
# -i $iface TCP RST/DROP 切断存量长连接及 filter/FORWARD 链序锚点挂载)
wl_iface=${HNC_WL_IFACE:-}
if [ -z "$wl_iface" ] && [ -e "$HNC_DIR/run/hnc_state" ]; then
    wl_iface=$(sed -n 's/^ACTIVE://p' "$HNC_DIR/run/hnc_state" 2>/dev/null | head -n 1 | tr -d ' \t\r\n')
elif [ -z "$wl_iface" ]; then
    for _wf in "$HNC_DIR/run/active_iface" "$HNC_DIR/run/hotspot_iface"; do
        [ -f "$_wf" ] || continue
        wl_iface=$(head -n 1 "$_wf" 2>/dev/null | tr -d ' \t\r\n')
        [ -n "$wl_iface" ] && break
    done
fi
case "$wl_iface" in *[!A-Za-z0-9_.-]*) wl_iface="" ;; esac
if [ -z "$wl_iface" ]; then
    # 没有热点口时不得对全部 FORWARD 流量追加全局 DROP。
    echo "WHITELIST=pending"
    exit 0
fi
if [ "$DRY" != 1 ] && wl_both; then
    set -- $macs
    echo "WHITELIST=on count=$#"
    exit "$HNCF_PARTIAL"
fi
ipt whitelist_off || exit $?
count=0 failed=0
for mac in $macs; do
    # MAC 已由正则约束为 17 位 hex+冒号; IP 只接受点分十进制, 否则只按 MAC 放行
    ip=""
    if [ -s "$DEVICES_FLAT" ]; then
        ip=$(awk -v target="$mac" '
            BEGIN { FS="[ \t|]+" }
            /^#/ || NF < 2 { next }
            {
                m = ""; a = ""
                for (i = 1; i <= NF; i++) {
                    t = tolower($i)
                    if (m == "" && t ~ /^([0-9a-f]{2}:){5}[0-9a-f]{2}$/) m = t
                    else if (a == "" && $i ~ /^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$/) a = $i
                }
                if (m == target && a != "") { print a; exit }
            }
        ' "$DEVICES_FLAT" 2>/dev/null)
    fi
    if [ -z "$ip" ] && [ -n "$FLAT_DEVS" ]; then
        blk=$(printf '%s' "$FLAT_DEVS" | grep -oiE "\"$mac\"[[:space:]]*:[[:space:]]*\\{[^}]*\\}" 2>/dev/null | head -1)
        ip=$(printf '%s' "$blk" | grep -oE '"ip"[[:space:]]*:[[:space:]]*"[0-9.]+"' | head -1 | grep -oE '[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+')
    fi
    ipt whitelist_add "$ip" "$mac" || failed=1
    count=$((count + 1))
done

ipt whitelist_on "$wl_iface" || exit $?
if [ "$DRY" != 1 ]; then
    hncf_tables && wl_both && [ "$failed" = 0 ] || { echo 'WHITELIST=unverified'; exit 14; }
fi
log "mode=on allowed=$count iface=$wl_iface"
echo "WHITELIST=on count=$count"
exit "$HNCF_PARTIAL"
