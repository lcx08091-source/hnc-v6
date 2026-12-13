#!/system/bin/sh
# webui_guard.sh — v5.22 WebUI 访问白名单落到防火墙(filter/INPUT, v4 + v6)
#
# 为什么在防火墙层: HTTP 403 时 TLS 握手、配对页、PIN 接口都已经暴露给对方;
# 在 INPUT 链直接回 TCP RST, 非白名单客户端看到的就是 "connection refused"。
# hnc_httpd 里还有同配置的 Go 侧判定(webui_access.go)作纵深防御。
#
# 配置: data/webui_access.json(hnc_httpd 的 webui_access_set 动作是唯一写者, 单行 JSON)
#   {"mode":"all|allowlist|local_only","macs":["aa:bb:..","192.168.43.7","fd00::7"],"updated":N}
#   文件不存在 → all; 文件损坏 / mode 非法 → local_only(fail-closed, 与 Go 侧一致)
#
# 规则(独立链 HNC_WEBUI, 每个端口一条 `-I INPUT 1 -p tcp --dport <p> -j HNC_WEBUI`):
#   1. -i lo -j RETURN                         本机永远放行(KSU WebUI / 本机浏览器)
#   2. 蜂窝上行口(rmnet+/ccmni+/wwan+/seth_+/sipa_eth+)→ REJECT   任何模式都拒:
#      httpd 绑 0.0.0.0, 双栈下手机的蜂窝 IPv6 公网地址上 8443 同样在监听
#   3. all        → RETURN(其余交给 INPUT 后续规则, 与旧行为一致)
#      allowlist  → 每个 MAC: -m mac --mac-source <mac> -j RETURN
#                   每个本族 IP: -s <ip> -j RETURN;  其余 REJECT --reject-with tcp-reset
#      local_only → 其余 REJECT --reject-with tcp-reset
#   REJECT 不可用的内核退 DROP。放行用 RETURN 而不是 ACCEPT: 不越过 netd 自己的
#   INPUT 策略(fw_INPUT / bw_INPUT 等)。
# 幂等: 先核实双栈规则及入口。只修改有差异且归属可确认的链，读回后才报告成功。
#
# 端口: HNC_WEBUI_PORTS(缺省 "8443 8080 8444" = HTTPS / HTTP→HTTPS 跳转 / loopback)
#
# 调用方: service.sh 在拉起 hnc_httpd 之前 apply; watchdog 全量恢复时 apply(自愈);
#         hnc_httpd 的 webui_access_set 动作改配置后 apply; cleanup.sh(all/restart)remove。
#
# 用法: webui_guard.sh apply|remove|status [--dry-run]
# 输出(最后一行): WEBUI_GUARD=applied mode=<m> entries=<n> v6=<0|1>
#                 WEBUI_GUARD=removed  |  WEBUI_GUARD=failed <原因>
# 退出码: 0 成功; 1 无法确认落地; 2 用法错误; 8 明确的 IPv6 能力降级
# 测试钩子: HNC_IPT / HNC_IP6T(iptables 命令, 可为桩), HNC_WEBUI_PORTS

[ -z "$HNC_SKIP_PATH_HARDENING" ] && [ -z "$HNC_TEST_MODE" ] && export PATH=/system/bin:/system/xbin:/vendor/bin:$PATH:/data/local/hnc/bin
HNC_DIR=${HNC_DIR:-/data/local/hnc}
if [ -f "$HNC_DIR/bin/hnc_env.sh" ]; then
    . "$HNC_DIR/bin/hnc_env.sh"
elif [ -f "${0%/*}/hnc_env.sh" ]; then
    . "${0%/*}/hnc_env.sh"
fi
CONF="$HNC_DIR/data/webui_access.json"
STATE="$HNC_DIR/run/webui_guard.state"
JSON_STATE="$HNC_DIR/run/webui_guard.json"
LOG="$HNC_DIR/logs/service.log"
CHAIN=HNC_WEBUI
PORTS=${HNC_WEBUI_PORTS:-"8443 8080 8444"}
CELL_IFACES="rmnet+ ccmni+ wwan+ seth_+ sipa_eth+ gti+ v4-+ clat+"
UPSTREAM_TUN_IFACES="tun+ wg+ ppp+ tailscale+ utun+ sing_tun+ Meta"
IPT=${HNC_IPT:-"iptables -w 2"}
IP6T=${HNC_IP6T:-"ip6tables -w 2"}

CMD=${1:-apply}
DRY=0
JSON_OUT=0
[ "$2" = "--dry-run" ] && DRY=1
[ "$2" = "--json" ] && JSON_OUT=1
if [ "$CMD" = "--json" ]; then
    CMD=status
    JSON_OUT=1
fi

LAST_RUN_ERR=""
log() { { echo "$(date '+%Y-%m-%d %H:%M:%S') [webui_guard] $*" >> "$LOG"; } 2>/dev/null; }
run() {
    if [ "$DRY" = "1" ]; then echo "DRY: $*"; return 0; fi
    local _err _rc
    if [ -n "${_HC_TIMEOUT:-}" ] || command -v timeout >/dev/null 2>&1; then set -- "${_HC_TIMEOUT:-timeout}" 5 "$@"; fi
    _err=$("$@" 2>&1 >/dev/null)
    _rc=$?
    if [ "$_rc" -ne 0 ] && [ -n "$_err" ]; then
        LAST_RUN_ERR="$_err"
    fi
    return $_rc
}

_wg_probe_wait_bin() {
    local _b="$1" _rc
    "$_b" -w 2 -t filter -L INPUT -n >/dev/null 2>&1
    _rc=$?
    if [ "$_rc" -eq 2 ]; then
        "$_b" -w -t filter -L INPUT -n >/dev/null 2>&1
        _rc=$?
        if [ "$_rc" -eq 2 ]; then
            printf '%s\n' "$_b"
        else
            printf '%s -w\n' "$_b"
        fi
    else
        # rc=0 或 rc=4(短暂 xtables 锁竞争超时)等非语法错误: 保持 -w 2 绝不误剥!
        printf '%s -w 2\n' "$_b"
    fi
}
if [ -z "${HNC_IPT:-}" ] && [ -z "${HNC_TEST_MODE:-}" ] && [ "$DRY" != "1" ] && command -v iptables >/dev/null 2>&1; then
    IPT=$(_wg_probe_wait_bin iptables)
fi
if [ -z "${HNC_IP6T:-}" ] && [ -z "${HNC_TEST_MODE:-}" ] && [ "$DRY" != "1" ] && command -v ip6tables >/dev/null 2>&1; then
    IP6T=$(_wg_probe_wait_bin ip6tables)
fi

v6=0
if [ -n "$HNC_IP6T" ]; then
    v6=1
elif command -v ip6tables >/dev/null 2>&1 && $IP6T -L INPUT -n >/dev/null 2>&1; then
    v6=1
fi

valid_ifname() {
    case "$1" in ""|*[!a-zA-Z0-9_.-+]*) return 1 ;; esac
    [ "${#1}" -le 32 ]
}

detect_ap_iface() {
    local _ap="${HNC_WEBUI_AP_IFACE:-${HNC_WL_IFACE:-}}" _st _idj _ts _now _age _fresh _cand _f
    if [ -n "$_ap" ]; then
        valid_ifname "$_ap" && printf '%s' "$_ap"
        return 0
    fi
    # 若 hnc_state 存在: 非 ACTIVE:* (如 PENDING / PASSIVE) 直接认定当前无活跃热点,
    # 绝不回退读取陈旧的 iface_detect.json / hotspot_iface / data/rules.json!
    if [ -e "$HNC_DIR/run/hnc_state" ]; then
        [ -r "$HNC_DIR/run/hnc_state" ] || return 0
        _st=$(head -n 1 "$HNC_DIR/run/hnc_state" 2>/dev/null | tr -d ' \t\r\n')
        case "$_st" in
            ACTIVE:*)
                _ap="${_st#ACTIVE:}"
                valid_ifname "$_ap" && printf '%s' "$_ap"
                return 0
                ;;
            *)
                return 0
                ;;
        esac
    fi
    if [ -f "$HNC_DIR/run/iface_detect.json" ] && [ -r "$HNC_DIR/run/iface_detect.json" ]; then
        _idj=$(tr -d '\r\n' < "$HNC_DIR/run/iface_detect.json" 2>/dev/null) || _idj=""
        _ts=$(printf '%s' "$_idj" | grep -oE '"ts"[[:space:]]*:[[:space:]]*[0-9]+' | head -1 | sed 's/.*:[[:space:]]*//')
        _fresh=1
        if [ -n "$_ts" ]; then
            _now=$(date +%s 2>/dev/null || echo 0)
            case "$_now" in ''|*[!0-9]*) _now=0 ;; esac
            if [ "$_now" -gt 0 ] && [ "$_ts" -gt 0 ]; then
                _age=$((_now - _ts))
                [ "$_age" -gt "${HNC_IFACE_TTL:-120}" ] && _fresh=0
            fi
        fi
        if [ "$_fresh" = "1" ]; then
            _cand=$(printf '%s' "$_idj" | grep -oE '"iface"[[:space:]]*:[[:space:]]*"[^"]*"' | head -1 | sed 's/.*"\([^"]*\)"$/\1/')
            if [ "$_cand" = "wlan0" ]; then
                if printf '%s' "$_idj" | grep -qE '"wlan0_ap"[[:space:]]*:[[:space:]]*true'; then
                    _ap="wlan0"
                elif [ -z "$_ts" ] && ! printf '%s' "$_idj" | grep -qE '"wlan0_ap"[[:space:]]*:[[:space:]]*false'; then
                    _ap="wlan0"
                fi
            elif [ -n "$_cand" ]; then
                _ap="$_cand"
            elif printf '%s' "$_idj" | grep -qE '"wlan0_ap"[[:space:]]*:[[:space:]]*true'; then
                _ap="wlan0"
            fi
        fi
    fi
    # 无 hnc_state 时的兜底文件仅允许非 wlan0 专用 AP 接口(防持久化 rules.json / 陈旧缓存误豁免公共 Wi-Fi wlan0)
    if [ -z "$_ap" ]; then
        for _f in "$HNC_DIR/run/hotspot_iface" "$HNC_DIR/run/active_iface" "$HNC_DIR/run/iface.cache"; do
            [ -f "$_f" ] && [ -r "$_f" ] || continue
            _cand=$(head -n 1 "$_f" 2>/dev/null | tr -d ' \t\r\n')
            if [ -n "$_cand" ] && [ "$_cand" != "wlan0" ]; then
                _ap="$_cand"
                break
            fi
        done
    fi
    if [ -z "$_ap" ] && [ -f "$HNC_DIR/data/rules.json" ] && [ -r "$HNC_DIR/data/rules.json" ]; then
        _cand=$(tr -d '\r\n' < "$HNC_DIR/data/rules.json" 2>/dev/null | grep -oE '"hotspot_iface"[[:space:]]*:[[:space:]]*"[^"]*"' | head -1 | sed 's/.*"\([^"]*\)"$/\1/')
        if [ -n "$_cand" ] && [ "$_cand" != "wlan0" ]; then
            _ap="$_cand"
        fi
    fi
    valid_ifname "$_ap" && printf '%s' "$_ap"
}

STA_AP_SAME=0
AP_IFACE_CACHE=""
check_sta_ap_same() {
    local _ap _idj _up="" _lup=""
    STA_AP_SAME=0
    _ap=$(detect_ap_iface)
    AP_IFACE_CACHE="$_ap"
    [ -n "$_ap" ] || return 1
    if [ -f "$HNC_DIR/run/iface_detect.json" ] && [ -r "$HNC_DIR/run/iface_detect.json" ]; then
        _idj=$(tr -d '\r\n' < "$HNC_DIR/run/iface_detect.json" 2>/dev/null) || _idj=""
        _up=$(printf '%s' "$_idj" | grep -oE '"upstream"[[:space:]]*:[[:space:]]*"[^"]*"' | head -1 | sed 's/.*"\([^"]*\)"$/\1/')
        _lup=$(printf '%s' "$_idj" | grep -oE '"local_upstream"[[:space:]]*:[[:space:]]*"[^"]*"' | head -1 | sed 's/.*"\([^"]*\)"$/\1/')
    fi
    if [ "$_ap" = "wlan0" ] || [ "$_up" = "$_ap" ] || [ "$_lup" = "$_ap" ]; then
        STA_AP_SAME=1
        return 0
    fi
    return 1
}

upstream_lan_ifaces() {
    local _ap _up="" _lup="" _tup="" _defrt="" _idj _list="" _cand _hotspot_set _st="" _tk _tv _ti _sys_net _wp _w _extra_wlans=""
    _ap=$(detect_ap_iface)
    _hotspot_set=" $_ap "
    if [ -e "$HNC_DIR/run/hnc_state" ] && [ -r "$HNC_DIR/run/hnc_state" ]; then
        _st=$(head -n 1 "$HNC_DIR/run/hnc_state" 2>/dev/null | tr -d ' \t\r\n')
    fi
    if [ -f "$HNC_DIR/run/iface_detect.json" ] && [ -r "$HNC_DIR/run/iface_detect.json" ]; then
        _idj=$(tr -d '\r\n' < "$HNC_DIR/run/iface_detect.json" 2>/dev/null) || _idj=""
        _up=$(printf '%s' "$_idj" | grep -oE '"upstream"[[:space:]]*:[[:space:]]*"[^"]*"' | head -1 | sed 's/.*"\([^"]*\)"$/\1/')
        _lup=$(printf '%s' "$_idj" | grep -oE '"local_upstream"[[:space:]]*:[[:space:]]*"[^"]*"' | head -1 | sed 's/.*"\([^"]*\)"$/\1/')
        _tup=$(printf '%s' "$_idj" | grep -oE '"tether_upstream"[[:space:]]*:[[:space:]]*"[^"]*"' | head -1 | sed 's/.*"\([^"]*\)"$/\1/')
        _defrt=$(printf '%s' "$_idj" | grep -oE '"default_route_ifaces"[[:space:]]*:[[:space:]]*\[[^]]*\]' | head -1 \
                 | sed 's/^[^[]*\[//; s/\]$//' | tr ',"' '  ')
        # 仅在未处于 PENDING/PASSIVE 关热点态时采纳 wifi_tether / local_only 作为活跃热点口排除集
        if [ -z "$_st" ] || [ "${_st#ACTIVE:}" != "$_st" ]; then
            for _tk in wifi_tether local_only; do
                _tv=$(printf '%s' "$_idj" | grep -oE "\"${_tk}\"[[:space:]]*:[[:space:]]*\\[[^]]*\\]" | head -1 \
                      | sed 's/^[^[]*\[//; s/\]$//' | tr ',"' '  ')
                for _ti in $_tv; do
                    valid_ifname "$_ti" && [ "$_ti" != "wlan0" ] && _hotspot_set="$_hotspot_set$_ti "
                done
            done
        fi
    fi
    # 真机 T+0 兜底: 若 iface_detect.json 尚未产出 default_route_ifaces, 从路由表实时读取默认路由出口
    if [ -z "$_defrt" ] && [ -z "${HNC_IPT:-}" ] && [ -z "${HNC_TEST_MODE:-}" ] && [ "$DRY" != "1" ] && command -v ip >/dev/null 2>&1; then
        _defrt=$(ip route show table all 2>/dev/null | awk '$1 == "default" { for (i = 1; i < NF; i++) if ($i == "dev") print $(i+1) }' | sort -u | tr '\n' ' ')
    fi
    # 公共 Wi-Fi 上游 STA(wlan0): 仅当当前热点口不是 wlan0 时封堵, 保护单芯片 wlan0 AP 机型
    if [ "$_ap" != "wlan0" ]; then
        _list="wlan0"
    fi
    # 有线上游口 eth+: 只要当前热点口不是 eth* 即封堵
    case "$_ap" in
        eth*) ;;
        *) _list="$_list eth+" ;;
    esac
    # C079: 枚举系统 wlan[1-9]*(支持 HNC_SYS_NET 测试钩子), 对非 *_ap 且非活跃热点口的副 Wi-Fi 口追加 WAN 防护
    _sys_net="${HNC_SYS_NET:-/sys/class/net}"
    if [ -d "$_sys_net" ]; then
        for _wp in "$_sys_net"/wlan[1-9]*; do
            [ -e "$_wp" ] || continue
            _w="${_wp##*/}"
            valid_ifname "$_w" || continue
            [ "$_w" = "$_ap" ] && continue
            case "$_hotspot_set" in *" $_w "*) continue ;; esac
            case "$_w" in *_ap|*_ap[0-9]*|*_ap_*) continue ;; esac
            _extra_wlans="$_extra_wlans $_w"
        done
    fi
    # C079: 动态合并 upstream / local_upstream / tether_upstream / default_route_ifaces 及非热点 wlan[1-9]*
    for _cand in "$_up" "$_lup" "$_tup" $_defrt $_extra_wlans; do
        valid_ifname "$_cand" || continue
        [ "$_cand" = "$_ap" ] && continue
        [ "$_cand" = "lo" ] && continue
        case "$_hotspot_set" in *" $_cand "*) continue ;; esac
        case "$_cand" in
            rmnet*|ccmni*|wwan*|seth_*|sipa_eth*|gti*|v4-*|clat*|eth*|tun*|wg*|ppp*|tailscale*|utun*|sing_tun*|Meta) continue ;;
        esac
        case " $_list " in
            *" $_cand "*) ;;
            *) _list="$_list $_cand" ;;
        esac
    done
    printf '%s' "${_list# }"
}

# ─── 配置解析 ────────────────────────────────────────────────────
MODE=all
ENTRIES=""
CONF_ERR=""
# 多次 get-top 可能读到不同版本，而且无法发现同一键出现两次。
# 仅处理 HTTPD 生成的顶层字段，在单份有界快照上验证 JSON 与白名单语义。
wg_parse_conf() {
    sh "$HNC_DIR/bin/hnc_json" validate "$1" >/dev/null 2>&1 || return 1
    LC_ALL=C awk '
    function v4(ip, part, n, i) {
        n=split(ip,part,/[.]/)
        if(n!=4) return 0
        for(i=1;i<=4;i++) if(part[i]!~/^(0|[1-9][0-9]?[0-9]?)$/ || part[i]+0>255) return 0
        return ip!="0.0.0.0" && (part[1]<224 || part[1]>239)
    }
    function octet(h, n, i) {
        n=0
        for(i=1;i<=length(h);i++) n=n*16+index("0123456789abcdef",substr(h,i,1))-1
        return n
    }
    function canon(ip, m,n,l,r,left,right,z,i,j,k,h,a,s,best,run,start,p,q,d,tail) {
        ip=tolower(ip)
        if(ip~/^[0-9a-f:-]+$/) {
            m=ip;gsub(/-/,":",m)
            n=split(m,a,":");for(i=1;i<=n && length(a[i])==2;i++){}
            if(n==6 && i==7) return (m=="00:00:00:00:00:00" || m=="ff:ff:ff:ff:ff:ff")?"":m
        }
        if(ip !~ /:/) return v4(ip)?ip:""
        if(ip~/[^0-9a-f:.]/ || ip~/:::/)return ""
        if(ip~/[.]/){
            tail=ip; sub(/^.*:/,"",tail)
            if(!v4(tail))return ""
            split(tail,d,/[.]/)
            sub(/[^:]+$/,sprintf("%x:%x",d[1]*256+d[2],d[3]*256+d[4]),ip)
        }
        n=split(ip,h,"::")
        if(n>2) return ""
        l=h[1]==""?0:split(h[1],left,":")
        r=h[2]==""?0:split(h[2],right,":")
        z=8-l-r
        if(n==2?z<1:z!=0) return ""
        for(i=1;i<=8;i++){
            k=i<=l?left[i]:(i<=l+z?"0":right[i-l-z])
            if(k!~/^[0-9a-f]+$/ || length(k)>4) return ""
            sub(/^0+/,"",k);a[i]=k==""?"0":k
            if(a[i]=="0"){
                run++
                if(run>best){best=run;start=i-run+1}
            }else run=0
        }
        if(best==8 || a[1]~/^ff..$/) return ""
        if(start==1 && best==5 && a[6]=="ffff"){
            p=octet(a[7]);q=octet(a[8]);s=sprintf("%d.%d.%d.%d",int(p/256),p%256,int(q/256),q%256)
            return v4(s)?s:""
        }
        for(i=1;i<=8;i++){
            if(best>1 && i==start){s=s "::";i+=best-1}
            else s=s ((s=="" || s~/:$/)?"":":") a[i]
        }
        return s
    }
    {s=s $0 "\n"}
    END{
        # 没有任何合法的键、地址或枚举值需要转义。
        if(s~/[\\]/) exit 1
        total=split(s,quoted,/"/)
        for(i=2;i<=total;i+=2)if(quoted[i]~/[[:space:]]/)exit 1
        gsub(/[[:space:]]/,"",s)
        if(s!~/^\{.*\}$/) exit 1
        s=substr(s,2,length(s)-2)
        while(length(s)){
            if(!match(s,/^"(mode|macs|updated|allowed_macs)":/))exit 1
            key=substr(s,2,RLENGTH-3)
            if(keys[key]++)exit 1
            s=substr(s,RLENGTH+1)
            if(key=="mode"){
                if(!match(s,/^"(all|allowlist|local_only)"/))exit 1
                mode=substr(s,2,RLENGTH-2);s=substr(s,RLENGTH+1)
            }else if(key=="updated"){
                if(!match(s,/^[0-9]+/) || RLENGTH>19 || (RLENGTH==19 && "x" substr(s,1,19)>"x9223372036854775807"))exit 1
                s=substr(s,RLENGTH+1)
            }else{
                if(!match(s,/^\[[^][]*\]/))exit 1
                list=substr(s,2,RLENGTH-2);s=substr(s,RLENGTH+1)
                if(key=="macs" && list!=""){
                    count=split(list,arr,",")
                    if(count>32) exit 1
                    for(i=1;i<=count;i++){
                        if(arr[i]!~/^"[a-fA-F0-9.:-]+"$/) exit 1
                        entry=canon(substr(arr[i],2,length(arr[i])-2))
                        if(!length(entry)) exit 1
                        if(!seen[entry]++) out=out " " entry
                    }
                }
            }
            if(length(s) && !sub(/^,/,"",s))exit 1
        }
        if(!length(mode))exit 1
        print mode out
    }' "$1"
}

read_conf() {
    local tmp data
    MODE=all; ENTRIES=""; CONF_ERR=""
    [ -e "$CONF" ] || [ -L "$CONF" ] || return 0
    MODE=local_only; CONF_ERR=invalid_config
    if [ ! -r "$CONF" ] || [ ! -f "$CONF" ] || [ -L "$CONF" ]; then
        CONF_ERR=permission_denied
        return 0
    fi
    tmp=$(mktemp "$HNC_DIR/run/.webui_guard.XXXXXX") || return 0
    if head -c 16385 "$CONF" > "$tmp" &&
       [ "$(wc -c < "$tmp")" -le 16384 ] &&
       data=$(wg_parse_conf "$tmp"); then
        set -- $data
        MODE=$1; shift; ENTRIES="$*"; CONF_ERR=""
    fi
    rm -f "$tmp"
}

# ─── 规则 ────────────────────────────────────────────────────────
# 读回只接受我们会生成的指令。既不执行 -S 的原文，也不按链名前缀清理。
# 显式的 REJECT 和不支持 REJECT 时的 DROP 等价。每个端口必须恰有一个入口。
wg_profile() {
    printf '%s\n' "$1" | awk -v ports="$PORTS" '
    BEGIN{n=split(ports,p," ");for(i=1;i<=n;i++) valid[p[i]]=1}
    $1=="-N" && $2=="HNC_WEBUI" {chains++;next}
    $1=="-A" && $NF=="HNC_WEBUI" && $(NF-1)~/^-[jg]$/ {
        sub(/ -m tcp /," ")
        if($0!~/^-A INPUT -p tcp --dport [0-9]+ -j HNC_WEBUI$/ || !valid[$6] || ++hooks[$6]>32) bad=1
        next
    }
    $1=="-A" && $2=="HNC_WEBUI" {
        sub(/ -m tcp /," ")
        if($0=="-A HNC_WEBUI -i lo -j RETURN") op="LOCAL"
        else if($0~/^-A HNC_WEBUI -i [A-Za-z0-9_.][A-Za-z0-9_.+-]* (-j DROP|-p tcp -j REJECT --reject-with tcp-reset)$/ && $4!="lo") op="BLOCK " $4
        else if($0~/^-A HNC_WEBUI -m mac --mac-source [a-fA-F0-9:]+ -j RETURN$/) op="MAC " tolower($6)
        else if($0~/^-A HNC_WEBUI -s [a-fA-F0-9:.]+(\/(128|32))? -j RETURN$/){
            sub(/\/(128|32)$/,"",$4);op="SRC " tolower($4)
        }
        else if($0=="-A HNC_WEBUI -j RETURN")op="PASS"
        else if($0=="-A HNC_WEBUI -j DROP" || $0=="-A HNC_WEBUI -p tcp -j REJECT --reject-with tcp-reset") op="DENY"
        else bad=1
        body=body "\n" op
    }
    END{
        for(i=1;i<=n;i++)for(j=0;j<hooks[p[i]];j++)body=body "\nHOOK " p[i]
        if(bad || chains>1 || (body!="" && chains!=1))exit 1
        if(chains==1)print "CHAIN" body
    }'
}

wg_want() {
    local e
    printf 'CHAIN\nLOCAL\n'
    for e in $CELL_IFACES $wan_lan $UPSTREAM_TUN_IFACES; do echo "BLOCK $e"; done
    if [ "$MODE" = allowlist ]; then
        for e in $ENTRIES; do
            case "$e" in
                ??:??:??:??:??:??) echo "MAC $e" ;;
                *:*) [ "$1" != 6 ] || echo "SRC $e" ;;
                *) [ "$1" != 4 ] || echo "SRC $e" ;;
            esac
        done
    fi
    if [ "$MODE" = all ]; then echo PASS; else echo DENY; fi
    for e in $PORTS; do echo "HOOK $e"; done
}

wg_reject() {
    local cmd=$1 rc=0
    shift
    run $cmd -A "$CHAIN" "$@" -p tcp -j REJECT --reject-with tcp-reset || rc=$?
    # 收不到命令结果时，不能在可能已写入的 REJECT 后面再追加 DROP。
    case "$rc" in
        1|2|3) run $cmd -A "$CHAIN" "$@" -j DROP ;;
        *) return "$rc" ;;
    esac
}

wg_write() {
    local cmd=$1 old=$2 new=$3 op arg hooks=" " have=" "
    [ "$new" != "$old" ] || return 0
    # 优先保留仍需要的入口。对完整匹配的重复项或已撤销的端口才执行 -D。
    while read -r op arg; do
        [ "$op" = HOOK ] || continue
        case "$hooks" in *" $arg "*) ;; *)
            hooks="$hooks$arg "
            case "
$new
" in *"
HOOK $arg
"*) have="$have$arg "; continue ;; esac ;;
        esac
        run $cmd -D INPUT -p tcp --dport "$arg" -j "$CHAIN" || return 1
    done <<EOF
$old
EOF
    if [ -z "$new" ]; then
        run $cmd -F "$CHAIN" && run $cmd -X "$CHAIN"
        return $?
    fi
    if [ -n "$old" ]; then run $cmd -F "$CHAIN" || return 1
    else run $cmd -N "$CHAIN" || return 1; fi
    while read -r op arg; do
        case "$op" in
            CHAIN) continue ;;
            LOCAL) run $cmd -A "$CHAIN" -i lo -j RETURN ;;
            BLOCK) wg_reject "$cmd" -i "$arg" ;;
            MAC) run $cmd -A "$CHAIN" -m mac --mac-source "$arg" -j RETURN ;;
            SRC) run $cmd -A "$CHAIN" -s "$arg" -j RETURN ;;
            PASS) run $cmd -A "$CHAIN" -j RETURN ;;
            DENY) wg_reject "$cmd" ;;
            HOOK) case "$have" in *" $arg "*) continue ;; esac
                  run $cmd -I INPUT 1 -p tcp --dport "$arg" -j "$CHAIN" ;;
            *) return 1 ;;
        esac || return 1
    done <<EOF
$new
EOF
}

wg_read() {
    local rows
    rows=$(hncf_read "$1" "$2") && wg_profile "$rows"
}
wg_sync() {
    local cmd=$1 family=$2 old=$3 new=$4 after
    [ "$old" != "$new" ] || return 0
    wg_write "$cmd" "$old" "$new" || return 1
    [ "$DRY" = 1 ] || { after=$(wg_read "$cmd" "$family") && [ "$after" = "$new" ]; }
}
wg_undo() {
    local after
    [ "$CMD" = apply ] && [ -n "$3" ] || return 0
    if after=$(wg_read "$1" "$2") && wg_sync "$1" "$2" "$after" "$3"; then
        log "rolled back v$2 access after failed update"
    else
        log "ERROR: v$2 access rollback unverified"
    fi
}

classify_ipt_err() {
    local _bin="${1%% *}"
    if [ "$DRY" != "1" ] && [ "$_bin" != "sh" ] && ! command -v "$_bin" >/dev/null 2>&1 && [ ! -x "$_bin" ]; then
        echo "node_missing"
        return 0
    fi
    case "$(printf '%s' "$LAST_RUN_ERR" | tr 'A-Z' 'a-z')" in
        *no\ such\ file*|*not\ found*|*does\ not\ exist*|*can\'t\ initialize*)
            echo "node_missing"
            ;;
        *)
            echo "permission_denied"
            ;;
    esac
}

write_state() {
    [ "$DRY" = 1 ] && return 0
    mkdir -p "$HNC_DIR/run" 2>/dev/null || true
    local _stmp
    _stmp=$(mktemp "$STATE.XXXXXX") || return 1
    if printf '%s\n' "$1" > "$_stmp" 2>/dev/null && [ -s "$_stmp" ]; then
        mv -f "$_stmp" "$STATE" 2>/dev/null || rm -f "$_stmp" 2>/dev/null || true
    else
        rm -f "$_stmp" 2>/dev/null || true
    fi
}

write_json_state() {  # $1=state $2=mode $3=entries $4=v4 $5=v6 $6=reason_code $7=detail
    [ "$DRY" = 1 ] && return 0
    mkdir -p "$HNC_DIR/run" 2>/dev/null || true
    local _jtmp _ts _det
    _jtmp=$(mktemp "$JSON_STATE.XXXXXX") || return 1
    _ts=$(date +%s 2>/dev/null || echo 0)
    _det=$(printf '%s' "$7" | tr -d '"\\\r\n')
    if printf '{"state":"%s","mode":"%s","entries":%s,"ap_iface":"%s","v4":"%s","v6":"%s","reason_code":"%s","detail":"%s","ts":%s}\n' \
        "$1" "$2" "${3:-0}" "${AP_IFACE_CACHE:-}" "$4" "$5" "$6" "$_det" "$_ts" > "$_jtmp" 2>/dev/null && [ -s "$_jtmp" ]; then
        mv -f "$_jtmp" "$JSON_STATE" 2>/dev/null || rm -f "$_jtmp" 2>/dev/null || true
    else
        rm -f "$_jtmp" 2>/dev/null || true
    fi
}

count_entries() { set -- $ENTRIES; echo $#; }

wg_fail() {
    local family=$1 code=$2 v4s=skip v6s=skip
    if [ "$family" = 6 ]; then v6s=fail; else v4s=fail; fi
    log "ERROR: v$family $CMD failed (mode=$MODE reason=$code)"
    write_state "failed mode=$MODE v4=$v4s v6=$v6s reason_code=$code ts=$(date +%s 2>/dev/null || echo 0)"
    write_json_state "failed" "$MODE" "$n" "$v4s" "$v6s" "$code" "iptables v$family $CMD unverified"
    echo "WEBUI_GUARD=failed v$family"
    exit 1
}

case "$CMD" in
    apply|remove)
        n=0
        . "$HNC_DIR/bin/hnc_filter_verify.sh" || exit 1
        if [ "$DRY" != 1 ]; then
            hncf_lock webui_guard || { echo "WEBUI_GUARD=busy"; exit 12; }
        fi
        old4=""; old6=""; new4=""; new6=""; HNCF_PARTIAL=0
        if [ "$CMD" = apply ]; then
            read_conf
            check_sta_ap_same || true
            wan_lan=$(upstream_lan_ifaces)
            n=$(count_entries)
            new4=$(wg_want 4)
            new6=$(wg_want 6)
        fi
        if [ "$DRY" != 1 ]; then
            hncf_tables || wg_fail "$HNCF_FAILED" read_failed
            old4=$(wg_profile "$HNCF4") || wg_fail 4 conflict
            if [ "$v6" = 1 ]; then old6=$(wg_profile "$HNCF6") || wg_fail 6 conflict; fi
        fi
        if ! wg_sync "$IPT" 4 "$old4" "$new4"; then
            wg_undo "$IPT" 4 "$old4"
            wg_fail 4 "$(classify_ipt_err "$IPT")"
        fi
        v6s=skip
        if [ "$v6" = 1 ]; then
            if ! wg_sync "$IP6T" 6 "$old6" "$new6"; then
                wg_undo "$IP6T" 6 "$old6"
                wg_undo "$IPT" 4 "$old4"
                wg_fail 6 "$(classify_ipt_err "$IP6T")"
            fi
            v6s=ok
        fi
        if [ "$CMD" = remove ]; then
            log "removed"
            write_state "removed reason_code=ok ts=$(date +%s 2>/dev/null || echo 0)"
            write_json_state "removed" "all" "0" "removed" "removed" "ok" "webui firewall guard removed"
            echo "WEBUI_GUARD=removed"
            exit 0
        fi
        result=applied
        _ok_rc="ok"
        _ok_det="webui firewall guard active"
        if [ "$HNCF_PARTIAL" = 8 ]; then
            result=partial
            _ok_rc=ipv6_unsupported
            _ok_det="IPv6 filter unavailable"
        elif [ -n "$CONF_ERR" ]; then
            _ok_rc="$CONF_ERR"
            _ok_det="config invalid, fail-closed to local_only"
        elif [ "$STA_AP_SAME" = "1" ]; then
            _ok_rc="sta_ap_same_iface"
            _ok_det="single-iface AP detected (${AP_IFACE_CACHE}), preserved AP access on shared interface"
        fi
        log "$result mode=$MODE entries=$n v6=$v6s reason_code=$_ok_rc ports=$PORTS"
        write_state "$result mode=$MODE entries=$n v4=ok v6=$v6s reason_code=$_ok_rc ts=$(date +%s 2>/dev/null || echo 0)"
        write_json_state "$result" "$MODE" "$n" "ok" "$v6s" "$_ok_rc" "$_ok_det"
        echo "WEBUI_GUARD=$result mode=$MODE entries=$n v6=$v6"
        exit "$HNCF_PARTIAL"
        ;;
    status)
        read_conf
        check_sta_ap_same || true
        _sn=$(count_entries)
        if [ "$JSON_OUT" = "1" ]; then
            if [ -r "$JSON_STATE" ] && [ -s "$JSON_STATE" ]; then
                cat "$JSON_STATE" 2>/dev/null
            else
                _s_rc="ok"
                [ -n "$CONF_ERR" ] && _s_rc="$CONF_ERR"
                [ -z "$CONF_ERR" ] && [ "$STA_AP_SAME" = "1" ] && _s_rc="sta_ap_same_iface"
                printf '{"state":"unknown","mode":"%s","entries":%s,"ap_iface":"%s","v4":"unknown","v6":"%s","reason_code":"%s","detail":"not applied yet","ts":0}\n' \
                    "$MODE" "$_sn" "${AP_IFACE_CACHE:-}" "$v6" "$_s_rc"
            fi
        else
            echo "mode=$MODE entries=$_sn ports=$PORTS v6=$v6"
            [ -f "$STATE" ] && [ -r "$STATE" ] && cat "$STATE" 2>/dev/null
        fi
        ;;
    *)
        echo "usage: webui_guard.sh apply|remove|status [--dry-run|--json]" >&2
        exit 2
        ;;
esac
exit 0
