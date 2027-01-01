#!/system/bin/sh

# v3.5.0 alpha-0: PATH 健壮性,见 service.sh
[ -z "$HNC_SKIP_PATH_HARDENING" ] && [ -z "$HNC_TEST_MODE" ] && export PATH=/system/bin:/system/xbin:/vendor/bin:$PATH:/data/local/hnc/bin
# hotspot_autostart.sh — 开机自动启动 WiFi 热点
# 用法: start [ssid] [pass] | stop | status
#
# v3.3.0 配置源修复：
#   用户级配置（hotspot_auto / hotspot_ssid / hotspot_pass /
#   hotspot_delay / hotspot_charging_only / hotspot_time_*）
#   现在统一从 rules.json 读取，与 WebUI 写入源保持一致。
#   同时移除原 start) 块里引号写坏的影子 get_cfg_* 函数，
#   统一走 get_rule_* 助手。
# rc3.1.13.1: config.json 已自 rc3.1.13 弃用 (字段全部迁移到 rules.json),
#   保留 1 个版本观察期, rc3.1.14+ 删除. 本脚本不再引用 config.json.

HNC_DIR=${HNC_DIR:-/data/local/hnc}
RULES=$HNC_DIR/data/rules.json
LOG=$HNC_DIR/logs/hotspot.log

log() { echo "[$(TZ=Asia/Shanghai date '+%Y-%m-%d %H:%M:%S')] [HOTSPOT] $1" >> "$LOG"; }

# ─── 从 rules.json 读取用户级字段 ─────────────────────────────
# 仅使用校验后的顶层字段，缺失与文件不可读、字段类型不对分开处理。
hotspot_top() {
    local value rc
    [ ! -L "$HNC_DIR/data" ] && [ -f "$RULES" ] && [ ! -L "$RULES" ] || return 2
    value=$(sh "$HNC_DIR/bin/hnc_json" get-top "$RULES" "$1" 2>/dev/null)
    rc=$?
    if [ "$rc" = 3 ] && [ -n "${2:-}" ]; then
        value=$(sh "$HNC_DIR/bin/hnc_json" get-top "$RULES" "$2" 2>/dev/null)
        rc=$?
    fi
    case "$rc" in
        0) printf '%s\n' "$value" ;;
        3) printf '%s\n' "${3:-}" ;;
        *) return 2 ;;
    esac
}
hotspot_delay() {
    local v
    v=$(hotspot_top hotspot_delay hotspot_delay_sec 60) || return 2
    case "$v" in \"*\") v=${v#\"}; v=${v%\"} ;; esac
    case "$v" in ''|*[!0-9]*) return 2 ;; esac
    [ "$v" -le 3600 ] 2>/dev/null || return 2
    printf '%s\n' "$v"
}
get_rule_str() {
    local raw
    raw=$(hotspot_top "$1" '' '""') || return 2
    # Go 也会转义 < > & 及行分隔符。按字节还原 UTF-8，拒绝控制符和孤立代理项。
    printf '%s\n' "$raw" | LC_ALL=C awk -v key="$1" '
    function hex4(p,   i,d,num){
        for(i=0;i<4;i++){
            d=index("0123456789abcdef",tolower(substr($0,p+i,1)))-1
            if(d<0) exit 2
            num=num*16+d
        }
        return num
    }
    function cont(cp){ return sprintf("%c",128+cp%64) }
    function unicode(cp){
        if(cp<32 || (cp>=127 && cp<160) || (cp>=55296 && cp<57344)) exit 2
        if(cp<128) return sprintf("%c",cp)
        if(cp<2048) return sprintf("%c",192+int(cp/64)) cont(cp)
        if(cp<65536) return sprintf("%c",224+int(cp/4096)) cont(int(cp/64)) cont(cp)
        return sprintf("%c",240+int(cp/262144)) cont(int(cp/4096)) cont(int(cp/64)) cont(cp)
    }
    {
        if(NR!=1 || $0 !~ /^".*"$/ || length>380) exit 2
        for(i=2;i<length;i++){
            c=substr($0,i,1)
            if(c=="\\"){
                c=substr($0,++i,1)
                if(c=="u"){
                    n=hex4(i+1); i+=4
                    if(n>=55296 && n<56320){
                        if(substr($0,i+1,2)!="\\u") exit 2
                        lo=hex4(i+3); i+=6
                        if(lo<56320 || lo>=57344) exit 2
                        n=65536+(n-55296)*1024+lo-56320
                    }
                    c=unicode(n)
                }else if(c!="\\" && c!="\"" && c!="/") exit 2
            }
            out=out c
        }
        if(out~/[[:cntrl:]]/ || out~/\302[\200-\237]/) exit 2
        if(key=="hotspot_ssid" && length(out)>32) exit 2
        if(key=="hotspot_pass" && length(out)>0 && (length(out)<8 || length(out)>63)) exit 2
        print out
    }'
}

get_setting() {
    local val
    val=$(_hc_radio settings get global "$1" 2>/dev/null) || return 1
    [ "$val" = "null" ] || printf '%s\n' "$val"
}

# rc25: ColorOS 不支持命令行开「带网络共享」的热点(cmd tethering 无 shell 实现、
# svc wifi 无 hotspot 子命令);cmd wifi start-softap 只起「本地热点」(Android 明说
# 不激活 internet tethering)。所以这里手动做 NAT:把本地热点接口的流量
# MASQUERADE 到上联(默认路由)接口,让连上的设备能用手机流量上网。
# 只对本模块已确认的本地热点和可用出口尝试，不能核实共享时单独返回 8。
detect_up_iface() {
    tc_bind_iproute "$HNC_DIR" || return 1
    # rc26: Android 用策略路由(per-network 路由表),main 表常无 default route,
    # `ip route show default` 探不到。改用 `ip route get` 探实际互联网出口接口。
    # rc39 (P2-28): 不止探 1.1.1.1 —— 受限网络(企业/学校/部分地区)1.1.1.1 不可达
    # 会让出口探测失败 → NAT 不挂 → 客户端连上没网。依次试多个公共 IP,第一个
    # 探到 dev 即用(1.1.1.1 Cloudflare / 223.5.5.5 阿里 / 114.114.114.114)。
    for _t in 1.1.1.1 223.5.5.5 114.114.114.114; do
        _r=$(ip route get "$_t" 2>/dev/null) || continue
        case "$_r" in
            *" dev "*) _r=${_r#*dev }; echo "${_r%% *}"; return ;;
        esac
    done
}
detect_ap_iface() {
    local up=$1 candidate
    if [ -f "$HNC_DIR/bin/hnc_iface.sh" ]; then
        candidate=$(HNC_DIR="$HNC_DIR" sh "$HNC_DIR/bin/hnc_iface.sh" detect 2>/dev/null) || return $?
        [ -n "$candidate" ] && [ "$candidate" != "$up" ] || return 1
        echo "$candidate"
        return 0
    fi
    # 无法核实接口代次和角色，交给上层延后重试。
    return 75
}
setup_nat() {
    local ap=$1 up
    up=$(detect_up_iface) || return 1
    [ -n "$up" ] && [ "$up" != "$ap" ] || { log "NAT: no distinct uplink"; return 1; }
    HNC_DIR="$HNC_DIR" sh "$HNC_DIR/bin/hnc_hotspot_nat.sh" apply "$ap" "$up"
}
teardown_nat() {
    [ -e "$HNC_DIR/run/hotspot_nat.owner" ] || [ -L "$HNC_DIR/run/hotspot_nat.owner" ] || return 0
    HNC_DIR="$HNC_DIR" sh "$HNC_DIR/bin/hnc_hotspot_nat.sh" cleanup
}
request_stop() {
    local result
    result=$(_hc_radio "$@" 2>&1) || return 1
    printf '%s\n' "$result" | grep -qiE 'error|fail|invalid|denied|unknown|not[[:space:]]|false|usage|no shell' && return 1
    return 0
}

CMD=${1:-start}

case "$CMD" in
    start|start-now|stop|generation|cancel-pending)
        log_error() { log "$*"; }
        for lib in tc_ownership hnc_compat; do
            [ -f "$HNC_DIR/bin/$lib.sh" ] && [ ! -L "$HNC_DIR/bin/$lib.sh" ] || {
                log "hotspot helper unavailable, use system settings"
                exit 1
            }
        done
        . "$HNC_DIR/bin/tc_ownership.sh"
        HNC_COMPAT_LIB=1 . "$HNC_DIR/bin/hnc_compat.sh"
        _HC_HS_EXPECTED=""
        ;;
esac

hotspot_require_current() {
    hnc_hotspot_current && return 0
    log "cancelled stale hotspot request"
    exit 75
}

hotspot_boot_allowed() {
    HNC_DIR="$HNC_DIR" sh "$HNC_DIR/bin/hotspot_schedule.sh" --check
    case $? in
        0) return 0 ;;
        1) log "skip: outside hotspot window or not charging"; exit 0 ;;
        *) log "schedule or power status unavailable"; exit 75 ;;
    esac
}

case "$CMD" in

generation) hnc_hotspot_generation; exit $? ;;
cancel-pending) hnc_hotspot_cancel; exit $? ;;

start|start-now)
    _HC_HS_EXPECTED=${4:-}
    if [ -z "$_HC_HS_EXPECTED" ]; then _HC_HS_EXPECTED=$(hnc_hotspot_generation) || exit 75; fi
    hotspot_require_current
    log "=== Hotspot autostart begin (cmd=$CMD) ==="
    # v5.12: 开机自启(start)先问定时/充电规则; 手动"立即开启"(start-now)不受限。
    if [ "$CMD" = start ]; then hotspot_boot_allowed; fi

    # ── 0. 读取用户配置（全部来自 rules.json）────────────────
    # v3.4.9: 删除充电限制 / 时间段限制(用户用不上,徒增配置复杂度)
    DELAY=$(hotspot_delay) || { log "invalid hotspot delay or unreadable settings"; exit 2; }
    # rc24: 手动「立即启动」(start-now) 跳过开机延迟 —— 开机后台路径用 start 保留延迟,
    # 但 WebUI 点立即启动若也睡 60s 会让 Go action 超时 + WebUI 卡死。
    [ "$CMD" = "start-now" ] && DELAY=0

    log "Config: delay=${DELAY}s"

    # 检查:开机延迟（等待系统稳定）
    if [ "$DELAY" -gt 0 ] 2>/dev/null; then
        log "Waiting ${DELAY}s before starting hotspot (boot delay)..."
        sleep "$DELAY"
    fi

    # 延迟期间可能暂停、撤销自启、跨过允许时段或切换配置版本。
    [ ! -e "$HNC_DIR/data/hnc.paused" ] && [ ! -L "$HNC_DIR/data/hnc.paused" ] || { log "skip: HNC paused"; exit 1; }
    if [ "$CMD" = start ] && [ -z "${2:-}" ]; then
        enabled=$(hotspot_top hotspot_auto hotspot_autostart false) || { log "hotspot config unavailable"; exit 2; }
        case "$enabled" in true|'"true"') ;; false|'"false"') log "skip: autostart disabled"; exit 0 ;; *) exit 2 ;; esac
        hotspot_boot_allowed
    fi

    # 不在开机延迟期间持锁。停止请求先换代，再等当前命令结束。
    hnc_hotspot_lock radio || { log "hotspot worker busy"; exit 75; }
    hotspot_require_current

    # softap 不要求开启 STA。等待 WifiService 就绪，兼容仅有 svc 的旧设备。
    i=0
    while command -v cmd >/dev/null 2>&1 && [ "$i" -lt 15 ]; do
        hotspot_require_current
        [ -n "$(_hc_radio cmd wifi status 2>/dev/null)" ] && break
        sleep 1; i=$((i+1))
    done

    # 所有配置写者原子替换 rules.json。凭据必须来自同一代文件。
    snapshot=$(stat -c '%d:%i:%s:%Y' "$RULES" 2>/dev/null) || exit 2
    AP_SSID=${2:-}
    AP_PASS=${3:-}
    if [ -z "$AP_SSID" ]; then AP_SSID=$(get_rule_str hotspot_ssid) || { log "invalid hotspot SSID"; exit 2; }; fi
    if [ -z "$AP_PASS" ]; then AP_PASS=$(get_rule_str hotspot_pass) || { log "invalid hotspot password"; exit 2; }; fi
    [ "$snapshot" = "$(stat -c '%d:%i:%s:%Y' "$RULES" 2>/dev/null)" ] || { log "hotspot settings changed, retry"; exit 75; }
    [ -z "$AP_SSID" ] && AP_SSID="$(get_setting wifi_ap_ssid)"
    [ -z "$AP_PASS" ] && AP_PASS="$(get_setting wifi_ap_password)"
    [ -z "$AP_SSID" ] && AP_SSID="MyHotspot"

    # 只按帮助列出的安全类型尝试。未知回执必须先读回，不能继续重发。
    hotspot_require_current
    if [ "${5:-}" = scheduled ]; then
        HNC_DIR="$HNC_DIR" sh "$HNC_DIR/bin/hotspot_schedule.sh" --check || { log "schedule changed before dispatch"; exit 75; }
    fi
    hnc_softap_probe
    CHAIN="$HNC_SOFTAP_CHAIN"
    USED=""; START_METHOD=""; RECEIPT=""
    # 回复未知时，启动前就存在的接口不足以证明本次请求已生效。
    prior_ap=$(detect_ap_iface "")
    prior_rc=$?
    prior_idx=""
    [ -z "$prior_ap" ] || prior_idx=$(tc_ifindex "$prior_ap")
    matches_start_request() {
        local current_idx
        [ "$RECEIPT" != 0 ] && [ "$prior_rc" != 1 ] || return 0
        [ "$prior_rc" = 0 ] || return 1
        [ "$1" = "$prior_ap" ] || return 0
        [ -n "$prior_idx" ] && current_idx=$(tc_ifindex "$1") && [ "$current_idx" != "$prior_idx" ]
    }
    try_hotspot_method() {
        local method=$1 rc
        hotspot_require_current
        case "$method" in softap*) [ -n "$AP_PASS" ] || return 1 ;; esac
        hnc_softap_try "$method" "$AP_SSID" "$AP_PASS" >/dev/null 2>&1
        rc=$?
        hotspot_require_current
        case "$rc" in 0|75) ;; *) log "method $method failed"; return 1 ;; esac
        USED=$method
        RECEIPT=$rc
        case "$method" in softap*) START_METHOD=softap_local ;; *) START_METHOD=system ;; esac
        return 0
    }
    for M in $CHAIN; do
        try_hotspot_method "$M" && break
    done
    # WifiService 冷启动只允许一次有界的追加尝试。
    if [ -z "$USED" ] && [ -n "$AP_PASS" ]; then
        first=${CHAIN%% *}
        case "$first" in softap*) sleep 5; try_hotspot_method "$first" ;; esac
    fi
    unset AP_PASS
    if [ -z "$USED" ]; then
        hnc_softap_record "${CHAIN%% *}" 0 "no accepted command"
        log "hotspot start failed or unavailable, use system settings"
        exit 1
    fi

    [ -f "$HNC_DIR/bin/hnc_iface.sh" ] && HNC_DIR="$HNC_DIR" sh "$HNC_DIR/bin/hnc_iface.sh" invalidate 2>/dev/null
    ap=""; i=0
    while [ "$i" -lt 8 ]; do
        hotspot_require_current
        ap=$(detect_ap_iface "") && [ -n "$ap" ] && matches_start_request "$ap" && break
        ap=""; i=$((i+1)); sleep 1
    done
    if [ -z "$ap" ]; then
        hnc_softap_record "$USED" 0 "AP interface unverified"
        log "hotspot start requested via $USED, interface unverified"
        exit 75
    fi
    hotspot_require_current
    hnc_softap_record "$USED" 1 "ap=$ap sec=$HNC_SOFTAP_SEC_USED"
    log "started via $USED (ap=$ap)"
    rm -f "$HNC_DIR/run/uplink_unsupported" "$HNC_DIR/run/uplink_fail_count" "$HNC_DIR/run/uplink_unsupported_logged" 2>/dev/null || true
    if [ "$START_METHOD" = softap_local ]; then
        setup_nat "$ap" || { log "local AP available, sharing unverified; use system tethering"; exit 8; }
    else
        teardown_nat || { log "old manual sharing cleanup incomplete"; exit 8; }
        log "system tethering requested; forwarding owned by Android"
    fi
    ;;

stop)
    rc=0
    hnc_hotspot_cancel || { log "cannot cancel outstanding requests"; rc=1; }
    i=0
    while ! hnc_hotspot_lock radio; do
        [ "$i" -lt 24 ] || { log "cannot stop: radio worker still busy"; exit 75; }
        sleep 0.25 2>/dev/null || sleep 1
        i=$((i+1))
    done
    teardown_nat || { log "NAT cleanup incomplete"; rc=1; }
    if request_stop cmd wifi stop-softap || request_stop cmd tethering untether wifi || request_stop svc wifi hotspot disable; then
        log "Stop command sent; waiting for system state"
    else
        log "Stop command failed, use system settings"
        rc=1
    fi
    [ -f "$HNC_DIR/bin/hnc_iface.sh" ] && HNC_DIR="$HNC_DIR" sh "$HNC_DIR/bin/hnc_iface.sh" invalidate 2>/dev/null
    exit "$rc"
    ;;

status)
    if [ -f "$HNC_DIR/bin/hnc_iface.sh" ]; then
        probe=get
        [ "${2:-}" != --fresh ] || probe=detect
        candidate=$(HNC_DIR="$HNC_DIR" sh "$HNC_DIR/bin/hnc_iface.sh" "$probe" 2>/dev/null)
        case $? in 0) [ -n "$candidate" ] || exit 75; echo 1 ;; 1) echo 0 ;; *) exit 75 ;; esac
    else
        exit 75
    fi
    ;;

*)
    echo "Usage: $0 {start|start-now|stop|status} [ssid] [password]"
    exit 1
    ;;
esac
