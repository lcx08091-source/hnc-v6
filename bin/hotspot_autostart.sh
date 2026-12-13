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
# 字符串字段（带引号的 JSON 字符串）
# rc3.1.34 修 #48: 之前 `grep -o "...":"[^"]*"` 在字段含 `\"` (escape 引号)
# 时被切断 → SSID 截断 / 密码截断, 用户登录失败莫名其妙. 实际 SSID 标准允许
# `"` 字符 (32 字节内任意 UTF-8). 改用 awk 状态机, 识别 \" \\ \n \r \t \/
# 等 JSON escape 序列, 完整还原 string value. 同步覆盖 get_rule_str 一处, 数值
# / 布尔字段不受影响 (不会含转义字符).
get_rule_str() {
    awk -v key="$1" '
    {
        pat = "\"" key "\"[[:space:]]*:[[:space:]]*\""
        if (match($0, pat)) {
            i = RSTART + RLENGTH
            out = ""
            while (i <= length($0)) {
                c = substr($0, i, 1)
                if (c == "\\" && i + 1 <= length($0)) {
                    nc = substr($0, i+1, 1)
                    if      (nc == "\"") out = out "\""
                    else if (nc == "\\") out = out "\\"
                    else if (nc == "n")  out = out "\n"
                    else if (nc == "r")  out = out "\r"
                    else if (nc == "t")  out = out "\t"
                    else if (nc == "/")  out = out "/"
                    else                 out = out nc
                    i += 2
                } else if (c == "\"") {
                    print out
                    exit
                } else {
                    out = out c
                    i++
                }
            }
        }
    }' "$RULES" 2>/dev/null
}
# 数值字段
get_rule_num() {
    grep -oE "\"$1\"[[:space:]]*:[[:space:]]*-?[0-9][0-9.]*" "$RULES" 2>/dev/null \
        | head -1 | sed 's/.*:[[:space:]]*//'
}
# 布尔字段
get_rule_bool() {
    grep -oE "\"$1\"[[:space:]]*:[[:space:]]*(true|false)" "$RULES" 2>/dev/null \
        | head -1 | sed 's/.*:[[:space:]]*//'
}

get_setting() {
    local val=$(settings get global "$1" 2>/dev/null)
    [ "$val" = "null" ] || [ -z "$val" ] && echo "" || echo "$val"
}

# rc25: ColorOS 不支持命令行开「带网络共享」的热点(cmd tethering 无 shell 实现、
# svc wifi 无 hotspot 子命令);cmd wifi start-softap 只起「本地热点」(Android 明说
# 不激活 internet tethering)。所以这里手动做 NAT:把本地热点接口的流量
# MASQUERADE 到上联(默认路由)接口,让连上的设备能用手机流量上网。
# 全程 best-effort:失败只是没网,不影响热点起来(日志会记;否则请从系统设置开)。
detect_up_iface() {
    # rc26: Android 用策略路由(per-network 路由表),main 表常无 default route,
    # `ip route show default` 探不到。改用 `ip route get` 探实际互联网出口接口。
    # rc39 (P2-28): 不止探 1.1.1.1 —— 受限网络(企业/学校/部分地区)1.1.1.1 不可达
    # 会让出口探测失败 → NAT 不挂 → 客户端连上没网。依次试多个公共 IP,第一个
    # 探到 dev 即用(1.1.1.1 Cloudflare / 223.5.5.5 阿里 / 114.114.114.114)。
    for _t in 1.1.1.1 223.5.5.5 114.114.114.114; do
        _r=$(ip route get "$_t" 2>/dev/null)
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
    # 旧设备缺少探测器时，不凭私网 IPv4 将 STA 或副 STA 当作热点。
    for candidate in ap0 swlan0; do
        [ "$candidate" = "$up" ] && continue
        ip addr show "$candidate" 2>/dev/null | grep -q 'inet ' && { echo "$candidate"; return 0; }
    done
    return 1
}
setup_nat() {
    up=$(detect_up_iface)
    # rc27: 轮询等本地热点接口拿到 IP(最多 ~8s)。开机时系统忙,固定 sleep 2 可能
    # 还没就绪 → 找不到接口 → NAT 没挂 → 客户端没网。真机实测 wlan2 约 5s 才有 IP。
    ap=""; _t=0
    while [ "$_t" -lt 8 ]; do
        ap=$(detect_ap_iface "$up"); [ -n "$ap" ] && break
        sleep 1; _t=$((_t + 1))
    done
    if [ -z "$ap" ] || [ -z "$up" ]; then
        log "NAT: 找不到 ap=[$ap] / up=[$up](等了 ${_t}s),跳过 —— 客户端可能没网,请改从系统设置开热点"
        return 0
    fi
    log "NAT: ap=$ap up=$up(${_t}s 就绪)"
    log "NAT: ap=$ap up=$up,启用 ip_forward + MASQUERADE + FORWARD"
    { echo 1 > /proc/sys/net/ipv4/ip_forward; } 2>/dev/null || sysctl -w net.ipv4.ip_forward=1 2>/dev/null || true
    iptables -w 2 -t nat -C POSTROUTING -o "$up" -j MASQUERADE 2>/dev/null || iptables -w 2 -t nat -A POSTROUTING -o "$up" -j MASQUERADE 2>/dev/null || true
    iptables -w 2 -C FORWARD -i "$ap" -o "$up" -j ACCEPT 2>/dev/null || iptables -w 2 -A FORWARD -i "$ap" -o "$up" -j ACCEPT 2>/dev/null || true
    if ! iptables -w 2 -C FORWARD -i "$up" -o "$ap" -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT 2>/dev/null \
       && ! iptables -w 2 -C FORWARD -i "$up" -o "$ap" -m state --state RELATED,ESTABLISHED -j ACCEPT 2>/dev/null; then
        iptables -w 2 -A FORWARD -i "$up" -o "$ap" -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT 2>/dev/null \
            || iptables -w 2 -A FORWARD -i "$up" -o "$ap" -m state --state RELATED,ESTABLISHED -j ACCEPT 2>/dev/null || true
    fi
    log "NAT: done (ap=$ap up=$up)"
}
teardown_nat() {
    up=$(detect_up_iface)
    [ -n "$up" ] && iptables -w 2 -t nat -D POSTROUTING -o "$up" -j MASQUERADE 2>/dev/null || true
    ap=$(detect_ap_iface "$up")
    if [ -n "$ap" ] && [ -n "$up" ]; then
        iptables -w 2 -D FORWARD -i "$ap" -o "$up" -j ACCEPT 2>/dev/null || true
        iptables -w 2 -D FORWARD -i "$up" -o "$ap" -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT 2>/dev/null || true
        iptables -w 2 -D FORWARD -i "$up" -o "$ap" -m state --state RELATED,ESTABLISHED -j ACCEPT 2>/dev/null || true
    fi
    log "NAT: torn down"
}

CMD=${1:-start}

case "$CMD" in

start|start-now)
    log "=== Hotspot autostart begin (cmd=$CMD) ==="
    # v5.12: 开机自启(start)先问定时/充电规则; 手动"立即开启"(start-now)不受限。
    if [ "$CMD" = "start" ] && [ -f "$HNC_DIR/bin/hotspot_schedule.sh" ] \
        && ! HNC_DIR="$HNC_DIR" sh "$HNC_DIR/bin/hotspot_schedule.sh" --check; then
        log "skip: 不在热点定时时段内或未在充电(hotspot_time_* / hotspot_charging_only)"
        exit 0
    fi

    # ── 0. 读取用户配置（全部来自 rules.json）────────────────
    # v3.4.9: 删除充电限制 / 时间段限制(用户用不上,徒增配置复杂度)
    DELAY=$(get_rule_num hotspot_delay)
    DELAY=${DELAY:-60}
    # rc24: 手动「立即启动」(start-now) 跳过开机延迟 —— 开机后台路径用 start 保留延迟,
    # 但 WebUI 点立即启动若也睡 60s 会让 Go action 超时 + WebUI 卡死。
    [ "$CMD" = "start-now" ] && DELAY=0

    log "Config: delay=${DELAY}s"

    # 检查:开机延迟（等待系统稳定）
    if [ "$DELAY" -gt 0 ] 2>/dev/null; then
        log "Waiting ${DELAY}s before starting hotspot (boot delay)..."
        sleep "$DELAY"
    fi

    log "All checks passed, proceeding to start hotspot"

    # ── 1. 注入 SELinux 策略 ────────────────────────────────
    log "Injecting SELinux policies..."
    KSU_BIN=""
    for _kb in /data/adb/ksud /data/adb/ksu/bin/ksud; do
        [ -x "$_kb" ] && { KSU_BIN="$_kb"; break; }
    done
    unset _kb
    MAGISK_POLICY=$(command -v magiskpolicy 2>/dev/null)

    inject_rule() {
        [ -n "$KSU_BIN" ] && [ -x "$KSU_BIN" ] && "$KSU_BIN" sepolicy patch "$1" 2>/dev/null && return 0
        [ -n "$MAGISK_POLICY" ] && "$MAGISK_POLICY" --live "$1" 2>/dev/null && return 0
        return 1
    }

    for RULE in \
        "allow shell network_stack:binder { call transfer }" \
        "allow shell tethering_service:binder { call transfer }" \
        "allow shell wifi_service:binder { call transfer }" \
        "allow shell network_stack:service_manager find" \
        "allow shell tethering_service:service_manager find" \
        "allow su network_stack:binder { call transfer }" \
        "allow su tethering_service:binder { call transfer }" \
        "allow su wifi_service:binder { call transfer }" \
        "allow su network_stack:service_manager find" \
        "allow su tethering_service:service_manager find" \
        "allow system_app tethering_service:binder { call transfer }" \
        "allow platform_app tethering_service:binder { call transfer }"; do
        inject_rule "$RULE"
    done
    sleep 1

    # ── 2. 等待 WifiService 就绪 ────────────────────────────
    # rc25: 不再 svc wifi enable —— softap 不需要开 STA WiFi(真机实测 WiFi 关着也能起),
    # 之前 enable 会无谓打开用户的 WiFi。仅等 WifiService 可响应即可。
    log "Waiting for WifiService..."
    i=0
    while [ $i -lt 15 ]; do
        [ -n "$(cmd wifi status 2>/dev/null)" ] && break
        sleep 1; i=$((i+1))
    done
    log "WifiService check done (${i} retries)"

    # ── 3. 读取 SSID / 密码（v3.3.0：改从 rules.json）─────
    AP_SSID="${2:-$(get_rule_str hotspot_ssid)}"
    AP_PASS="${3:-$(get_rule_str hotspot_pass)}"
    [ -z "$AP_SSID" ] && AP_SSID="$(get_setting wifi_ap_ssid)"
    [ -z "$AP_PASS" ] && AP_PASS="$(get_setting wifi_ap_password)"
    [ -z "$AP_SSID" ] && AP_SSID="MyHotspot"
    if [ -z "$AP_PASS" ]; then
        log "WARN: hotspot_pass is empty (neither rules.json nor system settings set); refusing hardcoded weak password or open downgrade for start-softap"
    fi
    log "SSID=$AP_SSID"

    # ── 4. 启动热点（先探测再按可用方法链尝试）────────────────
    # v5.20: 方法链由 bin/hnc_compat.sh hnc_softap_probe 决定(cmd wifi help / cmd -l /
    # svc wifi 帮助文本), 顺序: softap_band(start-softap -b any, Android 12+/ColorOS 主力)
    # → softap(不带 -b, Android 11 / 不认 -b 的 ROM)→ tethering_cmd(个别 ROM 的
    # cmd tethering, 系统 NAT)→ svc_hotspot(个别定制 ROM)。加密类型只试帮助里列出的。
    # 结果写 run/softap_method.json(自检/WebUI 读)。库缺失时退回旧的固定顺序。
    # 记 START_METHOD:softap_local(系统不共享,需自建 NAT)/ system(原生共享,自带 NAT)。
    STARTED=0; START_METHOD=""; USED=""
    if [ -f "$HNC_DIR/bin/hnc_compat.sh" ]; then
        HNC_COMPAT_LIB=1 . "$HNC_DIR/bin/hnc_compat.sh"
        hnc_softap_probe
        CHAIN="$HNC_SOFTAP_CHAIN"
        # SEC: 配置了非空密码时绝不降级到 open; 未配置密码时跳过 start-softap(只允许系统原生热点方法)
        if [ -n "$AP_PASS" ]; then
            _filtered_secs=""
            for _s in $HNC_SOFTAP_SECS; do
                [ "$_s" = "open" ] && continue
                _filtered_secs="$_filtered_secs $_s"
            done
            HNC_SOFTAP_SECS="${_filtered_secs# }"
            unset _filtered_secs _s
        fi
        log "softap probe: chain=[$CHAIN] sec=[$HNC_SOFTAP_SECS] lohs=$_HC_P_LOHS sdk=$(getprop ro.build.version.sdk 2>/dev/null)"
        [ -n "$CHAIN" ] || log "softap probe: 本机没有任何可用的命令行开热点方法(Android 10 及以下无 start-softap), 请从系统设置开热点"
        for M in $CHAIN; do
            case "$M" in
                softap*) [ -n "$AP_PASS" ] || { log "skip $M: hotspot_pass not configured"; continue; } ;;
            esac
            RESULT=$(hnc_softap_try "$M" "$AP_SSID" "$AP_PASS")
            if [ $? -eq 0 ]; then
                STARTED=1; USED="$M"
                case "$M" in softap*) START_METHOD=softap_local ;; *) START_METHOD=system ;; esac
                log "started via $M${HNC_SOFTAP_SEC_USED:+ (sec=$HNC_SOFTAP_SEC_USED)}"
                break
            fi
            log "method $M failed: $(printf '%s' "$RESULT" | tr '\n' ' ' | cut -c1-160)"
        done
        # WifiService 刚就绪首次可能失败: 等 5s 对第一种 softap 方法再试一次
        if [ "$STARTED" = "0" ] && [ -n "$AP_PASS" ]; then
            case " $CHAIN " in
                *" softap_band "*|*" softap "*)
                    sleep 5
                    M=${CHAIN%% *}
                    RESULT=$(hnc_softap_try "$M" "$AP_SSID" "$AP_PASS") && {
                        STARTED=1; USED="$M"; START_METHOD=softap_local; log "started via $M (retry)"; }
                    ;;
            esac
        fi
        if [ "$STARTED" = "1" ]; then
            hnc_softap_record "$USED" 1 "sec=$HNC_SOFTAP_SEC_USED"
        else
            hnc_softap_record "${USED:-${CHAIN%% *}}" 0 "$RESULT"
        fi
    else
        # 旧固定顺序(hnc_compat.sh 缺失时): 非空密码绝不降级到 open, 无密码拒绝 start-softap
        if [ -n "$AP_PASS" ]; then
            for SEC in wpa2 wpa3 wpa3_transition; do
                RESULT=$(cmd wifi start-softap "$AP_SSID" "$SEC" "$AP_PASS" -b any 2>&1)
                echo "$RESULT" | grep -qiE "started|success" && { STARTED=1; START_METHOD=softap_local; log "started via start-softap (sec=$SEC -b any)"; break; }
            done
            if [ "$STARTED" = "0" ]; then
                for SEC in wpa2 wpa3; do
                    RESULT=$(cmd wifi start-softap "$AP_SSID" "$SEC" "$AP_PASS" 2>&1)
                    echo "$RESULT" | grep -qiE "started|success" && { STARTED=1; START_METHOD=softap_local; log "started via start-softap (sec=$SEC no-b)"; break; }
                done
            fi
        fi
        if [ "$STARTED" = "0" ]; then
            cmd tethering tether wifi 2>/dev/null && { STARTED=1; START_METHOD=system; log "started via cmd tethering (system NAT)"; }
        fi
        if [ "$STARTED" = "0" ]; then
            svc wifi hotspot enable 2>/dev/null && { STARTED=1; START_METHOD=system; log "started via svc (system NAT)"; }
        fi
    fi
    # 热点状态变了: 让接口探测器下次重新探测
    [ -f "$HNC_DIR/bin/hnc_iface.sh" ] && HNC_DIR="$HNC_DIR" sh "$HNC_DIR/bin/hnc_iface.sh" invalidate 2>/dev/null

    if [ "$STARTED" = "1" ]; then
        rm -f "$HNC_DIR/run/uplink_unsupported" "$HNC_DIR/run/uplink_fail_count" "$HNC_DIR/run/uplink_unsupported_logged" 2>/dev/null || true
        # 本地热点(softap_local)系统不共享流量 → 自建 NAT;系统原生共享已自带 NAT → 跳过,避免冲突。
        if [ "$START_METHOD" = "softap_local" ]; then
            setup_nat
        else
            log "NAT: 系统原生共享($START_METHOD)自带 NAT,跳过自建"
        fi
        log "=== Hotspot autostart SUCCESS (method=$START_METHOD) ==="
    else
        log "=== Hotspot autostart FAILED (所有方法都失败) ==="; exit 1
    fi
    ;;

stop)
    log "Stopping hotspot..."
    teardown_nat   # rc25: 先撤我们加的 NAT 规则
    cmd wifi stop-softap 2>/dev/null \
        || cmd tethering untether wifi 2>/dev/null \
        || svc wifi hotspot disable 2>/dev/null
    log "Stop command sent"
    [ -f "$HNC_DIR/bin/hnc_iface.sh" ] && HNC_DIR="$HNC_DIR" sh "$HNC_DIR/bin/hnc_iface.sh" invalidate 2>/dev/null
    ;;

status)
    ison=0
    if [ -f "$HNC_DIR/bin/hnc_iface.sh" ]; then
        candidate=$(HNC_DIR="$HNC_DIR" sh "$HNC_DIR/bin/hnc_iface.sh" get 2>/dev/null)
        case $? in 0) [ -z "$candidate" ] || ison=1 ;; 1) ;; *) exit 75 ;; esac
    elif detect_ap_iface "" >/dev/null; then ison=1; fi
    [ "$ison" = "0" ] && cmd wifi status 2>/dev/null | grep -qiE "ap started|hotspot" && ison=1
    echo $ison
    ;;

*)
    echo "Usage: $0 {start|start-now|stop|status} [ssid] [password]"
    exit 1
    ;;
esac
