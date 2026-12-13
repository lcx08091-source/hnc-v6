#!/system/bin/sh

HNC_DIR=${HNC_DIR:-${HNC:-/data/local/hnc}}
_he_loaded=0
for _he in "${MODDIR:-}/bin/hnc_env.sh" "$HNC_DIR/bin/hnc_env.sh" "${0%/*}/hnc_env.sh"; do
    case "$_he" in /bin/hnc_env.sh) continue ;; esac
    if [ -f "$_he" ]; then . "$_he"; _he_loaded=1; break; fi
done
if [ "$_he_loaded" = "0" ] && [ -z "${HNC_SKIP_PATH_HARDENING:-}" ] && [ -z "${HNC_TEST_MODE:-}" ]; then
    export PATH="/system/bin:/system/xbin:/vendor/bin:/apex/com.android.runtime/bin:${PATH:-}:/data/adb/ksu/bin:/data/adb/ap/bin:/data/adb/magisk:/data/local/hnc/bin"
fi
unset _he _he_loaded

if [ -z "${HNC_TEST_MODE:-}" ] && [ -z "${HNC_SKIP_PATH_HARDENING:-}" ]; then
    if [ -x /system/bin/tc ]; then TC_BIN=/system/bin/tc; else TC_BIN=$(command -v tc 2>/dev/null || echo tc); fi
    if [ -x /system/bin/ip ]; then IP_BIN=/system/bin/ip; else IP_BIN=$(command -v ip 2>/dev/null || echo ip); fi
else
    TC_BIN=${TC_BIN:-$(command -v tc 2>/dev/null || echo tc)}
    IP_BIN=${IP_BIN:-$(command -v ip 2>/dev/null || echo ip)}
fi

# HNC v3.4.3+ — 智能 BPF tether offload 检测 (v6.1.0-rc.4 异构节点容错增强)
# 默认输出 (stdout): NOMAP | UNKNOWN | CAPABLE | ACTIVE
# --json / status 输出 JSON, 并原子落盘 $HNC_DIR/run/check_offload.json (含 reason_code)
# CAPABLE 说明有卸载能力，是否得到可比较的流量样本由 available 单独表示。

MODE_ARG="${1:-}"
BPF_DIR="${HNC_BPF_TETHER_DIR:-/sys/fs/bpf/tethering}"
P="$BPF_DIR/map_offload_tether_stats_map"
LIMIT_MAP="$BPF_DIR/map_offload_tether_limit_map"
OUT_JSON="$HNC_DIR/run/check_offload.json"
THRESHOLD=1048576   # 1 MB, 5 秒内增长低于这个值就不算 ACTIVE

if [ "$MODE_ARG" = "status" ]; then
    if [ -r "$OUT_JSON" ] && [ -s "$OUT_JSON" ]; then
        cat "$OUT_JSON" 2>/dev/null
    else
        printf '{"state":"NOMAP","available":false,"reason_code":"node_missing","detail":"status not sampled yet","ts":0}\n'
    fi
    exit 0
fi

emit_result() {
    _st="$1"
    _rc_code="$2"
    _det=$(printf '%s' "$3" | tr -d '"\\\r\n')
    _avail=false
    case "$_rc_code" in ok|tether_bpf_active) _avail=true ;; esac
    _ts=$(date +%s 2>/dev/null || echo 0)
    _j=$(printf '{"state":"%s","available":%s,"reason_code":"%s","detail":"%s","ts":%s}' \
        "$_st" "$_avail" "$_rc_code" "$_det" "$_ts")
    _saved=1
    if [ -d "$HNC_DIR/run" ] || mkdir -p "$HNC_DIR/run" 2>/dev/null; then
        _tmp="${OUT_JSON}.tmp.$$"
        if printf '%s\n' "$_j" > "$_tmp" 2>/dev/null && [ -s "$_tmp" ]; then
            if [ ! -d "$OUT_JSON" ] && chmod 600 "$_tmp" && mv -f "$_tmp" "$OUT_JSON"; then
                _saved=0
            else
                rm -f "$_tmp"
            fi
        else
            rm -f "$_tmp" 2>/dev/null || true
        fi
    fi
    if [ "$MODE_ARG" = "--json" ]; then
        printf '%s\n' "$_j"
    else
        echo "$_st"
    fi
    exit "$_saved"
}

# tc filter 链里有没有 AOSP tether offload 程序(优先走 /system/bin/tc)
tc_has_tether_prog() {
    command -v "$TC_BIN" >/dev/null 2>&1 || [ -x "$TC_BIN" ] || return 1
    _sys_net="${HNC_SYS_NET:-/sys/class/net}"
    [ -d "$_sys_net" ] && [ -r "$_sys_net" ] || return 1
    for d in "$_sys_net"/*; do
        [ -e "$d" ] || continue
        i=${d##*/}
        case "$i" in
            lo|sit*|tunl*|ip6tnl*|ip_vti*|ip6_vti*|dummy*|gre*|ip6gre*) continue ;;
        esac
        if "$TC_BIN" filter show dev "$i" ingress 2>/dev/null \
             | grep -qE 'tether_(upstream|downstream)[46]'; then
            return 0
        fi
    done
    return 1
}

# 缺少可读统计并不代表配额控制或 tether 程序不存在。
offload_capable() {
    [ -f "$LIMIT_MAP" ] && return 0
    for prog in "$BPF_DIR"/prog_offload_schedcls_tether_*; do
        [ -f "$prog" ] && return 0
    done
    tc_has_tether_prog
}

unavailable() {
    local state=UNKNOWN
    if [ -n "$FIRST" ] || offload_capable; then
        state=CAPABLE
    elif [ "$1" = node_missing ]; then
        state=NOMAP
    fi
    emit_result "$state" "$1" "$2"
}

# 每次读取都单独校验。bpffs 调试文本未开放、格式不明、空表分别报告。
# 已知格式：ifindex: {rxPackets, rxBytes, rxErrors, txPackets, txBytes, txErrors}
read_sample() {
    local raw rc
    [ -e "$P" ] && [ -f "$P" ] || return 11
    [ -r "$P" ] || return 12
    raw=$(cat "$P" 2>/dev/null); rc=$?
    if [ "$rc" != 0 ]; then
        [ -e "$P" ] || return 11
        return 12
    fi
    printf '%s\n' "$raw" | tr ':{},' '    ' | awk '
        /^[[:space:]]*#/ || !NF { next }
        NF!=7 || $1!~/^[1-9][0-9]*$/ || $1+0>2147483647 || seen[$1]++ {bad=1; next}
        {
            for(i=2;i<=7;i++) {
                if ($i!~/^[0-9]+$/ || length($i)>20 ||
                    (length($i)==20 && ("x" $i)>"x18446744073709551615")) bad=1
            }
            printf "%s %s %s\n",$1,$3,$6
            n++
        }
        END {if(bad)exit 13; if(!n)exit 14}'
}

sample_failed() {
    case "$1" in
        11) unavailable node_missing "tether stats map unavailable" ;;
        12) unavailable permission_denied "tether stats map read denied" ;;
        13) unavailable parse_error "unknown tether stats format" ;;
        14) unavailable empty_map "no tether counters yet" ;;
        *) unavailable read_failed "unable to read tether stats" ;;
    esac
}

FIRST=""
if { [ -d "${BPF_DIR%/*}" ] && [ ! -x "${BPF_DIR%/*}" ]; } ||
   { [ -d "$BPF_DIR" ] && { [ ! -r "$BPF_DIR" ] || [ ! -x "$BPF_DIR" ]; }; }; then
    unavailable permission_denied "tether bpf directory not searchable"
fi
FIRST=$(read_sample) || { rc=$?; FIRST=""; sample_failed "$rc"; }
sleep "${HNC_OFFLOAD_SLEEP:-5}" || unavailable probe_failed "sampling interrupted"
SECOND=$(read_sample) || sample_failed "$?"

# 保留每个接口、每个方向的单调性。先按十进制高低位求差，避免 64 位累计值在
# mksh 或 awk 浮点数中溢出或舍入后被判成流量增长。
delta=$(printf '%s\n-\n%s\n' "$FIRST" "$SECOND" | awk -v threshold="$THRESHOLD" '
    function diff(a,b, ah,al,bh,bl) {
        if(length(a)>6){ah=substr(a,1,length(a)-6);al=substr(a,length(a)-5)}else{ah=0;al=a}
        if(length(b)>6){bh=substr(b,1,length(b)-6);bl=substr(b,length(b)-5)}else{bh=0;bl=b}
        return (ah-bh)*1000000 + (al-bl)
    }
    $1=="-" {second=1;next}
    !second {rx[$1]=$2;tx[$1]=$3;n++;next}
    {
        if(!($1 in rx))changed=1
        else {
            n--
            a=diff($2,rx[$1]);b=diff($3,tx[$1])
            if(a<0 || b<0)reset=1
            total+=a+b
        }
    }
    END {if(changed||n)print "keys_changed";else if(reset)print "counter_reset";
         else if(total>=threshold)print "active";else print "ok"}') ||
    unavailable read_failed "tether stats comparison failed"
case "$delta" in
    active) emit_result ACTIVE tether_bpf_active "tether BPF traffic increased above threshold" ;;
    ok) emit_result CAPABLE ok "tether counters readable, below activity threshold" ;;
    keys_changed|counter_reset) unavailable "$delta" "tether counter baseline changed" ;;
    *) unavailable read_failed "invalid tether stats comparison" ;;
esac
