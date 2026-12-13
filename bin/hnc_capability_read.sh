#!/system/bin/sh
# 只读库，调用方提供 HNC_DIR。hnc_cap_read <iface> <ifindex> <最早时间> <tc|cooling|布尔键>
# 非零表示证据不足。TC 模式一次读完同一快照，冷却标记独立按 30 分钟核验。
# schema 2 由 capability_probe.sh 原子发布，只有同次开机、同代网卡、
# 完整且仍新鲜的布尔结果才能跳过恢复或记入六小时缓存。
hnc_cap_read() {
    local iface=$1 idx=$2 since=$3 key=$4 cap="$HNC_DIR/run/capabilities.json" n now up rest seen
    case "$iface" in ''|lo|ifb0|-*|.|..|*[!a-zA-Z0-9_.:-]*|????????????????*) return 1 ;; esac
    case "$idx" in ''|0*|*[!0-9]*) return 1 ;; esac
    { read -r seen < "${HNC_SYS_NET:-/sys/class/net}/$iface/ifindex"; } 2>/dev/null && [ "$idx" = "$seen" ] || return 1
    [ "$key" != cooling ] || cap="$HNC_DIR/run/uplink_unsupported"
    [ -f "$cap" ] && [ ! -L "$cap" ] || return 1
    n=$(stat -c %s "$cap" 2>/dev/null) && [ "$n" -gt 0 ] && [ "$n" -le 262144 ] || return 1
    now=$(date +%s) && { IFS=. read -r up rest < /proc/uptime; } 2>/dev/null || return 1
    case "$up" in ''|*[!0-9]*) return 1 ;; esac
    sh "$HNC_DIR/bin/json_guard.sh" "$cap" >/dev/null 2>&1 || return 1
    # 生产者写单层对象。逐个消费标量，拒绝重复键和字符串内的伪字段。
    LC_ALL=C awk -v iface="$iface" -v idx="$idx" -v since="$since" -v now="$now" \
        -v up="$up" -v age=21600 -v key="$key" '
        function flag(k){return v[k] ~ /^(true|false)$/ ? v[k] : "unknown"}
        function mode(k,    x) {
            x=v[k]
            if(x !~ /^"[a-z_]+"$/) return "unknown"
            return substr(x,2,length(x)-2)
        }
        function trim(){ sub(/^[[:space:]]+/, "", s) }
        { s=s $0 " " }
        END {
            trim()
            if(!sub(/^\{/,"",s)) exit 1
            while (1) {
                trim()
                if(!match(s,/^"[a-zA-Z0-9_]+"/)) exit 1
                k=substr(s,2,RLENGTH-2)
                if(k in v) exit 1
                s=substr(s,RLENGTH+1); trim()
                if(!sub(/^:/,"",s)) exit 1
                trim()
                if(!match(s,/^("([^"\\]|\\.)*"|true|false|null|-?[0-9]+([.][0-9]+)?([eE][+-]?[0-9]+)?)/)) exit 1
                v[k]=substr(s,1,RLENGTH)
                s=substr(s,RLENGTH+1); trim()
                if(s~/^}[[:space:]]*$/) break
                if(!sub(/^,/,"",s)) exit 1
            }
            if(key=="cooling") {
                ts=v["since"]
                if(v["ifb_unsupported"]!="true" || v["iface"]!="\"" iface "\"" ||
                   "i" v["ifindex"]!="i" idx || ts !~ /^[1-9][0-9]*$/ ||
                   ts+0>now+0 || now-ts>=1800 || now-ts>up+1) exit 1
                print "true"
                exit
            }
            ts=v["generated_at"]
            if(v["qdisc_probe"] ~ /^"(pending|failed)"$/ || v["schema"] !~ /^2$/ || v["probe_complete"]!="true" || v["probe_iface"]!="\"" iface "\"" ||
               "i" v["probe_ifindex"]!="i" idx || ts !~ /^[1-9][0-9]*$/ || ts+0<since+0 || ts+0>now+0 ||
               now-ts>=age+0 || now-ts>up+1 || v["tc_htb"] !~ /^(true|false)$/ ||
               v["uplink_supported"] !~ /^(true|false)$/) exit 1
            if(key=="tc") {
                print flag("tc_htb"), flag("tc_netem"), flag("uplink_supported"), mode("uplink_mode"), \
                    flag("tc_cake_supported"), flag("tc_fq_codel_supported"), mode("sqm_recommended_mode")
            } else if(key=="probe_complete" || key=="tc_htb" || key=="uplink_supported") print flag(key)
            else exit 1
        }
    ' "$cap"
}
