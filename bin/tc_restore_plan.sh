#!/system/bin/sh
# 校验同一批只读快照，再一次提取顶层白名单字段。
# tc_restore_plan.sh IFACE [MID] 输出 TC 重放计划或指定槽的唯一 MAC。
# tc_restore_plan.sh IFACE --firewall [SNAPSHOT_DIR] 仅列出需持有的 MARK 与黑名单。
# 禁止把历史规则的 ip 用作设备的现地址。没有唯一实时地址时仅使用 MAC。
set -eu
umask 077
base=${HNC_DIR:-/data/local/hnc}
data="$base/data"
if [ "${2:-}" = --firewall ]; then data=${3:-$data}; fi
tmp=$(mktemp -d "$base/run/.tc-plan.XXXXXX")
cleanup() {
    rm -f "$tmp/rules" "$tmp/live" "$tmp/apps"
    rmdir "$tmp"
}
trap cleanup EXIT
trap 'exit 1' HUP INT TERM
cat "$data/rules.json" > "$tmp/rules"
if [ -z "${2:-}" ] && [ -f "$base/data/devices.json" ]; then
    cat "$base/data/devices.json" > "$tmp/live"
else
    printf '{}\n' > "$tmp/live"
fi
if [ -f "$data/app_limits.flat" ]; then
    cat "$data/app_limits.flat" > "$tmp/apps"
else
    : > "$tmp/apps"
fi
sh "$base/bin/json_guard.sh" "$tmp/rules" >/dev/null
sh "$base/bin/json_guard.sh" "$tmp/live" >/dev/null
LC_ALL=C awk -v now="$(date +%s)" -v iface="$1" -v lookup="${2:-}" '
function skip() { while (substr(doc,pos,1) ~ /[ \t\r\n]/) pos++ }
function ch() { return substr(doc,pos,1) }
function bad() { exit 1 }
function string(    start,c) {
    if (ch()!="\"") bad()
    start=++pos
    while (pos<=length(doc)) {
        c=ch(); pos++
        if (c=="\"") return substr(doc,start,pos-start-1)
        if (c=="\\") pos++
    }
    bad()
}
# 已经通过 json_guard，跳过无需读取的嵌套对象，不扫描昵称内的字段名。
function value(    c,start,depth) {
    c=ch()
    if (c=="\"") return string()
    start=pos
    if (c=="{"||c=="[") {
        do {
            c=ch()
            if (c=="\"") { string(); continue }
            if (c=="{"||c=="[") depth++
            if (c=="}"||c=="]") depth--
            pos++
        } while (depth && pos<=length(doc))
        if (depth) bad()
        return "!"
    }
    while (ch() ~ /[0-9a-zE+.-]/) pos++
    if (pos==start) bad()
    return substr(doc,start,pos-start)
}
function macok(m,    i,b) {
    if (length(m)!=17 || split(m,b,":")!=6) return 0
    for (i=1;i<=6;i++) if (b[i]!~/^[0-9a-f][0-9a-f]$/) return 0
    return 1
}
function ipok(ip,    b,i) {
    if (split(ip,b,"[.]")!=4) return 0
    for (i=1;i<=4;i++) if (b[i]!~/^(0|[1-9][0-9]?[0-9]?)$/ || b[i]+0>255) return 0
    return b[1]>0 && b[1]<224 && b[1]!=127
}
function blacklist(    m) {
    if (ch()!="[") bad()
    pos++; skip()
    while (ch()!="]") {
        m=tolower(string()); if (!macok(m)) bad()
        denied[m]=1; skip()
        if (ch()==",") { pos++; skip() }
    }
    pos++
}
function object(kind,m,    k,n,v,key) {
    if (ch()!="{") bad()
    pos++; skip()
    while (ch()!="}") {
        k=string()
        if (index(k,"\\") || index(k,SUBSEP)) bad()
        skip(); if (ch()!=":") bad()
        pos++; skip()
        key=kind SUBSEP m SUBSEP k
        if (seen[key]++) bad()
        if (kind=="root" && k=="devices") object("rules","")
        else if (kind=="root" && k=="blacklist") blacklist()
        else if (kind=="rules" || kind=="live") {
            n=tolower(k)
            if (!macok(n) || used[kind,n]++) bad()
            if (kind=="rules") { order[++count]=n; object("rule",n) }
            else { clients[n]=1; object("client",n) }
        } else {
            v=value()
            if (kind=="rule" && k~/^(mark_id|limit_enabled|limit_pending_sync|limit_target_up_mbps|down_mbps|up_mbps|delay_enabled|delay_ms|jitter_ms|loss_pct|sqm_enabled|app_qos)$/) rule[m,k]=v
            if (kind=="client" && k~/^(ip|iface|online|last_seen)$/) live[m,k]=v
        }
        skip()
        if (ch()==",") { pos++; skip() }
    }
    pos++
}
function parse(s,kind) {
    doc=s; pos=1; skip(); object(kind,""); skip()
    if (pos<=length(doc)) bad()
}
function flag(m,k,fallback,   v) {
    if (!((m,k) in rule)) return fallback
    v=rule[m,k]
    if (v~/^(true|1)$/) return 1
    if (v~/^(false|0)$/) return 0
    invalid=k
    return 0
}
function number(m,k,maxv,rate,integer,    n) {
    if (!((m,k) in rule)) return 0
    n=rule[m,k]
    if (length(n)>32 || n!~/^[0-9]+([.][0-9]+)?$/ || n+0>maxv ||
        (integer && n!~/^[0-9]+$/) || (rate && n+0>0 && n+0<0.001)) invalid=k
    if (integer) return n+0
    return (n+0==0 ? 0 : n)
}
function device(m,    mid,d,u,rtt,jitter,loss,ip,pending,target,sqm,app) {
    invalid=""
    d=u=rtt=jitter=loss=pending=target=0
    if (flag(m,"limit_enabled",1)) {
        pending=flag(m,"limit_pending_sync",0)
        d=number(m,"down_mbps",10485.76,1,0)
        u=number(m,"up_mbps",10485.76,1,0)
        target=number(m,"limit_target_up_mbps",10485.76,1,0)
    }
    if (flag(m,"delay_enabled",1)) {
        rtt=number(m,"delay_ms",10000,0,1)
        jitter=number(m,"jitter_ms",5000,0,1)
        loss=number(m,"loss_pct",100,0,0)
    }
    sqm=flag(m,"sqm_enabled",0)
    app=flag(m,"app_qos",0)||apps[m]
    if (app && (rtt+jitter+loss+sqm)>0) invalid="app_conflict"
    if (invalid!="") {
        if (lookup=="--firewall") bad()
        print "error",m,invalid; return
    }
    mid=rule[m,"mark_id"]
    if (lookup=="--firewall") {
        if ((pending || d+u==0) && rtt+jitter+loss+sqm==0) {
            # 仅单应用限速的设备可由其管理器临时分配槽，不能自造持久槽。
            if (!app || mid=="" || mid==0) return
        }
        if (mid!~/^[1-9][0-9]?$/ || owners[mid]!=1) bad()
        held[m]=mid
        return
    }
    if (d+u+rtt+jitter+loss+sqm+pending+target==0) return
    if (mid!~/^[1-9][0-9]?$/ || owners[mid]!=1) { print "error",m,"mark_id"; return }
    ip=address[m]
    if (ip=="" || refs[ip]!=1 || (live[m,"iface"]!="" && live[m,"iface"]!=iface)) ip="-"
    print "device",m,mid,ip,d,u,rtt,jitter,loss,sqm,pending,(target+0>0)
}
FILENAME==ARGV[1] { config=config $0 "\n"; next }
FILENAME==ARGV[2] { current=current $0 "\n"; next }
FILENAME==ARGV[3] && NF && $1!~/^#/ {
    if (macok(tolower($1)) && NF==3 && $3~/^[0-9]+([.][0-9]+)?$/ && $3+0>0 && $3+0<=10000)
        apps[tolower($1)]=1
    else app_error=1
}
END {
    parse(config,"root")
    for (i=1;i<=count;i++) {
        m=order[i]; mid=rule[m,"mark_id"]
        if (mid~/^[1-9][0-9]?$/) { owners[mid]++; byid[mid]=m }
    }
    if (lookup=="--firewall") {
        if (app_error) bad()
        for (i=1;i<=count;i++) device(order[i])
        for (m in denied) print "blacklist",m
        for (i=1;i<=count;i++) {
            m=order[i]
            if (m in held) print "mark",m,held[m]
        }
        exit 0
    }
    if (lookup!="") {
        if (owners[lookup]!=1) bad()
        print byid[lookup]
        exit 0
    }
    parse(current,"live")
    for (m in clients) {
        ip=live[m,"ip"]
        if (((m,"online") in live) && live[m,"online"]!~/^(true|1)$/) continue
        if ((m,"last_seen") in live) {
            ts=live[m,"last_seen"]
            if (ts!~/^[0-9]+$/ || ts+0<now-90 || ts+0>now+5) continue
        }
        if (ipok(ip)) { refs[ip]++; address[m]=ip }
    }
    for (m in denied) print "blacklist",m
    for (i=1;i<=count;i++) device(order[i])
}' "$tmp/rules" "$tmp/live" "$tmp/apps"
