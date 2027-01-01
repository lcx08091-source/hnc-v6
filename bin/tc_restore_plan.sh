#!/system/bin/sh
# 校验同一批只读快照，再一次提取顶层白名单字段。
# tc_restore_plan.sh IFACE [MID] 输出 TC 重放计划或指定槽的唯一 MAC。
# --restore 在普通计划前输出同一规则快照的总控目标；--shaper 只输出这一行。
# tc_restore_plan.sh IFACE --firewall [SNAPSHOT_DIR] 仅列出需持有的 MARK 与黑名单。
# tc_restore_plan.sh IFACE --clients [SNAPSHOT_DIR] 输出规则与当前设备并集
# tc_restore_plan.sh IFACE --limit-clients "主口 附加口 ..." 跨口判重，第 11 列返回设备所在口或 -。
# tc_restore_plan.sh IFACE --clsact-live 在 --clients 第 11 列列出有效标记位，再输出 v6 IPv6 MAC。
# tc_restore_plan.sh IFACE --neighbors6 仅列出当前接口、无冲突的 IPv6 MAC 对。
# tc_restore_plan.sh MAC --limit-neighbors6 设备口或- 主口 附加口 ... 第 3 列给出设备口，目标冲突返回 4。
# tc_restore_plan.sh IFACE --stale 在 --clients 末尾追加配置时间或 -、保留标志。
# tc_restore_plan.sh - --whitelist 仅读取配置，输出模式和可授权的非模拟 MAC。
# tc_restore_plan.sh - --slots 仅取配置，不读取地址表，供离线保存使用。
# tc_restore_plan.sh - --qos 仅取同一快照的顶层模式和校准百分比，未设置输出 -。
# tc_restore_plan.sh - --offload 输出 mode security qos apps。只读已提交配置，
# 设备队列待同步时不能据此压制新上游；显式零速率和空应用表也不占用。
# tc_restore_plan.sh - --app-limits [SNAPSHOT_DIR] 输出 MAC AppID Mbps。应用
# 更新前的私有快照若同时含 JSON 和 flat，两者的活动集合必须一致。
# tc_restore_plan.sh IFACE --repairs 输出每个已分配槽（含无激活策略的空槽）的
# 最新事实。repair mac mid ipv4|- down up shared enabled pending target。
# --repairs-app 在原有十列之后附加 app_active，供父类变更后通知子树重算。
# client mac ipv4|- online mid down enabled delay_or_sqm app_qos present
# present=1 且 online=0 是明确拒绝，present=0 时仍可查实时 IPv6 邻居。
# --clients 缺失或过期返回 3，非法表返回 1。不在失败时产生部分计划。
# 禁止把历史规则的 ip 用作设备的现地址。没有唯一实时地址时仅使用 MAC。
set -eu
umask 077
base=${HNC_DIR:-/data/local/hnc}
export LC_ALL=C
data="$base/data"
flat="$base/run/devices.flat"
lookup=${2:-}
limit_mac=""
limit_iface=""
# 写入路径共享同一个接口范围和邻居归属判据。先展开 IPv6 再判重，
# 以免同一个地址的两种压缩写法覆盖了另一个持有者。
neighbor_rows6() (
    case "$1" in ''|-*|.|..|*[!a-zA-Z0-9_.:-]*|????????????????*) return 1 ;; esac
    if [ -f "$base/bin/tc_ownership.sh" ]; then
        . "$base/bin/tc_ownership.sh"
        tc_bind_iproute "$base" || return 1
        ifindex=$(tc_ifindex "$1") || ifindex=""
        neighbors=$(tc_read_neighbours6 "$1") || return 1
        [ -z "$ifindex" ] || tc_ifindex "$1" "$ifindex" || return 1
    else
        neighbors=$(ip -6 neigh show dev "$1" 2>/dev/null) ||
            neighbors=$(ip neigh show dev "$1" 2>/dev/null) || return 1
    fi
    printf '%s\n' "$neighbors"
)
plan_neighbors6() (
    neighbors=""
    for dev in "$@"; do
        part=$(neighbor_rows6 "$dev") || return 1
        neighbors="$neighbors
@ $dev
$part"
    done
    printf '%s\n' "$neighbors" | awk -v multi="$#" -v target="$limit_mac" -v wanted="$limit_iface" '
    $1=="@" && NF==2 {iface=$2;next}
    function canonical(ip,   i,n,left,right,p,q,s,a,b) {
        if (ip!~/^[0-9a-f:]+$/ || ip!~/:/ || ip~/:::|::.*::|^:[^:]|[^:]:$/) return ""
        n=split(ip,p,"::")
        left=split(p[1],a,":"); right=split(p[2],b,":")
        if ((n==1 && left!=8) || (n==2 && left+right>=8)) return ""
        s=""
        for (i=1;i<=8;i++) {
            q=(i<=left ? a[i] : (i>8-right ? b[i+right-8] : "0"))
            if (length(q)<1 || length(q)>4) return ""
            s=s substr("0000" q,length(q)+1)
        }
        if (s~/^(fe[89ab]|ff|00000000000000000000ffff)/ || s~/^0000000000000000000000000000000[01]$/) return ""
        return s
    }
    NF>=4 && toupper($NF)~/^(REACHABLE|STALE|DELAY|PROBE|PERMANENT)$/ {
        key=canonical(tolower($1))
        if (key=="") next
        mac=""
        for (i=2;i<NF;i++) {
            if ($i=="dev" && $(i+1)!=iface) next
            if ($i=="lladdr") mac=tolower($(i+1))
        }
        if (split(mac,octet,":")!=6 || mac=="00:00:00:00:00:00" || mac=="ff:ff:ff:ff:ff:ff") next
        for (i=1;i<=6;i++) if (octet[i]!~/^[0-9a-f][0-9a-f]$/) next
        if ((key in owner) && (owner[key]!=mac || port[key]!=iface)) {
            conflict[key]=1
            if (mac==target || owner[key]==target) unsafe=1
        }
        if (mac==target && wanted!="-" && iface!=wanted) unsafe=1
        if ((mac in device) && device[mac]!=iface) ambiguous[mac]=1
        owner[key]=mac; addr[key]=tolower($1); port[key]=device[mac]=iface
    }
    END {
        if (unsafe || (target in ambiguous)) exit 4
        for (key in owner) if (!(key in conflict) && !(owner[key] in ambiguous)) {
            if (multi>1) print addr[key],owner[key],port[key]
            else print addr[key],owner[key]
        }
    }'
)
if [ "$lookup" = --limit-neighbors6 ]; then
    [ "$#" -ge 5 ] && [ -n "$1" ] && [ -n "$3" ] || exit 1
    limit_mac=$1; limit_iface=$3
    shift 3
    plan_neighbors6 "$@"
    exit
fi
if [ "$lookup" = --neighbors6 ]; then
    [ "$#" = 2 ] || exit 1
    plan_neighbors6 "$1"
    exit
fi
limit_ports=''
if [ "$lookup" = --limit-clients ]; then
    [ "$#" = 3 ] && [ -n "$3" ] || exit 1
    limit_ports=$3; lookup=--clients; set -- "$1" "$lookup"
fi
report_clsact=0
if [ "$lookup" = --clsact-live ]; then
    [ "$#" = 2 ] || exit 1
    lookup=--clients; report_clsact=1
fi
report_shaper=0
case "$lookup" in
    --restore) report_shaper=1; lookup='' ;;
    --shaper) report_shaper=2; lookup='' ;;
esac
report_stale=0
snapshot_bytes=0
if [ "$lookup" = --stale ]; then
    [ "$#" = 2 ] && [ -f "$data/rules.json" ] && [ -f "$data/devices.json" ] || exit 1
    lookup=--clients; report_stale=1
fi
report_apps=0
if [ "$lookup" = --repairs-app ]; then lookup=--repairs; report_apps=1; fi
compare_apps=0
[ "$#" -gt 0 ] && [ "$#" -le 3 ] && [ -n "$1" ] || exit 1
[ ! -L "$base" ] && [ -d "$base/run" ] && [ ! -L "$base/run" ] || exit 1
if [ "$#" -gt 2 ]; then
    case "$lookup" in
        --firewall|--clients) prefix=.iptables ;;
        --app-limits) prefix=.al_input; compare_apps=1 ;;
        *) exit 1 ;;
    esac
    case "$3" in
        "$base"/run/"$prefix".[a-zA-Z0-9][a-zA-Z0-9][a-zA-Z0-9][a-zA-Z0-9][a-zA-Z0-9][a-zA-Z0-9]) ;;
        *) exit 1 ;;
    esac
    data=$3
    flat="$data/devices.flat"
fi
[ -d "$data" ] && [ ! -L "$data" ] || exit 1
# 中断时留下的私有目录由看门狗按所有者和期限回收。
tmp=$(mktemp -d "$base/run/.tc-plan.$$.XXXXXX")
cleanup() {
    rm -f "$tmp/rules" "$tmp/live" "$tmp/apps" "$tmp/flat" "$tmp/app_json"
    if [ "$report_stale" = 1 ]; then
        rm -f "$tmp/limit_policies" "$tmp/app_controls" "$tmp/conn_blocks"
    fi
    rmdir "$tmp"
}
trap cleanup EXIT
trap 'exit 1' HUP INT TERM
# 先拒绝链接和非普通文件，拷贝有上限，并发替换或写入留下的半份数据不能参与计划。
missing() { [ ! -e "$1" ] && [ ! -L "$1" ]; }
snapshot() {
    [ ! -L "$1" ] && [ -f "$1" ] || exit 1
    ident=$(stat -c '%d:%i:%s:%Y' "$1") || exit 1
    size=${ident%:*}
    size=${size##*:}
    case "$size" in ''|*[!0-9]*|????????*) exit 1 ;; esac
    [ "$size" -ge 0 ] && [ "$size" -le "$3" ] || exit 1
    snapshot_bytes=$((snapshot_bytes + size))
    head -c "$(($3+1))" "$1" > "$2" || exit 1
    [ ! -L "$1" ] && [ -f "$1" ] && [ "$ident" = "$(stat -c '%d:%i:%s:%Y' "$1")" ] &&
        [ "$size" = "$(stat -c %s "$2")" ] || exit 1
}
# 手机的 shell 可能将 10 位时间戳按有符号 32 位整数回绕；与逐条时间统一用 awk 比较。
# 文件过期返回 3，只有行越界返回 4。取证失败不能按已确认的空表处理。
live_window() {
    for value in "$@"; do
        case "$value" in ''|*[!0-9]*|???????????*) return 1 ;; esac
    done
    awk -v wall="$1" -v original="$2" -v current="${3:-$2}" -v oldest="${4:-$2}" -v newest="${5:-$2}" '
        BEGIN {
            low=wall-90; high=wall+5
            if (original+0<low || original+0>high || current+0<low || current+0>high) exit 3
            if (oldest+0<low || newest+0>high) exit 4
        }' </dev/null
}
expire_live() {
    [ "$lookup" != --clients ] || exit 3
    live_src='' live_stamp=''
    printf '{}\n' > "$tmp/live"
    : > "$tmp/flat"
}
# 只有计数刷新需要额外复核策略。原来缺失的策略也不得在核验期间出现。
same_input() {
    if [ -z "$3" ]; then missing "$1"; return; fi
    [ -f "$1" ] && [ ! -L "$1" ] && cmp -s "$2" "$1" &&
        [ "$3" = "$(stat -c '%d:%i:%s:%Y' "$1")" ]
}
rules_id='' apps_id='' app_json_id=''
if [ "$lookup" = --app-limits ] || { { [ "$lookup" = --clients ] || [ "$lookup" = --slots ]; } && missing "$data/rules.json"; }; then
    printf '{}\n' > "$tmp/rules"
else
    snapshot "$data/rules.json" "$tmp/rules" 4194304
    rules_id=$ident
fi
# get-top 返回 3 才是合法缺键。取值失败时不允许用 0 解除原上限。
shaper_field() {
    if raw=$(sh "${HNC_JSON:-$base/bin/hnc_json}" get-top "$tmp/rules" "global_shaper_$1"); then
        case "$1:$raw" in
            enabled:true|enabled:false|down:0|up:0) ;;
            down:\"*\"|up:\"*\")
                raw=${raw#\"}; raw=${raw%\"}
                case "$raw" in ''|*[!a-z0-9]*) return 1 ;; esac ;;
            *) return 1 ;;
        esac
        printf '%s\n' "$raw"
    else
        [ "$?" = 3 ] || return 1
        printf '%s\n' "$2"
    fi
}
if [ "$report_shaper" != 0 ]; then
    enabled=$(shaper_field enabled false) || exit 1
    down=$(shaper_field down 0) || exit 1
    up=$(shaper_field up 0) || exit 1
    printf 'shaper %s %s %s\n' "$enabled" "$down" "$up"
    [ "$report_shaper" != 2 ] || exit 0
fi
printf '{}\n' > "$tmp/live"
: > "$tmp/flat"
: > "$tmp/apps"
: > "$tmp/app_json"
app_json=0
app_flat=0
if { [ "$lookup" != --clients ] || [ "$report_stale" = 1 ] || [ "$report_clsact" = 1 ]; } && [ "$lookup" != --slots ] && [ "$lookup" != --whitelist ] && [ "$lookup" != --qos ] && ! missing "$data/app_limits.flat"; then
    snapshot "$data/app_limits.flat" "$tmp/apps" 1048576
    apps_id=$ident
    app_flat=1
fi
if { [ "$report_stale" = 1 ] || [ "$report_clsact" = 1 ] || [ "$lookup" = --repairs ] || [ "$lookup" = --offload ] || [ "$lookup" = --app-limits ] || [ -z "$lookup" ]; } &&
    ! missing "$data/app_limits.json"; then
    snapshot "$data/app_limits.json" "$tmp/app_json" 1048576
    app_json_id=$ident
    sh "$base/bin/json_guard.sh" "$tmp/app_json" >/dev/null
    app_json=1
fi
sh "$base/bin/json_guard.sh" "$tmp/rules" >/dev/null
iface=$1
set -- "$tmp/rules" "$tmp/live" "$tmp/apps" "$tmp/flat" "$tmp/app_json"
# 仅回收需要核实独立策略。每份只读一次，文件存在但不可读时不得按空配置处理。
if [ "$report_stale" = 1 ]; then
    for name in limit_policies app_controls conn_blocks; do
        missing "$data/$name.json" && continue
        cap=524288
        [ "$name" != limit_policies ] || cap=1048576
        snapshot "$data/$name.json" "$tmp/$name" "$cap"
        sh "$base/bin/json_guard.sh" "$tmp/$name" >/dev/null
        set -- "$@" "$tmp/$name"
    done
fi

# 静态策略先校验完，再取最新设备表，缩短与守护进程周期更新相撞的时间。
# 记录快照原件的身份和时间，不采用私有副本的修改时间。
live_src='' live_id='' live_stamp='' now=0
if [ -z "$lookup" ] || [ "$lookup" = --clients ] || [ "$lookup" = --repairs ]; then
    if ! missing "$data/devices.json"; then
        live_src="$data/devices.json"; live_copy="$tmp/live"
    elif [ "$report_stale" = 0 ] && ! missing "$flat"; then
        live_src=$flat; live_copy="$tmp/flat"
    fi
    if [ -n "$live_src" ]; then
        snapshot "$live_src" "$live_copy" 4194304
        live_id=$ident
        live_size=$size
        live_stamp=${ident##*:}
        now=$(date +%s) || exit 1
        live_window "$now" "$live_stamp" || {
            [ "$?" = 3 ] || exit 1
            expire_live
        }
    fi
    [ -n "$live_src" ] || [ "$lookup" != --clients ] || exit 3
    sh "$base/bin/json_guard.sh" "$tmp/live" >/dev/null
fi
if [ "$report_stale" = 1 ]; then
    # 有些 awk 把空字节当作行尾。按所有私有快照的实际字节数一次核对，
    # 不允许合法前缀掩盖后续的在线设备或用户策略。
    text_bytes=$(cat "$@" | tr -d '\000' | wc -c) || exit 1
    [ "$snapshot_bytes" -eq "$text_bytes" ] || exit 1
fi
# 与原生 appOwners.holds("", mac, mid, dm) 一致，保留尚有在用子类的设备位。
# 一次读取全部归属，读取失败时由调用方保留旧映射，避免撤销仍需保护的编号。
app_mids=''
if [ "${report_clsact:-0}" = 1 ]; then
    app_mids=$( . "$base/bin/tc_ownership.sh"; tc_app_recorded_parent "$base/run" "" --mids ) || exit 1
fi
counter_delta=
build_plan() {
awk -v counter_delta="$counter_delta" -v report_clsact="$report_clsact" -v report_stale="$report_stale" -v now="$now" -v stamp="$live_stamp" -v iface="$iface" -v lookup="$lookup" \
    -v limit_ports="$limit_ports" -v app_mids="$app_mids" \
    -v has_json="$app_json" -v has_flat="$app_flat" -v compare_apps="$compare_apps" -v report_apps="$report_apps" '
function skip() { while (ch() ~ /[ \t\r\n]/) pos++ }
# 固定两段缓存，避免部分 awk 每次取字符都回到整张表的开头。
# 保留 substr 的字符单位，过长字段直接从该文档取出，不截断文字。
function piece(p, size) {
    if (docSize<=1024 || size>16384) return substr(doc,p,size)
    if (!pgAt || p<pgAt || p+size>pgAt+16384) {
        pgAt=p; pgText=substr(doc,p,16384)
    }
    return substr(pgText,p-pgAt+1,size)
}
function ch() {
    if (docSize<=1024) return substr(doc,pos,1)
    if (!winAt || pos<winAt || pos>=winAt+256) {
        winAt=pos; winText=piece(pos,256)
    }
    return substr(winText,pos-winAt+1,1)
}
function bad() { exit 1 }
function string(    start,c) {
    if (ch()!="\"") bad()
    start=++pos
    while (pos<=docSize) {
        c=ch(); pos++
        if (c=="\"") return piece(start,pos-start-1)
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
        } while (depth && pos<=docSize)
        if (depth) bad()
        return "!"
    }
    while (ch() ~ /[0-9a-zE+.-]/) pos++
    if (pos==start) bad()
    return piece(start,pos-start)
}
function macok(m,    i,b) {
    if (length(m)!=17 || split(m,b,":")!=6) return 0
    for (i=1;i<=6;i++) if (b[i]!~/^[0-9a-f][0-9a-f]$/) return 0
    return 1
}
function ipok(ip,    b,i) {
    if (split(ip,b,"[.]")!=4) return 0
    for (i=1;i<=4;i++) if (b[i]!~/^(0|[1-9][0-9]?[0-9]?)$/ || b[i]+0>255) return 0
    return b[1]>0 && b[1]<224 && b[1]!=127 && !(b[1]==169 && b[2]==254)
}
function mac_list(kind,    m) {
    if (ch()!="[") bad()
    pos++; skip()
    while (ch()!="]") {
        m=tolower(string()); if (!macok(m)) bad()
        if (kind=="blacklist") denied[m]=1
        if (report_stale) protect[m]=1
        skip()
        if (ch()==",") { pos++; skip() }
    }
    pos++
}
# 只按直接归属保留，昵称、嵌套扩展和封锁值中的 MAC 不证明归属。
# 不重算配额和时段，目标存在即可阻止回收；无法定位目标则拒绝本轮。
function target_list(kind,    i) {
    if (ch()=="n" && value()=="null") return
    if (ch()!="[") bad()
    pos++; skip()
    while (ch()!="]") {
        i++
        if (i>(kind=="category_blocks" ? 100 : 200)) bad()
        object(kind,i)
        if (!((kind,i,"mac") in seen)) bad()
        skip(); if (ch()==",") { pos++; skip() }
    }
    pos++
}
# 与 readAppLimits 保持同一归属键，零值不占用父类。
function app_record(src,m,id,rate,    key) {
    gsub(/^[ \t]+|[ \t]+$/, "", m); gsub(/-/,":",m); m=tolower(m)
    if (!macok(m) || length(id)>64 || id!~/^(user:)?[a-zA-Z0-9_.-]+$/ ||
        rate!~/^[0-9]+([.][0-9]+)?([eE][+-]?[0-9]+)?$/ || rate+0>10000 || (src=="flat" && rate+0<=0)) {
        app_error=1; return
    }
    key=m SUBSEP id
    if (app_seen[src,key]++) {app_error=1;return}
    if (rate+0<=0) return
    apps[m]=1
    if (src=="json") {
        json_rates[key]=rate+0
        json_rows[++json_count]=m " " id " " rate
    } else {
        flat_rates[key]=rate+0
        flat_rows[++flat_count]=m " " id " " rate
    }
}
function read_apps(    i) {
    if (ch()=="n" && value()=="null") return
    if (ch()!="[") bad()
    pos++; skip()
    while (ch()!="]") {
        i++
        app_mac=app_id=""; app_rate="0"
        object("appitem",i)
        app_record("json",app_mac,app_id,app_rate)
        skip(); if (ch()==",") { pos++; skip() }
    }
    pos++
}
# 只在动态表换代时比较。按 JSON 位置逐段比对计数值以外的所有原文，
# 包括没有槽位的设备、未知字段和地址的完整会话、代次及确认时间。
function unchanged(to,    text) {
    text=piece(kept,to-kept)
    part++
    if (!second) original[part]=text
    else if (!(part in original) || original[part]!=text) bad()
}
function counter(k,    start,raw,n,i,v) {
    unchanged(pos)
    start=pos
    value()
    raw=piece(start,pos-start)
    if (k=="stats_families" || k=="stats_carry") {
        if (substr(raw,1,1)!="[" || substr(raw,length(raw))!="]") bad()
        n=split(substr(raw,2,length(raw)-2),v,",")
        if (n!=4) bad()
    } else { n=1; v[1]=raw }
    for (i=1;i<=n;i++) {
        if (v[i]!~/^[0-9]+$/ || length(v[i])>19 ||
            (length(v[i])==19 && ("x" v[i])>"x9223372036854775807")) bad()
    }
    skipped+=pos-start
    kept=pos
}
function object(kind,m,    k,n,v,key,external) {
    if (ch()!="{") bad()
    external=report_stale && kind~/^(limit_policies|policies|app_controls|conn_blocks|items|time_limits|category_blocks)$/
    pos++; skip()
    while (ch()!="}") {
        k=string()
        if (index(k,"\\") || index(k,SUBSEP)) bad()
        if (kind=="appdoc" || kind=="appitem" || external) k=tolower(k)
        skip(); if (ch()!=":") bad()
        pos++; skip()
        key=kind SUBSEP m SUBSEP k
        if (seen[key]++) bad()
        if (external) {
            if (kind=="limit_policies" && k=="devices") object("policies","")
            else if (kind=="limit_policies" && k=="version") {
                if (ch()=="\"" || value()!~/^[01]$/) bad()
            } else if (kind=="policies") {
                if (!macok(k) || ch()!="{") bad()
                protect[k]=1
                value()
            } else if ((kind=="app_controls" && (k=="time_limits" || k=="category_blocks")) ||
                       (kind=="conn_blocks" && k=="items")) target_list(k)
            else if ((kind=="items" || kind=="time_limits" || kind=="category_blocks") && k=="mac") {
                n=tolower(string())
                if (!macok(n)) bad()
                protect[n]=1
            } else value()
        } else if (kind=="appdoc") {
            if (k=="items") read_apps()
            else if (k=="version") {
                if (ch()=="\"" || value()!~/^[01]$/) bad()
            } else value()
        } else if (kind=="appitem") {
            if (k=="mac") app_mac=string()
            else if (k=="app_id") app_id=string()
            else if (k=="down_mbps") {
                if (ch()=="\"") bad()
                app_rate=value()
            } else value()
        } else if (lookup=="--offload" && kind=="root" && k=="clsact_bpf_mode") {
            mode=string()
            if (mode!~/^(auto|on|off)$/) bad()
        } else if (lookup=="--offload" && kind=="root" && k~/^global_shaper_(down|up)$/) {
            global_rate[k]=value()
        } else if (lookup=="--offload" && kind=="root" && k~/^(global_shaper_enabled|quic_block|client_isolation_enabled|whitelist_mode)$/) {
            v=value()
            if (v=="true" || v=="1") {
                if (k=="global_shaper_enabled") global_on=1
                else security=1
            } else if (v!="false" && v!="0") bad()
        } else if (lookup=="--qos") {
            # 忽略内嵌设备字段，兼容早期字符串和此后 Go 保存的整数。
            v=value()
            if (k=="tc_qos_mode" || k=="tc_qos_scale") {
                gsub(/^[ \t]+|[ \t]+$/, "", v)
                if (k=="tc_qos_mode" && v~/^[a-zA-Z]+$/ && length(v)<=16) qmode=tolower(v)
                if (k=="tc_qos_scale") {
                    sub(/[ \t]*%$/, "", v)
                    if (v~/^[0-9]+$/ && v+0>=50 && v+0<=120) qscale=v+0
                }
            }
        }
        else if (kind=="root" && k=="devices") object("rules","")
        else if (kind=="root" && ((k=="blacklist" && lookup!="--whitelist") || (report_stale && k=="whitelist"))) mac_list(k)
        else if ((lookup=="--whitelist" || report_stale) && kind=="root" && k=="whitelist_mode") {
            v=value()
            if (v=="true" || v=="1") wlmode=1
            else if (v!="false" && v!="0") bad()
        } else if (lookup=="--whitelist" && kind=="rule" && k=="whitelist") {
            # 只有直接的 JSON true 才能授予权限，字符串和嵌套字段不得生效。
            if (ch()=="t") allow[m]=1
            value()
        }
        else if (report_stale && kind=="rule" && k=="last_seen_persist") {
            # 只接受 JSON 整数秒，阻止带符号的字符串、嵌套字段和小数进入回收。
            n=(ch()=="\""); v=value()
            if (!n && length(v)==10 && v~/^[1-9][0-9]+$/) persisted[m]=v
        } else if (report_stale && kind=="rule" && k~/^(whitelist|delay_pending_sync|sqm_pending_sync|limit_pending_sync)$/) {
            n=(ch()=="\""); v=value()
            if (n || v!~/^(false|0)$/) protect[m]=1
        }
        else if (kind=="rules" || kind=="live") {
            n=tolower(k)
            if (!macok(n) || used[kind,n]++) bad()
            if (kind=="rules") { order[++count]=n; object("rule",n) }
            else { clients[n]=1; object("client",n) }
        } else if (counter_delta!="" && kind=="client" && k~/^(rx_bytes|tx_bytes|stats_families|stats_carry)$/) {
            counter(k)
        } else {
            if (report_stale && kind=="rule") n=ch()
            v=value()
            if (kind=="rule") {
                if (k~/^(delay_pending_sync|mark_id|limit_enabled|limit_pending_sync|limit_target_up_mbps|down_mbps|up_mbps|delay_enabled|delay_ms|jitter_ms|loss_pct|sqm_enabled|app_qos)$/) {
                    rule[m,k]=v
                    if (report_stale && n=="\"") protect[m]=1
                } else if (report_stale) {
                    # 删除的是整行。只放行能够确认无独立意图的附属字段。
                    if (n!="\"" || !((k=="ip" && ipok(v)) || (k=="blocked_ip" && v=="") ||
                        (k=="delay_apply_mode" && v=="none"))) protect[m]=1
                }
            }
            if (kind=="client" && k~/^(mac|ip|iface|online|last_seen|sim)$/) live[m,k]=v
        }
        skip()
        if (ch()==",") { pos++; skip() }
    }
    pos++
}
function parse(s,kind) {
    doc=s; docSize=length(doc); pos=1
    pgAt=winAt=0
    skip(); object(kind,""); skip()
    if (pos<=docSize) bad()
}
function flag(m,k,fallback,   v) {
    if (!((m,k) in rule)) return fallback
    v=rule[m,k]
    if (k=="app_qos") {gsub(/^[[:space:]]+|[[:space:]]+$/, "", v); v=tolower(v)}
    if (v~/^(true|1|on|yes)$/) return 1
    if (v~/^(false|0|off|no)$/) return 0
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
# 与全局整形的 validateRate 共用单位。单独开启的空配置不构成压制依据。
function offload_global_rate(v,    rate) {
    if (v=="" || v~/^0([kmg]bit)?$/) return 0
    if (v!~/^[0-9]+[km]bit$/) bad()
    rate=substr(v,1,length(v)-4)+0
    if (v~/mbit$/) rate*=1000
    if (rate<64 || rate>10485760) bad()
    return rate
}
# 与 legacyDeviceLimit 和正常 TC 重放对齐。旧版没有 enabled 开关时，
# 只有属于该设备的有效槽位以及可精确转换为整数 kbit 的速率才能推断启用。
function offload_rate(m,k,    v,kbit,delta) {
    v=number(m,k,10485.76,1,0)+0
    kbit=int(v*1000+0.5)
    delta=v*1000-kbit
    if ((v>0 && kbit<64) || delta>0.000001 || delta< -0.000001) invalid=k
    return v
}
function offload_device(m,    mid,limit,delay,sqm,app,rates,netem,pending,delay_pending) {
    invalid=""
    mid=rule[m,"mark_id"]
    if (mid!="" && mid!="0" && (mid!~/^[1-9][0-9]?$/ || offload_owners[mid]++)) bad()
    limit=flag(m,"limit_enabled",1)
    pending=flag(m,"limit_pending_sync",0)
    rates=offload_rate(m,"down_mbps")+offload_rate(m,"up_mbps")
    delay=flag(m,"delay_enabled",1)
    delay_pending=flag(m,"delay_pending_sync",0)
    netem=number(m,"delay_ms",10000,0,1)+number(m,"jitter_ms",5000,0,1)+number(m,"loss_pct",100,0,0)
    sqm=flag(m,"sqm_enabled",0)
    app=flag(m,"app_qos",0)
    if (invalid!="") bad()
    # 设备有效位与保留槽号分开。对照原生 needsMark，待恢复弱网仍持有叶子，
    # 待同步限速由单独的修复流程持有，不能仅凭历史限速设置打标。
    if (report_clsact) {
        app=app || apps[m] || index(" " app_mids " "," " mid " ")>0
        delay_pending=0
    }
    return mid+0>0 && ((limit && !pending && rates>0) || (delay && !delay_pending && netem>0) || sqm || app)
}
# 仅识别可路由 IPv6 形式，地址本身仍由实时邻居表取得。
function ip6ok(ip,    n,i,b) {
    ip=tolower(ip)
    if (ip!~/^[0-9a-f:]+$/ || ip~/^(ff|fe[89ab])/ || ip~/^::(1|ffff:.*)?$/ ||
        ip~/:::/ || ip~/::.*::/ || ip~/^:[^:]/ || ip~/[^:]:$/) return 0
    n=split(ip,b,":")
    for (i=1;i<=n;i++) if (length(b[i])>4) return 0
    if (ip~/::/) return n-(substr(ip,1,1)==":")-(substr(ip,length(ip),1)==":") <= 8
    return n==8
}
function client(m,    mid,d,u,enabled,conflict,app,ip,online,delay,netem) {
    invalid=""
    mid=rule[m,"mark_id"]
    if (mid!="" && mid!~/^0$/ && (mid!~/^[1-9][0-9]?$/ || owners[mid]!=1)) bad()
    enabled=flag(m,"limit_enabled",1)
    # 过期清理会删除整份记录，不能让显式开关跳过另一方向或隐藏字段的校验。
    d=(enabled || report_stale) ? number(m,"down_mbps",10485.76,1,0) : 0
    if (report_stale && !enabled && d>0) protect[m]=1
    if (!enabled) d=0
    if (report_stale || (mid+0>0 && !((m,"limit_enabled") in rule))) u=number(m,"up_mbps",10485.76,1,0)
    if (!((m,"limit_enabled") in rule)) enabled=(mid+0>0 && d+u>0)
    conflict=flag(m,"sqm_enabled",0)
    delay=flag(m,"delay_enabled",1)
    if (delay || report_stale) netem=number(m,"delay_ms",10000,0,1)+number(m,"jitter_ms",5000,0,1)+number(m,"loss_pct",100,0,0)
    if (delay && netem>0) conflict=1
    app=flag(m,"app_qos",0)
    if (report_stale) {
        if (number(m,"limit_target_up_mbps",10485.76,1,0)>0 || apps[m]) protect[m]=1
        if ((mid+0==0 && d+u>0) || (enabled && d+u==0) || (!enabled && u>0) || (!delay && netem>0)) protect[m]=1
        # 保留不能按正式限速精度恢复的旧配置，包括开关暂时关闭的数值。
        offload_rate(m,"down_mbps")
        offload_rate(m,"up_mbps")
    }
    if (invalid!="") bad()
    ip=address[m]; online=(active[m] && (ip=="" || refs[ip]==1))
    if (limit_ports!="" && ip!="" && refs[ip]!=1) probe[m]=0
    result[m]="client " m " " ((online && ip!="") ? ip : "-") " " (probe[m] ? (limit_ports!="" ? "probe" : "?") : online+0) " " (mid+0) " " d " " enabled " " conflict " " app " " ((m in clients)+0)
    if (limit_ports!="") result[m]=result[m] " " ((online || probe[m]) && live[m,"iface"]!="" ? live[m,"iface"] : "-")
    if (report_clsact) result[m]=result[m] " " (offload_device(m)+0)
    if (report_stale) result[m]=result[m] " " ((m in persisted)?persisted[m]:"-") " " (protect[m]+0)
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
        if (lookup=="--firewall" || lookup=="--repairs") bad()
        print "error",m,invalid; return
    }
    mid=rule[m,"mark_id"]
    if (lookup=="--repairs") {
        if (mid=="" || mid=="0") return
        if (mid!~/^[1-9][0-9]?$/ || owners[mid]!=1) bad()
        ip=address[m]
        if (ip=="" || refs[ip]!=1) ip="-"
        # pending 是尚未上线的用户意图，不能把上一次未提交的内核值当作它的实现。
        enabled=flag(m,"limit_enabled",(d+u>0))
        if (pending) d=u=0
        if (report_apps) print "repair",m,mid,ip,d,u,(rtt+jitter+loss+sqm+app>0),enabled,pending,target,app+0
        else print "repair",m,mid,ip,d,u,(rtt+jitter+loss+sqm+app>0),enabled,pending,target
        return
    }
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
FILENAME==ARGV[5] { app_doc=app_doc $0 "\n"; next }
FILENAME==ARGV[4] && NF && $1!~/^#/ {
    m=tolower($1)
    if ((NF!=2 && NF!=3) || !macok(m) || !ipok($2) || (m in clients)) flat_error=1
    clients[m]=1; live[m,"ip"]=$2; live[m,"iface"]=$3
    next
}
FILENAME==ARGV[3] && NF && $1!~/^#/ {
    if (NF==3) app_record("flat",$1,$2,$3)
    else app_error=1
}
report_stale && FILENAME!=ARGV[3] && FILENAME!=ARGV[4] { extra[FILENAME]=extra[FILENAME] $0 "\n" }
END {
    if (counter_delta!="") {
        # 两份文档沿用同一个解析器。额外核对字节差，避免行读取掩盖末尾换行变化。
        kept=1; parse(config,"live"); unchanged(docSize+1)
        parts=part; first_bytes=skipped
        for (i in seen) delete seen[i]
        for (i in used) delete used[i]
        second=1; part=skipped=0
        kept=1; parse(current,"live"); unchanged(docSize+1)
        if (part!=parts || skipped-first_bytes!=counter_delta+0) bad()
        exit 0
    }
    for (i=6;i<ARGC;i++) {
        path=ARGV[i]; source=path; sub(/^.*\//,"",source)
        parse(extra[path],source)
        if (source=="limit_policies" && !((source,"","devices") in seen)) bad()
        if (source=="app_controls" && !((source,"","time_limits") in seen) && !((source,"","category_blocks") in seen)) bad()
        if (source=="conn_blocks" && !((source,"","items") in seen)) bad()
    }
    if (has_json) parse(app_doc,"appdoc")
    if (app_error && (report_clsact || lookup=="--offload" || lookup=="--app-limits" || lookup=="--repairs" || lookup=="")) bad()
    if (lookup=="--app-limits") {
        # 标记高六位仅有 63 个非零槽。与原生恢复一致，按全表正速率项
        # 预检，不因当前暂时没有地址而让超额配置写入或撤掉旧队列。
        if ((has_json ? json_count : flat_count)>63) bad()
        # 撤销和故障恢复取两份配置的并集保护父类。只有实际重建应用子树前，
        # 才需要私有快照中两个来源的同一键指向同一目标。
        if (compare_apps && has_json && has_flat) {
            if (json_count+0 != flat_count+0) bad()
            for (k in json_rates) if (!(k in flat_rates) || json_rates[k]!=flat_rates[k]) bad()
        }
        if (has_json) for (i=1;i<=json_count;i++) print json_rows[i]
        else for (i=1;i<=flat_count;i++) print flat_rows[i]
        exit 0
    }
    parse(config,"root")
    if (report_stale && (app_error || !(("root","","devices") in seen))) bad()
    if (lookup=="--offload") {
        if (global_on && offload_global_rate(global_rate["global_shaper_down"])+offload_global_rate(global_rate["global_shaper_up"])>0) security=1
        for (m in denied) security=1
        for (i=1;i<=count;i++) if (offload_device(order[i])) qos=1
        print (mode ? mode : "auto"), (security+0), (qos+0), ((has_json ? json_count : flat_count)>0 ? 1 : 0)
        exit 0
    }
    if (lookup=="--qos") {
        print (qmode ? qmode : "-"), (qscale ? qscale : "-")
        exit 0
    }
    if (lookup=="--whitelist") {
        print wlmode ? "true" : "false"
        if (wlmode) for (i=1;i<=count;i++) {
            m=order[i]
            if (allow[m] && m!~/^02:5e:00:/ && m!="00:00:00:00:00:00" && m!="ff:ff:ff:ff:ff:ff") print m
        }
        exit 0
    }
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
    if (lookup!="" && lookup!="--clients" && lookup!="--slots" && lookup!="--repairs") {
        if (owners[lookup]!=1) bad()
        print byid[lookup]
        exit 0
    }
    if (flat_error) bad()
    parse(current,"live")
    oldest=newest=stamp+0
    if (limit_ports!="") {
        n=split(limit_ports,ports," ")
        if (n<2 || ports[1]!=iface) bad()
        for (i=1;i<=n;i++) {
            if (ports[i]!~/^[a-zA-Z0-9_.:-]+$/ || allowed[ports[i]]++) bad()
        }
    }
    for (m in clients) {
        if (limit_ports!="") {
            if (m~/^02:5e:00:/ || live[m,"sim"]~/^(true|1)$/) continue
            if (live[m,"iface"]!="" && !(live[m,"iface"] in allowed)) continue
        } else if (live[m,"iface"]!="" && live[m,"iface"]!=iface) continue
        if (live[m,"mac"]!="" && tolower(live[m,"mac"])!=m) continue
        ip=live[m,"ip"]
        if (((m,"online") in live) && live[m,"online"]!~/^(true|1)$/) continue
        if ((m,"last_seen") in live) {
            ts=live[m,"last_seen"]
            if (ts!~/^[0-9]+$/ || ts+0<now-90 || ts+0>now+5) continue
            if (ts+0<oldest) oldest=ts+0
            if (ts+0>newest) newest=ts+0
        }
        if (limit_ports!="" && live[m,"iface"]=="") {
            if (ipok(ip)) { refs[ip]++; address[m]=ip; probe[m]=1 }
            else if (ip=="" || ip=="-" || ip6ok(ip)) probe[m]=1
            continue
        }
        if (ipok(ip)) { refs[ip]++; address[m]=ip; active[m]=1 }
        else if (ip=="" || ip=="-" || ip6ok(ip)) {
            if ((m,"online") in live) active[m]=1
            else if (lookup=="--clients" && !report_stale && iface!="-") probe[m]=1
        }
    }
    # 仅供下方发布前复核，不输出到调用者。覆盖文件时间和已采纳的逐条证据。
    if (stamp!="") printf "%.0f:%.0f\n", oldest, newest
    if (lookup=="--clients" || lookup=="--slots") {
        for (i=1;i<=count;i++) client(order[i])
        for (m in clients) if (!(m in result)) client(m)
        for (m in result) print result[m]
        exit 0
    }
    if (lookup=="--repairs") {
        if (app_error) bad()
        for (i=1;i<=count;i++) device(order[i])
        exit 0
    }
    for (m in denied) print "blacklist",m
    for (i=1;i<=count;i++) device(order[i])
}' "$@"
}

# 只缓冲含动态表的计划，避免边打印边发现换主。静态配置和已降级到纯 MAC 的计划直接输出。
if [ -z "$live_src" ]; then
    build_plan "$@"
    exit
fi
newline='
'
for pass in 1 2; do
    rows=$(build_plan "$@") || exit 1
    bounds=${rows%%"$newline"*}
    case "$bounds" in *[!0-9:]*|:*|*:|*:*:*) exit 1 ;; *:*) ;; *) exit 1 ;; esac
    case "$rows" in *"$newline"*) rows=${rows#*"$newline"} ;; *) rows= ;; esac

    # 只有空地址且无明确在线状态才允许由实时 IPv6 补充。clsact 与客户端行
    # 使用同一次 NDP 快照。读取失败时不把任何未知设备判在线。
    case "$limit_ports:$report_clsact:$rows" in
        :1:?*|:0:*" ? "*)
            neighbors=$(plan_neighbors6 "$iface") || {
                # 整表覆盖前必须得到可核实的邻居快照。单设备限速可退回预存。
                [ "$report_clsact" = 0 ] || exit 1
                neighbors=""
            }
            rows=$(printf '%s\n' "$neighbors" "$rows" | awk -v clsact="$report_clsact" '
                NF==2 {known[$2]=1; if(clsact) print "v6",$1,$2; next}
                $1=="client" {if ($4=="?") $4=(($2 in known)+0); print}
            ') || exit 1
            ;;
    esac
    published=$(date +%s) || exit 1
    [ -f "$live_src" ] && [ ! -L "$live_src" ] || exit 1
    current=$(stat -c '%d:%i:%s:%Y' "$live_src") || exit 1
    if [ "$current" != "$live_id" ]; then
        # 原件相同沿用旧快照。只有看门狗的 JSON 可再取一次稳定副本核实纯计数变化。
        bytes=${current%:*}
        difference=1
        if [ "${bytes##*:}" = "$live_size" ]; then
            difference=0
            cmp -s "$live_copy" "$live_src" || difference=$?
        fi
        if [ "$difference" != 0 ]; then
            [ "$difference" = 1 ] && [ "$live_src" = "$base/data/devices.json" ] &&
                [ "$report_stale" = 0 ] && [ "$report_clsact" = 0 ] || exit 1
            # JSON 与 flat 互斥。复用空置的 flat 副本，保留中断回收的目录白名单。
            refreshed="$tmp/flat"
            snapshot "$live_src" "$refreshed" 4194304
            [ "$ident" = "$current" ] || exit 1
            sh "$base/bin/json_guard.sh" "$refreshed" >/dev/null || exit 1
            # 部分 awk 把空字节当作行尾，不能以合法前缀证明后续内容相同。
            text_bytes=$(cat "$live_copy" "$refreshed" | tr -d '\000' | wc -c) || exit 1
            [ "$text_bytes" -eq "$((live_size + size))" ] || exit 1
            counter_delta=$((size-live_size))
            build_plan "$live_copy" "$refreshed" || exit 1
            same_input "$data/rules.json" "$tmp/rules" "$rules_id" || exit 1
            if [ "$lookup" != --clients ]; then
                same_input "$data/app_limits.flat" "$tmp/apps" "$apps_id" &&
                    same_input "$data/app_limits.json" "$tmp/app_json" "$app_json_id" || exit 1
            fi
            published=$(date +%s) || exit 1
        fi
    fi
    if [ "$published" != "$now" ] || [ "$current" != "$live_id" ]; then
        live_window "$published" "$live_stamp" "${current##*:}" "${bounds%:*}" "${bounds#*:}" || {
            rc=$?
            [ -z "$counter_delta" ] || exit 1
            case "$rc" in
                3) expire_live; build_plan "$@"; exit ;;
                # 仍是有效文件，只重新计算一次跨过时限的行，不重新读取配置或设备表。
                4) [ "$pass" = 1 ] || exit 1; now=$published; continue ;;
                *) exit 1 ;;
            esac
        }
        [ -f "$live_src" ] && [ ! -L "$live_src" ] &&
            [ "$current" = "$(stat -c '%d:%i:%s:%Y' "$live_src")" ] || exit 1
    fi
    [ "$live_src" != "$flat" ] || missing "$data/devices.json" || exit 1
    [ -z "$rows" ] || printf '%s\n' "$rows"
    exit 0
done
exit 1
