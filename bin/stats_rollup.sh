#!/system/bin/sh
# stats_rollup.sh — HNC v3.9.1 日聚合脚本
#
# 用法:
#   stats_rollup.sh <YYYY-MM-DD>    聚合指定日期,通常是昨天
#   stats_rollup.sh                 聚合昨天(默认)
#
# 输入: data/stats_raw.jsonl      (累计字节采样,每 5 min 一条)
# 输出: data/stats_daily.jsonl    (每日 delta,每 MAC 一条)
#
# 算法:
# 1. 按小写 MAC 和时间排序，同秒同值去重，同秒冲突丢弃该点并断开基线。
# 2. 按 MAC 和方向累计相邻差值。分族时按 IPv4 收发、IPv6 收发分别求差，
#    两端都带同源结转才加上结转差值。旧版只有合计时仍以合计求差。
#    其中 prev:
#      - 第一个采样点: 有跨日基线就计算差值，无基线时仅记为起点
#      - 之后的采样点: prev = 上一条的 cur
#      - 跳变(cur < prev): delta = 0,prev 更新为 cur(从新累计起点继续)
# 3. 每 MAC 输出一行 {"date":"YYYY-MM-DD","mac":"..","rx":N,"tx":N,"name":".."} 到 daily
#    缺少可用差分时标 sampled:false，无基线且起点非零标 counter_unverified:true，回卷或饱和标 partial:true。
# 4. 清理 raw: 保留 < 48 小时内的采样点,删掉更早的(给下次 rollup 留安全边界)
# 5. 清理 daily: 保留最近 90 天

# 两个写入器共用同一锁。函数段被采样器加载时不执行归档或设置任何全局变量。
_stats_file() {
    local path=$1 info
    [ ! -L "$path" ] || return 1
    [ -e "$path" ] || return 0
    [ -f "$path" ] && [ -r "$path" ] || return 1
    info=$(stat -c '%h:%s' "$path") || return 1
    [ "${info%%:*}" = 1 ] || return 1
    [ -n "${2:-}" ] || return 0
    info=${info#*:}
    [ "${#info}" -le "${#2}" ] && [ "$info" -le "$2" ]
}

# 缺包、升级中断或脚本不完整时不能退回裸系统时间，否则会按错误日期裁剪原件。
_stats_load_clock() {
    local helper="$HNC_DIR/bin/hnc_clock.sh" fn
    [ ! -L "$HNC_DIR/bin" ] && _stats_file "$helper" && [ -s "$helper" ] || return 1
    . "$helper" || return 1
    for fn in hnc_clock_now hnc_clock_sane hnc_clock_hwm hnc_clock_jump hnc_clock_note _hnc_clock_day; do
        command -v "$fn" >/dev/null 2>&1 || return 1
    done
}

# 与 HTTP 读取端的大小预算一致。超过上限时保留原件，避免继续写出不可读的数据。
_stats_history_ok() {
    _stats_file "$RAW_FILE" "$_stats_raw_limit" &&
        _stats_file "$HNC_DIR/data/stats_daily.jsonl" "$_stats_daily_limit" && return 0
    log "ERROR: 请备份并检查 data 下的 stats_raw.jsonl（32 MiB）和 stats_daily.jsonl（16 MiB），修复后自动重试"
    return 1
}

_stats_prepare() {
    local path
    _stats_raw_limit=33554432
    _stats_daily_limit=16777216
    # 与 stats_all 一致，最多接收 20 位十进制字节数并按 int64 饱和。
    # 两数各不超过 15 位时加减仍可用 double 精确表示。减法回卷返回 -1。
    # 旧 Android awk 不识别正则区间。采样、设备映射和归档使用相同的完整地址校验。
    _stats_keys='
    function row_mac(v) {
        return length(v)==17 && v~/^([0-9a-f][0-9a-f]:)+[0-9a-f][0-9a-f]$/
    }
    function row_ip(v,    octet,j) {
        if (split(v,octet,"[.]")!=4) return 0
        for (j=1;j<=4;j++)
            if (length(octet[j])>3 || octet[j]!~/^[0-9]+$/ || octet[j]+0>255) return 0
        return 1
    }
    '
    _stats_counts="$_stats_keys"'
    function row_uint(v) {
        return v~/^(0|[1-9][0-9]*)$/ && (length(v)<19 || (length(v)==19 && ("x" v)<="x9223372036854775807"))
    }
    function count_text(s) {
        if (length(s)>20 || s!~/^[0-9]+$/) exit 1
        sub(/^0+/, "", s)
        if (length(s)>19 || (length(s)==19 && ("x" s)>"x9223372036854775807")) {
            clipped=1
            return "9223372036854775807"
        }
        return s=="" ? "0" : s
    }
    function count_calc(a,b,sign,    i,j,n,q,k) {
        i=length(a); j=length(b)
        if (i<16 && j<16) {
            n=(a+0)+sign*(b+0)
            return n<0 ? "-1" : sprintf("%.0f", n)
        }
        q=0; k=""
        while (i || j) {
            n=q
            if (i) n+=substr(a,i--,1)+0
            if (j) n+=sign*(substr(b,j--,1)+0)
            q=n<0 ? -1 : int(n/10)
            k=(n-10*q) k
        }
        if (q<0) return "-1"
        if (q>0) k=q k
        return count_text(k)
    }
    # 统一检查分族和结转四列。去掉合法空白后，同秒记录按数值判重。
    function count_four(s,x,y,    f,i,spaced) {
        if (substr(s,1,1)!="[" || substr(s,length(s))!="]" || split(substr(s,2,length(s)-2),f,",")!=4) exit 1
        spaced=s~/[ \t\r\n]/
        for (i=1;i<=4;i++) {
            if (spaced) { sub(/^[ \t\r\n]+/,"",f[i]); sub(/[ \t\r\n]+$/,"",f[i]) }
            if (!row_uint(f[i])) exit 1
        }
        if (length(x) && (("x" count_calc(f[1],f[3],1))!=("x" x) ||
                          ("x" count_calc(f[2],f[4],1))!=("x" y))) exit 1
        return f[1] "," f[2] "," f[3] "," f[4]
    }
    '
    # 已落盘的 JSONL 必须能被读取端精确读取，不能把损坏的大数当作饱和计数。
    # 采样器固定格式只拆列，扩展或带空白的行走完整 JSON 解析。
    _stats_rows="$_stats_counts"'
    function row_space() {
        while (substr(doc,pos,1) ~ /[ \t\r]/) pos++
    }
    function row_string(    i,c,h) {
        if (substr(doc,pos++,1)!="\"") exit 1
        i=pos
        while (pos<=length(doc)) {
            c=substr(doc,pos++,1)
            if (c=="\"") return substr(doc,i,pos-i-1)
            if (c=="\\") {
                c=substr(doc,pos++,1)
                if (c=="u") {
                    h=tolower(substr(doc,pos,4))
                    if (length(h)!=4 || h!~/^[a-f0-9]+$/ || h~/^d[c-f]/) exit 1
                    pos+=4
                    if (h~/^d[89ab]/) {
                        if (substr(doc,pos,6)!~/^\\u[dD][c-fC-F][0-9a-fA-F][0-9a-fA-F]$/) exit 1
                        pos+=6
                    }
                } else if (!index("\"\\/bfnrt",c)) exit 1
            } else if (c~/[[:cntrl:]]/ && c!="\177") exit 1
        }
        exit 1
    }
    function row_value(depth,    c,obj,last,k,key,start,scope) {
        c=substr(doc,pos,1)
        if (c=="\"") { row_string(); return }
        if (c!="[" && c!="{") {
            start=pos
            while (substr(doc,pos,1) ~ /[a-zA-Z0-9.+-]/) pos++
            if (substr(doc,start,pos-start)!~/^(true|false|null|-?(0|[1-9][0-9]*)(\.[0-9]+)?([eE][+-]?[0-9]+)?)$/) exit 1
            return
        }
        if (depth>32) exit 1
        scope=pos
        obj=(c=="{"); last=obj ? "}" : "]"
        pos++; row_space()
        if (substr(doc,pos,1)==last) { pos++; return }
        for (;;) {
            if (obj) {
                k=row_string()
                # 以对象起始位置区分同名成员。转义键无法在各设备上一致解码，保留原件。
                if (index(k,"\\") || (depth>1 && nested[scope,k]++)) exit 1
                row_space()
                if (substr(doc,pos++,1)!=":") exit 1
                row_space()
            }
            start=pos
            row_value(depth+1)
            if (depth==1) {
                key=tolower(k)
                if (key in fld) exit 1
                if (k!=key && key~/^(ts|date|mac|rx|tx|sampled|partial|counter_unverified|name|counter_source|stats_families|stats_carry)$/) exit 1
                fld[key]=substr(doc,start,pos-start)
            }
            row_space()
            c=substr(doc,pos++,1)
            if (c==last) return
            if (c!=",") exit 1
            row_space()
        }
    }
    function row_date_ok(d,    y,m,n,days) {
        if (d!~/^[0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9]$/) return 0
        y=substr(d,1,4)+0; m=substr(d,6,2)+0; n=substr(d,9,2)+0
        days=(m==2 ? 28+(y%4==0 && (y%100!=0 || y%400==0)) : (m==4 || m==6 || m==9 || m==11 ? 30 : 31))
        return y>=1970 && m>=1 && m<=12 && n>=1 && n<=days
    }
    function valid_source(value,    sources,fields,i,n) {
        if (length(value)>32768) return 0
        n=split(value,sources,"!")
        for (i=1;i<=n;i++) {
            if (split(sources[i],fields,"@")!=3 || !row_ip(fields[1])) return 0
            if(fields[2]!~/^[a-zA-Z0-9_.:-]+$/ || fields[3]!~/^[a-zA-Z0-9_-]+$/ || length(fields[3])>64) return 0
        }
        return n>0
    }
    function read_row(daily,    k,part,n) {
        if (length($0)>=65536) exit 1
        doc=$0
        clipped=unverified=0
        source=family=carry="-"
        if (!daily && doc~/^[{]"ts":[0-9]+,("counter_source":"[a-zA-Z0-9_.@!:-]+",("stats_families":\[[0-9]+,[0-9]+,[0-9]+,[0-9]+\],("stats_carry":\[[0-9]+,[0-9]+,[0-9]+,[0-9]+\],)?)?)?"mac":"[a-fA-F0-9:]+","rx":[0-9]+,"tx":[0-9]+[}][ \t\r]*$/) {
            n=split(doc,part,",")
            if (n>=5) {
                source=substr(part[2],19,length(part[2])-19)
                if (!valid_source(source)) exit 1
            }
            ts=substr(part[1],7); mac=tolower(substr(part[n-2],8,length(part[n-2])-8))
            rx=substr(part[n-1],6); tx=substr(part[n],6,index(part[n],"}")-6)
            if (n>=9) family=count_four(substr(part[3],18) "," part[4] "," part[5] "," part[6],rx,tx)
            if (n==13) carry=count_four(substr(part[7],15) "," part[8] "," part[9] "," part[10])
        } else {
            if (doc!~/^[ \t\r]*[{]/ || doc!~/[}][ \t\r]*$/) return 0
            for (k in fld) delete fld[k]
            for (k in nested) delete nested[k]
            pos=1; row_space(); row_value(1); row_space()
            if (pos!=length(doc)+1) exit 1
            if ("counter_source" in fld) {
                source=substr(fld["counter_source"],2,length(fld["counter_source"])-2)
                if (substr(fld["counter_source"],1,1)!="\"" || !valid_source(source)) exit 1
            }
            if ("name" in fld && substr(fld["name"],1,1)!="\"") exit 1
            if ("sampled" in fld && fld["sampled"]!~/^(true|false)$/) exit 1
            if ("partial" in fld && fld["partial"]!~/^(true|false)$/) exit 1
            if (fld["sampled"]=="false" && (!daily || fld["rx"]!="0" || fld["tx"]!="0")) exit 1
            if ("counter_unverified" in fld && fld["counter_unverified"]!~/^(true|false)$/) exit 1
            unverified=(fld["counter_unverified"]=="true")
            clipped=(fld["partial"]=="true")
            if ("stats_families" in fld || "stats_carry" in fld) {
                if (daily || !("stats_families" in fld)) exit 1
                family=count_four(fld["stats_families"],fld["rx"],fld["tx"])
                if ("stats_carry" in fld) carry=count_four(fld["stats_carry"])
            }
            if (daily) {
                day=substr(fld["date"],2,length(fld["date"])-2)
                if ("ts" in fld || substr(fld["date"],1,1)!="\"" || !row_date_ok(day)) exit 1
            } else {
                if ("date" in fld) exit 1
                ts=fld["ts"]
            }
            if (substr(fld["mac"],1,1)!="\"") exit 1
            mac=tolower(substr(fld["mac"],2,length(fld["mac"])-2))
            rx=fld["rx"]; tx=fld["tx"]
        }
        if (!row_mac(mac) || !row_uint(rx) || !row_uint(tx)) exit 1
        if (!daily && (!row_uint(ts) || ts+0<=0)) exit 1
        return 1
    }
    '
    umask 077
    for path in "$HNC_DIR" "$HNC_DIR/data" "$HNC_DIR/run" "$HNC_DIR/logs"; do
        [ ! -L "$path" ] && { [ -d "$path" ] || mkdir -p "$path"; } || return 1
    done
    _stats_file "$LOG" && _stats_file "$RAW_FILE" && _stats_file "$DEVICES_FILE" 4194304 &&
        _stats_file "$HNC_DIR/data/clock_hwm" 64 && _stats_file "$HNC_DIR/run/stats_raw.lock"
}

# 新版始终用原子 mkdir 互斥，即使两个写入器看到的 PATH 不同也能串行。
# 子目录名是持有者 PID；只回收死亡持有者的空目录，严禁解锁未知对象。
_stats_owned() {
    [ -n "${_sr_dir:-}" ] && [ ! -L "$_sr_dir" ] || return 1
    set -- "$_sr_dir"/*
    [ "$#" = 1 ] && [ "$1" = "$_sr_dir/$$" ] && [ ! -L "$1" ] && [ -d "$1" ]
}

_stats_unlock() {
    if [ "${_sr_fd:-0}" = 1 ]; then exec 8>&-; _sr_fd=0; fi
    [ -n "${_sr_dir:-}" ] || return 0
    [ ! -L "$_sr_dir" ] && rmdir "$_sr_dir/$$" && rmdir "$_sr_dir" || return 1
    _sr_dir=
}

_stats_lock() {
    local lock="$HNC_DIR/run/stats_raw.lock" dir="$HNC_DIR/run/stats_raw.lock.d" pid mtime now
    _stats_file "$lock" && [ ! -L "$dir" ] || return 1
    if ! mkdir "$dir" 2>/dev/null; then
        [ -d "$dir" ] && [ ! -L "$dir" ] || return 1
        set -- "$dir"/*
        [ "$#" = 1 ] && [ ! -L "$1" ] || return 1
        if [ -d "$1" ]; then
            pid=${1##*/}
            case "$pid" in ''|0*|*[!0-9]*|??????????*) return 1 ;; esac
            if [ -d "/proc/$pid" ] || kill -0 "$pid" 2>/dev/null; then return 1; fi
            rmdir "$1" 2>/dev/null || return 1
        else
            # 进程可能刚创建目录就被杀死，给写入持有者标记留出保护期。
            mtime=$(stat -c %Y "$dir") && now=$(date +%s) &&
                [ "$((now-mtime))" -gt 25 ] || return 1
        fi
        rmdir "$dir" 2>/dev/null && mkdir "$dir" 2>/dev/null || return 1
    fi
    mkdir "$dir/$$" 2>/dev/null || return 1
    _sr_dir=$dir
    _stats_owned || return 1
    # 兼容仍在运行的旧版。工具存在但失败或被占用时拒绝无锁写入。
    if command -v flock >/dev/null 2>&1; then
        exec 8>>"$lock"
        _sr_fd=1
        flock -n -x 8 8>&8 2>/dev/null || return 1
    fi
}

# 采样归属与归档名称共用已有的对象扫描器，只提取顶层 MAC 对象的直接字段。
_stats_devices() {
    LC_ALL=C awk -v lookup="$1" -v existing="${3:-}" -v now="${4:-0}" \
        -v oldest="${5:-0}" -v stamp="${6:-0}" "$_stats_counts"'
    function ch(i){ return substr(s, i, 1) }
    function skip_ws(i){ while (i <= n && ch(i) ~ /[ \t\r\n]/) i++; return i }
    function parse_string(i,   j, c, out, esc) {
        out = ""; esc = 0
        if (ch(i) != "\"") return 0
        for (j = i + 1; j <= n; j++) {
            c = ch(j)
            if (esc) {
                if (c == "n" || c == "r" || c == "t" || c == "b" || c == "f") out = out " "
                else out = out c
                esc = 0
                continue
            }
            if (c == "\\") { esc = 1; continue }
            if (c == "\"") { str_val = out; return j + 1 }
            if (c == "\t" || c == "\r" || c == "\n") out = out " "
            else if (c >= " " && c != sprintf("%c", 127)) out = out c
        }
        return 0
    }
    function skip_val(i,   j, c, dep, ins, esc, ni) {
        i = skip_ws(i); c = ch(i)
        if (c == "\"") { ni = parse_string(i); return ni ? ni : n + 1 }
        if (c == "{" || c == "[") {
            dep = 0; ins = 0; esc = 0
            for (j = i; j <= n; j++) {
                c = ch(j)
                if (ins) { if (esc) esc = 0; else if (c == "\\") esc = 1; else if (c == "\"") ins = 0; continue }
                if (c == "\"") { ins = 1; continue }
                if (c == "{" || c == "[") dep++
                else if (c == "}" || c == "]") { dep--; if (dep <= 0) return j + 1 }
            }
            return n + 1
        }
        for (j = i; j <= n; j++) { c = ch(j); if (c == "," || c == "}" || c == "]" || c ~ /[ \t\r\n]/) return j }
        return n + 1
    }
    function device(os, oe, mac,    p, c, ni, key, v, ip, iface, name, active, binding, obs, at, fam, carry) {
        active = 1
        p = skip_ws(os + 1)
        while (p < oe-1) {
            ni = parse_string(p); if (!ni) exit 1
            key = str_val; p = skip_ws(ni)
            if (ch(p) != ":") exit 1
            p = skip_ws(p + 1)
            ni = skip_val(p)
            if (ni <= p || ni >= oe) exit 1
            if (lookup == "map" && key ~ /^(ip|mac|iface|online|last_seen|stats_binding|rx_bytes|tx_bytes|stats_at_ms|stats_cached|stats_families|stats_carry)$/) {
                if (seen[mac, key]++) exit 1
                obs[key] = substr(s,p,ni-p)
                v = (ch(p)=="\"" ? str_val : substr(s, p, ni-p))
                if (key=="mac" && v != "" && tolower(v) != mac) exit 1
                if (key=="ip") ip = v
                if (key=="iface") iface = v
                if (key=="stats_binding") {
                    if (ch(p)!="\"" || v!~/^[a-zA-Z0-9_-]+$/ || length(v)>64) exit 1
                    binding=v
                }
                if (key=="online" && v !~ /^(1|true)$/) active = 0
                if (key=="last_seen" && (v !~ /^[0-9]+$/ || v+0<now-90 || v+0>now+5)) active = 0
            }
            if (key=="hostname" && ch(p)=="\"") name = str_val
            p = skip_ws(ni)
            if (ch(p)==",") p = skip_ws(p+1)
            else if (p!=oe-1) exit 1
        }
        if (lookup != "map") {
            if (name != "" && !(mac in have)) print mac "\t" name
        } else if (active && ip != "" && ip != "-" && ip !~ /:/) {
            if (!row_ip(ip) || iface ~ /[^a-zA-Z0-9_.:-]/) exit 1
            if (iface=="") iface="-"
            # 只有看门狗同一归属的整组实测值才带复位结转。重发用实际观测秒，
            # 直接写出的快照用文件时间，不得把缓存值算到新一天。
            at=stamp
            if ("stats_at_ms" in obs) {
                at=(length(obs["stats_at_ms"])==13 && obs["stats_at_ms"]~/^[1-9][0-9]+$/) ? int(obs["stats_at_ms"]/1000) : 0
            }
            if (binding!="" && binding!="-" && ("stats_families" in obs) &&
                (!("stats_cached" in obs) || obs["stats_cached"]=="false") &&
                at>=oldest && at<=now && stamp>=oldest && stamp<=now) {
                if (!row_uint(obs["rx_bytes"]) || !row_uint(obs["tx_bytes"])) exit 1
                fam=count_four(obs["stats_families"],obs["rx_bytes"],obs["tx_bytes"])
                carry=("stats_carry" in obs ? count_four(obs["stats_carry"]) : "0,0,0,0")
                printf "json %s %s %s %s %.0f %s %s %s %s\n", ip,mac,iface,binding,at,obs["rx_bytes"],obs["tx_bytes"],fam,carry
            } else print "json",ip,mac,iface,(binding=="" ? "-" : binding)
        }
    }
    BEGIN {
        if (existing != "") {
            while ((r = getline line < existing) > 0) {
                t = index(line, "\t")
                if (t > 1) have[substr(line, 1, t - 1)] = 1
            }
            close(existing)
            if (r < 0) exit 1
        }
        s = ""
    }
    { s = s $0 "\n" }
    END {
        n = length(s); i = skip_ws(1)
        if (i > n && lookup != "map") exit 0
        if (ch(i) != "{") exit 1
        i=skip_ws(i+1)
        while (i <= n && ch(i)!="}") {
            ni = parse_string(i); if (!ni) exit 1
            k = tolower(str_val); i = skip_ws(ni)
            if (ch(i) != ":") exit 1
            i = skip_ws(i + 1)
            ve = skip_val(i)
            if (row_mac(k)) {
                if (lookup=="manual") {
                    if (ch(i)=="\"" && str_val!="") print k "\t" str_val
                } else {
                    if (ch(i)!="{" || ch(ve-1)!="}" || used[k]++) exit 1
                    device(i,ve,k)
                }
            } else if (lookup=="map") exit 1
            i = skip_ws(ve)
            if (ch(i)==",") i=skip_ws(i+1)
            else if (ch(i)!="}") exit 1
        }
        if (ch(i)!="}" || skip_ws(i+1)<=n) exit 1
    }' "$2"
}

# 纯 POSIX awk 儒略日/格里高利历 <-> Unix 纪元秒换算(兼容 Android 15/16 one-true-awk)
_stats_utc_key() {
    awk -v lt="$1" 'BEGIN {
        z = int(lt >= 0 ? lt / 86400 : (lt - 86399) / 86400) + 719468
        era = int((z >= 0 ? z : z - 146096) / 146097)
        doe = z - era * 146097
        yoe = int((doe - int(doe / 1460) + int(doe / 36524) - int(doe / 146096)) / 365)
        y = yoe + era * 400
        doy = doe - (365 * yoe + int(yoe / 4) - int(yoe / 100))
        mp = int((5 * doy + 2) / 153)
        d = doy - int((153 * mp + 2) / 5) + 1
        m = mp + (mp < 10 ? 3 : -9)
        if (m <= 2) y = y + 1
        printf "%04d%02d%02d\n", y, m, d
    }'
}

_stats_day_guess() {
    local wall=00:00:00 text tz=
    [ "$2" != next ] || wall=23:59:59
    text=$(date -d "$1 $wall" +%s 2>/dev/null) || text=
    case "$text" in
        ''|*[!0-9]*) text=; tz=$(date +%z 2>/dev/null) || tz= ;;
    esac
    awk -v ymd="$1" -v edge="$2" -v text="$text" -v tz="$tz" 'BEGIN {
        if (split(ymd, a, "-") != 3) exit 1
        y = a[1] + 0; m = a[2] + 0; d = a[3] + 0
        off = 0
        if (tz ~ /^[+-][0-9][0-9][0-9][0-9]$/) {
            sgn = (substr(tz, 1, 1) == "-") ? -1 : 1
            off = sgn * ((substr(tz, 2, 2) + 0) * 3600 + (substr(tz, 4, 2) + 0) * 60)
        }
        yr = y - (m <= 2 ? 1 : 0)
        era = int((yr >= 0 ? yr : yr - 399) / 400)
        yoe = yr - era * 400
        mo = m + (m > 2 ? -3 : 9)
        doy = int((153 * mo + 2) / 5) + d - 1
        doe = yoe * 365 + int(yoe / 4) - int(yoe / 100) + doy
        days = era * 146097 + doe - 719468
        if (text != "") guess = text + (edge == "next")
        else guess = (days + (edge == "next")) * 86400 - off
        # 为最远探测秒数留足空间，防止 mksh 有符号 32 位算术回绕。
        if (guess < 172801 || guess > 2147310847) exit 1
        printf "%.0f\n", guess
    }'
}

# 采样和时钟保护共用本地日界。仅在明确使用 UTC 时允许纯公历换算。
_stats_date_key() {
    _hnc_clock_day "$1" && return 0
    case "${TZ:-}" in
        UTC|UTC0|GMT|GMT0|Etc/UTC|Etc/GMT) _stats_utc_key "$1" ;;
        *) return 1 ;;
    esac
}

_stats_local_date() {
    local key ym
    key=$(_stats_date_key "$1") || return 1
    ym=${key%??}
    printf '%s-%s-%s\n' "${ym%??}" "${ym#????}" "${key#??????}"
}

# 日首与下一日的日首分别核验，不能假定当地每天都有 24 小时或 00:00。
# 当前偏移仅作初值。若候选秒和前一秒不能夹住边界，向一侧扩展两天，
# 在本地日期单调的范围内二分，最多额外查 18 次。整日跳过时拒绝发布。
_stats_day_edge() {
    local md key split seed lo hi lk hk mid mk
    md=${1#*-}
    key=${1%%-*}${md%-*}${md#*-}
    seed=$(_stats_day_guess "$1" "$2") || return 1
    split=$key
    [ "$2" != next ] || split=$((key+1))
    hi=$seed
    lo=$((hi-1))
    lk=$(_stats_date_key "$lo") && hk=$(_stats_date_key "$hi") || return 1
    if [ "$lk" -ge "$split" ]; then
        hi=$lo; hk=$lk
        lo=$((lo-172800))
        lk=$(_stats_date_key "$lo") || return 1
    elif [ "$hk" -lt "$split" ]; then
        lo=$hi; lk=$hk
        hi=$((hi+172800))
        hk=$(_stats_date_key "$hi") || return 1
    fi
    [ "$lk" -lt "$split" ] && [ "$hk" -ge "$split" ] || return 1
    while [ "$((hi-lo))" -gt 1 ]; do
        mid=$((lo + (hi-lo)/2))
        mk=$(_stats_date_key "$mid") || return 1
        [ "$mk" -ge "$lk" ] && [ "$mk" -le "$hk" ] || return 1
        if [ "$mk" -lt "$split" ]; then lo=$mid; lk=$mk; else hi=$mid; hk=$mk; fi
    done
    if [ "$2" = next ]; then [ "$lk" = "$key" ] || return 1
    else [ "$hk" = "$key" ] || return 1; fi
    echo "$hi"
}

if [ "${_stats_load_only:-}" = "$$" ]; then return 0; fi
_sr_dir=
_sr_fd=0

HNC_DIR=${HNC_DIR:-/data/local/hnc}

_he_loaded=0
for _he in "${MODDIR:-}/bin/hnc_env.sh" "$HNC_DIR/bin/hnc_env.sh" "${0%/*}/hnc_env.sh"; do
    case "$_he" in /bin/hnc_env.sh) continue ;; esac
    if [ -f "$_he" ]; then . "$_he"; _he_loaded=1; break; fi
done
if [ "$_he_loaded" = "0" ] && [ -z "${HNC_SKIP_PATH_HARDENING:-}" ] && [ -z "${HNC_TEST_MODE:-}" ]; then
    export PATH="/system/bin:/system/xbin:/vendor/bin:/apex/com.android.runtime/bin:${PATH:-}:/data/adb/ksu/bin:/data/adb/ap/bin:/data/adb/magisk:/data/local/hnc/bin"
fi
unset _he _he_loaded

RAW_FILE="$HNC_DIR/data/stats_raw.jsonl"
DAILY_FILE="$HNC_DIR/data/stats_daily.jsonl"
DEVICES_FILE="$HNC_DIR/data/devices.json"
NAMES_FILE="$HNC_DIR/data/device_names.json"
LOG="$HNC_DIR/logs/stats.log"

RAW_RETAIN_HOURS=${RAW_RETAIN_HOURS:-48}    # raw 保留窗口
DAILY_RETAIN_DAYS=${DAILY_RETAIN_DAYS:-90}  # daily 保留窗口

log() {
    [ -d "$HNC_DIR/logs" ] && [ ! -L "$HNC_DIR/logs" ] && _stats_file "$LOG" || return 0
    echo "[$(date '+%Y-%m-%d %H:%M:%S')] [ROLLUP] $*" >> "$LOG" 2>/dev/null || true
}

_stats_prepare && _stats_file "$DAILY_FILE" && _stats_file "$NAMES_FILE" 4194304 || exit 1
for window in "$RAW_RETAIN_HOURS" "$DAILY_RETAIN_DAYS" "${BACKUP_RETAIN_DAYS:-7}"; do
    case "$window" in ''|*[!0-9]*) log "ERROR: invalid retention"; exit 1 ;; esac
done

# 从采样到裁剪使用同一个已核验的时刻。长时间排序后复查高水位和
# 当前墙钟，防止时钟回拨或前跳把尚应保留的记录当成过期历史。
_stats_rollup_clock_ok() {
    local wall delta
    [ -n "$NOW_TS" ] && hnc_clock_sane "$NOW_TS" &&
        wall=$(hnc_clock_now) && [ -n "$wall" ] || return 1
    [ "$wall" != "$NOW_TS" ] || return 0
    hnc_clock_sane "$wall" || return 1
    delta=$((wall-NOW_TS))
    [ "$delta" -ge "$((0-HNC_CLOCK_JUMP))" ] && [ "$delta" -le "$HNC_CLOCK_JUMP" ]
}

_stats_load_clock || { log "ERROR: 请检查 bin/hnc_clock.sh，未归档或裁剪记录"; exit 1; }
NOW_TS=${HNC_STATS_SAMPLE_TS:-}
[ -n "$NOW_TS" ] || NOW_TS=$(hnc_clock_now) || exit 1
if ! _stats_rollup_clock_ok; then
    # 采样器以退出码确认日表已提交，时钟改变后跳过归档不能返回成功。
    log "clock not trustworthy (now=$(date +%s 2>/dev/null) high_water=$(hnc_clock_hwm)), rollup skipped"
    exit 1
fi

TARGET_DATE=${1:-}
if [ -z "$TARGET_DATE" ]; then
    today=$(_stats_local_date "$NOW_TS") &&
        first=$(_stats_day_edge "$today" start) &&
        TARGET_DATE=$(_stats_local_date "$((first-1))") || {
        log "ERROR: 无法验证本地昨日，请检查 date 和时区设置，原件已保留"
        exit 1
    }
fi
if [ "${#TARGET_DATE}" -ne 10 ] || ! printf '%s' "$TARGET_DATE" | grep -Eq '^[0-9]{4}-(0[1-9]|1[0-2])-(0[1-9]|[12][0-9]|3[01])$'; then
    log "ERROR: invalid TARGET_DATE '$TARGET_DATE' (expected YYYY-MM-DD)"
    exit 1
fi

WORK=""
_rollup_cleanup() {
    if [ -n "$WORK" ] && [ -d "$WORK" ] && [ ! -L "$WORK" ]; then
        rm -f "$WORK/names" "$WORK/agg" "$WORK/raw" "$WORK/daily" "$WORK/count" "$WORK/ranges" "$WORK/periods" "$WORK/points" "$WORK/ordered" "$WORK/extended" "$WORK/retained"
        rmdir "$WORK"
    fi
    _stats_unlock
}
trap _rollup_cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM HUP

# 从第一次读取 raw 起覆盖两个发布动作，防止并发日归档互相覆盖。
_stats_lock || exit 11
_stats_history_ok || exit 1
# 部分 awk 会将零字节当成行尾或字符串结尾。只在归档锁内核对每张表，
# 不让坏行的前缀变成可信样本，也不让裁剪覆盖含坏行的原件。
for input in "$RAW_FILE" "$DAILY_FILE"; do
    [ -s "$input" ] || continue
    bytes=$(stat -c %s "$input") && text_bytes=$(LC_ALL=C tr -d '\000' < "$input" | wc -c) &&
        [ "$bytes" -eq "$text_bytes" ] || {
        log "ERROR: $input 含零字节或读取不完整，请检查原件后重试"
        exit 1
    }
done
DATE_START=$(_stats_day_edge "$TARGET_DATE" start) &&
    DATE_NEXT=$(_stats_day_edge "$TARGET_DATE" next) && [ "$DATE_START" -lt "$DATE_NEXT" ] || {
    log "ERROR: 无法验证 $TARGET_DATE 的本地日界，请检查 date 和时区设置，原件已保留"
    exit 1
}
# 未结束的日期不能写进已提交日表，否则采样器会跳过当天余下的计数。
if [ "$NOW_TS" -lt "$DATE_NEXT" ]; then
    log "ERROR: $TARGET_DATE 尚未结束，保留全部样本"
    exit 1
fi
# 手工归档仍只重算指定日。采样器在长时间休眠、重启或日期标记提交失败后，
# 要先补齐有原始记录的所有已结束日期，才能把标记推进到今天。
AUTO_END=
DATE_END=$DATE_NEXT
if [ -n "${HNC_STATS_SAMPLE_TS:-}" ]; then
    AUTO_END=$(_stats_local_date "$NOW_TS") && DATE_END=$(_stats_day_edge "$AUTO_END" start) &&
        [ "$DATE_END" -ge "$DATE_NEXT" ] || {
        log "ERROR: 无法核验 $TARGET_DATE 之后的本地日界，保留原件和日期标记"
        exit 1
    }
fi
# 每个有数据的 UTC 日只记录最早、最晚两秒，避免为每个样本调用 date。
# 这些区间只用于定位，真实归属始终以本地自然日为准。
_stats_periods() {
    local start last day through=$DATE_NEXT
    printf '%s %s\n' "$through" "$TARGET_DATE" || return 1
    while read -r start last; do
        [ "$through" -le "$start" ] || start=$through
        while [ "$start" -le "$last" ]; do
            day=$(_stats_local_date "$start") && through=$(_stats_day_edge "$day" next) &&
                [ "$through" -gt "$start" ] && [ "$through" -le "$DATE_END" ] &&
                printf '%s %s\n' "$through" "$day" || return 1
            start=$through
        done
    done < "$WORK/ranges"
}

if [ ! -f "$RAW_FILE" ]; then
    log "raw file missing, skipping stats rollup (logs backup will still run)"
else
WORK=$(mktemp -d "$HNC_DIR/data/.stats.XXXXXX") || exit 1
log "rollup for $TARGET_DATE"
# ═══════════════════════════════════════════════════════════════
# 1. 先构建 MAC → name 映射(给输出的 daily 行加可读名, 识别 \" 与 \\ 转义)
# ═══════════════════════════════════════════════════════════════
MAC_NAMES_TMP="$WORK/names"
: > "$MAC_NAMES_TMP" || exit 1

if [ -f "$NAMES_FILE" ]; then
    _stats_devices manual "$NAMES_FILE" >> "$MAC_NAMES_TMP" || exit 1
fi
if [ -f "$DEVICES_FILE" ]; then
    _stats_devices hostname "$DEVICES_FILE" "$MAC_NAMES_TMP" >> "$MAC_NAMES_TMP" || exit 1
fi

# ═══════════════════════════════════════════════════════════════
# 2. awk 处理 raw: 筛 target_date,按 MAC 分组,算 delta
# ═══════════════════════════════════════════════════════════════

# 原始样本不一定按时序追加。把有效行转成按小写 MAC、定宽时间戳
# 排序的记录。两份临时文件都在 data 下，打开后立即解除路径引用，
# 即使被看门狗强制终止，最后一个进程退出时也会释放空间。
AGG_TMP="$WORK/agg"
exec 4>"$WORK/points" 5<"$WORK/points" 6>"$WORK/ordered" 7<"$WORK/ordered"
rm -f "$WORK/points" "$WORK/ordered" || exit 1
CUTOFF=$(awk -v now="$NOW_TS" -v h="$RAW_RETAIN_HOURS" 'BEGIN { printf "%.0f\n", now - h * 3600 }') || exit 1
DAILY_CUTOFF_TS=$(awk -v now="$NOW_TS" -v d="$DAILY_RETAIN_DAYS" 'BEGIN { printf "%.0f\n", now - d * 86400 }') || exit 1
CUTOFF_DATE=$(_stats_local_date "$DAILY_CUTOFF_TS") || {
    log "ERROR: 无法验证本地保留期日期，原件已保留"
    exit 1
}
: > "$WORK/raw" && : > "$WORK/daily" && : > "$WORK/ranges" || exit 1
set -- "$RAW_FILE"
if [ -f "$DAILY_FILE" ]; then set -- "$DAILY_FILE" "$RAW_FILE"; fi
LC_ALL=C awk -v de="$DATE_END" -v now="$NOW_TS" -v after="$DATE_NEXT" -v report="$WORK/count" \
    -v keep="$WORK/raw" -v cutoff="$CUTOFF" -v ranges="$WORK/ranges" \
    -v daily="$DAILY_FILE" -v dest="$WORK/daily" -v from="$TARGET_DATE" \
    -v until="$AUTO_END" -v since="$CUTOFF_DATE" "$_stats_rows"'
length($0)>=65536 { exit 1 }
/^[ \t\r]*$/ { next }
FILENAME==daily {
    if (!read_row(1)) exit 1
    if (day>=since) {
        covered=row_uint(fld["raw_start"]) && row_uint(fld["raw_end"]) && row_uint(fld["raw_points"]) &&
            fld["raw_start"]+0>0 && fld["raw_start"]+0<=fld["raw_end"]+0 && fld["raw_points"]+0>0
        # 切换时区会让前一天已计区间落入当前日期。每台设备只带入最后的归档秒。
        if (day<from && covered && fld["raw_end"]+0>prior[mac]+0) prior[mac]=fld["raw_end"]
        # 向西换区后，后一日已入账的区间可能落回待补的旧日期。
        # 即使后一日已重新成为今天，重启补账或手动重算也不能再次计入。
        if (day>from && covered && fld["raw_start"]+0<de+0 && fld["raw_end"]+0<=now+5) {
            printf "%s %19d + %s %s %s 0 - -\n", mac, 0, day, fld["raw_start"], fld["raw_end"]
            rows++
        }
        if (until=="") next
        print > dest
        old_bytes+=length($0)+1
        stored++
        # 时间戳零排在同设备的原始点之前。已提交日通常原样保留，
        # 有完整区间记录时，才允许从已提交末点继续累计。
        if (day>=from && day<until) {
            info="-"
            if (covered) {
                info=stored ":" fld["raw_start"] ":" fld["raw_end"] ":" fld["raw_points"] ":" (fld["sampled"]!="false") ":" clipped ":" unverified
            }
            printf "%s %19d %s %s %s %s 0 - -\n", mac, 0, day, rx, tx, info
            rows++
        }
    }
    next
}
{
    # 写入中断留下的残行不参与计算，仍保留原文供排查；完整对象由 read_row 严格核验。
    ok=read_row(0)
    if (!ok || ts+0>=cutoff+0) { print > keep; raw_bytes+=length($0)+1 }
    if (!ok) { bad=1; next }
    valid=1
    if (ts+0>=de+0) next
    if (ts+0>=after+0) {
        slot=int(ts/86400)
        if (!(slot in low) || ts+0<low[slot]) low[slot]=ts+0
        if (ts+0>high[slot]) high[slot]=ts+0
        if (!first || slot<first) first=slot
        if (slot>last) last=slot
    }
    printf "%s %19.0f %s %s %d %s %d %s %s\n", mac, ts, rx, tx, clipped, source, unverified, family, carry
    rows++
}
END {
    if (bad && !valid) exit 1
    for (m in prior) {
        printf "%s %19d - %s 0 - 0 - -\n", m, 0, prior[m]
        rows++
    }
    for (i=first; i<=last; i++) {
        if (i in low) printf "%.0f %.0f\n", low[i], high[i] > ranges
    }
    printf "%d %d %d %d\n", rows, bad, raw_bytes, old_bytes > report
}' "$@" >&4 || { log "ERROR: 检查统计表的可读性、行格式和 64 KiB 行上限，原件已保留"; exit 1; }
exec 4>&-
read -r expected damaged raw_bytes old_bytes < "$WORK/count" &&
    [ "$(stat -c %s "$WORK/raw")" = "$raw_bytes" ] && _stats_file "$WORK/raw" "$_stats_raw_limit" &&
    [ "$(stat -c %s "$WORK/daily")" = "$old_bytes" ] && _stats_periods > "$WORK/periods" || {
    log "ERROR: 统计暂存不完整或本地日期不可核验，原件已保留"
    exit 1
}
TMPDIR="$WORK" LC_ALL=C sort <&5 >&6 || { log "ERROR: 统计样本排序失败，请检查 sort 和 data 可用空间"; exit 1; }
exec 5<&- 6>&-

# 整个归档只保留当前设备的上一点和同秒待确认点。冲突秒不能
# 参与相邻任一段求差，午夜前也只能用最后一秒的无冲突基线。
LC_ALL=C awk -v ds="$DATE_START" -v calendar="$WORK/periods" -v expected="$expected" \
    -v extended="$WORK/extended" -v damaged="$damaged" -v namesfile="$MAC_NAMES_TMP" "$_stats_counts"'
BEGIN {
    ds = ds + 0
    while ((r = getline line < calendar) > 0) {
        if (split(line,p," ")!=2 || p[1]+0<=stop[n]) exit 1
        stop[++n]=p[1]+0
        dates[n]=p[2]
    }
    close(calendar)
    if (r<0 || !n) exit 1
    while ((r = getline line < namesfile) > 0) {
        t = index(line, "\t")
        if (t > 1) names[substr(line, 1, t - 1)] = substr(line, t + 1)
    }
    close(namesfile)
    if (r < 0) exit 1
}
function json_name(value,    i,c,out) {
    out = ""
    for (i = 1; i <= length(value); i++) {
        c = substr(value, i, 1)
        if (c == "\\" || c == "\"") out = out "\\"
        out = out c
    }
    return out
}
# 先在前值上抵扣同一计数器的结转量，避免两个大数先相加时提前饱和。
# 只有一端带结转时不能把旧存量补成新流量，退回逐族差分。
function increment(cur,old,carried,prior,    change,left) {
    if (!length(carried) || ("x" carried)==("x" prior)) return count_calc(cur,old,-1)
    change=count_calc(carried,prior,-1)
    if (change=="-1") return "-1"
    left=count_calc(old,change,-1)
    if (left=="-1") return count_calc(cur,count_calc(change,old,-1),1)
    return count_calc(cur,left,-1)
}
function point(    base_bad,day,info,cur,old,carried,prior,width,i,d,ok) {
    base_bad=conflict || clipped
    while (ts>=stop[period]) {
        publish()
        day=dates[period]
        if (committed[day]==mac && old_end[day]>through) through=old_end[day]
        if (++period>n) exit 1
        seen=sampled=extend=unknown_start=0
        sum_rx=sum_tx="0"
        partial=prev_bad
    }
    # 仅排除后一个已封日期内的差分。其起点仍可作为前一日的最后读数。
    while (upcoming<=reserved && (reserved_day[upcoming]<=dates[period] || reserved_end[upcoming]<ts)) upcoming++
    if (ts < ds || ts <= through || (upcoming<=reserved && ts>reserved_start[upcoming])) {
        if (!seen) partial = base_bad
    } else {
        # 已归档的末点晚于残存的原始点，跨日再用旧值求差会把已计部分重复计入。
        if (prev_ts<through && (prev_ts || through>=(period==1 ? ds : stop[period-1]))) {
            have_prev=0
            prev_bad=partial=1
        }
        day=dates[period]
        # 向西换区可让已归档日期再过一次午夜。旧区间不能重算或累加两遍，
        # 有末点就从末点续算，只有更晚的样本时留出缺口，再按后续实测差分累计。
        if (!extend && committed[day]==mac && old_end[day]>0 && ts>=old_end[day]) {
            if (split(old_info[day],info,":")!=7) exit 1
            extend=info[1]
            raw_start=info[2]
            raw_points=info[4]-(ts==old_end[day])
            sampled=info[5]+0
            partial=info[6]+0 || ts>old_end[day]
            unknown_start=info[7]+0
            sum_rx=old_rx[day]
            sum_tx=old_tx[day]
            have_prev=0
        }
        if (!seen && !extend) {
            # 无前置基线时不能把初始存量当作用量。同秒冲突另由 partial 说明。
            if (!have_prev && !prev_bad && !conflict && (rx!="0" || tx!="0")) unknown_start=1
            raw_start = have_prev ? prev_ts : ts
            raw_points = 0
        }
        if (unverified) unknown_start=1
        raw_end = ts
        raw_points++
        seen = 1
        if (conflict || (have_prev && source!=prev_source)) partial = 1
        else if (have_prev) {
            if (family!="-" && prev_family!="-") {
                width=4
                split(family,cur,","); split(prev_family,old,",")
                if (carry!="-" && prev_carry!="-") {
                    split(carry,carried,","); split(prev_carry,prior,",")
                }
            } else {
                width=2
                cur[1]=rx; cur[2]=tx; old[1]=prev_rx; old[2]=prev_tx
            }
            ok=1
            for (i=1;i<=width;i++) {
                d=increment(cur[i],old[i],carried[i],prior[i])
                if (d=="-1") { partial=1; ok=0; continue }
                if (d!="0") sampled=1
                if (i%2) sum_rx=count_calc(sum_rx,d,1)
                else sum_tx=count_calc(sum_tx,d,1)
            }
            if (ok) sampled=1
        }
        if (clipped) partial=1
    }
    prev_ts=ts
    prev_bad=base_bad
    have_prev = !conflict
    prev_source = source
    prev_family = family
    prev_carry = carry
    prev_rx = rx
    prev_tx = tx
}
function publish(    name,flags) {
    if (!seen) return
    if (committed[dates[period]]==mac) {
        if (!extend || raw_end<=old_end[dates[period]]) return
        print extend > extended
    }
    name = (mac in names) ? json_name(names[mac]) : ""
    flags = sampled ? "" : ",\"sampled\":false"
    if (partial || damaged) flags = flags ",\"partial\":true"
    printf "{\"raw_start\":%.0f,\"raw_end\":%.0f,\"raw_points\":%d%s,\"date\":\"%s\",\"mac\":\"%s\",\"rx\":%s,\"tx\":%s,\"name\":\"%s\"%s}\n", \
        raw_start, raw_end, raw_points, (unknown_start ? ",\"counter_unverified\":true" : ""), dates[period], mac, sum_rx, sum_tx, name, flags
}
{
    if (NF!=9 || $1<mac || ($1==mac && $2+0<ts)) exit 1
    if ($1!=mac) {
        if (pending) { point(); publish() }
        mac=$1
        seen=have_prev=sampled=partial=prev_bad=pending=ts=extend=unknown_start=prev_ts=through=0
        period=upcoming=1
        reserved=0
        sum_rx=sum_tx="0"
    }
    if ($2=="0") {
        if (pending || committed[$3]==mac) exit 1
        if ($3=="+") {
            reserved_day[++reserved]=$4
            reserved_start[reserved]=$5+0
            reserved_end[reserved]=$6+0
            next
        }
        if ($3=="-") { through=$4+0; next }
        committed[$3]=mac
        old_info[$3]=$6
        old_rx[$3]=$4
        old_tx[$3]=$5
        old_end[$3]=split($6,meta,":")==7 ? meta[3]+0 : 0
        next
    }
    if (pending && $2+0==ts) {
        # 加前缀强制精确字符串比较，避免 2^53 以上的相邻值被视作同一计数。
        if (("x" $3)!=("x" rx) || ("x" $4)!=("x" tx) || $6!=source || $8!=family || $9!=carry) conflict=1
        if ($5) clipped=1
        if ($7) unverified=1
        next
    }
    if (pending) point()
    pending=1
    ts=$2+0
    rx=$3
    tx=$4
    clipped=$5+0
    source=$6
    unverified=$7+0
    family=$8
    carry=$9
    conflict=0
}
END {
    if (NR!=expected) exit 1
    if (pending) { point(); publish() }
}' <&7 > "$AGG_TMP" || { log "ERROR: 统计排序不完整或聚合失败，原件已保留"; exit 1; }
exec 7<&-

if [ -s "$WORK/extended" ]; then
    # 每条续算结果只替换对应的旧行，其他设备及无新增量的日期保留原文。
    LC_ALL=C awk '
        NR==FNR { if ($1 in skip) exit 1; skip[$1]=1; left++; next }
        FNR in skip { left--; next }
        { print }
        END { if (left) exit 1 }' "$WORK/extended" "$WORK/daily" > "$WORK/retained" &&
        mv -f "$WORK/retained" "$WORK/daily" || exit 1
fi
agg_count=$(wc -l < "$AGG_TMP" 2>/dev/null | tr -d ' ')
log "aggregated $agg_count device-days for $TARGET_DATE"

# ═══════════════════════════════════════════════════════════════
# 3. 先把两张表全部暂存到同一文件系统。任一读取或写入失败均不裁剪原始计数。
publish_daily=0
if [ -f "$DAILY_FILE" ] || [ -s "$AGG_TMP" ]; then
    set -- "$AGG_TMP"
    replace=""
    if [ -z "$AUTO_END" ]; then
        [ ! -f "$DAILY_FILE" ] || set -- "$DAILY_FILE" "$AGG_TMP"
        replace=$TARGET_DATE
    fi
    # 手动重算必须覆盖旧日表的设备、首个差分基线和原始采样区间。
    # 旧版无覆盖记录，保留期外的结果或不能说明原有用量的重算都不能替换。
    LC_ALL=C awk -v cutoff="$CUTOFF_DATE" -v target="$replace" -v fresh="$AGG_TMP" \
        -v earliest="$CUTOFF" -v ds="$DATE_START" "$_stats_rows"'
        function less(a,b) { return length(a)!=length(b) ? length(a)<length(b) : ("x" a)<("x" b) }
        length($0)>=65536 { exit 1 }
        !/^[ \t\r]*$/ {
            if (!read_row(1)) exit 1
            if (day==target && FILENAME!=fresh) {
                if (mac in old_rx) exit 1
                old_rx[mac]=rx
                old_tx[mac]=tx
                complete[mac]=(fld["partial"]!="true" && fld["sampled"]!="false")
                if ("raw_points" in fld || "raw_start" in fld || "raw_end" in fld) {
                    if (!row_uint(fld["raw_points"]) || !row_uint(fld["raw_start"]) || !row_uint(fld["raw_end"])) exit 1
                    points[mac]=fld["raw_points"]+0
                    first[mac]=fld["raw_start"]+0
                    last[mac]=fld["raw_end"]+0
                }
                remaining++
                next
            }
            if (day==target && mac in old_rx) {
                if (mac in points) {
                    if (fld["raw_points"]+0<points[mac] || fld["raw_start"]+0>first[mac] || fld["raw_end"]+0<last[mac]) exit 1
                } else if (earliest+0>ds+0 || less(rx,old_rx[mac]) || less(tx,old_tx[mac])) exit 1
                if (complete[mac] && (fld["partial"]=="true" || fld["sampled"]=="false")) exit 1
                delete old_rx[mac]
                remaining--
            }
            if (day >= cutoff) print
        }
        END { if (remaining) exit 1 }' "$@" >> "$WORK/daily" && _stats_file "$WORK/daily" "$_stats_daily_limit" || {
        log "ERROR: 请检查原始样本覆盖、日表 16 MiB 上限、64 KiB 行上限和 data 可用空间，原件已保留"
        exit 1
    }
    publish_daily=1
fi
_stats_rollup_clock_ok || { log "ERROR: 归档期间时钟变化，保留原件和待重试日期"; exit 1; }
if [ "$publish_daily" = 1 ]; then
    # 先发布 daily。若替换 raw 失败，原始计数仍在，下一轮可以按日期幂等重算。
    _stats_owned && _stats_file "$DAILY_FILE" && mv -f "$WORK/daily" "$DAILY_FILE" || exit 1
fi
_stats_owned && _stats_file "$RAW_FILE" && mv -f "$WORK/raw" "$RAW_FILE" || exit 1
raw_after=$(wc -l < "$RAW_FILE" 2>/dev/null | tr -d ' ')
log "raw pruned: $raw_after lines remain (> $RAW_RETAIN_HOURS h)"
fi

_rollup_cleanup || exit 1
trap - EXIT INT TERM HUP

# ═══════════════════════════════════════════════════════════════
# 与开机配置备份分开。旧 .backup-* 没有日志归属证据，不增删其中任何文件。
# 在后台优先保证统计已提交；日志不可归档时只记录失败，不冒充备份成功。
_stats_archive_owned() {
    local day=$1 item archive="$1/logs.tar.gz" owner="$1/.hnc-owner" ident
    [ ! -L "$day" ] && [ -d "$day" ] && [ "$(stat -c '%a:%u' "$day")" = "700:$uid" ] &&
        _stats_file "$archive" 16777216 && [ -s "$archive" ] &&
        _stats_file "$owner" 128 && [ -s "$owner" ] || return 1
    for item in "$day"/* "$day"/.[!.]* "$day"/..?*; do
        [ ! -L "$item" ] || return 1
        [ ! -e "$item" ] || [ "$item" = "$archive" ] || [ "$item" = "$owner" ] || return 1
    done
    ident=$(stat -c '%d:%i:%s:%a:%u' "$archive") || return 1
    case "$ident" in *:600:"$uid") ;; *) return 1 ;; esac
    [ "$(cat "$owner")" = "hnc-stats-v1 ${day##*/} $ident" ]
}

_stats_archive() {
    local base="$HNC_DIR/data/.hnc-stats-logs" today uid item size total=0 day ident help
    _stats_rollup_clock_ok && today=$(_stats_date_key "$NOW_TS") && uid=$(id -u) || return 1
    case "$today" in [0-9][0-9][0-9][0-9][0-9][0-9][0-9][0-9]) ;; *) return 1 ;; esac
    [ ! -L "$HNC_DIR/logs" ] && [ ! -L "$HNC_DIR/data" ] && [ ! -L "$base" ] &&
        { [ -d "$base" ] || mkdir "$base"; } &&
        [ "$(stat -c '%a:%u' "$base")" = "700:$uid" ] || return 1
    day="$base/$today"
    [ ! -L "$day" ] || return 1
    if [ -e "$day" ]; then
        _stats_archive_owned "$day" || return 1
    else
        set --
        for item in "$HNC_DIR/logs"/*; do
            [ ! -L "$item" ] || return 1
            [ -e "$item" ] && [ ! -d "$item" ] || continue
            _stats_file "$item" 33554432 && size=$(stat -c %s "$item") || return 1
            total=$((total+size))
            [ "$total" -le 33554432 ] && [ "$#" -lt 256 ] || return 1
            set -- "$@" "logs/${item##*/}"
        done
        [ "$#" -gt 0 ] || return 1
        _archive_stage=$(mktemp -d "$base/.stage.XXXXXX") || return 1
        _archive_dir="$_archive_stage/$today"
        mkdir "$_archive_dir" || return 1
        # 部分 Toybox 的 tar czf 在压缩子进程写完之前返回。让管道末端
        # 等到输出关闭，另记生产端退出状态。没有独立 gzip 时仍支持内建压缩。
        # 参数按原样传给子进程，不把文件名拼入命令。
        # shellcheck disable=SC2016
        set -- sh -c '
            status=$1
            out=$2
            shift 2
            if command -v gzip >/dev/null 2>&1; then
                { tar cf - "$@" && echo ok > "$status"; } | gzip -c > "$out" || exit 1
            else
                { tar czf - "$@" && echo ok > "$status"; } | cat > "$out" || exit 1
            fi
            [ -s "$status" ] && [ -s "$out" ] &&
                tar tzf "$out" > "$status" && [ -s "$status" ]
        ' stats-logs "$_archive_stage/.packed" "$_archive_dir/logs.tar.gz" "$@"
        # Toybox 可能在探测用的空命令先退出时误报 127。只读选项说明，
        # 兼容旧版 BusyBox 的 -t；执行失败时绝不改成无限时等待。
        command -v timeout >/dev/null 2>&1 || return 1
        help=$(LC_ALL=C timeout --help 2>&1) || :
        case "$help" in
            *"[-t "*|*" -t "*) set -- timeout -t 25 "$@" ;;
            *) set -- timeout 25 "$@" ;;
        esac
        # 文件数和源文件总量已限定；即使压缩过程中日志继续增长，也要限制子进程输出。
        (ulimit -f 32768 && "$@") || return 1
        ident=$(stat -c '%d:%i:%s:%a:%u' "$_archive_dir/logs.tar.gz") &&
            printf 'hnc-stats-v1 %s %s\n' "$today" "$ident" > "$_archive_dir/.hnc-owner" &&
            _stats_archive_owned "$_archive_dir" && [ ! -e "$day" ] && [ ! -L "$day" ] &&
            mv "$_archive_dir" "$base/" && _stats_archive_owned "$day" || return 1
    fi
    set --
    for item in "$base"/[0-9][0-9][0-9][0-9][0-9][0-9][0-9][0-9]; do
        if _stats_archive_owned "$item"; then set -- "$@" "$item"; fi
    done
    while [ "$#" -gt "$BACKUP_RETAIN_DAYS" ]; do
        if [ "$1" != "$day" ] && _stats_archive_owned "$1"; then
            rm -f "$1/logs.tar.gz" "$1/.hnc-owner" && rmdir "$1" || return 1
        fi
        shift
    done
    log "logs backup created: $day/logs.tar.gz"
}

_stats_archive_cleanup() {
    if [ -n "$_archive_stage" ] && [ ! -L "$_archive_stage" ] && [ -d "$_archive_stage" ]; then
        if [ ! -L "$_archive_dir" ] && [ -d "$_archive_dir" ]; then
            rm -f "$_archive_dir/logs.tar.gz" "$_archive_dir/.hnc-owner"
            rmdir "$_archive_dir"
        fi
        rm -f "$_archive_stage/.packed"
        rmdir "$_archive_stage"
    fi
}

BACKUP_RETAIN_DAYS=${BACKUP_RETAIN_DAYS:-7}
if [ "$BACKUP_RETAIN_DAYS" -gt 0 ]; then
    # 固定工作目录，避免卸载后后台进程重新创建 logs 或操作同名的新安装。
    original=$(stat -c '%d:%i' "$HNC_DIR") || exit 0
    (
        exec </dev/null >/dev/null 2>&1
        exec 8>&- 9>&-
        cd "$HNC_DIR" && [ "$(stat -c '%d:%i' .)" = "$original" ] || exit 1
        HNC_DIR=.
        LOG=./logs/stats.log
        _archive_stage=
        _archive_dir=
        trap _stats_archive_cleanup EXIT
        trap 'exit 143' HUP TERM INT
        _stats_archive || log "WARN: logs backup skipped (unsafe path, size, timeout or archive failure)"
    ) &
fi

exit 0
