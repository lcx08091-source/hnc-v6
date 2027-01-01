#!/system/bin/sh
# ./bin/tc_manager.sh 持有 tc_action.lock 时调用。这里不启动后台任务、不取第二把锁。
# IFB 为多个热点接口共享，设备名只用于定位；所有权还需核对 ifindex 和实际对象。

# standalone ash 可绕过 PATH 调用内置的 tc/ip。只在要操作数据面的入口显式绑定，
# 避免仅加载锁或标记函数的脚本也改变命令解析。工具一经选定，执行失败不得换用
# 另一套实现继续修改。没有绝对路径时用 command，避免同名函数递归。
tc_bind_iproute() {
    local base="$1" candidate
    if [ -z "${HNC_TEST_MODE:-}" ]; then
        if [ -z "${TC_BIN:-}" ]; then
            for candidate in "$base/bin/hnc_tc" "$base/bin/tc" /system/bin/tc /vendor/bin/tc /system/xbin/tc; do
                [ -f "$candidate" ] && [ -x "$candidate" ] && { TC_BIN=$candidate; break; }
            done
        fi
        if [ -z "${IP_BIN:-}" ]; then
            for candidate in "$base/bin/hnc_ip" /system/bin/ip /vendor/bin/ip /system/xbin/ip; do
                [ -f "$candidate" ] && [ -x "$candidate" ] && { IP_BIN=$candidate; break; }
            done
        fi
    fi
    [ -n "${TC_BIN:-}" ] || TC_BIN=$(command -v tc 2>/dev/null || echo tc)
    [ -n "${IP_BIN:-}" ] || IP_BIN=$(command -v ip 2>/dev/null || echo ip)
    case "$TC_BIN:$IP_BIN" in -*|*:-*) return 1 ;; esac
    tc() { command "$TC_BIN" "$@"; }
    ip() { command "$IP_BIN" "$@"; }
}

# 应用限速、QoS 和 IPv6 同步探测 filter，不读写公共 OUTPUT 缓存。
# 仅参数错误可去掉等待。旧版裸 -w 会无限等锁，锁忙则仍用 -w 2。
tc_probe_ipt_wait() {
    local rc=0
    "$1" -w 2 -t filter -L -n >/dev/null 2>&1 || rc=$?
    if [ "$rc" = 2 ]; then printf '%s\n' "$1"
    else printf '%s -w 2\n' "$1"; fi
}

tc_valid_iface() {
    case "$1" in ''|[-.]*|*..*|*[!a-zA-Z0-9_.-]*) return 1 ;; esac
    [ "${#1}" -le 32 ]
}

# 有些系统的 ip -6 只返回空表，仍需核对不带 -6 的列表。失败的 ip 也可能
# 已输出一部分地址，因此不能直接把它接给 awk。两次均失败时保留原策略。
tc_read_neighbours6() {
    local first="" fallback="" read_ok=0
    tc_valid_iface "$1" || return 1
    if first=$(ip -6 neigh show dev "$1" 2>/dev/null); then
        read_ok=1
        if [ -n "$first" ] || [ -n "${HNC_TEST_MODE:-}" ]; then
            printf '%s\n' "$first"
            return
        fi
    fi
    if fallback=$(ip neigh show dev "$1" 2>/dev/null); then
        printf '%s\n' "$fallback"
    else
        [ "$read_ok" = 1 ]
    fi
}

tc_ifindex() {
    local dev=$1 idx
    tc_valid_iface "$dev" || return 1
    IFS= read -r idx 2>/dev/null < "${HNC_SYS_NET:-/sys/class/net}/$dev/ifindex" || return 1
    case "$idx" in ''|0*|*[!0-9]*) return 1 ;; esac
    # 单参输出当前代次，双参只比较，避免每次核验再起子进程。
    case "$#" in
        1) printf '%s\n' "$idx" ;;
        2) [ "$idx" = "$2" ] ;;
        *) return 1 ;;
    esac
}

tc_dump_dev() {
    local kind=$1 dev=$2 dump
    tc_valid_iface "$dev" || return 2
    if ! dump=$(tc "$kind" show dev "$dev" 2>&1); then
        case "$dump" in
            *"Cannot find device"*|*"No such device"*|*"does not exist"*) return 0 ;;
        esac
        log_error "tc $kind show dev $dev failed"
        return 2
    fi
    printf '%s\n' "$dump"
}

tc_leaf() {
    local dump
    dump=$(tc_dump_dev qdisc "$1") || return 2
    tc_leaf_from_dump "$dump" "$2" "${3:-}"
}

# 调用方只在同锁、同一代且中间无写入时复用读数，空结果不另行查询。
tc_leaf_from_dump() {
    # 弱网快照和写后核验需完整扫完，拒绝截断或同一父类出现多个叶子。
    printf '%s\n' "$1" | awk -v p="1:$2" -v strict="${3:-}" '
        $1=="qdisc" {
            if(strict=="strict" && (NF<4 || $NF=="parent"))exit 2
            for(i=3;i<NF;i++)if($i=="parent" && $(i+1)==p){
                if(++n>1)exit 2
                print
                if(strict!="strict")exit
            }
        }'
}

tc_class_line() {
    local dump
    dump=$(tc_dump_dev class "$1") || return 2
    tc_class_line_from_dump "$dump" "$2"
}

tc_class_line_from_dump() {
    printf '%s\n' "$1" | awk -v cid="1:$2" '$1=="class" && $2=="htb" && $3==cid {print;exit}'
}

tc_class_rate() {
    local line
    line=$(tc_class_line "$1" "$2") || return 2
    tc_rate_from_class_line "$line"
}

tc_rate_from_class_line() {
    # 弱网队列和带宽估计依据设备可用上限，低保底不能用作设备上限。
    printf '%s\n' "$1" | awk '{
        for(i=4;i<NF;i++){
            if($i=="ceil"){print $(i+1);exit}
            if($i=="rate")r=$(i+1)
        }
        if(r!="")print r
    }'
}

# HTB 在保证速率以内不向父级借用带宽。全局生效时，各普通类只保留
# 512 bit/s 的保底，借用上限仍是设备原速率。与原生路径保持相同单位。
TC_RATE_AWK='
function bps(s, n){
    s=tolower(s)
    if(s!~/^[0-9]+([.][0-9]+)?[kmg]?bit$/)return -1
    n=s+0
    if(s~/gbit$/)n*=1000000000
    else if(s~/mbit$/)n*=1000000
    else if(s~/kbit$/)n*=1000
    return n
}
'
# 共享根和关闭总限速都可能是 1000 Mbit/s。设备和应用使用已生效的默认类
# 判断。默认类丢失时仅在恢复窗口按其余低保底或非默认根补建。
# 返回 0 共享、1 独立、2 无法判断。可复用同锁同代的 class dump。
tc_budget_shared() {
    local dev=$1 classes rc=0 enabled rate key=global_shaper_down candidates idx cid
    tc_root_marker "$dev" >/dev/null || return 1
    if [ "$#" = 2 ]; then classes=$2
    else classes=$(tc_dump_dev class "$dev") || return 2; fi
    candidates=$(printf '%s\n' "$classes" | awk "$TC_RATE_AWK"'
        $1=="class" && $3=="1:9999" && ($2!="htb" || $4!="parent" || $5!="1:1"){bad=1}
        $1=="class" && $4=="parent" && $5=="1:9999"{bad=1}
        $1=="class" && $2=="htb" && $3=="1:1" {
            n++
            for(i=4;i<NF;i++)if($i=="rate"){root=bps($(i+1));nr++}
        }
        $1=="class" && $2=="htb" && $4=="parent" && $5=="1:1" {
            if($3=="1:9999"){
                defaults++
                for(i=6;i<NF;i++){
                    if($i=="rate"){dr=bps($(i+1));nd++}
                    if($i=="ceil"){dc=bps($(i+1));nc++}
                }
            }else if($3~/^1:([2-9]|[1-9][0-9]|100)$/){
                r=c=0
                for(i=6;i<NF;i++){
                    if($i=="rate")r=bps($(i+1))
                    if($i=="ceil")c=bps($(i+1))
                }
                if(r==512 && c>r)low[substr($3,3)]=1
            }
        }
        END{
            if(bad || n!=1 || nr!=1 || root<=0 || defaults>1)exit 2
            if(defaults){
                if(nd!=1 || nc!=1 || dr<=0 || dc<=512 || dc<dr || (dr!=512 && dr!=dc))exit 2
                exit !(dr==512)
            }
            if(root==1000000000){
                for(cid in low)print cid
                exit 3
            }
        }') || rc=$?
    [ "$rc" = 3 ] || return "$rc"
    # 低保底本身不能证明设备归属。只认同代设备记录，不借用护航标记。
    if [ -n "$candidates" ]; then
        idx=$(tc_ifindex "$dev") && tc_root_marker "$dev" >/dev/null || return 2
        for cid in $candidates; do
            [ "$(tc_marker_value "$HNC_DIR/run/tc_class_owned_$dev.$idx.$cid")" = "$cid" ] || continue
            tc_ifindex "$dev" "$idx" || return 2
            return 0
        done
    fi
    # 根恰为 1G，且没有默认类、没有可信低保底设备时，仅剩当前方向的持久化
    # 开关可以消除歧义。已有完整内核树的读回过程不会触发这里的 JSON 查询。
    tc_regular_or_missing "$HNC_DIR/data/rules.json" || return 2
    [ -f "$HNC_DIR/data/rules.json" ] || return 1
    grep -q '"global_shaper_enabled"' "$HNC_DIR/data/rules.json" || return $?
    enabled=$(sh "$HNC_DIR/bin/json_set.sh" top_get global_shaper_enabled) || return 2
    [ "$enabled" = true ] || return 1
    [ "$dev" != "$IFB_IFACE" ] || key=global_shaper_up
    rate=$(sh "$HNC_DIR/bin/json_set.sh" top_get "$key") || return 2
    case "$rate" in ""|0|0mbit|0kbit) return 1 ;; esac
    awk -v target="$rate" "$TC_RATE_AWK"'BEGIN{
        n=bps(target)
        if(n<64000 || n>10000000000)exit 2
    }'
}

tc_child_rate() {
    local dev=$1 target=$2 rc=0
    shift 2
    tc_budget_shared "$dev" "$@" || rc=$?
    case "$rc" in
        0) awk -v target="$target" "$TC_RATE_AWK"'BEGIN{
               n=bps(target); if(n<=0)exit 1
               print (n>512 ? "512bit" : target)
           }' ;;
        1) printf '%s\n' "$target" ;;
        *) return 1 ;;
    esac
}

# 这些单行凭据在 root 下读取。只接受有限长度的普通文件，
# 符号链接、命名管道和拼接的多条记录都不可作为对象所有权证明。
tc_marker_value() {
    local path=$1 n line=""
    [ -f "$path" ] && [ ! -L "$path" ] || return 1
    n=$(stat -c %s "$path" 2>/dev/null) && [ "$n" -gt 0 ] && [ "$n" -le 128 ] || return 1
    if IFS= read -r line < "$path"; then
        [ "$n" -eq $((${#line}+1)) ] || return 1
    else
        [ "$n" -eq "${#line}" ] || return 1
    fi
    [ -n "$line" ] && printf '%s\n' "$line"
}

# 一次 TC 操作只读一次校准设置。有效的持久配置优先于运行时缓存，
# 两个字段分别兼容升级前仅保留在 run 下的设置。
TC_QOS_PROFILE=compat
TC_QOS_PERCENT=100
TC_QOS_READY=0
qos_normalize_mode() {
    case "$1" in
        precise|precision|strict|accurate) echo precise ;;
        compat|compatible|safe|balance|balanced) echo compat ;;
        *) return 1 ;;
    esac
}
tc_load_qos() {
    local base=$1 saved="" profile="" scale="" n
    local rules="$base/data/rules.json"
    TC_QOS_READY=0
    if [ -e "$rules" ] || [ -L "$rules" ]; then
        [ -f "$rules" ] && [ ! -L "$rules" ] &&
            n=$(stat -c %s "$rules" 2>/dev/null) && [ "$n" -le 4194304 ] || return 1
        if grep -Eq '"tc_qos_(mode|scale)"' "$rules" 2>/dev/null; then
            [ -f "$base/bin/tc_restore_plan.sh" ] && [ ! -L "$base/bin/tc_restore_plan.sh" ] || return 1
            saved=$(HNC_DIR="$base" sh "$base/bin/tc_restore_plan.sh" - --qos 2>/dev/null) || return 1
            case "$saved" in ?*" "?*) ;; *) return 1 ;; esac
            profile=${saved% *}
            scale=${saved##* }
        else
            [ "$?" = 1 ] || return 1
        fi
    fi
    if ! TC_QOS_PROFILE=$(qos_normalize_mode "$profile"); then
        profile=$(tc_marker_value "$base/run/tc_qos_mode" | tr -d '\r ' | tr 'A-Z' 'a-z')
        TC_QOS_PROFILE=$(qos_normalize_mode "$profile") || TC_QOS_PROFILE=compat
    fi
    case "$scale" in
        -|"") scale=$(tc_marker_value "$base/run/tc_qos_scale" | tr -d '\r %') ;;
    esac
    case "$scale" in
        ""|*[!0-9]*|??????????*)
            scale=100
            [ "$TC_QOS_PROFILE" != precise ] || scale=85 ;;
        *)
            [ "$scale" -ge 50 ] || scale=50
            [ "$scale" -le 120 ] || scale=120 ;;
    esac
    TC_QOS_PERCENT=$scale
    TC_QOS_READY=1
}
# 新标记直接绑定网口和代次。旧单值还需要根归属证明。
tc_qos_fallback_same() {
    local run=$1 dev=$2 idx=$3 token
    tc_valid_iface "$dev" || return 1
    case "$idx" in ""|0*|*[!0-9]*) return 1 ;; esac
    token=$(tc_marker_value "$run/tc_qos_fallback") || return 1
    [ "$token" = "root_htb $dev $idx" ] ||
        { [ "$token" = root_htb ] && [ "$(tc_marker_value "$run/tc_ifindex_$dev")" = "$idx" ] &&
          [ "$(tc_marker_value "$run/tc_root_owned_$dev")" = "$dev" ]; }
}

tc_regular_or_missing() {
    [ ! -L "$1" ] && { [ ! -e "$1" ] || [ -f "$1" ]; }
}

# 单文件上限与 HTTPD 读入契约相同。缺失兼容旧版；链接、FIFO、
# 不可读与过大文件代表无法确认归属，不能当成「没有应用策略」。
tc_app_state_safe() {
    local path=$1 n
    tc_regular_or_missing "$path" || return 1
    [ -e "$path" ] || return 0
    [ -r "$path" ] && n=$(stat -c %s "$path" 2>/dev/null) &&
        [ "$n" -ge 0 ] && [ "$n" -le 1048576 ]
}

tc_app_states_safe() {
    local base=$1 path
    [ ! -L "$base" ] && [ ! -L "$base/run" ] && [ ! -L "$base/data" ] || return 1
    for path in "$base/data/app_limits.flat" "$base/data/app_limits.json"; do
        tc_app_state_safe "$path" || return 1
    done
    tc_app_recorded_parent "$base/run"
}

# 交互撤限和普通修复都持 tc_action.lock，只有普通修复还持 gate。
# 配置、应用登记和票据均按原子替换发布；缺失文件也须纳入变化检测。
# 只用于识别同一批输入，是否拥有队列仍由各自的策略与内核读回判定。
tc_limit_generation() {
    local ticket=$1 gate=${2:-} run="$HNC_DIR/run" data="$HNC_DIR/data" file
    [ ! -L "$run" ] && [ ! -L "$data" ] && [ ! -e "$data/hnc.paused" ] && [ ! -L "$data/hnc.paused" ] || return 1
    # 写入成功时只有 rules.json 按计划换代，规则本身由 limit_finish 另行核对。
    case "${3:-}" in
        stored) set -- "$ticket" "$run/tc_action.lock/owner" ;;
        "") set -- "$ticket" "$data/rules.json" "$run/tc_action.lock/owner" ;;
        *) return 1 ;;
    esac
    if [ -n "$gate" ]; then
        set -- "$@" "$gate/pid"
    elif [ -d "${HNC_SYS_NET:-/sys/class/net}/ifb0" ]; then
        # 交互调用还要把共享 IFB 的代次带回父脚本，避免子进程返回后误撤标。
        tc_ifindex ifb0 || return 1
    fi
    for file in "$run/hnc_state" "$run/tc_delay_${ticket##*_}" "$data/app_limits.flat" "$data/app_limits.json" \
        "$run/app_qos.state" "$run/app_qos.pending" "$run/app_limits.devs" "$run/app_limits.tree"; do
        tc_regular_or_missing "$file" || return 1
        [ ! -e "$file" ] || set -- "$@" "$file"
    done
    stat -c '%n:%d:%i:%s:%y:%z' "$@"
}

# 返回 0 为存在，1 为确定没有，2 为未知。待补挂与现有子树共同保留父类。
# DEV 行可能仅是已退役的父级记录，只有 APP / DEF 表示子类仍在。
# 指定 cid、留空设备只供跨口修复查同号。两者皆空仅核验全部行格式，
# 对齐 HTTPD readAppOwners。可读旧接口名
# 不代表能写入它，修改前仍需 tc_valid_iface、代次和内核对象归属。
tc_app_recorded_parent() {
    local run=$1 dev=${2:-} cid=${3:-} path
    [ ! -L "$run" ] || return 2
    set --
    for path in "$run/app_qos.state" "$run/app_qos.pending" "$run/app_limits.devs" "$run/app_limits.tree"; do
        tc_app_state_safe "$path" || return 2
        [ ! -s "$path" ] || set -- "$@" "$path"
    done
    if [ "$#" = 0 ]; then [ -z "$dev$cid" ] || [ "$cid" = --mids ]; return $?; fi
    local status
    status=$(awk -v d="$dev" -v c="$cid" '
        function valid(f,i) {
            return length(f)<=32 && f~/^[a-zA-Z0-9_]([a-zA-Z0-9_:-]|[.][a-zA-Z0-9_:-])*$/ && i~/^([2-9]|[1-9][0-9]|100)$/
        }
        {gsub(/[\r\v\f]/," ")}
        !NF {next}
        FILENAME~/\/app_limits[.]tree$/ {
            if ($1=="DEV" && NF==5 && valid($2,$3) && $4~/^[+]?[0-9]+$/ && $4+0==($3==100 ? 1 : $3+0)) next
            if (NF!=4 || ($1!="APP" && $1!="DEF") || $3!~/^1:/ || !valid($2,substr($3,3))) exit 2
            held[substr($3,3)]=1
            if ((d=="" || $2==d) && $3=="1:" c) found=1
            next
        }
        NF!=2 || !valid($1,$2) {exit 2}
        {held[$2]=1}
        (d=="" || $1==d) && $2==c {found=1}
        END {
            if (c=="--mids") {
                for (i in held) printf "%d ", (i==100 ? 1 : i)
            } else print found+0
        }' "$@") || return 2
    if [ "$cid" = --mids ]; then printf '%s\n' "$status"; return; fi
    [ -z "$dev$cid" ] || [ "$status" = 1 ]
}

# 目标位于调用方独占的临时目录，禁止覆盖已有文件。原文件在读取过程
# 中被替换或内容不完整时保留真实状态，调用方中止本轮写入。
tc_app_state_copy() {
    local src=$1 dst=$2 id size
    [ ! -L "$dst" ] && [ ! -e "$dst" ] && tc_app_state_safe "$src" || return 1
    [ -e "$src" ] || return 0
    id=$(stat -c '%d:%i:%s:%Y' "$src" 2>/dev/null) || return 1
    size=${id%:*}; size=${size##*:}
    [ "$size" -ge 0 ] && [ "$size" -le 1048576 ] || return 1
    (umask 077; set -C; head -c 1048577 "$src" > "$dst") &&
        [ -f "$src" ] && [ ! -L "$src" ] &&
        [ "$id" = "$(stat -c '%d:%i:%s:%Y' "$src" 2>/dev/null)" ] &&
        [ "$size" = "$(stat -c %s "$dst" 2>/dev/null)" ]
}

tc_app_snapshot_current() {
    tc_app_state_safe "$1" && tc_app_state_safe "$2" || return 1
    if [ ! -e "$1" ]; then [ ! -e "$2" ]; return $?; fi
    [ -f "$2" ] && cmp -s "$1" "$2"
}

# 两个应用脚本共享只读输入。调用方持有 tc_action.lock，创建和回收自身私有目录。
tc_app_prepare_inputs() {
    local dir=$1 file
    case "$dir" in
        "$HNC_DIR"/run/.al_input.[a-zA-Z0-9][a-zA-Z0-9][a-zA-Z0-9][a-zA-Z0-9][a-zA-Z0-9][a-zA-Z0-9]) ;;
        *) return 1 ;;
    esac
    [ -d "$dir" ] && [ ! -L "$dir" ] && [ ! -L "$HNC_DIR/run" ] && [ ! -L "$HNC_DIR/data" ] || return 1
    for file in app_limits.flat app_limits.json; do
        tc_app_state_copy "$HNC_DIR/data/$file" "$dir/$file" || return 1
    done
    for file in app_limits.devs app_limits.tree app_qos.state app_qos.pending; do
        tc_app_state_copy "$HNC_DIR/run/$file" "$dir/$file" || return 1
    done
    tc_app_recorded_parent "$dir" || return 1
    if [ ! -e "$dir/app_limits.flat" ] && [ ! -e "$dir/app_limits.json" ]; then
        [ ! -L "$dir/limits" ] && [ ! -e "$dir/limits" ] &&
            (umask 077; set -C; : > "$dir/limits")
        return $?
    fi
    [ ! -L "$dir/limits" ] && [ ! -e "$dir/limits" ] &&
        (umask 077; set -C; HNC_DIR="$HNC_DIR" sh "$HNC_DIR/bin/tc_restore_plan.sh" - --app-limits "$dir" > "$dir/limits") || return 1
    [ ! -s "$dir/limits" ] || [ -f "$dir/app_limits.flat" ]
}

tc_root_records_safe() {
    local dev=$1 run="$HNC_DIR/run"
    if [ "$dev" = "$IFB_IFACE" ]; then
        tc_regular_or_missing "$run/tc_ifb_root_$dev" && tc_regular_or_missing "$run/tc_ifb_owned_$dev" &&
            tc_regular_or_missing "$run/tc_ifb_up_$dev"
    else
        tc_regular_or_missing "$run/tc_ifindex_$dev" && tc_regular_or_missing "$run/tc_root_owned_$dev" &&
            tc_regular_or_missing "$run/tc_mq_child_$dev"
    fi
}

# iproute2 通常显示 default 0x9999，兼容省略该字段的旧系统 tc。
TC_HTB_AWK='
function htb_header(kind,    i){
    if($1!="qdisc" || $2!="htb" || $3!="1:")return 0
    if(kind=="root" && $4!="root")return 0
    if(kind=="mq" && ($4!="parent" || $5!~/^0?:1$/))return 0
    if($4!="root" && ($4!="parent" || $5!~/^0?:1$/))return 0
    for(i=5;i<=NF;i++)if($i=="default" && $(i+1)!~/^(0x0*9999|9999|39321)$/)return 0
    return 1
}'

tc_htb_header() {
    printf '%s\n' "$1" | awk -v kind="${2:-}" "$TC_HTB_AWK"'
        $1=="qdisc" && $2=="htb" && $3=="1:" {n++; valid=htb_header(kind)}
        END{exit !(n==1 && valid)}'
}

# 与自动选择共用当前三层 Wi-Fi 证据。显式主口排在首位，其余按名称排列，
# 与原生目标保持同序，逐口绑定代次。查询失败、空列表和旧偏好均不允许建树。
tc_wifi_targets() {
    local rows
    rows=$(sh "$HNC_DIR/bin/hnc_iface.sh" targets) || return 1
    printf '%s\n' "$rows" | LC_ALL=C awk -v ap="$1" -v idx="$2" '
        NF!=2 || $1!~/^[a-zA-Z0-9_.:-]+$/ || $2!~/^[1-9][0-9]*$/ || names[$1]++ || ids[$2]++ { bad=1;next }
        $1==ap && $2==idx { primary=$1 " " $2; next }
        { n++; for (i=n;i>1 && keys[i-1]>$1;i--) { keys[i]=keys[i-1]; lines[i]=lines[i-1] }
          keys[i]=$1; lines[i]=$1 " " $2 }
        END { if (bad || !primary) exit 1; print primary; for (i=1;i<=n;i++) print lines[i] }'
}

# 旧版和单口仍按原清单处理。只在另有建树记录时读取三层热点拓扑。
tc_limit_ports() {
    local file rows name idx
    LIMIT_PRIMARY=$1
    LIMIT_OTHER=0
    LIMIT_PORTS=""
    LIMIT_LINKS=""
    [ -n "$LIMIT_PRIMARY" ] && [ "$(tc_marker_value "$HNC_DIR/run/hnc_state")" = "ACTIVE:$LIMIT_PRIMARY" ] || return 0
    for file in "$HNC_DIR/run/tc_ifindex_"*; do
        [ -f "$file" ] && [ "${file##*/tc_ifindex_}" != "$LIMIT_PRIMARY" ] || continue
        LIMIT_OTHER=1
        LIMIT_PRIMARY_IDX=$(tc_ifindex "$LIMIT_PRIMARY") && rows=$(tc_wifi_targets "$LIMIT_PRIMARY" "$LIMIT_PRIMARY_IDX") || return 0
        tc_bind_iproute "$HNC_DIR" || return 1
        LIMIT_LINKS="$LIMIT_PRIMARY/$LIMIT_PRIMARY_IDX"
        while read -r name idx; do
            [ "$name" != "$LIMIT_PRIMARY" ] && tc_ifindex "$name" "$idx" && tc_htb_owned "$name" || continue
            LIMIT_PORTS="${LIMIT_PORTS:-$LIMIT_PRIMARY} $name"
            LIMIT_LINKS="$LIMIT_LINKS $name/$idx"
        done <<EOF
$rows
EOF
        [ -n "$LIMIT_PORTS" ] || LIMIT_LINKS=""
        break
    done
}

# ACTIVE 记录只标识主口。附加口必须同时属于当前 Wi-Fi 拓扑和同代 HNC 根。
tc_limit_link() {
    local rows
    tc_ifindex "$1" "$2" && tc_ifindex "$3" "$4" && tc_htb_owned "$3" &&
        rows=$(tc_wifi_targets "$1" "$2") &&
        printf '%s\n' "$rows" | grep -Fxq "$3 $4"
}

# 根队列可以由 ROM 预先安装。只允许同一代网卡上有创建记录的 HNC 根被重调或删除。
tc_root_marker() {
    local dev=$1 idx run="$HNC_DIR/run"
    idx=$(tc_ifindex "$dev") || return 1
    tc_root_records_safe "$dev" || return 1
    if [ "$dev" = "$IFB_IFACE" ]; then
        [ "$(tc_marker_value "$run/tc_ifb_root_$dev")" = "$idx" ] || return 1
        echo root
    elif [ "$(tc_marker_value "$run/tc_ifindex_$dev")" = "$idx" ]; then
        if [ "$(tc_marker_value "$run/tc_root_owned_$dev")" = "$dev" ]; then
            echo root
        else
            case "$(tc_marker_value "$run/tc_mq_child_$dev")" in
                "$dev parent=:1"|"$dev parent=0:1") echo mq ;;
                *) return 1 ;;
            esac
        fi
    else
        return 1
    fi
}

tc_htb_owned() {
    local dev=$1 kind dump
    kind=$(tc_root_marker "$dev") || return 1
    dump=$(tc_dump_dev qdisc "$dev") || return 1
    tc_htb_header "$dump" "$kind" || return 1
    class_exists "$dev" 1
}

class_exists() {
    local line
    line=$(tc_class_line "$1" "$2") || return 2
    [ -n "$line" ]
}


# 运行记录与锁共目录。拒绝目录、符号链接和同名临时文件，防止
# Root 截断其他路径，也避免 mv 把记录移入目录后返回假成功。
tc_marker_temp() {
    [ ! -d "$1" ] && [ ! -L "$1" ] && (umask 077; mktemp "$1.tmp.XXXXXX")
}

tc_save_marker() {
    local path=$1 value=$2 tmp
    tmp=$(tc_marker_temp "$path") || return 1
    printf '%s\n' "$value" > "$tmp" && mv -f "$tmp" "$path" && return 0
    rm -f "$tmp" 2>/dev/null
    log_error "cannot update ownership marker: ${path##*/}"
    return 1
}

tc_register_dev() {
    local dev=$1 idx old run="$HNC_DIR/run"
    idx=$(tc_ifindex "$dev") || return 1
    tc_root_records_safe "$dev" || return 1
    old=$(tc_marker_value "$run/tc_ifindex_$dev")
    [ "$old" != "$idx" ] || return 0
    case "$old" in
        ''|0*|*[!0-9]*) ;;
        *) tc_forget_generation "$dev" "$old" || return 1 ;;
    esac
    rm -f "$run/tc_root_owned_$dev" "$run/tc_mq_child_$dev" || return 1
    tc_save_marker "$run/tc_ifindex_$dev" "$idx"
}

tc_forget_generation() {
    local dev=$1 idx=$2 run="$HNC_DIR/run" f
    tc_valid_iface "$dev" || return 1
    case "$idx" in ''|0*|*[!0-9]*) return 1 ;; esac
    if tc_qos_fallback_same "$run" "$dev" "$idx"; then
        rm -f "$run/tc_qos_fallback" || return 1
    fi
    if [ "$(tc_marker_value "$run/tc_ifindex_$dev")" = "$idx" ]; then
        rm -f "$run/tc_root_owned_$dev" "$run/tc_mq_child_$dev" "$run/tc_ifindex_$dev" || return 1
    fi
    for f in "$run/tc_shaper_active_$dev" "$run/tc_ifb_root_$dev" "$run/tc_ifb_owned_$dev" "$run/tc_ifb_up_$dev" "$run/tc_netem_$dev."*; do
        [ -f "$f" ] || continue
        if [ "$(awk 'NR==1 {print $1;exit}' "$f")" = "$idx" ]; then rm -f "$f" || return 1; fi
    done
    for f in "$run"/tc_delay_[0-9]*; do
        [ -f "$f" ] || continue
        [ ! -L "$f" ] || return 1
        if awk -v dev="$dev" -v idx="$idx" -v ifb="$IFB_IFACE" '
            NR==1 {
                if ($1==dev && $2==idx) stale=1
                if (dev==ifb && $6=="full" && ($7==ifb ":" idx ||
                    (NF==6 && ($3>=2 || $4>0 || $5>0)))) stale=1
            }
            END {exit !stale}' "$f"; then
            rm -f "$f" || return 1
        fi
    done
    rm -f "$run/tc_class_before_$dev.$idx" "$run/tc_class_owned_$dev.$idx."* \
        "$run/tc_ingress_$dev.$idx" "$run/tc_mirred_$dev.$idx" \
        "$run/tc_police_$dev.$idx."* "$run/tc_aq_new_$dev.$idx."* "$run/tc_ifb_user_$dev.$idx" "$run/tc_u32_$dev.$idx."*
}

tc_builtin_root() {
    # 只把内核默认的 0: 视为可接管。mq 有非默认子队列时必须整棵保留。
    printf '%s\n' "$1" | awk '
        $1=="qdisc" && $4=="root" {
            if($3!="0:" || $2!~/^(noqueue|pfifo|pfifo_fast|bfifo|fq_codel|fq|mq)$/) bad=1
        }
        $1=="qdisc" && $4=="parent" && $3!="0:" && $3!="ffff:" {bad=1}
        END{exit bad}'
}

# parent 1:1/默认类已存在时不修改原速率。复用外部 HTB 只允许加新类。
tc_base_class() {
    local dev=$1 parent=$2 cid=$3 line classes guaranteed=$DEFAULT_RATE
    local mode=${4:-} idx=${5:-}
    classes=$(tc_dump_dev class "$dev") || return 1
    line=$(tc_class_line_from_dump "$classes" "$cid") || return 1
    if [ "$mode" = shared ]; then
        # 上一次读取时该类不存在。若已有别人补建，不可接管或在回退时删除。
        [ "$cid" = 9999 ] && [ -z "$line" ] && tc_ifindex "$dev" "$idx" && tc_lock_verify || return 1
    fi
    if [ -z "$line" ]; then
        if [ "$mode" = shared ]; then
            guaranteed=512bit
        elif [ "$cid" = 9999 ]; then
            guaranteed=$(tc_child_rate "$dev" "$DEFAULT_RATE" "$classes") || return 1
        fi
        set -- class add dev "$dev" parent "$parent" classid "1:$cid" htb rate "$guaranteed" ceil "$DEFAULT_RATE"
        if [ "$guaranteed" = 512bit ]; then
            set -- "$@" burst 1600b cburst 200k quantum 60000 prio 3
        else
            set -- "$@" burst 200k cburst 200k
        fi
        tc "$@" 2>/dev/null || return 1
        [ "$mode" != shared ] || TC_BASE_CREATED=1
        tc_class_owner "$dev" "$cid" add "$idx" || return 1
        line=$(tc_class_line "$dev" "$cid") || return 1
        [ "$guaranteed" != 512bit ] || tc_rate_matches "$line" "$DEFAULT_RATE" "$guaranteed" 3 1600b 200k 60000 || return 1
    fi
    case "$cid:$line" in
        '1:class htb 1:1 root '*|'1:class htb 1:1 parent 1: '*|'9999:class htb 1:9999 parent 1:1 '*) return 0 ;;
    esac
    return 1
}

tc_root_ready() {
    local dev=$1 dump idx
    idx=$(tc_ifindex "$dev") || return 1
    dump=$(tc_dump_dev qdisc "$dev") || return 1
    tc_root_records_safe "$dev" && tc_htb_header "$dump" || return 1
    if ! tc_root_marker "$dev" >/dev/null; then tc_snapshot_shared_classes "$dev" || return 1; fi
    tc_base_class "$dev" 1: 1 && tc_base_class "$dev" 1:1 9999 || return 1
    if tc_root_marker "$dev" >/dev/null || [ "$(tc_marker_value "$HNC_DIR/run/tc_class_owned_$dev.$idx.9999")" = 9999 ]; then
        # 没有低时延 qdisc 的内核可保留内建 FIFO，HTB 本身仍有效。
        default_class_leaf_ensure "$dev" || log "no optional default AQM on $dev"
    fi
    [ "$idx" = "$(tc_ifindex "$dev")" ]
}

tc_add_root() {
    local dev=$1 idx=$2 dump=$3 action=add
    tc_builtin_root "$dump" || return 1
    if printf '%s\n' "$dump" | grep -Eq '^qdisc [^ ]+ 0: root( |$)'; then action=replace; fi
    [ "$idx" = "$(tc_ifindex "$dev")" ] || return 1
    tc qdisc "$action" dev "$dev" root handle 1: htb default 9999 2>/dev/null || return 1
    if [ "$dev" = "$IFB_IFACE" ]; then
        tc_save_marker "$HNC_DIR/run/tc_ifb_root_$dev" "$idx" || return 1
    else
        tc_save_marker "$HNC_DIR/run/tc_root_owned_$dev" "$dev" || return 1
        rm -f "$HNC_DIR/run/tc_mq_child_$dev"
        if printf '%s\n' "$dump" | grep -q '^qdisc mq 0: root'; then
            tc_save_marker "$QOS_FALLBACK_MARKER" "root_htb $dev $idx" || return 1
        fi
    fi
    [ "$idx" = "$(tc_ifindex "$dev")" ] || return 1
    dump=$(tc_dump_dev qdisc "$dev") || return 1
    printf '%s\n' "$dump" | grep -Eq '^qdisc htb 1: root( |$)'
}

tc_ensure_root() {
    local dev=$1 dump idx parent
    idx=$(tc_ifindex "$dev") || return 1
    dump=$(tc_dump_dev qdisc "$dev") || return 1
    if ! printf '%s\n' "$dump" | grep -Eq '^qdisc htb 1: (root|parent 0?:1)( |$)'; then
        tc_builtin_root "$dump" || { log_error "foreign root on $dev, skipped"; return 1; }
        if ! tc_add_root "$dev" "$idx" "$dump"; then
            # 某些 ROM 锁住 mq 根，只可在空的第一队列安装 HTB 子树。
            [ "$dev" != "$IFB_IFACE" ] || return 1
            dump=$(tc_dump_dev qdisc "$dev") || return 1
            printf '%s\n' "$dump" | grep -q '^qdisc mq 0: root' && tc_builtin_root "$dump" || return 1
            for parent in :1 0:1; do
                [ "$idx" = "$(tc_ifindex "$dev")" ] || return 1
                tc qdisc replace dev "$dev" parent "$parent" handle 1: htb default 9999 2>/dev/null || continue
                tc_save_marker "$HNC_DIR/run/tc_mq_child_$dev" "$dev parent=$parent" || return 1
                if tc_qos_fallback_same "$HNC_DIR/run" "$dev" "$idx"; then
                    rm -f "$QOS_FALLBACK_MARKER" || return 1
                fi
                rm -f "$HNC_DIR/run/tc_root_owned_$dev" || return 1
                break
            done
        fi
    fi
    tc_root_ready "$dev" && [ "$idx" = "$(tc_ifindex "$dev")" ]
}

# 按完整协议和优先级分类。返回 1 表示空，2 表示冲突或无法唯一识别。
# 兼容 iproute2 的分类器头行、u32 哈希表头和多行 action。
tc_read_mirred() {
    # 仅路径核验传入协议族，早于目标的异向转发会截流，但不改变清理时的归属。
    printf '%s\n' "$1" | awk -v pref="$2" -v ifb="$IFB_IFACE" -v family="${3:-}" '
        BEGIN {
            redirect="mirred[ (]+egress +redirect +(to +)?dev(ice)? +"
            target=redirect ifb "([[:space:])]|$)"
        }
        $1=="filter"{
            p="";pr="";k="";entry=0;chain=0
            for(i=2;i<=NF;i++){
                if($i=="pref"||$i=="prio") p=$(i+1)
                if($i=="protocol") pr=$(i+1)
                if($i=="matchall"||$i=="u32") k=$i
                if($i=="handle"||($i=="fh"&&$(i+1)~/::/))entry=1
                if($i=="chain")chain=$(i+1)
            }
            relevant=(chain==0 && (pr=="all" || pr==family || (family=="all" && (pr=="ip" || pr=="ipv6"))))
            prior=(family!="" && relevant && p~/^[0-9]+$/ && p+0<pref+0)
            selected=(p==pref && (family=="" || relevant))
            if(selected){
                if(chain!=0 || !k || (seen && (k!=kind || pr!=proto)))bad=1
                kind=k;proto=pr;seen=1;entries+=entry
                if(/(flowid|classid) [[:xdigit:]]*:/)bad=1
            }
        }
        prior && tolower($0) ~ redirect && tolower($0) !~ target {bad=1}
        selected{
            if(tolower($0) ~ target)hit++
            else if(/action order|police|mirred/)bad=1
            if($1=="match"){keys++;if($2!~/^0+\/0+$/ || ($3=="at" && $4!="0"))bad=1}
            if(/(^|[[:space:]])(mark|link|indev|skip_sw|gact|drop|goto|pipe|pass|shot|continue)([[:space:]]|$)/)bad=1
        }
        END {
            if(!seen)exit 1
            if(!bad && hit==1 && entries<=1 && (proto=="all" || proto=="ip" || proto=="ipv6") &&
               ((kind=="matchall" && keys==0) || (kind=="u32" && keys==1)))print proto,kind
            else exit 2
        }'
}

tc_own_filter() {
    local marker=$1 row=$2 old=""
    [ ! -L "$marker" ] || return 1
    if [ -f "$marker" ]; then
        grep -Fxq "$row" "$marker" && return 0
        old=$(cat "$marker") || return 1
    fi
    if [ -n "$old" ]; then row="$old
$row"; fi
    tc_save_marker "$marker" "$row"
}

tc_forget_filter() {
    local marker=$1 row=$2 updated
    [ ! -L "$marker" ] || return 1
    [ -f "$marker" ] || return 0
    updated=$(awk -v row="$row" '$0!=row' "$marker") || return 1
    if [ -z "$updated" ]; then rm -f "$marker"; else tc_save_marker "$marker" "$updated"; fi
}

tc_mirred_remove() {
    local iface=$1 idx=$2 row=$3 marker="$HNC_DIR/run/tc_mirred_$1.$2" dump pref proto kind actual rc=0
    [ "$idx" = "$(tc_ifindex "$iface")" ] || return 1
    grep -Fxq "$row" "$marker" 2>/dev/null || return 1
    read -r pref proto kind <<EOF
$row
EOF
    case "$row" in '1 all matchall'|'2 all matchall'|'2 ip u32'|'3 ipv6 u32') ;; *) return 1 ;; esac
    dump=$(tc_ingress_dump "$iface") || return 1
    actual=$(tc_read_mirred "$dump" "$pref") || rc=$?
    if [ "$rc" != 1 ]; then
        [ "$actual" = "$proto $kind" ] || return 1
        tc filter del dev "$iface" ingress pref "$pref" protocol "$proto" "$kind" 2>/dev/null ||
            tc filter del dev "$iface" parent ffff: pref "$pref" protocol "$proto" "$kind" 2>/dev/null || return 1
        dump=$(tc_ingress_dump "$iface") || return 1
        rc=0
        tc_read_mirred "$dump" "$pref" >/dev/null || rc=$?
        [ "$rc" = 1 ] || return 1
    fi
    tc_forget_filter "$marker" "$row"
}


ensure_ingress_qdisc() {
    local iface=$1 idx dump kind
    idx=$(tc_ifindex "$iface") || return 1
    dump=$(tc_dump_dev qdisc "$iface") || return 1
    printf '%s\n' "$dump" | grep -Eq '^qdisc (ingress|clsact) ffff:' && return 0
    if tc qdisc add dev "$iface" clsact 2>/dev/null; then
        kind=clsact
    elif tc qdisc add dev "$iface" handle ffff: ingress 2>/dev/null; then
        kind=ingress
    else
        # 部分 ROM 可能在两次探测间装入 clsact，允许复用但不标记归属。
        dump=$(tc_dump_dev qdisc "$iface") || return 1
        printf '%s\n' "$dump" | grep -Eq '^qdisc (ingress|clsact) ffff:'
        return $?
    fi
    tc_save_marker "$HNC_DIR/run/tc_ingress_$iface.$idx" "$kind" || return 1
    dump=$(tc_dump_dev qdisc "$iface") || return 1
    printf '%s\n' "$dump" | grep -q "^qdisc $kind ffff:"
}

tc_mirred_add() {
    local iface=$1 idx=$2 pref=$3 proto=$4 kind=$5 marker="$HNC_DIR/run/tc_mirred_$1.$2"
    local dump rc=0 target cli path
    [ "$idx" = "$(tc_ifindex "$iface")" ] && [ ! -f "$HNC_DIR/data/hnc.paused" ] || return 1
    dump=$(tc_ingress_dump "$iface") || return 1
    tc_read_mirred "$dump" "$pref" >/dev/null || rc=$?
    [ "$rc" = 1 ] || return 1
    cli="$HNC_DIR/bin/hnc_tc_ingress"
    for path in native ingress parent; do
        if [ "$path" = native ]; then
            [ "$kind" = matchall ] && [ -x "$cli" ] || continue
            "$cli" "$iface" "$IFB_IFACE" "$pref" >/dev/null 2>&1 || continue
        else
            if [ "$path" = ingress ]; then set -- ingress; else set -- parent ffff:; fi
            if [ "$kind" = matchall ]; then
                set -- "$@" prio "$pref" protocol "$proto" matchall
            else
                set -- "$@" protocol "$proto" prio "$pref" u32 match u32 0 0
            fi
            tc filter add dev "$iface" "$@" action mirred egress redirect dev "$IFB_IFACE" 2>/dev/null || continue
        fi
        tc_own_filter "$marker" "$pref $proto $kind" || return 1
        dump=$(tc_ingress_dump "$iface") || return 1
        target=$(tc_read_mirred "$dump" "$pref") || return 1
        [ "$target" = "$proto $kind" ] && [ "$idx" = "$(tc_ifindex "$iface")" ]
        return $?
    done
    return 1
}

install_ingress_mirred() {
    local iface=$1 idx marker dump current legacy rc=0 new4=0
    idx=$(tc_ifindex "$iface") || return 1
    marker="$HNC_DIR/run/tc_mirred_$iface.$idx"
    ensure_ingress_qdisc "$iface" || return 1
    dump=$(tc_ingress_dump "$iface") || return 1
    legacy=$(tc_read_mirred "$dump" 1) || legacy=""
    current=$(tc_read_mirred "$dump" 2) || rc=$?
    if [ "$rc" = 2 ]; then
        log_error "external or mixed ingress pref 2 on $iface"
        return 1
    fi
    if [ "$legacy" = 'all matchall' ]; then
        # 只迁移已登记的旧入口。pref=1 保留给 clsact，不能用它代替规范入口。
        grep -Fxq '1 all matchall' "$marker" 2>/dev/null || return 1
    fi
    if [ "$rc" = 1 ]; then
        if tc_mirred_add "$iface" "$idx" 2 all matchall; then
            current='all matchall'
        else
            # u32 需要两族都被规则覆盖，第二族失败应撤回本次新建的第一族。
            tc_mirred_add "$iface" "$idx" 2 ip u32 || return 1
            new4=1
            current='ip u32'
        fi
    fi
    if [ "${current%% *}" = ip ] && tc_needs_v6_redirect "$iface" && ! tc_has_ifb_redirect "$iface"; then
        if ! tc_mirred_add "$iface" "$idx" 3 ipv6 u32; then
            if [ "$new4" = 1 ]; then tc_mirred_remove "$iface" "$idx" '2 ip u32' || log_error "mirred rollback failed on $iface"; fi
            return 1
        fi
    fi
    if [ "$legacy" = 'all matchall' ]; then tc_mirred_remove "$iface" "$idx" '1 all matchall' || return 1; fi
    tc_has_ifb_redirect "$iface"
}

load_ifb() {
    local idx dump out
    uplink_supported_runtime || return 1
    if ! out=$(ip link show dev "$IFB_IFACE" 2>&1); then
        case "$out" in *'Permission denied'*|*'Operation not permitted'*) return 1 ;; esac
        modprobe ifb numifbs=2 2>/dev/null || insmod /system/lib/modules/ifb.ko numifbs=2 2>/dev/null || :
        if ! ip link show dev "$IFB_IFACE" >/dev/null 2>&1; then
            ip link add "$IFB_IFACE" type ifb 2>/dev/null || return 1
            idx=$(tc_ifindex "$IFB_IFACE") || return 1
            tc_save_marker "$HNC_DIR/run/tc_ifb_owned_$IFB_IFACE" "$idx" || return 1
        fi
    fi
    idx=$(tc_ifindex "$IFB_IFACE") || return 1
    dump=$(tc_dump_dev qdisc "$IFB_IFACE") || return 1
    printf '%s\n' "$dump" | grep -q '^qdisc htb 1: root' || tc_builtin_root "$dump" || return 1
    if ! tc_ifb_up; then
        ip link set dev "$IFB_IFACE" up 2>/dev/null || return 1
        tc_save_marker "$HNC_DIR/run/tc_ifb_up_$IFB_IFACE" "$idx" || return 1
        tc_ifb_up || return 1
    fi
    [ "$idx" = "$(tc_ifindex "$IFB_IFACE")" ]
}

ensure_ifb_root_v1() {
    load_ifb && tc_ensure_root "$IFB_IFACE"
}

ensure_ingress_mirred_v1() {
    local iface=$1 idx
    [ "${2:-}" = initialized ] || tc_adopt_legacy_mirred "$iface" || return 1
    tc_register_dev "$iface" || return 1
    idx=$(tc_ifindex "$iface") || return 1
    ensure_ifb_root_v1 || return 1
    install_ingress_mirred "$iface" || return 1
    tc_ifb_path_ready "$iface" && [ "$idx" = "$(tc_ifindex "$iface")" ] || return 1
    tc_save_marker "$HNC_DIR/run/tc_ifb_user_$iface.$idx" "$(tc_ifindex "$IFB_IFACE")" || return 1
    echo 'TC_IFB_PATH=verified'
}

# 兼容 Go 原生 HTB 分支：只有创建快照中不存在的类，且精确命中
# HNC 设备标记、掩码、优先级和目标类时，才可据此接管已有的子类。
tc_device_fw_signature() {
    local cid=$1 dump=$2 mid=$1
    [ "$mid" != 100 ] || mid=1
    printf '%s\n' "$dump" | awk -v cid="1:$cid" -v mid="$mid" '
        BEGIN{sig=sprintf("0x%x0000/0xff0000",128+mid)}
        $1=="filter" && / fw /{
            p="";h="";c="";proto=""
            for(i=2;i<NF;i++){
                if($i=="pref"||$i=="prio")p=$(i+1)
                if($i=="protocol")proto=$(i+1)
                if($i=="handle")h=tolower($(i+1))
                if($i=="classid"||$i=="flowid")c=$(i+1)
            }
            gsub(/0x0+/,"0x",h)
            if(c==cid && h==sig && ((p==1 || p==50) && proto~/^(all|ip|ipv6)$/ ||
                (p==3 || p==51) && proto=="ipv6"))found=1
        }
        END{exit !found}'
}

# class 归属不能证明同一 parent 上的任意 qdisc 也属于 HNC。
# 0: 是内核为 HTB 自动建立的直接叶子；显式 handle 需匹配方向和主备区间。
TC_LEAF_AWK='
function leaf_allowed(cid,kind,handle,up,   main){
    if (handle=="0:") return 1
    if (kind!~/^(netem|fq_codel|fq|sfq|cake|pfifo|pfifo_fast|bfifo)$/) return 0
    if (cid=="9999") return handle=="9999:" || handle=="7999:"
    if ((cid=="8010" || cid=="9990") && kind!~/^(fq_codel|fq|sfq|pfifo)$/) return 0
    if (cid=="8010") return handle==(up?"8110:":"8010:")
    if (cid=="9990") return handle==(up?"9991:":"9990:")
    if (cid=="fffe") return !up && kind=="fq_codel" && handle=="fffe:"
    if (cid!~/^([2-9]|[1-9][0-9]|100)$/) return 0
    main=cid+(up?2000:1000)
    return handle==main ":" || handle==(main+2000) ":"
}
'

tc_device_class_owned() {
    local dev=$1 cid=$2 idx classes leaves
    idx=$(tc_ifindex "$dev") || return 1
    classes=$(tc_dump_dev class "$dev") || return 1
    leaves=$(tc_dump_dev qdisc "$dev") || return 1
    tc_device_class_owned_from_dump "$dev" "$cid" "$idx" "$classes" "$leaves"
}

# 仅限持有同一把锁、同一 ifindex 且无中间写入的只读区间使用。
# 以参数传递当轮 dump，不把结果缓存给下一次增删、补偿或重试。
tc_device_class_owned_from_dump() {
    local dev=$1 cid=$2 idx=$3 classes=$4 leaves=$5 before dump
    case "$cid" in [2-9]|[1-9][0-9]|100) ;; *) return 1 ;; esac
    tc_ifindex "$dev" "$idx" || return 1
    printf '%s\n' "$classes" "$leaves" | awk -v c="$cid" -v iface="$dev" -v ifb="${IFB_IFACE:-ifb0}" "$TC_LEAF_AWK$TC_HTB_AWK"'
        $1=="class" && $3=="1:" c {
            if(++parents!=1 || $2!="htb" || $4!="parent" || $5!="1:1")bad=1
        }
        $1=="qdisc" && $2=="htb" && $3=="1:" {if(root || !htb_header(""))bad=1;root=1}
        $1=="qdisc" && $4=="parent" && $5=="1:" c {
            if (++n>1 || !leaf_allowed(c,$2,$3,iface==ifb))bad=1
        }
        END{exit (parents!=1||!root||bad)}' || return 1
    tc_regular_or_missing "$HNC_DIR/run/tc_class_owned_$dev.$idx.$cid" || return 1
    if [ -f "$HNC_DIR/run/tc_class_owned_$dev.$idx.$cid" ]; then
        before=$(tc_marker_value "$HNC_DIR/run/tc_class_owned_$dev.$idx.$cid") || return 1
        [ "$before" = "$cid" ] && tc_ifindex "$dev" "$idx"
        return $?
    fi
    before="$HNC_DIR/run/tc_class_before_$dev.$idx"
    tc_regular_or_missing "$before" || return 1
    if [ -f "$before" ]; then
        [ -r "$before" ] && ! grep -Fxq "1:$cid" "$before" || return 1
    else
        tc_root_marker "$dev" >/dev/null || return 1
    fi
    dump=$(tc filter show dev "$dev" parent 1: 2>/dev/null) || return 1
    tc_device_fw_signature "$cid" "$dump" && tc_ifindex "$dev" "$idx"
}

# u32 使用四个网络字节序 /32 关键字。压缩或大小写不同的同一地址必须
# 匹配同一条规则。空字段仅允许连续一处 "::"，混合 IPv4 地址交由上层处理。
TC_IPV6_AWK='
function v6hex(v) {return substr("0000",length(v)+1) v}
function v6key(s,   p,x,y,l,r,a,b,i,out){
    s=tolower(s)
    if(s!~/^[0-9a-f:]+$/ || length(s)>39 || index(s,":::"))return ""
    p=index(s,"::")
    if(!p){
        x=split(s,a,":"); y=0
        if(x!=8)return ""
    }else{
        l=substr(s,1,p-1);r=substr(s,p+2)
        x=(l==""?0:split(l,a,":"));y=(r==""?0:split(r,b,":"))
        if(x+y>=8)return ""
    }
    for(i=1;i<=x;i++){
        if(a[i]==""||length(a[i])>4)return ""
        out=out v6hex(a[i])
    }
    for(i=x+y;i<8;i++)out=out "0000"
    for(i=1;i<=y;i++){
        if(b[i]==""||length(b[i])>4)return ""
        out=out v6hex(b[i])
    }
    if(out~/^(fe[89ab]|ff|00000000000000000000ffff)/ || out~/^0+([01])$/)return ""
    return out
}
'

tc_ipv6_key() {
    case "$1" in ''|*[!a-fA-F0-9:]*) return 1 ;; esac
    awk -v s="$1" "$TC_IPV6_AWK"'BEGIN{k=v6key(s);if(k=="")exit 1;print k}'
}

# tc filter show 中 u32 表头、哈希桶、同优先级其他分类器都不能作为
# 此设备的生效依据。只接受四段完整 /32 和正确偏移，返回句柄与 /128。
tc_v6_rows() {
    local dev=$1 cid=$2 dump base=24
    [ "$dev" != "$IFB_IFACE" ] || base=8
    dump=$(tc filter show dev "$dev" parent 1: 2>/dev/null) || return 1
    printf '%s\n' "$dump" | awk -v base="$base" -v cid="$cid" '
        function finish(   key,i){
            if(!selected)return
            if(h!~/^[[:xdigit:]]+::[[:xdigit:]]+$/ || n!=4 || chain!=0)bad=1
            for(i=0;i<4;i++)key=key part[base+4*i]
            if(length(key)!=32)bad=1
            if(!bad)print h,key
        }
        BEGIN{want=200+(cid==100?1:cid)}
        $1=="filter" {
            finish()
            c="";p="";h="";pr="";u=0;n=0;chain=0
            for(i=0;i<4;i++)part[base+4*i]=""
            for(i=2;i<=NF;i++){
                if($i=="pref"||$i=="prio")p=$(i+1)
                if($i=="protocol")pr=$(i+1)
                if($i=="u32")u=1
                if($i=="fh")h=$(i+1)
                if($i=="flowid"||$i=="classid")c=$(i+1)
                if($i=="chain")chain=$(i+1)
            }
            selected=(p==want && pr=="ipv6" && u && c=="1:" cid)
        }
        selected && $1=="match" {
            n++;split(tolower($2),a,"/")
            if(length(a[1])!=8 || a[1]!~/^[0-9a-f]+$/ || a[2]!="ffffffff" || $3!="at")bad=1
            part[$4]=a[1]
        }
        selected && /police|mirred|action order/ {bad=1}
        END{finish();exit bad+0}'
}

# 导出设备实际 police 规则。表头和哈希桶不计作规则。任一优先级混入
# 未标记的普通 filter、不同协议、不同高位掩码或非源地址匹配即拒绝整组删除。
tc_police_rows() {
    local cid=$1 marker=$2 dump=$3 dir=${2%/*} source=/dev/null bytes
    case "$cid" in [2-9]|[1-9][0-9]|100) ;; *) return 1 ;; esac
    # 厂商 awk 可能拒绝 -v 参数中的换行。单独读凭据文件，不能把文件中的
    # 内容解析成内核输出。即使有 fw 陪伴，异常目录或不可信凭据也拒绝。
    [ -d "$dir" ] && [ ! -L "$dir" ] && [ -x "$dir" ] && tc_regular_or_missing "$marker" || return 1
    if [ -f "$marker" ]; then
        [ -r "$marker" ] && bytes=$(stat -c %s "$marker" 2>/dev/null) && [ "$bytes" -le 4096 ] || return 1
        # 部分 awk 读到 NUL 会截断余下内容，使损坏行伪装成有效凭据。
        if [ "$bytes" -gt 0 ]; then
            [ "$(LC_ALL=C tr -d '\000' < "$marker" | wc -c)" -eq "$bytes" ] || return 1
        fi
        source=$marker
    fi
    printf '%s\n' "$dump" | awk -v cid="$cid" '
        function slots(base) {
            group[base+cid]=base; group[base+5000+cid]=base
            group[base+6000+cid]=base; group[base+7000+cid]=base
            slot[base+cid]="ip u32"; slot[base+5000+cid]="ipv6 u32"
            slot[base+6000+cid]="ip fw"; slot[base+7000+cid]="ipv6 fw"
        }
        # tc 输出十六进制动作编号，旧 awk 不一定支持 strtonum。
        function police_id(v,  i,n){
            v=tolower(v)
            if(v~/^[1-9][0-9]*$/ && v+0<=4294967295)return v
            if(v!~/^0x[0-9a-f]+$/ || length(v)>10)return 0
            for(i=3;i<=length(v);i++)n=n*16+index("0123456789abcdef",substr(v,i,1))-1
            return sprintf("%.0f",n)
        }
        function finish(  key,row){
            if(!selected || !entry)return
            if(!rate || !drop || unexpected){bad=1;return}
            if(kind=="fw"){
                gsub(/0x0+/,"0x",handle)
                if(handle!=sig){bad=1;return}
                fw[group[p]]=1;key=handle
            } else if(proto=="ip" && n==1 && length(addr[12])==8)key=addr[12]
            else if(proto=="ipv6" && n==4 && length(addr[8] addr[12] addr[16] addr[20])==32)
                key=addr[8] addr[12] addr[16] addr[20]
            else {bad=1;return}
            row=p " " proto " " kind
            # 旧版没有 index 记录。新版整组删除前必须核对本次绑定的动作，
            # 否则会误删同一 pref 下后来加入的外部 police。
            if((bound && bound!=id) || (proto=="ip" && kind=="u32" && ipv4[p]++))bad=1
            rows[++count]=row " " key " " rate " " id
            if(kind=="u32" && !(row in known))require[group[p]]=1
        }
        BEGIN {
            slots(300);slots(20000)
            for(v in slot)allowed[v " " slot[v]]=1
            sig=sprintf("0x%x0000/0xff0000",128+(cid==100 ? 1 : cid))
        }
        FILENAME!="-"{
            if($0~/^index [1-9][0-9]*$/ && $2+0<=4294967295 && !bound)bound=$2
            else if(!($0 in allowed))bad=1
            else known[$0]=1
            next
        }
        $1=="filter" {
            finish()
            p="";proto="";kind="";handle="";rate="";id=0;entry=0;unexpected=0;drop=0;n=0
            addr[8]=addr[12]=addr[16]=addr[20]=""
            for(i=2;i<=NF;i++){
                if($i=="pref"||$i=="prio")p=$(i+1)
                if($i=="protocol")proto=$(i+1)
                if($i=="fw"||$i=="u32")kind=$i
                if($i=="handle"){handle=tolower($(i+1));entry=1}
                if($i=="fh" && $(i+1)~/::/)entry=1
                if(($i=="flowid"||$i=="classid")&&$(i+1)~/^[[:xdigit:]]+:/)unexpected=1
                if($i=="chain"&&$(i+1)!="0")unexpected=1
            }
            selected=(p in slot)
            if(selected && slot[p]!=proto " " kind)bad=1
        }
        selected && $1=="match" {
            split(tolower($2),parts,"/")
            if(parts[2]!="ffffffff" || parts[1]!~/^[0-9a-f]+$/ || length(parts[1])!=8 || $3!="at")unexpected=1
            addr[$4]=parts[1];n++
        }
        selected && /police/ {
            entry=1
            for(i=1;i<NF;i++){
                if($i=="police")id=police_id($(i+1))
                if($i=="rate")rate=$(i+1)
                if($i=="action" && ($(i+1)=="drop"||$(i+1)=="shot"))drop=1
            }
        }
        selected && /mirred/ {unexpected=1}
        END {
            finish()
            for(g in require)if(!fw[g])bad=1
            if(bad)exit 2
            for(i=1;i<=count;i++)print rows[i]
        }' "$source" -
}

# Android 16 系统 tc 不接受 qdisc show ... parent，部分 ROM 也不接受
# class show ... classid。完整读取后按字段精确匹配，避免把 1:50 认成 1:5。
# 读取失败必须和「命令成功但设备没有该队列」分开。
tc_ingress_dump() {
    local dev=$1 dump ok=0
    tc_valid_iface "$dev" || return 2
    if dump=$(tc filter show dev "$dev" ingress 2>&1); then
        [ -z "$dump" ] || { printf '%s\n' "$dump"; return 0; }
        ok=1
    else
        case "$dump" in *'Permission denied'*|*'Operation not permitted'*) return 2 ;; esac
    fi
    if dump=$(tc filter show dev "$dev" parent ffff: 2>&1); then
        printf '%s\n' "$dump"
    else
        case "$dump" in *'Permission denied'*|*'Operation not permitted'*) return 2 ;; esac
        [ "$ok" = 1 ] || return 2
    fi
}

tc_ingress_rules() {
    local dev=$1 dump
    dump=$(tc_dump_dev qdisc "$dev") || return 1
    printf '%s\n' "$dump" | grep -Eq '^qdisc (ingress|clsact) ffff:' || return 0
    tc_ingress_dump "$dev"
}

# 恢复或交互任务一旦持锁，撤销步骤和兼容语法重试都要沿用该持锁者和端口。
tc_delete_current() {
    [ -z "${_HNC_TC_OWNER:-}" ] || tc_lock_verify || return 1
    [ "${3:-}" != repair ] || tc_repair_guard || return 1
    tc_ifindex "$1" "$2"
}

clear_uplink_police() {
    local iface=$1 cid=$2 idx dump marker plan pref proto kind extra seen=""
    case "$cid" in [2-9]|[1-9][0-9]|100) ;; *) return 1 ;; esac
    idx=$(tc_ifindex "$iface") || idx=""
    [ -z "${4:-}" ] || [ "$idx" = "$4" ] || return 1
    dump=$(tc_ingress_rules "$iface") || return 1
    # 仅读取不到 ifindex 不能证明接口消失。确认消失时保留旧代凭据，不认领新代。
    if [ -z "$idx" ] || ! tc_ifindex "$iface" "$idx"; then
        [ -z "$dump" ] && tc_missing_dev "$iface" || return 1
        return 0
    fi
    marker="$HNC_DIR/run/tc_police_$iface.$idx.$cid"
    if [ -z "$dump" ]; then
        [ -d "$HNC_DIR/run" ] && [ ! -L "$HNC_DIR/run" ] && [ -x "$HNC_DIR/run" ] || return 1
        # 没有规则且没有凭据时无需启动解析器或调用 rm。
        [ -e "$marker" ] || [ -L "$marker" ] || return 0
    fi
    plan=$(tc_police_rows "$cid" "$marker" "$dump") || return 1
    while read -r pref proto kind extra; do
        [ -n "$kind" ] || continue
        case "$seen" in *" $pref "*) continue ;; esac
        seen="$seen $pref "
        tc_delete_current "$iface" "$idx" "${3:-}" || return 1
        if ! tc filter del dev "$iface" ingress protocol "$proto" prio "$pref" "$kind" 2>/dev/null; then
            tc_delete_current "$iface" "$idx" "${3:-}" || return 1
            tc filter del dev "$iface" parent ffff: protocol "$proto" prio "$pref" "$kind" 2>/dev/null || return 1
        fi
    done <<EOF
$plan
EOF
    if [ -n "$plan" ]; then
        dump=$(tc_ingress_rules "$iface") || return 1
        plan=$(tc_police_rows "$cid" "$marker" "$dump") || return 1
        [ -z "$plan" ] || return 1
    fi
    tc_delete_current "$iface" "$idx" "${3:-}" && [ ! -L "$HNC_DIR/run" ] && tc_regular_or_missing "$marker" || return 1
    rm -f "$marker"
}

tc_cleanup_ingress() {
    local dev=$1 idx=$2 run="$HNC_DIR/run" file row cids cid dump qkind f
    dump=$(tc_ingress_rules "$dev") || return 1
    # 无标记的历史版本只能靠精确 fw 签名找回，不枚举删除整个优先级段。
    cids=$(printf '%s\n' "$dump" | awk '
        $1=="filter" && / fw /{
            p="";h=""
            for(i=2;i<NF;i++){
                if($i=="pref"||$i=="prio")p=$(i+1)+0
                if($i=="handle")h=tolower($(i+1))
            }
            gsub(/0x0+/,"0x",h)
            for(i=1;i<100;i++){
                c=(i==1 ? 100 : i)
                if((p==6300+c || p==7300+c || p==26000+c || p==27000+c) &&
                    h==sprintf("0x%x0000/0xff0000",128+i))print c
            }
        }')
    for f in "$run/tc_police_$dev.$idx."*; do
        [ ! -f "$f" ] || cids="$cids ${f##*.}"
    done
    for cid in $(printf '%s\n' "$cids" | tr ' ' '\n' | sort -u); do
        case "$cid" in [2-9]|[1-9][0-9]|100) ;; *) return 1 ;; esac
        clear_uplink_police "$dev" "$cid" "" "$idx" || return 1
    done

    file="$run/tc_mirred_$dev.$idx"
    if [ -f "$file" ]; then
        while IFS= read -r row; do
            [ -z "$row" ] || tc_mirred_remove "$dev" "$idx" "$row" || return 1
        done < "$file"
    fi
    file="$run/tc_ingress_$dev.$idx"
    [ -f "$file" ] || return 0
    qkind=$(cat "$file") || return 1
    case "$qkind" in clsact|ingress) ;; *) return 1 ;; esac
    dump=$(tc_dump_dev qdisc "$dev") || return 1
    if printf '%s\n' "$dump" | grep -q "^qdisc $qkind ffff:"; then
        dump=$(tc_ingress_dump "$dev") || return 1
        if [ "$qkind" = clsact ] && [ -z "$dump" ]; then
            dump=$(tc filter show dev "$dev" egress 2>/dev/null) || return 1
        fi
        # 系统或其他模块后来也使用该挂点，保留挂点及其全部现存规则。
        if [ -z "$dump" ]; then
            [ "$idx" = "$(tc_ifindex "$dev")" ] || return 1
            tc qdisc del dev "$dev" "$qkind" 2>/dev/null || return 1
            dump=$(tc_dump_dev qdisc "$dev") || return 1
            if printf '%s\n' "$dump" | grep -q "^qdisc $qkind ffff:"; then return 1; fi
        fi
    fi
    rm -f "$file"
}

# 一次快照生成精确的删除清单。共享根仅处理有创建记录或快照后
# 可凭正交 fw 身份确认的设备类。HNC 根出现不认识的对象时不能整根删除。
tc_htb_cleanup_plan() {
    local dev=$1 idx=$2 scope=$3 want=$4 run="$HNC_DIR/run" f cid classes filters marker markers="" existing="" lan
    if [ "$#" = 5 ]; then
        # 同锁、同代，接收清理或总控刚刚读回的 class 表。
        tc_ifindex "$dev" "$idx" || return 1
        classes=$5
    else
        classes=$(tc_dump_dev class "$dev") || return 1
    fi
    filters=$(tc filter show dev "$dev" parent 1: 2>/dev/null) || return 1
    if [ "$want" = all ] && [ "$scope" != shared ]; then
        lan=$(printf '%s\n' "$classes" | awk '$1=="class" && $3=="1:fffe"') || return 1
        [ -z "$lan" ] || tc_rate_matches "$lan" 2500mbit || return 1
    fi
    for f in "$run/tc_class_owned_$dev.$idx."*; do
        tc_regular_or_missing "$f" || return 1
        [ -f "$f" ] || continue
        cid=${f##*.}
        [ "$f" = "$run/tc_class_owned_$dev.$idx.$cid" ] || continue
        case "$cid" in 1|[2-9]|[1-9][0-9]|100|8010|9990|9999)
            marker=$(tc_marker_value "$f") || return 1
            [ "$marker" = "$cid" ] || return 1
            markers="$markers 1:$cid " ;;
        esac
    done
    f="$run/tc_class_before_$dev.$idx"
    tc_regular_or_missing "$f" || return 1
    if [ -f "$f" ]; then existing=$(tr '\n' ' ' < "$f") || return 1
    elif [ "$scope" = shared ]; then existing=unknown; fi
    printf '%s\n%s\n' "$classes" "$filters" | awk -v m="$markers" -v old="$existing" -v scope="$scope" -v want="$want" -v up="$([ "$dev" = "$IFB_IFACE" ] && echo 1 || echo 0)" '
        function selected(c){return want=="all" || c=="1:" want}
        function end_u32(  i) {
            if(!checks)return
            if(found!=checks)bad[c]=1
            for(i=0;i<checks;i++)if(!parts[start+4*i])bad[c]=1
            checks=found=0
        }
        # 原生 LAN 只有下行可创建，必须同时有同代根、主类、fw 和可信的可选双键。
        # 不靠编号认领共享根的类，也不以现有网段替代创建时的网段。
        function hex32(s,    i,n){
            if(length(s)!=8 || s!~/^[0-9a-f]+$/)return -1
            for(i=1;i<=8;i++)n=n*16+index("0123456789abcdef",substr(s,i,1))-1
            return n
        }
        function private_network(ip,mask,   span,n){
            span=4294967296-mask
            if(ip<0 || span<4 || span>16777216 || ip%span)return 0
            for(n=span;n>1;n/=2)if(n%2)return 0
            # 10/8, 172.16/12, 192.168/16, 100.64/10 (CGNAT)，整个前缀都必须在私网。
            return (int(ip/16777216)==10 || (int(ip/1048576)==2753 && span<=1048576) ||
                    (int(ip/65536)==49320 && span<=65536) || (int(ip/4194304)==401 && span<=4194304))
        }
        function ours(c){
            if(c=="1:fffe")return full && !up && lan==1 && laneprio && parent[c]=="1:1" &&
                sig[c] && !index(" " old " "," " c " ")
            return index(m," " c " ") || (sig[c] && old!="unknown" && !index(" " old " "," " c " "))
        }
        function nested(c,p,  mid){
            if(!(p in id))return 0
            mid=id[p]
            # 单设备应用 QoS 的 3 档为 0xa000 + 4*mid + (1..3)。
            return (c~/^1:90[0-3][0-9a-f]$/ && c!="1:9000") ||
                c==sprintf("1:%x",40448+mid) ||
                c==sprintf("1:%x",40960+mid*4+1) || c==sprintf("1:%x",40960+mid*4+2) ||
                c==sprintf("1:%x",40960+mid*4+3)
        }
        BEGIN{
            full=(want=="all" && scope!="shared")
            budget=(scope=="budget")
            for(i=1;i<=99;i++){
                c="1:" (i==1 ? 100 : i)
                id[c]=i;expected[c]=sprintf("0x%x0000/0xff0000",128+i)
            }
            expected["1:fffe"]="0xfe0000/0xff0000"
            expected["1:8010"]="0x1000000/0x3000000"
            expected["1:9990"]="0x3000000/0x3000000"
            # 新 FW 签名还要求设备标志为 0。保留旧版本同一类的精确签名，支持升级后回收。
            special["1:8010"]="0x1000000/0x3800000"
            special["1:9990"]="0x3000000/0x3800000"
        }
        $1=="class" && $2=="htb" {
            c=$3
            for(i=4;i<NF;i++)if($i=="parent")parent[c]=$(i+1)
            if(c=="1:1"&&$4=="root")base=1
            if(c=="1:fffe"){
                lan++
                for(i=4;i<NF;i++)if($i=="prio" && $(i+1)=="0")laneprio=1
            }
            next
        }
        $1=="filter" {
            end_u32()
            p="";h="";k="";c="";pr="";chain=0
            for(i=2;i<=NF;i++){
                if($i=="pref"||$i=="prio")p=$(i+1)
                if($i=="handle"||$i=="fh")h=tolower($(i+1))
                if($i=="protocol")pr=$(i+1)
                if($i=="fw"||$i=="u32")k=$i
                if($i=="chain")chain=$(i+1)
                if($i=="flowid"||$i=="classid")c=$(i+1)
            }
            if(h=="" && c=="")next
            if(k=="u32" && / ht divisor /)next
            if(h=="" || c=="" || chain!=0 || pr!~/^(ip|ipv6|all)$/ || p!~/^[0-9]+$/){if(full || c!="")bad[c]=1;next}
            if(k=="fw"){
                key=h;gsub(/0x0+/,"0x",key)
                if(c=="1:fffe"){
                    if(expected[c]!=key || /police|mirred|action order|indev / ||
                        !((p==1 && (pr=="ip" || pr=="all")) || (p==3 && pr=="ipv6")) ||
                        lane_fw[p]++)bad[c]=1
                } else if(c in special){
                    low=(c=="1:8010"?4:6)
                    if(parent[c]!="1:1" || (key!=expected[c] && key!=special[c]) ||
                       !((p==low && (pr=="all" || pr=="ip")) || (p==low+1 && pr=="ipv6")) ||
                       special_seen[c,p]++ || /police|mirred|action |indev /){bad[c]=1;next}
                } else if(expected[c]!=key || !(c in id) ||
                    !(p==1 || p==50 || ((p==3 || p==51) && pr=="ipv6"))){bad[c]=1;next}
                sig[c]=1
                if(pr=="all" || pr=="ip")v4[c]=1
                if(pr=="all" || pr=="ipv6")v6[c]=1
            } else if(k=="u32"){
                if(h!~/^[[:xdigit:]]+::[[:xdigit:]]+$/ || !((c in id) && (p==100+id[c] || p==200+id[c]) ||
                    c=="1:fffe")){bad[c]=1;next}
                if(c=="1:fffe"){
                    if(pr!="ip" || p!=2 || /police|mirred|action order|indev /){bad[c]=1;next}
                    checks=2;start=12;parts[12]=parts[16]=0
                } else if(c in id){
                    if(pr=="ip" && p==100+id[c]){checks=1;start=(up?12:16)}
                    else if(pr=="ipv6" && p==200+id[c]){checks=4;start=(up?8:24)}
                    else {bad[c]=1;next}
                    for(i=0;i<checks;i++)parts[start+4*i]=0
                }
            } else {bad[c]=1;next}
            filter[++n]=p " " pr " " h " " k;target[n]=c
        }
        checks && $1=="match" {
            found++;split(tolower($2),a,"/")
            if(c=="1:fffe"){
                if(NF!=4 || $3!="at" || $4!=8+4*found || split(tolower($2),a,"/")!=2 ||
                    !private_network(hex32(a[1]),hex32(a[2])))bad[c]=1
            } else if(length(a[1])!=8 || a[1]!~/^[0-9a-f]+$/ || a[2]!="ffffffff" || $3!="at")bad[c]=1
            parts[$4]=1
        }
        (checks || (k=="fw" && h!="")) && /police|mirred|action order|indev / {bad[c]=1}
        END {
            end_u32()
            # 总控仅借用此处的签名校验，不执行清理。不能仅凭保留编号
            # 豁免 LAN，也不能仅凭遗留的 marker 改写两个专用类。
            if(budget){
                for(c in parent){
                    if(c!="1:fffe" && !(c in special))continue
                    if(parent[c]!="1:1" || bad[c] || !ours(c) || !sig[c] || index(" " old " "," " c " "))exit 2
                    if(!v4[c] || !v6[c])exit 2
                    print "class",c
                }
                for(c in parent)if(parent[c]=="1:fffe" || (parent[c] in special))exit 2
                exit
            }
            for(c in parent){
                if(parent[c]=="1:1" && (ours(c) || (full && c=="1:9999")))owned[c]=1
            }
            for(c in parent){
                p=parent[c]
                if(owned[p] && nested(c,p))child[c]=p
                else if(!owned[c] && (full || (owned[p]&&selected(p))))exit 2
            }
            for(c in bad)if(full || (selected(c)&&ours(c)))exit 2
            for(c in child)if(selected(child[c]))print "child",child[c],c
            for(i=1;i<=n;i++){
                c=target[i]
                if(full && !owned[c] && !ours(c))exit 2
                if(selected(c) && ours(c))print "filter",filter[i]
            }
            for(c in owned)if(owned[c] && selected(c))print "class",c
            if(want=="all" && base && index(m," 1:1 "))print "class","1:1"
        }'
}

# 整根删除同样要检查每个已识别应用子类的真实分类器，防止树上混入
# 其他模块对象后，按 class 号或同优先级把它一并移除。
tc_validate_cleanup_plan() {
    local dev=$1 plan=$2 dump=$3 scope=$4 want=$5 parents cid full=0
    if [ "$scope" != shared ] && [ "$scope" != budget ] && [ "$want" = all ]; then full=1; fi
    parents=$(printf '%s\n%s\n' "$plan" "$dump" | awk -v iface="$dev" -v full="$full" -v scope="$scope" \
        -v ifb="${IFB_IFACE:-ifb0}" "$TC_LEAF_AWK"'
        $1=="class"{own[$2]=1}
        $1=="child"{parents[$2]=1;children[$3]=1}
        $1=="qdisc" && $4=="parent" && $5~/^1:/ {
            if($5 in children)next
            if(!full && !($5 in own))next
            if(scope=="budget" && $3=="0:")bad=1
            if (++seen[$5]>1 || !leaf_allowed(substr($5,3),$2,$3,iface==ifb))bad=1
        }
        END{
            if(bad || (own["1:fffe"] && !seen["1:fffe"]))exit 1
            if(scope=="budget")for(c in own)if(own[c] && !seen[c])exit 1
            for(parent in parents)print substr(parent,3)
        }') || return 1
    [ -n "$parents" ] || return 0
    command -v tc_app_tree_owned >/dev/null 2>&1 || return 1
    while read -r cid; do
        tc_app_tree_owned "$dev" "$cid" || return 1
    done <<EOF
$parents
EOF
}

tc_cleanup_htb() {
    local dev=$1 idx=$2 want=${3:-all} dump scope plan op a b c d pending=""
    dump=$(tc_dump_dev qdisc "$dev") || return 1
    printf '%s\n' "$dump" | grep -Eq '^qdisc htb 1: (root|parent 0?:1)( |$)' || return 0
    scope=$(tc_root_marker "$dev") || scope=shared
    tc_htb_header "$dump" "$scope" || return 1
    plan=$(tc_htb_cleanup_plan "$dev" "$idx" "$scope" "$want") || return 1
    tc_validate_cleanup_plan "$dev" "$plan" "$dump" "$scope" "$want" || return 1
    tc_delete_current "$dev" "$idx" "${4:-}" || return 1
    if [ "$want" = all ] && [ "$scope" != shared ]; then
        if [ "$scope" = root ]; then
            tc qdisc del dev "$dev" root 2>/dev/null || return 1
        else
            tc qdisc del dev "$dev" parent :1 2>/dev/null ||
                { tc_delete_current "$dev" "$idx" && tc qdisc del dev "$dev" parent 0:1 2>/dev/null; } || return 1
        fi
        dump=$(tc_dump_dev qdisc "$dev") || return 1
        if printf '%s\n' "$dump" | grep -Eq '^qdisc htb 1: (root|parent 0?:1)( |$)'; then return 1; fi
        tc_delete_current "$dev" "$idx"
        return $?
    fi
    if [ "$want" != all ] && ! printf '%s\n' "$plan" | grep -Fxq "class 1:$want"; then
        if class_exists "$dev" "$want"; then return 1; else [ "$?" = 1 ] || return 1; fi
    fi
    [ -n "$plan" ] || return 0
    # 裸槽修复不获授权清除后到的应用子树，不能仅凭计划合法就执行。
    if [ "${4:-}" = repair ]; then
        tc_repair_guard || return 1
        while read -r op a b c d; do
            case "$op" in
                filter) ;;
                class) [ "$a" = "1:$want" ] || return 1 ;;
                *) return 1 ;;
            esac
        done <<EOF
$plan
EOF
    fi
    # 删除 filter 会抹掉旧版本唯一的 fw 证明。若随后删类失败，重试还需要
    # 能识别同代设备类，故先为已核验归属的原生类补齐创建记录。
    while read -r op a b c d; do
        [ "$op" = class ] || continue
        case "$a" in 1:[2-9]|1:[1-9][0-9]|1:100|1:8010|1:9990)
            tc_save_marker "$HNC_DIR/run/tc_class_owned_$dev.$idx.${a#1:}" "${a#1:}" || return 1 ;;
        esac
    done <<EOF
$plan
EOF
    while read -r op a b c d; do
        tc_delete_current "$dev" "$idx" "${4:-}" || return 1
        case "$op" in
            filter)
                tc filter del dev "$dev" parent 1: protocol "$b" pref "$a" handle "$c" "$d" 2>/dev/null || return 1 ;;
            child)
                tc_remove_inner_child "$dev" "${a#1:}" "${b#1:}" || return 1 ;;
            class)
                tc class del dev "$dev" classid "$a" 2>/dev/null || return 1
                pending="$pending $a " ;;
            *) return 1 ;;
        esac
    done <<EOF
$plan
EOF
    # 不只重算计划：即便删除了唯一的 fw 签名，也要确认类不是还在。
    dump=$(tc_dump_dev class "$dev") || return 1
    printf '%s\n' "$dump" | awk -v ids="$pending" '$1=="class" && index(ids," " $3 " "){exit 1}' || return 1
    plan=$(tc_htb_cleanup_plan "$dev" "$idx" "$scope" "$want" "$dump") || return 1
    [ -z "$plan" ] && tc_delete_current "$dev" "$idx" "${4:-}"
}

tc_missing_dev() {
    local out
    tc_valid_iface "$1" || return 1
    if out=$(ip link show dev "$1" 2>&1); then return 1; fi
    case "$out" in *'Cannot find device'*|*'No such device'*|*'does not exist'*) return 0 ;; esac
    return 1
}

tc_ifb_in_use() {
    local path iface idx current
    for path in "$HNC_DIR/run/tc_ifb_user_"*; do
        [ -f "$path" ] && [ "$(cat "$path" 2>/dev/null)" = "$1" ] || continue
        iface=${path##*/tc_ifb_user_}
        idx=${iface##*.}
        iface=${iface%.*}
        if current=$(tc_ifindex "$iface"); then
            [ "$current" != "$idx" ] || return 0
        else
            tc_missing_dev "$iface" || return 0
        fi
        rm -f "$path" 2>/dev/null || return 0
    done
    return 1
}

tc_cleanup_one() {
    local dev=$1 old idx run="$HNC_DIR/run" dump
    tc_valid_iface "$dev" || return 1
    tc_root_records_safe "$dev" || return 1
    old=$(tc_marker_value "$run/tc_ifindex_$dev")
    if [ "$dev" = "$IFB_IFACE" ]; then
        old=$(tc_marker_value "$run/tc_ifb_root_$dev" || tc_marker_value "$run/tc_ifb_owned_$dev")
    fi
    if ! idx=$(tc_ifindex "$dev"); then
        tc_missing_dev "$dev" || return 1
        [ -z "$old" ] || tc_forget_generation "$dev" "$old"
        return $?
    fi
    if [ -n "$old" ] && [ "$old" != "$idx" ]; then
        tc_forget_generation "$dev" "$old" || return 1
        return 0
    fi
    if [ "$dev" = "$IFB_IFACE" ]; then
        if tc_ifb_in_use "$idx"; then return 0; fi
    else
        tc_adopt_legacy_mirred "$dev" && tc_cleanup_ingress "$dev" "$idx" || return 1
    fi
    tc_cleanup_htb "$dev" "$idx" || return 1
    if [ "$dev" = "$IFB_IFACE" ] && [ "$idx" = "$(tc_ifindex "$dev")" ]; then
        if [ "$(tc_marker_value "$run/tc_ifb_owned_$dev")" = "$idx" ]; then
            dump=$(tc_dump_dev qdisc "$dev") || return 1
            tc_builtin_root "$dump" || return 1
            if printf '%s\n' "$dump" | grep -Eq '^qdisc (clsact|ingress) '; then return 1; fi
            ip link del dev "$dev" 2>/dev/null || return 1
            tc_missing_dev "$dev" || return 1
        elif [ "$(tc_marker_value "$run/tc_ifb_up_$dev")" = "$idx" ]; then
            ip link set dev "$dev" down 2>/dev/null || return 1
            dump=$(ip link show dev "$dev" 2>/dev/null) || return 1
            if printf '%s\n' "$dump" | grep -Eq '<([^>]*,)?UP(,|>)'; then return 1; fi
        fi
    fi
    tc_forget_generation "$dev" "$idx"
}

# 升级前没有单独记录 mirred。仅认领同代自建 AP 根 + 自建 IFB 根、
# 没有新格式使用记录且整组旧优先级签名唯一的路径。复用系统根时一律不推断。
tc_adopt_legacy_mirred() {
    local dev=$1 idx marker dump n row
    idx=$(tc_ifindex "$dev") || return 0
    marker="$HNC_DIR/run/tc_mirred_$dev.$idx"
    [ ! -e "$marker" ] && [ ! -e "$HNC_DIR/run/tc_ifb_user_$dev.$idx" ] || return 0
    tc_htb_owned "$dev" && tc_htb_owned "$IFB_IFACE" || return 0
    dump=$(tc_ingress_rules "$dev") || return 1
    n=$(printf '%s\n' "$dump" | awk 'tolower($0)~/mirred.*redirect/{n++}END{print n+0}')
    case "$n" in
        0) return 0 ;;
        1)
            if [ "$(tc_read_mirred "$dump" 2)" = "all matchall" ]; then row='2 all matchall'
            elif [ "$(tc_read_mirred "$dump" 1)" = "all matchall" ]; then row='1 all matchall'
            else return 1; fi ;;
        2)
            [ "$(tc_read_mirred "$dump" 2)" = "ip u32" ] &&
                [ "$(tc_read_mirred "$dump" 3)" = "ipv6 u32" ] || return 1
            row=$(printf '2 ip u32\n3 ipv6 u32') ;;
        *) return 1 ;;
    esac
    tc_save_marker "$marker" "$row"
}

# 与原生路径共享 run/tc_action.lock，owner 仍为 PID、动作名和 Unix 秒。
# 长恢复可超过 90 秒。进程尚存时不回收，不靠超时推断活进程已经退出。
tc_pid_live() {
    case "$1" in ''|0*|*[!0-9]*) return 1 ;; esac
    kill -0 "$1" 2>/dev/null || [ -d "/proc/$1" ]
}

# 同一协议既有 owner 也有 pid。即使 mkdir 返回后被挂起直至超出宽限，
# 也只允许排他登记，不能覆盖或在失败时删掉已经登记的其他进程。
tc_lock_publish() (
    local dir=$1 field=$2 value=$3 got
    case "$field" in owner|pid) ;; *) return 1 ;; esac
    case "$dir" in '') return 1 ;; /*) ;; *) dir="$PWD/$dir" ;; esac
    # 对 ./reclaim 直接从已固定的父目录进入，不经可能已换代的绝对路径。
    [ ! -L "$1" ] && CDPATH= cd -P "$1" 2>/dev/null || return 1
    [ . -ef "$dir" ] && [ ! -L "$dir" ] || return 1
    [ ! -e "./$field" ] && [ ! -L "./$field" ] || return 1
    umask 077
    set -C
    printf '%s\n' "$value" > "./$field" || return 1
    [ ! -L "./$field" ] && [ -f "./$field" ] && IFS= read -r got < "./$field" &&
        [ "$got" = "$value" ] && [ . -ef "$dir" ] && [ ! -L "$dir" ]
)

# 初读时没有登记文件，持有 reclaim 后必须与迟到的写者竞争排他创建。
# 用零字节文件封住最终核验至改名的窗口，若中断仍按原有写入宽限恢复。
tc_lock_seal() (
    [ ! -e "$1" ] && [ ! -L "$1" ] || return 1
    set -C
    : > "$1"
)

# 缺少文件是 mkdir 后进程中断的一种合法状态。其他读取失败、软链和特殊文件拒绝接管。
tc_lock_read_member() {
    [ ! -L "$1" ] || return 1
    [ -e "$1" ] || return 0
    [ -f "$1" ] && cat "$1" 2>/dev/null
}

# 同样钉住已中断的回收者。不能沿着一条换代后的路径删除新 reclaim 的 owner。
tc_reap_dead_claim() (
    local now=$1 stamp holder current missing=0
    [ ! -L ./reclaim ] && CDPATH= cd -P ./reclaim 2>/dev/null || return 1
    stamp=$(stat -c %Y . 2>/dev/null) || return 1
    case "$stamp" in ''|0*|*[!0-9]*) return 1 ;; esac
    [ $((now-stamp)) -ge 25 ] || return 1
    [ -e ./owner ] || missing=1
    holder=$(tc_lock_read_member ./owner) || return 1
    tc_pid_live "$holder" && return 1
    [ . -ef ../reclaim ] && [ ! -L ../reclaim ] &&
        [ "$stamp" = "$(stat -c %Y . 2>/dev/null)" ] &&
        { [ "$missing" = 0 ] || tc_lock_seal ./owner; } &&
        current=$(tc_lock_read_member ./owner) && [ "$holder" = "$current" ] || return 1
    rm -f ./owner && [ . -ef ../reclaim ] && rmdir ../reclaim 2>/dev/null
)

# 子 shell 的工作目录固定初次读取的那一代。旧目录改名后，迟到的 mkdir
# 只能落在旧目录里，不能卡住同路径新锁的 rmdir。调用者的工作目录不变。
tc_lock_reclaim() (
    local dir=$1 now=$2 current round owner pid op ts extra inode claim=./reclaim legacy=0 grave grace=25
    local field=owner missing=0
    # legacy 兼读早期 pid/ts，当前写 owner；pid 指仍写 pid 的 IPv6/应用限速。
    [ "${3:-}" != pid ] || field=pid
    case "$dir" in '') return 1 ;; /*) ;; *) dir="$PWD/$dir" ;; esac
    [ ! -L "$dir" ] && CDPATH= cd -P "$dir" 2>/dev/null || return 1
    [ . -ef "$dir" ] && [ ! -L "$dir" ] || return 1
    [ -e "./$field" ] || missing=1
    owner=$(tc_lock_read_member ./owner) || return 1
    read -r pid op ts extra <<EOF
$owner
EOF
    if { [ "${3:-}" = legacy ] || [ "$field" = pid ]; } && [ -z "$owner" ]; then
        [ ! -L ./pid ] || return 1
        if [ -e ./pid ]; then
            pid=$(tc_lock_read_member ./pid) || return 1
            ts=$(tc_lock_read_member ./ts) || return 1
            legacy=1
        fi
    fi
    tc_pid_live "$pid" && return 1
    case "$ts" in ''|0*|*[!0-9]*) ts=$(stat -c %Y . 2>/dev/null) || return 1 ;; esac
    case "$ts" in ''|0*|*[!0-9]*) return 1 ;; esac
    if [ "${4:-}" = v6 ]; then
        # 兼容原生 v6_sync.lock/pid，已死 PID 可立即回收；缺 PID
        # 保留五秒写入窗口。其他 tc 锁保持旧协议的 25 秒宽限。
        case "$pid" in ''|0*|*[!0-9]*) grace=5 ;; *) grace=0 ;; esac
    fi
    [ "${#ts}" -le 11 ] && [ $((now-ts)) -ge "$grace" ] || return 1

    inode=$(stat -c %i . 2>/dev/null) || return 1
    [ . -ef "$dir" ] && [ ! -L "$dir" ] || return 1
    if ! mkdir "$claim" 2>/dev/null; then
        [ . -ef "$dir" ] && tc_reap_dead_claim "$now" && mkdir "$claim" 2>/dev/null || return 1
    fi
    if [ ! . -ef "$dir" ] || [ -L "$dir" ] || [ -L "$claim" ] ||
        ! tc_lock_publish "$claim" owner "$$"; then
        rmdir "$claim" 2>/dev/null
        return 1
    fi
    # 先移走包含 reclaim 的旧目录，释放原名。后续文件操作全部相对于旧代。
    grave="$dir.stale.$$.$now.$inode"
    if { [ "$missing" = 0 ] || tc_lock_seal "./$field"; } && ! tc_pid_live "$pid" &&
        current=$(tc_lock_read_member ./owner) && [ "$owner" = "$current" ] &&
        { [ "$legacy" = 0 ] || { current=$(tc_lock_read_member ./pid) && [ "$pid" = "$current" ]; }; } &&
        [ "$$" = "$(cat "$claim/owner" 2>/dev/null)" ] && [ ! -e "$grave" ] && [ ! -L "$grave" ] &&
        [ . -ef "$dir" ] && [ ! -L "$dir" ] && mv "$dir" "$grave" 2>/dev/null; then
        [ . -ef "$grave" ] && [ ! -L "$grave" ] || return 1
        if [ "$legacy" = 1 ]; then rm -f ./pid ./ts || return 1; else rm -f ./owner || return 1; fi
        if [ "$missing" = 1 ]; then rm -f "./$field" || return 1; fi
        rm -f "$claim/owner" && rmdir "$claim" 2>/dev/null || return 1
        # 另一候选可能刚向已隔离的目录登记。只可清理空 claim，保留未知内容。
        for round in 1 2 3 4; do
            [ . -ef "$grave" ] || return 1
            rmdir "$grave" 2>/dev/null && return 0
            rmdir "$claim" 2>/dev/null || [ ! -e "$claim" ] || return 1
        done
        return 1
    fi
    if [ "$$" = "$(cat "$claim/owner" 2>/dev/null)" ]; then
        rm -f "$claim/owner" && rmdir "$claim" 2>/dev/null
    fi
    return 1
)

tc_lock_verify() {
    local dir="$HNC_DIR/run/tc_action.lock" owner
    [ -n "${_HNC_TC_OWNER:-}" ] || return 1
    owner=$(cat "$dir/owner" 2>/dev/null) || return 1
    [ "$owner" = "$_HNC_TC_OWNER" ] && tc_pid_live "${owner%% *}"
}

tc_lock_enter() {
    local op=$1 dir="$HNC_DIR/run/tc_action.lock" now owner
    case "$op" in ''|*[!a-zA-Z0-9_-]*) return 1 ;; esac
    if [ -n "${_HNC_TC_OWNER:-}" ]; then
        tc_lock_verify || return 1
        _HNC_TC_DEPTH=$((_HNC_TC_DEPTH+1))
        return 0
    fi
    if [ -n "${HNC_TC_LOCK_HELD:-}" ] && tc_pid_live "$HNC_TC_LOCK_HELD"; then
        owner=$(cat "$dir/owner" 2>/dev/null) || return 1
        [ "${owner%% *}" = "$HNC_TC_LOCK_HELD" ] || return 1
        _HNC_TC_OWNER=$owner
        _HNC_TC_DEPTH=1
        _HNC_TC_PARENT=1
        return 0
    fi
    now=$(date +%s 2>/dev/null) || return 1
    case "$now" in ''|0*|*[!0-9]*) return 1 ;; esac
    mkdir -p "$HNC_DIR/run" 2>/dev/null || return 1
    if ! mkdir "$dir" 2>/dev/null; then
        tc_lock_reclaim "$dir" "$now" && mkdir "$dir" 2>/dev/null || return 1
    fi
    owner="$$ $op $now"
    tc_lock_publish "$dir" owner "$owner" || return 1
    _HNC_TC_OWNER=$owner
    _HNC_TC_DEPTH=1
    _HNC_TC_PARENT=0
    export HNC_TC_LOCK_HELD=$$
    return 0
}

tc_lock_release() {
    local dir="$HNC_DIR/run/tc_action.lock" rc=0
    [ -n "${_HNC_TC_OWNER:-}" ] || return 0
    if [ "$_HNC_TC_DEPTH" -gt 1 ]; then
        _HNC_TC_DEPTH=$((_HNC_TC_DEPTH-1))
        return 0
    fi
    if [ "$_HNC_TC_PARENT" = 0 ]; then
        tc_lock_verify && [ "${_HNC_TC_OWNER%% *}" = "$$" ] &&
            rm -f "$dir/owner" && rmdir "$dir" 2>/dev/null || rc=1
        unset HNC_TC_LOCK_HELD
    fi
    unset _HNC_TC_OWNER _HNC_TC_PARENT _HNC_TC_DEPTH
    return "$rc"
}
