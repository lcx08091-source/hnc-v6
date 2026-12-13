#!/system/bin/sh
# 仅由 cleanup_stale_rules.sh 加载。依赖 hnc_clock.sh。
# 看门狗首次接管的时间、规则自己的时间、最近一次在线观测取最大值。
# 设备表持久化按小时节流，清理再保护一小时。这个上界不用于页面展示。
# 表头与逐行格式、容量和时间范围与 src/dpid/ruleseen 对齐。
hnc_rule_seen() {
    [ "$#" = 3 ] && _hnc_clock_wall "$3" && _hnc_clock_wall "$2" && [ "$3" -le "$2" ] || return 1
    _hnc_rule_seen_read "$1" "$2" "$3" one
}

# 整表仅用于排除尚未到期者。真正撤销前必须再次核实该设备及文件代次。
hnc_rule_seen_table() {
    [ "$#" = 1 ] && _hnc_clock_wall "$1" || return 1
    _hnc_rule_seen_read "-" "$1" 0 all
}

_hnc_rule_seen_read() {
    local file="$HNC_DIR/data/rule_seen.v1" pending="$HNC_DIR/run/rule_seen.pending"
    local id size stamp
    _hnc_clock_dir_ok "$HNC_DIR/data" && _hnc_clock_dir_ok "$HNC_DIR/run" || return 1
    [ ! -e "$pending" ] && [ ! -L "$pending" ] && _hnc_clock_regular "$file" || return 1
    if [ ! -e "$file" ]; then
        # 老版管理脚本可直接调用，守护首次启用前尚无记录。
        if [ "$4" = all ]; then echo "- 0"; else printf '%s\n' "$3"; fi
        return
    fi
    id=$(stat -c '%h:%d:%i:%Y:%s' "$file") || return 1
    case "$id" in 1:*) ;; *) return 1 ;; esac
    size=${id##*:}
    case "$size" in ''|0|*[!0-9]*|???????*) return 1 ;; esac
    [ "$size" -le 524288 ] || return 1
    stamp=$(LC_ALL=C awk -F '\t' -v target="$1" -v now="$2" -v config="$3" -v bytes="$size" -v mode="$4" '
        function valid(v) {return length(v)==10 && v~/^[0-9]+$/ && v+0>=1735689600 && v+0<=now+0}
        function fail() {bad=1; exit 1}
        {total+=length($0)+1}
        NR==1 {
            if(NF!=4 || $1!="v1" || !valid($2) || !valid($3) || $2+0>$3+0 ||
               $4!~/^(0|[1-9][0-9]*)$/ || length($4)>5 || $4+0>16384) fail()
            floorTS=$2+0; written=$3+0; rows=$4+0
            last=config+0
            if(floorTS>last) last=floorTS
            if(mode=="all") printf "- %.0f\n", floorTS
            next
        }
        {
            if(NF!=2 || length($1)!=17 || $1!~/^[0-9a-f][0-9a-f](:[0-9a-f][0-9a-f])+$/ ||
               used[$1]++ || !valid($2) || $2+0>written) fail()
            if(mode=="all") printf "%s %.0f\n",$1,($2+3600>now+0 ? now+0 : $2+3600)
            if($1==tolower(target) && $2+3600>last) last=$2+3600
        }
        END {
            if(bad || total!=bytes || NR!=rows+1) exit 1
            if(mode=="one") printf "%.0f\n", (last>now+0 ? now+0 : last)
        }
    ' "$file") || return 1
    [ "$id" = "$(stat -c '%h:%d:%i:%Y:%s' "$file")" ] && [ ! -L "$file" ] &&
        [ ! -e "$pending" ] && [ ! -L "$pending" ] || return 1
    if [ "$4" = one ]; then
        _hnc_clock_wall "$stamp" && printf '%s\n' "$stamp"
    else
        # mksh 可能调用外部 printf。整表接近 512 KiB，超过单个 argv
        # 的长度限制，校验成功后经标准输入输出，保留写入失败状态。
        cat <<HNC_SEEN_TABLE
$stamp
HNC_SEEN_TABLE
    fi
}
