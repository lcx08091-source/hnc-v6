# 由测试用 tc 替身加载。保存写入后的类与叶子，只在测试目录读写。
# 这里有意保留与产品不同的读取接口，覆盖 AOSP 不接受 parent、隐藏零延迟抖动的行为。
set -f
printf 'tc|%s\n' "$*" >> "$MOCK_LOG"
dev=$4
case "$dev" in ''|*[!A-Za-z0-9_-]*) exit 2 ;; esac
base=$HNC_DIR/tc-$dev
cid=5
[ ! -s "$HNC_DIR/tc-cid" ] || cid=$(cat "$HNC_DIR/tc-cid")
handle=$((1000+cid))
[ "$dev" != ifb0 ] || handle=$((2000+cid))
[ ! -s "$base.handle" ] || handle=$(cat "$base.handle")
[ ! -f "$base.absent" ] || { echo "Cannot find device \"$dev\"" >&2; exit 1; }
[ ! -f "$base.deny" ] || { echo "RTNETLINK answers: Operation not permitted" >&2; exit 2; }
if [ "$2" = show ]; then
    [ ! -f "$base.$1-unreadable" ] || { echo "Permission denied" >&2; exit 2; }
    case "$1" in
        class)
            [ "$5" != classid ] || { echo 'What is "classid"?' >&2; exit 255; }
            main=1Gbit
            [ ! -s "$base.main-rate" ] || main=$(cat "$base.main-rate")
            [ -f "$base.no-main" ] || echo "class htb 1:1 root rate $main ceil $main"
            [ ! -f "$base.default" ] || echo "class htb 1:9999 parent 1:1 rate 1Gbit ceil 1Gbit"
            [ ! -f "$base.classes" ] || cat "$base.classes"
            if [ -s "$base.rate100" ] && [ "$cid" != 100 ]; then
                echo "class htb 1:100 parent 1:1 rate $(cat "$base.rate100") ceil $(cat "$base.rate100")"
            fi
            if [ -f "$base.rate" ]; then
                rate=$(cat "$base.rate")
                echo "class htb 1:$cid parent 1:1 rate $rate ceil $rate"
            fi
            ;;
        qdisc)
            [ "$5" != parent ] || { echo 'What is "parent"?' >&2; exit 255; }
            if [ -f "$base.root" ]; then cat "$base.root"; else echo "qdisc htb 1: root refcnt 2 default 0x9999"; fi
            [ ! -f "$base.clsact" ] || echo 'qdisc clsact ffff: parent ffff:fff1'
            [ ! -f "$base.ingress-qdisc" ] || echo 'qdisc ingress ffff: parent ffff:fff1'
            [ ! -f "$base.default-leaf" ] || cat "$base.default-leaf"
            [ ! -f "$base.sibling" ] || echo 'qdisc netem 1050: parent 1:50 limit 100 delay 85ms'
            # 与 rate100 对应，设备标记 1 使用 1:100，不能覆盖同口 1:5 的队列。
            show_test_leaf() {
                [ -s "$1.leaf" ] || return 0
                leaf=$(cat "$1.leaf")
                if [ ! -f "$base.visible" ]; then
                    leaf=$(echo "$leaf" | sed -E 's/^netem delay 0ms ([0-9.]+ms 25% )?/netem /')
                fi
                echo "qdisc ${leaf%% *} $3: parent 1:$2 ${leaf#* }"
            }
            show_test_leaf "$base" "$cid" "$handle"
            if [ "$cid" != 100 ] && [ -s "$base.100.handle" ]; then
                show_test_leaf "$base.100" 100 "$(cat "$base.100.handle")"
            fi
            ;;
        filter)
            case "$*" in
                *' ingress'|*' parent ffff:')
                    if [ -f "$base.ingress" ]; then cat "$base.ingress"; elif [ ! -f "$base.no-redirect" ]; then
                        echo 'filter parent ffff: protocol all pref 2 matchall'
                        echo '    action order 1: mirred (Egress Redirect to device ifb0) stolen'
                    fi ;;
                *' egress') [ ! -f "$base.egress" ] || cat "$base.egress" ;;
                *' parent 1:'[[:xdigit:]]*) [ ! -f "$base.childfilters" ] || cat "$base.childfilters" ;;
                *) [ ! -f "$base.filters" ] || cat "$base.filters" ;;
            esac ;;
    esac
    exit 0
fi
[ ! -f "$base.$1-reject" ] || { echo "RTNETLINK answers: Operation not permitted" >&2; exit 2; }
[ ! -f "$base.$1-ignore" ] || exit 0
if [ "$1" = filter ]; then
    args=$*
    proto="" pref="" fh="" flow="" address="" action="" rate="" police_idx="" kind="" direction=""
    last=""
    for v in "$@"; do
        case "$last" in
            protocol) proto=$v ;;
            pref|prio) pref=$v ;;
            handle) fh=$v ;;
            flowid|classid) flow=$v ;;
            src|dst) address=${v%/*}; direction=$last ;;
            rate) rate=$v ;;
            index) police_idx=$v ;;
        esac
        case "$v" in u32|fw|matchall) kind=$v ;; police) action=police ;; esac
        last=$v
    done
    case "$args" in *' ingress '*|*' parent ffff: '*) path="$base.ingress" ;; *' parent 1:'[[:xdigit:]]*' '*) path="$base.childfilters" ;; *) path="$base.filters" ;; esac
    if [ "$2" = del ]; then
        [ -n "$pref" ] || exit 2
        [ -f "$path" ] || : > "$path"
        awk -v p="$pref" -v want="$fh" -v proto="$proto" '
            /^filter / {
                prio="";handle="";pr=""
                for(i=1;i<NF;i++){
                    if($i=="pref")prio=$(i+1)
                    if($i=="handle"||$i=="fh")handle=$(i+1)
                    if($i=="protocol")pr=$(i+1)
                }
                del=prio==p && (proto==""||proto==pr) && (want==""||want==handle)
            }
            !del' "$path" > "$base.tmp" && mv "$base.tmp" "$path"
        exit $?
    fi
    if [ "$2" = add ] && { [ "$kind" = u32 ] || [ "$kind" = fw ]; }; then
        case "$args" in *' mirred '*) ;; *)
            [ ! -f "$base.no-add-$kind" ] && [ ! -f "$base.no-add-$proto" ] || exit 2
            if [ "$kind" = fw ]; then
                row="filter protocol $proto pref $pref fw chain 0 handle $fh"
                if [ -n "$flow" ]; then row="$row classid $flow"; fi
                echo "$row" >> "$path"
            else
                seq=800
                if [ -f "$base.seq" ]; then seq=$(cat "$base.seq"); fi
                echo $((seq+1)) > "$base.seq"
                row="filter protocol $proto pref $pref u32 chain 0 fh 800::$seq order 2048"
                if [ -n "$flow" ]; then row="$row flowid $flow"; fi
                echo "$row" >> "$path"
                if [ "$proto" = ip ]; then
                    [ "$direction" = src ] && off=12 || off=16
                    [ ! -f "$base.wrong-offset" ] || off=24
                    key=$(echo "$address" | awk -F. '{printf "%02x%02x%02x%02x",$1,$2,$3,$4}')
                    echo "  match $key/ffffffff at $off" >> "$path"
                elif [ "$proto" = ipv6 ]; then
                    # 这里只编码测试已知前缀，保持与生产端 IPv6 解析互相独立。
                    case "$address" in
                        2408:8000::*) head=24088000 ;;
                        2408:1::*) head=24080001 ;;
                        fd00:1::*) head=fd000001 ;;
                        *) echo "unknown test address $address" >&2; exit 2 ;;
                    esac
                    [ "$direction" = src ] && off=8 || off=24
                    [ ! -f "$base.wrong-offset" ] || off=40
                    tail=$(printf '%08x' "0x${address##*:}")
                    [ ! -f "$base.wrong-ip" ] || tail=00000032
                    for part in "$head" 00000000 00000000 "$tail"; do
                        echo "  match $part/ffffffff at $off" >> "$path"
                        off=$((off+4))
                    done
                fi
            fi
            if [ "$action" = police ]; then
                # tc 未指定动作编号时创建独立令牌桶。引用已有编号时使用原速率。
                if [ -n "$police_idx" ]; then
                    id=$(printf "0x%x" "$police_idx")
                    rate=$(awk -v id="$id" '$1=="police" && $2==id{print $4;exit}' "$path")
                    [ -n "$rate" ] || exit 2
                fi
                if [ -z "$police_idx" ] || [ -f "$base.split-actions" ]; then
                    police_idx=10
                    if [ -f "$base.police-seq" ]; then police_idx=$(cat "$base.police-seq"); fi
                    echo $((police_idx+1)) > "$base.police-seq"
                fi
                [ ! -f "$base.wrong-rate" ] || rate=1000Kbit
                echo " police $(printf "0x%x" "$police_idx") rate $rate burst 64Kb mtu 64Kb action drop overhead 0b" >> "$path"
                if [ "$proto $kind" = "ip u32" ] && [ -f "$base.cut-first" ]; then
                    owner="$HNC_DIR/run/tc_police_$dev.$(cat "$HNC_SYS_NET/$dev/ifindex").$cid"
                    if [ -e "$owner" ]; then cp "$owner" "$base.cut-first.marker" || exit 2; fi
                    cp "$path" "$base.cut-first.ingress" || exit 2
                fi
                if [ "$proto $kind" = "ipv6 u32" ] && [ -f "$base.cut" ]; then
                    cp "$HNC_DIR/run/tc_police_$dev.$(cat "$HNC_SYS_NET/$dev/ifindex").$cid" "$base.cut.marker" || exit 2
                    cp "$path" "$base.cut.ingress" || exit 2
                fi
            fi
            exit 0 ;;
        esac
    fi
fi
case "$1 $2" in
    'class add'|'class change')
        case "$*" in
            *"classid 1:$cid "*' prio 3')
                if [ -f "$base.reject-prio" ]; then
                    case "$(cat "$base.reject-prio")" in
                        replaced) echo 15 > "$HNC_SYS_NET/$dev/ifindex" ;;
                        taken) echo 7Mbit > "$base.rate" ;;
                        foreign) echo 22 > "$HNC_DIR/run/tc_class_owned_$dev.5.$cid" ;;
                        ownerlost) rm -f "$HNC_DIR/run/tc_ifb_root_$dev" ;;
                        denied) echo 'RTNETLINK answers: Operation not permitted' >&2; exit 2 ;;
                        silent) exit 1 ;;
                        timeout) exit 124 ;;
                    esac
                    echo 'What is "prio"?' >&2
                    exit 2
                fi ;;
        esac
        case "$*" in
            *'quantum 60000'*) [ ! -f "$base.reject-quantum" ] || exit 2 ;;
        esac
        case "$*" in
            *'classid 1:1 '*) rm -f "$base.no-main" ;;
            *'classid 1:9999 '*) touch "$base.default" ;;
            *"classid 1:$cid "*)
            case "$*" in *'rate 1000mbit '*) [ ! -f "$base.reject-default" ] || exit 2 ;; esac
            args=$*
            args=${args#* rate }
            echo "${args%% *}" > "$base.rate" ;;
            *"classid 1:100 "*)
                args=$*; args=${args#* rate }
                echo "${args%% *}" > "$base.rate100" ;;
        esac ;;
    'class del')
        if [ -s "$base.classes" ]; then
            args=$*
            target=${args##* classid }
            awk -v c="$target" '$3!=c' "$base.classes" > "$base.tmp" && mv "$base.tmp" "$base.classes"
        fi
        case "$*" in
            *'classid 1:9999') rm -f "$base.default" "$base.default-leaf" ;;
            *'classid 1:1') touch "$base.no-main" ;;
            *"classid 1:$cid") rm -f "$base.rate" "$base.leaf" ;;
            *"classid 1:100") rm -f "$base.rate100" "$base.100.leaf" "$base.100.handle" ;; esac ;;
    'qdisc add'|'qdisc replace'|'qdisc change')
        case "$*" in
            *' root handle 1: htb '*) echo "qdisc htb 1: root refcnt 2 default 0x9999" > "$base.root"; exit 0 ;;
            *' clsact') touch "$base.clsact"; exit 0 ;;
            *' ingress') touch "$base.ingress-qdisc"; exit 0 ;;
            *'parent 1:9999 '*)
                args=$*
                args=${args#* handle }
                kind=${args#* }
                echo "qdisc ${kind%% *} ${args%% *} parent 1:9999" > "$base.default-leaf"
                exit 0 ;;
            *"parent 1:$cid "*) ;;
            *"parent 1:100 "*) [ -s "$base.rate100" ] || exit 2 ;;
            *) exit 0 ;;
        esac
        case "$*" in
            *' distribution normal'*) [ ! -f "$HNC_DIR/no_dist" ] || exit 2 ;;
        esac
        case "$*" in *' netem '*) [ ! -f "$HNC_DIR/fail_netem" ] || exit 2 ;; esac
        case "$*" in *' delay 101ms '*) [ ! -f "$base.reject-101" ] || exit 2 ;; esac
        case " $* " in *' cake '*) [ ! -f "$base.reject-cake" ] || exit 2 ;; esac
        args=$*
        args=${args#* handle }
        new_handle=${args%%:*}
        new_leaf=${args#* }
        if [ "$cid" != 100 ] && [ "$6" = 1:100 ]; then
            base=$base.100
            handle=$(cat "$base.handle" 2>/dev/null)
        fi
        if [ -s "$base.leaf" ] && [ "$handle" = "$new_handle" ]; then
            old_leaf=$(cat "$base.leaf")
            if [ "${old_leaf%% *}" != "${new_leaf%% *}" ]; then
                echo 'Error: Invalid qdisc name.' >&2
                exit 2
            fi
        fi
        echo "$new_handle" > "$base.handle"
        echo "$new_leaf" > "$base.leaf" ;;
    'qdisc del')
        case "$*" in
            *' root') echo "qdisc noqueue 0: root refcnt 2" > "$base.root"
                rm -f "$base.rate" "$base.leaf" "$base.default" "$base.default-leaf" "$base.filters"
                rm -f "$base.rate100" "$base.100.leaf" "$base.100.handle"
                touch "$base.no-main" ;;
            *' clsact') rm -f "$base.clsact" ;;
            *' ingress') rm -f "$base.ingress-qdisc" ;;
            *"parent 1:$cid") rm -f "$base.leaf" ;;
            *"parent 1:100") rm -f "$base.100.leaf" "$base.100.handle" ;;
        esac ;;
    'filter add'|'filter replace')
        case "$*" in *' mirred egress redirect dev ifb0'*)
            case "$*" in *' matchall '*) [ ! -f "$base.no-matchall" ] || exit 2; kind=matchall ;; *) kind=u32 ;; esac
            case "$*" in *' protocol ip '*) proto=ip; pref=2 ;; *' protocol ipv6 '*) proto=ipv6; pref=3; [ ! -f "$base.no-ipv6" ] || exit 2 ;; *) proto=all; pref=2 ;; esac
            echo "filter protocol $proto pref $pref $kind chain 0" >> "$base.ingress"
            [ "$kind" != u32 ] || echo "  match 00000000/00000000 at 0" >> "$base.ingress"
            echo '    action order 1: mirred (Egress Redirect to device ifb0) stolen' >> "$base.ingress"
        ;; esac ;;

esac
exit 0
