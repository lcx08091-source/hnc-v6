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
            [ -f "$base.no-main" ] || echo "class htb 1:1 root rate 1Gbit ceil 1Gbit"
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
            if [ -s "$base.leaf" ]; then
                leaf=$(cat "$base.leaf")
                if [ ! -f "$base.visible" ]; then
                    leaf=$(echo "$leaf" | sed -E 's/^netem delay 0ms ([0-9.]+ms 25% )?/netem /')
                fi
                echo "qdisc ${leaf%% *} $handle: parent 1:$cid ${leaf#* }"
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
                *) [ ! -f "$base.filters" ] || cat "$base.filters" ;;
            esac ;;
    esac
    exit 0
fi
[ ! -f "$base.$1-reject" ] || { echo "RTNETLINK answers: Operation not permitted" >&2; exit 2; }
[ ! -f "$base.$1-ignore" ] || exit 0
case "$1 $2" in
    'class add'|'class change')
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
        case "$*" in
            *'classid 1:9999') rm -f "$base.default" "$base.default-leaf" ;;
            *'classid 1:1') touch "$base.no-main" ;;
            *"classid 1:$cid") rm -f "$base.rate" "$base.leaf" ;; esac ;;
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
            *) exit 0 ;;
        esac
        case "$*" in
            *' distribution normal'*) [ ! -f "$HNC_DIR/no_dist" ] || exit 2 ;;
        esac
        case "$*" in *' netem '*) [ ! -f "$HNC_DIR/fail_netem" ] || exit 2 ;; esac
        case "$*" in *' delay 101ms '*) [ ! -f "$base.reject-101" ] || exit 2 ;; esac
        args=$*
        args=${args#* handle }
        new_handle=${args%%:*}
        new_leaf=${args#* }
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
                touch "$base.no-main" ;;
            *' clsact') rm -f "$base.clsact" ;;
            *' ingress') rm -f "$base.ingress-qdisc" ;;
            *"parent 1:$cid") rm -f "$base.leaf" ;;
        esac ;;
    'filter add'|'filter replace')
        case "$*" in *' mirred egress redirect dev ifb0'*)
            case "$*" in *' matchall '*) [ ! -f "$base.no-matchall" ] || exit 2; kind=matchall ;; *) kind=u32 ;; esac
            case "$*" in *' protocol ip '*) proto=ip; pref=2 ;; *' protocol ipv6 '*) proto=ipv6; pref=3; [ ! -f "$base.no-ipv6" ] || exit 2 ;; *) proto=all; pref=2 ;; esac
            echo "filter protocol $proto pref $pref $kind chain 0" >> "$base.ingress"
            echo '    action order 1: mirred (Egress Redirect to device ifb0) stolen' >> "$base.ingress"
        ;; esac ;;
    'filter del')
        case "$*" in *' ingress '*|*' parent ffff: '*)
            pref=$(echo "$*" | awk '{for(i=1;i<=NF;i++) if($i=="pref"||$i=="prio")print $(i+1)}')
            [ -n "$pref" ] || exit 2
            [ -f "$base.ingress" ] || : > "$base.ingress"
            awk -v p="$pref" '/^filter / {del=0; for(i=1;i<NF;i++) if($i=="pref"&&$(i+1)==p)del=1} !del' "$base.ingress" > "$base.tmp" && mv "$base.tmp" "$base.ingress"
        ;; esac ;;
esac
exit 0
