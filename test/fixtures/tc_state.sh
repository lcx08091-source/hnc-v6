# 由测试用 tc 替身加载。保存写入后的类与叶子，只在测试目录读写。
# 这里有意保留与产品不同的读取接口，覆盖 AOSP 不接受 parent、隐藏零延迟抖动的行为。
set -f
printf 'tc|%s\n' "$*" >> "$MOCK_LOG"
dev=$4
case "$dev" in ''|*[!A-Za-z0-9_-]*) exit 2 ;; esac
base=$HNC_DIR/tc-$dev
handle=1005
[ "$dev" != ifb0 ] || handle=2005
[ ! -s "$base.handle" ] || handle=$(cat "$base.handle")
[ ! -f "$base.absent" ] || { echo "Cannot find device \"$dev\"" >&2; exit 1; }
[ ! -f "$base.deny" ] || { echo "RTNETLINK answers: Operation not permitted" >&2; exit 2; }
if [ "$2" = show ]; then
    [ ! -f "$base.$1-unreadable" ] || { echo "Permission denied" >&2; exit 2; }
    case "$1" in
        class)
            [ "$5" != classid ] || { echo 'What is "classid"?' >&2; exit 255; }
            echo "class htb 1:1 root rate 1Gbit ceil 1Gbit"
            if [ -f "$base.rate" ]; then
                rate=$(cat "$base.rate")
                echo "class htb 1:5 parent 1:1 rate $rate ceil $rate"
            fi
            ;;
        qdisc)
            [ "$5" != parent ] || { echo 'What is "parent"?' >&2; exit 255; }
            if [ -f "$base.root" ]; then cat "$base.root"; else echo "qdisc htb 1: root refcnt 2 default 0x9999"; fi
            [ ! -f "$base.sibling" ] || echo 'qdisc netem 1050: parent 1:50 limit 100 delay 85ms'
            if [ -s "$base.leaf" ]; then
                leaf=$(cat "$base.leaf")
                if [ ! -f "$base.visible" ]; then
                    leaf=$(echo "$leaf" | sed -E 's/^netem delay 0ms ([0-9.]+ms 25% )?/netem /')
                fi
                echo "qdisc ${leaf%% *} $handle: parent 1:5 ${leaf#* }"
            fi
            ;;
        filter)
            case "$*" in
                *' ingress'|*' parent ffff:')
                    if [ -f "$base.ingress" ]; then cat "$base.ingress"; elif [ ! -f "$base.no-redirect" ]; then
                        echo 'filter parent ffff: protocol all pref 2 matchall'
                        echo '    action order 1: mirred (Egress Redirect to device ifb0) stolen'
                    fi ;;
                *) [ ! -f "$base.filters" ] || cat "$base.filters" ;;
            esac ;;
    esac
    exit 0
fi
[ ! -f "$base.$1-reject" ] || { echo "RTNETLINK answers: Operation not permitted" >&2; exit 2; }
[ ! -f "$base.$1-ignore" ] || exit 0
case "$1 $2" in
    'class add'|'class change')
        case "$*" in *'classid 1:5 '*)
            case "$*" in *'rate 1000mbit '*) [ ! -f "$base.reject-default" ] || exit 2 ;; esac
            args=$*
            args=${args#* rate }
            echo "${args%% *}" > "$base.rate"
        ;; esac ;;
    'class del')
        case "$*" in *'classid 1:5') rm -f "$base.rate" "$base.leaf" ;; esac ;;
    'qdisc add'|'qdisc replace'|'qdisc change')
        case "$*" in *'parent 1:5 '*) ;; *) exit 0 ;; esac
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
        case "$*" in *'parent 1:5'*) rm -f "$base.leaf" ;; esac ;;
esac
exit 0
