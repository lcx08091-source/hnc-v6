# 应用脚本的独立 iptables 替身。仅支持回归使用的 HNC 链操作，不访问宿主网络。
set -eu
cmd=${0##*/}
if [ "$cmd" = app_restore_mock ]; then
    cmd=$1; f=''
    while IFS= read -r row; do
        case "$row" in
            '*mangle'|'*filter') f="$HNC_DIR/app-xt.$cmd.${row#\*}"; touch "$f" ;;
            :*) c=${row#:}; c=${c%% *}
                awk -v c="$c" '$2!=c' "$f" > "$f.tmp"
                echo "-N $c" >> "$f.tmp"
                mv "$f.tmp" "$f" ;;
            '-A '*) echo "$row" >> "$f" ;;
        esac
    done
    exit 0
fi
echo "$cmd|$*" >> "$MOCK_LOG"
if [ "$cmd" = iptables ]; then rc=${MOCK_EXIT_iptables:-0}; else rc=${MOCK_EXIT_ip6tables:-0}; fi
[ "$rc" = 0 ] || exit "$rc"
if [ -s "$HNC_DIR/app-xt.noop" ] && echo "$*" | grep -Eq "$(cat "$HNC_DIR/app-xt.noop")"; then exit 0; fi
table=filter
while [ "$#" -gt 0 ]; do
    case "$1" in
        -w) shift; case "${1:-}" in [0-9]*) shift ;; esac ;;
        -t) table=$2; shift 2 ;;
        *) break ;;
    esac
done
case "$table" in mangle|filter|nat|raw) ;; *) exit 2;; esac
f="$HNC_DIR/app-xt.$cmd.$table"
[ -f "$f" ] || : > "$f"
op=$1; shift
c=${1:-}; if [ "$#" -gt 0 ]; then shift; fi
case "$op" in
    -L) exit 0 ;;
    -S)
        # 像实际 xtables 一样，即使用户链为空，完整列表仍包含内置策略。
        if [ -z "$c" ]; then
            case "$table" in mangle|filter)
                printf '%s\n' '-P INPUT ACCEPT' '-P FORWARD ACCEPT' '-P OUTPUT ACCEPT'
                if [ "$table" = mangle ]; then printf '%s\n' '-P PREROUTING ACCEPT' '-P POSTROUTING ACCEPT'; fi ;;
            esac
        fi
        awk -v c="$c" '!c||$2==c' "$f" ;;
    -C) grep -Fxq -e "-A $c $*" "$f" ;;
    -A) echo "-A $c $*" >> "$f" ;;
    -I)
        pos=1
        case "${1:-}" in [0-9]*) pos=$1; shift ;; esac
        awk -v row="-A $c $*" -v anchor="$c" -v pos="$pos" '
            $1=="-A" && $2==anchor && ++n==pos {print row; inserted=1}
            {print}
            END{if(!inserted){if(pos!=n+1)exit 1;print row}}' "$f" > "$f.tmp" && mv "$f.tmp" "$f" ;;
    -N) if grep -Fxq -e "-N $c" "$f"; then exit 1;fi;echo "-N $c" >> "$f" ;;
    -D) grep -Fxq -e "-A $c $*" "$f" || exit 1
        awk -v row="-A $c $*" '!drop && $0==row{drop=1;next}1' "$f" > "$f.tmp" && mv "$f.tmp" "$f" ;;
    -F|-X) awk -v c="$c" -v op="$op" '$2!=c || (op=="-F" && $1=="-N")' "$f" > "$f.tmp" && mv "$f.tmp" "$f" ;;
    *) exit 2 ;;
esac
