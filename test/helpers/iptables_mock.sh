#!/system/bin/sh
# 可读回的双栈 xtables 测试夹具。命令只操作临时目录中的文本表。
install_iptables_mock() {
    local name target
    for name in iptables ip6tables; do
        target="$1/$name"
        {
            printf '#!%s\n' "${HNC_TEST_SH:-/system/bin/sh}"
            cat <<'MOCK'
name=${0##*/}
[ -n "$HNC_DIR" ] && [ -d "$HNC_DIR/run" ] || exit 80
[ -z "$MOCK_LOG" ] || printf '%s|%s\n' "$name" "$*" >> "$MOCK_LOG"
case "$name" in
    iptables) echo "$*" >> "$HNC_DIR/ipt.log" ;;
    ip6tables) echo "$*" >> "$HNC_DIR/ip6t.log" ;;
    *) exit 81 ;;
esac
if [ "$1" = -w ]; then shift; [ "$1" != 2 ] || shift; fi
table=filter
if [ "$1" = -t ]; then table=$2; shift 2; fi
db="$HNC_DIR/run/$name.$table"
if [ ! -e "$db" ]; then
    { echo '-P INPUT ACCEPT'; echo '-P FORWARD ACCEPT'; echo '-P OUTPUT ACCEPT'
      if [ "$table" = mangle ]; then echo '-P PREROUTING ACCEPT'; echo '-P POSTROUTING ACCEPT'; fi
    } > "$db" || exit 3
fi
if [ -s "$HNC_DIR/ipt.fault" ]; then
    read -r effect part < "$HNC_DIR/ipt.fault"
    case "$name $table $*" in
        *"$part"*)
            case "$effect" in
                deny) echo "permission denied" >&2; exit 4 ;;
                absent) echo "Table does not exist" >&2; exit 3 ;;
                drop) exit 0 ;;
                drop_once) rm -f "$HNC_DIR/ipt.fault"; exit 0 ;;
                deny_once) rm -f "$HNC_DIR/ipt.fault"; exit 4 ;;
                gone) gone=1 ;;
                missing) echo "Couldn't load target" >&2; exit 2 ;;
                timeout) exit 124 ;;
            esac ;;
    esac
fi
act=$1; chain=$2
case "$act" in
    -S)
        if [ -z "$chain" ]; then cat "$db"
        else awk -v c="$chain" '$2==c {print;seen=1} END {exit !seen}' "$db"
        fi
        exit $? ;;
    -L) exit 0 ;;
    -C|-D|-F|-X|-N|-I|-A) ;;
    *) exit 2 ;;
esac
shift 2
pos=1
if [ "$act" = -I ]; then pos=$1; shift; fi
row="-A $chain $*"
if [ "$act" = -C ]; then grep -qxF -- "$row" "$db"; exit $?; fi
awk -v act="$act" -v c="$chain" -v pos="$pos" -v row="$row" '
    function rule(x) {gsub(/0x0+/,"0x",x); sub(/\/(32|128) /," ",x); return tolower(x)}
    ($1=="-N" || $1=="-P") && $2==c {
        exists=1
        if (act=="-X") next
    }
    $1=="-A" && $2==c {
        idx++
        if (act=="-F") next
        if (act=="-I" && idx==pos) {print row;inserted=1}
        if (act=="-D" && !removed && rule($0)==rule(row)) {removed=1;next}
    }
    {print}
    END {
        if (act=="-N") {
            if (exists) exit 1
            print "-N",c
        } else if (!exists) exit 1
        if (act=="-D" && !removed) exit 1
        if (act=="-A" || (act=="-I" && !inserted)) print row
    }
' "$db" > "$db.tmp" && mv "$db.tmp" "$db" || exit 1
[ "$gone" != 1 ]
MOCK
        } > "$target"
        chmod +x "$target"
    done
}
