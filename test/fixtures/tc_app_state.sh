# 只读写调用者提供的临时目录，不执行 ip/tc。模拟本测试需要的 HTB、叶子及分类器。
set -eu
echo "tc|$*" >> "$MOCK_LOG"
base="$HNC_DIR/app-tc"
case " $* " in *" dev wlan3 "*) base="$base.wlan3";; esac
if [ -f "$base.reject" ] && printf '%s\n' "$*" | grep -Eq "$(cat "$base.reject")"; then exit 2; fi
if [ -f "$base.noop" ] && printf '%s\n' "$*" | grep -Eq "$(cat "$base.noop")"; then exit 0; fi
while [ "${1#-}" != "$1" ];do shift;done
obj=$1 act=$2; shift 2
key='' cid='' parent='' flow='' rate='' ceil='' burst='' cburst='' dev='' kind='' proto='' pref='' handle='' ip='' direction=''
for word in "$@";do
    case "$key" in
        dev) dev=$word;;
        parent) parent=$word;;
        classid) cid=$word;;
        flowid) flow=$word;;
        handle) handle=$word;;
        protocol) proto=$word;;
        pref|prio) pref=$word;;
        rate) rate=$word;;
        ceil) ceil=$word;;
        burst) burst=$word;;
        cburst) cburst=$word;;
        src|dst) direction=$key;ip=${word%/*};;
    esac
    case "$word" in fw|u32|matchall|fq_codel|pfifo|sfq|netem|cake|fq) kind=$word;; esac
    key=$word
done
case "$dev" in
    wlan2|'') ;;
    wlan3) [ -f "$base.classes" ] || { echo 'Cannot find device' >&2; exit 1; } ;;
    *) echo 'Cannot find device' >&2;exit 1;;
esac
case "$parent" in *[!0-9a-f:]*) exit 2;;esac
f="$base.filters.$parent"
if [ "$act" = show ] || [ "$act" = list ]; then
    case "$obj" in
        class) awk -v c="$cid" -v p="$parent" '(!c||$3==c)&&(!p||$5==p)' "$base.classes";;
        filter) [ ! -f "$f" ] || cat "$f";;
        qdisc) cat "$base.leaves";;
        *) exit 2;;
    esac
    exit 0
fi

case "$obj" in
class)
    exists=0
    awk -v c="$cid" '$3==c{n++} END{exit !n}' "$base.classes" && exists=1
    case "$act:$exists" in add:1|change:0|del:0) exit 2;;esac
    awk -v c="$cid" '$3!=c' "$base.classes" > "$base.tmp" && mv "$base.tmp" "$base.classes"
    if [ "$act" = del ];then
        awk -v c="$cid" '$5!=c' "$base.leaves" > "$base.tmp" && mv "$base.tmp" "$base.leaves"
        rm -f "$base.filters.$cid"
    else
        echo "class htb $cid parent $parent prio ${pref:-0} rate $rate ceil ${ceil:-$rate}${burst:+ burst $burst}${cburst:+ cburst $cburst}" >> "$base.classes"
    fi;;
qdisc)
    if [ "$act" != del ] && awk -v h="$handle" -v p="$parent" -v k="$kind" '$3==h && ($5!=p||$2!=k){bad=1} END{exit !bad}' "$base.leaves"; then exit 2;fi
    awk -v p="$parent" '$5!=p' "$base.leaves" > "$base.tmp" && mv "$base.tmp" "$base.leaves"
    [ "$act" = del ] || echo "qdisc $kind $handle parent $parent" >> "$base.leaves";;
filter)
    [ -e "$f" ] || : > "$f"
    if [ "$act" = del ] || [ "$act" = replace ];then
        awk -v p="$pref" -v h="$handle" -v proto="$proto" '
            $1=="filter" {drop=(!p||$5==p)&&(!proto||$3==proto)&&(!h||index($0," "h" "))}
            !drop {print}
        ' "$f" > "$base.tmp" && mv "$base.tmp" "$f"
        [ "$act" != del ] || exit 0
    fi
    case "$kind" in
        fw) echo "filter protocol $proto pref $pref fw chain 0 handle $handle classid $flow" >> "$f";;
        u32)
            n=$(awk '$1=="filter"{n++}END{print n+800}' "$f")
            echo "filter protocol $proto pref $pref u32 chain 0 fh 800::$n order 2048 key ht 800 bkt 0 flowid $flow not_in_hw" >> "$f"
            if [ -n "$ip" ];then
                at=16;[ "$direction" != src ] || at=12
                awk -v ip="$ip" -v off="$at" 'BEGIN{split(ip,a,".");printf "  match %02x%02x%02x%02x/ffffffff at %d\n",a[1],a[2],a[3],a[4],off}' >> "$f"
            else echo '  match 00000000/00000000 at 0' >> "$f";fi;;
        matchall) echo "filter protocol $proto pref $pref matchall chain 0 handle 0x1 flowid $flow" >> "$f";;
        *) exit 2;;
    esac;;
*) exit 2;;
esac
