#!/bin/sh
# 仅限合成测试，所有状态隔离到测试目录，不访问内核或真实防火墙。
[ -n "$STUB_DIR" ] && [ -n "$IPT_LOG" ] && [ -d "$STUB_DIR" ] || exit 2
case "$FAM" in 4|6) ;; *) exit 2 ;; esac
echo "$FAM $*" >> "$IPT_LOG"
for mode in fail noop; do
    [ -f "$STUB_DIR/$mode.$FAM" ] || continue
    while read -r pat; do
        [ -n "$pat" ] || continue
        case " $* " in *"$pat"*) [ "$mode" = fail ] && exit 1; exit 0 ;; esac
    done < "$STUB_DIR/$mode.$FAM"
done
[ "$1" = "-t" ] || exit 2
tbl=$2; shift 2
rules="$STUB_DIR/rules.$FAM.$tbl"
case "$1" in
    -S)
        case "$tbl" in filter) echo "-P INPUT ACCEPT";; *) echo "-P PREROUTING ACCEPT";; esac
        [ ! -f "$STUB_DIR/save.$FAM.$tbl" ] || cat "$STUB_DIR/save.$FAM.$tbl"
        [ ! -f "$rules" ] || cat "$rules"
        ;;
    -N|-A) echo "$*" >> "$rules" ;;
    -I) chain=$2; shift 3; echo "-A $chain $*" >> "$rules" ;;
    -D)
        shift; [ -f "$rules" ] && grep -F -x -q -- "-A $*" "$rules" || exit 1
        awk -v row="-A $*" '$0 == row && !removed++ {next} {print}' "$rules" > "$rules.new" && mv "$rules.new" "$rules"
        ;;
    -F|-X)
        [ -f "$rules" ] || exit 1
        awk -v ch="$2" -v op="$1" '($1=="-A" || op=="-X" && $1=="-N") && $2==ch {next} {print}' "$rules" > "$rules.new" && mv "$rules.new" "$rules"
        ;;
    -nvxL)
        if [ -f "$STUB_DIR/list.$FAM" ]; then cat "$STUB_DIR/list.$FAM"; else
            echo "Chain HNC_DNSTK (1 references)"
            echo "  0 0 DNAT udp"
            echo "  0 0 DNAT tcp"
        fi ;;
    -nL) [ -f "$rules" ] && grep -F -x -q -- "-N HNC_DNSTK" "$rules" || exit 1 ;;
esac
exit 0
