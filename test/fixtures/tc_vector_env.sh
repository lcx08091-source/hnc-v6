# 接续 tc_state_env 的临时目录。保留 Android 风格的整表读回及精确过滤器删除。
. "$HNC_REPO_ROOT/test/fixtures/tc_env.sh"
tc_vector_env() {
    tc_state_env
    # 单独模拟 ctl 核验，真实 clsact 的 BPF 与 map 由 guard 专项验收。
    cat > "$HNC_DIR/bin/hnc_offload_guard.sh" <<'VE_GUARD'
[ "$1" = clsact_verify ] && [ "$2" = wlan2 ] && [ ! -f "$HNC_DIR/clsact-failed" ]
VE_GUARD
    for nic in wlan2 ifb0; do
        echo 'class htb 1:9999 parent 1:1 prio 7 rate 1Gbit ceil 1Gbit' > "$HNC_DIR/tc-$nic.bg"
        echo 'qdisc fq_codel 9999: parent 1:9999' > "$HNC_DIR/tc-$nic.default-leaf"
    done
    mv "$MOCK_BIN_DIR/tc" "$MOCK_BIN_DIR/tc-base"
    { echo "#!$HNC_TEST_SH"; cat <<'TC'
base=$HNC_DIR/tc-$4
case "$4" in wlan2|ifb0) ;; *) exit 2 ;; esac
if [ "$2" = show ]; then
    "${0%/*}/tc-base" "$@" || exit $?
    case "$1" in
        class) for f in bg ve legacy; do [ ! -s "$base.$f" ] || cat "$base.$f"; done ;;
        qdisc) for f in ve-leaf legacy-leaf; do [ ! -s "$base.$f" ] || cat "$base.$f"; done ;;
    esac
    exit 0
fi
for action in reject noop; do
    if [ -f "$base.$action" ] && echo "$*" | grep -Eq -f "$base.$action"; then
        printf 'tc|%s\n' "$*" >> "$MOCK_LOG"
        [ "$action" = noop ] && exit 0
        exit 2
    fi
done
case "$*" in
    'class '*' parent 1:1 classid 1:8010'*) path="$base.ve" ;;
    'class '*' parent 1:1 classid 1:10 '*) path="$base.legacy" ;;
    'class '*' parent 1:1 classid 1:10') path="$base.legacy" ;;
    'class '*' parent 1:1 classid 1:9999'*) path="$base.bg" ;;
    'qdisc '*' parent 1:8010 '*) path="$base.ve-leaf" ;;
    'qdisc '*' parent 1:10 '*) path="$base.legacy-leaf" ;;
    *) exec "${0%/*}/tc-base" "$@" ;;
esac
printf 'tc|%s\n' "$*" >> "$MOCK_LOG"
case "$2" in
    del)
        [ -s "$path" ] || exit 2
        if [ "$1" = class ]; then
            ! grep -q "classid $8$" "$base.filters" 2>/dev/null || exit 2
            rm -f "$path-leaf"
        fi
        rm -f "$path"
        exit $? ;;
    change) [ -s "$path" ] || exit 2 ;;
    add) [ ! -s "$path" ] || exit 2 ;;
    replace) ;;
    *) exit 2 ;;
esac
if [ "$1" = qdisc ]; then
    parent=$6 handle=$8 kind=$9
    shift 9
    echo "qdisc $kind $handle parent $parent $*" > "$path"
else
    prio=0 prev=""
    for arg in "$@"; do
        case "$prev" in
            prio) prio=$arg ;;
            rate) rate=$arg ;;
            ceil) ceil=$arg ;;
        esac
        prev=$arg
    done
    [ -n "$rate" ] && [ -n "$ceil" ] || exit 2
    echo "class htb $8 parent $6 prio $prio rate $rate ceil $ceil" > "$path"
fi
TC
    } > "$MOCK_BIN_DIR/tc"
    chmod +x "$MOCK_BIN_DIR/tc"
}
