# 仅在 ./test/run_all.sh 的临时目录内执行，使用 tc 替身模拟双栈过滤器回读。
. "$HNC_REPO_ROOT/test/fixtures/tc_env.sh"
v6_state_bind() {
    tc_state_bind "$HNC_TEST_DIR" keep_helpers
    mkdir -p "$HNC_DIR/run/v6"
    echo wlan2 > "$HNC_DIR/run/iface.cache"
    echo 'ACTIVE:wlan2' > "$HNC_DIR/run/hnc_state"
    rm -f "$HNC_DIR/tc-ifb0.rate" "$HNC_DIR/tc-ifb0.leaf"
    {
        echo "#!$HNC_TEST_SH"
        cat <<'IP6'
echo "ip6tables|$*" >> "$MOCK_LOG"
args=$*
table="$HNC_DIR/tc-ip6tables"
[ -f "$table" ] || exit 1
case "$*" in
    *' -L HNC_MARK -n') cat "$table" ;;
    *' -S HNC_MARK') [ ! -f "$table.deny" ] || exit 2; cat "$table" ;;
    *' -A HNC_MARK '*)
        [ ! -f "$table.ignore" ] || exit 0
        echo "-A HNC_MARK ${args#* -A HNC_MARK }" >> "$table" ;;
    *' -D HNC_MARK '*)
        [ ! -f "$table.reject" ] || exit 2
        awk -v line="-A HNC_MARK ${args#* -D HNC_MARK }" '$0==line && !done {done=1;next} {print} END{exit !done}' "$table" > "$table.new" &&
            mv "$table.new" "$table" || exit 1 ;;
esac
IP6
    } > "$MOCK_BIN_DIR/ip6tables"
    chmod +x "$MOCK_BIN_DIR/ip6tables"
}

# 直接构造 Linux u32 的回读文本。参数为接口名、句柄尾和地址尾（十六进制）。
v6_state_filter() {
    local dev=$1 handle=$2 suffix=$3 off=24
    [ "$dev" != ifb0 ] || off=8
    {
        printf 'filter protocol ipv6 pref 205 u32 chain 0 fh 800::%s order 2048 terminal flowid 1:5 not_in_hw\n' "$handle"
        printf '  match 24080001/ffffffff at %d\n' "$off"
        printf '  match 00000000/ffffffff at %d\n' "$((off+4))"
        printf '  match 00000000/ffffffff at %d\n' "$((off+8))"
        printf '  match %08x/ffffffff at %d\n' "0x$suffix" "$((off+12))"
    } >> "$HNC_DIR/tc-$dev.filters"
}
