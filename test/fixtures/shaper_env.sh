# 在离线 tc 替身之上增加根类的读写状态。与每设备类分开，保证热更新不碰叶子。
. "$HNC_REPO_ROOT/test/fixtures/tc_env.sh"
shaper_test_env() {
    tc_state_env
    echo 100Mbit > "$HNC_DIR/tc-wlan2.main"
    echo 50Mbit > "$HNC_DIR/tc-ifb0.main"
    echo '250Kb 250Kb' > "$HNC_DIR/tc-wlan2.buckets"
    echo '125Kb 125Kb' > "$HNC_DIR/tc-ifb0.buckets"
    for side in wlan2 ifb0; do
        echo 'rate 512bit ceil 1Gbit burst 1600b cburst 200Kb quantum 60000 prio 3' > "$HNC_DIR/tc-$side.background"
    done
    mv "$MOCK_BIN_DIR/tc" "$MOCK_BIN_DIR/tc.other"
    {
        echo "#!$HNC_TEST_SH"
        cat <<'TC'
base="$HNC_DIR/tc-$4"
case "$*" in
    'class show dev '*)
        [ ! -f "$base.class-unreadable" ] || exit 2
        [ ! -f "$base.absent" ] || { echo 'No such device' >&2; exit 1; }
        rate=$(cat "$base.main") || exit 1
        read -r burst cburst < "$base.buckets" || exit 1
        echo "class htb 1:1 root rate $rate ceil $rate burst $burst cburst $cburst"
        # 热调低至 99kbit 时，已有独立类的保底也计入整树预算。
        echo "class htb 1:10 parent 1:1 rate 32Kbit ceil 2Mbit"
        echo "class htb 1:9999 parent 1:1 $(cat "$base.background")"
        echo "tc|$*" >> "$MOCK_LOG"
        ;;
    'class change dev '*' classid 1:9999 htb rate '*)
        echo "tc|$*" >> "$MOCK_LOG"
        [ ! -f "$base.reject" ] || exit 2
        [ ! -f "$base.ignore" ] || exit 0
        shift 9
        echo "$*" > "$base.background"
        ;;
    'class '*' dev '*' classid 1:1 htb rate '*)
        echo "tc|$*" >> "$MOCK_LOG"
        [ ! -f "$base.reject" ] || exit 2
        [ ! -f "$base.ignore" ] || exit 0
        args=$*
        args=${args#* rate }
        echo "${args%% *}" > "$base.main"
        args=${args#* burst }
        burst=${args%% *}
        args=${args#* cburst }
        echo "$burst ${args%% *}" > "$base.buckets"
        ;;
    *) exec "${0%/*}/tc.other" "$@" ;;
esac
TC
    } > "$MOCK_BIN_DIR/tc"
    chmod +x "$MOCK_BIN_DIR/tc"
}
