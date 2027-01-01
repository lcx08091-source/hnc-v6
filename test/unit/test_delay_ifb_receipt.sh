#!/system/bin/sh
. "$HNC_REPO_ROOT/test/fixtures/tc_env.sh"
test_start "仅清理 IFB 使需要上传的同代弱网收据失效，保留其他方向和新代"
tc_state_env
echo 'wlan2 5 1 0 0 full -' > "$HNC_DIR/run/tc_delay_2"
echo 'wlan2 5 1 0 1 full ifb0:6' > "$HNC_DIR/run/tc_delay_3"
echo 'wlan2 5 2 0 0 full' > "$HNC_DIR/run/tc_delay_4"
echo 'wlan2 5 101 0 1 full ifb0:6' > "$HNC_DIR/run/tc_delay_5"
echo 'wlan2 5 101 0 1 full ifb0:8' > "$HNC_DIR/run/tc_delay_6"
echo 'wlan2 5 101 0 1 egress_only' > "$HNC_DIR/run/tc_delay_7"
echo '6 50 0 1' > "$HNC_DIR/run/tc_netem_ifb0.5"
(
    IFB_IFACE=ifb0
    . "$HNC_REPO_ROOT/bin/tc_ownership.sh"
    tc_forget_generation ifb0 6
)
rc=$?
remain=''
for f in "$HNC_DIR/run/tc_delay_"*; do remain="$remain${f##*_}"; done
assert_eq 0 "$rc" "清理接口" &&
assert_eq 267 "$remain" "仅保留纯下行和已换代收据" &&
assert_eq 0 "$(test -e "$HNC_DIR/run/tc_netem_ifb0.5" && echo 1 || echo 0)" "清理 IFB 标记" && test_pass
mock_teardown
