#!/system/bin/sh
. "$HNC_REPO_ROOT/test/fixtures/tc_env.sh"
. "$HNC_REPO_ROOT/bin/tc_ownership.sh"

test_start "共享与独立的 1G 根按默认类区分，缺失默认类时可按同代设备保底恢复"
tc_state_env
IFB_IFACE=ifb0
root='class htb 1:1 root rate 1Gbit ceil 1Gbit'
bg='class htb 1:9999 parent 1:1 prio 3 rate 512bit ceil 1Gbit'
child='class htb 1:5 parent 1:1 prio 3 rate 512bit ceil 20Mbit'
if tc_budget_shared wlan2 "$root
$bg" && [ "$(tc_child_rate wlan2 20mbit "$root
$child")" = 512bit ] && [ "$(tc_child_rate wlan2 20mbit "$root")" = 20mbit ] &&
    [ "$(tc_child_rate ifb0 20mbit 'class htb 1:1 root rate 10Mbit ceil 10Mbit')" = 512bit ]; then test_pass
else test_fail "共享判定错误"; fi
mock_teardown

test_start "重复或损坏的默认类不能用于共享预算，外部根不跟随 HNC 共享"
tc_state_env
tc_budget_shared wlan2 "$root
$bg
$bg"; dup=$?
tc_budget_shared wlan2 "$root
${bg% ceil*}"; bad=$?
tc_budget_shared wlan2 "$root
class htb 1:9999 parent 1:1 rate 1Mbit ceil 1Gbit"; other=$?
echo 8 > "$HNC_SYS_NET/wlan2/ifindex"
tc_budget_shared wlan2 "$root
$bg"; old=$?
assert_eq 2 "$dup" && assert_eq 2 "$bad" && assert_eq 2 "$other" && assert_eq 1 "$old" && test_pass
mock_teardown

test_start "无默认类和设备类的 1G 根才用已保存的单向开关判定，实时读回优先"
tc_state_env
echo '{"global_shaper_enabled":true,"global_shaper_down":"0","global_shaper_up":"1000mbit"}' > "$HNC_DIR/data/rules.json"
if [ "$(tc_child_rate wlan2 20mbit "$root")" = 20mbit ] &&
    [ "$(tc_child_rate ifb0 20mbit "$root")" = 512bit ] &&
    [ "$(tc_child_rate ifb0 20mbit "$root
class htb 1:9999 parent 1:1 rate 1Gbit ceil 1Gbit")" = 20mbit ] &&
    [ "$(tc_child_rate wlan2 20mbit "$root
$bg")" = 512bit ]; then test_pass
else test_fail "实时状态或已保存的方向识别不正确"; fi
mock_teardown

test_start "缺默认类的千兆根只认同代设备的 512bit 共享凭据"
tc_state_env
mv "$HNC_DIR/run/tc_class_owned_wlan2.5.5" "$HNC_DIR/run/tc_class_owned_wlan2.4.5"
echo 8010 > "$HNC_DIR/run/tc_class_owned_wlan2.5.8010"
if [ "$(tc_child_rate wlan2 20mbit "$root
$child
class htb 1:8010 parent 1:1 rate 512bit ceil 1Gbit")" = 20mbit ] &&
    echo 5 > "$HNC_DIR/run/tc_class_owned_wlan2.5.5" &&
    [ "$(tc_child_rate wlan2 20mbit "$root
class htb 1:5 parent 1:1 rate 512bit ceil 512bit")" = 20mbit ] &&
    [ "$(tc_child_rate wlan2 20mbit "$root
$child")" = 512bit ]; then test_pass
else test_fail "外部类、专用类、旧代次或等额 512bit 被当成了总控凭据"; fi
mock_teardown
