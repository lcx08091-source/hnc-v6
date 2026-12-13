#!/system/bin/sh
. "$HNC_REPO_ROOT/test/fixtures/tc_env.sh"
# 与应用策略脚本共用只读归属判断。子 shell 隔离环境，读状态不得调用任何写命令。
tc_query_owner() (
    IFB_IFACE=ifb0
    log_error() { :; }
    . "$HNC_REPO_ROOT/bin/tc_ownership.sh"
    "$@"
)
for mode in own wrong_value wrong_epoch wrong_parent snapshot native before wrong_mask wrong_handle other; do
    test_start "共享 HTB：$mode 精确区分设备类归属"
    tc_state_env
    rm -f "$HNC_DIR/run/tc_root_owned_wlan2" "$HNC_DIR/run/tc_class_owned_wlan2.5.5"
    echo 'filter protocol all pref 1 fw chain 0 handle 0x00850000/0x00ff0000 classid 1:5' > "$HNC_DIR/tc-wlan2.filters"
    expected=1
    case "$mode" in
        own) echo 5 > "$HNC_DIR/run/tc_class_owned_wlan2.5.5"; expected=0 ;;
        wrong_value) echo 7 > "$HNC_DIR/run/tc_class_owned_wlan2.5.5" ;;
        wrong_epoch) touch "$HNC_DIR/run/tc_class_owned_wlan2.2.5" ;;
        wrong_parent)
            rm -f "$HNC_DIR/tc-wlan2.rate"
            echo 5 > "$HNC_DIR/run/tc_class_owned_wlan2.5.5"
            echo "class htb 1:5 parent 1:7" > "$HNC_DIR/tc-wlan2.classes" ;;
        snapshot) echo 1:7 > "$HNC_DIR/run/tc_class_before_wlan2.5"; expected=0 ;;
        native) echo wlan2 > "$HNC_DIR/run/tc_root_owned_wlan2"; expected=0 ;;
        before) echo 1:5 > "$HNC_DIR/run/tc_class_before_wlan2.5" ;;
        wrong_mask|wrong_handle)
            echo 1:7 > "$HNC_DIR/run/tc_class_before_wlan2.5"
            if [ "$mode" = wrong_mask ]; then
                sed 's/0x00ff0000/0x000f0000/' "$HNC_DIR/tc-wlan2.filters" > "$HNC_DIR/bad"
            else
                sed 's/0x00850000/0x00860000/' "$HNC_DIR/tc-wlan2.filters" > "$HNC_DIR/bad"
            fi
            mv "$HNC_DIR/bad" "$HNC_DIR/tc-wlan2.filters" ;;
    esac
    rc=0
    tc_query_owner tc_device_class_owned wlan2 5 || rc=$?
    if [ "$rc" = "$expected" ] && ! grep -Eq 'tc\|[^ ]+ (del|replace|add|change)' "$MOCK_LOG"; then test_pass
    else test_fail "归属判断错误或修改了队列"; fi
    mock_teardown
done
