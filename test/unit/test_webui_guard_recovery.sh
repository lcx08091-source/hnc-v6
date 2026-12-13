#!/system/bin/sh
# 状态化双栈镜像，接口、地址和端口均为虚构值。
. "$HNC_REPO_ROOT/test/helpers/iptables_mock.sh"
wg_seed() {
    mock_setup
    export HNC_DIR="$HNC_TEST_DIR"
    install_iptables_mock "$MOCK_BIN_DIR"
    echo ACTIVE:wlan2 > "$HNC_DIR/run/hnc_state"
    echo '{"mode":"allowlist","macs":["aa:bb:cc:dd:ee:05","192.168.43.5","fd00::5"]}' > "$HNC_DIR/data/webui_access.json"
}
wg_call() {
    wg_rc=0
    wg_out=$(HNC_WEBUI_PORTS='8443 8080' sh "$HNC_DIR/bin/webui_guard.sh" "$1" 2>/dev/null) || wg_rc=$?
}
for loss in empty read_denied missing_entry missing_tail missing_hook; do
    test_start "WebUI 双栈防护：v6 $loss 必须传播到脚本、状态文件和下轮恢复"
    wg_seed
    case "$loss" in
        empty) echo "drop ip6tables filter -S" > "$HNC_DIR/ipt.fault" ;;
        read_denied) echo "deny ip6tables filter -S" > "$HNC_DIR/ipt.fault" ;;
        missing_entry) echo "drop ip6tables filter -A HNC_WEBUI -s fd00::5" > "$HNC_DIR/ipt.fault" ;;
        missing_tail) echo "drop ip6tables filter -A HNC_WEBUI -p tcp -j REJECT" > "$HNC_DIR/ipt.fault" ;;
        missing_hook) echo "drop ip6tables filter -I INPUT 1 -p tcp --dport 8443" > "$HNC_DIR/ipt.fault" ;;
    esac
    wg_call apply
    ok=1
    [ "$wg_rc" = 1 ] && [ "$wg_out" = 'WEBUI_GUARD=failed v6' ] &&
        grep -q '"v6":"fail"' "$HNC_DIR/run/webui_guard.json" || ok=0
    rm "$HNC_DIR/ipt.fault"
    wg_call apply
    assert_eq 1 "$ok" &&
    assert_eq 0 "$wg_rc" &&
    assert_eq 'WEBUI_GUARD=applied mode=allowlist entries=3 v6=1' "$wg_out" &&
    assert_contains "$(cat "$HNC_DIR/run/ip6tables.filter")" '-A HNC_WEBUI -s fd00::5 -j RETURN' && test_pass
    mock_teardown
done

test_start "WebUI 双栈防护：已有允许列表写入失败，恢复原有允许项，保留 loopback"
wg_seed
wg_call apply
echo '{"mode":"allowlist","macs":["fd00::a"]}' > "$HNC_DIR/data/webui_access.json"
echo 'deny ip6tables filter -A HNC_WEBUI -s fd00::a' > "$HNC_DIR/ipt.fault"
wg_call apply
assert_eq 1 "$wg_rc" &&
assert_contains "$(cat "$HNC_DIR/run/ip6tables.filter")" '-A HNC_WEBUI -i lo -j RETURN' &&
assert_contains "$(cat "$HNC_DIR/run/ip6tables.filter")" '-A HNC_WEBUI -s fd00::5 -j RETURN' &&
assert_contains "$(cat "$HNC_DIR/run/ip6tables.filter")" '-A HNC_WEBUI -p tcp -j REJECT' && test_pass
mock_teardown

test_start "WebUI 防护撤销：入口或链仍在不能确认成功，重试可恢复"
wg_seed
wg_call apply
echo 'drop ip6tables filter -X HNC_WEBUI' > "$HNC_DIR/ipt.fault"
wg_call remove
first=$wg_rc
rm "$HNC_DIR/ipt.fault"
wg_call remove
assert_ne 0 "$first" && assert_eq 0 "$wg_rc" &&
assert_not_contains "$(cat "$HNC_DIR"/run/*tables.filter)" HNC_WEBUI && test_pass
mock_teardown

test_start "WebUI 防护：相同状态零写入，IPv6 能力明确缺失与读失败不同"
wg_seed
wg_call apply
: > "$MOCK_LOG"
wg_call apply
assert_eq 0 "$wg_rc" &&
assert_eq 0 "$(grep -Ec ' -[AFINDX] ' "$MOCK_LOG")" &&
{ echo 'absent ip6tables filter -S' > "$HNC_DIR/ipt.fault"; wg_call apply; } &&
assert_eq 8 "$wg_rc" &&
assert_eq 'WEBUI_GUARD=partial mode=allowlist entries=3 v6=0' "$wg_out" && test_pass
mock_teardown

test_start "WebUI 配置：未知、重复键、无效条目、超长、null、非普通文件都仅允许本机"
wg_seed
c="$HNC_DIR/data/webui_access.json"
bad=""
for row in '{"mode":"all","mode":"local_only"}' '{"mode":"all","macs":[],"macs":[]}' \
    '{"mode":"all","extra":[]}' '{"mode":"all","macs":null}' '{"mode":"all","macs":["1.2.3.300"]}' \
    '{"mode":"all","macs":["1.2.3.04"]}' '{"mode":"all","macs":["0.0.0.0"]}' \
    '{"mode":"all","macs":["fe80::1%wlan0"]}' '{"mode":"all","macs":["fe::c::d"]}' \
    '{"mode":"all","macs":["fd::a/128"]}' '{"mode":"all","macs":["ff02::1"]}' \
    '{"mode":"all","macs":["::"]}' '{"mode":"all","macs":["00:00:00:00:00:00"]}' \
    '{"mode":"all","macs":["127.0.0.1","-j ACCEPT"]}' '{"mode":"all","macs":[[1]]}' \
    '{"mode":"all","macs":["fd00::a "], "updated":0}' '{"mode": " a ll"}' '{"mode":"all"' \
    overcount oversize symlink fifo; do
    rm -f "$c"
    case "$row" in
        overcount) awk 'BEGIN{printf "{\"mode\":\"all\",\"macs\":[";for(i=1;i<=33;i++)printf "%s\"10.0.0.%d\"",i==1?"":",",i;print "]}"}' > "$c" ;;
        oversize) printf '{"mode":"all"}%16385s' '' > "$c" ;;
        symlink) echo '{"mode":"all"}' > "$c.tmp"; ln -s "$c.tmp" "$c" ;;
        fifo) mkfifo "$c" || exit 1 ;;
        *) echo "$row" > "$c" ;;
    esac
    wg_call apply
    if [ "$wg_rc" != 0 ] || [ "$wg_out" != 'WEBUI_GUARD=applied mode=local_only entries=0 v6=1' ]; then
        bad="$bad $row"
    fi
done
assert_eq "" "$bad" &&
assert_not_contains "$(cat "$HNC_DIR/run/iptables.filter")" '-A HNC_WEBUI -j RETURN' && test_pass
mock_teardown

test_start "WebUI 配置：大小写、去重、映射地址和历史 ignored 字段与 HTTP 语义一致"
wg_seed
cat > "$HNC_DIR/data/webui_access.json" <<'CONF'
{
 "mode": "allowlist",
 "macs": ["AA-BB-CC-DD-EE-05", "aa:bb:cc:dd:ee:05", "FD00:0000:0:0:0:0:0:0005",
         "::ffff:192.168.43.5", "192.168.43.5", "2001:DB8:0:0:1:0:0:1"],
 "allowed_macs": ["10.0.0.8"], "updated": 42
}
CONF
wg_call apply
assert_eq 'WEBUI_GUARD=applied mode=allowlist entries=4 v6=1' "$wg_out" &&
assert_contains "$(cat "$HNC_DIR/run/ip6tables.filter")" '-A HNC_WEBUI -s fd00::5 -j RETURN' &&
assert_contains "$(cat "$HNC_DIR/run/ip6tables.filter")" '-A HNC_WEBUI -s 2001:db8::1:0:0:1 -j RETURN' &&
assert_contains "$(cat "$HNC_DIR/run/iptables.filter")" '-A HNC_WEBUI -s 192.168.43.5 -j RETURN' &&
assert_not_contains "$(cat "$HNC_DIR/run/iptables.filter")" "10.0.0.8" && test_pass
mock_teardown

test_start "WebUI 防护：清除精确重复，外部附条件引用不得删除"
wg_seed
wg_call apply
row='-A INPUT -p tcp --dport 8443 -j HNC_WEBUI'
echo "$row" >> "$HNC_DIR/run/ip6tables.filter"
wg_call apply
first=$wg_rc
echo '-A INPUT -i ext0 -p tcp --dport 8443 -j HNC_WEBUI' >> "$HNC_DIR/run/ip6tables.filter"
: > "$MOCK_LOG"
wg_call remove
assert_eq 0 "$first" &&
assert_eq 1 "$(grep -cxF -- "$row" "$HNC_DIR/run/ip6tables.filter")" &&
assert_eq 1 "$wg_rc" &&
assert_eq 0 "$(grep -Ec ' -[AFINDX] ' "$MOCK_LOG")" && test_pass
mock_teardown

test_start "WebUI 防护：另一个活进程仍在提交时返回忙，旧锁过期也不能抢"
wg_seed
mkdir "$HNC_DIR/run/webui_guard.lock"
echo "$$ webui_guard 100" > "$HNC_DIR/run/webui_guard.lock/owner"
wg_call apply
assert_eq 12 "$wg_rc" &&
assert_eq "$$ webui_guard 100" "$(cat "$HNC_DIR/run/webui_guard.lock/owner")" &&
assert_eq 0 "$(grep -Ec ' -[AFINDX] ' "$MOCK_LOG")" && test_pass
mock_teardown
