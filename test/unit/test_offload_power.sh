#!/system/bin/sh
# MTK 节点、系统设置、IPC 和接口均隔离在当前用例临时目录。
og_seed() {
    D="$HNC_TEST_DIR"
    mkdir -p "$D/net/mock0" "$D/hw/sys/kernel/mddp"
    echo 7 > "$D/net/mock0/ifindex"
    echo ACTIVE:mock0 > "$D/run/hnc_state"
    echo NOMAP > "$D/check"
    echo 0 > "$D/setting"
    echo '{"devices":{"aa:bb:cc:00:00:01":{"mark_id":1,"app_qos":true}}}' > "$D/data/rules.json"
    {
        printf '#!%s\n' "$HNC_TEST_SH"
        cat <<'STUB'
echo "$*" >> "$HNC_DIR/settings.log"
case "$1" in
    get) cat "$HNC_DIR/setting" ;;
    put|delete)
        [ -f "$HNC_DIR/reject" ] && exit 1
        [ -f "$HNC_DIR/no_change" ] && exit 0
        echo "${4:-null}" > "$HNC_DIR/setting" || exit 1
        [ ! -f "$HNC_DIR/ack_failed" ] ;;
esac
STUB
    } > "$D/bin/settings"
    chmod +x "$D/bin/settings"
}
og_run() {
    HNC_TEST_MODE=1 HNC_DIR="$D" HNC_SYS_NET="$D/net" HNC_SOC=mtk HNC_HWNAT_ROOT="$D/hw" \
    HNC_SETTINGS_BIN="$D/bin/settings" HNC_GUARD_CHECK_CMD="cat $D/check" \
        sh "$D/bin/hnc_offload_guard.sh" "$@"
}
og_idle() {
    printf '{"ts":%s,"level":"no_clients","hotspot_active":true,"hotspot_iface":"mock0","clients_online":0}\n' \
        "${1:-$(date +%s)}" > "$D/run/activity.json"
}
og_mock_ipc() {
    {
        printf '#!%s\n' "$HNC_TEST_SH"
        cat <<'STUB'
echo "$*" >> "$HNC_DIR/ipc.log"
if [ "$1" = OFFLOAD_RESTORE_GLOBAL ] && [ -f "$HNC_DIR/ipc_fail" ]; then
    echo ERR:failed
elif [ -f "$HNC_DIR/receipt_only" ]; then
    echo OK
else
    echo OK:OK
fi
STUB
    } > "$D/bin/hnc_ipc"
    chmod +x "$D/bin/hnc_ipc"
}

test_start "自动模式下离线 QoS 不压制，首台设备事件无须等待快照更新"
og_seed
og_idle
[ "$(og_run plan)" = "300 clients" ] && [ "$(cat "$D/setting")" = 0 ] &&
    [ "$(HNC_FIRST_CLIENT=1 og_run plan)" = "60 none" ] && [ "$(cat "$D/setting")" = 1 ] &&
    test_pass || test_fail "未按接入信号启用兜底"

test_start "安全名单不因零客户端暂缓，过期的空闲快照不参与降频"
og_seed
og_idle
echo '{"blacklist":["aa:bb:cc:00:00:01"]}' > "$D/data/rules.json"
og_run plan >/dev/null
v=$(cat "$D/setting")
og_run restore_stop
og_idle 1
echo '{"devices":{"aa:bb:cc:00:00:01":{"mark_id":1,"app_qos":true}}}' > "$D/data/rules.json"
og_run plan >/dev/null
[ "$v" = 1 ] && [ "$(cat "$D/setting")" = 1 ] && test_pass || test_fail "防旁路策略被错误暂缓"

test_start "系统拒绝写入或写入后未生效时不得报告成功"
og_seed
touch "$D/reject"
r=$(og_run apply)
mv "$D/reject" "$D/no_change"
r2=$(og_run apply)
assert_contains "$r" '"fallback_active":false' &&
    assert_contains "$r2" '"tether_offload_disabled":false' &&
    assert_contains "$r2" '"reason_code":"tether_setting_failed"' && test_pass

test_start "开关已变而写入命令报错时，不沿用写入前的系统状态，仍可归还"
og_seed
touch "$D/ack_failed"
r=$(og_run apply)
[ "$(cat "$D/setting")" = 1 ] &&
    echo "$r" | grep -q '"reason_code":"tether_setting_failed"' &&
    echo "$r" | grep -q '"tether_setting_known":false' &&
    mv "$D/ack_failed" "$D/accepted" && og_run restore_stop &&
    [ "$(cat "$D/setting")" = 0 ] &&
    test_pass || test_fail "写入未获确认却报告旧值，或无法恢复"

test_start "归还开关命令报错时不沿用归还前的状态，下一轮可按已有变更收尾"
og_seed
og_run apply >/dev/null
touch "$D/ack_failed"
og_run restore_stop
rc=$?
[ "$rc" != 0 ] && [ "$(cat "$D/setting")" = 0 ] &&
    grep -q '"reason_code":"restore_failed"' "$D/run/offload_guard.json" &&
    grep -q '"tether_setting_known":false' "$D/run/offload_guard.json" &&
    og_run restore_stop && [ ! -f "$D/data/orig_tether_offload_disabled" ] &&
    test_pass || test_fail "归还未获确认却报告旧值，或未能重试收尾"

test_start "规则已删除时探测失败也能撤回旧的压制"
og_seed
og_run apply >/dev/null
echo '{}' > "$D/data/rules.json"
echo FAILED > "$D/check"
r=$(og_run apply)
assert_contains "$r" '"offload_state":"UNKNOWN"' &&
    assert_contains "$r" '"fallback_active":false' &&
    assert_eq 0 "$(cat "$D/setting")" && test_pass

test_start "持久备份可在运行目录重建后恢复，读回不一致时保留原值"
og_seed
og_run apply >/dev/null
mv "$D/run/orig_tether_offload_disabled" "$D/old_mirror"
touch "$D/no_change"
og_run restore_stop
rc=$?
[ "$rc" != 0 ] && [ "$(cat "$D/data/orig_tether_offload_disabled")" = 0 ] &&
    mv "$D/no_change" "$D/accepted" && og_run restore_stop &&
    [ "$(cat "$D/setting")" = 0 ] && [ ! -f "$D/data/orig_tether_offload_disabled" ] &&
    test_pass || test_fail "失败后备份丢失或无法重试"

# 外部变更可能发生在两轮维护之间。恢复时按最后一次实测的外部值归还。
og_external_setting() {
    og_seed
    echo "$1" > "$D/setting"
    og_run apply >/dev/null && [ "$(cat "$D/setting")" = 1 ] || return 1
    echo "$2" > "$D/setting"
    for _round in 1 2; do
        og_run plan >/dev/null && [ "$(cat "$D/setting")" = 1 ] || return 1
    done
    touch "$D/data/hnc.paused"
    for _round in 1 2; do
        og_run restore_stop && [ "$(cat "$D/setting")" = "$2" ] || return 1
    done
}
for _values in 0:null null:0 1:0 1:null 1:1; do
    test_start "共享加速开关 ${_values%:*} 经外部改为 ${_values#*:} 后，重复维护和停止均保留外部值"
    og_external_setting "${_values%:*}" "${_values#*:}" && test_pass || test_fail "停止后读到 $(cat "$D/setting")"
done

test_start "共享开关的新恢复值无法持久化时不重写系统，恢复存储后仍能维护并归还"
og_seed
og_run apply >/dev/null
_orig="$D/data/orig_tether_offload_disabled"
echo null > "$D/setting"
mv "$_orig" "$_orig.saved"
mkdir "$_orig"
r=$(og_run apply)
[ "$(cat "$D/setting")" = null ] && echo "$r" | grep -q '"reason_code":"tether_setting_failed"' &&
    rmdir "$_orig" && mv "$_orig.saved" "$_orig" &&
    og_run plan >/dev/null && [ "$(cat "$D/setting")" = 1 ] &&
    [ "$(cat "$_orig")" = null ] && [ "$(cat "$D/run/orig_tether_offload_disabled")" = null ] &&
    og_run restore_stop && [ "$(cat "$D/setting")" = null ] &&
    test_pass || test_fail "外部设置未获可靠备份，或备份恢复失败"

test_start "持久备份已更新而镜像仍旧，下一轮补齐镜像，镜像丢失后也能归还最后一次修改"
og_seed
og_run apply >/dev/null
_orig="$D/data/orig_tether_offload_disabled"
_mirror="$D/run/orig_tether_offload_disabled"
echo null > "$D/setting"
echo null > "$_orig"
[ "$(cat "$_mirror")" = 0 ] && og_run plan >/dev/null &&
    [ "$(cat "$D/setting")" = 1 ] && [ "$(cat "$_mirror")" = null ] &&
    echo 0 > "$D/setting" && og_run plan >/dev/null &&
    [ "$(cat "$D/setting")" = 1 ] && [ "$(cat "$_orig")" = 0 ] && [ "$(cat "$_mirror")" = 0 ] &&
    mv "$_mirror" "$D/old_mirror" && og_run restore_stop && [ "$(cat "$D/setting")" = 0 ] &&
    test_pass || test_fail "备份和镜像未同步，或第二次外部修改丢失"

test_start "MTK 两个开关部分恢复时只保留失败项，节点恢复后重试"
og_seed
mkdir -p "$D/hw/proc/mddp"
a="$D/hw/sys/kernel/mddp/enable"
b="$D/hw/proc/mddp/enable"
echo 1 > "$a"
echo 1 > "$b"
og_run apply >/dev/null
before="$(cat "$a")$(cat "$b")"
mv "$a" "$a.hidden"
og_run restore_stop
rc=$?
[ "$before" = 00 ] && [ "$rc" != 0 ] && [ "$(cat "$b")" = 1 ] &&
    [ "$(cat "$D/run/mtk_hwnat.state")" = "/sys/kernel/mddp/enable=1" ] &&
    grep -q '"action":"failed"' "$D/run/mtk_hwnat.json" &&
    mv "$a.hidden" "$a" && og_run restore_stop && [ "$(cat "$a")" = 1 ] &&
    [ ! -e "$D/run/mtk_hwnat.state" ] &&
    test_pass || test_fail "MTK 恢复未按节点重试"

test_start "暂停后阻止重新压制，停止恢复失败重试不重发限速通知"
og_seed
og_mock_ipc
echo '{"blacklist":["aa:bb:cc:00:00:01"]}' > "$D/data/rules.json"
og_run apply >/dev/null
touch "$D/ipc_fail" "$D/data/hnc.paused"
og_run restore_stop
rc=$?
mv "$D/ipc_fail" "$D/ipc_ok"
[ "$rc" != 0 ] && [ -f "$D/run/offload_guard.ipc" ] && og_run restore_stop &&
    [ ! -f "$D/run/offload_guard.ipc" ] && ! og_run apply >/dev/null &&
    [ "$(grep -c OFFLOAD_RESTORE_GLOBAL "$D/ipc.log")" = 2 ] &&
    ! grep -q OFFLOAD_NOTIFY_LIMIT "$D/ipc.log" &&
    [ "$(cat "$D/setting")" = 0 ] &&
    test_pass || test_fail "IPC 恢复结果或暂停保护异常"

test_start "有设备转为零客户端后释放压制，不重新派发离线设备的限速通知"
og_seed
og_mock_ipc
echo '{"devices":{"aa:bb:cc:00:00:01":{"mark_id":1,"limit_enabled":true,"down_mbps":5}}}' > "$D/data/rules.json"
og_run apply >/dev/null
og_idle
[ "$(og_run plan)" = "300 clients" ] && [ "$(cat "$D/setting")" = 0 ] &&
    grep -q OFFLOAD_RESTORE_GLOBAL "$D/ipc.log" && ! grep -q OFFLOAD_NOTIFY_LIMIT "$D/ipc.log" &&
    test_pass || test_fail "空闲时重新触发限速"

test_start "MTK 原值不可识别时不盲写开关"
og_seed
echo unknown > "$D/hw/sys/kernel/mddp/enable"
og_run apply >/dev/null
[ "$(cat "$D/hw/sys/kernel/mddp/enable")" = unknown ] &&
    [ ! -e "$D/run/mtk_hwnat.state" ] && grep -q '"action":"failed"' "$D/run/mtk_hwnat.json" &&
    test_pass || test_fail "不可识别的开关被改写"

test_start "明确关热点时立即恢复，保留自动模式的普通 QoS 记录供启动判定"
og_seed
og_mock_ipc
og_run apply >/dev/null
grep -q '^qos_only=1$' "$D/run/offload_guard.state" && echo PENDING > "$D/run/hnc_state" &&
    og_run plan >/dev/null && [ "$(cat "$D/setting")" = 0 ] &&
    [ ! -e "$D/run/offload_guard.ipc" ] && ! grep -q OFFLOAD_NOTIFY_LIMIT "$D/ipc.log" &&
    test_pass || test_fail "关热点后未能及时归还加速设置"

test_start "无 BPF 的热点进程报告不支持时，不误报兜底成功或阻断暂停"
og_seed
touch "$D/reject"
printf '#!%s\necho ERR:ENOTSUP\n' "$HNC_TEST_SH" > "$D/bin/hnc_ipc"
chmod +x "$D/bin/hnc_ipc"
r=$(og_run apply)
assert_contains "$r" '"slowpath":"unsupported"' && assert_contains "$r" '"fallback_active":false' &&
    [ ! -f "$D/run/offload_guard.ipc" ] && og_run restore_stop && test_pass

test_start "系统设置被外部调整或 MTK 节点变为不可识别时不盲目恢复"
og_seed
node="$D/hw/sys/kernel/mddp/enable"
echo 1 > "$node"
og_run apply >/dev/null
echo null > "$D/setting"
echo unknown > "$node"
og_run restore_stop
rc=$?
[ "$rc" != 0 ] && [ "$(cat "$D/setting")" = null ] && [ "$(cat "$node")" = unknown ] &&
    [ -s "$D/run/mtk_hwnat.state" ] && echo 0 > "$node" && og_run restore_stop &&
    [ "$(cat "$node")" = 1 ] && test_pass || test_fail "覆盖了非自有修改或恢复记录丢失"

test_start "IPC 回报成功但配额记录仍存在时不得完成恢复"
og_seed
og_mock_ipc
echo "模拟未归还的配额" > "$D/run/offload_quota.state"
og_run restore_stop
rc=$?
[ "$rc" != 0 ] && [ -s "$D/run/offload_quota.state" ] && [ -f "$D/run/offload_guard.ipc" ] &&
    mv "$D/run/offload_quota.state" "$D/recovered" &&
    og_run restore_stop && [ ! -f "$D/run/offload_guard.ipc" ] &&
    test_pass || test_fail "守卫忽略了未归还的配额"

test_start "MTK: 系统设置已读回但没有 HWNAT 开关或慢路径时，不能声称兜底生效"
og_seed
r=$(og_run apply)
echo '{}' > "$D/data/rules.json"
og_run apply >/dev/null
assert_contains "$r" '"hwnat":"detected_no_knob"' &&
    assert_contains "$r" '"tether_offload_disabled":true' &&
    assert_contains "$r" '"fallback_active":false' &&
    assert_contains "$(cat "$D/run/mtk_hwnat.json")" '"action":"none"' &&
    assert_eq 0 "$(cat "$D/setting")" && test_pass

test_start "MTK: auto 显式接口不能绕过策略，非法和旧接口不得写设置"
og_seed
echo 1 > "$D/hw/sys/kernel/mddp/enable"
echo '{}' > "$D/data/rules.json"
og_run apply mock0 >/dev/null
r=$(cat "$D/setting")
echo '{"clsact_bpf_mode":"on"}' > "$D/data/rules.json"
og_run apply ../mock0 >/dev/null; rc=$?
og_run apply oldap0 >/dev/null; rc2=$?
assert_eq "0,64,75" "$r,$rc,$rc2" "只允许当前活跃口的授权动作" &&
    assert_eq 1 "$(cat "$D/hw/sys/kernel/mddp/enable")" && test_pass

test_start "MTK: 只读开关与可写开关并存不能误称全部关闭"
og_seed
mkdir -p "$D/hw/proc/mddp"
a="$D/hw/sys/kernel/mddp/enable"
b="$D/hw/proc/mddp/enable"
echo 1 > "$a"; echo 1 > "$b"; chmod 400 "$b"
if [ -w "$b" ]; then
    test_skip "当前用户可覆盖只读位"
else
    r=$(og_run apply)
    assert_contains "$r" '"hwnat":"failed"' &&
        assert_contains "$r" '"fallback_active":false' &&
        assert_eq 1 "$(cat "$b")" && og_run restore_stop &&
        assert_eq 1 "$(cat "$a")" && test_pass
fi

test_start "MTK: 备份中的伪模块路径和指向无关文件的符号链接均不得写"
og_seed
mkdir -p "$D/hw/sys/module/testhnat/fake/parameters"
echo 0 > "$D/hw/sys/module/testhnat/fake/parameters/hook_toggle"
echo "/sys/module/testhnat/fake/parameters/hook_toggle=1" > "$D/run/mtk_hwnat.state"
og_run restore_stop >/dev/null; rc=$?
rm -f "$D/run/mtk_hwnat.state"
echo 1 > "$D/unrelated"
ln -s "$D/unrelated" "$D/hw/sys/kernel/mddp/enable"
r=$(og_run apply)
assert_eq "1" "$rc" "恶意模块名不得恢复" &&
    assert_eq 0 "$(cat "$D/hw/sys/module/testhnat/fake/parameters/hook_toggle")" &&
    assert_eq 1 "$(cat "$D/unrelated")" &&
    assert_contains "$r" '"fallback_active":false' && test_pass

test_start "守卫: 旧口退出 NOMAP 迟滞后不再反复重发策略"
og_seed
og_mock_ipc
mv "$D/hw/sys/kernel/mddp" "$D/hw/sys/kernel/no-mddp"
echo '{"devices":{"aa:bb:cc:00:00:01":{"mark_id":1,"limit_enabled":true,"down_mbps":5}}}' > "$D/data/rules.json"
og_qcom() {
    HNC_TEST_MODE=1 HNC_DIR="$D" HNC_SYS_NET="$D/net" HNC_SOC=qcom HNC_HWNAT_ROOT="$D/hw" \
        HNC_SETTINGS_BIN="$D/bin/settings" HNC_GUARD_CHECK_CMD="cat $D/check" \
        sh "$D/bin/hnc_offload_guard.sh" apply >/dev/null
}
echo CAPABLE > "$D/check"; og_qcom
echo NOMAP > "$D/check"; og_qcom; og_qcom; og_qcom; og_qcom
assert_eq 1 "$(grep -c RESTORE_GLOBAL "$D/ipc.log")" &&
    assert_eq 0 "$(grep -c NOTIFY_LIMIT "$D/ipc.log")" "守卫不应擅自重发离线设备的限速" && test_pass

test_start "守卫: 活着的锁不能因时长被抢，忙时也不返回旧状态"
og_seed
mkdir -p "$D/run/offload_guard.lock"
echo "$$" > "$D/run/offload_guard.lock/pid"
echo "$(($(date +%s)-61))" > "$D/run/offload_guard.lock/ts"
echo '{"fallback_active":true}' > "$D/run/offload_guard.json"
r=$(HNC_GUARD_LOCK_TICKS=1 og_run apply)
rc=$?
assert_eq "12" "$rc" "应报告锁冲突" && assert_eq "" "$r" "不打印旧成功" &&
    assert_eq "$$" "$(cat "$D/run/offload_guard.lock/pid")" && assert_eq 0 "$(cat "$D/setting")" && test_pass

test_start "守卫与真实探测脚本联动：缺统计但有配额时仍按策略压制，状态明确不可观测"
og_seed
og_mock_ipc
mkdir -p "$D/maps"
echo "7: 100" > "$D/maps/map_offload_tether_limit_map"
echo '{"reason_code":"permission_denied"}' > "$D/run/check_offload.json"
r=$(HNC_TEST_MODE=1 HNC_DIR="$D" HNC_SYS_NET="$D/net" HNC_SOC=qcom HNC_HWNAT_ROOT="$D/hw" \
    HNC_BPF_TETHER_DIR="$D/maps" HNC_SETTINGS_BIN="$D/bin/settings" sh "$D/bin/hnc_offload_guard.sh" apply)
assert_contains "$r" '"sample_available":false' && assert_contains "$r" '"sample_reason":"node_missing"' &&
    assert_contains "$r" '"offload_state":"CAPABLE"' && assert_contains "$r" '"slowpath":"ok"' &&
    assert_contains "$r" '"fallback_active":true' && assert_json_valid "$D/run/offload_guard.json" && test_pass

test_start "守卫：采样时同名热点换代应中止，避免误用旧代证据"
og_seed
echo 80 > "$D/net/mock0/ifindex"
echo 'echo 81 > "$HNC_SYS_NET/mock0/ifindex"; echo ACTIVE' > "$D/bin/check_offload.sh"
HNC_TEST_MODE=1 HNC_DIR="$D" HNC_SYS_NET="$D/net" HNC_SOC=mtk HNC_HWNAT_ROOT="$D/hw" \
    HNC_SETTINGS_BIN="$D/bin/settings" sh "$D/bin/hnc_offload_guard.sh" apply >/dev/null
rc=$?
assert_eq 75 "$rc" "旧采样失效" && assert_eq 0 "$(cat "$D/setting")" && test_pass

test_start "守卫：无法保存状态不能输出成功，备份仍可恢复"
og_seed
mkdir "$D/run/offload_guard.json"
r=$(og_run apply); rc=$?
rmdir "$D/run/offload_guard.json" 2>/dev/null || true
assert_eq "1" "$rc" "状态写入失败需显式返回" &&
    assert_eq "" "$r" && og_run restore_stop && assert_eq 0 "$(cat "$D/setting")" && test_pass

test_start "MTK: 开关本来为关闭且系统已禁用，不创建无主备份或虚报干预"
og_seed
echo 1 > "$D/setting"; echo 0 > "$D/hw/sys/kernel/mddp/enable"
r=$(og_run apply)
assert_contains "$r" '"hwnat":"already_disabled"' &&
    assert_contains "$r" '"fallback_active":false' &&
    assert_file_not_exists "$D/run/mtk_hwnat.state" && assert_file_not_exists "$D/data/orig_tether_offload_disabled" &&
    assert_eq 0 "$(grep -c '^put ' "$D/settings.log")" && test_pass

test_start "守卫：无法确认 ifindex 时不得写 Settings、切换硬件或改配额"
og_seed
og_mock_ipc
echo 1 > "$D/hw/sys/kernel/mddp/enable"
mv "$D/net/mock0/ifindex" "$D/hidden-index"
og_run apply >/dev/null
rc=$?
[ "$rc" = 75 ] && [ ! -s "$D/ipc.log" ] && [ ! -s "$D/settings.log" ] &&
    [ "$(cat "$D/hw/sys/kernel/mddp/enable")" = 1 ] && test_pass || test_fail "未知代次写入 rc=$rc"

test_start "守卫：只有待上线限速或历史嵌套属性时不压制，SQM 和弱网可独立持有"
og_seed
og_mock_ipc
echo '{"archive":{"clsact_bpf_mode":"on","limit_enabled":true},"devices":{"aa:bb:cc:00:00:01":{"mark_id":1,"limit_enabled":true,"down_mbps":6,"limit_pending_sync":true}}}' > "$D/data/rules.json"
og_run apply >/dev/null
before=$(cat "$D/setting")
echo '{"devices":{"aa:bb:cc:00:00:01":{"mark_id":1,"limit_enabled":false,"sqm_enabled":true}}}' > "$D/data/rules.json"
og_run apply >/dev/null
sqm=$(cat "$D/setting")
echo '{"devices":{"aa:bb:cc:00:00:01":{"mark_id":1,"delay_enabled":true,"loss_pct":1}}}' > "$D/data/rules.json"
og_run apply >/dev/null
loss=$(cat "$D/setting")
echo '{"devices":{"aa:bb:cc:00:00:01":{"mark_id":1,"delay_enabled":true,"loss_pct":0}}}' > "$D/data/rules.json"
og_run apply >/dev/null
[ "$before:$sqm:$loss:$(cat "$D/setting")" = 0:1:1:0 ] &&
    [ "$(grep -c OFFLOAD_DISABLE_GLOBAL "$D/ipc.log")" = 2 ] &&
    [ "$(grep -c OFFLOAD_RESTORE_GLOBAL "$D/ipc.log")" = 1 ] &&
    test_pass || test_fail "错误复用已清除策略或漏掉 SQM/弱网"

test_start "守卫：仅有应用 JSON 时介入，删除后空 JSON 优先于旧 flat"
og_seed
og_mock_ipc
echo '{"devices":{}}' > "$D/data/rules.json"
echo '{"version":1,"items":[{"mac":"aa:bb:cc:00:00:01","app_id":"douyin","down_mbps":5}]}' > "$D/data/app_limits.json"
og_run apply >/dev/null
apps=$(cat "$D/setting")
echo 'aa:bb:cc:00:00:01 douyin 5' > "$D/data/app_limits.flat"
echo '{"version":1,"items":[]}' > "$D/data/app_limits.json"
og_run apply >/dev/null
[ "$apps:$(cat "$D/setting")" = 1:0 ] && [ "$(grep -c RESTORE "$D/ipc.log")" = 1 ] &&
    test_pass || test_fail "应用配置或旧副本误判"

test_start "守卫：截断、缺失解析器或应用快照损坏只报无法核验，明确关热点仍归还"
og_seed
og_mock_ipc
echo '{"devices":{"aa:bb:cc:00:00:01":{"limit_enabled":true}}' > "$D/data/rules.json"
og_run apply >/dev/null
first=$?
echo '{"devices":{"aa:bb:cc:00:00:01":{"mark_id":1,"sqm_enabled":true}}}' > "$D/data/rules.json"
mv "$D/bin/tc_restore_plan.sh" "$D/plan"
og_run apply >/dev/null
second=$?
mv "$D/plan" "$D/bin/tc_restore_plan.sh"
before=$(cat "$D/setting")
og_run apply >/dev/null
echo '{"version":1,"items":[{"mac":"bad"}]}' > "$D/data/app_limits.json"
og_run apply >/dev/null
third=$?
active=$(cat "$D/setting")
reason=$(grep -c '"reason_code":"policy_unavailable"' "$D/run/offload_guard.json")
echo PENDING > "$D/run/hnc_state"
og_run plan >/dev/null
[ "$first:$second:$third:$before:$active:$reason:$(cat "$D/setting")" = 75:75:75:0:1:1:0 ] &&
    [ "$(grep -c OFFLOAD_DISABLE_GLOBAL "$D/ipc.log")" = 1 ] && [ "$(grep -c OFFLOAD_RESTORE_GLOBAL "$D/ipc.log")" = 1 ] &&
    test_pass || test_fail "未知配置尝试写入，或阻止已有压制归还"

test_start "守卫：采样过程中关闭模式不继续按旧授权写入"
og_seed
og_mock_ipc
cat > "$D/mode-race" <<'RACE'
echo '{"clsact_bpf_mode":"off"}' > "$HNC_DIR/data/replacement"
mv "$HNC_DIR/data/replacement" "$HNC_DIR/data/rules.json"
echo CAPABLE
RACE
HNC_TEST_MODE=1 HNC_DIR="$D" HNC_SYS_NET="$D/net" HNC_SOC=mtk HNC_HWNAT_ROOT="$D/hw" \
HNC_SETTINGS_BIN="$D/bin/settings" HNC_GUARD_CHECK_CMD="sh $D/mode-race" \
    sh "$D/bin/hnc_offload_guard.sh" apply >/dev/null
rc=$?
[ "$rc" = 75 ] && [ ! -s "$D/ipc.log" ] && [ ! -s "$D/settings.log" ] &&
    test_pass || test_fail "采样过期后仍有写入"

test_start "守卫：只收到请求回执时不能确认压制和恢复，保留待恢复标志"
og_seed
og_mock_ipc
echo CAPABLE > "$D/check"
touch "$D/receipt_only"
r=$(og_run apply)
og_run restore_stop
rc=$?
assert_contains "$r" '"fallback_active":false' &&
    assert_contains "$r" '"slowpath":"accepted"' &&
    [ "$rc" != 0 ] && [ -f "$D/run/offload_guard.ipc" ] &&
    mv "$D/receipt_only" "$D/received" && og_run restore_stop &&
    assert_file_not_exists "$D/run/offload_guard.ipc" && test_pass

test_start "守卫：旧 IPC 标记为链接或管道时不跟随、不覆盖、不启动新压制"
og_seed
og_mock_ipc
echo CAPABLE > "$D/check"
echo preserve > "$D/foreign"
ln -s "$D/foreign" "$D/run/offload_guard.ipc"
og_run apply >/dev/null
first=$?
mv "$D/run/offload_guard.ipc" "$D/link"
mkfifo "$D/run/offload_guard.ipc"
og_run apply >/dev/null
second=$?
[ "$first:$second" = 75:75 ] && [ ! -s "$D/ipc.log" ] && [ ! -s "$D/settings.log" ] &&
    [ "$(cat "$D/foreign")" = preserve ] && [ -p "$D/run/offload_guard.ipc" ] &&
    test_pass || test_fail "IPC 标记覆盖或错误继续"

test_start "守卫：旧版有效槽和整数 kbit 仍可恢复，孤立开关、零值和待同步不介入"
og_seed
og_mock_ipc
og_rule() {
    printf '{"devices":{"aa:bb:cc:00:00:01":{%s}}}\n' "$1" > "$D/data/rules.json"
    og_run apply >/dev/null
    [ "$(cat "$D/setting")" = "$2" ]
}
og_rule '"mark_id":"7","up_mbps":"0.064"' 1 &&
    og_rule '"mark_id":7,"up_mbps":1,"limit_enabled":false' 0 &&
    og_rule '"mark_id":7,"down_mbps":4,"limit_pending_sync":true' 0 &&
    og_rule '"mark_id":7,"delay_ms":13' 1 &&
    og_rule '"mark_id":7,"delay_ms":13,"delay_pending_sync":true' 0 &&
    og_rule '"mark_id":7,"limit_enabled":true' 0 &&
    og_rule '"down_mbps":1,"limit_enabled":true' 0 &&
    og_rule '"sqm_enabled":true,"app_qos":true,"delay_enabled":true' 0 &&
    og_rule '"mark_id":1,"down_mbps":0.001' 0 &&
    og_rule '"mark_id":1,"down_mbps":0.1001' 0 &&
    [ "$(grep -c DISABLE_GLOBAL "$D/ipc.log")" = 2 ] && [ "$(grep -c RESTORE_GLOBAL "$D/ipc.log")" = 2 ] &&
    test_pass || test_fail "旧版速率、孤立标志或弱网授权错误"

test_start "守卫：全局整形的两个方向都为零时不介入，显式手动开启不依赖整形"
og_seed
og_mock_ipc
echo '{"global_shaper_enabled":true,"global_shaper_up":"0kbit"}' > "$D/data/rules.json"
og_run apply >/dev/null
empty_rate=$(cat "$D/setting")
echo '{"global_shaper_enabled":true,"global_shaper_down":"10mbit"}' > "$D/data/rules.json"
og_run apply >/dev/null
full_rate=$(cat "$D/setting")
echo '{"global_shaper_enabled":false,"global_shaper_down":"10mbit"}' > "$D/data/rules.json"
og_run apply >/dev/null
off_rate=$(cat "$D/setting")
echo '{"clsact_bpf_mode":"on","devices":{}}' > "$D/data/rules.json"
og_run apply >/dev/null
[ "$empty_rate:$full_rate:$off_rate:$(cat "$D/setting")" = 0:1:0:1 ] &&
    [ "$(grep -c DISABLE_GLOBAL "$D/ipc.log")" = 2 ] &&
    test_pass || test_fail "误用全局空速率或手动模式被拦截"
