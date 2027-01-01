#!/system/bin/sh
# 只驱动配置医生和诊断计数。所有文件都在测试框架的临时目录中。
_diag_count_current() {
    HNC="$HNC_TEST_DIR" sh "$HNC_TEST_DIR/bin/hnc_json" count-devices "$HNC_TEST_DIR/data/$1.json" "$2"
}

test_start "诊断排除模拟设备，保留当前接口和旧版无接口的设备"
echo 'ACTIVE:ap1' > "$HNC_TEST_DIR/run/hnc_state"
cat > "$HNC_TEST_DIR/data/devices.json" <<'JSON'
{
  "02:5E:00:00:00:01":{"online":true},
  "aa:bb:cc:dd:ee:02":{"online":true,"sim":true},
  "aa:bb:cc:dd:ee:03":{"online":true,"iface":"ap0"},
  "aa:bb:cc:dd:ee:04":{"online":true,"iface":"ap1"},
  "aa:bb:cc:dd:ee:05":{"ip":"192.0.2.5"}
}
JSON
_active=$(_diag_count_current devices devices)
echo 'PENDING' > "$HNC_TEST_DIR/run/hnc_state"
_pending=$(_diag_count_current devices devices)
assert_eq '2 0' "$_active $_pending" && test_pass

test_start "旧快照无时间的在线标记不可用，可靠的逐条时间仍可读取"
_devices="$HNC_TEST_DIR/data/devices.json"
echo '{"aa:bb:cc:dd:ee:01":{"online":true}}' > "$_devices"
touch -t 200101010000 "$_devices" || exit 1
_old=$(_diag_count_current devices devices) || _old='?'
echo "{\"aa:bb:cc:dd:ee:02\":{\"last_seen\":$(date +%s)}}" > "$_devices"
touch -t 200101010000 "$_devices" || exit 1
assert_eq '? 1' "$_old $(_diag_count_current devices devices)" && test_pass

test_start "诊断识别旧版连字符备注并忽略全空格名称"
echo '{"aa-bb-cc-dd-ee-01":"一","aa-bb-cc-dd-ee-02":"二","aa:bb:cc:dd:ee:03":"  "}' > "$HNC_TEST_DIR/data/device_names.json"
assert_eq 2 "$(_diag_count_current device_names names)" && test_pass

test_start "配置医生区分缺失、非普通文件和无效的配置根节点"
echo '{}' > "$HNC_TEST_DIR/data/rules.json"
HNC="$HNC_TEST_DIR" sh "$HNC_TEST_DIR/bin/json_doctor.sh" status >/dev/null
_ok=$?
mkdir "$HNC_TEST_DIR/data/templates.json"
echo 'null' > "$HNC_TEST_DIR/data/device_names.json"
HNC="$HNC_TEST_DIR" sh "$HNC_TEST_DIR/bin/json_doctor.sh" status >/dev/null
_bad=$?
assert_eq '0 1 bad=2' "$_ok $_bad $(grep '^bad=' "$HNC_TEST_DIR/run/json_health.txt")" && test_pass

test_start "配置医生排队期间其它写者已修好文件，不用旧备份覆盖"
mkdir -p "$HNC_TEST_DIR/data/.json_backups"
echo '{}' > "$HNC_TEST_DIR/data/rules.json"
echo '{' > "$HNC_TEST_DIR/data/templates.json"
echo '{"old":{}}' > "$HNC_TEST_DIR/data/.json_backups/templates.json.1.bak"
cat > "$HNC_TEST_DIR/bin/concurrent-write" <<'SH'
echo '{"new":{}}' > "$HNC/data/concurrent"
mv "$HNC/data/concurrent" "$HNC/data/templates.json"
exec sh "$HNC/bin/hnc_json" "$@"
SH
HNC="$HNC_TEST_DIR" HNC_JSON="$HNC_TEST_DIR/bin/concurrent-write" \
    sh "$HNC_TEST_DIR/bin/json_doctor.sh" repair templates.json=templates.json.1.bak >/dev/null 2>&1
assert_eq '{"new":{}}' "$(cat "$HNC_TEST_DIR/data/templates.json")" && test_pass

test_start "配置医生使用已核验的备份，重名内容变化后保留原损坏文件"
mkdir -p "$HNC_TEST_DIR/data/.json_backups"
echo '{}' > "$HNC_TEST_DIR/data/rules.json"
echo '{' > "$HNC_TEST_DIR/data/templates.json"
echo '{"old":{}}' > "$HNC_TEST_DIR/data/.json_backups/templates.json.1.bak"
cat > "$HNC_TEST_DIR/bin/concurrent-write" <<'SH'
echo '{"wrong":{}}' > "$HNC/data/.json_backups/templates.json.1.bak"
exec sh "$HNC/bin/hnc_json" "$@"
SH
HNC="$HNC_TEST_DIR" HNC_JSON="$HNC_TEST_DIR/bin/concurrent-write" \
    sh "$HNC_TEST_DIR/bin/json_doctor.sh" repair templates.json=templates.json.1.bak >/dev/null 2>&1
assert_eq '{' "$(cat "$HNC_TEST_DIR/data/templates.json")" && test_pass

test_start "配置医生允许空白行和 CRLF，缺失校验器时不能把语法错误判为正常"
printf '\r\n  {\r\n  }\r\n' > "$HNC_TEST_DIR/data/rules.json"
HNC="$HNC_TEST_DIR" sh "$HNC_TEST_DIR/bin/json_doctor.sh" status >/dev/null
_crlf=$?
echo '{"broken":}' > "$HNC_TEST_DIR/data/rules.json"
HNC="$HNC_TEST_DIR" JSON_GUARD="$HNC_TEST_DIR/bin/missing" sh "$HNC_TEST_DIR/bin/json_doctor.sh" status >/dev/null
_unguarded=$?
assert_eq "0 1" "$_crlf $_unguarded" && test_pass

test_start "健康面板复用医生结论，区分目录、null 和未建可选项"
echo '{}' > "$HNC_TEST_DIR/data/rules.json"
mkdir "$HNC_TEST_DIR/data/templates.json"
echo 'null' > "$HNC_TEST_DIR/data/device_names.json"
# 只运行面板的配置检查段，避免读取下载目录及其他设备状态。
sed '/^BACKUP_COUNT=/,$d' "$HNC_TEST_DIR/bin/json_health_panel.sh" > "$HNC_TEST_DIR/bin/check-panel"
echo 'echo "$OVERALL $TPL_STATUS $NAMES_STATUS $TOK_STATUS $RULES_STATUS"' >> "$HNC_TEST_DIR/bin/check-panel"
_summary=$(HNC="$HNC_TEST_DIR" sh "$HNC_TEST_DIR/bin/check-panel")
assert_eq 'fail bad bad missing ok' "$_summary" && test_pass

test_start "已登记设备的异常行不能伪装成空名单"
echo '{"aa:bb:cc:dd:ee:01":null}' > "$HNC_TEST_DIR/data/devices.json"
echo '{"aa:bb:cc:dd:ee:01":null}' > "$HNC_TEST_DIR/data/device_names.json"
echo '{"devices":{"aa:bb:cc:dd:ee:01":[]}}' > "$HNC_TEST_DIR/data/rules.json"
_devices=$(_diag_count_current devices devices) || _devices='?'
_names=$(_diag_count_current device_names names) || _names='?'
_rules=$(_diag_count_current rules rules) || _rules='?'
assert_eq '? ? ?' "$_devices $_names $_rules" && test_pass
