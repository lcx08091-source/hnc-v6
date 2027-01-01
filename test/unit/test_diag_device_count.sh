#!/system/bin/sh
# 仅取数据文件一节，不执行进程和网络检查。伪造诊断输出端，保留实际 JSON 读取器。
_diag_files() (
    HNC="$HNC_TEST_DIR"
    export HNC
    ok() { echo "OK $2"; }
    warn() { echo "WARN $2"; }
    sed -n '/^# .*\[7\/14\]/,/^# .*\[8\/14\]/p' "$HNC/bin/diag.sh" > "$HNC/check-files"
    . "$HNC/check-files"
)
for _layout in compact pretty; do
    test_start "诊断计数：$_layout 仅统计直属规则、在线设备和非空手工名"
    _dir="$HNC_TEST_DIR/data"
    cat > "$_dir/rows" <<'JSON'
{"devices":{
"AA:BB:CC:DD:EE:01":{"mark_id":1,"nested":{"mark_id":9}},
"aa:bb:cc:dd:ee:02":{"mark_id":2},
"aa:bb:cc:dd:ee:03":{"mark_id":"3"},
"aa:bb:cc:dd:ee:04":{"mark_id":0},
"aa:bb:cc:dd:ee:05":{"note":"mark_id","sub":{"mark_id":8}}
}}
JSON
    if [ "$_layout" = compact ]; then tr -d '\n' < "$_dir/rows" > "$_dir/rules.json"
    else cp "$_dir/rows" "$_dir/rules.json"; fi
    cat > "$_dir/devices.json" <<JSON
{"aa:bb:cc:dd:ee:01":{"mac":"aa:bb:cc:dd:ee:01","ip":"192.0.2.5","hostname":"aa:bb:cc:dd:ee:06"},
"aa:bb:cc:dd:ee:02":{"last_seen":$(date +%s),"ip":""},
"aa:bb:cc:dd:ee:03":{"last_seen":1,"online":true},
"aa:bb:cc:dd:ee:04":{"online":false,"ip":"192.0.2.4"},
"aa:bb:cc:dd:ee:05":{"nested":{"online":true}}}
JSON
    echo '{"aa:bb:cc:dd:ee:01":"aa:bb:cc:dd:ee:07","aa:bb:cc:dd:ee:02":"","extra":{"aa:bb:cc:dd:ee:09":"nested"}}' > "$_dir/device_names.json"
    assert_eq 'OK rules=3 设备 / devices=2 在线 / names=1 命名' "$(_diag_files)" && test_pass
done
test_start "诊断计数：损坏和空表有别，缺失的名字文件仍计为零"
echo '{}' > "$HNC_TEST_DIR/data/devices.json"
echo '{"devices":' > "$HNC_TEST_DIR/data/rules.json"
assert_eq 'WARN rules=? 设备 / devices=0 在线 / names=0 命名' "$(_diag_files)" && test_pass
