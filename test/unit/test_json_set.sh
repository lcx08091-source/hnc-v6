#!/system/bin/sh
# test/unit/test_json_set.sh — json_set.sh 命令单元测试
# 覆盖: init_dirs / top / device / bl_add / bl_del / reset / name_set / name_get / top_get(v5.33: 全部经 hnc_json)

JSON_SET="$HNC_REPO_ROOT/bin/json_set.sh"

# helper: 在隔离环境跑 json_set,设 HNC=$HNC_TEST_DIR
js() {
    HNC="$HNC_TEST_DIR" sh "$JSON_SET" "$@"
}

# helper: 创建初始 rules.json
seed_rules() {
    mkdir -p "$HNC_TEST_DIR/data"
    if [ -n "$1" ]; then
        printf '%s' "$1" > "$HNC_TEST_DIR/data/rules.json"
    else
        printf '%s' '{"version":1,"whitelist_mode":false,"devices":{},"blacklist":[],"whitelist":[]}' > "$HNC_TEST_DIR/data/rules.json"
    fi
}

# ═══ init_dirs ═══════════════════════════════════════════
test_start "init_dirs creates required directories"
js init_dirs >/dev/null 2>&1
assert_file_exists "$HNC_TEST_DIR/data/rules.json" && \
    assert_json_valid "$HNC_TEST_DIR/data/rules.json" && test_pass

test_start "init_dirs is idempotent (run twice no error)"
js init_dirs >/dev/null 2>&1
js init_dirs >/dev/null 2>&1
rc=$?
assert_eq "0" "$rc" "second init_dirs should succeed" && test_pass

# ═══ top (顶层字段更新) ═══════════════════════════════════
test_start "top updates existing field"
seed_rules
js top hotspot_auto true
content=$(cat "$HNC_TEST_DIR/data/rules.json")
assert_contains "$content" '"hotspot_auto": true' && test_pass

test_start "top inserts new field if not exists"
seed_rules '{"version":1,"devices":{}}'
js top new_field 42
content=$(cat "$HNC_TEST_DIR/data/rules.json")
assert_contains "$content" '"new_field": 42' && test_pass

test_start "top preserves other fields after update"
seed_rules '{"version":1,"whitelist_mode":false,"devices":{},"blacklist":[]}'
js top whitelist_mode true
content=$(cat "$HNC_TEST_DIR/data/rules.json")
# v5.11: 测试过时。已存在的键是原地替换值, 保留原文件格式 `"whitelist_mode":true`
# (hnc_json set-top 与 hotfix18 legacy 状态机都是如此), 只有新插入的键才写成 `": "`。
# 两种都是合法 JSON, 这里去掉空白后断言语义: 新值 true 生效、旧值 false 不残留、其它字段保留。
content_ns=$(printf '%s' "$content" | tr -d ' \t\r\n')
assert_contains "$content" '"version":1' && \
    assert_contains "$content_ns" '"whitelist_mode":true' && \
    assert_not_contains "$content" 'false' && \
    assert_contains "$content" '"blacklist":[]' && \
    assert_json_valid "$HNC_TEST_DIR/data/rules.json" && test_pass

test_start "top handles string values with quotes"
seed_rules
js top hotspot_iface '"wlan2"'
content=$(cat "$HNC_TEST_DIR/data/rules.json")
assert_contains "$content" 'wlan2' && test_pass

# v5.11 回归: 热点 SSID/密码是自由文本, 必须存成 JSON 字符串。
# 旧逻辑按值推断类型: 纯数字密码存成数字 → hotspot_autostart.sh 读不到;
# 前导 0 的数字密码推成非法数字字面量 → 写入被拒; SSID "true" 存成布尔。
t_top_string_fields() {
    RF="$HNC_TEST_DIR/data/rules.json"
    js top hotspot_pass 12345678
    assert_exit_zero $? "numeric password should save" || return 1
    js top hotspot_ssid true
    assert_exit_zero $? "ssid 'true' should save" || return 1
    js top hotspot_pass 01234567
    assert_exit_zero $? "leading-zero numeric password should save" || return 1
    assert_json_valid "$RF" || return 1
    c=$(tr -d ' \t\r\n' < "$RF")
    assert_contains "$c" '"hotspot_pass":"01234567"' "password must be a JSON string" || return 1
    assert_contains "$c" '"hotspot_ssid":"true"' "ssid must be a JSON string" || return 1
    assert_eq "01234567" "$(js top_get hotspot_pass)" "top_get should return the password verbatim" || return 1
    # 非字符串字段仍按值推断
    js top hotspot_delay 30
    assert_contains "$(tr -d ' \t\r\n' < "$RF")" '"hotspot_delay":30' "numeric field stays numeric" || return 1
}
test_start "top keeps hotspot_ssid/hotspot_pass as strings even if numeric-looking"
seed_rules
t_top_string_fields && test_pass

# v5.33: hnc_json 不在 = 安装不完整, 写直接失败, 不再改走 legacy awk writer(v5.32 会成功)
test_start "top fails without hnc_json (no legacy writer) and leaves rules.json untouched"
seed_rules
before=$(cat "$HNC_TEST_DIR/data/rules.json")
HNC="$HNC_TEST_DIR" HNC_JSON=/nonexistent/hnc_json sh "$JSON_SET" top hotspot_pass 01234567 2>/dev/null
rc=$?
if [ "$rc" -eq 0 ]; then
    test_fail "hnc_json 不在时写应失败, 实际 rc=0(legacy writer 还在?)"
else
    assert_eq "$before" "$(cat "$HNC_TEST_DIR/data/rules.json")" "rules.json 不得被改" && \
        assert_file_not_exists "$HNC_TEST_DIR/run/json_legacy_fallback.count" && test_pass
fi

# ═══ device (设备字段更新) ═══════════════════════════════
test_start "device adds new device with single field"
seed_rules
js device aa:bb:cc:dd:ee:ff up_mbps 24
content=$(cat "$HNC_TEST_DIR/data/rules.json")
assert_contains "$content" 'aa:bb:cc:dd:ee:ff' && \
    assert_contains "$content" '"up_mbps"' && \
    assert_contains "$content" '24' && test_pass

test_start "device updates existing field of existing device"
seed_rules
js device aa:bb:cc:dd:ee:ff up_mbps 10
js device aa:bb:cc:dd:ee:ff up_mbps 20
content=$(cat "$HNC_TEST_DIR/data/rules.json")
# 应该只有一个 up_mbps:20,不应该有 up_mbps:10
case "$content" in
    *'"up_mbps":10'*) test_fail "old value still present" ;;
    *'"up_mbps": 10'*) test_fail "old value still present" ;;
    *) assert_contains "$content" '20' && test_pass ;;
esac

test_start "device preserves other devices when updating one"
seed_rules
js device aa:bb:cc:dd:ee:01 up_mbps 10
js device aa:bb:cc:dd:ee:02 up_mbps 20
js device aa:bb:cc:dd:ee:01 down_mbps 5
content=$(cat "$HNC_TEST_DIR/data/rules.json")
assert_contains "$content" 'ee:01' && \
    assert_contains "$content" 'ee:02' && \
    assert_contains "$content" '20' && \
    assert_contains "$content" '5' && test_pass

test_start "device handles ip string field"
seed_rules
js device aa:bb:cc:dd:ee:ff ip '"192.168.43.5"'
content=$(cat "$HNC_TEST_DIR/data/rules.json")
assert_contains "$content" '192.168.43.5' && test_pass

test_start "device boolean field stays unquoted"
seed_rules
js device aa:bb:cc:dd:ee:ff limit_enabled true
content=$(cat "$HNC_TEST_DIR/data/rules.json")
# limit_enabled 后面的值应该是 true (无引号),不应该是 "true" (字符串)
# 容忍冒号后有/无空格
assert_contains "$content" 'limit_enabled' && \
    assert_not_contains "$content" '"true"' && test_pass

# ═══ bl_add / bl_del ═════════════════════════════════════
test_start "bl_add adds mac to empty blacklist"
seed_rules
js bl_add aa:bb:cc:dd:ee:ff
content=$(cat "$HNC_TEST_DIR/data/rules.json")
assert_contains "$content" '"blacklist":["aa:bb:cc:dd:ee:ff"]' && test_pass

test_start "bl_add does not duplicate existing mac"
seed_rules
js bl_add aa:bb:cc:dd:ee:ff
js bl_add aa:bb:cc:dd:ee:ff
content=$(cat "$HNC_TEST_DIR/data/rules.json")
# 数 mac 出现次数,应该 = 1
count=$(echo "$content" | grep -oE 'aa:bb:cc:dd:ee:ff' | wc -l)
assert_eq "1" "$count" "mac should appear once" && test_pass

test_start "bl_add appends to non-empty blacklist"
seed_rules
js bl_add aa:bb:cc:dd:ee:01
js bl_add aa:bb:cc:dd:ee:02
content=$(cat "$HNC_TEST_DIR/data/rules.json")
assert_contains "$content" 'ee:01' && \
    assert_contains "$content" 'ee:02' && test_pass

test_start "bl_del removes mac from blacklist"
seed_rules
js bl_add aa:bb:cc:dd:ee:01
js bl_add aa:bb:cc:dd:ee:02
js bl_del aa:bb:cc:dd:ee:01
content=$(cat "$HNC_TEST_DIR/data/rules.json")
assert_not_contains "$content" 'ee:01' && \
    assert_contains "$content" 'ee:02' && test_pass

test_start "bl_del on non-existent mac is no-op"
seed_rules
js bl_del aa:bb:cc:dd:ee:ff
rc=$?
assert_eq "0" "$rc" "should succeed silently" && \
    assert_json_valid "$HNC_TEST_DIR/data/rules.json" && test_pass

# ═══ JSON 完整性: 任何写命令后 JSON 必须有效 ═════════════
test_start "JSON stays valid after 10 mixed operations"
seed_rules
for i in 1 2 3 4 5; do
    js device "aa:bb:cc:dd:ee:0$i" up_mbps "$((i * 10))" >/dev/null 2>&1
done
js bl_add aa:bb:cc:dd:ee:01 >/dev/null 2>&1
js top hotspot_auto true >/dev/null 2>&1
js bl_del aa:bb:cc:dd:ee:01 >/dev/null 2>&1
js top whitelist_mode true >/dev/null 2>&1
assert_json_valid "$HNC_TEST_DIR/data/rules.json" && test_pass

# ═══ v5.33: cfg_set / cfg_get / device_patch 已删 ════════════
# cfg_*: config.json 自 rc3.1.13 弃用、middleware 不读; device_patch: 没有调用方,
# 多字段写用 json_set_batch.sh(一次原子写)。
test_start "cfg_set / cfg_get / device_patch removed (usage, exit 1, no config.json)"
seed_rules
js cfg_set theme dark >/dev/null 2>&1; r1=$?
js cfg_get theme >/dev/null 2>&1; r2=$?
js device_patch aa:bb:cc:dd:ee:ff note x >/dev/null 2>&1; r3=$?
assert_eq "1 1 1" "$r1 $r2 $r3" "removed commands should print usage and exit 1" && \
    assert_file_not_exists "$HNC_TEST_DIR/data/config.json" && test_pass

# ═══ name_set / name_get / name_del (device_names.json) ═
test_start "name_set creates device_names.json"
js name_set aa:bb:cc:dd:ee:ff "客厅平板"
assert_file_exists "$HNC_TEST_DIR/data/device_names.json" && \
    assert_json_valid "$HNC_TEST_DIR/data/device_names.json" && test_pass

test_start "name_get returns name set by name_set"
js name_set aa:bb:cc:dd:ee:ff "Living Room TV"
val=$(js name_get aa:bb:cc:dd:ee:ff)
assert_eq "Living Room TV" "$val" "name should match" && test_pass

test_start "name_set with chinese characters preserved"
js name_set aa:bb:cc:dd:ee:ff "客厅平板"
val=$(js name_get aa:bb:cc:dd:ee:ff)
assert_eq "客厅平板" "$val" "chinese should round-trip" && test_pass

test_start "name_del removes name"
js name_set aa:bb:cc:dd:ee:ff "TV"
js name_del aa:bb:cc:dd:ee:ff
val=$(js name_get aa:bb:cc:dd:ee:ff)
assert_eq "" "$val" "should be empty after del" && test_pass

# v3.4.11 P0-6 回归测试: hostname 含 " 不破坏 JSON
test_start "name_set with double quote does not corrupt JSON"
js name_set aa:bb:cc:dd:ee:ff 'Bob"s TV'
assert_json_valid "$HNC_TEST_DIR/data/device_names.json" && test_pass

# ═══ 锁机制 (P0-2 回归测试) ═══════════════════════════════
test_start "concurrent writes do not corrupt JSON"
seed_rules
# 启 5 个并发写
for i in 1 2 3 4 5; do
    js device "aa:bb:cc:dd:ee:0$i" up_mbps "$i" >/dev/null 2>&1 &
done
wait
assert_json_valid "$HNC_TEST_DIR/data/rules.json" && test_pass

# ═══ top_get (rules.json 顶层字段读) ═════════════════════
test_start "top_get returns boolean field"
seed_rules '{"version":1,"hotspot_auto":true,"devices":{}}'
val=$(js top_get hotspot_auto)
assert_contains "$val" "true" && test_pass

test_start "top_get returns string field"
seed_rules '{"version":1,"hotspot_iface":"wlan2","devices":{}}'
val=$(js top_get hotspot_iface)
assert_contains "$val" "wlan2" && test_pass

# ═══ reset (清空所有规则) ════════════════════════════════
test_start "reset clears devices but keeps top fields"
seed_rules
js device aa:bb:cc:dd:ee:01 up_mbps 10
js device aa:bb:cc:dd:ee:02 up_mbps 20
js bl_add aa:bb:cc:dd:ee:01
js top hotspot_auto true
js reset
content=$(cat "$HNC_TEST_DIR/data/rules.json")
assert_not_contains "$content" 'ee:01' && \
    assert_not_contains "$content" 'ee:02' && \
    assert_json_valid "$HNC_TEST_DIR/data/rules.json" && test_pass


# v5.11 回归: reset 走 tmp + guarded_commit, 留下可供 json_doctor 恢复的备份
test_start "reset writes atomically and keeps a backup of the previous rules"
seed_rules '{"version":1,"devices":{"aa:bb:cc:dd:ee:01":{"up_mbps":10}},"blacklist":[]}'
js reset
rc=$?
bak=$(ls "$HNC_TEST_DIR/data/.json_backups"/rules.json.*.bak 2>/dev/null | head -1)
assert_exit_zero "$rc" "reset should succeed" && \
    assert_not_contains "$(cat "$HNC_TEST_DIR/data/rules.json")" 'ee:01' && \
    assert_ne "" "$bak" "reset should leave a backup" && \
    assert_contains "$(cat "$bak")" 'ee:01' "backup should hold pre-reset rules" && \
    assert_json_valid "$HNC_TEST_DIR/data/rules.json" && test_pass

# ═══ hotfix18.0 JSON writer fuzz / regression tests ═════════════
test_start "top update preserves comma inside existing string"
seed_rules '{"version":1,"hotspot_ssid":"我家,客房","devices":{},"blacklist":[]}'
js top hotspot_ssid "新家,客房"
content=$(cat "$HNC_TEST_DIR/data/rules.json")
assert_contains "$content" '"hotspot_ssid":"新家,客房"' && \
    assert_contains "$content" '"devices":{}' && \
    assert_json_valid "$HNC_TEST_DIR/data/rules.json" && test_pass

test_start "top update preserves right brace inside string"
seed_rules '{"version":1,"hotspot_ssid":"A}B,old","devices":{},"blacklist":[]}'
js top hotspot_ssid "A}B,new"
content=$(cat "$HNC_TEST_DIR/data/rules.json")
assert_contains "$content" '"hotspot_ssid":"A}B,new"' && \
    assert_contains "$content" '"blacklist":[]' && \
    assert_json_valid "$HNC_TEST_DIR/data/rules.json" && test_pass

test_start "device update preserves comma and brace in string field"
seed_rules '{"version":1,"devices":{"aa:bb:cc:dd:ee:ff":{"note":"old,value}x","down_mbps":8}},"blacklist":[]}'
js device aa:bb:cc:dd:ee:ff note "new,value}x"
content=$(cat "$HNC_TEST_DIR/data/rules.json")
assert_contains "$content" '"note":"new,value}x"' && \
    assert_contains "$content" '"down_mbps":8' && \
    assert_json_valid "$HNC_TEST_DIR/data/rules.json" && test_pass

test_start "device insert quotes IP-like strings"
seed_rules '{"version":1,"devices":{},"blacklist":[]}'
js device aa:bb:cc:dd:ee:ff ip 192.168.43.5
content=$(cat "$HNC_TEST_DIR/data/rules.json")
assert_contains "$content" '"ip": "192.168.43.5"' && \
    assert_json_valid "$HNC_TEST_DIR/data/rules.json" && test_pass

test_start "device update preserves escaped quote in old string"
seed_rules '{"version":1,"devices":{"aa:bb:cc:dd:ee:ff":{"note":"Bob\"s,old","down_mbps":8}},"blacklist":[]}'
js device aa:bb:cc:dd:ee:ff note 'Bob"s,new'
content=$(cat "$HNC_TEST_DIR/data/rules.json")
assert_contains "$content" '"note":"Bob\"s,new"' && \
    assert_contains "$content" '"down_mbps":8' && \
    assert_json_valid "$HNC_TEST_DIR/data/rules.json" && test_pass

# ═══ hotfix18.1 remaining JSON writer regression tests ══════════
test_start "bl_add/bl_del keep blacklist valid when other arrays contain brackets"
seed_rules '{"version":1,"devices":{},"blacklist":["aa:bb:cc:dd:ee:01"],"whitelist":["not]blacklist"]}'
js bl_add aa:bb:cc:dd:ee:02
js bl_del aa:bb:cc:dd:ee:01
content=$(cat "$HNC_TEST_DIR/data/rules.json")
assert_not_contains "$content" 'ee:01' && \
    assert_contains "$content" 'ee:02' && \
    assert_contains "$content" 'not]blacklist' && \
    assert_json_valid "$HNC_TEST_DIR/data/rules.json" && test_pass

test_start "device_remove handles braces and commas inside device string values"
seed_rules '{"version":1,"devices":{"aa:bb:cc:dd:ee:01":{"note":"a,b}c","down_mbps":8},"aa:bb:cc:dd:ee:02":{"down_mbps":2}},"blacklist":[]}'
js device_remove aa:bb:cc:dd:ee:01
content=$(cat "$HNC_TEST_DIR/data/rules.json")
assert_not_contains "$content" 'ee:01' && \
    assert_contains "$content" 'ee:02' && \
    assert_json_valid "$HNC_TEST_DIR/data/rules.json" && test_pass

test_start "json_set_batch preserves comma and brace in value (auto types)"
seed_rules '{"version":1,"devices":{},"blacklist":[]}'
HNC="$HNC_TEST_DIR" sh "$HNC_REPO_ROOT/bin/json_set_batch.sh" device aa:bb:cc:dd:ee:ff note 'a,b}c' ip 192.168.43.5 n 7
content=$(cat "$HNC_TEST_DIR/data/rules.json")
assert_contains "$content" '"note": "a,b}c"' && \
    assert_contains "$content" '"ip": "192.168.43.5"' && \
    assert_contains "$content" '"n": 7' && \
    assert_json_valid "$HNC_TEST_DIR/data/rules.json" && test_pass

# v5.11: 下面两条原写法是 `assert_json_valid ... || test_fail "..."` 然后继续往下跑。
# assert 失败时自己已经 test_fail 一次, 而 test_fail 会 teardown(rm -rf 整个测试目录),
# 于是后续再报 "file does not exist" —— 这是测试自身的假象, 不是产品删掉了用户文件。
# 改成函数 + 首个失败即 return, 并补"逐字节往返"断言, 锁住反斜杠个数
# (旧断言只看 JSON 是否合法, 抓不到 hnc_json 经 awk -v 吃掉模板名反斜杠的 bug)。
# 输入 '...s\\TV' 是单引号字面量 = 2 个反斜杠, JSON 里应是 4 个。
t_names_special() {
    NF="$HNC_TEST_DIR/data/device_names.json"
    js name_set aa:bb:cc:dd:ee:ff '客厅,电视}Bob"s\\TV'
    assert_exit_zero $? "name_set should succeed" || return 1
    assert_json_valid "$NF" "device_names invalid after name_set" || return 1
    assert_contains "$(cat "$NF")" '"客厅,电视}Bob\"s\\\\TV"' "name should be JSON-escaped exactly once" || return 1
    val=$(js name_get aa:bb:cc:dd:ee:ff)
    assert_eq '客厅,电视}Bob"s\\TV' "$val" "name should round-trip byte-for-byte" || return 1
    js name_del aa:bb:cc:dd:ee:ff
    assert_exit_zero $? "name_del should succeed" || return 1
    assert_not_contains "$(cat "$NF")" 'aa:bb:cc:dd:ee:ff' || return 1
    assert_json_valid "$NF" || return 1
}
test_start "name_set/name_del handle comma brace quote and backslash"
t_names_special && test_pass

t_tpl_special() {
    TF="$HNC_TEST_DIR/data/templates.json"
    js tpl_set '游戏,严格}Bob"s\\profile' 1 2 3 4 5
    assert_exit_zero $? "tpl_set should succeed" || return 1
    assert_json_valid "$TF" "templates invalid after tpl_set" || return 1
    assert_contains "$(cat "$TF")" '"游戏,严格}Bob\"s\\\\profile": {' "template key must keep both backslashes" || return 1
    js tpl_del '游戏,严格}Bob"s\\profile'
    assert_exit_zero $? "tpl_del should succeed" || return 1
    assert_not_contains "$(cat "$TF")" 'down_mbps' || return 1
    assert_json_valid "$TF" || return 1
}
test_start "tpl_set/tpl_del handle special template names"
t_tpl_special && test_pass

t_tpl_distinct() {
    local file="$HNC_TEST_DIR/data/templates.json" name
    name=$(printf 'A-设备\001\005\011\012\013\015\020\036\037Z')
    js tpl_set "$name" 5 4 3 2 1 || { test_fail "清理控制字符后未能保存模板"; return 1; }
    js tpl_set 'A设备Z' 1 1 1 1 1 || { test_fail "未能保存第二份模板"; return 1; }
    assert_json_valid "$file" &&
        assert_contains "$(cat "$file")" '"A-设备Z"' &&
        assert_contains "$(cat "$file")" '"A设备Z"' || return 1
    js tpl_del "$name" || { test_fail "未能删除第一份模板"; return 1; }
    assert_not_contains "$(cat "$file")" '"A-设备Z"' &&
        assert_contains "$(cat "$file")" '"A设备Z"' || return 1
    js tpl_del 'A设备Z' || { test_fail "未能删除第二份模板"; return 1; }
}
test_start "模板名只清除控制字符，连字符不同的两份模板可独立修改和删除"
t_tpl_distinct && test_pass

# v5.11 回归: 模板名含字面量 `\n`(反斜杠+n)。旧 hnc_json 经 awk -v 把它变成真换行:
# tpl_set 被 guard 拒写后回落 legacy 写入成功, tpl_del 却在 hnc_json 里匹配不到 → rc=0 但删不掉。
t_tpl_backslash_n() {
    TF="$HNC_TEST_DIR/data/templates.json"
    js tpl_set 'a\nb' 1 2 3 4 5
    assert_exit_zero $? "tpl_set should succeed" || return 1
    assert_contains "$(cat "$TF")" '"a\\nb": {' "key must be literal backslash-n" || return 1
    js tpl_del 'a\nb'
    assert_exit_zero $? "tpl_del should succeed" || return 1
    assert_not_contains "$(cat "$TF")" 'down_mbps' "template must actually be deleted" || return 1
}
test_start "tpl_set/tpl_del handle literal backslash-n in template name"
t_tpl_backslash_n && test_pass
