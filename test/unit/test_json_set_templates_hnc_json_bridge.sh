#!/system/bin/sh
# hotfix19.8 regression test: templates.json tpl_set/tpl_del use hnc_json object-key JSON safely
set -eu
DIR="${TMPDIR:-/tmp}/hnc_test_templates_$$"
mkdir -p "$DIR/bin" "$DIR/data" "$DIR/run" "$DIR/backups"
cp "$(dirname "${HNC_TEST_FILE:-${BASH_SOURCE:-$0}}")/../../bin/hnc_json" "$DIR/bin/hnc_json"
cp "$(dirname "${HNC_TEST_FILE:-${BASH_SOURCE:-$0}}")/../../bin/json_set.sh" "$DIR/bin/json_set.sh"
cp "$(dirname "${HNC_TEST_FILE:-${BASH_SOURCE:-$0}}")/../../bin/json_guard.sh" "$DIR/bin/json_guard.sh" 2>/dev/null || true
chmod 755 "$DIR/bin/hnc_json" "$DIR/bin/json_set.sh" "$DIR/bin/json_guard.sh" 2>/dev/null || true
export HNC="$DIR"
export HNC_JSON="$DIR/bin/hnc_json"
export HNC_TEST_MODE=1

TPL='Game, } quote " slash \\ 中文'
sh "$DIR/bin/json_set.sh" tpl_set "$TPL" 50 20 30 5 0.5
sh "$DIR/bin/hnc_json" validate "$DIR/data/templates.json"
RAW=$(sh "$DIR/bin/hnc_json" get-object-key "$DIR/data/templates.json" "$TPL")
echo "$RAW" | grep -q '"down_mbps":50'
echo "$RAW" | grep -q '"up_mbps":20'
echo "$RAW" | grep -q '"delay_ms":30'
echo "$RAW" | grep -q '"jitter_ms":5'
echo "$RAW" | grep -q '"loss_pct":0.5'
case "$RAW" in
  \{*) : ;;
  *) echo "template value should be JSON object, got: $RAW" >&2; exit 1 ;;
esac

# Updating an ordinary template should replace the object, not stringify it.
sh "$DIR/bin/json_set.sh" tpl_set normal 10 4 0 0 0
sh "$DIR/bin/json_set.sh" tpl_set normal 11 5 1 2 0
sh "$DIR/bin/hnc_json" validate "$DIR/data/templates.json"
RAW2=$(sh "$DIR/bin/hnc_json" get-object-key "$DIR/data/templates.json" normal)
echo "$RAW2" | grep -q '"down_mbps":11'
echo "$RAW2" | grep -q '"up_mbps":5'
if echo "$RAW2" | grep -q '"down_mbps":10'; then
  echo "template update left stale value" >&2
  exit 1
fi

sh "$DIR/bin/json_set.sh" tpl_del "$TPL"
sh "$DIR/bin/hnc_json" validate "$DIR/data/templates.json"
if sh "$DIR/bin/hnc_json" get-object-key "$DIR/data/templates.json" "$TPL" >/dev/null 2>&1; then
  echo "tpl_del failed to remove key" >&2
  exit 1
fi
# Deleting a missing key must remain a valid no-op.
sh "$DIR/bin/json_set.sh" tpl_del "$TPL"
sh "$DIR/bin/hnc_json" validate "$DIR/data/templates.json"
# 恢复使用的编码器会把部分字符写成 Unicode 转义。比较解码后的键，
# 同时验证普通中文、代理对、看似转义的名称和数值形式的名称。
file="$DIR/data/templates.json"
cat > "$file" <<'JSON'
{"A\u0026B":1,"Au0026B":2,"\u4e2d\u6587":3,"\ud840\udc00":4,"01":5,"1":6}
JSON
get_tpl() { sh "$DIR/bin/hnc_json" get-object-key "$file" "$1"; }
[ "$(get_tpl 'A&B')" = 1 ] && [ "$(get_tpl 'Au0026B')" = 2 ] || exit 1
[ "$(get_tpl '中文')" = 3 ] && [ "$(get_tpl '𠀀')" = 4 ] || exit 1
[ "$(get_tpl 01)" = 5 ] && [ "$(get_tpl 1)" = 6 ] || exit 1
sh "$DIR/bin/json_set.sh" tpl_del Au0026B
[ "$(get_tpl 'A&B')" = 1 ]
if get_tpl Au0026B; then exit 1; else [ "$?" = 3 ]; fi
sh "$DIR/bin/json_set.sh" tpl_set 'A&B' 1.25 0
get_tpl 'A&B' | grep -q '"down_mbps":1.25'
sh "$DIR/bin/json_set.sh" tpl_del 'A&B'
if get_tpl 'A&B'; then exit 1; else [ "$?" = 3 ]; fi
[ "$(get_tpl '中文')" = 3 ]
# 转义跨越读取缓存边界时，仍须只改目标；嵌套字符串内的同名文本保持不变。
awk 'BEGIN { printf "{\"pad\":\"";for(i=0;i<16369;i++)printf "z";printf "\",\"A\\u0026B\":3,\"Au0026B\":4,\"nested\":{\"A\\u0026B\":9}}\n" }' > "$file"
[ "$(get_tpl 'A&B')" = 3 ]
sh "$DIR/bin/json_set.sh" tpl_del 'A&B'
[ "$(get_tpl Au0026B)" = 4 ]
[ "$(get_tpl nested)" = '{"A\u0026B":9}' ]
for op in tpl_set tpl_del; do
    printf '%s\n' '{"A\u0026B":{},"A&B":{}}' > "$file"
    cp "$file" "$DIR/original"
    if sh "$DIR/bin/json_set.sh" "$op" 'A&B' 2 >/dev/null 2>&1; then exit 1; fi
    cmp "$file" "$DIR/original"
done
rm -rf "$DIR"
echo "test_json_set_templates_hnc_json_bridge: OK"
