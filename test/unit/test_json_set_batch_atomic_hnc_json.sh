#!/system/bin/sh
# hotfix19.6 regression test: json_set_batch uses hnc_json set-device-batch atomically
set -eu
DIR="${TMPDIR:-/tmp}/hnc_test_batch_$$"
mkdir -p "$DIR/bin" "$DIR/data" "$DIR/run" "$DIR/backups"
cp "$(dirname "${HNC_TEST_FILE:-${BASH_SOURCE:-$0}}")/../../bin/hnc_json" "$DIR/bin/hnc_json"
cp "$(dirname "${HNC_TEST_FILE:-${BASH_SOURCE:-$0}}")/../../bin/json_set_batch.sh" "$DIR/bin/json_set_batch.sh"
chmod 755 "$DIR/bin/hnc_json" "$DIR/bin/json_set_batch.sh"
cat > "$DIR/data/rules.json" <<'JSON'
{"version":1,"whitelist_mode":false,"devices":{},"blacklist":[],"whitelist":[]}
JSON
export HNC="$DIR"
export RULES="$DIR/data/rules.json"
export HNC_JSON="$DIR/bin/hnc_json"
export HNC_TEST_MODE=1
MAC="aa:bb:cc:dd:ee:ff"
sh "$DIR/bin/json_set_batch.sh" device "$MAC" nickname 'Phone, with } brace' note 'quote " and slash \\ 中文' down_mbps 1.5 limit_enabled true
sh "$DIR/bin/hnc_json" validate "$RULES"
NICK=$(sh "$DIR/bin/hnc_json" get-device "$RULES" "$MAC" nickname)
NOTE=$(sh "$DIR/bin/hnc_json" get-device "$RULES" "$MAC" note)
DN=$(sh "$DIR/bin/hnc_json" get-device "$RULES" "$MAC" down_mbps)
LE=$(sh "$DIR/bin/hnc_json" get-device "$RULES" "$MAC" limit_enabled)
echo "$NICK" | grep -q 'Phone, with } brace'
echo "$NOTE" | grep -q 'quote'
[ "$DN" = "1.5" ]
[ "$LE" = "true" ]

# v5.11 回归: 值里含换行。旧实现把 k/v/type 按行写临时文件再读回, 换行会把三元组
# 切错位(这里会变成 7 个参数 → set-device-batch 报错; 构造得巧还能写错字段)。
NL_VAL=$(printf 'x\ny')
sh "$DIR/bin/json_set_batch.sh" device "$MAC" note "$NL_VAL" down_mbps 2 || {
  echo "[FAIL] json_set_batch rejected a value containing newline" >&2; exit 1; }
sh "$DIR/bin/hnc_json" validate "$RULES"
NOTE2=$(sh "$DIR/bin/hnc_json" get-device "$RULES" "$MAC" note)
DN2=$(sh "$DIR/bin/hnc_json" get-device "$RULES" "$MAC" down_mbps)
[ "$NOTE2" = '"x\ny"' ] || { echo "[FAIL] newline value not stored as JSON \\n: $NOTE2" >&2; exit 1; }
[ "$DN2" = "2" ] || { echo "[FAIL] down_mbps misaligned: $DN2" >&2; exit 1; }
# 普通分配不能清零。释放要求 MAC、旧编号、目标文档摘要三者一致。
release_snapshot() {
    sum=$(sha256sum "$RULES") || exit 1
    printf '%s\n' "$sum" | cut -d' ' -f1
}
reject_release() {
    cp "$RULES" "$DIR/before"
    if sh "$DIR/bin/json_set_batch.sh" "$@" >"$DIR/reject" 2>&1; then
        echo "[FAIL] unexpected successful release: $1" >&2
        exit 1
    fi
    cmp "$RULES" "$DIR/before" || exit 1
}
other=aa:bb:cc:dd:ee:02
cat > "$RULES" <<'JSON'
{"devices":{"AA:BB:CC:DD:EE:FF":{"mark_id":6,"delay_ms":25,"custom":{"mark_id":6}},"aa:bb:cc:dd:ee:02":{"mark_id":9}}}
JSON
rev=$(release_snapshot)
reject_release device "$MAC" delay_ms 0 mark_id 0
reject_release release-device "$MAC" 7 "$rev" mark_id 0
reject_release release-device "$other" 6 "$rev" mark_id 0
reject_release release-device "$MAC" 6 "$rev" mark_id 0 mark_id 8
reject_release release-device "$MAC" 6 "$rev" mark_id 9
reject_release release-device "$MAC" 6 "$rev" delay_ms 0
reject_release release-device aa:bb:cc:dd:ee:99 6 "$rev" mark_id 0
sh "$DIR/bin/json_set_batch.sh" device "$MAC" delay_ms 33
reject_release release-device "$MAC" 6 "$rev" mark_id 0 delay_ms 0
rev=$(release_snapshot)
sh "$DIR/bin/json_set_batch.sh" release-device "$MAC" 6 "$rev" mark_id 0 delay_ms 0
[ "$(sh "$HNC_JSON" get-device "$RULES" "$MAC" mark_id)" = 0 ]
[ "$(sh "$HNC_JSON" get-device "$RULES" "$MAC" delay_ms)" = 0 ]
[ "$(sh "$HNC_JSON" get-device "$RULES" "$other" mark_id)" = 9 ]
grep -Fq '"custom":{"mark_id":6}' "$RULES"
reject_release release-device "$MAC" 6 "$(release_snapshot)" mark_id 0
cat > "$RULES" <<'JSON'
{"devices":{"aa:bb:cc:dd:ee:ff":{"mark_id":6},"aa:bb:cc:dd:ee:02":{"mark_id":6}}}
JSON
reject_release release-device "$MAC" 6 "$(release_snapshot)" mark_id 0
[ ! -e "$DIR/run/json.lock" ]
echo "guarded release: OK"
rm -rf "$DIR"
echo "test_json_set_batch_atomic_hnc_json: OK"
