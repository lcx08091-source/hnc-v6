#!/system/bin/sh
# 应用标记只有 63 个非零槽位。地址缺失不释放配置中的预留容量。
. "$HNC_REPO_ROOT/test/fixtures/tc_app_env.sh"

test_start "应用限速按正速率清单检查容量，超额不下发或拆旧树"
mock_setup
tc_app_bind "$HNC_TEST_DIR" 5 20Mbit
mac=02:12:20:30:40:50
echo 'ACTIVE:wlan2' > "$HNC_DIR/run/hnc_state"
echo '{"devices":{"02:12:20:30:40:50":{"mark_id":5,"limit_enabled":true,"down_mbps":20}}}' > "$HNC_DIR/data/rules.json"
echo '{"02:12:20:30:40:50":{"ip":"192.168.43.55","online":true,"iface":"wlan2"}}' > "$HNC_DIR/data/devices.json"
flat="$HNC_DIR/data/app_limits.flat"
targets="$HNC_DIR/run/ip_app_map.flat"
slots="$HNC_DIR/run/app_limits.slots.sig"
plan="$HNC_DIR/bin/tc_restore_plan.sh"
apply="$HNC_DIR/bin/apply_app_limits.sh"
check_app_limit_capacity() {
    for n in 62 63; do
        awk -v m="$mac" -v n="$n" 'BEGIN {for(i=1;i<=n;i++) print m,"item" i,2}' > "$flat"
        sh "$plan" - --app-limits > "$HNC_DIR/list" && [ "$(wc -l < "$HNC_DIR/list")" = "$n" ] || return 1
    done
    echo "203.0.113.18 item63 $mac" > "$targets"
    sh "$apply" >/dev/null 2>&1 && grep -q ' item63 1 2000$' "$slots" || return 1
    cp "$slots" "$HNC_DIR/before" || return 1
    echo "$mac item64 2" >> "$flat"
    for target in absent last; do
        : > "$targets"
        [ "$target" = absent ] || echo "203.0.113.18 item64 $mac" > "$targets"
        : > "$MOCK_LOG"
        rc=0
        sh "$apply" >/dev/null 2>&1 || rc=$?
        [ "$rc" = 14 ] && cmp -s "$slots" "$HNC_DIR/before" || return 1
        if grep -Eq '^tc\|(class|filter|qdisc) (del|add|change|replace) ' "$MOCK_LOG"; then return 1; fi
        if sh "$plan" - --app-limits > "$HNC_DIR/list" || [ -s "$HNC_DIR/list" ]; then return 1; fi
    done
    # 同时存在 JSON 和 flat 时也不能让第 64 条通过。把最后一条停用后，
    # JSON 仍有 64 行，63 条正速率规则应当恢复。
    for last in 2 0; do
        awk -v m="$mac" -v rate="$last" 'BEGIN {
            printf "{\"version\":1,\"items\":["
            for(i=1;i<=64;i++) printf "%s{\"mac\":\"%s\",\"app_id\":\"item%d\",\"down_mbps\":%d}",(i==1?"":","),m,i,(i==64?rate:2)
            print "]}"
        }' > "$HNC_DIR/data/app_limits.json" || return 1
        if [ "$last" = 2 ]; then
            if sh "$plan" - --app-limits > "$HNC_DIR/list" || [ -s "$HNC_DIR/list" ]; then return 1; fi
        fi
    done
    head -n 63 "$flat" > "$HNC_DIR/list" && cp "$HNC_DIR/list" "$flat" &&
        sh "$plan" - --app-limits > "$HNC_DIR/check" && cmp -s "$flat" "$HNC_DIR/check"
}
if check_app_limit_capacity; then test_pass
else test_fail "容量边界或超额拒绝不符合预期，目标=$target，退出码=$rc"; fi
mock_teardown
