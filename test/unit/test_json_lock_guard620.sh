#!/system/bin/sh
# 在独立目录调用真实 hnc_json 写入。清理已确认的旧写者后无需休眠。
for state in dead stale_guard; do
    test_start "JSON 锁接管无需再等一个轮询周期 ($state)"
    (
        HNC=$HNC_TEST_DIR
        export HNC
        p="$HNC/run/json.lock"
        mkdir "$p" && echo 99999999 > "$p/pid" || exit 1
        if [ "$state" = stale_guard ]; then
            mkdir "$p.reclaim" && touch -t 200101010000 "$p.reclaim" || exit 1
        fi
        echo '{"devices":{}}' > "$HNC/data/rules.json"
        sh -c '
            usleep() { echo pause >> "$HNC/run/pauses"; }
            sleep() { echo pause >> "$HNC/run/pauses"; }
            . "$0"
        ' "$HNC_REPO_ROOT/bin/hnc_json" set-top "$HNC/data/rules.json" recovered yes str || exit 1
        [ ! -e "$p" ] && [ ! -e "$p.reclaim" ] &&
            grep -Eq '"recovered"[[:space:]]*:[[:space:]]*"yes"' "$HNC/data/rules.json" || exit 1
        if [ -s "$HNC/run/pauses" ]; then wc -l "$HNC/run/pauses"; exit 1; fi
    ) && test_pass || test_fail "接管旧锁后延迟重试、配置没有写入或目录残留"
done
