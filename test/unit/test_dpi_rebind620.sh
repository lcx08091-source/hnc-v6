#!/system/bin/sh
if ! command -v test_start >/dev/null 2>&1; then
    exec sh "$(cd "$(dirname "$0")/.." && pwd)/run_all.sh" "unit/$(basename "$0" .sh)"
fi
# 私有目录与假进程表。旧脚本中的信号和脱管启动也只到桩为止。
rb_seed() {
    RB="$HNC_TEST_DIR/rb"
    mkdir -p "$RB/run" "$RB/bin" "$RB/logs" "$RB/data" "$RB/etc" "$RB/proc/90000000"
    for f in dpi_rebind.sh hnc_json json_guard.sh; do
        cp "$HNC_REPO_ROOT/bin/$f" "$RB/bin/$f"
    done
    cat > "$RB/bin/hnc_env.sh" <<'ENV'
HNC_PROC_ROOT="$HNC_DIR/proc"
export HNC_PROC_ROOT
kill() { echo "signal $*" >> "$HNC_DIR/forbidden"; return 1; }
nohup() { echo "start $*" >> "$HNC_DIR/forbidden"; return 1; }
pidof() { return 1; }
ENV
    cat > "$RB/bin/hnc_dpid" <<'CLIENT'
#!/bin/sh
echo "$*" >> "$HNC_DIR/client"
echo "DPI_REBIND=service_unavailable"
exit 1
CLIENT
    cp "$RB/bin/hnc_dpid" "$RB/bin/hnc_launcher"
    chmod 755 "$RB/bin/hnc_dpid" "$RB/bin/hnc_launcher"
    echo 'direct' > "$RB/run/dpid_launcher.choice"
    echo '90000000' > "$RB/run/dpid.pid"
    echo 'hnc_dpid' > "$RB/proc/90000000/comm"
    printf '/another/bin/hnc_dpid\000' > "$RB/proc/90000000/cmdline"
    echo 'guard' > "$RB/run/dpid.crashflag"
    echo '{"test":42}' > "$RB/run/dpi_state.json"
    echo 'ap0' > "$RB/run/hotspot_iface"
    echo '{"iface":"ap0","disable_capture":true,"snaplen":1600,"future":{"iface":"other"}}' > "$RB/etc/dpi_config.json"
}
rb_run() {
    HNC_DIR="$RB" HNC="$RB" HNC_TEST_MODE=1 MODDIR="$RB" sh "$RB/bin/dpi_rebind.sh" "$@"
}
rb_unchanged() {
    [ "$(cat "$RB/run/dpid.crashflag")" = guard ] &&
    [ "$(cat "$RB/run/dpi_state.json")" = '{"test":42}' ] &&
    [ "$(cat "$RB/run/dpid_launcher.choice")" = direct ] &&
    [ "$(cat "$RB/run/dpid.pid")" = 90000000 ] &&
    [ "$(cat "$RB/run/hotspot_iface")" = ap0 ] &&
    [ ! -f "$RB/forbidden" ]
}
test_start "dpi-rebind: 服务选择 direct，即使 launcher 可执行也不能越权启动、发信号或谎报已重绑"
rb_seed
out=$(rb_run ap1); rc=$?
[ "$rc" -ne 0 ] && rb_unchanged && grep -q -- '-manual-rebind ap1' "$RB/client" &&
    echo "$out" | grep -q 'DPI_CONFIG=saved target=ap1' &&
    echo "$out" | grep -q 'DPI_REBIND=service_unavailable' &&
    grep -q '"disable_capture":true' "$RB/etc/dpi_config.json" &&
    grep -q '"future":{"iface":"other"}' "$RB/etc/dpi_config.json" &&
    test_pass || test_fail "rc=$rc $out"

test_start "dpi-rebind: 内核不支持的接口不能破坏配置"
rb_seed
cp "$RB/etc/dpi_config.json" "$RB/before"
failed=0
for bad in 'ap0:1' 'abcdefghijklmno1' '..' '-x' 'ap/1' 'ap0
ap1'; do
    rb_run "$bad" >/dev/null 2>&1 && failed=1
done
[ "$failed" = 0 ] && cmp -s "$RB/before" "$RB/etc/dpi_config.json" && rb_unchanged &&
    [ ! -f "$RB/client" ] && test_pass || test_fail "invalid interface accepted"

test_start "dpi-rebind: 规则重载只通知现有采集器，拒绝符号链接和目录"
rb_seed
cp "$RB/etc/dpi_config.json" "$RB/before"
rb_run --rules-reload ap1 >/dev/null && [ -s "$RB/run/dpi_rules.reload" ] &&
    rm "$RB/run/dpi_rules.reload" && ln -s "$RB/before" "$RB/run/dpi_rules.reload" &&
    ! rb_run --rules-reload >/dev/null 2>&1 && [ -L "$RB/run/dpi_rules.reload" ] &&
    cmp -s "$RB/before" "$RB/etc/dpi_config.json" && [ ! -f "$RB/client" ] &&
    rb_unchanged && test_pass || test_fail "reload crossed ownership boundary"

test_start "dpi-rebind: 热点固定项只更新顶层，keep-config 和 reload 互不干扰"
rb_seed
echo '{"hotspot_iface":"ap2","nested":{"hotspot_iface":"trap"}}' > "$RB/data/rules.json"
rb_run auto >/dev/null
cp "$RB/etc/dpi_config.json" "$RB/before"
rb_run --keep-config ap1 >/dev/null
cmp -s "$RB/before" "$RB/etc/dpi_config.json" &&
    grep -q '"iface":"ap2"' "$RB/before" &&
    grep -q -- '-manual-rebind ap2' "$RB/client" &&
    grep -q -- '-manual-rebind ap1' "$RB/client" && rb_unchanged &&
    test_pass || test_fail "keep or pinned target lost"

test_start "dpi-rebind: 并发提交不允许后一个写入目标接口"
rb_seed
cp "$RB/etc/dpi_config.json" "$RB/before"
if command -v flock >/dev/null 2>&1; then
    (exec 7>>"$RB/run/dpi_rebind.lock"; flock -n -x 7 7>&7 || exit 2
     rb_run ap1 >"$RB/result"; [ "$?" -ne 0 ]) &&
        cmp -s "$RB/before" "$RB/etc/dpi_config.json" && [ ! -f "$RB/client" ] &&
        rb_unchanged && test_pass || test_fail "contended lock mutated state"
else
    test_skip "flock unavailable"
fi

test_start "dpi-rebind: 无外部 flock 的 ROM 可以恢复中断的目录锁"
rb_seed
mkdir "$RB/min"
for x in mkdir rmdir rm stat date; do
    ln -s "$(command -v "$x")" "$RB/min/$x"
done
echo 'PATH="$HNC_DIR/min"; export PATH' >> "$RB/bin/hnc_env.sh"
guard="$RB/run/dpi_rebind.lock.d"
mkdir "$guard" "$guard/owner.90000000"
rb_run --keep-config auto >"$RB/recovery.out"
[ ! -d "$guard" ] && grep -q 'service_unavailable' "$RB/recovery.out" &&
    [ -e "$RB/client" ] && rb_unchanged &&
    test_pass || test_fail "dead owner prevented retry"

test_start "dpi-rebind: 旧版客户端退出 2，明确拒绝且不改运行状态"
rb_seed
echo '#!/bin/sh
exit 2' > "$RB/bin/hnc_dpid"
out=$(rb_run --keep-config auto); rc=$?
[ "$rc" -ne 0 ] && echo "$out" | grep -q 'DPI_REBIND=unsupported' &&
    rb_unchanged && test_pass || test_fail "$out"

test_start "dpi-rebind: 配置校验失败不向采集器发送通知"
rb_seed
echo '{"disable_capture":true,"iface":' > "$RB/etc/dpi_config.json"
cp "$RB/etc/dpi_config.json" "$RB/before"
out=$(rb_run ap1 2>/dev/null); rc=$?
[ "$rc" -ne 0 ] && [ ! -f "$RB/client" ] && rb_unchanged &&
    cmp -s "$RB/before" "$RB/etc/dpi_config.json" &&
    test_pass || test_fail "helper bypassed config validation $out"
