#!/system/bin/sh
# v5.18: hnc_offload_guard.sh —— tether offload 旁路自动兜底(auto/on/off + 迟滞)

GSCRIPT="$HNC_REPO_ROOT/bin/hnc_offload_guard.sh"

gseed() {
    mkdir -p "$HNC_TEST_DIR/data" "$HNC_TEST_DIR/run" "$HNC_TEST_DIR/logs" "$HNC_TEST_DIR/bin" \
             "$HNC_TEST_DIR/sysnet/wlan2" "$HNC_TEST_DIR/stub"
    rm -f "$HNC_TEST_DIR/run/offload_guard"* 2>/dev/null
    echo "ACTIVE:wlan2" > "$HNC_TEST_DIR/run/hnc_state"
    echo 7 > "$HNC_TEST_DIR/sysnet/wlan2/ifindex"
    _rules=$1
    [ -n "$_rules" ] || _rules='{"devices":{"aa:bb:cc:00:00:01":{"mark_id":1,"limit_enabled":true,"down_mbps":5}}}'
    printf '%s\n' "$_rules" > "$HNC_TEST_DIR/data/rules.json"
    echo IDLE > "$HNC_TEST_DIR/check_state"
    : > "$HNC_TEST_DIR/ipc.log"
    {
        printf '#!%s\n' "${HNC_TEST_SH:-/system/bin/sh}"
        cat <<'STUB'
echo "$*" >> "$HNC_DIR/ipc.log"
case "$1" in
    OFFLOAD_DISABLE_GLOBAL|OFFLOAD_RESTORE_GLOBAL) echo "OK:OK" ;;
    *) echo OK ;;
esac
exit 0
STUB
    } > "$HNC_TEST_DIR/bin/hnc_ipc"
    chmod +x "$HNC_TEST_DIR/bin/hnc_ipc"
    # tc 桩: 默认看不到 mirred(pref 1 空闲)
    {
        printf '#!%s\n' "${HNC_TEST_SH:-/system/bin/sh}"
        cat <<'STUB'
[ -f "$HNC_DIR/tc_show" ] && cat "$HNC_DIR/tc_show"
exit 0
STUB
    } > "$HNC_TEST_DIR/stub/tc"
    chmod +x "$HNC_TEST_DIR/stub/tc"
}
grun() {
    HNC_TEST_MODE=1 HNC_DIR="$HNC_TEST_DIR" HNC_SYS_NET="$HNC_TEST_DIR/sysnet" TC_BIN="$HNC_TEST_DIR/stub/tc" \
    HNC_GUARD_CHECK_CMD="cat $HNC_TEST_DIR/check_state" PATH="$HNC_TEST_DIR/stub:$PATH" \
        sh "$GSCRIPT" "$@" 2>/dev/null
}
gstatus() { grep -o "\"$1\":[^,}]*" "$HNC_TEST_DIR/run/offload_guard.json" 2>/dev/null | head -n1 | sed 's/^[^:]*://; s/"//g'; }

# v5.33: 旧键 clsact_bpf_enabled 由 post-fs-data 开机迁移后删除, guard 不再兼容(只有旧键 = auto)
test_start "offload guard: mode resolution (default auto, old clsact_bpf_enabled ignored, explicit mode wins)"
gseed '{"devices":{}}'
m1=$(grun mode)
gseed '{"clsact_bpf_enabled":true}'
m2=$(grun mode)
gseed '{"clsact_bpf_enabled":true,"clsact_bpf_mode":"off"}'
m3=$(grun mode)
gseed '{"clsact_bpf_mode":"bogus"}'
m4=$(grun mode)
[ "$m1" = auto ] && [ "$m2" = auto ] && [ "$m3" = off ] && [ "$m4" = auto ] && test_pass || test_fail "m=$m1/$m2/$m3/$m4"

test_start "offload guard: auto + IDLE → no intervention, status written"
gseed
out=$(grun apply | tail -n1)
[ ! -s "$HNC_TEST_DIR/ipc.log" ] && [ "$(gstatus fallback_active)" = false ] && [ "$(gstatus mode)" = auto ] \
  && [ "$(gstatus offload_state)" = IDLE ] && echo "$out" | grep -q '"last_check":[1-9]' && test_pass || test_fail "out=$out ipc=$(cat "$HNC_TEST_DIR/ipc.log")"

test_start "offload guard: auto + CAPABLE + active policy → T+0 immediate slow-path suppression"
gseed
echo CAPABLE > "$HNC_TEST_DIR/check_state"
grun apply >/dev/null
[ "$(gstatus fallback_active)" = true ] && [ "$(gstatus slowpath)" = ok ] \
  && [ "$(grep -c OFFLOAD_DISABLE_GLOBAL "$HNC_TEST_DIR/ipc.log")" = 1 ] \
  && test_pass || test_fail "T+0 preempt failed: $(cat "$HNC_TEST_DIR/run/offload_guard.json")"

test_start "offload guard: auto + ACTIVE → force slow path, re-asserted while suppressed"
gseed
echo ACTIVE > "$HNC_TEST_DIR/check_state"
grun apply >/dev/null
fb1=$(gstatus fallback_active); since=$(gstatus since); sp=$(gstatus slowpath)
echo CAPABLE > "$HNC_TEST_DIR/check_state"   # 被我们压下去之后的样子
grun apply >/dev/null
n=$(grep -c OFFLOAD_DISABLE_GLOBAL "$HNC_TEST_DIR/ipc.log")
[ "$fb1" = true ] && [ "$sp" = ok ] && [ "$since" -gt 0 ] 2>/dev/null && [ "$n" = 2 ] \
  && [ "$(gstatus fallback_active)" = true ] && [ "$(gstatus since)" = "$since" ] \
  && ! grep -q RESTORE "$HNC_TEST_DIR/ipc.log" && test_pass || test_fail "fb1=$fb1 sp=$sp since=$since n=$n"

test_start "offload guard: hysteresis — restore after 3 missing-interface ticks without reapplying offline limits"
gseed
echo ACTIVE > "$HNC_TEST_DIR/check_state"
grun apply >/dev/null
rm -rf "$HNC_TEST_DIR/sysnet/wlan2"
grun apply >/dev/null; r1=$(grep -c RESTORE "$HNC_TEST_DIR/ipc.log")
grun apply >/dev/null; r2=$(grep -c RESTORE "$HNC_TEST_DIR/ipc.log")
grun apply >/dev/null; r3=$(grep -c RESTORE "$HNC_TEST_DIR/ipc.log")
[ "$r1" = 0 ] && [ "$r2" = 0 ] && [ "$r3" = 1 ] && [ "$(gstatus fallback_active)" = false ] \
  && ! grep -q "OFFLOAD_NOTIFY_LIMIT aa:bb:cc:00:00:01 1" "$HNC_TEST_DIR/ipc.log" && test_pass || test_fail "r=$r1/$r2/$r3"

test_start "offload guard: calm counter resets when hotspot comes back (no flapping)"
gseed
echo ACTIVE > "$HNC_TEST_DIR/check_state"
grun apply >/dev/null
echo NOMAP > "$HNC_TEST_DIR/check_state"; grun apply >/dev/null; grun apply >/dev/null
echo IDLE > "$HNC_TEST_DIR/check_state";  grun apply >/dev/null
echo NOMAP > "$HNC_TEST_DIR/check_state"; grun apply >/dev/null; grun apply >/dev/null
[ "$(grep -c RESTORE "$HNC_TEST_DIR/ipc.log")" = 0 ] && [ "$(gstatus fallback_active)" = true ] && test_pass || test_fail "$(cat "$HNC_TEST_DIR/ipc.log")"

test_start "offload guard: switching to off restores what auto applied"
gseed
echo ACTIVE > "$HNC_TEST_DIR/check_state"
grun apply >/dev/null
printf '{"clsact_bpf_mode":"off"}\n' > "$HNC_TEST_DIR/data/rules.json"
grun apply >/dev/null
[ "$(grep -c RESTORE "$HNC_TEST_DIR/ipc.log")" = 1 ] && [ "$(gstatus mode)" = off ] && [ "$(gstatus fallback_active)" = false ] \
  && grun apply >/dev/null && [ "$(grep -c RESTORE "$HNC_TEST_DIR/ipc.log")" = 1 ] && test_pass || test_fail "$(cat "$HNC_TEST_DIR/ipc.log")"

test_start "offload guard: on → always force slow path even when offload idle"
gseed '{"clsact_bpf_mode":"on"}'
grun apply >/dev/null
[ "$(grep -c OFFLOAD_DISABLE_GLOBAL "$HNC_TEST_DIR/ipc.log")" = 1 ] && [ "$(gstatus fallback_active)" = true ] \
  && [ "$(gstatus clsact)" = unavailable ] && test_pass || test_fail "$(cat "$HNC_TEST_DIR/run/offload_guard.json")"

test_start "offload guard: degrades silently without hnc_ipc / with NOMAP"
gseed
rm -f "$HNC_TEST_DIR/bin/hnc_ipc"
echo ACTIVE > "$HNC_TEST_DIR/check_state"
grun apply >/dev/null; rc=$?
sp=$(gstatus slowpath)
gseed
echo NOMAP > "$HNC_TEST_DIR/check_state"
grun apply >/dev/null
[ "$rc" = 0 ] && [ "$sp" = unavailable ] && [ ! -s "$HNC_TEST_DIR/ipc.log" ] && [ "$(gstatus fallback_active)" = false ] \
  && test_pass || test_fail "rc=$rc sp=$sp"

test_start "offload guard: clsact_wanted gate (pref 2 mirred decoupled OK, legacy pref 1 mirred skipped)"
gseed '{"clsact_bpf_mode":"on"}'
: > "$HNC_TEST_DIR/bin/hnc_clsact.o"
printf '#!%s\necho "{\\"ok\\":false,\\"bpf_filter\\":false}"\n' "${HNC_TEST_SH:-/system/bin/sh}" > "$HNC_TEST_DIR/bin/hnc_clsact_ctl"; chmod +x "$HNC_TEST_DIR/bin/hnc_clsact_ctl"
echo "filter protocol all pref 2 matchall chain 0 action order 1: mirred (Egress Redirect to device ifb0) stolen" > "$HNC_TEST_DIR/tc_show"
grun clsact_wanted wlan2; w_pref2=$?
echo "filter protocol all pref 1 matchall chain 0 action order 1: mirred (Egress Redirect to device ifb0) stolen" > "$HNC_TEST_DIR/tc_show"
grun clsact_wanted wlan2; w_mirred=$?
rm -f "$HNC_TEST_DIR/tc_show"
printf '{"clsact_bpf_mode":"auto"}
' > "$HNC_TEST_DIR/data/rules.json"
grun clsact_wanted wlan2; w_auto=$?
printf '{"clsact_bpf_mode":"off"}
' > "$HNC_TEST_DIR/data/rules.json"
grun clsact_wanted wlan2; w_off=$?
[ "$w_pref2" = 0 ] && [ "$w_mirred" = 1 ] && [ "$w_auto" = 1 ] && [ "$w_off" = 1 ] && test_pass || test_fail "pref2=$w_pref2 mirred=$w_mirred auto=$w_auto off=$w_off"

test_start "offload guard: on + pref1 held by mirred → clsact skipped, uninstall never called"
gseed '{"clsact_bpf_mode":"on"}'
: > "$HNC_TEST_DIR/bin/hnc_clsact.o"
printf '#!%s\necho "$*" >> "$HNC_DIR/ctl.log"\necho "{\\"ok\\":false,\\"bpf_filter\\":false}"\n' "${HNC_TEST_SH:-/system/bin/sh}" > "$HNC_TEST_DIR/bin/hnc_clsact_ctl"; chmod +x "$HNC_TEST_DIR/bin/hnc_clsact_ctl"
echo "mirred (Egress Redirect to device ifb0) stolen" > "$HNC_TEST_DIR/tc_show"
grun apply >/dev/null
printf '{"clsact_bpf_mode":"off"}\n' > "$HNC_TEST_DIR/data/rules.json"
grun apply >/dev/null
! grep -qE "install|uninstall" "$HNC_TEST_DIR/ctl.log" 2>/dev/null && grep -q 'skipped_pref1_mirred' "$HNC_TEST_DIR/logs/offload_guard.log" \
  && test_pass || test_fail "ctl=$(cat "$HNC_TEST_DIR/ctl.log" 2>/dev/null)"

# ── v5.33: 没有常驻循环(Go 看门狗调度); clsact 修复并进本脚本 ──

test_start "offload guard: daemon 子命令已删(回 usage), apply 不起任何后台进程"
gseed '{"clsact_bpf_mode":"auto"}'
timeout 10 env HNC_TEST_MODE=1 HNC_DIR="$HNC_TEST_DIR" HNC_SYS_NET="$HNC_TEST_DIR/sysnet" TC_BIN="$HNC_TEST_DIR/stub/tc" \
    HNC_GUARD_CHECK_CMD="cat $HNC_TEST_DIR/check_state" PATH="$HNC_TEST_DIR/stub:$PATH" \
    sh "$GSCRIPT" daemon >/dev/null 2>&1; rc=$?
HNC_GUARD_SPAWN_LOG="$HNC_TEST_DIR/spawn.log" grun apply >/dev/null 2>&1
if [ $rc -eq 4 ] && [ ! -f "$HNC_TEST_DIR/spawn.log" ] && [ ! -f "$HNC_TEST_DIR/run/offload_guard.pid" ] \
   && ! grep -qE 'ensure_daemon|offload_guard\.owner|while true' "$GSCRIPT"; then
    test_pass
else
    test_fail "daemon rc=$rc(应 4 = usage) spawn=$(cat "$HNC_TEST_DIR/spawn.log" 2>/dev/null)"
fi

test_start "offload guard: plan 跑一轮并打印「秒数 早醒条件」(Go 看门狗每轮调)"
gseed '{"clsact_bpf_mode":"auto"}'
out=$(grun plan | tail -n1)
echo "$out" | grep -qE '^[0-9]+ (none|hotspot|clients)$' && [ -f "$HNC_TEST_DIR/run/offload_guard.json" ] \
  && test_pass || test_fail "plan 输出 [$out]"

# 假 hnc_clsact_ctl: check 的结果由 $HNC_DIR/ctl_check 决定, 记下每次调用
mkctl() {
    echo '{"check_available":true,"ok":true,"reason_code":"ok","map_binding_verified":true,"bpf_map_readable":true,"ip_entries":0,"mac_entries":0,"downlink_stats_ok":true,"qdisc":true,"bpf_filter":true,"map":true,"egress_expected":true,"egress_filter":true,"egress_degraded":false,"mac_map":true,"stats_map":true}' > "$HNC_TEST_DIR/ctl_full"
    echo '{"check_available":true,"ok":false,"qdisc":true,"bpf_filter":false,"map":false,"egress_filter":false}' > "$HNC_TEST_DIR/ctl_none"
    cp "$HNC_TEST_DIR/ctl_none" "$HNC_TEST_DIR/ctl_check"
    : > "$HNC_TEST_DIR/bin/hnc_clsact.o"
    {
        printf '#!%s\n' "${HNC_TEST_SH:-/system/bin/sh}"
        cat <<'STUB'
echo "$*" >> "$HNC_DIR/ctl.log"
case "$1" in
    check)
        [ ! -e "$HNC_DIR/deny" ] || exit 3
        if [ -f "$HNC_DIR/custom" ]; then cat "$HNC_DIR/custom"; exit 0; fi
        idx=$(cat "$HNC_SYS_NET/$2/ifindex")
        [ ! -f "$HNC_DIR/change" ] || echo 123 > "$HNC_SYS_NET/$2/ifindex"
        sed "s/^{/{\"iface\":\"$2\",\"ifindex\":$idx,/" "$HNC_DIR/ctl_check" ;;
    install)
        [ ! -e "$HNC_DIR/drop" ] || exit 0
        if [ -e "$HNC_DIR/partial" ]; then
            echo '{"check_available":true,"ok":false,"qdisc":true,"bpf_filter":true,"map":true,"egress_expected":true,"egress_filter":false,"egress_degraded":true}' > "$HNC_DIR/ctl_check"
            exit 8
        fi
        cp "$HNC_DIR/ctl_full" "$HNC_DIR/ctl_check" ;;
    uninstall)
        [ ! -e "$HNC_DIR/fail_remove" ] || exit 3
        [ ! -e "$HNC_DIR/drop_remove" ] || exit 0
        cp "$HNC_DIR/ctl_none" "$HNC_DIR/ctl_check" ;;
    sync) cat >/dev/null; [ ! -e "$HNC_DIR/fail_sync" ] || exit 5 ;;
esac
exit 0
STUB
    } > "$HNC_TEST_DIR/bin/hnc_clsact_ctl"
    chmod +x "$HNC_TEST_DIR/bin/hnc_clsact_ctl"
    : > "$HNC_TEST_DIR/ctl.log"
}

test_start "offload guard: clsact_repair —— 状态全就不动, 不全就重装(on 模式)"
gseed '{"clsact_bpf_mode":"on"}'
mkctl
cp "$HNC_TEST_DIR/ctl_full" "$HNC_TEST_DIR/ctl_check"
r1=$(grun clsact_repair wlan2)
n1=$(grep -c install "$HNC_TEST_DIR/ctl.log")
cp "$HNC_TEST_DIR/ctl_none" "$HNC_TEST_DIR/ctl_check"
r2=$(grun clsact_repair wlan2; echo "rc=$?")
grep -q '^install wlan2' "$HNC_TEST_DIR/ctl.log" && n2=1 || n2=0
[ "$r1" = ok ] && [ "$n1" = 0 ] && echo "$r2" | grep -q '^installed' && echo "$r2" | grep -q 'rc=0' && [ "$n2" = 1 ] \
  && test_pass || test_fail "r1=$r1 n1=$n1 r2=[$r2] n2=$n2 ctl=$(cat "$HNC_TEST_DIR/ctl.log")"

test_start "offload guard: clsact_repair 守同一道闸门(auto 未兜底 / pref1 被 mirred 占用 → 不装)"
gseed '{"clsact_bpf_mode":"auto"}'
mkctl
cp "$HNC_TEST_DIR/ctl_none" "$HNC_TEST_DIR/ctl_check"
r1=$(grun clsact_repair wlan2)
gseed '{"clsact_bpf_mode":"on"}'
mkctl
cp "$HNC_TEST_DIR/ctl_none" "$HNC_TEST_DIR/ctl_check"
echo "mirred (Egress Redirect to device ifb0) stolen" > "$HNC_TEST_DIR/tc_show"
r2=$(grun clsact_repair wlan2)
rm -f "$HNC_TEST_DIR/tc_show"
[ "$r1" = not_wanted ] && [ "$r2" = not_wanted ] && ! grep -q install "$HNC_TEST_DIR/ctl.log" \
  && test_pass || test_fail "r1=$r1 r2=$r2 ctl=$(cat "$HNC_TEST_DIR/ctl.log")"

test_start "clsact: hnc_clsact_watchdog.sh 已并进 offload guard(不再有第二份闸门 / 热点口探测)"
[ ! -e "$HNC_REPO_ROOT/bin/hnc_clsact_watchdog.sh" ] && test_pass || test_fail "hnc_clsact_watchdog.sh 还在"

test_start "clsact 仅剩出口、仅剩入口或声明 ok 但无 map 都必须补齐再读回"
gseed '{"clsact_bpf_mode":"on"}'
mkctl
_bad=0
for _c in '"bpf_filter":false,"egress_filter":true,"map":true' \
    '"bpf_filter":true,"egress_filter":false,"map":true' \
    '"bpf_filter":true,"egress_filter":true,"map":false'; do
    printf '{"check_available":true,"ok":true,"qdisc":true,"egress_expected":true,%s}\n' "$_c" > "$HNC_TEST_DIR/ctl_check"
    _r=$(grun clsact_repair wlan2)
    [ "$_r" = installed ] && cmp -s "$HNC_TEST_DIR/ctl_full" "$HNC_TEST_DIR/ctl_check" || _bad=1
done
[ "$_bad" = 0 ] && [ "$(grep -c '^install ' "$HNC_TEST_DIR/ctl.log")" = 3 ] && test_pass || test_fail "$(cat "$HNC_TEST_DIR/ctl.log")"

test_start "clsact 空返回成功、拒绝读取、同步失败均不得显示 repaired"
gseed '{"clsact_bpf_mode":"on"}'
mkctl
: > "$HNC_TEST_DIR/drop"
grun clsact_repair wlan2 >/dev/null; _a=$?
: > "$HNC_TEST_DIR/deny"; : > "$HNC_TEST_DIR/ctl.log"
grun clsact_repair wlan2 >/dev/null; _b=$?
grep -q '^install ' "$HNC_TEST_DIR/ctl.log"; _wrong=$?
rm -f "$HNC_TEST_DIR/drop" "$HNC_TEST_DIR/deny"
cp "$HNC_TEST_DIR/ctl_full" "$HNC_TEST_DIR/ctl_check"
: > "$HNC_TEST_DIR/fail_sync"
grun clsact_repair wlan2 >/dev/null; _c=$?
[ "$_a" != 0 ] && [ "$_b" != 0 ] && [ "$_c" != 0 ] && [ "$_wrong" != 0 ] && test_pass || test_fail "$_a $_b $_c wrong=$_wrong"

test_start "clsact 降级时入口可用，持续失败限频并允许再次晋级"
gseed '{"clsact_bpf_mode":"on"}'
mkctl
: > "$HNC_TEST_DIR/partial"
_r1=$(grun clsact_repair wlan2); _a=$?
_r2=$(grun clsact_repair wlan2); _b=$?
_n=$(grep -c '^install ' "$HNC_TEST_DIR/ctl.log")
rm -f "$HNC_TEST_DIR/partial" "$HNC_TEST_DIR/run/offload_guard.clsact.retry"
_r3=$(grun clsact_repair wlan2); _c=$?
[ "$_a" = 8 ] && [ "$_b" = 8 ] && [ "$_n" = 1 ] && [ "$_c" = 0 ] && [ "$_r3" = installed ] &&
    test_pass || test_fail "$_r1 $_a $_r2 $_b n=$_n $_r3 $_c"

test_start "clsact 切换接口先核验旧侧清理，失败保留原始记录再试"
gseed '{"clsact_bpf_mode":"on"}'
mkctl
mkdir -p "$HNC_TEST_DIR/sysnet/ap0"
echo 6 > "$HNC_TEST_DIR/sysnet/ap0/ifindex"
printf 'ap0\n6\n' > "$HNC_TEST_DIR/run/offload_guard.clsact"
cp "$HNC_TEST_DIR/ctl_full" "$HNC_TEST_DIR/ctl_check"
: > "$HNC_TEST_DIR/fail_remove"
grun clsact_repair wlan2 >/dev/null; _a=$?
rm -f "$HNC_TEST_DIR/fail_remove"; : > "$HNC_TEST_DIR/drop_remove"
grun clsact_repair wlan2 >/dev/null; _b=$?
_old=$(head -1 "$HNC_TEST_DIR/run/offload_guard.clsact")
grep -q '^install ' "$HNC_TEST_DIR/ctl.log"; _wrong=$?
rm -f "$HNC_TEST_DIR/drop_remove"
grun clsact_repair wlan2 >/dev/null; _c=$?
[ "$_a" != 0 ] && [ "$_b" != 0 ] && [ "$_old" = ap0 ] && [ "$_wrong" != 0 ] &&
    [ "$_c" = 0 ] && [ "$(head -1 "$HNC_TEST_DIR/run/offload_guard.clsact")" = wlan2 ] &&
    grep -q '^uninstall ap0 --ifindex 6' "$HNC_TEST_DIR/ctl.log" &&
    grep -q '^install wlan2' "$HNC_TEST_DIR/ctl.log" && test_pass || test_fail "rc=$_a $_b $_c old=$_old $(cat "$HNC_TEST_DIR/ctl.log")"

test_start "clsact 不向非当前热点授权控制，同名重建时带旧 ifindex 清理"
gseed '{"clsact_bpf_mode":"on"}'
mkctl
mkdir -p "$HNC_TEST_DIR/sysnet/ap0"
echo 6 > "$HNC_TEST_DIR/sysnet/ap0/ifindex"
grun clsact_wanted ap0 >/dev/null; _a=$?
grun clsact_repair ap0 >/dev/null
grep -q '^install ' "$HNC_TEST_DIR/ctl.log"; _wrong=$?
printf 'wlan2\n6\n' > "$HNC_TEST_DIR/run/offload_guard.clsact"
grun clsact_repair wlan2 >/dev/null; _b=$?
[ "$_a" != 0 ] && [ "$_wrong" != 0 ] && [ "$_b" = 0 ] &&
    grep -q '^uninstall wlan2 --ifindex 6' "$HNC_TEST_DIR/ctl.log" &&
    [ "$(sed -n 2p "$HNC_TEST_DIR/run/offload_guard.clsact")" = 7 ] &&
    test_pass || test_fail "$_a $_wrong $_b $(cat "$HNC_TEST_DIR/ctl.log")"

test_start "offload guard: 状态绑定本次开机与当前 ifindex"
gseed '{"clsact_bpf_mode":"on"}'
_boot=$(cat /proc/sys/kernel/random/boot_id 2>/dev/null)
grun apply >/dev/null && [ "$(gstatus boot_id)" = "$_boot" ] && [ "$(gstatus ifindex)" = 7 ] &&
    test_pass || test_fail "guard 未记录当前启动或接口代次"

test_start "clsact_verify 只读核验程序与当前 map，拒绝旧代、错口、残缺、写入与重入锁"
gseed '{"clsact_bpf_mode":"on"}'
mkctl
cp "$HNC_TEST_DIR/ctl_full" "$HNC_TEST_DIR/ctl_check"
rm -rf "$HNC_TEST_DIR/logs" "$HNC_TEST_DIR/data"
_bad=0
grun clsact_verify wlan2 || _bad=1
for _fields in '' '"iface":"wlan2",' '"iface":"wlan2","ifindex":1,' '"iface":"ap0","ifindex":7,' \
               '"iface":"wlan2","ifindex":7,"ifindex":6,'; do
    sed "s/^{/{$_fields/" "$HNC_TEST_DIR/ctl_full" > "$HNC_TEST_DIR/custom"
    if grun clsact_verify wlan2; then _bad=1; fi
done
sed 's/^{/{"iface":"wlan2","ifindex":7,/;s/"map_binding_verified":true/"map_binding_verified":false/' "$HNC_TEST_DIR/ctl_full" > "$HNC_TEST_DIR/custom"
if grun clsact_verify wlan2; then _bad=1; fi
rm -f "$HNC_TEST_DIR/custom"
: > "$HNC_TEST_DIR/change"
if grun clsact_verify wlan2; then _bad=1; fi
if grep -qv '^check wlan2 --hooks$' "$HNC_TEST_DIR/ctl.log"; then _bad=1; fi
[ "$_bad" = 0 ] && [ ! -d "$HNC_TEST_DIR/logs" ] && [ ! -d "$HNC_TEST_DIR/data" ] &&
    [ "$(ls -A "$HNC_TEST_DIR/run")" = hnc_state ] && test_pass || test_fail "bad=$_bad $(ls -A "$HNC_TEST_DIR/run") $(cat "$HNC_TEST_DIR/ctl.log")"
