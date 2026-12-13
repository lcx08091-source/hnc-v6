#!/system/bin/sh
# Switch from launcher to direct without touching the current daemon's protection state.
test_start "dpid direct switch: preserve launcher lock and crash guard, retire obsolete records"
RUN="$HNC_TEST_DIR/run"
DPID_GUARD_PID="$RUN/dpid_guard.pid"
echo "guard-v2" > "$RUN/dpid.crashflag"
echo 93842 > "$DPID_GUARD_PID"
touch "$RUN/launcher.pid" "$RUN/dpid_crashflag"
HNC_PROC_ROOT="$HNC_TEST_DIR/proc"
mkdir -p "$HNC_PROC_ROOT"
sed -n '/^if \[ "\$_dpid_choice" = "direct" \]; then/,/^unset _dpid_choice/p' "$HNC_REPO_ROOT/service.sh" > "$RUN/direct"
(
    _dpid_choice=direct
    pidfile_live_pid(){ echo 99999999; }
    find_live_dpid_guard_pid(){ :; }
    # Stub the race where a recorded launcher exits before identity recheck.
    pid_matches(){ return 1; }
    usleep(){ :; }
    kill(){ exit 1; }
    log(){ :; }
    . "$RUN/direct"
); rc=$?
if [ "$rc" = 0 ] && [ "$(cat "$DPID_GUARD_PID")" = 93842 ] && [ ! -e "$RUN/launcher.pid" ] &&
   [ ! -e "$RUN/dpid_crashflag" ] && [ "$(cat "$RUN/dpid.crashflag" 2>/dev/null)" = guard-v2 ]; then
    test_pass
else
    test_fail "direct startup removed the active crash guard or left legacy records"
fi

# 安装包 service 分支与 watchdog 可并行执行。进程查找时设置屏障，模拟 C
# launcher 在 /proc 枚举后才拿到 dpid_guard.pid 的锁并写入自己的 PID。
for guard_race in concurrent rediscovered; do
    test_start "dpid $guard_race: service cannot replace the launcher's active lock"
    sed -n '/^        gp=$(pidfile_live_pid "\$DPID_GUARD_PID"/,/^        \[ -n "\$gp" \] && command -v hnc_protect_daemon/{/command -v hnc_protect_daemon/!p;}' \
        "$HNC_REPO_ROOT/service.sh" > "$RUN/guard.branch"
    (
        HNC_DIR="$HNC_TEST_DIR"
        mkdir -p "$HNC_DIR/logs"
        LAUNCHER_CHOICE=launcher
        DPID_LAUNCHER=unused
        pidfile_live_pid(){ return 1; }
        find_live_dpid_guard_pid(){
            echo 93842 > "$DPID_GUARD_PID"
            [ "$guard_race" = rediscovered ] && echo 93841
            return 0
        }
        check_pause(){ :; }
        nohup(){ :; }
        kill(){ [ "$1" = "-0" ] && [ "$2" = 93841 ]; }
        log(){ :; }
        . "$RUN/guard.branch"
        [ -n "$gp" ] && [ "$(cat "$DPID_GUARD_PID")" = 93842 ]
    ) && test_pass || test_fail "service modified the launcher lock"
done

test_start "pidfile_live_pid returns only the single PID it checked"
(
    . "$HNC_REPO_ROOT/bin/hnc_proc.sh"
    fp="$RUN/single-read.pid"
    echo 93842 > "$fp"
    pid_matches() {
        echo 93843 > "$fp"
        [ "$1" = 93842 ]
    }
    [ "$(pidfile_live_pid "$fp" hnc_launcher)" = 93842 ] || exit 1
    echo "93 842" > "$fp"
    ! pidfile_live_pid "$fp" hnc_launcher
) && test_pass || test_fail "validated and returned different PIDs or collapsed digits"
