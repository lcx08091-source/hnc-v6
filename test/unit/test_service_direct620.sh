#!/system/bin/sh
# Switch from launcher to direct without touching the current daemon's protection state.
test_start "dpid direct switch: clear obsolete launcher records, preserve current crash guard"
RUN="$HNC_TEST_DIR/run"
DPID_GUARD_PID="$RUN/dpid_guard.pid"
echo "guard-v2" > "$RUN/dpid.crashflag"
touch "$DPID_GUARD_PID" "$RUN/launcher.pid" "$RUN/dpid_crashflag"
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
if [ "$rc" = 0 ] && [ ! -e "$DPID_GUARD_PID" ] && [ ! -e "$RUN/launcher.pid" ] &&
   [ ! -e "$RUN/dpid_crashflag" ] && [ "$(cat "$RUN/dpid.crashflag" 2>/dev/null)" = guard-v2 ]; then
    test_pass
else
    test_fail "direct startup removed the active crash guard or left legacy records"
fi
