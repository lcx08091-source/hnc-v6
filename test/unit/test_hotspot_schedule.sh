#!/system/bin/sh
# v5.12: hotspot_schedule.sh —— 定时开关热点 / 只在充电时开热点

SCRIPT="$HNC_REPO_ROOT/bin/hotspot_schedule.sh"

seed() {  # $1=time_enable $2=start $3=end $4=charging_only
mkdir -p "$HNC_TEST_DIR/data" "$HNC_TEST_DIR/run" "$HNC_TEST_DIR/logs"
cat > "$HNC_TEST_DIR/data/rules.json" <<JSON
{
  "version": 1,
  "hotspot_time_enable": $1,
  "hotspot_time_start": "$2",
  "hotspot_time_end": "$3",
  "hotspot_charging_only": $4,
  "devices": {}
}
JSON
}
run() { HNC_DIR="$HNC_TEST_DIR" sh "$SCRIPT" "$@" 2>/dev/null; }

test_start "schedule: disabled → allowed, no state file"
seed false "08:00" "23:00" false
run --check && [ ! -f "$HNC_TEST_DIR/run/hotspot_schedule.last" ] && test_pass || test_fail "should allow when disabled"

test_start "schedule: inside normal window → allowed"
seed true "08:00" "23:00" false
HNC_SCHED_NOW=12:30 run --check && test_pass || test_fail "12:30 in 08-23"

test_start "schedule: outside normal window → denied"
seed true "08:00" "23:00" false
HNC_SCHED_NOW=23:00 run --check && test_fail "23:00 should be outside (right-open)" || test_pass

test_start "schedule: overnight window 22:00-07:00"
seed true "22:00" "07:00" false
HNC_SCHED_NOW=23:30 run --check && HNC_SCHED_NOW=06:59 run --check && ! HNC_SCHED_NOW=12:00 run --check && test_pass || test_fail "overnight window wrong"

test_start "schedule: charging_only denies when not charging"
seed false "" "" true
HNC_SCHED_CHARGING=0 run --check && test_fail "should deny" || { HNC_SCHED_CHARGING=1 run --check && test_pass || test_fail "should allow when charging"; }

test_start "schedule: charging detected from power_supply sysfs"
seed false "" "" true
mkdir -p "$HNC_TEST_DIR/ps/battery" "$HNC_TEST_DIR/ps/usb"
echo Discharging > "$HNC_TEST_DIR/ps/battery/status"; echo USB > "$HNC_TEST_DIR/ps/usb/type"; echo 1 > "$HNC_TEST_DIR/ps/usb/online"
HNC_POWER_SUPPLY_DIR="$HNC_TEST_DIR/ps" run --check && test_pass || test_fail "usb online should count as charging"

test_start "schedule: edge-triggered — stop only on on→off transition"
seed true "08:00" "23:00" false
echo "ACTIVE:wlan2" > "$HNC_TEST_DIR/run/hnc_state"
HNC_SCHED_NOW=12:00 run >/dev/null            # 首次: 只记录 on
o1=$(HNC_SCHED_NOW=12:05 run --dry-run)
echo on > "$HNC_TEST_DIR/run/hotspot_schedule.last"
o2=$(HNC_SCHED_NOW=23:10 run --dry-run)
assert_contains "$(cat "$HNC_TEST_DIR/run/hotspot_schedule.last")" "on" && \
  assert_contains "$o1" "no transition" && \
  assert_contains "$o2" "ACTION: stop hotspot" && test_pass

test_start "schedule: first run never starts hotspot by itself"
seed true "08:00" "23:00" false
echo "PENDING" > "$HNC_TEST_DIR/run/hnc_state"
o=$(HNC_SCHED_NOW=12:00 run --dry-run)
assert_contains "$o" "first run: record only" && test_pass

test_start "schedule: invalid time is ignored (allowed)"
seed true "25:99" "xx" false
HNC_SCHED_NOW=03:00 run --check && test_pass || test_fail "invalid window must not lock hotspot off"

test_start "schedule: nested spoof does not override validated top-level keys"
echo '{"nested":{"hotspot_time_enable":true,"hotspot_time_start":"01:00","hotspot_time_end":"02:00"},"hotspot_time_enable":false}' > "$HNC_TEST_DIR/data/rules.json"
HNC_SCHED_NOW=12:34 run --check; rc=$?
assert_eq 0 "$rc" && test_pass

test_start "schedule: a read-only check cannot clear prior edge state"
seed false "" "" false
echo on > "$HNC_TEST_DIR/run/hotspot_schedule.last"
run --check
run --dry-run >/dev/null
assert_eq on "$(cat "$HNC_TEST_DIR/run/hotspot_schedule.last" 2>/dev/null)" && test_pass

test_start "schedule: unreadable charging or invalid JSON must not issue a stop decision"
seed false "" "" true
mkdir "$HNC_TEST_DIR/ps"
HNC_POWER_SUPPLY_DIR="$HNC_TEST_DIR/ps" run --check; unknown=$?
echo '{"hotspot_charging_only":false,' > "$HNC_TEST_DIR/data/rules.json"
run --check; invalid=$?
assert_eq 75 "$unknown" && assert_eq 2 "$invalid" && test_pass

edge_fixture() {
    seed true "08:00" "23:00" false
    edge_run="$HNC_TEST_DIR/run"
    last="$edge_run/hotspot_schedule.last"
    echo off > "$last"
    echo PENDING > "$edge_run/hnc_state"
    echo none > "$edge_run/generation"
    cat > "$HNC_TEST_DIR/bin/hotspot_autostart.sh" <<'MOCK'
r="$HNC_DIR/run"
case "$1" in
    generation) cat "$r/generation" ;;
    status) [ ! -e "$r/unknown" ] || exit 75
        if [ -e "$r/radio" ]; then echo 1; else echo 0; fi ;;
    start-now)
        echo "start $4" >> "$r/actions"
        [ ! -e "$r/fail" ] || exit 1
        [ ! -e "$r/noop" ] || exit 0
        [ ! -e "$r/reconfigure" ] || rm -f "$r/hotspot_schedule.last"
        touch "$r/radio" ;;
    stop)
        echo stop >> "$r/actions"
        [ ! -e "$r/fail" ] || exit 1
        rm -f "$r/radio" ;;
esac
MOCK
}
run_edge() { HNC_SCHED_NOW="$1" run --edge "${2:-none}"; }

test_start "schedule: verified edge only, no repeated wake after a manual change"
edge_fixture
run_edge 12:00; rc=$?
edge=$(cat "$last")
rm -f "$edge_run/radio"
run_edge 12:30; again=$?
touch "$edge_run/radio"
run_edge 23:00; stop=$?
assert_eq "0 on 0 0 off" "$rc $edge $again $stop $(cat "$last")" &&
    assert_eq "start none|stop|" "$(tr '\n' '|' < "$edge_run/actions")" && test_pass

test_start "schedule: no-op launch is not applied and incomplete state is recoverable"
edge_fixture
touch "$edge_run/noop"
run_edge 12:00; first=$?
edge=$(cat "$last")
rm -f "$edge_run/noop"
run_edge 12:05; next=$?
assert_ne 0 "$first" && assert_ne on "$edge" && assert_eq "0 on" "$next $(cat "$last")" &&
    assert_eq "start none|start none|" "$(tr '\n' '|' < "$edge_run/actions")" && test_pass

test_start "schedule: explicit stop invalidates retry, persistent errors have bounded attempts"
edge_fixture
touch "$edge_run/fail"
run_edge 12:00; first=$?
echo 11111111111111111111111111111111 > "$edge_run/generation"
run_edge 12:05 11111111111111111111111111111111
prior=$(wc -l < "$edge_run/actions")
rm -f "$edge_run/actions"
echo none > "$edge_run/generation"
echo off > "$last"
for minute in 10 15 20 25; do run_edge "12:$minute"; done
assert_ne 0 "$first" && assert_eq "1 2" "$prior $(wc -l < "$edge_run/actions")" &&
    assert_ne "on" "$(cat "$last")" && test_pass

test_start "schedule: no wrong edge from missing reads, reconfiguration or stale queued commands"
edge_fixture
touch "$edge_run/unknown"
run_edge 12:00; unknown=$?
first=$(cat "$edge_run/actions" 2>/dev/null)
rm -f "$edge_run/unknown"
echo off > "$last"
run_edge 12:02 11111111111111111111111111111111
stale=$(cat "$edge_run/actions" 2>/dev/null)
echo off > "$last"
touch "$edge_run/reconfigure"
run_edge 12:05
assert_ne 0 "$unknown" && assert_eq "" "$first$stale" &&
    assert_eq "" "$(cat "$last" 2>/dev/null)" && test_pass

test_start "schedule: failed stop never becomes a successful edge or repeats after a manual action"
edge_fixture
echo on > "$last"
touch "$edge_run/radio" "$edge_run/fail"
run_edge 23:05; stopped=$?
failed=$(cat "$last")
rm "$edge_run/fail"
run_edge 23:08
assert_ne 0 "$stopped" && assert_eq 'off failed' "$failed" &&
    assert_eq stop "$(cat "$edge_run/actions")" && assert_file_exists "$edge_run/radio" && test_pass

test_start "schedule: invalid or linked state cannot trigger commands or overwrite targets"
edge_fixture
echo keep > "$edge_run/foreign"
rm "$last"
ln -s "$edge_run/foreign" "$last"
run_edge 12:00; linked=$?
rm "$last"
echo 'on pending 10 bogus extra' > "$last"
run_edge 12:00; invalid=$?
assert_ne 0 "$linked" && assert_ne 0 "$invalid" && assert_eq keep "$(cat "$edge_run/foreign")" &&
    assert_eq "" "$(cat "$edge_run/actions" 2>/dev/null)" && test_pass
