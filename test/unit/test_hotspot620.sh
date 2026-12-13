#!/system/bin/sh
# Only execute service scheduling and credential readers. No radio, SELinux or network calls.
hs_fixture() {
    HNC_DIR="$HNC_TEST_DIR"; HNC="$HNC_DIR"; export HNC HNC_DIR
    RULES_JSON="$HNC_DIR/data/rules.json"; RUN="$HNC_DIR/run"
    sed -n '/^HNC_DIR=/,/^get_setting() {/p' "$HNC_REPO_ROOT/bin/hotspot_autostart.sh" | sed '$d' > "$RUN/reader"
    sed -n '/^# ─── 热点自动启动 /,/^# ─── hnc_dpid /p' "$HNC_REPO_ROOT/service.sh" > "$RUN/schedule"
    cat > "$HNC_DIR/bin/hotspot_autostart.sh" <<'WORKER'
[ "$1" != generation ] || { echo none; exit 0; }
echo "$1" >> "$HNC_DIR/run/worker"
exit 8
WORKER
}
hs_schedule() (
    _HNC_MANUAL_RESUME=${1:-0}
    log(){ echo "$*" >> "$RUN/service.log"; }
    check_pause(){ :; }
    sleep(){ :; }
    . "$RUN/schedule"
    wait
)
hs_field() ( . "$RUN/reader"; "$@"; )

test_start "hotspot: boot only honors validated top-level enable and logs incomplete sharing"
hs_fixture
echo '{"devices":{"dummy":{"hotspot_auto":true}}}' > "$RULES_JSON"
hs_schedule
echo '{"hotspot_auto":false,"hotspot_autostart":true}' > "$RULES_JSON"
hs_schedule
echo '{"hotspot_auto":true,"bad":}' > "$RULES_JSON"
hs_schedule
echo '{"hotspot_autostart":true}' > "$RULES_JSON"
hs_schedule 1
hs_schedule
assert_eq start "$(cat "$RUN/worker" 2>/dev/null)" "boot worker count" &&
    assert_contains "$(cat "$RUN/service.log")" "sharing unverified" && test_pass

test_start "hotspot: legacy startup flag and delay, explicit zero, missing and invalid delay"
hs_fixture
echo '{"hotspot_autostart":"true","hotspot_delay_sec":"45"}' > "$RULES_JSON"
hs_schedule
start=$(cat "$RUN/worker" 2>/dev/null)
old=$(hs_field hotspot_delay)
echo '{"nested":{"hotspot_delay":99},"hotspot_delay":0,"hotspot_delay_sec":59}' > "$RULES_JSON"
now=$(hs_field hotspot_delay)
echo '{}' > "$RULES_JSON"
default=$(hs_field hotspot_delay)
echo '{"hotspot_delay":3601}' > "$RULES_JSON"
hs_field hotspot_delay >/dev/null; rc=$?
assert_eq "start 45 0 60" "$start $old $now $default" && assert_ne 0 "$rc" && test_pass

test_start "hotspot: decode Go JSON without nested key injection, preserving escapes and non-BMP text"
hs_fixture
cat > "$RULES_JSON" <<'JSON'
{"nested":{"hotspot_ssid":"wrong","hotspot_pass":"wrong"},"hotspot_ssid":"我家 \u003c\u0026\u003e \ud840\udc00","hotspot_pass":"12345678\"\\\/"}
JSON
ssid=$(hs_field get_rule_str hotspot_ssid)
pass=$(hs_field get_rule_str hotspot_pass)
assert_eq '我家 <&> 𠀀' "$ssid" && assert_eq '12345678"\/' "$pass" && test_pass

test_start "hotspot: malformed or ambiguous credentials cannot fall back to system values"
hs_fixture
echo '{"hotspot_ssid":"bad\u0000","hotspot_pass":12345678}' > "$RULES_JSON"
hs_field get_rule_str hotspot_ssid >/dev/null; ssid=$?
hs_field get_rule_str hotspot_pass >/dev/null; pass=$?
echo '{"unclosed":' > "$RULES_JSON"
hs_field get_rule_str hotspot_pass >/dev/null; invalid=$?
assert_ne 0 "$ssid" && assert_ne 0 "$pass" && assert_ne 0 "$invalid" && test_pass

test_start "hotspot: start path may not inject live SELinux policy or override global routing"
worker="$HNC_REPO_ROOT/bin/hotspot_autostart.sh"
if grep -Eq 'magiskpolicy|sepolicy[[:space:]]+patch|setenforce|sysctl[[:space:]]+-w|>[[:space:]]*/proc/sys/' "$worker"; then
    test_fail "hotspot worker mutates system security or global routing"
else
    test_pass
fi
