#!/usr/bin/env bash
# Disposable Linux CI only. No physical target selection, no software fallback.
set -Eeuo pipefail
trap 'echo "KVM stage failed at line $LINENO" >&2' ERR
sdk="${ANDROID_HOME:?Android SDK required}"
unset ANDROID_I_WANT_MY_TCG
emulator="$sdk/emulator/emulator"
"$emulator" -accel-check
if [[ $(uname -sm) != 'Linux x86_64' || ! -c /dev/kvm || ! -r /dev/kvm || ! -w /dev/kvm ]]; then
  echo "This test requires usable Linux KVM" >&2
  exit 3
fi
case "${1:-}" in
  --check) exit 0 ;;
  29|30|31|32|33|34|35|36|37.0|37.2) platform=$1 ;;
  37) platform=37.0 ;;
  *) echo "Expected an AOSP platform from 29 to 37.2" >&2; exit 2 ;;
esac
api=${platform%%.*}
out=$(realpath "${2:?build directory required}")
test -s "$out/hnc.test" && test -s "$out/hnc_applabel.dex" || exit 2
export PATH="$sdk/platform-tools:$sdk/cmdline-tools/latest/bin:$PATH"
lab=$(mktemp -d)
name="HNC${api}_${lab##*.}"
export ANDROID_AVD_HOME="$lab/avd" ANDROID_ADB_SERVER_PORT=5071 ADB_MDNS_AUTO_CONNECT=0
unset ANDROID_SERIAL ADB_SERVER_SOCKET
mkdir -p "$ANDROID_AVD_HOME"
# Do not share an existing ADB server or emulator.
python3 - <<'PY' || { rmdir "$lab/avd" "$lab"; exit 3; }
import socket
for port in [5071,5578,5579]:
    with socket.socket() as s:
        s.bind(("127.0.0.1",port))
PY
device() { timeout 45 adb -s emulator-5578 "$@"; }
our_avd() { [[ $(device emu avd name | tr -d '\r' | head -1) == "$name" ]]; }
cleanup() {
  trap - ERR
  set +e
  if [[ -n ${pid:-} ]] && kill -0 "$pid" 2>/dev/null; then
    if our_avd; then device emu kill >/dev/null; fi
    for _ in {1..15}; do kill -0 "$pid" 2>/dev/null || break; sleep 1; done
    kill "$pid" 2>/dev/null
    wait "$pid"
  fi
  timeout 10 adb kill-server >/dev/null
  rm -rf -- "$lab"
}
trap cleanup EXIT
adb start-server
avdmanager create avd --name "$name" --package "system-images;android-$platform;default;x86_64" <<<no
"$emulator" -avd "$name" -port 5578 -accel on -no-snapshot -no-window -no-audio \
  -no-boot-anim -no-metrics -gpu swiftshader -cores 2 -memory 3072 >"$lab/boot.log" 2>&1 &
pid=$!
timeout 180 adb -s emulator-5578 wait-for-device
our_avd
guest_ok() {
  local boot kernel
  boot=$(device shell getprop ro.boot.qemu)
  kernel=$(device shell getprop ro.kernel.qemu)
  [[ $(device shell getprop ro.build.version.sdk) == "$api" ]] || { echo "unexpected guest API"; return 1; }
  [[ $(device shell getprop ro.hardware) == ranchu ]] || { echo "unexpected guest hardware"; return 1; }
  [[ $(device shell getprop ro.product.cpu.abi) == x86_64 ]] || { echo "unexpected guest ABI"; return 1; }
  if [[ $boot == 1 ]]; then
    echo "guest check: boot QEMU flag"
  elif [[ $api -le 30 && -z $boot && $kernel == 1 ]]; then
    echo "guest check: legacy kernel QEMU flag"
  else
    echo "QEMU proof missing"
    return 1
  fi
}
guest_ok
ready() {
  [[ $(device shell getprop sys.boot_completed) == 1 ]] &&
  [[ $(device shell service check phone) == 'Service phone: found' ]] &&
  [[ $(device shell service check isub) == 'Service isub: found' ]]
}
deadline=$((SECONDS+300))
until ready; do
  if ! kill -0 "$pid" || (( SECONDS >= deadline )); then
    device shell 'getprop sys.boot_completed; service check phone; service check isub' || true
    echo "Android $api did not register both phone and isub" >&2
    exit 4
  fi
  sleep 4
done
echo "API $api boot complete, phone and isub available"
# Early boot switches adbd transports. Only request root on the same fully
# booted AVD. An adbd restart can close the socket before returning a status.
# Never repeat the root request or run HNC unless the UID is actually zero.
our_avd
guest_ok
if ! device root; then
  echo "adb root disconnected; checking the restarted daemon's identity" >&2
fi
timeout 90 adb -s emulator-5578 wait-for-device
deadline=$((SECONDS+30))
until [[ $(device shell id -u) == 0 ]]; do
  if ! kill -0 "$pid" || (( SECONDS >= deadline )); then
    echo "Guest adbd did not become root" >&2
    exit 4
  fi
  sleep 1
done
our_avd
guest_ok
ready
# Wait for the first virtual SIM to finish loading. Do not extend HNC timeouts.
deadline=$((SECONDS+90))
until device shell getprop gsm.sim.state | grep -qE '^(LOADED|READY)(,|$)'; do
  if (( SECONDS >= deadline )); then
    echo "Virtual SIM readiness unconfirmed"
    break
  fi
  sleep 2
done
device shell input keyevent KEYCODE_WAKEUP
device shell wm dismiss-keyguard
p=/data/local/tmp/hnc-kvm
device shell "umask 077 && mkdir $p && mkdir $p/bin $p/run $p/data"
device push "$out/hnc_applabel.dex" "$p/bin/hnc_applabel.dex"
device pull "$p/bin/hnc_applabel.dex" "$lab/staged.dex"
cmp "$out/hnc_applabel.dex" "$lab/staged.dex"
echo "RC4 DEX roundtrip matched API $api"
device push "$out/hnc.test" "$p/hnc.test"
device push "$out/probe.dex" "$p/bin/probe.dex"
device shell "chmod 400 $p/bin/hnc_applabel.dex $p/bin/probe.dex && chmod 700 $p/hnc.test"
# Require two consecutive OS snapshots. Keep the normal HNC deadlines and
# run the assertions even if the emulator never selects a data subscription.
deadline=$((SECONDS+60))
stable=0
until (( stable == 2 )); do
  state=$(device shell "HNC_KVM=test CLASSPATH=$p/bin/probe.dex app_process / io.hnc.avd.PolicyProbe ready")
  case "$state" in
    selected) stable=$((stable+1)) ;;
    device_locked|keyguard_locked)
      echo "Guest startup: $state"
      stable=0
      our_avd
      device shell input keyevent KEYCODE_WAKEUP
      device shell wm dismiss-keyguard ;;
    waiting|user_wait) stable=0; echo "Guest startup: $state" ;;
    *) echo 'Cannot check guest readiness' >&2; exit 5 ;;
  esac
  if (( SECONDS >= deadline )); then break; fi
  if (( stable < 2 )); then sleep 2; fi
done
echo "Virtual data SIM and unlocked owner consecutive checks: $stable"
our_avd
ready
rc=0
timeout 120 adb -s emulator-5578 shell \
  "cd $p && HNC_TEST_API=$api TMPDIR=$p ./hnc.test -test.v -test.run '^TestRadioAVDReadOnly$' -test.timeout=90s" \
  | tee "$lab/result.txt" || rc=$?
# In this disposable, verified emulator only, classify a failure reported
# by the AOSP phone service. No radio log line leaves the guest.
if grep -q 'selection GET reference=GET_FAILED' "$lab/result.txt"; then
  guest_ok
  if device shell 'logcat -b radio -d -s RILJ RILC | grep -iE "GET_SYSTEM_SELECTION_CHANNELS|getSystemSelectionChannels" | grep -qiE "REQUEST_NOT_SUPPORTED|not supported|not implemented"'; then
    echo "AVD system selection GET: RIL reports unsupported"
  elif device shell 'logcat -b radio -d -s RILJ RILC | grep -iE "GET_SYSTEM_SELECTION_CHANNELS|getSystemSelectionChannels" | grep -qi "RADIO_NOT_AVAILABLE"'; then
    echo "AVD system selection GET: radio unavailable"
  else
    echo "AVD system selection GET: no matching RIL failure category"
  fi
fi
# Observe the same unmodified helper in a separate process. Preserve the result above.
for mode in slots default; do
  if [[ $mode == default && $api -lt 31 ]]; then continue; fi
  device shell "cd $p && HNC_KVM=test CLASSPATH=$p/bin/probe.dex:$p/bin/hnc_applabel.dex app_process / io.hnc.avd.PolicyProbe $mode"
done
if (( rc )); then exit "$rc"; fi
(( stable == 2 )) || { echo "Guest never confirmed two unlocked snapshots" >&2; exit 5; }
grep -q '^--- PASS: TestRadioAVDReadOnly ' "$lab/result.txt"
grep -Fq "Packaged RadioCards read-only check passed (API $api)" "$lab/result.txt"
if (( api >= 31 )); then
  if grep -Fq -- '--- SKIP: TestRadioAVDReadOnly/NativeSelectionGET' "$lab/result.txt"; then
    case "$api" in
      31|32) expected="service=FRAMEWORK_NULL bridge=RANGE_FRAMEWORK" ;;
      33|34|35) expected="service=GET_FAILED bridge=RANGE_STATE" ;;
      *) echo 'Unexpected missing GET support' >&2; exit 6 ;;
    esac
    grep -Fq "RadioRanges negative check: API $api $expected, no write offer" "$lab/result.txt"
    echo "::notice::API $api native selection GET skipped after independent rejection and verified read-only fallback"
  else
    grep -Eq "RadioRanges GET signature matched, RANGES and CHECK_RANGES agree \(API $api, (EMPTY|TABLE)\)" "$lab/result.txt"
    if grep -q 'selection GET reference=EMPTY' "$lab/result.txt"; then
      grep -Fq "RadioRanges negative check: API $api service=EMPTY bridge=EMPTY, no write offer" "$lab/result.txt"
    fi
  fi
fi

# The AOSP guest has no root manager. Redirect only the scratch directory
# into this job's private area. Never create /data/adb or touch an install.
our_avd
guest_ok
probe="$out/hnc_radio_v64.sh"
(cd "$out" && sha256sum -c hnc_radio_v64.sh.sha256)
[[ $(grep -cx 'PRIVATE_HOME=/data/adb' "$probe") == 1 ]]
sed "s|^PRIVATE_HOME=/data/adb$|PRIVATE_HOME=$p/private|" "$probe" >"$lab/probe.sh"
device shell "umask 077 && mkdir $p/private && chmod 700 $p/private"
device push "$lab/probe.sh" "$p/probe.sh"
# Keep unexpected guest output out of Actions logs.
if ! device shell "sh $p/probe.sh" >"$lab/summary"; then
  echo 'Standalone Android read failed' >&2
  exit 6
fi
grep -Fxq "Android API $api" "$lab/summary"
if (( api < 31 )); then
  grep -q '^默认数据卡首选制式 · 卡 1 · ' "$lab/summary"
else
  grep -q '^活动数据卡用户许可 · 卡 1 · ' "$lab/summary"
fi
grep -Fxq '本机未确认高通 ARM64 读取条件，仅核对 Android 偏好。' "$lab/summary"
grep -Fxq '结束 · 未修改网络，无需回切。' "$lab/summary"
device shell "rmdir $p/private"
echo "Standalone Android read and cleanup passed (API $api)"
# One-off integration test on the disposable virtual SIM only. Never select a
# hardware target or bypass any of the production guards.
our_avd
guest_ok
ready
if (( api < 31 )); then echo "RC4 legacy read only API $api"; exit 0; fi
device push "$out/hnc_httpd" "$p/hnc_httpd"
device shell "chmod 700 $p/hnc_httpd"
(( api >= 31 && api <= 37 ))
[[ ${GITHUB_REF:-} == refs/heads/codex/kvm-virtual-sim ]]
timeout 180 adb -s emulator-5578 shell \
  "cd $p && HNC_TEST_API=$api HNC_AVD_TRIAL=fresh-guest-only TMPDIR=$p ./hnc.test -test.v -test.run '^TestRadioAVDVirtualTrial$' -test.timeout=150s" \
  | tee "$lab/virtual.txt"
grep -Fq "SERVING_MAP off: blocked" "$lab/virtual.txt"
grep -Fq "SERVING_MAP on:" "$lab/virtual.txt"
grep -Fq "Guest location switch restored" "$lab/virtual.txt"
grep -Fq "Virtual SIM automatic recovery passed (API $api)" "$lab/virtual.txt"
grep -q '^--- PASS: TestRadioAVDVirtualTrial ' "$lab/virtual.txt"
if [[ $platform != 36 && $platform != 37.2 ]]; then exit 0; fi
our_avd
guest_ok
ready
node tools/ui_mock/build.js "$lab/ui.html"
timeout 195 node tools/radio-kvm/browser.cjs "$api" "$lab"
