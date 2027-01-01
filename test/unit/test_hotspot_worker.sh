#!/system/bin/sh
# 在临时目录中运行真实的并发 Shell 进程，模拟无线设备、路由和热点状态查询。
worker_fixture() {
    export HNC_DIR="$HNC_TEST_DIR" HNC="$HNC_TEST_DIR" HNC_TEST_MODE=1
    wr="$HNC_TEST_DIR/run"
    mkdir -p "$HNC_DIR/stub"
    echo '{"hotspot_auto":true,"hotspot_ssid":"Test","hotspot_pass":"testpass","hotspot_delay":37}' > "$HNC_DIR/data/rules.json"
    echo "exit 0" > "$HNC_DIR/bin/hotspot_schedule.sh"
    echo 'case "$1" in detect) echo ap0 ;; esac' > "$HNC_DIR/bin/hnc_iface.sh"
    for command in cmd svc ip sleep; do
        printf '#!%s\n' "$HNC_TEST_SH" > "$HNC_DIR/stub/$command"
    done
    for command in cmd sleep; do
        cat >> "$HNC_DIR/stub/$command" <<'STUB'
gate() {
    touch "$HNC_DIR/run/entered"
    n=0
    while [ ! -e "$HNC_DIR/run/release" ] && [ "$n" -lt 120 ]; do
        PATH=/bin:/usr/bin:/system/bin sleep 0.05
        n=$((n+1))
    done
}
STUB
    done
    cat >> "$HNC_DIR/stub/cmd" <<'STUB'
case "$1 $2" in
    "wifi status") echo ready ;;
    "wifi help") echo 'start-softap <ssid> (open|wpa2) <passphrase>' ;;
    "wifi start-softap")
        echo start >> "$HNC_DIR/run/events"
        if [ -e "$HNC_DIR/run/hold" ] && [ ! -f "$HNC_DIR/run/entered" ]; then gate; fi
        echo "Soft AP started successfully" ;;
    "wifi stop-softap") echo stop >> "$HNC_DIR/run/events" ;;
    *) exit 1 ;;
esac
STUB
    cat >> "$HNC_DIR/stub/sleep" <<'STUB'
case "$1" in 37) gate ;; *) PATH=/bin:/usr/bin:/system/bin sleep 0.05 ;; esac
STUB
    chmod +x "$HNC_DIR"/stub/*
}
worker_cmd() { IP_BIN=${IP_BIN:-$HNC_DIR/stub/ip} PATH="$HNC_DIR/stub:$PATH" sh "$HNC_DIR/bin/hotspot_autostart.sh" "$@" 2>> "$wr/stderr"; }
worker_wait() {
    count=0
    while [ ! -e "$wr/entered" ] && [ "$count" -lt 100 ]; do count=$((count+1)); sleep 0.02; done
    [ -f "$wr/entered" ]
}

test_start "hotspot worker: stop cancels delayed startup without stale reactivation"
worker_fixture
worker_cmd start & first=$!
worker_wait; ready=$?
worker_cmd stop; stopped=$?
touch "$wr/release"; wait "$first"; cancelled=$?
assert_eq "0 0 75" "$ready $stopped $cancelled" &&
    assert_eq "stop" "$(cat "$wr/events")" && test_pass

test_start "hotspot worker: reject a queued start that first runs after stop"
worker_fixture
worker_cmd stop; stopped=$?
worker_cmd start-now "" "" none; late=$?
assert_eq "0 75" "$stopped $late" && assert_eq stop "$(cat "$wr/events")" && test_pass

test_start "hotspot worker: two concurrent starts issue one radio command, then release the lock"
worker_fixture
touch "$wr/hold"
worker_cmd start-now & first=$!
worker_wait; ready=$?
worker_cmd start-now; other=$?
touch "$wr/release"; wait "$first"; initial=$?
assert_eq "0 75 8" "$ready $other $initial" &&
    assert_eq "start" "$(cat "$wr/events")" && assert_eq '' "$(ls "$wr/hotspot_radio.lock" 2>/dev/null)" && test_pass

test_start "hotspot worker: stale owner is recovered and symlinked cancellation state is rejected"
worker_fixture
mkdir "$wr/hotspot_radio.lock"
echo "99999999 radio 1" > "$wr/hotspot_radio.lock/owner"
worker_cmd start-now; started=$?
remainder=$(cat "$wr/hotspot_radio.lock/owner" 2>/dev/null)
echo unchanged > "$wr/other"
rm -f "$wr/hotspot.cancel"
ln -s "$wr/other" "$wr/hotspot.cancel"
worker_cmd start-now; rejected=$?
assert_eq 8 "$started" && assert_eq '' "$remainder" && assert_ne 0 "$rejected" &&
    assert_eq unchanged "$(cat "$wr/other")" && assert_eq "start" "$(cat "$wr/events")" && test_pass

test_start "hotspot worker: stop waits for an in-flight method and cancels its stale success"
worker_fixture
touch "$wr/hold"
worker_cmd start-now & first=$!
worker_wait; ready=$?
worker_cmd stop & second=$!
count=0
while [ ! -e "$wr/hotspot.cancel" ] && [ "$count" -lt 100 ]; do count=$((count+1)); sleep 0.02; done
touch "$wr/release"
wait "$first"; cancelled=$?
wait "$second"; stopped=$?
assert_eq "0 75 0" "$ready $cancelled $stopped" &&
    assert_eq "start stop " "$(tr '\n' ' ' < "$wr/events")" &&
    assert_not_contains "$(cat "$wr/softap_method.json")" '"last_ok":true' && test_pass

test_start "hotspot worker: reclaim own killed subprocess lock without relying on age"
worker_fixture
touch "$wr/hold"
PATH="$HNC_DIR/stub:$PATH" sh "$HNC_DIR/bin/hotspot_autostart.sh" start-now > "$wr/worker.out" 2>&1 &
child=$!
worker_wait; ready=$?
if [ "$(awk 'NR==1{print $1}' "$wr/hotspot_radio.lock/owner" 2>/dev/null)" = "$child" ]; then
    kill -KILL "$child" 2>/dev/null
fi
touch "$wr/release"
wait "$child" 2>/dev/null; killed=$?
worker_cmd stop; stopped=$?
assert_eq "0 137 0" "$ready $killed $stopped" &&
    assert_eq '' "$(ls "$wr/hotspot_radio.lock" 2>/dev/null)" &&
    assert_eq "start stop " "$(tr '\n' ' ' < "$wr/events")" && test_pass

for status in 124 137 143 denied pending; do
    test_start "hotspot worker: $status 先读取有效接口，再决定是否继续"
    worker_fixture
    echo "$status" > "$wr/result"
    cat > "$HNC_DIR/bin/hnc_iface.sh" <<'STUB'
[ "$1" = detect ] || exit 0
[ -e "$HNC_DIR/run/up" ] || exit 1
echo ap0
STUB
    cat > "$HNC_DIR/bin/hnc_hotspot_nat.sh" <<'STUB'
echo "$*" >> "$HNC_DIR/run/events"
STUB
    echo 'echo "1.1.1.1 dev rmnet0"' >> "$HNC_DIR/stub/ip"
    printf '#!%s\n' "$HNC_TEST_SH" > "$HNC_DIR/stub/cmd"
    cat >> "$HNC_DIR/stub/cmd" <<'STUB'
case "$1 $2" in
    "wifi status") echo ready ;;
    "wifi help") echo 'start-softap <ssid> (wpa2|wpa3) <passphrase>' ;;
    "wifi start-softap")
        echo "start $4" >> "$HNC_DIR/run/events"
        read -r rc < "$HNC_DIR/run/result"
        [ "$rc" != pending ] || exit 124
        touch "$HNC_DIR/run/up"
        [ "$rc" != denied ] || { echo 'failed'; exit 1; }
        exit "$rc" ;;
    *) exit 1 ;;
esac
STUB
    worker_cmd start-now; rc=$?
    if [ "$status" = pending ]; then
        assert_eq 75 "$rc" && assert_eq 'start wpa2' "$(cat "$wr/events")" &&
            assert_contains "$(cat "$wr/softap_method.json")" '"last_ok":false' && test_pass
    else
        assert_eq 0 "$rc" && assert_eq 'start wpa2
apply ap0 rmnet0' "$(cat "$wr/events")" &&
            assert_contains "$(cat "$wr/softap_method.json")" '"last_ok":true' &&
            assert_not_contains "$(cat "$wr/softap_method.json")" 'sec=wpa3' && test_pass
    fi
done

for svc_line in tethering "  tethering" "tethering " "$(printf '\ttethering\r')" tethering_test; do
    test_start "hotspot worker: 缩进的 tethering 服务名须整行匹配 [$svc_line]"
    worker_fixture
    echo "$svc_line" > "$wr/services"
    printf '#!%s\n' "$HNC_TEST_SH" > "$HNC_DIR/stub/cmd"
    cat >> "$HNC_DIR/stub/cmd" <<'STUB'
case "$1 $2" in
    "wifi status") echo ready ;;
    "-l ") cat "$HNC_DIR/run/services" ;;
    "tethering help") echo "Tethering commands: tether <type>" ;;
    "tethering tether") echo tether >> "$HNC_DIR/run/events"; echo ok ;;
    *) exit 1 ;;
esac
STUB
    worker_cmd start-now; rc=$?
    if [ "$svc_line" = tethering_test ]; then
        assert_eq 1 "$rc" && assert_file_not_exists "$wr/events" && test_pass
    else
        assert_eq 0 "$rc" && assert_eq tether "$(cat "$wr/events")" && test_pass
    fi
done

for chosen in working failed; do
    test_start "热点启动：按指定 ip 查询上联，工具状态 $chosen"
    worker_fixture
    echo 'echo "$*" >> "$HNC_DIR/run/events"' > "$HNC_DIR/bin/hnc_hotspot_nat.sh"
    echo 'echo "1.1.1.1 dev wlan0"' >> "$HNC_DIR/stub/ip"
    printf '#!%s\n' "$HNC_TEST_SH" > "$HNC_DIR/chosen-ip"
    if [ "$chosen" = working ]; then
        echo 'echo "1.1.1.1 dev rmnet0"' >> "$HNC_DIR/chosen-ip"
        expected='0/start apply ap0 rmnet0 '
    else
        echo 'exit 2' >> "$HNC_DIR/chosen-ip"
        expected='8/start '
    fi
    chmod +x "$HNC_DIR/chosen-ip"
    IP_BIN="$HNC_DIR/chosen-ip" worker_cmd start-now; rc=$?
    assert_eq "$expected" "$rc/$(tr '\n' ' ' < "$wr/events")" && test_pass
done
